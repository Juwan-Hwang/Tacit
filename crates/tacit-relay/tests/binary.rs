//! End-to-end test of the `tacit-relay` binary: init, run, relay frames between two
//! devices, graceful shutdown on SIGTERM.
#![cfg(unix)]

use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::CertificateDer;
use tacit_core::{DataFrame, DataFrameKind, DocId, PeerId, Priority};
use tacit_crypto::{DeviceIdentity, PeerPubkey};
use tacit_transport::{PathPreference, SyncTransport, TransportEvent};
use tacit_transport_quic::PeerAuthorizer;
use tacit_transport_relay::{RelayClientConfig, RelayTransport};

const BIN: &str = env!("CARGO_BIN_EXE_tacit-relay");
const SECRET_HEX: &str = "000102030405060708090a0b0c0d0e0f1011121314151617";

struct Allow(Vec<[u8; 32]>);
impl PeerAuthorizer for Allow {
    fn authorize(&self, k: &[u8; 32]) -> Option<PeerId> {
        self.0.contains(k).then(|| PeerPubkey(*k).to_peer_id())
    }
    fn is_trusted_peer(&self, p: &PeerId) -> bool {
        self.0.iter().any(|k| PeerPubkey(*k).to_peer_id() == *p)
    }
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut esc = false;
    for c in s.chars() {
        match (esc, c) {
            (false, '\x1b') => esc = true,
            (true, 'm') => esc = false,
            (true, _) => {}
            (false, c) => out.push(c),
        }
    }
    out
}

#[test]
fn init_refuses_to_overwrite_and_print_cert_works() {
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("c.der");
    let key = dir.path().join("k.der");
    let run = |args: &[&str]| Command::new(BIN).args(args).output().unwrap();
    let c = cert.to_str().unwrap();
    let k = key.to_str().unwrap();
    let out = run(&["init", "--cert", c, "--key", k]);
    assert!(out.status.success(), "{out:?}");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&key).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(!run(&["init", "--cert", c, "--key", k]).status.success());
    let out = run(&["print-cert", "--cert", c]);
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("sha256"));
    // Missing secret → usage error (exit code 2).
    let out = Command::new(BIN)
        .args(["--cert", c, "--key", k])
        .env_remove("TACIT_RELAY_SECRET")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn binary_relays_frames_and_shuts_down_gracefully() {
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("c.der");
    let key = dir.path().join("k.der");
    assert!(Command::new(BIN)
        .args([
            "init",
            "--cert",
            cert.to_str().unwrap(),
            "--key",
            key.to_str().unwrap()
        ])
        .status()
        .unwrap()
        .success());
    let mut child = Command::new(BIN)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--cert",
            cert.to_str().unwrap(),
            "--key",
            key.to_str().unwrap(),
            "--shutdown-grace",
            "2",
        ])
        .env("TACIT_RELAY_SECRET", SECRET_HEX)
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "info")
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let _ = tx.send(strip_ansi(&line));
        }
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let addr: SocketAddr = loop {
        let line = rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("relay did not report its address");
        if let Some(i) = line.find("addr=") {
            let rest = &line[i + 5..];
            let end = rest.find(' ').unwrap_or(rest.len());
            break rest[..end].parse().unwrap();
        }
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let cert_der = CertificateDer::from(std::fs::read(&cert).unwrap());
        let secret = (0u8..24).collect::<Vec<u8>>();
        let a = Arc::new(DeviceIdentity::generate().unwrap());
        let b = Arc::new(DeviceIdentity::generate().unwrap());
        let start = |me: &Arc<DeviceIdentity>, other: &Arc<DeviceIdentity>| {
            RelayTransport::start(
                RelayClientConfig::new(addr, cert_der.clone(), secret.clone(), "g"),
                me.clone(),
                Arc::new(Allow(vec![other.public_key()])),
            )
            .unwrap()
        };
        let (ta, _ra) = start(&a, &b);
        let (tb, mut rb) = start(&b, &a);
        ta.wait_relay_connected(Duration::from_secs(10))
            .await
            .unwrap();
        tb.wait_relay_connected(Duration::from_secs(10))
            .await
            .unwrap();
        let frame = DataFrame {
            doc_id: DocId::new("d"),
            actor_id: a.peer_id(),
            seq: 1,
            kind: DataFrameKind::Delta,
            payload: b"through the standalone relay".to_vec().into(),
            session_id: tacit_core::SessionId(0),
        };
        // The E2E session may need a moment after both registered.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if ta
                .send_data(
                    &b.peer_id(),
                    frame.clone(),
                    Priority::High,
                    PathPreference::Any,
                )
                .await
                .is_ok()
            {
                break;
            }
            assert!(Instant::now() < deadline, "send through relay failed");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        loop {
            let ev = tokio::time::timeout(Duration::from_secs(10), rb.recv())
                .await
                .expect("no frame through the relay")
                .unwrap();
            if let TransportEvent::Data { peer_id, frame } = ev {
                assert_eq!(peer_id, a.peer_id());
                assert_eq!(&frame.payload[..], b"through the standalone relay");
                break;
            }
        }
    });

    // SIGTERM → graceful shutdown, exit code 0.
    let status = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(st) = child.try_wait().unwrap() {
            assert!(st.success(), "relay exited with {st:?}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "relay did not exit after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let saw_stop = rx.try_iter().any(|l| l.contains("tacit-relay stopped"));
    assert!(saw_stop, "graceful shutdown must be logged");
    drop(rt);
}
