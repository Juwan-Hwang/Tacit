//! `tacit-relay`: standalone relay server.
//!
//! Forwards end-to-end encrypted frames between devices of the same group. The relay
//! authenticates devices at admission (group HMAC + device signature + anti-replay)
//! but never holds a key that decrypts sync data.

mod config;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use config::{Command, RelayOptions, USAGE};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use sha2::{Digest, Sha256};
use tacit_transport_relay::{RelayServer, RelayServerConfig};
use tracing::{error, info, warn};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = match config::parse(&args, |k| std::env::var(k).ok()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match cmd {
        Command::Help => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("tacit-relay {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Command::Init { cert, key } => match init(&cert, &key) {
            Ok(der) => {
                println!("wrote {} and {}", cert.display(), key.display());
                print_cert(&der);
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        Command::PrintCert { cert } => match std::fs::read(&cert) {
            Ok(der) => {
                print_cert(&der);
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: cannot read {}: {e}", cert.display());
                ExitCode::FAILURE
            }
        },
        Command::Run(opts) => {
            tracing_subscriber::fmt()
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
                )
                .init();
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    error!(error = %e, "cannot start the async runtime");
                    return ExitCode::FAILURE;
                }
            };
            match rt.block_on(run(*opts)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    error!("{e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}

fn fingerprint(der: &[u8]) -> String {
    hex::encode(Sha256::digest(der))
}

fn print_cert(der: &[u8]) {
    println!("certificate sha256: {}", fingerprint(der));
    println!("certificate (hex DER, give this to clients as RelayEndpoint.cert_der):");
    println!("{}", hex::encode(der));
}

/// Create a self-signed certificate and key. Refuses to overwrite existing files.
fn init(cert: &Path, key: &Path) -> Result<Vec<u8>, String> {
    for p in [cert, key] {
        if p.exists() {
            return Err(format!(
                "{} already exists; refusing to overwrite",
                p.display()
            ));
        }
    }
    let (c, k) = tacit_transport_quic::generate_self_signed_cert().map_err(|e| e.to_string())?;
    std::fs::write(cert, c.as_ref()).map_err(|e| format!("{}: {e}", cert.display()))?;
    write_private(key, k.secret_der()).map_err(|e| format!("{}: {e}", key.display()))?;
    Ok(c.to_vec())
}

#[cfg(unix)]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)
}

#[cfg(not(unix))]
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

fn load_identity(
    opts: &RelayOptions,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), String> {
    let cert = std::fs::read(&opts.cert).map_err(|e| {
        format!(
            "cannot read certificate {}: {e} (create one with `tacit-relay init`)",
            opts.cert.display()
        )
    })?;
    let key = std::fs::read(&opts.key)
        .map_err(|e| format!("cannot read key {}: {e}", opts.key.display()))?;
    let key = PrivateKeyDer::try_from(key)
        .map_err(|e| format!("{} is not a DER private key: {e}", opts.key.display()))?;
    Ok((CertificateDer::from(cert), key))
}

async fn run(opts: RelayOptions) -> Result<(), String> {
    let (cert, key) = load_identity(&opts)?;
    let fp = fingerprint(cert.as_ref());
    let mut cfg = RelayServerConfig::new(opts.listen, opts.secrets[0].clone());
    cfg.max_connections = opts.max_connections;
    cfg.proof_max_age_secs = opts.proof_max_age_secs;
    cfg.nonce_cache_capacity = opts.nonce_cache_capacity;
    cfg.rate_bytes_per_sec = opts.rate_bytes_per_sec;
    cfg.rate_burst_bytes = opts.burst_bytes;
    cfg.push_queue = opts.push_queue;
    cfg.idle_timeout_secs = opts.idle_timeout_secs;
    cfg.keep_alive_secs = opts.keep_alive_secs;
    let server = std::sync::Arc::new(RelayServer::bind(cfg, cert, key).map_err(|e| e.to_string())?);
    if opts.secrets.len() > 1 {
        server
            .set_admission_secrets(opts.secrets.clone())
            .map_err(|e| e.to_string())?;
    }
    let addr = server.local_addr().map_err(|e| e.to_string())?;
    info!(%addr, cert_sha256 = %fp, max_connections = opts.max_connections, "tacit-relay listening");
    let runner = {
        let s = server.clone();
        tokio::spawn(async move { s.run().await })
    };
    let reloader = opts.secret_file.clone().map(|path| {
        let s = server.clone();
        tokio::spawn(reload_secrets(s, path, opts.secrets.clone()))
    });
    shutdown_signal().await;
    if let Some(r) = reloader {
        r.abort();
    }
    info!(grace = ?opts.shutdown_grace, "shutting down");
    server.shutdown(opts.shutdown_grace).await;
    let _ = tokio::time::timeout(opts.shutdown_grace, runner).await;
    info!(online = server.online_count(), "tacit-relay stopped");
    Ok(())
}

/// Re-read the secret file when it changes and apply it: new secrets are accepted,
/// connections admitted with a removed secret are closed. Also logs per-secret
/// connection counts while more than one secret is accepted.
async fn reload_secrets(
    server: std::sync::Arc<RelayServer>,
    path: PathBuf,
    mut current: Vec<Vec<u8>>,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_usage = Vec::new();
    loop {
        tick.tick().await;
        // While several secrets are accepted (a rotation is in progress), log how
        // many connections use each one, so the operator sees when the old secret
        // can be removed.
        let usage = server.admission_secret_usage();
        if usage.len() > 1 && usage != last_usage {
            info!(
                ?usage,
                "connections per admission secret (secret file order)"
            );
        }
        last_usage = usage;
        match config::read_secret_file(&path) {
            Ok(secrets) if secrets != current => {
                match server.set_admission_secrets(secrets.clone()) {
                    Ok(evicted) => {
                        info!(
                            secrets = secrets.len(),
                            evicted, "admission secrets reloaded"
                        );
                        current = secrets;
                    }
                    Err(e) => warn!(error = %e, "rejected new admission secrets"),
                }
            }
            Ok(_) => {}
            Err(e) => {
                warn!(error = %e, "cannot reload admission secrets; keeping the current ones")
            }
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {},
                    _ = term.recv() => {},
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
