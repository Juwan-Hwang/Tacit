//! Command-line / environment configuration of the relay binary.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// What the process should do.
#[derive(Debug, Clone, PartialEq)]
pub enum Command {
    /// Run the relay.
    Run(Box<RelayOptions>),
    /// Generate a certificate + key pair at the configured paths and exit.
    Init { cert: PathBuf, key: PathBuf },
    /// Print the certificate (hex DER) and its SHA-256 fingerprint and exit.
    PrintCert { cert: PathBuf },
    /// Print usage and exit.
    Help,
    /// Print the version and exit.
    Version,
}

/// Options of a running relay.
#[derive(Debug, Clone, PartialEq)]
pub struct RelayOptions {
    pub listen: SocketAddr,
    pub cert: PathBuf,
    pub key: PathBuf,
    /// Accepted admission secrets (raw bytes, each ≥ 16), at least one.
    pub secrets: Vec<Vec<u8>>,
    /// File the secrets were read from; it is re-read when it changes, so a
    /// rotated group key can be installed (and old ones retired) without a restart.
    pub secret_file: Option<PathBuf>,
    pub max_connections: usize,
    pub proof_max_age_secs: u64,
    pub nonce_cache_capacity: usize,
    pub rate_bytes_per_sec: f64,
    pub burst_bytes: f64,
    pub push_queue: usize,
    pub idle_timeout_secs: u64,
    pub keep_alive_secs: u64,
    pub shutdown_grace: Duration,
}

pub const USAGE: &str = "\
tacit-relay — forwards end-to-end encrypted frames between paired Tacit devices.

USAGE:
    tacit-relay [OPTIONS]                run the relay
    tacit-relay init --cert F --key F    create a self-signed certificate and key
    tacit-relay print-cert --cert F      print the certificate clients must pin

OPTIONS (each also settable through the environment variable in brackets):
    --listen ADDR             [TACIT_RELAY_LISTEN]          default 0.0.0.0:4433
    --cert FILE               [TACIT_RELAY_CERT]            DER certificate, default relay-cert.der
    --key FILE                [TACIT_RELAY_KEY]             DER PKCS#8 key, default relay-key.der
    --secret-file FILE        [TACIT_RELAY_SECRET_FILE]     admission secrets as hex, one per line
                                                            ('#' comments allowed); reloaded on change
                              [TACIT_RELAY_SECRET]          ... or hex secrets separated by commas
    --max-connections N       [TACIT_RELAY_MAX_CONNECTIONS] default 1024
    --proof-max-age SECS      [TACIT_RELAY_PROOF_MAX_AGE]   default 60 (also the tolerated clock skew)
    --nonce-cache N           [TACIT_RELAY_NONCE_CACHE]     default 100000
    --rate BYTES_PER_SEC      [TACIT_RELAY_RATE]            per-device sustained rate, default 2097152
    --burst BYTES             [TACIT_RELAY_BURST]           per-device burst, default 16777216
    --push-queue N            [TACIT_RELAY_PUSH_QUEUE]      per-device queued messages, default 1024
    --idle-timeout SECS       [TACIT_RELAY_IDLE_TIMEOUT]    default 60
    --keep-alive SECS         [TACIT_RELAY_KEEP_ALIVE]      default 15
    --shutdown-grace SECS     [TACIT_RELAY_SHUTDOWN_GRACE]  default 5
    -h, --help / -V, --version

Logging is controlled with RUST_LOG (default: info). SIGINT/SIGTERM shut down
gracefully. The relay never sees plaintext; see docs/threat-model.md.
";

/// Parse `args` (without the program name). `env` looks up environment variables.
pub fn parse(args: &[String], env: impl Fn(&str) -> Option<String>) -> Result<Command, String> {
    let mut flags: Vec<(String, String)> = Vec::new();
    let mut sub: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "init" | "print-cert" | "run" if sub.is_none() && flags.is_empty() => {
                sub = Some(a.clone())
            }
            f if f.starts_with("--") => {
                let (name, value) = match f.split_once('=') {
                    Some((n, v)) => (n.to_string(), v.to_string()),
                    None => {
                        let v = it.next().ok_or_else(|| format!("{f} needs a value"))?;
                        (f.to_string(), v.clone())
                    }
                };
                flags.push((name, value));
            }
            other => return Err(format!("unexpected argument `{other}`")),
        }
    }
    let known = [
        "--listen",
        "--cert",
        "--key",
        "--secret-file",
        "--max-connections",
        "--proof-max-age",
        "--nonce-cache",
        "--rate",
        "--burst",
        "--push-queue",
        "--idle-timeout",
        "--keep-alive",
        "--shutdown-grace",
    ];
    for (n, _) in &flags {
        if !known.contains(&n.as_str()) {
            return Err(format!("unknown option `{n}`"));
        }
    }
    let get = |flag: &str, var: &str| -> Option<String> {
        flags
            .iter()
            .rev()
            .find(|(n, _)| n == flag)
            .map(|(_, v)| v.clone())
            .or_else(|| env(var).filter(|v| !v.is_empty()))
    };
    fn num<T: std::str::FromStr>(v: Option<String>, name: &str, default: T) -> Result<T, String> {
        match v {
            None => Ok(default),
            Some(s) => s
                .trim()
                .parse()
                .map_err(|_| format!("invalid value for {name}: `{s}`")),
        }
    }
    let cert = PathBuf::from(get("--cert", "TACIT_RELAY_CERT").unwrap_or("relay-cert.der".into()));
    let key = PathBuf::from(get("--key", "TACIT_RELAY_KEY").unwrap_or("relay-key.der".into()));
    match sub.as_deref() {
        Some("init") => return Ok(Command::Init { cert, key }),
        Some("print-cert") => return Ok(Command::PrintCert { cert }),
        _ => {}
    }

    let secret_file = get("--secret-file", "TACIT_RELAY_SECRET_FILE").map(PathBuf::from);
    let secrets = match &secret_file {
        Some(path) => read_secret_file(path)?,
        None => parse_secrets(&env("TACIT_RELAY_SECRET").ok_or(
            "an admission secret is required: --secret-file FILE or TACIT_RELAY_SECRET (hex)",
        )?)?,
    };
    let listen: SocketAddr = get("--listen", "TACIT_RELAY_LISTEN")
        .unwrap_or("0.0.0.0:4433".into())
        .parse()
        .map_err(|_| "invalid --listen address".to_string())?;
    let opts = RelayOptions {
        listen,
        cert,
        key,
        secrets,
        secret_file,
        max_connections: num(
            get("--max-connections", "TACIT_RELAY_MAX_CONNECTIONS"),
            "--max-connections",
            1024,
        )?,
        proof_max_age_secs: num(
            get("--proof-max-age", "TACIT_RELAY_PROOF_MAX_AGE"),
            "--proof-max-age",
            60,
        )?,
        nonce_cache_capacity: num(
            get("--nonce-cache", "TACIT_RELAY_NONCE_CACHE"),
            "--nonce-cache",
            100_000,
        )?,
        rate_bytes_per_sec: num(
            get("--rate", "TACIT_RELAY_RATE"),
            "--rate",
            2.0 * 1024.0 * 1024.0,
        )?,
        burst_bytes: num(
            get("--burst", "TACIT_RELAY_BURST"),
            "--burst",
            16.0 * 1024.0 * 1024.0,
        )?,
        push_queue: num(
            get("--push-queue", "TACIT_RELAY_PUSH_QUEUE"),
            "--push-queue",
            1024,
        )?,
        idle_timeout_secs: num(
            get("--idle-timeout", "TACIT_RELAY_IDLE_TIMEOUT"),
            "--idle-timeout",
            60,
        )?,
        keep_alive_secs: num(
            get("--keep-alive", "TACIT_RELAY_KEEP_ALIVE"),
            "--keep-alive",
            15,
        )?,
        shutdown_grace: Duration::from_secs(num(
            get("--shutdown-grace", "TACIT_RELAY_SHUTDOWN_GRACE"),
            "--shutdown-grace",
            5,
        )?),
    };
    Ok(Command::Run(Box::new(opts)))
}

/// Parse admission secrets: hex values separated by newlines or commas; blank lines
/// and `#` comments are ignored. Each must decode to at least 16 bytes.
pub fn parse_secrets(text: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("");
        for item in line.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let s = hex::decode(item)
                .map_err(|_| "the admission secret must be hex encoded".to_string())?;
            if s.len() < 16 {
                return Err(
                    "the admission secret must be at least 16 bytes (32 hex characters)".into(),
                );
            }
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    if out.is_empty() {
        return Err("no admission secret found".into());
    }
    Ok(out)
}

/// Read and parse a secret file.
pub fn read_secret_file(path: &std::path::Path) -> Result<Vec<Vec<u8>>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read secret file {}: {e}", path.display()))?;
    parse_secrets(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|s| s.to_string()).collect()
    }
    const SECRET: &str = "00112233445566778899aabbccddeeff";

    #[test]
    fn defaults_and_env() {
        let env = |k: &str| (k == "TACIT_RELAY_SECRET").then(|| SECRET.to_string());
        let Command::Run(o) = parse(&[], env).unwrap() else {
            panic!()
        };
        assert_eq!(o.listen, "0.0.0.0:4433".parse().unwrap());
        assert_eq!(o.secrets[0].len(), 16);
        assert_eq!(o.max_connections, 1024);
        assert_eq!(o.cert, PathBuf::from("relay-cert.der"));
    }

    #[test]
    fn flags_override_env() {
        let env = |k: &str| match k {
            "TACIT_RELAY_SECRET" => Some(SECRET.to_string()),
            "TACIT_RELAY_LISTEN" => Some("127.0.0.1:1".into()),
            "TACIT_RELAY_MAX_CONNECTIONS" => Some("7".into()),
            _ => None,
        };
        let Command::Run(o) = parse(
            &args(&[
                "--listen",
                "127.0.0.1:9000",
                "--rate=10",
                "--shutdown-grace",
                "1",
            ]),
            env,
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(o.listen, "127.0.0.1:9000".parse().unwrap());
        assert_eq!(o.max_connections, 7);
        assert_eq!(o.rate_bytes_per_sec, 10.0);
        assert_eq!(o.shutdown_grace, Duration::from_secs(1));
    }

    #[test]
    fn rejects_bad_input() {
        let env = |k: &str| (k == "TACIT_RELAY_SECRET").then(|| SECRET.to_string());
        assert!(parse(&args(&["--bogus", "1"]), env).is_err());
        assert!(parse(&args(&["--listen"]), env).is_err());
        assert!(parse(&args(&["--listen", "nope"]), env).is_err());
        assert!(parse(&args(&["--max-connections", "-1"]), env).is_err());
        assert!(parse(&args(&["extra"]), env).is_err());
        // missing / short / non-hex secret
        assert!(parse(&[], |_| None).is_err());
        assert!(parse(&[], |k| (k == "TACIT_RELAY_SECRET").then(|| "abcd".into())).is_err());
        assert!(parse(&[], |k| (k == "TACIT_RELAY_SECRET")
            .then(|| "zz".repeat(16)))
        .is_err());
    }

    #[test]
    fn subcommands() {
        assert_eq!(
            parse(&args(&["init", "--cert", "c", "--key", "k"]), |_| None).unwrap(),
            Command::Init {
                cert: "c".into(),
                key: "k".into()
            }
        );
        assert_eq!(
            parse(&args(&["print-cert", "--cert", "c"]), |_| None).unwrap(),
            Command::PrintCert { cert: "c".into() }
        );
        assert_eq!(parse(&args(&["-h"]), |_| None).unwrap(), Command::Help);
    }

    #[test]
    fn multiple_secrets_and_comments() {
        let a = "00112233445566778899aabbccddeeff";
        let b = "ffeeddccbbaa99887766554433221100";
        let v = parse_secrets(&format!("# current\n{b}\n\n{a} # old\n{a}\n")).unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(hex::encode(&v[0]), b);
        assert_eq!(parse_secrets(&format!("{a},{b}")).unwrap().len(), 2);
        assert!(parse_secrets("# nothing\n").is_err());
        assert!(parse_secrets(&format!("{a}\nabcd")).is_err());
    }

    #[test]
    fn secret_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("s");
        std::fs::write(&p, format!("{SECRET}\n")).unwrap();
        let Command::Run(o) =
            parse(&args(&["--secret-file", p.to_str().unwrap()]), |_| None).unwrap()
        else {
            panic!()
        };
        assert_eq!(hex::encode(&o.secrets[0]), SECRET);
    }
}
