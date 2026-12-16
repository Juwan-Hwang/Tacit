# Security Policy

## Supported versions

Tacit is pre-1.0. Only the latest minor release receives security fixes.

| Version | Supported |
|---------|-----------|
| 0.3.x   | Yes       |
| 0.2.x   | No — upgrade to 0.3 (fixes two data-loss bugs, adds revocation sync) |
| 0.1.x   | No — its network paths were unauthenticated and its relay E2E channel was broken; upgrade (see `CHANGELOG.md`, "Migration from 0.1.x") |

## Reporting a vulnerability

Please **do not open a public issue** for security problems.

Report privately through GitHub's
[private vulnerability reporting](https://github.com/Juwan-Hwang/Tacit/security/advisories/new)
("Security" tab → "Report a vulnerability"). Include:

- the affected crate(s) and version or commit,
- a description of the issue and its impact,
- a proof of concept or reproduction steps if you have them.

What to expect:

- acknowledgement within 7 days,
- an initial assessment (accepted / needs more info / not a vulnerability)
  within 14 days,
- a fix or mitigation plan for accepted reports, and coordinated disclosure:
  we publish a GitHub Security Advisory and a patched release, and credit the
  reporter unless they ask not to be named. The default embargo is 90 days.

## Scope

In scope: everything in this repository — wire protocols (frame v2, QUIC
device authentication, pairing v2, relay v2 and its E2E layer), key handling,
the SQLite store, and the FFI surface.

Out of scope: vulnerabilities that require an attacker who already controls
an unlocked, paired device or its secure key storage; denial of service by an
on-path network attacker who can simply drop packets; issues in third-party
dependencies that are already tracked by a RustSec advisory (please report
those upstream, though we appreciate a heads-up).

What Tacit does and does not protect against is described in
[`docs/threat-model.md`](docs/threat-model.md). Reports showing that the code
falls short of what that document claims are especially welcome.

## Hardening already in place

- `cargo deny check` (RustSec advisories, licenses, bans, sources) runs in CI.
- All wire decoders are bounds-checked; cargo-fuzz targets for frame,
  relay-protocol, relay-E2E and pairing decoding are built and smoke-run in
  CI (`fuzz/`).
- Clippy runs with `-D warnings` in CI.
