# Subgrid

[中文](README.zh-CN.md)

**Self-hosted control plane and NOC console for [Subnetra](https://github.com/jamiesun/subnetra) overlay networks.**

Subgrid is written in Rust with a **frameless server-rendered browser console** (no React/Vue, no npm build chain), inheriting the layout, accessibility, dual-theme, bilingual, and Passkey patterns from [Radix](https://github.com/talkincode/radix). It manages a default co-located Subnetra hub, remote hub clusters, and three classes of spoke nodes (`general_host`, `network_device`, `edge_node`) without ever touching or bloating the ≤512 KB Zig `subnetrad` data plane.

> **Current milestone (M0–M5 completed).** Implemented: authoritative RFC 1918 IPAM, Subnetra hub/spoke config compiler, MikroTik RouterOS `.rsc` generator, ChaCha20-Poly1305 PSK envelope encryption, Ed25519 sync/cluster/backup signing & verification, passive liveness state machine + drop-counter delta root-cause classifier, and HA Pattern A/B `EpochGuard` (`subgrid-core`); SQLite `STRICT` schema v6 with RBAC, Argon2id + WebAuthn ES256 Passkeys, revision-validated sessions, two-step review confirmations, Node CRUD (preserving IP & PSK on rename/retype), `lan_groups`, reload/rollback snapshots, one-time offline bundles, RFC 8628 Device Flow reservations, scoped Pre-Auth tokens, hashed node sync tokens, passive telemetry snapshots, active probe runs, remote hub cluster registry, monotonic HA epochs, verified SQLite online backups & DR restore, and audit journal (`subgrid-store`); isolated read-only active TCP/ICMP/PMTU probe binary (`subgrid-probe`); remote Hub TLS 1.3 mTLS sync daemon (`subgrid-hub-agent`); strict TLS 1.3 console & mTLS cluster listeners, atomic Hub `config.json` `--check` + swap + UDS reload with automatic rollback, Device Flow / Pre-Auth / Ed25519 sync / diagnostics / cluster & backup APIs, and bilingual frameless SSR console including `/console/onboarding`, `/console/diagnostics`, and `/console/cluster` (`subgrid-server`); and `subgrid-ctl doctor`, `enroll` (`login`/`join`), `sync`, `backup-verify`, and `restore`.

## Planned architecture

- **Co-located default Hub**: `subgrid-server` manages a local `subnetrad` (`hub128`) over its `0600` Unix Domain Socket (`status --json`, `policy add`, `save`) and atomic config reload with `--check` preflight and automatic rollback.
- **Hub clusters**: Regional shards (`hub-default`, `hub-ap-*`) plus HA Pattern A (VIP/Anycast with NTP/Epoch guard) and Pattern B (independent dual-hub failover).
- **Node taxonomy**: Editable `name`, `display_name`, and `node_type` (`general_host`, `network_device`, `edge_node`) with tailored MTU, routing, and alerting profiles — without reassigning overlay IPs or rotating PSKs.
- **Zero-paste onboarding**: RFC 8628 Device Flow (`subgrid-ctl login`) that delivers a complete, server-assigned `config.json` directly to the client; plus scoped Pre-Auth tokens (`subgrid-ctl join`), one-time offline bundles for RouterOS/OpenWrt, and Ed25519-signed `subgrid-ctl sync`.
- **RBAC + Passkeys (M1)**: `Viewer` / `Operator` / `Admin` levels with fine-grained capability bits, Argon2id + WebAuthn ES256 Passkey authentication, session revision invalidation, two-step review confirmation with Passkey step-up, and structured audit trail.
- **Frameless NOC Console**: Pure HTML/CSS/vanilla JS embedded in the binary, strict TLS 1.3 listener, light/dark/system themes, `en`/`zh-CN`, and live overview, nodes & LAN groups, Hub reload & offline bundles, operators/Passkeys, and audit views.

## Quick start (local verification)

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run --bin subgrid-server -- --self-check
cargo run --bin subgrid-ctl -- doctor
cargo run --bin subgrid-probe -- --help
cargo run --bin subgrid-hub-agent -- --self-check
```

Bootstrap an initial administrator and launch the local loopback console:

```sh
SUBGRID_BOOTSTRAP_PASSWORD='change-me-strong-pass' \
  cargo run --bin subgrid-server -- --config subgrid.example.toml \
  --bootstrap-admin --username admin --display-name "Primary Admin"

cargo run --bin subgrid-server -- --config subgrid.example.toml
# Open http://127.0.0.1:8443/console/login (or configure tls_cert/tls_key for TLS 1.3)
```

## Documentation

- [Architecture](docs/architecture.md)
- [Roadmap & Acceptance Matrix](docs/roadmap.md)
- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)
- [Development guidelines](AGENTS.md)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
