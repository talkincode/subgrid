# Subgrid

[中文](README.zh-CN.md)

**Self-hosted control plane and NOC console for [Subnetra](https://github.com/jamiesun/subnetra) overlay networks.**

Subgrid is written in Rust with a **frameless server-rendered browser console** (no React/Vue, no npm build chain), inheriting the layout, accessibility, dual-theme, bilingual, and Passkey patterns from [Radix](https://github.com/talkincode/radix). It manages a default co-located Subnetra hub, remote hub clusters, and three classes of spoke nodes (`general_host`, `network_device`, `edge_node`) without ever touching or bloating the ≤512 KB Zig `subnetrad` data plane.

> **Early milestone (M0 bootstrap).** The current repository provides the workspace skeleton, RFC 1918 authoritative IPAM & Subnetra config compiler (`subgrid-core`), SQLite `STRICT` schema & RBAC model (`subgrid-store`), co-located UDS protocol client & frameless overview dashboard preview (`subgrid-server`), and client CLI skeleton (`subgrid-ctl`). Do not expose this bootstrap build directly to the public Internet yet.

## Planned architecture

- **Co-located default Hub**: `subgrid-server` manages a local `subnetrad` (`hub128`) over its `0600` Unix Domain Socket (`status --json`, `policy add`, `save`) and atomic config reload with `--check` preflight and automatic rollback.
- **Hub clusters**: Regional shards (`hub-default`, `hub-ap-*`) plus HA Pattern A (VIP/Anycast with NTP/Epoch guard) and Pattern B (independent dual-hub failover).
- **Node taxonomy**: Editable `name`, `display_name`, and `node_type` (`general_host`, `network_device`, `edge_node`) with tailored MTU, routing, and alerting profiles — without reassigning overlay IPs or rotating PSKs.
- **Zero-paste onboarding**: RFC 8628 Device Flow (`subgrid-ctl login`) that delivers a complete, server-assigned `config.json` directly to the client; plus scoped Pre-Auth tokens (`subgrid-ctl join`), one-time offline bundles for RouterOS/OpenWrt, and Ed25519-signed `subgrid-ctl sync`.
- **RBAC + Passkeys**: `Viewer` / `Operator` / `Admin` levels with fine-grained capability bits, WebAuthn Passkey authentication, and two-step review confirmation for high-risk mutations.
- **Frameless NOC Console**: Pure HTML/CSS/vanilla JS embedded in the binary, light/dark/system themes, `en`/`zh-CN`, and a 5-zone overview dashboard with a silent-drop anomaly radar.

## Quick start (local M0 verification)

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run --bin subgrid-server -- --self-check
cargo run --bin subgrid-ctl -- doctor
```

To preview the frameless NOC console locally on loopback:

```sh
cargo run --bin subgrid-server -- --config subgrid.example.toml
# Open http://127.0.0.1:8443/console/
```

## Documentation

- [Architecture](docs/architecture.md)
- [Roadmap & Acceptance Matrix](docs/roadmap.md)
- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)
- [Development guidelines](AGENTS.md)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
