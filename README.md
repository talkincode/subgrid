# Subgrid

[中文](README.zh-CN.md)

**Self-hosted control plane and NOC console for [Subnetra](https://github.com/jamiesun/subnetra) overlay networks.**

Subgrid is written in Rust with a **frameless server-rendered browser console** (no React/Vue, no npm build chain), inheriting the layout, accessibility, dual-theme, bilingual, and Passkey patterns from [Radix](https://github.com/talkincode/radix). It manages a default co-located Subnetra hub, remote hub clusters, and three classes of spoke nodes (`general_host`, `network_device`, `edge_node`) without ever touching or bloating the ≤512 KB Zig `subnetrad` data plane.

> **Production-ready control plane (M0–M5 + Security Hardening).** Implemented: authoritative RFC 1918 IPAM, Subnetra hub/spoke config compiler, MikroTik RouterOS `.rsc` generator, ChaCha20-Poly1305 PSK envelope encryption, Ed25519 sync/cluster/backup signing & verification, passive liveness state machine + drop-counter delta root-cause classifier, and HA Pattern A/B `EpochGuard` (`subgrid-core`); SQLite `STRICT` schema v8 with RBAC, Argon2id + WebAuthn ES256 Passkeys, revision-validated sessions, two-step review confirmations, Node CRUD (preserving IP & PSK on rename/retype), `lan_groups`, reload/rollback snapshots, one-time offline bundles, RFC 8628 Device Flow reservations, scoped Pre-Auth tokens, hashed node sync tokens, passive telemetry snapshots, active probe runs, remote hub cluster registry, monotonic HA epochs, verified SQLite online backups & DR restore, and audit journal (`subgrid-store`); isolated read-only active TCP/ICMP/PMTU probe binary (`subgrid-probe`); remote Hub TLS 1.3 mTLS sync daemon (`subgrid-hub-agent`); strict TLS 1.3 console & mTLS cluster listeners, HTTP security headers (CSP/HSTS/no-store), 1 MiB body limit, bounded unauthenticated rate limiting, backup-path confinement, atomic Hub `config.json` `--check` + swap + supervised restart with automatic rollback, full onboarding/diagnostics/cluster/backup APIs, and bilingual frameless SSR console (`subgrid-server`); and `subgrid-ctl doctor`, `enroll`, `sync`, `backup-verify`, and `restore`.

## Information Architecture

```mermaid
flowchart TB
    subgraph ops ["Operators & Browsers"]
        browser["NOC Operator Browser<br/>Frameless SSR · EN / zh-CN · Light/Dark<br/>Argon2id + WebAuthn ES256 Passkeys"]
    end

    subgraph cp ["Control Plane (subgrid-server)"]
        tls["TLS 1.3 Console & API<br/>Strict CSP / HSTS / CSRF / RBAC<br/>Bounded Rate Limiter · 1 MiB Body Cap"]
        review["Two-Step Review & Step-Up<br/>Audit Journal · Session Revision Guard"]
        ipam["subgrid-core Compiler<br/>RFC 1918 IPAM · LAN Groups<br/>Ed25519 Signer · EpochGuard"]
        store[("SQLite STRICT v6<br/>ChaCha20-Poly1305 PSK Vault<br/>Hashed Tokens & Telemetry")]
        bkp["Verified Online Backup<br/>Signed Ed25519 Manifest<br/>Confined Backup Verify & DR Restore"]
        mtls["TLS 1.3 mTLS Cluster Listener<br/>Pinned Client Cert SHA-256"]
    end

    subgraph local_dp ["Co-located Local Data Plane"]
        reloader["Atomic Config Reloader<br/>0600 Temp -> --check -> Swap -> Rollback"]
        subnetrad["subnetrad (Zig <=512 KB)<br/>0600 Unix Domain Socket<br/>SOCK_DGRAM · status --json"]
    end

    subgraph diag ["Isolated Diagnostics"]
        passive["Passive Liveness State Machine<br/>Drop-Counter Delta Root-Cause Classifier"]
        probe["subgrid-probe (Isolated Binary)<br/>Read-Only TCP / ICMP / PMTU"]
    end

    subgraph spokes ["Spoke Onboarding & Sync"]
        ctl["subgrid-ctl CLI<br/>RFC 8628 Device Flow · Pre-Auth Token<br/>Ed25519-Verified Signed Sync"]
        bundles["One-Time Offline Bundles<br/>MikroTik RouterOS .rsc · Spoke JSON"]
    end

    subgraph cluster ["Remote Hub Cluster (HA Pattern A / B)"]
        agent["subgrid-hub-agent<br/>TLS 1.3 mTLS · Ed25519 Verify<br/>EpochGuard · Outage Survival"]
        remote_hub["Remote subnetrad Hub<br/>0600 config.json + Supervised Restart"]
    end

    browser -->|"HTTPS TLS 1.3"| tls
    tls --> review --> ipam
    ipam <--> store
    store --> bkp
    ipam --> reloader -->|"--check & atomic swap"| subnetrad
    subnetrad -->|"UDS status --json"| passive --> store
    tls -->|"scoped exec"| probe -->|"JSON report"| store
    ctl <-->|"Device Flow / Pre-Auth / Signed Sync"| tls
    tls -->|"single-use 410 on replay"| bundles
    mtls <-->|"TLS 1.3 mTLS + Signed Sync Envelope"| agent
    store <--> mtls
    agent -->|"--check + restart + status"| remote_hub
```

## Key Capabilities

**Subnetra v0.11.3 activation.** Configure `default_hub.supervisor` on the server and `--supervisor` on each remote agent. The executable receives `restart` or `stop`. Activation briefly interrupts forwarding. Subgrid verifies a newly bound owner-only datagram socket and the exact live peer set before recording success. Without a supervisor the server can still monitor an existing Hub. See the [deployment and acceptance instructions](docs/operations.md#subnetra-v1-activation).

- **Co-located default Hub**: `subgrid-server` manages a local `subnetrad` (`hub128`) over its `0600` Unix Domain Socket (`status --json`) and atomic config replacement and supervised restart with `--check` preflight and automatic rollback.
- **Remote Hub clusters & HA**: Regional shards (`hub-default`, `hub-ap-*`) plus HA Pattern A (VIP/Anycast with monotonic `EpochGuard`) and Pattern B (independent dual-hub failover) via `subgrid-hub-agent` over pinned TLS 1.3 mTLS, with full control-plane outage survival.
- **Node taxonomy**: Editable `name`, `display_name`, and `node_type` (`general_host`, `network_device`, `edge_node`) with tailored MTU, routing, and alerting profiles — without reassigning overlay IPs or rotating PSKs.
- **Zero-paste onboarding**: RFC 8628 Device Flow (`subgrid-ctl enroll`) that delivers a complete, server-assigned `config.json` directly to the client; plus scoped Pre-Auth tokens, one-time offline bundles for RouterOS/OpenWrt, and Ed25519-signed `subgrid-ctl sync`.
- **RBAC + Passkeys + Hardening**: `Viewer` / `Operator` / `Admin` levels with fine-grained capability bits, Argon2id + WebAuthn ES256 Passkey authentication, session revision invalidation, two-step review confirmation with Passkey step-up, strict CSP/HSTS/no-store headers, bounded rate limiting, and structured audit trail.
- **Passive & Active Diagnostics**: Hysteresis liveness state machine, drop-counter delta root-cause classifier (distinguishing one-way NAT loss from true unreachability), and isolated `subgrid-probe` TCP/ICMP/PMTU runner.
- **Verified Backups & DR**: Online SQLite snapshots paired with Ed25519-signed manifests, path-confined verification API, and `subgrid-ctl backup-verify` / `restore` with automatic pre-restore safety snapshots. Unattended scheduled backups run via `subgrid-server --backup-once [--retain N]` (default keep 14), wired to the hardened `subgrid-backup.timer`.

## Quick start (local verification)

Before committing, [enable the public repository checks](CONTRIBUTING.md#public-repository-checks) and review the staged changes.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
./target/release/subgrid-server --self-check
./target/release/subgrid-ctl doctor
./target/release/subgrid-probe --help
./target/release/subgrid-hub-agent --self-check
```

Bootstrap an initial administrator and launch the local loopback console:

```sh
SUBGRID_BOOTSTRAP_PASSWORD='change-me-strong-pass' \
  cargo run --bin subgrid-server -- --config subgrid.example.toml \
  --bootstrap-admin --username admin --display-name "Primary Admin"

cargo run --bin subgrid-server -- --config subgrid.example.toml
# Open http://127.0.0.1:8443/console/login (or configure tls_cert/tls_key for TLS 1.3)
```

### One-command local dev / demo (macOS & Linux)

```sh
scripts/dev-local.sh            # builds, bootstraps admin, starts simulated subnetrad + server
scripts/dev-local.sh --reset    # wipe the .dev-local/ workspace first
```

The harness creates a gitignored `.dev-local/` workspace with `0600` master and signing keys,
writes a local `dev.toml`, bootstraps `admin` (password `subgrid-dev-password`, override with
`SUBGRID_DEV_PASSWORD`; port override with `SUBGRID_DEV_PORT`), launches
`scripts/sim-subnetrad.py` as a stand-in `subnetrad` (`--check` validator plus a `0600` UDS
answering `status --json` datagrams with evolving peer telemetry), and serves
<http://127.0.0.1:8443/console>. Press Ctrl-C to stop; the simulator is cleaned up automatically.

### Background jobs, audit browser & metrics (v0.2)

- `server.diagnostics_poll_interval_secs` (default `30`, `0` disables) periodically samples the Hub
  UDS for passive diagnostics and quietly tolerates a missing or offline socket.
- `server.hygiene_sweep_interval_secs` (default `300`, `0` disables) purges expired/revoked sessions,
  expired/consumed challenges and reviews, expires stale Device Flow requests (releasing reserved
  `/32` slots), removes expired/consumed offline bundles, and prunes diagnostics history older than
  `server.diagnostics_retention_days` (default `30`, `0` keeps everything; latest snapshot per peer kept).
- `SIGINT` / `SIGTERM` trigger graceful shutdown: background jobs stop, listeners drain (bounded),
  and SQLite runs `PRAGMA wal_checkpoint(TRUNCATE)` before exit.
- `/console/audit` is a filterable, paginated bilingual audit browser; `GET /api/v1/audit` supports
  `action_prefix`, `actor`, `target_type`, `since`, `until`, `limit` (max 500), `offset`, and
  `format=json|csv` (CSV download neutralizes spreadsheet formula injection).
- `GET /metrics` exposes Prometheus text metrics. It is served to loopback clients, or to an
  authenticated operator with the Diagnostics capability (admins included), or — when the optional
  `server.metrics_bearer_token_path` is set — a request with a matching `Authorization: Bearer <token>`
  (token file mode `0400`/`0600`, at least 16 characters); everyone else gets `403`.
- The running server holds an exclusive advisory lock on `<database>.lock`; `--rotate-master-key`
  (also `--dry-run`) and a second server instance refuse to run while that lock is held.
- Startup compares the active signing `key_id` with the last recorded one and audits changes as
  `key.signing.rollover_detected`. Admins see the active/previous signing `key_id`, overlap state, and
  the node `psk_version` distribution via `GET /api/v1/keys/status` or the **Key Status** panel on
  `/console/operators`.
- OpenWrt and Linux systemd offline bundle scripts accept `SUBNETRAD_BIN` and `TUN_DEV` environment
  overrides. CI (`.github/workflows/ci.yml`) runs fmt, clippy (`-D warnings`), and tests on Ubuntu and macOS.
- **Live SVG topology:** `/console/diagnostics` (top section) and `/console/topology` render a
  pure server-side inline SVG map of the local Hub, registered remote Hubs, and managed nodes,
  with links coloured by live liveness and a bilingual legend. `GET /api/v1/topology` returns the
  same graph as JSON for external tools.
- **Webhook alerting:** set `server.alert_webhook_url` (optionally `alert_webhook_secret_path` for
  HMAC-SHA256 signatures and `alert_cooldown_secs`) to receive alerts on peer liveness transitions
  and Hub reload rollbacks; `POST /api/v1/alerts/test` or the **Send Test Alert** button on
  `/console/diagnostics` verifies delivery. See the operations runbook.

## Production Deployment & Documentation

- [Operations & Disaster Recovery Runbook](docs/operations.md)
- [Hardened systemd Unit Templates](deploy/systemd/) (`subgrid-server.service`, `subgrid-hub-agent.service`, `subgrid-backup.service`, `subgrid-backup.timer`)
- [Architecture](docs/architecture.md)
- [Roadmap & Acceptance Matrix](docs/roadmap.md)
- [Contributing](CONTRIBUTING.md)
- [Security](SECURITY.md)
- [Development guidelines](AGENTS.md)

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
