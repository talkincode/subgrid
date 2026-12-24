# Changelog

All notable changes to Subgrid are documented in this file.

## [0.2.0] - 2026-12-24

### Added

- **Wave 1 — background jobs, audit & metrics:** background scheduler for passive UDS diagnostics
  polling and hygiene/expiry sweeps (sessions, challenges, reviews, Device Flow reservations,
  offline bundles, diagnostics retention); graceful shutdown on `SIGINT`/`SIGTERM` with connection
  draining and SQLite WAL checkpoint; bilingual `/console/audit` browser and `GET /api/v1/audit`
  with JSON/CSV export (CSV formula-injection neutralization); Prometheus `GET /metrics`;
  one-command local dev harness (`scripts/dev-local.sh` with simulated `subnetrad`).
- **Wave 2 — operators, keys & bundles:** `/console/operators` administration for operators,
  sessions, and Passkeys with two-step review and transactional last-admin protection;
  offline `subgrid-server --rotate-master-key` (with `--dry-run`) re-wrapping all node PSKs in one
  transaction; `signing.key` rollover overlap window (`signing_key_previous_path`,
  `GET /api/v1/sync/public-key`, `subgrid-ctl trust-keys`); OpenWrt (procd/UCI) and Linux systemd
  single-use offline spoke bundles.
- **Wave 3 — production polish & CI:** exclusive `<database>.lock` guard preventing offline
  master-key rotation or a second instance while the server runs; signing-key rollover audit
  (`key.signing.rollover_detected`); admin `GET /api/v1/keys/status` and Key Status panel;
  optional static bearer token for remote `/metrics` scrapes; E2E child-process guards and fresh
  sibling binaries; bundle script `SUBNETRAD_BIN`/`TUN_DEV` overrides; Linux + macOS CI.
- **Wave 4 — live topology & webhook alerting:** pure server-side-rendered inline SVG live network
  topology on `/console/diagnostics` and `/console/topology` (local Hub, remote Hubs via cluster
  links, managed nodes with overlay IP and LAN CIDR summary, liveness-coloured links, bilingual
  legend, empty state; no JavaScript, no inline styles, strict CSP compliant); structured
  `GET /api/v1/topology` graph (`hub`, `remote_hubs`, `nodes`, `edges`, `counts`) for Diagnostics
  operators; optional HMAC-SHA256 signed webhook alerts (`alert_webhook_url`,
  `alert_webhook_secret_path`, `alert_cooldown_secs`, or an `[alerts]` table) for peer liveness
  transitions and Hub reload rollbacks, with `X-Subgrid-Timestamp` /
  `X-Subgrid-Signature-256` headers, bounded cooldown deduplication, 5 s delivery timeout, and
  `alert.webhook.*` audit events; `POST /api/v1/alerts/test` and a bilingual **Send Test Alert**
  control on `/console/diagnostics`.

## [0.1.0] - 2026

### Added

- **M0:** workspace bootstrap, governance docs, and frameless bilingual console preview.
- **M1:** operator authentication (Argon2id + WebAuthn Passkeys), sessions, CSRF, RBAC capability
  guards, two-step review, audit trail, PSK envelope encryption with external master key, TLS 1.3
  console listener.
- **M2:** node CRUD, authoritative RFC 1918 IPAM, LAN groups, atomic Hub config compile /
  `--check` / swap / UDS reload with automatic rollback, one-time offline onboarding bundles.
- **M3:** RFC 8628 Device Flow onboarding, scoped pre-auth enrollment tokens, Ed25519-signed
  `subgrid-ctl` config sync.
- **M4:** passive liveness state machine, drop-counter root-cause classifier, isolated
  `subgrid-probe` active diagnostics, `/console/diagnostics`.
- **M5:** remote Hub mTLS cluster agent, HA Pattern A/B epoch guard, verified SQLite online
  backup and restore.
- **Hardening:** post-M5 security audit, strict CSP, rate limiting, path confinement,
  real-binary E2E tests, operations runbook, and architecture diagrams.
- **Ops:** unattended `subgrid-server --backup-once --retain` wired into the systemd backup timer.
