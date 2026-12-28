# Changelog

All notable changes to Subgrid are documented in this file.

## Unreleased

- Add `application` nodes to provisioning, Device Flow and scoped enrollment.
  They default to MTU 1436 and cannot export LAN subnets.
- [SQLite schema v9](docs/operations.md#7-upgrade--rollback-checklist) migrates
  nodes and enrollment tokens together. No Subnetra upgrade is required.

## [0.5.0] - 2026-12-27

### Added

- A bilingual security posture view and read-only API for operators with both Audit
  and Diagnostics access. Compare inventory, Hub policy and signed spoke deployments.
- Private guard report import, policy drift and recovery events, grant change counts
  and three Prometheus alert rules. Each check has its own persisted audit checkpoint.
- [Local acceptance](docs/security-posture-acceptance.md) with live Subnetra v0.11.3
  processes, systemd, mTLS, 128 active spokes and controlled failover.

### Upgrade

- Follow the [monitoring guide](docs/security-posture.md) to update the helpers and
  configure authenticated report delivery before enabling `server.managed_policy_checks`.
  Monitoring is opt-in. The existing host check setting is independent.
- SQLite remains at schema v8. The Subnetra daemon and wire protocol are unchanged.

## [0.4.0] - 2026-12-27

### Added

- Optional non-root Linux Hub and spoke profiles with systemd startup checks, a persistent
  clock floor, service identity checks, recovery events and three Prometheus alert rules.
- Signed release sidecars for all three Subgrid targets and a separate offline approval
  workflow for Subnetra archives. See [verification and deployment](docs/host-assurance.md).
- Real-daemon acceptance for managed hosts and controlled failover with 128 active spokes.

### Upgrade

- Install the host profile explicitly before enabling `server.managed_host_checks`.
  Existing configurations retain their defaults. The database schema remains at v8.
- Archive prior service overrides and follow the managed spoke migration steps before
  enabling the non-root unit. Preserve the pin, policy state and time floor across updates.

## [0.3.0] - 2026-12-27

### Added

- Admin review and signing of per-spoke management access policies in the bilingual console.
  Linux spokes verify pinned Ed25519 signatures and restore the nftables allowlist at startup.
- Linux Hub startup hooks that gate UDP during policy activation, verify destination drops
  against the live Subnetra socket and detect drift. A scoped polkit rule limits service control.
- Reviewed link key rotation and node retirement with supervised activation, credential
  revocation, verified rollback and audit records.

### Changed

- Backup directories must be private (0700). Database and manifest files require mode 0600.
  Backups are verified before registration. Old Hub configurations containing retired keys
  are excluded from automatic history.
- Management grant source addresses remain reserved after deletion. Reprovision a rotated
  spoke using a fresh one-time bundle. See [deployment and recovery](docs/managed-security.md).
- Updated English and Chinese documentation and architecture illustration.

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
