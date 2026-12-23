# Subgrid Roadmap

## Milestones

| Milestone | Scope | Status |
| --- | --- | --- |
| **M0** | Repository governance, workspace skeleton, RFC 1918 IPAM & config compiler, envelope encryption at rest, SQLite `STRICT` schema & RBAC model, UDS client skeleton, frameless overview dashboard, `subgrid-ctl doctor` | **Completed** |
| **M1** | Full operator auth (Argon2id + WebAuthn ES256 Passkeys), session revision invalidation, CSRF protection, two-step review confirmation with Passkey step-up, audit trail, strict TLS 1.3 console listener | **Completed** |
| **M2** | Node CRUD (rename/retype), `hub`/`routed_hub` & `lan_groups` live atomic reload with `--check` and rollback, one-time offline bundles (RouterOS `.rsc` + JSON) | Planned |
| **M3** | RFC 8628 Device Flow zero-paste onboarding, scoped Pre-Auth tokens, Ed25519-signed `subgrid-ctl sync` | Planned |
| **M4** | Passive liveness state machine, drop-counter delta classifier, isolated `subgrid-probe` active ICMP/TCP & PMTU probes | Planned |
| **M5** | Remote hub cluster (`hub-agent` mTLS), HA Pattern A/B epoch guard, verified SQLite online backup & restore | Planned |

## Acceptance matrix

All five rules from [AGENTS.md](../AGENTS.md#acceptance-requirements) are mandatory.

| Capability | Stage | Risk | Permissions | Writes | Successful E2E | Failure path | Roles | Recovery or rollback | Evidence |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Version and self-check | M0 | Low | No | No | Report version, validate config/IPAM/TLS/master-key/SQLite schema, and bootstrap initial admin | Invalid CGNAT config exits non-zero without starting listener | N/A | Read only (`--self-check`) / atomic insert (`--bootstrap-admin`) | `crates/subgrid-server/tests/cli_e2e.rs` |
| Authoritative RFC 1918 IPAM & PSK envelope encryption | M0 | High | Yes | Yes | Allocate sequential `/32` slots, reserve hub/probe IDs, and ChaCha20-Poly1305 encrypt PSKs bound to `hub_id \|\| peer_id \|\| key_version` | Reject CGNAT `100.64.0.0/10`, non-canonical/overlapping exports, duplicate PSKs, wrong AAD, and permissive master key modes (`0644`) | Admin/onboarding vs viewer | Reject conflicting writes and unauthenticated ciphertexts | `crates/subgrid-core/src/lib.rs`, `crates/subgrid-core/src/crypto.rs` |
| SQLite `STRICT` schema & RBAC model | M0/M1 | High | Yes | Yes | Apply migrations `001` & `002` (v2) and enforce capability constraints, sessions, challenges, and pending reviews | Reject invalid roles, invalid capability masks, duplicate node IPs, and disabling last enabled admin | `viewer` vs `operator` vs `admin` | Atomic transaction rollback on failed insert/update | `crates/subgrid-store/src/lib.rs` |
| Frameless console & TLS 1.3 listener | M0/M1 | Medium | Yes | No | Serve `/healthz`, `/console/login`, authenticated SSR views (`en`/`zh-CN`), embedded assets, and strict TLS 1.3 HTTPS | Unknown asset returns 404; unauthenticated `/console/` redirects to login; non-loopback plaintext rejected | `viewer` vs `operator` vs `admin` | Read only | `crates/subgrid-server/src/tests_m1.rs` |
| Operator auth, Passkeys & two-step review | M1 | High | Yes | Yes | Argon2id password login, ES256 WebAuthn Passkey register/login/step-up, CSRF check, two-step review confirmation, and audit trail | Reject wrong password, expired/replayed challenge, CSRF mismatch, stale session revision, missing step-up (`428`), and replayed review token | `viewer` vs `operator` vs `admin` | Revoke sessions on access change; atomic rollback on last-admin protection failure | `crates/subgrid-server/src/tests_m1.rs`, `crates/subgrid-server/src/webauthn.rs` |
| Atomic hub config reload | M2 | High | Yes | Yes | Generate, `--check`, swap, reload, and verify `status --json` | Reject broken config before swap | Admin/routing vs viewer | Roll back previous config and policy snapshot | Planned (M2) |
| Device Flow zero-paste onboarding | M3 | High | Yes | Yes | Approve short code, assign IP/PSK, deliver `config.json` to CLI | Reject expired/replayed code and conflicting underlay subnet | Onboarding operator vs viewer | Release reserved IP on denied/expired request | Planned (M3) |
| Passive & active diagnostics | M4 | Medium | Yes | No | Detect online/degraded/offline and drop-counter root cause | Distinguish one-way NAT loss from true reachability | Diagnostics vs unauthorized | Read only | Planned (M4) |
| Remote hub cluster & backup | M5 | High | Yes | Yes | Sync remote hub over mTLS and restore verified SQLite backup | Refuse mismatched schema or stale backup | Admin vs operator/viewer | Keep data plane forwarding during control-plane outage | Planned (M5) |
