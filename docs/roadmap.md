# Subgrid Roadmap

## Milestones

| Milestone | Scope | Status |
| --- | --- | --- |
| **M0** | Repository governance, workspace skeleton, RFC 1918 IPAM & config compiler, SQLite `STRICT` schema & RBAC model, UDS client skeleton, frameless overview dashboard preview, `subgrid-ctl doctor` | **In progress (bootstrap)** |
| **M1** | Full operator auth (Argon2id + WebAuthn Passkeys), session revision invalidation, two-step review confirmation, audit trail, TLS 1.3 console listener | Planned |
| **M2** | Node CRUD (rename/retype), `hub`/`routed_hub` & `lan_groups` live atomic reload with `--check` and rollback, one-time offline bundles (RouterOS `.rsc` + JSON) | Planned |
| **M3** | RFC 8628 Device Flow zero-paste onboarding, scoped Pre-Auth tokens, Ed25519-signed `subgrid-ctl sync` | Planned |
| **M4** | Passive liveness state machine, drop-counter delta classifier, isolated `subgrid-probe` active ICMP/TCP & PMTU probes | Planned |
| **M5** | Remote hub cluster (`hub-agent` mTLS), HA Pattern A/B epoch guard, verified SQLite online backup & restore | Planned |

## Acceptance matrix

All five rules from [AGENTS.md](../AGENTS.md#acceptance-requirements) are mandatory.

| Capability | Stage | Risk | Permissions | Writes | Successful E2E | Failure path | Roles | Recovery or rollback | Evidence |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Version and self-check | M0 | Low | No | No | Report version and validate config/IPAM self-check | Invalid config exits non-zero without starting listener | N/A | Read only | Gap (add CLI test in M0+) |
| Authoritative RFC 1918 IPAM | M0 | High | Yes | Yes | Allocate sequential `/32` slots and reserve hub/probe IDs | Reject CGNAT `100.64.0.0/10`, non-canonical, and overlapping exports | Admin/onboarding vs viewer (M1) | Quarantine expired slots and reject conflicting writes | Unit tests in `crates/subgrid-core` |
| SQLite `STRICT` schema & RBAC model | M0 | High | Yes | Yes | Apply initial migration and enforce capability constraints | Reject invalid roles, invalid capability masks, and duplicate node IPs | `viewer` vs `operator` vs `admin` | Atomic transaction rollback on failed insert | Unit tests in `crates/subgrid-store` |
| Frameless console preview | M0 | Low | No | No | Serve `/healthz`, `/console/`, and embedded static assets on loopback | Unknown asset returns 404 | Gap (auth added in M1) | Read only | Local smoke check |
| Atomic hub config reload | M2 | High | Yes | Yes | Generate, `--check`, swap, reload, and verify `status --json` | Reject broken config before swap | Admin/routing vs viewer | Roll back previous config and policy snapshot | Planned (M2) |
| Operator auth & Passkeys | M1 | High | Yes | Yes | Password & Passkey login, capability guard, review step-up | Reject expired challenge, CSRF mismatch, and stale session revision | Viewer vs operator vs admin | Revoke session on access change | Planned (M1) |
| Device Flow zero-paste onboarding | M3 | High | Yes | Yes | Approve short code, assign IP/PSK, deliver `config.json` to CLI | Reject expired/replayed code and conflicting underlay subnet | Onboarding operator vs viewer | Release reserved IP on denied/expired request | Planned (M3) |
| Passive & active diagnostics | M4 | Medium | Yes | No | Detect online/degraded/offline and drop-counter root cause | Distinguish one-way NAT loss from true reachability | Diagnostics vs unauthorized | Read only | Planned (M4) |
| Remote hub cluster & backup | M5 | High | Yes | Yes | Sync remote hub over mTLS and restore verified SQLite backup | Refuse mismatched schema or stale backup | Admin vs operator/viewer | Keep data plane forwarding during control-plane outage | Planned (M5) |
