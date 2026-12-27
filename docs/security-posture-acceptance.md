# Security posture acceptance

Local exercise on 2026-12-27 with the Subgrid changes based on v0.4.0 and unmodified [Subnetra v0.11.3](https://github.com/jamiesun/subnetra/releases/tag/v0.11.3). The official Linux ARM64 hub128 archive matched its published checksum. The extracted `subnetrad` SHA-256 was `479a684d64fc4746b48e8ddf2d7914ca5143c6126d57803f16d26780e9437c68`. The Linux tests used cross-built musl Subgrid executables, isolated network namespaces, real TUN devices and synthetic identities.

## Results

| Check | Observed outcome |
| --- | --- |
| [Two routed spokes](../scripts/acceptance/subnetra.py) | 22 checkpoints passed including the [security exercises](../scripts/acceptance/security.py). Viewer denied. The applied inventory matched, a LAN edit became pending, failed activation rolled back and subsequent activation restored connectivity. A Hub drop baseline change produced drift and a recorded recovery. Restart, failed restart and withdrawal were verified against actual forwarding. |
| Spoke evidence | A missing receipt stayed unverified. The importer accepted an identical redelivery, rejected an unexpected sender, unknown fields and late evidence, and retained its prior file. The controller rejected or flagged wrong identity, expired and future samples, an incorrect digest, a broad file mode and a symlink. |
| Change history | Expected revision 2 versus installed revision 1 and subsequent installation produced distinct attention and recovery events. Later nftables drift produced a second attention event, reconciliation and recovery. The test checked real TCP, UDP, ICMP and LAN traffic, grant deltas, source suspension and recovery, rotation, retirement and backup rollback. |
| [Systemd and service identities](../scripts/acceptance/host.py) | Six checks passed in a disposable Debian 12 systemd container. Service and clock evidence followed permission and synchronization failures and recovery. The Hub policy check ran under its unit. Signed spoke startup and traffic survived restart. An unrelated UID could not import the report. The service UID wrote a private receipt that the restarted controller verified. |
| Remote control | Both mTLS regression tests confirmed a live daemon after control-plane outage. The Rust test executables ran in Linux with the prebuilt cross-target Hub agent verified by byte comparison and self-check in place of an in-container Cargo build. |
| Console and authorization | Chrome with synthetic inventory displayed English at 1290 px and Chinese at 390 px. The check covered navigation, current rows, page width and the filtered audit link. HTTP tests covered admin, viewer, audit-only and diagnostics-only access, cache control and read-only behavior. |
| Alerts | Promtool checked all six host and policy rules. [Policy rule tests](../scripts/acceptance/policy-alerts.yml) checked firing, delay and resolution with a 15-second evaluation interval. No external notification service was contacted. |
| Workspace | 113 Rust tests, strict Clippy, local builds, schema v8 and both self-checks passed. All 24 whole-workspace formatting differences were reproduced from the base revision in three SubLink-related files. |

## Fleet exercise

The [fleet test](../scripts/acceptance/fleet.py) ran 128 spoke processes in 64 bidirectional pairs with one active Hub, the reserved probe slot disabled and normal bundle download limits. Each sample required a fresh local policy check, matching inventory, explicit unpublished status on the 128 spokes without signed management policies, and 128 online diagnostics records. Signed spoke enforcement was tested separately above.

An initial run exposed a failed audit write at fleet size. One serialized checkpoint exceeded the schema v8 per-value size limit. The corrected implementation commits a row per check alongside the audit batch. The repeat run confirmed all 128 persisted spoke rows before traffic measurement. Unit tests also cover batch rollback, deduplication, verified policy fingerprint changes, repair timestamps and removal of retired checkpoints.

| Phase | Result |
| --- | --- |
| Initial convergence after provisioning | All 128 directions and diagnostics in 1.373 s |
| Steady traffic | 300.49 s, 39,296 replies, zero loss in the steady interval, mean of per-process mean RTTs 4.094 ms |
| Fenced takeover by standby | All 128 directions and diagnostics in 3.911 s |
| Fenced return to primary | All 128 directions and diagnostics in 3.654 s |

The lab shares one Linux kernel and an approved configuration. Each cutover fences the old uplink, stops its daemon, checks loss of all paths and rejects a verified Hub status before bringing up the next owner. Recovery requires both traffic and live diagnostics within 30 seconds. These measurements do not establish production capacity, automatic failover or long-term stability.

## Reproduction

Follow the [isolated Linux and systemd setup](host-assurance-acceptance.md#reproduction) using the current server, helpers and acceptance scripts. The two-spoke test passes the guard report through the importer on standard input. The systemd test repeats the transfer under the service account. Site-specific deployment transport, independent host attestation and production upgrades are outside this exercise.

```sh
cargo build --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
target/debug/subgrid-server --self-check
target/debug/subgrid-hub-agent --self-check
promtool check rules deploy/security/*.rules.yml
promtool test rules scripts/acceptance/policy-alerts.yml
```

See [deployment and recovery](security-posture.md) for the opt-in settings and reporting contract.
