# Subgrid

[简体中文](README.zh-CN.md) · [Demo](#local-demo) · [Deploy](#deployment) · [Runbook](docs/operations.md)

**Subgrid is a self-hosted control plane and network operations console for [Subnetra](https://github.com/jamiesun/subnetra).** Enroll devices, assign private addresses, review routing changes and check which peers are online across local and remote Hubs.

Subgrid runs alongside Subnetra. The Rust server manages configuration and collects status. The Zig daemon `subnetrad` forwards packets independently, so an existing Hub can keep forwarding if the control plane goes offline.

![The NOC console and subgrid-ctl connect to subgrid-server. It manages a local Hub through configuration files and a Unix socket, and a remote Hub through subgrid-hub-agent over mutual TLS.](docs/images/subgrid-architecture.webp)

## Local demo

On macOS or Linux, install Python 3 and [Rust 1.91.0](rust-toolchain.toml) with Cargo. From the repository root, run the following command to build Subgrid and start a simulated Hub. The demo runs on loopback and needs no VPN interface or separate Subnetra installation.

```sh
./scripts/dev-local.sh
```

1. Open the [local console](http://127.0.0.1:8443/console/login). Sign in as `admin` with the **demo-only** password `subgrid-dev-password`.
2. In **Nodes & LANs → Provision Node**, enter `demo-host` as the node name and `Demo host` as the display name. Keep `general_host`, leave exports empty and select **Create Node**.
3. In **Hub management**, select **Review changes** and confirm the change.
4. After the next sample (every 10 seconds in the demo), open or refresh **Diagnostics** to find `demo-host`. The simulator supplies peer status without sending tunnel traffic.

The workspace groups node health, stale telemetry, pending approvals and unapplied changes. Open a health count to filter nodes or select a topology card to inspect a link. System groups backups, audit and operator settings according to access. Review compares the installed file with managed configuration. Check removals for unmanaged links before restarting. A restart briefly interrupts forwarding. If the revision, file or candidate changes, review again. Check the reported result and refresh the snapshot history before retrying an uncertain operation.

Press **Ctrl+C** to stop. The script keeps its database, keys and configuration in `.dev-local/`. Set `SUBGRID_DEV_PORT` to change the port or `SUBGRID_DEV_PASSWORD` before the first run to choose a password. **`./scripts/dev-local.sh --reset` deletes all demo state** before starting again.

## Bringing devices online

Select **Add** to open the access center. Choose a network node for a host or router, an app device to use a service, or SubLink to monitor the network. The available actions depend on operator permissions and registered providers. To reject a pairing request, enter its code and verify the fingerprint. A new name is only needed for approval.

Under **Applications → Service nodes**, use **Edit display name** to match a gateway to its numbered lab. The name appears only in the console. The switch review shows whether the provider keeps the device’s private access rules when it changes labs.

Under **Applications → Service nodes**, administrators can set [shared bandwidth limits](docs/gateway-bandwidth.md) for gateways with a dedicated Linux tunnel. The console shows whether the limits are applied.

| Device or workflow | How to connect |
| --- | --- |
| Interactive host | Run `subgrid-ctl enroll --server URL --name NAME` on the host. Approve its short code in **Access center** to deliver the signed configuration. |
| Application | Select `application` in **Provision Node** for offline setup, or run `subgrid-ctl enroll --server URL --name NAME --node-type application`. For unattended enrollment, scope the token to `application`. The default MTU is 1436. Applications cannot export LAN subnets. |
| Unattended deployment | Issue a pre-authorization token with a node type, expiry and use limit. Pass it to `subgrid-ctl enroll` with `--token`. |
| Router or offline installation | Download a single-use Subnetra JSON file, RouterOS `.rsc`, OpenWrt script or Linux systemd script. |
| Application pairing | Register [local application providers](docs/service-enrollment.md). In **Applications**, verify a node code and fingerprint, set a default, issue a one-time device QR, switch nodes or revoke access. |
| Android phone | Use [SubLink](SubLink/README.md) to import an encrypted QR code or file and optionally enable mobile diagnostics. |

Subgrid assigns each Spoke a private RFC 1918 `/32` address and a unique link key. Renaming a node or changing its type preserves both. For enrolled clients, `subgrid-ctl sync` verifies the Ed25519 signature before replacing the local configuration.

## Operating the network

Search by node name, address or ID. Type, status and sort selections survive reloads in the URL. **Details** shows configuration and key versions, available deployment packages and the latest diagnostic sample if permitted. Selecting a platform highlights the recommended package. Creating a node does not establish connectivity. After creation, the console checks stored samples for up to one minute while the dialog remains open. On small screens use the same controls in each card. Device authorization is independent of network liveness.

| Task | Console and API |
| --- | --- |
| Manage routing | Define exported subnets and LAN groups in **Nodes & LANs**. Review the compiled Hub configuration and inspect previous activation and rollback records in **Hub management**. |
| Investigate a link | Start in **Topology**, then check peer status and drop counters in **Diagnostics**. Run an isolated ICMP, TCP or path MTU probe with `subgrid-probe`. The graph is also available at `GET /api/v1/topology`. |
| Monitor changes | Collect [Prometheus metrics](docs/operations.md#14-prometheus-metrics-access--optional-static-bearer-token) and configure [webhook alerts](docs/operations.md#15-live-svg-topology--webhook-alerting) for liveness changes and rollbacks. Filter the audit log or export JSON or CSV from `GET /api/v1/audit`. |
| Control access | Combine viewer, operator and admin roles with explicit capabilities. High-risk changes require review and, when enabled, Passkey verification. Admins can revoke sessions and inspect key status. |
| Manage remote Hubs | In **Cluster & Backup**, register remote agents and pin client certificate fingerprints. Agents use TLS 1.3 mutual authentication, verify signed updates and reject stale failover epochs. |
| Recover state | Create online SQLite backups with signed manifests, or schedule them with [the backup timer](deploy/systemd/subgrid-backup.timer). Use `subgrid-ctl backup-verify` and `subgrid-ctl restore` as described in the [recovery procedure](docs/operations.md#disaster-recovery-restore). |

The [example configuration](subgrid.example.toml) polls the Hub every 30 seconds, clears expired records every 5 minutes and retains 30 days of diagnostics. The latest sample for each peer is kept even when older history expires.

## Management access and key retirement

Admins can publish signed management allowlists, rotate a link key or retire a node in **Nodes & LANs**. Install the signed policy on each Linux spoke and configure the Hub startup hooks before relying on enforcement. Spokes need a fresh one-time bundle after rotation. Keep backup directories at 0700 and backup files at 0600. See [managed security](docs/managed-security.md) and [local acceptance](docs/managed-security-acceptance.md).

The optional [Linux host profile](docs/host-assurance.md) runs the daemon under a dedicated account, checks synchronization and permissions, and exports Hub health to Prometheus. Verify signed archives before deployment. See the [128-spoke recovery exercise](docs/host-assurance-acceptance.md) for measurements and limits.

Open **Security posture** to compare inventory with the applied Hub revision, check for policy drift and review recent changes. Operators need both Audit and Diagnostics. Enable [policy monitoring and report collection](docs/security-posture.md) to verify live Hub checks and signed-policy deployment on Linux spokes. A published policy alone does not confirm enforcement.

## Deployment

Build the four binaries in `target/release/` and check them locally. The server embeds the English and Simplified Chinese console, including its HTML, CSS and JavaScript. No Node.js toolchain is required.

```sh
cargo build --release --workspace --locked
./target/release/subgrid-server --self-check
./target/release/subgrid-ctl doctor
./target/release/subgrid-probe --help
./target/release/subgrid-hub-agent --self-check
```

1. Follow the [operations runbook](docs/operations.md) to adapt `subgrid.example.toml`, provision TLS 1.3, check the deployed configuration and bootstrap the first administrator. SQLite stores encrypted link keys. Back up the external master and signing keys separately from the database.
2. Configure `default_hub.supervisor` on the server and `--supervisor` on remote agents. Without a supervisor the server can monitor an existing Hub but cannot activate changes. See the [systemd templates](deploy/systemd/) and [activation requirements](docs/operations.md#subnetra-v1-activation).
3. **Plan for a brief forwarding interruption.** Subgrid runs `subnetrad --check`, atomically replaces the configuration, requests a supervised restart and checks the live peer set over the local `0600` Unix socket. If activation fails after replacement, Subgrid attempts to restore the previous configuration. Check the rollback result and verify traffic.

The [Subnetra v0.11.3 acceptance record](docs/subnetra-v1-acceptance.md) documents real Linux forwarding, rollback and remote Hub tests, including their limits. It does not cover production systemd permissions, a 128-Spoke load or RouterOS hardware.

## Development

Start with the [architecture](docs/architecture.md), [roadmap and acceptance matrix](docs/roadmap.md#acceptance-matrix) and [development guidelines](AGENTS.md). Follow the [local verification instructions](CONTRIBUTING.md#verify-locally) and enable the [public repository checks](CONTRIBUTING.md#public-repository-checks) before committing. Report security issues [privately](SECURITY.md).

## License

Choose either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
