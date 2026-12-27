# Security posture and change history

Use **Security posture** at `/console/security` or `GET /api/v1/security` with a signed-in operator or admin session that has both Audit and Diagnostics. The current view covers the default Hub and active spokes. It shows the applied Hub revision, checks, timestamps in UTC and up to 20 recent security changes. Use **Check history** for the security events or **Full audit log** for other actions and CSV export. Reading a report does not apply policy or advance the audit state.

## Enable monitoring

1. Use the [managed security deployment](managed-security.md) and, optionally, the [host profile](host-assurance.md). Keep the existing supervised activation hooks, private socket, trusted pins and approved policies. Back up the previous server, helpers and configuration. Use a maintenance window for service changes.
2. Install the updated helper on each corresponding Linux host. Run the Hub check as the dedicated service identity through systemd. The server must have local access to the Hub socket directory. The local profile does not pull reports from a remote Hub agent.

On the Hub and co-located controller, using the standard database directory:

```sh
install -Dm0755 deploy/security/subgrid-hub-policy /usr/local/libexec/subgrid-hub-policy
install -Dm0755 deploy/security/subgrid-receive /usr/local/libexec/subgrid-receive
install -d -o subgrid -g subgrid -m0700 /var/lib/subgrid/security-reports
systemctl enable --now subgrid-hub-policy.timer
systemctl start subgrid-hub-policy.service
```

On each managed spoke after the first signed installation:

```sh
install -Dm0755 deploy/security/subgrid-guard /usr/local/libexec/subgrid-guard
systemctl enable --now subgrid-guard.timer
systemctl start subgrid-guard.service
```

The Hub helper writes `hub-policy.health.json` beside the configured socket. It checks the policy tree against the supervised activation receipt, including the approved drop baseline and gate. The controller checks the reported config digest against the exact applied database snapshot and checks the 0600 socket inode and change time. A stale report cannot verify a replacement socket.

The spoke guard writes `/var/lib/subgrid-guard/guard.health.json` after local checks. Arrange for existing authenticated deployment automation to read **only that file** as root and deliver it every 30 seconds or faster. Bind the expected Hub and node IDs to the authenticated sender in deployment inventory. Never take these arguments from the report. On the controller, pass the received bytes to the importer on standard input. For example, with a private staging file:

```sh
sudo -u subgrid /usr/local/libexec/subgrid-receive \
  --hub hub-default --node "$INVENTORY_ID" < "$TRUSTED_REPORT"
```

For a custom database path, set `--directory` to the private `security-reports` directory beside the database. The importer needs Python 3.11+ on Linux. It serializes imports, bounds input to 4096 bytes, validates identity and time, and atomically replaces a 0600 file named after the node ID. An identical fresh report is idempotent. A conflicting or older sample is rejected. Investigate clock problems and collect a fresh report before retrying. After retiring a node, remove its receipt through deployment automation. Historical audit events remain.

The guard verifies the signed **policy**. Reports are local operational evidence. They rely on trusted hosts, synchronized clocks, private storage and authenticated transport. They are unsigned and provide no independent attestation of a compromised host. Subgrid adds no network listener or remote shell access for receipt collection.

After installing the updated server, set `managed_policy_checks = true` under the existing `[server]` section and restart `subgrid-server.service`. Enable `managed_host_checks` separately if the host profile is installed. Both options default to false. Confirm timer status, report timestamps, a current policy on a protected spoke, and real allowed and denied traffic. For rollback, disable the new policy monitoring option and restart the server before restoring matching server and helper versions. Keep enforcement hooks and pinned policies in place.

## Interpret results

| Status | Meaning and response |
| --- | --- |
| `verified` | Evidence matches the check. Inventory compares active node IDs, configuration versions and LAN membership with the applied snapshot. A spoke must match the published revision and exact payload digest. |
| `pending` | No applied snapshot, unapplied inventory changes or gated Hub startup. Review and activate through the normal workflow. |
| `drift` | Investigate the Hub baseline, applied config or live tree, or the spoke revision, signed payload and live nftables state. Restore approved state using the [recovery steps](managed-security.md) and check traffic. |
| `review` | A grant source address no longer belongs to an active node. Review and reissue grants. This takes precedence over receipt status and does not revoke access automatically. |
| `missing`, `stale`, `invalid` | Check timers, transfer identity, private file ownership, mode and clocks. Policy evidence older than 90 seconds is stale. Future timestamps are invalid. |
| `unavailable` | Check the service journal, socket and host checks. The host profile groups failed or unavailable clock and service checks here. |
| `disabled`, `unpublished` | Monitoring is off for that check or the active spoke has no signed policy. Neither status demonstrates enforcement. |

## Audit and alerts

With either check enabled, the observer runs at startup and about every 10 seconds. It writes status transitions and the corresponding checkpoint in a single SQLite transaction. Repeated unchanged samples produce no new events. Look for `security.attention`, `security.recovered`, `security.observed`, `security.policy_changed` for a changed verified Hub policy fingerprint, and `security.reconciled` for a reported guard repair. Short-lived states can fall between samples. A verified repair timestamp can still record the last repair. Publication records include revision and grant counts added and removed. Rotation and retirement keep their own audit events.

With policy checks enabled, [protected metrics](operations.md#14-prometheus-metrics-access--optional-static-bearer-token) include `subgrid_security_checks` by kind and status. They omit node identifiers. Add [policy rules](../deploy/security/subgrid-policy.rules.yml) to Prometheus alongside the optional [host rules](../deploy/security/subgrid-host.rules.yml). Check and reload the Prometheus configuration and verify delivery through your own notification route. Drift and grant review alert immediately, evidence problems after 45 seconds and pending activation after five minutes. Monitor scrape availability and service logs independently. Current readings can succeed even if history persistence fails.

See [local acceptance and limits](security-posture-acceptance.md).
