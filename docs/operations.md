# Subgrid Operations & Disaster Recovery Runbook

This runbook covers production provisioning, TLS 1.3 / mTLS PKI setup, first-time bootstrap, HA Pattern A/B epoch failover, verified SQLite online backups & disaster-recovery restore, and safe upgrades.

## 1. Host & Directory Layout

Create a dedicated unprivileged `subgrid` service account and strict `0700`/`0750` directories:

```sh
sudo useradd --system --home-dir /var/lib/subgrid --shell /usr/sbin/nologin subgrid
sudo install -d -o subgrid -g subgrid -m 0750 /etc/subgrid
sudo install -d -o subgrid -g subgrid -m 0700 /var/lib/subgrid /var/lib/subgrid/backups
```

Install the four release binaries from `target/release/` to `/usr/local/bin/`:

- `subgrid-server` — Control plane, TLS 1.3 SSR console, and mTLS cluster listener
- `subgrid-ctl` — Spoke onboarding (`enroll` / `sync`), preflight (`doctor`), and backup/DR CLI (`backup-verify` / `restore`)
- `subgrid-probe` — Isolated read-only active TCP/ICMP/PMTU probe binary
- `subgrid-hub-agent` — Remote Hub TLS 1.3 mTLS sync daemon

## Management and key custody

Follow [managed security](managed-security.md) for signed management rules, service startup checks, rotation and retirement, backup permissions and the [security acceptance record](managed-security-acceptance.md). Use a dedicated 0700 backup directory and private 0600 files. Prior Hub files containing retired links are excluded from automatic history.

## Subnetra v1 activation

Subnetra v0.11.3 uses an owner-only `AF_UNIX/SOCK_DGRAM` control socket. The server and agent query `status --json`. Neither sends a `reload` command. Run one writer per Hub. Allow a maintenance window for the restart and the time needed to relearn spoke endpoints. The file replacement is atomic but forwarding pauses.

1. Install a matching `subnetrad` binary on the Hub. Use the 128-peer build for more than 32 peers. Use the same binary, config path and socket in the service and in Subgrid. The service must load the candidate from the configured path on startup. Keep the config, any retained `.prev` file and the socket at mode 0600. Protect the config and runtime directories with mode 0700. The controller must own the socket or run as its owner and be able to create a private reply directory beside it.
2. With the example systemd units, use the dedicated service identity for both the local supervisor client and the daemon. For a systemd-managed daemon set `User=subgrid`, `Group=subgrid`, `RuntimeDirectory=subnetra`, `RuntimeDirectoryMode=0700` and `RuntimeDirectoryPreserve=yes` in its service override. Retain the daemon's TUN access and startup network capability. Create both directories before bootstrapping and arrange for the runtime directory to exist on boot. Keep the socket path visible in both mount namespaces. Never grant network administration capabilities to the control plane.
3. Install [the example helper](../deploy/systemd/subgrid-subnetrad) root-owned, mode 0755, at `/usr/local/libexec/subgrid-subnetrad`. The service account needs noninteractive service-manager authorization limited to restart and stop of `subnetrad.service`. The helper accepts one argument, `restart` or `stop`, and receives `SUBNETRA_CONFIG` and `SUBNETRA_SOCK`. Its exit status must reflect completion. A different service manager can supply its own fixed executable. Never use the acceptance helper in production.
4. Set `[default_hub].supervisor` in the server TOML and `--supervisor` on the agent to the helper's absolute path. An omitted server setting leaves monitoring available and blocks activation before replacement. A new socket must appear after restart. The primary port, Hub ID, exact peer IDs, names, source prefixes and LAN exports must match before success. Status does not expose keys or LAN groups. Verify actual traffic across an allowed and a denied route as part of deployment.
5. Keep durable isolation in the managed configuration or host firewall. Subnetra does not restore ad hoc `policy add` rules from `save` on startup. Subgrid does not replay manual overrides. A zero-peer configuration is rejected by the daemon. If retiring the last peer, explicitly stop the Hub service and verify forwarding has ceased. A failed preflight leaves the existing daemon and config active.
6. On failure after publication, check the reported `rollback_ok`, the live config and the traffic paths. An unverified recovery requires operator attention. A failed first activation removes the candidate and requests a stop. The controller does not advance the revision or epoch on failure.

### Real-daemon acceptance

See the [v0.11.3 acceptance record](subnetra-v1-acceptance.md). Run in a disposable Linux container with only loopback networking, TUN, iproute2, ping, nftables, OpenSSL 3, Python 3.11 or later with pidfd support, Rust and local dependencies. The network-namespace test requires permission to create and enter two network namespaces and configure their interfaces. Keep production configs and devices out of this environment. Set `SUBGRID_REAL_SUBNETRAD` to the absolute path of the stock v0.11.3 binary.

```sh
cargo build --workspace --locked
export SUBGRID_SERVER="$PWD/target/debug/subgrid-server"
python3 scripts/acceptance/subnetra.py
cargo test -p subgrid-server --bin subgrid-server m5_mtls_agent -- --nocapture
cargo test -p subgrid-server --test binaries_e2e subgrid_hub_agent_binary -- --nocapture
```

The HTTP test uses synthetic nodes, admin and viewer accounts, review confirmation, two downloaded spoke bundles, real TUN traffic, diagnostics, group withdrawal with unchanged spoke routes, peer suspension and recovery. It tests rejection before swap and failure after startup, including the initial activation. Both mTLS tests require the environment variable to select real-daemon mode. Without it, ordinary unprivileged Cargo tests use a datagram fixture. The mTLS suite covers pinned identity, fencing, rollback, retry and status readback during a control-plane outage.

## 2. Key Generation (`master.key` & `signing.key`)

Subgrid enforces `0400` or `0600` permissions on both key files at startup and refuses world- or group-readable keys.

```sh
# 256-bit ChaCha20-Poly1305 PSK envelope encryption master key (64 hex chars)
umask 0377
openssl rand -hex 32 | sudo tee /etc/subgrid/master.key >/dev/null
# 256-bit Ed25519 signing seed for spoke sync envelopes, cluster sync, and backup manifests
openssl rand -hex 32 | sudo tee /etc/subgrid/signing.key >/dev/null
sudo chown subgrid:subgrid /etc/subgrid/master.key /etc/subgrid/signing.key
sudo chmod 0400 /etc/subgrid/master.key /etc/subgrid/signing.key
```

> **Critical:** Back up `/etc/subgrid/master.key` and `/etc/subgrid/signing.key` separately from SQLite backups in an offline secret vault. Without `master.key`, encrypted PSK envelopes in SQLite cannot be decrypted; without `signing.key`, you must re-pin the new Ed25519 public key on spokes and remote Hub agents.

## 3. TLS 1.3 Console & mTLS Cluster PKI Provisioning

### 3.1 Console TLS 1.3 certificate

Bind `console_bind` to a non-loopback address only when `tls_cert` and `tls_key` are configured (Subgrid rejects non-loopback plaintext HTTP). Use a certificate from your internal CA or ACME provider with `0400` private key owned by `subgrid:subgrid`.

### 3.2 Cluster mTLS CA, Server Cert, and Remote Hub Client Certs

Generate a dedicated Cluster CA and issue one server cert for `subgrid-server` (`cluster_mtls_bind`) plus one unique client cert per remote Hub (`subgrid-hub-agent`):

```sh
# 1. Cluster CA (ECDSA P-256)
openssl ecparam -name prime256v1 -genkey -noout -out cluster-ca.key
openssl req -x509 -new -key cluster-ca.key -sha256 -days 3650 \
  -subj "/CN=Subgrid Cluster CA" -out cluster-ca.crt

# 2. Control-plane mTLS server certificate (include DNS/IP SANs)
openssl ecparam -name prime256v1 -genkey -noout -out cluster-server.key
openssl req -new -key cluster-server.key -subj "/CN=subgrid-cp.internal" -out cluster-server.csr
openssl x509 -req -in cluster-server.csr -CA cluster-ca.crt -CAkey cluster-ca.key -CAcreateserial \
  -days 825 -sha256 -extfile <(printf "subjectAltName=DNS:subgrid-cp.internal,IP:10.0.0.10\nextendedKeyUsage=serverAuth\n") \
  -out cluster-server.crt

# 3. Remote Hub client certificate (one per remote Hub)
openssl ecparam -name prime256v1 -genkey -noout -out hub-standby-1.key
openssl req -new -key hub-standby-1.key -subj "/CN=hub-standby-1" -out hub-standby-1.csr
openssl x509 -req -in hub-standby-1.csr -CA cluster-ca.crt -CAkey cluster-ca.key -CAcreateserial \
  -days 825 -sha256 -extfile <(printf "extendedKeyUsage=clientAuth\n") \
  -out hub-standby-1.crt
```

Extract the lowercase 64-hex SHA-256 fingerprint to pin in `/console/cluster` (or `POST /api/v1/cluster/hubs`):

```sh
openssl x509 -in hub-standby-1.crt -noout -fingerprint -sha256 \
  | sed 's/^.*=//; s/://g' | tr '[:upper:]' '[:lower:]'
```

## 4. First-Time Bootstrap, Self-Check & Passkey Enrollment

1. Copy `subgrid.example.toml` to `/etc/subgrid/subgrid.toml` and set `database`, `master_key_file`, `signing_key_file`, `tls_cert`, `tls_key`, `rp_id`, `rp_origin`, and `backup_dir`.
2. Run the offline preflight self-check:

```sh
sudo -u subgrid /usr/local/bin/subgrid-server --config /etc/subgrid/subgrid.toml --self-check
```

3. Bootstrap the first Admin operator (password passed via environment variable, never CLI args):

```sh
sudo -u subgrid env SUBGRID_BOOTSTRAP_PASSWORD='replace-with-strong-passphrase' \
  /usr/local/bin/subgrid-server --config /etc/subgrid/subgrid.toml \
  --bootstrap-admin --username admin --display-name "Primary Admin"
```

4. Install and start the hardened systemd unit:

```sh
sudo cp deploy/systemd/subgrid-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now subgrid-server.service
```

5. Sign in to `https://<your-host>:8443/console/login`, open **Operators**, and register at least one **WebAuthn ES256 Passkey** for every Admin account so high-risk mutations enforce Passkey step-up confirmation.

## 5. HA Pattern A/B Cluster Setup & Epoch Failover Runbook

Subgrid supports two Hub HA patterns while keeping Subnetra's data plane stateless and single-threaded:

- **Pattern A (Shared VIP / Anycast with Epoch Guard):** Primary and standby Hubs share a floating VIP/Anycast address; only the active Hub serves traffic while `EpochGuard` prevents a stale primary from re-applying old configs after failover.
- **Pattern B (Independent Dual-Hub Failover):** Primary and standby Hubs expose distinct endpoints; spokes fail over independently.

### Deploying a Remote Hub Agent

1. Register the remote Hub in `/console/cluster` with its role (`primary` / `standby` / `shard`), HA pattern (`pattern_a` / `pattern_b`), and 64-hex client certificate SHA-256 fingerprint.
2. Copy `cluster-ca.crt`, `hub-client.crt`, and `0400` `hub-client.key` to `/etc/subgrid/` on the remote Hub host.
3. Create `/etc/subgrid/hub-agent.env` (`0600`, owned by `subgrid:subgrid`):

```sh
SUBGRID_CLUSTER_SERVER=https://subgrid-cp.internal:9443
SUBGRID_SIGNING_PUBKEY=<64-hex Ed25519 public key from /console/cluster>
```

4. Run a manual one-shot sync first to verify TLS 1.3 mTLS, Ed25519 signature verification, `--check`, and supervised restart.

```sh
sudo -u subgrid /usr/local/bin/subgrid-hub-agent sync-once \
  --server https://subgrid-cp.internal:9443 \
  --ca-cert /etc/subgrid/cluster-ca.crt \
  --client-cert /etc/subgrid/hub-client.crt \
  --client-key /etc/subgrid/hub-client.key \
  --public-key <64-hex-pubkey> \
  --config-path /etc/subnetra/config.json \
  --state-path /var/lib/subgrid/agent-epoch-state.json \
  --supervisor /usr/local/libexec/subgrid-subnetrad \
  --uds-socket /run/subnetra/subnetra.sock
```

5. Enable `subgrid-hub-agent.service` via systemd. If the control plane goes offline, `subgrid-hub-agent` exits with code `3` (`outage_kept_live`) in `sync-once` or logs `outage_kept_live` in `daemon` mode and **never touches** the running `/etc/subnetra/config.json`.

### Executing an HA Epoch Failover

1. Open `/console/cluster` as an **Admin** and click **Bump Fencing Epoch (Failover)** (triggers two-step review + Passkey step-up).
2. Confirm the monotonic epoch incremented (`epoch N -> N+1`).
3. Verify the promoted standby Hub reports `e(N+1)` in `/console/cluster` heartbeats. Any isolated old primary attempting to replay an `epoch N` envelope is fenced out by `EpochGuard`.

## 6. Verified SQLite Online Backup & Disaster-Recovery Restore

### Creating & Verifying Backups

- **Via Console:** Open `/console/cluster` and click **Create Verified Backup**. Use the **Verify** button on any row to re-validate its Ed25519 manifest signature, SHA-256 digest, `PRAGMA integrity_check`, and `schema_version`.
- **Via CLI (unattended, one-shot):**

```sh
sudo -u subgrid /usr/local/bin/subgrid-server --config /etc/subgrid/subgrid.toml --backup-once --retain 14
```

`--backup-once` creates a consistent SQLite online backup (`subgrid-<unix_ts>-bkp_<id>.db`, mode `0600`) plus its Ed25519-signed `<db>.manifest.json` in `backup_dir` (default `<db-dir>/backups`), records it in `backup_records`, immediately re-verifies the new pair against the public key of `signing_key_file`, and then prunes the oldest managed backup pairs so at most `--retain` pairs remain (default `14`; `--retain 0` disables pruning). Pruning only removes regular `subgrid-<ts>-bkp_<id>.db` + manifest pairs directly inside the backup directory, never symlinks, unrelated files, or the backup just created. The command requires a persistent `server.signing_key_file` (it refuses to sign with an ephemeral key) and an existing database file, and exits non-zero on any failure. It prints one summary line: backup path, manifest path, SHA-256 prefix, schema version, and retained/pruned counts.

- **Via CLI (offline verification):**

```sh
subgrid-ctl backup-verify \
  --db /var/lib/subgrid/backups/subgrid-<ts>-bkp_<id>.db \
  --manifest /var/lib/subgrid/backups/subgrid-<ts>-bkp_<id>.db.manifest.json \
  --public-key <64-hex-pubkey>
```

For scheduled unattended backups, install `deploy/systemd/subgrid-backup.service` and `subgrid-backup.timer` and run `sudo systemctl enable --now subgrid-backup.timer`. The service runs `subgrid-server --config /etc/subgrid/subgrid.toml --backup-once --retain 14` daily at 03:15 (plus up to 10 minutes randomized delay) as user `subgrid`, with `ProtectSystem=strict` and `ReadWritePaths=/var/lib/subgrid` so the backup directory, the live database WAL/SHM files, and the `backup_records` insert are writable. If `backup_dir` points outside `/var/lib/subgrid`, add it to `ReadWritePaths`. Check results with `journalctl -u subgrid-backup.service`.

### Disaster-Recovery Restore

1. Stop `subgrid-server` so no writer holds the live SQLite database:

```sh
sudo systemctl stop subgrid-server.service
```

2. Run `subgrid-ctl restore` (this verifies Ed25519 signature, SHA-256, `PRAGMA integrity_check`, schema version, and freshness; saves a `.pre-restore.*` safety snapshot; and atomically replaces the target database):

```sh
sudo -u subgrid /usr/local/bin/subgrid-ctl restore \
  --backup-db /var/lib/subgrid/backups/subgrid-<ts>-bkp_<id>.db \
  --manifest /var/lib/subgrid/backups/subgrid-<ts>-bkp_<id>.db.manifest.json \
  --target-db /var/lib/subgrid/subgrid.db \
  --public-key <64-hex-pubkey>
```

> Add `--allow-stale` **only** when intentionally rolling back to an older epoch/revision after a bad change or incident.

3. Run `--self-check` and restart `subgrid-server`:

```sh
sudo -u subgrid /usr/local/bin/subgrid-server --config /etc/subgrid/subgrid.toml --self-check
sudo systemctl start subgrid-server.service
```

## 7. Upgrade & Rollback Checklist

Schema v9 adds `application` to the allowed node and enrollment token types. The first open migrates both tables in a single transaction. Stop older writers before migration and keep the matching v8 tools for restoring a v8 backup. Create a fresh verified v9 backup after the upgrade.

1. **Pre-upgrade backup:** Create and verify an online SQLite backup via `/console/cluster`.
2. **Preflight new binary:** Run `new-subgrid-server --config /etc/subgrid/subgrid.toml --self-check` before swapping binaries.
3. **Rolling swap:** Stop `subgrid-server`, atomically replace `/usr/local/bin/subgrid-*` binaries (keeping `.prev` copies), and start `subgrid-server`.
4. **Post-upgrade verify:** Confirm `/healthz` returns `200 OK`, `/console` loads cleanly, and `subgrid-hub-agent` heartbeats remain green.
5. **Rollback if needed:** Stop `subgrid-server`, restore the `.prev` binaries, and if a schema migration ran, restore the pre-upgrade SQLite snapshot with `subgrid-ctl restore --allow-stale`.

## 8. Master Key Rotation (`master.key`, offline)

`subgrid-server --rotate-master-key` re-wraps every envelope-encrypted link PSK from the
current `server.master_key_file` to a new key. Each node is decrypted at its stored
`psk_version`, re-encrypted with the new key at `psk_version + 1` (the version is bound into
the AEAD AAD), and verified to decrypt to the identical plaintext under the new key — and to
fail under the old key — before the single SQLite transaction commits. A successful commit
writes a `key.master.rotate` audit event. Plaintext PSKs are never logged or written.

The running server keeps the old master key in memory, so rotation is an **offline** operation: The server holds an exclusive lock on `<database>.lock` while it runs, and rotation
refuses to proceed while that lock is held (see section 12).

```sh
# 1. Generate the new key (0600, refuses to overwrite) or supply your own 32-byte/64-hex key.
subgrid-server --config /etc/subgrid/subgrid.toml --rotate-master-key \
  --generate-new-master-key /etc/subgrid/master.key.new
#    (or create it manually:  openssl rand -hex 32 > /etc/subgrid/master.key.new && chmod 0600 ...)

# 2. Take a verified backup first (see section 6), then stop the server.
subgrid-server --config /etc/subgrid/subgrid.toml --backup-once
systemctl stop subgrid-server

# 3. Dry run: performs and verifies all re-wrapping, then rolls back (database unchanged).
subgrid-server --config /etc/subgrid/subgrid.toml --rotate-master-key \
  --new-master-key /etc/subgrid/master.key.new --dry-run

# 4. Real rotation (prints a JSON summary: nodes_total, nodes_rotated, committed).
subgrid-server --config /etc/subgrid/subgrid.toml --rotate-master-key \
  --new-master-key /etc/subgrid/master.key.new

# 5. Swap key files and point master_key_file at the new key, then start and self-check.
mv /etc/subgrid/master.key /etc/subgrid/master.key.retired
mv /etc/subgrid/master.key.new /etc/subgrid/master.key
systemctl start subgrid-server
subgrid-server --config /etc/subgrid/subgrid.toml --self-check
```

Rollback: if the server fails to start with the new key, stop it, restore the pre-rotation
backup together with the retired `master.key.retired`, and restart. Never delete the retired
key until the new key has been verified in production. Key files must be mode `0400` or `0600`.

## 9. Signing Key Rollover (`signing.key`) with Overlap Window

Spokes pin the Hub Ed25519 public key. To rotate without dropping sync connectivity, spokes are
first told to *also* trust the next key, then the Hub switches signing keys, and finally the old
key is retired.

1. **Generate the next signing key** (keep it `0600`) and publish the current key as previous:
   ```sh
   # new active key
   openssl rand -hex 32 > /etc/subgrid/signing.key.next && chmod 0600 /etc/subgrid/signing.key.next
   cp -p /etc/subgrid/signing.key /etc/subgrid/signing.key.previous
   ```
2. **Pre-distribute the next public key to every spoke** (out of band, from a trusted channel):
   ```sh
   subgrid-ctl trust-keys --state /etc/subnetra/subgrid-ctl.state.json --next-hub-pubkey <NEXT_PUBKEY_HEX>
   subgrid-ctl trust-keys --state /etc/subnetra/subgrid-ctl.state.json   # show trusted keys
   ```
   New enrollments can also pass `--next-hub-pubkey <HEX>` to `subgrid-ctl enroll`.
3. **Switch the Hub**: set `signing_key_file = "/etc/subgrid/signing.key.next"` and
   `signing_key_previous_path = "/etc/subgrid/signing.key.previous"`, then restart.
   `GET /api/v1/sync/public-key` keeps the legacy `public_key`/`key_id` fields pointing at the
   active key and adds `public_keys: [{key_id, public_key, public_key_b64, status}]` listing
   `active` and `previous`. Spokes never auto-trust keys fetched from this endpoint.
4. **Overlap**: `subgrid-ctl sync` verifies envelopes against the pinned key or the trusted next
   key. When an envelope verifies under the next key, the spoke promotes it to pinned and keeps
   the old key as fallback, so a Hub rollback during the overlap still works.
5. **Retire**: once every spoke reports the new `key_id`, remove `signing_key_previous_path`,
   restart, and clear spoke fallbacks with `subgrid-ctl trust-keys --state ... --clear-next`.
   The restart after the switch records a `key.signing.rollover_detected` audit event, and the
   admin Key Status panel / `GET /api/v1/keys/status` shows the active and previous `key_id`
   (see section 13).
   Note: backup manifests and cluster sync are signed with the active key; update any pinned
   backup-verification public keys (`subgrid-ctl backup-verify --public-key`) accordingly.

## 10. Operator, Session & Passkey Administration

Admins manage operators at `/console/operators` or via the API. Create, enable/disable, and role
changes are staged as two-step reviews (`202` + `review_token`) and applied by
`POST /api/v1/reviews/confirm` (fresh Passkey step-up required when the admin has Passkeys):

- `GET /api/v1/operators` — role, capabilities, enabled state, Passkey and active-session counts.
- `POST /api/v1/operators` — `{username, display_name, password, access_level, capabilities}`.
- `POST /api/v1/operators/{id}/status` — `{enabled}`; `POST /api/v1/operators/{id}/role` — `{access_level, capabilities}`.
- The last enabled admin can never be disabled or demoted (`409 last_admin_protected`).
- `GET /api/v1/operators/sessions`, `POST /api/v1/operators/sessions/{id}/revoke` (`{"all": true}`
  revokes every session of that operator and bumps its session revision). Non-admins may only
  list and revoke their own sessions.
- `GET /api/v1/operators/{id}/passkeys`, `POST .../passkeys/{cred_id}/rename` (`{"label"}`),
  `DELETE .../passkeys/{cred_id}`; `{id}` may be `me`. Non-admins may only manage their own.

## 11. Single-Use Offline Spoke Bundles (OpenWrt & Linux systemd)

From `/console/nodes` (OpenWrt / systemd buttons) or `POST /api/v1/nodes/{id}/bundles` with
`{"format": "openwrt"}` or `{"format": "linux-systemd"}`, download the one-time URL once
(replay or expiry returns `410 Gone`; every attempt is audited). Copy the script to the spoke and
run it as root, then securely delete it — it embeds the link PSK:

- `subgrid-openwrt-<node>.sh` writes `/etc/subnetra/spoke.json` (`0600`), adds a `subnetra`
  netifd interface and firewall zone with LAN forwardings via UCI, installs the procd service
  `/etc/init.d/subnetrad`, and enables/starts it.
- `subgrid-linux-<node>.sh` writes `/etc/subnetra/spoke.json` (`0600`) and the hardened unit
  `/etc/systemd/system/subnetrad-spoke.service`, then runs
  `systemctl daemon-reload && systemctl enable --now subnetrad-spoke`.


## 12. Database Lock File & Safe Offline Master-Key Rotation

A running `subgrid-server` takes an exclusive advisory lock on `<database>.lock` (next to the
SQLite file, e.g. `/var/lib/subgrid/subgrid.db.lock`) with the standard-library
`std::fs::File::try_lock` and holds it until exit. The operating system releases the lock when the
process exits or crashes, so a leftover lock file never blocks the next start; do not delete it
while the server is running.

- A second `subgrid-server` started on the same database exits with
  `database lock ... is already held: another subgrid-server appears to be running`.
- `subgrid-server --rotate-master-key` (including `--dry-run`, and before
  `--generate-new-master-key` writes any file) tries to take the same lock. If a live server holds
  it, rotation is refused with `refusing to rotate the master key: ... stop subgrid-server first`.
  This prevents re-wrapping PSK envelopes underneath a server that still holds the old master key
  in memory.
- `:memory:` databases have no lock file.

## 13. Key Status & Signing-Key Rollover Audit

On startup with a persistent `server.signing_key_file`, the server compares the active signing
`key_id` with `system_metadata['active_signing_key_id']` (schema v8). The first observation is
stored without an event; if the stored value differs, the server writes a
`key.signing.rollover_detected` audit event whose detail contains `previous_key_id=...` and
`new_key_id=...`, then updates the stored value. Restarts with an unchanged key write nothing.
Ephemeral signing keys (no `signing_key_file`) are not tracked. Review rollovers in
`/console/audit?action_prefix=key.signing` or `GET /api/v1/audit?action_prefix=key.signing`.

Admins can inspect key state:

- `GET /api/v1/keys/status` (Admin session only; others get `403`, unauthenticated `401`):
  `active_signing_key_id`, `previous_signing_key_id` (or `null`), `overlap_active`,
  `last_seen_signing_key_id`, and the `psk_version` distribution across nodes:
  `total_nodes`, `min_psk_version`, `max_psk_version`, `versions: [{ "version", "count" }]`.
- The read-only bilingual **Key Status** panel at the bottom of `/console/operators` (visible to
  admins only).

## 14. Prometheus `/metrics` Access & Optional Static Bearer Token

`GET /metrics` returns `403` unless one of these holds:

1. the client IP is loopback (`127.0.0.1`, `::1`, or IPv4-mapped loopback);
2. the request carries an authenticated operator session with the Diagnostics capability (admins qualify);
3. `server.metrics_bearer_token_path` is configured and the request sends
   `Authorization: Bearer <token>` matching that token (constant-time comparison over SHA-256 digests).

```sh
openssl rand -hex 32 | sudo tee /etc/subgrid/metrics.token >/dev/null
sudo chown subgrid:subgrid /etc/subgrid/metrics.token
sudo chmod 0400 /etc/subgrid/metrics.token
# subgrid.toml:  [server]  metrics_bearer_token_path = "/etc/subgrid/metrics.token"
```

The token file must be a regular file with mode `0400` or `0600`, and the trimmed token must be at
least 16 characters without whitespace; otherwise the server (and `--self-check`) refuses to start.
Rotate it by replacing the file and restarting. Prefer loopback or a TLS-terminated reverse proxy,
because bearer tokens sent over plain HTTP can be observed on the wire (non-loopback console
listeners always use TLS 1.3).

Example Prometheus scrape config:

```yaml
scrape_configs:
  - job_name: subgrid
    scheme: https
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/subgrid-metrics.token
    static_configs:
      - targets: ["subgrid.example.com:8443"]
```
- Both scripts accept optional environment overrides at the top: `SUBNETRAD_BIN=/path/to/subnetrad`
  (default: `subnetrad` from `PATH`, else `/usr/bin/subnetrad` on OpenWrt or `/usr/local/bin/subnetrad`
  on Linux) and `TUN_DEV=<name>` (default `subnetra0`), so custom layouts need no script edits.

## 15. Live SVG Topology & Webhook Alerting

`/console/diagnostics` shows a pure server-rendered inline SVG topology (also at
`/console/topology`), and `GET /api/v1/topology` returns the structured graph
(`hub`, `remote_hubs`, `nodes`, `edges`, `counts`) to operators with the Diagnostics capability.

### Enabling webhook alerts

```sh
openssl rand -hex 32 | sudo tee /etc/subgrid/alert-webhook.secret >/dev/null
sudo chown subgrid:subgrid /etc/subgrid/alert-webhook.secret
sudo chmod 0400 /etc/subgrid/alert-webhook.secret
```

```toml
[server]
alert_webhook_url = "https://hooks.example.com/subgrid"
alert_webhook_secret_path = "/etc/subgrid/alert-webhook.secret"   # optional; enables signing
alert_cooldown_secs = 300                                         # 0 disables cooldown
```

The same keys may be given in an `[alerts]` table (`webhook_url`, `webhook_secret_path`,
`cooldown_secs`), which overrides the `server.alert_*` keys. Only `http://` and `https://` URLs
are accepted; the secret file must be a regular file with mode `0400`/`0600` and at least 16
trimmed characters, otherwise the server refuses to start. Restart after changing these settings.

Events:

- `peer.liveness.changed` — detected by passive diagnostics polling for `online -> degraded`,
  `online -> offline`, `degraded -> offline`, and recoveries `offline|degraded -> online`. Payload
  includes `node_id`, `node_name`, `peer_id`, `previous_state`, `new_state`, `root_cause_hint`.
- `hub.reload.rolled_back` — an atomic Hub reload failed after the swap and rolled back to `.prev`
  (`rollback_ok` reports whether the rollback itself succeeded).
- `alert.test` — sent by `POST /api/v1/alerts/test` or the **Send Test Alert** button.

Every delivery is an HTTP `POST` with `Content-Type: application/json`, a 5-second timeout, and no
redirect following. Repeated alerts with the same `(event_type, subject)` inside the cooldown are
suppressed (in-memory, at most 1024 keys). Results are audited as `alert.webhook.sent`,
`alert.webhook.failed`, or `alert.webhook.test`. When signed, requests carry
`X-Subgrid-Timestamp: <unix seconds>` and `X-Subgrid-Signature-256: sha256=<hex>`, where the HMAC is
computed over `"<timestamp>.<raw request body>"`. Reject timestamps older than a few minutes to
limit replay.

### Verifying signatures (receiver side)

```python
import hashlib, hmac, time

def verify(secret: bytes, headers, raw_body: bytes, max_skew_secs: int = 300) -> bool:
    ts = headers.get("X-Subgrid-Timestamp", "")
    sig = headers.get("X-Subgrid-Signature-256", "")
    if not ts.isdigit() or abs(time.time() - int(ts)) > max_skew_secs:
        return False
    expected = "sha256=" + hmac.new(secret, ts.encode() + b"." + raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)
```

```sh
# Send a test alert (session cookie + CSRF token of an Admin or Diagnostics operator):
curl -sS -X POST -b "subgrid_session=$SESSION" -H "X-CSRF-Token: $CSRF"   https://subgrid.example.com:8443/api/v1/alerts/test
```
