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

4. Run a manual one-shot sync first to verify TLS 1.3 mTLS, Ed25519 signature verification, `--check`, and UDS reload:

```sh
sudo -u subgrid /usr/local/bin/subgrid-hub-agent sync-once \
  --server https://subgrid-cp.internal:9443 \
  --ca-cert /etc/subgrid/cluster-ca.crt \
  --client-cert /etc/subgrid/hub-client.crt \
  --client-key /etc/subgrid/hub-client.key \
  --public-key <64-hex-pubkey> \
  --config-path /etc/subnetra/config.json \
  --state-path /var/lib/subgrid/agent-epoch-state.json \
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

1. **Pre-upgrade backup:** Create and verify an online SQLite backup via `/console/cluster`.
2. **Preflight new binary:** Run `new-subgrid-server --config /etc/subgrid/subgrid.toml --self-check` before swapping binaries.
3. **Rolling swap:** Stop `subgrid-server`, atomically replace `/usr/local/bin/subgrid-*` binaries (keeping `.prev` copies), and start `subgrid-server`.
4. **Post-upgrade verify:** Confirm `/healthz` returns `200 OK`, `/console` loads cleanly, and `subgrid-hub-agent` heartbeats remain green.
5. **Rollback if needed:** Stop `subgrid-server`, restore the `.prev` binaries, and if a schema migration ran, restore the pre-upgrade SQLite snapshot with `subgrid-ctl restore --allow-stale`.
