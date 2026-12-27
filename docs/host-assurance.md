# Managed Linux hosts and signed archives

This opt-in profile covers one Hub **or** one spoke per Linux host. It uses the stock Subnetra v0.11.3 binary and the existing [managed controls](managed-security.md). Install on Debian 12 or an equivalent system with systemd 252+, systemd-timedated, Python 3.11+, OpenSSL 3+, nftables, iproute2 and a working time synchronization provider. Arrange console access and a maintenance window. Preserve the last approved files, pins and private time state before changing a running site.

## Verify the release first

Starting with v0.4.0, the [Subgrid release public key](subgrid-release.pub) has SHA-256
fingerprint `4f957be845658b93de137befca04cbac7ee728d6782f5b08040afcfa1fb9ba00` over the DER SubjectPublicKeyInfo.
Confirm the fingerprint through a separate authenticated channel before trusting it.
Compute it with `openssl pkey -pubin -in subgrid-release.pub -outform DER | shasum -a 256`.

Use the [release helper](../deploy/security/subgrid-release) from a trusted checkout. Keep the public verification key in a protected directory provisioned independently of the download. Never bootstrap the verifier or trust key from the candidate archive. Use separate Ed25519 keys for Subgrid publication and local approval of third-party Subnetra packages. Keep both separate from enrollment and policy signing. Restrict the private PEM to the signing identity with mode 0400 or 0600. Keep it off managed nodes.

For a release, build and test a clean, pinned commit, approve the archive SHA-256 through an authenticated channel, then use the release workstation. The trusted local checkout must have the official GitHub origin and a local tag resolving to the approved full commit. These commands assume pre-approved environment values and a private working directory. Use the official filename `PROJECT-VERSION-TARGET.tar.gz`.

```sh
deploy/security/subgrid-release sign --project "$PROJECT" --version "$VERSION" \
  --target "$TARGET" --commit "$COMMIT" --source "$TRUSTED_CHECKOUT" \
  --approved-sha256 "$APPROVED_SHA256" --key "$SIGNING_KEY" "$ARCHIVE"
```

Publish each Subgrid archive together with its `.signed.json` and the usual checksum list. Repeat verification after download. For Subnetra, distribute the site approval internally. The receipt binds the repository, authority, version, commit, target, filename, byte count and SHA-256. A signed digest records the signer's assertion about the artifact. Independent build provenance requires separate evidence. A local approval is not an upstream signature. Existing unsigned releases remain unsigned.

On the deployment host, obtain the expected release coordinates independently. Reject retired versions. Keep the sidecar next to the archive. For example, use `subgrid` with `aarch64-unknown-linux-musl` or `subnetra` with `linux-arm64-hub128`. Use the corresponding pinned public PEM.

```sh
stage=$(mktemp -d)
deploy/security/subgrid-release verify --project "$PROJECT" --version "$VERSION" \
  --target "$TARGET" --commit "$COMMIT" --key "$TRUSTED_PUBLIC_KEY" \
  --stage "$stage" "$ARCHIVE" || exit 1
```

Only consume the staged archive. Verification publishes the verified bytes by exclusive link in the private directory and refuses replacement. Keep the active package untouched on failure. For rollback, independently approve a known-good version and verify it into another fresh directory. Restore compatible configuration and the current trust and time state. Do not roll back link retirements. Rotate public keys via the original trusted distribution channel.

## Common preparation

Use root-owned executables and unit files. Install the verified daemon at `/usr/local/bin/subnetrad`. Both profiles use `snr0`, `/run/subnetra/subnetra.sock`, 0700 runtime and config directories, and a single-link 0600 config. Use the same dedicated account for those directories and files. Configure time synchronization at boot and confirm `timedatectl show -p NTPSynchronized --value` reports `yes`. Check the actual time provider separately.

```sh
install -Dm0755 deploy/security/subgrid-host /usr/local/libexec/subgrid-host
install -m0644 deploy/systemd/subgrid-host@.service deploy/systemd/subgrid-host@.timer /etc/systemd/system/
```

The pre-start check requires the service account, config and TUN access, systemd restrictions, positive synchronization status, the protocol epoch minimum and time strictly above the last accepted local sample. The live check also verifies the running executable, UID and GID, NoNewPrivs, NET_ADMIN-only bounding set, empty effective, permitted, inheritable and ambient sets, and ownership of the private datagram socket by the daemon PID. The service manager grants NET_ADMIN at initialization. The recurring check runs without capabilities. Keep the account isolated from interactive logins and unrelated processes.

### Hub

Follow [Hub policy baseline](managed-security.md#hub-policy-baseline) with the stock Hub unit, dedicated `subgrid` identity, fixed polkit rule and existing 30-policy drop-in. The assurance drop-in must sort before the policy hook. It hides the control-plane database directory and exposes only the drop baseline under `/etc/subgrid` inside the daemon mount namespace. Keep external keys outside daemon-readable paths. The Hub controller and daemon still share the socket owner and must be trusted together.

```sh
install -Dm0644 deploy/systemd/subnetrad-hub-assurance.conf /etc/systemd/system/subnetrad.service.d/20-subgrid-assurance.conf
systemctl daemon-reload
systemctl restart subnetrad.service
systemctl start subgrid-host@subgrid.service
systemctl enable --now subgrid-host@subgrid.timer
```

For first publication start the server and use reviewed activation in place of restarting a missing configuration. After successful activation, set `managed_host_checks = true` under `[server]` and restart the updated Subgrid server. The setting defaults to false for previous layouts. The [Prometheus access rules](operations.md#14-prometheus-metrics-access--optional-static-bearer-token) still apply.

### Spoke

Use a dedicated system user and group named `subnetra-spoke` with no login. Stop the old service and archive its unit and drop-ins outside systemd's load path. Use the managed unit **instead of** the bundle-generated service and old root-only pre-start drop-in. Use the JSON bundle. Preserve the root-owned signed policy state. Install the guard and pins per [spoke management access](managed-security.md#spoke-management-access). Run the initial guard installation as root after placing the config and before starting the tunnel.

```sh
install -d -o subnetra-spoke -g subnetra-spoke -m0700 /etc/subnetra
install -o subnetra-spoke -g subnetra-spoke -m0600 "$SPOKE_CONFIG" /etc/subnetra/spoke.json
install -Dm0755 deploy/security/subgrid-guard /usr/local/libexec/subgrid-guard
/usr/local/libexec/subgrid-guard install --policy /var/lib/subgrid-guard/candidate.json
install -m0644 deploy/systemd/subnetrad-spoke.service deploy/systemd/subgrid-guard-restore.service \
  deploy/systemd/subgrid-guard.service deploy/systemd/subgrid-guard.timer /etc/systemd/system/
install -Dm0644 deploy/systemd/subgrid-guard-credential.conf /etc/systemd/system/subgrid-guard.service.d/20-credential.conf
systemctl daemon-reload
systemctl enable --now subnetrad-spoke.service
systemctl start subgrid-host@subnetra-spoke.service
systemctl enable --now subgrid-guard.timer subgrid-host@subnetra-spoke.timer
```

For an existing active policy, run `subgrid-guard restore` using the installed helper instead of reinstalling the same revision. The guard oneshot runs before every start and gets a read-only config copy from systemd. The daemon has no access to root-owned policy state. Reapply the site's reviewed address, MTU and route plan whenever the TUN is recreated. Validate allowed and denied directions after each restart. Keep site routing under the host network manager.

## Alerting and recovery

Every 30 seconds the timer refreshes a private receipt at `/var/lib/subgrid-host-ACCOUNT/health.json`. The synchronized clock floor survives boot. A failed check logs `ALERT`, returns failure and preserves the last accepted time if the clock check fails. A subsequent successful live check logs `RECOVERED`. Route these journal events to operations on both roles. The timer reports live problems without automatically taking down healthy forwarding. Inspect `journalctl -u subnetrad -u subgrid-host@subgrid` or the corresponding spoke units.

Enable the [Prometheus rules](../deploy/security/subgrid-host.rules.yml) on the monitoring server and configure resolved notifications in the receiver. A missing, invalid, future-dated or older-than-90-second receipt makes all three local Hub gauges zero. Also monitor scrape availability and unexpected absence of the metric family independently. The server exports only its co-located Hub. Remote and spoke alerts use their local journal.

On an alert, check service-manager state, account ownership, the private socket, the time source and policy readback. Repair the cause, run the check service again, and verify bidirectional traffic. If startup was refused, wait for confirmed time above the floor before restarting. Never clear the floor to force a start. For a host restore or standby promotion, fence the previous owner first. Verify time against the latest trusted sample from both hosts before activating either one. No time state is automatically replicated. A time provider reporting success does not establish independent UTC accuracy. Lost state, a stale image, or clock movement between samples requires separate operator checks.

If a deployment fails, stop the affected unit, restore the previous approved unit, drop-ins, compatible owners, baseline and verified binary, reload systemd, and validate again before admitting traffic. Keep isolation in place if a policy or time check cannot be satisfied.

See [local acceptance and limits](host-assurance-acceptance.md).
