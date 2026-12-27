# Linux host and fleet acceptance

Local run on 2026-12-27, based on Subgrid v0.3.0 and stock [Subnetra v0.11.3](https://github.com/jamiesun/subnetra/releases/tag/v0.11.3). The Linux ARM64 hub128 archive matched its release checksum. The extracted daemon SHA-256 was `479a684d64fc4746b48e8ddf2d7914ca5143c6126d57803f16d26780e9437c68`. No production nodes, signing keys or service accounts were used. See the [deployment guide](host-assurance.md).

## Observations

| Check | Result |
| --- | --- |
| Reviewed activation | The actual Subgrid server used the fixed helper and polkit under systemd 252. The non-root Hub passed service, config, TUN, socket, PID and capability checks. An unrelated user could neither read the private socket nor stop the unit. Changing the config to 0640 triggered a failed check and service gauge. Restoring 0600 recovered both. |
| Time and alerts | The system manager reported NTPSynchronized=yes. Making synchronization evidence unavailable failed the timer check and set the clock gauge to zero. A synthetic future floor blocked startup, kept the recorded floor and left no daemon socket. Restoring the original lab state recovered startup, metrics and journal events. No system clock was changed. Receipt tests covered stale, future, invalid, missing and broad-mode files. Three alert rules passed promtool. No external notification delivery was attempted. |
| Spoke lifecycle | A missing signed policy blocked startup. Installing the signed policy allowed the non-root service and guard reconciliation to run. An isolated relay and peer confirmed outbound echo and denial of unsolicited inbound echo before and after service restart. The health timer ran repeatedly. |
| Release approval | Real Subgrid v0.3.0 and Subnetra v0.11.3 ARM64 archives were signed with ephemeral test keys, verified and staged locally. The local repository tags matched the expected commits. Wrong signing-key permissions, unapproved digest or commit, missing receipt, altered coordinates, wrong public key, signature or archive changes and repeated staging were rejected. Verified binaries were checked locally. No official publisher signature or independent build attestation is claimed. |
| Regression | 109 local Rust tests passed, including schema and metrics coverage. Strict Clippy and both self-checks passed. The updated server passed the 15-case two-spoke real-daemon suite. Both mTLS tests read back a live daemon after control-plane outage. The cross-target agent was built on the host and compared before the Linux binary test. |

## 128 active spokes and controlled failover

The [fleet driver](../scripts/acceptance/fleet.py) used the v0.3.0 control path with the probe slot disabled, the normal bundle download limit, one TUN per real spoke, 64 disjoint pairs, two isolated Hub namespaces, a shared approved configuration and one active virtual address. Both endpoints originated one 128-byte ICMP payload per second in batches of up to 15. Each batch also required 128 online snapshots from a fresh server poll. The optional health metrics were tested separately with the updated server, which also repeated the full cutover sequence at four spokes.

| Metric | Measurement |
| --- | ---: |
| All 128 directions and online inventory after provisioning | 1.433 s |
| Steady measurement interval | 301.17 s |
| Echo requests / replies | 39,168 / 39,168 |
| Steady loss | 0 |
| Mean of per-process average round trips | 3.480 ms |
| Aggregate echo payload per second, one direction counted | 16,646.9 B/s |
| Primary Hub CPU time as fraction of one core | 0.91% |
| Primary to standby, all directions restored | 4.541 s |
| Standby to primary, all directions restored | 3.992 s |

The 30-second lab deadline starts before fencing. Each transition disables the previous uplink, stops its daemon and requires all paths to fail before starting the next owner. The new owner runs the supervised policy hooks, checks policy readback and requires all pairs and diagnostics to recover. The planned outage is excluded from steady loss. The baseline was empty in this run. Non-empty drops and rollback are covered by the two-spoke suite.

This is a five-minute, low-rate, single-kernel exercise with controlled failover. It does not establish peak throughput, long-duration stability, independent physical host failure, distributed fencing, automatic election, clock accuracy, WAN behavior or hardware router compatibility. Re-run at site load and duration with an independently agreed recovery target.

## Reproduction

Use disposable Linux environments with no external network or host credentials. Build the current binaries locally. Follow [real-daemon acceptance](operations.md#real-daemon-acceptance) for the base regression. Use the hub128 package for the fleet, enough process and namespace capacity for 128 spokes and probes, and a loopback-only initial network. Keep assertions enabled. Set the following variables to absolute paths inside the container.

```sh
export SUBGRID_REAL_SUBNETRAD=/net/subnetrad
export SUBGRID_SERVER=/sg/subgrid-server
export SUBGRID_SECURITY_DIR="$PWD/deploy/security"
python3 scripts/acceptance/subnetra.py
python3 scripts/acceptance/fleet.py --count 128 --seconds 300 --recovery-seconds 30
```

The [systemd exercise](../scripts/acceptance/host.py) provisions **only a fresh disposable Docker container**. Use the same platform and binaries, Debian 12 with systemd as PID 1, D-Bus, polkit, nftables, iproute2, iputils-ping, Python 3.11 and OpenSSL. Provide the TUN device, NET_ADMIN, namespace administration for the test harness, a private writable cgroup namespace, a shared mount for the container's own tmpfs at /run and a host reporting synchronized time. Copy the contents of deploy/security, deploy/systemd and scripts/acceptance into /units alongside the stock subnetrad.service and current subgrid-server binary. Mount the official daemon at /net/subnetrad. Only inside that empty container run the following and then dispose of the container.

```sh
touch /run/sg-disposable
SUBGRID_REAL_SUBNETRAD=/usr/local/bin/subnetrad SUBGRID_SERVER=/usr/local/bin/subgrid-server python3 -u /units/host.py
```

For the [offline signature test](../scripts/acceptance/release.py), use trusted local clones with the two release tags and original GitHub origins. Put the two unmodified archives named in the script into a private directory. Select a new destination.

```sh
python3 scripts/acceptance/release.py "$ARCHIVES" "$NEW_DESTINATION" --subnetra "$SUBNETRA_CHECKOUT"
promtool check rules deploy/security/subgrid-host.rules.yml
```
