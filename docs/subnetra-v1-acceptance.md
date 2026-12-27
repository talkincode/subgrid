# Subnetra v1 control acceptance

Local verification used Subgrid 0.2.0 with the control adapter changes and unmodified Subnetra v0.11.3 (27ee34e). The Linux arm64 daemon was built with Zig 0.17.0, musl and a 128-peer table. Rust builds used 1.91.0. All identities, certificates, networks and keys were synthetic. See [reproduction instructions](operations.md#real-daemon-acceptance).

## Results

| Boundary | Observation |
| --- | --- |
| Real local server and Hub | Three consecutive clean runs of [the HTTP/TUN test](../scripts/acceptance/subnetra.py), each with a new database, one Hub and two independent network namespaces for the spokes. |
| Authorization | An authenticated viewer received 403 for both review and direct activation. An admin staged a review and confirmed it. |
| Startup and admission | The stock validator rejected a zero-peer Hub before publication. A forced failure after the first daemon start stopped that daemon and removed the new config. Subsequent activation verified a 0600 config and socket. |
| Forwarding and diagnostics | Both one-time JSON downloads passed the real validator. The two spoke daemons exchanged ICMP over management addresses and LAN source addresses in both directions. The actual passive poll returned two online peers. |
| Rollback | A supervisor failure after starting a candidate restored the previous file byte for byte. Subgrid restarted the previous Hub, checked its live peers, returned a verified rollback and retained the earlier revision. Both paths worked again. |
| Policy withdrawal | Removing the group and restarting only the Hub stopped both LAN paths while preserving both management paths. The spokes retained their routes. Regranting restored LAN traffic. |
| Peer suspension | Suspending one peer removed its identity from live status and stopped management communication. Removing the last peer failed validation and left the existing Hub PID unchanged. Re-enabling the peers restored forwarding. |
| Remote Hub | The M5 mTLS test and binary sync test both used the stock daemon. They covered pinned identity, stale epoch rejection, an unavailable socket on an unchanged revision, failed activation, recovery, and control-plane outage. Both read back the live peer from v0.11.3 during the outage. |
| Local regression suite | 108 Cargo tests passed. Clippy with warnings denied, changed-file formatting, schema v8 self-check, Hub agent self-check and public repository checks passed. |
| Browser | In headless Chrome the English and Chinese review dialogs both completed with HTTP 200 using the local development simulator. The real-daemon tests used HTTP directly. |

## Limits

The Linux tests used a disposable process supervisor with pidfd-based exit notification. They did not exercise a host's systemd authorization, production networking, a 128-spoke load or RouterOS. Restarts briefly interrupt forwarding. Runtime-only manual rules are outside the managed configuration. A zero-peer Hub requires explicit service retirement.
