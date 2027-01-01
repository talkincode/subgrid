# Shared bandwidth limits for application gateways

Under **Applications → Service nodes**, choose **Bandwidth limits** for the gateway. The limits are shared by all devices using that gateway. Download means traffic toward devices. Upload means traffic from devices. Enter 0.064–1000 Mbps per direction with up to three decimal places. Zero removes that direction's cap. **Clear limits** fills in two zeros. Check the old and new values under **Review limits** and confirm to apply.

The status compares stored rates with the live traffic control queues. **Not applied** indicates a mismatch or an unavailable interface. **Unavailable** means Subgrid could not check the helper. Refresh before retrying an uncertain change. The rates cover inner tunnel traffic. Protocol overhead, retransmissions and other interfaces affect measured public traffic. These limits do not enforce a monthly data allowance.

## Enable a dedicated Linux tunnel

Use a separate TUN per mapped v2 application gateway. Its egress must carry uploads to the upstream service and its ingress must carry downloads. Never map a shared Hub, management path, private access tunnel or physical uplink. Keep the TUN name reserved for this gateway when the interface is recreated. A name, alias or position in the lab list cannot select an interface.

1. Install Python 3.10 or later and iproute2 with JSON output. Check kernel support for TUN, IFB, TBF, ingress, u32 and mirred. Use an unmodified default root queue and no ingress filters. Check existing queues and ownership before enabling the service.
2. Install [helper.py](../deploy/bandwidth/helper.py) as `/usr/local/libexec/subgrid-bandwidth.py` and the [socket](../deploy/systemd/subgrid-bandwidth.socket) and [service](../deploy/systemd/subgrid-bandwidth.service) units under `/etc/systemd/system/`, all root-owned and mode 0644.
3. Write `/etc/subgrid/bandwidth.json` as root with mode 0600. Use the real application and immutable gateway ID from the provider. The following synthetic example starts with no cap.

   ```json
   [{"application":"orchard","id":"gw-a","interface":"orchard0","download_kbps":0,"upload_kbps":0}]
   ```

4. Set `SocketUser=` in a socket drop-in to the account running the console, for example `/etc/systemd/system/subgrid-bandwidth.socket.d/owner.conf` containing the following.

   ```ini
   [Socket]
   SocketUser=subgrid
   ```

   The socket grants authority to set all mapped rates. Keep it at 0600. Systemd supplies the mapping as a read-only credential. The helper runs as a dynamic user with only `CAP_NET_ADMIN`.
5. Run `systemctl daemon-reload` and `systemctl enable --now subgrid-bandwidth.socket subgrid-bandwidth.service`. Set `bandwidth_socket = "/run/subgrid-bandwidth.sock"` in the existing `[server]` section alongside the v2 application registry. Check the server configuration and restart the console. Existing providers require no changes.
6. Open the mapped lab's gateway, review a small change and check the applied state. Inspect `tc -s qdisc show` and `tc -s filter show dev orchard0 ingress`. Only the selected TUN and its dedicated IFB should have new queues. Verify the reverse change before enabling other gateways.

Each mapping uses a unique interface. The helper supports up to eight local mappings. The initial rates in the mapping seed new state only. Back up both the mapping and the helper's private state in `/var/lib/subgrid-bandwidth`. The helper serializes writes, validates both directions and verifies the kernel queues before replacing the state file. A failed write triggers reconciliation to the last published policy. Every ten seconds it checks for drift, including after a tunnel restart. It refuses to overwrite unrelated custom queues. Reserve TBF handles `7a10:` and `7a11:`, ingress priority 48201 and the helper's generated IFB names and group 40772 for its exclusive use.

Before retiring a mapping, clear both limits, confirm the applied state and check that the redirect and IFB are gone. Then update the mapping and restart the helper. Stopping the process alone leaves live kernel queues in place. To remove the integration, also remove the console setting, restart the console, and disable both units.

## Review and tests

Administrators use the existing service enrollment review and confirmation endpoints with CSRF protection and the configured Passkey policy. The outer revision belongs to the application inventory. The inner revision belongs to this gateway's policy. The confirmation rechecks the service identity, label, lab, display name and both revisions. The helper receives only the application, ID, policy revision and rates. It accepts no interface or command from a web client. The console audits `enrollment.bandwidth` on execution.

```json
{"action":"bandwidth","application":"orchard","label":"orchard-a","id":"gw-a","target":"","revision":"inventory-1","bandwidth":{"revision":"limits-1","download_kbps":8000,"upload_kbps":2000}}
```

Run `cargo test --locked -p subgrid-server gateway_bandwidth_review_is_scoped_and_reversible`. The [browser acceptance test](../scripts/acceptance/gateway_bandwidth.py) needs Python Playwright and Chromium. Set `SUBGRID_CHROME_CHANNEL=chrome` to use an installed Google Chrome.

```sh
cargo build --locked --bin subgrid-server
python3 scripts/acceptance/gateway_bandwidth.py
```

Run the Linux traffic test only in a disposable network namespace with just loopback, Python, iproute2, TUN access and NET_ADMIN. For example, use an existing local test image with those tools.

```sh
docker run --rm --network=none --cap-add NET_ADMIN --device /dev/net/tun \
  -v "$PWD/deploy/bandwidth:/test:ro" "$TEST_IMAGE" python3 -B /test/test_linux.py
```

The test injects two simultaneous UDP flows, measures both directions, forces a persistence failure, recreates a queue, clears the limits and checks that a foreign queue survives.
