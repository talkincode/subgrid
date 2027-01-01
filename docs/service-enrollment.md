# Application pairing

Open **Application pairing** at `/console/applications`. The existing onboarding QR tab remains available. Register providers in the server configuration and restart the console. Use one private, absolute Unix socket per application. A server may use either this registry or the single legacy `server.enrollment_socket` setting.

```toml
[server.applications]
orchard = "/run/example/orchard.sock"
workshop = "/run/example/workshop.sock"
```

1. Start the node with the application's authenticated bootstrap settings. It generates its own keys and displays a short-lived eight-digit code and a fingerprint.
2. As an administrator, select the application, enter a unique node label and the code, then compare the fingerprint on both screens before approving. Reject an unexpected request. The code only identifies the request. The provider must require proof of possession of the original key before delivering any grant.
3. Choose a default ready node for new devices. A single ready node is preselected when no default exists. An unavailable default requires explicit selection. No existing grant changes when the default changes.
4. Operators with Onboarding access can issue a one-time QR, switch an existing device or revoke it. Confirm the selected node in the review. Reassign or revoke all dependent grants before removing a node.

## Local provider v2

Use the framing, socket permissions, review checks, and device actions below. Add a top-level `application` field and set `version` to 2. The provider checks both application and Hub before looking up any object and echoes the application in each successful response. An example exchange follows.

```json
{"version":2,"application":"orchard","hub":"hub-default","actor":"operator-demo","change":{"action":"resolve","code":"01234567"}}
{"ok":true,"application":"orchard","request":"0123456789abcdef0123456789abcdef","fingerprint":"aa11223344556677"}
```

The provider limits attempts, expires requests, binds each request to one node key and rejects repeated redemption. Use an opaque random request ID and a key fingerprint of 16–64 hexadecimal characters each. Keep codes out of persistent review records and logs. Expiry must be checked again at confirmation. Reject invalid or stale revisions without side effects. The following changes require administrator approval, CSRF protection and the normal session-bound review flow.

```json
{"action":"pair","id":"0123456789abcdef0123456789abcdef","target":"","label":"sensor-1","revision":"r1"}
{"action":"reject","id":"1123456789abcdef0123456789abcdef","target":"","label":"sensor-2","revision":"r2"}
{"action":"default","id":"a","target":"","label":"sensor-1","revision":"r3"}
{"action":"remove","id":"a","target":"","label":"sensor-1","revision":"r4"}
```

Return `default_node` in the inventory as a service ID or null. Include changes to the default in the revision. A successful response means the provider accepted the operation. Refresh to see actual readiness. For HTTP integrations use `GET /api/v1/service-enrollment?application=orchard` and add `application` to the JSON submitted to the review endpoint. For pair and reject reviews send the code with empty ID and target. The console resolves the reference internally.

## Gateway names and labs (v2)

Under **Applications → Service nodes**, administrators can choose **Edit display name** and review the change. The console shows the name alongside the gateway's original label and the lab number shown in the app. Changing the name leaves the lab number, routing and device assignments intact.

A provider can include `lab` and `alias` on each service in its inventory. Use a unique `lab` number from 1 to 128 within the application. The console uses that number even if the inventory order changes. Omit `alias` for providers without name editing. An empty string enables editing with no display name set.

Submit an administrator review with the original service ID and label. Send an empty `alias` to clear the name.

```json
{"action":"alias","id":"a","label":"sensor-1","target":"","alias":"East workshop","revision":"r5"}
```

Use up to 48 printable characters with single spaces between words. Reserve numbered lab names in both languages. Reject collisions with service labels or other display names in the same application, ignoring case. The provider must check the reviewed revision at confirmation and include name and lab changes in its revision.

Set `private_follows_device` to `true` on the inventory only when the provider keeps the device's private access rules across lab switches. The provider must enforce these rules on the dedicated private path and keep them off public gateways. The switch review shows both gateways and the effect on private access. If the flag is absent or false, the review warns that switching clears the rules.

For gateways with dedicated Linux tunnels, administrators can [set shared bandwidth limits](gateway-bandwidth.md) under **Applications → Service nodes**. The host maps each application and service ID to a tunnel independently of the lab number and display name.

## Legacy service enrollment v1

Use **Onboarding → Scan to join** to authorize one device for one service on the default Hub. The operator selects the target before generating the QR. The first eligible device that claims the short-lived ticket receives the grant. Display it privately. A copied QR can be claimed before the intended device. Cancel an unused ticket through Revoke. Switching an active grant retains the device identity. Authorization status describes provider enforcement, not live application connectivity.

## Enable a provider

The console is a client of a local enrollment authority. Deploy a compatible provider with a matching client trust configuration and set `enrollment_socket` under `[server]` to the absolute path of its Unix socket. Run both under the same dedicated OS user. Place the socket in a private directory (0700) and set socket mode 0600. Do not expose the socket over TCP. Only the device-facing enrollment endpoint needs reachability from devices before activation. Leave this option unset to hide the tab. Existing login, bundles and Device Flow remain independent.

Operators need Onboarding privileges. Each write requires CSRF, a session-bound review and confirmation plus fresh step-up when passkeys are enrolled. The console polls the authenticated inventory every three seconds. It never stores QR content in the review or audit payload. A timeout is indeterminate. Refresh inventory before retrying. Only a new issue can return a ticket.

## Local protocol

Send one UTF-8 JSON object followed by LF per socket connection. Respond with one JSON line (maximum 128 KiB) within six seconds. A request has version 1, the configured default Hub ID, the authenticated operator ID and a change. Reject mismatched versions, actors without an authorized console transport and wrong Hub IDs.

```json
{"version":1,"hub":"hub-default","actor":"operator-demo","change":{"action":"list"}}
```

```json
{"ok":true,"inventory":{"revision":"r1","services":[{"id":"a","label":"Alpha","ready":true},{"id":"b","label":"Beta","ready":true}],"devices":[]}}
```

Each device has string fields `id`, `label`, `target`, `state` and boolean `ready`. Use stable IDs. Expected states are issued, locked, opening, waiting, active, switching and revoking. Omit retired devices. Ready indicates that the current grant was applied. Change the opaque revision on changes to inventory or authorization. Keep it stable across unchanged health samples.

For writes, replace the change object with one of the following examples. The provider must atomically check the reviewed revision, device ID, label and target against current state before applying the operation. Reject stale requests with `{"ok":false}`.

```json
{"action":"issue","label":"demo-01","id":"","target":"a","revision":"r1"}
{"action":"switch","label":"demo-01","id":"d1","target":"b","revision":"r2"}
{"action":"revoke","label":"demo-01","id":"d1","target":"b","revision":"r3"}
```

- Issue only to a ready target with an unused label (1–32 lowercase ASCII letters, digits or hyphens). Return `ok` true, an opaque `ticket` (1–1024 bytes) and `expires` (Unix seconds). The server renders the ticket locally as SVG. The device must authenticate its authority independently of the QR. Bind the first claim to the device key, reject replay by other devices and expire abandoned grants. Never put reusable credentials into a ticket.
- Switch or revoke returns `{"ok":true}` upon acceptance. Enforce the service ACL independently of client configuration. Suspend access during transitions. Wait for the previous service to acknowledge withdrawal before enabling the replacement. Persist progress and resume after restart. Revoke must cancel pending tickets and jointly retire active links and service grants.
- The provider owns the device protocol and application policy. Use the authoritative Hub provisioning path for unique link keys, validated IPAM and verified activation. A provider must not run a second writer against the same Hub configuration. Never allow a device to nominate a service outside its grant.
