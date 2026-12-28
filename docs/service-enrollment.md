# Service enrollment v1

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
