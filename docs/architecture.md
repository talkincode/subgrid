# Subgrid Architecture

Subgrid is the self-hosted control plane and NOC console for [Subnetra](https://github.com/jamiesun/subnetra). It orchestrates hub clusters, authoritative IPAM, node onboarding, live diagnostics, operator RBAC, and Passkey authentication while keeping the `subnetrad` Zig data plane untouched.

## Planes and boundaries

- **Data plane (`subnetrad`, Zig)**: Single-threaded, lock-free, allocation-free, ≤512 KB static Linux binary. Wire v1 ChaCha20-Poly1305 with header obfuscation and silent drops. Controlled strictly via config files and the local `0600` Unix Domain Socket (`status --json`, `policy add`, `policy show`, `save`).
- **Control plane (`subgrid-server`, Rust)**: Co-located with the default Hub (`local_id = 1`). Owns SQLite `STRICT` state, envelope-encrypted link PSKs, authoritative RFC 1918 IPAM, Device Flow / enrollment APIs, diagnostic orchestration, and the frameless SSR console.
- **Client & remote hub agent (`subgrid-ctl`, Rust)**: Supports zero-paste RFC 8628 Device Flow (`login`), scoped pre-auth tokens (`join`), Ed25519-signed incremental config sync (`sync`), read-only host preflight (`doctor`), and remote hub mTLS management (`hub-agent`).

## Subnetra v1 control boundary

The server and remote agent share `subgrid-control`. A bound Unix datagram client with a private reply directory queries `status --json`. The daemon does not implement a config reload command. Static configuration changes use an administrator-provided service supervisor after `subnetrad --check --config` and an atomic file swap. The caller holds the per-config lock across validation, restart, status verification and revision or epoch persistence. A failed activation restores the old file and restarts and verifies it, or stops a failed first activation. Service restarts briefly interrupt forwarding.

## Managed access and lifecycle

The server signs versioned per-spoke management policies using inventory identities. The receiving Linux spoke verifies the pinned key and installs a dedicated nftables input table before starting its tunnel. Hub startup gates configured UDP ports while the local helper replays approved destination drops and verifies the live UDS policy. Link changes preview an encrypted replacement or retirement in a rolled-back SQLite transaction. After validation and live activation, the controller commits the node change, revocations, revision, snapshot and audit together. See [managed security](managed-security.md) for the trust boundaries, deployment prerequisites and recovery steps.

The optional [managed host profile](host-assurance.md) keeps the controller unprivileged. A local systemd check gates startup and records clock and process health. The co-located server reads bounded status data for Prometheus. A separate offline Ed25519 release key binds archives to an approved repository, tag, commit, target and digest. Deployment trusts pre-provisioned public keys.

## Security posture

The [read-only security view](security-posture.md) separates inventory changes from enforcement evidence. It compares active nodes and LAN groups to the applied revision, binds the local policy helper’s report to that revision and socket, and compares imported spoke reports with the exact signed payloads. Trusted deployment automation supplies the sender identity and transports reports. The server neither polls remote shells nor applies rules from this view.

When monitoring is enabled, the observer persists one compact entry per check in schema v8 metadata. Each observation batch and its audit events commit together. An authorized page read or scrape recomputes current status without changing this history. The metrics expose aggregate counts. The console and API require both audit and diagnostics access at operator level or above.

## Authoritative IPAM

Subnetra's `privatePrefix()` accepts only canonical RFC 1918 prefixes (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`). Subgrid rejects CGNAT (`100.64.0.0/10`) and overlapping prefixes.

Default allocation scheme:

- Global supernet: `10.70.0.0/16`
- Per-hub subnet: `10.70.<hub_index>.0/24`
- `.1` (`id = 1`): reserved for the hub identity
- `.2` (`id = 2`): optionally reserved for the isolated loopback diagnostic probe (`subgrid-probe`)
- `.3..=.129` (or `.2..=.129` when probe slot is not reserved): spoke `/32` management addresses

## Node taxonomy

Every node has an immutable `node_uuid` and editable `name`, `display_name`, and `node_type`:

| Type | Role | Default MTU | Typical onboarding | Alert profile |
| --- | --- | --- | --- | --- |
| `general_host` | `spoke` | `1436` | Device Flow / Pre-Auth | Tolerates frequent endpoint roaming |
| `application` | `spoke` | `1436` | Application endpoint, Device Flow / Pre-Auth | Standard |
| `network_device` | `routed_spoke` | `1436` (1428 PPPoE) | Offline bundle (`.rsc` / JSON) | High-priority alert on offline |
| `edge_node` | `spoke` | `1380` | Pre-Auth token / offline | Tracks CGNAT remaps and drops |

Application nodes follow the same routing and alert rules as general hosts. They can receive routes through LAN groups and cannot export subnets.

Renaming a node or changing its type never alters its assigned IP or link PSK.

## Zero-paste onboarding

1. **Device Flow (RFC 8628)**: `subgrid-ctl login` generates a local Ed25519 keypair, requests a short code, waits for operator approval in the console, and automatically downloads the full validated `config.json`.
2. **Scoped Pre-Auth Token**: Bound to hub, node type, TTL, and max uses for unattended edge provisioning (`subgrid-ctl join`).
3. **Offline Bundle**: One-time download of `config.json` + host route plan / RouterOS `.rsc` for zero-agent network devices.
4. **Signed Sync**: `subgrid-ctl sync` fetches route or key updates using the local Ed25519 identity.

## UI architecture

The console uses zero frontend frameworks: server-rendered HTML, static CSS using native `light-dark()`, and minimal vanilla JS embedded in the binary via `include_str!` / `include_bytes!`. The layout, dual-theme system, bilingual labels (`en` / `zh-CN`), and Passkey patterns are modeled directly after [Radix](https://github.com/talkincode/radix).

## Service-bound enrollment

The optional [local provider interface](service-enrollment.md) separates operator review and QR presentation from device-specific enrollment and service enforcement. A device identity can retain its link while its authorized service changes. The application provider assigns lab numbers and stores optional display names by service ID. Providers that advertise device-bound private access retain those rules across lab changes and enforce them on the dedicated private path. The provider must enforce one target per grant, validate the reviewed inventory revision and report applied policy independently of client activity. This integration leaves the Zig data plane unchanged.

An optional [gateway bandwidth helper](gateway-bandwidth.md) manages Linux traffic control on explicitly mapped, dedicated TUN interfaces. It shares a private control socket with the console. The enrollment provider supplies the gateway identity. Only the host mapping can associate an interface with that identity. Kernel queues persist independently of the console and leave the Zig protocol unchanged.

### Application pairing

A static registry maps an application ID to one trusted local provider socket. The application is part of the reviewed operation and the provider request. The server checks the provider's response scope. Device IDs are local to an application. The provider validates the Hub and application, manages node identity and owns enforcement. The browser cannot select a filesystem path. The console exchanges a short code for a bounded request reference and fingerprint before review. Only that reference can be confirmed. The local [protocol](service-enrollment.md) supports legacy single-provider deployments.
