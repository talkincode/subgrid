# SubLink (Android)

**SubLink** is the Android mobile Spoke & optional read-only Subgrid Console companion app for [Subgrid](https://github.com/jamiesun/subgrid) and [Subnetra](https://github.com/jamiesun/subnetra).

## Features

- **Minimalist Mobile Spoke (ExpressVPN-inspired UI)**: One-tap encrypted Subnetra Wire Protocol v1 tunnel (`ChaCha20-Poly1305` + keyed `BLAKE2b-256` KDF + header obfuscation + de-periodized NAT keepalives + 64-entry anti-replay window), verified byte-for-byte against Subnetra's official `protocol-vectors.json`.
- **Encrypted QR & File Provisioning**: Scan an encrypted QR (`sublink://v1/...`) or import an encrypted `.sublink`/`.json` file. Both paths require **passphrase decryption & preview confirmation** before saving into Android Keystore (`AES-256-GCM`).
- **Optional Subgrid Console (Monitor & Diagnostics)**:
  - Opt-in toggle (disabled by default for pure Spoke users).
  - Requires **GitHub-style RFC 8628 Operator Device Flow** authorization.
  - Focused strictly on **node health monitoring** (`GET /api/v1/diagnostics/overview`, `POST /api/v1/diagnostics/poll`) and **active diagnostics probes** (`ICMP`, `TCP`, `PMTU` via `POST /api/v1/diagnostics/nodes/{id}/probe`).
- **Private-Overlay-Only Control Plane**: Every Subgrid API call is blocked unless the Subnetra VPN tunnel is connected and `console_url` targets a canonical RFC 1918 private IP (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`; CGNAT `100.64.0.0/10` is rejected). Out-of-band recovery uses `sshx`.

## Build & Test

```bash
cd SubLink
./gradlew testDebugUnitTest   # Runs Subnetra wire v1 KAT conformance + config crypto tests
./gradlew assembleDebug       # Builds debug APK
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

## Packing an Encrypted Config for QR / File Import

```bash
python3 tools/pack_config.py --input spoke-payload.json --out my-phone.sublink
# Or print a sublink://v1/... URI to pipe into qrencode:
python3 tools/pack_config.py --input spoke-payload.json | qrencode -t ANSIUTF8
```
