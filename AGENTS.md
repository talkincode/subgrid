# Subgrid development guidelines

Read the [roadmap](docs/roadmap.md) and [architecture](docs/architecture.md) first. Keep the public workspace independently buildable. Commit only public code, examples, and synthetic fixtures. Exclude real PSKs, master keys, tokens, databases, certificates, customer data, and internal links.

Do not depend on GitHub Actions workflows for development, verification, or release readiness. Run builds, clippy, test suites, schema checks, and self-checks locally.

## Public repository checks

Before the first commit in each clone, enable the [local hook](CONTRIBUTING.md#public-repository-checks). Before every commit, review the staged diff for customer information, internal hosts, local paths and sensitive artifacts, including binary attachments. Run `python3 scripts/check-public.py` on the final index and require a clean result. Never bypass the hook. Remove or sanitize findings, re-stage, and check again. Never paste credentials into logs, issues or reviews.

## Data-plane boundary (non-negotiable)

Subgrid is the **control plane and NOC console** for [Subnetra](https://github.com/jamiesun/subnetra). It must **never** weaken or replace Subnetra's stateless, dependency-free, single-threaded Zig data plane (`subnetrad`). Control flows exclusively through validated config generation + atomic reload and the local `0600` Unix Domain Socket (`status --json`, `policy add`, `policy show`, `save`).

## Security invariants

1. **Envelope encryption at rest.** Never store plaintext link PSKs in SQLite. Encrypt PSKs with an external master key file (`0400`) bound to `hub_id || peer_id || key_version` as AEAD AAD.
2. **Unique per-link keys.** Every Hub–Spoke link must have a unique 256-bit random PSK. Config compilation rejects duplicates.
3. **Authoritative IPAM.** Only RFC 1918 canonical prefixes are valid (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`). Never accept `100.64.0.0/10` or unvalidated client-chosen overlay IPs.
4. **Least privilege & Passkey-first.** Operator endpoints enforce role level (`viewer` / `operator` / `admin`) plus explicit capability bits. High-risk changes require review confirmation and step-up verification when Passkeys are enabled.
5. **No frontend frameworks.** The browser console uses server-rendered HTML, static CSS with `light-dark()`, and minimal progressive-enhancement vanilla JS embedded at compile time. Zero Node/npm build chains.
6. **Memory safety.** Keep `#![forbid(unsafe_code)]` enabled workspace-wide.

## Language

English is authoritative for specifications, architecture, roadmaps, acceptance evidence, code comments, API documentation, CLI output, logs, commits, issues, and PRs. Default management UI to English and keep display strings localizable (`en` and `zh-CN`).

Maintain `README.zh-CN.md` alongside `README.md` when instructions or capabilities change.

## Branch lifecycle

- Keep `main` as the only long-lived branch. Start small topic branches from `origin/main` and merge promptly after local checks pass.
- Delete merged branches locally and remotely.

## Acceptance requirements

Follow the [acceptance matrix](docs/roadmap.md#acceptance-matrix). All five rules are mandatory:

1. Cover every top-level capability with at least one successful end-to-end test.
2. Exercise at least one failure path for each high-risk capability.
3. Test at least two roles for permission checks (authorized vs unauthorized).
4. Verify recovery or rollback after a failure for every state-changing operation.
5. Add the corresponding end-to-end test and matrix entry in the same change as each new top-level capability.
