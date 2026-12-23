# Contributing to Subgrid

Start with the [roadmap](docs/roadmap.md), [architecture](docs/architecture.md), and [development rules](AGENTS.md). Use [private reporting](SECURITY.md) for security issues.

## Verify locally

Use the [pinned toolchain](rust-toolchain.toml). From the workspace root run:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run --bin subgrid-server -- --self-check
```

## Rules for changes

- Keep changes focused, commit only synthetic fixtures, and never commit real PSKs, master keys, tokens, databases, or private configs.
- Every new top-level capability must land together with an end-to-end test and an entry in the [acceptance matrix](docs/roadmap.md#acceptance-matrix).
- Update `README.zh-CN.md` whenever `README.md` instructions or capabilities change.
