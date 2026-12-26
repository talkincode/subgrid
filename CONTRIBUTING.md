# Contributing to Subgrid

Start with the [roadmap](docs/roadmap.md), [architecture](docs/architecture.md), and [development rules](AGENTS.md). Use [private reporting](SECURITY.md) for security issues.

## Public repository checks

Install Python 3.9+ and Gitleaks 8.30.1 or later (on macOS, `brew install gitleaks`). Enable the versioned pre-commit hook once per clone with `git config --local core.hooksPath .githooks`. If you already use custom hooks, integrate `.githooks/pre-commit` into your existing pre-commit hook instead of replacing it.

Review `git diff --cached` privately before each commit. Check customer identifiers, internal links, screenshots, logs and binary attachments manually. Run `python3 scripts/check-public.py` from the repository root. The hook repeats this check at commit time. It checks staged paths, SQLite headers and new sensitive patterns, then runs Gitleaks on staged changes with redacted output. It cannot establish that all data is synthetic or inspect the entire history.

If blocked, unstage private files or replace values with synthetic examples, stage the corrected files and repeat the check. Never bypass it. Run `python3 scripts/test-public-check.py` to exercise the hook in a disposable repository.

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
