## What this changes

<!-- One or two sentences. Link the issue if there is one: Fixes #123 -->

## Why

## How it was tested

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`

## Checklist

- [ ] No `unsafe` code added (every crate is `#![forbid(unsafe_code)]`)
- [ ] Format or protocol changes are reflected in `spec/` and go behind a versioned extension where appropriate
- [ ] Docs / README updated if behaviour visible to users changed
