# Contributing to `tenant-authz`

Thank you for your interest in contributing to `tenant-authz`!

## Development Prerequisites

- Rust toolchain `>= 1.88` (MSRV) with `rustfmt` and `clippy` components installed.

## Local Verification

Before opening a pull request, please ensure all of the following pass cleanly:

```bash
# Formatting
cargo fmt --all -- --check

# Lints across all features
cargo clippy --all-targets --all-features -- -D warnings

# Tests across feature combinations
cargo test --all-features
cargo test --no-default-features
cargo test --no-default-features --features sigv4
cargo test --no-default-features --features yaml
cargo test --no-default-features --features test-bypass

# Documentation build
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
```

## Security & Code Guidelines

- **No `unsafe` code**: `#![forbid(unsafe_code)]` is enforced crate-wide.
- **Fail-closed by default**: Any ambiguous, malformed, or unconfigured input must deny access or return an explicit error.
- **Feature isolation**: Optional dependencies must remain cleanly gated behind their respective Cargo feature flags (`audit`, `sigv4`, `yaml`, `test-bypass`).
- **Tests**: Add unit tests for all new behavior and regression tests for bug fixes, especially for security-sensitive edge cases.
- **Changelog**: Update the `[Unreleased]` section of [CHANGELOG.md](CHANGELOG.md) for user-visible changes.

## Pull Request Process

1. Fork the repository and create a feature branch from `main`.
2. Keep commits focused and descriptive.
3. Open a pull request against `main` and fill out the PR template.
4. Ensure all CI and security checks pass.

## Reporting Security Issues

Do **not** open a public issue or PR for security vulnerabilities. See [SECURITY.md](SECURITY.md) for private disclosure instructions.
