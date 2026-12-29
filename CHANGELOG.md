# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Crate-wide `#![forbid(unsafe_code)]` enforcement.
- Enterprise GitHub repository governance (`LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, `deny.toml`, issue/PR templates, Dependabot, and GitHub Actions CI/security/release workflows).

### Changed
- Replaced unmaintained `chrono` (`RUSTSEC-2026-0543`) in `sigv4` with a zero-dependency UTC `YYYYMMDDTHHMMSSZ` parser/formatter.
- Upgraded dependencies: `thiserror` 2, `hmac` 0.13, `sha2` 0.11, and `yaml-rust2` 0.13.
- Updated MSRV to Rust `1.88`.

## [0.2.0] - 2026-12-29

### Added
- Multi-tenant capability and role-based authorization engine (`AuthorizationPolicy`, `PolicyStore`, `TenantPolicy`, `MemberRule`, `GroupDefinition`, `PublicAccessPolicy`).
- Pluggable resource matchers (`GlobMatcher` with linear-time non-backtracking matching and `PathSegmentMatcher` for hierarchical namespaces).
- Fail-closed host-based tenancy router (`TenantResolver`) with strict RFC 7239 `Forwarded` / `X-Forwarded-Host` / `Host` trust policies.
- Request authentication (`AuthService`, `CredentialStore`, `SecretString` with `zeroize` on drop, optional `ReplayProtector` / `InMemoryReplayCache`).
- Optional `sigv4` feature for constant-time AWS Signature Version 4 header and presigned-query verification.
- Optional `yaml` feature (`YamlCredentialLoader`) using pure safe Rust (`yaml-rust2`) with 16 MiB size limit and Unix `0600` permission warnings.
- Optional `audit` feature emitting structured `tracing` audit events under `target: "audit"`.
- Opt-in `test-bypass` feature for local development and tests.

[Unreleased]: https://github.com/DirkTheDaring/tenant-authz/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/DirkTheDaring/tenant-authz/releases/tag/v0.2.0
