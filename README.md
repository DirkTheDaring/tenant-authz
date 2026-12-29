# `tenant-authz`

[![CI](https://github.com/DirkTheDaring/tenant-authz/actions/workflows/ci.yml/badge.svg)](https://github.com/DirkTheDaring/tenant-authz/actions/workflows/ci.yml)
[![Security](https://github.com/DirkTheDaring/tenant-authz/actions/workflows/security.yml/badge.svg)](https://github.com/DirkTheDaring/tenant-authz/actions/workflows/security.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![MSRV: 1.83](https://img.shields.io/badge/MSRV-1.83-orange.svg)](Cargo.toml)

A transport-agnostic, **fail-closed** Rust library for multi-tenant capability & role authorization, host-based tenancy routing, and optional AWS SigV4 / YAML credential adapters.

Zero `unsafe` code (`#![forbid(unsafe_code)]`).

See **[API.md](API.md)** for the full API reference, architecture diagrams, integration examples, security guarantees, and gap/fit matrix.

---

## Installation

Add `tenant-authz` to your `Cargo.toml`:

```toml
[dependencies]
tenant-authz = { git = "https://github.com/DirkTheDaring/tenant-authz", tag = "v0.2.0" }
```

To enable optional SigV4 verification and YAML credential loading:

```toml
[dependencies]
tenant-authz = { git = "https://github.com/DirkTheDaring/tenant-authz", tag = "v0.2.0", features = ["audit", "sigv4", "yaml"] }
```

## Quick Start

```rust
use tenant_authz::prelude::*;

let policy = AuthorizationPolicy::dynamic_builder([
    "reports:read".to_string(),
    "reports:write".to_string(),
])
.with_custom_role("analyst", ["reports:read".to_string()])
.with_default_tenant(
    TenantPolicy::new("default").with_member(
        MemberRule::user("alice", RoleAssignment::Custom("analyst".into()))
            .with_resource_allow(["q*".into()])
            .with_resource_deny(["q4-secret*".into()]),
    ),
)
.build()
.expect("valid policy");

let alice = AuthenticatedUser::new("alice", SystemRole::User);
assert!(policy
    .check_permission(&alice, None, "q4-revenue", None, &"reports:read".to_string())
    .is_ok());
assert!(policy
    .check_permission(&alice, None, "q4-secret", None, &"reports:read".to_string())
    .is_err());
```

## Features

| Feature | Default | Description |
| :--- | :---: | :--- |
| `audit` | Yes | Structured `tracing` audit events (`target: "audit"`) |
| `sigv4` | No | Constant-time AWS SigV4 header & presigned-query verifier |
| `yaml` | No | Pure-safe-Rust (`yaml-rust2`) credentials loader with 16 MiB cap & Unix `0600` warnings |
| `test-bypass` | No | Opt-in `TEST_BYPASS:` header authentication for local dev/tests only |

## Security Defaults

- **Zero `unsafe` code** enforced crate-wide via `#![forbid(unsafe_code)]`.
- `TEST_BYPASS` is **not compiled** unless `test-bypass` is explicitly enabled (keep in `[dev-dependencies]` only).
- `AuthSettings::default()` enforces `allow_unsigned_payload = false`, `allow_presigned_urls = false`, and `mask_unknown_access_key = true` (eliminating access-key error and timing oracles).
- Optional single-use replay protection is available via `AuthService::with_replay_protector(...)` (`InMemoryReplayCache` or custom Redis/Valkey `ReplayProtector`).
- `TenantResolver::try_new(...)` validates rule ordering and tenant references fail-fast at startup, defaulting to `ForwardedHeaderTrust::None` (`Host` only).
- `SecretString`, YAML load buffers, and derived SigV4 signing keys zeroize heap memory on `Drop`. For defense-in-depth against local memory/core-dump extraction, production services should also disable core dumps at the OS level (`RLIMIT_CORE=0` / `PR_SET_DUMPABLE=0`).
- Scope enforcement is **fail-closed**: passing `scope: None` for a tenant with non-empty `scopes` returns `AccessDenied`.

## Documentation & Governance

- [API Documentation & Integration Guide](API.md)
- [Changelog](CHANGELOG.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)

## License

Licensed under the [MIT License](LICENSE).
