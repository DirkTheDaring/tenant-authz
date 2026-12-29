# `tenant-authz`

Fail-closed, multi-tenant capability/role authorization, host-based tenancy routing, and optional SigV4 / YAML credential adapters.

See **[API.md](API.md)** for the full API reference, integration examples, security guarantees, and gap/fit assessment matrix.

## Features

| Feature | Default | Description |
| :--- | :---: | :--- |
| `audit` | Yes | Structured `tracing` audit events (`target: "audit"`) |
| `sigv4` | No | Constant-time AWS SigV4 header & presigned-query verifier |
| `yaml` | No | Pure-safe-Rust (`yaml-rust2`) credentials loader with 16 MiB cap & Unix `0600` warnings |
| `test-bypass` | No | Opt-in `TEST_BYPASS:` header authentication for local dev/tests only |

## Security Defaults
- `TEST_BYPASS` is **not compiled** unless `test-bypass` is explicitly enabled.
- `AuthSettings::default()` enforces `allow_unsigned_payload = false`, `allow_presigned_urls = false`, and `mask_unknown_access_key = true` (eliminating access-key error and timing oracles).
- Optional single-use replay protection is available via `AuthService::with_replay_protector(...)` (`InMemoryReplayCache` or custom Redis/Valkey `ReplayProtector`).
- `TenantResolver::try_new(...)` validates rule ordering and tenant references fail-fast at startup, defaulting to `ForwardedHeaderTrust::None` (`Host` only).
- `SecretString`, YAML load buffers, and derived SigV4 signing keys zeroize heap memory on `Drop`. For defense-in-depth against local memory/core-dump extraction, production services should also disable core dumps at the OS level (`RLIMIT_CORE=0` / `PR_SET_DUMPABLE=0`).
- Scope enforcement is **fail-closed**: passing `scope: None` for a tenant with non-empty `scopes` returns `AccessDenied`.
