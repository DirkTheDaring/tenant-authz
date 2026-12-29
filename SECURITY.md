# Security Policy

Security is a primary design goal of `tenant-authz`. We take all security reports seriously and appreciate responsible disclosure.

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.2.x` | Yes |
| `< 0.2.0` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues or pull requests.**

Instead, please use [GitHub Private Vulnerability Reporting](https://github.com/DirkTheDaring/tenant-authz/security/advisories/new) on this repository.

When reporting a vulnerability, please include:
- A clear description of the issue and the affected module(s) (`authn`, `authz`, `tenancy`, `sigv4`, `yaml`, `audit`).
- Steps to reproduce or a minimal proof-of-concept test case.
- Potential security impact (e.g., authorization bypass, tenant isolation escape, timing oracle, denial of service).
- Any suggested mitigations or patches, if available.

## Response Timeline

- **Acknowledgment**: Within 3 business days of receipt.
- **Triage & Assessment**: Within 7 business days.
- **Fix & Coordinated Disclosure**: We aim to release a patched version promptly and coordinate public disclosure via a GitHub Security Advisory once a fix is available.

## Security Design Guarantees

- Crate-wide `#![forbid(unsafe_code)]`.
- Fail-closed defaults across authentication, authorization, tenancy resolution, and scope enforcement.
- Constant-time secret comparisons and memory zeroization (`zeroize`) on drop for `SecretString`, YAML load buffers, and derived SigV4 keys.
- `test-bypass` is strictly opt-in via Cargo feature flag and never compiled by default.
