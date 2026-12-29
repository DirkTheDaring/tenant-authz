# `tenant-authz` API Documentation & Integration Guide

`tenant-authz` is a transport-agnostic, fail-closed Rust library providing:
1. **Multi-tenant RBAC + capability authorization** (with glob resource allow/deny, scope isolation, and deny-overrides-allow).
2. **Host-based tenant routing** (with strict RFC 7239 `Forwarded` / `X-Forwarded-Host` / `Host` trust policies).
3. **Request authentication** (`AuthService`, hot-reloadable `CredentialStore`, optional replay protection, optional SigV4 verifier, and optional pure-safe-Rust YAML credentials loader).
4. **Structured security audit logging** (optional `tracing` integration).

---

## 1. Crate Coordinates & Feature Flags

```toml
[dependencies]
tenant-authz = { git = "https://github.com/DirkTheDaring/tenant-authz", tag = "v0.2.0", features = ["audit", "sigv4", "yaml"] }
```

| Feature | Default | Dependencies Added | Purpose |
| :--- | :---: | :--- | :--- |
| `audit` | **Yes** | `tracing` | Emits structured `tracing::info!` / `warn!` events under `target: "audit"` with escaped (`Debug`) fields. |
| `sigv4` | No | `hmac`, `sha2`, `hex`, `chrono`, `percent-encoding` | Enables `tenant_authz::sigv4::SigV4Verifier` (AWS Signature Version 4 header & presigned-query verification). |
| `yaml` | No | `yaml-rust2` | Enables `tenant_authz::yaml::YamlCredentialLoader` (pure safe Rust, zero `unsafe`, 16 MiB size cap, Unix `0600` warning). |
| `test-bypass` | No | *(none)* | Enables `TEST_BYPASS:<id>` header auth in `AuthSettings`. **Never enable in production builds** (keep in `[dev-dependencies]` only). |

- **MSRV**: Rust `1.83` (`edition = "2021"`).
- **Prelude**: `use tenant_authz::prelude::*;` re-exports all core authorization, identity, tenancy, error, and replay-protection types.

---

## 2. Object Model & Component Relationships

`tenant-authz` is organized into three decoupled subsystems—**Tenancy**, **Authentication**, and **Authorization**—connected only by lightweight value types (`Principal`, `TenantId`, `SecurityError`). An application can adopt all three together or use `AuthorizationPolicy` standalone with its own OIDC/JWT/mTLS authenticator.

### 2.1 Object Model Diagram

```mermaid
classDiagram
    class AuthService {
        +authenticate_principal(AuthRequest) Result~AuthenticatedPrincipal~
        +authenticate(AuthRequest) Result~AuthenticatedUser~
    }
    class SignatureVerifier {
        <<interface>>
        +verify_header()
        +verify_presigned()
    }
    class SigV4Verifier
    class CredentialStore {
        +resolve_by_access_key()
        +replace_all()
    }
    class CredentialLoader {
        <<interface>>
        +load()
    }
    class YamlCredentialLoader
    class CredentialRecord {
        +principal: AuthenticatedPrincipal
        +secret_key: SecretString
    }
    class ReplayProtector {
        <<interface>>
        +check_and_record()
    }
    class InMemoryReplayCache
    class AuthSettings {
        +allow_unsigned_payload: bool
        +allow_presigned_urls: bool
        +mask_unknown_access_key: bool
    }

    AuthService --> SignatureVerifier : verifies via
    SignatureVerifier <|.. SigV4Verifier
    AuthService --> CredentialStore : looks up keys
    CredentialStore "1" *-- "0..*" CredentialRecord
    CredentialLoader <|.. YamlCredentialLoader
    CredentialLoader ..> CredentialStore : populates
    AuthService --> AuthSettings : configured by
    AuthService o-- "0..1" ReplayProtector : optional
    ReplayProtector <|.. InMemoryReplayCache

    class TenantResolver {
        +resolve(HostHeaders) Result~Option~TenantId~~
    }
    class TenantRoutingRule {
        +host: String
        +tenant: String
    }
    TenantResolver "1" *-- "0..*" TenantRoutingRule

    class PolicyStore {
        +load() Arc~AuthorizationPolicy~
        +replace(AuthorizationPolicy)
    }
    class AuthorizationPolicy {
        +authorize()
        +intersect_capabilities()
        +filter_accessible()
        +who_can_access()
    }
    class ResourceMatcher {
        <<interface>>
        +validate_pattern()
        +is_valid_resource()
        +matches()
        +pattern_specificity()
    }
    class GlobMatcher
    class PathSegmentMatcher
    class GroupDefinition {
        +name: String
        +users: Vec~String~
    }
    class TenantPolicy {
        +id: String
        +scopes: Vec~String~
    }
    class PublicAccessPolicy {
        +default_public: bool
        +public_capabilities: HashSet~C~
        +public_patterns: Vec~String~
        +private_patterns: Vec~String~
    }
    class MemberRule {
        +target: MemberTarget
        +role: RoleAssignment
        +resource_allow: Vec~String~
        +resource_deny: Vec~String~
        +capabilities_add: Vec~C~
        +capabilities_deny: Vec~C~
    }
    class MemberTarget {
        <<enumeration>>
        User(String)
        Group(String)
        ServiceAccount(String)
    }
    class Principal {
        <<enumeration>>
        Anonymous
        User
        ServiceAccount
    }
    class AuthenticatedPrincipal {
        <<enumeration>>
        User(AuthenticatedUser)
        ServiceAccount(name)
    }
    class AuthenticatedUser {
        +username: String
        +system_role: SystemRole
    }

    PolicyStore "1" o-- "1" AuthorizationPolicy : atomic Arc swap
    AuthorizationPolicy "1" --> "1" ResourceMatcher : matches via
    ResourceMatcher <|.. GlobMatcher
    ResourceMatcher <|.. PathSegmentMatcher
    AuthorizationPolicy "1" *-- "0..*" GroupDefinition : global groups
    AuthorizationPolicy "1" *-- "1..*" TenantPolicy : default + named tenants
    TenantPolicy "1" *-- "0..*" GroupDefinition : tenant-local groups
    TenantPolicy "1" *-- "0..*" MemberRule
    MemberRule "1" *-- "1" MemberTarget
    TenantPolicy "1" *-- "0..1" PublicAccessPolicy
    AuthService ..> AuthenticatedPrincipal : produces
    AuthenticatedPrincipal ..> Principal : Into
    AuthenticatedUser ..> Principal : Into
    TenantResolver ..> AuthorizationPolicy : selects TenantPolicy via TenantId
    Principal ..> AuthorizationPolicy : evaluated against
```

### 2.2 Request Processing Pipeline

```mermaid
flowchart LR
    Req["Incoming Request"] --> H["HostHeaders"]
    Req --> AR["AuthRequest"]

    H --> TR["TenantResolver::resolve"]
    TR --> TID["Option TenantId"]

    AR --> AS["AuthService::authenticate_principal"]
    AS -->|"SigV4 or Custom Verifier + ReplayProtector"| AU["AuthenticatedPrincipal"]
    AU -->|"Into Principal"| P["Principal (Anonymous, User, or ServiceAccount)"]

    PS["PolicyStore::load"] -->|"Lock-free Arc snapshot"| AP["AuthorizationPolicy"]

    TID --> AP
    P --> AP
    AP -->|"Validate resource, scope, denies, public + member rules"| Dec["AuthorizationDecision / EffectiveAccessReport"]
    Dec --> Aud["audit::log_audit_decision (tracing)"]
```

### 2.3 Ownership, Cardinality & Thread-Safety Matrix

| Object | Lifecycle | Ownership / Thread-Safety | Cardinality & Relationship |
| :--- | :--- | :--- | :--- |
| `PolicyStore<C, R>` | Process-wide | `Clone` (`Arc<RwLock<Arc<...>>>`); lock-free `.load()` | Holds 1 active `AuthorizationPolicy`; swapped atomically via `.replace()`. |
| `AuthorizationPolicy<C, R>` | Immutable snapshot | `Send + Sync`; shared via `Arc` | Owns 1 `default_tenant`, `0..*` named `TenantPolicy`s, `0..*` global `GroupDefinition`s, `custom_roles`, and 1 `Arc<dyn ResourceMatcher>`. |
| `TenantPolicy<C, R>` | Inside `AuthorizationPolicy` | Owned by policy | Belongs to 1 tenant ID; owns `0..*` tenant-local `GroupDefinition`s, `0..*` `MemberRule`s, `0..*` `scopes`, and `0..1` `PublicAccessPolicy`. |
| `MemberRule<C, R>` | Inside `TenantPolicy` | Owned by `TenantPolicy` | Targets **exactly one** of `user`, `group`, or `service_account`; references 0 or 1 `RoleAssignment`. |
| `TenantResolver` | Process-wide | `Clone + Send + Sync`; immutable once built | Owns `0..*` `TenantRoutingRule`s and `valid_tenants` set; maps `HostHeaders` → `Option<TenantId>`. |
| `AuthService` | Process-wide | `Clone + Send + Sync` | Composes 1 `Arc<dyn SignatureVerifier>`, 1 `CredentialStore`, 1 `AuthSettings`, and `0..1` `Arc<dyn ReplayProtector>`. |
| `CredentialStore` | Process-wide | `Clone` (`Arc<RwLock<HashMap>>`) | Maps `access_key` → `CredentialRecord`; hot-reloaded atomically via `.replace_all()`. |
| `Principal<'a>` | Per-request | `Copy` (zero-alloc borrowed view) | Bridges `AuthenticatedUser`, anonymous callers, or service accounts into `AuthorizationPolicy` evaluation. |

---

## 3. Core Modules & Public API Reference

### 3.1 Identity (`tenant_authz::identity`)

| Type | Description |
| :--- | :--- |
| `TenantId` | Strongly-typed tenant identifier (`TenantId::new(id)`, `.as_str()`). |
| `SystemRole` | Global role enum: `SystemRole::Admin` or `SystemRole::User` (`#[default]`). |
| `AuthenticatedUser` | Verified human caller identity (`username: String`, `system_role: SystemRole`). Constructed via `AuthenticatedUser::new(username, role)`. Implements `Into<AuthenticatedPrincipal>` and `Into<Principal<'_>>` by reference. |
| `AuthenticatedPrincipal` | Owned verified caller identity returned by `AuthService::authenticate_principal`: `User(AuthenticatedUser)` or `ServiceAccount { name }`. Methods: `user(...)`, `service_account(...)`, `.name()`, `.as_principal()`, `.into_user()`, and `From<&AuthenticatedPrincipal> for Principal`. Structurally prevents `ServiceAccount` from holding `SystemRole::Admin`. |
| `Principal<'a>` | Borrowed caller identity view: `Anonymous`, `User { name, system_role }`, or `ServiceAccount { name }`. Constructors: `Principal::anonymous()`, `Principal::user(name, role)`, `Principal::service_account(name)`. `ServiceAccount` is strictly isolated from `User` and `Group` rules even on name collision. |
| `SecretString` | Sensitive string wrapper: redacts `Debug`/`Display` (`"REDACTED"`), never implements `Serialize`, zeroizes heap memory on `Drop`, uses `black_box`-hardened constant-time `PartialEq`/`Eq`. Read via `.expose_secret()`. |

---

### 3.2 Authorization (`tenant_authz::authz`)

#### Traits, Matchers & Primitives
- `CapabilityKey: Eq + Hash + Clone + Send + Sync + 'static` (`fn as_str(&self) -> &str`). Implemented out-of-the-box for `String` (zero boilerplate) or any custom app enum.
- `RoleBundle<C: CapabilityKey>` (`fn capabilities(&self) -> Vec<C>`). Default type parameter is `NoBuiltinRoles` for apps using config-defined custom roles or inline grants.
- `RequiredCapability<C: CapabilityKey>` (`fn required_capability(&self) -> C`, `fn action_name(&self) -> &str`). Blanket-implemented for every `C: CapabilityKey`, and implementable on domain `Action` enums.
- `ResourceMatcher: Debug + Send + Sync + 'static`: pluggable pattern matching trait (`validate_pattern`, `matches`, plus default `is_valid_resource` and `pattern_specificity`):
  - `GlobMatcher` *(default)*: linear, ReDoS-safe, zero-allocation `*`/`?` UTF-8 glob matching.
  - `PathSegmentMatcher`: strict hierarchical namespace matching (`"*"`, `"prefix/"`, `"exact"`). `"org/"` matches `"org/app"` and `"org/sub/app"`, never bare `"org"`, `"org/"`, or sibling `"org-secret"`; rejects arbitrary `*`/`?` wildcards, leading `/`, `//`, `.`/`..` traversal segments, backslashes (`\`), whitespace, and control chars in both patterns and runtime resources.
- `RoleAssignment<R = NoBuiltinRoles>`: `None` (inline grants only), `Builtin(R)`, or `Custom(String)`.
- `GroupDefinition { name: String, users: Vec<String> }`.
- `MemberTarget`: `#[non_exhaustive]` sum type (`User(String)`, `Group(String)`, `ServiceAccount(String)` with `.name() -> &str`) making multi-target or missing-target rules unrepresentable at compile time.
- `MemberRule<C = String, R = NoBuiltinRoles>`:
  - Role-based constructors: `MemberRule::new(target, role)`, `MemberRule::user(username, role)`, `MemberRule::group(group_name, role)`, `MemberRule::service_account(name, role)`.
  - Inline roleless grant constructors: `MemberRule::user_grants(username, caps)`, `MemberRule::group_grants(group_name, caps)`, `MemberRule::service_account_grants(name, caps)`.
  - Fluent modifiers: `.with_resource_allow(...)`, `.with_resource_deny(...)`, `.with_capabilities_add(...)`, `.with_capabilities_deny(...)`.
- `PublicAccessPolicy<C = String>`: optional per-tenant anonymous/public baseline (`PublicAccessPolicy::new()`, `.with_default_public(bool)`, `.with_public_capabilities(...)`, `.with_public_patterns(...)`, `.with_private_patterns(...)`). Resolved via matcher specificity; equal-specificity ties resolve fail-closed to **private**.
- `TenantPolicy<C = String, R = NoBuiltinRoles>`: constructed via `TenantPolicy::new(id)` with `.with_group(...)`, `.with_groups(...)`, `.with_member(...)`, `.with_members(...)`, `.with_scopes(...)`, `.with_public_access(...)`. Tenant-local groups are strictly isolated per tenant and cannot collide with global group names.
- `AuthorizationDecision<C>`: `{ capabilities: HashSet<C>, sources: Vec<String> }`.
- `EffectiveAccessReport<C>`: `{ public_access: bool, public_capabilities: HashSet<C>, users: HashMap<String, HashSet<C>>, groups: HashMap<String, HashSet<C>>, service_accounts: HashMap<String, HashSet<C>> }`.

#### `AuthorizationPolicy<C = String, R = NoBuiltinRoles>`
All fields are private; policies can only be constructed via `build()`, guaranteeing `validate()` has passed.

- **Builders**:
  - `AuthorizationPolicy::dynamic_builder(all_capabilities)` — zero-turbofish builder for `String` capabilities & custom/inline roles.
  - `AuthorizationPolicy::builder(all_capabilities)` — generic builder for typed `C` and `R` enums.
  - Builder methods: `.with_resource_matcher(Arc<dyn ResourceMatcher>)`, `.with_group(...)`, `.with_groups(...)`, `.with_custom_role(name, caps)`, `.with_default_tenant(...)`, `.with_tenant(...)`, `.with_tenants(...)`, `.build() -> Result<AuthorizationPolicy<C, R>, PolicyValidationError>`.
- **Startup Validation (`PolicyValidationError`)**:
  - `EmptyTenantId`, `DuplicateTenantId(String)`, `EmptyGroupName`, `DuplicateGroupName(String)`, `GroupNameCollision { tenant, group }`, `InvalidGroupMember { group }`, `DuplicateCustomRole(String)`, `AmbiguousMemberTarget { tenant }`, `UnknownGroup { tenant, group }`, `UnknownCustomRole { tenant, role }`, `UnknownCapability { context, capability }`, `EmptyScope { tenant }`, `InvalidResourcePattern { tenant, pattern, reason }`.
- **Point Evaluation Methods** (all accept `principal: impl Into<Principal<'_>>`, so `&AuthenticatedUser`, `Principal::Anonymous`, and `Principal::ServiceAccount` all work seamlessly):
  - `authorize(&self, principal, tenant: Option<&TenantId>, resource: &str, scope: Option<&str>, action: &A) -> Result<AuthorizationDecision<C>, SecurityError>` — evaluates permissions and emits an audit event on allow or deny.
  - `check_permission(&self, principal, tenant, resource, scope, action) -> Result<(), SecurityError>` — convenience wrapper over `authorize`.
  - `resolve_capabilities(&self, principal, tenant, resource, scope) -> Result<AuthorizationDecision<C>, SecurityError>` — computes effective capabilities without emitting an audit event.
  - `check_resource_access_any_scope(&self, principal, tenant, resource, action) -> Result<(), SecurityError>` — checks if the principal has `action` on `resource` in *any* scope of the tenant (use before returning `404 Not Found` to eliminate resource-existence oracles).
- **Query & Introspection APIs**:
  - `intersect_capabilities(&self, principal, tenant, requests: &[(S, HashSet<C>)], scope) -> Vec<(String, HashSet<C>)>` — computes `granted ⊆ requested ∩ policy` for OAuth2 / OCI `/token` scope downscoping (returns only non-empty grants; callers should bound `requests.len()` on untrusted endpoints).
  - `filter_accessible(&self, principal, tenant, resources: impl IntoIterator<Item = &'a str>, required: &A, scope) -> Vec<&'a str>` — batch filters resources using the exact same predicate as `authorize` without per-item audit spam (ideal for `/v2/_catalog`, `ListBuckets`).
  - `who_can_access(&self, tenant, resource: &str, scope) -> Result<EffectiveAccessReport<C>, SecurityError>` — Admin-only reverse-lookup introspection returning all effective user/group/service-account/public capabilities on a concrete `resource` (callers **must** authorize the requesting admin first; global `SystemRole::Admin` identities are not enumerated).
- **Single-Tenant Helpers** (`tenant = None, scope = None`):
  - `authorize_default`, `check_permission_default`, `resolve_capabilities_default`, `intersect_capabilities_default`, `filter_accessible_default`, `who_can_access_default`.
- **Live Hot-Reload (`PolicyStore<C = String, R = NoBuiltinRoles>`)**:
  - Cheaply `Clone`-able thread-safe wrapper (`PolicyStore::new(policy)`, `.load() -> Arc<AuthorizationPolicy<C, R>>`, `.replace(policy)`) with lock-free snapshot reads and poison recovery.
- **Read-Only Introspection**: `.groups()`, `.groups_for_tenant(tenant)`, `.custom_roles()`, `.all_capabilities()`, `.resource_matcher()`, `.tenant_policy(tenant)`, `.scopes_for_tenant(tenant)`, `.tenant_ids()`.
- **Utilities**: `glob_match(pattern, text) -> bool`, `format_capabilities(&HashSet<C>) -> String`.

#### Authorization Semantics (Fail-Closed)
1. **Runtime resource validation**: Malformed resources failing `ResourceMatcher::is_valid_resource(resource)` return `AccessDenied` before any rule or `PublicAccessPolicy::default_public` is evaluated.
2. Unknown `tenant` → `AccessDenied` (even for `SystemRole::Admin`).
3. `SystemRole::Admin` receives `all_capabilities` for valid tenants (bypassing scopes and member rules).
4. **Scope enforcement**:
   - If `tenant.scopes` is non-empty, callers **must** supply `Some(scope)` matching a configured scope (`None` is denied, including for public/anonymous access).
   - If `scope` is `Some(s)` and `s` is not in `tenant.scopes`, denied.
5. **Principal isolation**: `ServiceAccount` matches only `service_account` rules; `User` matches only `user`/`group` rules; `Anonymous` matches only `PublicAccessPolicy`.
6. **Deny-overrides-allow**:
   - If *any* matching rule for an authenticated principal has a `resource_deny` matching `resource`, access is immediately denied.
   - `PublicAccessPolicy` (when matched) contributes baseline capabilities *before* `capabilities_deny` is subtracted.
   - Effective capabilities are the union of public baseline + role capabilities + `capabilities_add`, minus `capabilities_deny`. Zero matching sources → `AccessDenied`.

---

### 3.3 Host-Based Tenancy (`tenant_authz::tenancy`)

| Type / Function | Description |
| :--- | :--- |
| `HostHeaders<'a>` | `{ forwarded: Option<&'a str>, x_forwarded_host: Option<&'a str>, host: Option<&'a str> }`. Callers must reject duplicate `Host` headers and pass the rightmost (last) `Forwarded` / `X-Forwarded-Host` header. |
| `TenantRoutingRule` | `{ host: String, tenant: String }`. Use `"*"` as the last rule for a catch-all tenant. |
| `ForwardedHeaderTrust` | `None` (**default**, `Host` only), `XForwardedHostOnly`, `ForwardedOnly`, `BothMustAgree` (fails closed if both headers are present and disagree). |
| `TenantResolver` | `disabled()`, `new(rules, valid_tenants)`, `try_new(rules, valid_tenants)` (recommended—validates rules fail-fast), `.validate()`, `.with_forwarded_header_trust(...)`, `.with_trust_forwarded_headers(bool)` (`true` → `BothMustAgree`), `.is_enabled()`, `.trust_forwarded_headers()`, `.forwarded_header_trust()`, `.resolve(&HostHeaders) -> Result<Option<TenantId>, TenantResolutionError>`. |
| Standalone functions | `resolve_tenant_id(headers, rules, trust_forwarded_headers) -> Option<String>`, `resolve_tenant_id_with_trust(headers, rules, trust) -> Option<String>`. |
| `TenantResolutionError` | `UnknownHost`, `MissingTenantDefinition(String)`, `InvalidRoutingRuleHost(String)`, `DuplicateRoutingRuleHost(String)`, `ShadowedCatchAllRule`. |

#### Host Parsing & Normalization Guarantees
- Quote-aware RFC 7239 `Forwarded` parser taking the rightmost hop, case-insensitive `host=`, rejecting duplicate or empty `host=`.
- Rejects commas in `Host`, non-numeric ports, empty brackets `[]`, whitespace/control chars, `/`, `@`, `\`, `?`, `#`, and `..` (malformed hosts never fall into `*`).
- Strips a single trailing FQDN dot (`dev.example.com.` → `dev.example.com`) and port numbers before matching.

---

### 3.4 Authentication & Replay Protection (`tenant_authz::authn`)

| Type / Trait | Description |
| :--- | :--- |
| `AuthRequest<'a>` | Transport-agnostic request metadata: `AuthRequest::new(method, path, query, headers: Vec<(String, String)>)`; case-insensitive lookup helpers `.header(name) -> Option<&str>` and `.header_values(name) -> Vec<&str>`. |
| `CredentialRecord` | `{ principal: AuthenticatedPrincipal, secret_key: SecretString }`. Constructors: `CredentialRecord::user(username, system_role, secret_key)` and `CredentialRecord::service_account(name, secret_key)`. |
| `CredentialStore` | Thread-safe, hot-reloadable store (`new`, `resolve_by_access_key`, `replace_all` with poison recovery, `is_empty`). |
| `CredentialLoader` | Trait (`fn load(&self) -> Result<HashMap<String, CredentialRecord>, CredentialLoadError>`). Implement for Vault, DB, KMS, or use `YamlCredentialLoader`. |
| `CredentialLoadError` | `#[non_exhaustive]` enum: `Io(String)`, `Parse(String)`, `DuplicateAccessKey(String)`. |
| `SignatureVerifier` | Trait (`verify_header`, `verify_presigned`). Implement for custom auth schemes or use `SigV4Verifier`. |
| `AuthVerifyError` | `#[non_exhaustive]` enum returned by `SignatureVerifier`: `RequestTimeTooSkewed`, `RequestExpired`, `AuthorizationQueryParametersError`, `MalformedHeader(String)`, `SignatureMismatch`. |
| `ReplayProtector` | Optional trait (`fn check_and_record(&self, fingerprint: &str, ttl_seconds: u64) -> Result<(), SecurityError>`). |
| `InMemoryReplayCache` | Bounded single-node `ReplayProtector` (`InMemoryReplayCache::new(max_entries)`). Purges expired entries lazily and fails closed (`ReplayDetected`) when full. |
| `AuthSettings` | Secure defaults: `allow_unsigned_payload: false`, `allow_presigned_urls: false`, `mask_unknown_access_key: true`. Under `feature = "test-bypass"`, also exposes `enable_test_bypass: bool` and `users: HashMap<String, SystemRole>`. |
| `AuthService` | Facade: `AuthService::new(verifier, credentials, settings)`, `.with_replay_protector(Arc<dyn ReplayProtector>)`, `.authenticate_principal(&AuthRequest) -> Result<AuthenticatedPrincipal, SecurityError>`, and user-only `.authenticate(&AuthRequest) -> Result<AuthenticatedUser, SecurityError>` (fails closed with `AccessDenied` on `ServiceAccount` credentials after verifying signature). |
| Standalone functions | `authenticate_request_principal(req, verifier, settings, credentials) -> Result<AuthenticatedPrincipal, SecurityError>` and `authenticate_request(...) -> Result<AuthenticatedUser, SecurityError>` (do not run `ReplayProtector`; prefer `AuthService`). |

#### Security Guarantees in `AuthService` / `authenticate_request`
- Rejects duplicate `Authorization` and `x-amz-content-sha256` headers.
- When `allow_unsigned_payload == false`, requires `x-amz-content-sha256` to be a valid 64-char hex SHA-256 digest (rejects `"UNSIGNED-PAYLOAD"`).
- When `allow_presigned_urls == false`, rejects presigned query-string authentication.
- When `mask_unknown_access_key == true`, unknown access keys execute a dummy verification and propagate the same error path/timing as known keys (eliminating access-key enumeration).
- When a `ReplayProtector` is attached, replays are blocked for the full ±15 min skew window (`1800s` for header auth; `expires + 900s` for presigned URLs), with strict percent-decoding of query keys and fail-closed behavior if no fingerprint can be extracted.

---

### 3.5 Optional Adapters

#### `SigV4Verifier` (`feature = "sigv4"`, `tenant_authz::sigv4`)
- `SigV4Verifier::new(region, service)` — enforces explicit AWS region and service.
- `SigV4Verifier::any_region(service)` — accepts any region string in credential scope (useful for S3 clients like `s3cmd`).
- Direct verification methods (also exposed via `SignatureVerifier`): `.verify(&self, req, payload_hash, secret_access_key)` and `.verify_presigned_query(&self, req, secret_access_key)`. `ParsedAuthHeader` is also publicly exported.
- Security properties: constant-time HMAC-SHA256 comparison, zero expected-signature disclosure, `Zeroizing` key derivation, mandatory `host` and active date header (`x-amz-date` or `date`) in `SignedHeaders`, ±15 min clock-skew window, `1..=604_800` checked presigned expiry, strict RFC 3986 path & query decoding (splits `/` before decoding, rejects truncated `%` and invalid UTF-8, preserves `+`), rejects duplicate headers/directives/signed headers/presigned params and unknown directives.

#### `YamlCredentialLoader` (`feature = "yaml"`, `tenant_authz::yaml`)
- `YamlCredentialLoader::new(path: PathBuf, user_roles: HashMap<String, SystemRole>)`, `.with_service_accounts(impl IntoIterator<Item = String>)`, `.path() -> &Path`.
- Pure safe Rust (`yaml-rust2`), 16 MiB read limit, `Zeroizing` raw/UTF-8 load buffers, FD-based Unix `0600` permission warning, strict `username` vs `service_account` key exclusivity, rejects empty/control-char principal names, empty `access_key`/`secret_key`, missing/non-string fields, and duplicate `access_key`.
- Expected YAML schema:
  ```yaml
  credentials:
    - username: alice
      access_key: AKIAEXAMPLE123
      secret_key: strong-random-secret
    - service_account: ci-bot
      access_key: SAEXAMPLE456
      secret_key: strong-bot-secret
  ```

---

### 3.6 Audit Logging (`tenant_authz::audit`)
- `log_audit_decision(username, tenant_id, resource, scope, action, decision, role, reason)` — called automatically by `AuthorizationPolicy::authorize` and `check_resource_access_any_scope` (on deny). Emits structured `tracing::info!` under `target: "audit"` with `Debug`-escaped fields when `feature = "audit"` is enabled; compiles to a no-op otherwise.
- `log_test_bypass_authn(username)` (`feature = "test-bypass"`) — emits `tracing::warn!` under `target: "audit"` whenever `TEST_BYPASS:` authenticates a request.

---

### 3.7 Errors (`tenant_authz::error::SecurityError`)

`#[non_exhaustive]` enum—always include a wildcard `_` arm when matching:
- `AccessDenied`
- `InvalidAccessKeyId`
- `MissingAuthorization`
- `MalformedAuthorization`
- `SignatureDoesNotMatch`
- `RequestTimeTooSkewed`
- `RequestExpired`
- `ReplayDetected`
- `AuthorizationQueryParametersError`
- `InvalidRequest(String)`
- `ConfigurationError(String)`

---

## 4. Integration Examples

### 4.1 Minimal Non-S3 REST API (Dynamic String Capabilities + Replay Protection)
```rust
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tenant_authz::authn::{AuthRequest, AuthService, AuthSettings, CredentialRecord, CredentialStore};
use tenant_authz::prelude::*;
use tenant_authz::sigv4::SigV4Verifier;

// 1. Build validated authorization policy
let policy = AuthorizationPolicy::dynamic_builder([
    "invoices:read".to_string(),
    "invoices:create".to_string(),
])
.with_custom_role("billing-reader", ["invoices:read".to_string()])
.with_tenant(
    TenantPolicy::new("acme")
        .with_scopes(["eu-west".to_string()])
        .with_member(
            MemberRule::user("alice", RoleAssignment::Custom("billing-reader".into()))
                .with_resource_allow(["inv-*".into()])
                .with_resource_deny(["inv-internal-*".into()]),
        ),
)
.build()?;

// 2. Build validated host-based tenant resolver (behind an X-Forwarded-Host proxy)
let tenancy = TenantResolver::try_new(
    vec![TenantRoutingRule {
        host: "acme.api.example.com".into(),
        tenant: "acme".into(),
    }],
    HashSet::from(["acme".into()]),
)?
.with_forwarded_header_trust(ForwardedHeaderTrust::XForwardedHostOnly);

// 3. Build AuthService with secure defaults + single-node replay cache
let creds = CredentialStore::new(HashMap::from([(
    "AKIA_ACME_1".into(),
    CredentialRecord::user("alice", SystemRole::User, SecretString::new("strong-random-secret")),
)]));
let auth = AuthService::new(
    Arc::new(SigV4Verifier::new("eu-west-1", "billing")),
    creds,
    AuthSettings::default(), // strict: body hash required, no presigned URLs, unknown keys masked
)
.with_replay_protector(Arc::new(InMemoryReplayCache::new(100_000)));
```

### 4.2 Single-Tenant OCI Registry / Hierarchical Namespaces (`PathSegmentMatcher` + `PublicAccessPolicy` + `PolicyStore`)
```rust
use std::collections::HashSet;
use std::sync::Arc;
use tenant_authz::prelude::*;

let policy = AuthorizationPolicy::dynamic_builder([
    "pull".to_string(),
    "push".to_string(),
    "delete".to_string(),
])
.with_resource_matcher(Arc::new(PathSegmentMatcher))
.with_default_tenant(
    TenantPolicy::new("default")
        .with_public_access(
            PublicAccessPolicy::new()
                .with_public_capabilities(["pull".to_string()])
                .with_public_patterns(["library/".into()])
                .with_private_patterns(["library/internal".into()]),
        )
        .with_member(
            MemberRule::service_account_grants("ci-bot", ["pull".to_string(), "push".to_string()])
                .with_resource_allow(["acme/".into()]),
        ),
)
.build()?;

let store = PolicyStore::new(policy);
let snap = store.load(); // cheap lock-free Arc snapshot per request

// Anonymous pull on public repo
snap.check_permission_default(Principal::Anonymous, "library/alpine", &"pull".to_string())?;
// OAuth2 /token scope downscoping
let granted = snap.intersect_capabilities_default(
    Principal::service_account("ci-bot"),
    &[("acme/app", HashSet::from(["pull".into(), "delete".into()]))],
);
// Catalog listing filter
let visible = snap.filter_accessible_default(
    Principal::Anonymous,
    ["library/alpine", "library/internal", "acme/app"],
    &"pull".to_string(),
);
```

### 4.3 Strongly-Typed Domain Enums (Recommended for Larger Services)
Implement `CapabilityKey`, `RoleBundle<MyCapability>`, and `RequiredCapability<MyCapability>` on your own `Capability`, `PredefinedRole`, and `Action` enums, then construct `AuthorizationPolicy::<MyCapability, MyRole>::builder(all_caps)` so invalid capability strings are impossible at compile time.

---

## 5. Gap & Fit Assessment Matrix (For Evaluating Other Use Cases)

Use this table to decide whether `tenant-authz` fits your service as-is or where you will need companion components:

| Requirement / Use Case | Built-In Support | Gap / Integration Notes |
| :--- | :---: | :--- |
| **Multi-tenant RBAC + glob or path-segment matching** | **Full** | Supports users, groups, service accounts, builtin/custom/inline roles, capability add/deny, `GlobMatcher`, `PathSegmentMatcher`, or custom `ResourceMatcher`. |
| **Public / anonymous read access with longest-prefix private overrides** | **Full** | `PublicAccessPolicy` + `Principal::Anonymous` with fail-closed tie-breaking and runtime resource validation. |
| **OAuth2 / OCI `/token` scope intersection, catalog filtering, Admin UI reverse-lookup** | **Full** | `intersect_capabilities`, `filter_accessible`, and `who_can_access`. |
| **Zero-restart policy hot-reload** | **Full** | `PolicyStore<C, R>` with lock-free `Arc` snapshots and atomic `replace()`. |
| **Sub-tenant isolation (pools / regions / namespaces)** | **Full** | Fail-closed `scopes` enforcement per tenant (`None` denied when scopes exist). |
| **AWS SigV4 HMAC authentication** | **Full** (`sigv4`) | Header & presigned URL verification. **Note**: caller must still hash the HTTP body and verify it equals `x-amz-content-sha256` if body integrity is required. |
| **OAuth2 / OIDC / JWT / mTLS / Session Cookies** | **Not built-in** | `AuthorizationPolicy` and `TenantResolver` are authn-agnostic: authenticate via your JWT/OIDC/mTLS middleware, construct `Principal::user(...)` / `Principal::service_account(...)`, and pass directly to `policy.authorize(...)`. |
| **Distributed (multi-node) replay protection** | **Port only** | `InMemoryReplayCache` is single-node. For multi-node clusters, implement `ReplayProtector` backed by Redis/Valkey `SET key 1 NX EX ttl`. |
| **Hierarchical / nested groups (group-in-group)** | **Not built-in** | `GroupDefinition` maps group name → flat `Vec<String>` usernames. Flatten LDAP/IdP nested groups before constructing `AuthorizationPolicy`. |
| **ABAC / dynamic request attributes (IP, time-of-day, resource owner tags)** | **Not built-in** | Authorization evaluates `(principal, tenant, resource, scope, action)`. Evaluate IP/time/tag conditions in an outer policy layer if needed. |
| **Per-tenant admin role** | **Partial** | `SystemRole::Admin` is **global** across all valid tenants. For tenant-scoped admins, define a role with all tenant capabilities and assign it only inside that tenant's `TenantPolicy`. |
| **Rate limiting & TLS termination** | **Out of scope** | Enforce TLS in front of `tenant-authz` (mandatory for SigV4) and rate-limit authentication endpoints at the HTTP/proxy layer. |
| **OS-level memory/core-dump protection** | **Deployment** | Secrets are zeroized on drop, but services handling high-value keys should also set `RLIMIT_CORE=0` / `PR_SET_DUMPABLE=0`. |
