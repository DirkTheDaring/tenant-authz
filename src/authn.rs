use crate::error::SecurityError;
use crate::identity::{AuthenticatedPrincipal, AuthenticatedUser, SecretString, SystemRole};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Stored credential record associated with an access key ID.
#[derive(Debug, Clone)]
pub struct CredentialRecord {
    pub principal: AuthenticatedPrincipal,
    pub secret_key: SecretString,
}

impl CredentialRecord {
    pub fn user(
        username: impl Into<String>,
        system_role: SystemRole,
        secret_key: SecretString,
    ) -> Self {
        Self {
            principal: AuthenticatedPrincipal::user(username, system_role),
            secret_key,
        }
    }

    pub fn service_account(name: impl Into<String>, secret_key: SecretString) -> Self {
        Self {
            principal: AuthenticatedPrincipal::service_account(name),
            secret_key,
        }
    }
}

/// Thread-safe, hot-reloadable in-memory credential store.
#[derive(Clone, Default)]
pub struct CredentialStore {
    inner: Arc<RwLock<HashMap<String, CredentialRecord>>>,
}

impl CredentialStore {
    pub fn new(map: HashMap<String, CredentialRecord>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(map)),
        }
    }

    /// Resolves a credential by access key. Fails closed (`None`) if the lock is poisoned.
    pub fn resolve_by_access_key(&self, access_key: &str) -> Option<CredentialRecord> {
        let guard = self.inner.read().ok()?;
        guard.get(access_key).cloned()
    }

    /// Atomically replaces all credentials. Recovers a poisoned lock so credential rotation
    /// and revocation never silently fail.
    pub fn replace_all(&self, map: HashMap<String, CredentialRecord>) {
        let mut guard = match self.inner.write() {
            Ok(g) => g,
            Err(poisoned) => {
                #[cfg(feature = "audit")]
                tracing::error!("CredentialStore RwLock was poisoned; recovering for atomic swap");
                poisoned.into_inner()
            }
        };
        *guard = map;
    }

    pub fn is_empty(&self) -> bool {
        self.inner.read().map(|g| g.is_empty()).unwrap_or(true)
    }
}

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum CredentialLoadError {
    #[error("Failed to read credentials source: {0}")]
    Io(String),

    #[error("Failed to parse credentials: {0}")]
    Parse(String),

    #[error("Duplicate access_key '{0}' found in credentials source")]
    DuplicateAccessKey(String),
}

pub trait CredentialLoader: Send + Sync + 'static {
    fn load(&self) -> Result<HashMap<String, CredentialRecord>, CredentialLoadError>;
}

/// Transport-agnostic HTTP request metadata for signature verification.
#[derive(Debug, Clone)]
pub struct AuthRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub headers: Vec<(String, String)>,
}

impl<'a> AuthRequest<'a> {
    pub fn new(
        method: &'a str,
        path: &'a str,
        query: Option<&'a str>,
        headers: Vec<(String, String)>,
    ) -> Self {
        Self {
            method,
            path,
            query,
            headers,
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn header_values(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthVerifyError {
    #[error("The difference between the request time and the current time is too large.")]
    RequestTimeTooSkewed,

    #[error("Request has expired")]
    RequestExpired,

    #[error("The query parameters provided are not valid for this request.")]
    AuthorizationQueryParametersError,

    #[error("Malformed authorization header: {0}")]
    MalformedHeader(String),

    #[error("Signature mismatch")]
    SignatureMismatch,
}

pub trait SignatureVerifier: Send + Sync + 'static {
    fn verify_header(
        &self,
        req: &AuthRequest<'_>,
        payload_hash: &str,
        secret_access_key: &str,
    ) -> Result<(), AuthVerifyError>;

    fn verify_presigned(
        &self,
        req: &AuthRequest<'_>,
        secret_access_key: &str,
    ) -> Result<(), AuthVerifyError>;
}

/// Optional replay-protection port for non-idempotent APIs that require single-use
/// semantics within the SigV4 validity window.
///
/// Implementations may be in-memory (`InMemoryReplayCache`) or distributed (e.g. Redis/Valkey).
pub trait ReplayProtector: Send + Sync + 'static {
    /// Atomically checks whether `fingerprint` has already been seen; if not, records it for
    /// `ttl_seconds` and returns `Ok(())`. Returns `Err(SecurityError::ReplayDetected)` on replay.
    fn check_and_record(&self, fingerprint: &str, ttl_seconds: u64) -> Result<(), SecurityError>;
}

/// Bounded in-memory replay cache suitable for single-node deployments.
///
/// Purges expired entries lazily when capacity is reached, and fails closed
/// (`SecurityError::ReplayDetected`) if the cache remains at capacity to prevent memory DoS.
#[derive(Clone)]
pub struct InMemoryReplayCache {
    max_entries: usize,
    entries: Arc<Mutex<HashMap<String, Instant>>>,
}

impl InMemoryReplayCache {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl ReplayProtector for InMemoryReplayCache {
    fn check_and_record(&self, fingerprint: &str, ttl_seconds: u64) -> Result<(), SecurityError> {
        let now = Instant::now();
        let mut guard = match self.entries.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        if let Some(&expires_at) = guard.get(fingerprint) {
            if expires_at > now {
                return Err(SecurityError::ReplayDetected);
            }
            guard.remove(fingerprint);
        }

        if guard.len() >= self.max_entries {
            guard.retain(|_, exp| *exp > now);
            if guard.len() >= self.max_entries {
                return Err(SecurityError::ReplayDetected);
            }
        }

        let expires_at = now
            .checked_add(Duration::from_secs(ttl_seconds.max(1)))
            .unwrap_or(now);
        guard.insert(fingerprint.to_string(), expires_at);
        Ok(())
    }
}

/// Authentication settings resolved once at startup by the composition root.
#[derive(Debug, Clone)]
pub struct AuthSettings {
    /// Whether requests omitting `x-amz-content-sha256` may fall back to `"UNSIGNED-PAYLOAD"`
    /// (and whether literal `"UNSIGNED-PAYLOAD"` headers are accepted).
    /// Defaults to `false` (secure-by-default) so non-S3 APIs do not silently skip body signing.
    pub allow_unsigned_payload: bool,
    /// Whether SigV4 presigned query-string authentication (`?X-Amz-Algorithm=...`) is permitted.
    /// Defaults to `false` (secure-by-default) because presigned URLs always use `UNSIGNED-PAYLOAD`
    /// and cannot protect request bodies. Enable explicitly for S3/download APIs that need them.
    pub allow_presigned_urls: bool,
    /// Whether unknown access key IDs are masked by running a dummy verification and returning
    /// `SecurityError::SignatureDoesNotMatch` (eliminating access-key-ID error and timing oracles).
    /// Defaults to `true` (secure-by-default). S3 servers should set `false` for AWS S3 error compatibility.
    pub mask_unknown_access_key: bool,
    #[cfg(feature = "test-bypass")]
    pub enable_test_bypass: bool,
    #[cfg(feature = "test-bypass")]
    pub users: HashMap<String, SystemRole>,
}

impl Default for AuthSettings {
    fn default() -> Self {
        Self {
            allow_unsigned_payload: false,
            allow_presigned_urls: false,
            mask_unknown_access_key: true,
            #[cfg(feature = "test-bypass")]
            enable_test_bypass: false,
            #[cfg(feature = "test-bypass")]
            users: HashMap::new(),
        }
    }
}

/// Application facade for authenticating incoming requests.
#[derive(Clone)]
pub struct AuthService {
    verifier: Arc<dyn SignatureVerifier>,
    credentials: CredentialStore,
    settings: AuthSettings,
    replay_protector: Option<Arc<dyn ReplayProtector>>,
}

impl AuthService {
    pub fn new(
        verifier: Arc<dyn SignatureVerifier>,
        credentials: CredentialStore,
        settings: AuthSettings,
    ) -> Self {
        Self {
            verifier,
            credentials,
            settings,
            replay_protector: None,
        }
    }

    /// Attaches an optional replay protector checked after signature verification succeeds.
    pub fn with_replay_protector(mut self, protector: Arc<dyn ReplayProtector>) -> Self {
        self.replay_protector = Some(protector);
        self
    }

    /// Authenticates an incoming request as an `AuthenticatedPrincipal` (`User` or `ServiceAccount`),
    /// enforcing optional `ReplayProtector` checks after signature verification succeeds.
    pub fn authenticate_principal(
        &self,
        req: &AuthRequest<'_>,
    ) -> Result<AuthenticatedPrincipal, SecurityError> {
        let principal = authenticate_request_principal(
            req,
            self.verifier.as_ref(),
            &self.settings,
            &self.credentials,
        )?;

        if let Some(rp) = &self.replay_protector {
            let (fingerprint, ttl_seconds) =
                extract_replay_fingerprint(req).ok_or(SecurityError::ReplayDetected)?;
            rp.check_and_record(&fingerprint, ttl_seconds)?;
        }

        Ok(principal)
    }

    /// Authenticates an incoming request expecting a human `AuthenticatedUser`.
    ///
    /// Security invariant: full signature verification runs *before* checking principal kind
    /// (zero credential-kind oracle on invalid signatures). If a valid `ServiceAccount`
    /// credential hits this user-only entrypoint, it fails closed with `AccessDenied`.
    pub fn authenticate(&self, req: &AuthRequest<'_>) -> Result<AuthenticatedUser, SecurityError> {
        self.authenticate_principal(req)?
            .into_user()
            .ok_or(SecurityError::AccessDenied)
    }
}

/// Dummy secret key used when `mask_unknown_access_key` is enabled so unknown access keys
/// execute the same verification work as valid keys before failing with `SignatureDoesNotMatch`.
const DUMMY_SECRET_KEY: &str = "tenant-authz-dummy-secret-key-for-constant-time-masking";

/// Authenticates an incoming request as an `AuthenticatedPrincipal` (`User` or `ServiceAccount`).
pub fn authenticate_request_principal(
    req: &AuthRequest<'_>,
    verifier: &dyn SignatureVerifier,
    settings: &AuthSettings,
    credentials: &CredentialStore,
) -> Result<AuthenticatedPrincipal, SecurityError> {
    if req.header_values("authorization").len() > 1 {
        return Err(SecurityError::MalformedAuthorization);
    }

    let auth_header_val = match req.header("authorization") {
        Some(v) => v,
        None => {
            if settings.allow_presigned_urls {
                if let Some(access_key_id) = extract_access_key_id_from_presigned_query(req.query) {
                    let record = match credentials.resolve_by_access_key(&access_key_id) {
                        Some(r) => r,
                        None if settings.mask_unknown_access_key => {
                            return match verifier.verify_presigned(req, DUMMY_SECRET_KEY) {
                                Ok(()) => Err(SecurityError::SignatureDoesNotMatch),
                                Err(e) => Err(map_verify_error(e)),
                            };
                        }
                        None => return Err(SecurityError::InvalidAccessKeyId),
                    };

                    verifier
                        .verify_presigned(req, record.secret_key.expose_secret())
                        .map_err(map_verify_error)?;

                    return Ok(record.principal);
                }

                if has_presigned_query_params(req.query) {
                    return Err(SecurityError::AuthorizationQueryParametersError);
                }
            }

            return Err(SecurityError::MissingAuthorization);
        }
    };

    #[cfg(feature = "test-bypass")]
    if let Some(raw_id) = auth_header_val.strip_prefix("TEST_BYPASS:") {
        if settings.enable_test_bypass {
            let access_key_id = raw_id.trim().to_string();

            if let Some(record) = credentials.resolve_by_access_key(&access_key_id) {
                let audit_label = record.principal.as_principal().audit_label();
                crate::audit::log_test_bypass_authn(&audit_label);
                return Ok(record.principal);
            }

            if let Some(&role) = settings.users.get(&access_key_id) {
                crate::audit::log_test_bypass_authn(&access_key_id);
                return Ok(AuthenticatedPrincipal::user(access_key_id, role));
            }

            return Err(SecurityError::InvalidAccessKeyId);
        }
    }

    let access_key_id =
        extract_access_key_id(auth_header_val).ok_or(SecurityError::MalformedAuthorization)?;

    if req.header_values("x-amz-content-sha256").len() > 1 {
        return Err(SecurityError::MalformedAuthorization);
    }

    let payload_hash = match req.header("x-amz-content-sha256") {
        Some(h) if !settings.allow_unsigned_payload => {
            if !is_valid_sha256_hex(h) {
                return Err(SecurityError::MalformedAuthorization);
            }
            h
        }
        Some(h) => h,
        None if settings.allow_unsigned_payload => "UNSIGNED-PAYLOAD",
        None => return Err(SecurityError::MalformedAuthorization),
    };

    let record = match credentials.resolve_by_access_key(&access_key_id) {
        Some(r) => r,
        None if settings.mask_unknown_access_key => {
            return match verifier.verify_header(req, payload_hash, DUMMY_SECRET_KEY) {
                Ok(()) => Err(SecurityError::SignatureDoesNotMatch),
                Err(e) => Err(map_verify_error(e)),
            };
        }
        None => return Err(SecurityError::InvalidAccessKeyId),
    };

    verifier
        .verify_header(req, payload_hash, record.secret_key.expose_secret())
        .map_err(map_verify_error)?;

    Ok(record.principal)
}

/// Authenticates an incoming request expecting a human `AuthenticatedUser`
/// (fails closed with `AccessDenied` if a valid `ServiceAccount` credential is presented).
pub fn authenticate_request(
    req: &AuthRequest<'_>,
    verifier: &dyn SignatureVerifier,
    settings: &AuthSettings,
    credentials: &CredentialStore,
) -> Result<AuthenticatedUser, SecurityError> {
    authenticate_request_principal(req, verifier, settings, credentials)?
        .into_user()
        .ok_or(SecurityError::AccessDenied)
}

fn extract_replay_fingerprint(req: &AuthRequest<'_>) -> Option<(String, u64)> {
    // SigV4 accepts ±15 min clock skew, so a request signed at `now + 15m` remains valid
    // for up to 30 minutes (`2 * MAX_SKEW_SECONDS`). Presigned URLs signed at `now + 15m`
    // remain valid for `X-Amz-Expires + MAX_SKEW_SECONDS`.
    const MAX_SKEW_SECONDS: u64 = 15 * 60;
    const HEADER_REPLAY_TTL_SECONDS: u64 = 2 * MAX_SKEW_SECONDS;
    const MAX_PRESIGNED_EXPIRES_SECONDS: u64 = 7 * 24 * 60 * 60;

    if let Some(auth) = req.header("authorization") {
        if let Some(rest) = auth.strip_prefix("AWS4-HMAC-SHA256 ") {
            for part in rest.split(',') {
                if let Some(sig) = part.trim().strip_prefix("Signature=") {
                    if !sig.is_empty() {
                        return Some((
                            format!("hdr:{}", sig.to_ascii_lowercase()),
                            HEADER_REPLAY_TTL_SECONDS,
                        ));
                    }
                }
            }
        }
        return None;
    }

    let query = req.query?;
    let mut sig: Option<String> = None;
    let mut expires: u64 = MAX_SKEW_SECONDS;
    for pair in query.split('&') {
        let Some((raw_k, raw_v)) = pair.split_once('=') else {
            continue;
        };
        let k = percent_decode_strict_basic(raw_k)?;
        let v = percent_decode_strict_basic(raw_v)?;
        if k.eq_ignore_ascii_case("x-amz-signature") {
            if !v.is_empty() {
                sig = Some(v.to_ascii_lowercase());
            }
        } else if k.eq_ignore_ascii_case("x-amz-expires") {
            if let Ok(parsed) = v.parse::<u64>() {
                expires = parsed.clamp(1, MAX_PRESIGNED_EXPIRES_SECONDS);
            }
        }
    }
    sig.map(|s| (format!("q:{}", s), expires + MAX_SKEW_SECONDS))
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn map_verify_error(err: AuthVerifyError) -> SecurityError {
    match err {
        AuthVerifyError::RequestTimeTooSkewed => SecurityError::RequestTimeTooSkewed,
        AuthVerifyError::RequestExpired => SecurityError::RequestExpired,
        AuthVerifyError::AuthorizationQueryParametersError => {
            SecurityError::AuthorizationQueryParametersError
        }
        AuthVerifyError::MalformedHeader(_) => SecurityError::SignatureDoesNotMatch,
        AuthVerifyError::SignatureMismatch => SecurityError::SignatureDoesNotMatch,
    }
}

fn has_presigned_query_params(query: Option<&str>) -> bool {
    let Some(query) = query else {
        return false;
    };
    query.split('&').any(|pair| {
        let key = pair.split('=').next().unwrap_or("");
        key.eq_ignore_ascii_case("x-amz-algorithm") || key.eq_ignore_ascii_case("x-amz-signature")
    })
}

fn extract_access_key_id_from_presigned_query(query: Option<&str>) -> Option<String> {
    let query = query?;
    let mut found: Option<String> = None;
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k.eq_ignore_ascii_case("X-Amz-Credential") {
            // Reject duplicate X-Amz-Credential parameters before credential lookup.
            if found.is_some() {
                return None;
            }
            let decoded = percent_decode_strict_basic(v)?;
            let first = decoded.split('/').next()?;
            if first.is_empty() {
                return None;
            }
            found = Some(first.to_string());
        }
    }
    found
}

fn percent_decode_strict_basic(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn extract_access_key_id(header: &str) -> Option<String> {
    let rest = header.strip_prefix("AWS4-HMAC-SHA256 ")?;
    let mut found: Option<String> = None;
    for part in rest.split(',') {
        let part = part.trim();
        if let Some(val) = part.strip_prefix("Credential=") {
            // Reject duplicate Credential= directives to prevent parser differentials.
            if found.is_some() {
                return None;
            }
            let first = val.split('/').next()?;
            if first.is_empty() {
                return None;
            }
            found = Some(first.to_string());
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyVerifier;
    impl SignatureVerifier for DummyVerifier {
        fn verify_header(
            &self,
            _req: &AuthRequest<'_>,
            _payload_hash: &str,
            _secret: &str,
        ) -> Result<(), AuthVerifyError> {
            Ok(())
        }
        fn verify_presigned(
            &self,
            _req: &AuthRequest<'_>,
            _secret: &str,
        ) -> Result<(), AuthVerifyError> {
            Ok(())
        }
    }

    #[test]
    fn presigned_query_extracts_credential_after_valueless_param() {
        let q = "uploads&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA123%2F20260101%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=abc";
        assert_eq!(
            extract_access_key_id_from_presigned_query(Some(q)).as_deref(),
            Some("AKIA123")
        );
    }

    #[test]
    fn rejects_missing_payload_hash_by_default() {
        let store = CredentialStore::new(HashMap::from([(
            "AKIA123".to_string(),
            CredentialRecord::user("alice", SystemRole::User, SecretString::new("secret")),
        )]));

        let req = AuthRequest::new(
            "POST",
            "/v1/items",
            None,
            vec![(
                "authorization".into(),
                "AWS4-HMAC-SHA256 Credential=AKIA123/20260101/us-east-1/api/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc".into(),
            )],
        );

        let default_settings = AuthSettings::default();
        assert!(matches!(
            authenticate_request(&req, &DummyVerifier, &default_settings, &store),
            Err(SecurityError::MalformedAuthorization)
        ));

        let allow_unsigned = AuthSettings {
            allow_unsigned_payload: true,
            ..Default::default()
        };
        assert!(authenticate_request(&req, &DummyVerifier, &allow_unsigned, &store).is_ok());
    }

    #[test]
    fn rejects_duplicate_credential_in_authorization_header() {
        let header = "AWS4-HMAC-SHA256 Credential=A/20260101/us-east-1/s3/aws4_request, Credential=B/20260101/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=abc";
        assert_eq!(extract_access_key_id(header), None);
    }

    #[test]
    fn rejects_unsigned_payload_header_literal_when_unsigned_payload_disabled() {
        let store = CredentialStore::new(HashMap::from([(
            "AKIA123".to_string(),
            CredentialRecord::user("alice", SystemRole::User, SecretString::new("secret")),
        )]));

        let auth = "AWS4-HMAC-SHA256 Credential=AKIA123/20260101/us-east-1/api/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc";

        // Explicit UNSIGNED-PAYLOAD must be rejected when allow_unsigned_payload == false.
        let req_unsigned = AuthRequest::new(
            "POST",
            "/v1/items",
            None,
            vec![
                ("authorization".into(), auth.into()),
                ("x-amz-content-sha256".into(), "UNSIGNED-PAYLOAD".into()),
            ],
        );
        let strict = AuthSettings::default();
        assert!(matches!(
            authenticate_request(&req_unsigned, &DummyVerifier, &strict, &store),
            Err(SecurityError::MalformedAuthorization)
        ));

        // Duplicate x-amz-content-sha256 headers must be rejected.
        let valid_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let req_dup = AuthRequest::new(
            "POST",
            "/v1/items",
            None,
            vec![
                ("authorization".into(), auth.into()),
                ("x-amz-content-sha256".into(), valid_sha256.into()),
                ("x-amz-content-sha256".into(), valid_sha256.into()),
            ],
        );
        assert!(matches!(
            authenticate_request(&req_dup, &DummyVerifier, &strict, &store),
            Err(SecurityError::MalformedAuthorization)
        ));

        // Valid 64-hex SHA-256 passes.
        let req_valid = AuthRequest::new(
            "POST",
            "/v1/items",
            None,
            vec![
                ("authorization".into(), auth.into()),
                ("x-amz-content-sha256".into(), valid_sha256.into()),
            ],
        );
        assert!(authenticate_request(&req_valid, &DummyVerifier, &strict, &store).is_ok());
    }

    #[test]
    fn presigned_urls_disabled_by_default() {
        let store = CredentialStore::new(HashMap::from([(
            "AKIA123".to_string(),
            CredentialRecord::user("alice", SystemRole::User, SecretString::new("secret")),
        )]));

        let query = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA123%2F20260101%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=abc";
        let req = AuthRequest::new("POST", "/v1/transfers", Some(query), vec![]);

        // Default settings reject presigned query auth.
        assert!(matches!(
            authenticate_request(&req, &DummyVerifier, &AuthSettings::default(), &store),
            Err(SecurityError::MissingAuthorization)
        ));

        // Explicit opt-in allows presigned query auth.
        let allow_presigned = AuthSettings {
            allow_presigned_urls: true,
            ..Default::default()
        };
        assert!(authenticate_request(&req, &DummyVerifier, &allow_presigned, &store).is_ok());
    }

    #[test]
    fn masks_unknown_access_key_by_default_and_supports_replay_protection() {
        let store = CredentialStore::new(HashMap::from([(
            "AKIA123".to_string(),
            CredentialRecord::user("alice", SystemRole::User, SecretString::new("secret")),
        )]));

        let valid_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let unknown_req = AuthRequest::new(
            "POST",
            "/v1/items",
            None,
            vec![
                (
                    "authorization".into(),
                    "AWS4-HMAC-SHA256 Credential=UNKNOWN/20260101/us-east-1/api/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc".into(),
                ),
                ("x-amz-content-sha256".into(), valid_sha256.into()),
            ],
        );

        // Default masks unknown key as SignatureDoesNotMatch.
        assert!(matches!(
            authenticate_request(
                &unknown_req,
                &DummyVerifier,
                &AuthSettings::default(),
                &store
            ),
            Err(SecurityError::SignatureDoesNotMatch)
        ));

        // S3 compatibility mode exposes InvalidAccessKeyId.
        let s3_settings = AuthSettings {
            mask_unknown_access_key: false,
            ..Default::default()
        };
        assert!(matches!(
            authenticate_request(&unknown_req, &DummyVerifier, &s3_settings, &store),
            Err(SecurityError::InvalidAccessKeyId)
        ));

        // Replay protector allows first request and rejects replay.
        let cache = Arc::new(InMemoryReplayCache::new(2));
        let svc = AuthService::new(Arc::new(DummyVerifier), store, AuthSettings::default())
            .with_replay_protector(cache);
        let valid_req = AuthRequest::new(
            "POST",
            "/v1/items",
            None,
            vec![
                (
                    "authorization".into(),
                    "AWS4-HMAC-SHA256 Credential=AKIA123/20260101/us-east-1/api/aws4_request, SignedHeaders=host;x-amz-date, Signature=deadbeef".into(),
                ),
                ("x-amz-content-sha256".into(), valid_sha256.into()),
            ],
        );
        assert!(svc.authenticate(&valid_req).is_ok());
        assert!(matches!(
            svc.authenticate(&valid_req),
            Err(SecurityError::ReplayDetected)
        ));

        // Verify replay TTL covers full ±15 min skew window (1800s for header, expires + 900s for presigned).
        let (_, hdr_ttl) = extract_replay_fingerprint(&valid_req).unwrap();
        assert_eq!(hdr_ttl, 1800);
        let presigned_req = AuthRequest::new(
            "GET",
            "/v1/items",
            Some("X-Amz-Expires=60&X-Amz-Signature=deadbeef"),
            vec![],
        );
        let (fp1, presigned_ttl) = extract_replay_fingerprint(&presigned_req).unwrap();
        assert_eq!(presigned_ttl, 960);

        // Percent-encoded query key (X-Amz-%53ignature / X-Amz-%45xpires) must produce the exact
        // same fingerprint and TTL so attackers cannot bypass ReplayProtector.
        let encoded_key_req = AuthRequest::new(
            "GET",
            "/v1/items",
            Some("X-Amz-%45xpires=60&X-Amz-%53ignature=deadbeef"),
            vec![],
        );
        let (fp2, ttl2) = extract_replay_fingerprint(&encoded_key_req).unwrap();
        assert_eq!(fp1, fp2);
        assert_eq!(ttl2, 960);
    }

    #[test]
    fn masked_unknown_key_propagates_skew_error_identically_to_known_key() {
        struct SkewedVerifier;
        impl SignatureVerifier for SkewedVerifier {
            fn verify_header(
                &self,
                _req: &AuthRequest<'_>,
                _payload_hash: &str,
                _secret: &str,
            ) -> Result<(), AuthVerifyError> {
                Err(AuthVerifyError::RequestTimeTooSkewed)
            }
            fn verify_presigned(
                &self,
                _req: &AuthRequest<'_>,
                _secret: &str,
            ) -> Result<(), AuthVerifyError> {
                Err(AuthVerifyError::RequestExpired)
            }
        }

        let store = CredentialStore::new(HashMap::from([(
            "KNOWN".to_string(),
            CredentialRecord::user("alice", SystemRole::User, SecretString::new("secret")),
        )]));
        let valid_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let make_req = |key: &str| {
            AuthRequest::new(
                "POST",
                "/v1/items",
                None,
                vec![
                    (
                        "authorization".into(),
                        format!(
                            "AWS4-HMAC-SHA256 Credential={}/20200101/us-east-1/api/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc",
                            key
                        ),
                    ),
                    ("x-amz-content-sha256".into(), valid_sha256.into()),
                ],
            )
        };

        let settings = AuthSettings::default(); // mask_unknown_access_key = true
        let err_known =
            authenticate_request(&make_req("KNOWN"), &SkewedVerifier, &settings, &store)
                .unwrap_err();
        let err_unknown =
            authenticate_request(&make_req("UNKNOWN"), &SkewedVerifier, &settings, &store)
                .unwrap_err();
        assert!(matches!(err_known, SecurityError::RequestTimeTooSkewed));
        assert!(matches!(err_unknown, SecurityError::RequestTimeTooSkewed));
    }

    #[test]
    fn authenticates_service_account_and_fails_closed_on_user_only_entrypoint() {
        let store = CredentialStore::new(HashMap::from([(
            "SA_KEY_1".to_string(),
            CredentialRecord::service_account("ci-bot", SecretString::new("secret")),
        )]));

        let valid_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let req = AuthRequest::new(
            "POST",
            "/v1/builds",
            None,
            vec![
                (
                    "authorization".into(),
                    "AWS4-HMAC-SHA256 Credential=SA_KEY_1/20260101/us-east-1/api/aws4_request, SignedHeaders=host;x-amz-date, Signature=abcdef".into(),
                ),
                ("x-amz-content-sha256".into(), valid_sha256.into()),
            ],
        );

        let svc = AuthService::new(Arc::new(DummyVerifier), store, AuthSettings::default());

        // authenticate_principal returns ServiceAccount cleanly
        let principal = svc.authenticate_principal(&req).unwrap();
        assert_eq!(principal, AuthenticatedPrincipal::service_account("ci-bot"));
        assert_eq!(principal.name(), "ci-bot");

        // User-only authenticate() fails closed with AccessDenied for a ServiceAccount credential
        assert!(matches!(
            svc.authenticate(&req),
            Err(SecurityError::AccessDenied)
        ));
    }
}
