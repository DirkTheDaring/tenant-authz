use serde::Deserialize;
use zeroize::Zeroize;

/// Strongly-typed tenant identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TenantId(String);

impl TenantId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Global system-level role (not scoped to a single tenant).
#[derive(Debug, Default, Deserialize, Clone, PartialEq, Eq, Copy)]
#[serde(rename_all = "kebab-case")]
pub enum SystemRole {
    Admin,
    #[default]
    User,
}

/// Verified caller identity. Holds only identity attributes; authorization is
/// evaluated separately against an `AuthorizationPolicy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedUser {
    pub username: String,
    pub system_role: SystemRole,
}

impl AuthenticatedUser {
    pub fn new(username: impl Into<String>, role: SystemRole) -> Self {
        Self {
            username: username.into(),
            system_role: role,
        }
    }
}

/// Caller identity evaluated by `AuthorizationPolicy`.
///
/// Security invariant: `ServiceAccount { name }` is strictly isolated from `User { name, .. }`
/// and never matches user or group rules, even if both share the same name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Principal<'a> {
    Anonymous,
    User {
        name: &'a str,
        system_role: SystemRole,
    },
    ServiceAccount {
        name: &'a str,
    },
}

impl<'a> Principal<'a> {
    pub fn anonymous() -> Self {
        Self::Anonymous
    }

    pub fn user(name: &'a str, system_role: SystemRole) -> Self {
        Self::User { name, system_role }
    }

    pub fn service_account(name: &'a str) -> Self {
        Self::ServiceAccount { name }
    }

    /// Unambiguous label for structured audit logs (prevents spoofing across principal kinds).
    pub(crate) fn audit_label(&self) -> String {
        match self {
            Principal::Anonymous => "<anonymous>".to_string(),
            Principal::User { name, .. } => (*name).to_string(),
            Principal::ServiceAccount { name } => format!("service_account:{}", name),
        }
    }
}

impl<'a> From<&'a AuthenticatedUser> for Principal<'a> {
    fn from(user: &'a AuthenticatedUser) -> Self {
        Principal::User {
            name: user.username.as_str(),
            system_role: user.system_role,
        }
    }
}

impl<'a> From<&'a Principal<'a>> for Principal<'a> {
    fn from(p: &'a Principal<'a>) -> Self {
        *p
    }
}

/// Owned verified caller identity returned by `AuthService::authenticate_principal`.
///
/// Structural privilege separation: `ServiceAccount` cannot carry `SystemRole::Admin`
/// and never matches `GroupDefinition` memberships.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthenticatedPrincipal {
    User(AuthenticatedUser),
    ServiceAccount { name: String },
}

impl AuthenticatedPrincipal {
    pub fn user(username: impl Into<String>, system_role: SystemRole) -> Self {
        Self::User(AuthenticatedUser::new(username, system_role))
    }

    pub fn service_account(name: impl Into<String>) -> Self {
        Self::ServiceAccount { name: name.into() }
    }

    pub fn name(&self) -> &str {
        match self {
            AuthenticatedPrincipal::User(u) => u.username.as_str(),
            AuthenticatedPrincipal::ServiceAccount { name } => name.as_str(),
        }
    }

    pub fn as_principal(&self) -> Principal<'_> {
        match self {
            AuthenticatedPrincipal::User(u) => Principal::from(u),
            AuthenticatedPrincipal::ServiceAccount { name } => {
                Principal::ServiceAccount { name: name.as_str() }
            }
        }
    }

    pub fn into_user(self) -> Option<AuthenticatedUser> {
        match self {
            AuthenticatedPrincipal::User(u) => Some(u),
            AuthenticatedPrincipal::ServiceAccount { .. } => None,
        }
    }
}

impl From<AuthenticatedUser> for AuthenticatedPrincipal {
    fn from(user: AuthenticatedUser) -> Self {
        Self::User(user)
    }
}

impl<'a> From<&'a AuthenticatedPrincipal> for Principal<'a> {
    fn from(principal: &'a AuthenticatedPrincipal) -> Self {
        principal.as_principal()
    }
}

/// Constant-time comparison for byte slices.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff = core::hint::black_box(diff | (x ^ y));
    }
    core::hint::black_box(diff) == 0
}

/// A wrapper for sensitive strings (secret keys, tokens, passwords).
///
/// Security properties:
/// - Redacts `Debug` and `Display` (`REDACTED`).
/// - Never implements `serde::Serialize`.
/// - Zeroizes heap memory on `Drop`.
/// - Uses constant-time comparison for `PartialEq` / `Eq`.
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for SecretString {}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "REDACTED")
    }
}

impl std::fmt::Display for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "REDACTED")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_redacts_debug_and_display() {
        let s = SecretString::new("super-secret-value");
        assert_eq!(format!("{:?}", s), "REDACTED");
        assert_eq!(format!("{}", s), "REDACTED");
        assert_eq!(s.expose_secret(), "super-secret-value");
    }

    #[test]
    fn secret_string_constant_time_eq() {
        let a = SecretString::new("secret-123");
        let b = SecretString::new("secret-123");
        let c = SecretString::new("secret-124");
        let d = SecretString::new("short");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }
}
