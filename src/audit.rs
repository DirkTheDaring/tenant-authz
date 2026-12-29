use crate::error::SecurityError;

/// Emits a structured audit log entry for an authorization decision when the `audit` feature
/// is enabled. Uses structured `tracing` fields to prevent log injection.
#[allow(clippy::too_many_arguments)]
pub fn log_audit_decision(
    username: &str,
    tenant_id: Option<&str>,
    resource: &str,
    scope: &str,
    action: &str,
    decision: &str,
    role: Option<&str>,
    reason: Option<&SecurityError>,
) {
    #[cfg(feature = "audit")]
    {
        let reason_str = reason.map(|e| e.to_string()).unwrap_or_default();
        let role_str = role.unwrap_or("None");
        let tenant_str = tenant_id.unwrap_or("default");

        tracing::info!(
            target: "audit",
            event_type = "authorization",
            user = ?username,
            tenant = ?tenant_str,
            role = ?role_str,
            action = ?action,
            resource = ?resource,
            scope = ?scope,
            decision = ?decision,
            reason = ?reason_str,
            "authorization decision"
        );
    }
    #[cfg(not(feature = "audit"))]
    {
        let _ = (
            username, tenant_id, resource, scope, action, decision, role, reason,
        );
    }
}

/// Emits an audit warning whenever `TEST_BYPASS` authentication is used.
#[cfg(feature = "test-bypass")]
pub fn log_test_bypass_authn(username: &str) {
    #[cfg(feature = "audit")]
    {
        tracing::warn!(
            target: "audit",
            event_type = "authentication",
            mechanism = "TEST_BYPASS",
            user = %username,
            "authenticated via TEST_BYPASS"
        );
    }
    #[cfg(not(feature = "audit"))]
    {
        let _ = username;
    }
}
