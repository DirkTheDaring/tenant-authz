use super::matcher::ResourceMatcher;
use super::{
    AuthorizationDecision, CapabilityKey, EffectiveAccessReport, GroupDefinition, MemberRule,
    MemberTarget, PublicAccessPolicy, RoleAssignment, RoleBundle, TenantPolicy,
};
use crate::error::SecurityError;
use crate::identity::{Principal, SystemRole};
use std::collections::{HashMap, HashSet};

/// Validates scope against `tenant.scopes` using fail-closed semantics:
/// - If `tenant.scopes` is non-empty, caller MUST supply a matching `Some(scope)`.
/// - If caller supplies `Some(s)`, it MUST exist in `tenant.scopes`.
pub(super) fn validate_scope<C: CapabilityKey, R: RoleBundle<C>>(
    tenant: &TenantPolicy<C, R>,
    scope: Option<&str>,
) -> Result<(), SecurityError> {
    match scope {
        Some(scope_name) => {
            if !tenant.scopes.iter().any(|s| s == scope_name) {
                return Err(SecurityError::AccessDenied);
            }
        }
        None => {
            if !tenant.scopes.is_empty() {
                return Err(SecurityError::AccessDenied);
            }
        }
    }
    Ok(())
}

/// Evaluates `PublicAccessPolicy` via longest-prefix / specificity matching.
///
/// Security invariants:
/// - Caller must already have verified `matcher.is_valid_resource(resource)` and scope.
/// - Equal-specificity tie between `public_patterns` and `private_patterns` resolves to
///   **private** (`false`, fail-closed).
/// - Unmatched resources fall back to `policy.default_public`.
pub(super) fn evaluate_public_access<C: CapabilityKey>(
    policy: &PublicAccessPolicy<C>,
    matcher: &dyn ResourceMatcher,
    resource: &str,
) -> bool {
    let best_public = policy
        .public_patterns
        .iter()
        .filter(|p| matcher.matches(p, resource))
        .map(|p| matcher.pattern_specificity(p))
        .max();

    let best_private = policy
        .private_patterns
        .iter()
        .filter(|p| matcher.matches(p, resource))
        .map(|p| matcher.pattern_specificity(p))
        .max();

    match (best_public, best_private) {
        (Some(pub_spec), Some(priv_spec)) => pub_spec > priv_spec,
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (None, None) => policy.default_public,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_tenant_capabilities<C: CapabilityKey, R: RoleBundle<C>>(
    tenant: &TenantPolicy<C, R>,
    global_groups: &[GroupDefinition],
    custom_roles: &HashMap<String, Vec<C>>,
    all_capabilities: &HashSet<C>,
    matcher: &dyn ResourceMatcher,
    principal: Principal<'_>,
    resource: &str,
    scope: Option<&str>,
) -> Result<AuthorizationDecision<C>, SecurityError> {
    // Reject malformed/non-canonical resource identifiers fail-closed BEFORE any policy
    // or `default_public` evaluation.
    if !matcher.is_valid_resource(resource) {
        return Err(SecurityError::AccessDenied);
    }

    if let Principal::User {
        system_role: SystemRole::Admin,
        ..
    } = principal
    {
        return Ok(AuthorizationDecision {
            capabilities: all_capabilities.clone(),
            sources: vec!["SystemAdmin".to_string()],
        });
    }

    // Fail-closed scope enforcement applies to both authenticated and anonymous callers.
    validate_scope(tenant, scope)?;

    let mut sources: Vec<String> = Vec::new();
    let mut caps: HashSet<C> = HashSet::new();
    let mut deny: HashSet<C> = HashSet::new();

    // Hard-deny if any matching member explicitly denies this resource.
    if !matches!(principal, Principal::Anonymous) {
        for member in &tenant.members {
            if member_matches(member, &tenant.groups, global_groups, principal).is_some()
                && resource_matches_any(matcher, &member.resource_deny, resource)
            {
                return Err(SecurityError::AccessDenied);
            }
        }
    }

    // Apply public baseline capabilities if configured and resource resolves to public.
    // Applied BEFORE subtracting `capabilities_deny` so explicit member denials still win.
    if let Some(public_policy) = &tenant.public_access {
        if evaluate_public_access(public_policy, matcher, resource)
            && !public_policy.public_capabilities.is_empty()
        {
            sources.push("PublicAccess".to_string());
            for cap in &public_policy.public_capabilities {
                caps.insert(cap.clone());
            }
        }
    }

    // Anonymous principals never match MemberRules.
    if !matches!(principal, Principal::Anonymous) {
        for member in &tenant.members {
            let Some(source) = member_matches(member, &tenant.groups, global_groups, principal)
            else {
                continue;
            };

            if !member_resource_allows(matcher, member, resource) {
                continue;
            }

            sources.push(source);
            collect_member_capabilities(member, custom_roles, &mut caps, &mut deny);
        }
    }

    if sources.is_empty() {
        return Err(SecurityError::AccessDenied);
    }

    for cap in deny {
        caps.remove(&cap);
    }

    Ok(AuthorizationDecision {
        capabilities: caps,
        sources,
    })
}

/// Evaluates reverse-lookup access report for an Admin UI inspecting `resource`.
pub(super) fn who_can_access_in_tenant<C: CapabilityKey, R: RoleBundle<C>>(
    tenant: &TenantPolicy<C, R>,
    global_groups: &[GroupDefinition],
    custom_roles: &HashMap<String, Vec<C>>,
    all_capabilities: &HashSet<C>,
    matcher: &dyn ResourceMatcher,
    resource: &str,
    scope: Option<&str>,
) -> Result<EffectiveAccessReport<C>, SecurityError> {
    if !matcher.is_valid_resource(resource) {
        return Err(SecurityError::AccessDenied);
    }
    validate_scope(tenant, scope)?;

    let (public_access, public_capabilities) = match &tenant.public_access {
        Some(pub_policy) if evaluate_public_access(pub_policy, matcher, resource) => {
            (true, pub_policy.public_capabilities.clone())
        }
        _ => (false, HashSet::new()),
    };

    // Collect every distinct user, group, and service account referenced by this tenant.
    let mut user_names: HashSet<&str> = HashSet::new();
    let mut group_names: HashSet<&str> = HashSet::new();
    let mut sa_names: HashSet<&str> = HashSet::new();

    for member in &tenant.members {
        match &member.target {
            MemberTarget::User(u) => {
                user_names.insert(u.as_str());
            }
            MemberTarget::Group(g) => {
                group_names.insert(g.as_str());
                if let Some(def) = find_group(&tenant.groups, global_groups, g) {
                    for u in &def.users {
                        user_names.insert(u.as_str());
                    }
                }
            }
            MemberTarget::ServiceAccount(sa) => {
                sa_names.insert(sa.as_str());
            }
        }
    }

    let mut users = HashMap::new();
    for u in user_names {
        let principal = Principal::User {
            name: u,
            system_role: SystemRole::User,
        };
        if let Ok(decision) = resolve_tenant_capabilities(
            tenant,
            global_groups,
            custom_roles,
            all_capabilities,
            matcher,
            principal,
            resource,
            scope,
        ) {
            if !decision.capabilities.is_empty() {
                users.insert(u.to_string(), decision.capabilities);
            }
        }
    }

    let mut service_accounts = HashMap::new();
    for sa in sa_names {
        let principal = Principal::ServiceAccount { name: sa };
        if let Ok(decision) = resolve_tenant_capabilities(
            tenant,
            global_groups,
            custom_roles,
            all_capabilities,
            matcher,
            principal,
            resource,
            scope,
        ) {
            if !decision.capabilities.is_empty() {
                service_accounts.insert(sa.to_string(), decision.capabilities);
            }
        }
    }

    // Evaluate group-level rules independently (with deny-overrides-allow across that group's rules).
    let mut groups = HashMap::new();
    for g in group_names {
        let denied = tenant.members.iter().any(|m| {
            matches!(&m.target, MemberTarget::Group(name) if name == g)
                && resource_matches_any(matcher, &m.resource_deny, resource)
        });
        if denied {
            continue;
        }
        let mut caps = HashSet::new();
        let mut deny = HashSet::new();
        let mut matched = false;
        for member in &tenant.members {
            if !matches!(&member.target, MemberTarget::Group(name) if name == g) {
                continue;
            }
            if !member_resource_allows(matcher, member, resource) {
                continue;
            }
            matched = true;
            collect_member_capabilities(member, custom_roles, &mut caps, &mut deny);
        }
        if matched {
            for c in deny {
                caps.remove(&c);
            }
            if !caps.is_empty() {
                groups.insert(g.to_string(), caps);
            }
        }
    }

    Ok(EffectiveAccessReport {
        public_access,
        public_capabilities,
        users,
        groups,
        service_accounts,
    })
}

fn collect_member_capabilities<C: CapabilityKey, R: RoleBundle<C>>(
    member: &MemberRule<C, R>,
    custom_roles: &HashMap<String, Vec<C>>,
    caps: &mut HashSet<C>,
    deny: &mut HashSet<C>,
) {
    match &member.role {
        RoleAssignment::None => {}
        RoleAssignment::Builtin(r) => {
            for cap in r.capabilities() {
                caps.insert(cap);
            }
        }
        RoleAssignment::Custom(role_name) => {
            // Fail-closed: unknown custom role grants zero capabilities.
            if let Some(role_caps) = custom_roles.get(role_name) {
                for cap in role_caps {
                    caps.insert(cap.clone());
                }
            }
        }
    }

    for cap in &member.capabilities_add {
        caps.insert(cap.clone());
    }

    for cap in &member.capabilities_deny {
        deny.insert(cap.clone());
    }
}

fn find_group<'a>(
    tenant_groups: &'a [GroupDefinition],
    global_groups: &'a [GroupDefinition],
    group_name: &str,
) -> Option<&'a GroupDefinition> {
    tenant_groups
        .iter()
        .find(|g| g.name == group_name)
        .or_else(|| global_groups.iter().find(|g| g.name == group_name))
}

fn member_matches<C: CapabilityKey, R: RoleBundle<C>>(
    member: &MemberRule<C, R>,
    tenant_groups: &[GroupDefinition],
    global_groups: &[GroupDefinition],
    principal: Principal<'_>,
) -> Option<String> {
    match (principal, &member.target) {
        (Principal::User { name, .. }, MemberTarget::User(u)) => {
            if u == name {
                Some(format!("User: {}", u))
            } else {
                None
            }
        }
        (Principal::User { name, .. }, MemberTarget::Group(group_name)) => {
            let in_group = find_group(tenant_groups, global_groups, group_name)
                .map(|g| g.users.iter().any(|u| u == name))
                .unwrap_or(false);

            if in_group {
                Some(format!("Group: {}", group_name))
            } else {
                None
            }
        }
        (Principal::ServiceAccount { name }, MemberTarget::ServiceAccount(sa)) => {
            if sa == name {
                Some(format!("ServiceAccount: {}", sa))
            } else {
                None
            }
        }
        _ => None,
    }
}

fn resource_matches_any(
    matcher: &dyn ResourceMatcher,
    patterns: &[String],
    resource: &str,
) -> bool {
    patterns.iter().any(|p| matcher.matches(p, resource))
}

fn member_resource_allows<C: CapabilityKey, R: RoleBundle<C>>(
    matcher: &dyn ResourceMatcher,
    member: &MemberRule<C, R>,
    resource: &str,
) -> bool {
    if resource_matches_any(matcher, &member.resource_deny, resource) {
        return false;
    }
    if member.resource_allow.is_empty() {
        return true;
    }
    resource_matches_any(matcher, &member.resource_allow, resource)
}
