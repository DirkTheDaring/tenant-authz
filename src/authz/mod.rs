mod eval;
mod matcher;

pub use matcher::{glob_match, GlobMatcher, PathSegmentMatcher, ResourceMatcher};

use crate::audit;
use crate::error::SecurityError;
use crate::identity::{Principal, SystemRole, TenantId};
use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::sync::{Arc, RwLock};
use thiserror::Error;

/// Any capability type: a strongly-typed app enum or `String`.
pub trait CapabilityKey: Eq + Hash + Clone + Send + Sync + 'static {
    fn as_str(&self) -> &str;
}

impl CapabilityKey for String {
    fn as_str(&self) -> &str {
        self.as_str()
    }
}

/// Maps a compile-time role enum to its capability bundle.
pub trait RoleBundle<C: CapabilityKey>: Clone + Send + Sync + 'static {
    fn capabilities(&self) -> Vec<C>;
}

/// Zero-sized default role type for applications that only use config-defined custom roles
/// or inline capability grants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoBuiltinRoles;

impl<C: CapabilityKey> RoleBundle<C> for NoBuiltinRoles {
    fn capabilities(&self) -> Vec<C> {
        Vec::new()
    }
}

/// Unambiguous role assignment: no role (inline capability grants only), a compile-time role
/// bundle, or a named custom role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoleAssignment<R = NoBuiltinRoles> {
    /// No role bundle; effective capabilities come strictly from `capabilities_add`.
    None,
    Builtin(R),
    Custom(String),
}

/// Allows callers to pass either a domain `Action` or a capability directly.
pub trait RequiredCapability<C: CapabilityKey> {
    fn required_capability(&self) -> C;
    fn action_name(&self) -> &str;
}

impl<C: CapabilityKey> RequiredCapability<C> for C {
    fn required_capability(&self) -> C {
        self.clone()
    }

    fn action_name(&self) -> &str {
        self.as_str()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupDefinition {
    pub name: String,
    pub users: Vec<String>,
}

/// Unambiguous principal target for a `MemberRule`, making illegal multi-target or
/// empty-target states unrepresentable at compile time.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MemberTarget {
    User(String),
    Group(String),
    ServiceAccount(String),
}

impl MemberTarget {
    pub fn name(&self) -> &str {
        match self {
            MemberTarget::User(s) | MemberTarget::Group(s) | MemberTarget::ServiceAccount(s) => {
                s.as_str()
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct MemberRule<C: CapabilityKey = String, R: RoleBundle<C> = NoBuiltinRoles> {
    pub target: MemberTarget,
    pub role: RoleAssignment<R>,
    pub resource_allow: Vec<String>,
    pub resource_deny: Vec<String>,
    pub capabilities_add: Vec<C>,
    pub capabilities_deny: Vec<C>,
}

impl<C: CapabilityKey, R: RoleBundle<C>> MemberRule<C, R> {
    pub fn new(target: MemberTarget, role: RoleAssignment<R>) -> Self {
        Self {
            target,
            role,
            resource_allow: Vec::new(),
            resource_deny: Vec::new(),
            capabilities_add: Vec::new(),
            capabilities_deny: Vec::new(),
        }
    }

    pub fn user(username: impl Into<String>, role: RoleAssignment<R>) -> Self {
        Self::new(MemberTarget::User(username.into()), role)
    }

    pub fn group(group_name: impl Into<String>, role: RoleAssignment<R>) -> Self {
        Self::new(MemberTarget::Group(group_name.into()), role)
    }

    pub fn service_account(name: impl Into<String>, role: RoleAssignment<R>) -> Self {
        Self::new(MemberTarget::ServiceAccount(name.into()), role)
    }

    /// Creates a roleless user rule granting inline capabilities directly.
    pub fn user_grants(
        username: impl Into<String>,
        capabilities: impl IntoIterator<Item = C>,
    ) -> Self {
        Self::user(username, RoleAssignment::None).with_capabilities_add(capabilities)
    }

    /// Creates a roleless group rule granting inline capabilities directly.
    pub fn group_grants(
        group_name: impl Into<String>,
        capabilities: impl IntoIterator<Item = C>,
    ) -> Self {
        Self::group(group_name, RoleAssignment::None).with_capabilities_add(capabilities)
    }

    /// Creates a roleless service-account rule granting inline capabilities directly.
    pub fn service_account_grants(
        name: impl Into<String>,
        capabilities: impl IntoIterator<Item = C>,
    ) -> Self {
        Self::service_account(name, RoleAssignment::None).with_capabilities_add(capabilities)
    }

    pub fn with_resource_allow(mut self, patterns: impl IntoIterator<Item = String>) -> Self {
        self.resource_allow = patterns.into_iter().collect();
        self
    }

    pub fn with_resource_deny(mut self, patterns: impl IntoIterator<Item = String>) -> Self {
        self.resource_deny = patterns.into_iter().collect();
        self
    }

    pub fn with_capabilities_add(mut self, caps: impl IntoIterator<Item = C>) -> Self {
        self.capabilities_add = caps.into_iter().collect();
        self
    }

    pub fn with_capabilities_deny(mut self, caps: impl IntoIterator<Item = C>) -> Self {
        self.capabilities_deny = caps.into_iter().collect();
        self
    }
}

/// Optional per-tenant public/anonymous access policy (e.g. anonymous pull on public repos).
///
/// Evaluated via longest-prefix / specificity matching between `public_patterns` and
/// `private_patterns`. Equal-specificity conflicts resolve fail-closed to **private**;
/// unmatched resources fall back to `default_public`.
#[derive(Debug, Clone)]
pub struct PublicAccessPolicy<C: CapabilityKey = String> {
    pub default_public: bool,
    pub public_capabilities: HashSet<C>,
    pub public_patterns: Vec<String>,
    pub private_patterns: Vec<String>,
}

impl<C: CapabilityKey> Default for PublicAccessPolicy<C> {
    fn default() -> Self {
        Self {
            default_public: false,
            public_capabilities: HashSet::new(),
            public_patterns: Vec::new(),
            private_patterns: Vec::new(),
        }
    }
}

impl<C: CapabilityKey> PublicAccessPolicy<C> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_default_public(mut self, default_public: bool) -> Self {
        self.default_public = default_public;
        self
    }

    pub fn with_public_capabilities(mut self, caps: impl IntoIterator<Item = C>) -> Self {
        self.public_capabilities = caps.into_iter().collect();
        self
    }

    pub fn with_public_patterns(mut self, patterns: impl IntoIterator<Item = String>) -> Self {
        self.public_patterns = patterns.into_iter().collect();
        self
    }

    pub fn with_private_patterns(mut self, patterns: impl IntoIterator<Item = String>) -> Self {
        self.private_patterns = patterns.into_iter().collect();
        self
    }
}

#[derive(Debug, Clone)]
pub struct TenantPolicy<C: CapabilityKey = String, R: RoleBundle<C> = NoBuiltinRoles> {
    pub id: String,
    pub groups: Vec<GroupDefinition>,
    pub members: Vec<MemberRule<C, R>>,
    pub scopes: Vec<String>,
    pub public_access: Option<PublicAccessPolicy<C>>,
}

impl<C: CapabilityKey, R: RoleBundle<C>> TenantPolicy<C, R> {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            groups: Vec::new(),
            members: Vec::new(),
            scopes: Vec::new(),
            public_access: None,
        }
    }

    pub fn with_group(mut self, group: GroupDefinition) -> Self {
        self.groups.push(group);
        self
    }

    pub fn with_groups(mut self, groups: impl IntoIterator<Item = GroupDefinition>) -> Self {
        self.groups.extend(groups);
        self
    }

    pub fn with_member(mut self, member: MemberRule<C, R>) -> Self {
        self.members.push(member);
        self
    }

    pub fn with_members(mut self, members: impl IntoIterator<Item = MemberRule<C, R>>) -> Self {
        self.members.extend(members);
        self
    }

    pub fn with_scopes(mut self, scopes: impl IntoIterator<Item = String>) -> Self {
        self.scopes = scopes.into_iter().collect();
        self
    }

    pub fn with_public_access(mut self, policy: PublicAccessPolicy<C>) -> Self {
        self.public_access = Some(policy);
        self
    }
}

/// Rich authorization result returned by `AuthorizationPolicy::authorize`.
#[derive(Debug, Clone)]
pub struct AuthorizationDecision<C: CapabilityKey> {
    pub capabilities: HashSet<C>,
    pub sources: Vec<String>,
}

/// Reverse-lookup introspection report returned by `AuthorizationPolicy::who_can_access`.
///
/// Note: global `SystemRole::Admin` identities are not stored inside `AuthorizationPolicy`
/// and are therefore not enumerated in `users`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveAccessReport<C: CapabilityKey> {
    pub public_access: bool,
    pub public_capabilities: HashSet<C>,
    pub users: HashMap<String, HashSet<C>>,
    pub groups: HashMap<String, HashSet<C>>,
    pub service_accounts: HashMap<String, HashSet<C>>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PolicyValidationError {
    #[error("Tenant id must not be empty")]
    EmptyTenantId,

    #[error("Duplicate tenant id '{0}'")]
    DuplicateTenantId(String),

    #[error("Group name must not be empty")]
    EmptyGroupName,

    #[error("Duplicate group name '{0}'")]
    DuplicateGroupName(String),

    #[error("Tenant '{tenant}' defines group '{group}' which collides with a global group")]
    GroupNameCollision { tenant: String, group: String },

    #[error("Group '{group}' contains an empty or invalid member username")]
    InvalidGroupMember { group: String },

    #[error("Duplicate custom role '{0}'")]
    DuplicateCustomRole(String),

    #[error(
        "Member in tenant '{tenant}' must specify exactly one of `user`, `group`, or `service_account`"
    )]
    AmbiguousMemberTarget { tenant: String },

    #[error("Member in tenant '{tenant}' references unknown group '{group}'")]
    UnknownGroup { tenant: String, group: String },

    #[error("Member in tenant '{tenant}' references unknown custom role '{role}'")]
    UnknownCustomRole { tenant: String, role: String },

    #[error("Unknown capability '{capability}' referenced in {context}")]
    UnknownCapability { context: String, capability: String },

    #[error("Scope name in tenant '{tenant}' must not be empty")]
    EmptyScope { tenant: String },

    #[error("Invalid resource pattern '{pattern}' in tenant '{tenant}': {reason}")]
    InvalidResourcePattern {
        tenant: String,
        pattern: String,
        reason: String,
    },
}

/// Unified fail-closed multi-tenant capability/role authorization policy.
///
/// Fields are private so policies can only be constructed via `AuthorizationPolicyBuilder::build()`,
/// guaranteeing `validate()` has always passed.
#[derive(Debug, Clone)]
pub struct AuthorizationPolicy<C: CapabilityKey = String, R: RoleBundle<C> = NoBuiltinRoles> {
    groups: Vec<GroupDefinition>,
    custom_roles: HashMap<String, Vec<C>>,
    all_capabilities: HashSet<C>,
    default_tenant: TenantPolicy<C, R>,
    tenants: HashMap<String, TenantPolicy<C, R>>,
    tenant_order: Vec<String>,
    matcher: Arc<dyn ResourceMatcher>,
}

impl AuthorizationPolicy<String, NoBuiltinRoles> {
    /// Creates a fluent builder for dynamic string-based capabilities and custom/inline roles
    /// (requires no custom enums or type annotations).
    pub fn dynamic_builder(
        all_capabilities: impl IntoIterator<Item = String>,
    ) -> AuthorizationPolicyBuilder<String, NoBuiltinRoles> {
        AuthorizationPolicy::<String, NoBuiltinRoles>::builder(all_capabilities)
    }
}

impl<C: CapabilityKey, R: RoleBundle<C>> AuthorizationPolicy<C, R> {
    /// Creates a valid-by-construction fluent builder (defaults to `GlobMatcher`).
    pub fn builder(
        all_capabilities: impl IntoIterator<Item = C>,
    ) -> AuthorizationPolicyBuilder<C, R> {
        AuthorizationPolicyBuilder {
            groups: Vec::new(),
            custom_roles: Vec::new(),
            all_capabilities: all_capabilities.into_iter().collect(),
            default_tenant: TenantPolicy::new("default"),
            tenants: Vec::new(),
            matcher: Arc::new(GlobMatcher),
        }
    }

    /// Validates policy integrity (fail-fast at startup).
    pub fn validate(&self) -> Result<(), PolicyValidationError> {
        let mut global_groups = HashSet::new();
        for g in &self.groups {
            Self::validate_group_def(g)?;
            if !global_groups.insert(g.name.as_str()) {
                return Err(PolicyValidationError::DuplicateGroupName(g.name.clone()));
            }
        }

        if !self.all_capabilities.is_empty() {
            for (role_name, caps) in &self.custom_roles {
                for cap in caps {
                    if !self.all_capabilities.contains(cap) {
                        return Err(PolicyValidationError::UnknownCapability {
                            context: format!("custom role '{}'", role_name),
                            capability: cap.as_str().to_string(),
                        });
                    }
                }
            }
        }

        self.validate_tenant(&self.default_tenant, &global_groups)?;

        let mut seen_tenants = HashSet::new();
        for tid in &self.tenant_order {
            if tid.trim().is_empty() {
                return Err(PolicyValidationError::EmptyTenantId);
            }
            if !seen_tenants.insert(tid.as_str()) {
                return Err(PolicyValidationError::DuplicateTenantId(tid.clone()));
            }
            if let Some(t) = self.tenants.get(tid) {
                self.validate_tenant(t, &global_groups)?;
            }
        }

        Ok(())
    }

    fn validate_group_def(g: &GroupDefinition) -> Result<(), PolicyValidationError> {
        if g.name.trim().is_empty() || g.name.chars().any(|c| c.is_control()) {
            return Err(PolicyValidationError::EmptyGroupName);
        }
        for u in &g.users {
            if u.trim().is_empty() || u.chars().any(|c| c.is_control()) {
                return Err(PolicyValidationError::InvalidGroupMember {
                    group: g.name.clone(),
                });
            }
        }
        Ok(())
    }

    fn validate_tenant(
        &self,
        tenant: &TenantPolicy<C, R>,
        global_groups: &HashSet<&str>,
    ) -> Result<(), PolicyValidationError> {
        if tenant.id.trim().is_empty() {
            return Err(PolicyValidationError::EmptyTenantId);
        }

        let mut tenant_groups = HashSet::new();
        for g in &tenant.groups {
            Self::validate_group_def(g)?;
            if global_groups.contains(g.name.as_str()) {
                return Err(PolicyValidationError::GroupNameCollision {
                    tenant: tenant.id.clone(),
                    group: g.name.clone(),
                });
            }
            if !tenant_groups.insert(g.name.as_str()) {
                return Err(PolicyValidationError::DuplicateGroupName(g.name.clone()));
            }
        }

        let mut known_groups = global_groups.clone();
        known_groups.extend(tenant_groups);

        for scope in &tenant.scopes {
            if scope.trim().is_empty() {
                return Err(PolicyValidationError::EmptyScope {
                    tenant: tenant.id.clone(),
                });
            }
        }

        if let Some(public_policy) = &tenant.public_access {
            if !self.all_capabilities.is_empty() {
                for cap in &public_policy.public_capabilities {
                    if !self.all_capabilities.contains(cap) {
                        return Err(PolicyValidationError::UnknownCapability {
                            context: format!("public_access in tenant '{}'", tenant.id),
                            capability: cap.as_str().to_string(),
                        });
                    }
                }
            }
            for pat in public_policy
                .public_patterns
                .iter()
                .chain(public_policy.private_patterns.iter())
            {
                if let Err(reason) = self.matcher.validate_pattern(pat) {
                    return Err(PolicyValidationError::InvalidResourcePattern {
                        tenant: tenant.id.clone(),
                        pattern: pat.clone(),
                        reason,
                    });
                }
            }
        }

        for member in &tenant.members {
            let target_name = member.target.name();
            if target_name.trim().is_empty() || target_name.chars().any(|c| c.is_control()) {
                return Err(PolicyValidationError::AmbiguousMemberTarget {
                    tenant: tenant.id.clone(),
                });
            }

            if let MemberTarget::Group(group_name) = &member.target {
                if !known_groups.contains(group_name.as_str()) {
                    return Err(PolicyValidationError::UnknownGroup {
                        tenant: tenant.id.clone(),
                        group: group_name.clone(),
                    });
                }
            }

            if let RoleAssignment::Custom(role_name) = &member.role {
                if !self.custom_roles.contains_key(role_name) {
                    return Err(PolicyValidationError::UnknownCustomRole {
                        tenant: tenant.id.clone(),
                        role: role_name.clone(),
                    });
                }
            }

            if !self.all_capabilities.is_empty() {
                for cap in member
                    .capabilities_add
                    .iter()
                    .chain(member.capabilities_deny.iter())
                {
                    if !self.all_capabilities.contains(cap) {
                        return Err(PolicyValidationError::UnknownCapability {
                            context: format!("tenant '{}'", tenant.id),
                            capability: cap.as_str().to_string(),
                        });
                    }
                }
            }

            for pat in member
                .resource_allow
                .iter()
                .chain(member.resource_deny.iter())
            {
                if let Err(reason) = self.matcher.validate_pattern(pat) {
                    return Err(PolicyValidationError::InvalidResourcePattern {
                        tenant: tenant.id.clone(),
                        pattern: pat.clone(),
                        reason,
                    });
                }
            }
        }

        Ok(())
    }

    pub fn groups(&self) -> &[GroupDefinition] {
        &self.groups
    }

    /// Returns all groups visible within `tenant` (tenant-local groups followed by global groups),
    /// or an empty `Vec` if `tenant` does not exist.
    pub fn groups_for_tenant(&self, tenant: Option<&TenantId>) -> Vec<&GroupDefinition> {
        let Some(policy) = self.tenant_policy(tenant) else {
            return Vec::new();
        };
        policy.groups.iter().chain(self.groups.iter()).collect()
    }

    pub fn custom_roles(&self) -> &HashMap<String, Vec<C>> {
        &self.custom_roles
    }

    pub fn all_capabilities(&self) -> &HashSet<C> {
        &self.all_capabilities
    }

    pub fn resource_matcher(&self) -> &dyn ResourceMatcher {
        self.matcher.as_ref()
    }

    pub fn tenant_policy(&self, tenant: Option<&TenantId>) -> Option<&TenantPolicy<C, R>> {
        match tenant {
            Some(tid) => self.tenants.get(tid.as_str()),
            None => Some(&self.default_tenant),
        }
    }

    pub fn scopes_for_tenant(&self, tenant: Option<&TenantId>) -> Vec<String> {
        self.tenant_policy(tenant)
            .map(|t| t.scopes.clone())
            .unwrap_or_default()
    }

    pub fn tenant_ids(&self) -> Vec<TenantId> {
        self.tenant_order
            .iter()
            .cloned()
            .map(TenantId::new)
            .collect()
    }

    /// Resolves effective capabilities and matching membership sources for `(principal, tenant, resource, scope)`.
    ///
    /// Security (fail-closed):
    /// - Malformed resources failing `ResourceMatcher::is_valid_resource` return `AccessDenied`.
    /// - If `tenant.scopes` is non-empty and `scope` is `None`, returns `AccessDenied`.
    /// - If `scope` is `Some(s)` and `tenant.scopes` does not contain `s`, returns `AccessDenied`.
    pub fn resolve_capabilities<'a>(
        &self,
        principal: impl Into<Principal<'a>>,
        tenant: Option<&TenantId>,
        resource: &str,
        scope: Option<&str>,
    ) -> Result<AuthorizationDecision<C>, SecurityError> {
        let Some(policy) = self.tenant_policy(tenant) else {
            return Err(SecurityError::AccessDenied);
        };

        eval::resolve_tenant_capabilities(
            policy,
            &self.groups,
            &self.custom_roles,
            &self.all_capabilities,
            self.matcher.as_ref(),
            principal.into(),
            resource,
            scope,
        )
    }

    /// Primary authorization entrypoint returning a rich `AuthorizationDecision` and emitting
    /// a structured audit event on allow or deny.
    pub fn authorize<'a, A: RequiredCapability<C>>(
        &self,
        principal: impl Into<Principal<'a>>,
        tenant: Option<&TenantId>,
        resource: &str,
        scope: Option<&str>,
        action: &A,
    ) -> Result<AuthorizationDecision<C>, SecurityError> {
        let principal = principal.into();
        let audit_user = principal.audit_label();
        let tenant_str = tenant.map(|t| t.as_str());
        let scope_label = scope.unwrap_or("<unscoped>");
        let action_label = action.action_name();
        let required = action.required_capability();

        let result = self
            .resolve_capabilities(principal, tenant, resource, scope)
            .and_then(|decision| {
                if decision.capabilities.contains(&required) {
                    Ok(decision)
                } else {
                    Err(SecurityError::AccessDenied)
                }
            });

        match result {
            Ok(decision) => {
                let summary = format!(
                    "caps=[{}] sources=[{}]",
                    format_capabilities(&decision.capabilities),
                    decision.sources.join(";")
                );
                audit::log_audit_decision(
                    &audit_user,
                    tenant_str,
                    resource,
                    scope_label,
                    action_label,
                    "allow",
                    Some(&summary),
                    None,
                );
                Ok(decision)
            }
            Err(e) => {
                audit::log_audit_decision(
                    &audit_user,
                    tenant_str,
                    resource,
                    scope_label,
                    action_label,
                    "deny",
                    None,
                    Some(&e),
                );
                Err(e)
            }
        }
    }

    /// Convenience wrapper over `authorize` returning `Result<(), SecurityError>`.
    pub fn check_permission<'a, A: RequiredCapability<C>>(
        &self,
        principal: impl Into<Principal<'a>>,
        tenant: Option<&TenantId>,
        resource: &str,
        scope: Option<&str>,
        action: &A,
    ) -> Result<(), SecurityError> {
        self.authorize(principal, tenant, resource, scope, action)
            .map(|_| ())
    }

    /// Checks whether the principal is permitted to perform `action` on `resource` in *any* scope
    /// of the tenant (or unscoped if the tenant has no scopes). Used before returning `NotFound`
    /// to eliminate resource-existence oracles.
    pub fn check_resource_access_any_scope<'a, A: RequiredCapability<C>>(
        &self,
        principal: impl Into<Principal<'a>>,
        tenant: Option<&TenantId>,
        resource: &str,
        action: &A,
    ) -> Result<(), SecurityError> {
        let principal = principal.into();
        let Some(policy) = self.tenant_policy(tenant) else {
            return Err(SecurityError::AccessDenied);
        };

        if !self.matcher.is_valid_resource(resource) {
            return Err(SecurityError::AccessDenied);
        }

        let required = action.required_capability();

        if let Principal::User {
            system_role: SystemRole::Admin,
            ..
        } = principal
        {
            return if self.all_capabilities.contains(&required) {
                Ok(())
            } else {
                Err(SecurityError::AccessDenied)
            };
        }

        if policy.scopes.is_empty() {
            if let Ok(decision) = eval::resolve_tenant_capabilities(
                policy,
                &self.groups,
                &self.custom_roles,
                &self.all_capabilities,
                self.matcher.as_ref(),
                principal,
                resource,
                None,
            ) {
                if decision.capabilities.contains(&required) {
                    return Ok(());
                }
            }
        } else {
            for scope_name in &policy.scopes {
                if let Ok(decision) = eval::resolve_tenant_capabilities(
                    policy,
                    &self.groups,
                    &self.custom_roles,
                    &self.all_capabilities,
                    self.matcher.as_ref(),
                    principal,
                    resource,
                    Some(scope_name.as_str()),
                ) {
                    if decision.capabilities.contains(&required) {
                        return Ok(());
                    }
                }
            }
        }

        let audit_user = principal.audit_label();
        audit::log_audit_decision(
            &audit_user,
            tenant.map(|t| t.as_str()),
            resource,
            "<none>",
            action.action_name(),
            "deny",
            None,
            Some(&SecurityError::AccessDenied),
        );
        Err(SecurityError::AccessDenied)
    }

    /// Computes capability intersections (`granted ⊆ requested ∩ policy`) for token-issuing
    /// endpoints (e.g. OAuth2 / OCI `/token`).
    ///
    /// Returns only resources with a non-empty granted capability set, preserving request order.
    /// Callers should cap the length of `requests` on untrusted endpoints to prevent CPU DoS,
    /// and emit a single audit event for the issued token.
    pub fn intersect_capabilities<'a, S: AsRef<str>>(
        &self,
        principal: impl Into<Principal<'a>>,
        tenant: Option<&TenantId>,
        requests: &[(S, HashSet<C>)],
        scope: Option<&str>,
    ) -> Vec<(String, HashSet<C>)> {
        let principal = principal.into();
        let Some(policy) = self.tenant_policy(tenant) else {
            return Vec::new();
        };

        let is_admin = matches!(
            principal,
            Principal::User {
                system_role: SystemRole::Admin,
                ..
            }
        );
        if !is_admin && eval::validate_scope(policy, scope).is_err() {
            return Vec::new();
        }

        let mut granted = Vec::new();
        for (res, requested) in requests {
            if requested.is_empty() {
                continue;
            }
            let res_str = res.as_ref();
            if let Ok(decision) = eval::resolve_tenant_capabilities(
                policy,
                &self.groups,
                &self.custom_roles,
                &self.all_capabilities,
                self.matcher.as_ref(),
                principal,
                res_str,
                scope,
            ) {
                let intersection: HashSet<C> = requested
                    .intersection(&decision.capabilities)
                    .cloned()
                    .collect();
                if !intersection.is_empty() {
                    granted.push((res_str.to_string(), intersection));
                }
            }
        }
        granted
    }

    /// Filters `resources` to those where `principal` holds `required` (using the exact same
    /// predicate as `authorize`, without per-item audit log spam).
    ///
    /// Ideal for listing endpoints (`/v2/_catalog`, `/_meta/orgs`, `ListBuckets`).
    pub fn filter_accessible<'a, 'p, A: RequiredCapability<C>>(
        &self,
        principal: impl Into<Principal<'p>>,
        tenant: Option<&TenantId>,
        resources: impl IntoIterator<Item = &'a str>,
        required: &A,
        scope: Option<&str>,
    ) -> Vec<&'a str> {
        let principal = principal.into();
        let Some(policy) = self.tenant_policy(tenant) else {
            return Vec::new();
        };
        let req_cap = required.required_capability();

        let is_admin = matches!(
            principal,
            Principal::User {
                system_role: SystemRole::Admin,
                ..
            }
        );
        if is_admin {
            if !self.all_capabilities.contains(&req_cap) {
                return Vec::new();
            }
            return resources
                .into_iter()
                .filter(|r| self.matcher.is_valid_resource(r))
                .collect();
        }

        if eval::validate_scope(policy, scope).is_err() {
            return Vec::new();
        }

        resources
            .into_iter()
            .filter(|&res| {
                eval::resolve_tenant_capabilities(
                    policy,
                    &self.groups,
                    &self.custom_roles,
                    &self.all_capabilities,
                    self.matcher.as_ref(),
                    principal,
                    res,
                    scope,
                )
                .map(|d| d.capabilities.contains(&req_cap))
                .unwrap_or(false)
            })
            .collect()
    }

    /// Admin-only reverse-lookup introspection returning all users, groups, service accounts,
    /// and public access capabilities effective on a specific `resource`.
    ///
    /// Security note: callers MUST authorize the requesting administrator before invoking this
    /// method. Evaluates exact `resource` identifiers with full deny-overrides-allow semantics.
    pub fn who_can_access(
        &self,
        tenant: Option<&TenantId>,
        resource: &str,
        scope: Option<&str>,
    ) -> Result<EffectiveAccessReport<C>, SecurityError> {
        let Some(policy) = self.tenant_policy(tenant) else {
            return Err(SecurityError::AccessDenied);
        };

        eval::who_can_access_in_tenant(
            policy,
            &self.groups,
            &self.custom_roles,
            &self.all_capabilities,
            self.matcher.as_ref(),
            resource,
            scope,
        )
    }

    // --- Single-tenant convenience helpers (`tenant = None, scope = None`) ---

    pub fn resolve_capabilities_default<'a>(
        &self,
        principal: impl Into<Principal<'a>>,
        resource: &str,
    ) -> Result<AuthorizationDecision<C>, SecurityError> {
        self.resolve_capabilities(principal, None, resource, None)
    }

    pub fn authorize_default<'a, A: RequiredCapability<C>>(
        &self,
        principal: impl Into<Principal<'a>>,
        resource: &str,
        action: &A,
    ) -> Result<AuthorizationDecision<C>, SecurityError> {
        self.authorize(principal, None, resource, None, action)
    }

    pub fn check_permission_default<'a, A: RequiredCapability<C>>(
        &self,
        principal: impl Into<Principal<'a>>,
        resource: &str,
        action: &A,
    ) -> Result<(), SecurityError> {
        self.check_permission(principal, None, resource, None, action)
    }

    pub fn intersect_capabilities_default<'a, S: AsRef<str>>(
        &self,
        principal: impl Into<Principal<'a>>,
        requests: &[(S, HashSet<C>)],
    ) -> Vec<(String, HashSet<C>)> {
        self.intersect_capabilities(principal, None, requests, None)
    }

    pub fn filter_accessible_default<'a, 'p, A: RequiredCapability<C>>(
        &self,
        principal: impl Into<Principal<'p>>,
        resources: impl IntoIterator<Item = &'a str>,
        required: &A,
    ) -> Vec<&'a str> {
        self.filter_accessible(principal, None, resources, required, None)
    }

    pub fn who_can_access_default(
        &self,
        resource: &str,
    ) -> Result<EffectiveAccessReport<C>, SecurityError> {
        self.who_can_access(None, resource, None)
    }
}

/// Thread-safe, hot-reloadable store for `AuthorizationPolicy`, mirroring `CredentialStore`.
///
/// `load()` returns a cheap `Arc` snapshot so request evaluation never holds the `RwLock`.
/// `replace()` atomically swaps the live policy on `SIGHUP` or Admin API mutations.
#[derive(Debug)]
pub struct PolicyStore<C: CapabilityKey = String, R: RoleBundle<C> = NoBuiltinRoles> {
    inner: Arc<RwLock<Arc<AuthorizationPolicy<C, R>>>>,
}

impl<C: CapabilityKey, R: RoleBundle<C>> Clone for PolicyStore<C, R> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<C: CapabilityKey, R: RoleBundle<C>> PolicyStore<C, R> {
    pub fn new(policy: AuthorizationPolicy<C, R>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(policy))),
        }
    }

    /// Returns a lock-free `Arc` snapshot of the current policy.
    pub fn load(&self) -> Arc<AuthorizationPolicy<C, R>> {
        let guard = match self.inner.read() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        Arc::clone(&guard)
    }

    /// Atomically replaces the active policy. Recovers any poisoned lock so hot-reloads
    /// and revocations never silently fail.
    pub fn replace(&self, policy: AuthorizationPolicy<C, R>) {
        let mut guard = match self.inner.write() {
            Ok(g) => g,
            Err(poisoned) => {
                #[cfg(feature = "audit")]
                tracing::error!("PolicyStore RwLock was poisoned; recovering for atomic swap");
                poisoned.into_inner()
            }
        };
        *guard = Arc::new(policy);
    }
}

/// Fluent builder for `AuthorizationPolicy` that validates on `.build()`.
pub struct AuthorizationPolicyBuilder<C: CapabilityKey = String, R: RoleBundle<C> = NoBuiltinRoles>
{
    groups: Vec<GroupDefinition>,
    custom_roles: Vec<(String, Vec<C>)>,
    all_capabilities: HashSet<C>,
    default_tenant: TenantPolicy<C, R>,
    tenants: Vec<TenantPolicy<C, R>>,
    matcher: Arc<dyn ResourceMatcher>,
}

impl<C: CapabilityKey, R: RoleBundle<C>> AuthorizationPolicyBuilder<C, R> {
    /// Selects a custom `ResourceMatcher` (defaults to `GlobMatcher`).
    pub fn with_resource_matcher(mut self, matcher: Arc<dyn ResourceMatcher>) -> Self {
        self.matcher = matcher;
        self
    }

    pub fn with_group(mut self, group: GroupDefinition) -> Self {
        self.groups.push(group);
        self
    }

    pub fn with_groups(mut self, groups: impl IntoIterator<Item = GroupDefinition>) -> Self {
        self.groups.extend(groups);
        self
    }

    pub fn with_custom_role(
        mut self,
        name: impl Into<String>,
        capabilities: impl IntoIterator<Item = C>,
    ) -> Self {
        self.custom_roles
            .push((name.into(), capabilities.into_iter().collect()));
        self
    }

    pub fn with_default_tenant(mut self, tenant: TenantPolicy<C, R>) -> Self {
        self.default_tenant = tenant;
        self
    }

    pub fn with_tenant(mut self, tenant: TenantPolicy<C, R>) -> Self {
        self.tenants.push(tenant);
        self
    }

    pub fn with_tenants(mut self, tenants: impl IntoIterator<Item = TenantPolicy<C, R>>) -> Self {
        self.tenants.extend(tenants);
        self
    }

    /// Builds and validates the `AuthorizationPolicy`.
    pub fn build(self) -> Result<AuthorizationPolicy<C, R>, PolicyValidationError> {
        let mut custom_roles = HashMap::new();
        for (name, caps) in self.custom_roles {
            if custom_roles.contains_key(&name) {
                return Err(PolicyValidationError::DuplicateCustomRole(name));
            }
            custom_roles.insert(name, caps);
        }

        let mut tenants = HashMap::new();
        let mut tenant_order = Vec::new();
        for t in self.tenants {
            if tenant_order.iter().any(|id| id == &t.id) {
                return Err(PolicyValidationError::DuplicateTenantId(t.id));
            }
            tenant_order.push(t.id.clone());
            tenants.insert(t.id.clone(), t);
        }

        let policy = AuthorizationPolicy {
            groups: self.groups,
            custom_roles,
            all_capabilities: self.all_capabilities,
            default_tenant: self.default_tenant,
            tenants,
            tenant_order,
            matcher: self.matcher,
        };

        policy.validate()?;
        Ok(policy)
    }
}

pub fn format_capabilities<C: CapabilityKey>(capabilities: &HashSet<C>) -> String {
    let mut caps: Vec<&str> = capabilities.iter().map(|c| c.as_str()).collect();
    caps.sort_unstable();
    caps.join(",")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::AuthenticatedUser;

    #[test]
    fn dynamic_string_capabilities_and_custom_roles_work_without_enums() {
        let policy = AuthorizationPolicy::dynamic_builder([
            "reports:read".to_string(),
            "reports:write".to_string(),
            "reports:delete".to_string(),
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
        .unwrap();

        let alice = AuthenticatedUser::new("alice", SystemRole::User);
        let decision = policy
            .authorize(
                &alice,
                None,
                "q4-revenue",
                None,
                &"reports:read".to_string(),
            )
            .unwrap();
        assert_eq!(decision.sources, vec!["User: alice"]);

        // Missing capability denied
        assert!(policy
            .check_permission(
                &alice,
                None,
                "q4-revenue",
                None,
                &"reports:write".to_string()
            )
            .is_err());

        // Resource deny wins
        assert!(policy
            .check_permission(
                &alice,
                None,
                "q4-secret-plan",
                None,
                &"reports:read".to_string()
            )
            .is_err());
    }

    #[test]
    fn fail_closed_when_scope_is_none_for_scoped_tenant() {
        let policy = AuthorizationPolicy::dynamic_builder(["read".to_string()])
            .with_custom_role("reader", ["read".to_string()])
            .with_default_tenant(
                TenantPolicy::new("default")
                    .with_scopes(["pool-a".to_string()])
                    .with_member(MemberRule::user(
                        "alice",
                        RoleAssignment::Custom("reader".into()),
                    )),
            )
            .build()
            .unwrap();

        let alice = AuthenticatedUser::new("alice", SystemRole::User);

        assert!(matches!(
            policy.check_permission(&alice, None, "res", None, &"read".to_string()),
            Err(SecurityError::AccessDenied)
        ));

        assert!(policy
            .check_permission(&alice, None, "res", Some("pool-a"), &"read".to_string())
            .is_ok());
    }

    #[test]
    fn unknown_custom_role_caught_by_validate() {
        let builder = AuthorizationPolicy::dynamic_builder(["read".to_string()])
            .with_default_tenant(TenantPolicy::new("default").with_member(MemberRule::user(
                "alice",
                RoleAssignment::Custom("nonexistent".into()),
            )));

        let err = builder.build().unwrap_err();
        assert!(matches!(
            err,
            PolicyValidationError::UnknownCustomRole { .. }
        ));
    }

    #[test]
    fn glob_match_handles_multibyte_utf8_single_char_wildcard() {
        assert!(glob_match("team-?-secret", "team-ü-secret"));
        assert!(glob_match("caf?", "café"));
        assert!(!glob_match("caf?", "cafée"));
    }

    #[test]
    fn pathological_multi_star_glob_completes_fast() {
        let pattern = "*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
        let text = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assert!(!glob_match(pattern, text));
    }

    #[test]
    fn rejects_unknown_group_and_unknown_capability_in_validate() {
        let err_group = AuthorizationPolicy::dynamic_builder(["read".to_string()])
            .with_custom_role("reader", ["read".to_string()])
            .with_default_tenant(
                TenantPolicy::new("default").with_member(
                    MemberRule::group("typo-group", RoleAssignment::Custom("reader".into()))
                        .with_resource_deny(["prod-*".into()]),
                ),
            )
            .build()
            .unwrap_err();
        assert!(matches!(
            err_group,
            PolicyValidationError::UnknownGroup { .. }
        ));

        let err_cap = AuthorizationPolicy::dynamic_builder(["reports:delete".to_string()])
            .with_custom_role("reader", ["reports:delete".to_string()])
            .with_default_tenant(
                TenantPolicy::new("default").with_member(
                    MemberRule::user("alice", RoleAssignment::Custom("reader".into()))
                        .with_capabilities_deny(["report:delete".to_string()]),
                ),
            )
            .build()
            .unwrap_err();
        assert!(matches!(
            err_cap,
            PolicyValidationError::UnknownCapability { .. }
        ));

        let err_dup_role = AuthorizationPolicy::dynamic_builder(["read".to_string()])
            .with_custom_role("reader", ["read".to_string()])
            .with_custom_role("reader", ["read".to_string()])
            .build()
            .unwrap_err();
        assert!(matches!(
            err_dup_role,
            PolicyValidationError::DuplicateCustomRole(_)
        ));

        let err_empty_target = AuthorizationPolicy::dynamic_builder(["read".to_string()])
            .with_custom_role("reader", ["read".to_string()])
            .with_default_tenant(TenantPolicy::new("default").with_member(MemberRule::user(
                "   ",
                RoleAssignment::Custom("reader".into()),
            )))
            .build()
            .unwrap_err();
        assert!(matches!(
            err_empty_target,
            PolicyValidationError::AmbiguousMemberTarget { .. }
        ));
    }

    #[test]
    fn path_segment_matcher_enforces_strict_boundaries_and_rejects_wildcards() {
        let m = PathSegmentMatcher;

        // Valid patterns
        assert!(m.validate_pattern("*").is_ok());
        assert!(m.validate_pattern("org/").is_ok());
        assert!(m.validate_pattern("org/sub/").is_ok());
        assert!(m.validate_pattern("org/app").is_ok());

        // Invalid patterns
        for bad in [
            "",
            "org*",
            "org/*/app",
            "org/?",
            "/org/app",
            "org//app",
            "org/../app",
            "org/./app",
            "org /app",
            "org\\app",
        ] {
            assert!(m.validate_pattern(bad).is_err(), "expected invalid: {bad}");
        }

        // Strict prefix boundary: "org/" must match "org/app" & "org/sub/app", NEVER "org", "org/", or "org-secret"
        assert!(m.matches("org/", "org/app"));
        assert!(m.matches("org/", "org/sub/app"));
        assert!(!m.matches("org/", "org"));
        assert!(!m.matches("org/", "org/"));
        assert!(!m.matches("org/", "org-secret"));
        assert!(!m.matches("org/", "org-secret/app"));

        // Exact match
        assert!(m.matches("org/app", "org/app"));
        assert!(!m.matches("org/app", "org/app/extra"));

        // Traversal / malformed runtime resources rejected even for "*" and "org/"
        for bad_res in [
            "",
            "/org/app",
            "org/app/",
            "org//app",
            "org/../secret",
            "org/./app",
            "org/..\\secret",
        ] {
            assert!(
                !m.matches("*", bad_res),
                "expected rejected resource: {bad_res}"
            );
            assert!(
                !m.matches("org/", bad_res),
                "expected rejected resource: {bad_res}"
            );
        }
    }

    #[test]
    fn service_account_and_user_are_strictly_isolated_on_name_collision() {
        let policy = AuthorizationPolicy::dynamic_builder([
            "pull".to_string(),
            "push".to_string(),
            "delete".to_string(),
        ])
        .with_resource_matcher(Arc::new(PathSegmentMatcher))
        .with_group(GroupDefinition {
            name: "admins".into(),
            users: vec!["deploy".into()],
        })
        .with_default_tenant(
            TenantPolicy::new("default")
                .with_member(
                    MemberRule::user_grants("deploy", ["delete".to_string()])
                        .with_resource_allow(["org/".into()]),
                )
                .with_member(
                    MemberRule::group_grants("admins", ["push".to_string()])
                        .with_resource_allow(["org/".into()]),
                )
                .with_member(
                    MemberRule::service_account_grants("deploy", ["pull".to_string()])
                        .with_resource_allow(["org/".into()]),
                ),
        )
        .build()
        .unwrap();

        let sa = Principal::service_account("deploy");
        let human = Principal::user("deploy", SystemRole::User);

        // Service account gets ONLY its own rule ("pull"), never user ("delete") or group ("push")
        let sa_dec = policy
            .authorize_default(sa, "org/app", &"pull".to_string())
            .unwrap();
        assert_eq!(sa_dec.sources, vec!["ServiceAccount: deploy"]);
        assert!(policy
            .check_permission_default(sa, "org/app", &"push".to_string())
            .is_err());
        assert!(policy
            .check_permission_default(sa, "org/app", &"delete".to_string())
            .is_err());

        // Human user gets user ("delete") + group ("push"), never service_account ("pull")
        assert!(policy
            .check_permission_default(human, "org/app", &"delete".to_string())
            .is_ok());
        assert!(policy
            .check_permission_default(human, "org/app", &"push".to_string())
            .is_ok());
        assert!(policy
            .check_permission_default(human, "org/app", &"pull".to_string())
            .is_err());

        // Anonymous matches no MemberRules
        assert!(policy
            .check_permission_default(Principal::Anonymous, "org/app", &"pull".to_string())
            .is_err());
    }

    #[test]
    fn public_access_policy_longest_prefix_tie_breaking_and_malformed_rejection() {
        let policy = AuthorizationPolicy::dynamic_builder(["pull".to_string(), "push".to_string()])
            .with_resource_matcher(Arc::new(PathSegmentMatcher))
            .with_default_tenant(
                TenantPolicy::new("default")
                    .with_public_access(
                        PublicAccessPolicy::new()
                            .with_default_public(true)
                            .with_public_capabilities(["pull".to_string()])
                            .with_public_patterns([
                                "org/".into(),
                                "org/private/public-leaf".into(),
                                "tie/repo".into(),
                            ])
                            .with_private_patterns(["org/private/".into(), "tie/repo".into()]),
                    )
                    .with_member(
                        MemberRule::user_grants("bob", ["pull".to_string()])
                            .with_resource_deny(["org/app".into()]),
                    ),
            )
            .build()
            .unwrap();

        // Public prefix matches
        assert!(policy
            .check_permission_default(Principal::Anonymous, "org/app", &"pull".to_string())
            .is_ok());
        // Public never grants unlisted capability ("push")
        assert!(policy
            .check_permission_default(Principal::Anonymous, "org/app", &"push".to_string())
            .is_err());
        // More specific private prefix overrides public prefix
        assert!(policy
            .check_permission_default(Principal::Anonymous, "org/private/app", &"pull".to_string())
            .is_err());
        // Exact public leaf overrides private prefix
        assert!(policy
            .check_permission_default(
                Principal::Anonymous,
                "org/private/public-leaf",
                &"pull".to_string()
            )
            .is_ok());
        // Equal-specificity tie resolves fail-closed to private
        assert!(policy
            .check_permission_default(Principal::Anonymous, "tie/repo", &"pull".to_string())
            .is_err());
        // Unmatched valid resource falls back to default_public = true
        assert!(policy
            .check_permission_default(Principal::Anonymous, "other/repo", &"pull".to_string())
            .is_ok());
        // Malformed/traversal resource MUST fail closed even with default_public = true!
        assert!(policy
            .check_permission_default(
                Principal::Anonymous,
                "org/private/../secret",
                &"pull".to_string()
            )
            .is_err());
        // Explicit resource_deny on authenticated user still denies them
        assert!(policy
            .check_permission_default(
                Principal::user("bob", SystemRole::User),
                "org/app",
                &"pull".to_string()
            )
            .is_err());
    }

    #[test]
    fn glob_matcher_specificity_ignores_wildcard_padding() {
        let policy = AuthorizationPolicy::dynamic_builder(["read".to_string()])
            .with_default_tenant(
                TenantPolicy::new("default").with_public_access(
                    PublicAccessPolicy::new()
                        .with_public_capabilities(["read".to_string()])
                        .with_public_patterns(["org/******".into()])
                        .with_private_patterns(["org/sec*".into()]),
                ),
            )
            .build()
            .unwrap();

        // "org/sec*" (7 literal chars) must beat "org/******" (4 literal chars)
        assert!(policy
            .check_permission_default(Principal::Anonymous, "org/secret", &"read".to_string())
            .is_err());
        assert!(policy
            .check_permission_default(Principal::Anonymous, "org/public", &"read".to_string())
            .is_ok());

        // "**" and "*" must tie fail-closed to private
        let tie_policy = AuthorizationPolicy::dynamic_builder(["read".to_string()])
            .with_default_tenant(
                TenantPolicy::new("default").with_public_access(
                    PublicAccessPolicy::new()
                        .with_public_capabilities(["read".to_string()])
                        .with_public_patterns(["**".into()])
                        .with_private_patterns(["*".into()]),
                ),
            )
            .build()
            .unwrap();
        assert!(tie_policy
            .check_permission_default(Principal::Anonymous, "any-res", &"read".to_string())
            .is_err());
    }

    #[test]
    fn query_apis_intersect_filter_and_who_can_access() {
        let policy = AuthorizationPolicy::dynamic_builder([
            "pull".to_string(),
            "push".to_string(),
            "delete".to_string(),
        ])
        .with_resource_matcher(Arc::new(PathSegmentMatcher))
        .with_group(GroupDefinition {
            name: "devs".into(),
            users: vec!["alice".into(), "bob".into()],
        })
        .with_default_tenant(
            TenantPolicy::new("default")
                .with_public_access(
                    PublicAccessPolicy::new()
                        .with_public_capabilities(["pull".to_string()])
                        .with_public_patterns(["public/".into()]),
                )
                .with_member(
                    MemberRule::group_grants("devs", ["pull".to_string(), "push".to_string()])
                        .with_resource_allow(["team/".into()]),
                )
                .with_member(
                    MemberRule::user("bob", RoleAssignment::None)
                        .with_resource_deny(["team/secret".into()]),
                )
                .with_member(
                    MemberRule::service_account_grants(
                        "ci",
                        ["pull".to_string(), "push".to_string()],
                    )
                    .with_resource_allow(["team/app".into()]),
                ),
        )
        .build()
        .unwrap();

        let alice = Principal::user("alice", SystemRole::User);
        let bob = Principal::user("bob", SystemRole::User);

        // 1. intersect_capabilities
        let reqs = vec![
            (
                "team/app",
                HashSet::from(["pull".to_string(), "delete".to_string()]),
            ),
            (
                "team/secret",
                HashSet::from(["pull".to_string(), "push".to_string()]),
            ),
            ("other/repo", HashSet::from(["pull".to_string()])),
        ];
        let alice_granted = policy.intersect_capabilities_default(alice, &reqs);
        assert_eq!(alice_granted.len(), 2);
        assert_eq!(alice_granted[0].0, "team/app");
        assert_eq!(alice_granted[0].1, HashSet::from(["pull".to_string()]));
        assert_eq!(alice_granted[1].0, "team/secret");

        // Bob is denied team/secret
        let bob_granted = policy.intersect_capabilities_default(bob, &reqs);
        assert_eq!(bob_granted.len(), 1);
        assert_eq!(bob_granted[0].0, "team/app");

        // 2. filter_accessible
        let all_repos = ["public/img", "team/app", "team/secret", "other/img"];
        assert_eq!(
            policy.filter_accessible_default(bob, all_repos, &"pull".to_string()),
            vec!["public/img", "team/app"]
        );
        assert_eq!(
            policy.filter_accessible_default(Principal::Anonymous, all_repos, &"pull".to_string()),
            vec!["public/img"]
        );

        // 3. who_can_access
        let report_app = policy.who_can_access_default("team/app").unwrap();
        assert!(!report_app.public_access);
        assert!(report_app.users.contains_key("alice"));
        assert!(report_app.users.contains_key("bob"));
        assert!(report_app.groups.contains_key("devs"));
        assert!(report_app.service_accounts.contains_key("ci"));

        let report_secret = policy.who_can_access_default("team/secret").unwrap();
        assert!(report_secret.users.contains_key("alice"));
        assert!(!report_secret.users.contains_key("bob")); // hard-denied
        assert!(!report_secret.service_accounts.contains_key("ci"));
    }

    #[test]
    fn policy_store_supports_concurrent_reads_and_atomic_hot_swap() {
        let p1 = AuthorizationPolicy::dynamic_builder(["read".to_string()])
            .with_default_tenant(
                TenantPolicy::new("default")
                    .with_member(MemberRule::user_grants("alice", ["read".to_string()])),
            )
            .build()
            .unwrap();

        let p2 = AuthorizationPolicy::dynamic_builder(["read".to_string()])
            .with_default_tenant(
                TenantPolicy::new("default")
                    .with_member(MemberRule::user_grants("bob", ["read".to_string()])),
            )
            .build()
            .unwrap();

        let store = PolicyStore::new(p1);
        let reader_store = store.clone();

        let handle = std::thread::spawn(move || {
            for _ in 0..200 {
                let snap = reader_store.load();
                let alice_ok = snap
                    .check_permission_default(
                        Principal::user("alice", SystemRole::User),
                        "res",
                        &"read".to_string(),
                    )
                    .is_ok();
                let bob_ok = snap
                    .check_permission_default(
                        Principal::user("bob", SystemRole::User),
                        "res",
                        &"read".to_string(),
                    )
                    .is_ok();
                // Each snapshot is atomically either p1 (alice only) or p2 (bob only).
                assert_ne!(alice_ok, bob_ok);
            }
        });

        store.replace(p2);
        handle.join().unwrap();

        let final_snap = store.load();
        assert!(final_snap
            .check_permission_default(
                Principal::user("bob", SystemRole::User),
                "res",
                &"read".to_string()
            )
            .is_ok());
        assert!(final_snap
            .check_permission_default(
                Principal::user("alice", SystemRole::User),
                "res",
                &"read".to_string()
            )
            .is_err());
    }

    #[test]
    fn per_tenant_groups_are_isolated_and_reject_global_collisions() {
        let policy =
            AuthorizationPolicy::dynamic_builder(["read".to_string(), "write".to_string()])
                .with_group(GroupDefinition {
                    name: "corp-auditors".into(),
                    users: vec!["auditor".into()],
                })
                .with_tenant(
                    TenantPolicy::new("tenant-a")
                        .with_group(GroupDefinition {
                            name: "admins".into(),
                            users: vec!["alice".into()],
                        })
                        .with_member(MemberRule::group_grants("admins", ["write".to_string()]))
                        .with_member(MemberRule::group_grants(
                            "corp-auditors",
                            ["read".to_string()],
                        )),
                )
                .with_tenant(
                    TenantPolicy::new("tenant-b")
                        .with_group(GroupDefinition {
                            name: "admins".into(),
                            users: vec!["bob".into()],
                        })
                        .with_member(MemberRule::group_grants("admins", ["write".to_string()])),
                )
                .build()
                .unwrap();

        let ta = TenantId::new("tenant-a");
        let tb = TenantId::new("tenant-b");
        let alice = Principal::user("alice", SystemRole::User);
        let bob = Principal::user("bob", SystemRole::User);
        let auditor = Principal::user("auditor", SystemRole::User);

        // Tenant A's "admins" contains alice only; Tenant B's "admins" contains bob only.
        assert!(policy
            .check_permission(alice, Some(&ta), "res", None, &"write".to_string())
            .is_ok());
        assert!(policy
            .check_permission(bob, Some(&ta), "res", None, &"write".to_string())
            .is_err());
        assert!(policy
            .check_permission(bob, Some(&tb), "res", None, &"write".to_string())
            .is_ok());
        assert!(policy
            .check_permission(alice, Some(&tb), "res", None, &"write".to_string())
            .is_err());
        // Global group works inside tenant-a
        assert!(policy
            .check_permission(auditor, Some(&ta), "res", None, &"read".to_string())
            .is_ok());
        // groups_for_tenant returns local + global
        assert_eq!(policy.groups_for_tenant(Some(&ta)).len(), 2);
        // who_can_access resolves tenant-local groups
        let report_a = policy.who_can_access(Some(&ta), "res", None).unwrap();
        assert!(report_a.users.contains_key("alice"));
        assert!(!report_a.users.contains_key("bob"));
        assert!(report_a.groups.contains_key("admins"));

        // Global <-> tenant collision must fail fast at build time.
        let err_collision = AuthorizationPolicy::dynamic_builder(["read".to_string()])
            .with_group(GroupDefinition {
                name: "shared".into(),
                users: vec!["alice".into()],
            })
            .with_tenant(TenantPolicy::new("t1").with_group(GroupDefinition {
                name: "shared".into(),
                users: vec!["bob".into()],
            }))
            .build()
            .unwrap_err();
        assert!(matches!(
            err_collision,
            PolicyValidationError::GroupNameCollision { .. }
        ));

        // Cross-tenant group reference must fail fast with UnknownGroup.
        let err_cross = AuthorizationPolicy::dynamic_builder(["read".to_string()])
            .with_tenant(TenantPolicy::new("t1").with_group(GroupDefinition {
                name: "t1-only".into(),
                users: vec!["alice".into()],
            }))
            .with_tenant(
                TenantPolicy::new("t2")
                    .with_member(MemberRule::group_grants("t1-only", ["read".to_string()])),
            )
            .build()
            .unwrap_err();
        assert!(matches!(
            err_cross,
            PolicyValidationError::UnknownGroup { .. }
        ));

        // Empty member username in group must fail fast.
        let err_bad_member = AuthorizationPolicy::dynamic_builder(["read".to_string()])
            .with_group(GroupDefinition {
                name: "devs".into(),
                users: vec!["  ".into()],
            })
            .build()
            .unwrap_err();
        assert!(matches!(
            err_bad_member,
            PolicyValidationError::InvalidGroupMember { .. }
        ));
    }
}
