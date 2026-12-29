//! Fail-closed, multi-tenant capability/role authorization, host tenancy routing,
//! and optional SigV4 / YAML credential adapters.

#![forbid(unsafe_code)]
//!
//! # Quick Start (Dynamic String Capabilities)
//! ```rust
//! use tenant_authz::prelude::*;
//!
//! let policy = AuthorizationPolicy::dynamic_builder([
//!     "reports:read".to_string(),
//!     "reports:write".to_string(),
//! ])
//! .with_custom_role("analyst", ["reports:read".to_string()])
//! .with_default_tenant(
//!     TenantPolicy::new("default").with_member(
//!         MemberRule::user("alice", RoleAssignment::Custom("analyst".into()))
//!             .with_resource_allow(["q*".into()])
//!             .with_resource_deny(["q4-secret*".into()]),
//!     ),
//! )
//! .build()
//! .expect("valid policy");
//!
//! let alice = AuthenticatedUser::new("alice", SystemRole::User);
//! assert!(policy
//!     .check_permission(&alice, None, "q4-revenue", None, &"reports:read".to_string())
//!     .is_ok());
//! assert!(policy
//!     .check_permission(&alice, None, "q4-secret", None, &"reports:read".to_string())
//!     .is_err());
//! ```
//!
//! # Single-Tenant Hierarchical Namespaces (OCI Registry / REST APIs)
//! ```rust
//! use std::sync::Arc;
//! use tenant_authz::prelude::*;
//!
//! let policy = AuthorizationPolicy::dynamic_builder(["pull".to_string(), "push".to_string()])
//!     .with_resource_matcher(Arc::new(PathSegmentMatcher))
//!     .with_default_tenant(
//!         TenantPolicy::new("default")
//!             .with_public_access(
//!                 PublicAccessPolicy::new()
//!                     .with_public_capabilities(["pull".to_string()])
//!                     .with_public_patterns(["library/".into()])
//!                     .with_private_patterns(["library/internal".into()]),
//!             )
//!             .with_member(
//!                 MemberRule::service_account_grants("ci-bot", ["pull".to_string(), "push".to_string()])
//!                     .with_resource_allow(["acme/".into()]),
//!             ),
//!     )
//!     .build()
//!     .expect("valid policy");
//!
//! let store = PolicyStore::new(policy);
//! let snap = store.load();
//!
//! assert!(snap.check_permission_default(Principal::Anonymous, "library/alpine", &"pull".to_string()).is_ok());
//! assert!(snap.check_permission_default(Principal::Anonymous, "library/internal", &"pull".to_string()).is_err());
//! assert!(snap.check_permission_default(Principal::service_account("ci-bot"), "acme/api", &"push".to_string()).is_ok());
//! assert!(snap.check_permission_default(Principal::service_account("ci-bot"), "acme-other/api", &"push".to_string()).is_err());
//! ```

pub mod audit;
pub mod authn;
pub mod authz;
pub mod error;
pub mod identity;
pub mod prelude;
pub mod tenancy;

#[cfg(feature = "sigv4")]
pub mod sigv4;

#[cfg(feature = "yaml")]
pub mod yaml;
