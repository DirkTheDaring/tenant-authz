use crate::identity::TenantId;
use std::collections::HashSet;
use thiserror::Error;

/// Transport-agnostic host headers extracted from an incoming request.
///
/// Security note: if multiple `Forwarded` or `X-Forwarded-Host` header lines are present,
/// callers MUST pass the **last** (rightmost / closest trusted proxy) occurrence or join
/// all occurrences with `,`. Multiple `Host` headers should be rejected before routing.
#[derive(Debug, Default, Clone, Copy)]
pub struct HostHeaders<'a> {
    pub forwarded: Option<&'a str>,
    pub x_forwarded_host: Option<&'a str>,
    pub host: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantRoutingRule {
    pub host: String,
    pub tenant: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TenantResolutionError {
    #[error("Unknown tenant for Host")]
    UnknownHost,

    #[error("Configured routing rule references non-existent tenant '{0}'")]
    MissingTenantDefinition(String),

    #[error("Invalid host pattern '{0}' in tenant routing rule")]
    InvalidRoutingRuleHost(String),

    #[error("Duplicate host pattern '{0}' in tenant routing rules")]
    DuplicateRoutingRuleHost(String),

    #[error(
        "Catch-all '*' routing rule must be placed last so it does not shadow exact host rules"
    )]
    ShadowedCatchAllRule,
}

/// Controls which reverse-proxy host headers `TenantResolver` trusts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ForwardedHeaderTrust {
    /// Trust `Host` only (secure default).
    #[default]
    None,
    /// Trust `X-Forwarded-Host` (falling back to `Host` if absent); ignore `Forwarded`.
    XForwardedHostOnly,
    /// Trust RFC 7239 `Forwarded` (falling back to `Host` if absent); ignore `X-Forwarded-Host`.
    ForwardedOnly,
    /// Trust either `Forwarded` or `X-Forwarded-Host`, but fail closed if BOTH are present and
    /// disagree (prevents cross-header spoofing when a proxy only overwrites one of them).
    BothMustAgree,
}

/// Resolves tenant identity from incoming request host headers.
///
/// Security default: `ForwardedHeaderTrust::None` (trusts `Host` only).
/// Opt in via `.with_forwarded_header_trust(...)` or `.with_trust_forwarded_headers(true)` only
/// when deployed behind a trusted reverse proxy that strips client-supplied forwarding headers.
#[derive(Debug, Clone)]
pub struct TenantResolver {
    enabled: bool,
    rules: Vec<TenantRoutingRule>,
    valid_tenants: HashSet<String>,
    forwarded_trust: ForwardedHeaderTrust,
}

impl TenantResolver {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            rules: Vec::new(),
            valid_tenants: HashSet::new(),
            forwarded_trust: ForwardedHeaderTrust::None,
        }
    }

    pub fn new(rules: Vec<TenantRoutingRule>, valid_tenants: HashSet<String>) -> Self {
        Self {
            enabled: true,
            rules,
            valid_tenants,
            forwarded_trust: ForwardedHeaderTrust::None,
        }
    }

    /// Creates a `TenantResolver` and validates all routing rules fail-fast at startup.
    pub fn try_new(
        rules: Vec<TenantRoutingRule>,
        valid_tenants: HashSet<String>,
    ) -> Result<Self, TenantResolutionError> {
        let resolver = Self::new(rules, valid_tenants);
        resolver.validate()?;
        Ok(resolver)
    }

    /// Validates routing rule integrity:
    /// - Rejects empty/malformed rule hosts.
    /// - Rejects duplicate normalized rule hosts.
    /// - Rejects catch-all `*` rules that are not placed last.
    /// - Rejects rules targeting tenants missing from `valid_tenants`.
    pub fn validate(&self) -> Result<(), TenantResolutionError> {
        if !self.enabled {
            return Ok(());
        }

        let mut seen = HashSet::new();
        for (idx, rule) in self.rules.iter().enumerate() {
            if !self.valid_tenants.contains(&rule.tenant) {
                return Err(TenantResolutionError::MissingTenantDefinition(
                    rule.tenant.clone(),
                ));
            }

            let trimmed = rule.host.trim();
            if trimmed == "*" {
                if !seen.insert("*".to_string()) {
                    return Err(TenantResolutionError::DuplicateRoutingRuleHost(
                        "*".to_string(),
                    ));
                }
                if idx + 1 != self.rules.len() {
                    return Err(TenantResolutionError::ShadowedCatchAllRule);
                }
                continue;
            }

            let Some(norm) = normalize_host_for_match(&rule.host, false) else {
                return Err(TenantResolutionError::InvalidRoutingRuleHost(
                    rule.host.clone(),
                ));
            };
            if !seen.insert(norm.clone()) {
                return Err(TenantResolutionError::DuplicateRoutingRuleHost(norm));
            }
        }

        Ok(())
    }

    /// Enables or disables trusting forwarded host headers.
    /// When `true`, uses `ForwardedHeaderTrust::BothMustAgree` so conflicting `Forwarded` and
    /// `X-Forwarded-Host` headers fail closed.
    pub fn with_trust_forwarded_headers(mut self, trust: bool) -> Self {
        self.forwarded_trust = if trust {
            ForwardedHeaderTrust::BothMustAgree
        } else {
            ForwardedHeaderTrust::None
        };
        self
    }

    /// Sets an explicit reverse-proxy header trust policy.
    pub fn with_forwarded_header_trust(mut self, trust: ForwardedHeaderTrust) -> Self {
        self.forwarded_trust = trust;
        self
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn trust_forwarded_headers(&self) -> bool {
        self.forwarded_trust != ForwardedHeaderTrust::None
    }

    pub fn forwarded_header_trust(&self) -> ForwardedHeaderTrust {
        self.forwarded_trust
    }

    pub fn resolve(
        &self,
        headers: &HostHeaders<'_>,
    ) -> Result<Option<TenantId>, TenantResolutionError> {
        if !self.enabled {
            return Ok(None);
        }

        let tenant_id = resolve_tenant_id_with_trust(headers, &self.rules, self.forwarded_trust)
            .ok_or(TenantResolutionError::UnknownHost)?;

        if self.valid_tenants.contains(&tenant_id) {
            Ok(Some(TenantId::new(tenant_id)))
        } else {
            Err(TenantResolutionError::MissingTenantDefinition(tenant_id))
        }
    }
}

pub fn resolve_tenant_id(
    headers: &HostHeaders<'_>,
    rules: &[TenantRoutingRule],
    trust_forwarded_headers: bool,
) -> Option<String> {
    let trust = if trust_forwarded_headers {
        ForwardedHeaderTrust::BothMustAgree
    } else {
        ForwardedHeaderTrust::None
    };
    resolve_tenant_id_with_trust(headers, rules, trust)
}

pub fn resolve_tenant_id_with_trust(
    headers: &HostHeaders<'_>,
    rules: &[TenantRoutingRule],
    trust: ForwardedHeaderTrust,
) -> Option<String> {
    let host_norm = extract_normalized_host(headers, trust)?;

    for rule in rules {
        if host_rule_matches(&rule.host, &host_norm) {
            return Some(rule.tenant.clone());
        }
    }

    None
}

fn host_rule_matches(rule_host: &str, request_host_normalized: &str) -> bool {
    if request_host_normalized.is_empty() {
        return false;
    }
    if rule_host.trim() == "*" {
        return true;
    }
    normalize_host_for_match(rule_host, false).as_deref() == Some(request_host_normalized)
}

fn extract_normalized_host(
    headers: &HostHeaders<'_>,
    trust: ForwardedHeaderTrust,
) -> Option<String> {
    match trust {
        ForwardedHeaderTrust::None => normalize_host_for_match(headers.host?, false),
        ForwardedHeaderTrust::XForwardedHostOnly => {
            if let Some(xfh) = headers.x_forwarded_host {
                normalize_host_for_match(xfh, true)
            } else {
                normalize_host_for_match(headers.host?, false)
            }
        }
        ForwardedHeaderTrust::ForwardedOnly => {
            if let Some(fwd) = headers.forwarded {
                match parse_forwarded_host(fwd) {
                    ForwardedParse::Host(h) => normalize_host_for_match(&h, false),
                    ForwardedParse::Absent => normalize_host_for_match(headers.host?, false),
                    ForwardedParse::Malformed => None,
                }
            } else {
                normalize_host_for_match(headers.host?, false)
            }
        }
        ForwardedHeaderTrust::BothMustAgree => {
            let fwd_host = match headers.forwarded {
                Some(fwd) => match parse_forwarded_host(fwd) {
                    ForwardedParse::Host(h) => Some(normalize_host_for_match(&h, false)?),
                    ForwardedParse::Absent => None,
                    ForwardedParse::Malformed => return None,
                },
                None => None,
            };
            let xfh_host = match headers.x_forwarded_host {
                Some(xfh) => Some(normalize_host_for_match(xfh, true)?),
                None => None,
            };
            match (fwd_host, xfh_host) {
                (Some(f), Some(x)) => {
                    if f == x {
                        Some(f)
                    } else {
                        // Fail closed on conflicting Forwarded vs X-Forwarded-Host headers.
                        None
                    }
                }
                (Some(f), None) => Some(f),
                (None, Some(x)) => Some(x),
                (None, None) => normalize_host_for_match(headers.host?, false),
            }
        }
    }
}

enum ForwardedParse {
    Host(String),
    Absent,
    Malformed,
}

/// Quote-aware RFC 7239 `Forwarded` parser. Takes the rightmost hop and rejects
/// duplicate or empty `host=` parameters within that hop.
fn parse_forwarded_host(forwarded: &str) -> ForwardedParse {
    let Some(hops) = split_outside_quotes(forwarded, b',') else {
        return ForwardedParse::Malformed;
    };
    let Some(last) = hops.into_iter().last() else {
        return ForwardedParse::Absent;
    };
    let last = last.trim();
    if last.is_empty() {
        return ForwardedParse::Malformed;
    }

    let Some(params) = split_outside_quotes(last, b';') else {
        return ForwardedParse::Malformed;
    };

    let mut found: Option<String> = None;
    for part in params {
        let part = part.trim();
        let bytes = part.as_bytes();
        if bytes.len() >= 5 && bytes[..5].eq_ignore_ascii_case(b"host=") {
            if found.is_some() {
                return ForwardedParse::Malformed;
            }
            let raw_val = part[5..].trim();
            let Some(unquoted) = unquote_rfc7239(raw_val) else {
                return ForwardedParse::Malformed;
            };
            if unquoted.is_empty() {
                return ForwardedParse::Malformed;
            }
            found = Some(unquoted);
        }
    }

    match found {
        Some(h) => ForwardedParse::Host(h),
        None => ForwardedParse::Absent,
    }
}

/// Splits `s` on `delim` outside double-quoted strings, returning `None` on unterminated quotes.
fn split_outside_quotes(s: &str, delim: u8) -> Option<Vec<&str>> {
    let bytes = s.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == delim {
            parts.push(&s[start..i]);
            start = i + 1;
        }
    }

    if in_quotes || escaped {
        return None;
    }

    parts.push(&s[start..]);
    Some(parts)
}

fn unquote_rfc7239(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] == b'"' {
        if bytes.len() < 2 || bytes[bytes.len() - 1] != b'"' {
            return None;
        }
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                out.push(chars.next()?);
            } else if c == '"' {
                return None;
            } else {
                out.push(c);
            }
        }
        Some(out)
    } else if s.contains('"') {
        None
    } else {
        Some(s.to_string())
    }
}

fn normalize_host_for_match(host: &str, allow_comma_list: bool) -> Option<String> {
    let candidate = if allow_comma_list {
        host.rsplit(',').next().unwrap_or("").trim()
    } else {
        if host.contains(',') {
            return None;
        }
        host.trim()
    };

    if candidate.is_empty() {
        return None;
    }
    if candidate
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '@' | '\\' | '?' | '#'))
    {
        return None;
    }

    let without_port = if candidate.starts_with('[') {
        let end = candidate.find(']')?;
        if end <= 1 {
            return None;
        }
        let rest = &candidate[end + 1..];
        if !rest.is_empty() {
            let port_str = rest.strip_prefix(':')?;
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            port_str.parse::<u16>().ok()?;
        }
        &candidate[..=end]
    } else if let Some((h, port_str)) = candidate.split_once(':') {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        port_str.parse::<u16>().ok()?;
        h
    } else {
        candidate
    };

    let mut normalized = without_port.trim().to_ascii_lowercase();
    if normalized.contains("..") {
        return None;
    }
    // Strip a single trailing FQDN dot (e.g. `dev.example.com.` -> `dev.example.com`)
    // so trailing-dot DNS requests cannot escape exact host rules into a `*` catch-all.
    if let Some(stripped) = normalized.strip_suffix('.') {
        normalized = stripped.to_string();
    }
    if normalized.is_empty() || normalized.starts_with('.') {
        None
    } else {
        Some(normalized)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_defaults_to_untrusted_forwarded_headers() {
        let resolver = TenantResolver::new(
            vec![
                TenantRoutingRule {
                    host: "secure.local".into(),
                    tenant: "secure".into(),
                },
                TenantRoutingRule {
                    host: "public.local".into(),
                    tenant: "public".into(),
                },
            ],
            HashSet::from(["secure".into(), "public".into()]),
        );

        assert!(!resolver.trust_forwarded_headers());

        let headers = HostHeaders {
            host: Some("public.local"),
            forwarded: Some("host=secure.local;proto=https"),
            x_forwarded_host: Some("secure.local"),
        };

        assert_eq!(
            resolver.resolve(&headers).unwrap().unwrap().as_str(),
            "public"
        );
    }

    #[test]
    fn resolves_exact_host_before_catch_all() {
        let rules = vec![
            TenantRoutingRule {
                host: "dev.example.com".into(),
                tenant: "dev".into(),
            },
            TenantRoutingRule {
                host: "*".into(),
                tenant: "default".into(),
            },
        ];

        let headers = HostHeaders {
            host: Some("dev.example.com"),
            ..Default::default()
        };

        assert_eq!(
            resolve_tenant_id(&headers, &rules, false).as_deref(),
            Some("dev")
        );
    }

    #[test]
    fn resolves_catch_all_when_no_exact_match() {
        let rules = vec![
            TenantRoutingRule {
                host: "dev.example.com".into(),
                tenant: "dev".into(),
            },
            TenantRoutingRule {
                host: "*".into(),
                tenant: "default".into(),
            },
        ];

        let headers = HostHeaders {
            host: Some("unknown.example.com"),
            ..Default::default()
        };

        assert_eq!(
            resolve_tenant_id(&headers, &rules, false).as_deref(),
            Some("default")
        );
    }

    #[test]
    fn forwarded_host_takes_precedence_when_explicitly_trusted() {
        let resolver = TenantResolver::new(
            vec![TenantRoutingRule {
                host: "prod.example.com".into(),
                tenant: "prod".into(),
            }],
            HashSet::from(["prod".into()]),
        )
        .with_trust_forwarded_headers(true);

        let headers = HostHeaders {
            host: Some("dev.example.com"),
            forwarded: Some("host=prod.example.com;proto=https"),
            x_forwarded_host: None,
        };

        assert_eq!(
            resolver.resolve(&headers).unwrap().unwrap().as_str(),
            "prod"
        );
    }

    #[test]
    fn strips_port_for_matching() {
        let rules = vec![TenantRoutingRule {
            host: "dev.example.com".into(),
            tenant: "dev".into(),
        }];

        let headers = HostHeaders {
            host: Some("dev.example.com:8080"),
            ..Default::default()
        };

        assert_eq!(
            resolve_tenant_id(&headers, &rules, false).as_deref(),
            Some("dev")
        );
    }

    #[test]
    fn forwarded_uses_rightmost_hop_and_case_insensitive_host_param() {
        let rules = vec![
            TenantRoutingRule {
                host: "spoofed.local".into(),
                tenant: "spoofed".into(),
            },
            TenantRoutingRule {
                host: "trusted.local".into(),
                tenant: "trusted".into(),
            },
        ];

        let headers = HostHeaders {
            host: Some("internal.local"),
            forwarded: Some("host=spoofed.local, Host=trusted.local;proto=https"),
            x_forwarded_host: None,
        };
        assert_eq!(
            resolve_tenant_id(&headers, &rules, true).as_deref(),
            Some("trusted")
        );

        let xfh_headers = HostHeaders {
            host: Some("internal.local"),
            forwarded: None,
            x_forwarded_host: Some("spoofed.local, trusted.local"),
        };
        assert_eq!(
            resolve_tenant_id(&xfh_headers, &rules, true).as_deref(),
            Some("trusted")
        );
    }

    #[test]
    fn rejects_conflicting_forwarded_and_x_forwarded_host() {
        let resolver = TenantResolver::new(
            vec![
                TenantRoutingRule {
                    host: "victim.local".into(),
                    tenant: "victim".into(),
                },
                TenantRoutingRule {
                    host: "attacker.local".into(),
                    tenant: "attacker".into(),
                },
            ],
            HashSet::from(["victim".into(), "attacker".into()]),
        )
        .with_trust_forwarded_headers(true);

        // Proxy sets X-Forwarded-Host=attacker.local; attacker injects Forwarded: host=victim.local
        let headers = HostHeaders {
            host: Some("internal.local"),
            forwarded: Some("host=victim.local"),
            x_forwarded_host: Some("attacker.local"),
        };
        assert_eq!(
            resolver.resolve(&headers),
            Err(TenantResolutionError::UnknownHost)
        );

        // Explicit XForwardedHostOnly ignores attacker's Forwarded header completely.
        let xfh_only =
            resolver.with_forwarded_header_trust(ForwardedHeaderTrust::XForwardedHostOnly);
        assert_eq!(
            xfh_only.resolve(&headers).unwrap().unwrap().as_str(),
            "attacker"
        );
    }

    #[test]
    fn forwarded_respects_quoted_strings_and_rejects_malformed_hosts() {
        let rules = vec![
            TenantRoutingRule {
                host: "real.local".into(),
                tenant: "real".into(),
            },
            TenantRoutingRule {
                host: "*".into(),
                tenant: "default".into(),
            },
        ];

        // Comma inside quoted string must not split the hop.
        let quoted = HostHeaders {
            host: Some("internal.local"),
            forwarded: Some(r#"host="real.local";by="proxy,host=evil.local""#),
            x_forwarded_host: None,
        };
        assert_eq!(
            resolve_tenant_id(&quoted, &rules, true).as_deref(),
            Some("real")
        );

        // Empty host="" must fail closed, not match "*".
        let empty_fwd = HostHeaders {
            host: Some("real.local"),
            forwarded: Some(r#"host="""#),
            x_forwarded_host: None,
        };
        assert_eq!(resolve_tenant_id(&empty_fwd, &rules, true), None);

        // Non-numeric port / comma in Host must fail closed, not match "*" or "real.local".
        let bad_host = HostHeaders {
            host: Some("real.local:evil"),
            ..Default::default()
        };
        assert_eq!(resolve_tenant_id(&bad_host, &rules, false), None);

        let comma_host = HostHeaders {
            host: Some("a.local,real.local"),
            ..Default::default()
        };
        assert_eq!(resolve_tenant_id(&comma_host, &rules, false), None);

        for malformed in ["evil.local?foo", "evil.local#bar", "[]"] {
            let h = HostHeaders {
                host: Some(malformed),
                ..Default::default()
            };
            assert_eq!(resolve_tenant_id(&h, &rules, false), None);
        }
    }

    #[test]
    fn non_ascii_forwarded_header_does_not_panic_and_trailing_dot_fqdn_matches() {
        let rules = vec![
            TenantRoutingRule {
                host: "dev.example.com".into(),
                tenant: "dev".into(),
            },
            TenantRoutingRule {
                host: "*".into(),
                tenant: "default".into(),
            },
        ];

        // Multi-byte UTF-8 where byte index 5 is mid-character must not panic.
        let utf8_fwd = HostHeaders {
            host: Some("dev.example.com"),
            forwarded: Some("ééé"),
            x_forwarded_host: None,
        };
        assert_eq!(
            resolve_tenant_id(&utf8_fwd, &rules, true).as_deref(),
            Some("dev")
        );

        // Trailing-dot FQDN must match exact rule, not escape to `*`.
        let fqdn = HostHeaders {
            host: Some("dev.example.com.:8443"),
            ..Default::default()
        };
        assert_eq!(
            resolve_tenant_id(&fqdn, &rules, false).as_deref(),
            Some("dev")
        );
    }

    #[test]
    fn try_new_validates_shadowed_catch_all_duplicates_and_missing_tenants() {
        let valid = HashSet::from(["dev".into(), "default".into()]);

        // Shadowed catch-all `*` before exact rule must fail.
        let err_shadow = TenantResolver::try_new(
            vec![
                TenantRoutingRule {
                    host: "*".into(),
                    tenant: "default".into(),
                },
                TenantRoutingRule {
                    host: "dev.local".into(),
                    tenant: "dev".into(),
                },
            ],
            valid.clone(),
        )
        .unwrap_err();
        assert_eq!(err_shadow, TenantResolutionError::ShadowedCatchAllRule);

        // Duplicate normalized host must fail.
        let err_dup = TenantResolver::try_new(
            vec![
                TenantRoutingRule {
                    host: "Dev.Local".into(),
                    tenant: "dev".into(),
                },
                TenantRoutingRule {
                    host: "dev.local:8080".into(),
                    tenant: "dev".into(),
                },
            ],
            valid.clone(),
        )
        .unwrap_err();
        assert!(matches!(
            err_dup,
            TenantResolutionError::DuplicateRoutingRuleHost(_)
        ));

        // Missing tenant must fail at startup.
        let err_missing = TenantResolver::try_new(
            vec![TenantRoutingRule {
                host: "dev.local".into(),
                tenant: "nonexistent".into(),
            }],
            valid.clone(),
        )
        .unwrap_err();
        assert!(matches!(
            err_missing,
            TenantResolutionError::MissingTenantDefinition(_)
        ));

        // Valid ordering passes.
        assert!(TenantResolver::try_new(
            vec![
                TenantRoutingRule {
                    host: "dev.local".into(),
                    tenant: "dev".into(),
                },
                TenantRoutingRule {
                    host: "*".into(),
                    tenant: "default".into(),
                },
            ],
            valid,
        )
        .is_ok());
    }
}
