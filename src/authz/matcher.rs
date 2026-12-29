/// Pluggable resource pattern matching strategy for `AuthorizationPolicy`.
///
/// Custom implementors only need to implement `validate_pattern` and `matches`;
/// `is_valid_resource` and `pattern_specificity` provide sensible fail-closed defaults.
pub trait ResourceMatcher: std::fmt::Debug + Send + Sync + 'static {
    /// Validates a configured resource pattern at policy build time.
    fn validate_pattern(&self, pattern: &str) -> Result<(), String>;

    /// Validates an untrusted runtime resource identifier before matching or falling back
    /// to `PublicAccessPolicy::default_public`.
    fn is_valid_resource(&self, resource: &str) -> bool {
        !resource.is_empty() && !resource.chars().any(|c| c.is_control())
    }

    /// Returns `true` if `pattern` matches `resource`.
    fn matches(&self, pattern: &str, resource: &str) -> bool;

    /// Returns `(tier, specificity_len)` used to resolve longest-prefix precedence between
    /// `public_patterns` and `private_patterns`. Higher tuple wins; ties resolve fail-closed
    /// to private.
    fn pattern_specificity(&self, pattern: &str) -> (u8, usize) {
        if pattern == "*" {
            (0, 0)
        } else {
            (1, pattern.len())
        }
    }
}

/// Default `*` / `?` glob matcher (linear, ReDoS-safe, zero-allocation for ASCII and UTF-8).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GlobMatcher;

impl ResourceMatcher for GlobMatcher {
    fn validate_pattern(&self, pattern: &str) -> Result<(), String> {
        if pattern.is_empty() {
            return Err("pattern must not be empty".to_string());
        }
        if pattern.chars().any(|c| c.is_control()) {
            return Err("pattern must not contain control characters".to_string());
        }
        Ok(())
    }

    fn matches(&self, pattern: &str, resource: &str) -> bool {
        if !self.is_valid_resource(resource) {
            return false;
        }
        glob_match(pattern, resource)
    }

    fn pattern_specificity(&self, pattern: &str) -> (u8, usize) {
        if pattern.bytes().all(|b| b == b'*') {
            return (0, 0);
        }
        let has_wildcard = pattern.contains('*') || pattern.contains('?');
        if !has_wildcard {
            (2, pattern.len())
        } else {
            let literal_len = pattern.chars().filter(|&c| c != '*' && c != '?').count();
            (1, literal_len)
        }
    }
}

/// Strict hierarchical path-segment matcher (ideal for OCI registries, namespaces, and REST paths).
///
/// Pattern rules:
/// - `"*"` matches any valid resource.
/// - `"prefix/"` matches **only** resources strictly under `"prefix/"` (e.g. `"org/app"`,
///   `"org/sub/app"` — never bare `"org"`, never `"org/"`, never sibling `"org-secret"`).
/// - `"exact"` matches iff `resource == "exact"`.
/// - Arbitrary `*` wildcards inside patterns (e.g. `"org*"`, `"org/*/app"`), leading `/`, `//`,
///   `.`/`..` segments, whitespace, and control characters are rejected.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PathSegmentMatcher;

impl PathSegmentMatcher {
    fn has_invalid_segments(s: &str) -> bool {
        s.split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    }
}

impl ResourceMatcher for PathSegmentMatcher {
    fn validate_pattern(&self, pattern: &str) -> Result<(), String> {
        if pattern.is_empty() {
            return Err("pattern must not be empty".to_string());
        }
        if pattern == "*" {
            return Ok(());
        }
        if pattern
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        {
            return Err(
                "pattern must not contain whitespace, backslashes, or control characters"
                    .to_string(),
            );
        }
        if pattern.contains('*') || pattern.contains('?') {
            return Err(
                "arbitrary wildcards are not permitted; use standalone '*' or trailing '/' prefix"
                    .to_string(),
            );
        }
        if pattern.starts_with('/') {
            return Err("pattern must not start with '/'".to_string());
        }

        let check_part = pattern.strip_suffix('/').unwrap_or(pattern);
        if check_part.is_empty() || Self::has_invalid_segments(check_part) {
            return Err("pattern contains empty or traversal ('.'/'..') segments".to_string());
        }

        Ok(())
    }

    fn is_valid_resource(&self, resource: &str) -> bool {
        if resource.is_empty()
            || resource.starts_with('/')
            || resource.ends_with('/')
            || resource
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        {
            return false;
        }
        !Self::has_invalid_segments(resource)
    }

    fn matches(&self, pattern: &str, resource: &str) -> bool {
        if !self.is_valid_resource(resource) {
            return false;
        }
        if pattern == "*" {
            return true;
        }
        if pattern.ends_with('/') {
            resource.starts_with(pattern) && resource.len() > pattern.len()
        } else {
            resource == pattern
        }
    }

    fn pattern_specificity(&self, pattern: &str) -> (u8, usize) {
        if pattern == "*" {
            (0, 0)
        } else if pattern.ends_with('/') {
            (1, pattern.len())
        } else {
            (2, pattern.len())
        }
    }
}

/// Linear iterative glob matching supporting `*` (any sequence) and `?` (single Unicode scalar).
/// Immune to exponential ReDoS backtracking and zero-allocation for both ASCII and UTF-8.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        return glob_match_ascii(pattern.as_bytes(), text.as_bytes());
    }
    glob_match_utf8(pattern, text)
}

fn glob_match_ascii(pattern: &[u8], text: &[u8]) -> bool {
    let mut p = 0usize;
    let mut t = 0usize;
    let mut star_p: Option<usize> = None;
    let mut star_t: usize = 0;

    while t < text.len() {
        if p < pattern.len() {
            if pattern[p] == b'?' {
                p += 1;
                t += 1;
                continue;
            }
            if pattern[p] == b'*' {
                star_p = Some(p);
                p += 1;
                star_t = t;
                continue;
            }
            if pattern[p] == text[t] {
                p += 1;
                t += 1;
                continue;
            }
        }

        if let Some(sp) = star_p {
            p = sp + 1;
            star_t += 1;
            t = star_t;
        } else {
            return false;
        }
    }

    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }

    p == pattern.len()
}

fn glob_match_utf8(pattern: &str, text: &str) -> bool {
    let mut p = 0usize;
    let mut t = 0usize;
    let mut star_p: Option<usize> = None;
    let mut star_t: usize = 0;

    while t < text.len() {
        let tc = text[t..].chars().next().unwrap();
        if let Some(pc) = pattern[p..].chars().next() {
            if pc == '?' {
                p += pc.len_utf8();
                t += tc.len_utf8();
                continue;
            }
            if pc == '*' {
                star_p = Some(p);
                p += pc.len_utf8();
                star_t = t;
                continue;
            }
            if pc == tc {
                p += pc.len_utf8();
                t += tc.len_utf8();
                continue;
            }
        }

        if let Some(sp) = star_p {
            let star_tc = text[star_t..].chars().next().unwrap();
            star_t += star_tc.len_utf8();
            t = star_t;
            p = sp + 1; // '*' is 1 byte in UTF-8
        } else {
            return false;
        }
    }

    while pattern[p..].starts_with('*') {
        p += 1;
    }

    p == pattern.len()
}
