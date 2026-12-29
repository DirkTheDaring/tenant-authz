use crate::authn::{AuthRequest, AuthVerifyError, SignatureVerifier};
use crate::identity::constant_time_eq;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Compact UTC timestamp in AWS SigV4 `YYYYMMDDTHHMMSSZ` format (zero external deps).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct AmzTimestamp {
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    unix_secs: i64,
}

impl AmzTimestamp {
    fn parse(s: &str) -> Option<Self> {
        let b = s.as_bytes();
        if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' {
            return None;
        }
        let year = parse_u32(&b[0..4])? as i32;
        let month = parse_u32(&b[4..6])? as u8;
        let day = parse_u32(&b[6..8])? as u8;
        let hour = parse_u32(&b[9..11])? as u8;
        let minute = parse_u32(&b[11..13])? as u8;
        let second = parse_u32(&b[13..15])? as u8;

        if !(1..=12).contains(&month)
            || day < 1
            || day > days_in_month(year, month)
            || hour > 23
            || minute > 59
            || second > 59
        {
            return None;
        }

        let days = days_from_civil(year, month, day);
        let unix_secs = days
            .checked_mul(86_400)?
            .checked_add(i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))?;

        Some(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            unix_secs,
        })
    }

    fn now() -> Self {
        let secs = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => d.as_secs() as i64,
            Err(e) => -(e.duration().as_secs() as i64),
        };
        Self::from_unix_secs(secs)
    }

    fn from_unix_secs(unix_secs: i64) -> Self {
        let days = unix_secs.div_euclid(86_400);
        let rem = unix_secs.rem_euclid(86_400);
        let (year, month, day) = civil_from_days(days);
        let hour = (rem / 3_600) as u8;
        let minute = ((rem % 3_600) / 60) as u8;
        let second = (rem % 60) as u8;
        Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            unix_secs,
        }
    }

    fn date_only(&self) -> String {
        format!("{:04}{:02}{:02}", self.year, self.month, self.day)
    }

    fn amz_date(&self) -> String {
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

fn parse_u32(bytes: &[u8]) -> Option<u32> {
    let mut val: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + u32::from(b - b'0');
    }
    Some(val)
}

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's days-to-civil algorithm (inverse of `days_from_civil`).
fn civil_from_days(days: i64) -> (i32, u8, u8) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year as i32, m as u8, d as u8)
}

/// Represents the parsed components of the Authorization header.
#[derive(Debug)]
pub struct ParsedAuthHeader {
    pub access_key_id: String,
    pub credential_scope: String,
    pub signed_headers: Vec<String>,
    pub signature: String,
}

/// Handles AWS Signature Version 4 verification using constant-time HMAC comparison
/// and zero expected-signature disclosure in errors.
#[derive(Debug, Clone)]
pub struct SigV4Verifier {
    region: String,
    service: String,
}

impl SigV4Verifier {
    /// Creates a `SigV4Verifier` enforcing an explicit AWS region and service name.
    pub fn new(region: impl Into<String>, service: impl Into<String>) -> Self {
        Self {
            region: region.into(),
            service: service.into(),
        }
    }

    /// Creates a `SigV4Verifier` that accepts any region string in the credential scope
    /// (useful for S3 clients like `s3cmd` that sign with non-standard region names).
    pub fn any_region(service: impl Into<String>) -> Self {
        Self {
            region: "*".to_string(),
            service: service.into(),
        }
    }

    /// Verifies the AWS Signature Version 4 header for an incoming request.
    pub fn verify(
        &self,
        req: &AuthRequest<'_>,
        payload_hash: &str,
        secret_access_key: &str,
    ) -> Result<(), AuthVerifyError> {
        // Reject duplicate security-critical headers to prevent proxy/server parser differentials.
        if req.header_values("authorization").len() > 1 {
            return Err(AuthVerifyError::MalformedHeader(
                "Duplicate Authorization header".into(),
            ));
        }
        if req.header_values("host").len() > 1 {
            return Err(AuthVerifyError::MalformedHeader(
                "Duplicate Host header".into(),
            ));
        }
        if req.header_values("x-amz-date").len() > 1 {
            return Err(AuthVerifyError::MalformedHeader(
                "Duplicate X-Amz-Date header".into(),
            ));
        }
        if req.header_values("date").len() > 1 {
            return Err(AuthVerifyError::MalformedHeader(
                "Duplicate Date header".into(),
            ));
        }
        if req.header_values("x-amz-content-sha256").len() > 1 {
            return Err(AuthVerifyError::MalformedHeader(
                "Duplicate X-Amz-Content-Sha256 header".into(),
            ));
        }

        let auth_header_value = req.header("authorization").ok_or_else(|| {
            AuthVerifyError::MalformedHeader("Missing Authorization header".into())
        })?;

        let parsed_auth = self.parse_authorization_header(auth_header_value)?;

        let (active_date_header, date_str) = if let Some(v) = req.header("x-amz-date") {
            ("x-amz-date", v)
        } else if let Some(v) = req.header("date") {
            ("date", v)
        } else {
            return Err(AuthVerifyError::MalformedHeader(
                "Missing Date header".into(),
            ));
        };

        let timestamp = AmzTimestamp::parse(date_str)
            .ok_or_else(|| AuthVerifyError::MalformedHeader("Invalid date format".into()))?;

        const MAX_SKEW_SECONDS: i64 = 15 * 60;
        let now = AmzTimestamp::now();
        let skew_seconds = now.unix_secs.abs_diff(timestamp.unix_secs);
        if skew_seconds > MAX_SKEW_SECONDS as u64 {
            return Err(AuthVerifyError::RequestTimeTooSkewed);
        }

        let date_only = timestamp.date_only();

        let scope_parts: Vec<&str> = parsed_auth.credential_scope.split('/').collect();
        if scope_parts.len() != 4 {
            return Err(AuthVerifyError::MalformedHeader(
                "Invalid credential scope format".into(),
            ));
        }
        if scope_parts[0] != date_only {
            return Err(AuthVerifyError::MalformedHeader(
                "Date mismatch in credential scope".into(),
            ));
        }

        let scope_region = scope_parts[1];
        let scope_service = scope_parts[2];
        let scope_terminator = scope_parts[3];

        if self.region != "*" && scope_region != self.region {
            return Err(AuthVerifyError::MalformedHeader("Region mismatch".into()));
        }
        if scope_service != self.service {
            return Err(AuthVerifyError::MalformedHeader("Service mismatch".into()));
        }
        if scope_terminator != "aws4_request" {
            return Err(AuthVerifyError::MalformedHeader(
                "Invalid credential scope terminator".into(),
            ));
        }

        // AWS SigV4 requires `host` and a date header (`x-amz-date` or `date`) to be signed
        // to prevent cross-tenant host replay and timestamp tampering.
        let signs_host = parsed_auth
            .signed_headers
            .iter()
            .any(|h| h.eq_ignore_ascii_case("host"));
        if !signs_host {
            return Err(AuthVerifyError::MalformedHeader(
                "SignedHeaders must include host".into(),
            ));
        }
        let signs_date = parsed_auth
            .signed_headers
            .iter()
            .any(|h| h.eq_ignore_ascii_case(active_date_header));
        if !signs_date {
            return Err(AuthVerifyError::MalformedHeader(format!(
                "SignedHeaders must include {}",
                active_date_header
            )));
        }

        let canonical_request =
            self.create_canonical_request(req, &parsed_auth.signed_headers, payload_hash)?;

        let string_to_sign = self.create_string_to_sign(
            &canonical_request,
            &timestamp,
            &parsed_auth.credential_scope,
        );

        let signing_key =
            self.derive_signing_key(secret_access_key, &date_only, scope_region, scope_service);
        let calculated_signature = self.calculate_signature(&signing_key, &string_to_sign);

        let provided_lower = parsed_auth.signature.to_ascii_lowercase();
        if !constant_time_eq(calculated_signature.as_bytes(), provided_lower.as_bytes()) {
            return Err(AuthVerifyError::SignatureMismatch);
        }

        Ok(())
    }

    /// Verifies a SigV4 presigned (query-string authenticated) request.
    pub fn verify_presigned_query(
        &self,
        req: &AuthRequest<'_>,
        secret_access_key: &str,
    ) -> Result<(), AuthVerifyError> {
        if req.header_values("host").len() > 1 {
            return Err(AuthVerifyError::MalformedHeader(
                "Duplicate Host header".into(),
            ));
        }

        let query = req
            .query
            .ok_or(AuthVerifyError::AuthorizationQueryParametersError)?;
        let params = Self::parse_query_params_strict(query)
            .map_err(|_| AuthVerifyError::AuthorizationQueryParametersError)?;

        let mut algorithm: Option<String> = None;
        let mut credential: Option<String> = None;
        let mut amz_date: Option<String> = None;
        let mut expires: Option<i64> = None;
        let mut signed_headers: Option<Vec<String>> = None;
        let mut signature: Option<String> = None;

        // Reject duplicate X-Amz-* parameters to prevent parser differentials.
        for (k, v) in &params {
            match k.to_ascii_lowercase().as_str() {
                "x-amz-algorithm" => {
                    if algorithm.is_some() {
                        return Err(AuthVerifyError::AuthorizationQueryParametersError);
                    }
                    algorithm = Some(v.clone());
                }
                "x-amz-credential" => {
                    if credential.is_some() {
                        return Err(AuthVerifyError::AuthorizationQueryParametersError);
                    }
                    credential = Some(v.clone());
                }
                "x-amz-date" => {
                    if amz_date.is_some() {
                        return Err(AuthVerifyError::AuthorizationQueryParametersError);
                    }
                    amz_date = Some(v.clone());
                }
                "x-amz-expires" => {
                    if expires.is_some() {
                        return Err(AuthVerifyError::AuthorizationQueryParametersError);
                    }
                    let parsed = v
                        .parse::<i64>()
                        .map_err(|_| AuthVerifyError::AuthorizationQueryParametersError)?;
                    expires = Some(parsed);
                }
                "x-amz-signedheaders" => {
                    if signed_headers.is_some() {
                        return Err(AuthVerifyError::AuthorizationQueryParametersError);
                    }
                    let parsed_headers = Self::parse_signed_headers(v)
                        .map_err(|_| AuthVerifyError::AuthorizationQueryParametersError)?;
                    signed_headers = Some(parsed_headers);
                }
                "x-amz-signature" => {
                    if signature.is_some() {
                        return Err(AuthVerifyError::AuthorizationQueryParametersError);
                    }
                    signature = Some(v.clone());
                }
                _ => {}
            }
        }

        if algorithm.as_deref() != Some("AWS4-HMAC-SHA256") {
            return Err(AuthVerifyError::AuthorizationQueryParametersError);
        }

        let credential = credential.ok_or(AuthVerifyError::AuthorizationQueryParametersError)?;
        let signature = signature.ok_or(AuthVerifyError::AuthorizationQueryParametersError)?;
        let signed_headers =
            signed_headers.ok_or(AuthVerifyError::AuthorizationQueryParametersError)?;

        let cred_parts: Vec<&str> = credential.splitn(2, '/').collect();
        if cred_parts.len() != 2 {
            return Err(AuthVerifyError::AuthorizationQueryParametersError);
        }
        let credential_scope = cred_parts[1].to_string();

        let amz_date = amz_date.ok_or(AuthVerifyError::AuthorizationQueryParametersError)?;
        let timestamp = AmzTimestamp::parse(&amz_date)
            .ok_or(AuthVerifyError::AuthorizationQueryParametersError)?;

        // AWS SigV4 caps X-Amz-Expires at 7 days (604,800 seconds) and requires >= 1.
        // Using checked arithmetic prevents DoS panics on huge i64 values.
        const MAX_PRESIGNED_EXPIRES_SECONDS: i64 = 7 * 24 * 60 * 60;
        const MAX_FUTURE_SKEW_SECONDS: i64 = 15 * 60;

        let expires = expires.ok_or(AuthVerifyError::AuthorizationQueryParametersError)?;
        if !(1..=MAX_PRESIGNED_EXPIRES_SECONDS).contains(&expires) {
            return Err(AuthVerifyError::AuthorizationQueryParametersError);
        }
        let now = AmzTimestamp::now();
        if timestamp.unix_secs > now.unix_secs.saturating_add(MAX_FUTURE_SKEW_SECONDS) {
            return Err(AuthVerifyError::RequestTimeTooSkewed);
        }
        let expires_at = timestamp
            .unix_secs
            .checked_add(expires)
            .ok_or(AuthVerifyError::AuthorizationQueryParametersError)?;
        if now.unix_secs > expires_at {
            return Err(AuthVerifyError::RequestExpired);
        }

        let scope_parts: Vec<&str> = credential_scope.split('/').collect();
        if scope_parts.len() != 4 {
            return Err(AuthVerifyError::AuthorizationQueryParametersError);
        }
        let date_only = timestamp.date_only();
        if scope_parts[0] != date_only {
            return Err(AuthVerifyError::AuthorizationQueryParametersError);
        }

        let scope_region = scope_parts[1];
        let scope_service = scope_parts[2];
        let scope_terminator = scope_parts[3];

        if self.region != "*" && scope_region != self.region {
            return Err(AuthVerifyError::AuthorizationQueryParametersError);
        }
        if scope_service != self.service {
            return Err(AuthVerifyError::AuthorizationQueryParametersError);
        }
        if scope_terminator != "aws4_request" {
            return Err(AuthVerifyError::AuthorizationQueryParametersError);
        }

        // Presigned URLs must bind `host` to prevent cross-tenant replay.
        let signs_host = signed_headers
            .iter()
            .any(|h| h.eq_ignore_ascii_case("host"));
        if !signs_host {
            return Err(AuthVerifyError::AuthorizationQueryParametersError);
        }

        let canonical_uri = self
            .create_canonical_uri(req.path)
            .map_err(|_| AuthVerifyError::AuthorizationQueryParametersError)?;
        let canonical_query_string =
            self.create_canonical_query_string_excluding(req.query, &["x-amz-signature"])?;
        let canonical_headers = self
            .create_canonical_headers(req, &signed_headers)
            .map_err(|_| AuthVerifyError::AuthorizationQueryParametersError)?;
        let signed_headers_str = signed_headers.join(";");
        let payload_hash = "UNSIGNED-PAYLOAD";
        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            req.method,
            canonical_uri,
            canonical_query_string,
            canonical_headers,
            signed_headers_str,
            payload_hash
        );

        let string_to_sign =
            self.create_string_to_sign(&canonical_request, &timestamp, &credential_scope);
        let signing_key =
            self.derive_signing_key(secret_access_key, &date_only, scope_region, scope_service);
        let calculated_signature = self.calculate_signature(&signing_key, &string_to_sign);

        let provided_lower = signature.to_ascii_lowercase();
        if !constant_time_eq(calculated_signature.as_bytes(), provided_lower.as_bytes()) {
            return Err(AuthVerifyError::SignatureMismatch);
        }

        Ok(())
    }

    fn parse_authorization_header(
        &self,
        header_value: &str,
    ) -> Result<ParsedAuthHeader, AuthVerifyError> {
        if !header_value.starts_with("AWS4-HMAC-SHA256 ") {
            return Err(AuthVerifyError::MalformedHeader("Invalid algorithm".into()));
        }

        let rest = &header_value["AWS4-HMAC-SHA256 ".len()..];
        let parts: Vec<&str> = rest.split(',').map(|s| s.trim()).collect();

        let mut credential = None;
        let mut signed_headers = None;
        let mut signature = None;

        for part in parts {
            if let Some(v) = part.strip_prefix("Credential=") {
                if credential.is_some() {
                    return Err(AuthVerifyError::MalformedHeader(
                        "Duplicate Credential directive".into(),
                    ));
                }
                credential = Some(v);
            } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
                if signed_headers.is_some() {
                    return Err(AuthVerifyError::MalformedHeader(
                        "Duplicate SignedHeaders directive".into(),
                    ));
                }
                signed_headers = Some(v);
            } else if let Some(v) = part.strip_prefix("Signature=") {
                if signature.is_some() {
                    return Err(AuthVerifyError::MalformedHeader(
                        "Duplicate Signature directive".into(),
                    ));
                }
                signature = Some(v);
            } else {
                return Err(AuthVerifyError::MalformedHeader(
                    "Unknown directive in Authorization header".into(),
                ));
            }
        }

        let credential = credential
            .ok_or_else(|| AuthVerifyError::MalformedHeader("Missing Credential".into()))?;
        let signed_headers_str = signed_headers
            .ok_or_else(|| AuthVerifyError::MalformedHeader("Missing SignedHeaders".into()))?;
        let signature = signature
            .ok_or_else(|| AuthVerifyError::MalformedHeader("Missing Signature".into()))?;

        let cred_parts: Vec<&str> = credential.splitn(2, '/').collect();
        if cred_parts.len() != 2 {
            return Err(AuthVerifyError::MalformedHeader(
                "Invalid Credential format".into(),
            ));
        }

        let signed_headers_vec = Self::parse_signed_headers(signed_headers_str)?;

        Ok(ParsedAuthHeader {
            access_key_id: cred_parts[0].to_string(),
            credential_scope: cred_parts[1].to_string(),
            signed_headers: signed_headers_vec,
            signature: signature.to_string(),
        })
    }

    fn parse_signed_headers(signed_headers_str: &str) -> Result<Vec<String>, AuthVerifyError> {
        let mut seen_headers = std::collections::HashSet::new();
        let mut signed_headers_vec = Vec::new();
        for raw_h in signed_headers_str.split(';') {
            if raw_h.is_empty() {
                return Err(AuthVerifyError::MalformedHeader(
                    "Empty header name in SignedHeaders".into(),
                ));
            }
            let lower = raw_h.to_ascii_lowercase();
            if !seen_headers.insert(lower) {
                return Err(AuthVerifyError::MalformedHeader(
                    "Duplicate header name in SignedHeaders".into(),
                ));
            }
            signed_headers_vec.push(raw_h.to_string());
        }
        Ok(signed_headers_vec)
    }

    fn create_canonical_request(
        &self,
        req: &AuthRequest<'_>,
        signed_headers: &[String],
        payload_hash: &str,
    ) -> Result<String, AuthVerifyError> {
        let canonical_uri = self.create_canonical_uri(req.path)?;
        let canonical_query_string = self.create_canonical_query_string(req.query)?;
        let canonical_headers = self.create_canonical_headers(req, signed_headers)?;
        let signed_headers_str = signed_headers.join(";");

        Ok(format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            req.method,
            canonical_uri,
            canonical_query_string,
            canonical_headers,
            signed_headers_str,
            payload_hash
        ))
    }

    fn create_canonical_uri(&self, path: &str) -> Result<String, AuthVerifyError> {
        if path.is_empty() {
            return Ok("/".to_string());
        }
        // Split on `/` BEFORE percent-decoding so `%2F` inside a segment never collides
        // with a path separator `/`, and fail closed on truncated `%` escapes or invalid UTF-8.
        let mut encoded_segments = Vec::new();
        for segment in path.split('/') {
            let decoded = Self::percent_decode_strict(segment)?;
            encoded_segments.push(self.uri_encode(&decoded, true));
        }
        Ok(encoded_segments.join("/"))
    }

    fn create_canonical_query_string(
        &self,
        query: Option<&str>,
    ) -> Result<String, AuthVerifyError> {
        let Some(query) = query else {
            return Ok(String::new());
        };
        if query.is_empty() {
            return Ok(String::new());
        }
        let params = Self::parse_query_params_strict(query)?;
        let mut encoded: Vec<(String, String)> = params
            .iter()
            .map(|(k, v)| (self.uri_encode(k, true), self.uri_encode(v, true)))
            .collect();
        encoded.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(encoded
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect::<Vec<String>>()
            .join("&"))
    }

    fn create_canonical_query_string_excluding(
        &self,
        query: Option<&str>,
        exclude_lower: &[&str],
    ) -> Result<String, AuthVerifyError> {
        let Some(query) = query else {
            return Ok(String::new());
        };
        if query.is_empty() {
            return Ok(String::new());
        }
        let mut params = Self::parse_query_params_strict(query)
            .map_err(|_| AuthVerifyError::AuthorizationQueryParametersError)?;
        params.retain(|(k, _)| {
            let kl = k.to_ascii_lowercase();
            !exclude_lower.iter().any(|ex| *ex == kl)
        });
        let mut encoded: Vec<(String, String)> = params
            .iter()
            .map(|(k, v)| (self.uri_encode(k, true), self.uri_encode(v, true)))
            .collect();
        encoded.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        Ok(encoded
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect::<Vec<String>>()
            .join("&"))
    }

    /// Strict RFC 3986 query parser: rejects truncated `%` escapes and invalid UTF-8
    /// (preventing lossy `\u{FFFD}` signature collisions) and preserves `+` literally
    /// instead of conflating `+` with `%20`.
    fn parse_query_params_strict(query: &str) -> Result<Vec<(String, String)>, AuthVerifyError> {
        let mut params = Vec::new();
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_k, raw_v) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            let k = Self::percent_decode_strict(raw_k)?;
            let v = Self::percent_decode_strict(raw_v)?;
            params.push((k, v));
        }
        Ok(params)
    }

    fn percent_decode_strict(s: &str) -> Result<String, AuthVerifyError> {
        let bytes = s.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                if i + 2 >= bytes.len() {
                    return Err(AuthVerifyError::MalformedHeader(
                        "Truncated percent-encoding in query string".into(),
                    ));
                }
                let hi = Self::hex_nibble(bytes[i + 1]).ok_or_else(|| {
                    AuthVerifyError::MalformedHeader(
                        "Invalid hex digit in query string percent-encoding".into(),
                    )
                })?;
                let lo = Self::hex_nibble(bytes[i + 2]).ok_or_else(|| {
                    AuthVerifyError::MalformedHeader(
                        "Invalid hex digit in query string percent-encoding".into(),
                    )
                })?;
                out.push((hi << 4) | lo);
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8(out)
            .map_err(|_| AuthVerifyError::MalformedHeader("Invalid UTF-8 in query string".into()))
    }

    fn hex_nibble(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    fn create_canonical_headers(
        &self,
        req: &AuthRequest<'_>,
        signed_headers: &[String],
    ) -> Result<String, AuthVerifyError> {
        let mut output = String::new();
        for header_name in signed_headers {
            let lower_name = header_name.to_lowercase();
            let mut values = Vec::new();
            for val_str in req.header_values(&lower_name) {
                let collapsed: String = val_str.split_whitespace().collect::<Vec<&str>>().join(" ");
                values.push(collapsed);
            }
            if values.is_empty() {
                return Err(AuthVerifyError::MalformedHeader(format!(
                    "Signed header '{}' is missing from request",
                    lower_name
                )));
            }
            output.push_str(&format!("{}:{}\n", lower_name, values.join(",")));
        }
        Ok(output)
    }

    fn create_string_to_sign(
        &self,
        canonical_request: &str,
        timestamp: &AmzTimestamp,
        credential_scope: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(canonical_request.as_bytes());
        let request_hash = hex::encode(hasher.finalize());
        format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            timestamp.amz_date(),
            credential_scope,
            request_hash
        )
    }

    fn derive_signing_key(
        &self,
        secret_access_key: &str,
        date: &str,
        region: &str,
        service: &str,
    ) -> Zeroizing<Vec<u8>> {
        let k_secret = Zeroizing::new(format!("AWS4{}", secret_access_key));
        let k_date = self.sign(k_secret.as_bytes(), date);
        let k_region = self.sign(&k_date, region);
        let k_service = self.sign(&k_region, service);
        self.sign(&k_service, "aws4_request")
    }

    fn sign(&self, key: &[u8], msg: &str) -> Zeroizing<Vec<u8>> {
        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC can take key of any size");
        mac.update(msg.as_bytes());
        Zeroizing::new(mac.finalize().into_bytes().to_vec())
    }

    fn calculate_signature(&self, signing_key: &[u8], string_to_sign: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(signing_key).expect("HMAC can take key of any size");
        mac.update(string_to_sign.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    fn uri_encode(&self, s: &str, encode_slash: bool) -> String {
        let encoded = percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC)
            .to_string();
        let mut result = encoded
            .replace("%2D", "-")
            .replace("%2E", ".")
            .replace("%5F", "_")
            .replace("%7E", "~");
        if !encode_slash {
            result = result.replace("%2F", "/");
        }
        result
    }
}

impl SignatureVerifier for SigV4Verifier {
    fn verify_header(
        &self,
        req: &AuthRequest<'_>,
        payload_hash: &str,
        secret_access_key: &str,
    ) -> Result<(), AuthVerifyError> {
        self.verify(req, payload_hash, secret_access_key)
    }

    fn verify_presigned(
        &self,
        req: &AuthRequest<'_>,
        secret_access_key: &str,
    ) -> Result<(), AuthVerifyError> {
        self.verify_presigned_query(req, secret_access_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_header_auth_without_signed_host() {
        let verifier = SigV4Verifier::new("us-east-1", "s3");
        let now = AmzTimestamp::now();
        let date_only = now.date_only();
        let amz_date = now.amz_date();

        let auth = format!(
            "AWS4-HMAC-SHA256 Credential=AKIA/{}/us-east-1/s3/aws4_request, SignedHeaders=x-amz-date, Signature=deadbeef",
            date_only
        );
        let req = AuthRequest::new(
            "GET",
            "/bucket/key",
            None,
            vec![
                ("host".into(), "tenant-a.local".into()),
                ("x-amz-date".into(), amz_date),
                ("authorization".into(), auth),
            ],
        );

        let err = verifier
            .verify(&req, "UNSIGNED-PAYLOAD", "secret")
            .unwrap_err();
        assert!(matches!(err, AuthVerifyError::MalformedHeader(_)));
    }

    #[test]
    fn rejects_presigned_url_without_signed_host() {
        let verifier = SigV4Verifier::new("us-east-1", "s3");
        let now = AmzTimestamp::now();
        let date_only = now.date_only();
        let amz_date = now.amz_date();

        let query = format!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA%2F{}%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date={}&X-Amz-Expires=60&X-Amz-SignedHeaders=x-amz-date&X-Amz-Signature=deadbeef",
            date_only, amz_date
        );
        let req = AuthRequest::new(
            "GET",
            "/bucket/key",
            Some(&query),
            vec![("host".into(), "tenant-a.local".into())],
        );

        let err = verifier.verify_presigned_query(&req, "secret").unwrap_err();
        assert_eq!(err, AuthVerifyError::AuthorizationQueryParametersError);
    }

    #[test]
    fn rejects_huge_expires_without_panicking() {
        let verifier = SigV4Verifier::new("us-east-1", "s3");
        let now = AmzTimestamp::now();
        let date_only = now.date_only();
        let amz_date = now.amz_date();

        let query = format!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA%2F{}%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date={}&X-Amz-Expires=9223372036854775807&X-Amz-SignedHeaders=host&X-Amz-Signature=deadbeef",
            date_only, amz_date
        );
        let req = AuthRequest::new(
            "GET",
            "/bucket/key",
            Some(&query),
            vec![("host".into(), "tenant-a.local".into())],
        );

        let err = verifier.verify_presigned_query(&req, "secret").unwrap_err();
        assert_eq!(err, AuthVerifyError::AuthorizationQueryParametersError);
    }

    #[test]
    fn rejects_duplicate_presigned_credential_param() {
        let verifier = SigV4Verifier::new("us-east-1", "s3");
        let now = AmzTimestamp::now();
        let date_only = now.date_only();
        let amz_date = now.amz_date();

        let query = format!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA1%2F{}%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Credential=AKIA2%2F{}%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date={}&X-Amz-Expires=60&X-Amz-SignedHeaders=host&X-Amz-Signature=deadbeef",
            date_only, date_only, amz_date
        );
        let req = AuthRequest::new(
            "GET",
            "/bucket/key",
            Some(&query),
            vec![("host".into(), "tenant-a.local".into())],
        );

        let err = verifier.verify_presigned_query(&req, "secret").unwrap_err();
        assert_eq!(err, AuthVerifyError::AuthorizationQueryParametersError);
    }

    #[test]
    fn rejects_missing_signed_header_and_duplicate_host() {
        let verifier = SigV4Verifier::new("us-east-1", "s3");
        let now = AmzTimestamp::now();
        let date_only = now.date_only();
        let amz_date = now.amz_date();

        let auth = format!(
            "AWS4-HMAC-SHA256 Credential=AKIA/{}/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=deadbeef",
            date_only
        );
        // Host is listed in SignedHeaders but absent from request headers.
        let req_missing_host = AuthRequest::new(
            "GET",
            "/bucket/key",
            None,
            vec![
                ("x-amz-date".into(), amz_date.clone()),
                ("authorization".into(), auth.clone()),
            ],
        );
        assert!(matches!(
            verifier.verify(&req_missing_host, "UNSIGNED-PAYLOAD", "secret"),
            Err(AuthVerifyError::MalformedHeader(_))
        ));

        // Duplicate Host headers must be rejected.
        let req_dup_host = AuthRequest::new(
            "GET",
            "/bucket/key",
            None,
            vec![
                ("host".into(), "tenant-a.local".into()),
                ("host".into(), "tenant-b.local".into()),
                ("x-amz-date".into(), amz_date),
                ("authorization".into(), auth),
            ],
        );
        assert!(matches!(
            verifier.verify(&req_dup_host, "UNSIGNED-PAYLOAD", "secret"),
            Err(AuthVerifyError::MalformedHeader(_))
        ));
    }

    #[test]
    fn rejects_malformed_query_string_instead_of_treating_as_empty() {
        let verifier = SigV4Verifier::new("us-east-1", "s3");
        let now = AmzTimestamp::now();
        let date_only = now.date_only();
        let amz_date = now.amz_date();
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let payload_hash = "UNSIGNED-PAYLOAD";

        // Compute a genuine valid signature for `GET /bucket/key` with NO query string.
        let base_req = AuthRequest::new(
            "GET",
            "/bucket/key",
            None,
            vec![
                ("host".into(), "tenant-a.local".into()),
                ("x-amz-date".into(), amz_date.clone()),
            ],
        );
        let scope = format!("{}/us-east-1/s3/aws4_request", date_only);
        let signed_headers = vec!["host".to_string(), "x-amz-date".to_string()];
        let canon = verifier
            .create_canonical_request(&base_req, &signed_headers, payload_hash)
            .unwrap();
        let sts = verifier.create_string_to_sign(&canon, &now, &scope);
        let key = verifier.derive_signing_key(secret, &date_only, "us-east-1", "s3");
        let sig = verifier.calculate_signature(&key, &sts);

        let auth = format!(
            "AWS4-HMAC-SHA256 Credential=AKIA/{}, SignedHeaders=host;x-amz-date, Signature={}",
            scope, sig
        );

        // Baseline: valid request without query passes.
        let valid_req = AuthRequest::new(
            "GET",
            "/bucket/key",
            None,
            vec![
                ("host".into(), "tenant-a.local".into()),
                ("x-amz-date".into(), amz_date.clone()),
                ("authorization".into(), auth.clone()),
            ],
        );
        assert!(verifier.verify(&valid_req, payload_hash, secret).is_ok());

        // Attack: append malformed UTF-8 percent-encoding + injected query param.
        // Must fail closed rather than collapsing query string to "".
        let forged_req = AuthRequest::new(
            "GET",
            "/bucket/key",
            Some("%FF&admin=true"),
            vec![
                ("host".into(), "tenant-a.local".into()),
                ("x-amz-date".into(), amz_date),
                ("authorization".into(), auth),
            ],
        );
        // Attack: append malformed UTF-8 percent-encoding + injected query param.
        // Must NEVER pass signature verification.
        assert!(verifier.verify(&forged_req, payload_hash, secret).is_err());
    }

    #[test]
    fn rejects_duplicate_authorization_directives_and_signed_headers() {
        let verifier = SigV4Verifier::new("us-east-1", "s3");
        let now = AmzTimestamp::now();
        let date_only = now.date_only();
        let amz_date = now.amz_date();

        let dup_cred = format!(
            "AWS4-HMAC-SHA256 Credential=A/{}/us-east-1/s3/aws4_request, Credential=B/{}/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=deadbeef",
            date_only, date_only
        );
        let req1 = AuthRequest::new(
            "GET",
            "/bucket/key",
            None,
            vec![
                ("host".into(), "tenant-a.local".into()),
                ("x-amz-date".into(), amz_date.clone()),
                ("authorization".into(), dup_cred),
            ],
        );
        assert!(matches!(
            verifier.verify(&req1, "UNSIGNED-PAYLOAD", "secret"),
            Err(AuthVerifyError::MalformedHeader(_))
        ));

        let dup_sh = format!(
            "AWS4-HMAC-SHA256 Credential=A/{}/us-east-1/s3/aws4_request, SignedHeaders=host;host;x-amz-date, Signature=deadbeef",
            date_only
        );
        let req2 = AuthRequest::new(
            "GET",
            "/bucket/key",
            None,
            vec![
                ("host".into(), "tenant-a.local".into()),
                ("x-amz-date".into(), amz_date),
                ("authorization".into(), dup_sh),
            ],
        );
        assert!(matches!(
            verifier.verify(&req2, "UNSIGNED-PAYLOAD", "secret"),
            Err(AuthVerifyError::MalformedHeader(_))
        ));
    }

    #[test]
    fn canonical_uri_distinguishes_encoded_slash_and_rejects_invalid_utf8() {
        let verifier = SigV4Verifier::new("us-east-1", "s3");

        let encoded = verifier.create_canonical_uri("/bucket/a%2Fb").unwrap();
        let literal = verifier.create_canonical_uri("/bucket/a/b").unwrap();
        assert_eq!(encoded, "/bucket/a%2Fb");
        assert_eq!(literal, "/bucket/a/b");
        assert_ne!(encoded, literal);

        // Invalid UTF-8 and truncated/invalid percent-escapes must fail closed.
        assert!(matches!(
            verifier.create_canonical_uri("/bucket/%FF"),
            Err(AuthVerifyError::MalformedHeader(_))
        ));
        assert!(matches!(
            verifier.create_canonical_uri("/bucket/foo%2"),
            Err(AuthVerifyError::MalformedHeader(_))
        ));
        assert!(matches!(
            verifier.create_canonical_uri("/bucket/foo%ZZ"),
            Err(AuthVerifyError::MalformedHeader(_))
        ));
    }

    #[test]
    fn rejects_unknown_auth_directive_and_presigned_duplicate_signed_headers() {
        let verifier = SigV4Verifier::new("us-east-1", "s3");
        let now = AmzTimestamp::now();
        let date_only = now.date_only();
        let amz_date = now.amz_date();

        // Unknown directive in Authorization header
        let unknown_dir = format!(
            "AWS4-HMAC-SHA256 Credential=A/{}/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=deadbeef, Extra=1",
            date_only
        );
        let req = AuthRequest::new(
            "GET",
            "/bucket/key",
            None,
            vec![
                ("host".into(), "tenant-a.local".into()),
                ("x-amz-date".into(), amz_date.clone()),
                ("authorization".into(), unknown_dir),
            ],
        );
        assert!(matches!(
            verifier.verify(&req, "UNSIGNED-PAYLOAD", "secret"),
            Err(AuthVerifyError::MalformedHeader(_))
        ));

        // Presigned duplicate X-Amz-SignedHeaders
        let query = format!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIA%2F{}%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date={}&X-Amz-Expires=60&X-Amz-SignedHeaders=host;host&X-Amz-Signature=deadbeef",
            date_only, amz_date
        );
        let presigned_req = AuthRequest::new(
            "GET",
            "/bucket/key",
            Some(&query),
            vec![("host".into(), "tenant-a.local".into())],
        );
        assert_eq!(
            verifier.verify_presigned_query(&presigned_req, "secret"),
            Err(AuthVerifyError::AuthorizationQueryParametersError)
        );
    }

    #[test]
    fn canonical_query_rejects_invalid_utf8_and_truncated_percent_and_distinguishes_plus() {
        let verifier = SigV4Verifier::new("us-east-1", "s3");

        assert!(verifier
            .create_canonical_query_string(Some("k=%80"))
            .is_err());
        assert!(verifier
            .create_canonical_query_string(Some("k=%FF"))
            .is_err());
        assert!(verifier
            .create_canonical_query_string(Some("k=%2"))
            .is_err());

        let plus = verifier
            .create_canonical_query_string(Some("k=a+b"))
            .unwrap();
        let space = verifier
            .create_canonical_query_string(Some("k=a%20b"))
            .unwrap();
        assert_eq!(plus, "k=a%2Bb");
        assert_eq!(space, "k=a%20b");
        assert_ne!(plus, space);
    }

    #[test]
    fn amz_timestamp_parses_validates_and_roundtrips() {
        let epoch = AmzTimestamp::parse("19700101T000000Z").unwrap();
        assert_eq!(epoch.unix_secs, 0);
        assert_eq!(AmzTimestamp::from_unix_secs(0), epoch);
        assert_eq!(epoch.date_only(), "19700101");
        assert_eq!(epoch.amz_date(), "19700101T000000Z");

        // Known leap day & non-leap years
        let leap = AmzTimestamp::parse("20240229T235959Z").unwrap();
        assert_eq!(AmzTimestamp::from_unix_secs(leap.unix_secs), leap);
        assert!(AmzTimestamp::parse("20000229T120000Z").is_some());
        assert!(AmzTimestamp::parse("19000229T120000Z").is_none());
        assert!(AmzTimestamp::parse("20260229T120000Z").is_none());

        // Malformed / out-of-range dates must be rejected
        assert!(AmzTimestamp::parse("20261301T000000Z").is_none());
        assert!(AmzTimestamp::parse("20260001T000000Z").is_none());
        assert!(AmzTimestamp::parse("20260132T000000Z").is_none());
        assert!(AmzTimestamp::parse("20260101T240000Z").is_none());
        assert!(AmzTimestamp::parse("20260101T006000Z").is_none());
        assert!(AmzTimestamp::parse("20260101T000060Z").is_none());
        assert!(AmzTimestamp::parse("20260101-000000Z").is_none());
    }
}
