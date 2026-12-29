use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SecurityError {
    #[error("Access Denied")]
    AccessDenied,

    #[error("Invalid Access Key Id")]
    InvalidAccessKeyId,

    #[error("Missing Authorization header")]
    MissingAuthorization,

    #[error("Malformed Authorization header")]
    MalformedAuthorization,

    #[error("Signature does not match")]
    SignatureDoesNotMatch,

    #[error("Request time too skewed")]
    RequestTimeTooSkewed,

    #[error("Request has expired")]
    RequestExpired,

    #[error("Request replay detected")]
    ReplayDetected,

    #[error("Invalid authorization query parameters")]
    AuthorizationQueryParametersError,

    #[error("Invalid request: {0}")]
    InvalidRequest(String),

    #[error("Invalid Configuration: {0}")]
    ConfigurationError(String),
}
