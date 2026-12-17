//! Error types for the pure-Rust Ed25519 `at+jwt` verifier core.

use thiserror::Error;

/// Strict JSON decoding error.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JsonStrictError {
    /// Input exceeded the configured maximum byte length.
    #[error("JSON input exceeds maximum allowed size")]
    InputTooLarge,
    /// JSON nesting depth exceeded the configured limit.
    #[error("JSON nesting depth exceeds maximum allowed depth")]
    MaxDepthExceeded,
    /// A JSON object contained duplicate keys.
    #[error("duplicate JSON object key: {0}")]
    DuplicateKey(String),
    /// Malformed JSON syntax or trailing bytes.
    #[error("malformed JSON: {0}")]
    Syntax(String),
}

/// JWKS parsing and cryptographic validation error.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JwksError {
    /// JSON parsing failed.
    #[error("invalid JWKS JSON: {0}")]
    Json(#[from] JsonStrictError),
    /// Root structure or `keys` field is invalid.
    #[error("invalid JWKS structure: {0}")]
    InvalidStructure(&'static str),
    /// Key count exceeded the configured policy bound or was empty.
    #[error("invalid JWKS key count")]
    InvalidKeyCount,
    /// Duplicate key identifier detected within the same JWKS.
    #[error("duplicate kid in JWKS: {0}")]
    DuplicateKid(String),
    /// A key entry violated RFC 8037 OKP/Ed25519 public-key constraints.
    #[error("invalid JWK entry: {0}")]
    InvalidKey(&'static str),
    /// Key coordinates failed Ed25519 point decompression or failed weak-point checks.
    #[error("invalid or weak Ed25519 public key")]
    InvalidPublicKey,
    /// Incoming JWKS generation regressed or conflicted with existing snapshot.
    #[error("conflicting or regressing JWKS generation")]
    ConflictingGeneration,
}

/// Verifier policy parsing and validation error.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// Policy JSON parsing failed.
    #[error("invalid policy JSON: {0}")]
    Json(#[from] JsonStrictError),
    /// Policy contains an unknown or invalid field.
    #[error("invalid policy field: {0}")]
    InvalidField(String),
    /// Policy failed semantic validation.
    #[error("invalid policy configuration: {0}")]
    InvalidConfig(&'static str),
    /// Inline static JWKS failed validation.
    #[error("invalid static JWKS in policy: {0}")]
    InvalidStaticJwks(#[from] JwksError),
}

/// Token verification failure.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// Token exceeded maximum permitted byte length or was empty.
    #[error("token size out of bounds")]
    TokenSizeOutOfBounds,
    /// Token did not have exact three dot-separated segments.
    #[error("malformed compact JWT structure")]
    MalformedStructure,
    /// Segment failed canonical base64url (no padding) decoding.
    #[error("non-canonical or invalid base64url segment")]
    InvalidBase64Url,
    /// Header JSON failed strict unique-key decoding.
    #[error("invalid JWT header JSON: {0}")]
    HeaderJson(JsonStrictError),
    /// Header violated `at+jwt` / `EdDSA` / forbidden-parameter rules.
    #[error("invalid JWT protected header: {0}")]
    InvalidHeader(&'static str),
    /// Key identifier from header was not found in the active JWKS.
    #[error("unknown signing key id")]
    UnknownKeyId,
    /// Ed25519 strict signature verification failed.
    #[error("invalid Ed25519 signature")]
    InvalidSignature,
    /// Payload JSON failed strict unique-key decoding.
    #[error("invalid JWT payload JSON: {0}")]
    PayloadJson(JsonStrictError),
    /// Required or optional claim violated type, format, or security constraints.
    #[error("invalid JWT claim: {0}")]
    InvalidClaim(&'static str),
    /// Issuer did not match the trusted policy issuer.
    #[error("issuer mismatch")]
    IssuerMismatch,
    /// Audience did not match the intended API audience or shape.
    #[error("audience mismatch")]
    AudienceMismatch,
    /// Tenant claim did not match policy requirement.
    #[error("tenant mismatch")]
    TenantMismatch,
    /// Purpose claim did not match policy requirement.
    #[error("purpose mismatch")]
    PurposeMismatch,
    /// Time ordering or arithmetic failed.
    #[error("invalid token timestamps")]
    InvalidTimestamps,
    /// Token lifetime (`exp - iat`) exceeded policy maximum.
    #[error("token lifetime exceeds policy maximum")]
    LifetimeExceeded,
    /// Token `iat` is too far in the future beyond clock skew.
    #[error("token issued in the future")]
    IssuedInFuture,
    /// Token `nbf` is in the future beyond clock skew.
    #[error("token not yet valid")]
    NotYetValid,
    /// Token has expired.
    #[error("token expired")]
    Expired,
    /// Serialized verified claims exceeded published maximum output size.
    #[error("verified claims output exceeds published maximum size")]
    OutputTooLarge,
}
