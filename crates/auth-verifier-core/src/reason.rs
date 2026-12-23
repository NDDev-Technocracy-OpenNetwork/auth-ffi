//! Why a token or a key set was refused.

use std::fmt;

macro_rules! reasons {
    ($($name:ident = $code:literal $text:literal,)*) => {
        /// The reason for a refusal, as named in the access token contract.
        ///
        /// It is meant for your log. Do not show it to the sender of the token: it helps
        /// someone who is trying to build one. Names and numbers never change their meaning.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        #[repr(i32)]
        pub enum Reason {
            $(#[doc = concat!("`", $text, "`")] $name = $code,)*
        }

        impl Reason {
            /// Every reason.
            pub const ALL: &'static [Self] = &[$(Self::$name),*];

            /// The name in the contract.
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$name => $text),* }
            }
        }
    };
}

reasons! {
    TokenSize = 101 "token_size",
    TokenFormat = 102 "token_format",
    TokenEncoding = 103 "token_encoding",
    HeaderJson = 201 "header_json",
    HeaderFields = 202 "header_fields",
    HeaderTyp = 203 "header_typ",
    HeaderAlg = 204 "header_alg",
    HeaderKid = 205 "header_kid",
    KeyUnknown = 301 "key_unknown",
    Signature = 302 "signature",
    PayloadJson = 401 "payload_json",
    IssMissing = 411 "iss_missing",
    IssInvalid = 412 "iss_invalid",
    IssMismatch = 413 "iss_mismatch",
    AudMissing = 421 "aud_missing",
    AudInvalid = 422 "aud_invalid",
    AudMismatch = 423 "aud_mismatch",
    TokenUseMissing = 431 "token_use_missing",
    TokenUseInvalid = 432 "token_use_invalid",
    TokenUseMismatch = 433 "token_use_mismatch",
    PrincipalKindMissing = 441 "principal_kind_missing",
    PrincipalKindInvalid = 442 "principal_kind_invalid",
    PrincipalKindUnknown = 443 "principal_kind_unknown",
    PrincipalKindNotAllowed = 444 "principal_kind_not_allowed",
    ClientIdMissing = 451 "client_id_missing",
    ClientIdInvalid = 452 "client_id_invalid",
    JtiMissing = 461 "jti_missing",
    JtiInvalid = 462 "jti_invalid",
    SubMissing = 471 "sub_missing",
    SubInvalid = 472 "sub_invalid",
    SubKindMismatch = 473 "sub_kind_mismatch",
    TenantIdMissing = 481 "tenant_id_missing",
    TenantIdInvalid = 482 "tenant_id_invalid",
    TenantIdMismatch = 483 "tenant_id_mismatch",
    PlaceIdMissing = 491 "place_id_missing",
    PlaceIdInvalid = 492 "place_id_invalid",
    PlaceIdMismatch = 493 "place_id_mismatch",
    SidMissing = 501 "sid_missing",
    SidInvalid = 502 "sid_invalid",
    SidForbidden = 503 "sid_forbidden",
    MembershipVerMissing = 511 "membership_ver_missing",
    MembershipVerInvalid = 512 "membership_ver_invalid",
    ScopesMissing = 521 "scopes_missing",
    ScopesInvalid = 522 "scopes_invalid",
    AmrInvalid = 532 "amr_invalid",
    AuthTimeMissing = 541 "auth_time_missing",
    AuthTimeInvalid = 542 "auth_time_invalid",
    AuthTimeInFuture = 543 "auth_time_in_future",
    IatMissing = 551 "iat_missing",
    IatInvalid = 552 "iat_invalid",
    IatInFuture = 553 "iat_in_future",
    NbfMissing = 561 "nbf_missing",
    NbfInvalid = 562 "nbf_invalid",
    NbfInFuture = 563 "nbf_in_future",
    ExpMissing = 571 "exp_missing",
    ExpInvalid = 572 "exp_invalid",
    Expired = 573 "expired",
    TimeOrder = 581 "time_order",
    Lifetime = 582 "lifetime",
    CnfInvalid = 592 "cnf_invalid",
    JwksJson = 901 "jwks_json",
    JwksStructure = 902 "jwks_structure",
    JwksPrivateKey = 903 "jwks_private_key",
    JwksInvalidKey = 904 "jwks_invalid_key",
    JwksDuplicateKid = 905 "jwks_duplicate_kid",
    JwksNoKey = 906 "jwks_no_key",
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A refused token or key set.
///
/// It never contains text from the token, so it is safe to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused {
    pub(crate) reason: Reason,
    pub(crate) rule: &'static str,
}

impl Refused {
    /// The reason to write to your log.
    pub const fn reason(self) -> Reason {
        self.reason
    }

    /// Id of the broken rule in the contract, such as `D5`.
    pub const fn rule(self) -> &'static str {
        self.rule
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (rule {})", self.reason, self.rule)
    }
}

impl std::error::Error for Refused {}
