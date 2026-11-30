//! Guard of the internal routes: a secret shared with the business API, sent in
//! [`INTERNAL_TOKEN_HEADER`].
//!
//! These routes hash passwords and send invitations on behalf of another service. They are never
//! routed by the ingress nor listed in the published contract, and the secret keeps any other pod
//! of the cluster from calling them.

use actix_web::body::MessageBody;
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::middleware::Next;
use actix_web::{web, Error};
use subtle::ConstantTimeEq;

/// Header carrying the service secret.
pub const INTERNAL_TOKEN_HEADER: &str = "X-Internal-Token";

/// Environment variable holding the service secret.
pub const INTERNAL_TOKEN_ENV: &str = "INTERNAL_API_TOKEN";

/// Shortest secret accepted: 32 characters (`openssl rand -hex 32` gives 64).
pub const MIN_INTERNAL_TOKEN_LENGTH: usize = 32;

/// The service secret the callers of the internal routes must present.
#[derive(Clone)]
pub struct InternalToken(String);

impl InternalToken {
    /// # Errors
    ///
    /// When `secret` is shorter than [`MIN_INTERNAL_TOKEN_LENGTH`].
    pub fn new(secret: &str) -> Result<Self, String> {
        let secret = secret.trim();
        if secret.chars().count() < MIN_INTERNAL_TOKEN_LENGTH {
            return Err(format!(
                "{INTERNAL_TOKEN_ENV} must be at least {MIN_INTERNAL_TOKEN_LENGTH} characters"
            ));
        }
        Ok(Self(secret.to_string()))
    }

    /// The secret of [`INTERNAL_TOKEN_ENV`], `None` when the variable is unset or empty: the
    /// internal routes then answer `503`.
    ///
    /// # Errors
    ///
    /// When the variable holds a secret that is too short.
    pub fn from_env(lookup: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        match lookup(INTERNAL_TOKEN_ENV) {
            Some(secret) if !secret.trim().is_empty() => Self::new(&secret).map(Some),
            _ => Ok(None),
        }
    }

    /// Whether `candidate` is the secret, compared in constant time.
    #[must_use]
    pub fn matches(&self, candidate: &str) -> bool {
        self.0.as_bytes().ct_eq(candidate.as_bytes()).into()
    }
}

// The secret never reaches a log line.
impl std::fmt::Debug for InternalToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InternalToken(***)")
    }
}

/// Use with `actix_web::middleware::from_fn(internal_guard)` on the `/internal` scope.
///
/// # Errors
///
/// `503` when the instance has no service secret, `401` when the header is missing or wrong.
// actix-web runs each worker on a single-threaded runtime: middleware futures need not be Send.
#[allow(clippy::future_not_send)]
pub async fn internal_guard(
    req: ServiceRequest,
    next: Next<impl MessageBody>,
) -> Result<ServiceResponse<impl MessageBody>, Error> {
    let Some(expected) = req.app_data::<web::Data<InternalToken>>() else {
        return Err(actix_web::error::ErrorServiceUnavailable(
            "Internal routes are not configured.",
        ));
    };
    let presented = req
        .headers()
        .get(INTERNAL_TOKEN_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !expected.matches(presented) {
        return Err(actix_web::error::ErrorUnauthorized(
            "Missing or invalid service token.",
        ));
    }
    next.call(req).await
}

#[cfg(test)]
mod tests {
    use super::{InternalToken, INTERNAL_TOKEN_ENV};

    const SECRET: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn mair_1237_a_short_service_secret_is_refused() {
        assert!(InternalToken::new("too-short").is_err());
        assert!(InternalToken::new(SECRET).is_ok());
    }

    #[test]
    fn mair_1237_only_the_exact_secret_matches() {
        let token = InternalToken::new(SECRET).unwrap();
        assert!(token.matches(SECRET));
        assert!(!token.matches(""));
        assert!(!token.matches(&SECRET[..31]));
        assert!(!token.matches(&format!("{SECRET}0")));
    }

    #[test]
    fn mair_1237_an_unset_secret_turns_the_internal_routes_off() {
        assert!(InternalToken::from_env(|_| None).unwrap().is_none());
        assert!(InternalToken::from_env(|_| Some("  ".to_string()))
            .unwrap()
            .is_none());
        assert!(InternalToken::from_env(|name| {
            (name == INTERNAL_TOKEN_ENV).then(|| "short".to_string())
        })
        .is_err());
        assert!(InternalToken::from_env(|_| Some(SECRET.to_string()))
            .unwrap()
            .is_some());
    }

    #[test]
    fn mair_1237_the_secret_is_not_printed() {
        let token = InternalToken::new(SECRET).unwrap();
        assert!(!format!("{token:?}").contains(SECRET));
    }
}
