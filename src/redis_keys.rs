//! Time to live of this API's one-time Redis tokens (MAIR-267).
//!
//! The keys themselves are prefixed by `mairie360_api_lib` (`<role>:`, from `REDIS_KEY_PREFIX` or
//! the username of `REDIS_URL`): This API passes bare keys and never adds the prefix itself. The shared
//! `revoked:<sid>` keys are the only ones sent unprefixed, and only the lib writes them.

use mairie360_api_lib::redis::error::RedisError;
use mairie360_api_lib::redis::redis_interface::Redis;

/// Time to live of the forgot-password token and of its e-mail mapping: 15 minutes, the lifetime
/// the reset e-mail announces (MAIR-522).
pub const FORGOT_PASSWORD_TTL_SECONDS: u64 = 15 * 60;

/// Time to live of the link of the invitation e-mail of an account an administrator created: 7
/// days. The token is stored like a forgot-password token and consumed by `POST /auth/reset_password`.
pub const INVITATION_TTL_SECONDS: u64 = 7 * 24 * 60 * 60;

/// Time to live of the first-connection token and of its user id mapping: 24 hours (an
/// administrator creates the account and the user may log in for the first time later that day).
pub const FIRST_CONNECTION_TTL_SECONDS: u64 = 24 * 60 * 60;

/// Stores a one-time token mapping with a time to live.
///
/// Written only if absent, atomically with its time to live (`SET … EX NX`): an existing token is
/// left untouched.
///
/// # Errors
///
/// Returns a [`RedisError`] when Redis cannot be reached or refuses a command.
pub async fn set_token(
    redis: &Redis,
    key: &str,
    value: &str,
    ttl_seconds: u64,
) -> Result<(), RedisError> {
    redis
        .secure_set_ex(key, value, ttl_seconds.max(1))
        .await
        .map(|_| ())
}

/// Key of the reset link still pending for an address (forgot password), whatever the case and
/// surrounding spaces of the address it was asked for: one per account, never one per spelling.
#[must_use]
pub fn pending_reset_key(email: &str) -> String {
    format!(
        "{}/forgot_password_token",
        crate::endpoints::validation::normalize_email(email)
    )
}

/// Key of the only reset link of an address that `POST /auth/reset_password` still accepts: the
/// last one e-mailed, invitation or forgotten password. Issuing a link replaces it, so every older
/// link of the account stops working (MAIR-1289); a reset spends that last one, and the key stays
/// so the older links stay refused.
#[must_use]
pub fn current_reset_link_key(email: &str) -> String {
    format!(
        "{}/reset_link_current",
        crate::endpoints::validation::normalize_email(email)
    )
}

/// Records `token` as the only reset link `email` may still use, replacing any older one.
///
/// Kept for [`INVITATION_TTL_SECONDS`], the lifetime of the longest link, whatever the link: an
/// older invitation must stay refused after a newer forgotten-password link has expired.
///
/// # Errors
///
/// Returns a [`RedisError`] when Redis cannot be reached or refuses a command.
pub async fn set_current_reset_link(
    redis: &Redis,
    email: &str,
    token: &str,
) -> Result<(), RedisError> {
    redis
        .set_ex(
            &current_reset_link_key(email),
            token,
            INVITATION_TTL_SECONDS,
        )
        .await
}

/// Time to live of a pending e-mail address change: one hour, the lifetime the confirmation
/// e-mail announces.
pub const EMAIL_CHANGE_TTL_SECONDS: u64 = 60 * 60;
