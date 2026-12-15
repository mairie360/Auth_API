//! A new password must differ from the recent ones of the account (MAIR-1416).
//!
//! On every password change (first connection, reset after a forgotten password, and the voluntary
//! change of the business API through `POST /internal/v1/passwords/reused`), the new password is
//! compared with the current one and with the previous hashes Database keeps in
//! `password_history` (a trigger writes the old hash there when `users.password` changes and keeps
//! the [`HISTORY_DEPTH`] most recent ones). A match answers `409` with [`PASSWORD_REUSED_MESSAGE`],
//! and the one-time token of the route is not spent.
//!
//! Each comparison is an argon2 verification: it runs on the blocking pool
//! ([`crate::passwords::verify`]). Neither the password nor a hash is ever logged.

use crate::database::auth::recent_passwords::{GetRecentPasswordsQueryView, RecentPasswords};
use crate::endpoints::db_error::{self, DbFailure};
use crate::passwords;
use actix_web::http::header::ContentType;
use actix_web::HttpResponse;
use mairie360_api_lib::password::error::PasswordError;
use mairie360_api_lib::password::is_hashed;
use mairie360_api_lib::smart_db::{SmartDatabase, SmartTransaction};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Number of previous passwords a new one is compared with, besides the current one.
pub const HISTORY_DEPTH: usize = 5;

/// Body of the `409` answered when the new password is the current one or a recent one.
pub const PASSWORD_REUSED_MESSAGE: &str =
    "password_reused: this password was used recently, choose a new one.";

/// The `409` of a reused password: `text/plain; charset=utf-8`, [`PASSWORD_REUSED_MESSAGE`].
#[must_use]
pub fn reused_response() -> HttpResponse {
    HttpResponse::Conflict()
        .content_type(ContentType::plaintext())
        .body(PASSWORD_REUSED_MESSAGE)
}

/// Why the comparison could not be made. Every case fails closed: the change is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReuseCheckError {
    /// No non-archived account has this id.
    UnknownUser,
    /// The current password or the history could not be read (logged with its context).
    Database(DbFailure),
    /// A stored hash could not be verified (logged without the hash).
    Verification,
}

/// Whether `candidate` is `current` or one of `history`.
///
/// `current` may still be a legacy plaintext value (accounts created before the passwords were
/// hashed): the sign-in refuses it since MAIR-1291, and this check still refuses setting it again,
/// compared in constant time (SHA-256 of both sides, so the length does not show either). Every
/// history entry is an argon2id hash (Database checks it); anything else is an error rather than a
/// silent "not reused".
///
/// # Errors
///
/// [`PasswordError`] when a hash cannot be verified, or a history entry is not a hash.
pub async fn matches_any(
    candidate: &str,
    current: Option<&str>,
    history: &[String],
) -> Result<bool, PasswordError> {
    if let Some(current) = current {
        let same = if is_hashed(current) {
            passwords::verify(candidate, current).await?
        } else {
            let candidate = Sha256::digest(candidate.as_bytes());
            let current = Sha256::digest(current.trim().as_bytes());
            candidate.as_slice().ct_eq(current.as_slice()).into()
        };
        if same {
            return Ok(true);
        }
    }
    for previous in history {
        if !is_hashed(previous) {
            return Err(PasswordError::InvalidHash);
        }
        if passwords::verify(candidate, previous).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn compare(
    user_id: u64,
    candidate: &str,
    recent: Result<RecentPasswords, mairie360_api_lib::error::ApiLibError>,
) -> Result<bool, ReuseCheckError> {
    let recent = recent.map_err(|e| match db_error::log("recent passwords", &e) {
        DbFailure::NotFound => ReuseCheckError::UnknownUser,
        failure => ReuseCheckError::Database(failure),
    })?;
    matches_any(candidate, recent.current(), recent.history())
        .await
        .map_err(|e| {
            tracing::error!("Could not compare the new password of user {user_id}: {e}");
            ReuseCheckError::Verification
        })
}

/// Whether `candidate` is the current password of `user_id` or one of its recent ones.
///
/// # Errors
///
/// See [`ReuseCheckError`].
pub async fn is_reused(
    smart_db: &SmartDatabase,
    user_id: u64,
    candidate: &str,
) -> Result<bool, ReuseCheckError> {
    let recent = smart_db
        .fetch_one::<RecentPasswords, _>(&GetRecentPasswordsQueryView::new(user_id))
        .await;
    compare(user_id, candidate, recent).await
}

/// [`is_reused`] inside the transaction `tx` that writes the password, once the account row is
/// locked: the passwords compared are the ones the write replaces.
///
/// # Errors
///
/// See [`ReuseCheckError`].
pub async fn is_reused_in(
    tx: &mut SmartTransaction,
    user_id: u64,
    candidate: &str,
) -> Result<bool, ReuseCheckError> {
    let recent = tx
        .fetch_one::<RecentPasswords, _>(&GetRecentPasswordsQueryView::new(user_id))
        .await;
    compare(user_id, candidate, recent).await
}

#[cfg(test)]
mod tests {
    use super::{matches_any, reused_response, PASSWORD_REUSED_MESSAGE};
    use mairie360_api_lib::password::hash_password;

    const CURRENT: &str = "Ecole-Jardin-Pont-2026";
    const OLD: &str = "Riviere-Lampe-Bureau-2025";
    const OLDER: &str = "Colline-Train-Balcon-2024";
    const NEW: &str = "Fontaine-Velo-Marche-2027";

    fn history() -> Vec<String> {
        vec![hash_password(OLD).unwrap(), hash_password(OLDER).unwrap()]
    }

    #[actix_web::test]
    async fn mair_1416_the_current_password_is_reused() {
        let current = hash_password(CURRENT).unwrap();
        assert!(matches_any(CURRENT, Some(&current), &history())
            .await
            .unwrap());
    }

    #[actix_web::test]
    async fn mair_1416_an_old_password_is_reused() {
        let current = hash_password(CURRENT).unwrap();
        let history = history();
        assert!(matches_any(OLD, Some(&current), &history).await.unwrap());
        assert!(matches_any(OLDER, Some(&current), &history).await.unwrap());
        // Without a current password (passkey-only account), the history still counts.
        assert!(matches_any(OLDER, None, &history).await.unwrap());
    }

    #[actix_web::test]
    async fn mair_1416_a_new_password_is_not_reused() {
        let current = hash_password(CURRENT).unwrap();
        assert!(!matches_any(NEW, Some(&current), &history()).await.unwrap());
        assert!(!matches_any(NEW, None, &[]).await.unwrap());
        // Close is not equal.
        assert!(
            !matches_any(&format!("{CURRENT}!"), Some(&current), &history())
                .await
                .unwrap()
        );
    }

    #[actix_web::test]
    async fn mair_1416_a_legacy_plaintext_current_password_is_still_refused() {
        assert!(matches_any(CURRENT, Some(&format!("{CURRENT} ")), &[])
            .await
            .unwrap());
        assert!(!matches_any(NEW, Some(CURRENT), &[]).await.unwrap());
    }

    /// Fail closed: a history entry that is not a hash is an error, never "not reused".
    #[actix_web::test]
    async fn mair_1416_a_history_entry_that_is_not_a_hash_is_an_error() {
        let history = vec![OLD.to_string()];
        assert!(matches_any(NEW, None, &history).await.is_err());
    }

    #[test]
    fn mair_1416_the_refusal_names_its_reason_first() {
        assert!(PASSWORD_REUSED_MESSAGE.starts_with("password_reused: "));
        let response = reused_response();
        assert_eq!(response.status(), actix_web::http::StatusCode::CONFLICT);
        assert_eq!(
            response
                .headers()
                .get(actix_web::http::header::CONTENT_TYPE)
                .unwrap(),
            "text/plain; charset=utf-8"
        );
    }
}
