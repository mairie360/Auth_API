use crate::database::ids::id_to_sql;
use crate::password_reuse::HISTORY_DEPTH;
use mairie360_api_lib::database::db_interface::{ApiRequestDto, QueryParam};
use std::fmt::Display;

/// Current and recent previous passwords of a non-archived account (MAIR-1416).
///
/// A new password must differ from them. The history is Database's `password_history` (filled by a trigger
/// when `users.password` changes, trimmed to the five most recent hashes), newest first.
///
/// Answers `DbError::NotFound` for an unknown or archived account. Run it inside the transaction
/// that writes the password, after the account row is locked, so the history read is the one the
/// write follows.
#[derive(serde::Deserialize)]
pub struct GetRecentPasswordsQueryView {
    params: Vec<QueryParam>,
}

impl GetRecentPasswordsQueryView {
    #[must_use]
    pub fn new(user_id: u64) -> Self {
        Self {
            params: vec![
                QueryParam::I32(id_to_sql(user_id)),
                // HISTORY_DEPTH is a small constant: the conversion cannot fail.
                QueryParam::I32(i32::try_from(HISTORY_DEPTH).unwrap_or(i32::MAX)),
            ],
        }
    }
}

impl ApiRequestDto for GetRecentPasswordsQueryView {
    fn query_sql(&self) -> &'static str {
        "SELECT row_to_json(t) FROM (\
            SELECT u.password AS current, \
                COALESCE((\
                    SELECT json_agg(h.password ORDER BY h.created_at DESC, h.id DESC) FROM (\
                        SELECT password, created_at, id FROM password_history \
                        WHERE user_id = u.id ORDER BY created_at DESC, id DESC LIMIT $2\
                    ) h\
                ), '[]'::json) AS history \
            FROM users u WHERE u.id = $1 AND NOT COALESCE(u.is_archived, FALSE)\
        ) t"
    }

    fn query_params(&self) -> &[QueryParam] {
        &self.params
    }
}

impl Display for GetRecentPasswordsQueryView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Ids only: never a hash.
        write!(f, "GetRecentPasswordsQueryView: params = {:?}", self.params)
    }
}

/// Row of [`GetRecentPasswordsQueryView`]. Its `Debug` prints counts, never a hash.
#[derive(serde::Deserialize, serde::Serialize, PartialEq, Eq)]
pub struct RecentPasswords {
    /// Stored password: an argon2id hash, a legacy plaintext value, or `None` for an account
    /// without a password.
    current: Option<String>,
    /// Previous argon2id hashes, newest first.
    history: Vec<String>,
}

impl RecentPasswords {
    #[must_use]
    pub fn current(&self) -> Option<&str> {
        self.current.as_deref()
    }

    #[must_use]
    pub fn history(&self) -> &[String] {
        &self.history
    }
}

impl std::fmt::Debug for RecentPasswords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecentPasswords")
            .field("has_current", &self.current.is_some())
            .field("history", &self.history.len())
            .finish()
    }
}
