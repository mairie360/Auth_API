use crate::database::ids::id_to_sql;
use mairie360_api_lib::database::db_interface::{ApiRequestDto, QueryParam};
use std::fmt::Display;

/// Whether `user_id` is an active account whose first connection is still pending. Run with
/// `fetch_scalar` (`bool`) in the transaction of the password change: it locks the row until the
/// commit, so the answer still holds when the change is written.
///
/// Checked before the recent-password check (MAIR-1416): an account past its first connection
/// answers the documented `401` whatever password is sent, never `409`.
#[derive(serde::Deserialize)]
pub struct FirstConnectionPendingQueryView {
    user_id: u64,
    params: Vec<QueryParam>,
}

impl FirstConnectionPendingQueryView {
    #[must_use]
    pub fn locked(user_id: u64) -> Self {
        Self {
            user_id,
            params: vec![QueryParam::I32(id_to_sql(user_id))],
        }
    }
}

impl ApiRequestDto for FirstConnectionPendingQueryView {
    fn query_sql(&self) -> &'static str {
        "SELECT EXISTS(SELECT 1 FROM users \
         WHERE id = $1 AND first_connect = true AND COALESCE(is_archived, false) = false \
         FOR UPDATE)"
    }

    fn query_params(&self) -> &[QueryParam] {
        &self.params
    }
}

impl Display for FirstConnectionPendingQueryView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "FirstConnectionPendingQueryView: user_id = {}",
            self.user_id
        )
    }
}
