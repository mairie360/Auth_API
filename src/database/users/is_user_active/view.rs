use crate::database::ids::id_to_sql;
use mairie360_api_lib::database::db_interface::{ApiRequestDto, QueryParam};
use std::fmt::Display;

/// Whether `user_id` is an existing, non-archived user.
#[derive(serde::Deserialize)]
pub struct IsUserActiveQueryView {
    user_id: u64,
    locked: bool,
    params: Vec<QueryParam>,
}

impl IsUserActiveQueryView {
    #[must_use]
    pub fn new(user_id: u64) -> Self {
        Self {
            user_id,
            locked: false,
            params: vec![QueryParam::I32(id_to_sql(user_id))],
        }
    }

    /// Same check, locking the user's row until the end of the transaction (MAIR-420): no
    /// session can be opened for the account (its foreign key waits for the lock) until the
    /// archiving is committed.
    #[must_use]
    pub fn locked(user_id: u64) -> Self {
        Self {
            locked: true,
            ..Self::new(user_id)
        }
    }
}

impl ApiRequestDto for IsUserActiveQueryView {
    fn query_sql(&self) -> &'static str {
        if self.locked {
            "SELECT EXISTS(SELECT 1 FROM users \
             WHERE id = $1 AND COALESCE(is_archived, false) = false FOR UPDATE)"
        } else {
            "SELECT EXISTS(SELECT 1 FROM v_users_active WHERE id = $1)"
        }
    }

    fn query_params(&self) -> &[QueryParam] {
        &self.params
    }
}

impl Display for IsUserActiveQueryView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IsUserActiveQueryView: user_id = {}", self.user_id)
    }
}
