use crate::database::ids::id_to_sql;
use mairie360_api_lib::database::db_interface::{ApiRequestDto, QueryParam};
use std::fmt::Display;

/// E-mail address and first name of a non-archived account, the recipient of its invitation.
/// Answers `DbError::NotFound` for an unknown or archived account.
#[derive(serde::Deserialize)]
pub struct InvitationRecipientQueryView {
    params: Vec<QueryParam>,
}

impl InvitationRecipientQueryView {
    #[must_use]
    pub fn new(user_id: u64) -> Self {
        Self {
            params: vec![QueryParam::I32(id_to_sql(user_id))],
        }
    }
}

impl ApiRequestDto for InvitationRecipientQueryView {
    fn query_sql(&self) -> &'static str {
        "SELECT row_to_json(t) FROM (\
            SELECT email, first_name FROM users \
            WHERE id = $1 AND NOT COALESCE(is_archived, FALSE)\
        ) t"
    }

    fn query_params(&self) -> &[QueryParam] {
        &self.params
    }
}

impl Display for InvitationRecipientQueryView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "InvitationRecipientQueryView: user_id = {:?}",
            self.params
        )
    }
}

/// Row of [`InvitationRecipientQueryView`].
#[derive(Debug, serde::Deserialize, serde::Serialize, PartialEq, Eq)]
pub struct InvitationRecipient {
    pub email: String,
    pub first_name: String,
}
