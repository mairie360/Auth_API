use crate::database::ids::id_to_sql;
use mairie360_api_lib::database::db_interface::{ApiRequestDto, QueryParam};
use std::fmt::Display;

/// Makes a confirmed address the one of the account.
///
/// The statement names `email` alone: the role of this API may update no other profile column,
/// and a column listed in a `SET` needs its grant even when its value does not change.
#[derive(Debug, serde::Deserialize)]
pub struct SetEmailQueryView {
    id: u64,
    params: Vec<QueryParam>,
}

impl SetEmailQueryView {
    #[must_use]
    pub fn new(id: u64, email: &str) -> Self {
        Self {
            id,
            params: vec![
                QueryParam::Text(email.to_string()),
                QueryParam::I32(id_to_sql(id)),
            ],
        }
    }
}

impl ApiRequestDto for SetEmailQueryView {
    fn query_sql(&self) -> &'static str {
        "UPDATE users SET email = $1 WHERE id = $2"
    }

    fn query_params(&self) -> &[QueryParam] {
        &self.params
    }
}

impl Display for SetEmailQueryView {
    // The address never reaches the logs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SetEmailQueryView: id = {}, email = [PROTECTED]",
            self.id
        )
    }
}
