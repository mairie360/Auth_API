use auth_api::database::ids::id_to_sql_i64;
use mairie360_api_lib::database::db_interface::{ApiRequestDto, QueryParam};
use std::fmt::Display;

/// Revokes the active session of `user_id` whose refresh token digest is `token_hash`, and
/// returns its id as one JSON string (`fetch_all::<Uuid>`, empty when nothing was revoked).
#[derive(serde::Deserialize)]
pub struct RevokeSessionByTokenQueryView {
    user_id: u64,
    token_hash: String,
    revoked_at: chrono::DateTime<chrono::Utc>,
    params: Vec<QueryParam>,
}

impl RevokeSessionByTokenQueryView {
    #[must_use]
    pub fn new(user_id: u64, token_hash: &str) -> Self {
        let revoked_at = chrono::Utc::now();
        Self {
            user_id,
            token_hash: token_hash.to_string(),
            revoked_at,
            params: vec![
                QueryParam::DateTime(revoked_at),
                QueryParam::I64(id_to_sql_i64(user_id)),
                QueryParam::Text(token_hash.to_string()),
            ],
        }
    }

    #[must_use]
    pub const fn get_user_id(&self) -> u64 {
        self.user_id
    }

    #[must_use]
    pub const fn get_token_hash(&self) -> &str {
        self.token_hash.as_str()
    }

    #[must_use]
    pub const fn get_revoked_at(&self) -> &chrono::DateTime<chrono::Utc> {
        &self.revoked_at
    }
}

impl ApiRequestDto for RevokeSessionByTokenQueryView {
    fn query_sql(&self) -> &'static str {
        "WITH revoked AS (\
            UPDATE sessions SET revoked_at = $1 \
            WHERE user_id = $2 AND token_hash = $3 AND revoked_at IS NULL RETURNING id\
        ) SELECT to_json(id) FROM revoked"
    }

    fn query_params(&self) -> &[QueryParam] {
        &self.params
    }
}
impl Display for RevokeSessionByTokenQueryView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "RevokeSessionQueryView: user_id = {}, token_hash = [PROTECTED]",
            self.user_id,
        )
    }
}
