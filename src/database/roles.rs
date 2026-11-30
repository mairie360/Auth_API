use crate::database::ids::id_to_sql;
use mairie360_api_lib::database::db_interface::{ApiRequestDto, QueryParam};
use serde::{Deserialize, Serialize};
use std::fmt::Display;

/// Names of the roles a user holds, ordered by role id (one role per user; the lowest id first on
/// a database that still allows several).
#[derive(Deserialize)]
pub struct GetRoleNamesOfUserQueryView {
    user_id: u64,
    params: Vec<QueryParam>,
}

impl GetRoleNamesOfUserQueryView {
    #[must_use]
    pub fn new(user_id: u64) -> Self {
        Self {
            user_id,
            params: vec![QueryParam::I32(id_to_sql(user_id))],
        }
    }
}

impl ApiRequestDto for GetRoleNamesOfUserQueryView {
    fn query_sql(&self) -> &'static str {
        "SELECT row_to_json(t) FROM (\
            SELECT r.name \
            FROM user_roles ur JOIN roles r ON r.id = ur.role_id \
            WHERE ur.user_id = $1 \
            ORDER BY r.id\
        ) t"
    }

    fn query_params(&self) -> &[QueryParam] {
        &self.params
    }
}

impl Display for GetRoleNamesOfUserQueryView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "GetRoleNamesOfUserQueryView: user_id = {}", self.user_id)
    }
}

/// One role name of [`GetRoleNamesOfUserQueryView`].
#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RoleName {
    pub name: String,
}
