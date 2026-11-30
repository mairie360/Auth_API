use mairie360_api_lib::database::db_interface::{ApiRequestDto, QueryParam};
use mairie360_api_lib::smart_db::SmartDatabase;
use mairie360_api_lib::test_setup::queries_setup::seed_password_hash;
use sqlx::PgPool;

/// Inserts an account the way the business API registers one (this API never creates accounts).
#[derive(serde::Deserialize)]
struct InsertUserView {
    params: Vec<QueryParam>,
}

impl ApiRequestDto for InsertUserView {
    fn query_sql(&self) -> &'static str {
        "INSERT INTO users (first_name, last_name, email, password) \
         VALUES ($1, $2, $3, $4) RETURNING id"
    }

    fn query_params(&self) -> &[QueryParam] {
        &self.params
    }
}

/// Creates a user whose last name and e-mail contain `marker`, and returns its id.
///
/// The insert runs as the superuser of the fixtures whatever `_pool` is: the role of this API
/// cannot create an account.
pub async fn create_user(_pool: &SmartDatabase, first_name: &str, marker: &str) -> i32 {
    let pool = super::get_fixture_pool().await;
    let email = format!(
        "{}.{}.{}@example.com",
        first_name.to_lowercase(),
        marker,
        uuid::Uuid::new_v4()
    );
    pool.fetch_scalar(&InsertUserView {
        params: vec![
            QueryParam::Text(first_name.to_string()),
            QueryParam::Text(marker.to_string()),
            QueryParam::Text(email),
            QueryParam::Text(seed_password_hash().to_string()),
        ],
    })
    .await
    .unwrap()
}

/// Unique marker (letters only) isolating the data of a test.
pub fn unique_marker(prefix: &str) -> String {
    let suffix: String = uuid::Uuid::new_v4()
        .simple()
        .to_string()
        .chars()
        .filter(char::is_ascii_alphabetic)
        .take(8)
        .collect();
    format!("{prefix}{suffix}")
}

/// Archives `user_id` through the soft-delete view, as `DELETE /api/v1/admin/users/{id}` does.
pub async fn archive_user(raw: &PgPool, user_id: i32) {
    sqlx::query("DELETE FROM v_users_active WHERE id = $1")
        .bind(user_id)
        .execute(raw)
        .await
        .unwrap();
}
