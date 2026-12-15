//! The code under test connects as `auth_api`, never as the superuser (MAIR-556): a superuser
//! ignores the grants of Database's `api_grants.sql`, so a query this API may not run in staging
//! would pass here.

use crate::common::{core_db_url, get_raw_pool};
use sqlx::error::DatabaseError;

/// SQLSTATE of `permission denied`.
const INSUFFICIENT_PRIVILEGE: &str = "42501";

#[tokio::test]
async fn the_code_under_test_runs_as_auth_api() {
    let pool = get_raw_pool(core_db_url().await).await;
    let (user, is_superuser): (String, bool) = sqlx::query_as(
        "SELECT current_user::TEXT, rolsuper FROM pg_roles WHERE rolname = current_user",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    assert_eq!(user, "auth_api");
    assert!(!is_superuser);
}

/// The role of this API only reaches accounts, sessions and second factors: every business table,
/// the account management and what the security pages of the business API change are refused.
#[tokio::test]
async fn mair_1239_auth_api_is_held_to_the_authentication_perimeter() {
    let pool = get_raw_pool(core_db_url().await).await;

    for sql in [
        "SELECT title FROM projects LIMIT 1",
        "SELECT title FROM tasks LIMIT 1",
        "SELECT name FROM events LIMIT 1",
        "SELECT content FROM messages LIMIT 1",
        "SELECT title FROM courses LIMIT 1",
        "SELECT name FROM groups LIMIT 1",
        "SELECT * FROM users LIMIT 1",
        "INSERT INTO users (first_name, last_name, email) VALUES ('A', 'B', 'a.b@example.invalid')",
        "UPDATE users SET is_archived = TRUE WHERE id = -1",
        "UPDATE users SET first_name = 'Changed' WHERE id = -1",
        "UPDATE user_roles SET role_id = 1 WHERE user_id = -1",
        "UPDATE two_factor_policy SET required = TRUE WHERE id = 1",
        "DELETE FROM user_totp WHERE user_id = -1",
        "DELETE FROM user_passkeys WHERE user_id = -1",
        "DELETE FROM sessions WHERE user_id = -1",
        "SELECT * FROM connection_logs LIMIT 1",
        "SELECT check_access(1, 'groups', 'read', 1)",
        // MAIR-1416: the history is written by Database's trigger only.
        "INSERT INTO password_history (user_id, password) VALUES (-1, 'x')",
        "UPDATE password_history SET password = password WHERE user_id = -1",
        "DELETE FROM password_history WHERE user_id = -1",
    ] {
        let error = sqlx::query(sql)
            .fetch_optional(&pool)
            .await
            .expect_err("auth_api must not run this statement");
        let code = error.as_database_error().and_then(DatabaseError::code);

        assert_eq!(code.as_deref(), Some(INSUFFICIENT_PRIVILEGE), "{sql}");
    }
}

/// What a sign-in needs stays granted.
#[tokio::test]
async fn mair_1239_auth_api_reads_what_a_sign_in_checks() {
    let pool = get_raw_pool(core_db_url().await).await;

    for sql in [
        "SELECT id, password, first_connect, status, is_archived FROM users LIMIT 1",
        "SELECT id, user_id FROM v_sessions LIMIT 1",
        "SELECT required FROM two_factor_policy WHERE id = 1",
        "SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id LIMIT 1",
        "UPDATE users SET email = email WHERE id = -1",
        // MAIR-1416: a new password is compared with the previous ones.
        "SELECT user_id, password, created_at FROM password_history LIMIT 1",
    ] {
        sqlx::query(sql)
            .fetch_optional(&pool)
            .await
            .unwrap_or_else(|e| panic!("{sql}: {e}"));
    }
}
