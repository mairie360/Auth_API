//! MAIR-696: a new e-mail address is confirmed by its owner before the account uses it.
//!
//! The request (`PATCH /api/v1/user/me/`) belongs to the business API, which records it in Redis
//! with [`auth_api::email_change`]; this API serves the confirmation link. The tests record the
//! request the same way, then follow the link.

use crate::common::core_db_url;
use crate::common::fake_resend;
use crate::common::get_raw_pool;
use actix_web::{http::StatusCode, test, web, App};
use auth_api::email_change;
use auth_api::endpoints::session_guard::session_guard;
use auth_api::endpoints::{config, public_config};
use mairie360_api_lib::test_setup::redis_setup::start_redis_container;
use mairie360_api_lib::{password::hash_password, security::JwtMiddleware, state::AppState};
use serde_json::json;
use serial_test::serial;
use sqlx::{PgPool, Row};

static INIT: std::sync::LazyLock<()> = std::sync::LazyLock::new(|| {
    mairie360_api_lib::test_setup::http_setup::init_test_jwt_env();
    std::env::set_var("JWT_TIMEOUT", "3600");
});

const PASSWORD: &str = "Correct!Pass123";

macro_rules! init_app {
    ($state:expr) => {
        test::init_service(
            App::new()
                .app_data($state.clone())
                .app_data(fake_resend::account_emails())
                .configure(public_config)
                .service(
                    web::scope("/api")
                        .wrap(actix_web::middleware::from_fn(session_guard))
                        .wrap(JwtMiddleware)
                        .configure(config),
                ),
        )
        .await
    };
}

async fn setup() -> (
    web::Data<AppState>,
    PgPool,
    impl std::any::Any, // keeps the Redis container alive
) {
    std::sync::LazyLock::force(&INIT);
    let host = crate::common::own_db_url().await;
    let (redis, redis_config) = start_redis_container().await;
    let state = web::Data::new(AppState::new(redis_config.url.clone(), core_db_url().await).await);
    (state, get_raw_pool(host.clone()).await, redis)
}

async fn create_account(raw: &PgPool, first_name: &str) -> (i32, String) {
    let email = format!("change.{}@example.com", uuid::Uuid::new_v4());
    let id: i32 = sqlx::query(
        "INSERT INTO users (first_name, last_name, email, password, phone_number, status, \
         first_connect, is_archived) \
         VALUES ($1, 'Test', $2, $3, '0612345678', 'active', FALSE, FALSE) RETURNING id",
    )
    .bind(first_name)
    .bind(&email)
    .bind(hash_password(PASSWORD).unwrap())
    .fetch_one(raw)
    .await
    .unwrap()
    .get("id");
    (id, email)
}

fn new_address() -> String {
    format!("moved.{}@example.com", uuid::Uuid::new_v4())
}

/// Records the request to move `user` to `email`, as the business API does once its confirmation
/// e-mail was delivered, and returns the token of the link.
async fn ask_change(state: &AppState, user: i32, email: &str) -> String {
    let token = email_change::new_token();
    email_change::publish(
        state.get_redis(),
        u64::try_from(user).unwrap(),
        email,
        &token,
    )
    .await
    .unwrap();
    token
}

async fn pending_email(state: &AppState, user: i32) -> Option<String> {
    email_change::pending_email(state.get_redis(), u64::try_from(user).unwrap())
        .await
        .unwrap()
}

macro_rules! confirm {
    ($app:expr, $token:expr) => {{
        let req = test::TestRequest::post()
            .uri("/api/v1/auth/confirm_email")
            .set_json(json!({ "token": $token }))
            .to_request();
        test::call_service(&$app, req).await.status()
    }};
}

async fn stored_email(raw: &PgPool, user_id: i32) -> String {
    sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_one(raw)
        .await
        .unwrap()
}

#[tokio::test]
#[serial(process_env, fake_resend)]
async fn mair_696_confirming_applies_the_address_once_and_alerts_the_old_one() {
    let (state, raw, _redis) = setup().await;
    let app = init_app!(state);
    let (user_id, old_email) = create_account(&raw, "Jeanne").await;
    let new_email = new_address();
    let token = ask_change(&state, user_id, &new_email).await;
    // Not written yet: the old address is still the account's, the new one is waiting.
    assert_eq!(stored_email(&raw, user_id).await, old_email);
    assert_eq!(
        pending_email(&state, user_id).await,
        Some(new_email.clone())
    );

    assert_eq!(confirm!(app, token), StatusCode::OK);

    assert_eq!(stored_email(&raw, user_id).await, new_email);
    assert_eq!(pending_email(&state, user_id).await, None);
    // The former address is told, once.
    let alerts = fake_resend::sent_to(&old_email);
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0]["template"]["id"], "account-email-changed");
    assert_eq!(alerts[0]["template"]["variables"]["NEW_EMAIL"], new_email);
    // The link is single-use.
    assert_eq!(confirm!(app, token), StatusCode::UNAUTHORIZED);
    assert_eq!(fake_resend::sent_to(&old_email).len(), 1);
}

#[tokio::test]
#[serial(process_env, fake_resend)]
async fn mair_696_an_unknown_token_is_refused() {
    let (state, _raw, _redis) = setup().await;
    let app = init_app!(state);

    assert_eq!(
        confirm!(app, "2f9a1c74-5b3e-4d21-9c8a-7e6f0b1d4a35"),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
#[serial(process_env, fake_resend)]
async fn mair_696_an_address_taken_since_the_request_is_refused() {
    let (state, raw, _redis) = setup().await;
    let app = init_app!(state);
    let (user_id, old_email) = create_account(&raw, "Jeanne").await;

    // The address was free when asked, taken since.
    let wanted = new_address();
    let token = ask_change(&state, user_id, &wanted).await;
    create_account_with_email(&raw, &wanted).await;
    assert_eq!(confirm!(app, token), StatusCode::CONFLICT);
    assert_eq!(stored_email(&raw, user_id).await, old_email);
    assert!(fake_resend::sent_to(&old_email).is_empty());
}

async fn create_account_with_email(raw: &PgPool, email: &str) {
    sqlx::query(
        "INSERT INTO users (first_name, last_name, email, password, status, first_connect, \
         is_archived) VALUES ('Other', 'Test', $1, $2, 'active', FALSE, FALSE)",
    )
    .bind(email)
    .bind(hash_password(PASSWORD).unwrap())
    .execute(raw)
    .await
    .unwrap();
}

#[tokio::test]
#[serial(process_env, fake_resend)]
async fn mair_696_a_new_request_replaces_the_pending_one() {
    let (state, raw, _redis) = setup().await;
    let app = init_app!(state);
    let (user_id, _) = create_account(&raw, "Jeanne").await;
    let first = new_address();
    let second = new_address();
    let first_token = ask_change(&state, user_id, &first).await;
    let second_token = ask_change(&state, user_id, &second).await;

    assert_eq!(pending_email(&state, user_id).await, Some(second.clone()));
    assert_eq!(confirm!(app, first_token), StatusCode::UNAUTHORIZED);
    assert_eq!(confirm!(app, second_token), StatusCode::OK);
    assert_eq!(stored_email(&raw, user_id).await, second);
}

#[tokio::test]
#[serial(process_env, fake_resend)]
async fn mair_696_a_cancelled_request_cannot_be_confirmed() {
    let (state, raw, _redis) = setup().await;
    let app = init_app!(state);
    let (user_id, old_email) = create_account(&raw, "Jeanne").await;
    let wanted = new_address();
    let token = ask_change(&state, user_id, &wanted).await;

    // The business API cancels the request when the agent sends the current address again.
    email_change::cancel(state.get_redis(), u64::try_from(user_id).unwrap())
        .await
        .unwrap();

    assert_eq!(pending_email(&state, user_id).await, None);
    assert_eq!(confirm!(app, token), StatusCode::UNAUTHORIZED);
    assert_eq!(stored_email(&raw, user_id).await, old_email);
}
