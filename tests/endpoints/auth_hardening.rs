//! Authorization and authentication fixes of the 2026-10-02 audit (MAIR-390).

use crate::common::acl_redis::AclRedis;
use crate::common::core_db_url;
use crate::common::get_raw_pool;
use actix_web::{http::StatusCode, test, web, App};
use auth_api::endpoints::session_guard::session_guard;
use auth_api::endpoints::{config, public_config, v1::sessions::REFRESH_PATH};
use auth_api::rate_limit::RateLimits;
use auth_api::refresh_token;
use mairie360_api_lib::{password::hash_password, security::JwtMiddleware, state::AppState};
use serde_json::{json, Value};
use serial_test::serial;
use sqlx::{PgPool, Row};

static INIT: std::sync::LazyLock<()> = std::sync::LazyLock::new(|| {
    mairie360_api_lib::test_setup::http_setup::init_test_jwt_env();
    std::env::set_var("JWT_TIMEOUT", "3600");
});

const PASSWORD: &str = "Correct!Pass123";

/// Same wiring as `main.rs`, optionally with the rate limits.
macro_rules! init_app {
    ($state:expr) => {
        init_app!($state, App::new())
    };
    ($state:expr, $app:expr) => {
        test::init_service(
            $app.app_data($state.clone())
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

async fn setup() -> (web::Data<AppState>, PgPool) {
    std::sync::LazyLock::force(&INIT);
    let host = crate::common::own_db_url().await;
    let state =
        web::Data::new(AppState::new(crate::common::redis_url().await, core_db_url().await).await);
    (state, get_raw_pool(host.clone()).await)
}

/// Inserts an account with `PASSWORD` and returns `(id, email)`.
async fn create_account(raw: &PgPool, first_connect: bool, archived: bool) -> (i32, String) {
    let email = format!("hardening.{}@example.com", uuid::Uuid::new_v4());
    let id: i32 = sqlx::query(
        "INSERT INTO users (first_name, last_name, email, password, phone_number, status, \
         first_connect, is_archived) \
         VALUES ('Audit', 'Test', $1, $2, '0612345678', 'active', $3, $4) RETURNING id",
    )
    .bind(&email)
    .bind(hash_password(PASSWORD).unwrap())
    .bind(first_connect)
    .bind(archived)
    .fetch_one(raw)
    .await
    .unwrap()
    .get("id");
    (id, email)
}

fn login_request(email: &str, password: &str) -> test::TestRequest {
    test::TestRequest::post()
        .uri("/api/v1/auth/login")
        .set_json(json!({ "email": email, "password": password, "device_info": "test" }))
}

#[tokio::test]
#[serial(process_env)]
async fn first_connection_token_requires_the_password() {
    std::sync::LazyLock::force(&INIT);
    let host = crate::common::own_db_url().await;
    // The token lives in Redis: same ACL Redis as the chart, like `redis_acl.rs`.
    let redis = AclRedis::start().await;
    std::env::remove_var("REDIS_KEY_PREFIX");
    std::env::remove_var("REDIS_USERNAME");
    std::env::set_var("REDIS_URL", redis.url_as("core-api"));
    let state = web::Data::new(AppState::new(redis.url_as("core-api"), core_db_url().await).await);
    let raw = get_raw_pool(host.clone()).await;
    let app = init_app!(state);
    let (_, email) = create_account(&raw, true, false).await;

    let resp = test::call_service(&app, login_request(&email, "Wrong!Pass123").to_request()).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let body = test::read_body(resp).await;
    assert_eq!(body, "Invalid credentials provided.", "no token leaked");

    let resp = test::call_service(&app, login_request(&email, PASSWORD).to_request()).await;
    let status = resp.status();
    let body: Value = test::read_body_json(resp).await;
    std::env::remove_var("REDIS_URL");
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{body}");
    assert!(body["token"].is_string());
}

#[tokio::test]
#[serial(process_env)]
async fn archived_account_cannot_log_in() {
    let (state, raw) = setup().await;
    let app = init_app!(state);
    let (_, email) = create_account(&raw, false, true).await;

    let resp = test::call_service(&app, login_request(&email, PASSWORD).to_request()).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

/// MAIR-904: an administrator suspends an account in the business API (`users.status`); the
/// sign-in of this API skips it like an archived one.
#[tokio::test]
#[serial(process_env)]
async fn mair_904_suspended_account_cannot_log_in_until_reactivated() {
    let (state, raw) = setup().await;
    let app = init_app!(state);
    let (id, email) = create_account(&raw, false, false).await;
    let set_status = |status: &'static str| {
        let raw = raw.clone();
        async move {
            sqlx::query("UPDATE users SET status = $1 WHERE id = $2")
                .bind(status)
                .bind(id)
                .execute(&raw)
                .await
                .unwrap();
        }
    };

    set_status("suspended").await;
    let resp = test::call_service(&app, login_request(&email, PASSWORD).to_request()).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    set_status("offline").await;
    let resp = test::call_service(&app, login_request(&email, PASSWORD).to_request()).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

/// MAIR-287: a refused login tells nothing about the account. Unknown e-mail, wrong password,
/// first connection with a wrong password and archived account (with its right password) answer
/// the same status, body and headers, so the answer cannot be used to list the accounts.
#[tokio::test]
#[serial(process_env)]
async fn login_refusals_are_indistinguishable() {
    let (state, raw) = setup().await;
    let app = init_app!(state);
    let (_, active) = create_account(&raw, false, false).await;
    let (_, first_connection) = create_account(&raw, true, false).await;
    let (_, archived) = create_account(&raw, false, true).await;
    let unknown = format!("unknown.{}@example.com", uuid::Uuid::new_v4());

    let mut answers = Vec::new();
    for (case, email, password) in [
        ("unknown e-mail", unknown.as_str(), PASSWORD),
        ("wrong password", active.as_str(), "Wrong!Pass123"),
        (
            "first connection, wrong password",
            first_connection.as_str(),
            "Wrong!Pass123",
        ),
        ("archived account", archived.as_str(), PASSWORD),
    ] {
        let resp = test::call_service(&app, login_request(email, password).to_request()).await;
        let status = resp.status();
        let mut headers: Vec<String> = resp
            .headers()
            .iter()
            .map(|(name, value)| format!("{name}: {}", value.to_str().unwrap_or("")))
            .collect();
        headers.sort();
        let body = test::read_body(resp).await;
        answers.push((case, status, headers, body));
    }
    let (_, status, headers, body) = &answers[0];
    assert_eq!(*status, StatusCode::UNAUTHORIZED);
    for (case, other_status, other_headers, other_body) in &answers[1..] {
        assert_eq!(
            other_status, status,
            "{case}: status differs from an unknown e-mail"
        );
        assert_eq!(
            other_headers, headers,
            "{case}: headers differ from an unknown e-mail"
        );
        assert_eq!(
            other_body, body,
            "{case}: body differs from an unknown e-mail"
        );
    }
}

#[tokio::test]
#[serial(process_env)]
async fn refresh_tokens_are_hashed_and_rotated() {
    let (state, raw) = setup().await;
    let app = init_app!(state);
    let (user_id, email) = create_account(&raw, false, false).await;

    let resp = test::call_service(&app, login_request(&email, PASSWORD).to_request()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = test::read_body_json(resp).await;
    let first = body["refresh_token"].as_str().unwrap().to_string();

    let stored: Vec<String> =
        sqlx::query_scalar("SELECT token_hash FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(&raw)
            .await
            .unwrap();
    assert_eq!(stored, vec![refresh_token::hash(&first)]);

    let refresh = |token: &str| {
        test::TestRequest::post()
            .uri(REFRESH_PATH)
            .set_json(json!({ "refresh_token": token }))
    };
    let resp = test::call_service(&app, refresh(&first).to_request()).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = test::read_body_json(resp).await;
    let second = body["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(first, second);

    // The rotated-out token is dead, the new one works. Replayed right after the rotation it is a
    // concurrent renewal (`409 refresh_superseded`): it renews nothing.
    let resp = test::call_service(&app, refresh(&first).to_request()).await;
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let resp = test::call_service(&app, refresh(&second).to_request()).await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
#[serial(process_env)]
async fn login_is_rate_limited_per_email() {
    let (state, raw) = setup().await;
    let limits = web::Data::new(RateLimits::default());
    let app = init_app!(state, App::new().app_data(limits));
    let (_, email) = create_account(&raw, false, false).await;

    for _ in 0..10 {
        let resp =
            test::call_service(&app, login_request(&email, "Wrong!Pass123").to_request()).await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
    let resp = test::call_service(&app, login_request(&email, PASSWORD).to_request()).await;
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(resp.headers().contains_key("retry-after"));
}
