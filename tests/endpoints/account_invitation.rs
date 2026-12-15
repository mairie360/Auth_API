//! Account invitation: once the business API created an account, it asks this API for the
//! invitation through `POST /internal/v1/invitations`, which sends the e-mail (Resend template
//! `account-invitation`): a link that sets the password through `POST /api/v1/auth/reset_password`.

use crate::common::fake_resend::{self, FailingGuard, TEST_PUBLIC_URL};
use crate::common::internal::{internal_post, internal_token};
use crate::common::users::unique_marker;
use actix_web::{http::StatusCode, test, web, App};
use auth_api::endpoints::session_guard::session_guard;
use auth_api::endpoints::{config, internal, public_config};
use mairie360_api_lib::test_setup::redis_setup::start_redis_container;
use mairie360_api_lib::{security::JwtMiddleware, state::AppState};
use serde_json::{json, Value};
use serial_test::serial;

static INIT: std::sync::LazyLock<()> = std::sync::LazyLock::new(|| {
    // Same values as the other endpoint tests: they share the test binary.
    mairie360_api_lib::test_setup::http_setup::init_test_jwt_env();
    std::env::set_var("JWT_TIMEOUT", "3600");
});

/// Same wiring as `main.rs`, with the fake Resend.
macro_rules! init_app {
    ($state:expr) => {
        test::init_service(
            App::new()
                .app_data($state.clone())
                .app_data(fake_resend::account_emails())
                .app_data(internal_token())
                .configure(internal::config)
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

fn invited_email(marker: &str) -> String {
    format!("invited.{marker}@example.com")
}

/// The business API inserts the account, then asks for its invitation. Returns the answer of the
/// internal route.
macro_rules! create_account {
    ($app:expr, $raw:expr, $email:expr) => {{
        let user: i32 = sqlx::query_scalar(
            "INSERT INTO users (first_name, last_name, email, password) \
             VALUES ('Ines', 'Invitee', $1, $2) RETURNING id",
        )
        .bind(&$email)
        .bind(mairie360_api_lib::test_setup::queries_setup::seed_password_hash())
        .fetch_one(&$raw)
        .await
        .unwrap();
        test::call_service(
            &$app,
            internal_post("/invitations", &json!({ "user_id": user })).to_request(),
        )
        .await
    }};
}

/// An administrator creates an account: this API e-mails the invitation, and its link sets the
/// password and opens a session; the link works once.
#[tokio::test]
#[serial(fake_resend)]
async fn the_invitation_link_sets_the_password_once() {
    std::sync::LazyLock::force(&INIT);
    let host = crate::common::own_db_url().await;
    let (_redis, redis) = start_redis_container().await;
    let state = web::Data::new(AppState::new(redis.url.clone(), host).await);
    let app = init_app!(state);
    let raw = crate::common::get_raw_pool(crate::common::own_db_url().await).await;
    let email = invited_email(&unique_marker("invite"));

    let resp = create_account!(app, raw, email);
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let sent = fake_resend::sent_to(&email);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0]["from"], "Mairie 360 <no-reply@mairie360.test>");
    assert_eq!(sent[0]["template"]["id"], "account-invitation");
    let variables = &sent[0]["template"]["variables"];
    assert_eq!(variables["USER_FIRST_NAME"], "Ines");
    assert_eq!(variables["EXPIRE_DAYS"], 7);
    assert_eq!(variables["MAIRIE_NAME"], "Test");
    let token = fake_resend::invitation_token(&sent[0]);
    assert_eq!(
        variables["SET_PASSWORD_URL"],
        format!("{TEST_PUBLIC_URL}/reset-password?token={token}")
    );

    let set_password = |token: String| {
        test::TestRequest::post()
            .uri("/api/v1/auth/reset_password")
            .set_json(json!({
                "token": token,
                "new_password": "Chosen!Pass456",
                "device_info": "test"
            }))
            .to_request()
    };
    let resp = test::call_service(&app, set_password(token.clone())).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = test::read_body_json(resp).await;
    assert!(body["refresh_token"]
        .as_str()
        .is_some_and(|t| !t.is_empty()));

    let resp = test::call_service(&app, set_password(token)).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "used link");

    let login = test::TestRequest::post()
        .uri("/api/v1/auth/login")
        .set_json(json!({
            "email": email,
            "password": "Chosen!Pass456",
            "device_info": "test"
        }))
        .to_request();
    assert_eq!(
        test::call_service(&app, login).await.status(),
        StatusCode::OK
    );
}

/// A pending invitation must not silence a later "forgot password" of the same address: only the
/// `token -> e-mail` mapping is stored, not the per-address key that request checks.
#[tokio::test]
#[serial(fake_resend)]
async fn a_pending_invitation_does_not_block_forgot_password() {
    std::sync::LazyLock::force(&INIT);
    let host = crate::common::own_db_url().await;
    let (_redis, redis) = start_redis_container().await;
    let state = web::Data::new(AppState::new(redis.url.clone(), host).await);
    let app = init_app!(state);
    let raw = crate::common::get_raw_pool(crate::common::own_db_url().await).await;
    let email = invited_email(&unique_marker("invite_forgot"));
    assert_eq!(
        create_account!(app, raw, email).status(),
        StatusCode::NO_CONTENT
    );

    let pending: Option<String> = state
        .get_redis()
        .secure_get(&format!("{email}/forgot_password_token"))
        .await
        .unwrap();
    assert!(pending.is_none(), "the invitation left a per-address key");

    let forgot = test::TestRequest::post()
        .uri("/api/v1/auth/forgot_password")
        .set_json(json!({ "email": email }))
        .to_request();
    assert_eq!(
        test::call_service(&app, forgot).await.status(),
        StatusCode::OK
    );
    let sent = fake_resend::wait_sent_to(&email, 2).await;
    assert_eq!(sent.len(), 2, "invitation then reset: {sent:?}");
    assert_eq!(sent[1]["template"]["id"], "account-password-reset");
}

/// A refused e-mail answers `502`, the account stays, and no unsent token is left behind: the
/// business API can ask again.
#[tokio::test]
#[serial(fake_resend)]
async fn a_failed_invitation_keeps_the_account() {
    std::sync::LazyLock::force(&INIT);
    let host = crate::common::own_db_url().await;
    let (_redis, redis) = start_redis_container().await;
    let state = web::Data::new(AppState::new(redis.url.clone(), host).await);
    let app = init_app!(state);
    let raw = crate::common::get_raw_pool(crate::common::own_db_url().await).await;
    let email = invited_email(&unique_marker("invite_fail"));

    let _failing = FailingGuard::set();
    let resp = create_account!(app, raw, email);

    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    assert!(fake_resend::sent_to(&email).is_empty());
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)")
        .bind(&email)
        .fetch_one(&raw)
        .await
        .unwrap();
    assert!(exists, "the account was rolled back");
}

/// An unknown or archived account is not invited.
#[tokio::test]
#[serial(fake_resend)]
async fn mair_1237_an_unknown_account_is_not_invited() {
    std::sync::LazyLock::force(&INIT);
    let host = crate::common::own_db_url().await;
    let (_redis, redis) = start_redis_container().await;
    let state = web::Data::new(AppState::new(redis.url.clone(), host).await);
    let app = init_app!(state);
    let resp = test::call_service(
        &app,
        internal_post("/invitations", &json!({ "user_id": 2_147_483_000_u32 })).to_request(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}
