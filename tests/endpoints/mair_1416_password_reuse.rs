//! MAIR-1416: a new password must differ from the current one and from the five previous ones
//! (Database's `password_history`, filled by a trigger on `users.password`). The first-connection
//! change and the reset answer `409 password_reused` and keep their one-time token, so the agent can
//! send another password; the business API asks `POST /internal/v1/passwords/reused` for its
//! voluntary change.

use crate::common::internal::{internal_post, internal_token};
use crate::common::{core_db_url, get_raw_pool, own_db_url, redis_url};
use actix_web::http::header::CONTENT_TYPE;
use actix_web::{http::StatusCode, test, web, App};
use auth_api::endpoints::session_guard::session_guard;
use auth_api::endpoints::{config, internal, public_config};
use mairie360_api_lib::password::{hash_password, verify_password};
use mairie360_api_lib::{security::JwtMiddleware, state::AppState};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

/// Passwords every rule of the policy accepts for « Dominique Fontaine », kept in constants so the
/// JSON bodies below carry no literal value after a `password` key (Gitleaks `generic-api-key`).
const OLD: &str = "Riviere-Lampe-Bureau-2025";
const IMPOSED: &str = "Ecole-Jardin-Pont-2026";
const NEW: &str = "Colline-Train-Balcon-2027";
const ANOTHER_NEW: &str = "Autre-Chemin-Lumiere-2028";
/// Breaks the identity rule: it contains the first name of the account.
const WITH_FIRST_NAME: &str = "Dominique-Velo-2027";
const REUSED: &str = "password_reused: this password was used recently, choose a new one.";

static INIT: std::sync::LazyLock<()> = std::sync::LazyLock::new(|| {
    mairie360_api_lib::test_setup::http_setup::init_test_jwt_env();
    std::env::set_var("JWT_TIMEOUT", "3600");
});

macro_rules! init_app {
    ($state:expr) => {
        test::init_service(
            App::new()
                .app_data($state.clone())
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

/// Status, content type and body.
macro_rules! call {
    ($app:expr, $req:expr) => {{
        let resp = test::call_service(&$app, $req.to_request()).await;
        let status = resp.status();
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let body = String::from_utf8_lossy(&test::read_body(resp).await).into_owned();
        (status, content_type, body)
    }};
}

async fn state() -> web::Data<AppState> {
    std::sync::LazyLock::force(&INIT);
    web::Data::new(AppState::new(redis_url().await, core_db_url().await).await)
}

/// An account as the business API creates it, with `password` as its current password and the
/// previous ones in its history: each is written in turn, the trigger of Database moving the
/// replaced hash to `password_history`.
async fn account_with_passwords(
    raw: &PgPool,
    passwords: &[&str],
    first_connect: bool,
) -> (i32, String) {
    let email = format!("agent.{}@mairie360.test", Uuid::new_v4().simple());
    let (first, rest) = passwords.split_first().unwrap();
    let user: i32 = sqlx::query_scalar(
        "INSERT INTO users (first_name, last_name, email, password, status, first_connect, \
         is_archived) VALUES ('Dominique', 'Fontaine', $1, $2, 'active', $3, false) RETURNING id",
    )
    .bind(&email)
    .bind(hash_password(first).unwrap())
    .bind(first_connect)
    .fetch_one(raw)
    .await
    .unwrap();
    for password in rest {
        sqlx::query("UPDATE users SET password = $1 WHERE id = $2")
            .bind(hash_password(password).unwrap())
            .bind(user)
            .execute(raw)
            .await
            .unwrap();
    }
    (user, email)
}

async fn history(raw: &PgPool, user: i32) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT password FROM password_history WHERE user_id = $1 ORDER BY created_at DESC, id DESC",
    )
    .bind(user)
    .fetch_all(raw)
    .await
    .unwrap()
}

async fn stored(raw: &PgPool, user: i32) -> (String, bool) {
    sqlx::query_as("SELECT password, first_connect FROM users WHERE id = $1")
        .bind(user)
        .fetch_one(raw)
        .await
        .unwrap()
}

fn assert_reused(status: StatusCode, content_type: &str, body: &str) {
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(content_type, "text/plain; charset=utf-8");
    assert_eq!(body, REUSED);
}

fn force_change(token: &str, password: &str) -> test::TestRequest {
    test::TestRequest::post()
        .uri("/api/v1/auth/force_change_password")
        .set_json(json!({ "token": token, "new_password": password }))
}

async fn first_connection_token(state: &AppState, user: i32) -> String {
    let token = Uuid::new_v4().to_string();
    state
        .get_redis()
        .set_ex(
            &format!("{token}/first_connection_id"),
            user.to_string().as_str(),
            900,
        )
        .await
        .unwrap();
    token
}

/// Business journey of the first connection: the imposed password is refused, then an old one,
/// each time with the token kept and nothing written; a new one is accepted, the imposed one goes
/// to the history, and the agent signs in with the new one.
#[tokio::test]
async fn mair_1416_first_connection_refuses_the_imposed_and_an_old_password_and_keeps_the_token() {
    let state = state().await;
    let raw = get_raw_pool(own_db_url().await).await;
    let app = init_app!(state);
    let (user, email) = account_with_passwords(&raw, &[OLD, IMPOSED], true).await;
    let token = first_connection_token(&state, user).await;
    let before = stored(&raw, user).await;

    for password in [IMPOSED, OLD] {
        let (status, content_type, body) = call!(app, force_change(&token, password));
        assert_reused(status, &content_type, &body);
        assert_eq!(stored(&raw, user).await, before, "nothing is written");
        let kept: Option<String> = state
            .get_redis()
            .secure_get(&format!("{token}/first_connection_id"))
            .await
            .unwrap();
        assert_eq!(kept, Some(user.to_string()), "the token is not spent");
    }

    let (status, _, body) = call!(app, force_change(&token, NEW));
    assert_eq!(status, StatusCode::OK, "{body}");
    let (hash, first_connect) = stored(&raw, user).await;
    assert!(!first_connect);
    assert!(verify_password(NEW, &hash).unwrap());
    let history = history(&raw, user).await;
    assert!(
        verify_password(IMPOSED, &history[0]).unwrap(),
        "the replaced hash is the newest entry of the history"
    );
    assert!(verify_password(OLD, &history[1]).unwrap());

    // The token is spent now, and the agent signs in with the new password.
    let (status, _, _) = call!(app, force_change(&token, ANOTHER_NEW));
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, body) = call!(
        app,
        test::TestRequest::post()
            .uri("/api/v1/auth/login")
            .set_json(json!({ "email": email, "password": NEW, "device_info": "test suite" }))
    );
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// An account past its first connection whose first-connection token is still known answers the
/// documented `401`, even with its current or an old password: the pending first connection is
/// checked before the reuse, which would answer `409` (main gate of the integration stack).
#[tokio::test]
async fn mair_1416_an_account_past_its_first_connection_answers_401_not_409() {
    let state = state().await;
    let raw = get_raw_pool(own_db_url().await).await;
    let app = init_app!(state);
    let (user, _) = account_with_passwords(&raw, &[OLD, IMPOSED], false).await;
    let token = first_connection_token(&state, user).await;
    let before = stored(&raw, user).await;

    for password in [IMPOSED, OLD, NEW] {
        let (status, _, body) = call!(app, force_change(&token, password));
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{password}: {body}");
        assert_eq!(stored(&raw, user).await, before, "nothing is written");
    }
}

/// Order of the checks: the policy (`400`) before the token (`403`), the token before the reuse
/// (`409`).
#[tokio::test]
async fn mair_1416_first_connection_checks_the_policy_then_the_token_then_the_reuse() {
    let state = state().await;
    let raw = get_raw_pool(own_db_url().await).await;
    let app = init_app!(state);
    let (user, _) = account_with_passwords(&raw, &[IMPOSED], true).await;
    let token = first_connection_token(&state, user).await;
    let unknown = Uuid::new_v4().to_string();

    let (status, _, body) = call!(app, force_change(&unknown, "short"));
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _, body) = call!(app, force_change(&unknown, IMPOSED));
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let (status, _, body) = call!(app, force_change(&token, WITH_FIRST_NAME));
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, content_type, body) = call!(app, force_change(&token, IMPOSED));
    assert_reused(status, &content_type, &body);
}

fn reset(token: &str, password: &str) -> test::TestRequest {
    test::TestRequest::post()
        .uri("/api/v1/auth/reset_password")
        .set_json(json!({ "token": token, "new_password": password, "device_info": "test suite" }))
}

async fn reset_link(state: &AppState, email: &str) -> String {
    let token = Uuid::new_v4().to_string();
    let redis = state.get_redis();
    redis
        .set_ex(&format!("{token}/forgot_password_email"), email, 900)
        .await
        .unwrap();
    redis
        .set_ex(
            &format!("{email}/forgot_password_token"),
            token.as_str(),
            900,
        )
        .await
        .unwrap();
    token
}

#[tokio::test]
async fn mair_1416_reset_refuses_the_current_and_an_old_password_and_keeps_the_link() {
    let state = state().await;
    let raw = get_raw_pool(own_db_url().await).await;
    let app = init_app!(state);
    let (user, email) = account_with_passwords(&raw, &[OLD, IMPOSED], false).await;
    let token = reset_link(&state, &email).await;
    let before = stored(&raw, user).await;

    for password in [IMPOSED, OLD] {
        let (status, content_type, body) = call!(app, reset(&token, password));
        assert_reused(status, &content_type, &body);
        assert_eq!(stored(&raw, user).await, before, "nothing is written");
        let redis = state.get_redis();
        let link: Option<String> = redis
            .secure_get(&format!("{token}/forgot_password_email"))
            .await
            .unwrap();
        assert_eq!(link.as_deref(), Some(email.as_str()), "the link is kept");
        assert!(!redis
            .key_exist(&format!("{token}/forgot_password_spent"))
            .await
            .unwrap());
    }
    // An unknown link answers 401 before the reuse is looked at.
    let (status, _, _) = call!(app, reset(&Uuid::new_v4().to_string(), IMPOSED));
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, body) = call!(app, reset(&token, NEW));
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(serde_json::from_str::<Value>(&body).unwrap()["refresh_token"].is_string());
    let history = history(&raw, user).await;
    assert!(verify_password(IMPOSED, &history[0]).unwrap());
    let (status, _, _) = call!(app, reset(&token, ANOTHER_NEW));
    assert_eq!(status, StatusCode::UNAUTHORIZED, "the link is spent now");
}

/// Only the five previous passwords count: Database trims the history, the sixth one is free again.
#[tokio::test]
async fn mair_1416_only_the_five_previous_passwords_are_refused() {
    let state = state().await;
    let raw = get_raw_pool(own_db_url().await).await;
    let app = init_app!(state);
    let passwords: Vec<String> = (0..7)
        .map(|i| format!("Chemin-Lumiere-Bureau-{i}"))
        .collect();
    let refs: Vec<&str> = passwords.iter().map(String::as_str).collect();
    let (user, _) = account_with_passwords(&raw, &refs, false).await;
    assert_eq!(history(&raw, user).await.len(), 5);

    for (password, reused) in [
        (&passwords[6], true),
        (&passwords[5], true),
        (&passwords[1], true),
        (&passwords[0], false),
    ] {
        let (status, _, body) = call!(
            app,
            internal_post(
                "/passwords/reused",
                &json!({ "user_id": user, "password": password })
            )
        );
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            json!({ "reused": reused }),
            "{password}"
        );
    }
}

#[tokio::test]
async fn mair_1416_internal_reused_answers_for_the_business_api() {
    let state = state().await;
    let raw = get_raw_pool(own_db_url().await).await;
    let app = init_app!(state);
    let (user, _) = account_with_passwords(&raw, &[OLD, IMPOSED], false).await;
    let reused = |user: i64, password: &str| {
        internal_post(
            "/passwords/reused",
            &json!({ "user_id": user, "password": password }),
        )
    };

    for (password, expected) in [(IMPOSED, true), (OLD, true), (NEW, false)] {
        let (status, _, body) = call!(app, reused(i64::from(user), password));
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            json!({ "reused": expected })
        );
    }

    // An account without a password still compares its history.
    sqlx::query("UPDATE users SET password = NULL WHERE id = $1")
        .bind(user)
        .execute(&raw)
        .await
        .unwrap();
    let (status, _, body) = call!(app, reused(i64::from(user), OLD));
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({ "reused": true })
    );

    crate::common::users::archive_user(&raw, user).await;
    let (status, _, _) = call!(app, reused(i64::from(user), OLD));
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call!(app, reused(2_147_483_000, OLD));
    assert_eq!(status, StatusCode::NOT_FOUND);

    for body in [
        json!({ "user_id": user }),
        json!({ "password": OLD }),
        json!({ "user_id": user, "password": "x".repeat(256) }),
    ] {
        let (status, _, text) = call!(app, internal_post("/passwords/reused", &body));
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {text}");
    }
}

/// Fail closed: a history this API cannot read is a `500`, never "not reused", and the token
/// survives it.
#[tokio::test]
async fn mair_1416_an_unreadable_history_refuses_the_change_and_keeps_the_token() {
    let state = state().await;
    let raw = get_raw_pool(own_db_url().await).await;
    let app = init_app!(state);
    let (user, _) = account_with_passwords(&raw, &[IMPOSED], true).await;
    let token = first_connection_token(&state, user).await;
    // The database of this test only (MAIR-1002).
    sqlx::query("REVOKE SELECT ON password_history FROM auth_api")
        .execute(&raw)
        .await
        .unwrap();

    let (status, _, body) = call!(app, force_change(&token, NEW));
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    let (status, _, _) = call!(
        app,
        internal_post(
            "/passwords/reused",
            &json!({ "user_id": user, "password": NEW })
        )
    );
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    sqlx::query("GRANT SELECT ON password_history TO auth_api")
        .execute(&raw)
        .await
        .unwrap();
    let (status, _, body) = call!(app, force_change(&token, NEW));
    assert_eq!(
        status,
        StatusCode::OK,
        "the token survived the failure: {body}"
    );
}
