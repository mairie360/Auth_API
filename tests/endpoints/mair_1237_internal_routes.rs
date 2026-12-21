//! MAIR-1237: the internal routes the business API calls instead of embedding authentication code
//! (`/internal/v1`: hash a password, check a password, invite an account). They answer only to the
//! service secret, apply the password policy, and what they produce works with the public routes
//! of this API (login, reset password).

use crate::common::internal::{internal_post, internal_token, SERVICE_SECRET};
use crate::common::{core_db_url, get_raw_pool, own_db_url, redis_url};
use actix_web::{http::StatusCode, test, web, App};
use auth_api::endpoints::internal::guard::INTERNAL_TOKEN_HEADER;
use auth_api::endpoints::session_guard::session_guard;
use auth_api::endpoints::{config, internal, public_config};
use mairie360_api_lib::{security::JwtMiddleware, state::AppState};
use serde_json::{json, Value};
use sqlx::PgPool;
use uuid::Uuid;

/// A password every rule of the policy accepts, kept in a constant so the JSON bodies below carry
/// no literal value after a `password` key (Gitleaks `generic-api-key`).
const COMPLIANT: &str = "Ecole-Jardin-Pont-2026";
const NOT_THE_PASSWORD: &str = "Not-The-Password-2026";

static INIT: std::sync::LazyLock<()> = std::sync::LazyLock::new(|| {
    mairie360_api_lib::test_setup::http_setup::init_test_jwt_env();
    std::env::set_var("JWT_TIMEOUT", "3600");
});

/// Same wiring as `main.rs`; `$token` is an `Option<web::Data<InternalToken>>`.
macro_rules! init_app {
    ($state:expr, $token:expr) => {{
        let app = App::new().app_data($state.clone());
        let app = match $token {
            Some(token) => app.app_data(token),
            None => app,
        };
        test::init_service(
            app.configure(internal::config)
                .configure(public_config)
                .service(
                    web::scope("/api")
                        .wrap(actix_web::middleware::from_fn(session_guard))
                        .wrap(JwtMiddleware)
                        .configure(config),
                ),
        )
        .await
    }};
}

macro_rules! call {
    ($app:expr, $req:expr) => {{
        match test::try_call_service(&$app, $req.to_request()).await {
            Ok(resp) => {
                let status = resp.status();
                let body = String::from_utf8_lossy(&test::read_body(resp).await).into_owned();
                (status, body)
            }
            // The guard refuses with an error, not a response.
            Err(err) => (err.as_response_error().status_code(), err.to_string()),
        }
    }};
}

async fn state() -> web::Data<AppState> {
    std::sync::LazyLock::force(&INIT);
    web::Data::new(AppState::new(redis_url().await, core_db_url().await).await)
}

/// A unique local part made of letters only, so it never contains the first or last name below.
fn local_part() -> String {
    let suffix: String = Uuid::new_v4()
        .simple()
        .to_string()
        .chars()
        .filter(char::is_ascii_alphabetic)
        .take(8)
        .collect();
    format!("agent{suffix}")
}

fn hash_request(password: &str) -> test::TestRequest {
    internal_post(
        "/passwords/hash",
        &json!({ "password": password, "first_name": "Dominique", "last_name": "Fontaine" }),
    )
}

fn hash_request_for(email: &str, password: &str) -> test::TestRequest {
    internal_post(
        "/passwords/hash",
        &json!({
            "password": password,
            "first_name": "Dominique",
            "last_name": "Fontaine",
            "email": email,
        }),
    )
}

/// Stores the account as the business API does once it has the hash, past its first connection.
async fn insert_account(raw: &PgPool, email: &str, hash: Option<&str>) -> i32 {
    sqlx::query_scalar(
        "INSERT INTO users (first_name, last_name, email, password, status, first_connect, \
         is_archived) VALUES ('Dominique', 'Fontaine', $1, $2, 'active', false, false) RETURNING id",
    )
    .bind(email)
    .bind(hash)
    .fetch_one(raw)
    .await
    .unwrap()
}

fn login(email: &str, password: &str) -> test::TestRequest {
    test::TestRequest::post()
        .uri("/api/v1/auth/login")
        .set_json(json!({ "email": email, "password": password, "device_info": "test suite" }))
}

#[tokio::test]
async fn mair_1237_internal_routes_refuse_a_missing_or_wrong_service_secret() {
    let state = state().await;
    let app = init_app!(state, Some(internal_token()));
    for path in ["/passwords/hash", "/passwords/verify", "/invitations"] {
        let uri = format!("/internal/v1{path}");
        let body = json!({ "user_id": 1, "password": COMPLIANT });
        let (status, text) = call!(app, test::TestRequest::post().uri(&uri).set_json(&body));
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{path} without secret: {text}"
        );
        for wrong in [
            "",
            "wrong-secret-wrong-secret-wrong-secret",
            &SERVICE_SECRET[1..],
            &format!("{SERVICE_SECRET}x"),
        ] {
            let (status, text) = call!(
                app,
                test::TestRequest::post()
                    .uri(&uri)
                    .insert_header((INTERNAL_TOKEN_HEADER, wrong))
                    .set_json(&body)
            );
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{path} with {wrong:?}: {text}"
            );
        }
        // A session JWT is not the service secret.
        let jwt = mairie360_api_lib::jwt_manager::generate_jwt("1", "admin").unwrap();
        let (status, _) = call!(
            app,
            test::TestRequest::post()
                .uri(&uri)
                .insert_header(("Authorization", format!("Bearer {jwt}")))
                .set_json(&body)
        );
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{path} with a JWT");
    }
}

#[tokio::test]
async fn mair_1237_internal_routes_are_off_without_a_configured_secret() {
    let state = state().await;
    let none: Option<web::Data<auth_api::endpoints::internal::guard::InternalToken>> = None;
    let app = init_app!(state, none);
    let (status, _) = call!(app, hash_request(COMPLIANT));
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn mair_1237_internal_routes_are_not_reachable_under_the_public_prefix() {
    let state = state().await;
    let app = init_app!(state, Some(internal_token()));
    for uri in ["/api/v1/passwords/hash", "/api/internal/v1/passwords/hash"] {
        let (status, _) = call!(
            app,
            test::TestRequest::post()
                .uri(uri)
                .insert_header((INTERNAL_TOKEN_HEADER, SERVICE_SECRET))
                .set_json(json!({ "password": COMPLIANT }))
        );
        assert!(
            status == StatusCode::NOT_FOUND || status == StatusCode::UNAUTHORIZED,
            "{uri}: {status}"
        );
    }
}

/// MAIR-757 / MAIR-1201: the policy the administration applies when it sets a password.
#[tokio::test]
async fn mair_1237_hash_applies_the_password_policy_and_names_the_rule() {
    let state = state().await;
    let app = init_app!(state, Some(internal_token()));
    let local = local_part();
    for (password, rule) in [
        ("Velo-2026-x".to_string(), "at least 12 characters"),
        ("Unbelievable".to_string(), "commonly used password"),
        (format!("{local}-Dominique"), "first name"),
        (format!("FONTAINE-{local}"), "last name"),
    ] {
        let (status, body) = call!(app, hash_request(&password));
        assert_eq!(status, StatusCode::BAD_REQUEST, "{rule}: {body}");
        assert!(body.contains(rule), "{rule}: {body}");
    }
    // MAIR-1201: the local part of the e-mail address given is refused, whatever its case.
    let email = format!("{local}@mairie360.test");
    for password in [
        format!("Clef_{local}_2026"),
        format!("{}-Velo", local.to_uppercase()),
    ] {
        let (status, body) = call!(app, hash_request_for(&email, &password));
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert!(body.contains("e-mail address"), "{body}");
    }
    // Without an identity only the length and common-password rules apply.
    let (status, body) = call!(
        app,
        internal_post(
            "/passwords/hash",
            &json!({ "password": "Dominique-Fontaine-2026" })
        )
    );
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Business journey: the administration creates an account with a hash from this API, the agent
/// signs in with that password, and the business API can check it later.
#[tokio::test]
async fn mair_1237_a_hashed_password_signs_in_and_is_verified() {
    let state = state().await;
    let raw = get_raw_pool(own_db_url().await).await;
    let app = init_app!(state, Some(internal_token()));
    let local = local_part();
    let email = format!("{local}@mairie360.test");
    let password = format!("Clef-Velo-Riviere-{}", &local[5..]);

    let (status, body) = call!(app, hash_request_for(&email, &password));
    assert_eq!(status, StatusCode::OK, "{body}");
    let hash = serde_json::from_str::<Value>(&body).unwrap()["hash"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(hash.starts_with("$argon2id$"), "{hash}");
    assert!(!hash.contains(&password));
    let user = insert_account(&raw, &email, Some(&hash)).await;

    let (status, body) = call!(app, login(&email, &password));
    assert_eq!(status, StatusCode::OK, "{body}");
    let session: Value = serde_json::from_str(&body).unwrap();
    assert!(session["refresh_token"].is_string(), "{body}");

    for (candidate, valid) in [(password.as_str(), true), (NOT_THE_PASSWORD, false)] {
        let (status, body) = call!(
            app,
            internal_post(
                "/passwords/verify",
                &json!({ "user_id": user, "password": candidate })
            )
        );
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            json!({ "valid": valid })
        );
    }
}

#[tokio::test]
async fn mair_1237_verify_answers_for_accounts_without_password_archived_or_unknown() {
    let state = state().await;
    let raw = get_raw_pool(own_db_url().await).await;
    let app = init_app!(state, Some(internal_token()));
    let verify = |user: i64| {
        internal_post(
            "/passwords/verify",
            &json!({ "user_id": user, "password": COMPLIANT }),
        )
    };

    let passwordless =
        insert_account(&raw, &format!("{}@mairie360.test", local_part()), None).await;
    let (status, body) = call!(app, verify(i64::from(passwordless)));
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({ "valid": false })
    );

    let archived = insert_account(&raw, &format!("{}@mairie360.test", local_part()), None).await;
    crate::common::users::archive_user(&raw, archived).await;
    let (status, _) = call!(app, verify(i64::from(archived)));
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = call!(app, verify(2_147_483_000));
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, body) = call!(
        app,
        internal_post(
            "/passwords/verify",
            &json!({ "user_id": passwordless, "password": "x".repeat(256) })
        )
    );
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}
