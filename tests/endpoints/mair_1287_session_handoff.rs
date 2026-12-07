//! MAIR-1287: the session cookies are host-only, so the Login front hands the session over to the
//! front the agent is sent to with a one-time code: `POST /api/v1/auth/session/handoff` trades the
//! refresh token for the code, `POST /api/v1/auth/session/exchange` trades the code for a session.

use crate::common::core_db_url;
use actix_web::{http::StatusCode, test, web, App};
use auth_api::database::sessions::create_session::CreateSessionQueryView;
use auth_api::endpoints::session_guard::session_guard;
use auth_api::endpoints::{config, public_config, v1::sessions::REFRESH_PATH};
use mairie360_api_lib::test_setup::redis_setup::start_redis_container;
use mairie360_api_lib::{security::JwtMiddleware, state::AppState};
use serde_json::{json, Value};
use uuid::Uuid;

const HANDOFF: &str = "/api/v1/auth/session/handoff";
const EXCHANGE: &str = "/api/v1/auth/session/exchange";

fn init_env() {
    mairie360_api_lib::test_setup::http_setup::init_test_jwt_env();
    std::env::set_var("JWT_TIMEOUT", "3600");
}

/// Same wiring as `main.rs`, plus a probe route behind the guards every service uses.
macro_rules! init_app {
    ($state:expr) => {
        test::init_service(
            App::new()
                .app_data($state.clone())
                .configure(public_config)
                .service(
                    web::scope("/api")
                        .wrap(actix_web::middleware::from_fn(session_guard))
                        .wrap(JwtMiddleware)
                        .route("/v1/probe", web::get().to(actix_web::HttpResponse::Ok))
                        .configure(config),
                ),
        )
        .await
    };
}

/// `(status, JSON body or Null, Authorization header)` of a call.
macro_rules! call {
    ($app:expr, $req:expr) => {{
        match test::try_call_service(&$app, $req.to_request()).await {
            Ok(resp) => {
                let status = resp.status();
                let authorization = resp
                    .headers()
                    .get("Authorization")
                    .map(|value| value.to_str().unwrap().to_owned());
                let bytes = test::read_body(resp).await;
                let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                (status, body, authorization)
            }
            Err(err) => (err.as_response_error().status_code(), Value::Null, None),
        }
    }};
}

/// Opens a session for user 1 as the login does and returns its refresh token.
async fn open_session(state: &web::Data<AppState>) -> String {
    let refresh_token = format!("mair1287_{}", Uuid::new_v4());
    state
        .get_smart_db()
        .execute(CreateSessionQueryView::with_id(
            Uuid::new_v4(),
            1,
            &auth_api::refresh_token::hash(&refresh_token),
            "town hall workstation",
            std::net::IpAddr::from([0, 0, 0, 0]),
        ))
        .await
        .unwrap();
    refresh_token
}

fn post(path: &str, body: &Value) -> test::TestRequest {
    test::TestRequest::post().uri(path).set_json(body)
}

#[tokio::test]
async fn mair_1287_the_login_front_hands_the_session_over_with_a_one_time_code() {
    init_env();
    let (_redis, redis) = start_redis_container().await;
    let state = web::Data::new(AppState::new(redis.url.clone(), core_db_url().await).await);
    let app = init_app!(state);
    let refresh_token = open_session(&state).await;

    let (status, body, _) = call!(
        app,
        post(HANDOFF, &json!({ "refresh_token": refresh_token }))
    );
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["expires_in"], 60);
    let code = body["code"].as_str().unwrap().to_owned();
    assert_ne!(code, refresh_token);

    // The token of the Login front was rotated: it no longer renews the session.
    let (status, _, _) = call!(
        app,
        post(REFRESH_PATH, &json!({ "refresh_token": refresh_token }))
    );
    assert_ne!(status, StatusCode::OK);

    // The receiving front gets a working session of its own.
    let (status, body, authorization) = call!(app, post(EXCHANGE, &json!({ "code": code })));
    assert_eq!(status, StatusCode::OK, "{body}");
    let authorization = authorization.expect("the JWT comes in the Authorization header");
    let (status, _, _) = call!(
        app,
        test::TestRequest::get()
            .uri("/api/v1/probe")
            .insert_header(("Authorization", authorization))
    );
    assert_eq!(status, StatusCode::OK);
    let handed_over = body["refresh_token"].as_str().unwrap().to_owned();
    let (status, _, _) = call!(
        app,
        post(REFRESH_PATH, &json!({ "refresh_token": handed_over }))
    );
    assert_eq!(
        status,
        StatusCode::OK,
        "the handed-over refresh token renews the session"
    );

    // The code works once.
    let (status, _, authorization) = call!(app, post(EXCHANGE, &json!({ "code": code })));
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(authorization.is_none());
}

#[tokio::test]
async fn mair_1287_two_concurrent_exchanges_of_one_code_open_one_session() {
    init_env();
    let (_redis, redis) = start_redis_container().await;
    let state = web::Data::new(AppState::new(redis.url.clone(), core_db_url().await).await);
    let app = init_app!(state);
    let refresh_token = open_session(&state).await;
    let (_, body, _) = call!(
        app,
        post(HANDOFF, &json!({ "refresh_token": refresh_token }))
    );
    let code = body["code"].as_str().unwrap().to_owned();

    let first = test::try_call_service(&app, post(EXCHANGE, &json!({ "code": code })).to_request());
    let second =
        test::try_call_service(&app, post(EXCHANGE, &json!({ "code": code })).to_request());
    let (first, second) = futures_util::join!(first, second);
    let statuses = [first, second].map(|result| match result {
        Ok(resp) => resp.status(),
        Err(err) => err.as_response_error().status_code(),
    });
    assert_eq!(
        statuses.iter().filter(|s| **s == StatusCode::OK).count(),
        1,
        "{statuses:?}"
    );
}

#[tokio::test]
async fn mair_1287_unknown_codes_and_tokens_are_refused() {
    init_env();
    let (_redis, redis) = start_redis_container().await;
    let state = web::Data::new(AppState::new(redis.url.clone(), core_db_url().await).await);
    let app = init_app!(state);

    for (path, body, expected) in [
        (
            EXCHANGE,
            json!({ "code": "never-issued" }),
            StatusCode::UNAUTHORIZED,
        ),
        (EXCHANGE, json!({}), StatusCode::BAD_REQUEST),
        (
            EXCHANGE,
            json!({ "code": "a\u{0}b" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            HANDOFF,
            json!({ "refresh_token": "unknown-refresh-token" }),
            StatusCode::UNAUTHORIZED,
        ),
        (HANDOFF, json!({}), StatusCode::BAD_REQUEST),
    ] {
        let (status, _, authorization) = call!(app, post(path, &body));
        assert_eq!(status, expected, "{path} {body}");
        assert!(authorization.is_none());
    }
}
