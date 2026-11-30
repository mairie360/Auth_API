//! Rate limits of the public authentication routes (MAIR-390, MAIR-474): every budget of
//! [`RateLimits`] is pinned on the route that spends it, with its production value.
//!
//! The load tests run with `RATE_LIMIT_ENABLED=false`, so these tests are the only check that the
//! limits apply. `login_is_rate_limited_per_email` (in `auth_hardening`) covers the per-account
//! login budget.

use crate::common::core_db_url;
use actix_web::{http::StatusCode, test, web, App};
use auth_api::endpoints::session_guard::session_guard;
use auth_api::endpoints::{config, public_config, v1::sessions::REFRESH_PATH};
use auth_api::rate_limit::RateLimits;
use mairie360_api_lib::{security::JwtMiddleware, state::AppState};
use serde_json::{json, Value};
use std::net::SocketAddr;

static INIT: std::sync::LazyLock<()> = std::sync::LazyLock::new(|| {
    // Same values as `auth_hardening`: both modules run in the same test binary.
    mairie360_api_lib::test_setup::http_setup::init_test_jwt_env();
    std::env::set_var("JWT_TIMEOUT", "3600");
});

const LOGIN_PATH: &str = "/api/v1/auth/login";
const FORGOT_PASSWORD_PATH: &str = "/api/v1/auth/forgot_password";
const RESET_PASSWORD_PATH: &str = "/api/v1/auth/reset_password";
const FORCE_CHANGE_PASSWORD_PATH: &str = "/api/v1/auth/force_change_password";

/// Public address of the client: not a trusted proxy, so its forwarding headers are ignored.
const CLIENT: &str = "203.0.113.7:40000";
const OTHER_CLIENT: &str = "203.0.113.8:40000";

/// Same wiring as `main.rs`, with the production rate limits.
macro_rules! init_app {
    ($state:expr) => {
        test::init_service(
            App::new()
                .app_data($state.clone())
                .app_data(web::Data::new(RateLimits::default()))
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

async fn setup() -> web::Data<AppState> {
    std::sync::LazyLock::force(&INIT);
    web::Data::new(AppState::new("redis://127.0.0.1:6379".to_string(), core_db_url().await).await)
}

fn unique_email() -> String {
    format!("rate.{}@example.com", uuid::Uuid::new_v4())
}

/// `POST path` with a JSON body, sent from `peer` with a forged `X-Forwarded-For`.
fn post(path: &str, body: Value, peer: &str) -> test::TestRequest {
    test::TestRequest::post()
        .uri(path)
        .peer_addr(peer.parse::<SocketAddr>().unwrap())
        .insert_header(("X-Forwarded-For", format!("198.51.100.{}", rand_octet())))
        .set_json(body)
}

/// A different forged address on every request: the limiter must not trust it.
fn rand_octet() -> u8 {
    uuid::Uuid::new_v4().as_bytes()[0]
}

fn login_body(email: &str) -> Value {
    json!({ "email": email, "password": "Wrong!Pass123", "device_info": "test" })
}

/// Valid for both routes (`force_change_password` ignores `device_info`), with a token nobody
/// was given.
fn password_token_body() -> Value {
    json!({
        "token": uuid::Uuid::new_v4().to_string(),
        "new_password": "Correct!Pass123",
        "device_info": "test"
    })
}

/// Sends `count` requests built by `request` and asserts each one reached the handler without
/// being rate limited. A `400` is refused by the body validation before the handler runs, so it
/// would spend nothing and let the test pass for the wrong reason.
macro_rules! spend {
    ($app:expr, $count:expr, $request:expr) => {
        for attempt in 0..$count {
            let status = test::call_service(&$app, $request(attempt).to_request())
                .await
                .status();
            assert!(
                status != StatusCode::TOO_MANY_REQUESTS && status != StatusCode::BAD_REQUEST,
                "attempt {attempt} answered {status} before the budget was spent"
            );
        }
    };
}

/// Asserts `request` gets `429` with a `Retry-After` header.
macro_rules! assert_limited {
    ($app:expr, $request:expr) => {
        let resp = test::call_service(&$app, $request.to_request()).await;
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry_after: u64 = resp
            .headers()
            .get("retry-after")
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(retry_after > 0);
    };
}

#[tokio::test]
async fn login_is_rate_limited_per_address() {
    let state = setup().await;
    let app = init_app!(state);

    // 30 per minute, each attempt on another account so the per-account budget is not the one hit.
    spend!(app, 30, |_| post(
        LOGIN_PATH,
        login_body(&unique_email()),
        CLIENT
    ));
    assert_limited!(app, post(LOGIN_PATH, login_body(&unique_email()), CLIENT));

    // Another client keeps its own budget.
    let resp = test::call_service(
        &app,
        post(LOGIN_PATH, login_body(&unique_email()), OTHER_CLIENT).to_request(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn forgot_password_is_rate_limited_per_email() {
    let state = setup().await;
    let app = init_app!(state);
    let email = unique_email();

    // 3 per hour and per address, whatever the client.
    spend!(app, 3, |attempt| post(
        FORGOT_PASSWORD_PATH,
        json!({ "email": email }),
        if attempt % 2 == 0 {
            CLIENT
        } else {
            OTHER_CLIENT
        }
    ));
    // Another case of the same address does not open a new budget.
    assert_limited!(
        app,
        post(
            FORGOT_PASSWORD_PATH,
            json!({ "email": email.to_uppercase() }),
            OTHER_CLIENT
        )
    );

    let resp = test::call_service(
        &app,
        post(
            FORGOT_PASSWORD_PATH,
            json!({ "email": unique_email() }),
            CLIENT,
        )
        .to_request(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn forgot_password_is_rate_limited_per_address() {
    let state = setup().await;
    let app = init_app!(state);

    // 10 per 15 minutes, each on another e-mail.
    spend!(app, 10, |_| post(
        FORGOT_PASSWORD_PATH,
        json!({ "email": unique_email() }),
        CLIENT
    ));
    assert_limited!(
        app,
        post(
            FORGOT_PASSWORD_PATH,
            json!({ "email": unique_email() }),
            CLIENT
        )
    );
}

/// Pod address of a BFF: a private address, so a trusted proxy by default (`client_ip.rs`).
const BFF_POD: &str = "10.42.0.15:50000";

/// `POST path` relayed by a BFF for `client`: the BFF sets `X-Forwarded-For` to the client address
/// (`asAnonymousClient` of bffs-lib, MAIR-679).
fn relayed(path: &str, body: Value, client: &str) -> test::TestRequest {
    test::TestRequest::post()
        .uri(path)
        .peer_addr(BFF_POD.parse::<SocketAddr>().unwrap())
        .insert_header(("X-Forwarded-For", client))
        .set_json(body)
}

/// MAIR-679: every public auth request reaches this API through a BFF. The budget must be the client's,
/// relayed by the BFF, not the BFF pod's: otherwise 10 requests of anyone lock password recovery
/// for the whole instance.
#[tokio::test]
async fn mair_679_forgot_password_through_a_bff_counts_the_relayed_client() {
    let state = setup().await;
    let app = init_app!(state);

    spend!(app, 10, |_| relayed(
        FORGOT_PASSWORD_PATH,
        json!({ "email": unique_email() }),
        "203.0.113.50"
    ));
    assert_limited!(
        app,
        relayed(
            FORGOT_PASSWORD_PATH,
            json!({ "email": unique_email() }),
            "203.0.113.50"
        )
    );

    // Same BFF pod, another client: its own budget.
    let resp = test::call_service(
        &app,
        relayed(
            FORGOT_PASSWORD_PATH,
            json!({ "email": unique_email() }),
            "198.51.100.50",
        )
        .to_request(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
}

/// MAIR-679: the per-e-mail budget holds whatever client address the BFFs relay.
#[tokio::test]
async fn mair_679_forgot_password_per_email_holds_across_relayed_clients() {
    let state = setup().await;
    let app = init_app!(state);
    let email = unique_email();

    spend!(app, 3, |attempt| relayed(
        FORGOT_PASSWORD_PATH,
        json!({ "email": email }),
        &format!("198.51.100.{}", attempt + 1)
    ));
    assert_limited!(
        app,
        relayed(
            FORGOT_PASSWORD_PATH,
            json!({ "email": email }),
            "198.51.100.200"
        )
    );
}

/// MAIR-679: the sign-in budget is the relayed client's too.
#[tokio::test]
async fn mair_679_login_through_a_bff_counts_the_relayed_client() {
    let state = setup().await;
    let app = init_app!(state);

    // 30 per minute and per address, each on another account.
    spend!(app, 30, |_| relayed(
        LOGIN_PATH,
        login_body(&unique_email()),
        "203.0.113.51"
    ));
    assert_limited!(
        app,
        relayed(LOGIN_PATH, login_body(&unique_email()), "203.0.113.51")
    );
    let resp = test::call_service(
        &app,
        relayed(LOGIN_PATH, login_body(&unique_email()), "198.51.100.51").to_request(),
    )
    .await;
    assert_ne!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn password_token_routes_share_one_budget() {
    let state = setup().await;
    let app = init_app!(state);

    // 10 per 15 minutes across reset_password and force_change_password: guessing tokens on one
    // route does not reopen the other.
    spend!(app, 10, |attempt| post(
        if attempt % 2 == 0 {
            RESET_PASSWORD_PATH
        } else {
            FORCE_CHANGE_PASSWORD_PATH
        },
        password_token_body(),
        CLIENT
    ));
    assert_limited!(
        app,
        post(RESET_PASSWORD_PATH, password_token_body(), CLIENT)
    );
    assert_limited!(
        app,
        post(FORCE_CHANGE_PASSWORD_PATH, password_token_body(), CLIENT)
    );
}

#[tokio::test]
async fn refresh_is_rate_limited_per_address() {
    let state = setup().await;
    let app = init_app!(state);
    let body = || json!({ "refresh_token": uuid::Uuid::new_v4().to_string() });

    // 60 per minute.
    spend!(app, 60, |_| post(REFRESH_PATH, body(), CLIENT));
    assert_limited!(app, post(REFRESH_PATH, body(), CLIENT));
}

/// MAIR-692: the logout by refresh token is public, so it spends the refresh budget of the
/// client address (60 per minute) like `POST /api/v1/sessions/refresh`.
#[tokio::test]
async fn mair_692_logout_shares_the_refresh_budget() {
    let state = setup().await;
    let app = init_app!(state);
    let body = |_| json!({ "refresh_token": format!("unknown_{}", uuid::Uuid::new_v4()) });

    spend!(app, 60, |attempt| post(
        "/api/v1/auth/logout",
        body(attempt),
        CLIENT
    ));
    assert_limited!(
        app,
        post(REFRESH_PATH, json!({ "refresh_token": "x" }), CLIENT)
    );
    let resp = test::call_service(
        &app,
        post("/api/v1/auth/logout", body(0), OTHER_CLIENT).to_request(),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
}
