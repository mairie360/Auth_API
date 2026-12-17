//! Feature flags read at startup (MAIR-1461): a route behind `feature_gate` answers `404` while its
//! flag is off and normally while it is on, whether it is public (`/api/v1/auth/*`) or behind the
//! session JWT; the routes without a flag are unchanged.

use crate::common::{core_db_url, get_raw_pool, own_db_url};
use actix_web::{get, http::StatusCode, test, web, App, HttpResponse};
use auth_api::database::sessions::create_session::CreateSessionQueryView;
use auth_api::endpoints::session_guard::session_guard;
use auth_api::endpoints::{config, headers::default_headers, health, public_config};
use auth_api::session_jwt::generate_session_jwt;
use mairie360_api_lib::features::{feature_gate, FeatureFlags};
use mairie360_api_lib::password::hash_password;
use mairie360_api_lib::security::{AuthenticatedUser, JwtMiddleware};
use mairie360_api_lib::state::AppState;
use mairie360_api_lib::test_setup::redis_setup::get_shared_redis;
use sqlx::Row;
use uuid::Uuid;

static INIT: std::sync::LazyLock<()> = std::sync::LazyLock::new(|| {
    mairie360_api_lib::test_setup::http_setup::init_test_jwt_env();
    std::env::set_var("JWT_TIMEOUT", "3600");
});

/// The flag of the test-only features below.
const PROBE_FLAG: &str = "feature-probe";
const PUBLIC_PROBE: &str = "/api/v1/auth/feature-probe/";
const SECURED_PROBE: &str = "/api/v1/feature-probe/";

/// Stands for a public route of a feature behind a flag (a new sign-in step).
#[get("/")]
async fn public_probe() -> HttpResponse {
    HttpResponse::Ok().body("public feature")
}

/// Stands for a route of a feature behind a flag and the session JWT.
#[get("/")]
async fn secured_probe(user: AuthenticatedUser) -> HttpResponse {
    HttpResponse::Ok().body(format!("feature for {}", user.id))
}

/// Same wiring as `main.rs` (flags as app data of the whole application, its default headers,
/// public routes, then the
/// `/api` scope behind the JWT and session guards), plus the two gated probes, mounted inside the
/// scopes their routes would live in.
macro_rules! init_app {
    ($state:expr, $flags:expr) => {{
        let app = App::new().app_data($state.clone());
        let app = match $flags {
            Some(flags) => app.app_data(web::Data::new(flags)),
            None => app,
        };
        test::init_service(
            app.wrap(default_headers())
                .service(health::health)
                .configure(public_config)
                .service(
                    web::scope("/api")
                        .wrap(actix_web::middleware::from_fn(session_guard))
                        .wrap(JwtMiddleware)
                        .service(
                            web::scope("/v1/auth/feature-probe")
                                .wrap(feature_gate(PROBE_FLAG))
                                .service(public_probe),
                        )
                        .service(
                            web::scope("/v1/feature-probe")
                                .wrap(feature_gate(PROBE_FLAG))
                                .service(secured_probe),
                        )
                        .configure(config),
                ),
        )
        .await
    }};
}

/// `(status, content type, body)` of a `GET`; a guard refusal is an error, not a response.
macro_rules! get {
    ($app:expr, $path:expr, $bearer:expr) => {{
        let mut request = test::TestRequest::get().uri($path);
        if let Some(bearer) = $bearer {
            request = request.insert_header(("Authorization", format!("Bearer {bearer}")));
        }
        let response = match test::try_call_service(&$app, request.to_request()).await {
            Ok(response) => response.map_into_boxed_body().into_parts().1,
            Err(error) => error.error_response(),
        };
        let status = response.status();
        let content_type = response
            .headers()
            .get("content-type")
            .map(|value| value.to_str().unwrap_or_default().to_owned());
        let body = actix_web::body::to_bytes(response.into_body())
            .await
            .expect("readable body");
        (
            status,
            content_type,
            String::from_utf8_lossy(&body).into_owned(),
        )
    }};
}

/// A hidden feature answers an empty `404`, like a path no route matches.
fn assert_hidden(answer: &(StatusCode, Option<String>, String)) {
    assert_eq!(answer.0, StatusCode::NOT_FOUND);
    assert_eq!(answer.2, "");
}

async fn state() -> web::Data<AppState> {
    std::sync::LazyLock::force(&INIT);
    let redis = get_shared_redis().await;
    web::Data::new(AppState::new(redis.url.clone(), core_db_url().await).await)
}

/// An active account and the JWT of an open session of it.
async fn signed_in(state: &AppState) -> (u64, String) {
    let raw = get_raw_pool(own_db_url().await).await;
    let id: i32 = sqlx::query(
        "INSERT INTO users (first_name, last_name, email, password, phone_number, status, \
         first_connect, is_archived) \
         VALUES ('Feature', 'Flags', $1, $2, '0612345678', 'active', false, false) RETURNING id",
    )
    .bind(format!("flags.{}@example.com", Uuid::new_v4()))
    .bind(hash_password("Correct!Pass123").unwrap())
    .fetch_one(&raw)
    .await
    .unwrap()
    .get("id");
    let user_id = u64::try_from(id).unwrap();
    let session_id = Uuid::new_v4();
    state
        .get_smart_db()
        .execute(CreateSessionQueryView::with_id(
            session_id,
            user_id,
            &auth_api::refresh_token::hash(&format!("ff_{}", Uuid::new_v4())),
            "any_device",
            std::net::IpAddr::from([0, 0, 0, 0]),
        ))
        .await
        .unwrap();
    (
        user_id,
        generate_session_jwt(user_id, session_id, "").unwrap(),
    )
}

#[actix_web::test]
async fn mair_1461_an_enabled_feature_answers() {
    let state = state().await;
    let (user_id, jwt) = signed_in(&state).await;
    for flags in [FeatureFlags::parse(PROBE_FLAG), FeatureFlags::all()] {
        let app = init_app!(state, Some(flags));
        let (status, _, body) = get!(app, PUBLIC_PROBE, None::<&str>);
        assert_eq!((status, body.as_str()), (StatusCode::OK, "public feature"));
        let (status, _, body) = get!(app, SECURED_PROBE, Some(&jwt));
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, format!("feature for {user_id}"));
        // The JWT gate still guards the secured route of an enabled feature.
        assert_eq!(
            get!(app, SECURED_PROBE, None::<&str>).0,
            StatusCode::UNAUTHORIZED
        );
    }
}

#[actix_web::test]
async fn mair_1461_a_disabled_feature_answers_404() {
    let state = state().await;
    let (_, jwt) = signed_in(&state).await;
    for flags in [
        Some(FeatureFlags::none()),
        Some(FeatureFlags::parse("another-feature")),
        // No configuration at all: every feature is off.
        None,
    ] {
        let app = init_app!(state, flags);
        assert_hidden(&get!(app, PUBLIC_PROBE, None::<&str>));
        assert_hidden(&get!(app, SECURED_PROBE, Some(&jwt)));
        // Without a token the JWT gate answers first, as for any path it does not serve.
        assert_eq!(
            get!(app, SECURED_PROBE, None::<&str>).0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            get!(app, "/api/v1/no-such-route/", None::<&str>).0,
            StatusCode::UNAUTHORIZED
        );
    }
}

#[actix_web::test]
async fn mair_1461_a_disabled_feature_looks_like_an_unknown_route() {
    let state = state().await;
    let (_, jwt) = signed_in(&state).await;
    let app = init_app!(state, Some(FeatureFlags::none()));
    // Same status, body and content type: nothing tells a disabled feature is mounted.
    let hidden = get!(app, PUBLIC_PROBE, None::<&str>);
    assert_hidden(&hidden);
    assert_eq!(
        hidden,
        get!(app, "/api/v1/auth/no-such-route/", None::<&str>)
    );
    let hidden = get!(app, SECURED_PROBE, Some(&jwt));
    assert_hidden(&hidden);
    assert_eq!(hidden, get!(app, "/api/v1/no-such-route/", Some(&jwt)));
    let hidden = get!(app, SECURED_PROBE, None::<&str>);
    assert_eq!(hidden.0, StatusCode::UNAUTHORIZED);
    assert_eq!(hidden, get!(app, "/api/v1/no-such-route/", None::<&str>));
}

#[actix_web::test]
async fn mair_1461_routes_without_a_flag_are_unchanged() {
    let state = state().await;
    let (_, jwt) = signed_in(&state).await;
    for flags in [Some(FeatureFlags::none()), Some(FeatureFlags::all()), None] {
        let app = init_app!(state, flags);
        assert_eq!(get!(app, "/health", None::<&str>).0, StatusCode::OK);
        // A public route of the contract.
        assert_eq!(
            get!(app, "/api/v1/auth/jwks", None::<&str>).0,
            StatusCode::OK
        );
        // A route behind the session JWT: refused without it, served with it.
        let alert = "/api/v1/user/me/security-alert/";
        assert_eq!(get!(app, alert, None::<&str>).0, StatusCode::UNAUTHORIZED);
        assert!(get!(app, alert, Some(&jwt)).0.is_success());
    }
}
