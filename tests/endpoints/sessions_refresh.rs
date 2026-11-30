use crate::common::core_db_url;
use crate::common::fixtures::RevokeSessionByTokenQueryView;
use actix_web::{http::StatusCode, test, web, App};
use auth_api::database::sessions::create_session::CreateSessionQueryView;
use auth_api::endpoints::session_guard::session_guard;
use auth_api::endpoints::{config, public_config, v1::sessions::REFRESH_PATH};
use auth_api::refresh_token;
use mairie360_api_lib::{security::JwtMiddleware, state::AppState};
use serde_json::json;

static INIT: std::sync::LazyLock<()> = std::sync::LazyLock::new(|| {
    mairie360_api_lib::test_setup::http_setup::init_test_jwt_env();
    std::env::set_var("JWT_TIMEOUT", "3600");
});

/// Même montage que `main.rs` : routes publiques puis scope `/api` protégé par `JwtMiddleware`.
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
                        .configure(config),
                ),
        )
        .await
    };
}

async fn create_session(state: &web::Data<AppState>, token: &str) {
    state
        .get_smart_db()
        .execute(CreateSessionQueryView::new(
            1,
            &refresh_token::hash(token),
            "any_device",
            std::net::IpAddr::from([0, 0, 0, 0]),
        ))
        .await
        .unwrap();
}

#[tokio::test]
async fn test_refresh_works_with_expired_jwt() {
    std::sync::LazyLock::force(&INIT);
    let state =
        web::Data::new(AppState::new(crate::common::redis_url().await, core_db_url().await).await);
    let app = init_app!(state);

    let token = format!("refresh_expired_jwt_{}", uuid::Uuid::new_v4());
    create_session(&state, &token).await;

    // JWT expiré/invalide : le middleware l'aurait rejeté si le refresh était sous le scope `/api`.
    let req = test::TestRequest::post()
        .uri(REFRESH_PATH)
        .insert_header(("Authorization", "Bearer expired.jwt.token"))
        .set_json(json!({ "refresh_token": token }))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::OK);
    let authorization = resp
        .headers()
        .get("Authorization")
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();
    assert!(authorization.starts_with("Bearer "), "{authorization}");
}

#[tokio::test]
async fn test_refresh_revoked_token_returns_401() {
    std::sync::LazyLock::force(&INIT);
    let state =
        web::Data::new(AppState::new(crate::common::redis_url().await, core_db_url().await).await);
    let app = init_app!(state);

    let token = format!("refresh_revoked_{}", uuid::Uuid::new_v4());
    create_session(&state, &token).await;
    state
        .get_smart_db()
        .execute(RevokeSessionByTokenQueryView::new(
            1,
            &refresh_token::hash(&token),
        ))
        .await
        .unwrap();

    let req = test::TestRequest::post()
        .uri(REFRESH_PATH)
        .set_json(json!({ "refresh_token": token }))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_refresh_unknown_token_returns_401() {
    std::sync::LazyLock::force(&INIT);
    let state =
        web::Data::new(AppState::new(crate::common::redis_url().await, core_db_url().await).await);
    let app = init_app!(state);

    let req = test::TestRequest::post()
        .uri(REFRESH_PATH)
        .set_json(json!({ "refresh_token": "unknown_refresh_token" }))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}
