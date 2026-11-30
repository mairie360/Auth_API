use crate::common::core_db_url;
use crate::common::get_raw_pool;
use actix_web::{http::StatusCode, test, web, App};
use auth_api::endpoints::{config, public_config};
use mairie360_api_lib::{password::is_hashed, security::JwtMiddleware, state::AppState};
use serde_json::json;
use sqlx::Row;

static INIT: std::sync::LazyLock<()> = std::sync::LazyLock::new(|| {
    mairie360_api_lib::test_setup::http_setup::init_test_jwt_env();
    std::env::set_var("JWT_TIMEOUT", "3600");
});

/// Même montage que `main.rs` : routes publiques puis scope `/api` protégé par `JwtMiddleware`
/// (qui laisse passer tout ce qui est sous `/auth`).
macro_rules! init_app {
    ($state:expr) => {
        test::init_service(
            App::new()
                .app_data($state.clone())
                .configure(public_config)
                .service(web::scope("/api").wrap(JwtMiddleware).configure(config)),
        )
        .await
    };
}

async fn fetch_stored_password(pool: &sqlx::PgPool, email: &str) -> String {
    sqlx::query("SELECT password FROM users WHERE email = $1")
        .bind(email)
        .fetch_one(pool)
        .await
        .unwrap()
        .get("password")
}

/// Inserts a user as an account created before the password hashing (MAIR-169) would be: a
/// clear-text password in the database, no first connection.
///
/// `chk_users_password_hashed` is `NOT VALID`: it grandfathers those old rows but refuses any new
/// clear-text write, so the row can only be created with the constraint lifted. That happens in
/// one transaction, and the constraint is put back (still `NOT VALID`) before it commits.
async fn create_legacy_plaintext_user(
    raw_pool: &sqlx::PgPool,
    email: &str,
    plaintext_password: &str,
) {
    let mut transaction = raw_pool.begin().await.unwrap();
    sqlx::query("ALTER TABLE users DROP CONSTRAINT chk_users_password_hashed")
        .execute(&mut *transaction)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO users (first_name, last_name, email, password, status, first_connect) \
         VALUES ('Legacy', 'User', $1, $2, 'active', false)",
    )
    .bind(email)
    .bind(plaintext_password)
    .execute(&mut *transaction)
    .await
    .unwrap();
    // The insert queued deferred foreign-key checks, which forbid altering the table.
    sqlx::query("SET CONSTRAINTS ALL IMMEDIATE")
        .execute(&mut *transaction)
        .await
        .unwrap();
    sqlx::query(
        "ALTER TABLE users ADD CONSTRAINT chk_users_password_hashed CHECK (password ~ \
         '^\\$argon2id\\$v=\\d+\\$m=\\d+,t=\\d+,p=\\d+\\$[A-Za-z0-9+/]+\\$[A-Za-z0-9+/]+$') NOT VALID",
    )
    .execute(&mut *transaction)
    .await
    .unwrap();
    transaction.commit().await.unwrap();
}

#[tokio::test]
async fn login_migrates_legacy_plaintext_password_to_a_hash() {
    std::sync::LazyLock::force(&INIT);
    let host = crate::common::own_db_url().await;
    let state =
        web::Data::new(AppState::new(crate::common::redis_url().await, core_db_url().await).await);
    let app = init_app!(state);
    let raw_pool = get_raw_pool(host.clone()).await;

    let email = format!("legacy_login_{}@example.com", uuid::Uuid::new_v4());
    create_legacy_plaintext_user(&raw_pool, &email, "legacy_plaintext_pw").await;

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/login")
        .set_json(json!({
            "email": email,
            "password": "legacy_plaintext_pw",
            "device_info": "test suite",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);

    let stored_password = fetch_stored_password(&raw_pool, &email).await;
    assert_ne!(stored_password, "legacy_plaintext_pw");
    assert!(is_hashed(&stored_password));
}

#[tokio::test]
async fn login_rejects_wrong_password_for_legacy_plaintext_account_without_migrating() {
    std::sync::LazyLock::force(&INIT);
    let host = crate::common::own_db_url().await;
    let state =
        web::Data::new(AppState::new(crate::common::redis_url().await, core_db_url().await).await);
    let app = init_app!(state);
    let raw_pool = get_raw_pool(host.clone()).await;

    let email = format!("legacy_wrong_{}@example.com", uuid::Uuid::new_v4());
    create_legacy_plaintext_user(&raw_pool, &email, "legacy_plaintext_pw").await;

    let req = test::TestRequest::post()
        .uri("/api/v1/auth/login")
        .set_json(json!({
            "email": email,
            "password": "wrong_password",
            "device_info": "test suite",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Rejected credentials must never trigger the opportunistic migration.
    let stored_password = fetch_stored_password(&raw_pool, &email).await;
    assert_eq!(stored_password, "legacy_plaintext_pw");
}

#[tokio::test]
async fn login_works_after_a_hashed_login_migration() {
    std::sync::LazyLock::force(&INIT);
    let host = crate::common::own_db_url().await;
    let state =
        web::Data::new(AppState::new(crate::common::redis_url().await, core_db_url().await).await);
    let app = init_app!(state);
    let raw_pool = get_raw_pool(host.clone()).await;

    let email = format!("legacy_twice_{}@example.com", uuid::Uuid::new_v4());
    create_legacy_plaintext_user(&raw_pool, &email, "legacy_plaintext_pw").await;

    // First login: plaintext comparison, then migration to a hash.
    let first_req = test::TestRequest::post()
        .uri("/api/v1/auth/login")
        .set_json(json!({
            "email": email,
            "password": "legacy_plaintext_pw",
            "device_info": "test suite",
        }))
        .to_request();
    assert_eq!(
        test::call_service(&app, first_req).await.status(),
        StatusCode::OK
    );

    // Second login: the stored value is now a hash, so this exercises `verify_password` instead
    // of the plaintext fallback.
    let second_req = test::TestRequest::post()
        .uri("/api/v1/auth/login")
        .set_json(json!({
            "email": email,
            "password": "legacy_plaintext_pw",
            "device_info": "test suite",
        }))
        .to_request();
    assert_eq!(
        test::call_service(&app, second_req).await.status(),
        StatusCode::OK
    );
}

/// MAIR-694: the password login matches the address whatever its case and surrounding spaces,
/// both ways: an address typed with capitals reaches a lowercase account, and an account stored
/// with capitals is reached by its lowercase form. A wrong password is still refused.
#[tokio::test]
async fn mair_694_login_ignores_the_case_of_the_email() {
    std::sync::LazyLock::force(&INIT);
    let host = crate::common::own_db_url().await;
    // A real Redis: since MAIR-772 a login publishes the session state there and refuses to hand
    // out a session it could not publish.
    let state =
        web::Data::new(AppState::new(crate::common::redis_url().await, core_db_url().await).await);
    let app = init_app!(state);
    let raw_pool = get_raw_pool(host.clone()).await;
    let stored = format!(
        "Jean.Dupont.{}@Mairie.example.com",
        uuid::Uuid::new_v4().simple()
    );
    sqlx::query(
        "INSERT INTO users (first_name, last_name, email, password, status, first_connect) \
         VALUES ('Jean', 'Dupont', $1, $2, 'active', false)",
    )
    .bind(&stored)
    .bind(mairie360_api_lib::test_setup::queries_setup::seed_password_hash())
    .execute(&raw_pool)
    .await
    .unwrap();

    let login = |email: String, password: &'static str| {
        test::TestRequest::post()
            .uri("/api/v1/auth/login")
            .set_json(json!({ "email": email, "password": password, "device_info": "test suite" }))
            .to_request()
    };
    let seed = mairie360_api_lib::test_setup::queries_setup::SEED_PASSWORD;
    for typed in [
        stored.to_lowercase(),
        format!("  {}  ", stored.to_uppercase()),
    ] {
        let resp = test::call_service(&app, login(typed.clone(), seed)).await;
        assert_eq!(resp.status(), StatusCode::OK, "login with {typed:?}");
    }
    let resp = test::call_service(&app, login(stored.to_lowercase(), "wrong_password")).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}
