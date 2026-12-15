//! MAIR-1238: the Login front has this API as its single upstream, so the two screens it shows
//! right after a sign-in are served here, behind the session JWT: the passkey proposal
//! (`/api/v1/user/me/passkeys*`) and the unusual-activity alert (`/api/v1/user/me/security-alert*`).

use crate::common::fake_resend;
use crate::common::{core_db_url, get_raw_pool};
use actix_web::{http::StatusCode, test, web, App};
use auth_api::database::sessions::create_session::CreateSessionQueryView;
use auth_api::endpoints::session_guard::session_guard;
use auth_api::endpoints::v1::auth::enrolment::two_factor::{confirm_enrolment, start_enrolment};
use auth_api::endpoints::{config, public_config};
use auth_api::passkeys::{self, Passkeys};
use auth_api::second_factor::{code_for_step, now_unix, step_at, SecretCipher};
use auth_api::session_jwt::generate_session_jwt;
use auth_api::session_revocation::publish_revoked_sessions;
use base64::Engine as _;
use mairie360_api_lib::test_setup::redis_setup::get_shared_redis;
use mairie360_api_lib::{password::hash_password, security::JwtMiddleware, state::AppState};
use serde_json::{json, Value};
use serial_test::serial;
use sqlx::{PgPool, Row};
use uuid::Uuid;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse, Url};

static INIT: std::sync::LazyLock<()> = std::sync::LazyLock::new(|| {
    mairie360_api_lib::test_setup::http_setup::init_test_jwt_env();
    std::env::set_var("JWT_TIMEOUT", "3600");
});

const PASSWORD: &str = "Correct!Pass123";

/// Key of the TOTP secrets, as `main.rs` registers it from `TOTP_ENCRYPTION_KEY`.
fn cipher() -> web::Data<SecretCipher> {
    web::Data::new(
        SecretCipher::from_base64(&base64::engine::general_purpose::STANDARD.encode([9u8; 32]))
            .unwrap(),
    )
}

/// The proof asked before a passkey is added (MAIR-1286).
fn reverification() -> Value {
    json!({ "current_password": PASSWORD })
}
const RP_ID: &str = "localhost";
const ORIGIN: &str = "https://localhost";

const OPTIONS: &str = "/api/v1/user/me/passkeys/options/";
const PASSKEYS: &str = "/api/v1/user/me/passkeys/";
const ALERT: &str = "/api/v1/user/me/security-alert/";

/// Same wiring as `main.rs`; `$passkeys` is an `Option<web::Data<Passkeys>>`.
macro_rules! init_app {
    ($state:expr, $passkeys:expr) => {{
        let app = App::new()
            .app_data($state.clone())
            .app_data(fake_resend::account_emails())
            .app_data(cipher());
        let app = match &$passkeys {
            Some(passkeys) => app.app_data(passkeys.clone()),
            None => app,
        };
        test::init_service(
            app.configure(public_config).service(
                web::scope("/api")
                    .wrap(actix_web::middleware::from_fn(session_guard))
                    .wrap(JwtMiddleware)
                    .configure(config),
            ),
        )
        .await
    }};
}

/// `(status, JSON body or Null, raw body)` of a call; a guard refusal is an error, not a response.
macro_rules! call {
    ($app:expr, $req:expr) => {{
        match test::try_call_service(&$app, $req.to_request()).await {
            Ok(resp) => {
                let status = resp.status();
                let bytes = test::read_body(resp).await;
                let body: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
                (status, body, String::from_utf8_lossy(&bytes).to_string())
            }
            Err(err) => (
                err.as_response_error().status_code(),
                Value::Null,
                String::new(),
            ),
        }
    }};
}

struct Env {
    state: web::Data<AppState>,
    passkeys: Option<web::Data<Passkeys>>,
    raw: PgPool,
}

async fn env() -> Env {
    std::sync::LazyLock::force(&INIT);
    let host = crate::common::own_db_url().await;
    let redis = get_shared_redis().await;
    let state = web::Data::new(AppState::new(redis.url.clone(), core_db_url().await).await);
    let raw = get_raw_pool(host).await;
    // A new instance refuses passkeys: the administrator allows them.
    sqlx::query("UPDATE two_factor_policy SET passkey_allowed = true")
        .execute(&raw)
        .await
        .unwrap();
    Env {
        state,
        passkeys: Some(web::Data::new(Passkeys::new(RP_ID, ORIGIN).unwrap())),
        raw,
    }
}

async fn create_account(raw: &PgPool) -> (i32, String) {
    let email = format!("screens.{}@example.com", Uuid::new_v4());
    // Each test has a database of its own, so the sequence hands every test the same ids, while
    // Redis is shared and keys the passkey ceremonies by user id: a random id keeps the ceremony
    // of one test out of the way of another running at the same time.
    let id = i32::try_from(Uuid::new_v4().as_u128() % 1_000_000_000).unwrap() + 1_000_000_000;
    let id: i32 = sqlx::query(
        "INSERT INTO users (id, first_name, last_name, email, password, phone_number, status, \
         first_connect, is_archived) \
         VALUES ($1, 'Login', 'Screens', $2, $3, '0612345678', 'active', false, false) RETURNING id",
    )
    .bind(id)
    .bind(&email)
    .bind(hash_password(PASSWORD).unwrap())
    .fetch_one(raw)
    .await
    .unwrap()
    .get("id");
    (id, email)
}

/// A session of `user_id` and its `Authorization` header.
async fn session(state: &AppState, user_id: i32) -> (Uuid, (&'static str, String)) {
    let user_id = u64::try_from(user_id).unwrap();
    let session_id = Uuid::new_v4();
    state
        .get_smart_db()
        .execute(CreateSessionQueryView::with_id(
            session_id,
            user_id,
            &auth_api::refresh_token::hash(&format!("ls_{}", Uuid::new_v4())),
            "any_device",
            std::net::IpAddr::from([0, 0, 0, 0]),
        ))
        .await
        .unwrap();
    let jwt = generate_session_jwt(user_id, session_id, "").unwrap();
    (session_id, ("Authorization", format!("Bearer {jwt}")))
}

async fn bearer(state: &AppState, user_id: i32) -> (&'static str, String) {
    session(state, user_id).await.1
}

/// The software authenticator cannot hold resident keys, unlike the browsers the options are meant
/// for: the test lowers that one requirement, the rest is left as sent.
fn for_software_authenticator(options: &Value) -> CreationChallengeResponse {
    let mut options = options.clone();
    options["publicKey"]["authenticatorSelection"]["residentKey"] = json!("preferred");
    options["publicKey"]["authenticatorSelection"]["requireResidentKey"] = json!(false);
    serde_json::from_value(options).unwrap()
}

/// The browser's part of a registration: asks the challenge with `$auth`, answers it on `$device`.
macro_rules! credential_for {
    ($app:expr, $device:expr, $auth:expr) => {{
        let (status, body, _) = call!(
            $app,
            test::TestRequest::post()
                .uri(OPTIONS)
                .insert_header($auth.clone())
                .set_json(reverification())
        );
        assert_eq!(status, StatusCode::OK, "registration options: {body}");
        let options = for_software_authenticator(&body["options"]);
        serde_json::to_value(
            $device
                .do_registration(Url::parse(ORIGIN).unwrap(), options)
                .unwrap(),
        )
        .unwrap()
    }};
}

macro_rules! register {
    ($app:expr, $device:expr, $auth:expr, $label:expr) => {{
        let credential = credential_for!($app, $device, $auth);
        call!(
            $app,
            test::TestRequest::post()
                .uri(PASSKEYS)
                .insert_header($auth.clone())
                .set_json(json!({ "label": $label, "credential": credential }))
        )
    }};
}

async fn queue_alert(raw: &PgPool, user_id: i32, level: &str) -> i64 {
    sqlx::query(
        "INSERT INTO session_security_alerts (session_id, user_id, level, ip_address, device_info) \
         VALUES ($1, $2, $3, '203.0.113.7', 'Firefox on Linux') RETURNING id",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(level)
    .fetch_one(raw)
    .await
    .unwrap()
    .get("id")
}

fn acknowledge(alert_id: i64) -> String {
    format!("{ALERT}{alert_id}/acknowledge/")
}

#[actix_web::test]
#[serial(fake_resend)]
async fn mair_1238_a_signed_in_agent_registers_renames_and_signs_in_with_a_passkey() {
    let env = env().await;
    let app = init_app!(env.state, env.passkeys);
    let (id, _) = create_account(&env.raw).await;
    let auth = bearer(&env.state, id).await;
    let mut device = SoftPasskey::new(true);

    let (status, body, _) = register!(app, device, auth, "Passkey Mairie 360");
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["label"], "Passkey Mairie 360");
    assert_eq!(body["last_used_at"], Value::Null);
    assert!(
        body.get("passkey").is_none() && body.get("credential").is_none(),
        "the key is never returned"
    );
    let passkey_id = body["id"].as_i64().unwrap();

    // The Login front then saves the name the agent keeps.
    let (status, body, _) = call!(
        app,
        test::TestRequest::patch()
            .uri(&format!("{PASSKEYS}{passkey_id}/"))
            .insert_header(auth.clone())
            .set_json(json!({ "label": "  Town hall laptop  " }))
    );
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["id"], passkey_id);
    assert_eq!(body["label"], "Town hall laptop");
    let stored: String = sqlx::query_scalar("SELECT label FROM user_passkeys WHERE id = $1")
        .bind(i32::try_from(passkey_id).unwrap())
        .fetch_one(&env.raw)
        .await
        .unwrap();
    assert_eq!(stored, "Town hall laptop");

    // The passkey registered from the session opens the next one.
    let (status, body, _) = call!(
        app,
        test::TestRequest::post()
            .uri("/api/v1/auth/passkey/options")
            .set_json(json!({}))
    );
    assert_eq!(status, StatusCode::OK, "{body}");
    let credential_id: Vec<u8> =
        sqlx::query("SELECT credential_id FROM user_passkeys WHERE user_id = $1")
            .bind(id)
            .fetch_one(&env.raw)
            .await
            .unwrap()
            .get("credential_id");
    let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let mut options = body["options"].clone();
    options["publicKey"]["allowCredentials"] =
        json!([{ "type": "public-key", "id": encode(&credential_id) }]);
    let options: RequestChallengeResponse = serde_json::from_value(options).unwrap();
    let mut credential = serde_json::to_value(
        device
            .do_authentication(Url::parse(ORIGIN).unwrap(), options)
            .unwrap(),
    )
    .unwrap();
    let handle = auth_api::passkeys::user_handle(u64::try_from(id).unwrap());
    credential["response"]["userHandle"] = json!(encode(handle.as_bytes()));
    let (status, body, _) = call!(
        app,
        test::TestRequest::post()
            .uri("/api/v1/auth/passkey")
            .set_json(json!({ "id": body["id"], "credential": credential, "device_info": "test" }))
    );
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["refresh_token"]
        .as_str()
        .is_some_and(|token| !token.is_empty()));
}

#[actix_web::test]
#[serial(fake_resend)]
async fn mair_1238_the_passkey_routes_need_a_live_session() {
    let env = env().await;
    let app = init_app!(env.state, env.passkeys);
    let (id, _) = create_account(&env.raw).await;

    for request in [
        test::TestRequest::post().uri(OPTIONS),
        test::TestRequest::post()
            .uri(PASSKEYS)
            .set_json(json!({ "label": "x", "credential": {} })),
        test::TestRequest::patch()
            .uri(&format!("{PASSKEYS}1/"))
            .set_json(json!({ "label": "x" })),
        test::TestRequest::get().uri(ALERT),
        test::TestRequest::post().uri(&acknowledge(1)),
    ] {
        let (status, _, _) = call!(app, request);
        assert_eq!(status, StatusCode::UNAUTHORIZED, "no Authorization header");
    }

    // A JWT whose session was revoked (logout, administrator) is refused as well.
    let (session_id, auth) = session(&env.state, id).await;
    assert!(publish_revoked_sessions(env.state.get_redis(), &[session_id]).await);
    for request in [
        test::TestRequest::post().uri(OPTIONS),
        test::TestRequest::get().uri(ALERT),
    ] {
        let (status, _, _) = call!(app, request.insert_header(auth.clone()));
        assert_eq!(status, StatusCode::UNAUTHORIZED, "revoked session");
    }
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_passkeys WHERE user_id = $1")
        .bind(id)
        .fetch_one(&env.raw)
        .await
        .unwrap();
    assert_eq!(stored, 0);
}

#[actix_web::test]
#[serial(fake_resend)]
async fn mair_1238_a_passkey_of_another_agent_cannot_be_renamed() {
    let env = env().await;
    let app = init_app!(env.state, env.passkeys);
    let (owner, _) = create_account(&env.raw).await;
    let (other, _) = create_account(&env.raw).await;
    let owner_auth = bearer(&env.state, owner).await;
    let other_auth = bearer(&env.state, other).await;
    let mut device = SoftPasskey::new(true);
    let (status, body, _) = register!(app, device, owner_auth, "Owner's key");
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let passkey_id = body["id"].as_i64().unwrap();

    let (status, _, text) = call!(
        app,
        test::TestRequest::patch()
            .uri(&format!("{PASSKEYS}{passkey_id}/"))
            .insert_header(other_auth)
            .set_json(json!({ "label": "Stolen" }))
    );
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(text, "Passkey not found.");
    let stored: String = sqlx::query_scalar("SELECT label FROM user_passkeys WHERE id = $1")
        .bind(i32::try_from(passkey_id).unwrap())
        .fetch_one(&env.raw)
        .await
        .unwrap();
    assert_eq!(stored, "Owner's key");

    // An empty name is refused before the database is asked.
    let (status, _, _) = call!(
        app,
        test::TestRequest::patch()
            .uri(&format!("{PASSKEYS}{passkey_id}/"))
            .insert_header(owner_auth)
            .set_json(json!({ "label": "   " }))
    );
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[actix_web::test]
#[serial(fake_resend)]
async fn mair_1238_the_registration_follows_the_policy_and_the_configuration() {
    let env = env().await;
    let (id, _) = create_account(&env.raw).await;
    let auth = bearer(&env.state, id).await;

    // No relying party on this instance.
    let app = init_app!(env.state, None::<web::Data<Passkeys>>);
    let (status, _, text) = call!(
        app,
        test::TestRequest::post()
            .uri(OPTIONS)
            .insert_header(auth.clone())
            .set_json(reverification())
    );
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(text, "Passkeys are not configured.");

    // The administrator does not accept passkeys.
    let app = init_app!(env.state, env.passkeys);
    sqlx::query("UPDATE two_factor_policy SET passkey_allowed = false")
        .execute(&env.raw)
        .await
        .unwrap();
    let (status, _, text) = call!(
        app,
        test::TestRequest::post()
            .uri(OPTIONS)
            .insert_header(auth.clone())
            .set_json(reverification())
    );
    sqlx::query("UPDATE two_factor_policy SET passkey_allowed = true")
        .execute(&env.raw)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(text, "Passkeys are not allowed on this instance.");

    // An answer without a pending challenge registers nothing.
    let mut device = SoftPasskey::new(true);
    let credential = credential_for!(app, device, auth);
    let first = call!(
        app,
        test::TestRequest::post()
            .uri(PASSKEYS)
            .insert_header(auth.clone())
            .set_json(json!({ "label": "Once", "credential": credential }))
    );
    assert_eq!(first.0, StatusCode::CREATED, "{}", first.1);
    let (status, _, text) = call!(
        app,
        test::TestRequest::post()
            .uri(PASSKEYS)
            .insert_header(auth)
            .set_json(json!({ "label": "Twice", "credential": credential }))
    );
    assert_eq!(status, StatusCode::BAD_REQUEST, "the challenge is burnt");
    assert_eq!(text, "Invalid or expired passkey registration.");
}

#[actix_web::test]
#[serial(fake_resend)]
async fn mair_1238_the_agent_reads_then_acknowledges_the_unusual_activity_alert() {
    let env = env().await;
    let app = init_app!(env.state, env.passkeys);
    let (id, _) = create_account(&env.raw).await;
    let auth = bearer(&env.state, id).await;

    // Nothing to show: the sign-in goes on.
    let (status, _, text) = call!(
        app,
        test::TestRequest::get()
            .uri(ALERT)
            .insert_header(auth.clone())
    );
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(text.is_empty());

    let alert_id = queue_alert(&env.raw, id, "certain").await;
    let (status, body, _) = call!(
        app,
        test::TestRequest::get()
            .uri(ALERT)
            .insert_header(auth.clone())
    );
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["id"], alert_id);
    assert_eq!(body["level"], "certain");
    assert_eq!(body["ip_address"], "203.0.113.7");
    assert_eq!(body["device_info"], "Firefox on Linux");
    assert!(body["created_at"].is_string());
    assert_eq!(
        body.as_object().unwrap().len(),
        5,
        "only what the screen shows: {body}"
    );

    let (status, _, text) = call!(
        app,
        test::TestRequest::post()
            .uri(&acknowledge(alert_id))
            .insert_header(auth.clone())
    );
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(text.is_empty());

    // Read once: no longer pending, and a second acknowledgement finds nothing.
    let (status, _, _) = call!(
        app,
        test::TestRequest::get()
            .uri(ALERT)
            .insert_header(auth.clone())
    );
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, text) = call!(
        app,
        test::TestRequest::post()
            .uri(&acknowledge(alert_id))
            .insert_header(auth)
    );
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(text, "Unknown alert");
}

#[actix_web::test]
#[serial(fake_resend)]
async fn mair_1238_an_alert_of_another_agent_is_neither_shown_nor_acknowledged() {
    let env = env().await;
    let app = init_app!(env.state, env.passkeys);
    let (owner, _) = create_account(&env.raw).await;
    let (other, _) = create_account(&env.raw).await;
    let other_auth = bearer(&env.state, other).await;
    let alert_id = queue_alert(&env.raw, owner, "possible").await;

    let (status, _, _) = call!(
        app,
        test::TestRequest::get()
            .uri(ALERT)
            .insert_header(other_auth.clone())
    );
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _, _) = call!(
        app,
        test::TestRequest::post()
            .uri(&acknowledge(alert_id))
            .insert_header(other_auth.clone())
    );
    assert_eq!(status, StatusCode::NOT_FOUND);
    let pending: bool = sqlx::query_scalar(
        "SELECT acknowledged_at IS NULL FROM session_security_alerts WHERE id = $1",
    )
    .bind(alert_id)
    .fetch_one(&env.raw)
    .await
    .unwrap();
    assert!(pending, "the owner still has to read it");

    // An id that is not an integer is a 400, not a 404 nor a 500.
    let (status, _, _) = call!(
        app,
        test::TestRequest::post()
            .uri(&format!("{ALERT}abc/acknowledge/"))
            .insert_header(other_auth)
    );
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// Starts a TOTP for `user_id` like the settings of the business API do; returns its base32 secret.
async fn enrol_totp(state: &AppState, user_id: i32) -> String {
    let user_id = u64::try_from(user_id).unwrap();
    let cipher = cipher();
    let setup = start_enrolment(state, &cipher, user_id).await.unwrap();
    let code = totp(&setup.secret, step_at(now_unix()));
    confirm_enrolment(state, &cipher, user_id, &code)
        .await
        .unwrap();
    setup.secret
}

fn totp(secret_base32: &str, step: u64) -> String {
    let secret = data_encoding::BASE32_NOPAD
        .decode(secret_base32.as_bytes())
        .unwrap();
    code_for_step(&secret, step)
}

#[actix_web::test]
#[serial]
async fn mair_1286_a_session_jwt_alone_never_starts_a_passkey_registration() {
    let env = env().await;
    let app = init_app!(env.state, env.passkeys);
    let (id, _) = create_account(&env.raw).await;
    let auth = bearer(&env.state, id).await;
    let user_id = u64::try_from(id).unwrap();

    for (body, expected) in [
        (json!({}), StatusCode::BAD_REQUEST),
        (
            json!({ "current_password": PASSWORD, "code": "123456" }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({ "current_password": "Wrong!Pass123" }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        // The account has no second factor: a code proves nothing.
        (
            json!({ "code": "123456" }),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
    ] {
        let (status, _, text) = call!(
            app,
            test::TestRequest::post()
                .uri(OPTIONS)
                .insert_header(auth.clone())
                .set_json(body.clone())
        );
        assert_eq!(status, expected, "{body}: {text}");
        assert!(
            passkeys::take_register(env.state.get_redis(), user_id)
                .await
                .is_none(),
            "{body}: a refused proof starts no ceremony"
        );
    }
    let (status, _, _) = call!(
        app,
        test::TestRequest::post()
            .uri(OPTIONS)
            .insert_header(auth.clone())
    );
    assert_eq!(status, StatusCode::BAD_REQUEST, "no body at all");
    assert!(passkeys::take_register(env.state.get_redis(), user_id)
        .await
        .is_none());

    // No ceremony was started by a refused proof: an answer registers nothing.
    let (status, _, _) = call!(
        app,
        test::TestRequest::post()
            .uri(PASSKEYS)
            .insert_header(auth.clone())
            .set_json(json!({ "label": "Stolen", "credential": {
                "id": "AAAA", "rawId": "AAAA", "type": "public-key",
                "response": { "attestationObject": "AAAA", "clientDataJSON": "AAAA" }
            } }))
    );
    assert_ne!(status, StatusCode::CREATED);
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user_passkeys WHERE user_id = $1")
        .bind(id)
        .fetch_one(&env.raw)
        .await
        .unwrap();
    assert_eq!(stored, 0);
}

#[actix_web::test]
#[serial]
async fn mair_1286_the_current_password_or_a_totp_code_starts_the_registration() {
    let env = env().await;
    let app = init_app!(env.state, env.passkeys);
    let (id, _) = create_account(&env.raw).await;
    let auth = bearer(&env.state, id).await;

    let (status, body, _) = call!(
        app,
        test::TestRequest::post()
            .uri(OPTIONS)
            .insert_header(auth.clone())
            .set_json(reverification())
    );
    assert_eq!(status, StatusCode::OK);
    assert!(body["options"]["publicKey"]["challenge"].is_string());

    let secret = enrol_totp(&env.state, id).await;
    // One code for both requests: a step boundary between them must not turn the replay into a fresh code.
    let code = totp(&secret, step_at(now_unix()) + 1);
    let (status, _, text) = call!(
        app,
        test::TestRequest::post()
            .uri(OPTIONS)
            .insert_header(auth.clone())
            .set_json(json!({ "code": code }))
    );
    assert_eq!(status, StatusCode::OK, "{text}");

    // The step is spent: the same code does not prove anything a second time.
    let (status, _, _) = call!(
        app,
        test::TestRequest::post()
            .uri(OPTIONS)
            .insert_header(auth.clone())
            .set_json(json!({ "code": code }))
    );
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[actix_web::test]
#[serial]
async fn mair_1286_a_passkey_is_registered_end_to_end_after_the_password_is_given_again() {
    let env = env().await;
    let app = init_app!(env.state, env.passkeys);
    let (id, _) = create_account(&env.raw).await;
    let auth = bearer(&env.state, id).await;

    let mut device = SoftPasskey::new(true);
    let credential = credential_for!(app, device, auth);
    let (status, body, text) = call!(
        app,
        test::TestRequest::post()
            .uri(PASSKEYS)
            .insert_header(auth.clone())
            .set_json(json!({ "label": "Town hall laptop", "credential": credential }))
    );
    assert_eq!(status, StatusCode::CREATED, "{text}");
    assert_eq!(body["label"], "Town hall laptop");
}
