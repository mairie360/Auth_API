//! MAIR-1511: the Resend templates insert their variables as they are in the HTML of the e-mails, so
//! `<` and `>` are removed from every text the account e-mails are filled with.

use crate::common::fake_resend::{
    account_emails, sent_to, wait_sent_to, TEST_EMAIL_DOMAIN, TEST_PUBLIC_URL,
};
use crate::common::{core_db_url, get_raw_pool, own_db_url, redis_url};
use actix_web::{http::StatusCode, test, web, App};
use auth_api::emails::{AccountEmails, PasskeyChange};
use auth_api::endpoints::session_guard::session_guard;
use auth_api::endpoints::{config, public_config};
use mairie360_api_lib::email::ResendMailer;
use mairie360_api_lib::test_setup::http_setup::init_test_jwt_env;
use mairie360_api_lib::test_setup::queries_setup::{seed_password_hash, SEED_PASSWORD};
use mairie360_api_lib::{security::JwtMiddleware, state::AppState};
use serde_json::{json, Value};
use serial_test::serial;
use uuid::Uuid;

const MARKUP: &str = r#"<a href="https://evil.example">x</a>"#;
const PLAIN: &str = r#"a href="https://evil.example"x/a"#;
/// Everything a name or a device may hold that must reach the e-mail as typed.
const TYPED: &str = r#"Zoé & "Léa" d'Été"#;

static INIT: std::sync::LazyLock<()> = std::sync::LazyLock::new(|| {
    init_test_jwt_env();
    std::env::set_var("JWT_TIMEOUT", "3600");
});

/// The account e-mails of a town hall whose configured name holds markup.
fn emails() -> AccountEmails {
    // Starts the fake Resend, whose address is read when a mailer is built.
    let _ = account_emails();
    let mailer = ResendMailer::new("re_fake", TEST_EMAIL_DOMAIN, None).unwrap();
    AccountEmails::new(mailer, TEST_PUBLIC_URL, Some(MARKUP.to_string())).unwrap()
}

fn address() -> String {
    format!("mair-1511.{}@example.invalid", Uuid::new_v4())
}

/// The template and the variables of the only e-mail sent to `to`.
fn only_email(to: &str) -> (String, Value) {
    let sent = sent_to(to);
    assert_eq!(sent.len(), 1, "one e-mail to {to}");
    let template = &sent[0]["template"];
    (
        template["id"].as_str().unwrap().to_string(),
        template["variables"].clone(),
    )
}

/// The only e-mail sent to `to` is `template`, holds `expected`, and no variable holds markup.
fn assert_plain(to: &str, template: &str, expected: &[(&str, &str)]) {
    let (id, variables) = only_email(to);
    assert_eq!(id, template);
    for (name, value) in variables.as_object().unwrap() {
        let text = value.to_string();
        assert!(!text.contains(['<', '>']), "{template} {name}: {text}");
    }
    for (name, value) in expected {
        assert_eq!(variables[name], json!(value), "{template} {name}");
    }
}

// Every test is `serial(fake_resend)`: others make the shared fake Resend refuse every e-mail.
#[tokio::test]
#[serial(fake_resend)]
async fn mair_1511_the_invitation_carries_no_markup() {
    let to = address();
    emails()
        .send_account_invitation(&to, MARKUP, "abc-123")
        .await
        .unwrap();
    assert_plain(
        &to,
        "account-invitation",
        &[
            ("USER_FIRST_NAME", PLAIN),
            ("MAIRIE_NAME", PLAIN),
            (
                "SET_PASSWORD_URL",
                "https://login.mairie360.test/reset-password?token=abc-123",
            ),
        ],
    );
}

#[tokio::test]
#[serial(fake_resend)]
async fn mair_1511_the_password_reset_carries_no_markup() {
    let to = address();
    emails()
        .send_password_reset(&to, MARKUP, "abc-123")
        .await
        .unwrap();
    assert_plain(
        &to,
        "account-password-reset",
        &[
            ("USER_FIRST_NAME", PLAIN),
            ("MAIRIE_NAME", PLAIN),
            (
                "RESET_URL",
                "https://login.mairie360.test/reset-password?token=abc-123",
            ),
        ],
    );
}

#[tokio::test]
#[serial(fake_resend)]
async fn mair_1511_the_email_change_confirmation_carries_no_markup() {
    let to = address();
    emails()
        .send_email_change_confirmation(&to, MARKUP, "abc-123")
        .await
        .unwrap();
    assert_plain(
        &to,
        "account-email-change-confirm",
        &[
            ("USER_FIRST_NAME", PLAIN),
            ("NEW_EMAIL", &to),
            ("MAIRIE_NAME", PLAIN),
            (
                "CONFIRM_URL",
                "https://login.mairie360.test/confirm-email?token=abc-123",
            ),
        ],
    );
}

#[tokio::test]
#[serial(fake_resend)]
async fn mair_1511_the_email_changed_alert_carries_no_markup() {
    let to = address();
    emails()
        .send_email_changed(&to, MARKUP, r#""<b>x</b>"@example.invalid"#)
        .await
        .unwrap();
    assert_plain(
        &to,
        "account-email-changed",
        &[
            ("USER_FIRST_NAME", PLAIN),
            ("NEW_EMAIL", r#""bx/b"@example.invalid"#),
            ("MAIRIE_NAME", PLAIN),
        ],
    );
}

#[tokio::test]
#[serial(fake_resend)]
async fn mair_1511_the_passkey_alert_carries_no_markup() {
    let to = address();
    emails()
        .send_passkey_changed(
            &to,
            MARKUP,
            PasskeyChange::Added,
            MARKUP,
            MARKUP,
            "203.0.113.7",
        )
        .await
        .unwrap();
    assert_plain(
        &to,
        "account-passkey-changed",
        &[
            ("USER_FIRST_NAME", PLAIN),
            ("PASSKEY_LABEL", PLAIN),
            ("DEVICE", PLAIN),
            ("CHANGE", "ajoutée"),
            ("IP_ADDRESS", "203.0.113.7"),
            ("MAIRIE_NAME", PLAIN),
        ],
    );
}

#[tokio::test]
#[serial(fake_resend)]
async fn mair_1511_the_sign_in_alert_carries_no_markup() {
    let to = address();
    emails()
        .send_login_alert(&to, MARKUP, MARKUP, "203.0.113.7")
        .await
        .unwrap();
    assert_plain(
        &to,
        "account-login-alert",
        &[
            ("USER_FIRST_NAME", PLAIN),
            ("DEVICE", PLAIN),
            ("MAIRIE_NAME", PLAIN),
        ],
    );
}

#[tokio::test]
#[serial(fake_resend)]
async fn mair_1511_the_stolen_session_alerts_carry_no_markup() {
    let (agent, admin) = (address(), address());
    let date = "2026-01-01T00:00:00Z";
    emails()
        .send_session_alert(&agent, MARKUP, "certain", MARKUP, "203.0.113.7", date)
        .await
        .unwrap();
    emails()
        .send_admin_session_alert(&admin, 7, MARKUP, "certain", MARKUP, "203.0.113.7", date)
        .await
        .unwrap();
    assert_plain(
        &agent,
        "account-session-alert",
        &[
            ("USER_FIRST_NAME", PLAIN),
            ("DEVICE", PLAIN),
            ("CERTAINTY", "certaine"),
            ("MAIRIE_NAME", PLAIN),
        ],
    );
    assert_plain(
        &admin,
        "admin-session-alert",
        &[
            ("AGENT_NAME", PLAIN),
            ("DEVICE", PLAIN),
            ("MAIRIE_NAME", PLAIN),
        ],
    );
}

/// Only the angle brackets go: `&`, accents, quotes and the link are sent as they are.
#[tokio::test]
#[serial(fake_resend)]
async fn mair_1511_other_characters_and_links_are_unchanged() {
    let (reset, alert) = (address(), address());
    let emails = account_emails();
    emails
        .send_password_reset(&reset, TYPED, "abc-123_X")
        .await
        .unwrap();
    emails
        .send_login_alert(&alert, TYPED, TYPED, "203.0.113.7")
        .await
        .unwrap();
    assert_plain(
        &reset,
        "account-password-reset",
        &[
            ("USER_FIRST_NAME", TYPED),
            (
                "RESET_URL",
                "https://login.mairie360.test/reset-password?token=abc-123_X",
            ),
        ],
    );
    assert!(only_email(&reset).1["EXPIRE_MINUTES"].is_number());
    assert_plain(
        &alert,
        "account-login-alert",
        &[("USER_FIRST_NAME", TYPED), ("DEVICE", TYPED)],
    );
}

/// The device is a free text of the sign-in request: it is accepted, and reaches the alert of the
/// account without its markup.
#[tokio::test]
#[serial(fake_resend)]
async fn mair_1511_a_sign_in_from_a_device_holding_markup_sends_a_plain_alert() {
    std::sync::LazyLock::force(&INIT);
    let raw = get_raw_pool(own_db_url().await).await;
    let state = web::Data::new(AppState::new(redis_url().await, core_db_url().await).await);
    let app = test::init_service(
        App::new()
            .app_data(state)
            .app_data(account_emails())
            .configure(public_config)
            .service(
                web::scope("/api")
                    .wrap(actix_web::middleware::from_fn(session_guard))
                    .wrap(JwtMiddleware)
                    .configure(config),
            ),
    )
    .await;
    let email = address();
    let id: i32 = sqlx::query_scalar(
        "INSERT INTO users (first_name, last_name, email, password, status, first_connect) \
         VALUES ($1, 'Markup', $2, $3, 'active', false) RETURNING id",
    )
    .bind(format!("Zoé {MARKUP}"))
    .bind(&email)
    .bind(seed_password_hash())
    .fetch_one(&raw)
    .await
    .unwrap();
    sqlx::query("INSERT INTO user_notification_settings (user_id, login_alerts) VALUES ($1, true)")
        .bind(id)
        .execute(&raw)
        .await
        .unwrap();

    let request = test::TestRequest::post()
        .uri("/api/v1/auth/login")
        .set_json(json!({
            "email": email,
            "password": SEED_PASSWORD,
            "device_info": format!("Chrome {MARKUP}"),
        }))
        .to_request();
    let response = test::call_service(&app, request).await;
    assert_eq!(response.status(), StatusCode::OK);

    wait_sent_to(&email, 1).await;
    assert_plain(
        &email,
        "account-login-alert",
        &[
            ("USER_FIRST_NAME", &format!("Zoé {PLAIN}")),
            ("DEVICE", &format!("Chrome {PLAIN}")),
        ],
    );
}
