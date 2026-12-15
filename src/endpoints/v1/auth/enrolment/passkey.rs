//! Registration of a passkey, shared by the two steps of the mandatory enrolment
//! (`POST /auth/passkey/setup/options` and `POST /auth/passkey/setup`).

use crate::client_ip::client_ip;
use crate::database::passkeys::{
    InsertPasskeyQueryView, ListPasskeySecretsQueryView, PasskeyRecord, PasskeySecretRecord,
    UserContactQueryView, UserContactRecord,
};
use crate::emails::{AccountEmails, PasskeyChange};
use crate::endpoints::db_error::{self, DbFailure};
use crate::passkeys::{self, Passkeys};
use crate::rate_limit::too_many_requests_response;
use crate::two_factor;
use actix_web::http::StatusCode;
use actix_web::{web, HttpRequest, HttpResponse, ResponseError};
use base64::{engine::general_purpose, Engine as _};
use mairie360_api_lib::error::ApiLibError;
use mairie360_api_lib::state::AppState;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use webauthn_rs::prelude::{Passkey, RegisterPublicKeyCredential};

/// Longest label of a passkey (the column is `VARCHAR(100)`).
pub const MAX_LABEL_LENGTH: usize = 100;

/// Challenge to register a new passkey.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct PasskeyRegisterOptionsView {
    /// `WebAuthn` `PublicKeyCredentialCreationOptions`, as `navigator.credentials.create` expects
    /// them (user verification required, no attestation, passkeys already registered excluded).
    #[schema(value_type = Object, example = json!({
        "publicKey": {
            "rp": { "name": "Mairie 360", "id": "mairie360-eip.fr" },
            "challenge": "q1w2e3r4t5y6u7i8o9p0a1s2d3f4g5h6j7k8l9z0x1c",
            "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
            "authenticatorSelection": { "userVerification": "required" },
            "attestation": "none"
        }
    }))]
    pub options: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasskeyError {
    /// The instance has no `WEBAUTHN_RP_ID` / `WEBAUTHN_RP_ORIGIN`.
    Unavailable,
    /// The administrator does not accept passkeys.
    NotAllowed,
    /// The registration was not started, expired, was already used or the answer does not verify.
    InvalidRegistration,
    /// No such passkey among the caller's.
    NotFound,
    /// This credential is already registered.
    AlreadyRegistered,
    /// The current password or the second-factor code given to add a passkey is wrong, or the
    /// account has no such factor.
    ReverificationFailed,
    /// A second-factor code was given but the instance cannot open the TOTP secrets.
    ReverificationUnavailable,
    TooManyRequests(u64),
    DatabaseError,
}

impl std::fmt::Display for PasskeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable => write!(f, "Passkeys are not configured."),
            Self::NotAllowed => write!(f, "Passkeys are not allowed on this instance."),
            Self::InvalidRegistration => write!(f, "Invalid or expired passkey registration."),
            Self::NotFound => write!(f, "Passkey not found."),
            Self::AlreadyRegistered => write!(f, "This passkey is already registered."),
            Self::ReverificationFailed => {
                write!(f, "The current password or the code is incorrect.")
            }
            Self::ReverificationUnavailable => {
                write!(f, "The second factor cannot be checked on this instance.")
            }
            Self::TooManyRequests(_) => write!(f, "Too many requests, please try again later."),
            Self::DatabaseError => write!(f, "An error occurred while accessing the database."),
        }
    }
}

impl ResponseError for PasskeyError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::NotAllowed => StatusCode::FORBIDDEN,
            Self::InvalidRegistration => StatusCode::BAD_REQUEST,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::AlreadyRegistered => StatusCode::CONFLICT,
            Self::ReverificationFailed => StatusCode::UNPROCESSABLE_ENTITY,
            Self::ReverificationUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::DatabaseError => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    fn error_response(&self) -> HttpResponse {
        if let Self::TooManyRequests(retry_after) = self {
            return too_many_requests_response(*retry_after);
        }
        HttpResponse::build(self.status_code()).body(self.to_string())
    }
}

pub(crate) fn db_failure(context: &str, e: &ApiLibError) -> PasskeyError {
    match db_error::log(context, e) {
        DbFailure::Conflict => PasskeyError::AlreadyRegistered,
        DbFailure::NotFound => PasskeyError::NotFound,
        _ => PasskeyError::DatabaseError,
    }
}

/// Passkeys are configured (`503` otherwise) and accepted by the administrator (`403` otherwise).
pub(crate) async fn ensure_available<'a>(
    state: &AppState,
    relying_party: Option<&'a web::Data<Passkeys>>,
) -> Result<&'a Passkeys, PasskeyError> {
    let relying_party = relying_party
        .map(web::Data::get_ref)
        .ok_or(PasskeyError::Unavailable)?;
    let policy = two_factor::load_policy(state.get_smart_db())
        .await
        .map_err(|e| db_failure("passkey policy", &e))?;
    if !policy.passkey_allowed {
        return Err(PasskeyError::NotAllowed);
    }
    Ok(relying_party)
}

/// Tells the agent, by e-mail, that a passkey was added or removed: device, date (in the mail) and
/// address. A failure is logged and never undoes the change.
#[allow(clippy::future_not_send)]
pub(crate) async fn notify(
    state: &AppState,
    emails: Option<&AccountEmails>,
    user_id: u64,
    change: PasskeyChange,
    label: &str,
    request: &HttpRequest,
) {
    let Some(emails) = emails else {
        tracing::warn!(
            user_id,
            "Passkey change: no mailer is registered, nobody is told"
        );
        return;
    };
    let contact: UserContactRecord = match state
        .get_smart_db()
        .fetch_one(&UserContactQueryView::new(user_id))
        .await
    {
        Ok(contact) => contact,
        Err(e) => {
            tracing::warn!(user_id, "Passkey change: the recipient is unknown: {e}");
            return;
        }
    };
    let device = request
        .headers()
        .get("User-Agent")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if let Err(e) = emails
        .send_passkey_changed(
            &contact.email,
            &contact.first_name,
            change,
            label,
            device,
            &client_ip(request).to_string(),
        )
        .await
    {
        tracing::warn!(user_id, "Passkey change: the e-mail could not be sent: {e}");
    }
}

/// Asks the authenticator for a discoverable credential (`residentKey: "required"`): the sign-in names no
/// account, so a passkey that is not discoverable could never be offered. `webauthn-rs` only exposes
/// this for attested registrations, hence the options sent to the browser are completed here; the
/// ceremony kept in Redis (challenge, user verification) is unchanged.
fn require_resident_key(options: &mut serde_json::Value) {
    let Some(selection) = options
        .pointer_mut("/publicKey/authenticatorSelection")
        .and_then(serde_json::Value::as_object_mut)
    else {
        return;
    };
    selection.insert("residentKey".to_string(), serde_json::json!("required"));
    selection.insert("requireResidentKey".to_string(), serde_json::json!(true));
}

/// Starts the registration ceremony of `user_id`: the options for the browser, the ceremony kept in
/// Redis for the answer. Shared by the signed-in route and the mandatory enrolment.
pub async fn start_registration(
    state: &AppState,
    relying_party: &Passkeys,
    user_id: u64,
) -> Result<PasskeyRegisterOptionsView, PasskeyError> {
    let db = state.get_smart_db();
    let contact: UserContactRecord = db
        .fetch_one(&UserContactQueryView::new(user_id))
        .await
        .map_err(|e| db_failure("passkey registration recipient", &e))?;
    let existing: Vec<PasskeySecretRecord> = db
        .fetch_all(&ListPasskeySecretsQueryView::new(user_id))
        .await
        .map_err(|e| db_failure("list passkey credentials", &e))?;
    let exclude: Vec<_> = existing
        .into_iter()
        .filter_map(|row| serde_json::from_value::<Passkey>(row.passkey).ok())
        .map(|passkey| passkey.cred_id().clone())
        .collect();
    let (options, ceremony) = relying_party
        .webauthn()
        .start_passkey_registration(
            passkeys::user_handle(user_id),
            &contact.email,
            &contact.first_name,
            Some(exclude),
        )
        .map_err(|e| {
            tracing::error!("Passkey registration options: {e}");
            PasskeyError::DatabaseError
        })?;
    passkeys::begin_register(state.get_redis(), user_id, &ceremony)
        .await
        .map_err(|e| {
            tracing::error!("Passkey registration Redis Error: {e}");
            PasskeyError::DatabaseError
        })?;
    let mut options = serde_json::to_value(options).map_err(|e| {
        tracing::error!("Passkey registration serialization: {e}");
        PasskeyError::DatabaseError
    })?;
    require_resident_key(&mut options);
    Ok(PasskeyRegisterOptionsView { options })
}

/// The name of the passkey manager the registration answer comes from, when its AAGUID is known.
fn passkeys_provider(credential: &RegisterPublicKeyCredential) -> Option<&'static str> {
    crate::passkey_managers::provider_of(&credential.response.attestation_object)
}

/// Checks the browser's answer against the pending ceremony of `user_id` and stores the passkey. The
/// ceremony is burnt by the first attempt, right or wrong.
pub async fn finish_registration(
    state: &AppState,
    relying_party: &Passkeys,
    user_id: u64,
    label: &str,
    credential: &RegisterPublicKeyCredential,
) -> Result<PasskeyRecord, PasskeyError> {
    // Taken first: a wrong answer burns the challenge.
    let ceremony = passkeys::take_register(state.get_redis(), user_id)
        .await
        .ok_or(PasskeyError::InvalidRegistration)?;
    let passkey = relying_party
        .webauthn()
        .finish_passkey_registration(credential, &ceremony)
        .map_err(|e| {
            tracing::warn!(user_id = user_id, "Passkey registration refused: {e}");
            PasskeyError::InvalidRegistration
        })?;
    let serialized = serde_json::to_string(&passkey).map_err(|e| {
        tracing::error!("Passkey serialization: {e}");
        PasskeyError::DatabaseError
    })?;
    let stored: PasskeyRecord = state
        .get_smart_db()
        .fetch_one(&InsertPasskeyQueryView::new(
            user_id,
            &general_purpose::STANDARD.encode(passkey.cred_id()),
            &serialized,
            label,
            passkeys_provider(credential),
        ))
        .await
        .map_err(|e| db_failure("register passkey", &e))?;
    Ok(stored)
}
