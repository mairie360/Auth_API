//! Passkey of a signed-in agent, as the Login front proposes it right after a password sign-in:
//! registration (challenge, then the browser's answer) and the name the agent keeps. Listing and
//! deleting passkeys belong to the business API (account security settings).

use super::view::{
    PasskeyRegisterView, PasskeyRenameView, PasskeyReverificationView, PasskeyView, Reverification,
};
use crate::database::auth::user_password::{GetUserPasswordQueryView, UserPassword};
use crate::database::passkeys::{PasskeyRecord, RenamePasskeyQueryView};
use crate::emails::{AccountEmails, PasskeyChange};
use crate::endpoints::v1::auth::enrolment::passkey::{
    db_failure, ensure_available, finish_registration, notify, start_registration, PasskeyError,
    PasskeyRegisterOptionsView,
};
use crate::endpoints::v1::auth::login::endpoint::is_password_valid;
use crate::endpoints::validation::ValidatedJson;
use crate::passkeys::Passkeys;
use crate::rate_limit::{user_key, RateLimits};
use crate::second_factor::SecretCipher;
use crate::two_factor::{self, VerifyError};
use actix_web::{patch, post, web, HttpRequest, HttpResponse, Responder};
use mairie360_api_lib::security::AuthenticatedUser;
use mairie360_api_lib::state::AppState;

/// Budget of the caller, shared with the second-factor codes.
async fn spend_budget(limits: Option<&RateLimits>, user_id: u64) -> Result<(), PasskeyError> {
    if let Some(limits) = limits {
        limits
            .second_factor_per_user
            .hit(&user_key(user_id))
            .await
            .map_err(|refused| PasskeyError::TooManyRequests(refused.retry_after_seconds))?;
    }
    Ok(())
}

/// Checks the proof that the agent at the keyboard owns the account before a passkey is added: the
/// current password (spending the per-user password budget) or a second-factor code under the
/// instance policy. A session JWT alone is never enough.
async fn reverify(
    state: &AppState,
    limits: Option<&RateLimits>,
    secrets: Option<&SecretCipher>,
    user_id: u64,
    proof: Reverification<'_>,
) -> Result<(), PasskeyError> {
    match proof {
        Reverification::Password(password) => {
            if let Some(limits) = limits {
                limits
                    .password_check_per_user
                    .hit(&user_key(user_id))
                    .await
                    .map_err(|refused| {
                        PasskeyError::TooManyRequests(refused.retry_after_seconds)
                    })?;
            }
            let stored: UserPassword = state
                .get_smart_db()
                .fetch_one(&GetUserPasswordQueryView::new(user_id))
                .await
                .map_err(|e| db_failure("passkey re-verification", &e))?;
            let valid = match stored.password() {
                Some(stored) => {
                    is_password_valid(crate::database::ids::id_to_sql(user_id), password, stored)
                        .await
                }
                None => false,
            };
            if valid {
                Ok(())
            } else {
                Err(PasskeyError::ReverificationFailed)
            }
        }
        Reverification::Code(code) => {
            let cipher = secrets.ok_or(PasskeyError::ReverificationUnavailable)?;
            let policy = two_factor::load_policy(state.get_smart_db())
                .await
                .map_err(|e| db_failure("passkey re-verification policy", &e))?;
            match two_factor::verify_code_under_policy(
                state.get_smart_db(),
                cipher,
                &policy,
                user_id,
                code,
            )
            .await
            {
                Ok(()) => Ok(()),
                Err(VerifyError::Internal) => Err(PasskeyError::DatabaseError),
                Err(_) => Err(PasskeyError::ReverificationFailed),
            }
        }
    }
}

#[utoipa::path(
    post,
    path = "/passkeys/options/",
    summary = "Register a passkey: get the challenge",
    description = "Starts the registration of a passkey for the caller: returns the WebAuthn \
                   options (user verification required, no attestation, so synchronised passkeys \
                   are accepted; the passkeys already registered are excluded). The ceremony is \
                   kept two minutes and read once: send the browser's answer to \
                   `POST /api/v1/user/me/passkeys/`. Starting again replaces the pending one.\n\n\
                   **Re-verification:** the body carries exactly one proof that the agent at the \
                   keyboard owns the account, the current password (`current_password`) or a \
                   second-factor code (`code`: TOTP, or an unused backup code when the policy \
                   accepts them). The session JWT alone never adds a passkey, even right after a \
                   sign-in. A wrong proof answers `422` and starts nothing (`403` is kept for the \
                   policy refusal).\n\n\
                   Rate limited per user, like the second-factor codes; a password check also \
                   spends the per-user password budget.",
    request_body(
        content = PasskeyReverificationView,
        description = "Exactly one of `current_password` or `code`.",
        example = json!({ "current_password": "your-current-password" })
    ),
    responses(
        (
            status = 200,
            description = "Challenge created.",
            body = PasskeyRegisterOptionsView,
            example = json!({
                "options": {
                    "publicKey": {
                        "rp": { "name": "Mairie 360", "id": "mairie360-eip.fr" },
                        "challenge": "q1w2e3r4t5y6u7i8o9p0a1s2d3f4g5h6j7k8l9z0x1c",
                        "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
                        "authenticatorSelection": { "userVerification": "required" },
                        "attestation": "none"
                    }
                }
            })
        ),
        (
            status = 401,
            description = "Missing `Authorization` header, invalid or expired JWT, or revoked session.",
            body = String,
            content_type = "text/plain",
            example = json!("Jeton expiré")
        ),
        (
            status = 400,
            description = "Malformed JSON body, neither or both of `current_password` and `code`, or a value that is too long or holds a control character.",
            body = String,
            content_type = "text/plain",
            example = json!("Invalid `current_password`: give exactly one of `current_password` or `code`")
        ),
        (
            status = 403,
            description = "The administrator does not accept passkeys (two-factor policy).",
            body = String,
            content_type = "text/plain",
            example = json!("Passkeys are not allowed on this instance.")
        ),
        (
            status = 422,
            description = "The current password or the second-factor code is wrong (also when the account has no second factor, or when the code was already spent). Distinct from `403` so that the screen can ask for the proof again instead of saying passkeys are refused.",
            body = String,
            content_type = "text/plain",
            example = json!("The current password or the code is incorrect.")
        ),
        (
            status = 429,
            description = "Too many attempts. The `Retry-After` header gives the seconds to wait.",
            body = String,
            content_type = "text/plain",
            headers(("Retry-After" = u64, description = "Seconds to wait before the next attempt.")),
            example = json!("Too many requests, please try again later.")
        ),
        (
            status = 500,
            description = "Database or Redis error.",
            body = String,
            content_type = "text/plain",
            example = json!("An error occurred while accessing the database.")
        ),
        (
            status = 503,
            description = "The instance has no `WEBAUTHN_RP_ID` / `WEBAUTHN_RP_ORIGIN`, or a code was given and the instance has no `TOTP_ENCRYPTION_KEY`.",
            body = String,
            content_type = "text/plain",
            example = json!("Passkeys are not configured.")
        )
    ),
    tag = "Users",
    security(("jwt" = []))
)]
#[post("/passkeys/options/")]
pub async fn passkey_register_options(
    state: web::Data<AppState>,
    auth_user: AuthenticatedUser,
    body: ValidatedJson<PasskeyReverificationView>,
    limits: Option<web::Data<RateLimits>>,
    relying_party: Option<web::Data<Passkeys>>,
    secrets: Option<web::Data<SecretCipher>>,
) -> Result<impl Responder, PasskeyError> {
    let limits = limits.as_ref().map(web::Data::get_ref);
    spend_budget(limits, auth_user.id).await?;
    let relying_party = ensure_available(&state, relying_party.as_ref()).await?;
    let proof = body.0.proof().ok_or(PasskeyError::ReverificationFailed)?;
    reverify(
        &state,
        limits,
        secrets.as_ref().map(web::Data::get_ref),
        auth_user.id,
        proof,
    )
    .await?;
    let options = start_registration(&state, relying_party, auth_user.id).await?;
    Ok(HttpResponse::Ok().json(options))
}

#[utoipa::path(
    post,
    path = "/passkeys/",
    summary = "Register a passkey: send the browser's answer",
    description = "Verifies the answer to the challenge of `POST /api/v1/user/me/passkeys/options/` \
                   (origin, `rpId`, user verification) and stores the passkey under the given \
                   label. The pending registration is burnt by the first attempt, right or \
                   wrong. The agent receives a security e-mail (device, date, address).\n\n\
                   Rate limited per user, like the second-factor codes.",
    request_body = PasskeyRegisterView,
    responses(
        (
            status = 201,
            description = "Passkey registered.",
            body = PasskeyView,
            example = json!({
                "id": 12,
                "label": "Town hall laptop",
                "created_at": "2026-11-17T09:30:00+00:00",
                "last_used_at": null
            })
        ),
        (
            status = 400,
            description = "Malformed body, empty or too long label, or no pending registration (never started, expired, already used) or an answer that does not verify.",
            body = String,
            content_type = "text/plain",
            example = json!("Invalid or expired passkey registration.")
        ),
        (
            status = 401,
            description = "Missing `Authorization` header, invalid or expired JWT, or revoked session.",
            body = String,
            content_type = "text/plain",
            example = json!("Jeton expiré")
        ),
        (
            status = 403,
            description = "The administrator does not accept passkeys (two-factor policy).",
            body = String,
            content_type = "text/plain",
            example = json!("Passkeys are not allowed on this instance.")
        ),
        (
            status = 409,
            description = "This credential is already registered.",
            body = String,
            content_type = "text/plain",
            example = json!("This passkey is already registered.")
        ),
        (
            status = 429,
            description = "Too many attempts. The `Retry-After` header gives the seconds to wait.",
            body = String,
            content_type = "text/plain",
            headers(("Retry-After" = u64, description = "Seconds to wait before the next attempt.")),
            example = json!("Too many requests, please try again later.")
        ),
        (
            status = 500,
            description = "Database or Redis error.",
            body = String,
            content_type = "text/plain",
            example = json!("An error occurred while accessing the database.")
        ),
        (
            status = 503,
            description = "The instance has no `WEBAUTHN_RP_ID` / `WEBAUTHN_RP_ORIGIN`.",
            body = String,
            content_type = "text/plain",
            example = json!("Passkeys are not configured.")
        )
    ),
    tag = "Users",
    security(("jwt" = []))
)]
#[post("/passkeys/")]
#[allow(clippy::too_many_arguments, clippy::future_not_send)]
pub async fn register_passkey(
    payload: ValidatedJson<PasskeyRegisterView>,
    state: web::Data<AppState>,
    auth_user: AuthenticatedUser,
    limits: Option<web::Data<RateLimits>>,
    relying_party: Option<web::Data<Passkeys>>,
    emails: Option<web::Data<AccountEmails>>,
    request: HttpRequest,
) -> Result<impl Responder, PasskeyError> {
    let view = payload.into_inner();
    spend_budget(limits.as_ref().map(web::Data::get_ref), auth_user.id).await?;
    let relying_party = ensure_available(&state, relying_party.as_ref()).await?;
    let stored = finish_registration(
        &state,
        relying_party,
        auth_user.id,
        view.label(),
        view.credential(),
    )
    .await?;
    notify(
        &state,
        emails.as_ref().map(web::Data::get_ref),
        auth_user.id,
        PasskeyChange::Added,
        &stored.label,
        &request,
    )
    .await;
    Ok(HttpResponse::Created().json(PasskeyView {
        id: stored.id,
        label: stored.label,
        provider: stored.provider,
        created_at: stored.created_at,
        last_used_at: stored.last_used_at,
    }))
}

#[utoipa::path(
    patch,
    path = "/passkeys/{id}/",
    summary = "Rename one of my passkeys",
    description = "Changes the label of a passkey of the caller: the Login screen registers \
                   the passkey, then offers the name of its manager (`provider`) and saves the one \
                   the agent keeps. A passkey of another account answers `404`, like an unknown one. \
                   The key, its dates and the manager are unchanged; no e-mail is sent (the passkey \
                   neither appears nor disappears).",
    params(("id" = u64, Path, description = "Identifier of the passkey, the `id` answered by `POST /api/v1/user/me/passkeys/`.", example = 12)),
    request_body = PasskeyRenameView,
    responses(
        (
            status = 200,
            description = "Passkey renamed.",
            body = PasskeyView,
            example = json!({
                "id": 12,
                "label": "Google Password Manager",
                "provider": "Google Password Manager",
                "created_at": "2026-11-17T09:30:00+00:00",
                "last_used_at": null
            })
        ),
        (
            status = 400,
            description = "The id is not an integer, or the label is empty, longer than 100 characters or holds a control character.",
            body = String,
            content_type = "text/plain",
            example = json!("Invalid path: ids are integers.")
        ),
        (
            status = 401,
            description = "Missing `Authorization` header, invalid or expired JWT, or revoked session.",
            body = String,
            content_type = "text/plain",
            example = json!("Jeton expiré")
        ),
        (
            status = 404,
            description = "No such passkey among the caller's.",
            body = String,
            content_type = "text/plain",
            example = json!("Passkey not found.")
        ),
        (
            status = 500,
            description = "Database error.",
            body = String,
            content_type = "text/plain",
            example = json!("An error occurred while accessing the database.")
        )
    ),
    tag = "Users",
    security(("jwt" = []))
)]
#[patch("/passkeys/{id}/")]
pub async fn rename_my_passkey(
    path: web::Path<u64>,
    payload: ValidatedJson<PasskeyRenameView>,
    state: web::Data<AppState>,
    auth_user: AuthenticatedUser,
) -> Result<impl Responder, PasskeyError> {
    let view = payload.into_inner();
    let renamed: PasskeyRecord = state
        .get_smart_db()
        .fetch_one(&RenamePasskeyQueryView::new(
            auth_user.id,
            path.into_inner(),
            view.label(),
        ))
        .await
        .map_err(|e| db_failure("rename passkey", &e))?;
    Ok(HttpResponse::Ok().json(PasskeyView {
        id: renamed.id,
        label: renamed.label,
        provider: renamed.provider,
        created_at: renamed.created_at,
        last_used_at: renamed.last_used_at,
    }))
}
