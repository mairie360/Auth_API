//! Passkey of a signed-in agent, as the Login front proposes it right after a password sign-in:
//! registration (challenge, then the browser's answer) and the name the agent keeps. Listing and
//! deleting passkeys belong to the business API (account security settings).

use super::view::{PasskeyRegisterView, PasskeyRenameView, PasskeyView};
use crate::database::passkeys::{PasskeyRecord, RenamePasskeyQueryView};
use crate::emails::{AccountEmails, PasskeyChange};
use crate::endpoints::v1::auth::enrolment::passkey::{
    db_failure, ensure_available, finish_registration, notify, start_registration, PasskeyError,
    PasskeyRegisterOptionsView,
};
use crate::endpoints::validation::ValidatedJson;
use crate::passkeys::Passkeys;
use crate::rate_limit::{user_key, RateLimits};
use actix_web::{patch, post, web, HttpRequest, HttpResponse, Responder};
use mairie360_api_lib::security::AuthenticatedUser;
use mairie360_api_lib::state::AppState;

/// Budget of the caller, shared with the second-factor codes.
fn spend_budget(limits: Option<&RateLimits>, user_id: u64) -> Result<(), PasskeyError> {
    if let Some(limits) = limits {
        limits
            .second_factor_per_user
            .hit(&user_key(user_id))
            .map_err(|refused| PasskeyError::TooManyRequests(refused.retry_after_seconds))?;
    }
    Ok(())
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
                   Rate limited per user, like the second-factor codes.",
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
            status = 403,
            description = "The administrator does not accept passkeys (two-factor policy).",
            body = String,
            content_type = "text/plain",
            example = json!("Passkeys are not allowed on this instance.")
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
#[post("/passkeys/options/")]
pub async fn passkey_register_options(
    state: web::Data<AppState>,
    auth_user: AuthenticatedUser,
    limits: Option<web::Data<RateLimits>>,
    relying_party: Option<web::Data<Passkeys>>,
) -> Result<impl Responder, PasskeyError> {
    spend_budget(limits.as_ref().map(web::Data::get_ref), auth_user.id)?;
    let relying_party = ensure_available(&state, relying_party.as_ref()).await?;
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
    spend_budget(limits.as_ref().map(web::Data::get_ref), auth_user.id)?;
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
