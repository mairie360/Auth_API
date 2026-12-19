use super::view::{
    HashPasswordView, InviteAccountView, PasswordHashView, PasswordReuseView,
    PasswordVerificationView, ReusedPasswordView, VerifyPasswordView,
};
use crate::database::auth::invitation_recipient::{
    InvitationRecipient, InvitationRecipientQueryView,
};
use crate::database::auth::user_password::{GetUserPasswordQueryView, UserPassword};
use crate::database::ids::id_to_sql;
use crate::emails::{invite_account, AccountEmails, InviteError};
use crate::endpoints::db_error::{self, DbFailure};
use crate::endpoints::v1::auth::login::endpoint::is_password_valid;
use crate::endpoints::validation::ValidatedJson;
use crate::password_reuse::{self, ReuseCheckError};
use crate::passwords;
use actix_web::http::StatusCode;
use actix_web::{post, web, HttpResponse, Responder, ResponseError};
use mairie360_api_lib::state::AppState;

/// Why an internal route could not answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InternalError {
    /// No non-archived account has this id.
    UnknownAccount,
    /// The password could not be hashed, or a stored hash could not be verified.
    Hash,
    /// The invitation token could not be stored.
    Token,
    /// The e-mail provider refused the invitation, or no mailer is registered.
    Mail,
    Database,
    Unavailable,
}

impl std::fmt::Display for InternalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownAccount => write!(f, "Account not found."),
            Self::Hash => write!(f, "The password could not be hashed."),
            Self::Token => write!(f, "The invitation could not be recorded."),
            Self::Mail => write!(f, "The invitation e-mail could not be sent."),
            Self::Database => write!(f, "An error occurred while accessing the database."),
            Self::Unavailable => write!(f, "The database is unavailable."),
        }
    }
}

impl ResponseError for InternalError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::UnknownAccount => StatusCode::NOT_FOUND,
            Self::Hash | Self::Token | Self::Database => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Mail => StatusCode::BAD_GATEWAY,
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    fn error_response(&self) -> HttpResponse {
        HttpResponse::build(self.status_code()).body(self.to_string())
    }
}

fn db_failure(context: &str, e: &mairie360_api_lib::error::ApiLibError) -> InternalError {
    match db_error::log(context, e) {
        DbFailure::NotFound => InternalError::UnknownAccount,
        DbFailure::Unavailable => InternalError::Unavailable,
        _ => InternalError::Database,
    }
}

#[utoipa::path(
    post,
    path = "/passwords/hash",
    summary = "Hash a password for the business API",
    description = "Applies the password policy (at least 12 characters, not a commonly used \
                   password, not containing the first name, last name or e-mail address (local part) given, each optional) and returns the \
                   argon2id hash to store. The business API calls it when an administrator \
                   creates an account or sets a password; the password is never stored nor logged \
                   here.",
    request_body = HashPasswordView,
    params(("X-Internal-Token" = String, Header, description = "Service secret.")),
    responses(
        (status = 200, description = "The hash.", body = PasswordHashView),
        (
            status = 400,
            description = "Malformed body, or a password breaking the policy; the body names the rule.",
            body = String,
            content_type = "text/plain",
            example = json!("Invalid `password`: must be at least 12 characters")
        ),
        (
            status = 401,
            description = "Missing or invalid service secret.",
            body = String,
            content_type = "text/plain",
            example = json!("Missing or invalid service token.")
        ),
        (
            status = 500,
            description = "The password could not be hashed.",
            body = String,
            content_type = "text/plain",
            example = json!("The password could not be hashed.")
        ),
        (
            status = 503,
            description = "The instance has no service secret.",
            body = String,
            content_type = "text/plain",
            example = json!("Internal routes are not configured.")
        )
    ),
    tag = "Internal"
)]
#[post("/passwords/hash")]
pub async fn hash_password(
    payload: ValidatedJson<HashPasswordView>,
) -> Result<impl Responder, InternalError> {
    let hash = passwords::hash(payload.0.password()).await.map_err(|e| {
        tracing::error!("Internal password hash: {e}");
        InternalError::Hash
    })?;
    Ok(HttpResponse::Ok().json(PasswordHashView { hash }))
}

#[utoipa::path(
    post,
    path = "/passwords/verify",
    summary = "Check the password of an account for the business API",
    description = "Tells whether the password is the one of the account. The business API calls \
                   it before a change that requires the current password (e-mail, password, \
                   second factor); it keeps its own per-user rate limit. An account without a \
                   password answers `valid: false`.",
    request_body = VerifyPasswordView,
    params(("X-Internal-Token" = String, Header, description = "Service secret.")),
    responses(
        (status = 200, description = "Result of the check.", body = PasswordVerificationView),
        (
            status = 400,
            description = "Malformed body.",
            body = String,
            content_type = "text/plain",
            example = json!("Invalid `password`: must be at most 255 characters")
        ),
        (
            status = 401,
            description = "Missing or invalid service secret.",
            body = String,
            content_type = "text/plain",
            example = json!("Missing or invalid service token.")
        ),
        (
            status = 404,
            description = "Unknown or archived account.",
            body = String,
            content_type = "text/plain",
            example = json!("Account not found.")
        ),
        (
            status = 500,
            description = "Database error.",
            body = String,
            content_type = "text/plain",
            example = json!("An error occurred while accessing the database.")
        ),
        (
            status = 503,
            description = "The instance has no service secret, or the database is unavailable.",
            body = String,
            content_type = "text/plain",
            example = json!("Internal routes are not configured.")
        )
    ),
    tag = "Internal"
)]
#[post("/passwords/verify")]
pub async fn verify_password(
    payload: ValidatedJson<VerifyPasswordView>,
    state: web::Data<AppState>,
) -> Result<impl Responder, InternalError> {
    let payload = payload.0;
    let stored: UserPassword = state
        .get_smart_db()
        .fetch_one(&GetUserPasswordQueryView::new(payload.user_id()))
        .await
        .map_err(|e| db_failure("internal password check", &e))?;
    let valid = match stored.password() {
        Some(stored) => {
            is_password_valid(id_to_sql(payload.user_id()), payload.password(), stored).await
        }
        None => false,
    };
    Ok(HttpResponse::Ok().json(PasswordVerificationView { valid }))
}

#[utoipa::path(
    post,
    path = "/passwords/reused",
    summary = "Tell the business API whether a new password was used recently",
    description = "Compares the password with the current password of the account and with its \
                   five previous ones (Database's `password_history`, MAIR-1416). The business \
                   API calls it before the voluntary password change and refuses a reused password \
                   with `409 password_reused`. An account without a password only compares the \
                   history. The password is never stored nor logged here.",
    request_body = ReusedPasswordView,
    params(("X-Internal-Token" = String, Header, description = "Service secret.")),
    responses(
        (status = 200, description = "Result of the comparison.", body = PasswordReuseView),
        (
            status = 400,
            description = "Malformed body.",
            body = String,
            content_type = "text/plain",
            example = json!("Invalid `password`: must be at most 255 characters")
        ),
        (
            status = 401,
            description = "Missing or invalid service secret.",
            body = String,
            content_type = "text/plain",
            example = json!("Missing or invalid service token.")
        ),
        (
            status = 404,
            description = "Unknown or archived account.",
            body = String,
            content_type = "text/plain",
            example = json!("Account not found.")
        ),
        (
            status = 500,
            description = "Database error, or a stored hash that could not be verified. Never read it as \"not reused\".",
            body = String,
            content_type = "text/plain",
            example = json!("An error occurred while accessing the database.")
        ),
        (
            status = 503,
            description = "The instance has no service secret, or the database is unavailable.",
            body = String,
            content_type = "text/plain",
            example = json!("Internal routes are not configured.")
        )
    ),
    tag = "Internal"
)]
#[post("/passwords/reused")]
pub async fn reused_password(
    payload: ValidatedJson<ReusedPasswordView>,
    state: web::Data<AppState>,
) -> Result<impl Responder, InternalError> {
    let payload = payload.0;
    let reused =
        password_reuse::is_reused(state.get_smart_db(), payload.user_id(), payload.password())
            .await
            .map_err(|e| match e {
                ReuseCheckError::UnknownUser => InternalError::UnknownAccount,
                ReuseCheckError::Database(DbFailure::Unavailable) => InternalError::Unavailable,
                ReuseCheckError::Database(_) => InternalError::Database,
                ReuseCheckError::Verification => InternalError::Hash,
            })?;
    Ok(HttpResponse::Ok().json(PasswordReuseView { reused }))
}

#[utoipa::path(
    post,
    path = "/invitations",
    summary = "Invite an account for the business API",
    description = "E-mails the invitation of the account (Resend template `account-invitation`): \
                   a one-time link to the password page of the login front, valid 7 days and \
                   consumed by `POST /api/v1/auth/reset_password`. The business API calls it \
                   after it created the account. An unsent invitation leaves no token behind, so \
                   the call can be repeated.",
    request_body = InviteAccountView,
    params(("X-Internal-Token" = String, Header, description = "Service secret.")),
    responses(
        (status = 204, description = "Invitation sent."),
        (
            status = 400,
            description = "Malformed body.",
            body = String,
            content_type = "text/plain",
            example = json!("Json deserialize error: missing field `user_id`")
        ),
        (
            status = 401,
            description = "Missing or invalid service secret.",
            body = String,
            content_type = "text/plain",
            example = json!("Missing or invalid service token.")
        ),
        (
            status = 404,
            description = "Unknown or archived account.",
            body = String,
            content_type = "text/plain",
            example = json!("Account not found.")
        ),
        (
            status = 500,
            description = "Database or Redis error.",
            body = String,
            content_type = "text/plain",
            example = json!("The invitation could not be recorded.")
        ),
        (
            status = 502,
            description = "The e-mail provider refused the invitation.",
            body = String,
            content_type = "text/plain",
            example = json!("The invitation e-mail could not be sent.")
        ),
        (
            status = 503,
            description = "The instance has no service secret, or the database is unavailable.",
            body = String,
            content_type = "text/plain",
            example = json!("Internal routes are not configured.")
        )
    ),
    tag = "Internal"
)]
#[post("/invitations")]
pub async fn invite(
    payload: ValidatedJson<InviteAccountView>,
    state: web::Data<AppState>,
    emails: Option<web::Data<AccountEmails>>,
) -> Result<impl Responder, InternalError> {
    let user_id = payload.0.user_id();
    let recipient: InvitationRecipient = state
        .get_smart_db()
        .fetch_one(&InvitationRecipientQueryView::new(user_id))
        .await
        .map_err(|e| db_failure("internal invitation recipient", &e))?;
    let Some(emails) = emails else {
        tracing::error!("Internal invitation: no mailer is registered");
        return Err(InternalError::Mail);
    };
    invite_account(
        state.get_redis(),
        &emails,
        &recipient.email,
        &recipient.first_name,
    )
    .await
    .map_err(|e| {
        tracing::error!("Internal invitation of user {user_id}: {e}");
        match e {
            InviteError::Token(_) => InternalError::Token,
            InviteError::Mail(_) => InternalError::Mail,
        }
    })?;
    Ok(HttpResponse::NoContent().finish())
}
