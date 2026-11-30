//! Enrolment of the authenticator application, shared by the two steps of the mandatory
//! enrolment (`POST /auth/2fa/setup` and `POST /auth/2fa/confirm`).

use crate::database::second_factor::{
    AccountEmail, ConfirmTotpQueryView, GetAccountEmailQueryView, GetTotpQueryView,
    StartTotpEnrolmentQueryView, TotpRecord, Written,
};
use crate::rate_limit::too_many_requests_response;
use crate::second_factor::{self, SecretCipher};
use crate::two_factor::{self, VerifyError};
use actix_web::http::StatusCode;
use actix_web::{HttpResponse, ResponseError};
use base64::{engine::general_purpose, Engine as _};
use mairie360_api_lib::database::error::DbError;
use mairie360_api_lib::error::ApiLibError;
use mairie360_api_lib::state::AppState;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Start of the enrolment of the authenticator application.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct TwoFactorSetupView {
    /// `otpauth://` URI, to show as a QR code.
    #[schema(
        example = "otpauth://totp/Mairie%20360%3Ajean%2Edupont%40mairie360%2Efr?secret=JBSWY3DPEHPK3PXP&issuer=Mairie%20360&algorithm=SHA1&digits=6&period=30"
    )]
    pub otpauth_uri: String,
    /// The same secret in base32, for the agent who cannot scan the QR code.
    #[schema(example = "JBSWY3DPEHPK3PXP")]
    pub secret: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TwoFactorError {
    /// `TOTP_ENCRYPTION_KEY` is not configured.
    Unavailable,
    /// The second factor is already active.
    AlreadyEnabled,
    /// The instance makes the second factor mandatory (MAIR-808).
    Mandatory,
    /// No second factor to act on, or no enrolment started.
    NotEnabled,
    /// Wrong code or wrong password.
    InvalidCredentials,
    TooManyRequests(u64),
    DatabaseError,
}

impl std::fmt::Display for TwoFactorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable => write!(f, "Two-factor authentication is not configured."),
            Self::AlreadyEnabled => write!(f, "Two-factor authentication is already enabled."),
            Self::Mandatory => write!(
                f,
                "Two-factor authentication is mandatory on this instance."
            ),
            Self::NotEnabled => write!(f, "Two-factor authentication is not enabled."),
            Self::InvalidCredentials => write!(f, "Invalid code or password."),
            Self::TooManyRequests(_) => write!(f, "Too many requests, please try again later."),
            Self::DatabaseError => write!(f, "An error occurred while accessing the database."),
        }
    }
}

impl ResponseError for TwoFactorError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::AlreadyEnabled => StatusCode::CONFLICT,
            Self::Mandatory => StatusCode::FORBIDDEN,
            Self::NotEnabled => StatusCode::NOT_FOUND,
            Self::InvalidCredentials => StatusCode::BAD_REQUEST,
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

impl From<VerifyError> for TwoFactorError {
    fn from(error: VerifyError) -> Self {
        match error {
            VerifyError::InvalidCode | VerifyError::SpentBackupCode => Self::InvalidCredentials,
            VerifyError::NotEnabled => Self::NotEnabled,
            VerifyError::Internal => Self::DatabaseError,
        }
    }
}

fn db_error(context: &str, e: &ApiLibError) -> TwoFactorError {
    tracing::error!("Two-factor {context}: {e}");
    TwoFactorError::DatabaseError
}

/// Starts (or restarts) the pending enrolment of `user_id`: a new secret, sealed, returned once.
///
/// # Errors
///
/// [`TwoFactorError::AlreadyEnabled`] when the second factor is already active,
/// [`TwoFactorError::DatabaseError`] otherwise.
pub async fn start_enrolment(
    state: &AppState,
    secrets: &SecretCipher,
    user_id: u64,
) -> Result<TwoFactorSetupView, TwoFactorError> {
    let db = state.get_smart_db();
    let account: AccountEmail = db
        .fetch_one(&GetAccountEmailQueryView::new(user_id))
        .await
        .map_err(|e| db_error("read the account", &e))?;
    let secret = second_factor::generate_secret();
    let sealed = general_purpose::STANDARD.encode(secrets.seal(&secret));
    match db
        .fetch_one::<Written, _>(&StartTotpEnrolmentQueryView::new(user_id, &sealed))
        .await
    {
        Ok(_) => {}
        Err(ApiLibError::Database(DbError::NotFound)) => {
            return Err(TwoFactorError::AlreadyEnabled)
        }
        Err(e) => return Err(db_error("start the enrolment", &e)),
    }
    Ok(TwoFactorSetupView {
        otpauth_uri: second_factor::otpauth_uri(&secret, &account.email),
        secret: second_factor::secret_base32(&secret),
    })
}

/// Confirms the pending enrolment of `user_id` with a first `code`, activates the second factor and
/// returns the ten backup codes, in clear this one time.
///
/// # Errors
///
/// [`TwoFactorError::NotEnabled`] when no enrolment is pending, [`TwoFactorError::InvalidCredentials`]
/// for a wrong code, [`TwoFactorError::DatabaseError`] otherwise.
pub async fn confirm_enrolment(
    state: &AppState,
    secrets: &SecretCipher,
    user_id: u64,
    code: &str,
) -> Result<Vec<String>, TwoFactorError> {
    let db = state.get_smart_db();
    let record: TotpRecord = match db
        .fetch_one::<TotpRecord, _>(&GetTotpQueryView::new(user_id))
        .await
    {
        Ok(record) if !record.confirmed => record,
        Ok(_) | Err(ApiLibError::Database(DbError::NotFound)) => {
            return Err(TwoFactorError::NotEnabled)
        }
        Err(e) => return Err(db_error("read the pending secret", &e)),
    };
    let sealed = general_purpose::STANDARD
        .decode(&record.secret)
        .map_err(|_| TwoFactorError::DatabaseError)?;
    let secret = secrets.open(&sealed).map_err(|e| {
        tracing::error!("Two-factor confirm: {e}");
        TwoFactorError::DatabaseError
    })?;
    let step = second_factor::verify_code(&secret, code, second_factor::now_unix(), None)
        .ok_or(TwoFactorError::InvalidCredentials)?;

    let mut tx = db.begin().await.map_err(|e| db_error("begin", &e))?;
    match tx
        .fetch_one::<Written, _>(&ConfirmTotpQueryView::new(user_id, step, &record.secret))
        .await
    {
        Ok(_) => {}
        Err(ApiLibError::Database(DbError::NotFound)) => return Err(TwoFactorError::NotEnabled),
        Err(e) => return Err(db_error("confirm", &e)),
    }
    let backup_codes = two_factor::issue_backup_codes(&mut tx, user_id).await?;
    tx.commit().await.map_err(|e| db_error("commit", &e))?;
    Ok(backup_codes)
}
