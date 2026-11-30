use crate::endpoints::validation::{
    check_opaque, check_password, Validate, ValidationError, MAX_TOKEN_LENGTH, MIN_PASSWORD_LENGTH,
};
use serde::{Deserialize, Serialize};
use std::fmt::Display;
use utoipa::ToSchema;

/// Password reset from the token received by e-mail.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ResetPasswordView {
    /// Reset token received by e-mail. Single-use.
    #[schema(
        pattern = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
        example = "00000000-0000-4000-8000-000000000000"
    )]
    token: String,
    /// New password, in plain text.
    #[schema(min_length = 12, max_length = 255, format = Password, example = "NouveauMotDePasse!123")]
    new_password: String,
    /// Free description of the device, kept on the session opened by this call.
    #[schema(max_length = 512, example = "Chrome 140 sur Windows 11")]
    device_info: String,
}

impl ResetPasswordView {
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    #[must_use]
    pub fn new_password(&self) -> &str {
        &self.new_password
    }

    #[must_use]
    pub fn device_info(&self) -> String {
        self.device_info.clone()
    }
}

/// Successful reset: refresh token of the new session.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct ResetPasswordResponseView {
    /// Opaque token used to get a new JWT through `POST /api/v1/sessions/refresh`.
    #[schema(example = "example-refresh-token")]
    refresh_token: String,
}

impl ResetPasswordResponseView {
    #[must_use]
    pub const fn new(refresh_token: String) -> Self {
        Self { refresh_token }
    }

    #[must_use]
    pub fn refresh_token(&self) -> &str {
        &self.refresh_token
    }
}

impl Display for ResetPasswordResponseView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ResetPasswordResponseView {{ refresh_token: [PROTECTED] }}"
        )
    }
}

impl From<String> for ResetPasswordResponseView {
    fn from(token: String) -> Self {
        Self {
            refresh_token: token,
        }
    }
}

impl Validate for ResetPasswordView {
    fn validate(&self) -> Result<(), ValidationError> {
        check_opaque("token", &self.token, MAX_TOKEN_LENGTH)?;
        check_password("new_password", &self.new_password, MIN_PASSWORD_LENGTH)?;
        check_opaque("device_info", &self.device_info, MAX_TOKEN_LENGTH)
    }
}
