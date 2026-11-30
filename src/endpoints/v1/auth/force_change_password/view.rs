use crate::endpoints::validation::{
    check_opaque, check_password, Validate, ValidationError, MAX_TOKEN_LENGTH, MIN_PASSWORD_LENGTH,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Password change forced at the first sign-in.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ForceChangePasswordView {
    /// First sign-in token returned by the `412` of `POST /api/v1/auth/login`.
    #[schema(
        pattern = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
        example = "00000000-0000-4000-8000-000000000000"
    )]
    token: String,
    /// Password chosen by the user, replacing the one given when the account was created.
    #[schema(min_length = 12, max_length = 255, format = Password, example = "NouveauMotDePasse!123")]
    new_password: String,
}

impl ForceChangePasswordView {
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    #[must_use]
    pub fn new_password(&self) -> &str {
        &self.new_password
    }
}

impl Validate for ForceChangePasswordView {
    fn validate(&self) -> Result<(), ValidationError> {
        check_opaque("token", &self.token, MAX_TOKEN_LENGTH)?;
        check_password("new_password", &self.new_password, MIN_PASSWORD_LENGTH)
    }
}
