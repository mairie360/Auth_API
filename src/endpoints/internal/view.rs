use crate::endpoints::validation::{
    check_opaque, check_password, check_password_identity, Validate, ValidationError,
    MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH,
};
use crate::password_policy::Identity;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// A password to hash, with the identity of the account it is set for.
#[derive(Deserialize, Serialize, ToSchema)]
pub struct HashPasswordView {
    /// The password in clear: at least 12 characters, at most 255, no control character, not a
    /// commonly used one.
    #[schema(
        example = "Correct-Horse-Battery-42",
        min_length = 12,
        max_length = 255
    )]
    password: String,
    /// First name of the account: the password must not contain it.
    #[schema(example = "Jean")]
    first_name: Option<String>,
    /// Last name of the account: the password must not contain it.
    #[schema(example = "Dupont")]
    last_name: Option<String>,
    /// E-mail address of the account: the password must not contain its local part (MAIR-1201).
    #[schema(example = "jean.dupont@mairie.fr")]
    email: Option<String>,
}

impl HashPasswordView {
    #[must_use]
    pub fn password(&self) -> &str {
        &self.password
    }
}

impl Validate for HashPasswordView {
    fn validate(&self) -> Result<(), ValidationError> {
        check_password("password", &self.password, MIN_PASSWORD_LENGTH)?;
        check_password_identity(
            "password",
            &self.password,
            Identity {
                email: self.email.as_deref().unwrap_or_default(),
                first_name: self.first_name.as_deref().unwrap_or_default(),
                last_name: self.last_name.as_deref().unwrap_or_default(),
            },
        )
    }
}

/// The argon2id hash to store in `users.password`.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
pub struct PasswordHashView {
    /// PHC string of the hash.
    #[schema(example = "$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA")]
    pub hash: String,
}

/// A password to check against the one of an account.
#[derive(Deserialize, Serialize, ToSchema)]
pub struct VerifyPasswordView {
    /// Id of the account.
    #[schema(example = 42)]
    user_id: u64,
    /// The password in clear, at most 255 characters.
    #[schema(example = "Correct-Horse-Battery-42", max_length = 255)]
    password: String,
}

impl VerifyPasswordView {
    #[must_use]
    pub const fn user_id(&self) -> u64 {
        self.user_id
    }

    #[must_use]
    pub fn password(&self) -> &str {
        &self.password
    }
}

impl Validate for VerifyPasswordView {
    fn validate(&self) -> Result<(), ValidationError> {
        check_opaque("password", &self.password, MAX_PASSWORD_LENGTH)
    }
}

/// Whether the password is the one of the account.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
pub struct PasswordVerificationView {
    /// `false` for a wrong password and for an account that has none.
    #[schema(example = true)]
    pub valid: bool,
}

/// A new password to compare with the recent ones of an account (MAIR-1416).
#[derive(Deserialize, Serialize, ToSchema)]
pub struct ReusedPasswordView {
    /// Id of the account.
    #[schema(example = 42)]
    user_id: u64,
    /// The new password in clear, at most 255 characters.
    #[schema(example = "Correct-Horse-Battery-42", max_length = 255)]
    password: String,
}

impl ReusedPasswordView {
    #[must_use]
    pub const fn user_id(&self) -> u64 {
        self.user_id
    }

    #[must_use]
    pub fn password(&self) -> &str {
        &self.password
    }
}

impl Validate for ReusedPasswordView {
    fn validate(&self) -> Result<(), ValidationError> {
        check_opaque("password", &self.password, MAX_PASSWORD_LENGTH)
    }
}

/// Whether the password was used recently by the account.
#[derive(Debug, Deserialize, Serialize, ToSchema)]
pub struct PasswordReuseView {
    /// `true` when the password is the current one or one of the five previous ones.
    #[schema(example = false)]
    pub reused: bool,
}

/// The account to invite.
#[derive(Deserialize, Serialize, ToSchema)]
pub struct InviteAccountView {
    /// Id of the account.
    #[schema(example = 42)]
    user_id: u64,
}

impl InviteAccountView {
    #[must_use]
    pub const fn user_id(&self) -> u64 {
        self.user_id
    }
}

impl Validate for InviteAccountView {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}
