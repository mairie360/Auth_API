use crate::endpoints::v1::auth::enrolment::passkey::MAX_LABEL_LENGTH;
use crate::endpoints::validation::{
    check_label, check_opaque, Validate, ValidationError, MAX_PASSWORD_LENGTH,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use webauthn_rs::prelude::RegisterPublicKeyCredential;

/// A passkey of the caller. The key itself is never returned.
#[derive(Debug, Serialize, Deserialize, ToSchema, PartialEq, Eq)]
pub struct PasskeyView {
    /// Identifier to give to `PATCH /api/v1/user/me/passkeys/{id}/`.
    #[schema(example = 12)]
    pub id: i32,
    /// Name the agent gave to the passkey.
    #[schema(example = "Town hall laptop")]
    pub label: String,
    /// Name of the passkey manager that holds it (iCloud Keychain, Google Password Manager, ...),
    /// deduced from the authenticator at registration; `null` when unknown. The front offers it as the
    /// name of the passkey.
    #[schema(example = "Google Password Manager")]
    pub provider: Option<String>,
    /// When the passkey was registered (ISO 8601).
    #[schema(example = "2026-11-17T09:30:00+00:00")]
    pub created_at: String,
    /// Last sign-in with this passkey (ISO 8601), `null` when it was never used.
    #[schema(example = "2026-11-18T08:02:11+00:00")]
    pub last_used_at: Option<String>,
}

/// The browser's answer to a registration challenge, with the label of the passkey.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct PasskeyRegisterView {
    /// Name of the passkey, to recognise it in the list (device, for example).
    #[schema(min_length = 1, max_length = 100, example = "Town hall laptop")]
    label: String,
    /// The `PublicKeyCredential` returned by `navigator.credentials.create`, serialized as the
    /// `WebAuthn` JSON form (base64url binary fields).
    #[schema(value_type = Object, example = json!({
        "id": "k3m9x7p2",
        "rawId": "k3m9x7p2",
        "type": "public-key",
        "response": {
            "attestationObject": "o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YQ",
            "clientDataJSON": "eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIn0"
        }
    }))]
    credential: RegisterPublicKeyCredential,
}

impl PasskeyRegisterView {
    #[must_use]
    pub fn label(&self) -> &str {
        self.label.trim()
    }

    #[must_use]
    pub const fn credential(&self) -> &RegisterPublicKeyCredential {
        &self.credential
    }
}

impl std::fmt::Display for PasskeyRegisterView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PasskeyRegisterView {{ label: {}, credential: [PROTECTED] }}",
            self.label
        )
    }
}

impl Validate for PasskeyRegisterView {
    fn validate(&self) -> Result<(), ValidationError> {
        check_label("label", &self.label, MAX_LABEL_LENGTH)
    }
}

/// New name of one of the caller's passkeys.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PasskeyRenameView {
    /// Name of the passkey, to recognise it in the list (usually the passkey manager the registration
    /// answered `provider`).
    #[schema(min_length = 1, max_length = 100, example = "Google Password Manager")]
    label: String,
}

impl PasskeyRenameView {
    #[must_use]
    pub fn label(&self) -> &str {
        self.label.trim()
    }
}

impl std::fmt::Display for PasskeyRenameView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PasskeyRenameView {{ label: {} }}", self.label)
    }
}

impl Validate for PasskeyRenameView {
    fn validate(&self) -> Result<(), ValidationError> {
        check_label("label", &self.label, MAX_LABEL_LENGTH)
    }
}

/// Longest second-factor code accepted: a TOTP code or a backup code.
pub const MAX_REVERIFICATION_CODE_LENGTH: usize = 32;

/// Proof that the agent at the keyboard owns the account, asked before a passkey is added: exactly
/// one of the current password or a second-factor code (TOTP, or a backup code when the policy
/// accepts them). A session JWT alone never adds a passkey.
#[derive(Deserialize, Serialize, ToSchema, Default)]
pub struct PasskeyReverificationView {
    /// Current password of the account.
    #[schema(max_length = 255, example = "your-current-password")]
    current_password: Option<String>,
    /// Current code of the authenticator app (6 digits) or an unused backup code.
    #[schema(max_length = 32, example = "123456")]
    code: Option<String>,
}

/// The proof given by [`PasskeyReverificationView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reverification<'a> {
    Password(&'a str),
    Code(&'a str),
}

impl PasskeyReverificationView {
    #[must_use]
    pub fn new(current_password: Option<&str>, code: Option<&str>) -> Self {
        Self {
            current_password: current_password.map(str::to_string),
            code: code.map(str::to_string),
        }
    }

    /// The proof to check; validation guarantees there is exactly one.
    #[must_use]
    pub fn proof(&self) -> Option<Reverification<'_>> {
        match (self.current_password.as_deref(), self.code.as_deref()) {
            (Some(password), None) => Some(Reverification::Password(password)),
            (None, Some(code)) => Some(Reverification::Code(code.trim())),
            _ => None,
        }
    }
}

impl std::fmt::Display for PasskeyReverificationView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PasskeyReverificationView {{ [PROTECTED] }}")
    }
}

impl Validate for PasskeyReverificationView {
    fn validate(&self) -> Result<(), ValidationError> {
        match (&self.current_password, &self.code) {
            (Some(password), None) => {
                check_opaque("current_password", password, MAX_PASSWORD_LENGTH)
            }
            (None, Some(code)) => check_opaque("code", code.trim(), MAX_REVERIFICATION_CODE_LENGTH),
            _ => Err(ValidationError::new(
                "current_password",
                "give exactly one of `current_password` or `code`",
            )),
        }
    }
}
