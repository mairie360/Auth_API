use crate::endpoints::validation::{
    check_opaque, check_optional, Validate, ValidationError, MAX_TOKEN_LENGTH,
};
use serde::{Deserialize, Serialize};
use std::fmt::Display;
use utoipa::ToSchema;

/// Longest device description, as at sign-in.
const MAX_DEVICE_INFO_LENGTH: usize = 512;

/// Session the Login front hands over to the front the agent is sent to.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct SessionHandoffRequestView {
    /// Refresh token of the session, as the Login front holds it. It stops working as soon as the
    /// handoff succeeds: the session moves to the front that exchanges the code.
    #[schema(max_length = 512, example = "example-refresh-token")]
    refresh_token: String,
    /// User agent of the browser, written to the sign-in journal when the token turns out to be
    /// reused. The request's `User-Agent` when absent.
    #[schema(
        max_length = 512,
        example = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"
    )]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device_info: Option<String>,
}

impl SessionHandoffRequestView {
    pub fn refresh_token(&self) -> &str {
        &self.refresh_token
    }

    pub fn device_info(&self) -> Option<String> {
        self.device_info.clone().filter(|value| !value.is_empty())
    }
}

impl Display for SessionHandoffRequestView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SessionHandoffRequestView {{ refresh_token: [PROTECTED] }}"
        )
    }
}

impl Validate for SessionHandoffRequestView {
    fn validate(&self) -> Result<(), ValidationError> {
        check_opaque("refresh_token", &self.refresh_token, MAX_TOKEN_LENGTH)?;
        check_optional(self.device_info.as_deref(), |device_info| {
            check_opaque("device_info", device_info, MAX_DEVICE_INFO_LENGTH)
        })
    }
}

/// One-time code that carries the session to another front.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct SessionHandoffView {
    /// Opaque code, single use, to pass to the receiving front (query string of its handoff
    /// route), which exchanges it with `POST /api/v1/auth/session/exchange`.
    #[schema(example = "q1Hn4k8b3C0w9yYb0w3Jt3l1eZ0bQm2r2eY6S7uQ1nI")]
    code: String,
    /// Seconds during which the code can be exchanged.
    #[schema(example = 60)]
    expires_in: u64,
}

impl SessionHandoffView {
    #[must_use]
    pub const fn new(code: String, expires_in: u64) -> Self {
        Self { code, expires_in }
    }
}

impl Display for SessionHandoffView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SessionHandoffView {{ code: [PROTECTED] }}")
    }
}

/// Code received from the Login front.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct SessionExchangeRequestView {
    /// Code answered by `POST /api/v1/auth/session/handoff`.
    #[schema(
        max_length = 512,
        example = "q1Hn4k8b3C0w9yYb0w3Jt3l1eZ0bQm2r2eY6S7uQ1nI"
    )]
    code: String,
}

impl SessionExchangeRequestView {
    pub fn code(&self) -> &str {
        &self.code
    }
}

impl Display for SessionExchangeRequestView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SessionExchangeRequestView {{ code: [PROTECTED] }}")
    }
}

impl Validate for SessionExchangeRequestView {
    fn validate(&self) -> Result<(), ValidationError> {
        check_opaque("code", &self.code, MAX_TOKEN_LENGTH)
    }
}
