use crate::endpoints::v1::auth::confirm_email::doc::ConfirmEmailDoc;
use crate::endpoints::v1::auth::force_change_password::doc::ForceChangePasswordDoc;
use crate::endpoints::v1::auth::forgot_password::doc::ForgotPasswordDoc;
use crate::endpoints::v1::auth::jwks::doc::JwksDoc;
use crate::endpoints::v1::auth::login::doc::LoginDoc;
use crate::endpoints::v1::auth::login_2fa::doc::LoginTwoFactorDoc;
use crate::endpoints::v1::auth::logout::doc::LogoutDoc;
use crate::endpoints::v1::auth::passkey::doc::PasskeyLoginDoc;
use crate::endpoints::v1::auth::passkey_setup::doc::PasskeySetupDoc;
use crate::endpoints::v1::auth::reset_password::doc::ResetPasswordDoc;
use crate::endpoints::v1::auth::session_handoff::doc::SessionHandoffDoc;
use crate::endpoints::v1::auth::two_factor_setup::doc::TwoFactorSetupDoc;
use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(nest(
    (path = "/confirm_email", api = ConfirmEmailDoc),
    (path = "/force_change_password", api = ForceChangePasswordDoc),
    (path = "/forgot_password", api = ForgotPasswordDoc),
    (path = "/jwks", api = JwksDoc),
    (path = "/login", api = LoginDoc),
    (path = "/login/2fa", api = LoginTwoFactorDoc),
    (path = "/logout", api = LogoutDoc),
    (path = "/passkey", api = PasskeyLoginDoc),
    (path = "/passkey", api = PasskeySetupDoc),
    (path = "/reset_password", api = ResetPasswordDoc),
    (path = "/session", api = SessionHandoffDoc),
    (path = "/2fa", api = TwoFactorSetupDoc),
))]
pub struct AuthDoc;
