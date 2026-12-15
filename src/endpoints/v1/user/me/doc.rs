use crate::endpoints::v1::user::me::passkeys::endpoint::{
    __path_passkey_register_options, __path_register_passkey, __path_rename_my_passkey,
};
use crate::endpoints::v1::user::me::security_alert::endpoint::{
    __path_acknowledge_my_security_alert, __path_get_my_security_alert,
};
use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(
    paths(
        passkey_register_options,
        register_passkey,
        rename_my_passkey,
        get_my_security_alert,
        acknowledge_my_security_alert
    ),
    components(schemas(
        crate::endpoints::v1::auth::enrolment::passkey::PasskeyRegisterOptionsView,
        super::passkeys::view::PasskeyRegisterView,
        super::passkeys::view::PasskeyReverificationView,
        super::passkeys::view::PasskeyRenameView,
        super::passkeys::view::PasskeyView,
        crate::database::security_alerts::SecurityAlert
    ))
)]
pub struct MeDoc;
