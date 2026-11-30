use actix_web::web;

pub mod doc;
pub mod passkeys;
pub mod security_alert;

pub fn config(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope("/me")
            .service(passkeys::endpoint::passkey_register_options)
            .service(passkeys::endpoint::register_passkey)
            .service(passkeys::endpoint::rename_my_passkey)
            .service(security_alert::endpoint::get_my_security_alert)
            .service(security_alert::endpoint::acknowledge_my_security_alert),
    );
}
