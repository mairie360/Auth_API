//! The two screens the Login front shows right after a sign-in, served here so that the front has
//! this API as its single upstream: the passkey proposal and the unusual-activity alert. Every
//! other `/user` route belongs to the business API.

pub mod doc;
pub mod me;

use actix_web::web;

pub fn config(cfg: &mut web::ServiceConfig) {
    cfg.service(web::scope("/user").configure(me::config));
}
