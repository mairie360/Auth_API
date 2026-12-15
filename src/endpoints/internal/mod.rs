//! Routes for the other services of the platform, under `/internal/v1`.
//!
//! The business API keeps the accounts but no authentication code: it asks this API to hash or
//! check a password, to tell whether a new password was used recently, and to invite an account.
//! The routes are guarded by a service secret ([`guard`]), are not routed by the ingress and are
//! left out of the published contract ([`InternalDoc`] documents them on their own).

pub mod endpoint;
pub mod guard;
pub mod view;

use actix_web::middleware::from_fn;
use actix_web::web;
use utoipa::OpenApi;

/// Prefix of the internal routes.
pub const INTERNAL_PREFIX: &str = "/internal/v1";

pub fn config(cfg: &mut web::ServiceConfig) {
    cfg.service(
        web::scope(INTERNAL_PREFIX)
            .wrap(from_fn(guard::internal_guard))
            .service(endpoint::hash_password)
            .service(endpoint::verify_password)
            .service(endpoint::reused_password)
            .service(endpoint::invite),
    );
}

/// The internal routes, documented apart from the published contract.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Auth API — internal routes",
        version = "1.0.0",
        description = "Routes the business API calls with the service secret. They are not part \
                       of the published contract and never reachable from outside the cluster."
    ),
    paths(
        endpoint::hash_password,
        endpoint::verify_password,
        endpoint::reused_password,
        endpoint::invite
    ),
    tags((name = "Internal", description = "Service-to-service routes, guarded by a shared secret."))
)]
pub struct InternalDoc;
