pub mod doc;
pub(crate) mod refresh;

use actix_web::web;

/// Full path of the refresh, mounted outside the `/api` scope (see [`public_config`]).
pub const REFRESH_PATH: &str = "/api/v1/sessions/refresh";

/// The refresh is the only `/sessions` route of this API: it signs a new JWT, and only this
/// service holds the signing key. The other session routes belong to the business API.
///
/// It must not go through `JwtMiddleware`: it is used precisely when the JWT has expired, and the
/// middleware rejects any expired JWT on `/api` (only the paths holding `/auth` escape it). This
/// configuration must be registered **before** the `/api` scope: actix picks the first matching
/// resource.
pub fn public_config(cfg: &mut web::ServiceConfig) {
    cfg.service(web::resource(REFRESH_PATH).route(web::post().to(refresh::endpoint::refresh)));
}
