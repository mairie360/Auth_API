use crate::endpoints::v1::user::me::doc::MeDoc;
use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(nest(
    (path = "/me", api = MeDoc),
))]
pub struct UserDoc;
