use super::auth::doc::AuthDoc;
use super::sessions::doc::SessionsDoc;
use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(nest(
    (path = "/auth", api = AuthDoc),
    (path = "/sessions", api = SessionsDoc),
))]
pub struct V1Doc;
