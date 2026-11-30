use super::refresh::doc::RefreshDoc;
use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(nest(
    (path = "/", api = RefreshDoc),
))]
pub struct SessionsDoc;
