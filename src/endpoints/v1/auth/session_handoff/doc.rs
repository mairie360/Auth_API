use crate::endpoints::v1::auth::session_handoff::endpoint;
use utoipa::OpenApi;

#[derive(OpenApi)]
#[openapi(
    paths(endpoint::session_handoff, endpoint::session_exchange),
    components(schemas(
        super::view::SessionHandoffRequestView,
        super::view::SessionHandoffView,
        super::view::SessionExchangeRequestView
    ))
)]
pub struct SessionHandoffDoc;
