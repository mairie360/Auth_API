//! Callers of the internal routes in tests: the service secret and requests carrying it.

use actix_web::{test, web};
use auth_api::endpoints::internal::guard::{InternalToken, INTERNAL_TOKEN_HEADER};
use serde_json::Value;

/// Service secret of the test applications.
pub const SERVICE_SECRET: &str = "test-service-secret-0123456789abcdef";

/// App data of `main.rs` when `INTERNAL_API_TOKEN` is set.
pub fn internal_token() -> web::Data<InternalToken> {
    web::Data::new(InternalToken::new(SERVICE_SECRET).unwrap())
}

/// `POST` on an internal route, as the business API sends it.
pub fn internal_post(path: &str, body: &Value) -> test::TestRequest {
    test::TestRequest::post()
        .uri(&format!("/internal/v1{path}"))
        .insert_header((INTERNAL_TOKEN_HEADER, SERVICE_SECRET))
        .set_json(body)
}
