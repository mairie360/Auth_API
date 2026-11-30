use actix_web::{http::Method, test, web, App, HttpResponse};
use auth_api::endpoints::swagger::ApiDoc;
use auth_api::endpoints::{config, public_config};
use mairie360_api_lib::state::AppState;
use mairie360_api_lib::test_setup::queries_setup::get_shared_db;
use utoipa::OpenApi;

// Every operation published in the OpenAPI contract (the one `@mairie360/auth-api-openapi` is
// generated from) must hit a mounted actix route (trailing slashes are not normalised). No JWT is
// needed: a missing route falls on the default service (418), a mounted one fails further down
// (body, token).
#[actix_web::test]
async fn every_published_operation_is_routed() {
    // The guards need an AppState. Without a reachable database the lib retries for 30 s: reuse the
    // shared test database (Redis absent, its failures are silent).
    let (_container, pg_url) = get_shared_db().await;
    let state = AppState::new("redis://127.0.0.1:6379".to_string(), pg_url.clone()).await;
    let app = test::init_service(
        App::new()
            .app_data(web::Data::new(state))
            // Public /api routes (JWT refresh): mounted outside the protected scope, as in main.rs.
            .configure(public_config)
            .service(web::scope("/api").configure(config))
            .default_service(web::to(HttpResponse::ImATeapot)),
    )
    .await;

    let document = serde_json::to_value(ApiDoc::openapi()).expect("serializable OpenAPI contract");
    let paths = document["paths"].as_object().expect("paths");
    let mut unrouted = Vec::new();

    for (template, operations) in paths
        .iter()
        .filter(|(path, _)| path.starts_with("/api/v1/"))
    {
        if template.contains("//") {
            unrouted.push(format!("empty segment in {template}"));
        }
        let uri = template
            .split('/')
            .map(|segment| {
                if segment.starts_with('{') {
                    "1"
                } else {
                    segment
                }
            })
            .collect::<Vec<_>>()
            .join("/");

        for method in operations.as_object().expect("operations").keys() {
            let method = Method::from_bytes(method.to_uppercase().as_bytes()).expect("HTTP method");
            let request = test::TestRequest::default()
                .method(method.clone())
                .uri(&uri)
                .to_request();
            // The guards answer with an error instead of a response.
            let status = match test::try_call_service(&app, request).await {
                Ok(response) => response.status(),
                Err(error) => error.as_response_error().status_code(),
            };
            if status.as_u16() == 418 {
                unrouted.push(format!("{method} {template}"));
            }
        }
    }

    assert!(
        unrouted.is_empty(),
        "published operations without an actix route: {unrouted:?}"
    );
}
