//! MAIR-1237: the authentication routes left Core for this API without changing their contract.
//!
//! `tests/fixtures/core_auth_contract.json` is what Core published for them when they moved (paths,
//! methods, `operationId`s, parameters, request and response schemas; the texts are left out). The
//! Login front and the generated clients are built on that contract: an operation renamed, a field
//! dropped or a status no longer documented fails here.

use auth_api::endpoints::internal::InternalDoc;
use auth_api::endpoints::swagger::ApiDoc;
use serde_json::{Map, Value};
use utoipa::OpenApi;

/// Routes of the signed-in agent the Login front calls right after a sign-in (MAIR-1238).
const AFTER_SIGN_IN_PATHS: [&str; 5] = [
    "/api/v1/user/me/passkeys/",
    "/api/v1/user/me/passkeys/options/",
    "/api/v1/user/me/passkeys/{id}/",
    "/api/v1/user/me/security-alert/",
    "/api/v1/user/me/security-alert/{alertId}/acknowledge/",
];

const HTTP_METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// The same document without its texts: descriptions, summaries and examples may be reworded.
fn without_texts(value: &Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(
            map.iter()
                .filter(|(key, _)| {
                    !["description", "summary", "example", "examples"].contains(&key.as_str())
                })
                .map(|(key, value)| (key.clone(), without_texts(value)))
                .collect::<Map<_, _>>(),
        ),
        Value::Array(items) => Value::Array(items.iter().map(without_texts).collect()),
        other => other.clone(),
    }
}

fn published() -> Value {
    without_texts(&serde_json::to_value(ApiDoc::openapi()).unwrap())
}

fn core_contract() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/core_auth_contract.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn mair_1237_every_moved_operation_keeps_the_contract_it_had_in_core() {
    let published = published();
    let core = core_contract();
    let mut operations = 0;
    for (path, methods) in core["paths"].as_object().unwrap() {
        for (method, expected) in methods.as_object().unwrap() {
            assert_eq!(
                &published["paths"][path][method], expected,
                "{method} {path} differs from the contract Core published"
            );
            operations += 1;
        }
    }
    assert_eq!(operations, 22, "the fixture lists every moved operation");
    for (name, expected) in core["schemas"].as_object().unwrap() {
        assert_eq!(
            &published["components"]["schemas"][name], expected,
            "schema {name} differs from the contract Core published"
        );
    }
}

#[test]
fn mair_1237_the_contract_holds_only_the_authentication_routes() {
    let published = published();
    let core = core_contract();
    for (path, methods) in published["paths"].as_object().unwrap() {
        if !path.starts_with("/api/") {
            assert!(["/health", "/ready"].contains(&path.as_str()), "{path}");
            continue;
        }
        let after_sign_in = AFTER_SIGN_IN_PATHS.contains(&path.as_str());
        assert!(
            path.starts_with("/api/v1/auth/")
                || path == "/api/v1/sessions/refresh"
                || after_sign_in,
            "{path} is not an authentication route: it belongs to the business API"
        );
        for method in methods
            .as_object()
            .unwrap()
            .keys()
            .filter(|key| HTTP_METHODS.contains(&key.as_str()))
        {
            assert!(
                core["paths"][path].get(method).is_some(),
                "{method} {path} is not in the contract Core published: add it to the fixture on purpose"
            );
            if after_sign_in {
                continue;
            }
            // The routes that open a session cannot require one.
            assert!(
                methods[method].get("security").is_none(),
                "{method} {path} must stay public"
            );
        }
    }
}

/// MAIR-1238: the two screens the Login front shows right after a sign-in (passkey proposal,
/// unusual-activity alert) are served here too, so that the front has a single upstream. They are
/// the only operations behind the session JWT, and nothing else of `/user` is published.
#[test]
fn mair_1238_only_the_screens_shown_after_sign_in_require_the_session() {
    let published = published();
    let mut secured = Vec::new();
    for (path, methods) in published["paths"].as_object().unwrap() {
        for (method, operation) in methods.as_object().unwrap() {
            if !HTTP_METHODS.contains(&method.as_str()) {
                continue;
            }
            if let Some(security) = operation.get("security") {
                assert_eq!(
                    security,
                    &serde_json::json!([{ "jwt": [] }]),
                    "{method} {path}"
                );
                assert!(
                    operation["responses"].get("401").is_some(),
                    "{method} {path} documents the refusal of a missing or revoked session"
                );
                secured.push(format!("{method} {path}"));
            }
        }
    }
    // The order of the paths in the document is not part of the contract.
    secured.sort();
    assert_eq!(
        secured,
        [
            "get /api/v1/user/me/security-alert/",
            "patch /api/v1/user/me/passkeys/{id}/",
            "post /api/v1/user/me/passkeys/",
            "post /api/v1/user/me/passkeys/options/",
            "post /api/v1/user/me/security-alert/{alertId}/acknowledge/",
        ]
    );
}

#[test]
fn mair_1237_the_internal_routes_are_left_out_of_the_published_contract() {
    let published = serde_json::to_value(ApiDoc::openapi()).unwrap();
    let text = published.to_string();
    assert!(
        !text.contains("/internal/"),
        "an internal path is published"
    );
    assert!(
        !text.contains("X-Internal-Token"),
        "the service secret header is published"
    );

    // They are documented apart, each with its 401 and 503.
    let internal = serde_json::to_value(InternalDoc::openapi()).unwrap();
    let paths = internal["paths"].as_object().unwrap();
    assert_eq!(
        paths.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "/invitations",
            "/passwords/hash",
            "/passwords/reused",
            "/passwords/verify"
        ]
    );
    for (path, methods) in paths {
        let responses = methods["post"]["responses"].as_object().unwrap();
        for status in ["401", "503"] {
            assert!(responses.contains_key(status), "{path} documents {status}");
        }
    }
}
