use crate::endpoints::health::HealthDoc;
use crate::endpoints::ready::ReadyDoc;
use crate::endpoints::v1::doc::V1Doc;
use utoipa::openapi::security::{Http, HttpAuthScheme, SecurityScheme};
use utoipa::{Modify, OpenApi};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Auth API — Mairie 360",
        version = "1.0.0",
        description = "\
Authentication API of the **Mairie 360** platform, called directly by the Login front. It signs \
in the agents (password, second factor, passkey), signs the session JWTs every other service \
verifies with the public key, renews them, and handles forgotten passwords and the confirmation \
of a new e-mail address. It also serves the two screens the Login front shows right after a \
sign-in: the passkey proposal and the unusual-activity alert. Accounts, sessions lists, the other \
security settings and administration belong to the business API.

## Authentication

The `/api/v1/auth` routes and the refresh are public: they are the ones that open a session. The \
`/api/v1/user/me` routes need the session JWT in the `Authorization` header. The token is obtained \
from `POST /api/v1/auth/login`, which returns it in the `Authorization` response header \
(`Bearer <jwt>`) together with a refresh token in the body. Send it on every call to the other \
services in the `Authorization` header, and renew it with `POST /api/v1/sessions/refresh`, which \
also **rotates** the refresh token: keep the one it returns, the previous one stops working.

The public authentication routes (login, forgot/reset/force_change_password, refresh) \
are rate limited per client address (and per e-mail address where one is sent): beyond the \
budget they answer `429 Too Many Requests` with a `Retry-After` header.

## Error format

Error responses (`4xx` and `5xx`) have a **`text/plain`** body holding the error message, not a \
JSON object. The only exceptions are documented explicitly per operation (for example the `412` \
of `POST /api/v1/auth/login`, which returns a JSON object). Every response carries \
`X-Content-Type-Options: nosniff`.

Statuses returned across the API, before the handler runs:

| Status | Meaning |
| --- | --- |
| `400` | Malformed body or query string, or a field breaking its validation rules (length, \
format, control characters); the body names the first \
invalid field, e.g. ``Invalid `email`: must be a valid e-mail address``. |
| `401` | Wrong credentials, or an unknown, used or expired token. |
| `500` | Database, Redis or external service failure. |
",
        contact(
            name = "Mairie 360 team",
            url = "https://github.com/mairie360"
        ),
        license(
            name = "Proprietary",
            identifier = "LicenseRef-mairie360-proprietary"
        )
    ),
    servers(
        (url = "http://localhost:3007", description = "Local development (cargo run)"),
        (url = "http://development.mairie360.fr", description = "Development Docker stack (nginx)")
    ),
    tags(
        (name = "Auth", description = "Sign-in (password, second factor, passkey), mandatory enrolment, password lifecycle (forgotten password, reset, forced change at first connection), logout and confirmation of a new e-mail address. Accounts are created by administrators only, through the business API."),
        (name = "Sessions", description = "Renewal of the session JWT. The other session routes belong to the business API."),
        (name = "Users", description = "Passkey the signed-in agent registers when the Login front proposes it after a password sign-in. The rest of the profile belongs to the business API."),
        (name = "User", description = "Unusual-activity alert the signed-in agent reads and acknowledges on the Login front."),
        (name = "Service", description = "Unauthenticated technical probes, used by Docker and Kubernetes.")
    ),
    nest(
        (path = "/api/v1", api = V1Doc),
        (path = "/", api = HealthDoc),
        (path = "/", api = ReadyDoc),
    ),
    modifiers(&SecurityAddon)
)]
pub struct ApiDoc;

/// Environment variable serving Swagger UI and `/api-docs/openapi.json` when `true` (or `1`).
pub const SWAGGER_ENABLED_ENV: &str = "SWAGGER_ENABLED";

/// Whether Swagger UI and the spec are served (MAIR-424), given a variable lookup.
///
/// Off unless [`SWAGGER_ENABLED_ENV`] says otherwise: a production deployment does not publish
/// its full contract to whoever reaches it. The dev, ZAP and k6 stacks turn it on; the published
/// contract (`@mairie360/auth-api-openapi`) is built from `cargo open_api`, not from this route.
#[must_use]
pub fn is_swagger_enabled(lookup: impl Fn(&str) -> Option<String>) -> bool {
    lookup(SWAGGER_ENABLED_ENV).is_some_and(|value| {
        let value = value.trim();
        value == "1" || value.eq_ignore_ascii_case("true")
    })
}

struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.as_mut().unwrap();
        components.add_security_scheme(
            "jwt",
            SecurityScheme::Http(
                Http::builder()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .description(Some(
                        "JWT obtained from `POST /api/v1/auth/login` (`Authorization` response \
                         header), then renewed through `POST /api/v1/sessions/refresh`.",
                    ))
                    .build(),
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::is_swagger_enabled;

    #[test]
    fn swagger_is_off_unless_enabled() {
        assert!(!is_swagger_enabled(|_| None));
        assert!(!is_swagger_enabled(|_| Some("false".to_string())));
        assert!(!is_swagger_enabled(|_| Some("yes".to_string())));
        assert!(is_swagger_enabled(|_| Some("true".to_string())));
        assert!(is_swagger_enabled(|_| Some(" TRUE ".to_string())));
        assert!(is_swagger_enabled(|_| Some("1".to_string())));
    }
}
