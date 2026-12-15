//! Hand a session over from the Login front to another front.
//!
//! The session cookies are host-only (no `Domain`): the cookies the Login front sets are never
//! sent to the front the agent is sent to after the sign-in. The Login front trades its refresh
//! token for a one-time code, redirects the browser to the receiving front with the code, and the
//! receiving front exchanges the code for a session of its own, then sets its own cookies.

use actix_web::http::StatusCode;
use actix_web::{post, web, HttpRequest, HttpResponse, Responder, ResponseError};
use mairie360_api_lib::redis::redis_interface::Redis;
use mairie360_api_lib::state::AppState;
use serde::{Deserialize, Serialize};

use super::view::{SessionExchangeRequestView, SessionHandoffRequestView, SessionHandoffView};
use crate::client_ip::client_ip;
use crate::emails::AccountEmails;
use crate::endpoints::v1::sessions::refresh::endpoint::{refresh_request, RefreshError};
use crate::endpoints::v1::sessions::refresh::request_view::RefreshRequestView;
use crate::endpoints::v1::sessions::refresh::response_view::RefreshResponseView;
use crate::endpoints::validation::ValidatedJson;
use crate::rate_limit::{ip_key, too_many_requests_response, RateLimits};
use crate::refresh_token;

/// Seconds during which a handoff code can be exchanged.
pub const HANDOFF_CODE_TTL_SECONDS: u64 = 60;

/// Session held for a code: the JWT and the refresh token the rotation has just issued.
#[derive(Serialize, Deserialize)]
struct PendingSession {
    jwt: String,
    refresh_token: String,
}

/// Redis key of a pending session: the code is never stored, only its SHA-256.
fn pending_key(code: &str) -> String {
    format!("session_handoff/{}", refresh_token::hash(code))
}

/// Marker that spends a code: one `SET NX`, so two concurrent exchanges cannot both win.
fn spent_key(code: &str) -> String {
    format!("session_handoff_spent/{}", refresh_token::hash(code))
}

/// Spends `code`: the session it names is returned once, then gone.
async fn take(redis: &Redis, code: &str) -> Result<Option<PendingSession>, ExchangeError> {
    let pending = redis
        .secure_get::<String>(&pending_key(code))
        .await
        .map_err(|_| ExchangeError::SessionStoreUnavailable)?;
    let Some(pending) = pending else {
        return Ok(None);
    };
    if !redis
        .secure_set_ex(&spent_key(code), "1", HANDOFF_CODE_TTL_SECONDS)
        .await
        .map_err(|_| ExchangeError::SessionStoreUnavailable)?
    {
        return Ok(None);
    }
    redis
        .secure_delete(&pending_key(code))
        .await
        .map_err(|_| ExchangeError::SessionStoreUnavailable)?;
    Ok(serde_json::from_str(&pending).ok())
}

async fn spend_budget(limits: Option<&RateLimits>, request: &HttpRequest) -> Result<(), u64> {
    if let Some(limits) = limits {
        limits
            .refresh_per_ip
            .hit(&ip_key(client_ip(request)))
            .await
            .map_err(|refused| refused.retry_after_seconds)?;
    }
    Ok(())
}

/// The `User-Agent` of the request, cut to the length a device description may have.
fn user_agent(request: &HttpRequest) -> String {
    request
        .headers()
        .get(actix_web::http::header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.chars().take(512).collect())
        .unwrap_or_default()
}

#[utoipa::path(
    post,
    path = "/handoff",
    summary = "Hand the session over to another front",
    description = "Trades the refresh token the Login front holds for a one-time code that carries \
                   the session to the front the agent is sent to after the sign-in. The session \
                   cookies are host-only, so the cookies of the Login front never reach that front: \
                   the Login front redirects the browser to the receiving front's handoff route with \
                   the code, and that front exchanges it with `POST /api/v1/auth/session/exchange`.\n\n\
                   **The refresh token is rotated** exactly like `POST /api/v1/sessions/refresh` \
                   (same reuse detection, same `409` for a concurrent renewal): the token sent stops \
                   working, and the Login front must clear its own session cookies. The new JWT and \
                   refresh token are held for the code only.\n\n\
                   The code is single use and lives 60 seconds; only its SHA-256 is stored. No JWT \
                   is needed. Rate limited with the refresh: 60 requests per minute per client \
                   address, `429` beyond.",
    request_body(
        content = SessionHandoffRequestView,
        description = "Refresh token of the session to hand over.",
        example = json!({ "refresh_token": "example-refresh-token" })
    ),
    responses(
        (
            status = 201,
            description = "Code created. Pass it to the receiving front within `expires_in` seconds.",
            body = SessionHandoffView,
            example = json!({ "code": "q1Hn4k8b3C0w9yYb0w3Jt3l1eZ0bQm2r2eY6S7uQ1nI", "expires_in": 60 })
        ),
        (
            status = 400,
            description = "Malformed JSON body, missing `refresh_token`, or a value longer than 512 characters or containing a control character.",
            body = String,
            content_type = "text/plain",
            example = json!("Invalid `refresh_token`: must not contain control characters")
        ),
        (
            status = 401,
            description = "Unknown, revoked or expired refresh token, or a token replaced more than 10 seconds ago, which also revokes its session.",
            body = String,
            content_type = "text/plain",
            example = json!("Session not found")
        ),
        (
            status = 409,
            description = "The refresh token was replaced by a concurrent renewal of the same session less than 10 seconds ago: nothing is changed.",
            body = String,
            content_type = "text/plain",
            example = json!("refresh_superseded")
        ),
        (
            status = 429,
            description = "Too many requests from this client address. The `Retry-After` header gives the number of seconds to wait.",
            body = String,
            content_type = "text/plain",
            headers(("Retry-After" = u64, description = "Seconds to wait before the next request.")),
            example = json!("Too many requests, please try again later.")
        ),
        (
            status = 500,
            description = "Database failure, or the new JWT could not be generated.",
            body = String,
            content_type = "text/plain",
            example = json!("An error occurred while accessing the database.")
        ),
        (
            status = 503,
            description = "The session store (Redis) refused the new JWT or the code. When the code could not be stored the refresh token was already rotated: the agent signs in again.",
            body = String,
            content_type = "text/plain",
            example = json!("The session store is unavailable: the refresh token is unchanged, retry later.")
        )
    ),
    tag = "Auth"
)]
#[post("/session/handoff")]
#[allow(clippy::future_not_send)]
pub async fn session_handoff(
    body: ValidatedJson<SessionHandoffRequestView>,
    state: web::Data<AppState>,
    limits: Option<web::Data<RateLimits>>,
    emails: Option<web::Data<AccountEmails>>,
    request: HttpRequest,
) -> Result<impl Responder, RefreshError> {
    spend_budget(limits.as_ref().map(web::Data::get_ref), &request)
        .await
        .map_err(RefreshError::TooManyRequests)?;
    let view = body.into_inner();
    let device_info = view.device_info().unwrap_or_else(|| user_agent(&request));
    let rotation = RefreshRequestView::from_parts(view.refresh_token().to_owned(), None);
    let (jwt, refresh_token) = refresh_request(
        rotation,
        state.clone(),
        client_ip(&request),
        &device_info,
        emails.as_ref(),
    )
    .await?;

    let code = refresh_token::generate();
    let pending = serde_json::to_string(&PendingSession { jwt, refresh_token })
        .map_err(|_| RefreshError::DatabaseError)?;
    let stored = state
        .get_redis()
        .secure_set_ex(&pending_key(&code), pending, HANDOFF_CODE_TTL_SECONDS)
        .await;
    if !matches!(stored, Ok(true)) {
        tracing::error!("Session handoff: the code could not be stored");
        return Err(RefreshError::SessionStoreUnavailable);
    }
    Ok(HttpResponse::Created().json(SessionHandoffView::new(code, HANDOFF_CODE_TTL_SECONDS)))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExchangeError {
    /// Unknown, expired or already exchanged code.
    InvalidCode,
    TooManyRequests(u64),
    SessionStoreUnavailable,
}

impl std::fmt::Display for ExchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidCode => write!(f, "Unknown, expired or already used code."),
            Self::TooManyRequests(_) => write!(f, "Too many requests, please try again later."),
            Self::SessionStoreUnavailable => {
                write!(f, "The session store is unavailable, retry later.")
            }
        }
    }
}

impl ResponseError for ExchangeError {
    fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidCode => StatusCode::UNAUTHORIZED,
            Self::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::SessionStoreUnavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    fn error_response(&self) -> HttpResponse {
        if let Self::TooManyRequests(retry_after) = self {
            return too_many_requests_response(*retry_after);
        }
        HttpResponse::build(self.status_code())
            .content_type("text/plain; charset=utf-8")
            .body(self.to_string())
    }
}

#[utoipa::path(
    post,
    path = "/exchange",
    summary = "Exchange a handoff code for the session",
    description = "Called by the receiving front (its handoff route, server side) with the code \
                   the Login front passed in the redirect. Answers the session exactly like \
                   `POST /api/v1/sessions/refresh`: the JWT in the `Authorization` header, the \
                   refresh token in the body. The front then sets its own host-only cookies.\n\n\
                   The code works once and for 60 seconds; a second exchange, even concurrent, \
                   answers `401`. No JWT is needed. Rate limited with the refresh: 60 requests per \
                   minute per client address.",
    request_body(
        content = SessionExchangeRequestView,
        description = "Code answered by `POST /api/v1/auth/session/handoff`.",
        example = json!({ "code": "q1Hn4k8b3C0w9yYb0w3Jt3l1eZ0bQm2r2eY6S7uQ1nI" })
    ),
    responses(
        (
            status = 200,
            description = "Session handed over: JWT in the `Authorization` header, refresh token in the body.",
            body = RefreshResponseView,
            headers(("Authorization" = String, description = "Access JWT, prefixed with `Bearer `.")),
            example = json!({ "refresh_token": "example-rotated-refresh-token" })
        ),
        (
            status = 400,
            description = "Malformed JSON body, missing `code`, or a code longer than 512 characters or containing a control character.",
            body = String,
            content_type = "text/plain",
            example = json!("Invalid `code`: must not contain control characters")
        ),
        (
            status = 401,
            description = "Unknown, expired or already exchanged code.",
            body = String,
            content_type = "text/plain",
            example = json!("Unknown, expired or already used code.")
        ),
        (
            status = 429,
            description = "Too many requests from this client address. The `Retry-After` header gives the number of seconds to wait.",
            body = String,
            content_type = "text/plain",
            headers(("Retry-After" = u64, description = "Seconds to wait before the next request.")),
            example = json!("Too many requests, please try again later.")
        ),
        (
            status = 503,
            description = "The session store (Redis) cannot be reached.",
            body = String,
            content_type = "text/plain",
            example = json!("The session store is unavailable, retry later.")
        )
    ),
    tag = "Auth"
)]
#[post("/session/exchange")]
#[allow(clippy::future_not_send)]
pub async fn session_exchange(
    body: ValidatedJson<SessionExchangeRequestView>,
    state: web::Data<AppState>,
    limits: Option<web::Data<RateLimits>>,
    request: HttpRequest,
) -> Result<impl Responder, ExchangeError> {
    spend_budget(limits.as_ref().map(web::Data::get_ref), &request)
        .await
        .map_err(ExchangeError::TooManyRequests)?;
    let pending = take(state.get_redis(), body.0.code())
        .await?
        .ok_or(ExchangeError::InvalidCode)?;
    Ok(HttpResponse::Ok()
        .append_header(("Authorization", format!("Bearer {}", pending.jwt)))
        .json(RefreshResponseView::new(pending.refresh_token)))
}
