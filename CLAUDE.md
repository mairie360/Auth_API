# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Authentication API of the **mairie360** platform: an Actix-web REST API (Rust, edition 2021) called
directly by the Login front, without a BFF. It signs the agents in (password, second factor,
passkey), signs the session JWTs every other service verifies, renews them, and handles forgotten
passwords and the confirmation of a new e-mail address. It was split out of `Core_API`: the routes
kept their paths, `operationId`s and contract.

Most cross-cutting infrastructure (DB pool, Redis helpers, JWT signing and verification, env var
loading, test scaffolding) lives in the external crate `mairie360_api_lib`, whose source is the
sibling repo `../API_lib`. When a type/function isn't defined in this repo, look there.

### What belongs here, what belongs to the business API

| Here | Business API (`Core_API`, then the single API) |
| --- | --- |
| every `/api/v1/auth/*` route: `login`, `login/2fa`, `passkey`, `passkey/options`, `passkey/setup`, `passkey/setup/options`, `2fa/setup`, `2fa/confirm`, `forgot_password`, `reset_password`, `force_change_password`, `logout`, `confirm_email`, `jwks`, `session/handoff`, `session/exchange` | accounts, directory, roles, groups, resource access, search |
| `POST /api/v1/sessions/refresh` (it signs a new JWT) | the other `/sessions/*` routes (list, history, logout by JWT, revoke, report) |
| the two screens the Login front shows right after a sign-in, behind the session JWT: the passkey proposal (`POST /api/v1/user/me/passkeys/options/`, `POST /api/v1/user/me/passkeys/`, `PATCH /api/v1/user/me/passkeys/{id}/`) and the unusual-activity alert (`GET /api/v1/user/me/security-alert/`, `POST /api/v1/user/me/security-alert/{alertId}/acknowledge/`) | the other account security routes (`/user/me/2fa`, list and deletion of the passkeys, `/user/me/password`) and the administration security routes (policy, alerts, sessions and second factor of an agent). Core still serves its own copy of the five routes on the left |
| the internal routes `/internal/v1/*` | |

This API is the only service holding `JWT_PRIVATE_KEY`. It creates no account. Every `/auth` route
and the refresh are public (they open the session) and rate limited; the five `/user/me` routes are
the only `jwt`-secured operations: the Login front has this API as its single upstream, so what it
calls with the session it has just opened is served here (`src/endpoints/v1/user/me/`, the
registration shares `enrolment::passkey` with the mandatory enrolment).
`tests/mair_1237_contract_parity.rs` fails when a published operation is not one of the routes above,
when a route other than those five declares a `security`, or when one differs from the contract Core published for it
(`tests/fixtures/core_auth_contract.json`: paths, methods, `operationId`s, parameters, request and
response schemas; texts are left out). Change that fixture only on purpose: the Login front and the
generated clients are built on it.

### State shared with the business API

Both services work on the same Postgres database and the same Redis:

- **Postgres role**: this API connects as `auth_api` (`DB_USER`), its own role in Database's
  `api_roles.sql`. It only reaches accounts, sessions and second factors, column by column
  (`users`: reads the credentials and state of a sign-in, updates `password`, `first_connect` and
  `email` only), and no business table, no account management, no `check_access()`. A new query
  needs its grant in the `auth_api` section of Database's `api_grants.sql` first; a `SET` must name
  only the columns it changes (`set_email`). `tests/queries/db_role.rs` pins the perimeter. The
  business API of the test stacks (`core`) keeps its own role.
- **Redis keys**: the lib prefixes them with the role (`REDIS_KEY_PREFIX` or the username of
  `REDIS_URL`). This API must use the same prefix as the business API, because they hand tokens to
  each other: the e-mail change request (`src/email_change.rs`: the business API records it with
  `publish` after `PATCH /user/me/`, `POST /auth/confirm_email` spends it with `take`), the
  invitation and forgot-password tokens (`<token>/forgot_password_email`), the first-connection
  token, the session state (`session:<sid>`) and the revocation list (`revoked:<sid>`).
- **Sessions**: `sessions` rows are written here (sign-in, refresh, `auth/logout`) and by the
  business API (revocations). Both publish revoked sessions with the lib's
  `jwt_manager::publish_revoked_sessions` (wrapped by `session_revocation::publish_revoked_sessions`,
  MAIR-1292): each write is retried with a growing pause, then logged `[CRITICAL]`. The `active` state the
  lib caches after a database check lives 60 s at most, so a revocation lost by Redis is ignored for a
  minute at most. `JWT_REQUIRE_SESSION` (JWTs without `sid` refused) is set by Deploiment in staging and prod.
- **Second factor and passkeys**: `user_totp`, `user_backup_codes`, `user_passkeys` and
  `two_factor_policy` are read here to sign in and written here only by the mandatory enrolment
  (`/auth/2fa/*`, `/auth/passkey/setup*`, shared code in `src/endpoints/v1/auth/enrolment/`). The
  business API writes them for a signed-in agent and needs the same `TOTP_ENCRYPTION_KEY` and
  `WEBAUTHN_RP_*`.
- **Directory cache**: `POST /auth/confirm_email` writes `users.email` without bumping the directory
  read cache of the business API (another process): the directory shows the new address after its
  TTL (60 s).

### Internal routes

`src/endpoints/internal/` serves what the business API needs from authentication instead of
embedding the code:

- `POST /internal/v1/passwords/hash {password, first_name?, last_name?}` applies the password
  policy (12 characters, not a common password, not containing the first or last name given) and
  answers the argon2id hash to store (`400` naming the rule otherwise);
- `POST /internal/v1/passwords/verify {user_id, password}` answers `{valid}` (`false` for an account
  without a password, `404` for an unknown or archived account); the caller keeps its own rate limit;
- `POST /internal/v1/passwords/reused {user_id, password}` answers `{reused}`: whether the
  password is the current one or one of the five previous ones (`password_history`, MAIR-1416);
  the business API refuses its voluntary change with the same `409 password_reused` (`404` for an
  unknown or archived account);
- `POST /internal/v1/invitations {user_id}` e-mails the invitation of the account (`204`, `404`
  unknown or archived, `502` when the e-mail is refused: no token is left behind, call again).

They are mounted outside `/api`, behind `internal::guard::internal_guard`: the caller presents
`INTERNAL_API_TOKEN` (at least 32 characters, `openssl rand -hex 32`) in the `X-Internal-Token`
header, compared in constant time (`401` otherwise). Without the variable the routes answer `503`
and `main` still starts; a secret that is too short refuses to start. They must never be routed by
the ingress, and they are left out of `ApiDoc` (the published contract, which the Login front
proxies): `internal::InternalDoc` documents them apart. A new internal route goes in that scope, in
`InternalDoc`, in `tests/endpoints/mair_1237_internal_routes.rs` and in the newman folder
"Internal routes of the business API".

## Commands

Aliases are defined in `.cargo/config.toml`:

```bash
cargo lint_check   # fmt --all -- --check
cargo lint_fix     # fmt --all
cargo check_code   # clippy with the pedantic / nursery groups (stricter than CI)
cargo open_api     # runs examples/generate_openapi.rs, prints the OpenAPI JSON (redirect to openapi.json)
```

CI lints with `cargo fmt --all -- --check` and `cargo clippy -- -D warnings`.

Build/run:

```bash
cargo build
cargo build --release
source ./stack_secrets.sh && docker compose up --build --watch   # postgres, liquibase, redis, auth (hot reload), fake-resend, nginx
```

Probes: `GET /health` is the liveness probe (the process answers), `GET /ready` the readiness probe
(Postgres `SELECT 1` and a Redis round trip, 2 s each, `503 Not ready: <deps>` otherwise). Both live
at the root only, not under `/api`. At startup `main` waits for Postgres up to
`DB_STARTUP_TIMEOUT_SECONDS` (default 60) and exits with an error if it never answers. The compose
stacks wait on `/ready`; the chart's readiness probe must point at it too.

The API requires `HOST`, `PORT` (dev convention: `3007`; the compose stacks use `3000` on their own
network), `REDIS_URL`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`, `DB_PORT`, `DB_NAME` and `JWT_TIMEOUT`
— all fetched with `get_critical_env_var` (panics on missing var) — plus the session keys and the
e-mail variables below, see `docker-compose.yml` for the dev values. The Postgres URL is assembled
by `database::pg_url::build_pg_url`, which percent-encodes user, password and database name.

Session keys: `JWT_PRIVATE_KEY` (Ed25519 PKCS#8 PEM, `openssl genpkey -algorithm ed25519`) +
`JWT_PUBLIC_KEY` (its public key, `openssl pkey -pubout`; a second `PUBLIC KEY` block during a
rotation) make this API sign `EdDSA` JWTs with `kid`, `iss` `mairie360-core` (the lib's
`SESSION_JWT_ISSUER`, unchanged so that issued tokens and the other services keep working) and `aud`
`mairie360`; the other APIs and BFFs only get `JWT_PUBLIC_KEY`. Signing and verification are the
lib's (`session_jwt.rs` delegates to `mairie360_api_lib::jwt_manager`). `GET /api/v1/auth/jwks`
publishes the public keys (informational: nothing fetches it at runtime).

WebAuthn: `WEBAUTHN_RP_ID` + `WEBAUTHN_RP_ORIGIN` enable passkeys (see "Passkeys" below).

Second factor key: `TOTP_ENCRYPTION_KEY` (base64 of 32 bytes, `openssl rand -base64 32`) opens the
TOTP secrets sealed with AES-256-GCM in `user_totp`. Without it an account that has a factor cannot
log in (`503`, never a session without the factor). It must be the key of the business API.

E-mails (`src/emails/`): every e-mail is a **published Resend template** filled in here, never a
body written in the code (`emails::AccountEmails`, app data built by `main`, which refuses to start
without it). The sender is always `no-reply@<EMAIL_DOMAIN>`. Variables: `RESEND_API_KEY`,
`EMAIL_DOMAIN`, `PUBLIC_URL` (login front), optional `EMAIL_SENDER_NAME`, `MAIRIE_NAME` and
`ADMIN_PUBLIC_URL`. Templates used: `account-password-reset`, `account-invitation`,
`account-email-changed`, `account-login-alert`, `account-passkey-changed`, `account-session-alert`
and `admin-session-alert` (a refresh token used again queues an alert, delivered right away and by
the sweep `session_alerts::spawn_sweeper`, which claims rows with `SKIP LOCKED`: the business API
may run the same sweep). The compose stacks run a fake Resend (WireMock, `tests/fake-resend/`)
reached through `RESEND_BASE_URL`. Resend inserts the variables unescaped in the HTML: `AccountEmails::send`,
the only way out for every e-mail, removes `<` and `>` from all of them (`emails::plain_text`, MAIR-1511;
the business API has the same wrapper). They are never escaped, a variable may also be in the subject.

## Tests

```bash
cargo test                                   # all tests (needs Docker: Postgres and Redis testcontainers)
cargo test --test mair_1237_contract_parity  # contract tests, no Docker
```

The handler tests (`tests/endpoints/`) run the real routes on a database of their own (see
"Integration tests need Docker" below). Three things are specific to this repo:

- **Fixtures instead of the business routes.** The accounts are inserted in SQL
  (`tests/common/users.rs`, or a local `create_account`); the query views of the business API a
  test needs live in `tests/common/fixtures/`; a second factor is enrolled with
  `enrolment::two_factor::{start_enrolment, confirm_enrolment}`, a passkey registered with
  `enrolment::passkey::{start_registration, finish_registration}`, the policy written in SQL, an
  e-mail change recorded with `email_change::publish`.
- **A probe route for the JWT guards.** The tests that check
  what a session JWT is worth (refused after a logout, after a refresh replaced it, when forged)
  mount `GET /api/v1/probe` behind `JwtMiddleware` + `session_guard`, the guards every other
  service uses.
- **The internal routes** are called with `tests/common/internal.rs` (`internal_post`,
  `internal_token`).

End-to-end tests (staging gates and nightly rehearsal, need Docker + GHCR pull access):

```bash
./integration_test.sh    # docker-compose-integration.yml: full stack + newman replaying tests/postman/collection.json
./security_test.sh       # docker-compose-security.yml: full stack + ZAP scan of /api-docs/openapi.json, per module
./performance_test.sh    # docker-compose-performance.yml: full stack + k6 (load-test.js), per module
```

**Modules of the ZAP and k6 gates (MAIR-1406).** `tests/modules.json` gives every path of the
contract to one module (longest path prefix wins): `login` (probes, JWKS, password sign-in and its
lifecycle, logout, e-mail confirmation), `2fa` (`/auth/2fa/*`, `/auth/login/2fa`), `passkeys`
(`/auth/passkey*`, `/user/me/passkeys/*`) and `sessions` (`/sessions/refresh`,
`/user/me/security-alert/*`). Both scripts run the modules one after the other, each on a fresh stack
(`down -v` before and after), and name the failed ones; `TEST_MODULES` (comma- or space-separated,
empty or `all` = every module) picks some, `TEST_MODULES_DRY_RUN=1` prints the selection and stops.
The ZAP container narrows the served spec to `ZAP_MODULE` (`tests/zap/scan_module.sh` +
`module_spec.py`) and `load-test.js` narrows its spec, handlers and scenarios to `K6_MODULE`, so the
coverage gates check only that module's operations. `scripts/test-modules.sh <zap|k6>` prints the
list for the matrix of CICD's `promote-staging.yml`; it, `scripts/modules.sh` (the `TEST_MODULES`
parser) and the two containers all read `tests/modules.json`. **A new route group = a prefix in
`tests/modules.json`**: `tests/mair_1406_test_modules.rs` fails when a path belongs to no module, a
module owns nothing or a prefix is stale. The `/internal/v1` routes are not in the served spec
(`InternalDoc`), so no ZAP or k6 module covers them; newman does.

The service under test in these stacks is `image: ${IMAGE_REF}` (no `build:` block). CI sets
`IMAGE_REF` to the published `ghcr.io/mairie360/auth-api:dev-<sha>` image; when it is empty the
scripts build `auth-api:local` from `development.Dockerfile` first. That image is distroless, so
readiness is an `auth-ready` sidecar polling `/ready`.

The integration, performance and GDPR stacks also run **`core`**, the published
`ghcr.io/mairie360/core-api:${UPSTREAM_TAG:-dev}` image, on the same database and Redis: it stands
for the business API. The collection, `load-test.js` and the GDPR journey create and archive their
accounts, enrol second factors and write the policy through it (`coreUrl` / `CORE_URL` / `target:
core`), then exercise this API. That image still carries its own copy of the authentication
routes, which nothing here calls; replace it by the single API once it exists.

`stack_secrets.sh` (sourced by the `*_test.sh` scripts) gives each run a random Ed25519 key pair, a
`TOTP_ENCRYPTION_KEY`, an `INTERNAL_API_TOKEN` and signs `ADMIN_JWT` (`sub=1`, `role=admin`, 4 h):
no key or token is committed, and the compose files refuse to start without them. The newman
sandbox cannot sign Ed25519, so the integration stack runs a test-only signer (`jwt-signer`,
`tests/postman/jwt-signer.js`) for the JWTs the collection forges (`jwtSignerUrl`).

Newman collection (`tests/postman/collection.json`, variables in `environment.json`): for **every
operation of the spec**, its success case and one case per documented `400` / `401` / `403` / `404`
/ `409` / `412`, chained in journeys. Its collection-level scripts load `/api-docs/openapi.json`
once (the stack sets `SWAGGER_ENABLED=true`), check every answer of the API under test against it
(the requests sent to `coreUrl` and the `/internal/` routes are left out), and the last request
`OpenAPI coverage` fails when an operation or a documented status was never answered, or when an
entry of `openapi_coverage_exceptions` is no longer needed. The public routes are rate limited per
address: each request announces its own documentation address in `X-Forwarded-For` (newman sits on
the trusted docker network), and the collection must be replayed on a fresh stack.

`load-test.js` is built on the shared coverage module of mairie360/CICD (`tests/k6/coverage.js`):
one handler per operation of the served spec, k6 aborts at init otherwise
(`tests/k6_coverage_test.rs` checks it without Docker). `reads` covers the probes and the JWKS,
`writes` the sign-in flows on throwaway accounts, `policy` (alone, at the end) the routes that
depend on the two-factor policy, `login_rush` the morning rush. **Adding an endpoint = adding its
handler in `load-test.js`** and its cases in the collection.

`tests/routing_test.rs` checks that every `/api/v1` operation published by `ApiDoc` hits a mounted
actix route; `tests/operation_ids_test.rs` fails when two operations share a client name (orval
names the generated functions after the `operationId`).

GDPR: `gdpr-marker.yaml` (marker journey, `gdpr_marker_test.sh`) and `gdpr-simulation.yaml`
(`gdpr_simulation_test.sh`) play the sign-in flows with unique values, then search the logs of
every container for them. The PR checklist (`.github/workflows/gdpr-pr.yml`) needs the "Personal
data" section of the PR description answered.

## Architecture

### Skeleton served by the lib (MAIR-1245)

The template code this API shared with the business API now lives in `mairie360_api_lib`, and the
modules below are thin re-exports kept so that call sites and tests do not change:
`endpoints::headers::default_headers` (lib `headers`), `endpoints::db_error::{classify, log,
DbFailure}` (lib `database::db_failure`), `database::ids` (lib `db_interface::id_*`),
`passwords::{hash, verify}` (lib `password::{hash_password_async, verify_password_async}`),
`client_ip` (lib `security::client_ip`), `database::pg_url::build_pg_url`,
`endpoints::ready::PingQueryView` and the generic part of `endpoints::validation` (error, trait,
extractors, label / description / opaque / length / control checks). A change to one of them goes
to API_lib; only this API's own rules (e-mail, phone, password policy) stay in
`endpoints::validation`.

### Two parallel trees: `database/` and `endpoints/v1/`

Business logic is split into two mirrored trees under `src/`, one per resource/action:

- `src/database/<domain>/<action>/` — the DB access layer, one folder per query:
  - `mod.rs` — re-exports the view types (`pub use view::…`)
  - `view.rs` — a `*QueryView` implementing `mairie360_api_lib::database::db_interface::ApiRequestDto`:
    `query_sql()` returns the SQL with `$n` placeholders, `query_params()` the bound `QueryParam`s
    (ids go through `crate::database::ids::id_to_sql` for INT4 columns, which saturates at
    `i32::MAX`, and `id_to_sql_i64` for INT8 ones, e.g. `RemoveAccessQueryView`). Two separate cache
    mechanisms: `cache_key` / `cache_ttl` cache this view's own result in `SmartDatabase`, while
    `invalidated_read_caches` bumps the namespaces of the lib's `ReadCache` (`cached(&key, …)`)
    after a write; one never invalidates the other. A `*QueryResultView` (`serde::Deserialize`)
    for the row, usually read as one JSON object (`SELECT row_to_json(t) FROM (…) t`).
  There is no per-query `query.rs` any more: the views are executed by the lib's `SmartDatabase`.

- `src/endpoints/v1/<domain>/<action>/` — the HTTP layer, same triad idea:
  - `endpoint.rs` — the actix handler (`#[get]`/`#[post]`/etc + `#[utoipa::path]`), an `*Error` enum
    implementing `ResponseError` for domain-specific failure→status mapping, and the handler logic that calls
    a `database::` view through `state.get_smart_db()` (`fetch_one` / `fetch_all` / `fetch_scalar` /
    `execute`, `begin()` for a transaction) where `state: web::Data<AppState>`
  - `view.rs` — request/response DTOs (`serde` + `utoipa::ToSchema`)
  - `doc.rs` — a `#[derive(OpenApi)]` struct listing that endpoint's paths/schemas, aggregated upward into a
    per-domain doc, ultimately into `endpoints::swagger::ApiDoc`

Request bodies and query strings are extracted with `endpoints::validation::{ValidatedJson, ValidatedQuery}`
instead of `web::Json` / `web::Query`: the view implements `Validate` (length matching the Postgres column, no
control character, e-mail / phone format; `<` and `>` are accepted) and an invalid value answers
`400` naming the field before the handler runs. Document the rules in the view's `#[schema]` and the handler's
`400` response.

When adding a new endpoint, follow an existing sibling (e.g. `src/endpoints/v1/auth/login/` +
`src/database/auth/login/`) rather than inventing a new shape.

### Routing

`main.rs` mounts `/health` and `/ready` unauthenticated, Swagger UI + `/api-docs/openapi.json` only
when `SWAGGER_ENABLED=true` (set in the dev and test stacks, never in production), the internal
routes (`endpoints::internal::config`, behind their own guard), `public_config` (the refresh, which
must not go through `JwtMiddleware`: it is used when the JWT has expired) and `endpoints::config()`
under `/api`, wrapped in `mairie360_api_lib::security::JwtMiddleware` and `session_guard`. Every
`/api/v1/auth/*` path is a public path of the middleware (`is_public_path`); the guards protect the
`/api/v1/user/me/*` routes and stay a safety net for any route added outside `/auth`.

### State, DB and Redis

`AppState` (`mairie360_api_lib::state`) is built once in `main.rs` from `REDIS_URL` and the Postgres URL
(`database::pg_url`) and shared via `web::Data`. `state.get_smart_db()` is the only way to the database: a
`SmartDatabase` around the lib's `sqlx` pool (sized by the `DB_POOL_*` variables, see "Postgres pool
settings") that runs `ApiRequestDto` views, maps errors to `DbError` (`ApiLibError::Database`) and keeps the
directory read cache. `state.get_redis()` gives the Redis client (session revocation list, readiness probe,
the realm console's single-use links).

`sqlx` is a direct dependency only to read the SQLSTATE of a `DbError::Sqlx` (same version as the lib, no
default features); the tests enable its Postgres driver. `tokio-postgres` is still listed in `Cargo.toml`
but no source file uses it.

### Database errors and logs

Never `map_err(|_| …)` a database error. `endpoints::db_error::log("<what the handler was doing>", &e)`
logs it through `tracing` and returns its `DbFailure`: `Conflict` (unique constraint → `409`), `NotFound` (no row
or foreign key → `404`), `Invalid` (SQLSTATE `22xxx` / `23xxx` → `400`), `Unavailable` (pool down → `503`),
`Internal` (anything else → `500`). Map the kinds the endpoint documents, answer the others with its generic `500`,
and never send the Postgres message to the client. Logs go through `tracing` (`tracing::error!` / `warn!`, no
`eprintln!` outside `src/bin/`): the lib's `init_telemetry("auth-api")` always installs the stdout layer
(filtered by `RUST_LOG`, default `info`), with the OTLP export on top when it is enabled.

### Multi-statement writes

A handler that checks then writes, or writes several rows, runs them in one transaction
(`state.get_smart_db().begin()`, committed explicitly; dropping it rolls back) or in one CTE
statement. The first read of a transaction locks what the checks depend on (`LockRoleQueryView`,
`IsUserActiveQueryView::locked`, `FOR UPDATE OF ac` in `GetAccessEntryQueryView`). Password changes
revoke the sessions in the same transaction through `session_revocation::revoke_all_user_sessions_in`
and publish them to Redis only after the commit. `tests/endpoints/transactions.rs` checks the rollbacks.

### Second factor

TOTP (RFC 6238, SHA-1, 6 digits, 30 s, ±1 step) plus 10 single-use backup codes, all in `second_factor.rs`
(primitives, no I/O), `two_factor.rs` (service: verification, anti-replay by `user_totp.last_used_step` spent
with an atomic `UPDATE … RETURNING`, backup codes stored as Argon2 hashes) and `database/second_factor.rs`
(query views). Routes: `/user/me/2fa/` (status, `setup`, `confirm`, `disable`, `backup-codes`), `POST
/auth/login/2fa` and the administrator reset `DELETE /admin/users/{userId}/2fa` (revokes the sessions, `AUDIT`
log line). A password login on a protected account answers `202 {"status":"2fa_required","token"}` with **no
session**; the token lives in Redis (`2fa_login/<token>`, 5 minutes, burnt after 5 wrong codes) and opens no
route. Each attempt is claimed **before** the code is checked (`two_factor::claim_login_attempt` /
`claim_setup_attempt`, MAIR-1290): one atomic counter `2fa_attempts/<token>` (`2fa_setup_attempts/<token>`) living
as long as the token, so concurrent requests on one token never get more than five codes checked; `PendingLogin.failures`
stays 0 (kept so a replica of the previous release can still read the token). `reset_password` goes through the same second step: owning the mailbox is not a second factor.
Redis `secure_set_ex` only writes an absent key (`SET NX`); use `set_ex` to overwrite.

Races of the second factor, each pinned by a `mair_805_*` test of `tests/endpoints/second_factor.rs`:
the login token carries its absolute `expires_at` (the attempt counter only lives for what is left of it, the token is
never rewritten), it is spent by one `SET NX` on `2fa_spent/<token>` (no
`GETDEL` in the lib), the anti-replay step and the confirmation are written `WHERE secret_encrypted = <the secret that
was checked>`, `issue_backup_codes` locks the account row first, and the second step writes the session in a transaction
that holds `FOR SHARE` on the factor (`LockActiveTotpQueryView`): the administrator reset (`DELETE FROM user_totp`) waits
for it, then revokes that session too. The revocation list publication has no outbox: the table is the retry state,
`DELETE /admin/users/{id}/2fa` republishes every session revoked within `JWT_TIMEOUT`
(`RecentlyRevokedSessionsQueryView`) and answers `503` when Redis refuses, so repeating the call is effective.
`reset_password` checks that the instance can verify the account's factor **before** it changes anything.

### Mandatory second factor

The instance policy is the single row of `two_factor_policy` (Database 3.6.0: `required`, `totp_allowed`,
`passkey_allowed`, `backup_codes_allowed`), read and written by this API alone (`database/two_factor_policy.rs`,
`two_factor::load_policy`), changed by administrators through `GET` / `PUT /api/v1/admin/two-factor-policy` (every
change is audited by a trigger in `two_factor_policy_audit_log`, plus an `AUDIT:` log line). `passkey_allowed: true`
is refused (`400`) while the instance has no WebAuthn configuration (`Passkeys` app data); at least one mode must stay allowed.
A factor whose mode was removed does not count (`verify_code_under_policy`: TOTP refused when `!totp_allowed`, a backup
code when `!backup_codes_allowed`). With `required` and no usable factor, `login` and `reset_password` open **no
session** and answer `202 {"status":"2fa_setup_required","token","policy":{totp_allowed,passkey_allowed,backup_codes_allowed}}` (the policy lets the
Login screen offer only what is allowed; `2fa_required` carries none); the token lives in Redis (`2fa_setup/<token>`,
5 minutes, burnt after 5 wrong codes) and only opens the public `POST /auth/2fa/setup {token}` (secret + `otpauth_uri`,
the same enrolment as `/user/me/2fa/setup`) and `POST /auth/2fa/confirm {token, code}` (activates the factor, opens the
session like a login and returns the ten backup codes once). `POST /user/me/2fa/disable` answers `403` while the policy is
`required`. The policy table has no foreign key on purpose: the test tooling truncates `users` with CASCADE.
`load-test.js` runs the four operations in an isolated one-iteration `policy` scenario (a mandatory policy would make every
other login answer 202) and restores the optional policy.

### Passkeys

WebAuthn through `webauthn-rs` (`src/passkeys.rs`, relying party built by `Passkeys::from_env`): `WEBAUTHN_RP_ID` (the
site's registrable domain, e.g. `mairie360-eip.fr`) and `WEBAUTHN_RP_ORIGIN` (the origins the browser signs for, comma-separated: passkeys are registered from the settings front
and used from the login front, e.g. `https://login.mairie360-eip.fr,https://settings.mairie360-eip.fr`) must be set **together**; with neither, `main.rs` registers no `Passkeys`, the passkey
routes answer `503` and `PUT /admin/two-factor-policy` refuses `passkey_allowed: true`. Passkeys are discoverable
(resident) credentials (the options sent to the browser carry `residentKey: "required"`, added in `require_resident_key` because `webauthn-rs` only exposes it for attested registrations; the software authenticator of the tests cannot hold one, so `for_software_authenticator` lowers it), user verification required, no attestation (synchronised passkeys are accepted). The key of an
agent is stored as the `webauthn-rs` `Passkey` JSON in `user_passkeys` (Database 3.7.0, one row per passkey, `credential_id`
unique, `ON DELETE CASCADE`); the user handle given to the authenticator is a v5 UUID of the user id (`user_handle`).
Ceremonies live in Redis, two minutes, read once (`passkeys::begin_*` / `take_*`: the first attempt burns them, right or
wrong). Routes: public `POST /auth/passkey/options` (challenge, no account named: nobody can be enumerated) and
`POST /auth/passkey/setup/options` + `POST /auth/passkey/setup` (mandatory enrolment by passkey: the `2fa_setup_required` token is the credential, the ceremony is kept per account, a refused answer counts like a wrong code and the token is burnt at the fifth, success spends the token, opens the session like `login`, sends the security e-mail and issues no backup codes), `POST /auth/passkey` (identifies the account by the passkey, checks the handle belongs to it, verifies origin / `rpId` /
signature / counter, moves the counter forward, opens the session exactly like `login`; **every** refusal is the same
`401`, an unknown or archived account included); authenticated `GET /user/me/passkeys/` (never the key),
`POST /user/me/passkeys/options/` (MAIR-1286: the body must carry exactly one proof that the agent owns the account, `current_password` or a second-factor `code` under the policy; `400` without, `422` when wrong (`403` stays the policy refusal), so a session JWT alone never adds a passkey; the password check spends `password_check_per_user`), `POST /user/me/passkeys/` (label + answer, `201`), `PATCH /user/me/passkeys/{id}/` (
`{label}`, `200` with the passkey, no e-mail; the Login screen registers first, then saves the name the agent keeps, the manager by
default) and `DELETE /user/me/passkeys/{id}/` (own passkeys only, another account's is `404`). A passkey is a complete sign-in (it counts as both factors, so it
satisfies a mandatory policy); The name of the manager (`user_passkeys.provider`, Database 3.10.0) is deduced at registration from the AAGUID of the attestation object (`passkey_managers.rs`: CBOR `authData`, table = the community list `passkey-authenticator-aaguids`, names as published; an all-zero, absent or unknown AAGUID gives `null`) and returned as `provider` by the registration and the list, so the front can offer it as the name of the passkey. The password sign-ins (`POST /auth/login` and `/auth/login/2fa`) also answer `passkey_offer: { allowed, registered }` (not `passkey`: the GDPR contract check refuses response fields named after the credentials column `user_passkeys.passkey`) (`allowed` = relying party configured and policy accepts passkeys, `registered` = the account has one) so the login screen can propose a passkey; a failed lookup reads as nothing to propose and never blocks the sign-in, and a sign-in by passkey carries no `passkey_offer` field. `passkey_allowed = false` answers `403` on every passkey route. Adding or removing one sends
the security e-mail `account-passkey-changed` (`emails::PasskeyChangedEmail`: `USER_FIRST_NAME`, `CHANGE` = `ajoutée` /
`supprimée`, French because the template cannot branch, `PASSKEY_LABEL`, `DEVICE`, `DATE`, `IP_ADDRESS`, optional `MAIRIE_NAME`); that Resend template must be
published before deploying, and a failed e-mail never undoes the change. The sign-in shares the `login_per_ip` budget, the
authenticated routes `second_factor_per_user`. Tests use the software authenticator of `webauthn-authenticator-rs`
(`tests/endpoints/passkeys.rs`): it only signs for a listed credential and returns no user handle, so the test names the
credential and sets `userHandle` as a browser would. The newman journey cannot sign (no authenticator in the sandbox): it
covers the challenges, the refusals and the policy gate, and the `201` / `204` / `409` (and the `200` of the rename) stay in the coverage exceptions.
`load-test.js` runs the non-read passkey handlers in the isolated `policy` scenario (passkeys are refused by default).

### Sessions / auth flow

**Session handoff between fronts (MAIR-1287).** The session cookies are host-only (no `Domain`), so
the cookies the Login front sets never reach the business front. `POST /auth/session/handoff
{refresh_token}` rotates the refresh token exactly like the refresh (`refresh_request`, same reuse
detection and `409`) and holds the new JWT + refresh token in Redis for a one-time code
(`session_handoff/<sha256(code)>`, 60 s, only the hash is a key); the Login front redirects to the
receiving front's handoff route with the code and clears its own cookies. `POST /auth/session/exchange
{code}` spends the code once (`SET NX` on `session_handoff_spent/<sha256>`, like the e-mail change
tokens) and answers the session like the refresh (JWT in `Authorization`, refresh token in the body).
Both are public and spend `refresh_per_ip`. These two operations were added to
`tests/fixtures/core_auth_contract.json` on purpose (Core never had them).

Login (`endpoints/v1/auth/login/endpoint.rs`) always checks the password first (archived and
passwordless accounts answer the same `401`, after the same argon2 work). Only an argon2id hash is ever
compared (`is_password_valid`, MAIR-1291): a stored value that is not one (a legacy plaintext password) is
refused like a wrong password after the same argon2 work, never compared nor migrated; Database clears those
values and the account goes through the forgotten-password link. On a user's first connection a
**correct** password returns `412 Precondition Failed` with a one-time token (stored in Redis) instead of
logging in, forcing a password change via `force_change_password`. On success it issues a JWT
(`session_jwt::generate_session_jwt`) plus an opaque refresh token: only its SHA-256 digest is stored in
`sessions.token_hash` (`refresh_token::hash`), and `POST /sessions/refresh` rotates it (the JSON body returns
the new token, the old one stops working). Hash any refresh token before handing it to a session query view.
Database keeps every hash a rotation replaced (`session_replaced_refresh_tokens`, filled by a trigger, until the
session ends). A refresh token that matches no current token goes to Database's `report_refresh_token_reuse()`
(`database::sessions::report_refresh_token_reuse`) with the client address and the device (`device_info` of the body,
the request's `User-Agent` otherwise). Replaced less than `REFRESH_REUSE_GRACE_SECONDS` ago (10 s on the Postgres clock)
while the session is active, it is a concurrent renewal by another front: `409` `refresh_superseded`, nothing changes,
and the front reads the cookie the other renewal set. Later, Database logs `REFRESH_REUSE` in `connection_logs`, revokes
the session and queues one `certain` alert (e-mailed like the stolen-session alerts below); the refresh handler
publishes the session to the Redis revocation list (retried 3 times, then a `[CRITICAL]` audit log), logs an `audit`
event (`refresh_token_reuse`, never the token), and the answer is the same `401` as for an unknown token. The rotation
still writes `previous_token_hash` / `rotated_at` for the this API release they replace.

Session state (`mairie360_api_lib` 5.1.0): every JWT this API issues (`login::finish_session`, so every sign-in path,
and the refresh) is published as the active token of its session with `session_jwt::publish_active_token`
(`session:<sid>` = SHA-256 of the JWT, user id, address; TTL `JWT_TIMEOUT` clamped to 15 minutes by the lib), and
`session_revocation::publish_revoked_session` writes the `revoked` state with `revoked:<sid>` (`mark_session_revoked`).
The lib's middleware then accepts the current JWT of a session without any database query, refuses the JWT a refresh
replaced (`401 Replaced token`) and, when the key is missing, asks Database's `session_state()` and caches the answer. A
failed publication fails the sign-in (`500`) or the refresh (`503`, the rotation is rolled back, the refresh token sent
stays valid): a JWT Redis does not know would be refused as replaced. With a `JWT_TIMEOUT` above 15 minutes the
replaced token is only refused while the key lives. Every API role needs `~session:*` in the chart's Redis ACL
(`tests/common/acl_redis.rs` mirrors it). Tests: `tests/endpoints/mair_772_session_state.rs`.

The JWT claims (`session_jwt::SessionClaims`) are `sub`, `exp`, `sid` (session id) and
`role` (the user's role, one per user empty string when none); the `EdDSA` tokens also
carry `iss` and `aud`.
`session_jwt::user_role_name` reads it at every login (password, reset password) and every refresh,
so a role change reaches the JWT at the next refresh only. The BFFs read the role from the token (`bffs_lib`
`sessionRole`) instead of calling `/user/me/`; older JWTs may have an empty `role`. There is no
`roles` claim any more (tokens signed with one still decode: unknown claims are ignored).

`POST /auth/forgot_password` answers its empty `200` before anything else (MAIR-1288): the account lookup, the
token and the e-mail run in a spawned task, so a known address does not answer later than an unknown one; their
failures are logged, never answered (no `500`), and the unsent token is still dropped. Tests wait for that work
with `fake_resend::wait_sent_to` / `settle`.

Reset links (MAIR-1289): the per-address keys go through `redis_keys::pending_reset_key` /
`current_reset_link_key` (address trimmed and lower-cased, one key per account whatever the spelling).
`{email}/reset_link_current` holds the last link e-mailed (forgot password or invitation, `set_ex`
overwrites, kept 7 days: the longest link); `POST /auth/reset_password` refuses any other token of that address
like an unknown one. A reset spends that link and leaves the key, so every older link of the account stays refused. A link issued before that key existed
(no current key) is still accepted.

Argon2: hash and verify passwords through `crate::passwords::{hash, verify}`, which run on actix's
blocking pool (`web::block`), never by calling `mairie360_api_lib::password::{hash_password, verify_password}` from a
handler: inline, each hash blocks the worker thread and every request queued on it.

Recent passwords (MAIR-1416, `password_reuse.rs`): `force_change_password` and `reset_password`
compare the new password with the current one and the five previous hashes of
`password_history` (Database: filled and trimmed by a trigger on `users.password`, `auth_api` only
reads it) inside the transaction that writes it, after the identity check locked the row. A match
answers `409 text/plain` `password_reused: this password was used recently, choose a new one.`
and rolls back before the one-time token or the reset link is spent. A history that cannot be read
is a `500`, never "not reused".

Security knobs, all optional:

- `TRUSTED_PROXIES` (`client_ip.rs`): comma-separated addresses / CIDR ranges whose `X-Forwarded-For` /
  `Forwarded` is trusted; loopback + private ranges by default, empty string = trust none. Read client
  addresses with `client_ip::client_ip`, never `realip_remote_addr()`.
- `RATE_LIMIT_ENABLED=false` (`rate_limit.rs`) turns off the budgets of login,
  forgot/reset/force_change_password, refresh and the current-password check of
  `PATCH /user/me/` (per user) (`429` + `Retry-After`). A new route that checks a password
  spends `password_check_per_user` before comparing the hash. Handlers take
  `Option<web::Data<RateLimits>>`; tests that do not register it are not limited. Since MAIR-1290
  `main` builds them `with_redis`: each budget is a fixed window counted by one atomic `INCR`
  (`Redis::incr_window`, key `rate_limit:<budget>:<sha256 of the address / e-mail / user>`), shared by every
  replica; when Redis refuses, the hit is counted in the replica's memory instead (never unlimited). The
  chart's Redis ACL needs `+incr +ttl` (`tests/common/acl_redis.rs` mirrors it).

### Database schema

Postgres schema is **not** managed in this repo — it lives in a separate Liquibase migrations image
(`ghcr.io/mairie360/liquibase-migrations`, run as the `liquibase` service in `docker-compose.yml`) applied
against the `ghcr.io/mairie360/database` image; its source is `../../Devops/Database`.

### Logs and observability

Logs and traces come from `mairie360_api_lib::logging::telemetry` (feature `otel`), shared by every
API:
`main.rs` only calls `init_telemetry("auth-api")` and keeps the guard. Read the lib for the details.

- Logs on stdout in the format of every API: coloured text (`RUST_LOG`, default `info`), one JSON
  object per line with `LOG_FORMAT=json`. They are always on: the handlers report their
  database errors through `tracing`, export or not. The request root span is hidden from them (it
  holds the client address and the query string).
- Traces over OTLP/HTTP (protobuf), opt-in: nothing is exported unless
  `OTEL_EXPORTER_OTLP_ENDPOINT` (or `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`) is set,
  `OTEL_SDK_DISABLED=true` forces it off, a failing exporter is logged and never stops the API. The
  endpoint is an agent relaying to Scaleway Cockpit (OTel Collector or Grafana Alloy, e.g.
  `http://alloy:4318`, `/v1/traces` is appended); `OTEL_SERVICE_NAME` defaults to `auth-api`,
  `OTEL_EXPORTER_OTLP_HEADERS` carries a token when the endpoint needs one.
- `main.rs` wraps the app in the lib's `TracingLogger` (outermost, so requests refused by the JWT /
  session guards get a span too; there is no `middleware::Logger`). Root spans are named
  `<METHOD> <route pattern>`, carry `http.*` attributes and continue an incoming `traceparent`.
- No personal data leaves in a span: the lib's `Redact` span processor drops `http.client_ip` and
  the query string of `http.target` (directory search terms) before the export. Build test
  providers with `telemetry::tracer_provider(processor, "core-api")`, never
  `SdkTracerProvider::builder()`, so the redaction always applies.
- The SQL of `mairie360_api_lib` (sqlx) appears as span **events** (`db.statement` with `$n`
  placeholders, never the bound values, plus `elapsed` and the row counts), not as child spans:
  sqlx reports statements as `tracing` events of the `sqlx::query` target. Real `db` spans need a
  change in `API_lib`.
- Never add `opentelemetry*`, `tracing-opentelemetry` or `tracing-actix-web` to `Cargo.toml`: use
  the lib's re-exports (`logging::telemetry::{opentelemetry, opentelemetry_sdk, TracingLogger}`),
  their versions are coupled and bumped in the lib. `tracing-subscriber` is only a dev-dependency
  (the telemetry tests build their own registry).
- CPU/RAM of the pod are not app metrics: they come from the cluster agent, not from this crate.
- `tests/endpoints/telemetry.rs` asserts, against an in-memory exporter, the span of a real route
  (status, route, continued trace id, SQL events, neither client address nor query string) and of a
  `401` (Docker needed like the other integration tests); the redaction of logs and spans and
  `init_telemetry` are tested in the lib.

## Feature flags (MAIR-1461)

A feature can ship in the image without being switched on: images are promoted from dev to prod
without a rebuild, so the flags are read **at startup** from `FEATURE_FLAGS` (the lib's
`mairie360_api_lib::features`). `main.rs` builds `FeatureFlags::from_env()` once, logs the enabled
flags and registers them as `web::Data<FeatureFlags>` on the whole application.

- Value: comma-separated flag names, or `*` for every flag; unset or empty = every flag off.
  Deploiment sets `*` in dev and staging and the validated list in prod; every compose stack sets
  `FEATURE_FLAGS: "*"` on the `auth` service (`tests/mair_1461_feature_flags_stacks.rs` checks it).
- Gating a route: wrap the feature's scope or resource with
  `mairie360_api_lib::features::feature_gate("<flag>")`, **inside** the `/api` scope, e.g.
  `web::scope("/v1/auth/magic-link").wrap(feature_gate("magic-link"))`. While the flag is off it
  answers before the handler with exactly what actix answers for a path no route matches (an empty
  `404`, completed by `default_headers()` like any other), so a disabled feature cannot be told
  from a path the API does not serve. On a route behind the session JWT the JWT gate runs first
  (`401` without a valid token, the same `404` with one); a public `/auth` route answers that `404`. Tests:
  `tests/endpoints/mair_1461_feature_flags.rs`. A handler that only changes its behaviour reads
  `web::Data<FeatureFlags>` and asks `is_enabled("<flag>")`.
- A flag name is lowercase kebab-case and named after the feature, never a ticket number
  (`feature_gate` panics on an invalid name when the app is built), and it must be declared in
  Deploiment's `features.yaml`, or prod never turns it on.
- The routes of a disabled feature stay in the OpenAPI document; remove the flag (and the gate)
  once the feature is validated everywhere.

## CI

`.github/workflows/cicd.yml` delegates to the reusable `mairie360/CICD` workflow (`APIs_cicd.yml`) on every
push, with no input other than the package name and the CICD version. Every mairie360/CICD reference (`uses:`,
`cicd_version`, the `actions/` checkout of the nightly gates) is pinned by commit SHA with its release tag in a comment
(`@<sha> # vX.Y.Z`, MAIR-1304, `tests/mair_1304_cicd_sha_pins.rs`): a moved tag cannot change what runs with this
repository's secrets. `cicd_version` carries the same SHA as `uses:` (`tests/mair_771_cicd_version.rs`), and Renovate
bumps SHA and comment together in one `mairie360/CICD` group (custom manager of `renovate.json` for the inputs); only
the two secrets the workflow declares are passed (no `secrets: inherit`). Both Dockerfiles build on the template's
Rust toolchain pinned by digest, with `--locked` and a dependency-cache layer; the staging gates of `promote-staging.yml` run the three `*_test.sh` scripts with `IMAGE_REF` set to the `dev-<sha>` image published by `release-dev` (newman, no Postman account involved). `auto-approve.yml` calls the reusable auto-approval of mairie360/CICD (same SHA on `uses:` and `cicd_version`), which approves a Renovate PR only while Renovate alone wrote and pushed it and takes the approval back after any other push; `pull-requests: write` only (`tests/mair_685_auto_approve.rs`).

## Pull request reviewers

Every PR requests a review from the whole team, minus its author: `CarolinHugo`, `LAURETbenjamin`, `MathTek` and `Quentintnrl` (`gh pr create … --reviewer CarolinHugo,LAURETbenjamin,MathTek`). `.github/CODEOWNERS` makes GitHub request them automatically as well.

## Postgres pool settings

Since `mairie360_api_lib` 3.4.0, `Database` reads three optional env vars through `DbPoolConfig::from_env`:
`DB_POOL_MIN_CONNECTIONS` (default 1, sqlx's was 0: the API keeps one connection open, so the first request after a
pause no longer reconnects), `DB_POOL_MAX_CONNECTIONS` (default 10) and `DB_POOL_IDLE_TIMEOUT_SECS` (default 600). An
invalid value falls back to its default with a `warn!`. Per-instance values are set by the `Deploiment` chart
(`APIs.dbPool`); the compose stacks set none and use the defaults.

## Promotion to staging and prod

A push to `main` only releases dev (`cicd.yml` stops at `release-dev`). Staging and prod are manual:
`gh workflow run promote-staging.yml -R mairie360/Auth_API [-f sha=<sha>]`, then `promote-prod.yml`
(environments `Staging` / `Prod`). Staging refuses a commit without `dev-<sha>` and a green main run, and runs
the integration, ZAP and k6 stacks on that image; prod refuses one without `staging-<sha>` and tags the version semantic-release computes
for that commit. `cicd.yml`, `promote-staging.yml` and `promote-prod.yml` pin the same mairie360/CICD release.
