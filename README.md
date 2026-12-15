# Auth API

The authentication API of **Mairie 360**: sign-in (password, second factor, passkey), session JWTs
(signature and renewal), forgotten passwords and the confirmation of a new e-mail address. The Login
front calls it directly, without a BFF. Accounts, the lists of sessions, the security settings of an
account and the administration belong to the business API.

| Routes | |
| --- | --- |
| `/api/v1/auth/*` | `login`, `login/2fa`, `passkey`, `passkey/options`, `passkey/setup`, `passkey/setup/options`, `2fa/setup`, `2fa/confirm`, `forgot_password`, `reset_password`, `force_change_password`, `logout`, `confirm_email`, `jwks` |
| `POST /api/v1/sessions/refresh` | renews the JWT and rotates the refresh token |
| `/internal/v1/*` | service-to-service routes for the business API (hash and check a password, invite an account), behind the `X-Internal-Token` service secret; never routed by the ingress, not part of the published contract |

The published contract is `@mairie360/auth-api-openapi`. `CLAUDE.md` describes the architecture, the
environment variables and what this API shares with the business API (database, Redis keys).

## Getting started

You only need **Docker** and **Docker Compose**.

```bash
source ./stack_secrets.sh          # session keys of the run, never committed
docker compose up --build --watch  # Postgres, Liquibase, Redis, the API (hot reload), fake Resend, nginx
```

The stack is reached at [http://auth.development.mairie360.fr](http://auth.development.mairie360.fr).
Swagger UI is served at `/swagger-ui/` where `SWAGGER_ENABLED=true`.

## Tests

```bash
cargo test               # handler and query tests (Docker: Postgres and Redis testcontainers)
./integration_test.sh    # full stack + newman replaying tests/postman/collection.json
./security_test.sh       # full stack + ZAP scan, one module after the other
./performance_test.sh    # full stack + k6 (load-test.js), one module after the other
TEST_MODULES=2fa ./security_test.sh   # only the modules named (comma or space separated)
```

The ZAP and k6 passes run per module of `tests/modules.json` (`login`, `2fa`, `passkeys`,
`sessions`), each on a fresh stack with the OpenAPI coverage gate checked on that module's
operations. `scripts/test-modules.sh <zap|k6>` lists them; the staging promotion runs one job per
module.

The scripts test the image named by `IMAGE_REF` (the published `dev-<sha>` image in CI); when it is
empty they build `auth-api:local` from `development.Dockerfile`. The integration, performance and
GDPR stacks also start the published `core-api` image on the same database and Redis: it stands for
the business API, through which the tests create their accounts.

To iterate on the collection against stacks already running (`baseUrl` = this API, `coreUrl` = the
business API, `internalToken` = the `INTERNAL_API_TOKEN` of the API):

```bash
docker run --rm --network host -v "$PWD/tests/postman:/etc/newman:ro" postman/newman:6.1.3-alpine \
  run collection.json --environment environment.json --env-var internalToken="$INTERNAL_API_TOKEN"
```

The collection is also importable in the Postman app (`baseUrl` defaults to `http://localhost:3007`,
`coreUrl` to `http://localhost:3000`).

## Account invitation

The business API creates the account, then asks `POST /internal/v1/invitations {user_id}`: the agent
receives the Resend template `account-invitation` (variables `USER_FIRST_NAME`, `SET_PASSWORD_URL`,
`EXPIRE_DAYS`, optional `MAIRIE_NAME`). The link, `<PUBLIC_URL>/reset-password?token=…`, is valid 7
days and is consumed by `POST /api/v1/auth/reset_password` like a forgot-password link: the agent
picks their password and gets a session. A refused e-mail answers `502` and leaves no token behind.
The templates must be published in Resend before deploying.

There is no external identity provider: the accounts of the business API are the only ones.
