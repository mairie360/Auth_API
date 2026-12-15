// k6 load test, run by ./performance_test.sh (docker-compose-performance.yml).
//
// Built on the shared OpenAPI coverage module (mairie360/CICD `tests/k6/coverage.js`, MAIR-194):
// every operation of the spec served by the API needs exactly one handler ("METHOD /path", path
// as in openapi.json), k6 aborts at init otherwise. When you add an endpoint, add its handler to
// `readHandlers` (GET) or `writeHandlers` (any other method) and send its request through
// `request()` (raw `http.*` calls are not counted).
//
// Load test against the data volume of init-perf.sql (10 000 users, 50 000 sessions), sized by
// K6_PROFILE (see PROFILES). Two scenarios share the spec, split by HTTP method:
// - `reads`: the GET operations (probes, JWKS), ramping up to the read VUs of the profile;
// - `writes`: every other operation with the write VUs of the profile. Each handler is
//   self-contained: it creates the account it needs through `fixture()`, sends its request, then
//   archives the account, so the handlers do not depend on their order.
// A third scenario, `login_rush`, replays the morning rush: up to LOGIN_RUSH_RATE password logins
// per second (argon2, CPU bound) on accounts created in setup(), alongside the two others.
//
// One module at a time (MAIR-1406): `K6_MODULE` names a module of `tests/modules.json` (mounted as
// MODULES_FILE), which gives each path of the spec to one module (longest prefix). The spec, the
// handlers and the coverage gate are then narrowed to that module's operations, and the scenarios
// left without an operation are dropped; `login_rush` and its setup() accounts belong to the
// module of `POST /api/v1/auth/login`. performance_test.sh runs the modules one after the other on
// a fresh stack (the staging promotion one per job); without `K6_MODULE` everything runs together.
// Each handler stays self-contained in its module: the sign-in steps it needs before its own
// request (account, login, second factor, policy) go through `fixture()`, outside the coverage.
//
// This API creates no account: the fixtures that need one (creation, archiving, enrolment of a
// second factor, e-mail change request, policy) go to the business API of the stack (`CORE_URL`),
// with the admin JWT. The authentication flows then run end to end on the API under test: login
// (412, first connection) → force_change_password → login → refresh → logout, and forgot_password →
// reset through the token e-mailed through the fake Resend (read from its request journal).
import http from 'k6/http';
import exec from 'k6/execution';
import { check, fail, sleep } from 'k6';
import crypto from 'k6/crypto';
import encoding from 'k6/encoding';
import { createCoverage, loadSpec } from '/coverage.js';

const BASE_URL = (__ENV.BASE_URL || 'http://localhost:3007').replace(/\/+$/, '');
// The business API (a published `core-api` image on the same database and Redis): it creates the
// accounts, enrols their second factor and writes the policy, since the API under test only signs in.
const CORE_URL = (__ENV.CORE_URL || 'http://localhost:3000').replace(/\/+$/, '');
/** Whether `path` is served by the API under test; every other fixture goes to the business API. */
const isOwnPath = (path) =>
  path.startsWith('/api/v1/auth/') ||
  path === '/api/v1/sessions/refresh' ||
  path.startsWith('/api/v1/user/me/passkeys/') ||
  path.startsWith('/api/v1/user/me/security-alert/');
const FAKE_RESEND_URL = (__ENV.FAKE_RESEND_URL || 'http://localhost:8025').replace(/\/+$/, '');

// Admin JWT (sub=1, the Admin seeded by liquibase, role=admin) signed with the stack's random
// Ed25519 key by stack_secrets.sh (MAIR-428, MAIR-680): no token is committed any more.
const TOKEN = __ENV.JWT;
if (!TOKEN) {
  throw new Error('JWT is not set: run performance_test.sh, which signs the admin token.');
}
const AUTH = { Authorization: `Bearer ${TOKEN}` };

const FIRST_PASSWORD = 'MotDePasse!123';
const PASSWORD = 'NouveauMotDePasse!123';
// A reset must choose a password the account never had (MAIR-1416: the current one and the five
// previous ones answer 409 password_reused).
const RESET_PASSWORD = 'AutreMotDePasse!456';
const DEVICE = 'k6 load test';

// p(95) latency budget of each family of operations, in ms (reference machine).
const READ_BUDGET_MS = 200;
const WRITE_BUDGET_MS = 500;
const LOGIN_RUSH_BUDGET_MS = 1000;

// Load profile (MAIR-474), K6_PROFILE:
// - `ci` (default): what the CI runner holds with the same strict thresholds. The runner
//   (ubuntu-latest, 4 vCPU) hosts the API, Postgres, Redis and k6 together;
// - `stress`: the high load, run by hand (`K6_PROFILE=stress ./performance_test.sh`) to find
//   the breaking point on a larger machine, not on every push.
const PROFILES = {
  ci: { readVus: 30, writeVus: 4, loginRushRate: 8 },
  stress: { readVus: 100, writeVus: 10, loginRushRate: 20 },
};
const PROFILE = PROFILES[__ENV.K6_PROFILE || 'ci'];
if (!PROFILE) throw new Error(`Unknown K6_PROFILE ${__ENV.K6_PROFILE}: ${Object.keys(PROFILES).join(', ')}`);

// Morning rush: logins per second at the peak, spread over LOGIN_RUSH_ACCOUNTS accounts.
const LOGIN_RUSH_RATE = PROFILE.loginRushRate;
const LOGIN_RUSH_ACCOUNTS = 40;

const READ_METHODS = ['get', 'head', 'options'];


/** The served spec restricted to the operations whose method passes `keep`. */
function specSubset(spec, keep) {
  const paths = {};
  for (const path of Object.keys(spec.paths)) {
    const kept = {};
    for (const method of Object.keys(spec.paths[path])) {
      if (keep(method, path)) kept[method] = spec.paths[path][method];
    }
    if (Object.keys(kept).length > 0) paths[path] = kept;
  }
  return Object.assign({}, spec, { paths });
}

let sequence = 0;

/** Suffix unique across VUs, iterations and runs, for e-mails, role and group names. */
function unique() {
  sequence += 1;
  return `${exec.vu.idInTest}-${sequence}-${Date.now() % 100000000}`;
}

/**
 * Raw call for the fixtures of setup(), teardown() and the write handlers, outside the coverage
 * count. Tagged `op: fixture` so it stays out of the per-operation latency thresholds, but it
 * still counts in `http_req_failed` (unless `expected` lists its status). Aborts the handler (or
 * setup) on any other status.
 */
function fixture(method, path, body, { headers = AUTH, expected = [200, 201, 204] } = {}) {
  const res = http.request(
    method,
    `${isOwnPath(path) ? BASE_URL : CORE_URL}${path}`,
    body === undefined ? null : JSON.stringify(body),
    {
      headers: Object.assign({ 'Content-Type': 'application/json' }, headers),
      tags: { op: 'fixture' },
      responseCallback: http.expectedStatuses(...expected),
    },
  );
  if (!expected.includes(res.status)) {
    fail(`fixture ${method} ${path} answered ${res.status}: ${res.body}`);
  }
  return res;
}

function bearer(jwt) {
  return { Authorization: `Bearer ${jwt}` };
}

function deleteUser(userId) {
  fixture('DELETE', `/api/v1/admin/users/${userId}/`);
}

/** Account created by the admin, still in first connection: its login answers 412 with a token. */
function registerAccount(tag) {
  const email = `k6.${tag}.${unique()}@mairie360.fr`;
  // The creation answers the id of the account: no search by e-mail (MAIR-474).
  const id = fixture('POST', '/api/v1/admin/users/', {
    first_name: 'Agent',
    last_name: 'Charge',
    email,
    password: FIRST_PASSWORD,
  }).json('id');
  return { email, id };
}

function firstConnectionToken(account) {
  return fixture(
    'POST',
    '/api/v1/auth/login',
    { email: account.email, password: FIRST_PASSWORD, device_info: DEVICE },
    { expected: [412] },
  ).json('token');
}

/** Account past its first connection, logging in with PASSWORD. */
function activeAccount(tag) {
  const account = registerAccount(tag);
  fixture('POST', '/api/v1/auth/force_change_password', {
    token: firstConnectionToken(account),
    new_password: PASSWORD,
  });
  return account;
}

/** Session of `account`: its JWT and refresh token. */
function login(account) {
  const res = fixture('POST', '/api/v1/auth/login', {
    email: account.email,
    password: PASSWORD,
    device_info: DEVICE,
  });
  return { jwt: res.headers.Authorization.replace(/^Bearer /, ''), refresh: res.json('refresh_token') };
}

// MAIR-805: second factor. RFC 6238 code of `secret` (base32) at `step`, as an authenticator app computes it.
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function totp(secret, step) {
  let bits = '';
  for (const ch of secret) bits += BASE32.indexOf(ch).toString(2).padStart(5, '0');
  const key = new Uint8Array(Math.floor(bits.length / 8));
  for (let i = 0; i < key.length; i += 1) key[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  const counter = new Uint8Array(8);
  for (let i = 7, n = step; i >= 0; i -= 1, n = Math.floor(n / 256)) counter[i] = n % 256;
  const mac = new Uint8Array(crypto.hmac('sha1', key.buffer, counter.buffer, 'binary'));
  const o = mac[19] & 0x0f;
  const n = (((mac[o] & 0x7f) << 24) | (mac[o + 1] << 16) | (mac[o + 2] << 8) | mac[o + 3]) % 1000000;
  return String(n).padStart(6, '0');
}
const currentStep = () => Math.floor(Date.now() / 30000);

/** Active account whose second factor is enrolled: its session, TOTP secret and backup codes. */
function protectedAccount(tag) {
  const account = activeAccount(tag);
  const session = login(account);
  const headers = bearer(session.jwt);
  const secret = fixture('POST', '/api/v1/user/me/2fa/setup/', undefined, { headers }).json('secret');
  const codes = fixture('POST', '/api/v1/user/me/2fa/confirm/', { code: totp(secret, currentStep()) }, { headers }).json('backup_codes');
  return { account, session, headers, secret, codes };
}

/** Password login of a protected account: the login token of the second step (202). */
function loginToken(account) {
  return fixture('POST', '/api/v1/auth/login', { email: account.email, password: PASSWORD, device_info: DEVICE }, {
    expected: [202],
  }).json('token');
}

/**
 * Password reset token the API e-mailed to `email`: the `RESET_URL` variable of the
 * `account-password-reset` template, read back from the fake Resend's request journal. `variable`
 * names another link variable (`CONFIRM_URL` of `account-email-change-confirm`).
 */
function resetToken(email, variable = 'RESET_URL') {
  const query = JSON.stringify({
    method: 'POST',
    url: '/emails',
    bodyPatterns: [{ matchesJsonPath: `$.to[?(@ == '${email}')]` }],
  });
  for (let attempt = 0; attempt < 10; attempt += 1) {
    const found = http.post(`${FAKE_RESEND_URL}/__admin/requests/find`, query, {
      headers: { 'Content-Type': 'application/json' },
      tags: { op: 'fixture' },
    });
    const requests = found.status === 200 ? found.json('requests') || [] : [];
    if (requests.length > 0) {
      const body = JSON.parse(requests[requests.length - 1].body);
      const url = (body.template && body.template.variables && body.template.variables[variable]) || '';
      const token = /[?&]token=([0-9a-f-]{36})/.exec(url);
      if (token) return token[1];
    }
    sleep(0.2);
  }
  return fail(`fixture: no reset e-mail for ${email} in the fake Resend`);
}

const spec = loadSpec();

/** Module name to path prefixes (`tests/modules.json`), the same map the ZAP scan narrows with. */
const OWNERSHIP = JSON.parse(open(__ENV.MODULES_FILE || '/modules.json'));
/** The module to run alone, or every module without `K6_MODULE`. */
const ONLY = __ENV.K6_MODULE || '';
if (ONLY && !OWNERSHIP[ONLY]) {
  throw new Error(`Unknown K6_MODULE ${ONLY}: ${Object.keys(OWNERSHIP).join(', ')}`);
}

/** The module whose longest prefix matches `path` on a segment boundary, or `null`. */
function ownerOf(path) {
  let best = null;
  let bestLength = -1;
  for (const name of Object.keys(OWNERSHIP)) {
    for (const prefix of OWNERSHIP[name]) {
      const matches = path === prefix || path.startsWith(`${prefix.replace(/\/$/, '')}/`);
      if (matches && prefix.length > bestLength) {
        best = name;
        bestLength = prefix.length;
      }
    }
  }
  return best;
}

const orphans = Object.keys(spec.paths).filter((path) => ownerOf(path) === null);
if (orphans.length > 0) {
  throw new Error(`Paths of no module in tests/modules.json: ${orphans.join(', ')}`);
}

/** Whether the operations of `path` run: every path without `K6_MODULE`, else the module's own. */
const runs = (path) => !ONLY || ownerOf(path) === ONLY;

const readHandlers = {
  'GET /health': ({ request }) => check(request(), { 'health 200': (r) => r.status === 200 }),
  'GET /ready': ({ request }) => check(request(), { 'ready 200': (r) => r.status === 200 }),
  // MAIR-680: the public keys of the session JWTs.
  'GET /api/v1/auth/jwks': ({ request }) =>
    check(request(), { 'jwks 200': (r) => r.status === 200 && Array.isArray(r.json('keys')) }),
  // Unusual-activity alert of the Login screen (the static JWT's account has none).
  'GET /api/v1/user/me/security-alert/': ({ request }) =>
    check(request(), { 'no pending security alert 204': (r) => r.status === 204 }),
};

const writeHandlers = {
  // Authentication: account created by an admin → login (412) → force_change_password → login → refresh → revoke.
  'POST /api/v1/auth/force_change_password': ({ request }) => {
    const account = registerAccount('force');
    check(request({ body: { token: firstConnectionToken(account), new_password: PASSWORD } }), {
      'force change password 200': (r) => r.status === 200,
    });
    deleteUser(account.id);
  },
  'POST /api/v1/auth/login': ({ request }) => {
    const account = activeAccount('login');
    const res = request({ body: { email: account.email, password: PASSWORD, device_info: DEVICE } });
    check(res, { 'login 200': (r) => r.status === 200 && !!r.headers.Authorization });
    if (res.status === 200) {
      fixture('POST', '/api/v1/sessions/revoke', { refresh_token: res.json('refresh_token') }, {
        headers: { Authorization: res.headers.Authorization },
      });
    }
    deleteUser(account.id);
  },
  'POST /api/v1/sessions/refresh': ({ request }) => {
    const account = activeAccount('refresh');
    const session = login(account);
    const res = request({ body: { refresh_token: session.refresh }, headers: bearer(session.jwt) });
    check(res, {
      'refresh 200': (r) => r.status === 200 && !!r.headers.Authorization && !!r.json('refresh_token'),
    });
    // The refresh token is rotated (MAIR-390): only the returned one still revokes the session.
    if (res.status === 200) {
      fixture('POST', '/api/v1/sessions/revoke', { refresh_token: res.json('refresh_token') }, {
        headers: { Authorization: res.headers.Authorization },
      });
    }
    deleteUser(account.id);
  },
  // MAIR-692: logout from the refresh token alone, no JWT.
  // MAIR-1287: the Login front hands the session over to another front with a one-time code.
  'POST /api/v1/auth/session/handoff': ({ request }) => {
    const account = activeAccount('handoff');
    const session = login(account);
    check(request({ body: { refresh_token: session.refresh } }), {
      'session handoff 201': (r) => r.status === 201 && !!r.json('code'),
    });
    deleteUser(account.id);
  },
  'POST /api/v1/auth/session/exchange': ({ request }) => {
    const account = activeAccount('exchange');
    const session = login(account);
    const code = fixture('POST', '/api/v1/auth/session/handoff', { refresh_token: session.refresh }, {
      expected: [201],
    }).json('code');
    check(request({ body: { code } }), {
      'session exchange 200': (r) => r.status === 200 && !!r.headers.Authorization && !!r.json('refresh_token'),
    });
    deleteUser(account.id);
  },
  'POST /api/v1/auth/logout': ({ request }) => {
    const account = activeAccount('auth-logout');
    const session = login(account);
    check(request({ body: { refresh_token: session.refresh } }), { 'auth logout 204': (r) => r.status === 204 });
    deleteUser(account.id);
  },

  // Password reset: forgot_password → e-mail (fake Resend) → reset_password.
  'POST /api/v1/auth/forgot_password': ({ request }) => {
    const account = activeAccount('forgot');
    check(request({ body: { email: account.email } }), { 'forgot password 200': (r) => r.status === 200 });
    deleteUser(account.id);
  },
  'POST /api/v1/auth/reset_password': ({ request }) => {
    const account = activeAccount('reset');
    fixture('POST', '/api/v1/auth/forgot_password', { email: account.email });
    const res = request({
      body: { token: resetToken(account.email), new_password: RESET_PASSWORD, device_info: DEVICE },
    });
    check(res, { 'reset password 200': (r) => r.status === 200 && !!r.headers.Authorization });
    if (res.status === 200) {
      fixture('POST', '/api/v1/sessions/revoke', { refresh_token: res.json('refresh_token') }, {
        headers: { Authorization: res.headers.Authorization },
      });
    }
    deleteUser(account.id);
  },

  // E-mail change: PATCH /user/me asks for a new address, its link (fake Resend) confirms it.
  'POST /api/v1/auth/confirm_email': ({ request }) => {
    const account = activeAccount('confirm');
    const session = login(account);
    const newEmail = `k6.moved.${unique()}@mairie360.fr`;
    fixture('PATCH', '/api/v1/user/me/', { email: newEmail, current_password: PASSWORD }, {
      headers: bearer(session.jwt),
    });
    check(request({ body: { token: resetToken(newEmail, 'CONFIRM_URL') } }), {
      'confirm e-mail 200': (r) => r.status === 200,
    });
    deleteUser(account.id);
  },
  'POST /api/v1/auth/login/2fa': ({ request }) => {
    const p = protectedAccount('2fa-login');
    const res = request({ body: { token: loginToken(p.account), code: p.codes[0] } });
    check(res, { '2fa login 200': (r) => r.status === 200 && !!r.headers.Authorization && !!r.json('refresh_token') });
    deleteUser(p.account.id);
  },
  // A possible stolen session closes it and queues an alert, which the next sign-in reads and acknowledges.
  'POST /api/v1/user/me/security-alert/{alertId}/acknowledge/': ({ request }) => {
    const account = activeAccount('alert');
    fixture('POST', '/api/v1/sessions/report', { level: 'possible', ip_address: '203.0.113.7', device_info: DEVICE }, {
      headers: bearer(login(account).jwt),
    });
    const session = login(account);
    const alertId = fixture('GET', '/api/v1/user/me/security-alert/', undefined, { headers: bearer(session.jwt) }).json('id');
    check(request({ headers: bearer(session.jwt), path: { alertId } }), { 'acknowledge alert 204': (r) => r.status === 204 });
    deleteUser(account.id);
  },
};

// Two-factor policy (MAIR-808): making the second factor mandatory answers every login 202 until it
// is lifted, so these operations run alone, after every other scenario, in their own one-iteration
// scenario. The policy is back to optional when they end.
// MAIR-810: the passkey routes depend on the policy too (passkeys are refused by default), so they
// run in the isolated `policy` scenario, except the plain read of the list.
const isPolicy = (method, path) => path.includes('/auth/2fa/') || path.includes('/passkey');
const OPTIONAL_POLICY = { required: false, totp_allowed: true, passkey_allowed: false, backup_codes_allowed: true };

/** The enrolment token of a login that the mandatory policy answers `2fa_setup_required`. */
function setupToken(account) {
  fixture('PUT', '/api/v1/admin/two-factor-policy', { ...OPTIONAL_POLICY, required: true });
  try {
    return fixture('POST', '/api/v1/auth/login', { email: account.email, password: PASSWORD, device_info: DEVICE }, {
      expected: [202],
    }).json('token');
  } finally {
    fixture('PUT', '/api/v1/admin/two-factor-policy', OPTIONAL_POLICY);
  }
}

/** Runs `fn` with passkeys allowed by the policy, then puts the optional policy back. */
function withPasskeysAllowed(fn) {
  fixture('PUT', '/api/v1/admin/two-factor-policy', { ...OPTIONAL_POLICY, passkey_allowed: true });
  try {
    return fn();
  } finally {
    fixture('PUT', '/api/v1/admin/two-factor-policy', OPTIONAL_POLICY);
  }
}

/**
 * Runs `fn(token)` with the enrolment token of a login under a mandatory policy that accepts passkeys
 * (mandatory enrolment by passkey), then puts the optional policy back.
 */
function withPasskeyEnrolment(account, fn) {
  fixture('PUT', '/api/v1/admin/two-factor-policy', { ...OPTIONAL_POLICY, required: true, passkey_allowed: true });
  try {
    const token = fixture('POST', '/api/v1/auth/login', { email: account.email, password: PASSWORD, device_info: DEVICE }, {
      expected: [202],
    }).json('token');
    return fn(token);
  } finally {
    fixture('PUT', '/api/v1/admin/two-factor-policy', OPTIONAL_POLICY);
  }
}

// What a browser would send; nothing here is a real authenticator answer, so the routes refuse it.
const FORGED_SIGN_IN = {
  id: 'AAAA',
  rawId: 'AAAA',
  type: 'public-key',
  response: { authenticatorData: 'AAAA', clientDataJSON: 'AAAA', signature: 'AAAA', userHandle: null },
  extensions: {},
};
const FORGED_REGISTRATION = {
  id: 'AAAA',
  rawId: 'AAAA',
  type: 'public-key',
  response: { attestationObject: 'AAAA', clientDataJSON: 'AAAA' },
  extensions: {},
};

const policyHandlers = {
  'POST /api/v1/auth/passkey/options': ({ request }) =>
    withPasskeysAllowed(() =>
      check(request(), {
        'passkey sign-in options 200': (r) => r.status === 200 && !!r.json('id') && !!r.json('options.publicKey.challenge'),
      })),
  'POST /api/v1/auth/passkey': ({ request }) =>
    withPasskeysAllowed(() => {
      const ceremony = fixture('POST', '/api/v1/auth/passkey/options', {}).json('id');
      return check(
        request({
          body: { id: ceremony, credential: FORGED_SIGN_IN, device_info: DEVICE },
          params: { responseCallback: http.expectedStatuses(401) },
        }),
        { 'forged passkey 401': (r) => r.status === 401 && !r.headers.Authorization },
      );
    }),
  // Passkey proposed by the Login screen after a password sign-in: the challenge, a forged answer the
  // route refuses (400), and the name of a passkey that does not exist (404).
  // MAIR-1286: the challenge needs the current password of the signed-in account, not only its JWT.
  'POST /api/v1/user/me/passkeys/options/': ({ request }) =>
    withPasskeysAllowed(() => {
      const account = activeAccount('pk-options');
      const headers = bearer(login(account).jwt);
      const ok = check(request({ body: { current_password: PASSWORD }, headers }), {
        'passkey registration options 200': (r) => r.status === 200 && !!r.json('options.publicKey.challenge'),
      });
      deleteUser(account.id);
      return ok;
    }),
  'POST /api/v1/user/me/passkeys/': ({ request }) =>
    withPasskeysAllowed(() => {
      const account = activeAccount('pk-register');
      const headers = bearer(login(account).jwt);
      fixture('POST', '/api/v1/user/me/passkeys/options/', { current_password: PASSWORD }, { headers });
      const ok = check(
        request({
          headers,
          body: { label: 'k6', credential: FORGED_REGISTRATION },
          params: { responseCallback: http.expectedStatuses(400) },
        }),
        { 'forged registration 400': (r) => r.status === 400 },
      );
      deleteUser(account.id);
      return ok;
    }),
  'PATCH /api/v1/user/me/passkeys/{id}/': ({ request }) =>
    check(
      request({ path: { id: 999999999 }, body: { label: 'k6' }, params: { responseCallback: http.expectedStatuses(404) } }),
      { 'rename unknown passkey 404': (r) => r.status === 404 },
    ),
  // Mandatory enrolment by passkey: the challenge, then a forged answer the route refuses (400).
  'POST /api/v1/auth/passkey/setup/options': ({ request }) => {
    const account = activeAccount('passkey-setup-options');
    withPasskeyEnrolment(account, (token) =>
      check(request({ body: { token } }), {
        'passkey enrolment options 200': (r) => r.status === 200 && !!r.json('options.publicKey.challenge'),
      }));
    deleteUser(account.id);
  },
  'POST /api/v1/auth/passkey/setup': ({ request }) => {
    const account = activeAccount('passkey-setup');
    withPasskeyEnrolment(account, (token) => {
      fixture('POST', '/api/v1/auth/passkey/setup/options', { token });
      check(
        request({
          body: { token, label: 'k6', credential: FORGED_REGISTRATION },
          params: { responseCallback: http.expectedStatuses(400) },
        }),
        { 'forged enrolment 400': (r) => r.status === 400 && !r.headers.Authorization },
      );
    });
    deleteUser(account.id);
  },
  'POST /api/v1/auth/2fa/setup': ({ request }) => {
    const account = activeAccount('2fa-setup');
    check(request({ body: { token: setupToken(account) } }), {
      'mandatory setup 200': (r) => r.status === 200 && !!r.json('secret') && !!r.json('otpauth_uri'),
    });
    deleteUser(account.id);
  },
  'POST /api/v1/auth/2fa/confirm': ({ request }) => {
    const account = activeAccount('2fa-confirm');
    const token = setupToken(account);
    const secret = fixture('POST', '/api/v1/auth/2fa/setup', { token }).json('secret');
    const res = request({ body: { token, code: totp(secret, currentStep()) } });
    check(res, {
      'mandatory confirm 200': (r) =>
        r.status === 200 && !!r.headers.Authorization && !!r.json('refresh_token') && r.json('backup_codes').length === 10,
    });
    deleteUser(account.id);
  },
};

/**
 * The coverage of the `handlers` that run over the operations that run and `keep` accepts, `null`
 * when the module has none of them (its scenario is then dropped). An operation without a handler,
 * or a handler of no operation, still makes `createCoverage` abort the run.
 */
function coverageOf(handlers, keep) {
  const subset = specSubset(spec, (method, path) => runs(path) && keep(method, path));
  const own = {};
  for (const key of Object.keys(handlers)) {
    if (runs(key.slice(key.indexOf(' ') + 1))) own[key] = handlers[key];
  }
  if (Object.keys(subset.paths).length === 0) {
    const unused = Object.keys(own);
    if (unused.length > 0) throw new Error(`Handlers of no operation of the contract: ${unused.join(', ')}`);
    return null;
  }
  return createCoverage(own, { spec: subset });
}

const reads = coverageOf(readHandlers, (method, path) => READ_METHODS.includes(method) && !isPolicy(method, path));
const policyCoverage = coverageOf(policyHandlers, (method, path) => isPolicy(method, path));
const writes = coverageOf(writeHandlers, (method, path) => !READ_METHODS.includes(method) && !isPolicy(method, path));
/** Any of the coverages: they share the counters the coverage thresholds read. */
const anyCoverage = reads || writes || policyCoverage;
if (!anyCoverage) throw new Error(`No operation to run: check K6_MODULE (${ONLY})`);
/** The morning rush loads the password login: it runs with the module of that operation. */
const RUSH = runs('/api/v1/auth/login');

/** One `p(95)` threshold per operation (`op` tag) of `coverage`. */
function latencyThresholds(coverage, budgetMs) {
  const thresholds = {};
  if (!coverage) return thresholds;
  for (const operation of coverage.operations) {
    thresholds[`http_req_duration{op:${operation.op}}`] = [`p(95)<${budgetMs}`];
  }
  return thresholds;
}

const scenarios = {};
if (reads) {
  scenarios.reads = {
    executor: 'ramping-vus',
    exec: 'readScenario',
    stages: [
      { duration: '30s', target: Math.ceil(PROFILE.readVus / 2) }, // Ramp up
      { duration: '30s', target: PROFILE.readVus },
      { duration: '2m', target: PROFILE.readVus }, // Hold
      { duration: '20s', target: 0 }, // Ramp down
    ],
  };
}
if (writes) {
  scenarios.writes = {
    executor: 'constant-vus',
    exec: 'writeScenario',
    vus: PROFILE.writeVus,
    duration: '3m20s',
  };
}
if (RUSH) {
  scenarios.login_rush = {
    executor: 'ramping-arrival-rate',
    exec: 'loginRushScenario',
    startRate: 0,
    timeUnit: '1s',
    preAllocatedVUs: 50,
    maxVUs: 200,
    stages: [
      { duration: '30s', target: LOGIN_RUSH_RATE }, // Agents arrive
      { duration: '1m', target: LOGIN_RUSH_RATE }, // Peak
      { duration: '20s', target: 0 },
    ],
    startTime: '1m', // Once the reads reach their peak
  };
}
if (policyCoverage) {
  // MAIR-808: alone, once everything else is over (the policy makes every login answer 202); at
  // once when the module has nothing else to run.
  scenarios.policy = {
    executor: 'shared-iterations',
    exec: 'policyScenario',
    vus: 1,
    iterations: 1,
    startTime: Object.keys(scenarios).length > 0 ? '3m30s' : '0s',
    maxDuration: '1m',
  };
}

export const options = {
  // setup() creates the LOGIN_RUSH_ACCOUNTS accounts (four argon2 hashes each).
  setupTimeout: '3m',
  scenarios,
  thresholds: {
    ...anyCoverage.thresholds, // every operation exercised, no handler error (shared counters)
    ...latencyThresholds(reads, READ_BUDGET_MS),
    ...latencyThresholds(writes, WRITE_BUDGET_MS),
    ...latencyThresholds(policyCoverage, WRITE_BUDGET_MS),
    ...(RUSH ? { 'http_req_duration{op:login_rush}': [`p(95)<${LOGIN_RUSH_BUDGET_MS}`] } : {}),
    // The login rush must not be shed: every arrival gets a VU.
    dropped_iterations: ['count==0'],
    // Strict (MAIR-474): one unexpected error, wrong status or missing seeded row fails the run.
    http_req_failed: ['rate==0'],
    // A check can fail on a 2xx (missing header or body field) that http_req_failed accepts.
    checks: ['rate==1'],
  },
};

/** Login rush: active accounts, created through the business API. */
export function setup() {
  const rushAccounts = [];
  for (let i = 0; RUSH && i < LOGIN_RUSH_ACCOUNTS; i += 1) {
    rushAccounts.push(activeAccount('rush'));
  }
  return { rushAccounts };
}

export function teardown(data) {
  for (const account of data.rushAccounts) {
    deleteUser(account.id);
  }
}

export function readScenario(data) {
  reads.run({ headers: AUTH, data });
  sleep(1);
}

/** Once, alone: the two-factor policy and the mandatory enrolment (MAIR-808). */
export function policyScenario(data) {
  policyCoverage.run({ headers: AUTH, data });
}

export function writeScenario(data) {
  writes.run({ headers: AUTH, data });
  sleep(1);
}

/** One password login of a rush account, outside the coverage count (tagged `login_rush`). */
export function loginRushScenario(data) {
  const account = data.rushAccounts[exec.scenario.iterationInTest % data.rushAccounts.length];
  const res = http.post(
    `${BASE_URL}/api/v1/auth/login`,
    JSON.stringify({ email: account.email, password: PASSWORD, device_info: DEVICE }),
    { headers: { 'Content-Type': 'application/json' }, tags: { op: 'login_rush' } },
  );
  check(res, { 'rush login 200': (r) => r.status === 200 && !!r.headers.Authorization });
}
