#!/usr/bin/env bash

# Runs the OWASP ZAP scan (docker-compose-security.yml) against the API, one module after the
# other. A module fails when its `security-scan` service exits non-zero (any WARN/FAIL alert, or an
# operation of the module the scan never reached); the script exits non-zero when one module failed
# and names the failed modules.
#
# The API under test is the image named by IMAGE_REF. CI sets it to the published
# ghcr.io/mairie360/auth-api:dev-<sha> image (the one promoted to staging and prod); when it is
# empty (local usage) the image is built from development.Dockerfile as auth-api:local.

# Modules of the scan (MAIR-1406, tests/modules.json through scripts/modules.sh): each runs on a
# fresh stack with its own seed, and the ZAP OpenAPI coverage gate checks the operations of that
# module only. TEST_MODULES (comma- or space-separated names, `all` or empty for every module) picks
# the ones to run: the staging promotion runs one module per matrix job. Chosen first, so that an
# unknown name fails before anything is built or started. TEST_MODULES_DRY_RUN=1 prints the
# selection and stops there (tests/mair_1406_test_modules.rs).
# shellcheck source=scripts/modules.sh
source "$(dirname "$0")/scripts/modules.sh" || exit 1
MODULES="$(select_modules "${TEST_MODULES:-}")" || exit 1
if [ "${TEST_MODULES_DRY_RUN:-}" = "1" ]; then
    # shellcheck disable=SC2086 # one word per module name ([a-z0-9-]+, checked by select_modules)
    printf 'would run module: %s\n' $MODULES
    exit 0
fi

COMPOSE_FILE="docker-compose-security.yml"
SERVICE_NAME="security-scan"

if [ -z "${IMAGE_REF:-}" ]; then
    echo "==> [0/4] IMAGE_REF is empty: building auth-api:local from development.Dockerfile..."
    IMAGE_REF="auth-api:local"
    docker build -f development.Dockerfile -t "$IMAGE_REF" . || exit 1
fi
export IMAGE_REF
echo "==> API image under test: $IMAGE_REF"

# Random Ed25519 key pair for this run and the admin JWT signed with it (MAIR-428, MAIR-680).
# shellcheck source=stack_secrets.sh
source ./stack_secrets.sh || exit 1

# Shared CI test files (OpenAPI coverage gate, MAIR-194: ZAP hook and k6 coverage module). CI
# checks mairie360/CICD out as cicd-repo/; locally it is cloned once at the cicd_version pinned in
# .github/workflows/cicd.yml (override with CICD_VERSION, e.g. a branch not released yet).
CICD_DIR="cicd-repo"
if [ ! -f "$CICD_DIR/tests/k6/coverage.js" ]; then
    CICD_VERSION="${CICD_VERSION:-$(sed -n 's/^[[:space:]]*cicd_version:[[:space:]]*"\{0,1\}\([^[:space:]#"]*\).*/\1/p' .github/workflows/cicd.yml | head -n 1)}"
    echo "==> Fetching mairie360/CICD $CICD_VERSION into $CICD_DIR/..."
    rm -rf "$CICD_DIR"
    # A commit SHA (how cicd.yml pins mairie360/CICD, MAIR-1304) is fetched as is; a tag or a branch
    # (CICD_VERSION override) is cloned.
    if [[ "$CICD_VERSION" =~ ^[0-9a-f]{40}$ ]]; then
        { git init --quiet "$CICD_DIR" \
            && git -C "$CICD_DIR" fetch --quiet --depth 1 https://github.com/mairie360/CICD "$CICD_VERSION" \
            && git -C "$CICD_DIR" checkout --quiet FETCH_HEAD; } || exit 1
    else
        git clone --quiet --depth 1 --branch "$CICD_VERSION" https://github.com/mairie360/CICD "$CICD_DIR" || exit 1
    fi
fi

EXIT_CODE=0
FAILED=""
for ZAP_MODULE in $MODULES; do
    export ZAP_MODULE
    echo "==> [$ZAP_MODULE 1/4] Starting the stack and the ZAP scan of module $ZAP_MODULE..."
    # Fresh stack: a volume left by a previous run would hand this one its rows.
    if ! docker compose -f "$COMPOSE_FILE" down -v --remove-orphans > /dev/null 2>&1; then
        echo "==> Module $ZAP_MODULE: the previous stack could not be removed, the module does not run"
        EXIT_CODE=1
        FAILED="$FAILED $ZAP_MODULE"
        continue
    fi
    if ! docker compose -f "$COMPOSE_FILE" up -d; then
        # The scan never started: do not wait on a container a previous module may have left.
        echo "==> Module $ZAP_MODULE: the stack did not start, the module does not run"
        docker compose -f "$COMPOSE_FILE" down -v --remove-orphans
        EXIT_CODE=1
        FAILED="$FAILED $ZAP_MODULE"
        continue
    fi

    echo "==> [$ZAP_MODULE 2/4] Waiting for the ZAP scan to finish..."
    docker compose -f "$COMPOSE_FILE" wait "$SERVICE_NAME"
    MODULE_EXIT=$?

    echo "==> [$ZAP_MODULE 3/4] Report (logs)..."
    docker compose -f "$COMPOSE_FILE" logs "$SERVICE_NAME"

    echo "==> [$ZAP_MODULE 4/4] Cleaning up the containers..."
    docker compose -f "$COMPOSE_FILE" down -v --remove-orphans

    echo "==> Module $ZAP_MODULE: exit code $MODULE_EXIT"
    if [ "$MODULE_EXIT" -ne 0 ]; then
        EXIT_CODE=$MODULE_EXIT
        FAILED="$FAILED $ZAP_MODULE"
    fi
done

echo "----------------------------------------"
echo "Final exit code: $EXIT_CODE${FAILED:+ (failed modules:$FAILED)}"
echo "----------------------------------------"

exit $EXIT_CODE
