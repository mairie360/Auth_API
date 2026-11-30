#!/usr/bin/env bash

# Runs the Postman collection committed under tests/postman/ with newman
# (docker-compose-integration.yml). The exit code of the `newman` service is the exit code of
# this script, so CI fails on the first failing request (`--bail`). No Postman account or API
# key is needed.
#
# The API under test is the image named by IMAGE_REF. CI sets it to the published
# ghcr.io/mairie360/auth-api:dev-<sha> image (the one promoted to staging and prod); when it is
# empty (local usage) the image is built from development.Dockerfile as auth-api:local.

COMPOSE_FILE="docker-compose-integration.yml"
SERVICE_NAME="newman"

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

echo "==> [1/4] Starting the stack and the newman collection..."
docker compose -f "$COMPOSE_FILE" up -d

echo "==> [2/4] Waiting for the newman collection to finish..."
docker compose -f "$COMPOSE_FILE" wait "$SERVICE_NAME"
EXIT_CODE=$?

echo "==> [3/4] Report (logs)..."
docker compose -f "$COMPOSE_FILE" logs "$SERVICE_NAME"

echo "==> [4/4] Cleaning up the containers..."
docker compose -f "$COMPOSE_FILE" down -v

echo "----------------------------------------"
echo "Final exit code: $EXIT_CODE"
echo "----------------------------------------"

exit $EXIT_CODE
