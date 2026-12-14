#!/bin/sh
# Entry point of the ZAP container (docker-compose-security.yml): narrows the contract served by
# the API to the module named by ZAP_MODULE, then runs zap-api-scan.py on it with the arguments
# given, so that the OpenAPI coverage gate checks the operations of that module only (MAIR-1406).
# security_test.sh scans the modules of tests/modules.json one after the other, or only the ones
# TEST_MODULES names (one per job of the staging promotion).
set -e
python3 /zap/wrk/module_spec.py "${SPEC_URL:?SPEC_URL must be set}" /zap/wrk/modules.json \
    "${ZAP_MODULE:?ZAP_MODULE must be set}" /zap/wrk/module-spec.json
exec zap-api-scan.py -t module-spec.json "$@"
