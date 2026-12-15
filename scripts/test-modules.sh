#!/usr/bin/env bash
#
# Usage: scripts/test-modules.sh <zap|k6>
#
# Prints the modules of the ZAP (`zap`) or k6 (`k6`) gate, one per line and nothing else on stdout.
# The staging promotion of mairie360/CICD runs one matrix job per line, with TEST_MODULES=<module>
# passed to security_test.sh / performance_test.sh (MAIR-1406). Both gates have the same modules:
# every module owns operations of the contract, so each one has something to scan and to load.
# Reads tests/modules.json only (python3): no Docker, no build, no file written.
set -euo pipefail

# shellcheck source=scripts/modules.sh
source "$(dirname "${BASH_SOURCE[0]}")/modules.sh"

case "${1:-}" in
    zap | k6)
        all_modules
        ;;
    *)
        echo "usage: $0 <zap|k6>" >&2
        exit 2
        ;;
esac
