# shellcheck shell=bash
#
# Modules of the ZAP and k6 passes (MAIR-1406), sourced by security_test.sh, performance_test.sh
# and scripts/test-modules.sh. The list is the keys of tests/modules.json, in file order: the same
# file narrows the contract to one module in the ZAP container (tests/zap/module_spec.py) and in
# load-test.js, so there is one list for the scripts, the CI matrix and the coverage gates.

MODULES_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODULES_FILE="$MODULES_ROOT/tests/modules.json"

# Prints every module, one per line, in the order of tests/modules.json.
all_modules() {
    python3 -c 'import json, sys
for name in json.load(open(sys.argv[1], encoding="utf-8")):
    print(name)' "$MODULES_FILE"
}

# Prints the modules named by $1 (TEST_MODULES), one per line, without duplicates. The names are
# separated by commas and/or spaces; an empty value or `all` means every module. An unknown name
# is reported on stderr and makes the function return 1 (nothing on stdout).
select_modules() {
    local requested="${1:-}" known name selected="" names=()
    known="$(all_modules)" || return 1
    # `read -a` splits on the blanks without expanding globs (a `*` stays a name, and is refused).
    read -r -a names <<< "${requested//,/ }"
    # Every name is checked before `all` is applied: `all,bogus` fails like `bogus,all`.
    local every=0
    for name in "${names[@]}"; do
        if [ "$name" = "all" ]; then
            every=1
            continue
        fi
        if ! grep -qxF -- "$name" <<< "$known"; then
            echo "unknown module '$name' (known: $(echo "$known" | tr '\n' ' ')all)" >&2
            return 1
        fi
        grep -qxF -- "$name" <<< "$selected" || selected="$selected$name"$'\n'
    done
    if [ "$every" = 1 ] || [ -z "$selected" ]; then
        printf '%s\n' "$known"
    else
        printf '%s' "$selected"
    fi
}
