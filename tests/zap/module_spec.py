#!/usr/bin/env python3
"""Write the OpenAPI document of one module of the API, for a ZAP scan of that module alone.

Usage: module_spec.py <spec URL> <modules.json> <module> <output file>

The API documents every route group in one contract. security_test.sh scans the modules of
tests/modules.json one after the other, each on a fresh stack and from the contract narrowed to
its paths, so that the OpenAPI coverage gate (mairie360/CICD tests/zap/zap_hooks.py) checks the
operations of that module only; the staging promotion runs one module per matrix job (MAIR-1406).
A path goes to the module with the longest matching prefix (`/api/v1/auth/2fa/...` is 2fa's, the
rest of `/api/v1/auth` is login's). A path of no module fails the scan: the union of the modules
must cover the whole contract (tests/mair_1406_test_modules.rs checks it in `cargo test`).
"""
import json
import sys
import urllib.request


def owner(path, modules):
    """The module whose longest prefix matches `path` on a segment boundary, or None."""
    best, best_length = None, -1
    for module, prefixes in modules.items():
        for prefix in prefixes:
            matches = path == prefix or path.startswith(prefix.rstrip("/") + "/")
            if matches and len(prefix) > best_length:
                best, best_length = module, len(prefix)
    return best


def main():
    spec_url, modules_file, module, output = sys.argv[1:5]
    with open(modules_file, encoding="utf-8") as handle:
        modules = json.load(handle)
    if module not in modules:
        sys.exit(f"unknown module {module}: {', '.join(modules)}")
    with urllib.request.urlopen(spec_url, timeout=30) as response:
        spec = json.load(response)
    orphans = sorted(path for path in spec["paths"] if owner(path, modules) is None)
    if orphans:
        sys.exit(f"paths of no module in {modules_file}: {orphans}")
    spec["paths"] = {
        path: item for path, item in spec["paths"].items() if owner(path, modules) == module
    }
    if not spec["paths"]:
        sys.exit(f"module {module} has no path in the contract")
    with open(output, "w", encoding="utf-8") as handle:
        json.dump(spec, handle)
    print(f"{module}: {len(spec['paths'])} paths written to {output}")


if __name__ == "__main__":
    main()
