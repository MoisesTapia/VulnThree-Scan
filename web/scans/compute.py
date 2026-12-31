"""Compute scan results in an isolated child process without writing to the database."""

import json
import os
import sys

MAX_RESULT_BYTES = 20 * 1024 * 1024


def main():
    request = json.load(sys.stdin)
    if request["scan_type"] == "single":
        from core.vulnerability_scanner import scan_multiple_libraries
        results = scan_multiple_libraries([request["packages_input"]])
    elif request["scan_type"] in ("requirements", "lambda_layer"):
        from core.scanner import scan_requirements_content
        results = scan_requirements_content(request["packages_input"])
    elif request["scan_type"] == "sbom":
        from web.scans.sbom import scan_sbom_inventory
        results = scan_sbom_inventory(request["packages_input"])
    elif request["scan_type"] == "composer":
        from core.composer import parse_composer_lock
        from core.scanner import scan_composer_packages
        results = scan_composer_packages(parse_composer_lock(request["packages_input"].encode("utf-8")))
    elif request["scan_type"] == "monitoring":
        from web.scans.monitoring import compute_monitoring_scan
        results = compute_monitoring_scan(request["packages_input"])
    else:
        raise ValueError("Unsupported asynchronous scan type.")

    size = 0
    with os.fdopen(int(sys.argv[1]), "wb") as output:
        for chunk in json.JSONEncoder(allow_nan=False).iterencode(results):
            encoded = chunk.encode("utf-8")
            size += len(encoded)
            if size > MAX_RESULT_BYTES:
                raise ValueError("Scan results exceed the worker output limit.")
            output.write(encoded)


if __name__ == "__main__":
    main()
