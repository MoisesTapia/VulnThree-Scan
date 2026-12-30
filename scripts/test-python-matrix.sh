#!/bin/sh
set -eu

if [ "$#" -eq 0 ]; then
    set -- 3.8 3.9 3.10 3.11 3.12 3.13 3.14 3.15
fi

for version do
    echo "Testing Python $version"
    docker run --rm -v "$(pwd):/workspace:ro" -w /workspace --entrypoint /bin/sh \
        "python:$version-slim" scripts/test-python-current.sh
done
