#!/bin/sh
set -eu

if [ "$#" -eq 0 ]; then
    set -- 3.8 3.9 3.10 3.11 3.12 3.13 3.14 3.15
fi

for version do
    echo "Testing Python $version"
    docker run --rm -v "$(pwd):/workspace:ro" --entrypoint /bin/sh "python:$version-slim" -c '
        set -eu
        mkdir /tmp/project
        cp -R /workspace/cli /workspace/core /workspace/pyproject.toml /workspace/README.md /workspace/LICENSE /tmp/project/
        python -m pip install --only-binary=:all: /tmp/project pytest
        cd /tmp
        vulnthree --help >/dev/null
        python -c "from core.junit_generator import generate_junit_report; from xml.etree import ElementTree as E; E.fromstring(generate_junit_report(dict(status=\"completed\", coverage=[dict(status=\"success\")], results=[])))"
        cd /workspace
        python -W default -m pytest -p no:cacheprovider -o addopts= -q test/unit/test_cli.py test/unit/test_version_comparison.py
    '
done
