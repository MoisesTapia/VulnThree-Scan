#!/bin/sh
set -eu

workspace=$(pwd)
tmpdir=$(mktemp -d)
mkdir "$tmpdir/project" "$tmpdir/wheels"
cp -R cli core pyproject.toml README.md LICENSE "$tmpdir/project/"
python -m pip wheel --no-deps --wheel-dir "$tmpdir/wheels" "$tmpdir/project"
python -m pip install --only-binary=:all: "$tmpdir"/wheels/vulnthree-*.whl pytest

cd "$tmpdir"
vulnthree --help >/dev/null
python -W default "$workspace/scripts/verify-installed-wheel.py"

cd "$workspace"
python -W default -m pytest -p no:cacheprovider -o addopts= --strict-markers -q \
    test/unit/test_cli.py test/unit/test_version_comparison.py \
    test/unit/test_osv_parser.py test/unit/test_nvd_candidates.py \
    test/unit/test_http_client.py test/unit/test_cache.py \
    test/unit/test_rate_limit.py test/unit/test_dependency_resolution.py \
    test/unit/test_installed_packages.py
