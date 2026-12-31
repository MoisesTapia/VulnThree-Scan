import json

import pytest

from core.composer import composer_lock_snapshot, parse_composer_lock


def lock(packages=None, development=None):
    return json.dumps({
        "packages": packages or [],
        "packages-dev": development or [],
    }).encode()


def test_composer_lock_extracts_production_and_development_without_private_metadata():
    packages = parse_composer_lock(lock(
        [{"name": "symfony/http-foundation", "version": "v6.4.0",
          "source": {"url": "https://user:secret@example.invalid/repo"}}],
        [{"name": "phpunit/phpunit", "version": "10.5.0"}],
    ))
    assert packages == [
        {"name": "symfony/http-foundation", "version": "v6.4.0", "scope": "production"},
        {"name": "phpunit/phpunit", "version": "10.5.0", "scope": "development"},
    ]


def test_composer_graph_keeps_only_declared_package_names():
    from core.composer import composer_dependencies

    raw = lock([
        {"name": "vendor/app", "version": "1.0", "require": {
            "vendor/lib": "^2", "php": ">=8", "ext-json": "*", "vendor/virtual": "dev-private-token",
        }},
        {"name": "vendor/lib", "version": "2.3"},
    ])
    packages = parse_composer_lock(raw)
    graph = composer_dependencies(raw)
    assert graph == {"vendor/app": ["vendor/lib", "vendor/virtual"], "vendor/lib": []}
    snapshot = composer_lock_snapshot(packages, graph)
    assert "dev-private-token" not in snapshot
    assert composer_dependencies(snapshot.encode()) == graph
    assert parse_composer_lock(snapshot.encode()) == packages


def test_composer_graph_rejects_malformed_requirements():
    from core.composer import composer_dependencies

    with pytest.raises(ValueError, match="requirements"):
        composer_dependencies(lock([{"name": "vendor/app", "version": "1", "require": ["vendor/lib"]}]))
    with pytest.raises(ValueError, match="dependency"):
        composer_dependencies(lock([{"name": "vendor/app", "version": "1", "require": {"../bad": "*"}}]))


@pytest.mark.parametrize("raw", [
    b'{"require":{"symfony/http-foundation":"^6.0"}}',
    b'{"packages":[],"packages":[],"packages-dev":[]}',
    lock([{"name": "../evil", "version": "1.0"}]),
    lock([{"name": "vendor/package", "version": "1.0\nother"}]),
    lock([{"name": "vendor/package", "version": "https://user:secret@example.invalid"}]),
    lock([{"name": "vendor/package", "version": "1"}],
         [{"name": "vendor/package", "version": "2"}]),
    lock([{"name": f"vendor/pkg{i}", "version": "1"} for i in range(501)]),
    b"x" * (2 * 1024 * 1024 + 1),
])
def test_rejects_invalid_or_unbounded_lockfiles(raw):
    with pytest.raises(ValueError):
        parse_composer_lock(raw)


def test_composer_scan_queries_packagist_with_separate_cache_and_scopes(monkeypatch):
    from core import scanner
    from core.cache import SimpleCache
    from core.scan_contract import result_coverage

    calls = []

    class Response:
        status_code = 200

        def raise_for_status(self):
            pass

        def json(self):
            return {}

    def request(method, url, **kwargs):
        calls.append(kwargs["json"])
        return Response()

    monkeypatch.setattr(scanner, "osv_cache", SimpleCache("test", persist=False))
    monkeypatch.setattr(scanner, "provider_request", request)
    packages = parse_composer_lock(lock(
        [{"name": "vendor/package", "version": "1.0"}],
        [{"name": "vendor/dev-package", "version": "dev-main"}],
    ))
    scanner.osv_vuln_check("vendor/package", "1.0")
    results = scanner.scan_composer_packages(packages)
    assert calls == [
        {"package": {"name": "vendor/package", "ecosystem": "PyPI"}, "version": "1.0"},
        {"package": {"name": "vendor/package", "ecosystem": "Packagist"}, "version": "1.0"},
    ]
    coverage = result_coverage(results)
    assert [(entry["ecosystem"], entry["scope"], entry["status"]) for entry in coverage] == [
        ("composer", "production", "success"), ("composer", "development", "skipped"),
    ]


def test_cli_scans_composer_lock_and_generates_scoped_json(monkeypatch, tmp_path, capsys):
    import sys
    from cli import main
    from core import scanner

    path = tmp_path / "composer.lock"
    path.write_bytes(lock(
        [{"name": "vendor/package", "version": "1.0"}],
        [{"name": "vendor/tool", "version": "2.0"}],
    ))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(scanner, "osv_vuln_check", lambda name, version, ecosystem="PyPI": {
        "version": version, "vulnerabilities": [],
    })
    monkeypatch.setattr(sys, "argv", ["vulnthree", "--composer-lock", str(path), "--output"])
    main.main()
    report = json.loads((tmp_path / "reports" / "vulnthree_report.json").read_text())
    assert report["vendor/package"]["ecosystem"] == "composer"
    assert report["vendor/package"]["scope"] == "production"
    assert report["vendor/tool"]["scope"] == "development"
    monkeypatch.setattr(sys, "argv", ["vulnthree", "--composer-lock", str(path)])
    main.main()
    assert "Composer · development" in capsys.readouterr().out


@pytest.mark.parametrize(("format", "filename", "generator"), [
    ("cyclonedx-json", "vulnthree_cyclonedx.cdx.json", "to_cyclonedx"),
    ("spdx-json", "vulnthree_spdx.spdx.json", "to_spdx"),
])
def test_composer_report_uses_composer_purl(tmp_path, format, filename, generator):
    from core import formatter
    from web.scans.sbom import parse_sbom

    getattr(formatter, generator)({
        "vendor/package": {"version": "v1.2.3", "ecosystem": "composer", "vulnerabilities": []},
    }, str(tmp_path))
    report = json.loads((tmp_path / filename).read_text())
    assert "pkg:composer/vendor/package@v1.2.3" in json.dumps(report)
    parsed = parse_sbom((tmp_path / filename).read_bytes(), format)
    assert any(item["name"] == "vendor/package" and item["status"] == "ready"
               and item["scope"] == "unknown" for item in parsed.components)


def test_composer_worker_computes_from_sanitized_snapshot(monkeypatch, tmp_path):
    import io
    import os
    import sys
    from web.scans import compute

    snapshot = composer_lock_snapshot(parse_composer_lock(lock(
        [{"name": "vendor/package", "version": "1.0"}],
        [{"name": "vendor/tool", "version": "dev-main"}],
    )))
    monkeypatch.setattr("core.scanner.osv_vuln_check", lambda name, version, ecosystem="PyPI": {
        "version": version, "vulnerabilities": [],
    })
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({
        "scan_type": "composer", "packages_input": snapshot,
    })))
    output = tmp_path / "output.json"
    with output.open("wb") as stream:
        monkeypatch.setattr(sys, "argv", ["compute", str(os.dup(stream.fileno()))])
        compute.main()
    result = json.loads(output.read_text())
    assert result["vendor/package"]["scope"] == "production"
    assert result["vendor/tool"]["coverage_status"] == "skipped"


def test_composer_cli_exits_incomplete_for_branch_versions(monkeypatch, tmp_path):
    import sys
    from cli import main

    path = tmp_path / "composer.lock"
    path.write_bytes(lock([{"name": "vendor/package", "version": "dev-main"}]))
    monkeypatch.setattr(sys, "argv", ["vulnthree", "--composer-lock", str(path)])
    with pytest.raises(SystemExit) as exc:
        main.main()
    assert exc.value.code == 2


def test_historical_scope_does_not_treat_composer_as_python():
    from types import SimpleNamespace
    from web.scans.historical import scan_scope

    snapshot = composer_lock_snapshot([{
        "name": "vendor/package", "version": "1.0", "scope": "production",
    }])
    scan = SimpleNamespace(status="completed", packages_input=snapshot, coverage=[{
        "package_name": "vendor/package", "package_version": "1.0", "source": "osv",
        "status": "success", "ecosystem": "composer", "scope": "production",
    }])
    assert scan_scope(scan) is None
