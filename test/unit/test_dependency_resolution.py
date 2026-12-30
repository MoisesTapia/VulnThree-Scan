import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest


def report_item(name, version, url, requires=None, requested=False):
    return {
        "requested": requested,
        "metadata": {
            "name": name,
            "version": version,
            "requires_dist": requires or [],
        },
        "download_info": {
            "url": url,
            "archive_info": {"hashes": {"sha256": "a" * 64}},
        },
    }


def fake_pip(monkeypatch, report):
    from core import dependencies

    calls = []

    def run(args, **kwargs):
        calls.append(args)
        if "--report" in args:
            Path(args[args.index("--report") + 1]).write_text(json.dumps(report))
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(dependencies.subprocess, "run", run)
    return calls


def test_resolution_records_effective_version_and_redacts_source(monkeypatch):
    from core.dependencies import resolve_dependencies

    calls = fake_pip(monkeypatch, {"install": [
        report_item("Demo_Package", "1.0.0", "https://user:secret@example.com/private/demo.whl?token=secret",
                    ["child>=2"], requested=True),
        report_item("child", "2.1", "https://files.example.org/child.whl"),
    ]})
    result = resolve_dependencies("demo-package==1.0", allow_unsafe_build=True)
    assert result.requested_version == "1.0"
    assert result.root.name == "Demo_Package"
    assert result.root.version == "1.0.0"
    assert result.root.source == "https://example.com"
    assert result.root.sha256 == "a" * 64
    assert [(item.name, item.version) for item in result.dependencies] == [("child", "2.1")]
    assert result.requirements == ("child>=2",)
    assert "--ignore-installed" in calls[-1]
    assert "demo-package==1.0" in calls[-1]


@pytest.mark.parametrize("items", [
    [],
    [report_item("demo", "2.0", "https://example.com/demo.whl")],
    [report_item("other", "1.0", "https://example.com/other.whl")],
    [report_item("demo", "1.0+local", "https://example.com/demo.whl")],
    [report_item("demo", "1.0", "https://example.com/demo.whl"),
     report_item("demo", "1.0", "https://example.com/demo2.whl")],
])
def test_resolution_rejects_missing_or_different_root(monkeypatch, items):
    from core.dependencies import resolve_dependencies

    fake_pip(monkeypatch, {"install": items})
    with pytest.raises(RuntimeError, match="root package"):
        resolve_dependencies("demo==1.0", allow_unsafe_build=True)


def test_resolution_failure_is_not_an_empty_tree(monkeypatch):
    from core import dependencies

    calls = []

    def fail(args, **kwargs):
        calls.append(args)
        if "--report" in args:
            raise subprocess.CalledProcessError(1, args, stderr=b"private token")
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(dependencies.subprocess, "run", fail)
    with pytest.raises(RuntimeError, match="Could not resolve demo==9.9") as error:
        dependencies.resolve_dependencies("demo==9.9", allow_unsafe_build=True)
    assert "private token" not in str(error.value)
    assert sum("--report" in args for args in calls) == 1


def test_declared_resolution_uses_no_deps_and_validates_input(monkeypatch):
    from core.dependencies import resolve_dependencies

    calls = fake_pip(monkeypatch, {"install": [
        report_item("demo", "1", "file:///tmp/demo.whl", ["child>=2"]),
    ]})
    result = resolve_dependencies("demo==1", include_transitive=False, allow_unsafe_build=True)
    assert "--no-deps" in calls[-1]
    assert result.root.source == "file://"
    with pytest.raises(ValueError):
        resolve_dependencies("demo==1; python_version > '3'")


def test_real_pip_resolves_local_wheels_and_rejects_missing_version(tmp_path, monkeypatch, capsys):
    from cli import main
    from core.dependencies import resolve_dependencies

    def wheel(name, version, requirements=()):
        info = f"{name}-{version}.dist-info"
        metadata = f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
        metadata += "".join(f"Requires-Dist: {requirement}\n" for requirement in requirements)
        with zipfile.ZipFile(tmp_path / f"{name}-{version}-py3-none-any.whl", "w") as archive:
            archive.writestr(f"{info}/METADATA", metadata + "\n")
            archive.writestr(f"{info}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
            archive.writestr(f"{info}/RECORD", "")

    wheel("demo_pkg", "1.0.0", ["child>=2"])
    wheel("child", "2.1", [
        "leaf==3",
        "private @ https://user:secret@example.com/private.whl?token=secret ; extra == 'private'",
    ])
    wheel("leaf", "3")
    monkeypatch.setenv("PIP_NO_INDEX", "1")
    monkeypatch.setenv("PIP_FIND_LINKS", str(tmp_path))
    monkeypatch.setenv("PIP_CONFIG_FILE", os.devnull)
    result = resolve_dependencies("demo-pkg==1.0", allow_unsafe_build=True)
    assert result.root.version == "1.0.0"
    assert result.root.source == "file://"
    assert {(item.name, item.version) for item in result.dependencies} == {("child", "2.1"), ("leaf", "3")}
    assert result.requirements == ("child>=2",)
    with pytest.raises(RuntimeError, match="Could not resolve demo-pkg==9"):
        resolve_dependencies("demo-pkg==9", allow_unsafe_build=True)
    monkeypatch.setattr(main, "load_dotenv", lambda: False)
    report_path = tmp_path / "resolution.json"
    monkeypatch.setattr(sys, "argv", ["vulnthree", "-rt", "demo-pkg==1.0", "--allow-unsafe-build",
                                      "--dependency-report", str(report_path)])
    main.main()
    output = capsys.readouterr().out
    assert "Requested: demo-pkg==1.0" in output
    assert "demo_pkg==1.0.0 (source: file://" in output
    assert "child==2.1 (source: file://" in output
    report = json.loads(report_path.read_text())
    record = report["resolutions"][0]
    assert record["requested"] == {"name": "demo-pkg", "version": "1.0"}
    assert record["artifact"]["version"] == "1.0.0"
    assert record["artifact"]["source"] == "file://"
    assert record["declared_dependencies"] == ["child"]
    artifacts = {item["name"]: item for item in record["dependencies"]}
    assert artifacts["child"]["version"] == "2.1"
    assert artifacts["child"]["declared_dependencies"] == ["leaf", "private"]
    assert artifacts["leaf"]["declared_dependencies"] == []
    assert "secret" not in report_path.read_text()
    assert "private.whl" not in report_path.read_text()
    monkeypatch.setattr(sys, "argv", ["vulnthree", "-dt", "demo-pkg==9", "--allow-unsafe-build",
                                      "--dependency-report", str(report_path)])
    with pytest.raises(SystemExit) as error:
        main.main()
    assert error.value.code == 2
    assert "Could not resolve demo-pkg==9" in capsys.readouterr().err
    assert json.loads(report_path.read_text()) == report


def test_cli_scans_effective_versions_and_displays_provenance(monkeypatch, capsys):
    from cli import main
    from core.dependencies import DependencyResolution, ResolvedArtifact

    root = ResolvedArtifact("demo", "1.0.0", "https://example.com", None)
    child = ResolvedArtifact("child", "2.1", "https://files.example.org", None)
    monkeypatch.setattr(main, "resolve_dependencies", lambda *args, **kwargs: DependencyResolution("demo", "1.0", root, (child,), ()))
    scanned = []
    monkeypatch.setattr(main.scanner, "scan_specific_libs", lambda pins: scanned.extend(pins) or {})
    monkeypatch.setattr(main, "_finish_scan", lambda *args: None)
    monkeypatch.setattr(sys, "argv", ["vulnthree", "-rt", "demo==1.0", "--scan", "--allow-unsafe-build"])
    main._main()
    assert scanned == ["child==2.1", "demo==1.0.0"]
    output = capsys.readouterr().out
    assert "Requested: demo==1.0" in output
    assert "demo==1.0.0 (source: https://example.com" in output
    assert "child==2.1 (source: https://files.example.org" in output


def test_declared_report_omits_urls_from_dependency_metadata(tmp_path, monkeypatch):
    from cli import main
    from core.dependencies import DependencyResolution, ResolvedArtifact

    root = ResolvedArtifact("demo", "1.0", "https://example.com", None)
    result = DependencyResolution("demo", "1.0", root, (),
                                  ("child @ https://user:secret@example.com/private.whl?token=secret",))
    monkeypatch.setattr(main, "resolve_dependencies", lambda *args, **kwargs: result)
    monkeypatch.setattr(main, "load_dotenv", lambda: False)
    path = tmp_path / "declared.json"
    monkeypatch.setattr(sys, "argv", ["vulnthree", "-dt", "demo==1.0", "--allow-unsafe-build", "--dependency-report", str(path)])
    main.main()
    content = path.read_text()
    assert "secret" not in content and "private.whl" not in content
    record = json.loads(content)["resolutions"][0]
    assert record["kind"] == "declared"
    assert record["declared_dependencies"] == ["child"]
    assert record["dependencies"] == []


@pytest.mark.parametrize("requirements", [{"name": "child"}, ["not a valid requirement !!!"]])
def test_resolution_rejects_invalid_transitive_declarations(monkeypatch, requirements):
    from core.dependencies import resolve_dependencies

    child = report_item("child", "1", "https://example.com/child.whl")
    child["metadata"]["requires_dist"] = requirements
    fake_pip(monkeypatch, {"install": [
        report_item("demo", "1", "https://example.com/demo.whl"),
        child,
    ]})
    with pytest.raises(RuntimeError, match="invalid .*requirement"):
        resolve_dependencies("demo==1", allow_unsafe_build=True)


def test_declared_diagram_uses_the_verified_artifact(monkeypatch):
    from cli import main
    from core.dependencies import DependencyResolution, ResolvedArtifact

    root = ResolvedArtifact("demo", "1.0.0", "file://", None)
    result = DependencyResolution("demo", "1.0", root, (), ("child>=2",))
    monkeypatch.setattr(main, "resolve_dependencies", lambda *args, **kwargs: result)
    monkeypatch.setattr(main, "load_dotenv", lambda: False)
    diagrams = []
    monkeypatch.setattr(main, "generate_dependency_diagram", lambda package, deps: diagrams.append((package, deps)))
    monkeypatch.setattr(sys, "argv", ["vulnthree", "-dt", "demo==1.0", "-d", "--allow-unsafe-build"])
    main.main()
    assert diagrams == [("demo==1.0.0", ["child"])]


@pytest.mark.parametrize("info", [{}, {"url": "https://example.com/a.whl", "archive_info": {"hashes": {
    "sha256": "not-a-hash",
}}}, {"url": "unknown://example.com/a.whl"}])
def test_resolution_rejects_unverifiable_provenance(monkeypatch, info):
    from core.dependencies import resolve_dependencies

    item = report_item("demo", "1", "https://example.com/demo.whl")
    item["download_info"] = info
    fake_pip(monkeypatch, {"install": [item]})
    with pytest.raises(RuntimeError):
        resolve_dependencies("demo==1", allow_unsafe_build=True)


@pytest.mark.parametrize("transitive", [False, True])
def test_pip_resolution_requires_explicit_unsafe_opt_in(monkeypatch, transitive):
    from core import dependencies

    calls = []
    monkeypatch.setattr(dependencies.subprocess, "run", lambda *args, **kwargs: calls.append(args))
    with pytest.raises(RuntimeError, match="--allow-unsafe-build"):
        dependencies.resolve_dependencies("demo==1", include_transitive=transitive)
    assert calls == []


def test_cli_refuses_pip_resolution_without_opt_in(monkeypatch, capsys):
    from cli import main

    monkeypatch.setattr(sys, "argv", ["vulnthree", "-rt", "demo==1"])
    monkeypatch.setattr(main, "resolve_dependencies", lambda *args, **kwargs: pytest.fail("pip was invoked"))
    with pytest.raises(SystemExit) as error:
        main._main()
    assert error.value.code == 2
    assert "--allow-unsafe-build" in capsys.readouterr().err


class MetadataResponse:
    def __init__(self, payload, status_code=200):
        self.payload = payload
        self.status_code = status_code

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def iter_content(self, chunk_size):
        yield self.payload


def test_pypi_metadata_lookup_never_executes_package_code(monkeypatch):
    from core import dependencies

    content = json.dumps({"info": {
        "name": "Demo_Package", "version": "1.0.0", "requires_dist": ["child>=2", "extra; extra == 'test'"],
    }}).encode()
    calls = []

    def request(method, url, **kwargs):
        calls.append((method, url, kwargs))
        return MetadataResponse(content)

    monkeypatch.setattr(dependencies.http_client, "request", request)
    monkeypatch.setattr(dependencies.subprocess, "run", lambda *args, **kwargs: pytest.fail("executed code"))
    result = dependencies.fetch_pypi_declared_dependencies("demo-package==1.0")
    assert (result.name, result.version, result.source) == ("Demo_Package", "1.0.0", "https://pypi.org")
    assert result.requirements_available
    assert dependencies.declared_dependency_names(result) == ["child", "extra"]
    assert calls == [("get", "https://pypi.org/pypi/demo-package/1.0/json",
                      {"stream": True, "allow_redirects": False})]


def test_pypi_metadata_lookup_marks_missing_declarations_as_unknown(monkeypatch):
    from core import dependencies

    content = json.dumps({"info": {"name": "demo", "version": "1", "requires_dist": None}}).encode()
    monkeypatch.setattr(dependencies.http_client, "request", lambda *args, **kwargs: MetadataResponse(content))
    result = dependencies.fetch_pypi_declared_dependencies("demo==1")
    assert result.requirements == ()
    assert not result.requirements_available


@pytest.mark.parametrize("payload", [
    b"not-json",
    json.dumps({"info": {"name": "other", "version": "1"}}).encode(),
    json.dumps({"info": {"name": "demo", "version": "2"}}).encode(),
    json.dumps({"info": {"name": "demo", "version": "1", "requires_dist": ["invalid !!!"]}}).encode(),
    b"x" * (2 * 1024 * 1024 + 1),
])
def test_pypi_metadata_lookup_rejects_invalid_or_oversized_responses(monkeypatch, payload):
    from core import dependencies

    monkeypatch.setattr(dependencies.http_client, "request", lambda *args, **kwargs: MetadataResponse(payload))
    with pytest.raises(RuntimeError):
        dependencies.fetch_pypi_declared_dependencies("demo==1")


@pytest.mark.parametrize("status", [302, 404, 500])
def test_pypi_metadata_lookup_rejects_redirects_and_http_failures(monkeypatch, status):
    from core import dependencies

    monkeypatch.setattr(dependencies.http_client, "request",
                        lambda *args, **kwargs: MetadataResponse(b"", status_code=status))
    with pytest.raises(RuntimeError, match=f"HTTP {status}"):
        dependencies.fetch_pypi_declared_dependencies("demo==1")
