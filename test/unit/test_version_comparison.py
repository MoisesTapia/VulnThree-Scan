import json

import pytest

from core import version_comparison as versions


def test_pypi_candidates_are_stable_newer_and_not_yanked(monkeypatch):
    class Response:
        status_code = 200

        def raise_for_status(self):
            pass

        def iter_content(self, chunk_size):
            yield json.dumps({"files": [
                {"filename": "demo-1.0-py3-none-any.whl", "yanked": False},
                {"filename": "demo-2.0.tar.gz", "yanked": False},
                {"filename": "demo-3.0rc1-py3-none-any.whl", "yanked": False},
                {"filename": "demo-4.0.tar.gz", "yanked": True},
                {"filename": "demo-6.0.tar.gz", "yanked": ""},
                {"filename": "demo-5.0-py3-none-any.whl", "yanked": False},
            ]}).encode()

        def close(self):
            pass

    monkeypatch.setattr(versions.requests, "get", lambda *args, **kwargs: Response())
    assert versions.latest_pypi_versions("demo", "1.0") == ["5.0", "2.0"]


def test_pypi_unrecognized_index_does_not_report_no_candidates(monkeypatch):
    class Response:
        status_code = 200

        def raise_for_status(self):
            pass

        def iter_content(self, chunk_size):
            yield b'{"unexpected": []}'

        def close(self):
            pass

    monkeypatch.setattr(versions.requests, "get", lambda *args, **kwargs: Response())
    with pytest.raises(ValueError, match="unrecognized"):
        versions.latest_pypi_versions("demo", "1.0")


def test_compare_versions_reports_differences_and_prefers_newest_tie(monkeypatch):
    findings = {
        "1.0": [{"id": "OLD"}, {"id": "SHARED"}],
        "2.0": [{"id": "SHARED"}, {"id": "NEW"}],
        "3.0": [{"id": "SHARED"}],
        "4.0": [{"id": "SHARED"}],
    }
    monkeypatch.setattr(versions, "osv_vuln_check", lambda package, version: {
        "version": version, "vulnerabilities": findings[version],
    })
    result = versions.compare_versions("demo", "1.0", ["2.0", "3.0", "4.0"])
    assert result["recommended"] == "4.0"
    assert result["candidates"][0]["shared"] == ["SHARED"]
    assert result["candidates"][0]["new"] == ["NEW"]
    assert result["candidates"][0]["absent"] == ["OLD"]


def test_incomplete_coverage_never_claims_missing_findings_are_resolved(monkeypatch):
    monkeypatch.setattr(versions, "osv_vuln_check", lambda package, version: (
        {"version": version, "vulnerabilities": [{"id": "OLD"}]} if version == "1.0"
        else {"version": version, "error": "offline"}
    ))
    result = versions.compare_versions("demo", "1.0", ["2.0"])
    assert result["complete"] is False
    assert result["recommended"] is None
    assert result["candidates"][0]["absent"] is None
    assert result["candidates"][0]["new"] is None


@pytest.mark.parametrize("bad_response", [None, {"vulnerabilities": None}, {"vulnerabilities": [{"summary": "missing ID"}]}])
def test_invalid_provider_response_is_not_clean(monkeypatch, bad_response):
    monkeypatch.setattr(versions, "osv_vuln_check", lambda package, version: (
        {"version": version, "vulnerabilities": []} if version == "1.0" else bad_response
    ))
    result = versions.compare_versions("demo", "1.0", ["2.0"])
    assert result["candidates"][0]["status"] == "failed"
    assert result["candidates"][0]["absent"] is None


@pytest.mark.parametrize(("package", "current", "target"), [
    ("demo\nother", "1.0", "2.0"),
    ("demo", "1.0", "1.0.0"),
    ("demo", "1.0", "2.*"),
])
def test_comparison_rejects_invalid_inputs_before_network(monkeypatch, package, current, target):
    calls = []
    monkeypatch.setattr(versions, "osv_vuln_check", lambda *args: calls.append(args))
    with pytest.raises(ValueError):
        versions.compare_versions(package, current, [target])
    assert calls == []
