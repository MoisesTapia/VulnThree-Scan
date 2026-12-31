import json
import sys
import xml.etree.ElementTree as ET
from types import SimpleNamespace

import pytest

from core.requirements import parse_pinned_requirements
from core.scan_contract import coverage_status, result_coverage


@pytest.fixture(autouse=True)
def disable_real_provider_throttling(monkeypatch):
    monkeypatch.setattr("core.http_client.reserve", lambda provider: None)


def test_pinned_requirements_preserve_versions_and_comments():
    assert parse_pinned_requirements(
        "# comment\nDjango==3.0.0  # pinned\npackage_name==1!2.0+local\n"
    ) == [("Django", "3.0.0"), ("package_name", "1!2.0+local")]


@pytest.mark.parametrize("line", [
    "requests>=2",
    'django==3.0; python_version >= "3.10"',
    "requests[security]==2.0",
    "requests==2.*",
    "requests @ https://example.invalid/a.whl",
    "-r other.txt",
])
def test_requirements_reject_unsupported_lines_before_scanning(tmp_path, monkeypatch, line):
    from core import scanner

    path = tmp_path / "requirements.txt"
    path.write_text(f"django==3.0.0\n{line}\n")
    calls = []
    monkeypatch.setattr(scanner, "osv_vuln_check", lambda *args: calls.append(args))
    with pytest.raises(ValueError, match="Line 2"):
        scanner.scan_from_requirements(str(path))
    assert not calls


def test_requirements_report_all_invalid_lines_and_duplicates():
    with pytest.raises(ValueError) as error:
        parse_pinned_requirements("A_B==1\nrequests>=2\na-b==2\n")
    assert "Line 2" in str(error.value)
    assert "Line 3" in str(error.value)
    with pytest.raises(ValueError, match="No pinned packages"):
        parse_pinned_requirements("# nothing to scan\n")


def test_dependency_resolution_rejects_unsupported_input_before_subprocess(monkeypatch):
    from core import dependencies, utils

    calls = []
    monkeypatch.setattr(dependencies.subprocess, "run", lambda *args, **kwargs: calls.append(args))
    with pytest.raises(ValueError):
        utils.get_resolved_dependencies_list("django==3.0; python_version>='3.10'")
    assert not calls


def test_flat_osv_finding_reaches_console_sarif_junit_and_push(capsys):
    from cli.main import _build_scan_data_for_reports, _results_to_push_payload
    from core.multi_db_formatter import mostrar_resultados_detallados
    from web.reports.junit_generator import generate_junit_report
    from web.reports.sarif_generator import generate_sarif_report

    results = {"django": {"version": "3.0.0", "vulnerabilities": [
        {"id": "TEST-1", "severity": "high", "summary": "Example"},
    ]}}
    mostrar_resultados_detallados(results)
    console = capsys.readouterr().out
    assert "TEST-1" in console and "osv" in console
    scan_data = _build_scan_data_for_reports(results)
    assert scan_data["results"][0]["vuln_id"] == "TEST-1"
    assert scan_data["results"][0]["source"] == "osv"
    sarif = json.loads(generate_sarif_report(scan_data))["runs"][0]
    assert sarif["results"][0]["ruleId"] == "TEST-1"
    assert sarif["results"][0]["properties"]["source"] == "osv"
    assert "physicalLocation" not in sarif["results"][0]["locations"][0]
    assert sarif["invocations"][0]["executionSuccessful"] is True
    junit = ET.fromstring(generate_junit_report(scan_data))
    assert junit.find(".//failure") is not None
    assert "TEST-1" in ET.tostring(junit, encoding="unicode")
    pushed, packages = _results_to_push_payload(results)
    assert packages == "django==3.0.0"
    assert pushed[0]["vuln_id"] == "TEST-1" and pushed[0]["source"] == "osv"


def test_junit_preserves_distinct_findings_and_valid_xml():
    from core.junit_generator import generate_junit_report

    finding = {
        "vuln_id": "TEST-1", "severity": "high", "package_name": "demo",
        "package_version": "1", "source": "osv", "cvss_score": 0.0,
        "summary": "bad\x00character",
    }
    report = ET.fromstring(generate_junit_report({
        "status": "completed", "coverage": [{"status": "success"}],
        "results": [finding, finding, {**finding, "package_version": "2"}],
    }))
    cases = report.findall(".//testcase")
    names = [case.get("name") for case in cases]
    assert len(names) == len(set(names)) == 4
    assert any("demo==2" in name for name in names)
    failures = report.findall(".//failure")
    assert len(failures) == 3
    assert "CVSS Score: 0.0" in failures[0].text
    assert "bad\uFFFDcharacter" in failures[0].text
    assert report.find(".//error") is None


@pytest.mark.parametrize(("status", "coverage", "has_error"), [
    ("completed", [{"status": "success"}], False),
    ("partial", [{"status": "failed", "error": "offline"}], True),
    ("completed", [], True),
])
def test_junit_always_reports_source_coverage(status, coverage, has_error):
    from core.junit_generator import generate_junit_report

    report = ET.fromstring(generate_junit_report({
        "status": status, "coverage": coverage, "results": [],
    }))
    cases = report.findall(".//testcase")
    assert len(cases) == 1 and cases[0].get("name") == "source coverage"
    assert (cases[0].find("error") is not None) is has_error


@pytest.mark.parametrize(("flag", "filenames"), [
    ("-o", ["vulnthree_report.json"]),
    ("-cdx", ["vulnthree_cyclonedx.cdx.json"]),
    ("-spdx", ["vulnthree_spdx.spdx.json"]),
    ("-swid", ["vulnthree_swid.swid.xml"]),
    ("-oa", ["vulnthree_report.json", "vulnthree_cyclonedx.cdx.json",
             "vulnthree_spdx.spdx.json", "vulnthree_swid.swid.xml"]),
])
def test_scan_lib_export_flags_produce_real_reports(tmp_path, monkeypatch, flag, filenames):
    from cli import main

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["vulnthree", "-sl", "demo==1.0", flag])
    monkeypatch.setattr(main, "scan_multiple_libraries", lambda _: {
        "demo": {"version": "1.0", "vulnerabilities": [
            {"id": "TEST-1", "severity": "high", "summary": "Example"},
        ]},
    })
    main._main()
    for filename in filenames:
        content = (tmp_path / "reports" / filename).read_text()
        assert "demo" in content
        if filename.endswith(".json"):
            json.loads(content)
        else:
            ET.fromstring(content)


def test_resolved_tree_scan_exports_results_without_temporary_report(tmp_path, monkeypatch):
    from cli import main
    from core.dependencies import DependencyResolution, ResolvedArtifact

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["vulnthree", "-rt", "demo==1.0", "--scan", "-o", "--allow-unsafe-build"])
    monkeypatch.setattr(main, "resolve_dependencies", lambda *args, **kwargs: DependencyResolution(
        "demo", "1.0", ResolvedArtifact("demo", "1.0", "https://example.com", None), (), (),
    ))
    monkeypatch.setattr(main.scanner, "scan_specific_libs", lambda _: {
        "demo": {"version": "1.0", "vulnerabilities": []},
    })
    main._main()
    assert json.loads((tmp_path / "reports" / "vulnthree_report.json").read_text())["demo"]["version"] == "1.0"
    assert not (tmp_path / "temp_report.json").exists()


def test_scan_lib_export_and_gpt_are_both_executed(tmp_path, monkeypatch):
    from cli import main

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["vulnthree", "-sl", "demo==1.0", "-o", "-gpt", "-token", "test-token"])
    monkeypatch.setattr(main, "scan_multiple_libraries", lambda _: {
        "demo": {"version": "1.0", "vulnerabilities": []},
    })
    calls = []
    monkeypatch.setattr(main.analyzer, "analyze_with_gpt", lambda data, token: calls.append((data, token)))
    main._main()
    assert (tmp_path / "reports" / "vulnthree_report.json").exists()
    assert calls and calls[0][1] == "test-token"


@pytest.mark.parametrize(("threshold", "severity", "exit_code"), [
    ("none", "high", None),
    ("critical", "high", None),
    ("high", "high", 1),
    ("all", "unknown", 1),
])
def test_cli_severity_policy(monkeypatch, threshold, severity, exit_code):
    from cli import main

    monkeypatch.setattr(sys, "argv", ["vulnthree", "-sl", "demo==1.0", "--fail-on", threshold])
    monkeypatch.setattr(main, "scan_multiple_libraries", lambda _: {
        "demo": {"version": "1.0", "vulnerabilities": [{"id": "TEST-1", "severity": severity}]},
    })
    if exit_code is None:
        main._main()
    else:
        with pytest.raises(SystemExit) as exc:
            main._main()
        assert exc.value.code == exit_code


@pytest.mark.parametrize(("sources", "expected"), [
    ({"osv": {"vulnerabilities": []}}, "completed"),
    ({"osv": {"vulnerabilities": []}, "nvd": {"error": "offline"}}, "partial"),
    ({"osv": {"error": "offline"}}, "failed"),
    ({"osv": {}}, "failed"),
])
def test_source_errors_determine_scan_status(sources, expected):
    coverage = result_coverage({"django": {"version": "3.0", "sources": sources}})
    assert coverage_status(coverage) == expected


def test_invalid_findings_are_not_silently_discarded():
    coverage = result_coverage({"django": {"version": "3.0", "sources": {
        "osv": {"vulnerabilities": [{"id": "TEST-1"}, None]},
    }}})
    assert coverage_status(coverage) == "partial"
    assert "invalid findings" in coverage[0]["error"]


def test_json_output_failure_is_not_reported_as_success(tmp_path):
    from core.formatter import to_json

    path = tmp_path / "not-a-directory"
    path.write_text("file")
    with pytest.raises(NotADirectoryError):
        to_json({}, str(path))


def test_push_timeout_reports_unknown_delivery(monkeypatch, capsys):
    import requests
    from cli import main

    def timeout(*args, **kwargs):
        assert kwargs["timeout"] == 20
        raise requests.Timeout()

    monkeypatch.setattr(requests, "post", timeout)
    args = SimpleNamespace(push="https://example.invalid", api_token="test-token")
    with pytest.raises(SystemExit) as exc:
        main._push_to_portal(args, {"demo": {"version": "1.0", "vulnerabilities": []}})
    assert exc.value.code != 0
    assert "delivery is unknown" in capsys.readouterr().err


def test_incomplete_scan_is_not_clean_in_console_or_ci_reports(capsys):
    from cli.main import _build_scan_data_for_reports, _finish_scan
    from core.multi_db_formatter import mostrar_resultados_detallados
    from web.reports.junit_generator import generate_junit_report
    from web.reports.sarif_generator import generate_sarif_report

    results = {"django": {"version": "3.0", "sources": {
        "osv": {"vulnerabilities": []}, "nvd": {"error": "offline"},
    }}}
    mostrar_resultados_detallados(results)
    output = capsys.readouterr().out
    assert "incompleto" in output and "offline" in output
    assert "Sin vulnerabilidades reportadas" not in output
    data = _build_scan_data_for_reports(results)
    assert data["status"] == "partial"
    assert json.loads(generate_sarif_report(data))["runs"][0]["invocations"][0]["executionSuccessful"] is False
    error = ET.fromstring(generate_junit_report(data)).find(".//error")
    assert error is not None and "offline" in error.text
    args = SimpleNamespace(
        output=False, output_all=False, cyclonedx=False, spdx=False, swid=False,
        check_gpt=False, junit_xml=None, sarif=None, push=None, fail_on="none",
    )
    with pytest.raises(SystemExit) as exc:
        _finish_scan(args, results)
    assert exc.value.code != 0


def test_provider_exception_does_not_discard_other_sources(monkeypatch):
    from core import vulnerability_scanner

    def failed(*args):
        raise RuntimeError("offline")

    monkeypatch.setattr(vulnerability_scanner, "osv_vuln_check", lambda *args: {
        "version": "3.0", "vulnerabilities": [{"id": "TEST-1"}],
    })
    monkeypatch.setattr(vulnerability_scanner, "nvd_vuln_check", failed)
    monkeypatch.setattr(vulnerability_scanner, "snyk_vuln_check", lambda *args: {"vulnerabilities": []})
    result = vulnerability_scanner.scan_vulnerabilities("django", "3.0")
    assert result["sources"]["osv"]["vulnerabilities"][0]["id"] == "TEST-1"
    assert "offline" in result["sources"]["nvd"]["error"]
    assert coverage_status(result_coverage({"django": result})) == "partial"


@pytest.mark.parametrize(("payload", "status", "count"), [
    ({}, "success", 0),
    ({"unexpected": "response"}, "failed", 0),
    ({"vulns": None}, "failed", 0),
    ({"vulns": [{"id": "TEST-1"}, None]}, "partial", 1),
    ({"vulns": [{"id": "TEST-1"}], "next_page_token": "more"}, "partial", 1),
])
def test_osv_response_validation_preserves_findings_and_marks_incomplete(monkeypatch, payload, status, count):
    from core import scanner

    monkeypatch.setattr(scanner.osv_cache, "get", lambda _: None)
    monkeypatch.setattr(scanner.osv_cache, "set", lambda *_: None)
    monkeypatch.setattr(scanner.requests, "post", lambda *args, **kwargs: SimpleNamespace(
        status_code=200, json=lambda: payload, raise_for_status=lambda: None,
    ))
    result = scanner.osv_vuln_check("django", "3.0")
    coverage = result_coverage({"django": result})
    assert coverage[0]["status"] == status
    assert len(result.get("vulnerabilities", [])) == count


@pytest.mark.parametrize(("http_status", "status"), [(200, "partial"), (404, "failed")])
def test_snyk_public_does_not_treat_unverified_html_as_complete(monkeypatch, http_status, status):
    from core import scanner

    monkeypatch.setattr(scanner.snyk_cache, "get", lambda _: None)
    monkeypatch.setattr(scanner.snyk_cache, "set", lambda *_: None)
    monkeypatch.setattr(scanner.requests, "get", lambda *args, **kwargs: SimpleNamespace(
        status_code=http_status, text="<html><body>Unrecognized page</body></html>",
    ))
    result = scanner.snyk_public_vuln_check("django", "3.0")
    assert result_coverage({"django": result})[0]["status"] == status


def test_snyk_legacy_cached_empty_result_is_not_complete(monkeypatch):
    from core import scanner

    monkeypatch.setattr(scanner.snyk_cache, "get", lambda _: {"vulnerabilities": []})
    result = scanner.snyk_public_vuln_check("django", "3.0")
    assert result_coverage({"django": result})[0]["status"] == "partial"


def test_snyk_public_extracts_each_vulnerability_row_and_deduplicates(monkeypatch):
    from core import scanner

    html = """
    <a href="/vuln/pip">pip</a>
    <table class="vue--table"><tr><td><a href="/unrelated">Other</a></td><td>x</td><td>y</td></tr></table>
    <div class="vulns-table__wrapper"><table><tbody>
      <tr><td class="table__data-cell--first-column table__data-cell--first-row">
        <abbr class="severity__text" title="high issue">H</abbr>
        <a href="/vuln/SNYK-PYTHON-EXAMPLE-101">First issue</a>
        <div class="vulns-table__description">First description</div>
      </td><td>affected</td></tr>
      <tr><td class="table__data-cell--first-column">
        <abbr class="severity__text" title="medium issue">M</abbr>
        <a href="/vuln/SNYK-PYTHON-EXAMPLE-102">Second issue</a>
        <div class="vulns-table__description">Second description</div>
      </td><td>affected</td></tr>
      <tr><td><a href="/vuln/SNYK-PYTHON-EXAMPLE-101">Duplicate</a></td></tr>
      <tr><td><a href="https://attacker.invalid/vuln/SNYK-PYTHON-EXAMPLE-103">Invalid host</a></td></tr>
    </tbody></table></div>
    """
    monkeypatch.setattr(scanner, "provider_request", lambda *args, **kwargs: SimpleNamespace(
        status_code=200, text=html,
    ))
    result = scanner.snyk_public_vuln_check("example", "1.0", use_cache=False)
    findings = result["vulnerabilities"]
    assert [finding["id"] for finding in findings] == [
        "SNYK-PYTHON-EXAMPLE-101", "SNYK-PYTHON-EXAMPLE-102",
    ]
    assert findings[0]["severity"]["score"] == "high"
    assert findings[1]["severity"]["score"] == "medium"
    assert findings[1]["description"] == "Second description"
    assert findings[1]["references"] == [{"url": "https://security.snyk.io/vuln/SNYK-PYTHON-EXAMPLE-102"}]
    assert result_coverage({"example": result})[0]["status"] == "partial"


def test_snyk_public_does_not_use_pre_fix_cached_findings(monkeypatch):
    from core import scanner

    old_key = "example:1.0:public"
    old = {"vulnerabilities": [{"id": "N/A"}]}
    keys = []

    def get(key):
        keys.append(key)
        return old if key == old_key else None

    monkeypatch.setattr(scanner.snyk_cache, "get", get)
    monkeypatch.setattr(scanner, "provider_request", lambda *args, **kwargs: SimpleNamespace(
        status_code=200, text="<html></html>",
    ))
    result = scanner.snyk_public_vuln_check("example", "1.0")
    assert keys and old_key not in keys
    assert result["vulnerabilities"] == []


@pytest.mark.parametrize(("payload", "status"), [
    ({}, "failed"),
    ({"ok": True, "issues": {"vulnerabilities": []}, "org": {"id": "test-org"}, "packageManager": "pip"}, "success"),
])
def test_snyk_api_contract_is_not_assumed_complete(monkeypatch, payload, status):
    from core import scanner

    monkeypatch.setattr(scanner.snyk_cache, "get", lambda _: None)
    monkeypatch.setattr(scanner.snyk_cache, "set", lambda *_: None)
    monkeypatch.setattr(scanner.requests, "get", lambda *args, **kwargs: SimpleNamespace(
        status_code=200, json=lambda: payload,
    ))
    result = scanner.snyk_vuln_check("django", "3.0", api_token="test-token")
    assert result_coverage({"django": result})[0]["status"] == status


def test_snyk_official_pip_endpoint_preserves_direct_findings_and_marks_transitive_partial(monkeypatch):
    from core import scanner

    calls = []
    def get(url, **kwargs):
        calls.append(url)
        return SimpleNamespace(status_code=200, json=lambda: {
            "ok": False, "packageManager": "pip", "org": {"id": "test-org"},
            "issues": {"vulnerabilities": [
                {"id": "SNYK-DIRECT", "package": "django", "version": "3.0", "cvssScore": 7.5},
                {"id": "SNYK-DEPENDENCY", "package": "other", "version": "1.0"},
            ]},
        })

    monkeypatch.setattr(scanner.requests, "get", get)
    result = scanner.snyk_vuln_check("django", "3.0", api_token="test-token")
    assert calls == ["https://api.snyk.io/v1/test/pip/django/3.0"]
    assert [item["id"] for item in result["vulnerabilities"]] == ["SNYK-DIRECT"]
    assert result_coverage({"django": result})[0]["status"] == "partial"


@pytest.mark.parametrize(("ok", "findings"), [
    (True, [{"id": "SNYK-DIRECT", "package": "django", "version": "3.0"}]),
    (False, []),
])
def test_snyk_inconsistent_verdict_does_not_claim_complete_coverage(monkeypatch, ok, findings):
    from core import scanner

    monkeypatch.setattr(scanner.requests, "get", lambda *args, **kwargs: SimpleNamespace(
        status_code=200, json=lambda: {
            "ok": ok, "packageManager": "pip", "org": {"id": "test-org"},
            "issues": {"vulnerabilities": findings},
        },
    ))
    result = scanner.snyk_vuln_check("django", "3.0", api_token="test-token")
    assert result_coverage({"django": result})[0]["status"] == "partial"
    assert len(result["vulnerabilities"]) == len(findings)


def test_nvd_candidates_are_retained_but_not_marked_verified(monkeypatch):
    from core import vulnerability_scanner

    monkeypatch.setattr(vulnerability_scanner, "osv_vuln_check", lambda *args: {"vulnerabilities": []})
    monkeypatch.setattr(vulnerability_scanner, "nvd_vuln_check", lambda *args: {
        "vulnerabilities": [{"id": "CVE-TEST"}],
    })
    monkeypatch.setattr(vulnerability_scanner, "snyk_vuln_check", lambda *args: {"vulnerabilities": []})
    result = vulnerability_scanner.scan_vulnerabilities("django", "3.0")
    assert result["sources"]["nvd"]["vulnerabilities"][0]["id"] == "CVE-TEST"
    coverage = result_coverage({"django": result})
    assert next(item for item in coverage if item["source"] == "nvd")["status"] == "partial"


def test_nvd_preserves_findings_without_cvss(monkeypatch):
    from core import scanner

    monkeypatch.setattr(scanner.nvd_cache, "get", lambda _: None)
    monkeypatch.setattr(scanner.nvd_cache, "set", lambda *_: None)
    monkeypatch.setattr(scanner, "CPE_MAPPER_AVAILABLE", False)
    monkeypatch.setattr(scanner, "provider_request", lambda *args, **kwargs: SimpleNamespace(
        raise_for_status=lambda: None,
        json=lambda: {"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-TEST"}}]},
    ))
    result = scanner.nvd_vuln_check("django", "3.0")
    assert result["vulnerabilities"][0]["id"] == "CVE-TEST"
    assert result["vulnerabilities"][0]["severity"] == {}


def test_nvd_rejected_entries_are_not_counted_as_candidates(monkeypatch):
    from core import scanner

    monkeypatch.setattr(scanner, "CPE_MAPPER_AVAILABLE", False)
    monkeypatch.setattr(scanner, "provider_request", lambda *args, **kwargs: SimpleNamespace(
        raise_for_status=lambda: None,
        json=lambda: {"totalResults": 2, "vulnerabilities": [
            {"cve": {"id": "CVE-ACTIVE", "vulnStatus": "Analyzed"}},
            {"cve": {"id": "CVE-REJECTED", "vulnStatus": "Rejected"}},
        ]},
    ))
    result = scanner.nvd_vuln_check("django", "3.0")
    assert [v["id"] for v in result["vulnerabilities"]] == ["CVE-ACTIVE"]
    assert result_coverage({"django": result})[0]["status"] == "partial"


@pytest.mark.parametrize("mode", ["library", "requirements", "resolved"])
def test_cli_modes_preserve_findings_in_json_ci_reports_and_push(tmp_path, monkeypatch, mode):
    import cli.main as cli
    from core.dependencies import DependencyResolution, ResolvedArtifact

    flat = {"django": {"version": "3.0.0", "vulnerabilities": [
        {"id": "TEST-1", "severity": "high", "summary": "Example"},
    ]}}
    multi = {"django": {"version": "3.0.0", "sources": {"osv": flat["django"]}}}
    monkeypatch.setattr(cli, "scan_multiple_libraries", lambda _: multi)
    monkeypatch.setattr(cli.scanner, "scan_from_requirements", lambda _: flat)
    monkeypatch.setattr(cli.scanner, "scan_specific_libs", lambda _: flat)
    monkeypatch.setattr(cli, "resolve_dependencies", lambda *args, **kwargs: DependencyResolution(
        "django", "3.0.0", ResolvedArtifact("django", "3.0.0", "https://example.com", None), (), (),
    ))
    pushed = []
    monkeypatch.setattr(cli, "_push_to_portal", lambda args, result: pushed.extend(cli._results_to_push_payload(result)[0]))
    monkeypatch.chdir(tmp_path)
    selector = {
        "library": ["-sl", "django==3.0.0"],
        "requirements": ["-sr", "requirements.txt"],
        "resolved": ["-rt", "django==3.0.0", "--scan", "--allow-unsafe-build"],
    }[mode]
    monkeypatch.setattr(sys, "argv", ["vulnthree", *selector, "-o", "--sarif", "result.sarif",
                                     "--junit-xml", "result.xml", "--push", "http://localhost"])
    cli.main()
    report = json.loads((tmp_path / "reports" / "vulnthree_report.json").read_text())
    assert report["django"]["vulnerabilities"][0]["id"] == "TEST-1"
    assert report["django"]["vulnerabilities"][0]["source"] == "osv"
    sarif = json.loads((tmp_path / "result.sarif").read_text())
    assert sarif["runs"][0]["results"][0]["ruleId"] == "TEST-1"
    assert ET.parse(tmp_path / "result.xml").find(".//failure") is not None
    assert pushed[0]["vuln_id"] == "TEST-1"
