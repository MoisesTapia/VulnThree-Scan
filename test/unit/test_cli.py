"""Unit tests for CLI argument parsing and helper functions."""

import os
import sys
import subprocess
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from types import SimpleNamespace

import pytest

# Ensure project root is on path
ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CLI_PATH = os.path.join(ROOT_DIR, "cli", "main.py")
sys.path.insert(0, ROOT_DIR)


def run_cli(*args, timeout=30):
    """Run the CLI as a subprocess and return the result."""
    cmd = [sys.executable, CLI_PATH] + list(args)
    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        cwd=ROOT_DIR,
    )
    return result


class TestCLIHelp:
    """Test that CLI displays help correctly."""

    def test_no_args_shows_help(self):
        result = run_cli()
        assert result.returncode == 0
        assert "usage" in result.stdout.lower() or "vulnthree" in result.stdout.lower()

    def test_help_flag(self):
        result = run_cli("-h")
        assert result.returncode == 0
        assert "--scan-lib" in result.stdout
        assert "--scan-req" in result.stdout
        assert "--dependency-tree" in result.stdout
        assert "--resolved-tree" in result.stdout

    def test_help_shows_all_flags(self):
        result = run_cli("--help")
        assert result.returncode == 0
        # Core scan flags
        assert "-sl" in result.stdout
        assert "-sr" in result.stdout
        # Dependency flags
        assert "-dt" in result.stdout
        assert "-rt" in result.stdout
        # Output flags
        assert "-o" in result.stdout
        assert "-cdx" in result.stdout
        assert "-spdx" in result.stdout
        assert "-swid" in result.stdout
        assert "-oa" in result.stdout
        # Diagram flags
        assert "-d" in result.stdout
        assert "-dv" in result.stdout
        # AI/GPT flags
        assert "-gpt" in result.stdout
        # License flags
        assert "--check-licenses" in result.stdout
        assert "--check-licenses-file" in result.stdout
        assert "--check-licenses-pk" in result.stdout
        # CI flags
        assert "--push" in result.stdout
        assert "--api-token" in result.stdout
        assert "--junit-xml" in result.stdout
        assert "--sarif" in result.stdout


class TestCLIInputValidation:
    """Test input validation for various CLI commands."""

    def test_scan_req_nonexistent_file(self):
        result = run_cli("-sr", "nonexistent_file_xyz.txt")
        assert result.returncode != 0 or "error" in result.stdout.lower() or "not found" in result.stdout.lower()

    def test_scan_lib_invalid_format(self):
        """A missing exact version must not be reported as a successful scan."""
        result = run_cli("-sl", "this-package-does-not-exist-xyz123", timeout=60)
        assert result.returncode != 0
        assert "exact version" in (result.stdout + result.stderr).lower()


def test_compare_versions_locally_reports_findings_as_json(monkeypatch, capsys):
    from cli import main
    from core import version_comparison

    monkeypatch.setattr(version_comparison, "osv_vuln_check", lambda package, version: {
        "version": version, "vulnerabilities": [{"id": "OLD"}] if version == "1.0" else [],
    })
    monkeypatch.setattr(sys, "argv", ["vulnthree", "--compare-versions", "demo==1.0", "--target-versions", "2.0"])
    main.main()
    result = json.loads(capsys.readouterr().out)
    assert result["current"]["findings"]["OLD"]["id"] == "OLD"
    assert result["candidates"][0]["absent"] == ["OLD"]


def test_compare_versions_incomplete_exits_nonzero(monkeypatch, capsys):
    from cli import main
    from core import version_comparison

    monkeypatch.setattr(version_comparison, "osv_vuln_check", lambda package, version: (
        {"version": version, "vulnerabilities": []} if version == "1.0" else {"error": "offline"}
    ))
    monkeypatch.setattr(sys, "argv", ["vulnthree", "--compare-versions", "demo==1.0", "--target-versions", "2.0"])
    with pytest.raises(SystemExit) as exc:
        main.main()
    assert exc.value.code == 2
    assert json.loads(capsys.readouterr().out)["candidates"][0]["absent"] is None


def test_compare_versions_rejects_insecure_remote_before_sending_token(monkeypatch):
    from cli import main
    import requests

    calls = []
    monkeypatch.setattr(requests, "post", lambda *args, **kwargs: calls.append(args))
    with pytest.raises(ValueError, match="HTTPS"):
        main._compare_via_portal("http://example.invalid", "token", {})
    assert not calls


@pytest.mark.parametrize("url", [
    "http://192.0.2.1",
    "https://user:password@portal.example",
    "https://portal.example?target=other",
    "https://portal.example#fragment",
])
def test_push_rejects_unsafe_portal_urls_before_sending_token(url, monkeypatch, capsys):
    import requests
    import urllib.request
    from cli import main

    def unexpected_request(*args, **kwargs):
        pytest.fail("An invalid portal URL must not be contacted")

    monkeypatch.setattr(urllib.request, "urlopen", unexpected_request)
    monkeypatch.setattr(requests, "post", unexpected_request)
    with pytest.raises(SystemExit) as exc:
        main._push_to_portal(SimpleNamespace(push=url, api_token="test-token"), {})
    assert exc.value.code != 0
    assert "Error" in capsys.readouterr().err


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_push_does_not_send_token_to_redirect_target(monkeypatch, capsys, status):
    from cli import main

    received = []

    class TargetHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            received.append(self.headers.get("Authorization"))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"id": 1}')

        def log_message(self, format, *args):
            pass

    target = HTTPServer(("127.0.0.1", 0), TargetHandler)

    class RedirectHandler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(status)
            self.send_header("Location", f"http://127.0.0.1:{target.server_port}/target")
            self.end_headers()

        def log_message(self, format, *args):
            pass

    source = HTTPServer(("127.0.0.1", 0), RedirectHandler)
    servers = (source, target)
    threads = [Thread(target=server.serve_forever, daemon=True) for server in servers]
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    for thread in threads:
        thread.start()
    try:
        args = SimpleNamespace(push=f"http://127.0.0.1:{source.server_port}", api_token="test-token")
        with pytest.raises(SystemExit) as exc:
            main._push_to_portal(args, {})
        assert exc.value.code != 0
        assert "redirect" in capsys.readouterr().err.lower()
        assert received == []
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=5)


@pytest.mark.parametrize("url", [
    "http://localhost:8080",
    "http://127.0.0.1:8080",
    "http://[::1]:8080",
    "https://192.168.1.10/portal",
])
def test_push_accepts_local_http_and_private_https(url, monkeypatch, capsys):
    import requests
    from cli import main

    class Response:
        status_code = 201

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def json(self):
            return {"id": 1}

    calls = []

    def post(endpoint, **kwargs):
        calls.append((endpoint, kwargs))
        return Response()

    monkeypatch.setattr(requests, "post", post)
    main._push_to_portal(SimpleNamespace(push=url, api_token="test-token"), {})
    assert calls[0][0] == url + "/api/v1/scans/push"
    assert calls[0][1]["allow_redirects"] is False
    assert "pushed successfully" in capsys.readouterr().out


class TestCLIHelperFunctions:
    """Test internal helper functions directly."""

    def test_normalize_severity_string(self):
        from cli.main import _normalize_severity_cli
        assert _normalize_severity_cli("high") == "high"
        assert _normalize_severity_cli("CRITICAL") == "critical"
        assert _normalize_severity_cli("medium") == "medium"
        assert _normalize_severity_cli("low") == "low"
        assert _normalize_severity_cli(None) == "unknown"
        assert _normalize_severity_cli("") == "unknown"

    def test_normalize_severity_dict(self):
        from cli.main import _normalize_severity_cli
        assert _normalize_severity_cli({"score": 9.5}) == "critical"
        assert _normalize_severity_cli({"score": 7.5}) == "high"
        assert _normalize_severity_cli({"score": 5.0}) == "medium"
        assert _normalize_severity_cli({"score": 2.0}) == "low"
        assert _normalize_severity_cli({"score": 0}) == "unknown"

    def test_normalize_severity_list(self):
        from cli.main import _normalize_severity_cli
        assert _normalize_severity_cli([{"score": 9.0}]) == "critical"
        assert _normalize_severity_cli([]) == "unknown"

    def test_extract_cvss_numeric(self):
        from cli.main import _extract_cvss_cli
        assert _extract_cvss_cli({"score": 7.5}) == 7.5
        assert _extract_cvss_cli({"score": "9.1"}) == 9.1
        assert _extract_cvss_cli(None) is None
        assert _extract_cvss_cli("text") is None

    def test_extract_cvss_list(self):
        from cli.main import _extract_cvss_cli
        assert _extract_cvss_cli([{"score": 4.0}]) == 4.0
        assert _extract_cvss_cli([{"no_score": True}]) is None

    def test_detect_ci_environment_not_in_ci(self):
        from cli.main import _detect_ci_environment
        # Clean env of CI vars
        env_vars = ["GITHUB_ACTIONS", "CODEBUILD_BUILD_ID", "GITLAB_CI", "CI"]
        old_vals = {}
        for var in env_vars:
            old_vals[var] = os.environ.pop(var, None)
        try:
            result = _detect_ci_environment()
            assert result is None
        finally:
            for var, val in old_vals.items():
                if val is not None:
                    os.environ[var] = val

    def test_detect_ci_github(self):
        from cli.main import _detect_ci_environment
        os.environ["GITHUB_ACTIONS"] = "true"
        os.environ["GITHUB_REF_NAME"] = "main"
        os.environ["GITHUB_SHA"] = "abc123"
        try:
            result = _detect_ci_environment()
            assert result is not None
            assert result["ci"] == "github_actions"
            assert result["branch"] == "main"
            assert result["commit"] == "abc123"
        finally:
            del os.environ["GITHUB_ACTIONS"]
            del os.environ["GITHUB_REF_NAME"]
            del os.environ["GITHUB_SHA"]

    def test_results_to_push_payload(self):
        from cli.main import _results_to_push_payload
        results = {
            "flask": {
                "version": "2.2.5",
                "sources": {
                    "osv": {
                        "vulnerabilities": [
                            {
                                "id": "GHSA-test",
                                "severity": "high",
                                "summary": "Test vuln",
                            }
                        ]
                    }
                }
            }
        }
        payload, packages_input = _results_to_push_payload(results)
        assert len(payload) == 1
        assert payload[0]["package_name"] == "flask"
        assert payload[0]["package_version"] == "2.2.5"
        assert payload[0]["vuln_id"] == "GHSA-test"
        assert payload[0]["severity"] == "high"
        assert "flask==2.2.5" in packages_input

    def test_results_to_push_payload_empty(self):
        from cli.main import _results_to_push_payload
        payload, packages_input = _results_to_push_payload({})
        assert payload == []
        assert packages_input == ""

    def test_build_scan_data_for_reports(self):
        from cli.main import _build_scan_data_for_reports
        results = {
            "requests": {
                "version": "2.28.0",
                "sources": {
                    "nvd": {
                        "vulnerabilities": [
                            {"id": "CVE-2023-001", "severity": {"score": 7.5}, "summary": "HTTP issue"}
                        ]
                    }
                }
            }
        }
        scan_data = _build_scan_data_for_reports(results)
        assert scan_data["total_packages"] == 1
        assert scan_data["total_vulnerabilities"] == 1
        assert scan_data["scan_type"] == "cli"
        assert scan_data["results"][0]["package_name"] == "requests"
        assert scan_data["results"][0]["severity"] == "high"
        assert scan_data["results"][0]["cvss_score"] == 7.5
