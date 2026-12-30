"""End-to-end CLI to portal test with a simulated vulnerability provider."""

import json
import sys
import threading
import xml.etree.ElementTree as ET

import pytest
from werkzeug.serving import make_server

from test.integration.test_scan_access import portal
from web.auth.decorators import _compute_token_fingerprint
from web.extensions import bcrypt, db
from web.models.user import APIToken
from web.models.project import ProjectMembership


@pytest.mark.parametrize(("provider_error", "exit_code", "status"), [
    (None, 1, "completed"),
    ("provider unavailable", 2, "failed"),
])
def test_cli_scan_reports_and_push_to_portal(portal, tmp_path, monkeypatch, provider_error, exit_code, status):
    from cli import main
    from core import scanner

    app, users, _ = portal
    token = "local-e2e-token"
    with app.app_context():
        project_id = ProjectMembership.query.filter_by(user_id=users["analyst"]).one().project_id
        db.session.add(APIToken(
            user_id=users["analyst"], project_id=project_id, name="e2e", permissions="write",
            token_hash=bcrypt.generate_password_hash(token).decode(),
            token_fingerprint=_compute_token_fingerprint(token),
        ))
        db.session.commit()

    def scan(package, version):
        response = {
            "version": version,
            "vulnerabilities": [{"id": "TEST-E2E", "severity": "high", "summary": "Example"}],
        }
        if provider_error:
            response["error"] = provider_error
        return response

    monkeypatch.setattr(scanner, "osv_vuln_check", scan)
    monkeypatch.setenv("VULNTHREE_API_TOKEN", token)
    monkeypatch.chdir(tmp_path)
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("demo==1.0\n", encoding="utf-8")
    server = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        monkeypatch.setattr(sys, "argv", [
            "vulnthree", "-sr", str(requirements), "--junit-xml", "report.xml",
            "--sarif", "report.sarif", "--push", f"http://127.0.0.1:{server.server_port}",
            "--fail-on", "all",
        ])
        with pytest.raises(SystemExit) as exc:
            main.main()
        assert exc.value.code == exit_code

        junit = ET.parse(tmp_path / "report.xml")
        assert "TEST-E2E" in junit.find(".//failure").get("message")
        assert (junit.find(".//error") is not None) is bool(provider_error)
        sarif = json.loads((tmp_path / "report.sarif").read_text())
        assert sarif["runs"][0]["results"][0]["ruleId"] == "TEST-E2E"
        assert sarif["runs"][0]["invocations"][0]["executionSuccessful"] is not bool(provider_error)

        client = app.test_client()
        headers = {"Authorization": f"Bearer {token}"}
        scans = client.get("/api/v1/scans", headers=headers).get_json()["scans"]
        scan_id = next(item["id"] for item in scans if item["source"] == "cli")
        saved = client.get(f"/api/v1/scans/{scan_id}", headers=headers).get_json()
        assert saved["project_id"] == project_id
        assert client.get(f"/api/v1/scans/{scan_id}",
                          headers={"Authorization": "Bearer token-bob"}).status_code == 404
        assert saved["status"] == status
        assert saved["results"][0]["vuln_id"] == "TEST-E2E"
        assert saved["results"][0]["source"] == "osv"
        report = client.get(f"/api/v1/scans/{scan_id}/report/json", headers=headers).get_json()
        assert report["vulnerabilities"][0]["vuln_id"] == "TEST-E2E"
        assert report["scan"]["status"] == status
    finally:
        server.shutdown()
        thread.join(timeout=10)