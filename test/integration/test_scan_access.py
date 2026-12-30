import re
import json
import secrets
import tempfile
import zipfile
from io import BytesIO
from pathlib import Path
from datetime import datetime, timedelta
from html.parser import HTMLParser
from types import SimpleNamespace

import pytest
from flask_login import AnonymousUserMixin

from web import create_app
from web.auth.decorators import _compute_token_fingerprint
from web.config import TestingConfig
from web.extensions import bcrypt, db
from web.models.ai_analysis import AIAnalysis
from web.models.scan import Scan, ScanResult
from web.models.report import Report
from web.models.user import APIToken, User


class FakeBrowserSessionStore:
    def __init__(self):
        self.sessions = {}

    def create(self, user_id, lifetime):
        session_id = secrets.token_urlsafe(32)
        self.sessions[session_id] = str(user_id)
        return session_id

    def is_active(self, session_id, user_id, lifetime):
        return self.sessions.get(session_id) == user_id

    def revoke(self, session_id):
        self.sessions.pop(session_id, None)


@pytest.fixture
def portal(monkeypatch, tmp_path):
    monkeypatch.setattr(TestingConfig, "SQLALCHEMY_DATABASE_URI", "sqlite://")
    monkeypatch.setattr(TestingConfig, "RATELIMIT_STORAGE_URI", "memory://")
    monkeypatch.setattr(TestingConfig, "SECRET_KEY", "test-session-secret")
    monkeypatch.setattr(TestingConfig, "BCRYPT_LOG_ROUNDS", 4, raising=False)
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    app = create_app("testing")
    app.extensions["browser_session_store"] = FakeBrowserSessionStore()
    app.config["RATELIMIT_ENABLED"] = False

    with app.app_context():
        db.create_all()
        users = {}
        for name, role in (("alice", "viewer"), ("bob", "viewer"), ("analyst", "analyst"), ("admin", "admin")):
            user = User(username=name, role=role)
            user.set_password("Test!Password2026")
            db.session.add(user)
            users[name] = user
        db.session.flush()

        base = datetime(2026, 1, 1)
        scans = {}
        for index, (name, owner) in enumerate((
            ("alice_old", users["alice"]),
            ("bob", users["bob"]),
            ("alice_new", users["alice"]),
            ("orphan", None),
        )):
            scan = Scan(
                user_id=owner.id if owner else None,
                scan_type="single",
                packages_input=name,
                status="completed",
                coverage=[{
                    "package_name": name, "package_version": "1.0", "source": "osv",
                    "status": "success", "error": None, "recorded_at": "2026-01-01T00:00:00Z",
                }],
                total_packages=1,
                total_vulnerabilities=1,
                created_at=base + timedelta(minutes=index),
            )
            db.session.add(scan)
            db.session.flush()
            db.session.add(ScanResult(
                scan_id=scan.id,
                package_name=name,
                package_version="1.0",
                source="osv",
                vuln_id=f"VULN-{name}",
            ))
            scans[name] = scan.id

        for name, user in users.items():
            raw_token = f"token-{name}"
            db.session.add(APIToken(
                user_id=user.id,
                name=name,
                permissions="read",
                token_hash=bcrypt.generate_password_hash(raw_token).decode(),
                token_fingerprint=_compute_token_fingerprint(raw_token),
            ))
        for name, package in (("bob", "bob"), ("alice_new", "alice_new"), ("alice_new", None)):
            db.session.add(AIAnalysis(
                scan_id=scans[name],
                package_name=package,
                provider="test",
                risk_assessment=f"private analysis {name}",
            ))
        db.session.commit()
        ids = {name: user.id for name, user in users.items()}
    yield app, ids, scans
    with app.app_context():
        db.session.remove()
        db.drop_all()


def _login(client, user_id):
    session_id = client.application.extensions["browser_session_store"].create(user_id, 8 * 3600)
    with client.session_transaction() as session:
        session["_user_id"] = str(user_id)
        session["_fresh"] = True
        session["_browser_session_id"] = session_id


def test_dependency_endpoint_reports_artifact_and_resolution_errors(portal, monkeypatch):
    from core import dependencies

    app, users, _ = portal
    client = app.test_client()
    _login(client, users["alice"])
    artifact = dependencies.ResolvedArtifact("Demo", "1.0.0", "https://example.com", None)
    resolution = dependencies.DependencyResolution("demo", "1.0", artifact, (), ("child>=2",))
    calls = []

    def resolve(pin, include_transitive=True):
        calls.append((pin, include_transitive))
        return resolution

    monkeypatch.setattr(dependencies, "resolve_dependencies", resolve)
    response = client.get("/scans/dependencies/demo?version=1.0")
    assert response.status_code == 200
    assert response.json["dependencies"] == ["child"]
    assert response.json["resolution"]["artifact"]["version"] == "1.0.0"
    assert response.json["resolution"]["artifact"]["source"] == "https://example.com"
    assert calls == [("demo==1.0", False)]
    html = client.get("/scans/dependencies/demo?version=1.0", headers={"HX-Request": "true"})
    assert b"Resolved: Demo==1.0.0" in html.data
    assert b"Choose an exact version to scan" in html.data
    assert b'hx-post="/scans/single"' not in html.data
    assert client.get("/scans/dependencies/demo").status_code == 400

    def fail(*args, **kwargs):
        raise RuntimeError("Could not resolve demo==1.0: provider unavailable.")

    monkeypatch.setattr(dependencies, "resolve_dependencies", fail)
    response = client.get("/scans/dependencies/demo?version=1.0")
    assert response.status_code == 502 and "provider unavailable" in response.json["error"]
    html = client.get("/scans/dependencies/demo?version=1.0", headers={"HX-Request": "true"})
    assert html.status_code == 502 and b"provider unavailable" in html.data
    assert b"No dependencies found" not in html.data


@pytest.mark.parametrize("fmt", ["json", "html", "pdf", "sarif", "junit"])
@pytest.mark.parametrize("via_api", [False, True])
def test_report_downloads_are_ephemeral_and_preserve_zero_cvss(portal, monkeypatch, caplog, fmt, via_api):
    from web.reports import service

    app, users, scans = portal
    streams = []
    temporary_file = tempfile.TemporaryFile

    def create_stream(*args, **kwargs):
        stream = temporary_file(*args, **kwargs)
        streams.append(stream)
        return stream

    monkeypatch.setattr(service, "tempfile", SimpleNamespace(TemporaryFile=create_stream))
    with app.app_context():
        finding = ScanResult.query.filter_by(scan_id=scans["alice_new"]).one()
        finding.cvss_score = 0.0
        db.session.commit()
    client = app.test_client()
    _login(client, users["alice"])
    url = (f"/api/v1/scans/{scans['alice_new']}/report/{fmt}" if via_api
           else f"/reports/scan/{scans['alice_new']}/{fmt}")
    response = client.get(url, headers={"Authorization": "Bearer token-alice"})
    assert response.status_code == 200
    content = response.get_data()
    assert content and int(response.headers["Content-Length"]) == len(content)
    if fmt in ("json", "html", "sarif", "junit"):
        assert b"0.0" in content
    elif fmt == "pdf":
        from web.reports.pdf_generator import _build_html
        with app.app_context():
            scan = db.session.get(Scan, scans["alice_new"])
            assert "<td>0.0</td>" in _build_html(service.scan_report_data(scan))
    response.close()
    assert len(streams) == 1 and streams[0].closed
    audit = [record.getMessage() for record in caplog.records if "action=report_prepared" in record.getMessage()]
    assert len(audit) == 1 and "user=alice" in audit[0]
    assert f"scan_id={scans['alice_new']}" in audit[0] and f"format='{fmt}'" in audit[0]
    assert "token-alice" not in audit[0]
    with app.app_context():
        report = Report.query.order_by(Report.id.desc()).first()
        assert report.file_path is None
        assert report.file_size == len(content)
        assert report.generated_by == users["alice"]


def test_report_generation_error_closes_temporary_stream(portal, monkeypatch, caplog):
    from web.reports import service
    from web.reports import pdf_generator

    app, users, scans = portal
    streams = []
    temporary_file = tempfile.TemporaryFile

    def create_stream(*args, **kwargs):
        stream = temporary_file(*args, **kwargs)
        streams.append(stream)
        return stream

    def fail_generation(*args):
        raise ValueError("PDF generation failed")

    monkeypatch.setattr(service, "tempfile", SimpleNamespace(TemporaryFile=create_stream))
    monkeypatch.setattr(pdf_generator, "generate_pdf_report", fail_generation)
    client = app.test_client()
    _login(client, users["alice"])
    with pytest.raises(ValueError, match="PDF generation failed"):
        client.get(f"/reports/scan/{scans['alice_new']}/pdf")
    assert len(streams) == 1 and streams[0].closed
    assert any("[FAILURE]" in r.getMessage() and "action=report_prepare_failed" in r.getMessage()
               for r in caplog.records)
    with app.app_context():
        assert Report.query.count() == 0


def test_scan_json_endpoints_preserve_zero_cvss(portal):
    app, users, scans = portal
    with app.app_context():
        finding = ScanResult.query.filter_by(scan_id=scans["alice_new"]).one()
        finding.cvss_score = 0.0
        db.session.commit()
    client = app.test_client()
    _login(client, users["alice"])
    web = client.get(f"/scans/{scans['alice_new']}", headers={"Accept": "application/json"})
    api = client.get(f"/api/v1/scans/{scans['alice_new']}", headers={"Authorization": "Bearer token-alice"})
    assert web.json["packages"][0]["vulnerabilities"][0]["cvss_score"] == 0.0
    assert api.json["results"][0]["cvss_score"] == 0.0


@pytest.mark.parametrize(("severity", "expected_label", "expected_score"), [
    ([{"score": 0.0}], "unknown", 0.0),
    ([{}, {"score": "7.5"}], "high", 7.5),
])
def test_cli_and_persisted_web_findings_share_severity(portal, severity, expected_label, expected_score):
    from cli.main import _build_scan_data_for_reports
    from web.scans.tasks import _store_scan_results

    app, _, scans = portal
    results = {"demo": {"version": "1", "vulnerabilities": [{"id": "TEST-SEVERITY", "severity": severity}]}}
    cli_result = _build_scan_data_for_reports(results)["results"][0]
    with app.app_context():
        scan = db.session.get(Scan, scans["alice_new"])
        _store_scan_results(scan, results)
        stored = ScanResult.query.filter_by(scan_id=scan.id, vuln_id="TEST-SEVERITY").one()
        assert stored.severity == cli_result["severity"] == expected_label
        assert float(stored.cvss_score) == cli_result["cvss_score"] == expected_score


def test_openapi_documents_exactly_the_implemented_v1_operations(portal):
    app, _, _ = portal
    spec = json.loads((Path(app.static_folder) / "swagger.json").read_text())
    normalize = lambda value: re.sub(r"<[^>]+>|\{[^}]+\}", "{}", value)
    implemented = {
        (normalize(rule.rule[len("/api/v1"):]), method.lower())
        for rule in app.url_map.iter_rules() if rule.rule.startswith("/api/v1/")
        for method in rule.methods - {"HEAD", "OPTIONS"}
    }
    documented = {(normalize(path), method) for path, methods in spec["paths"].items() for method in methods}
    assert documented == implemented


@pytest.mark.parametrize(("path", "active_href"), [
    ("/scans/versions", "/scans/versions"),
    ("/scans/", "/scans/"),
    ("/inspector/", "/inspector/"),
])
def test_navigation_marks_only_the_current_page_on_desktop_and_mobile(portal, path, active_href):
    class ActiveLinks(HTMLParser):
        def __init__(self):
            super().__init__()
            self.links = []

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "a" and attrs.get("aria-current") == "page":
                self.links.append(attrs["href"])

    app, users, _ = portal
    client = app.test_client()
    _login(client, users["admin"])
    response = client.get(path)
    assert response.status_code == 200
    parser = ActiveLinks()
    parser.feed(response.get_data(as_text=True))
    assert parser.links == [active_href, active_href]


def test_invalid_layer_is_rejected_by_web_and_api(portal):
    app, users, _ = portal
    with app.app_context():
        db.session.add(APIToken(
            user_id=users["admin"], name="writer", permissions="write",
            token_hash=bcrypt.generate_password_hash("test-writer").decode(),
            token_fingerprint=_compute_token_fingerprint("test-writer"),
        ))
        db.session.commit()
    client = app.test_client()
    _login(client, users["admin"])
    web = client.post("/scans/lambda-layer", data={"file": (BytesIO(b"bad zip"), "layer.zip")})
    api = client.post("/api/v1/scans/lambda-layer",
                      headers={"Authorization": "Bearer test-writer"},
                      data={"file": (BytesIO(b"bad zip"), "layer.zip")})
    assert web.status_code == api.status_code == 400
    assert "Invalid or corrupt" in web.get_json()["error"]
    assert "Invalid or corrupt" in api.get_json()["error"]


@pytest.mark.parametrize("payload", [
    {"packages": ["demo==1", 42]},
    {"packages": []},
    {"packages": ["demo==1"] * 501},
    {"packages": ["a" * 50001]},
    {"requirements": ["demo==1"]},
    {"packages": [], "requirements": "demo==1"},
    {"packages": ["demo==1"], "async": "true"},
])
def test_api_rejects_malformed_scan_inputs_without_creating_a_scan(portal, payload):
    app, users, _ = portal
    with app.app_context():
        db.session.add(APIToken(
            user_id=users["admin"], name="writer", permissions="write",
            token_hash=bcrypt.generate_password_hash("test-writer").decode(),
            token_fingerprint=_compute_token_fingerprint("test-writer"),
        ))
        db.session.commit()
        before = Scan.query.count()
    response = app.test_client().post("/api/v1/scans", json=payload,
                                      headers={"Authorization": "Bearer test-writer"})
    assert response.status_code == 400
    with app.app_context():
        assert Scan.query.count() == before


def test_async_api_is_opt_in_and_pending_jobs_can_be_cancelled(portal):
    from web.models.scan_job import ScanJob

    app, users, _ = portal
    with app.app_context():
        db.session.add(APIToken(
            user_id=users["analyst"], name="writer", permissions="write",
            token_hash=bcrypt.generate_password_hash("test-writer").decode(),
            token_fingerprint=_compute_token_fingerprint("test-writer"),
        ))
        db.session.get(User, users["bob"]).role = "analyst"
        db.session.add(APIToken(
            user_id=users["bob"], name="bob-writer", permissions="write",
            token_hash=bcrypt.generate_password_hash("bob-writer").decode(),
            token_fingerprint=_compute_token_fingerprint("bob-writer"),
        ))
        db.session.commit()
    client = app.test_client()
    headers = {"Authorization": "Bearer test-writer"}
    response = client.post("/api/v1/scans", json={"packages": ["demo==1"], "async": True}, headers=headers)
    assert response.status_code == 202
    scan_id = response.get_json()["id"]
    assert response.headers["Location"] == f"/api/v1/scans/{scan_id}"
    assert client.get(response.headers["Location"], headers=headers).get_json()["status"] == "pending"
    with app.app_context():
        assert ScanJob.query.filter_by(scan_id=scan_id, status="pending").count() == 1
    assert client.post(f"/api/v1/scans/{scan_id}/cancel", headers={"Authorization": "Bearer token-bob"}).status_code == 403
    assert client.post(f"/api/v1/scans/{scan_id}/cancel", headers={"Authorization": "Bearer bob-writer"}).status_code == 404
    cancelled = client.post(f"/api/v1/scans/{scan_id}/cancel", headers=headers)
    assert cancelled.status_code == 200 and cancelled.get_json()["status"] == "cancelled"
    assert client.post(f"/api/v1/scans/{scan_id}/cancel", headers=headers).status_code == 409


def test_web_async_scan_displays_polling_and_cancel(portal):
    app, users, _ = portal
    app.config["SCAN_ASYNC_WEB_ENABLED"] = True
    client = app.test_client()
    _login(client, users["analyst"])
    response = client.post("/scans/single", headers={"HX-Request": "true"}, json={"package": "demo==1"})
    assert response.status_code == 200
    assert b'hx-trigger="every 3s"' in response.data
    assert b"pending" in response.data and b"Cancel" in response.data
    with app.app_context():
        scan = Scan.query.filter_by(user_id=users["analyst"], scan_type="single").order_by(Scan.id.desc()).first()
        scan_id = scan.id
    result = client.post(f"/scans/{scan_id}/cancel", headers={"HX-Request": "true"})
    assert result.status_code == 200 and b"cancelled" in result.data
    assert b'hx-trigger="every 3s"' not in result.data


def test_lambda_layer_api_can_queue_scan(portal):
    app, users, _ = portal
    with app.app_context():
        db.session.add(APIToken(
            user_id=users["admin"], name="writer", permissions="write",
            token_hash=bcrypt.generate_password_hash("test-writer").decode(),
            token_fingerprint=_compute_token_fingerprint("test-writer"),
        ))
        db.session.commit()
    content = BytesIO()
    with zipfile.ZipFile(content, "w") as archive:
        archive.writestr("requirements.txt", "demo==1\n")
    content.seek(0)
    response = app.test_client().post(
        "/api/v1/scans/lambda-layer", headers={"Authorization": "Bearer test-writer"},
        data={"file": (content, "layer.zip"), "async": "true"},
    )
    assert response.status_code == 202
    assert response.get_json()["status"] == "pending"


def test_scan_worker_persists_results_from_isolated_process(portal, monkeypatch):
    import subprocess
    import sys
    from web.scans import jobs, worker
    from web.models.scan_job import ScanJob

    app, users, _ = portal
    real_popen = subprocess.Popen
    program = ("from core import scanner; "
               "scanner.osv_vuln_check=lambda name,version: {'version':version,'vulnerabilities':[]}; "
               "from web.scans.compute import main; main()")
    monkeypatch.setattr(worker.subprocess, "Popen", lambda command, **kwargs: real_popen(
        [sys.executable, "-c", program, command[-1]], **kwargs,
    ))
    monkeypatch.setattr(worker, "POLL_SECONDS", 0.01)
    with app.app_context():
        scan = Scan(user_id=users["analyst"], scan_type="requirements", packages_input="demo==1", source="api", status="pending")
        jobs.enqueue_scan(scan)
        scan_id = scan.id
        worker.tick()
        db.session.remove()
        scan = db.session.get(Scan, scan_id)
        assert scan.status == "completed" and scan.total_packages == 1
        assert ScanJob.query.filter_by(scan_id=scan_id).one().status == "completed"


def test_scan_worker_retries_interrupted_jobs_and_respects_attempt_limit(portal):
    from web.scans import jobs
    from web.models.scan_job import ScanJob

    app, users, _ = portal
    with app.app_context():
        scan = Scan(user_id=users["analyst"], scan_type="requirements", packages_input="demo==1", source="api", status="pending")
        jobs.enqueue_scan(scan)
        claim = jobs.claim_next()
        assert claim is not None
        jobs.recover_interrupted()
        job = ScanJob.query.filter_by(scan_id=scan.id).one()
        assert job.status == "pending" and job.attempts == 1
        jobs.claim_next()
        jobs.recover_interrupted()
        assert job.status == "failed" and job.scan.status == "failed"
        assert "retry limit" in job.scan.coverage[0]["error"]


def test_scan_worker_terminates_timed_out_child(portal, monkeypatch):
    import subprocess
    import sys
    from web.scans import jobs, worker
    from web.models.scan_job import ScanJob

    app, users, _ = portal
    real_popen = subprocess.Popen
    monkeypatch.setattr(worker.subprocess, "Popen", lambda command, **kwargs: real_popen(
        [sys.executable, "-c", "import time; time.sleep(30)"], **kwargs,
    ))
    monkeypatch.setattr(worker, "POLL_SECONDS", 0.01)
    with app.app_context():
        scan = Scan(user_id=users["analyst"], scan_type="requirements", packages_input="demo==1", source="api", status="pending")
        jobs.enqueue_scan(scan)
        scan_id = scan.id
        worker.run_claim(jobs.claim_next(), timeout=0.05)
        job = ScanJob.query.filter_by(scan_id=scan_id).one()
        assert job.status == "pending" and "time limit" in job.last_error
        worker.run_claim(jobs.claim_next(), timeout=0.05)
        job = ScanJob.query.filter_by(scan_id=scan_id).one()
        assert job.status == "failed" and job.scan.status == "failed"


def test_scan_worker_stops_running_child_when_cancelled(portal, monkeypatch):
    import subprocess
    import sys
    from web.scans import jobs, worker
    from web.models.scan_job import ScanJob

    app, users, _ = portal
    real_popen = subprocess.Popen
    real_read_state = worker._read_state
    monkeypatch.setattr(worker.subprocess, "Popen", lambda command, **kwargs: real_popen(
        [sys.executable, "-c", "import time; time.sleep(30)"], **kwargs,
    ))
    def cancel_during_poll(job_id, lease):
        job = db.session.get(ScanJob, job_id)
        assert jobs.request_cancel(job.scan)
        return real_read_state(job_id, lease)
    monkeypatch.setattr(worker, "_read_state", cancel_during_poll)
    with app.app_context():
        scan = Scan(user_id=users["analyst"], scan_type="requirements", packages_input="demo==1", source="api", status="pending")
        jobs.enqueue_scan(scan)
        scan_id = scan.id
        worker.run_claim(jobs.claim_next())
        job = ScanJob.query.filter_by(scan_id=scan_id).one()
        assert job.status == "cancelled" and job.scan.status == "cancelled"


def test_scan_queue_limit_does_not_create_orphan_scans(portal, monkeypatch):
    from web.scans import jobs

    app, users, _ = portal
    monkeypatch.setattr(jobs, "QUEUE_LIMIT", 1)
    with app.app_context():
        jobs.enqueue_scan(Scan(user_id=users["analyst"], scan_type="requirements", packages_input="demo==1", source="api", status="pending"))
        count = Scan.query.count()
        with pytest.raises(jobs.QueueUnavailable, match="full"):
            jobs.enqueue_scan(Scan(user_id=users["analyst"], scan_type="requirements", packages_input="other==1", source="api", status="pending"))
        db.session.rollback()
        assert Scan.query.count() == count


def test_version_comparison_requires_analyst_and_shows_indeterminate_findings(portal, monkeypatch):
    from core import version_comparison

    app, users, _ = portal
    monkeypatch.setattr(version_comparison, "osv_vuln_check", lambda package, version: (
        {"version": version, "vulnerabilities": [{"id": "OLD", "summary": "Example"}]}
        if version == "1.0" else {"version": version, "error": "offline"}
    ))
    client = app.test_client()
    _login(client, users["alice"])
    assert client.get("/scans/versions").status_code == 403
    _login(client, users["analyst"])
    response = client.post("/scans/versions", data={
        "package": "demo", "current_version": "1.0", "target_version": "2.0", "action": "compare",
    })
    assert response.status_code == 200
    assert b"OLD" in response.data
    assert b"Differences are indeterminate" in response.data
    assert b"offline" in response.data


def test_version_comparison_api_requires_write_and_preserves_partial_coverage(portal, monkeypatch):
    from core import version_comparison

    app, users, _ = portal
    with app.app_context():
        db.session.add(APIToken(
            user_id=users["analyst"], name="writer", permissions="write",
            token_hash=bcrypt.generate_password_hash("test-writer").decode(),
            token_fingerprint=_compute_token_fingerprint("test-writer"),
        ))
        db.session.commit()
    monkeypatch.setattr(version_comparison, "osv_vuln_check", lambda package, version: (
        {"version": version, "vulnerabilities": [{"id": "OLD"}]}
        if version == "1.0" else {"version": version, "error": "offline"}
    ))
    client = app.test_client()
    payload = {"package": "demo", "current_version": "1.0", "target_versions": ["2.0"]}
    assert client.post("/api/v1/versions/compare", json=payload,
                       headers={"Authorization": "Bearer token-analyst"}).status_code == 403
    response = client.post("/api/v1/versions/compare", json=payload,
                           headers={"Authorization": "Bearer test-writer"})
    assert response.status_code == 200
    result = response.get_json()
    assert result["complete"] is False and result["candidates"][0]["absent"] is None
    invalid = client.post("/api/v1/versions/compare", headers={"Authorization": "Bearer test-writer"},
                          json={**payload, "recommend": True})
    assert invalid.status_code == 400


def test_cli_comparison_sends_authenticated_request_to_v1_api(portal, monkeypatch, capsys):
    import sys
    import threading
    from werkzeug.serving import make_server
    from cli import main
    from core import version_comparison

    app, users, _ = portal
    with app.app_context():
        db.session.add(APIToken(
            user_id=users["analyst"], name="writer", permissions="write",
            token_hash=bcrypt.generate_password_hash("test-writer").decode(),
            token_fingerprint=_compute_token_fingerprint("test-writer"),
        ))
        db.session.commit()
    monkeypatch.setattr(version_comparison, "osv_vuln_check", lambda package, version: {
        "version": version, "vulnerabilities": [{"id": "OLD"}] if version == "1.0" else [],
    })
    server = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        monkeypatch.setenv("VULNTHREE_API_TOKEN", "test-writer")
        monkeypatch.setattr(sys, "argv", [
            "vulnthree", "--compare-versions", "demo==1.0", "--target-versions", "2.0",
            "--portal", f"http://127.0.0.1:{server.server_port}",
        ])
        main.main()
        result = json.loads(capsys.readouterr().out)
        assert result["complete"] is True
        assert result["candidates"][0]["absent"] == ["OLD"]
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()


def test_inspector_api_is_role_restricted_scoped_and_queues_sync(portal):
    from web.models.inspector import InspectorSync

    app, users, _ = portal
    with app.app_context():
        db.session.add(APIToken(
            user_id=users["analyst"], name="writer", permissions="write",
            token_hash=bcrypt.generate_password_hash("test-writer").decode(),
            token_fingerprint=_compute_token_fingerprint("test-writer"),
        ))
        db.session.commit()
    client = app.test_client()
    read = {"Authorization": "Bearer token-analyst"}
    assert client.get("/api/v1/inspector/syncs", headers=read).status_code == 503
    app.config.update(AWS_INSPECTOR_ACCOUNT_ID="123456789012", AWS_REGION="us-east-1")
    assert client.get("/api/v1/inspector/syncs", headers={"Authorization": "Bearer token-alice"}).status_code == 403
    assert client.post("/api/v1/inspector/syncs", headers=read).status_code == 403
    created = client.post("/api/v1/inspector/syncs", headers={"Authorization": "Bearer test-writer"})
    assert created.status_code == 202
    sync_id = created.get_json()["id"]
    assert created.headers["Location"] == f"/api/v1/inspector/syncs/{sync_id}"
    with app.app_context():
        sync = db.session.get(InspectorSync, sync_id)
        sync.status = "partial"
        sync.findings = [{"title": "Finding"}]
        sync.coverage = []
        sync.errors = ["partial pages"]
        db.session.add(InspectorSync(account_id="999999999999", region="us-east-1", status="completed"))
        db.session.commit()
    listing = client.get("/api/v1/inspector/syncs", headers=read).get_json()
    assert [item["id"] for item in listing["syncs"]] == [sync_id]
    assert "findings" not in listing["syncs"][0]
    snapshot = client.get(created.headers["Location"], headers=read).get_json()
    assert snapshot["status"] == "partial" and snapshot["findings"][0]["title"] == "Finding"
    assert client.get("/api/v1/inspector/syncs?page=invalid", headers=read).status_code == 400


def test_inspector_sync_is_analyst_only_and_scoped_to_configured_account(portal, monkeypatch):
    from web.inspector import service
    from web.models.inspector import InspectorSync

    app, users, _ = portal
    app.config.update(AWS_INSPECTOR_ACCOUNT_ID="123456789012", AWS_REGION="us-east-1")

    class Client:
        def get_caller_identity(self):
            return {"Account": "123456789012"}

        def list_findings(self, **kwargs):
            assert kwargs["filterCriteria"]["awsAccountId"][0]["value"] == "123456789012"
            return {"findings": [{"awsAccountId": "123456789012", "title": "Finding"}]}

        def list_coverage(self, **kwargs):
            return {"coveredResources": [{"accountId": "123456789012", "resourceId": "resource"}]}

    monkeypatch.setattr(service, "_client", lambda *args: Client())
    client = app.test_client()
    _login(client, users["alice"])
    assert client.get("/inspector/").status_code == 403
    assert client.post("/inspector/sync").status_code == 403
    _login(client, users["analyst"])
    assert client.post("/inspector/sync").status_code == 302
    with app.app_context():
        sync_id = service.worker_tick()
        sync = db.session.get(InspectorSync, sync_id)
        assert sync.status == "completed" and len(sync.findings) == len(sync.coverage) == 1
        assert service.worker_tick() is None
    response = client.get(f"/inspector/{sync_id}/json")
    assert response.status_code == 200 and response.get_json()["findings"][0]["title"] == "Finding"
    with app.app_context():
        other = InspectorSync(account_id="999999999999", region="us-east-1", status="completed")
        db.session.add(other)
        db.session.commit()
        other_id = other.id
    assert client.get(f"/inspector/{other_id}/json").status_code == 404


def test_inspector_partial_pages_and_identity_mismatch_are_not_reported_complete(portal, monkeypatch):
    from web.inspector import service
    from web.models.inspector import InspectorSync

    app, _, _ = portal
    app.config.update(AWS_INSPECTOR_ACCOUNT_ID="123456789012", AWS_REGION="us-east-1")

    class Client:
        def get_caller_identity(self):
            return {"Account": "123456789012"}

        def list_findings(self, **kwargs):
            return {"findings": [{"awsAccountId": "999999999999"}]}

        def list_coverage(self, **kwargs):
            return {"coveredResources": [{"accountId": "123456789012"}]}

    monkeypatch.setattr(service, "_client", lambda *args: Client())
    with app.app_context():
        sync_id = service.worker_tick()
        sync = db.session.get(InspectorSync, sync_id)
        assert sync.status == "partial"
        assert sync.findings is None
        assert sync.coverage == [{"accountId": "123456789012"}]
        assert sync.errors


def test_inspector_worker_runs_when_previous_snapshot_is_older_than_a_day(portal, monkeypatch):
    from web.inspector import service
    from web.models.inspector import InspectorSync

    app, _, _ = portal
    app.config.update(AWS_INSPECTOR_ACCOUNT_ID="123456789012", AWS_REGION="us-east-1")
    monkeypatch.setattr(service, "collect_snapshot", lambda *args: ([], [], []))
    with app.app_context():
        db.session.add(InspectorSync(
            account_id="123456789012", region="us-east-1", status="completed",
            created_at=datetime.utcnow() - timedelta(hours=25),
        ))
        db.session.commit()
        sync_id = service.worker_tick()
        assert db.session.get(InspectorSync, sync_id).status == "completed"
        assert service.worker_tick() is None


def test_inspector_worker_schedules_from_attempt_not_old_queue_time(portal, monkeypatch):
    from web.inspector import service
    from web.models.inspector import InspectorSync

    app, _, _ = portal
    app.config.update(AWS_INSPECTOR_ACCOUNT_ID="123456789012", AWS_REGION="us-east-1")
    monkeypatch.setattr(service, "collect_snapshot", lambda *args: ([], [], []))
    with app.app_context():
        db.session.add(InspectorSync(
            account_id="123456789012", region="us-east-1", status="pending",
            created_at=datetime.utcnow() - timedelta(days=2),
        ))
        db.session.commit()
        assert service.worker_tick() is not None
        assert service.worker_tick() is None


def test_inspector_credentials_must_match_configured_account(portal, monkeypatch):
    from web.inspector import service
    from web.models.inspector import InspectorSync

    app, _, _ = portal
    app.config.update(AWS_INSPECTOR_ACCOUNT_ID="123456789012", AWS_REGION="us-east-1")
    monkeypatch.setattr(service, "_client", lambda *args: type(
        "Client", (), {"get_caller_identity": lambda self: {"Account": "999999999999"}}
    )())
    with app.app_context():
        sync_id = service.worker_tick()
        sync = db.session.get(InspectorSync, sync_id)
        assert sync.status == "failed"
        assert sync.findings is None and sync.coverage is None


def test_inspector_preserves_partial_pages_and_recovers_interrupted_run(portal, monkeypatch):
    from botocore.exceptions import EndpointConnectionError
    from web.inspector import service
    from web.models.inspector import InspectorSync

    app, _, _ = portal
    app.config.update(AWS_INSPECTOR_ACCOUNT_ID="123456789012", AWS_REGION="us-east-1")

    class Client:
        def get_caller_identity(self):
            return {"Account": "123456789012"}

        def list_findings(self, **kwargs):
            if "nextToken" in kwargs:
                raise EndpointConnectionError(endpoint_url="https://example.invalid")
            return {"findings": [{"awsAccountId": "123456789012"}], "nextToken": "next"}

        def list_coverage(self, **kwargs):
            return {"coveredResources": []}

    monkeypatch.setattr(service, "_client", lambda *args: Client())
    with app.app_context():
        interrupted = InspectorSync(account_id="123456789012", region="us-east-1", status="running")
        db.session.add(interrupted)
        db.session.flush()
        pending = InspectorSync(account_id="123456789012", region="us-east-1", status="pending")
        db.session.add(pending)
        db.session.commit()
        sync_id = service.worker_tick()
        assert interrupted.status == "failed"
        sync = db.session.get(InspectorSync, sync_id)
        assert sync.status == "partial" and len(sync.findings) == 1
        assert sync.errors and sync.coverage == []


def test_api_rejects_unpinned_package_before_creating_scan(portal, monkeypatch):
    from web.api import routes

    app, users, _ = portal
    with app.app_context():
        token = APIToken.query.filter_by(user_id=users["analyst"]).one()
        token.permissions = "write"
        before = Scan.query.count()
        db.session.commit()
    calls = []
    monkeypatch.setattr(routes, "execute_requirements_scan", lambda *args: calls.append(args))
    client = app.test_client()
    response = client.post("/api/v1/scans", headers={"Authorization": "Bearer token-analyst"},
                           json={"packages": ["django"]})
    assert response.status_code == 400
    assert "exact version" in response.get_json()["error"].lower()
    with app.app_context():
        assert Scan.query.count() == before
    assert calls == []


def test_scan_detail_offers_comparison_for_packages_without_findings(portal):
    app, users, _ = portal
    with app.app_context():
        scan = Scan(
            user_id=users["analyst"], scan_type="single", status="completed",
            coverage=[{"package_name": "demo", "package_version": "1.0", "source": "osv",
                       "status": "success", "error": None, "recorded_at": "2026-01-01T00:00:00Z"}],
        )
        db.session.add(scan)
        db.session.commit()
        scan_id = scan.id
    client = app.test_client()
    _login(client, users["analyst"])
    response = client.get(f"/scans/{scan_id}")
    assert response.status_code == 200
    assert b"demo" in response.data and b"Compare versions" in response.data
    data = client.get(f"/scans/{scan_id}", headers={"Accept": "application/json"}).get_json()
    assert data["packages"][0]["package_version"] == "1.0"
    assert data["packages"][0]["vulnerabilities"] == []


def test_history_dashboard_and_comparison_are_scoped(portal):
    app, users, scans = portal
    client = app.test_client()
    _login(client, users["alice"])

    history = client.get("/scans/", headers={"Accept": "application/json"}).get_json()
    assert {item["id"] for item in history["scans"]} == {scans["alice_old"], scans["alice_new"]}
    dashboard = client.get("/dashboard/", headers={"Accept": "application/json"}).get_json()
    assert dashboard["latest_scan"]["id"] == scans["alice_new"]
    assert dashboard["trend"] is None
    assert b"bob" not in client.get("/dashboard/").data
    comparison = client.get(f"/scans/{scans['alice_new']}/compare")
    assert comparison.status_code == 409
    assert "project identities" in comparison.get_json()["error"]


@pytest.mark.parametrize("target", ["bob", "orphan"])
def test_other_users_and_orphan_scans_are_hidden(portal, target):
    app, users, scans = portal
    client = app.test_client()
    _login(client, users["alice"])
    scan_id = scans[target]

    for path in (
        f"/scans/{scan_id}",
        f"/scans/{scan_id}/compare",
        f"/reports/scan/{scan_id}/json",
        f"/reports/scan/{scan_id}/html",
        f"/reports/scan/{scan_id}/pdf",
        f"/reports/scan/{scan_id}/sarif",
        f"/reports/scan/{scan_id}/junit",
    ):
        assert client.get(path).status_code == 404, path
    assert client.get(f"/scans/{scans['alice_new']}").status_code == 200


def test_api_respects_token_owner_and_admin(portal):
    app, _, scans = portal
    client = app.test_client()
    alice = {"Authorization": "Bearer token-alice"}
    admin = {"Authorization": "Bearer token-admin"}
    data = client.get("/api/v1/scans", headers=alice).get_json()
    assert {item["id"] for item in data["scans"]} == {scans["alice_old"], scans["alice_new"]}
    bob = {"Authorization": "Bearer token-bob"}
    bob_scans = client.get("/api/v1/scans", headers=bob).get_json()
    assert [item["id"] for item in bob_scans["scans"]] == [scans["bob"]]
    assert client.get(f"/api/v1/scans/{scans['alice_new']}", headers=bob).status_code == 404
    assert client.get("/api/v1/scans/99999", headers=bob).status_code == 404
    for target in ("bob", "orphan"):
        assert client.get(f"/api/v1/scans/{scans[target]}", headers=alice).status_code == 404
        for fmt in ("json", "html", "pdf", "sarif", "junit"):
            assert client.get(f"/api/v1/scans/{scans[target]}/report/{fmt}", headers=alice).status_code == 404
    assert client.get(f"/api/v1/scans/{scans['alice_new']}", headers=alice).status_code == 200
    assert client.get(f"/api/v1/scans/{scans['alice_new']}/report/json", headers=alice).status_code == 200
    data = client.get("/api/v1/scans", headers=admin).get_json()
    assert {item["id"] for item in data["scans"]} == set(scans.values())
    assert client.get(f"/api/v1/scans/{scans['orphan']}", headers=admin).status_code == 200


@pytest.mark.parametrize("path", ["/api/v1/scans", "/api/v1/scans/push", "/api/v1/scans/lambda-layer"])
def test_read_token_cannot_use_write_endpoints(portal, path):
    app, _, _ = portal
    response = app.test_client().post(path, headers={"Authorization": "Bearer token-admin"}, json={})
    assert response.status_code == 403


@pytest.mark.parametrize(("owner", "permission", "get_status", "post_status"), [
    ("alice", "write", 200, 403),
    ("alice", "admin", 200, 403),
    ("analyst", "read", 200, 403),
    ("analyst", "write", 200, 201),
    ("analyst", "admin", 200, 201),
    ("admin", "write", 200, 201),
    ("admin", "admin", 200, 201),
    ("admin", "unknown", 403, 403),
])
def test_api_token_permission_and_owner_role(portal, owner, permission, get_status, post_status):
    app, users, _ = portal
    raw_token = f"matrix-{owner}-{permission}"
    with app.app_context():
        db.session.add(APIToken(
            user_id=users[owner], name=raw_token, permissions=permission,
            token_hash=bcrypt.generate_password_hash(raw_token).decode(),
            token_fingerprint=_compute_token_fingerprint(raw_token),
        ))
        db.session.commit()
    headers = {"Authorization": f"Bearer {raw_token}"}
    client = app.test_client()
    assert client.get("/api/v1/scans", headers=headers).status_code == get_status
    assert client.post("/api/v1/scans/push", headers=headers, json={"results": []}).status_code == post_status


def test_api_rejects_missing_invalid_expired_and_revoked_tokens(portal):
    app, _, _ = portal
    client = app.test_client()
    assert client.get("/api/v1/scans").status_code == 401
    assert client.get("/api/v1/scans", headers={"Authorization": "Bearer invalid"}).status_code == 401
    with app.app_context():
        expired = APIToken.query.filter_by(name="alice").one()
        expired.expires_at = datetime.utcnow() - timedelta(seconds=1)
        revoked = APIToken.query.filter_by(name="bob").one()
        db.session.delete(revoked)
        db.session.commit()
    for token in ("token-alice", "token-bob"):
        assert client.get("/api/v1/scans", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def _csrf_token(response):
    match = re.search(rb'name="csrf_token" value="([^"]+)"', response.data)
    assert match
    return match.group(1).decode()


def test_csrf_protects_session_forms_htmx_and_logout_but_not_bearer_api(portal):
    app, _, _ = portal
    app.config["WTF_CSRF_ENABLED"] = True
    client = app.test_client()
    login_token = _csrf_token(client.get("/auth/login"))
    credentials = {"username": "admin", "password": "Test!Password2026"}
    assert client.post("/auth/login", data=credentials).status_code == 400
    assert client.post("/auth/login", data={**credentials, "csrf_token": "invalid"}).status_code == 400
    assert client.post("/auth/login", data={**credentials, "csrf_token": login_token}).status_code == 302

    settings_token = _csrf_token(client.get("/admin/settings"))
    assert client.post("/admin/settings", data={"ai_provider": ""}).status_code == 400
    assert client.post("/admin/settings", data={"ai_provider": "", "csrf_token": settings_token}).status_code == 302
    clear_path = "/admin/settings/clear-key/openai_api_key"
    assert client.post(clear_path).status_code == 400
    assert client.post(clear_path, data={"csrf_token": settings_token}).status_code == 302
    settings_token = _csrf_token(client.get("/admin/tokens"))
    assert client.post("/admin/tokens", data={"name": "form-token"}).status_code == 400
    assert client.post(
        "/admin/tokens", data={"name": "form-token", "csrf_token": settings_token},
    ).status_code == 302
    with app.app_context():
        token_id = APIToken.query.filter_by(name="form-token").one().id
    revoke_path = f"/admin/tokens/{token_id}/revoke"
    assert client.post(revoke_path).status_code == 400
    assert client.post(revoke_path, data={"csrf_token": settings_token}).status_code == 302
    assert client.post("/auth/tokens", json={"name": "new", "permissions": "write"}).status_code == 400
    token_response = client.post(
        "/auth/tokens", headers={"X-CSRFToken": settings_token},
        json={"name": "new", "permissions": "write"},
    )
    assert token_response.status_code == 201
    bearer = {"Authorization": f"Bearer {token_response.get_json()['token']}"}
    assert client.post("/api/v1/scans/push", headers=bearer, json={"results": []}).status_code == 201
    assert client.post("/api/v1/scans/push", json={"results": []}).status_code == 401
    assert client.post("/scans/single", json={}).status_code == 400
    missing_csrf_htmx = client.post("/scans/single", headers={"HX-Request": "true"}, json={})
    assert b"Security token missing or expired" in missing_csrf_htmx.data
    valid_htmx = client.post(
        "/scans/single", headers={"X-CSRFToken": settings_token, "HX-Request": "true"}, json={},
    )
    assert valid_htmx.status_code == 400
    assert b"Package name" in valid_htmx.data

    assert client.get("/api/v1/scans").status_code == 401
    assert client.get("/api/v1/scans", headers={"Authorization": "Bearer token-admin"}).status_code == 200
    assert client.get("/auth/logout").status_code == 405
    assert client.post("/auth/logout").status_code == 400
    assert client.post("/auth/logout", data={"csrf_token": settings_token}).status_code == 302


def test_csrf_protects_registration(portal):
    app, _, _ = portal
    app.config["WTF_CSRF_ENABLED"] = True
    client = app.test_client()
    token = _csrf_token(client.get("/auth/register"))
    assert client.post("/auth/register", data={}).status_code == 400
    response = client.post("/auth/register", data={"csrf_token": token})
    assert response.status_code == 400
    assert b"Username is required" in response.data


@pytest.mark.parametrize(("package", "version"), [
    ("django==3.0.0", ""),
    ("django", "3.0.0"),
    ("django==3.0.0", "3.0.0"),
])
def test_single_scan_accepts_pinned_package_in_either_field(portal, monkeypatch, package, version):
    app, users, _ = portal
    calls = []

    def execute(scan, name, parsed_version):
        calls.append((name, parsed_version))
        scan.status = "completed"
        db.session.commit()

    monkeypatch.setattr("web.scans.routes.execute_single_scan", execute)
    client = app.test_client()
    _login(client, users["analyst"])
    response = client.post("/scans/single", json={"package": package, "version": version})
    assert response.status_code == 201
    assert calls == [("django", "3.0.0")]


@pytest.mark.parametrize(("package", "version", "message"), [
    ("django", "", b"exact package version is required"),
    ("django==3.0.0", "4.0", b"versions do not match"),
    ("django==", "", b"format name==version"),
])
def test_single_scan_rejects_ambiguous_inputs_with_htmx_message(portal, package, version, message):
    app, users, _ = portal
    client = app.test_client()
    _login(client, users["analyst"])
    response = client.post(
        "/scans/single", headers={"HX-Request": "true"},
        json={"package": package, "version": version},
    )
    assert response.status_code == 400
    assert message in response.data


def test_invalid_requirements_are_rejected_before_scanning_in_web_and_api(portal, monkeypatch):
    app, users, _ = portal
    with app.app_context():
        db.session.add(APIToken(
            user_id=users["admin"], name="writer", permissions="write",
            token_hash=bcrypt.generate_password_hash("test-writer").decode(),
            token_fingerprint=_compute_token_fingerprint("test-writer"),
        ))
        db.session.commit()
    calls = []
    monkeypatch.setattr("web.scans.routes.execute_requirements_scan", lambda *args: calls.append(args))
    monkeypatch.setattr("web.api.routes.execute_requirements_scan", lambda *args: calls.append(args))
    client = app.test_client()
    _login(client, users["admin"])
    text = 'django==3.0.0\nrequests>=2\nblack==24; python_version>="3.10"'
    web = client.post("/scans/requirements", json={"requirements": text})
    api = client.post(
        "/api/v1/scans", headers={"Authorization": "Bearer test-writer"},
        json={"requirements": text},
    )
    assert web.status_code == api.status_code == 400
    assert "Line 2" in web.get_json()["error"] and "Line 3" in api.get_json()["error"]
    assert not calls


def test_partial_scan_keeps_findings_and_reports_failed_source(portal, monkeypatch):
    import json
    from core import vulnerability_scanner

    app, users, _ = portal
    monkeypatch.setattr(vulnerability_scanner, "scan_multiple_libraries", lambda _: {
        "django": {"version": "3.0.0", "sources": {
            "osv": {"vulnerabilities": [{"id": "TEST-1", "summary": "Example"}]},
            "nvd": {"error": "Source unavailable"},
        }},
    })
    client = app.test_client()
    _login(client, users["analyst"])
    response = client.post("/scans/single", headers={"HX-Request": "true"}, json={
        "package": "django==3.0.0",
    })
    assert response.status_code == 200 and b"incomplete" in response.data
    with app.app_context():
        scan = Scan.query.filter_by(user_id=users["analyst"]).one()
        scan_id = scan.id
        assert scan.status == "partial"
        assert any(item["source"] == "nvd" and item["status"] == "failed" for item in scan.coverage)
        assert ScanResult.query.filter_by(scan_id=scan_id, vuln_id="TEST-1", source="osv").count() == 1
    detail = client.get(f"/scans/{scan_id}")
    assert b"TEST-1" in detail.data and b"Source unavailable" in detail.data
    sarif = client.get(f"/reports/scan/{scan_id}/sarif")
    invocation = json.loads(sarif.data)["runs"][0]["invocations"][0]
    assert invocation["executionSuccessful"] is False
    assert client.get(f"/scans/{scan_id}/compare").status_code == 409


def test_push_without_coverage_is_not_reported_as_completed(portal):
    app, users, _ = portal
    with app.app_context():
        db.session.add(APIToken(
            user_id=users["admin"], name="writer", permissions="write",
            token_hash=bcrypt.generate_password_hash("test-writer").decode(),
            token_fingerprint=_compute_token_fingerprint("test-writer"),
        ))
        db.session.commit()
    client = app.test_client()
    response = client.post(
        "/api/v1/scans/push", headers={"Authorization": "Bearer test-writer"},
        json={"packages_input": "django==3.0.0", "results": []},
    )
    assert response.status_code == 201
    assert response.get_json()["status"] == "partial"
    assert response.get_json()["coverage"] is None


def test_push_coverage_is_validated_and_persisted(portal):
    app, users, _ = portal
    with app.app_context():
        db.session.add(APIToken(
            user_id=users["admin"], name="writer", permissions="write",
            token_hash=bcrypt.generate_password_hash("test-writer").decode(),
            token_fingerprint=_compute_token_fingerprint("test-writer"),
        ))
        db.session.commit()
    client = app.test_client()
    headers = {"Authorization": "Bearer test-writer"}
    coverage = [{
        "package_name": "django", "package_version": "3.0.0", "source": "osv",
        "status": "success", "error": None, "recorded_at": "2026-01-01T00:00:00Z",
    }]
    payload = {"packages_input": "django==3.0.0", "results": [], "coverage": coverage}
    response = client.post("/api/v1/scans/push", headers=headers, json=payload)
    assert response.status_code == 201
    assert response.get_json()["status"] == "completed"
    assert response.get_json()["coverage"] == coverage
    assert response.get_json()["total_packages"] == 1
    payload["packages_input"] += "\nrequests==2.0"
    assert client.post("/api/v1/scans/push", headers=headers, json=payload).status_code == 400


def test_legacy_and_failed_scans_are_not_shown_as_clean(portal, monkeypatch):
    from core import vulnerability_scanner

    app, users, scans = portal
    with app.app_context():
        old = db.session.get(Scan, scans["alice_new"])
        old.coverage = None
        db.session.commit()
    client = app.test_client()
    _login(client, users["alice"])
    old_page = client.get(f"/scans/{scans['alice_new']}")
    assert b"unverified" in old_page.data
    assert client.get(f"/scans/{scans['alice_new']}/compare").status_code == 409

    monkeypatch.setattr(vulnerability_scanner, "scan_multiple_libraries", lambda _: {
        "django": {"version": "3.0.0", "sources": {"osv": {"error": "Source unavailable"}}},
    })
    _login(client, users["analyst"])
    response = client.post("/scans/single", headers={"HX-Request": "true"}, json={
        "package": "django==3.0.0",
    })
    assert b"failed" in response.data and b"incomplete" in response.data
    dashboard = client.get("/dashboard/")
    assert b"The most recent scan is incomplete or unverified" in dashboard.data


def test_anonymous_and_unpersisted_admin_have_no_visible_scans(portal):
    app, _, _ = portal
    with app.app_context():
        assert Scan.visible_to(AnonymousUserMixin()).count() == 0
        assert Scan.visible_to(User(username="transient", role="admin")).count() == 0


def test_admin_can_view_other_and_orphan_scans(portal):
    app, users, scans = portal
    client = app.test_client()
    _login(client, users["admin"])
    history = client.get("/scans/", headers={"Accept": "application/json"}).get_json()
    assert {item["id"] for item in history["scans"]} == set(scans.values())
    assert client.get(f"/scans/{scans['bob']}").status_code == 200
    assert client.get(f"/reports/scan/{scans['orphan']}/json").status_code == 200


def test_ai_cannot_return_or_analyze_another_users_scan(portal, monkeypatch):
    app, users, scans = portal
    app.config["AI_EXTERNAL_ANALYSIS_ENABLED"] = True
    with app.app_context():
        db.session.get(User, users["alice"]).role = "analyst"
        db.session.commit()
    monkeypatch.setattr("web.ai.routes.get_ai_provider", lambda: object())
    client = app.test_client()
    _login(client, users["alice"])
    for endpoint, body in (
        ("/ai/analyze/library", {"scan_id": scans["bob"], "package_name": "bob"}),
        ("/ai/analyze/report", {"scan_id": scans["bob"]}),
    ):
        response = client.post(endpoint, json=body)
        assert response.status_code == 404
        assert b"private analysis" not in response.data

    own = client.post("/ai/analyze/library", json={
        "scan_id": scans["alice_new"], "package_name": "alice_new",
    })
    assert own.status_code == 200
    assert own.get_json()["risk_assessment"] == "private analysis alice_new"
    own_report = client.post("/ai/analyze/report", json={"scan_id": scans["alice_new"]})
    assert own_report.status_code == 200
    _login(client, users["admin"])
    admin = client.post("/ai/analyze/library", json={"scan_id": scans["bob"], "package_name": "bob"})
    assert admin.status_code == 200
    assert admin.get_json()["risk_assessment"] == "private analysis bob"


def test_ai_requires_analyst_and_explicit_external_authorization(portal, monkeypatch):
    app, users, scans = portal
    calls = []
    monkeypatch.setattr("web.ai.routes.get_ai_provider", lambda: calls.append(True))
    client = app.test_client()
    _login(client, users["alice"])
    body = {"scan_id": scans["alice_new"], "package_name": "alice_new"}
    app.config["AI_EXTERNAL_ANALYSIS_ENABLED"] = True
    assert client.post("/ai/analyze/library", json=body).status_code == 403
    _login(client, users["admin"])
    app.config["AI_EXTERNAL_ANALYSIS_ENABLED"] = False
    assert client.post("/ai/analyze/library", json=body).status_code == 503
    assert client.post("/ai/analyze/report", json=body).status_code == 503
    assert calls == []


def test_ai_limit_is_shared_between_library_and_report_requests(portal, monkeypatch):
    from web.extensions import limiter

    app, users, scans = portal
    app.config["AI_EXTERNAL_ANALYSIS_ENABLED"] = True
    monkeypatch.setattr("web.ai.routes.get_ai_provider", lambda: object())
    monkeypatch.setattr(limiter, "enabled", True)
    limiter.reset()
    client = app.test_client()
    _login(client, users["admin"])
    for _ in range(5):
        assert client.post("/ai/analyze/library", json={
            "scan_id": scans["alice_new"], "package_name": "alice_new",
        }).status_code == 200
        assert client.post("/ai/analyze/report", json={"scan_id": scans["alice_new"]}).status_code == 200
    assert client.post("/ai/analyze/report", json={"scan_id": scans["alice_new"]}).status_code == 429


def test_login_session_expires_after_configured_inactivity(portal, monkeypatch):
    import time
    import itsdangerous.timed

    app, _, _ = portal
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)
    clock = [int(time.time())]
    monkeypatch.setattr(itsdangerous.timed.time, "time", lambda: clock[0])
    client = app.test_client()
    response = client.post("/auth/login", data={
        "username": "alice", "password": "Test!Password2026",
    })
    assert response.status_code == 302
    with client.session_transaction() as session:
        assert session.permanent
    clock[0] += 7 * 3600
    assert client.get("/dashboard/").status_code == 200
    clock[0] += 2 * 3600
    assert client.get("/dashboard/").status_code == 200
    clock[0] += 8 * 3600 + 1
    assert client.get("/dashboard/").status_code == 302


def test_logout_revokes_only_current_session_even_if_cookie_is_copied(portal):
    app, _, _ = portal
    first = app.test_client()
    second = app.test_client()
    for client in (first, second):
        response = client.post(
            "/auth/login", data={"username": "alice", "password": "Test!Password2026"},
        )
        assert response.status_code == 302
    copied_cookie = first.get_cookie(app.config["SESSION_COOKIE_NAME"]).value

    assert first.post("/auth/logout").status_code == 302
    replay = app.test_client()
    replay.set_cookie(app.config["SESSION_COOKIE_NAME"], copied_cookie)
    assert replay.get("/dashboard/").status_code == 302
    assert second.get("/dashboard/").status_code == 200


def test_legacy_cookie_without_session_identifier_is_not_authenticated(portal):
    app, users, _ = portal
    client = app.test_client()
    _login(client, users["alice"])
    with client.session_transaction() as session:
        session.pop("_browser_session_id")
    assert client.get("/dashboard/").status_code == 302


def test_session_store_failure_does_not_authenticate(portal, monkeypatch):
    app, users, _ = portal
    client = app.test_client()
    _login(client, users["alice"])

    def unavailable(*args):
        raise ConnectionError("session store unavailable")

    monkeypatch.setattr(app.extensions["browser_session_store"], "is_active", unavailable)
    with pytest.raises(ConnectionError, match="session store unavailable"):
        client.get("/dashboard/")


def test_production_login_uses_secure_permanent_cookie_and_csrf(monkeypatch):
    from web.config import ProductionConfig

    monkeypatch.setattr(ProductionConfig, "SECRET_KEY", "a" * 32)
    monkeypatch.setattr(ProductionConfig, "SQLALCHEMY_DATABASE_URI", "sqlite://")
    monkeypatch.setattr(ProductionConfig, "RATELIMIT_STORAGE_URI", "memory://")
    monkeypatch.setattr(ProductionConfig, "BCRYPT_LOG_ROUNDS", 4, raising=False)
    app = create_app("production")
    app.config["TESTING"] = True
    app.extensions["browser_session_store"] = FakeBrowserSessionStore()
    with app.app_context():
        db.create_all()
        user = User(username="alice", role="viewer")
        user.set_password("Test!Password2026")
        db.session.add(user)
        db.session.commit()
        try:
            client = app.test_client()
            page = client.get("/auth/login", base_url="https://localhost")
            token = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True)).group(1)
            denied = client.post(
                "/auth/login", base_url="https://localhost",
                headers={"Referer": "https://localhost/auth/login"},
                data={"username": "alice", "password": "Test!Password2026"},
            )
            assert denied.status_code == 400
            response = client.post(
                "/auth/login", base_url="https://localhost",
                headers={"Referer": "https://localhost/auth/login"},
                data={"username": "alice", "password": "Test!Password2026", "csrf_token": token},
            )
            assert response.status_code == 302
            cookie = response.headers["Set-Cookie"]
            assert all(flag in cookie for flag in ("Secure", "HttpOnly", "SameSite=Lax", "Expires="))
            assert client.get("/dashboard/", base_url="https://localhost").status_code == 200
        finally:
            db.session.remove()
            db.drop_all()
