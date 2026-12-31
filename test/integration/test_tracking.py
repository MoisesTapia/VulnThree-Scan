"""Project-scoped advisory monitoring."""

import json
from datetime import datetime, timedelta

import pytest

from test.integration.test_scan_access import _csrf_token, _login, portal  # noqa: F401
from web.extensions import db
from web.models.project import Project
from web.models.scan import Scan, ScanResult
from web.models.tracked_finding import TrackedFinding, TrackingCheck


def _finding(app, user_id, source="osv", ecosystem="pypi"):
    with app.app_context():
        project = Project.query.filter_by(owner_id=user_id).one()
        name = "vendor/package" if ecosystem == "composer" else "example-package"
        coverage = {"package_name": name, "package_version": "1.0", "source": source, "status": "success"}
        if ecosystem == "composer":
            coverage.update(ecosystem=ecosystem, scope="production")
        scan = Scan(project_id=project.id, user_id=user_id, scan_type="single", source="web",
                    status="completed", coverage=[coverage])
        db.session.add(scan)
        db.session.flush()
        result = ScanResult(scan_id=scan.id, package_name=name, package_version="1.0", source=source,
                            vuln_id="CVE-2025-1234", severity="medium", cvss_score=5.0)
        db.session.add(result)
        db.session.commit()
        return project.id, scan.id, result.id


def _watch(app, project_id, user_id, scan_id, vuln_id="CVE-2025-1234"):
    with app.app_context():
        watch = TrackedFinding(project_id=project_id, created_by=user_id, initial_scan_id=scan_id,
                               ecosystem="pypi", package_name="example-package", package_version="1.0",
                               source="osv", vuln_id=vuln_id, initial_severity="medium", initial_cvss=5.0)
        db.session.add(watch)
        db.session.commit()
        return watch.id


def test_tracking_permissions_duplicates_and_settings(portal):
    app, users, _ = portal
    project_id, scan_id, result_id = _finding(app, users["admin"])
    client = app.test_client()
    _login(client, users["admin"])
    assert b"Track finding" in client.get(f"/scans/{scan_id}").data
    url = f"/projects/{project_id}/tracking/results/{result_id}"
    assert client.post(url).status_code == 302
    assert client.post(url).status_code == 302
    with app.app_context():
        watch = TrackedFinding.query.one()
        watch_id = watch.id
        assert watch.package_name == "example-package"
        assert db.session.get(Project, project_id).monitoring_interval_hours is None
    settings = f"/projects/{project_id}/tracking/settings"
    for interval in ("0", "721", "not-a-number"):
        assert client.post(settings, data={"enabled": "yes", "interval_hours": interval}).status_code == 302
        with app.app_context():
            assert db.session.get(Project, project_id).monitoring_interval_hours is None
    client.post(settings, data={"enabled": "yes", "interval_hours": "24"})
    assert b"every 24 hours" in client.get(f"/projects/{project_id}/tracking").data
    _login(client, users["bob"])
    assert client.get(f"/projects/{project_id}/tracking").status_code == 404
    assert client.post(url).status_code == 403
    assert client.post(f"/projects/{project_id}/tracking/{watch_id}/remove").status_code == 403
    _login(client, users["admin"])
    client.post(f"/projects/{project_id}/tracking/{watch_id}/remove")
    with app.app_context():
        assert TrackedFinding.query.count() == 0
        assert db.session.get(Scan, scan_id) is not None


def test_tracking_csrf_and_composer_source_limit(portal):
    app, users, _ = portal
    project_id, _, result_id = _finding(app, users["admin"], source="nvd", ecosystem="composer")
    app.config["WTF_CSRF_ENABLED"] = True
    client = app.test_client()
    _login(client, users["admin"])
    page = client.get(f"/projects/{project_id}/tracking")
    token = _csrf_token(page)
    assert client.post(f"/projects/{project_id}/tracking/results/{result_id}").status_code == 400
    assert client.post(f"/projects/{project_id}/tracking/settings").status_code == 400
    response = client.post(f"/projects/{project_id}/tracking/results/{result_id}",
                           data={"csrf_token": token}, follow_redirects=True)
    assert b"Composer monitoring supports numeric releases from OSV only" in response.data
    with app.app_context():
        assert TrackedFinding.query.count() == 0


def test_tracking_rejects_missing_advisory_identity(portal):
    app, users, _ = portal
    project_id, _, result_id = _finding(app, users["admin"])
    with app.app_context():
        db.session.get(ScanResult, result_id).vuln_id = "unknown"
        db.session.commit()
    client = app.test_client()
    _login(client, users["admin"])
    response = client.post(f"/projects/{project_id}/tracking/results/{result_id}", follow_redirects=True)
    assert b"no usable advisory identifier" in response.data
    with app.app_context():
        assert TrackedFinding.query.count() == 0


def test_schedule_frequency_active_and_disabled(portal):
    from web.scans.monitoring import schedule_due_watch
    app, users, _ = portal
    project_id, scan_id, _ = _finding(app, users["admin"])
    first = _watch(app, project_id, users["admin"], scan_id)
    second = _watch(app, project_id, users["admin"], scan_id, "CVE-2025-5678")
    now = datetime.utcnow()
    with app.app_context():
        assert schedule_due_watch(now) is None
        project = db.session.get(Project, project_id)
        project.monitoring_interval_hours = 1
        db.session.commit()
        check_one = schedule_due_watch(now)
        assert check_one is not None
        assert schedule_due_watch(now + timedelta(minutes=1)) is not None
        assert schedule_due_watch(now + timedelta(hours=2)) is None
        db.session.get(Scan, check_one).status = "completed"
        db.session.commit()
        next_check = schedule_due_watch(now + timedelta(hours=2))
        assert next_check is not None
        assert TrackingCheck.query.filter_by(tracked_finding_id=first).count() == 2
        assert TrackingCheck.query.filter_by(tracked_finding_id=second).count() == 1
        project.monitoring_interval_hours = None
        db.session.commit()
        assert schedule_due_watch(now + timedelta(days=1)) is None


def test_observation_distinguishes_partial_and_success_and_detects_changes(portal):
    from web.scans.monitoring import watch_observation
    app, users, _ = portal
    project_id, initial_scan, _ = _finding(app, users["admin"])
    watch_id = _watch(app, project_id, users["admin"], initial_scan)
    with app.app_context():
        watch = db.session.get(TrackedFinding, watch_id)
        assert watch_observation(watch)["state"] == "not_checked"
        scan = Scan(project_id=project_id, scan_type="monitoring", status="partial",
                    coverage=[{"source": "osv", "status": "partial"}])
        db.session.add(TrackingCheck(scan=scan, tracked_finding=watch))
        db.session.commit()
        assert watch_observation(watch)["state"] == "inconclusive"
        scan.status = "completed"
        scan.coverage = [{"source": "osv", "status": "success"}]
        db.session.commit()
        assert watch_observation(watch)["state"] == "not_observed"
        db.session.add(ScanResult(scan_id=scan.id, package_name=watch.package_name,
                                  package_version=watch.package_version, source="osv", vuln_id=watch.vuln_id,
                                  severity="critical", cvss_score=9.0))
        db.session.commit()
        observation = watch_observation(watch)
        assert observation["state"] == "observed"
        assert observation["previous"]["severity"] == "medium"
        assert observation["finding"].cvss_score == 9


@pytest.mark.parametrize("source", ["osv", "nvd", "snyk"])
def test_monitoring_uses_selected_provider_and_bypasses_cache(source, monkeypatch):
    from core import scanner
    from web.scans.monitoring import compute_monitoring_scan
    calls = []

    def provider(name, version, **kwargs):
        calls.append((name, version, kwargs))
        return {"vulnerabilities": []}

    monkeypatch.setattr(scanner, f"{source}_vuln_check", provider)
    result = compute_monitoring_scan(json.dumps({"ecosystem": "pypi", "package_name": "example-package",
                                                "package_version": "1.0", "source": source, "scope": None}))
    assert list(result["example-package"]["sources"]) == [source]
    assert calls[0][2].get("use_cache") is (False if source != "nvd" else None)


@pytest.mark.parametrize("source", ["osv", "snyk"])
def test_monitoring_provider_ignores_stale_cache(source, monkeypatch):
    from types import SimpleNamespace
    from core import scanner

    cache = scanner.osv_cache if source == "osv" else scanner.snyk_cache
    monkeypatch.setattr(cache, "get", lambda _: {"version": "1.0", "vulnerabilities": [{"id": "stale"}]})
    writes = []
    monkeypatch.setattr(cache, "set", lambda *args: writes.append(args))
    calls = []

    def request(method, url, **kwargs):
        calls.append(method)
        return SimpleNamespace(status_code=200, json=lambda: {}, text="<html></html>",
                               raise_for_status=lambda: None)

    monkeypatch.setattr(scanner, "provider_request", request)
    if source == "osv":
        result = scanner.osv_vuln_check("example-package", "1.0", use_cache=False)
    else:
        monkeypatch.setattr(scanner.config, "get_snyk_api_key", lambda: None)
        result = scanner.snyk_vuln_check("example-package", "1.0", use_cache=False)
    assert calls == (["post"] if source == "osv" else ["get"])
    assert result["vulnerabilities"] == []
    assert writes == []


def test_full_queue_does_not_block_normal_scan(portal, monkeypatch):
    from web.scans import jobs, worker
    app, users, _ = portal
    project_id, scan_id, _ = _finding(app, users["admin"])
    _watch(app, project_id, users["admin"], scan_id)
    claims = []
    with app.app_context():
        project = db.session.get(Project, project_id)
        project.monitoring_interval_hours = 24
        db.session.commit()
        normal = Scan(project_id=project_id, user_id=users["admin"], scan_type="single",
                      packages_input="example-package==1.0", status="pending")
        jobs.enqueue_scan(normal)
        monkeypatch.setattr(jobs, "QUEUE_LIMIT", 1)
        monkeypatch.setattr(worker, "run_claim", claims.append)
        worker.tick()
        assert len(claims) == 1
        assert claims[0][2] == "single"
        assert TrackingCheck.query.count() == 0


def test_project_delete_removes_tracking_but_not_other_project_scans(portal):
    app, users, scans = portal
    project_id, scan_id, _ = _finding(app, users["admin"])
    watch_id = _watch(app, project_id, users["admin"], scan_id)
    with app.app_context():
        check = Scan(project_id=project_id, scan_type="monitoring", status="completed")
        db.session.add(TrackingCheck(scan=check, tracked_finding_id=watch_id))
        db.session.commit()
    client = app.test_client()
    _login(client, users["admin"])
    assert client.post(f"/projects/{project_id}/delete").status_code == 302
    with app.app_context():
        assert db.session.get(Project, project_id) is None
        assert TrackedFinding.query.count() == 0
        assert TrackingCheck.query.count() == 0
        assert db.session.get(Scan, scans["bob"]) is not None
