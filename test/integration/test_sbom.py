import io
import json

from test.integration.test_scan_access import _login, portal  # noqa: F401
from web.extensions import db
from web.models.project import ProjectMembership
from web.models.sbom import SBOMInventory
from web.models.scan import Scan
from web.models.user import User


def _inventory_payload():
    return json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "components": [
            {"name": "demo", "version": "1.0", "purl": "pkg:pypi/demo@1.0"},
            {"name": "web", "version": "2", "purl": "pkg:npm/web@2"},
        ],
    }).encode()


def _authorize_analyst(app, users, scans):
    with app.app_context():
        project_id = db.session.get(Scan, scans["alice_new"]).project_id
        db.session.get(User, users["alice"]).role = "analyst"
        ProjectMembership.query.filter_by(project_id=project_id, user_id=users["alice"]).one().role = "analyst"
        db.session.commit()
        return project_id


def test_upload_and_scan_sbom_preserves_project_and_partial_coverage(portal, monkeypatch):
    app, users, scans = portal
    app.config["SCAN_ASYNC_WEB_ENABLED"] = False
    project_id = _authorize_analyst(app, users, scans)
    monkeypatch.setattr("core.scanner.osv_vuln_check", lambda name, version: {
        "version": version, "vulnerabilities": [{"id": "SBOM-TEST", "severity": "high"}],
    })
    client = app.test_client()
    _login(client, users["alice"])
    response = client.post(f"/projects/{project_id}/sboms", data={
        "format": "cyclonedx-json", "file": (io.BytesIO(_inventory_payload()), "bom.json"),
    })
    assert response.status_code == 302
    url = response.headers["Location"]
    page = client.get(url)
    assert b"web" in page.data and b"cannot be analyzed" in page.data
    assert b"PyPI and Composer packages" in page.data
    with app.app_context():
        inventory = SBOMInventory.query.one()
        assert inventory.project_id == project_id
        assert inventory.requirements == "demo==1.0"
        assert inventory.skipped == 1
        assert "pkg:" not in json.dumps(inventory.components)
        inventory_id = inventory.id

    response = client.post(f"{url}/scan")
    assert response.status_code == 302
    scan_page = client.get(response.headers["Location"])
    assert b"SBOM-TEST" in scan_page.data
    assert b"coverage is incomplete" in scan_page.data
    with app.app_context():
        scan = Scan.query.filter_by(sbom_id=inventory_id).one()
        assert scan.project_id == project_id
        assert scan.status == "partial"
        assert any(item["source"] == "sbom" and item["status"] == "partial" for item in scan.coverage)
        scan_id = scan.id
    sarif = client.get(f"/reports/scan/{scan_id}/sarif")
    assert sarif.status_code == 200
    assert json.loads(sarif.data)["runs"][0]["invocations"][0]["executionSuccessful"] is False
    junit = client.get(f"/reports/scan/{scan_id}/junit")
    assert junit.status_code == 200
    assert b"<error" in junit.data
    _login(client, users["bob"])
    assert client.get(url).status_code == 404
    assert client.get(response.headers["Location"]).status_code == 404
    assert client.post(f"{url}/scan").status_code == 403
    with app.app_context():
        db.session.get(User, users["bob"]).role = "analyst"
        db.session.commit()
    assert client.post(f"{url}/scan").status_code == 404
    assert client.post(f"/projects/{project_id}/sboms", data={
        "format": "cyclonedx-json", "file": (io.BytesIO(_inventory_payload()), "bom.json"),
    }).status_code == 404


def test_sbom_transitive_tree_shows_locked_versions_findings_and_cycles(portal, monkeypatch):
    app, users, scans = portal
    project_id = _authorize_analyst(app, users, scans)
    monkeypatch.setattr("core.scanner.osv_vuln_check", lambda name, version: {
        "version": version, "vulnerabilities": [{"id": "TEST-VULN", "severity": "high"}] if name == "leaf" else [],
    })
    payload = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"name": name, "version": version, "purl": f"pkg:pypi/{name}@{version}", "bom-ref": name}
        for name, version in (("root", "1"), ("middle", "2"), ("leaf", "3"))],
        "dependencies": [{"ref": "root", "dependsOn": ["middle"]},
                         {"ref": "middle", "dependsOn": ["leaf"]},
                         {"ref": "leaf", "dependsOn": ["root"]}]}
    client = app.test_client()
    _login(client, users["alice"])
    url = client.post(f"/projects/{project_id}/sboms", data={
        "format": "cyclonedx-json", "file": (io.BytesIO(json.dumps(payload).encode()), "bom.json"),
    }).headers["Location"]
    scan_url = client.post(f"{url}/scan").headers["Location"]
    tree = client.get(f"{scan_url}/dependency-tree?package=root&version=1&ecosystem=pypi")
    assert tree.status_code == 200
    assert b"root==1" in tree.data and b"middle==2" in tree.data and b"leaf==3" in tree.data
    assert b"1 recorded finding" in tree.data and b"osv: success" in tree.data
    assert b"TEST-VULN" in tree.data
    assert b"Cycle; not expanded" in tree.data
    assert b"Dependency tree" in client.get(url).data
    _login(client, users["bob"])
    assert client.get(f"{scan_url}/dependency-tree?component=0").status_code == 404


def test_dependency_tree_limits_expansion(portal):
    from web.scans.dependency_graph import build_tree

    app, _, scans = portal
    with app.app_context():
        scan = db.session.get(Scan, scans["alice_new"])
        nodes = [{"name": f"package-{i}", "version": "1", "ecosystem": "pypi", "scope": None,
                  "dependencies": list(range(1, 300)) if i == 0 else [], "unresolved": 0}
                 for i in range(300)]
        tree = build_tree(scan, nodes, 0)
        assert len(tree["children"]) == 199
        assert tree["note"] == "Tree truncated at 200 displayed nodes."


def test_async_sbom_scan_retains_partial_coverage(portal):
    from web.scans import jobs, worker

    app, users, scans = portal
    app.config["SCAN_ASYNC_WEB_ENABLED"] = True
    project_id = _authorize_analyst(app, users, scans)
    client = app.test_client()
    _login(client, users["alice"])
    response = client.post(f"/projects/{project_id}/sboms", data={
        "format": "cyclonedx-json", "file": (io.BytesIO(_inventory_payload()), "bom.json"),
    })
    response = client.post(f"{response.headers['Location']}/scan")
    assert response.status_code == 302
    with app.app_context():
        job_id, lease, scan_type, _ = jobs.claim_next()
        assert scan_type == "sbom"
        worker._finish(job_id, lease, {"demo": {"version": "1.0", "vulnerabilities": []}})
        scan = Scan.query.filter_by(scan_type="sbom").one()
        assert scan.status == "partial"
        assert any(item["source"] == "sbom" for item in scan.coverage)


def test_mixed_sbom_sync_and_async_use_the_same_snapshot(portal, monkeypatch):
    from web.scans import jobs, worker
    from web.scans.sbom import scan_sbom_inventory

    app, users, scans = portal
    project_id = _authorize_analyst(app, users, scans)
    monkeypatch.setattr("core.scanner.osv_vuln_check", lambda name, version, ecosystem="PyPI": {
        "version": version, "vulnerabilities": [],
    })
    payload = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [
        {"name": "demo", "version": "1", "purl": "pkg:pypi/demo@1"},
        {"name": "vendor/demo", "version": "2", "purl": "pkg:composer/vendor/demo@2"},
    ]}).encode()
    client = app.test_client()
    _login(client, users["alice"])
    url = client.post(f"/projects/{project_id}/sboms", data={
        "format": "cyclonedx-json", "file": (io.BytesIO(payload), "bom.json"),
    }).headers["Location"]
    app.config["SCAN_ASYNC_WEB_ENABLED"] = False
    assert client.post(f"{url}/scan").status_code == 302
    app.config["SCAN_ASYNC_WEB_ENABLED"] = True
    assert client.post(f"{url}/scan").status_code == 302
    with app.app_context():
        scans = Scan.query.filter_by(scan_type="sbom").order_by(Scan.id).all()
        assert len(scans) == 2 and scans[0].packages_input == scans[1].packages_input
        job_id, lease, scan_type, snapshot = jobs.claim_next()
        assert scan_type == "sbom"
        worker._finish(job_id, lease, scan_sbom_inventory(snapshot))
        scans = Scan.query.filter_by(scan_type="sbom").order_by(Scan.id).all()
        assert scans[0].status == scans[1].status == "completed"
        for scan in scans:
            assert any(item.get("ecosystem") == "composer" and item["scope"] == "unknown"
                       for item in scan.coverage)


def test_sbom_without_python_packages_cannot_create_scan(portal):
    app, users, scans = portal
    project_id = _authorize_analyst(app, users, scans)
    client = app.test_client()
    _login(client, users["alice"])
    data = {"bomFormat": "CycloneDX", "specVersion": "1.5",
            "components": [{"name": "web", "version": "2", "purl": "pkg:npm/web@2"}]}
    response = client.post(f"/projects/{project_id}/sboms", data={
        "format": "cyclonedx-json", "file": (io.BytesIO(json.dumps(data).encode()), "bom.json"),
    })
    url = response.headers["Location"]
    assert b"No analyzable Python or Composer packages" in client.get(url).data
    assert client.post(f"{url}/scan").status_code == 302
    with app.app_context():
        assert Scan.query.filter_by(scan_type="sbom").count() == 0


def test_async_failed_provider_is_not_promoted_by_sbom_omissions(portal):
    from web.scans import jobs, worker

    app, users, scans = portal
    app.config["SCAN_ASYNC_WEB_ENABLED"] = True
    project_id = _authorize_analyst(app, users, scans)
    client = app.test_client()
    _login(client, users["alice"])
    response = client.post(f"/projects/{project_id}/sboms", data={
        "format": "cyclonedx-json", "file": (io.BytesIO(_inventory_payload()), "bom.json"),
    })
    client.post(f"{response.headers['Location']}/scan")
    with app.app_context():
        job_id, lease, _, _ = jobs.claim_next()
        worker._finish(job_id, lease, {"demo": {"version": "1.0", "error": "Provider unavailable"}})
        assert Scan.query.filter_by(scan_type="sbom").one().status == "failed"
