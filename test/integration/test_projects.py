"""Project membership, token scoping, and legacy scan access."""

import pytest

from test.integration.test_scan_access import _csrf_token, _login, portal  # noqa: F401

from web.auth.decorators import _compute_token_fingerprint
from web.extensions import bcrypt, db
from web.models.project import Project, ProjectMembership
from web.models.scan import Scan
from web.models.sbom import SBOMInventory
from web.models.user import APIToken, User
from web.models.aws_account import AWSAccount, AWSResourceGrant
from web.models.inspector import InspectorSync
from web.models.settings import AppSetting


def test_delete_project_removes_related_data_and_requires_owner(portal):
    from sqlalchemy import text
    from web.models.scan_job import ScanJob
    from web.models.scan import ScanResult

    app, users, scans = portal
    with app.app_context():
        db.session.get(User, users["alice"]).role = "workspace_owner"
        project = Project.query.filter_by(owner_id=users["alice"]).one()
        project_id = project.id
        ProjectMembership.query.filter_by(project_id=project_id, user_id=users["alice"]).one().role = "owner"
        inventory = SBOMInventory(project_id=project_id, user_id=users["alice"],
                                  format="spdx-json", version="2.3", components=[],
                                  requirements="", skipped=0)
        db.session.add(inventory)
        db.session.flush()
        db.session.get(Scan, scans["alice_new"]).sbom_id = inventory.id
        db.session.add(ScanJob(scan_id=scans["alice_new"], status="completed"))
        db.session.commit()
        db.session.execute(text("PRAGMA foreign_keys=ON"))
        assert db.session.execute(text("PRAGMA foreign_keys")).scalar_one() == 1
    client = app.test_client()
    _login(client, users["bob"])
    assert client.post(f"/projects/{project_id}/delete").status_code == 404
    _login(client, users["alice"])
    assert client.get(f"/projects/{project_id}/delete").status_code == 405
    page = client.get(f"/projects/{project_id}")
    assert b"Delete project permanently" in page.data and b"Transfer ownership" in page.data
    assert client.post(f"/projects/{project_id}/delete").status_code == 302
    with app.app_context():
        assert db.session.get(Project, project_id) is None
        assert db.session.get(Scan, scans["alice_new"]) is None
        assert db.session.get(Scan, scans["bob"]) is not None
        assert not SBOMInventory.query.filter_by(project_id=project_id).count()
        assert not APIToken.query.filter_by(project_id=project_id).count()
        assert not ProjectMembership.query.filter_by(project_id=project_id).count()
        assert not ScanResult.query.filter_by(scan_id=scans["alice_new"]).count()
        assert not ScanJob.query.filter_by(scan_id=scans["alice_new"]).count()


def test_delete_project_refuses_active_scans_and_transfer_allows_user_removal(portal):
    app, users, scans = portal
    with app.app_context():
        db.session.get(User, users["alice"]).role = "workspace_owner"
        project = Project.query.filter_by(owner_id=users["alice"]).one()
        project_id = project.id
        ProjectMembership.query.filter_by(project_id=project_id, user_id=users["alice"]).one().role = "owner"
        db.session.get(Scan, scans["alice_new"]).status = "running"
        db.session.add(ProjectMembership(project_id=project_id, user_id=users["admin"], role="analyst"))
        db.session.commit()
    client = app.test_client()
    _login(client, users["alice"])
    assert b"Cancel or finish" in client.post(f"/projects/{project_id}/delete", follow_redirects=True).data
    assert client.post(f"/projects/{project_id}/transfer", data={"username": "admin"}).status_code == 302
    with app.app_context():
        assert db.session.get(Project, project_id).owner_id == users["admin"]
        assert ProjectMembership.query.filter_by(project_id=project_id, user_id=users["admin"]).one().role == "owner"
    _login(client, users["admin"])
    assert client.post(f"/admin/users/{users['alice']}/delete").status_code == 302


def test_project_destruction_and_transfer_require_csrf(portal):
    app, users, _ = portal
    with app.app_context():
        project_id = Project.query.filter_by(owner_id=users["admin"]).one().id
    app.config["WTF_CSRF_ENABLED"] = True
    client = app.test_client()
    _login(client, users["admin"])
    token = _csrf_token(client.get(f"/projects/{project_id}"))
    assert client.post(f"/projects/{project_id}/delete").status_code == 400
    assert client.post(f"/projects/{project_id}/transfer").status_code == 400
    assert client.post(f"/projects/{project_id}/transfer",
                       data={"csrf_token": token, "username": "missing"}).status_code == 302


def _token(user_id, project_id, raw, permissions="write"):
    return APIToken(user_id=user_id, project_id=project_id, name="test", permissions=permissions,
                    token_hash=bcrypt.generate_password_hash(raw).decode(),
                    token_fingerprint=_compute_token_fingerprint(raw))


def test_project_context_requires_owner_and_validates_input(portal):
    app, users, _ = portal
    with app.app_context():
        project_id = Project.query.filter_by(owner_id=users["admin"]).one().id
    client = app.test_client()
    _login(client, users["admin"])
    url = f"/projects/{project_id}/context"
    response = client.post(url, data={"description": "<script>context</script>", "criticality": "high"})
    assert response.status_code == 302
    page = client.get(f"/projects/{project_id}")
    assert b"&lt;script&gt;context&lt;/script&gt;" in page.data
    assert b"<script>context</script>" not in page.data
    assert b"High" in page.data
    client.post(url, data={"description": "changed", "criticality": "invalid"})
    with app.app_context():
        project = db.session.get(Project, project_id)
        assert project.description == "<script>context</script>"
        assert project.criticality == "high"
    _login(client, users["bob"])
    assert client.post(url, data={"description": "unauthorized", "criticality": "low"}).status_code in (403, 404)


def test_composer_upload_and_push_are_project_scoped(portal, monkeypatch):
    import json
    from io import BytesIO
    from core import scanner

    app, users, _ = portal
    with app.app_context():
        project_id = Project.query.filter_by(owner_id=users["analyst"]).one().id
        other_id = Project.query.filter_by(owner_id=users["bob"]).one().id
        db.session.add(_token(users["analyst"], project_id, "composer-write"))
        db.session.commit()
    monkeypatch.setattr(scanner, "osv_vuln_check", lambda name, version, ecosystem="PyPI": {
        "version": version, "vulnerabilities": [],
    })
    lock = json.dumps({
        "packages": [{"name": "vendor/app", "version": "1.0", "source": {"url": "private-secret"}}],
        "packages-dev": [{"name": "vendor/tool", "version": "dev-main"}],
    }).encode()
    client = app.test_client()
    _login(client, users["analyst"])
    denied = client.post("/scans/composer", data={
        "project_id": other_id, "file": (BytesIO(lock), "composer.lock"),
    })
    assert denied.status_code == 404
    response = client.post("/scans/composer", data={
        "project_id": project_id, "file": (BytesIO(lock), "composer.lock"),
    })
    assert response.status_code == 201
    with app.app_context():
        scan = db.session.get(Scan, response.json["id"])
        assert scan.project_id == project_id
        assert "private-secret" not in scan.packages_input
        assert scan.status == "partial"
        assert [(item["scope"], item["status"]) for item in scan.coverage] == [
            ("production", "success"), ("development", "skipped"),
        ]
    headers = {"Authorization": "Bearer composer-write"}
    api = client.post("/api/v1/scans/composer", data={"file": (BytesIO(lock), "composer.lock")}, headers=headers)
    assert api.status_code == 201
    invalid = client.post("/api/v1/scans/composer", data={
        "file": (BytesIO(b'{"require":{}}'), "composer.json"),
    }, headers=headers)
    assert invalid.status_code == 400
    coverage = api.json["coverage"]
    snapshot = json.dumps({"packages": [{"name": "vendor/app", "version": "1.0"}],
                           "packages-dev": [{"name": "vendor/tool", "version": "dev-main"}]})
    payload = {"ecosystem": "composer", "packages_input": snapshot, "coverage": coverage, "results": []}
    pushed = client.post("/api/v1/scans/push", json=payload, headers=headers)
    assert pushed.status_code == 201
    assert pushed.json["status"] == "partial"
    payload["coverage"][1]["status"] = "success"
    assert client.post("/api/v1/scans/push", json=payload, headers=headers).status_code == 400


def test_composer_web_upload_requires_csrf(portal):
    from io import BytesIO
    app, users, _ = portal
    app.config["WTF_CSRF_ENABLED"] = True
    client = app.test_client()
    _login(client, users["analyst"])
    with app.app_context():
        project_id = Project.query.filter_by(owner_id=users["analyst"]).one().id
    response = client.post("/scans/composer", data={
        "project_id": project_id,
        "file": (BytesIO(b'{"packages":[],"packages-dev":[]}'), "composer.lock"),
    })
    assert response.status_code == 400
    assert b"CSRF" in response.data


def test_composer_detail_preserves_version_prefix(portal):
    from web.models.scan import ScanResult

    app, users, _ = portal
    with app.app_context():
        project_id = Project.query.filter_by(owner_id=users["analyst"]).one().id
        scan = Scan(
            user_id=users["analyst"], project_id=project_id, scan_type="composer",
            packages_input="", status="completed", coverage=[{
                "package_name": "vendor/app", "package_version": "v2.7.0", "source": "osv",
                "ecosystem": "composer", "scope": "production", "status": "success",
                "error": None, "recorded_at": "2026-01-01T00:00:00Z",
            }],
        )
        db.session.add(scan)
        db.session.flush()
        db.session.add(ScanResult(scan_id=scan.id, package_name="vendor/app",
                                  package_version="v2.7.0", source="osv", vuln_id="TEST-1"))
        db.session.commit()
        scan_id = scan.id
    client = app.test_client()
    _login(client, users["analyst"])
    response = client.get(f"/scans/{scan_id}")
    assert response.status_code == 200
    assert b">v2.7.0</span>" in response.data
    assert b">vv2.7.0</span>" not in response.data


def test_composer_scan_keeps_and_displays_transitive_locked_dependencies(portal, monkeypatch):
    from io import BytesIO
    import json

    app, users, _ = portal
    with app.app_context():
        project_id = Project.query.filter_by(owner_id=users["analyst"]).one().id
    monkeypatch.setattr("core.scanner.osv_vuln_check", lambda name, version, ecosystem="PyPI": {
        "version": version, "vulnerabilities": [{"id": "LEAF", "severity": "high"}] if name == "vendor/leaf" else [],
    })
    lock = {"packages": [
        {"name": "vendor/app", "version": "1", "require": {"vendor/middle": "^2", "vendor/missing": "*"}},
        {"name": "vendor/middle", "version": "2", "require": {"vendor/leaf": "^3"}},
        {"name": "vendor/leaf", "version": "3"}], "packages-dev": []}
    client = app.test_client()
    _login(client, users["analyst"])
    response = client.post("/scans/composer", data={
        "project_id": project_id, "file": (BytesIO(json.dumps(lock).encode()), "composer.lock"),
    })
    assert response.status_code == 201
    scan_id = response.json["id"]
    tree = client.get(f"/scans/{scan_id}/dependency-tree?package=vendor/app&version=1&ecosystem=composer")
    assert b"vendor/app==1" in tree.data and b"vendor/middle==2" in tree.data and b"vendor/leaf==3" in tree.data
    assert b"1 recorded finding" in tree.data and b"1 declared relationship" in tree.data
    assert b"LEAF" in tree.data
    with app.app_context():
        snapshot = db.session.get(Scan, scan_id).packages_input
        assert "^2" not in snapshot and "^3" not in snapshot
    _login(client, users["bob"])
    assert client.get(f"/scans/{scan_id}/dependency-tree?package=vendor/app&version=1&ecosystem=composer").status_code == 404


def test_composer_cli_push_payload_is_accepted_by_the_api(portal, monkeypatch):
    from types import SimpleNamespace
    from cli.main import _push_to_portal
    from core import scanner
    import requests

    app, users, _ = portal
    with app.app_context():
        project_id = Project.query.filter_by(owner_id=users["analyst"]).one().id
        db.session.add(_token(users["analyst"], project_id, "composer-cli"))
        db.session.commit()
    monkeypatch.setattr(scanner, "osv_vuln_check", lambda name, version, ecosystem="PyPI": {
        "version": version, "vulnerabilities": [{"id": "TEST-1", "severity": "high"}],
    })
    results = scanner.scan_composer_packages([
        {"name": "vendor/app", "version": "1.0", "scope": "production"},
        {"name": "vendor/tool", "version": "dev-main", "scope": "development"},
    ])
    client = app.test_client()

    class Response:
        def __init__(self, response):
            self.status_code = response.status_code
            self.text = response.get_data(as_text=True)
            self.data = response.get_json()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def json(self):
            return self.data

    def post(url, json, headers, timeout, allow_redirects):
        assert url == "https://portal.example/api/v1/scans/push"
        assert not allow_redirects
        return Response(client.post("/api/v1/scans/push", json=json, headers=headers))

    monkeypatch.setattr(requests, "post", post)
    graph = {"vendor/app": ["vendor/tool"], "vendor/tool": []}
    _push_to_portal(SimpleNamespace(push="https://portal.example", api_token="composer-cli",
                                    _composer_graph=graph), results)
    with app.app_context():
        scan = Scan.query.filter_by(scan_type="push", project_id=project_id).one()
        assert scan.status == "partial" and scan.total_vulnerabilities == 1
        assert {item["scope"] for item in scan.coverage} == {"production", "development"}
        import json
        assert json.loads(scan.packages_input)["_vulnthree_dependencies"] == graph


def test_login_split_preserves_form_and_registration(portal):
    from bs4 import BeautifulSoup

    app, _, _ = portal
    page = BeautifulSoup(app.test_client().get("/auth/login").data, "html.parser")
    form = page.select_one("form[action='/auth/login']")
    assert form is not None
    assert form.select_one("input[name='csrf_token']")
    assert form.select_one("input[name='username'][required]")
    assert form.select_one("input[name='password'][required]")
    assert page.select_one("a[href='/auth/register']")


def test_registration_creates_workspace_owner_without_platform_admin_access(portal, monkeypatch):
    app, _, _ = portal
    monkeypatch.setattr("web.auth.routes.check_password_breach", lambda password: False)
    client = app.test_client()
    password = "Strong!Password2026"
    response = client.post("/auth/register", data={
        "username": "workspace-user", "password": password, "password_confirm": password,
    })
    assert response.status_code == 302
    with app.app_context():
        user = User.query.filter_by(username="workspace-user").one()
        assert user.role == "workspace_owner"
        user_id = user.id
    _login(client, user_id)
    assert client.post("/projects/", data={"name": "My workspace"}).status_code == 302
    assert client.get("/admin/aws").status_code == 403


def test_registration_rejects_password_over_bcrypt_byte_limit(portal, monkeypatch):
    app, _, _ = portal
    monkeypatch.setattr("web.auth.routes.check_password_breach", lambda password: False)
    password = "Strong!Password2026" + "\u00e9" * 30
    response = app.test_client().post("/auth/register", data={
        "username": "long-password-user", "password": password, "password_confirm": password,
    })
    assert response.status_code == 400
    assert b"72 UTF-8 bytes" in response.data
    with app.app_context():
        assert User.query.filter_by(username="long-password-user").first() is None


def test_global_admin_controls_public_registration(portal, monkeypatch):
    app, users, _ = portal
    monkeypatch.setattr("web.auth.routes.check_password_breach", lambda password: False)
    admin = app.test_client()
    visitor = app.test_client()
    assert b'href="/auth/register"' in visitor.get("/auth/login").data

    for role in ("alice", "analyst"):
        _login(admin, users[role])
        assert admin.post("/admin/settings/registration", data={"registration_enabled": "false"}).status_code == 403
    with app.app_context():
        db.session.get(User, users["alice"]).role = "workspace_owner"
        membership = ProjectMembership.query.filter_by(user_id=users["alice"]).one()
        membership.role = "owner"
        project_id = membership.project_id
        db.session.commit()
    _login(admin, users["alice"])
    assert admin.post("/admin/settings/registration", data={"registration_enabled": "false"}).status_code == 403

    _login(admin, users["admin"])
    assert admin.post("/admin/settings/registration", data={"registration_enabled": "invalid"}).status_code == 400
    assert admin.post("/admin/settings/registration", data={"registration_enabled": "false"}).status_code == 302
    assert b'href="/auth/register"' not in visitor.get("/auth/login").data
    assert visitor.get("/auth/register").status_code == 403
    password = "Strong!Password2026"
    payload = {"username": "blocked-user", "password": password, "password_confirm": password}
    assert visitor.post("/auth/register", data=payload).status_code == 403
    with app.app_context():
        assert User.query.filter_by(username="blocked-user").first() is None
    assert visitor.post("/auth/login", data={"username": "alice", "password": "Test!Password2026"}).status_code == 302
    member = visitor.post(f"/projects/{project_id}/members", data={
        "username": "project-member", "password": password, "role": "viewer",
    })
    assert member.status_code == 302
    with app.app_context():
        assert User.query.filter_by(username="project-member").first() is not None

    assert admin.post("/admin/settings/registration", data={"registration_enabled": "true"}).status_code == 302
    visitor = app.test_client()
    assert visitor.get("/auth/register").status_code == 200
    assert visitor.post("/auth/register", data=payload).status_code == 302


def test_unreadable_registration_setting_fails_closed_and_can_be_repaired(portal):
    app, users, _ = portal
    with app.app_context():
        db.session.add(AppSetting(key="registration_enabled", encrypted_value="not-a-valid-token"))
        db.session.commit()
    visitor = app.test_client()
    assert b'href="/auth/register"' not in visitor.get("/auth/login").data
    assert visitor.get("/auth/register").status_code == 403
    admin = app.test_client()
    _login(admin, users["admin"])
    assert b"The saved setting could not be read" in admin.get("/admin/settings").data
    assert admin.post("/admin/settings/registration", data={"registration_enabled": "true"}).status_code == 302
    assert visitor.get("/auth/register").status_code == 200


def test_swagger_and_spec_require_browser_authentication(portal):
    app, users, _ = portal
    client = app.test_client()
    for path in ("/api/docs/", "/api/spec"):
        assert client.get(path).status_code == 302
        assert client.get(path, headers={"Authorization": "Bearer token-alice"}).status_code == 302
    assert client.get("/static/swagger.json").status_code == 404
    for role in ("alice", "analyst", "admin"):
        _login(client, users[role])
        docs = client.get("/api/docs/")
        assert docs.status_code == 200
        assert b"session-timeout.js" in docs.data
        assert b'"persistAuthorization": false' in docs.data
        assert client.get("/api/spec").get_json()["openapi"]
        assert b'href="/api/docs/"' in client.get("/dashboard/").data


def test_project_tokens_and_scans_are_restricted_to_members(portal):
    app, users, scans = portal
    with app.app_context():
        alice = db.session.get(User, users["alice"])
        alice.role = "workspace_owner"
        project = Project(name="A", owner_id=alice.id)
        other = Project(name="B", owner_id=users["bob"])
        db.session.add_all([project, other])
        db.session.flush()
        db.session.add_all([
            ProjectMembership(project_id=project.id, user_id=alice.id, role="owner"),
            ProjectMembership(project_id=project.id, user_id=users["analyst"], role="analyst"),
            ProjectMembership(project_id=other.id, user_id=users["bob"], role="owner"),
            _token(alice.id, project.id, "project-a"),
            _token(users["analyst"], project.id, "project-analyst"),
            _token(users["bob"], other.id, "project-b"),
        ])
        scan = Scan.query.get(scans["alice_new"])
        scan.project_id = project.id
        Scan.query.get(scans["alice_old"]).project_id = None
        db.session.commit()
        project_id = project.id

    client = app.test_client()
    _login(client, users["analyst"])
    assert client.get(f"/scans/{scans['alice_new']}").status_code == 200
    assert client.get(f"/scans/{scans['bob']}").status_code == 404
    _login(client, users["admin"])
    assert client.get(f"/scans/{scans['alice_new']}").status_code == 404
    assert client.get(f"/projects/{project_id}").status_code == 404

    headers = {"Authorization": "Bearer project-a"}
    assert client.get(f"/api/v1/scans/{scans['alice_new']}", headers=headers).status_code == 200
    assert client.get(f"/api/v1/scans/{scans['alice_old']}", headers=headers).status_code == 404
    assert client.get(f"/api/v1/scans/{scans['bob']}", headers=headers).status_code == 404
    assert client.get(f"/api/v1/scans/{scans['alice_new']}",
                      headers={"Authorization": "Bearer project-b"}).status_code == 404
    pushed = client.post("/api/v1/scans/push", headers=headers, json={
        "packages_input": "demo==1", "results": [],
    })
    assert pushed.status_code == 201
    assert pushed.get_json()["project_id"] == project_id
    pushed_id = pushed.get_json()["id"]
    assert client.get(f"/api/v1/scans/{pushed_id}",
                      headers={"Authorization": "Bearer project-b"}).status_code == 404
    with app.app_context():
        membership = ProjectMembership.query.filter_by(project_id=project_id, user_id=users["analyst"]).one()
        db.session.delete(membership)
        db.session.commit()
    assert client.get("/api/v1/scans", headers={"Authorization": "Bearer project-analyst"}).status_code == 401


def test_project_page_lists_only_its_scans_and_paginates(portal):
    from bs4 import BeautifulSoup

    app, users, scans = portal
    with app.app_context():
        project_id = Scan.query.get(scans["alice_new"]).project_id
        for index in range(12):
            db.session.add(Scan(user_id=users["alice"], project_id=project_id, scan_type="push",
                                source="cli", status="completed", packages_input=f"demo-{index}"))
            db.session.add(SBOMInventory(project_id=project_id, user_id=users["alice"],
                                         format="spdx-json", version="2.3", components=[],
                                         requirements="", skipped=0))
        db.session.commit()
    client = app.test_client()
    _login(client, users["alice"])
    url = f"/projects/{project_id}"
    first = BeautifulSoup(client.get(url).data, "html.parser")
    links = first.select("#project-scans a[href^='/scans/']")
    assert len(links) == 10
    assert first.select_one("#project-scans a[rel='next']")
    second = BeautifulSoup(client.get(f"{url}?page=2").data, "html.parser")
    second_links = second.select("#project-scans a[href^='/scans/']")
    assert len(second_links) == 4
    assert {link["href"] for link in links}.isdisjoint(link["href"] for link in second_links)
    assert f"/scans/{scans['bob']}" not in {link["href"] for link in links + second_links}
    both_pages = BeautifulSoup(client.get(f"{url}?sbom_page=2").data, "html.parser")
    assert "sbom_page=2" in both_pages.select_one("#project-scans a[rel='next']")["href"]
    assert client.get(f"/scans/{scans['bob']}").status_code == 404
    _login(client, users["bob"])
    assert client.get(url).status_code == 404


def test_project_list_search_pagination_and_membership_isolation(portal):
    from bs4 import BeautifulSoup

    app, users, _ = portal
    with app.app_context():
        for index in range(13):
            project = Project(name=f"Alpha {index:02}", owner_id=users["alice"])
            db.session.add(project)
            db.session.flush()
            db.session.add(ProjectMembership(project_id=project.id, user_id=users["alice"], role="viewer"))
        for name in ("100% literal", "100X literal"):
            project = Project(name=name, owner_id=users["alice"])
            db.session.add(project)
            db.session.flush()
            db.session.add(ProjectMembership(project_id=project.id, user_id=users["alice"], role="viewer"))
        db.session.commit()

    client = app.test_client()
    _login(client, users["alice"])
    first = BeautifulSoup(client.get("/projects/?q=alpha").data, "html.parser")
    cards = first.select("a.group[href^='/projects/']")
    assert len(cards) == 12
    next_link = first.select_one("nav[aria-label='Projects pagination'] a[rel='next']")
    assert next_link and "q=alpha" in next_link["href"]
    second = BeautifulSoup(client.get(next_link["href"]).data, "html.parser")
    assert "Alpha 12" in second.text and "Page 2 of 2" in second.text
    assert "Alpha 00" not in second.text
    assert "Page 2 of 2" in client.get("/projects/?q=alpha&page=999").text

    literal = client.get("/projects/?q=100%25").text
    assert "100% literal" in literal and "100X literal" not in literal
    private = client.get("/projects/?q=bob-project").text
    assert "No matching projects" in private and "bob-project" in private
    assert "Open project" not in private
    assert client.get("/projects/?q=" + "a" * 101).status_code == 400


def test_scan_views_show_project_and_identify_legacy_scans(portal):
    app, users, scans = portal
    with app.app_context():
        db.session.get(Scan, scans["alice_old"]).project_id = None
        db.session.commit()
    client = app.test_client()
    _login(client, users["alice"])
    for path in ("/dashboard/", "/scans/"):
        page = client.get(path).data
        assert b"alice-project" in page
        assert b"Legacy" in page
        assert b"bob-project" not in page
    assert b"alice-project" in client.get(f"/scans/{scans['alice_new']}").data
    assert b"Legacy scan" in client.get(f"/scans/{scans['alice_old']}").data


def test_project_new_scan_preselects_only_authorized_project(portal):
    from bs4 import BeautifulSoup

    app, users, scans = portal
    with app.app_context():
        project_id = db.session.get(Scan, scans["alice_new"]).project_id
        other_id = db.session.get(Scan, scans["bob"]).project_id
        db.session.get(User, users["alice"]).role = "analyst"
        ProjectMembership.query.filter_by(project_id=project_id, user_id=users["alice"]).one().role = "analyst"
        db.session.commit()
    client = app.test_client()
    _login(client, users["alice"])
    project = BeautifulSoup(client.get(f"/projects/{project_id}").data, "html.parser")
    link = project.select_one("#project-scans a[href*='project_id=']")
    assert link is not None
    history = BeautifulSoup(client.get(link["href"]).data, "html.parser")
    selects = history.select("#new-scan select[name='project_id']")
    assert len(selects) == 4
    assert all(select.select_one("option[selected]")["value"] == project_id for select in selects)
    assert client.get(f"/scans/?project_id={other_id}").status_code == 404
    assert client.get("/scans/?project_id=invalid").status_code == 400


def test_dashboard_empty_metrics_and_scan_links_are_accessible(portal):
    from bs4 import BeautifulSoup

    app, users, scans = portal
    with app.app_context():
        db.session.get(Scan, scans["alice_new"]).status = "failed"
        db.session.get(Scan, scans["alice_old"]).status = "failed"
        db.session.commit()
    client = app.test_client()
    _login(client, users["alice"])
    dashboard = BeautifulSoup(client.get("/dashboard/").data, "html.parser")
    assert "No verified scan data yet" in dashboard.text
    assert "No verified scan data" in dashboard.text
    for path in ("/dashboard/", "/scans/"):
        page = BeautifulSoup(client.get(path).data, "html.parser")
        link = page.select_one(f"tbody a[href='/scans/{scans['alice_new']}']")
        assert link is not None
        assert not link.find_parent("tr").has_attr("onclick")


def test_dashboard_marks_snapshot_without_coverage_as_unverified(portal):
    app, users, scans = portal
    with app.app_context():
        db.session.get(Scan, scans["alice_new"]).coverage = None
        db.session.commit()
    client = app.test_client()
    _login(client, users["alice"])
    page = client.get("/dashboard/").text
    assert "unverified" in page
    assert "counts do not prove that no vulnerabilities exist" in page
    assert f"/scans/{scans['alice_new']}" in page


def test_owner_creates_members_and_project_key(portal):
    app, users, _ = portal
    with app.app_context():
        user = db.session.get(User, users["alice"])
        user.role = "workspace_owner"
        db.session.commit()
    client = app.test_client()
    _login(client, users["alice"])
    created = client.post("/projects/", data={"name": "Workspace"})
    assert created.status_code == 302
    project_url = created.headers["Location"]
    project_id = project_url.rstrip("/").rsplit("/", 1)[-1]
    assert client.post(f"{project_url}/members", data={
        "username": "new-analyst", "password": "Strong!Password2026", "role": "analyst",
    }).status_code == 302
    with app.app_context():
        member = User.query.filter_by(username="new-analyst").one()
        assert member.check_password("Strong!Password2026")
        assert ProjectMembership.query.filter_by(project_id=project_id, user_id=member.id).one().role == "analyst"
    token_response = client.post(f"{project_url}/tokens", data={"name": "cli", "permissions": "write"})
    assert token_response.status_code == 201
    assert "no-store" in token_response.headers["Cache-Control"]
    assert b"Copy this key now" in token_response.data


def test_project_key_management_displays_own_keys_and_expiry(portal):
    from datetime import datetime, timedelta
    from bs4 import BeautifulSoup

    app, users, scans = portal
    with app.app_context():
        db.session.get(User, users["alice"]).role = "workspace_owner"
        project_id = db.session.get(Scan, scans["alice_new"]).project_id
        ProjectMembership.query.filter_by(project_id=project_id, user_id=users["alice"]).one().role = "owner"
        active = _token(users["alice"], project_id, "active-key", "write")
        active.name = "CLI import"
        active.last_used_at = datetime(2026, 1, 2, 12, 30)
        expired = _token(users["alice"], project_id, "expired-key", "read")
        expired.name = "Old key"
        expired.expires_at = datetime.utcnow() - timedelta(days=1)
        other = _token(users["bob"], project_id, "other-key")
        other.name = "Another user key"
        db.session.add_all([active, expired, other])
        db.session.commit()
    client = app.test_client()
    _login(client, users["alice"])
    page = BeautifulSoup(client.get(f"/projects/{project_id}").data, "html.parser")
    keys = page.select_one("aside #api-keys")
    assert keys is not None
    assert "CLI import" in keys.text and "Read and write" in keys.text
    assert "Active" in keys.text and "Expired" in keys.text
    assert "2026-01-02 12:30 UTC" in keys.text
    assert "Another user key" not in keys.text
    assert keys.select_one("label[for='key-expiry']")
    assert keys.select_one("button[aria-label='Revoke CLI import']")
    assert keys.select_one("button[aria-label='Revoke Old key']")
    assert page.select_one("aside #add-existing-member")
    assert page.select_one("aside #create-project-member")
    assert page.select_one("#project-scans")


def test_existing_member_form_adds_user_without_changing_password(portal):
    from bs4 import BeautifulSoup

    app, users, _ = portal
    with app.app_context():
        db.session.get(User, users["alice"]).role = "workspace_owner"
        project = Project(name="Shared", owner_id=users["alice"])
        db.session.add(project)
        db.session.flush()
        db.session.add(ProjectMembership(project_id=project.id, user_id=users["alice"], role="owner"))
        db.session.commit()
        project_id = project.id

    client = app.test_client()
    _login(client, users["alice"])
    url = f"/projects/{project_id}"
    page = BeautifulSoup(client.get(url).data, "html.parser")
    existing_form = page.find("form", id="add-existing-member")
    new_form = page.find("form", id="create-project-member")
    assert existing_form is not None and existing_form.find("input", {"name": "password"}) is None
    assert new_form is not None and new_form.find("input", {"name": "password", "required": True})

    rejected = client.post(f"{url}/members", data={
        "username": "bob", "role": "viewer", "password": "Other!Password2026",
    }, follow_redirects=True)
    assert b"Use &#39;Add existing user&#39;" in rejected.data
    with app.app_context():
        assert ProjectMembership.query.filter_by(project_id=project_id, user_id=users["bob"]).first() is None

    response = client.post(f"{url}/members", data={"username": "bob", "role": "viewer"},
                           follow_redirects=True)
    assert response.status_code == 200
    assert b"bob" in response.data
    with app.app_context():
        assert ProjectMembership.query.filter_by(project_id=project_id, user_id=users["bob"]).one()
        assert db.session.get(User, users["bob"]).check_password("Test!Password2026")


def test_adding_existing_viewer_cannot_promote_global_role(portal):
    app, users, _ = portal
    with app.app_context():
        db.session.get(User, users["alice"]).role = "workspace_owner"
        project = Project.query.filter_by(owner_id=users["alice"]).one()
        ProjectMembership.query.filter_by(project_id=project.id, user_id=users["alice"]).one().role = "owner"
        other = Project.query.filter_by(owner_id=users["bob"]).one()
        ProjectMembership.query.filter_by(project_id=other.id, user_id=users["bob"]).one().role = "analyst"
        APIToken.query.filter_by(user_id=users["bob"], project_id=other.id).one().permissions = "write"
        project_id = project.id
        db.session.commit()

    client = app.test_client()
    headers = {"Authorization": "Bearer token-bob"}
    assert client.post("/api/v1/scans/push", headers=headers, json={}).status_code == 403
    _login(client, users["alice"])
    app.config["WTF_CSRF_ENABLED"] = True
    token = _csrf_token(client.get(f"/projects/{project_id}"))
    response = client.post(f"/projects/{project_id}/members", data={
        "csrf_token": token, "username": "bob", "role": "analyst",
    }, follow_redirects=True)
    assert b"global role" in response.data
    with app.app_context():
        assert db.session.get(User, users["bob"]).role == "viewer"
        assert ProjectMembership.query.filter_by(project_id=project_id, user_id=users["bob"]).first() is None
    assert client.post("/api/v1/scans/push", headers=headers, json={}).status_code == 403


@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_degraded_owner_cannot_manage_project_members_or_ownership(portal, role):
    app, users, _ = portal
    with app.app_context():
        user = db.session.get(User, users["alice"])
        user.role = role
        project = Project.query.filter_by(owner_id=user.id).one()
        ProjectMembership.query.filter_by(project_id=project.id, user_id=user.id).one().role = "owner"
        db.session.add(ProjectMembership(project_id=project.id, user_id=users["admin"], role="analyst"))
        project_id = project.id
        db.session.commit()
    app.config["WTF_CSRF_ENABLED"] = True
    client = app.test_client()
    _login(client, users["alice"])
    page = client.get(f"/projects/{project_id}")
    token = _csrf_token(page)
    assert b'id="add-existing-member"' not in page.data
    assert b'id="create-project-member"' not in page.data
    assert b"Transfer ownership" not in page.data
    for path, data in (
        ("members", {"username": "replacement", "password": "Strong!Password2026", "role": "analyst"}),
        (f"members/{users['admin']}/remove", {}),
        ("transfer", {"username": "admin"}),
        ("delete", {}),
    ):
        assert client.post(f"/projects/{project_id}/{path}",
                           data={"csrf_token": token, **data}).status_code == 403
    with app.app_context():
        assert User.query.filter_by(username="replacement").first() is None
        assert db.session.get(Project, project_id).owner_id == users["alice"]
        assert ProjectMembership.query.filter_by(project_id=project_id, user_id=users["admin"]).one()


def test_removing_and_readding_member_does_not_restore_old_tokens(portal):
    app, users, _ = portal
    with app.app_context():
        db.session.get(User, users["alice"]).role = "workspace_owner"
        project = Project(name="Shared", owner_id=users["alice"])
        db.session.add(project)
        db.session.flush()
        db.session.add_all([
            ProjectMembership(project_id=project.id, user_id=users["alice"], role="owner"),
            ProjectMembership(project_id=project.id, user_id=users["analyst"], role="analyst"),
            _token(users["analyst"], project.id, "removed-member-key"),
        ])
        db.session.commit()
        project_id = project.id

    client = app.test_client()
    headers = {"Authorization": "Bearer removed-member-key"}
    assert client.get("/api/v1/scans", headers=headers).status_code == 200
    _login(client, users["alice"])
    assert client.post(f"/projects/{project_id}/members/{users['analyst']}/remove").status_code == 302
    assert client.get("/api/v1/scans", headers=headers).status_code == 401
    assert client.post(f"/projects/{project_id}/members", data={
        "username": "analyst", "role": "analyst",
    }).status_code == 302
    with app.app_context():
        assert ProjectMembership.query.filter_by(project_id=project_id, user_id=users["analyst"]).one()
    assert client.get("/api/v1/scans", headers=headers).status_code == 401


def test_shared_aws_account_exposes_only_project_resource_grants(portal):
    app, users, _ = portal
    with app.app_context():
        alice = db.session.get(User, users["alice"])
        bob = db.session.get(User, users["bob"])
        alice.role = bob.role = "workspace_owner"
        project_a = Project(name="A", owner_id=alice.id)
        project_b = Project(name="B", owner_id=bob.id)
        account = AWSAccount(account_id="123456789012", region="us-east-1",
                             role_arn="arn:aws:iam::123456789012:role/Inspector")
        db.session.add_all([project_a, project_b, account])
        db.session.flush()
        db.session.add_all([
            ProjectMembership(project_id=project_a.id, user_id=alice.id, role="owner"),
            ProjectMembership(project_id=project_b.id, user_id=bob.id, role="owner"),
            AWSResourceGrant(project_id=project_a.id, aws_account_id=account.id,
                             resource_type="AWS_LAMBDA_FUNCTION", resource_id="resource-a"),
            AWSResourceGrant(project_id=project_b.id, aws_account_id=account.id,
                             resource_type="AWS_LAMBDA_FUNCTION", resource_id="resource-b"),
            _token(alice.id, project_a.id, "aws-a", "read"),
            _token(bob.id, project_b.id, "aws-b", "read"),
        ])
        sync = InspectorSync(aws_account_id=account.id, account_id=account.account_id, region=account.region,
                             status="completed", findings=[
                                 {"awsAccountId": account.account_id, "title": name, "resources": [
                                     {"type": "AWS_LAMBDA_FUNCTION", "id": resource},
                                 ]} for name, resource in (("finding-a", "resource-a"), ("finding-b", "resource-b"))
                             ], coverage=[])
        db.session.add(sync)
        db.session.commit()
        sync_id = sync.id
        account_id = account.id
    client = app.test_client()
    for token, expected in (("aws-a", "finding-a"), ("aws-b", "finding-b")):
        response = client.get(f"/api/v1/inspector/syncs/{sync_id}", headers={"Authorization": f"Bearer {token}"})
        assert response.status_code == 200
        assert [item["title"] for item in response.json["findings"]] == [expected]
    with app.app_context():
        AWSResourceGrant.query.filter_by(aws_account_id=account_id, resource_id="resource-a").delete()
        db.session.commit()
    assert client.get(f"/api/v1/inspector/syncs/{sync_id}",
                      headers={"Authorization": "Bearer aws-a"}).status_code == 404


def test_inspector_scheduler_handles_multiple_authorized_accounts(portal, monkeypatch):
    from web.inspector import service

    app, users, _ = portal
    calls = []
    monkeypatch.setattr(service, "collect_snapshot", lambda *args: (calls.append(args) or ([], [], [])))
    with app.app_context():
        project = Project(name="A", owner_id=users["alice"])
        db.session.add(project)
        db.session.flush()
        for account_number in ("123456789012", "234567890123"):
            account = AWSAccount(account_id=account_number, region="us-east-1",
                                 role_arn=f"arn:aws:iam::{account_number}:role/Inspector")
            db.session.add(account)
            db.session.flush()
            db.session.add(AWSResourceGrant(project_id=project.id, aws_account_id=account.id,
                                            resource_type="AWS_EC2_INSTANCE", resource_id="i-12345678"))
        db.session.commit()
        assert service.worker_tick() is not None
        assert service.worker_tick() is not None
        assert service.worker_tick() is None
    assert {args[0] for args in calls} == {"123456789012", "234567890123"}


def test_aws_administration_audits_changes_without_external_id(portal, monkeypatch):
    app, users, _ = portal
    events = []
    monkeypatch.setattr("web.admin.routes.audit_log", lambda event, details: events.append((event, details)))
    client = app.test_client()
    _login(client, users["admin"])
    assert client.post("/admin/aws/accounts", data={
        "account_id": "123456789012", "region": "us-east-1",
        "role_arn": "arn:aws:iam::123456789012:role/Inspector", "external_id": "external-value",
    }).status_code == 302
    with app.app_context():
        account_id = AWSAccount.query.one().id
        project_id = ProjectMembership.query.filter_by(user_id=users["admin"]).one().project_id
    assert client.post("/admin/aws/grants", data={
        "project_id": project_id, "account_id": account_id,
        "resource_type": "AWS_EC2_INSTANCE", "resource_id": "i-12345678",
    }).status_code == 302
    with app.app_context():
        grant_id = AWSResourceGrant.query.one().id
    assert client.post(f"/admin/aws/grants/{grant_id}/revoke").status_code == 302
    assert [event for event, _ in events] == [
        "aws_account_added", "aws_resource_granted", "aws_resource_revoked",
    ]
    assert all("external-value" not in details for _, details in events)
