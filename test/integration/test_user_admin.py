import json
from datetime import datetime, timedelta

import pytest
from bs4 import BeautifulSoup

from test.integration.test_scan_access import _csrf_token, _login, portal  # noqa: F401
from web.extensions import db
from web.models.activity import UserActivity
from web.models.project import ProjectMembership
from web.models.scan import ScanResult
from web.models.user import APIToken, User


@pytest.mark.parametrize("role", ["alice", "analyst"])
def test_only_global_admin_can_manage_users(portal, role):
    app, users, _ = portal
    with app.app_context():
        if role == "analyst":
            db.session.get(User, users[role]).role = "workspace_owner"
            db.session.commit()
    client = app.test_client()
    _login(client, users[role])
    assert client.get("/admin/users").status_code == 403
    assert client.get(f"/admin/users/{users['alice']}").status_code == 403
    for path in ("/admin/users", f"/admin/users/{users['alice']}/edit",
                 f"/admin/users/{users['alice']}/password", f"/admin/users/{users['alice']}/block",
                 f"/admin/users/{users['alice']}/unblock"):
        assert client.post(path).status_code == 403


def test_user_creation_edit_and_activity_are_restricted_and_audited(portal):
    app, users, _ = portal
    client = app.test_client()
    _login(client, users["admin"])
    password = "Strong!Password2026"
    payload = {"username": "new-user", "email": "new@example.com", "role": "viewer",
               "password": password, "password_confirm": password}
    assert client.post("/admin/users", data={**payload, "password_confirm": "wrong"}).status_code == 302
    assert client.post("/admin/users", data=payload).status_code == 302
    with app.app_context():
        user = User.query.filter_by(username="new-user").one()
        user_id = user.id
        assert user.role == "viewer" and user.check_password(password)
    duplicate = client.post("/admin/users", data=payload, follow_redirects=True)
    assert duplicate.status_code == 200
    assert b"Username or email already exists" in duplicate.data
    assert client.post(f"/admin/users/{user_id}/edit", data={
        "username": "renamed", "email": "", "role": "analyst",
    }).status_code == 302
    with app.app_context():
        user = db.session.get(User, user_id)
        assert (user.username, user.email, user.role) == ("renamed", None, "analyst")
        events = UserActivity.query.filter_by(subject_id=user_id).order_by(UserActivity.id).all()
        assert [event.action for event in events] == ["admin_user_created", "admin_user_updated"]
        assert all(event.actor_id == users["admin"] for event in events)
    page = client.get(f"/admin/users/{user_id}")
    assert b"admin_user_created" in page.data and b"admin_user_updated" in page.data
    assert password.encode() not in page.data


def test_block_and_unblock_revokes_existing_sessions_and_keys(portal):
    app, users, _ = portal
    admin, viewer = app.test_client(), app.test_client()
    _login(admin, users["admin"])
    _login(viewer, users["alice"])
    bearer = {"Authorization": "Bearer token-alice"}
    assert viewer.get("/api/v1/scans", headers=bearer).status_code == 200
    assert admin.post(f"/admin/users/{users['alice']}/block").status_code == 302
    assert viewer.get("/dashboard/").status_code == 302
    assert viewer.get("/api/v1/scans", headers=bearer).status_code == 401
    with app.app_context():
        assert db.session.get(User, users["alice"]).disabled
        assert APIToken.query.filter_by(user_id=users["alice"]).count() == 0
    assert app.test_client().post("/auth/login", data={
        "username": "alice", "password": "Test!Password2026",
    }).status_code == 401
    assert admin.post(f"/admin/users/{users['alice']}/unblock").status_code == 302
    assert viewer.get("/dashboard/").status_code == 302
    assert viewer.get("/api/v1/scans", headers=bearer).status_code == 401
    assert app.test_client().post("/auth/login", data={
        "username": "alice", "password": "Test!Password2026",
    }).status_code == 302
    with app.app_context():
        actions = {entry.action for entry in UserActivity.query.filter_by(subject_id=users["alice"])}
        assert {"admin_user_blocked", "admin_user_unblocked", "login_failed"} <= actions


def test_password_reset_revokes_sessions_and_api_keys(portal):
    app, users, _ = portal
    admin, viewer = app.test_client(), app.test_client()
    _login(admin, users["admin"])
    _login(viewer, users["alice"])
    new_password = "Different!Password2026"
    response = admin.post(f"/admin/users/{users['alice']}/password", data={
        "password": new_password, "password_confirm": new_password,
    })
    assert response.status_code == 302
    assert viewer.get("/dashboard/").status_code == 302
    assert viewer.get("/api/v1/scans", headers={"Authorization": "Bearer token-alice"}).status_code == 401
    assert app.test_client().post("/auth/login", data={
        "username": "alice", "password": "Test!Password2026",
    }).status_code == 401
    assert app.test_client().post("/auth/login", data={
        "username": "alice", "password": new_password,
    }).status_code == 302


def test_login_session_does_not_survive_concurrent_password_reset(portal, monkeypatch):
    from web.auth import routes

    app, users, _ = portal
    reset_attempts = routes._reset_failed_attempts

    def reset_during_login(user):
        reset_attempts(user)
        user.revoke_access()
        db.session.commit()

    monkeypatch.setattr(routes, "_reset_failed_attempts", reset_during_login)
    client = app.test_client()
    assert client.post("/auth/login", data={
        "username": "alice", "password": "Test!Password2026",
    }).status_code == 302
    assert client.get("/dashboard/").status_code == 302


def test_token_creation_rechecks_session_after_concurrent_revocation(portal, monkeypatch):
    from web.projects import routes

    app, users, _ = portal
    with app.app_context():
        project_id = ProjectMembership.query.filter_by(user_id=users["alice"]).one().project_id
    membership_check = routes.project_membership

    def revoke_during_request(*args, **kwargs):
        membership = membership_check(*args, **kwargs)
        db.session.get(User, users["alice"]).revoke_access()
        db.session.commit()
        return membership

    monkeypatch.setattr(routes, "project_membership", revoke_during_request)
    client = app.test_client()
    _login(client, users["alice"])
    assert client.post(f"/projects/{project_id}/tokens", data={
        "name": "new-key", "permissions": "read",
    }).status_code == 403
    with app.app_context():
        assert APIToken.query.filter_by(user_id=users["alice"]).count() == 0


def test_self_deactivation_and_self_demotion_are_rejected_and_timed_lock_can_be_cleared(portal):
    app, users, _ = portal
    admin = app.test_client()
    _login(admin, users["admin"])
    assert b"cannot deactivate your own" in admin.post(
        f"/admin/users/{users['admin']}/block", follow_redirects=True,
    ).data
    response = admin.post(f"/admin/users/{users['admin']}/edit", data={
        "username": "admin", "role": "viewer",
    }, follow_redirects=True)
    assert b"cannot remove your own" in response.data
    with app.app_context():
        user = db.session.get(User, users["alice"])
        user.locked_until = datetime.utcnow() + timedelta(minutes=10)
        user.failed_login_attempts = 5
        db.session.commit()
    assert admin.post(f"/admin/users/{users['alice']}/unblock").status_code == 302
    with app.app_context():
        user = db.session.get(User, users["alice"])
        assert user.locked_until is None and user.failed_login_attempts == 0


def test_user_administration_requires_csrf(portal):
    app, users, _ = portal
    app.config["WTF_CSRF_ENABLED"] = True
    client = app.test_client()
    _login(client, users["admin"])
    token = _csrf_token(client.get("/admin/users"))
    for path in ("/admin/users", f"/admin/users/{users['alice']}/edit",
                 f"/admin/users/{users['alice']}/password", f"/admin/users/{users['alice']}/block",
                 f"/admin/users/{users['alice']}/unblock", f"/admin/users/{users['alice']}/delete"):
        assert client.post(path).status_code == 400
    assert client.post(f"/admin/users/{users['alice']}/block", data={"csrf_token": token}).status_code == 302


def test_untrusted_scan_data_is_escaped_and_json_encoded(portal):
    app, users, scans = portal
    package = 'name", "extra":"value"><script>alert(1)</script>'
    with app.app_context():
        db.session.get(User, users["alice"]).role = "analyst"
        ProjectMembership.query.filter_by(user_id=users["alice"]).one().role = "analyst"
        ScanResult.query.filter_by(scan_id=scans["alice_new"]).one().package_name = package
        db.session.commit()
    app.config["AI_EXTERNAL_ANALYSIS_ENABLED"] = True
    client = app.test_client()
    _login(client, users["alice"])
    response = client.get(f"/scans/{scans['alice_new']}")
    soup = BeautifulSoup(response.data, "html.parser")
    assert not soup.find("script", string="alert(1)")
    button = soup.select_one('button[hx-post="/ai/analyze/library"]')
    assert json.loads(button["hx-vals"]) == {"scan_id": scans["alice_new"], "package_name": package}


def test_user_search_treats_sql_metacharacters_as_data(portal):
    app, users, _ = portal
    client = app.test_client()
    _login(client, users["admin"])
    response = client.get("/admin/users", query_string={"q": "' OR 1=1 --"})
    assert response.status_code == 200
    assert b"No users found" in response.data


@pytest.mark.parametrize("token", ["x" * 73, "é" * 37])
def test_oversized_bearer_tokens_are_rejected_without_server_error(portal, token):
    app, _, _ = portal
    app.config["PROPAGATE_EXCEPTIONS"] = False
    response = app.test_client().get("/api/v1/scans", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401


def test_invalid_bearer_does_not_recheck_all_fingerprinted_tokens(portal, monkeypatch):
    from web.extensions import bcrypt

    app, _, _ = portal
    calls = []
    check = bcrypt.check_password_hash

    def tracked(hash_value, token):
        calls.append(hash_value)
        return check(hash_value, token)

    monkeypatch.setattr(bcrypt, "check_password_hash", tracked)
    response = app.test_client().get("/api/v1/scans", headers={"Authorization": "Bearer invalid"})
    assert response.status_code == 401
    assert not calls


def test_legacy_token_without_fingerprint_remains_valid(portal):
    app, users, _ = portal
    with app.app_context():
        token = APIToken.query.filter_by(user_id=users["alice"]).one()
        token.token_fingerprint = None
        db.session.commit()
    response = app.test_client().get("/api/v1/scans", headers={"Authorization": "Bearer token-alice"})
    assert response.status_code == 200
    with app.app_context():
        assert APIToken.query.filter_by(user_id=users["alice"]).one().token_fingerprint


def test_audit_log_escapes_control_characters(portal, caplog):
    from web.security import audit_log

    app, _, _ = portal
    with app.test_request_context("/"):
        audit_log("file_upload", "filename=example\nforged-event")
    record = next(record.getMessage() for record in caplog.records if "action=file_upload" in record.getMessage())
    assert "\n" not in record
    assert r"\nforged-event" in record


def test_remove_user_preserves_history_revokes_access_and_cannot_be_reactivated(portal):
    app, users, _ = portal
    with app.app_context():
        from web.models.project import Project
        project = Project.query.filter_by(owner_id=users["alice"]).one()
        project.owner_id = users["admin"]
        db.session.commit()
    admin, viewer = app.test_client(), app.test_client()
    _login(admin, users["admin"])
    _login(viewer, users["alice"])
    assert b"Remove user" in admin.get(f"/admin/users/{users['alice']}").data
    assert admin.post(f"/admin/users/{users['alice']}/delete").status_code == 302
    assert viewer.get("/dashboard/").status_code == 302
    assert viewer.get("/api/v1/scans", headers={"Authorization": "Bearer token-alice"}).status_code == 401
    assert admin.post(f"/admin/users/{users['alice']}/unblock").status_code == 404
    assert admin.post(f"/admin/users/{users['alice']}/password", data={
        "password": "New!Password2026", "password_confirm": "New!Password2026",
    }).status_code == 404
    with app.app_context():
        user = db.session.get(User, users["alice"])
        assert user.deleted_at and not user.is_active
        assert not APIToken.query.filter_by(user_id=user.id).count()
        assert not ProjectMembership.query.filter_by(user_id=user.id).count()
        assert UserActivity.query.filter_by(subject_id=user.id, action="admin_user_deleted").count() == 1
        assert user.scans.count() == 2
    assert b"alice</span>" not in admin.get("/admin/users").data


def test_remove_user_rejects_owner_self_and_non_admin(portal):
    app, users, _ = portal
    client = app.test_client()
    _login(client, users["alice"])
    assert client.post(f"/admin/users/{users['bob']}/delete").status_code == 403
    _login(client, users["admin"])
    assert b"Transfer or delete" in client.post(
        f"/admin/users/{users['alice']}/delete", follow_redirects=True).data
    assert b"cannot remove your own" in client.post(
        f"/admin/users/{users['admin']}/delete", follow_redirects=True).data


def test_secure_browser_cookies_are_host_prefixed_and_logout_clears_them(portal):
    from http.cookies import SimpleCookie

    app, _, _ = portal
    app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_NAME="__Host-vulnthree-flask")
    client = app.test_client()
    response = client.post("/auth/login", base_url="https://localhost", data={
        "username": "alice", "password": "Test!Password2026",
    })
    cookies = SimpleCookie()
    for header in response.headers.getlist("Set-Cookie"):
        cookies.load(header)
    assert set(cookies) == {"__Host-vulnthree-flask", "__Host-vulnthree_session",
                            "__Host-vulnthree_session_started"}
    for cookie in cookies.values():
        assert cookie["secure"] and cookie["path"] == "/" and not cookie["domain"]
    response = client.post("/auth/logout", base_url="https://localhost")
    assert response.status_code == 302
    for header in response.headers.getlist("Set-Cookie"):
        if header.startswith("__Host-"):
            assert "Secure" in header and "Path=/" in header


def test_api_does_not_allow_cross_origin_or_cookie_authenticated_mutations(portal):
    app, users, _ = portal
    client = app.test_client()
    _login(client, users["alice"])
    origin = {"Origin": "https://untrusted.example"}
    response = client.post("/api/v1/scans/push", headers=origin, json={"results": []})
    assert response.status_code == 401
    assert "Access-Control-Allow-Origin" not in response.headers
    preflight = client.options("/api/v1/scans/push", headers={
        **origin, "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "authorization,content-type",
    })
    assert "Access-Control-Allow-Origin" not in preflight.headers
