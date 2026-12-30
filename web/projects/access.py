"""Project membership checks; platform administrators have no implicit access."""

from flask import abort

from web.models.project import ProjectMembership


PROJECT_ROLES = {"viewer": 1, "analyst": 2, "owner": 3}


def project_membership(user_id, project_id, minimum="viewer"):
    membership = ProjectMembership.query.filter_by(user_id=user_id, project_id=project_id).first()
    if membership is None:
        abort(404)
    if PROJECT_ROLES.get(membership.role, 0) < PROJECT_ROLES[minimum]:
        abort(403)
    return membership


def scan_write_access(user_id, scan):
    if scan.project_id is None:
        if scan.user_id != user_id:
            abort(404)
        return
    project_membership(user_id, scan.project_id, "analyst")
