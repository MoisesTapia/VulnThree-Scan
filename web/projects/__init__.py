"""Project administration routes."""

from flask import Blueprint

projects_bp = Blueprint("projects", __name__, url_prefix="/projects")

from web.projects import routes  # noqa: E402,F401
