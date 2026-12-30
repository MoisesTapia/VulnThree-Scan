"""REST API blueprint (v1)."""

from flask import Blueprint

api_bp = Blueprint("api", __name__)

from web.api import routes  # noqa: E402, F401
