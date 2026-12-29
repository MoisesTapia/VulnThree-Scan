"""Read-only AWS Inspector integration."""

from flask import Blueprint

inspector_bp = Blueprint("inspector", __name__, url_prefix="/inspector")

from web.inspector import routes  # noqa: E402,F401
