"""AI analysis blueprint."""

from flask import Blueprint

ai_bp = Blueprint("ai", __name__, url_prefix="/ai")

from web.ai import routes  # noqa: E402, F401
