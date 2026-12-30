"""Admin blueprint."""

from flask import Blueprint

admin_bp = Blueprint("admin", __name__, url_prefix="/admin")

from web.admin import routes  # noqa: E402, F401
from web.admin import users  # noqa: E402, F401
