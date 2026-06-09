"""Scans blueprint."""

from flask import Blueprint

scans_bp = Blueprint("scans", __name__, url_prefix="/scans")

from web.scans import routes  # noqa: E402, F401
