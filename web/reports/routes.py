"""Report generation routes."""

from flask import abort
from flask_login import current_user, login_required

from web.models.scan import Scan
from web.reports import reports_bp
from web.reports.service import report_download


def _download(scan_id: int, fmt: str):
    scan = Scan.visible_to(current_user).filter_by(id=scan_id).first()
    if scan is None:
        abort(404, description="Scan not found.")
    return report_download(scan, fmt, current_user.id)


@reports_bp.route("/scan/<int:scan_id>/json", methods=["GET"])
@login_required
def download_json(scan_id: int):
    return _download(scan_id, "json")


@reports_bp.route("/scan/<int:scan_id>/html", methods=["GET"])
@login_required
def download_html(scan_id: int):
    return _download(scan_id, "html")


@reports_bp.route("/scan/<int:scan_id>/pdf", methods=["GET"])
@login_required
def download_pdf(scan_id: int):
    return _download(scan_id, "pdf")


@reports_bp.route("/scan/<int:scan_id>/sarif", methods=["GET"])
@login_required
def download_sarif(scan_id: int):
    return _download(scan_id, "sarif")


@reports_bp.route("/scan/<int:scan_id>/junit", methods=["GET"])
@login_required
def download_junit(scan_id: int):
    return _download(scan_id, "junit")
