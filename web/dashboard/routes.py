"""Dashboard routes — metrics and trend analysis."""

from flask import jsonify, render_template, request
from flask_login import login_required
from sqlalchemy import desc, func

from web.dashboard import dashboard_bp
from web.extensions import db
from web.models.scan import Scan, ScanResult
from web.auth.decorators import role_required


def _get_dashboard_data() -> dict:
    """Compute dashboard metrics."""
    latest_scan = (
        Scan.query
        .filter(Scan.status == "completed")
        .order_by(desc(Scan.created_at))
        .first()
    )

    if latest_scan is None:
        return {
            "severity_breakdown": {"critical": 0, "high": 0, "medium": 0, "low": 0},
            "libraries": {"total_scanned": 0, "with_vulnerabilities": 0},
            "trend": None,
            "latest_scan": None,
            "recent_scans": [],
        }

    severity_breakdown = {
        "critical": latest_scan.critical_count or 0,
        "high": latest_scan.high_count or 0,
        "medium": latest_scan.medium_count or 0,
        "low": latest_scan.low_count or 0,
    }

    total_scanned = latest_scan.total_packages or 0

    with_vulns = (
        db.session.query(func.count(func.distinct(ScanResult.package_name)))
        .filter(ScanResult.scan_id == latest_scan.id)
        .scalar()
    ) or 0

    previous_scan = (
        Scan.query
        .filter(Scan.status == "completed", Scan.id != latest_scan.id)
        .order_by(desc(Scan.created_at))
        .first()
    )

    trend = None
    if previous_scan is not None:
        current_total = latest_scan.total_vulnerabilities or 0
        previous_total = previous_scan.total_vulnerabilities or 0
        delta = current_total - previous_total

        if delta > 0:
            direction = "increased"
        elif delta < 0:
            direction = "decreased"
        else:
            direction = "unchanged"

        trend = {
            "direction": direction,
            "delta": delta,
            "current_total": current_total,
            "previous_total": previous_total,
            "previous_scan_id": previous_scan.id,
        }

    # Recent scans for the dashboard table
    recent_scans = (
        Scan.query
        .order_by(desc(Scan.created_at))
        .limit(10)
        .all()
    )

    return {
        "severity_breakdown": severity_breakdown,
        "libraries": {"total_scanned": total_scanned, "with_vulnerabilities": with_vulns},
        "trend": trend,
        "latest_scan": {
            "id": latest_scan.id,
            "created_at": latest_scan.created_at.isoformat() if latest_scan.created_at else None,
            "scan_type": latest_scan.scan_type,
        },
        "recent_scans": recent_scans,
    }


@dashboard_bp.route("/")
@login_required
@role_required("viewer")
def index():
    """Render dashboard view or return JSON based on Accept header."""
    data = _get_dashboard_data()

    # Support JSON responses for API consumers
    if request.accept_mimetypes.best == "application/json":
        json_data = dict(data)
        json_data.pop("recent_scans", None)
        if data["latest_scan"]:
            json_data["latest_scan"] = data["latest_scan"]
        return jsonify(json_data), 200

    return render_template("dashboard.html", **data)
