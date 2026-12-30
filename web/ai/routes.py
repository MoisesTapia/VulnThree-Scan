"""AI analysis routes."""

from flask import jsonify, request, current_app, render_template
from flask_login import login_required, current_user

from web.ai import ai_bp
from web.ai.providers import get_ai_provider
from web.auth.decorators import role_required
from web.extensions import db, limiter
from web.models.ai_analysis import AIAnalysis
from web.models.scan import Scan, ScanResult
from web.projects.access import scan_write_access
from web.security import audit_log


_analysis_limit = limiter.shared_limit(
    "10/hour", scope="ai-analysis", key_func=lambda: str(current_user.get_id()),
)


@ai_bp.route("/status", methods=["GET"])
@login_required
def status():
    """Check if AI analysis is available (provider configured)."""
    available = bool(current_app.config.get("AI_EXTERNAL_ANALYSIS_ENABLED")
                     and current_user.role in ("workspace_owner", "analyst", "admin")
                     and get_ai_provider())

    # Return HTML partial for HTMX requests
    if request.headers.get("HX-Request"):
        scan_id = request.args.get("scan_id", 0, type=int)
        return render_template("partials/ai_status.html", available=available, scan_id=scan_id)

    return jsonify({"available": available}), 200


@ai_bp.route("/analyze/library", methods=["POST"])
@login_required
@role_required("analyst")
@_analysis_limit
def analyze_library():
    """Trigger AI analysis for a specific library within a scan.

    JSON body:
        scan_id: int - The scan to analyze
        package_name: str - The package to analyze
    """
    is_htmx = bool(request.headers.get("HX-Request"))
    if not current_app.config.get("AI_EXTERNAL_ANALYSIS_ENABLED"):
        if is_htmx:
            return render_template("partials/ai_analysis.html", error="External AI analysis is disabled"), 503
        return jsonify({"error": "External AI analysis is disabled"}), 503
    provider = get_ai_provider()
    if not provider:
        if is_htmx:
            return render_template("partials/ai_analysis.html", error="No AI provider configured")
        return jsonify({"error": "No AI provider configured"}), 503

    data = request.get_json()
    if not data:
        if is_htmx:
            return render_template("partials/ai_analysis.html", error="Request body required")
        return jsonify({"error": "Request body required"}), 400

    scan_id = data.get("scan_id")
    package_name = data.get("package_name")

    if not scan_id or not package_name:
        if is_htmx:
            return render_template("partials/ai_analysis.html", error="scan_id and package_name are required")
        return jsonify({"error": "scan_id and package_name are required"}), 400

    # Check scan exists
    scan = Scan.visible_to(current_user).filter_by(id=scan_id).first()
    if not scan:
        if is_htmx:
            return render_template("partials/ai_analysis.html", error="Scan not found")
        return jsonify({"error": "Scan not found"}), 404
    scan_write_access(current_user.id, scan)

    # Check for cached analysis
    existing = AIAnalysis.query.filter_by(
        scan_id=scan_id, package_name=package_name
    ).first()
    if existing:
        if is_htmx:
            return render_template("partials/ai_analysis.html",
                                   risk_assessment=existing.risk_assessment,
                                   impact_explanation=existing.impact_explanation,
                                   remediation_steps=existing.remediation_steps,
                                   provider=existing.provider,
                                   model=existing.model,
                                   error=None)
        return jsonify(_serialize_analysis(existing)), 200

    # Gather vulnerability data for this package (only metadata, not sensitive project data)
    results = ScanResult.query.filter_by(
        scan_id=scan_id, package_name=package_name
    ).all()

    if not results:
        if is_htmx:
            return render_template("partials/ai_analysis.html", error="No vulnerabilities found for this package in the scan")
        return jsonify({"error": "No vulnerabilities found for this package in the scan"}), 404

    vulnerabilities = [
        {
            "vuln_id": r.vuln_id,
            "severity": r.severity,
            "cvss_score": str(r.cvss_score) if r.cvss_score is not None else None,
            "summary": r.summary,
        }
        for r in results
    ]

    try:
        audit_log("ai_analysis_requested", f"scan_id={scan_id} kind=library provider={type(provider).__name__}")
        result = provider.analyze_library(package_name, vulnerabilities)
    except Exception as e:
        current_app.logger.error(f"AI analysis failed: {e}")
        if is_htmx:
            return render_template("partials/ai_analysis.html", error="AI provider unavailable")
        return jsonify({"error": "AI provider unavailable"}), 504

    # Store analysis
    analysis = AIAnalysis(
        scan_id=scan_id,
        package_name=package_name,
        provider=provider.name,
        model=result.model,
        prompt_tokens=result.prompt_tokens,
        completion_tokens=result.completion_tokens,
        risk_assessment=result.risk_assessment,
        impact_explanation=result.impact_explanation,
        remediation_steps=result.remediation_steps,
        raw_response=result.raw_response,
        requested_by=current_user.id,
    )
    db.session.add(analysis)
    db.session.commit()

    if request.headers.get("HX-Request"):
        return render_template("partials/ai_analysis.html",
                               risk_assessment=analysis.risk_assessment,
                               impact_explanation=analysis.impact_explanation,
                               remediation_steps=analysis.remediation_steps,
                               provider=analysis.provider,
                               model=analysis.model,
                               error=None)

    return jsonify(_serialize_analysis(analysis)), 201


@ai_bp.route("/analyze/report", methods=["POST"])
@login_required
@role_required("analyst")
@_analysis_limit
def analyze_report():
    """Trigger AI analysis for an entire scan report.

    JSON body:
        scan_id: int - The scan to analyze
    """
    is_htmx = bool(request.headers.get("HX-Request"))
    if not current_app.config.get("AI_EXTERNAL_ANALYSIS_ENABLED"):
        if is_htmx:
            return render_template("partials/ai_analysis.html", error="External AI analysis is disabled"), 503
        return jsonify({"error": "External AI analysis is disabled"}), 503
    provider = get_ai_provider()
    if not provider:
        if is_htmx:
            return render_template("partials/ai_analysis.html", error="No AI provider configured")
        return jsonify({"error": "No AI provider configured"}), 503

    data = request.get_json()
    if not data:
        if is_htmx:
            return render_template("partials/ai_analysis.html", error="Request body required")
        return jsonify({"error": "Request body required"}), 400

    scan_id = data.get("scan_id")
    if not scan_id:
        if is_htmx:
            return render_template("partials/ai_analysis.html", error="scan_id is required")
        return jsonify({"error": "scan_id is required"}), 400

    scan = Scan.visible_to(current_user).filter_by(id=scan_id).first()
    if not scan:
        if is_htmx:
            return render_template("partials/ai_analysis.html", error="Scan not found")
        return jsonify({"error": "Scan not found"}), 404
    scan_write_access(current_user.id, scan)

    # Check for cached full-report analysis (package_name is NULL)
    existing = AIAnalysis.query.filter_by(
        scan_id=scan_id, package_name=None
    ).first()
    if existing:
        if is_htmx:
            return render_template("partials/ai_analysis.html",
                                   risk_assessment=existing.risk_assessment,
                                   impact_explanation=existing.impact_explanation,
                                   remediation_steps=existing.remediation_steps,
                                   provider=existing.provider,
                                   model=existing.model,
                                   error=None)
        return jsonify(_serialize_analysis(existing)), 200

    # Build scan data with only metadata (no sensitive project info)
    top_vulns = (
        ScanResult.query.filter_by(scan_id=scan_id)
        .order_by(ScanResult.cvss_score.desc().nullslast())
        .limit(10)
        .all()
    )

    scan_data = {
        "total_packages": scan.total_packages,
        "total_vulnerabilities": scan.total_vulnerabilities,
        "critical_count": scan.critical_count,
        "high_count": scan.high_count,
        "medium_count": scan.medium_count,
        "low_count": scan.low_count,
        "top_vulns": [
            {
                "vuln_id": r.vuln_id,
                "package_name": r.package_name,
                "severity": r.severity,
                "summary": r.summary,
            }
            for r in top_vulns
        ],
    }

    try:
        audit_log("ai_analysis_requested", f"scan_id={scan_id} kind=report provider={type(provider).__name__}")
        result = provider.analyze_report(scan_data)
    except Exception as e:
        current_app.logger.error(f"AI report analysis failed: {e}")
        if is_htmx:
            return render_template("partials/ai_analysis.html", error="AI provider unavailable")
        return jsonify({"error": "AI provider unavailable"}), 504

    # Store analysis
    analysis = AIAnalysis(
        scan_id=scan_id,
        package_name=None,
        provider=provider.name,
        model=result.model,
        prompt_tokens=result.prompt_tokens,
        completion_tokens=result.completion_tokens,
        risk_assessment=result.risk_assessment,
        impact_explanation=result.impact_explanation,
        remediation_steps=result.remediation_steps,
        raw_response=result.raw_response,
        requested_by=current_user.id,
    )
    db.session.add(analysis)
    db.session.commit()

    if is_htmx:
        return render_template("partials/ai_analysis.html",
                               risk_assessment=analysis.risk_assessment,
                               impact_explanation=analysis.impact_explanation,
                               remediation_steps=analysis.remediation_steps,
                               provider=analysis.provider,
                               model=analysis.model,
                               error=None)

    return jsonify(_serialize_analysis(analysis)), 201


def _serialize_analysis(analysis: AIAnalysis) -> dict:
    """Serialize an AIAnalysis model to a JSON-friendly dict."""
    return {
        "id": analysis.id,
        "scan_id": analysis.scan_id,
        "package_name": analysis.package_name,
        "provider": analysis.provider,
        "model": analysis.model,
        "risk_assessment": analysis.risk_assessment,
        "impact_explanation": analysis.impact_explanation,
        "remediation_steps": analysis.remediation_steps,
        "created_at": analysis.created_at.isoformat() if analysis.created_at else None,
    }
