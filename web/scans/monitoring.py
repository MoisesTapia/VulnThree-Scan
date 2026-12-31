"""Schedule and interpret source-specific vulnerability monitoring."""

import json
import logging
from datetime import datetime, timedelta

from packaging.utils import canonicalize_name
from sqlalchemy import and_, or_

from core.composer import is_composer_release, valid_composer_identity
from core.requirements import parse_pinned_requirements
from web.extensions import db
from web.models.project import Project
from web.models.scan import Scan, ScanResult
from web.models.tracked_finding import TrackedFinding, TrackingCheck


def validated_identity(ecosystem, name, version, source, scope):
    if source not in ("osv", "nvd", "snyk"):
        raise ValueError("This source does not support scheduled monitoring.")
    if not isinstance(name, str) or not isinstance(version, str) or len(version) > 50:
        raise ValueError("A valid package name and exact version are required.")
    if ecosystem == "composer":
        if source != "osv" or not valid_composer_identity(name, version) or not is_composer_release(version):
            raise ValueError("Composer monitoring supports numeric releases from OSV only.")
        if scope not in ("production", "development", "unknown"):
            raise ValueError("Composer package scope is unavailable.")
        return name, version
    if ecosystem != "pypi":
        raise ValueError("Unsupported package ecosystem.")
    parsed = parse_pinned_requirements(f"{name}=={version}")
    if len(parsed) != 1 or parsed[0] != (name, version):
        raise ValueError("A valid package name and exact version are required.")
    return canonicalize_name(name), version


def compute_monitoring_scan(snapshot):
    from core import scanner

    data = json.loads(snapshot)
    if not isinstance(data, dict):
        raise ValueError("Invalid monitoring scan input.")
    name, version = validated_identity(data.get("ecosystem"), data.get("package_name"),
                                       data.get("package_version"), data.get("source"), data.get("scope"))
    source = data["source"]
    if source == "osv":
        ecosystem = "Packagist" if data["ecosystem"] == "composer" else "PyPI"
        result = scanner.osv_vuln_check(name, version, ecosystem=ecosystem, use_cache=False)
    elif source == "nvd":
        result = scanner.nvd_vuln_check(name, version)
    else:
        result = scanner.snyk_vuln_check(name, version, use_cache=False)
    package = {"version": version, "sources": {source: result}}
    if data["ecosystem"] == "composer":
        package.update(ecosystem="composer", scope=data["scope"])
    return {name: package}


def _watch_candidates():
    order_time = db.func.coalesce(TrackedFinding.last_scheduled_at, TrackedFinding.created_at)
    cursor = None
    while True:
        query = (TrackedFinding.query.join(Project)
                 .filter(Project.monitoring_interval_hours.isnot(None)))
        if cursor:
            query = query.filter(or_(order_time > cursor[0],
                                     and_(order_time == cursor[0], TrackedFinding.id > cursor[1])))
        batch = query.order_by(order_time, TrackedFinding.id).limit(100).all()
        if not batch:
            return
        last = batch[-1]
        cursor = (last.last_scheduled_at or last.created_at, last.id)
        yield from batch


def schedule_due_watch(now=None):
    """Queue at most one due watch; call only under the scan worker lock."""
    from web.scans.jobs import enqueue_scan

    now = now or datetime.utcnow()
    for candidate in _watch_candidates():
        project = candidate.project
        if project is None or project.monitoring_interval_hours is None:
            continue
        interval = project.monitoring_interval_hours
        if candidate.last_scheduled_at and candidate.last_scheduled_at + timedelta(hours=interval) > now:
            continue
        try:
            validated_identity(candidate.ecosystem, candidate.package_name, candidate.package_version,
                               candidate.source, candidate.scope)
        except ValueError:
            logging.error("Skipping invalid tracked finding %s", candidate.id)
            continue
        if (TrackingCheck.query.join(Scan)
                .filter(TrackingCheck.tracked_finding_id == candidate.id,
                        Scan.status.in_(("pending", "running"))).first()):
            continue
        project = Project.query.filter_by(id=candidate.project_id).populate_existing().with_for_update().one_or_none()
        watch = TrackedFinding.query.filter_by(id=candidate.id).populate_existing().with_for_update().one_or_none()
        if not project or not watch or project.monitoring_interval_hours is None:
            db.session.rollback()
            return None
        if watch.last_scheduled_at and watch.last_scheduled_at + timedelta(hours=project.monitoring_interval_hours) > now:
            db.session.rollback()
            return None
        active = (TrackingCheck.query.join(Scan)
                  .filter(TrackingCheck.tracked_finding_id == watch.id,
                          Scan.status.in_(("pending", "running"))).first())
        if active:
            db.session.rollback()
            return None
        validated_identity(watch.ecosystem, watch.package_name, watch.package_version, watch.source, watch.scope)
        snapshot = json.dumps({
            "ecosystem": watch.ecosystem, "package_name": watch.package_name,
            "package_version": watch.package_version, "source": watch.source, "scope": watch.scope,
        }, separators=(",", ":"))
        scan = Scan(user_id=watch.created_by, project_id=watch.project_id, scan_type="monitoring",
                    packages_input=snapshot, source="monitoring", status="pending")
        db.session.add(TrackingCheck(scan=scan, tracked_finding=watch))
        watch.last_scheduled_at = now
        enqueue_scan(scan)
        return scan.id
    db.session.rollback()
    return None


def watch_observation(watch):
    """Describe the latest check without treating missing coverage as remediation."""
    baseline = {"severity": watch.initial_severity, "cvss": watch.initial_cvss}
    check = (TrackingCheck.query.join(Scan)
             .filter(TrackingCheck.tracked_finding_id == watch.id)
             .order_by(Scan.created_at.desc(), Scan.id.desc()).first())
    if not check:
        return {"state": "not_checked", "scan": None, "baseline": baseline}
    latest = check.scan
    if latest.status in ("pending", "running"):
        return {"state": latest.status, "scan": latest, "baseline": baseline}
    finding = ScanResult.query.filter_by(scan_id=latest.id, source=watch.source, vuln_id=watch.vuln_id).first()
    coverage = next((entry for entry in latest.coverage or [] if isinstance(entry, dict)
                     and entry.get("source") == watch.source), None)
    if finding:
        previous = baseline
        older = (ScanResult.query.join(Scan, ScanResult.scan_id == Scan.id)
                 .join(TrackingCheck, TrackingCheck.scan_id == Scan.id)
                 .filter(TrackingCheck.tracked_finding_id == watch.id, Scan.id != latest.id,
                         ScanResult.source == watch.source, ScanResult.vuln_id == watch.vuln_id)
                 .order_by(Scan.created_at.desc(), Scan.id.desc()).first())
        if older:
            previous = {"severity": older.severity, "cvss": older.cvss_score}
        return {"state": "observed", "scan": latest, "finding": finding, "previous": previous,
                "coverage": coverage}
    complete = latest.status == "completed" and coverage and coverage.get("status") == "success"
    return {"state": "not_observed" if complete else "inconclusive", "scan": latest, "coverage": coverage}
