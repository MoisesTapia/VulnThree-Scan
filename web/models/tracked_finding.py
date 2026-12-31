"""Project-owned watches of individual source-specific findings."""

from datetime import datetime

from web.extensions import db


class TrackedFinding(db.Model):
    __tablename__ = "tracked_findings"
    __table_args__ = (
        db.UniqueConstraint("project_id", "ecosystem", "package_name", "package_version",
                            "source", "vuln_id", name="uq_tracked_finding_identity"),
    )

    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.String(36), db.ForeignKey("projects.id", ondelete="CASCADE"),
                           nullable=False, index=True)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    ecosystem = db.Column(db.String(20), nullable=False)
    package_name = db.Column(db.String(200), nullable=False)
    package_version = db.Column(db.String(50), nullable=False)
    scope = db.Column(db.String(20), nullable=True)
    source = db.Column(db.String(20), nullable=False)
    vuln_id = db.Column(db.String(100), nullable=False)
    initial_scan_id = db.Column(db.Integer, nullable=False)
    initial_severity = db.Column(db.String(20), nullable=True)
    initial_cvss = db.Column(db.Numeric(3, 1), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    last_scheduled_at = db.Column(db.DateTime, nullable=True)

    project = db.relationship("Project")


class TrackingCheck(db.Model):
    __tablename__ = "tracking_checks"

    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True)
    tracked_finding_id = db.Column(db.Integer, db.ForeignKey("tracked_findings.id", ondelete="CASCADE"),
                                   nullable=False, index=True)
    scan = db.relationship("Scan")
    tracked_finding = db.relationship("TrackedFinding")
