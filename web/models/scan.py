"""Scan and scan result models."""

from datetime import datetime

from web.extensions import db


class Scan(db.Model):
    """A vulnerability scan execution."""

    __tablename__ = "scans"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    scan_type = db.Column(db.String(20), nullable=False)  # single, requirements, lambda_layer, push
    packages_input = db.Column(db.Text, nullable=True)
    total_packages = db.Column(db.Integer, default=0)
    total_vulnerabilities = db.Column(db.Integer, default=0)
    critical_count = db.Column(db.Integer, default=0)
    high_count = db.Column(db.Integer, default=0)
    medium_count = db.Column(db.Integer, default=0)
    low_count = db.Column(db.Integer, default=0)
    status = db.Column(db.String(20), default="pending")  # pending, running, completed, partial, failed, cancelled
    coverage = db.Column(db.JSON, nullable=True)
    source = db.Column(db.String(50), nullable=True)  # web, cli, api
    ci_metadata = db.Column(db.JSON, nullable=True)
    started_at = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Relationships
    results = db.relationship("ScanResult", backref="scan", lazy="dynamic", cascade="all, delete-orphan")
    reports = db.relationship("Report", backref="scan", lazy="dynamic", cascade="all, delete-orphan")
    ai_analyses = db.relationship("AIAnalysis", backref="scan", lazy="dynamic", cascade="all, delete-orphan")

    @classmethod
    def visible_to(cls, user):
        """Return scans visible to an authenticated owner or an administrator."""
        if not user.is_authenticated or user.id is None:
            return cls.query.filter(False)
        if user.role == "admin":
            return cls.query
        return cls.query.filter_by(user_id=user.id)

    def __repr__(self) -> str:
        return f"<Scan {self.id} [{self.status}]>"

    @property
    def effective_status(self) -> str:
        if self.status == "completed" and not self.coverage:
            return "unverified"
        return self.status


class ScanResult(db.Model):
    """Individual vulnerability finding within a scan."""

    __tablename__ = "scan_results"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    package_name = db.Column(db.String(200), nullable=False)
    package_version = db.Column(db.String(50), nullable=True)
    source = db.Column(db.String(20), nullable=False)  # osv, nvd, snyk
    vuln_id = db.Column(db.String(100), nullable=True)
    severity = db.Column(db.String(20), nullable=True)
    cvss_score = db.Column(db.Numeric(3, 1), nullable=True)
    summary = db.Column(db.Text, nullable=True)
    details = db.Column(db.JSON, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self) -> str:
        return f"<ScanResult {self.vuln_id} ({self.package_name})>"
