"""Persistent jobs for opt-in asynchronous scans."""

from datetime import datetime

from web.extensions import db


class ScanJob(db.Model):
    __tablename__ = "scan_jobs"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, unique=True)
    status = db.Column(db.String(20), nullable=False, default="pending", index=True)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    lease = db.Column(db.String(32), nullable=True)
    cancel_requested = db.Column(db.Boolean, nullable=False, default=False)
    last_error = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    started_at = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)

    scan = db.relationship("Scan", backref=db.backref("job", uselist=False, cascade="all, delete-orphan"))
