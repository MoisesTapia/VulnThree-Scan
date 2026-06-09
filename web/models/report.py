"""Report model."""

from datetime import datetime

from web.extensions import db


class Report(db.Model):
    """Generated report metadata."""

    __tablename__ = "reports"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    format = db.Column(db.String(20), nullable=False)  # pdf, json, html, sarif, junit
    file_path = db.Column(db.String(500), nullable=True)
    file_size = db.Column(db.Integer, nullable=True)
    generated_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self) -> str:
        return f"<Report {self.format} for scan {self.scan_id}>"
