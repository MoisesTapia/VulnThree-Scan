"""Persisted, account-scoped AWS Inspector synchronization runs."""

from datetime import datetime

from web.extensions import db


class InspectorSync(db.Model):
    __tablename__ = "inspector_syncs"
    __table_args__ = (
        db.Index("ix_inspector_syncs_account_region_created", "account_id", "region", "created_at"),
    )

    id = db.Column(db.Integer, primary_key=True)
    aws_account_id = db.Column(db.String(36), db.ForeignKey("aws_accounts.id"), nullable=True, index=True)
    account_id = db.Column(db.String(12), nullable=False)
    region = db.Column(db.String(32), nullable=False)
    status = db.Column(db.String(20), nullable=False, default="pending")
    requested_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    started_at = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    findings = db.Column(db.JSON, nullable=True)
    coverage = db.Column(db.JSON, nullable=True)
    errors = db.Column(db.JSON, nullable=True)
