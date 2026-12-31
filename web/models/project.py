"""Project ownership and membership."""

import uuid
from datetime import datetime

from web.extensions import db


class Project(db.Model):
    __tablename__ = "projects"

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.Text, nullable=True)
    criticality = db.Column(db.String(20), nullable=True)
    monitoring_interval_hours = db.Column(db.Integer, nullable=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    __table_args__ = (
        db.CheckConstraint("criticality IS NULL OR criticality IN ('critical', 'high', 'medium', 'low')",
                           name="ck_project_criticality"),
        db.CheckConstraint("monitoring_interval_hours IS NULL OR monitoring_interval_hours BETWEEN 1 AND 720",
                           name="ck_project_monitoring_interval"),
    )


class ProjectMembership(db.Model):
    __tablename__ = "project_memberships"
    __table_args__ = (
        db.CheckConstraint("role IN ('owner', 'analyst', 'viewer')", name="ck_project_membership_role"),
    )

    project_id = db.Column(db.String(36), db.ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True)
    role = db.Column(db.String(20), nullable=False)
    project = db.relationship("Project", backref=db.backref("memberships", lazy="dynamic"))
    user = db.relationship("User", backref=db.backref("project_memberships", lazy="dynamic"))
