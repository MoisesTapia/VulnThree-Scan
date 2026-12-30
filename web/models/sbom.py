"""Project-scoped SBOM inventories without the uploaded source file."""

from datetime import datetime

from web.extensions import db


class SBOMInventory(db.Model):
    __tablename__ = "sbom_inventories"

    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.String(36), db.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    format = db.Column(db.String(32), nullable=False)
    version = db.Column(db.String(20), nullable=False)
    components = db.Column(db.JSON, nullable=False)
    requirements = db.Column(db.Text, nullable=False)
    skipped = db.Column(db.Integer, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
