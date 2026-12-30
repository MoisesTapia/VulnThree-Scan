"""AI analysis model."""

from datetime import datetime

from web.extensions import db


class AIAnalysis(db.Model):
    """Stored AI-generated vulnerability analysis."""

    __tablename__ = "ai_analyses"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    package_name = db.Column(db.String(200), nullable=True)  # NULL for full-report analysis
    provider = db.Column(db.String(20), nullable=False)  # openai, gemini, claude
    model = db.Column(db.String(50), nullable=True)
    prompt_tokens = db.Column(db.Integer, nullable=True)
    completion_tokens = db.Column(db.Integer, nullable=True)
    risk_assessment = db.Column(db.Text, nullable=True)
    impact_explanation = db.Column(db.Text, nullable=True)
    remediation_steps = db.Column(db.Text, nullable=True)
    raw_response = db.Column(db.JSON, nullable=True)
    requested_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self) -> str:
        return f"<AIAnalysis {self.provider} for scan {self.scan_id}>"
