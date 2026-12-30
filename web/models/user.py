"""User and API token models."""

from datetime import datetime

from flask_login import UserMixin

from web.extensions import db, bcrypt


class User(UserMixin, db.Model):
    """Portal user with role-based access."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=True)
    password_hash = db.Column(db.String(128), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="viewer")
    disabled = db.Column(db.Boolean, nullable=False, default=False, server_default=db.false())
    deleted_at = db.Column(db.DateTime, nullable=True)
    security_version = db.Column(db.Integer, nullable=False, default=0, server_default="0")
    failed_login_attempts = db.Column(db.Integer, default=0)
    locked_until = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(
        db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow
    )

    # Relationships
    scans = db.relationship("Scan", backref="user", lazy="dynamic")
    api_tokens = db.relationship("APIToken", backref="user", lazy="dynamic")

    @property
    def is_active(self) -> bool:
        return not self.disabled and self.deleted_at is None

    def set_password(self, password: str) -> None:
        """Hash and store the password."""
        self.password_hash = bcrypt.generate_password_hash(password).decode("utf-8")

    def check_password(self, password: str) -> bool:
        """Verify password against stored hash."""
        return bcrypt.check_password_hash(self.password_hash, password)

    def revoke_access(self) -> None:
        """Invalidate existing browser sessions and delete project API tokens."""
        self.security_version += 1
        APIToken.query.filter_by(user_id=self.id).delete(synchronize_session=False)

    def __repr__(self) -> str:
        return f"<User {self.username}>"


class APIToken(db.Model):
    """API tokens for CI/CD and programmatic access."""

    __tablename__ = "api_tokens"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    project_id = db.Column(db.String(36), db.ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True)
    token_hash = db.Column(db.String(128), nullable=False)
    token_fingerprint = db.Column(db.String(8), nullable=True, index=True)
    name = db.Column(db.String(100), nullable=False)
    permissions = db.Column(db.String(50), default="read")
    expires_at = db.Column(db.DateTime, nullable=True)
    last_used_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def __repr__(self) -> str:
        return f"<APIToken {self.name}>"
