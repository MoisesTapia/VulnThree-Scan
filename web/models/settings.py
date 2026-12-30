"""Application settings model — encrypted key-value store."""

import base64
import hashlib
from datetime import datetime

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app

from web.extensions import db


def _get_fernet() -> Fernet:
    """Derive a Fernet key from the app SECRET_KEY."""
    secret = current_app.config["SECRET_KEY"].encode()
    key = base64.urlsafe_b64encode(hashlib.sha256(secret).digest())
    return Fernet(key)


class AppSetting(db.Model):
    """Encrypted application settings stored in the database."""

    __tablename__ = "app_settings"

    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(100), unique=True, nullable=False, index=True)
    encrypted_value = db.Column(db.Text, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    updated_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)

    @classmethod
    def get(cls, key: str, default: str | None = None, *, strict: bool = False) -> str | None:
        """Retrieve and decrypt a setting value."""
        setting = cls.query.filter_by(key=key).first()
        if setting is None:
            return default
        try:
            fernet = _get_fernet()
            return fernet.decrypt(setting.encrypted_value.encode()).decode()
        except Exception:
            if strict:
                raise
            return default

    @classmethod
    def registration_state(cls) -> str:
        try:
            value = cls.get("registration_enabled", "true", strict=True)
        except (InvalidToken, UnicodeError, ValueError):
            current_app.logger.exception("Public registration setting is unreadable; registration is disabled.")
            return "unavailable"
        if value not in ("true", "false"):
            current_app.logger.error("Invalid public registration setting; registration is disabled.")
            return "unavailable"
        return value

    @classmethod
    def set(cls, key: str, value: str, user_id: int | None = None) -> None:
        """Encrypt and store a setting value."""
        fernet = _get_fernet()
        encrypted = fernet.encrypt(value.encode()).decode()

        setting = cls.query.filter_by(key=key).first()
        if setting:
            setting.encrypted_value = encrypted
            setting.updated_by = user_id
        else:
            setting = cls(key=key, encrypted_value=encrypted, updated_by=user_id)
            db.session.add(setting)
        db.session.commit()

    @classmethod
    def delete(cls, key: str) -> bool:
        """Remove a setting."""
        setting = cls.query.filter_by(key=key).first()
        if setting:
            db.session.delete(setting)
            db.session.commit()
            return True
        return False

    def __repr__(self) -> str:
        return f"<AppSetting {self.key}>"
