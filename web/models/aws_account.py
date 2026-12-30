"""AWS account connections and explicit project resource grants."""

import uuid

from web.extensions import db


class AWSAccount(db.Model):
    __tablename__ = "aws_accounts"
    __table_args__ = (db.UniqueConstraint("account_id", "region", name="uq_aws_account_region"),)

    id = db.Column(db.String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    account_id = db.Column(db.String(12), nullable=False)
    region = db.Column(db.String(32), nullable=False)
    role_arn = db.Column(db.String(2048), nullable=False)
    external_id = db.Column(db.String(1224), nullable=True)
    enabled = db.Column(db.Boolean, nullable=False, default=True)


class AWSResourceGrant(db.Model):
    __tablename__ = "aws_resource_grants"
    __table_args__ = (db.UniqueConstraint("project_id", "aws_account_id", "resource_type", "resource_id",
                                          name="uq_aws_resource_grant"),)

    id = db.Column(db.Integer, primary_key=True)
    project_id = db.Column(db.String(36), db.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    aws_account_id = db.Column(db.String(36), db.ForeignKey("aws_accounts.id", ondelete="CASCADE"), nullable=False)
    resource_type = db.Column(db.String(64), nullable=False)
    resource_id = db.Column(db.String(1024), nullable=False)
    account = db.relationship("AWSAccount")
