"""Add AWS Inspector synchronization snapshots.

Revision ID: d6e7f8a9b0c1
Revises: c5d6e7f8g9h0
"""
from alembic import op
import sqlalchemy as sa

revision = "d6e7f8a9b0c1"
down_revision = "c5d6e7f8g9h0"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "inspector_syncs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("account_id", sa.String(length=12), nullable=False),
        sa.Column("region", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False),
        sa.Column("requested_by", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=True),
        sa.Column("completed_at", sa.DateTime(), nullable=True),
        sa.Column("findings", sa.JSON(), nullable=True),
        sa.Column("coverage", sa.JSON(), nullable=True),
        sa.Column("errors", sa.JSON(), nullable=True),
    )
    op.create_index("ix_inspector_syncs_account_region_created", "inspector_syncs", ["account_id", "region", "created_at"])


def downgrade():
    op.drop_index("ix_inspector_syncs_account_region_created", table_name="inspector_syncs")
    op.drop_table("inspector_syncs")
