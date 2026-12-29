"""Add source coverage to scans.

Revision ID: c5d6e7f8g9h0
Revises: b4c5d6e7f8g9
"""
from alembic import op
import sqlalchemy as sa

revision = "c5d6e7f8g9h0"
down_revision = "b4c5d6e7f8g9"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("scans", sa.Column("coverage", sa.JSON(), nullable=True))


def downgrade():
    op.drop_column("scans", "coverage")
