"""Add optional project context and manually assigned criticality."""

from alembic import op
import sqlalchemy as sa

revision = "3d4e5f6a7b8c"
down_revision = "2c3d4e5f6a7b"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("projects", sa.Column("description", sa.Text(), nullable=True))
    op.add_column("projects", sa.Column(
        "criticality", sa.String(20),
        sa.CheckConstraint("criticality IS NULL OR criticality IN ('critical', 'high', 'medium', 'low')",
                           name="ck_project_criticality"),
        nullable=True,
    ))


def downgrade():
    with op.batch_alter_table("projects") as batch:
        batch.drop_constraint("ck_project_criticality", type_="check")
        batch.drop_column("criticality")
        batch.drop_column("description")
