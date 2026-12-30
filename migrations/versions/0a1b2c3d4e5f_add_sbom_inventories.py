"""Add project SBOM inventories and scan provenance."""

from alembic import op
import sqlalchemy as sa

revision = "0a1b2c3d4e5f"
down_revision = "f8a9b0c1d2e3"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "sbom_inventories",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("project_id", sa.String(36), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False),
        sa.Column("format", sa.String(32), nullable=False),
        sa.Column("version", sa.String(20), nullable=False),
        sa.Column("components", sa.JSON, nullable=False),
        sa.Column("requirements", sa.Text, nullable=False),
        sa.Column("skipped", sa.Integer, nullable=False),
        sa.Column("created_at", sa.DateTime, nullable=False),
    )
    op.create_index("ix_sbom_inventories_project_id", "sbom_inventories", ["project_id"])
    with op.batch_alter_table("scans") as batch:
        batch.add_column(sa.Column("sbom_id", sa.Integer, nullable=True))
        batch.create_foreign_key("fk_scans_sbom_id", "sbom_inventories", ["sbom_id"], ["id"])
        batch.create_index("ix_scans_sbom_id", ["sbom_id"])


def downgrade():
    with op.batch_alter_table("scans") as batch:
        batch.drop_index("ix_scans_sbom_id")
        batch.drop_constraint("fk_scans_sbom_id", type_="foreignkey")
        batch.drop_column("sbom_id")
    op.drop_index("ix_sbom_inventories_project_id", table_name="sbom_inventories")
    op.drop_table("sbom_inventories")
