"""Add project membership and revoke pre-project API tokens."""

from alembic import op
import sqlalchemy as sa

revision = "f8a9b0c1d2e3"
down_revision = "e7f8a9b0c1d2"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "projects",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("owner_id", sa.Integer, sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", sa.DateTime, nullable=False),
    )
    op.create_table(
        "project_memberships",
        sa.Column("project_id", sa.String(36), sa.ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("user_id", sa.Integer, sa.ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("role", sa.String(20), nullable=False),
        sa.CheckConstraint("role IN ('owner', 'analyst', 'viewer')", name="ck_project_membership_role"),
    )
    op.create_table(
        "aws_accounts",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("account_id", sa.String(12), nullable=False),
        sa.Column("region", sa.String(32), nullable=False),
        sa.Column("role_arn", sa.String(2048), nullable=False),
        sa.Column("external_id", sa.String(1224)),
        sa.Column("enabled", sa.Boolean, nullable=False),
        sa.UniqueConstraint("account_id", "region", name="uq_aws_account_region"),
    )
    op.create_table(
        "aws_resource_grants",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("project_id", sa.String(36), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("aws_account_id", sa.String(36), sa.ForeignKey("aws_accounts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("resource_type", sa.String(64), nullable=False),
        sa.Column("resource_id", sa.String(1024), nullable=False),
        sa.UniqueConstraint("project_id", "aws_account_id", "resource_type", "resource_id",
                            name="uq_aws_resource_grant"),
    )
    with op.batch_alter_table("scans") as batch:
        batch.add_column(sa.Column("project_id", sa.String(36), nullable=True))
        batch.create_foreign_key("fk_scans_project_id", "projects", ["project_id"], ["id"])
        batch.create_index("ix_scans_project_id", ["project_id"])
    with op.batch_alter_table("api_tokens") as batch:
        batch.add_column(sa.Column("project_id", sa.String(36), nullable=True))
        batch.create_foreign_key("fk_api_tokens_project_id", "projects", ["project_id"], ["id"], ondelete="CASCADE")
        batch.create_index("ix_api_tokens_project_id", ["project_id"])
    with op.batch_alter_table("inspector_syncs") as batch:
        batch.add_column(sa.Column("aws_account_id", sa.String(36), nullable=True))
        batch.create_foreign_key("fk_inspector_syncs_aws_account_id", "aws_accounts", ["aws_account_id"], ["id"])
        batch.create_index("ix_inspector_syncs_aws_account_id", ["aws_account_id"])
    op.execute("DELETE FROM api_tokens")
    op.execute("UPDATE users SET role = 'workspace_owner' WHERE role = 'viewer'")


def downgrade():
    # Revoked tokens cannot be recovered.
    op.execute("UPDATE users SET role = 'viewer' WHERE role = 'workspace_owner'")
    with op.batch_alter_table("inspector_syncs") as batch:
        batch.drop_index("ix_inspector_syncs_aws_account_id")
        batch.drop_constraint("fk_inspector_syncs_aws_account_id", type_="foreignkey")
        batch.drop_column("aws_account_id")
    with op.batch_alter_table("api_tokens") as batch:
        batch.drop_index("ix_api_tokens_project_id")
        batch.drop_constraint("fk_api_tokens_project_id", type_="foreignkey")
        batch.drop_column("project_id")
    with op.batch_alter_table("scans") as batch:
        batch.drop_index("ix_scans_project_id")
        batch.drop_constraint("fk_scans_project_id", type_="foreignkey")
        batch.drop_column("project_id")
    op.drop_table("aws_resource_grants")
    op.drop_table("aws_accounts")
    op.drop_table("project_memberships")
    op.drop_table("projects")
