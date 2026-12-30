"""Add user administration state and activity records."""

from alembic import op
import sqlalchemy as sa

revision = "1b2c3d4e5f6a"
down_revision = "0a1b2c3d4e5f"
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("disabled", sa.Boolean(), nullable=False, server_default=sa.false()))
        batch.add_column(sa.Column("security_version", sa.Integer(), nullable=False, server_default="0"))
    op.create_table(
        "user_activity",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("actor_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("subject_id", sa.Integer(), sa.ForeignKey("users.id"), nullable=True),
        sa.Column("action", sa.String(100), nullable=False),
        sa.Column("success", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_user_activity_actor_id", "user_activity", ["actor_id"])
    op.create_index("ix_user_activity_subject_id", "user_activity", ["subject_id"])
    op.create_index("ix_user_activity_created_at", "user_activity", ["created_at"])


def downgrade():
    op.drop_index("ix_user_activity_created_at", table_name="user_activity")
    op.drop_index("ix_user_activity_subject_id", table_name="user_activity")
    op.drop_index("ix_user_activity_actor_id", table_name="user_activity")
    op.drop_table("user_activity")
    with op.batch_alter_table("users") as batch:
        batch.drop_column("security_version")
        batch.drop_column("disabled")
