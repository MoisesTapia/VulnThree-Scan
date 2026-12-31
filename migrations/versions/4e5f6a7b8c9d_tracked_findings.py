"""Persist project-specific vulnerability watches and their scheduled scans."""

from alembic import op
import sqlalchemy as sa

revision = "4e5f6a7b8c9d"
down_revision = "3d4e5f6a7b8c"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("projects", sa.Column(
        "monitoring_interval_hours", sa.Integer(),
        sa.CheckConstraint("monitoring_interval_hours IS NULL OR monitoring_interval_hours BETWEEN 1 AND 720",
                           name="ck_project_monitoring_interval"), nullable=True,
    ))
    op.create_table(
        "tracked_findings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("project_id", sa.String(36), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("created_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("ecosystem", sa.String(20), nullable=False),
        sa.Column("package_name", sa.String(200), nullable=False),
        sa.Column("package_version", sa.String(50), nullable=False),
        sa.Column("scope", sa.String(20), nullable=True),
        sa.Column("source", sa.String(20), nullable=False),
        sa.Column("vuln_id", sa.String(100), nullable=False),
        sa.Column("initial_scan_id", sa.Integer(), nullable=False),
        sa.Column("initial_severity", sa.String(20), nullable=True),
        sa.Column("initial_cvss", sa.Numeric(3, 1), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("last_scheduled_at", sa.DateTime(), nullable=True),
        sa.UniqueConstraint("project_id", "ecosystem", "package_name", "package_version",
                            "source", "vuln_id", name="uq_tracked_finding_identity"),
    )
    op.create_index("ix_tracked_findings_project_id", "tracked_findings", ["project_id"])
    op.create_table(
        "tracking_checks",
        sa.Column("scan_id", sa.Integer(), sa.ForeignKey("scans.id", ondelete="CASCADE"), primary_key=True),
        sa.Column("tracked_finding_id", sa.Integer(),
                  sa.ForeignKey("tracked_findings.id", ondelete="CASCADE"), nullable=False),
    )
    op.create_index("ix_tracking_checks_tracked_finding_id", "tracking_checks", ["tracked_finding_id"])


def downgrade():
    op.drop_index("ix_tracking_checks_tracked_finding_id", table_name="tracking_checks")
    op.drop_table("tracking_checks")
    op.drop_index("ix_tracked_findings_project_id", table_name="tracked_findings")
    op.drop_table("tracked_findings")
    op.drop_column("projects", "monitoring_interval_hours")
