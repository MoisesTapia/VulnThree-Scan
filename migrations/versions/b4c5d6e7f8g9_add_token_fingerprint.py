"""add_token_fingerprint

Revision ID: b4c5d6e7f8g9
Revises: a3b4c5d6e7f8
Create Date: 2026-06-09 09:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = 'b4c5d6e7f8g9'
down_revision = 'a3b4c5d6e7f8'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('api_tokens', sa.Column('token_fingerprint', sa.String(length=8), nullable=True))
    op.create_index(op.f('ix_api_tokens_token_fingerprint'), 'api_tokens', ['token_fingerprint'], unique=False)


def downgrade():
    op.drop_index(op.f('ix_api_tokens_token_fingerprint'), table_name='api_tokens')
    op.drop_column('api_tokens', 'token_fingerprint')
