"""AI usage: record whether usage and cost were reported, estimated or unknown

Revision ID: 0004
Revises: 0003
"""

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("ai_usage_records") as batch:
        batch.add_column(sa.Column("usage_status", sa.String(20), nullable=False, server_default="unavailable"))
        batch.add_column(sa.Column("cost_status", sa.String(20), nullable=False, server_default="unknown"))
        batch.alter_column("cost_usd", existing_type=sa.Float(), nullable=True)
    # Earlier rows stored 0.0 for "no price configured". Only a positive value was ever an estimate.
    op.execute("UPDATE ai_usage_records SET usage_status = 'reported' WHERE input_tokens > 0 OR output_tokens > 0")
    op.execute("UPDATE ai_usage_records SET cost_status = 'estimated' WHERE cost_usd > 0")
    op.execute("UPDATE ai_usage_records SET cost_usd = NULL WHERE cost_status = 'unknown'")


def downgrade() -> None:
    op.execute("UPDATE ai_usage_records SET cost_usd = 0 WHERE cost_usd IS NULL")
    with op.batch_alter_table("ai_usage_records") as batch:
        batch.alter_column("cost_usd", existing_type=sa.Float(), nullable=False)
        batch.drop_column("cost_status")
        batch.drop_column("usage_status")
