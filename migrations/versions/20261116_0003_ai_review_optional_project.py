"""AI suggestions may be installation-wide (research), so ai_reviews.project_id becomes nullable

Revision ID: 0003
Revises: 0002
"""

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("ai_reviews") as batch:
        batch.alter_column("project_id", existing_type=sa.Uuid(), nullable=True)


def downgrade() -> None:
    op.execute("DELETE FROM ai_reviews WHERE project_id IS NULL")
    with op.batch_alter_table("ai_reviews") as batch:
        batch.alter_column("project_id", existing_type=sa.Uuid(), nullable=False)
