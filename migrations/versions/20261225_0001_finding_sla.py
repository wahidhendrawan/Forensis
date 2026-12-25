"""Add the finding due date used for SLA tracking.

Revision ID: 20261225_0001
Revises: 20261224_0001
Create Date: 2026-12-25
"""

from alembic import op
import sqlalchemy as sa


revision = "20261225_0001"
down_revision = "20261224_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("finding") as batch:
        batch.add_column(sa.Column("due_at", sa.DateTime(), nullable=True))
        batch.create_index("ix_finding_due_at", ["due_at"])


def downgrade() -> None:
    with op.batch_alter_table("finding") as batch:
        batch.drop_index("ix_finding_due_at")
        batch.drop_column("due_at")
