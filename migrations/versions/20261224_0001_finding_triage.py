"""Add finding triage lifecycle fields (status, assignee, remediation, notes).

Revision ID: 20261224_0001
Revises: 20260802_0001
Create Date: 2026-12-24
"""

from alembic import op
import sqlalchemy as sa


revision = "20261224_0001"
down_revision = "20260802_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("finding") as batch:
        batch.add_column(
            sa.Column(
                "status",
                sa.String(length=32),
                nullable=False,
                server_default="open",
            )
        )
        batch.add_column(sa.Column("assignee", sa.String(length=255), nullable=True))
        batch.add_column(sa.Column("remediation", sa.Text(), nullable=True))
        batch.add_column(sa.Column("triage_note", sa.Text(), nullable=True))
        batch.add_column(sa.Column("triaged_at", sa.DateTime(), nullable=True))
        batch.add_column(sa.Column("triaged_by", sa.String(length=150), nullable=True))
        batch.add_column(sa.Column("updated_at", sa.DateTime(), nullable=True))
        batch.create_index("ix_finding_status", ["status"])
        batch.create_index("ix_finding_assignee", ["assignee"])

    # Findings created before this migration are untriaged.
    op.execute(sa.text("UPDATE finding SET status = 'open' WHERE status IS NULL"))


def downgrade() -> None:
    with op.batch_alter_table("finding") as batch:
        batch.drop_index("ix_finding_assignee")
        batch.drop_index("ix_finding_status")
        batch.drop_column("updated_at")
        batch.drop_column("triaged_by")
        batch.drop_column("triaged_at")
        batch.drop_column("triage_note")
        batch.drop_column("remediation")
        batch.drop_column("assignee")
        batch.drop_column("status")
