"""Add rule drafts for YARA/Sigma proposals attached to a case.

Revision ID: 20261225_0002
Revises: 20261225_0001
Create Date: 2026-12-25
"""

from alembic import op
import sqlalchemy as sa


revision = "20261225_0002"
down_revision = "20261225_0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "rule_draft",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False, server_default="default"),
        sa.Column("case_id", sa.Integer(), nullable=True),
        sa.Column("analysis_job_id", sa.Integer(), nullable=True),
        sa.Column("finding_id", sa.Integer(), nullable=True),
        sa.Column("rule_engine", sa.String(length=32), nullable=False),
        sa.Column("rule_id", sa.String(length=255), nullable=True),
        sa.Column("rule_name", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("rule_content", sa.Text(), nullable=False),
        sa.Column("level", sa.String(length=32), nullable=True),
        sa.Column("tags_json", sa.Text(), nullable=True),
        sa.Column("metadata_json", sa.Text(), nullable=True),
        sa.Column("validation_status", sa.String(length=32), nullable=False, server_default="not_checked"),
        sa.Column("validation_error", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(["case_id"], ["dfir_case.id"]),
        sa.ForeignKeyConstraint(["analysis_job_id"], ["analysis_job.id"]),
        sa.ForeignKeyConstraint(["finding_id"], ["finding.id"]),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_rule_draft_tenant_id", "rule_draft", ["tenant_id"])
    op.create_index("ix_rule_draft_case_id", "rule_draft", ["case_id"])
    op.create_index("ix_rule_draft_analysis_job_id", "rule_draft", ["analysis_job_id"])
    op.create_index("ix_rule_draft_finding_id", "rule_draft", ["finding_id"])
    op.create_index("ix_rule_draft_rule_engine", "rule_draft", ["rule_engine"])
    op.create_index("ix_rule_draft_rule_id", "rule_draft", ["rule_id"])
    op.create_index("ix_rule_draft_created_at", "rule_draft", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_rule_draft_created_at", table_name="rule_draft")
    op.drop_index("ix_rule_draft_rule_id", table_name="rule_draft")
    op.drop_index("ix_rule_draft_rule_engine", table_name="rule_draft")
    op.drop_index("ix_rule_draft_finding_id", table_name="rule_draft")
    op.drop_index("ix_rule_draft_analysis_job_id", table_name="rule_draft")
    op.drop_index("ix_rule_draft_case_id", table_name="rule_draft")
    op.drop_index("ix_rule_draft_tenant_id", table_name="rule_draft")
    op.drop_table("rule_draft")
