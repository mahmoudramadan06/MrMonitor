"""digests table (stored morning digests)

Revision ID: e4f6a8b0c2d3
Revises: d3e5f7a9b1c2
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "e4f6a8b0c2d3"
down_revision: str | Sequence[str] | None = "d3e5f7a9b1c2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "digests",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("local_date", sa.String(10), nullable=False, unique=True),
        sa.Column("period_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("period_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("delayed", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("all_clear", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("body", sa.Text, nullable=False),
        sa.Column("delivery", sa.Text, nullable=False, server_default="{}"),
    )


def downgrade() -> None:
    op.drop_table("digests")
