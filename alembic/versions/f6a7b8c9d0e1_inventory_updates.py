"""inventory + updates snapshot tables (Phase 6)

Revision ID: f6a7b8c9d0e1
Revises: e4f6a8b0c2d3
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "f6a7b8c9d0e1"
down_revision: str | Sequence[str] | None = "e4f6a8b0c2d3"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "inventory_snapshots",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("device_id", sa.String(36), nullable=False, index=True),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("content_hash", sa.String(32), nullable=False),
        sa.Column("hardware", sa.JSON, nullable=True),
        sa.Column("software", sa.JSON, nullable=True),
        sa.Column("software_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("overflow", sa.Integer, nullable=False, server_default="0"),
        sa.Column("skipped_update_entries", sa.Integer, nullable=False, server_default="0"),
    )
    op.create_table(
        "updates_snapshots",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("device_id", sa.String(36), nullable=False, index=True),
        sa.Column("collected_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("content_hash", sa.String(32), nullable=False),
        sa.Column("pending_count", sa.Integer, nullable=False, server_default="0"),
        sa.Column("updates", sa.JSON, nullable=True),
        sa.Column("management", sa.JSON, nullable=True),
        sa.Column("overflow", sa.Integer, nullable=False, server_default="0"),
        sa.Column("search_duration_s", sa.Float, nullable=True),
    )


def downgrade() -> None:
    op.drop_table("updates_snapshots")
    op.drop_table("inventory_snapshots")
