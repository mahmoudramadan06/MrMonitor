"""Network neighbors for unknown-device detection (phase 10, proposal P8). Additive."""
from __future__ import annotations

from typing import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "d7e8f9a0b1c2"
down_revision: str | Sequence[str] | None = "c5d6e7f8a9b0"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "network_neighbors",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("mac", sa.String(length=17), nullable=False, unique=True),
        sa.Column("ip", sa.String(length=45), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_sighting", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sightings", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("seen_by_device", sa.String(length=36), nullable=True),
        sa.Column("enrolled_device_id", sa.String(length=36), nullable=True),
    )


def downgrade() -> None:
    op.drop_table("network_neighbors")
