"""Security posture score history (spec 20.2, phase 9, proposal P5)."""
from __future__ import annotations

from typing import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "b4c5d6e7f8a9"
down_revision: str | Sequence[str] | None = "a3b4c5d6e7f8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "posture_scores",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("device_id", sa.String(length=36), nullable=False),
        sa.Column("computed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("score", sa.Float(), nullable=True),
        sa.Column("coverage", sa.Float(), nullable=False, server_default="0"),
        sa.Column("categories", sa.JSON(), nullable=True),
        sa.Column("checks", sa.JSON(), nullable=True),
        sa.Column("deductions", sa.JSON(), nullable=True),
    )
    op.create_index("ix_posture_scores_device_id", "posture_scores", ["device_id"])
    op.create_index("ix_posture_scores_computed_at", "posture_scores", ["computed_at"])


def downgrade() -> None:
    op.drop_index("ix_posture_scores_computed_at", table_name="posture_scores")
    op.drop_index("ix_posture_scores_device_id", table_name="posture_scores")
    op.drop_table("posture_scores")
