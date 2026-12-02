"""5-minute metric rollups (kept after raw rows are pruned)."""
from __future__ import annotations

from typing import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "b7c8d9e0f1a2"
down_revision: str | Sequence[str] | None = "a1b2c3d4e5f7"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "metrics_rollup_5m",
        sa.Column("id", sa.Integer, primary_key=True),
        sa.Column("device_id", sa.String(36), nullable=False),
        sa.Column("bucket", sa.DateTime(timezone=True), nullable=False),
        sa.Column("samples", sa.Integer, nullable=False, server_default="0"),
        sa.Column("cpu_avg", sa.Float), sa.Column("cpu_max", sa.Float),
        sa.Column("ram_avg", sa.Float), sa.Column("ram_max", sa.Float),
        sa.Column("disk_max", sa.Float),
        sa.Column("net_rx_avg", sa.Float), sa.Column("net_tx_avg", sa.Float),
        sa.UniqueConstraint("device_id", "bucket", name="uq_rollup_device_bucket"),
    )
    op.create_index("ix_metrics_rollup_5m_device_id", "metrics_rollup_5m", ["device_id"])
    op.create_index("ix_metrics_rollup_5m_bucket", "metrics_rollup_5m", ["bucket"])


def downgrade() -> None:
    op.drop_table("metrics_rollup_5m")
