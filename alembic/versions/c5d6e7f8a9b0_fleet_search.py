"""Searchable software table and saved searches (spec 20.3, phase 9, proposal P7)."""
from __future__ import annotations

from typing import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "c5d6e7f8a9b0"
down_revision: str | Sequence[str] | None = "b4c5d6e7f8a9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "device_software",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("device_id", sa.String(length=36), nullable=False),
        sa.Column("name", sa.String(length=256), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=True),
        sa.Column("publisher", sa.String(length=256), nullable=True),
    )
    op.create_index("ix_device_software_device_id", "device_software", ["device_id"])
    op.create_index("ix_device_software_name", "device_software", ["name"])
    op.create_table(
        "saved_searches",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("name", sa.String(length=96), nullable=False),
        sa.Column("owner", sa.String(length=64), nullable=False),
        sa.Column("filter_json", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_saved_searches_owner", "saved_searches", ["owner"])
    # Fill the new table from the newest snapshot of each device.
    conn = op.get_bind()
    rows = conn.execute(sa.text(
        "SELECT device_id, software FROM inventory_snapshots WHERE id IN "
        "(SELECT MAX(id) FROM inventory_snapshots GROUP BY device_id)")).all()
    import json
    for device_id, software in rows:
        items = json.loads(software) if isinstance(software, str) else (software or [])
        seen = set()
        for it in items:
            if not isinstance(it, dict) or not it.get("name"):
                continue
            key = (str(it["name"]).lower(), str(it.get("version") or ""))
            if key in seen:
                continue
            seen.add(key)
            conn.execute(sa.text("INSERT INTO device_software (device_id, name, version, publisher) "
                                 "VALUES (:d, :n, :v, :p)"),
                         {"d": device_id, "n": str(it["name"])[:256],
                          "v": (str(it.get("version"))[:64] if it.get("version") else None),
                          "p": (str(it.get("publisher"))[:256] if it.get("publisher") else None)})


def downgrade() -> None:
    op.drop_index("ix_saved_searches_owner", table_name="saved_searches")
    op.drop_table("saved_searches")
    op.drop_index("ix_device_software_name", table_name="device_software")
    op.drop_index("ix_device_software_device_id", table_name="device_software")
    op.drop_table("device_software")
