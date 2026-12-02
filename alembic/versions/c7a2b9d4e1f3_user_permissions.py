"""add users.permissions (RBAC flag overrides)

Revision ID: c7a2b9d4e1f3
Revises: b2c4d6e8f0a1
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "c7a2b9d4e1f3"
down_revision: str | Sequence[str] | None = "b2c4d6e8f0a1"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("permissions", sa.Text(), nullable=False, server_default="{}"))


def downgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.drop_column("permissions")
