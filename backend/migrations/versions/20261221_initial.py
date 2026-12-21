"""Initial SentinelX schema

Revision ID: 20261221_initial
Revises:
"""
from alembic import op
import sqlalchemy as sa

revision = "20261221_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "servers",
        sa.Column("id", sa.String(), primary_key=True),
        sa.Column("agent_id", sa.String(), nullable=False),
        sa.Column("hostname", sa.String(), nullable=False),
        sa.Column("os", sa.String()),
        sa.Column("kernel", sa.String()),
        sa.Column("ip", sa.String()),
        sa.Column("agent_version", sa.String()),
        sa.Column("criticality", sa.String(), nullable=False),
        sa.Column("last_heartbeat", sa.DateTime()),
        sa.Column("last_event", sa.DateTime()),
        sa.Column("inventory", sa.JSON()),
    )
    op.create_index("ix_servers_agent_id", "servers", ["agent_id"], unique=True)
