"""Store engine verdicts on investigations and case references on incidents.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Old rows were made by the playbook runner, which the engine replaces.
    op.execute("UPDATE investigations SET mode = 'engine' WHERE mode = 'playbook'")
    # Batch mode lets SQLite alter tables by rebuilding them; PostgreSQL alters in place.
    with op.batch_alter_table("investigations") as batch:
        batch.add_column(
            sa.Column("open_case", sa.Boolean(), nullable=False, server_default=sa.false())
        )
        batch.add_column(sa.Column("verdict", sa.String(16), nullable=True))
        batch.add_column(sa.Column("severity", sa.String(16), nullable=True))
        batch.add_column(sa.Column("score", sa.Integer(), nullable=True))
        batch.add_column(sa.Column("case_ref", sa.String(32), nullable=True))
        batch.create_index("ix_investigations_verdict", ["verdict"])
    with op.batch_alter_table("incidents") as batch:
        batch.add_column(sa.Column("case_ref", sa.String(32), nullable=True))
        batch.create_unique_constraint("uq_incidents_case_ref", ["case_ref"])


def downgrade() -> None:
    with op.batch_alter_table("incidents") as batch:
        batch.drop_constraint("uq_incidents_case_ref", type_="unique")
        batch.drop_column("case_ref")
    with op.batch_alter_table("investigations") as batch:
        batch.drop_index("ix_investigations_verdict")
        batch.drop_column("case_ref")
        batch.drop_column("score")
        batch.drop_column("severity")
        batch.drop_column("verdict")
        batch.drop_column("open_case")
