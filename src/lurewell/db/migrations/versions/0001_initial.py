"""Initial schema."""

import sqlalchemy as sa
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None

TIME = sa.DateTime(timezone=True)


def _pk() -> sa.Column[int]:
    return sa.Column("id", sa.Integer, primary_key=True)


def _col(name: str, kind: object, nullable: bool = False) -> sa.Column[object]:
    return sa.Column(name, kind, nullable=nullable)  # type: ignore[arg-type]


def upgrade() -> None:
    op.create_table(
        "events",
        _pk(),
        sa.Column("event_id", sa.String(64), nullable=False, unique=True),
        _col("timestamp", TIME),
        _col("type", sa.String(32)),
        _col("service", sa.String(32)),
        _col("session_id", sa.String(64)),
        _col("source_ip", sa.String(64)),
        _col("source_port", sa.Integer),
        _col("details", sa.JSON),
    )
    for name in ("timestamp", "type", "service", "source_ip"):
        op.create_index(f"ix_events_{name}", "events", [name])
    op.create_table(
        "alerts",
        _pk(),
        _col("timestamp", TIME),
        _col("rule_id", sa.String(64)),
        _col("severity", sa.String(8)),
        _col("description", sa.String(200)),
        _col("source", sa.String(64)),
        _col("event_id", sa.String(64)),
        _col("acknowledged_by", sa.String(64), nullable=True),
        sa.UniqueConstraint("rule_id", "event_id"),
    )
    for name in ("timestamp", "severity", "source"):
        op.create_index(f"ix_alerts_{name}", "alerts", [name])
    op.create_table(
        "users",
        _pk(),
        sa.Column("username", sa.String(64), nullable=False, unique=True),
        _col("password_hash", sa.Text),
        _col("role", sa.String(8)),
        _col("active", sa.Boolean),
    )
    op.create_table(
        "sessions",
        sa.Column("token_hash", sa.String(64), primary_key=True),
        sa.Column(
            "user_id", sa.Integer, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False
        ),
        _col("csrf", sa.String(64)),
        _col("last_seen", TIME),
        _col("expires", TIME),
    )
    op.create_index("ix_sessions_user_id", "sessions", ["user_id"])
    op.create_table(
        "audit_log",
        _pk(),
        _col("timestamp", TIME),
        _col("actor", sa.String(64)),
        _col("action", sa.String(64)),
        _col("detail", sa.Text),
        _col("ip", sa.String(64)),
    )
    op.create_index("ix_audit_log_timestamp", "audit_log", ["timestamp"])
    op.create_table(
        "settings",
        sa.Column("key", sa.String(64), primary_key=True),
        _col("value", sa.JSON),
    )


def downgrade() -> None:
    for table in ("settings", "audit_log", "sessions", "users", "alerts", "events"):
        op.drop_table(table)
