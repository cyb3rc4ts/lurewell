"""Engine creation and schema migration."""

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

SessionFactory = sessionmaker[Session]


def make_engine(url: str) -> Engine:
    # A server set to SQL_ASCII would otherwise hand back bytes.
    options = {"client_encoding": "utf8"} if url.startswith("postgresql") else {}
    engine = create_engine(url, pool_pre_ping=True, hide_parameters=True, connect_args=options)
    if engine.dialect.name == "sqlite":

        @event.listens_for(engine, "connect")
        def _foreign_keys(connection, record):  # type: ignore[no-untyped-def]
            connection.execute("PRAGMA foreign_keys=ON")

    return engine


def make_sessions(url: str) -> SessionFactory:
    return sessionmaker(make_engine(url), expire_on_commit=False)


def alembic_config(url: str) -> Config:
    config = Config()
    config.set_main_option("script_location", str(Path(__file__).parent / "migrations"))
    config.attributes["url"] = url  # not via the ini parser: "%" in passwords is safe
    return config


def upgrade(url: str) -> None:
    command.upgrade(alembic_config(url), "head")
