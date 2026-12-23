"""``lurewell-admin``: initialise the database and manage accounts."""

import argparse
import getpass
import sys

from sqlalchemy import select

from ..db import repository
from ..db.database import make_sessions, upgrade
from ..db.models import UserRow
from . import auth, services
from .config import WebSettings


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Lurewell administration")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init-db", help="create or migrate the database")
    for name in ("create-user", "set-password"):
        sub = commands.add_parser(name)
        sub.add_argument("username")
        sub.add_argument("--password-stdin", action="store_true")
        if name == "create-user":
            sub.add_argument("--role", type=auth.Role, choices=list(auth.Role), default="viewer")
    args = parser.parse_args(argv)
    url = WebSettings().database_url.get_secret_value()
    if args.command == "init-db":
        upgrade(url)
        print("Database is up to date.")
        return
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Repeat password: "):
            raise SystemExit("Passwords do not match")
    try:
        with make_sessions(url).begin() as db:
            if args.command == "create-user":
                services.create_user(db, args.username, password, args.role)
            else:
                user = db.scalar(select(UserRow).where(UserRow.username == args.username))
                if user is None:
                    raise ValueError("no such user")
                user.password_hash = auth.hash_password(password)
                auth.end_sessions(db, user.id)
            repository.audit(db, "cli", args.command, args.username)
    except ValueError as error:
        raise SystemExit(str(error)) from error
    print("Done.")
