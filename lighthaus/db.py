"""SQLite connection, WAL setup and schema migrations."""

from __future__ import annotations

import contextlib
import os
import re
import sqlite3
from pathlib import Path

MIGRATIONS_DIR = Path(__file__).resolve().parent / "migrations"
_MIGRATION_FILE_RE = re.compile(r"^(\d+)(?:_.*)?\.sql$")


class DatabaseError(RuntimeError):
    """Raised when the Lighthaus database cannot be prepared or migrated."""


def list_migrations(migrations_dir: Path | None = None) -> list[tuple[int, Path]]:
    directory = MIGRATIONS_DIR if migrations_dir is None else migrations_dir
    entries: list[tuple[int, Path]] = []
    if not directory.is_dir():
        raise DatabaseError("Migrations directory is missing.")
    for path in sorted(directory.iterdir()):
        if not path.is_file():
            continue
        match = _MIGRATION_FILE_RE.match(path.name)
        if not match:
            continue
        entries.append((int(match.group(1)), path))
    entries.sort(key=lambda item: item[0])
    versions = [version for version, _ in entries]
    if len(versions) != len(set(versions)):
        raise DatabaseError("Duplicate migration version.")
    return entries


def open_connection(path: str | os.PathLike[str]) -> sqlite3.Connection:
    target = os.fspath(path)
    if target != ":memory:":
        parent = os.path.dirname(os.path.abspath(target))
        os.makedirs(parent, exist_ok=True)
    connection = sqlite3.connect(target, timeout=5.0, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA busy_timeout = 5000")
    if target != ":memory:":
        connection.execute("PRAGMA synchronous = NORMAL")
    return connection


def _split_statements(script: str) -> list[str]:
    statements: list[str] = []
    buffer = ""
    for line in script.splitlines(keepends=True):
        buffer += line
        if sqlite3.complete_statement(buffer):
            statement = buffer.strip()
            if statement:
                statements.append(statement)
            buffer = ""
    remainder = buffer.strip()
    if remainder and not all(
        not chunk.strip() or chunk.strip().startswith("--")
        for chunk in remainder.splitlines()
    ):
        raise DatabaseError("Migration contains an incomplete SQL statement.")
    return statements


def migrate(connection: sqlite3.Connection, migrations_dir: Path | None = None) -> list[int]:
    """Apply every pending migration in order; returns versions applied."""

    entries = list_migrations(migrations_dir)
    if connection.execute("PRAGMA database_list").fetchone()[2] != "":
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA synchronous = NORMAL")
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
          version INTEGER NOT NULL PRIMARY KEY,
          applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
        )
        """
    )
    applied = {
        row[0]
        for row in connection.execute("SELECT version FROM schema_migrations").fetchall()
    }
    newly_applied: list[int] = []
    for version, path in entries:
        if version in applied:
            continue
        statements = _split_statements(path.read_text(encoding="utf-8"))
        connection.execute("BEGIN IMMEDIATE")
        try:
            for statement in statements:
                connection.execute(statement)
            connection.execute(
                "INSERT INTO schema_migrations (version) VALUES (?)", (version,)
            )
            connection.execute("COMMIT")
        except Exception:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
        newly_applied.append(version)
    return newly_applied


@contextlib.contextmanager
def transaction(connection: sqlite3.Connection):
    """BEGIN IMMEDIATE transaction context manager."""

    connection.execute("BEGIN IMMEDIATE")
    try:
        yield connection
    except BaseException:
        connection.execute("ROLLBACK")
        raise
    else:
        connection.execute("COMMIT")


class Database:
    """Small connection factory bound to one SQLite file."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = os.fspath(path)
        self._memory_connection: sqlite3.Connection | None = None

    def connect(self) -> sqlite3.Connection:
        if self.path == ":memory:":
            if self._memory_connection is None:
                self._memory_connection = open_connection(self.path)
            return self._memory_connection
        return open_connection(self.path)

    def migrate(self, migrations_dir: Path | None = None) -> list[int]:
        connection = self.connect()
        try:
            return migrate(connection, migrations_dir)
        finally:
            if self.path != ":memory:":
                connection.close()

    @contextlib.contextmanager
    def session(self):
        connection = self.connect()
        try:
            yield connection
        finally:
            if self.path != ":memory:":
                connection.close()

    @contextlib.contextmanager
    def write(self):
        connection = self.connect()
        try:
            with transaction(connection):
                yield connection
        finally:
            if self.path != ":memory:":
                connection.close()
