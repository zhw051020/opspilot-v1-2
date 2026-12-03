from __future__ import annotations

import hashlib
import os
import sqlite3
from typing import Any, Iterable, Iterator


class HybridRow(dict):
    """Row object supporting both column names and integer indexes."""

    def __getitem__(self, key):
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)


def hybrid_dict_row(cursor):
    """psycopg row factory returning a dict that also supports row[0]."""

    columns = [col.name for col in cursor.description] if cursor.description else []

    def make_row(values):
        return HybridRow(zip(columns, values))

    return make_row


def _split_sql_statements(script: str) -> Iterator[str]:
    """Split SQL on semicolons while respecting quotes and dollar-quoted bodies."""

    buffer: list[str] = []
    quote: str | None = None
    dollar_tag: str | None = None
    index = 0
    length = len(script)

    while index < length:
        char = script[index]

        if dollar_tag is not None:
            if script.startswith(dollar_tag, index):
                buffer.append(dollar_tag)
                index += len(dollar_tag)
                dollar_tag = None
                continue
            buffer.append(char)
            index += 1
            continue

        if quote is not None:
            buffer.append(char)
            if char == quote:
                if index + 1 < length and script[index + 1] == quote:
                    buffer.append(script[index + 1])
                    index += 2
                    continue
                quote = None
            index += 1
            continue

        if char in {"'", '"'}:
            quote = char
            buffer.append(char)
            index += 1
            continue

        if char == "$":
            end = script.find("$", index + 1)
            if end != -1:
                candidate = script[index : end + 1]
                if candidate == "$$" or candidate[1:-1].replace("_", "").isalnum():
                    dollar_tag = candidate
                    buffer.append(candidate)
                    index = end + 1
                    continue
            buffer.append(char)
            index += 1
            continue

        if char == ";":
            statement = "".join(buffer).strip()
            if statement:
                yield statement
            buffer = []
            index += 1
            continue

        buffer.append(char)
        index += 1

    statement = "".join(buffer).strip()
    if statement:
        yield statement


class SQLiteConnection:
    """Thin wrapper so SQLite and PostgreSQL expose the same surface."""

    dialect = "sqlite"

    def __init__(self, database_path: str):
        self._conn = sqlite3.connect(
            database_path,
            timeout=10,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=10000")

    @property
    def in_transaction(self) -> bool:
        return bool(self._conn.in_transaction)

    def execute(self, sql: str, params: Any = ()):
        if params in (None, (), []):
            return self._conn.execute(sql)
        return self._conn.execute(sql, params)

    def executescript(self, script: str) -> None:
        self._conn.executescript(script)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()

    def __getattr__(self, name: str):
        return getattr(self._conn, name)


class PostgresConnection:
    """Compatibility adapter for the SQLite-oriented SQL layer.

    PostgreSQL runs in autocommit mode so the existing explicit
    ``BEGIN IMMEDIATE`` blocks keep their transaction boundaries.  The
    SQLite-only ``BEGIN IMMEDIATE`` is translated into a normal transaction
    plus a transaction-scoped advisory lock, which serialises audit appends
    across application instances.
    """

    dialect = "postgres"

    def __init__(self, database_url: str):
        import psycopg
        from psycopg.pq import TransactionStatus  # noqa: F401  (validated import)

        self._url = database_url
        self._conn = psycopg.connect(
            database_url,
            autocommit=True,
            row_factory=hybrid_dict_row,
            connect_timeout=10,
            application_name="opspilot-v1.2",
        )

    @property
    def in_transaction(self) -> bool:
        from psycopg.pq import TransactionStatus

        return self._conn.info.transaction_status != TransactionStatus.IDLE

    def execute(self, sql: str, params: Any = ()):
        statement = sql.strip()
        normalized = statement.rstrip(";").strip().upper()

        if normalized in {"BEGIN IMMEDIATE", "BEGIN"}:
            if self.in_transaction:
                return self._conn.cursor()
            self._conn.execute("BEGIN")
            # The xact lock is released automatically on COMMIT/ROLLBACK.
            self._conn.execute("SELECT pg_advisory_xact_lock(%s)", (7312041201,))
            return self._conn.cursor()

        pyformat_sql = sql.replace("?", "%s")
        if params in (None, (), []):
            return self._conn.execute(pyformat_sql)
        return self._conn.execute(pyformat_sql, params)

    def executescript(self, script: str) -> None:
        if self.in_transaction:
            raise RuntimeError("executescript cannot run inside an open transaction")
        for statement in _split_sql_statements(script):
            self._conn.execute(statement)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


def database_identity(database_url: str) -> str:
    """Return a stable, non-secret fingerprint for a PostgreSQL target."""

    try:
        from psycopg.conninfo import conninfo_to_dict

        info = conninfo_to_dict(database_url)
        host = str(info.get("host") or "").lower()
        port = str(info.get("port") or "5432")
        dbname = str(info.get("dbname") or "")
    except Exception:
        # Fall back to a conservative textual fingerprint.  This never leaves
        # the process and never includes the password in logs.
        host, port, dbname = database_url, "", ""

    material = f"{host}:{port}/{dbname}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def connect(database_path: str):
    database_url = os.getenv("DATABASE_URL") or os.getenv("OPSPILOT_DATABASE_URL")
    if database_url:
        return PostgresConnection(database_url)
    return SQLiteConnection(database_path)
