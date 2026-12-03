from __future__ import annotations

import os
import sqlite3
from typing import Any


class HybridRow(dict):
    def __getitem__(self, key):
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)


def hybrid_dict_row(cursor):
    columns = [col.name for col in cursor.description]
    def make_row(values):
        return HybridRow(zip(columns, values))
    return make_row


class PostgresConnection:
    """Small compatibility adapter for the existing SQLite-oriented SQL layer."""

    def __init__(self, database_url: str):
        import psycopg
        
        self._conn = psycopg.connect(
            database_url,
            autocommit=True,
            row_factory=hybrid_dict_row,
            connect_timeout=10,
        )

    @property
    def in_transaction(self) -> bool:
        from psycopg.pq import TransactionStatus
        return self._conn.info.transaction_status != TransactionStatus.IDLE

    def execute(self, sql: str, params: Any = ()):
        statement = sql.strip()
        if statement.upper() == "BEGIN IMMEDIATE":
            self._conn.execute("BEGIN")
            self._conn.execute("SELECT pg_advisory_xact_lock(7312041201)")
            return self._conn.cursor()
        return self._conn.execute(sql.replace("?", "%s"), params)

    def executescript(self, script: str) -> None:
        for statement in script.split(";"):
            statement = statement.strip()
            if statement:
                self._conn.execute(statement)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


def connect(database_path: str):
    database_url = os.getenv("DATABASE_URL") or os.getenv("OPSPILOT_DATABASE_URL")
    if database_url:
        return PostgresConnection(database_url)
    connection = sqlite3.connect(database_path, timeout=10, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys=ON")
    connection.execute("PRAGMA journal_mode=WAL")
    return connection
