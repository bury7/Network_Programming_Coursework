"""The base every store builds on: one SQLite connection and small query helpers."""

import hashlib
from datetime import UTC, datetime
lazy import sqlite3
lazy from collections.abc import Callable

type Params = tuple[object, ...] | dict[str, object]


def utcnow() -> datetime:
    return datetime.now(UTC)


def timestamp(moment: datetime | None = None) -> str:
    return (moment or utcnow()).isoformat(timespec="seconds")


def hash_key(key: str) -> str:
    # Sensor keys are random 256-bit tokens, so a fast hash is enough; passwords use a slow one.
    return hashlib.sha256(key.encode()).hexdigest()


class Store:
    def __init__(self, connection: sqlite3.Connection) -> None:
        self.connection = connection

    def one[T](self, model: Callable[..., T], query: str, params: Params = ()) -> T | None:
        row = self.connection.execute(query, params).fetchone()
        return model(**row) if row else None

    def all[T](self, model: Callable[..., T], query: str, params: Params = ()) -> list[T]:
        return [model(**row) for row in self.connection.execute(query, params)]

    def scalar(self, query: str, params: Params = ()) -> int:
        return self.connection.execute(query, params).fetchone()[0]

    def write(self, query: str, params: Params = ()) -> int:
        """Run one statement in its own transaction and return the number of changed rows."""
        with self.connection:
            return self.connection.execute(query, params).rowcount

    def write_value(self, query: str, params: Params = ()) -> object:
        """Run a statement ... RETURNING one column in its own transaction; None when no row was returned."""
        with self.connection:
            row = self.connection.execute(query, params).fetchone()
        return row[0] if row else None

    def write_one[T](self, model: Callable[..., T], query: str, params: Params = ()) -> T | None:
        """Run an INSERT or UPDATE ... RETURNING * in its own transaction and return the row."""
        with self.connection:
            row = self.connection.execute(query, params).fetchone()
        return model(**row) if row else None
