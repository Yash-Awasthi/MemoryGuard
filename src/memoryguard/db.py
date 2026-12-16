"""SQLite connection management and startup migrations."""

from __future__ import annotations

import os
import shutil
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

import sqlite_vec

SCHEMA_VERSION = "1"
EMBEDDING_DIM = 384


def utcnow() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


class Database:
    def __init__(self, path: str):
        self.path = path
        self._is_memory = path == ":memory:"

    def connect(self) -> sqlite3.Connection:
        if not self._is_memory:
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA busy_timeout = 5000")
        conn.enable_load_extension(True)
        sqlite_vec.load(conn)
        conn.enable_load_extension(False)
        return conn

    @contextmanager
    def session(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    def initialize(self) -> None:
        schema_path = Path(__file__).with_name("schema.sql")
        sql = schema_path.read_text(encoding="utf-8")
        with self.session() as conn:
            if not self._is_memory:
                conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(sql)
            conn.execute(
                "CREATE VIRTUAL TABLE IF NOT EXISTS memory_vectors USING vec0("
                "tenant_id TEXT partition key, "
                f"embedding FLOAT[{EMBEDDING_DIM}] distance_metric=cosine)"
            )
            conn.execute(
                "INSERT INTO schema_meta(key, value) VALUES ('schema_version', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (SCHEMA_VERSION,),
            )
            conn.commit()

    def count_vectors(self) -> int:
        with self.session() as conn:
            return int(
                conn.execute("SELECT COUNT(*) FROM memory_vectors").fetchone()[0]
            )

    def ping(self) -> bool:
        with self.session() as conn:
            conn.execute("SELECT 1").fetchone()
            conn.execute("SELECT vec_version()").fetchone()
        return True


def ensure_clean_path(path: str) -> None:
    """Remove an existing database file pair; used by tests and reset helpers."""
    for suffix in ("", "-wal", "-shm"):
        candidate = Path(path + suffix)
        if candidate.exists():
            os.remove(candidate)


def restore_database(source: str, target: str) -> None:
    """Replace target with a validated MemoryGuard database from source.

    The caller must stop the server first. Stale WAL and SHM files are removed so they
    cannot be replayed against the restored file.
    """
    source_path = Path(source)
    target_path = Path(target)
    if not source_path.is_file():
        raise ValueError(f"Backup file not found: {source}")
    if source_path.resolve() == target_path.resolve():
        raise ValueError("The backup file and the database are the same file.")
    conn = sqlite3.connect(f"file:{source_path.as_posix()}?mode=ro", uri=True)
    try:
        try:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
        except sqlite3.DatabaseError as exc:
            raise ValueError("The backup file is not a MemoryGuard database.") from exc
        required_tables = {
            "memories",
            "users",
            "schema_meta",
            "tenants",
            "memory_versions",
            "api_keys",
            "audit_events",
            "tenant_settings",
            "attack_runs",
        }
        if not required_tables <= tables:
            raise ValueError("The backup file is not a MemoryGuard database.")
        row = conn.execute(
            "SELECT value FROM schema_meta WHERE key = 'schema_version'"
        ).fetchone()
    finally:
        conn.close()
    if not row or row[0] != SCHEMA_VERSION:
        raise ValueError(
            f"The backup schema version does not match this release ({SCHEMA_VERSION})."
        )
    target_path.parent.mkdir(parents=True, exist_ok=True)
    temporary = target_path.with_name(target_path.name + ".restore-tmp")
    shutil.copyfile(source_path, temporary)
    os.chmod(temporary, 0o600)
    for suffix in ("-wal", "-shm"):
        stale = Path(target + suffix)
        if stale.exists():
            os.remove(stale)
    os.replace(temporary, target_path)
