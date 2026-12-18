from __future__ import annotations

import sqlite3

import pytest

from memoryguard.cli import main
from memoryguard.db import Database, restore_database


def _marker(path) -> str | None:
    conn = sqlite3.connect(path)
    try:
        row = conn.execute(
            "SELECT value FROM schema_meta WHERE key = 'marker'"
        ).fetchone()
    finally:
        conn.close()
    return row[0] if row else None


def test_restore_replaces_database_and_removes_stale_wal(tmp_path):
    source = tmp_path / "backup.db"
    target = tmp_path / "memoryguard.db"
    Database(str(source)).initialize()
    Database(str(target)).initialize()
    conn = sqlite3.connect(source)
    with conn:
        conn.execute(
            "INSERT INTO schema_meta(key, value) VALUES ('marker', 'restored')"
        )
    conn.close()
    (tmp_path / "memoryguard.db-wal").write_bytes(b"stale")
    restore_database(str(source), str(target))
    assert _marker(target) == "restored"
    assert not (tmp_path / "memoryguard.db-wal").exists()


def test_restore_rejects_a_file_that_is_not_a_memoryguard_database(tmp_path):
    source = tmp_path / "notes.txt"
    source.write_text("not a database", encoding="utf-8")
    target = tmp_path / "memoryguard.db"
    Database(str(target)).initialize()
    original = target.read_bytes()
    with pytest.raises(ValueError, match="not a MemoryGuard database"):
        restore_database(str(source), str(target))
    assert target.read_bytes() == original


def test_restore_rejects_a_missing_backup(tmp_path):
    target = tmp_path / "memoryguard.db"
    Database(str(target)).initialize()
    with pytest.raises(ValueError, match="not found"):
        restore_database(str(tmp_path / "missing.db"), str(target))


def test_restore_requires_the_same_schema_version(tmp_path):
    source = tmp_path / "backup.db"
    target = tmp_path / "memoryguard.db"
    Database(str(source)).initialize()
    Database(str(target)).initialize()
    conn = sqlite3.connect(source)
    with conn:
        conn.execute(
            "UPDATE schema_meta SET value = '999' WHERE key = 'schema_version'"
        )
    conn.close()
    with pytest.raises(ValueError, match="schema version"):
        restore_database(str(source), str(target))


def test_cli_restore(tmp_path, monkeypatch):
    source = tmp_path / "backup.db"
    target = tmp_path / "memoryguard.db"
    Database(str(source)).initialize()
    Database(str(target)).initialize()
    conn = sqlite3.connect(source)
    with conn:
        conn.execute("INSERT INTO schema_meta(key, value) VALUES ('marker', 'cli')")
    conn.close()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEMORYGUARD_DATABASE_PATH", str(target))
    monkeypatch.setenv("MEMORYGUARD_SECRET_KEY", "s" * 64)
    assert main(["restore", "--from", str(source)]) == 0
    assert _marker(target) == "cli"
    assert source.exists()


def test_cli_restore_can_delete_the_in_volume_copy(tmp_path, monkeypatch):
    source = tmp_path / "restore.db"
    target = tmp_path / "memoryguard.db"
    Database(str(source)).initialize()
    Database(str(target)).initialize()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEMORYGUARD_DATABASE_PATH", str(target))
    monkeypatch.setenv("MEMORYGUARD_SECRET_KEY", "s" * 64)
    assert main(["restore", "--from", str(source), "--delete-source"]) == 0
    assert not source.exists()
