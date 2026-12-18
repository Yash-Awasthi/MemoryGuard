from __future__ import annotations

import sqlite3

from memoryguard import cli


def _env(monkeypatch, tmp_path):
    db_path = tmp_path / "memoryguard.db"
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEMORYGUARD_DATABASE_PATH", str(db_path))
    monkeypatch.setenv("MEMORYGUARD_SECRET_KEY", "s" * 64)
    monkeypatch.setenv("MEMORYGUARD_ADMIN_PASSWORD", "cli-test-password-123")
    monkeypatch.setenv("MEMORYGUARD_ADMIN_EMAIL", "admin@example.com")
    return db_path


def test_version_prints_release(tmp_path, monkeypatch, capsys):
    _env(monkeypatch, tmp_path)
    assert cli.main(["version"]) == 0
    assert capsys.readouterr().out.strip() == "MemoryGuard 1.0.0"


def test_init_creates_database_and_administrator(tmp_path, monkeypatch, capsys):
    db_path = _env(monkeypatch, tmp_path)
    assert cli.main(["init"]) == 0
    output = capsys.readouterr().out
    assert "Database ready" in output
    assert "Created administrator admin@example.com" in output
    conn = sqlite3.connect(db_path)
    try:
        row = conn.execute(
            "SELECT email, role FROM users WHERE email = 'admin@example.com'"
        ).fetchone()
    finally:
        conn.close()
    assert row == ("admin@example.com", "admin")
    assert cli.main(["init"]) == 0
    assert "Created administrator" not in capsys.readouterr().out


def test_reset_requires_yes_and_recreates_admin(tmp_path, monkeypatch, capsys):
    db_path = _env(monkeypatch, tmp_path)
    assert cli.main(["init"]) == 0
    capsys.readouterr()
    assert cli.main(["reset"]) == 2
    assert "Refusing" in capsys.readouterr().out
    assert db_path.exists()
    assert cli.main(["reset", "--yes"]) == 0
    assert "Reset complete" in capsys.readouterr().out
    conn = sqlite3.connect(db_path)
    try:
        users = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        memories = conn.execute("SELECT COUNT(*) FROM memories").fetchone()[0]
    finally:
        conn.close()
    assert users == 1
    assert memories == 0
