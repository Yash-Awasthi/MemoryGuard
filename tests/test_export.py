from __future__ import annotations

import json

from fastapi.testclient import TestClient

from memoryguard import cli
from memoryguard.config import Settings
from memoryguard.embeddings import HashingEmbedder
from memoryguard.main import create_app


def test_cli_export_writes_tenant_memories_with_provenance(tmp_path, monkeypatch):
    db_path = tmp_path / "memoryguard.db"
    settings = Settings(
        database_path=str(db_path),
        secret_key="s" * 64,
        admin_email="admin@example.com",
        admin_password="export-test-password-123",
    )
    app = create_app(settings, embedder=HashingEmbedder())
    with TestClient(app) as client:
        state = client.app.state.memoryguard
        from memoryguard.services.audit import Actor
        from memoryguard.services.tenancy import create_api_key, create_tenant

        actor = Actor(actor_type="system", label="pytest")
        with state.db.session() as conn:
            tenant = create_tenant(conn, name="Export Tenant", actor=actor)
            _, key = create_api_key(
                conn, tenant_id=tenant["id"], label="Export key", actor=actor
            )
        response = client.post(
            "/v1/memories",
            json={
                "content": "The client prefers PDF invoices.",
                "source_type": "email",
                "source_id": "mail-1",
                "session_id": "session-1",
            },
            headers={"Authorization": f"Bearer {key}"},
        )
        assert response.status_code == 201

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEMORYGUARD_DATABASE_PATH", str(db_path))
    monkeypatch.setenv("MEMORYGUARD_SECRET_KEY", "s" * 64)
    out = tmp_path / "export.json"
    assert cli.main(["export", "--tenant", tenant["slug"], "--out", str(out)]) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["tenant"]["slug"] == tenant["slug"]
    assert len(payload["memories"]) == 1
    item = payload["memories"][0]
    assert item["content"] == "The client prefers PDF invoices."
    assert item["source_type"] == "email"
    assert item["source_id"] == "mail-1"
    assert item["session_id"] == "session-1"
    assert item["trust_level"] == "untrusted"
    assert item["created_at"]
    assert payload["exported_at"]


def test_cli_export_rejects_unknown_tenant(tmp_path, monkeypatch, capsys):
    db_path = tmp_path / "memoryguard.db"
    from memoryguard.db import Database

    Database(str(db_path)).initialize()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEMORYGUARD_DATABASE_PATH", str(db_path))
    monkeypatch.setenv("MEMORYGUARD_SECRET_KEY", "s" * 64)
    assert cli.main(["export", "--tenant", "nope"]) == 1
    assert "not found" in capsys.readouterr().err
    assert db_path.exists()
    assert cli.main(["export"]) == 1
    assert "Pass --tenant" in capsys.readouterr().err


def test_cli_export_all_tenants(tmp_path, monkeypatch):
    db_path = tmp_path / "memoryguard.db"
    from memoryguard.db import Database
    from memoryguard.services.audit import Actor
    from memoryguard.services.tenancy import create_tenant

    db = Database(str(db_path))
    db.initialize()
    actor = Actor(actor_type="system", label="pytest")
    with db.session() as conn:
        create_tenant(conn, name="Alpha Tenant", actor=actor)
        create_tenant(conn, name="Beta Tenant", actor=actor)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("MEMORYGUARD_DATABASE_PATH", str(db_path))
    monkeypatch.setenv("MEMORYGUARD_SECRET_KEY", "s" * 64)
    out = tmp_path / "all.json"
    assert cli.main(["export", "--all-tenants", "--out", str(out)]) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert sorted(item["tenant"]["name"] for item in payload["tenants"]) == [
        "Alpha Tenant",
        "Beta Tenant",
    ]
