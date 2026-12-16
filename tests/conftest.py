"""Shared pytest fixtures."""

from __future__ import annotations

import re
from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from memoryguard.config import Settings
from memoryguard.embeddings import HashingEmbedder
from memoryguard.main import create_app
from memoryguard.services.audit import Actor
from memoryguard.services.tenancy import create_api_key, create_tenant

ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "admin-password-123"


@pytest.fixture
def settings(tmp_path) -> Settings:
    return Settings(
        database_path=str(tmp_path / "memoryguard.db"),
        secret_key="s" * 64,
        admin_email=ADMIN_EMAIL,
        admin_password=ADMIN_PASSWORD,
        admin_name="Test Admin",
        cookie_secure=False,
        max_request_bytes=1_048_576,
    )


@pytest.fixture
def app(settings: Settings):
    return create_app(settings, embedder=HashingEmbedder())


@pytest.fixture
def client(app) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def tenant_key(client: TestClient) -> tuple[dict, str]:
    state = client.app.state.memoryguard
    actor = Actor(actor_type="system", label="pytest")
    with state.db.session() as conn:
        tenant = create_tenant(conn, name="Test Tenant", actor=actor)
        _, raw = create_api_key(
            conn, tenant_id=tenant["id"], label="Test agent", actor=actor
        )
    return tenant, raw


def api_headers(raw_key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {raw_key}"}


def login(
    client: TestClient, email: str = ADMIN_EMAIL, password: str = ADMIN_PASSWORD
) -> None:
    page = client.get("/login")
    token = re.search(r'name="login_token" value="([^"]+)"', page.text)
    assert token, "login form missing token"
    response = client.post(
        "/login",
        data={"email": email, "password": password, "login_token": token.group(1)},
        follow_redirects=False,
    )
    assert response.status_code == 303, response.text


def csrf_token(client: TestClient, path: str = "/dashboard") -> str:
    page = client.get(path)
    token = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert token, f"no csrf token on {path}"
    return token.group(1)


def create_reviewer(client: TestClient) -> tuple[str, str]:
    """Create a reviewer bound to the existing test tenant and return (email, password)."""
    state = client.app.state.memoryguard
    with state.db.session() as conn:
        tenant = conn.execute(
            "SELECT id FROM tenants WHERE name = 'Test Tenant'"
        ).fetchone()
        from memoryguard.services.tenancy import create_user

        create_user(
            conn,
            email="reviewer@example.com",
            name="Reviewer",
            password="reviewer-password-123",
            role="reviewer",
            tenant_id=tenant["id"],
        )
    return "reviewer@example.com", "reviewer-password-123"
