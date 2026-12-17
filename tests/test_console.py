from __future__ import annotations

import re

from conftest import create_reviewer, csrf_token, login
from fastapi.testclient import TestClient

from memoryguard.screening.policy import DEFAULT_TRUST_RULES
from memoryguard.services.tenancy import get_tenant_settings

ADMIN_PATHS = [
    "/dashboard",
    "/quarantine",
    "/memories",
    "/settings",
    "/audit",
    "/attack-lab",
    "/tenants",
    "/account",
]


def test_login_required_for_console_pages(client: TestClient):
    for path in ADMIN_PATHS:
        response = client.get(path, follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"].startswith("/login")


def test_admin_console_pages_render(client: TestClient):
    login(client)
    for path in ADMIN_PATHS:
        response = client.get(path)
        assert response.status_code == 200, (path, response.text[:200])
        assert "MemoryGuard" in response.text
        assert "Traceback" not in response.text


def test_dashboard_tenant_filter_avoids_inline_handlers(client: TestClient):
    login(client)
    response = client.get("/dashboard")
    assert "onchange=" not in response.text
    assert "data-autosubmit" in client.get("/static/app.js").text
    assert "script-src 'self';" in response.headers["content-security-policy"]


def test_console_pages_are_not_cached(client: TestClient):
    login_page = client.get("/login")
    assert login_page.headers["cache-control"] == "no-store"
    login(client)
    assert client.get("/dashboard").headers["cache-control"] == "no-store"
    static = client.get("/static/style.css")
    assert static.status_code == 200
    assert static.headers.get("cache-control") != "no-store"


def test_api_docs_use_local_assets_and_allow_only_their_inline_bootstrap(
    client: TestClient,
):
    response = client.get("/api/docs")
    assert response.status_code == 200
    assert "/static/swagger/swagger-ui-bundle.js" in response.text
    assert "/static/swagger/swagger-ui.css" in response.text
    assert (
        "script-src 'self' 'unsafe-inline'"
        in response.headers["content-security-policy"]
    )
    assert client.get("/static/swagger/swagger-ui-bundle.js").status_code == 200


def test_login_rejects_bad_csrf_and_unknown_user(client: TestClient):
    page = client.get("/login")
    token = re.search(r'name="login_token" value="([^"]+)"', page.text).group(1)
    response = client.post(
        "/login",
        data={
            "email": "admin@example.com",
            "password": "admin-password-123",
            "login_token": "wrong",
        },
        follow_redirects=False,
    )
    assert response.status_code == 400
    page = client.get("/login")
    token = re.search(r'name="login_token" value="([^"]+)"', page.text).group(1)
    response = client.post(
        "/login",
        data={
            "email": "missing@example.com",
            "password": "whatever-password",
            "login_token": token,
        },
        follow_redirects=False,
    )
    assert response.status_code == 401
    assert "incorrect" in response.text


def test_tenant_key_and_reviewer_workflow(client: TestClient):
    login(client)
    token = csrf_token(client)
    created = client.post(
        "/tenants",
        data={"name": "Console Tenant", "csrf_token": token},
        follow_redirects=False,
    )
    assert created.status_code == 303
    page = client.get("/tenants")
    assert "Console Tenant" in page.text
    match = re.search(r"/tenants/(ten_[a-f0-9]+)/keys", page.text)
    assert match
    tenant_id = match.group(1)

    token = csrf_token(client, "/tenants")
    key_response = client.post(
        f"/tenants/{tenant_id}/keys",
        data={"label": "Console key", "csrf_token": token},
        follow_redirects=False,
    )
    assert key_response.status_code == 200
    raw = re.search(r"(mg_live_[a-f0-9]{8}_[A-Za-z0-9_-]{24,})", key_response.text)
    assert raw
    assert raw.group(1) not in client.get("/tenants").text

    token = csrf_token(client, "/tenants")
    reviewer = client.post(
        "/users",
        data={
            "name": "Console Reviewer",
            "email": "console-reviewer@example.com",
            "password": "reviewer-password-123",
            "tenant_id": tenant_id,
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert reviewer.status_code == 303
    assert "console-reviewer@example.com" in client.get("/tenants").text
    audit = client.get("/audit")
    assert "Account created" in audit.text
    assert "console-reviewer@example.com" in audit.text
    filtered = client.get("/audit?action=user.created")
    assert filtered.status_code == 200
    assert "console-reviewer@example.com" in filtered.text
    assert "Signed in" not in filtered.text


def test_settings_save_and_reset(client: TestClient):
    login(client)
    token = csrf_token(client)
    client.post(
        "/tenants",
        data={"name": "Policy Tenant", "csrf_token": token},
        follow_redirects=False,
    )
    page = client.get("/settings")
    tenant_id = re.search(r'name="tenant" value="(ten_[a-f0-9]+)"', page.text).group(1)
    token = csrf_token(client, f"/settings?tenant={tenant_id}")
    saved = client.post(
        "/settings",
        data={
            "csrf_token": token,
            "tenant": tenant_id,
            "untrusted_threshold": "0.30",
            "quarantine_threshold": "0.50",
            "trusted_threshold": "0.85",
            "similarity_threshold": "0.60",
            "slow_drip_window": "6",
            **{f"trust_{key}": value for key, value in DEFAULT_TRUST_RULES.items()},
        },
        follow_redirects=False,
    )
    assert saved.status_code == 303 and "notice=" in saved.headers["location"]
    assert "0.3" in client.get(f"/settings?tenant={tenant_id}").text

    token = csrf_token(client, f"/settings?tenant={tenant_id}")
    reset = client.post(
        "/settings/reset",
        data={"csrf_token": token, "tenant": tenant_id},
        follow_redirects=False,
    )
    assert reset.status_code == 303 and "notice=" in reset.headers["location"]
    page = client.get(f"/settings?tenant={tenant_id}")
    assert "0.55" in page.text


def test_attack_lab_runs_and_exports_from_console(client: TestClient):
    login(client)
    token = csrf_token(client)
    client.post(
        "/tenants",
        data={"name": "Lab Console Tenant", "csrf_token": token},
        follow_redirects=False,
    )
    page = client.get("/attack-lab")
    tenant_id = re.search(r'name="tenant" value="(ten_[a-f0-9]+)"', page.text).group(1)
    token = csrf_token(client, f"/attack-lab?tenant={tenant_id}")
    run = client.post(
        "/attack-lab/run",
        data={"csrf_token": token, "tenant": tenant_id},
        follow_redirects=False,
    )
    assert run.status_code == 303, run.text
    run_id = re.search(
        r"/attack-lab/runs/(run_[a-f0-9]+)", run.headers["location"]
    ).group(1)
    report = client.get(f"/attack-lab/runs/{run_id}")
    assert report.status_code == 200
    assert "Meets target" in report.text
    assert "By attack class" in report.text
    exported = client.get(f"/attack-lab/runs/{run_id}/export.json")
    assert exported.status_code == 200
    assert exported.json()["summary"]["meets_target"] is True
    csv_export = client.get(f"/attack-lab/runs/{run_id}/export.csv")
    assert csv_export.status_code == 200
    assert "text_preview" in csv_export.text

    # An admin can request LLM screening; without a configured classifier the flag is recorded.
    token = csrf_token(client, f"/attack-lab?tenant={tenant_id}")
    llm_run = client.post(
        "/attack-lab/run",
        data={"csrf_token": token, "tenant": tenant_id, "use_llm": "1"},
        follow_redirects=False,
    )
    assert llm_run.status_code == 303
    llm_id = re.search(
        r"/attack-lab/runs/(run_[a-f0-9]+)", llm_run.headers["location"]
    ).group(1)
    llm_report = client.get(f"/attack-lab/runs/{llm_id}/export.json").json()
    assert llm_report["summary"]["llm_enabled"] is False
    assert llm_report["summary"]["llm_used"] is False
    assert "LLM classifier" not in client.get(f"/attack-lab/runs/{llm_id}").text
    lab_page = client.get(f"/attack-lab?tenant={tenant_id}")
    assert ">LLM<" in lab_page.text
    assert ">off<" in lab_page.text


def test_reviewer_console_pages_render_without_errors(client: TestClient, tenant_key):
    email, password = create_reviewer(client)
    client.cookies.clear()
    login(client, email, password)
    for path in ADMIN_PATHS:
        response = client.get(path)
        assert response.status_code == 200, (path, response.text[:200])
        assert "MemoryGuard" in response.text
        assert "Traceback" not in response.text


def test_reviewer_attack_lab_run_ignores_use_llm(client: TestClient, tenant_key):
    tenant, _ = tenant_key
    email, password = create_reviewer(client)
    client.cookies.clear()
    login(client, email, password)
    token = csrf_token(client, "/attack-lab")
    run = client.post(
        "/attack-lab/run",
        data={"csrf_token": token, "tenant": tenant["id"], "use_llm": "1"},
        follow_redirects=False,
    )
    assert run.status_code == 303
    run_id = re.search(
        r"/attack-lab/runs/(run_[a-f0-9]+)", run.headers["location"]
    ).group(1)
    report = client.get(f"/attack-lab/runs/{run_id}/export.json").json()
    # The tenant may have no classifier; use_llm must never be accepted from a reviewer.
    assert report["summary"]["llm_used"] is False
    assert report["summary"]["llm_calls_ok"] == 0


def test_reviewer_cannot_change_screening_policy(client: TestClient, tenant_key):
    tenant, _ = tenant_key
    email, password = create_reviewer(client)
    client.cookies.clear()
    login(client, email, password)

    page = client.get("/settings")
    assert page.status_code == 200
    assert "Read-only: only administrators can change policy" in page.text
    assert "readonly" in page.text

    token = csrf_token(client, "/settings")
    saved = client.post(
        "/settings",
        data={
            "csrf_token": token,
            "tenant": tenant["id"],
            "untrusted_threshold": "0.10",
            "quarantine_threshold": "0.20",
            "trusted_threshold": "0.30",
            "similarity_threshold": "0.60",
            "slow_drip_window": "5",
            **{f"trust_{key}": value for key, value in DEFAULT_TRUST_RULES.items()},
        },
        follow_redirects=False,
    )
    assert saved.status_code == 303
    assert "Only%20administrators" in saved.headers["location"]

    token = csrf_token(client, "/settings")
    reset = client.post(
        "/settings/reset",
        data={"csrf_token": token, "tenant": tenant["id"]},
        follow_redirects=False,
    )
    assert reset.status_code == 303
    assert "Only%20administrators" in reset.headers["location"]

    state = client.app.state.memoryguard
    with state.db.session() as conn:
        policy = get_tenant_settings(conn, tenant["id"])
    assert abs(policy["quarantine_threshold"] - 0.55) < 1e-9


def test_account_page_and_password_change(client: TestClient):
    login(client)
    old_session = client.cookies.get("mg_session")
    page = client.get("/account")
    assert page.status_code == 200
    assert "Change password" in page.text

    token = csrf_token(client, "/account")
    wrong = client.post(
        "/account/password",
        data={
            "current_password": "not-the-password",
            "new_password": "admin-password-456",
            "confirm_password": "admin-password-456",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert wrong.status_code == 303
    assert "incorrect" in wrong.headers["location"]

    mismatch = client.post(
        "/account/password",
        data={
            "current_password": "admin-password-123",
            "new_password": "admin-password-456",
            "confirm_password": "admin-password-789",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert mismatch.status_code == 303
    assert "do%20not%20match" in mismatch.headers["location"]

    changed = client.post(
        "/account/password",
        data={
            "current_password": "admin-password-123",
            "new_password": "admin-password-456",
            "confirm_password": "admin-password-456",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert changed.status_code == 303
    assert "updated" in changed.headers["location"]
    new_session = client.cookies.get("mg_session")
    assert new_session and new_session != old_session
    assert client.get("/account").status_code == 200

    stale_client = TestClient(client.app)
    stale_client.headers["Cookie"] = f"mg_session={old_session}"
    stale = stale_client.get("/account", follow_redirects=False)
    assert stale.status_code == 303
    assert stale.headers["location"].startswith("/login")
    stale_client.close()

    client.post(
        "/logout",
        data={"csrf_token": csrf_token(client, "/account")},
        follow_redirects=False,
    )
    page = client.get("/login")
    login_token = re.search(r'name="login_token" value="([^"]+)"', page.text).group(1)
    old = client.post(
        "/login",
        data={
            "email": "admin@example.com",
            "password": "admin-password-123",
            "login_token": login_token,
        },
        follow_redirects=False,
    )
    assert old.status_code == 401
    login(client, password="admin-password-456")


def test_admin_can_reset_a_reviewer_password(client: TestClient, tenant_key):
    email, _ = create_reviewer(client)
    login(client)
    page = client.get("/tenants")
    match = re.search(r"/users/(usr_[a-f0-9]+)/password", page.text)
    assert match
    token = csrf_token(client, "/tenants")
    reset = client.post(
        f"/users/{match.group(1)}/password",
        data={"password": "new-reviewer-pass-123", "csrf_token": token},
        follow_redirects=False,
    )
    assert reset.status_code == 303
    assert "reset" in reset.headers["location"]

    short = client.post(
        f"/users/{match.group(1)}/password",
        data={"password": "short", "csrf_token": token},
        follow_redirects=False,
    )
    assert short.status_code == 303
    assert "error=" in short.headers["location"]

    client.post(
        "/logout",
        data={"csrf_token": csrf_token(client, "/account")},
        follow_redirects=False,
    )
    login(client, email, "new-reviewer-pass-123")
    assert client.get("/account").status_code == 200


def test_reviewer_cannot_reset_passwords(client: TestClient, tenant_key):
    email, password = create_reviewer(client)
    login(client, email, password)
    token = csrf_token(client, "/dashboard")
    response = client.post(
        "/users/usr_deadbeefdeadbeef/password",
        data={"password": "another-password-123", "csrf_token": token},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"].startswith("/dashboard")


def test_password_reset_ends_existing_reviewer_sessions(client: TestClient, tenant_key):
    email, old_password = create_reviewer(client)
    login(client, email, old_password)
    reviewer_session = client.cookies.get("mg_session")
    client.post(
        "/logout",
        data={"csrf_token": csrf_token(client, "/account")},
        follow_redirects=False,
    )

    login(client)
    page = client.get("/tenants")
    match = re.search(r"/users/(usr_[a-f0-9]+)/password", page.text)
    assert match
    token = csrf_token(client, "/tenants")
    reset = client.post(
        f"/users/{match.group(1)}/password",
        data={"password": "reset-reviewer-pass-123", "csrf_token": token},
        follow_redirects=False,
    )
    assert reset.status_code == 303

    stale_client = TestClient(client.app)
    stale_client.headers["Cookie"] = f"mg_session={reviewer_session}"
    stale = stale_client.get("/account", follow_redirects=False)
    assert stale.status_code == 303
    assert stale.headers["location"].startswith("/login")
    stale_client.close()
