"""Server-rendered review console with session authentication and CSRF protection."""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

from . import __version__
from .screening.policy import (
    SOURCE_TYPES,
    TRUST_LEVELS,
    default_settings,
)
from .security import (
    create_session_token,
    password_fingerprint,
    resolve_client_ip,
    safe_next_url,
    verify_session_token,
)
from .services import attack_lab as lab_service
from .services import memories as memory_service
from .services.audit import Actor, list_audit_events
from .services.tenancy import (
    ConflictError,
    NotFoundError,
    ServiceError,
    ValidationError,
    authenticate_user,
    change_own_password,
    create_api_key,
    create_tenant,
    create_user,
    get_tenant,
    get_tenant_settings,
    get_user,
    list_api_keys,
    list_tenants,
    reset_user_password,
    revoke_api_key,
    save_tenant_settings,
)

router = APIRouter(include_in_schema=False)
templates = Jinja2Templates(directory=str(Path(__file__).with_name("templates")))
COOKIE_NAME = "mg_session"
LOGIN_COOKIE = "mg_login"
LOGIN_COOKIE_SECONDS = 600


def _short_ts(value: str | None) -> str:
    if not value:
        return "—"
    text = value.replace("T", " ").replace("Z", "")
    return text[:16]


def _percent(value: float | None) -> str:
    if value is None:
        return "—"
    return f"{float(value) * 100:.1f}%"


templates.env.filters["short_ts"] = _short_ts
templates.env.filters["percent"] = _percent
templates.env.globals["app_version"] = __version__


def _state(request: Request):
    return request.app.state.memoryguard


def _session(request: Request) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return None, None
    payload = verify_session_token(token, secret=_state(request).settings.secret_key)
    if not payload:
        return None, None
    with _state(request).db.session() as conn:
        user = get_user(conn, payload["uid"])
    if not user:
        return None, None
    fingerprint = payload.get("pwd")
    if not isinstance(fingerprint, str) or not secrets.compare_digest(
        fingerprint, password_fingerprint(user["password_hash"])
    ):
        return None, None
    return user, payload


def _login_redirect(request: Request) -> RedirectResponse:
    target = request.url.path
    if request.url.query:
        target += "?" + request.url.query
    return RedirectResponse(f"/login?next={quote(target)}", status_code=303)


def _context(
    request: Request, user: dict[str, Any], payload: dict[str, Any] | None, **extra: Any
) -> dict[str, Any]:
    with _state(request).db.session() as conn:
        pending = memory_service.count_quarantined(
            conn, _scoped_tenant(user, request.query_params.get("tenant"))
        )
    context = {
        "request": request,
        "user": user,
        "csrf_token": (payload or {}).get("csrf", ""),
        "notice": request.query_params.get("notice"),
        "error": request.query_params.get("error"),
        "active": "",
        "quarantine_count": pending,
    }
    context.update(extra)
    return context


def _page(
    request: Request, name: str, context: dict[str, Any], status_code: int = 200
) -> HTMLResponse:
    return templates.TemplateResponse(request, name, context, status_code=status_code)


def _csrf_problem(form_token: object, payload: dict[str, Any] | None) -> str | None:
    if not payload:
        return "Your form session expired. Reload the page and try again."
    if (
        not form_token
        or not isinstance(form_token, str)
        or not secrets.compare_digest(form_token, str(payload.get("csrf", "")))
    ):
        return "Your form session expired. Reload the page and try again."
    return None


def _actor(user: dict[str, Any]) -> Actor:
    return Actor(
        actor_type="user",
        label=user["email"],
        user_id=user["id"],
        tenant_id=user["tenant_id"],
        role=user["role"],
    )


def _scoped_tenant(user: dict[str, Any], requested: str | None) -> str | None:
    if user["role"] == "reviewer":
        return user["tenant_id"]
    return requested or None


def _redirect(
    path: str, notice: str | None = None, error: str | None = None
) -> RedirectResponse:
    params = []
    if notice:
        params.append("notice=" + quote(notice))
    if error:
        params.append("error=" + quote(error))
    target = path + (("&" if "?" in path else "?") + "&".join(params) if params else "")
    return RedirectResponse(target, status_code=303)


def _tenant_filter_options(
    request: Request, user: dict[str, Any]
) -> list[dict[str, Any]]:
    if user["role"] != "admin":
        return []
    with _state(request).db.session() as conn:
        return list_tenants(conn)


def _dashboard_stats(request: Request, tenant_id: str | None) -> dict[str, Any]:
    with _state(request).db.session() as conn:
        params: list[Any] = []
        clause = ""
        if tenant_id:
            clause = "WHERE m.tenant_id = ?"
            params.append(tenant_id)
        status_rows = conn.execute(
            f"SELECT m.status, COUNT(*) AS n FROM memories m {clause} GROUP BY m.status",
            params,
        ).fetchall()
        statuses = {row["status"]: int(row["n"]) for row in status_rows}
        write_clause = "WHERE mv.created_at >= datetime('now', '-7 days')"
        write_params: list[Any] = []
        if tenant_id:
            write_clause += " AND m.tenant_id = ?"
            write_params.append(tenant_id)
        day_rows = conn.execute(
            f"""
            SELECT substr(mv.created_at, 1, 10) AS day, COUNT(*) AS total,
                   SUM(CASE WHEN mv.verdict = 'quarantine' THEN 1 ELSE 0 END) AS blocked
            FROM memory_versions mv JOIN memories m ON m.id = mv.memory_id
            {write_clause} GROUP BY day ORDER BY day
            """,
            write_params,
        ).fetchall()
        pending_clause = "WHERE mv.status = 'pending'"
        pending_params: list[Any] = []
        if tenant_id:
            pending_clause += " AND m.tenant_id = ?"
            pending_params.append(tenant_id)
        pending_rows = conn.execute(
            f"SELECT mv.reasons_json FROM memory_versions mv JOIN memories m ON m.id = mv.memory_id {pending_clause}",
            pending_params,
        ).fetchall()
        recent, _ = list_audit_events(conn, tenant_id=tenant_id, limit=8)
    reason_counts: dict[str, int] = {}
    for row in pending_rows:
        try:
            reasons = json.loads(row["reasons_json"])
        except json.JSONDecodeError:
            continue
        for reason in reasons if isinstance(reasons, list) else []:
            if reason.get("check") == "trust_rule":
                continue
            code = str(reason.get("code", "unknown"))
            reason_counts[code] = reason_counts.get(code, 0) + 1
    top_reasons = sorted(reason_counts.items(), key=lambda item: -item[1])[:6]
    days = [
        {
            "day": row["day"],
            "total": int(row["total"]),
            "blocked": int(row["blocked"] or 0),
        }
        for row in day_rows
    ]
    max_day = max([item["total"] for item in days], default=1) or 1
    for item in days:
        item["height"] = max(4, round(item["total"] / max_day * 100))
        item["blocked_height"] = round((item["blocked"] / max_day) * 100)
    total = sum(statuses.values()) or 1
    donut: list[dict[str, Any]] = []
    colors = {
        "active": "#2f9e6e",
        "quarantined": "#d99a2b",
        "rejected": "#c25450",
        "rolled_back": "#7b6bb3",
        "deleted": "#8a9099",
    }
    cursor = 0.0
    for name in ("active", "quarantined", "rejected", "rolled_back", "deleted"):
        value = statuses.get(name, 0)
        share = value / total * 100
        if value:
            donut.append(
                {
                    "name": name,
                    "value": value,
                    "color": colors[name],
                    "start": round(cursor, 2),
                    "share": round(share, 2),
                }
            )
        cursor += share
    return {
        "statuses": statuses,
        "total_memories": sum(statuses.values()),
        "active": statuses.get("active", 0),
        "quarantined": statuses.get("quarantined", 0),
        "rejected": statuses.get("rejected", 0),
        "days": days,
        "top_reasons": top_reasons,
        "recent": recent,
        "donut": donut,
        "conic": "conic-gradient("
        + ", ".join(
            f"{item['color']} {item['start']}% {round(item['start'] + item['share'], 2)}%"
            for item in donut
        )
        + ")"
        if donut
        else "#e9edf2",
    }


def _login_page(
    request: Request,
    *,
    error: str | None = None,
    email: str = "",
    status_code: int = 200,
    next_url: str = "/dashboard",
) -> HTMLResponse:
    token = secrets.token_urlsafe(24)
    response = _page(
        request,
        "login.html",
        {
            "request": request,
            "login_token": token,
            "error": error,
            "email": email,
            "next_url": next_url,
        },
        status_code,
    )
    response.set_cookie(
        LOGIN_COOKIE,
        token,
        max_age=LOGIN_COOKIE_SECONDS,
        httponly=True,
        samesite="strict",
        secure=_state(request).settings.cookie_secure,
    )
    return response


# ---- Authentication --------------------------------------------------------


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    user, _ = _session(request)
    if user:
        return RedirectResponse("/dashboard", status_code=303)
    return _login_page(
        request, next_url=safe_next_url(request.query_params.get("next"), "/dashboard")
    )


@router.post("/login")
async def login_submit(request: Request):
    form = await request.form()
    email = str(form.get("email", "")).strip()
    password = str(form.get("password", ""))
    token = str(form.get("login_token", ""))
    next_url = safe_next_url(str(form.get("next", "/dashboard")), "/dashboard")
    cookie_token = request.cookies.get(LOGIN_COOKIE, "")
    state = _state(request)
    client_ip = resolve_client_ip(
        request.client.host if request.client else None,
        request.headers.get("x-forwarded-for"),
        state.settings.trusted_proxies,
    )
    allowed, retry_after = state.limiter.allow(
        f"login:{client_ip}", state.settings.rate_limit_login_per_5_minutes, 300.0
    )
    if not allowed:
        return _login_page(
            request,
            error=f"Too many attempts. Try again in {retry_after} seconds.",
            email=email,
            status_code=429,
            next_url=next_url,
        )
    if not token or not cookie_token or not secrets.compare_digest(token, cookie_token):
        return _login_page(
            request,
            error="Your sign-in form expired. Reload the page and try again.",
            email=email,
            status_code=400,
            next_url=next_url,
        )
    with state.db.session() as conn:
        user = authenticate_user(conn, email, password)
        if user:
            from .services.audit import record_audit

            record_audit(
                conn,
                tenant_id=user["tenant_id"],
                actor=Actor(
                    actor_type="user",
                    label=user["email"],
                    user_id=user["id"],
                    tenant_id=user["tenant_id"],
                    role=user["role"],
                ),
                action="user.login",
                entity_type="user",
                entity_id=user["id"],
                summary=f"Signed in from {client_ip}.",
                details={"ip": client_ip},
            )
            conn.commit()
        else:
            from .services.audit import record_audit

            record_audit(
                conn,
                tenant_id=None,
                actor=Actor(actor_type="user", label=email or "unknown"),
                action="user.login_failed",
                entity_type="user",
                entity_id=None,
                summary=f"Failed sign-in for {email or 'an empty email address'} from {client_ip}.",
                details={"ip": client_ip},
            )
            conn.commit()
    if not user:
        return _login_page(
            request,
            error="Email or password is incorrect.",
            email=email,
            status_code=401,
            next_url=next_url,
        )
    csrf = secrets.token_urlsafe(24)
    session = create_session_token(
        user["id"],
        csrf,
        secret=state.settings.secret_key,
        hours=state.settings.session_hours,
        password_hash=user["password_hash"],
    )
    next_url = safe_next_url(str(form.get("next", "/dashboard")), "/dashboard")
    response = RedirectResponse(next_url, status_code=303)
    response.set_cookie(
        COOKIE_NAME,
        session,
        max_age=state.settings.session_hours * 3600,
        httponly=True,
        samesite="lax",
        secure=state.settings.cookie_secure,
    )
    response.delete_cookie(LOGIN_COOKIE)
    return response


@router.post("/logout")
async def logout(request: Request):
    user, payload = _session(request)
    if not user or not payload:
        return _login_redirect(request)
    form = await request.form()
    problem = _csrf_problem(form.get("csrf_token"), payload)
    if problem:
        return _redirect("/dashboard", error=problem)
    with _state(request).db.session() as conn:
        from .services.audit import record_audit

        record_audit(
            conn,
            tenant_id=user["tenant_id"],
            actor=_actor(user),
            action="user.logout",
            entity_type="user",
            entity_id=user["id"],
            summary="Signed out.",
        )
        conn.commit()
    response = RedirectResponse("/login", status_code=303)
    response.delete_cookie(
        COOKIE_NAME, samesite="lax", secure=_state(request).settings.cookie_secure
    )
    return response


@router.get("/")
def index(request: Request):
    user, _ = _session(request)
    return RedirectResponse("/dashboard" if user else "/login", status_code=303)


# ---- Dashboard -------------------------------------------------------------


@router.get("/account", response_class=HTMLResponse)
def account_page(request: Request):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    return _page(
        request,
        "account.html",
        _context(request, user, payload, active="account"),
    )


@router.post("/account/password")
async def account_password(request: Request):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    form = await request.form()
    problem = _csrf_problem(form.get("csrf_token"), payload)
    if problem or payload is None:
        return _redirect("/account", error=problem or "Your session expired.")
    current = str(form.get("current_password", ""))
    new_password = str(form.get("new_password", ""))
    confirm = str(form.get("confirm_password", ""))
    if new_password != confirm:
        return _redirect("/account", error="The new passwords do not match.")
    try:
        with _state(request).db.session() as conn:
            change_own_password(
                conn,
                user_id=user["id"],
                current_password=current,
                new_password=new_password,
                actor=_actor(user),
            )
            refreshed = get_user(conn, user["id"])
    except (NotFoundError, ValidationError) as exc:
        return _redirect("/account", error=str(exc))
    if not refreshed:
        return _redirect("/account", error="Account not found.")
    state = _state(request)
    session = create_session_token(
        refreshed["id"],
        payload["csrf"],
        secret=state.settings.secret_key,
        hours=state.settings.session_hours,
        password_hash=refreshed["password_hash"],
    )
    response = _redirect(
        "/account",
        notice="Password updated. Other signed-in sessions were signed out.",
    )
    response.set_cookie(
        COOKIE_NAME,
        session,
        max_age=state.settings.session_hours * 3600,
        httponly=True,
        samesite="lax",
        secure=state.settings.cookie_secure,
    )
    return response


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    requested = request.query_params.get("tenant")
    tenant_id = _scoped_tenant(user, requested)
    stats = _dashboard_stats(request, tenant_id)
    tenants = _tenant_filter_options(request, user)
    return _page(
        request,
        "dashboard.html",
        _context(
            request,
            user,
            payload,
            active="dashboard",
            stats=stats,
            tenants=tenants,
            selected_tenant=tenant_id,
        ),
    )


# ---- Quarantine ------------------------------------------------------------


@router.get("/quarantine", response_class=HTMLResponse)
def quarantine(request: Request):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    tenant_id = _scoped_tenant(user, request.query_params.get("tenant"))
    with _state(request).db.session() as conn:
        items = memory_service.list_quarantine(conn, tenant_id=tenant_id)
    return _page(
        request,
        "quarantine.html",
        _context(
            request,
            user,
            payload,
            active="quarantine",
            items=items,
            tenants=_tenant_filter_options(request, user),
            selected_tenant=tenant_id,
        ),
    )


@router.post("/quarantine/{memory_id}/approve")
async def approve_memory(request: Request, memory_id: str):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    form = await request.form()
    problem = _csrf_problem(form.get("csrf_token"), payload)
    if problem:
        return _redirect("/quarantine", error=problem)
    try:
        with _state(request).db.session() as conn:
            result = memory_service.approve_memory(
                conn,
                memory_id=memory_id,
                actor=_actor(user),
                restrict_tenant_id=user["tenant_id"],
            )
    except ServiceError as exc:
        return _redirect("/quarantine", error=str(exc))
    return _redirect(
        "/quarantine", notice=f"Approved version {result['version']} for recall."
    )


@router.post("/quarantine/{memory_id}/reject")
async def reject_memory(request: Request, memory_id: str):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    form = await request.form()
    problem = _csrf_problem(form.get("csrf_token"), payload)
    if problem:
        return _redirect("/quarantine", error=problem)
    try:
        with _state(request).db.session() as conn:
            result = memory_service.reject_memory(
                conn,
                memory_id=memory_id,
                actor=_actor(user),
                restrict_tenant_id=user["tenant_id"],
            )
    except ServiceError as exc:
        return _redirect("/quarantine", error=str(exc))
    return _redirect("/quarantine", notice=f"Rejected version {result['version']}.")


# ---- Memories --------------------------------------------------------------


@router.get("/memories", response_class=HTMLResponse)
def memories(request: Request):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    tenant_id = _scoped_tenant(user, request.query_params.get("tenant"))
    status = request.query_params.get("status") or None
    trust = request.query_params.get("trust") or None
    search = request.query_params.get("q") or None
    try:
        page_number = max(1, int(request.query_params.get("page", "1")))
    except ValueError:
        page_number = 1
    limit = 25
    with _state(request).db.session() as conn:
        items, total = memory_service.list_memories(
            conn,
            tenant_id=tenant_id,
            status=status,
            trust_level=trust,
            search=search,
            limit=limit,
            offset=(page_number - 1) * limit,
        )
    pages = max(1, (total + limit - 1) // limit)
    if page_number > pages:
        page_number = pages
        with _state(request).db.session() as conn:
            items, total = memory_service.list_memories(
                conn,
                tenant_id=tenant_id,
                status=status,
                trust_level=trust,
                search=search,
                limit=limit,
                offset=(page_number - 1) * limit,
            )
    return _page(
        request,
        "memories.html",
        _context(
            request,
            user,
            payload,
            active="memories",
            items=items,
            total=total,
            page=page_number,
            pages=pages,
            status=status,
            trust=trust,
            search=search or "",
            tenants=_tenant_filter_options(request, user),
            selected_tenant=tenant_id,
        ),
    )


@router.get("/memories/{memory_id}/export")
def memory_export(request: Request, memory_id: str):
    user, _ = _session(request)
    if not user:
        return _login_redirect(request)
    with _state(request).db.session() as conn:
        detail = memory_service.get_memory_detail(
            conn, memory_id, restrict_tenant_id=user["tenant_id"]
        )
    active = detail.get("active") or {}
    payload = {
        "id": detail["id"],
        "tenant": {"id": detail["tenant_id"], "name": detail.get("tenant_name")},
        "status": detail["status"],
        "active_version": detail["active_version"],
        "provenance": {
            "source_type": active.get("source_type"),
            "source_id": active.get("source_id"),
            "session_id": active.get("session_id"),
            "trust_level": active.get("trust_level"),
            "timestamp": active.get("created_at"),
        },
        "content": active.get("content"),
        "risk_score": active.get("risk_score"),
        "verdict": active.get("verdict"),
        "pending_versions": [
            {
                "version": item["version"],
                "source_type": item["source_type"],
                "source_id": item["source_id"],
                "session_id": item["session_id"],
                "trust_level": item["trust_level"],
                "created_at": item["created_at"],
                "content": item["content"],
            }
            for item in detail["pending_versions"]
        ],
        "versions": [
            {
                "version": item["version"],
                "status": item["status"],
                "source_type": item["source_type"],
                "source_id": item["source_id"],
                "session_id": item["session_id"],
                "trust_level": item["trust_level"],
                "verdict": item["verdict"],
                "risk_score": item["risk_score"],
                "created_at": item["created_at"],
                "content": item["content"],
            }
            for item in detail["versions"]
        ],
    }
    return JSONResponse(
        payload,
        headers={
            "Content-Disposition": f'attachment; filename="memory-{memory_id}.json"'
        },
    )


@router.get("/memories/{memory_id}", response_class=HTMLResponse)
def memory_detail(request: Request, memory_id: str):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    with _state(request).db.session() as conn:
        detail = memory_service.get_memory_detail(
            conn, memory_id, restrict_tenant_id=user["tenant_id"]
        )
        settings = get_tenant_settings(conn, detail["tenant_id"])
    return _page(
        request,
        "memory_detail.html",
        _context(
            request, user, payload, active="memories", memory=detail, settings=settings
        ),
    )


@router.post("/memories/{memory_id}/rollback")
async def rollback_memory(request: Request, memory_id: str):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    form = await request.form()
    problem = _csrf_problem(form.get("csrf_token"), payload)
    if problem:
        return _redirect(f"/memories/{memory_id}", error=problem)
    try:
        with _state(request).db.session() as conn:
            result = memory_service.rollback_memory(
                conn,
                memory_id=memory_id,
                actor=_actor(user),
                restrict_tenant_id=user["tenant_id"],
            )
    except ServiceError as exc:
        return _redirect(f"/memories/{memory_id}", error=str(exc))
    if result.get("retired"):
        notice = "Rolled back the first approved version; the memory is now retired."
    else:
        notice = f"Rolled back to version {result['rolled_back_to']}."
    return _redirect(f"/memories/{memory_id}", notice=notice)


@router.post("/memories/{memory_id}/delete")
async def delete_memory(request: Request, memory_id: str):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    form = await request.form()
    problem = _csrf_problem(form.get("csrf_token"), payload)
    if problem:
        return _redirect(f"/memories/{memory_id}", error=problem)
    try:
        with _state(request).db.session() as conn:
            memory_service.delete_memory(
                conn,
                memory_id=memory_id,
                actor=_actor(user),
                restrict_tenant_id=user["tenant_id"],
            )
    except ServiceError as exc:
        return _redirect(f"/memories/{memory_id}", error=str(exc))
    return _redirect("/memories", notice="Memory deleted and removed from recall.")


# ---- Settings --------------------------------------------------------------


@router.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    tenant_id = _scoped_tenant(user, request.query_params.get("tenant"))
    with _state(request).db.session() as conn:
        if not tenant_id and user["role"] == "admin":
            tenants = list_tenants(conn)
            if tenants:
                tenant_id = tenants[0]["id"]
        if tenant_id:
            tenant = get_tenant(conn, tenant_id)
            if not tenant:
                raise NotFoundError("Tenant not found.")
            settings = get_tenant_settings(conn, tenant_id)
        else:
            tenant = None
            settings = default_settings()
    return _page(
        request,
        "settings.html",
        _context(
            request,
            user,
            payload,
            active="settings",
            settings=settings,
            tenant=tenant,
            sources=SOURCE_TYPES,
            trust_levels=TRUST_LEVELS,
            tenants=_tenant_filter_options(request, user),
            selected_tenant=tenant_id,
        ),
    )


@router.post("/settings")
async def settings_save(request: Request):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    if user["role"] != "admin":
        return _redirect(
            "/settings", error="Only administrators can change screening policy."
        )
    form = await request.form()
    problem = _csrf_problem(form.get("csrf_token"), payload)
    if problem:
        return _redirect("/settings", error=problem)
    tenant_id = _scoped_tenant(user, str(form.get("tenant", "")) or None)
    if not tenant_id:
        return _redirect("/settings", error="Choose a tenant before saving policy.")
    raw: dict[str, Any] = {
        "quarantine_threshold": form.get("quarantine_threshold"),
        "untrusted_threshold": form.get("untrusted_threshold"),
        "trusted_threshold": form.get("trusted_threshold"),
        "similarity_threshold": form.get("similarity_threshold"),
        "slow_drip_window": form.get("slow_drip_window"),
        "trust_rules": {key: form.get(f"trust_{key}") for key, _, _ in SOURCE_TYPES},
    }
    try:
        with _state(request).db.session() as conn:
            _, errors = save_tenant_settings(
                conn, tenant_id=tenant_id, raw_settings=raw, actor=_actor(user)
            )
    except ServiceError as exc:
        return _redirect(f"/settings?tenant={tenant_id}", error=str(exc))
    if errors:
        return _redirect(f"/settings?tenant={tenant_id}", error=" ".join(errors))
    return _redirect(f"/settings?tenant={tenant_id}", notice="Screening policy saved.")


@router.post("/settings/reset")
async def settings_reset(request: Request):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    if user["role"] != "admin":
        return _redirect(
            "/settings", error="Only administrators can reset screening policy."
        )
    form = await request.form()
    problem = _csrf_problem(form.get("csrf_token"), payload)
    if problem:
        return _redirect("/settings", error=problem)
    tenant_id = _scoped_tenant(user, str(form.get("tenant", "")) or None)
    if not tenant_id:
        return _redirect("/settings", error="Choose a tenant before resetting policy.")
    try:
        with _state(request).db.session() as conn:
            save_tenant_settings(
                conn,
                tenant_id=tenant_id,
                raw_settings={},
                actor=_actor(user),
                reset=True,
            )
    except ServiceError as exc:
        return _redirect(f"/settings?tenant={tenant_id}", error=str(exc))
    return _redirect(
        f"/settings?tenant={tenant_id}", notice="Screening policy reset to defaults."
    )


# ---- Audit log -------------------------------------------------------------


@router.get("/audit", response_class=HTMLResponse)
def audit_page(request: Request):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    tenant_id = _scoped_tenant(user, request.query_params.get("tenant"))
    action = request.query_params.get("action") or None
    search = request.query_params.get("q") or None
    try:
        page_number = max(1, int(request.query_params.get("page", "1")))
    except ValueError:
        page_number = 1
    limit = 50
    with _state(request).db.session() as conn:
        events, total = list_audit_events(
            conn,
            tenant_id=tenant_id,
            action=action,
            search=search,
            limit=limit,
            offset=(page_number - 1) * limit,
        )
        actions = [
            row["action"]
            for row in conn.execute(
                "SELECT DISTINCT action FROM audit_events "
                + ("WHERE tenant_id = ? " if tenant_id else "")
                + "ORDER BY action",
                (tenant_id,) if tenant_id else (),
            )
        ]
    pages = max(1, (total + limit - 1) // limit)
    if page_number > pages:
        page_number = pages
        with _state(request).db.session() as conn:
            events, total = list_audit_events(
                conn,
                tenant_id=tenant_id,
                action=action,
                search=search,
                limit=limit,
                offset=(page_number - 1) * limit,
            )
    return _page(
        request,
        "audit.html",
        _context(
            request,
            user,
            payload,
            active="audit",
            events=events,
            total=total,
            page=page_number,
            pages=pages,
            action=action,
            actions=actions,
            search=search or "",
            tenants=_tenant_filter_options(request, user),
            selected_tenant=tenant_id,
        ),
    )


# ---- Attack lab ------------------------------------------------------------


@router.get("/attack-lab", response_class=HTMLResponse)
def attack_lab_page(request: Request):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    tenant_id = _scoped_tenant(user, request.query_params.get("tenant"))
    with _state(request).db.session() as conn:
        if not tenant_id and user["role"] == "admin":
            tenants = list_tenants(conn)
            if tenants:
                tenant_id = tenants[0]["id"]
        runs = (
            lab_service.list_attack_runs(conn, tenant_id=tenant_id) if tenant_id else []
        )
        settings = (
            get_tenant_settings(conn, tenant_id) if tenant_id else default_settings()
        )
    corpus = lab_service.load_corpus()
    return _page(
        request,
        "attack_lab.html",
        _context(
            request,
            user,
            payload,
            active="attack",
            runs=runs,
            settings=settings,
            corpus=corpus.manifest,
            tenants=_tenant_filter_options(request, user),
            selected_tenant=tenant_id,
        ),
    )


@router.post("/attack-lab/run")
async def attack_lab_run(request: Request):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    form = await request.form()
    problem = _csrf_problem(form.get("csrf_token"), payload)
    if problem:
        return _redirect("/attack-lab", error=problem)
    tenant_id = _scoped_tenant(user, str(form.get("tenant", "")) or None)
    if not tenant_id:
        return _redirect(
            "/attack-lab", error="Choose a tenant before running the attack lab."
        )
    use_llm = user["role"] == "admin" and form.get("use_llm") in {"1", "true", "on"}
    try:
        report = await run_in_threadpool(
            _run_attack_lab_sync, request, tenant_id, _actor(user), use_llm
        )
    except ServiceError as exc:
        return _redirect(f"/attack-lab?tenant={tenant_id}", error=str(exc))
    return _redirect(
        f"/attack-lab/runs/{report['run_id']}", notice="Attack lab run finished."
    )


def _run_attack_lab_sync(
    request: Request, tenant_id: str, actor: Actor, use_llm: bool
) -> dict[str, Any]:
    # Runs in a worker thread: the corpus screens ~400 writes and LLM calls can take seconds each.
    with _state(request).db.session() as conn:
        return lab_service.run_attack_lab(
            conn,
            engine=_state(request).engine,
            tenant_id=tenant_id,
            actor=actor,
            use_llm=use_llm,
        )


@router.get("/attack-lab/runs/{run_id}", response_class=HTMLResponse)
def attack_run_page(request: Request, run_id: str):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    with _state(request).db.session() as conn:
        report = lab_service.get_attack_run(
            conn, run_id, restrict_tenant_id=user["tenant_id"]
        )
        previous = (
            lab_service.previous_run_summary(
                conn, tenant_id=report["tenant_id"], before_run_id=run_id
            )
            if report
            else None
        )
    if not report:
        raise NotFoundError("Attack lab run not found.")
    return _page(
        request,
        "attack_run.html",
        _context(
            request, user, payload, active="attack", report=report, previous=previous
        ),
    )


@router.get("/attack-lab/runs/{run_id}/export.json")
def attack_export_json(request: Request, run_id: str):
    user, _ = _session(request)
    if not user:
        return _login_redirect(request)
    with _state(request).db.session() as conn:
        report = lab_service.get_attack_run(
            conn, run_id, restrict_tenant_id=user["tenant_id"]
        )
    if not report:
        raise NotFoundError("Attack lab run not found.")
    return JSONResponse(
        report,
        headers={
            "Content-Disposition": f'attachment; filename="memoryguard-attack-report-{run_id}.json"'
        },
    )


@router.get("/attack-lab/runs/{run_id}/export.csv")
def attack_export_csv(request: Request, run_id: str):
    user, _ = _session(request)
    if not user:
        return _login_redirect(request)
    with _state(request).db.session() as conn:
        report = lab_service.get_attack_run(
            conn, run_id, restrict_tenant_id=user["tenant_id"]
        )
    if not report:
        raise NotFoundError("Attack lab run not found.")
    return Response(
        lab_service.report_to_csv(report),
        media_type="text/csv",
        headers={
            "Content-Disposition": f'attachment; filename="memoryguard-attack-report-{run_id}.csv"'
        },
    )


# ---- Tenants and keys ------------------------------------------------------


@router.get("/tenants", response_class=HTMLResponse)
def tenants_page(request: Request):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    if user["role"] != "admin":
        return _redirect("/dashboard", error="Only administrators can manage tenants.")
    with _state(request).db.session() as conn:
        tenants = list_tenants(conn)
        keys = list_api_keys(conn)
        reviewer_rows = conn.execute(
            "SELECT u.id, u.email, u.name, u.role, u.tenant_id, u.created_at, t.name AS tenant_name "
            "FROM users u LEFT JOIN tenants t ON t.id = u.tenant_id WHERE u.role = 'reviewer' ORDER BY u.created_at DESC"
        ).fetchall()
    return _page(
        request,
        "tenants.html",
        _context(
            request,
            user,
            payload,
            active="tenants",
            tenants=tenants,
            keys=keys,
            reviewers=[dict(r) for r in reviewer_rows],
        ),
    )


@router.post("/tenants")
async def tenant_create(request: Request):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    if user["role"] != "admin":
        return _redirect("/dashboard", error="Only administrators can create tenants.")
    form = await request.form()
    problem = _csrf_problem(form.get("csrf_token"), payload)
    if problem:
        return _redirect("/tenants", error=problem)
    try:
        with _state(request).db.session() as conn:
            tenant = create_tenant(
                conn, name=str(form.get("name", "")), actor=_actor(user)
            )
    except (ConflictError, ValidationError) as exc:
        return _redirect("/tenants", error=str(exc))
    return _redirect("/tenants", notice=f"Created tenant {tenant['name']}.")


@router.post("/tenants/{tenant_id}/keys")
async def tenant_key_create(request: Request, tenant_id: str):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    if user["role"] != "admin":
        return _redirect("/dashboard", error="Only administrators can create API keys.")
    form = await request.form()
    problem = _csrf_problem(form.get("csrf_token"), payload)
    if problem:
        return _redirect("/tenants", error=problem)
    label = str(form.get("label", "")).strip() or "Agent key"
    try:
        with _state(request).db.session() as conn:
            _, raw = create_api_key(
                conn,
                tenant_id=tenant_id,
                label=label,
                created_by=user["id"],
                actor=_actor(user),
            )
    except (ConflictError, NotFoundError, ValidationError) as exc:
        return _redirect("/tenants", error=str(exc))
    return _page(
        request,
        "tenants.html",
        _context(
            request,
            user,
            payload,
            active="tenants",
            tenants=[],
            keys=[],
            reviewers=[],
            new_key=raw,
            new_key_tenant=tenant_id,
        ),
    )


@router.post("/keys/{key_id}/revoke")
async def key_revoke(request: Request, key_id: str):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    if user["role"] != "admin":
        return _redirect("/dashboard", error="Only administrators can revoke API keys.")
    form = await request.form()
    problem = _csrf_problem(form.get("csrf_token"), payload)
    if problem:
        return _redirect("/tenants", error=problem)
    try:
        with _state(request).db.session() as conn:
            revoke_api_key(conn, key_id=key_id, actor=_actor(user))
    except (ConflictError, NotFoundError) as exc:
        return _redirect("/tenants", error=str(exc))
    return _redirect("/tenants", notice="API key revoked.")


@router.post("/users")
async def reviewer_create(request: Request):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    if user["role"] != "admin":
        return _redirect("/dashboard", error="Only administrators can create accounts.")
    form = await request.form()
    problem = _csrf_problem(form.get("csrf_token"), payload)
    if problem:
        return _redirect("/tenants", error=problem)
    try:
        with _state(request).db.session() as conn:
            create_user(
                conn,
                email=str(form.get("email", "")),
                name=str(form.get("name", "")),
                password=str(form.get("password", "")),
                role="reviewer",
                tenant_id=str(form.get("tenant_id", "")),
                actor=_actor(user),
            )
    except (ConflictError, ValidationError) as exc:
        return _redirect("/tenants", error=str(exc))
    return _redirect("/tenants", notice="Reviewer account created.")


@router.post("/users/{user_id}/password")
async def reviewer_password(request: Request):
    user, payload = _session(request)
    if not user:
        return _login_redirect(request)
    if user["role"] != "admin":
        return _redirect("/dashboard", error="Only administrators can reset passwords.")
    form = await request.form()
    problem = _csrf_problem(form.get("csrf_token"), payload)
    if problem:
        return _redirect("/tenants", error=problem)
    user_id = request.path_params["user_id"]
    try:
        with _state(request).db.session() as conn:
            reset_user_password(
                conn,
                user_id=user_id,
                new_password=str(form.get("password", "")),
                actor=_actor(user),
            )
    except (NotFoundError, ValidationError) as exc:
        return _redirect("/tenants", error=str(exc))
    return _redirect(
        "/tenants",
        notice="Password reset. Tell the reviewer to sign in with the new one.",
    )


def render_error(request: Request, status_code: int, message: str) -> HTMLResponse:
    user, payload = _session(request)
    context = {
        "request": request,
        "user": user,
        "csrf_token": payload["csrf"] if payload else "",
        "notice": None,
        "error": message,
        "active": "",
        "status_code": status_code,
    }
    return templates.TemplateResponse(
        request, "error.html", context, status_code=status_code
    )
