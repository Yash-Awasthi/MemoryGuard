"""Tenants, local accounts, API keys and per-tenant policy settings."""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
from typing import Any

from ..config import Settings
from ..db import utcnow
from ..screening.policy import default_settings, normalize_settings, validate_settings
from ..security import (
    generate_api_key,
    hash_api_key,
    hash_password,
    is_api_key_format,
    password_problem,
    verify_password,
)
from .audit import Actor, record_audit

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,46}[a-z0-9]$")


class ServiceError(Exception):
    """Domain error with a message safe to show in the console or API."""


class ConflictError(ServiceError):
    pass


class NotFoundError(ServiceError):
    pass


class ValidationError(ServiceError):
    pass


def new_id(prefix: str, length: int = 20) -> str:
    return f"{prefix}_{secrets.token_hex(length // 2)}"


def slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.strip().lower()).strip("-")
    slug = re.sub(r"-{2,}", "-", slug)
    return slug[:48].strip("-")


# ---- Tenants ---------------------------------------------------------------


def list_tenants(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT t.*,
               (SELECT COUNT(*) FROM memories m WHERE m.tenant_id = t.id AND m.status = 'active') AS active_memories,
               (SELECT COUNT(*) FROM api_keys k WHERE k.tenant_id = t.id AND k.revoked_at IS NULL) AS active_keys
        FROM tenants t ORDER BY t.name COLLATE NOCASE
        """
    ).fetchall()
    return [dict(row) for row in rows]


def get_tenant(conn: sqlite3.Connection, tenant_id: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM tenants WHERE id = ?", (tenant_id,)).fetchone()
    return dict(row) if row else None


def get_tenant_by_slug(conn: sqlite3.Connection, slug: str) -> dict[str, Any] | None:
    row = conn.execute("SELECT * FROM tenants WHERE slug = ?", (slug,)).fetchone()
    return dict(row) if row else None


def create_tenant(
    conn: sqlite3.Connection,
    *,
    name: str,
    actor: Actor | None = None,
    slug: str | None = None,
) -> dict[str, Any]:
    clean_name = " ".join(name.split())
    if len(clean_name) < 2 or len(clean_name) > 80:
        raise ValidationError("Tenant name must be between 2 and 80 characters.")
    clean_slug = slugify(slug or clean_name)
    if not SLUG_RE.match(clean_slug):
        raise ValidationError(
            "Tenant name must contain at least two letters or digits."
        )
    if conn.execute(
        "SELECT 1 FROM tenants WHERE slug = ? OR LOWER(name) = LOWER(?)",
        (clean_slug, clean_name),
    ).fetchone():
        raise ConflictError("A tenant with that name or slug already exists.")
    tenant_id = new_id("ten", 16)
    now = utcnow()
    try:
        with conn:
            conn.execute(
                "INSERT INTO tenants(id, name, slug, created_at) VALUES (?, ?, ?, ?)",
                (tenant_id, clean_name, clean_slug, now),
            )
            conn.execute(
                "INSERT INTO tenant_settings(tenant_id, settings_json, updated_at, updated_by) VALUES (?, ?, ?, ?)",
                (
                    tenant_id,
                    json.dumps(default_settings()),
                    now,
                    actor.label if actor else None,
                ),
            )
            if actor is not None:
                record_audit(
                    conn,
                    tenant_id=tenant_id,
                    actor=actor,
                    action="tenant.created",
                    entity_type="tenant",
                    entity_id=tenant_id,
                    summary=f"Created tenant '{clean_name}'.",
                    details={"slug": clean_slug},
                    created_at=now,
                )
    except sqlite3.IntegrityError as exc:
        raise ConflictError("A tenant with that name or slug already exists.") from exc
    return get_tenant(conn, tenant_id)  # type: ignore[return-value]


# ---- Users -----------------------------------------------------------------


def _row_to_user(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row else None


def get_user(conn: sqlite3.Connection, user_id: str) -> dict[str, Any] | None:
    return _row_to_user(
        conn.execute(
            "SELECT * FROM users WHERE id = ? AND is_active = 1", (user_id,)
        ).fetchone()
    )


def get_user_by_email(conn: sqlite3.Connection, email: str) -> dict[str, Any] | None:
    return _row_to_user(
        conn.execute(
            "SELECT * FROM users WHERE LOWER(email) = LOWER(?)", (email.strip(),)
        ).fetchone()
    )


def create_user(
    conn: sqlite3.Connection,
    *,
    email: str,
    name: str,
    password: str,
    role: str = "admin",
    tenant_id: str | None = None,
    actor: Actor | None = None,
) -> dict[str, Any]:
    clean_email = email.strip().lower()
    if (
        not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", clean_email)
        or len(clean_email) > 200
    ):
        raise ValidationError("Enter a valid email address.")
    if role not in {"admin", "reviewer"}:
        raise ValidationError("Role must be admin or reviewer.")
    if role == "reviewer":
        if not tenant_id:
            raise ValidationError("Reviewer accounts must belong to a tenant.")
        if not get_tenant(conn, tenant_id):
            raise ValidationError("Tenant not found.")
    problem = password_problem(password)
    if problem:
        raise ValidationError(problem)
    if conn.execute(
        "SELECT 1 FROM users WHERE LOWER(email) = LOWER(?)", (clean_email,)
    ).fetchone():
        raise ConflictError("An account with that email already exists.")
    user_id = new_id("usr", 16)
    now = utcnow()
    with conn:
        conn.execute(
            "INSERT INTO users(id, email, name, password_hash, role, tenant_id, is_active, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
            (
                user_id,
                clean_email,
                " ".join(name.split()) or clean_email,
                hash_password(password),
                role,
                tenant_id if role == "reviewer" else None,
                now,
            ),
        )
        if actor is not None:
            record_audit(
                conn,
                tenant_id=tenant_id if role == "reviewer" else None,
                actor=actor,
                action="user.created",
                entity_type="user",
                entity_id=user_id,
                summary=f"Created {role} account {clean_email}.",
                details={
                    "email": clean_email,
                    "role": role,
                    "tenant_id": tenant_id if role == "reviewer" else None,
                },
                created_at=now,
            )
    return get_user(conn, user_id)  # type: ignore[return-value]


def change_own_password(
    conn: sqlite3.Connection,
    *,
    user_id: str,
    current_password: str,
    new_password: str,
    actor: Actor,
) -> None:
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise NotFoundError("Account not found.")
    if not verify_password(current_password, row["password_hash"]):
        raise ValidationError("Current password is incorrect.")
    problem = password_problem(new_password)
    if problem:
        raise ValidationError(problem)
    if new_password == current_password:
        raise ValidationError("Choose a password different from the current one.")
    now = utcnow()
    with conn:
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (hash_password(new_password), user_id),
        )
        record_audit(
            conn,
            tenant_id=row["tenant_id"],
            actor=actor,
            action="user.password_changed",
            entity_type="user",
            entity_id=user_id,
            summary="Changed the account password.",
            details={},
            created_at=now,
        )


def reset_user_password(
    conn: sqlite3.Connection,
    *,
    user_id: str,
    new_password: str,
    actor: Actor,
) -> None:
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        raise NotFoundError("Account not found.")
    problem = password_problem(new_password)
    if problem:
        raise ValidationError(problem)
    now = utcnow()
    with conn:
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (hash_password(new_password), user_id),
        )
        record_audit(
            conn,
            tenant_id=row["tenant_id"],
            actor=actor,
            action="user.password_reset",
            entity_type="user",
            entity_id=user_id,
            summary=f"Reset the password for {row['email']}.",
            details={"email": row["email"]},
            created_at=now,
        )


def authenticate_user(
    conn: sqlite3.Connection, email: str, password: str
) -> dict[str, Any] | None:
    row = get_user_by_email(conn, email)
    if not row or not row["is_active"]:
        # Burn comparable time to reduce account-enumeration timing differences.
        verify_password(
            password,
            "pbkdf2_sha256$600000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        return None
    if not verify_password(password, row["password_hash"]):
        return None
    return row


def set_password(conn: sqlite3.Connection, email: str, password: str) -> None:
    problem = password_problem(password)
    if problem:
        raise ValidationError(problem)
    user = get_user_by_email(conn, email)
    if not user:
        raise NotFoundError("No account found with that email address.")
    conn.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (hash_password(password), user["id"]),
    )
    conn.commit()


def bootstrap_admin(conn: sqlite3.Connection, settings: Settings) -> bool:
    """Create the first admin account from environment values when the users table is empty."""
    count = int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
    if count > 0:
        return False
    problem = password_problem(settings.admin_password)
    if problem:
        raise RuntimeError(
            "No console account exists yet and MEMORYGUARD_ADMIN_PASSWORD is not usable "
            f"({problem.rstrip('.')}). Run the install script or set a password of at least 12 characters."
        )
    try:
        user = create_user(
            conn,
            email=settings.admin_email,
            name=settings.admin_name,
            password=settings.admin_password,
            role="admin",
        )
    except ServiceError as exc:
        raise RuntimeError(f"Could not create the first admin account: {exc}") from exc
    system = Actor(actor_type="system", label="system")
    with conn:
        record_audit(
            conn,
            tenant_id=None,
            actor=system,
            action="system.bootstrap",
            entity_type="user",
            entity_id=user["id"],
            summary=f"Created first administrator account {user['email']}.",
            details={"email": user["email"]},
        )
    return True


# ---- API keys --------------------------------------------------------------


def list_api_keys(
    conn: sqlite3.Connection, tenant_id: str | None = None
) -> list[dict[str, Any]]:
    params: list[Any] = []
    where = ""
    if tenant_id:
        where = "WHERE k.tenant_id = ?"
        params.append(tenant_id)
    rows = conn.execute(
        f"""
        SELECT k.id, k.tenant_id, k.label, k.key_prefix, k.created_at, k.last_used_at, k.revoked_at, t.name AS tenant_name
        FROM api_keys k JOIN tenants t ON t.id = k.tenant_id
        {where}
        ORDER BY k.created_at DESC
        """,
        params,
    ).fetchall()
    return [dict(row) for row in rows]


def create_api_key(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    label: str,
    created_by: str | None = None,
    actor: Actor | None = None,
    raw_key: str | None = None,
    commit: bool = True,
) -> tuple[dict[str, Any], str]:
    tenant = get_tenant(conn, tenant_id)
    if not tenant:
        raise NotFoundError("Tenant not found.")
    clean_label = " ".join(label.split())
    if len(clean_label) < 2 or len(clean_label) > 80:
        raise ValidationError("Key label must be between 2 and 80 characters.")
    if raw_key is None:
        generated = generate_api_key()
        raw, prefix, key_hash = generated.raw, generated.prefix, generated.key_hash
    else:
        raw = raw_key.strip()
        if not is_api_key_format(raw):
            raise ValidationError(
                "API key must look like mg_live_<8 hex characters>_<secret>."
            )
        prefix = "_".join(raw.split("_")[:3])
        key_hash = hash_api_key(raw)
    if conn.execute(
        "SELECT 1 FROM api_keys WHERE key_hash = ?", (key_hash,)
    ).fetchone():
        raise ConflictError("That API key already exists.")
    key_id = new_id("key", 16)
    now = utcnow()
    conn.execute(
        "INSERT INTO api_keys(id, tenant_id, label, key_prefix, key_hash, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (key_id, tenant_id, clean_label, prefix, key_hash, created_by, now),
    )
    if actor is not None:
        record_audit(
            conn,
            tenant_id=tenant_id,
            actor=actor,
            action="api_key.created",
            entity_type="api_key",
            entity_id=key_id,
            summary=f"Created API key '{clean_label}' ({prefix}) for {tenant['name']}.",
            details={"label": clean_label, "prefix": prefix},
            created_at=now,
        )
    if commit:
        conn.commit()
    row = conn.execute(
        "SELECT k.id, k.tenant_id, k.label, k.key_prefix, k.created_at, k.last_used_at, k.revoked_at, t.name AS tenant_name "
        "FROM api_keys k JOIN tenants t ON t.id = k.tenant_id WHERE k.id = ?",
        (key_id,),
    ).fetchone()
    return dict(row), raw


def revoke_api_key(conn: sqlite3.Connection, *, key_id: str, actor: Actor) -> None:
    row = conn.execute("SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()
    if not row:
        raise NotFoundError("API key not found.")
    if actor.tenant_id and row["tenant_id"] != actor.tenant_id:
        raise NotFoundError("API key not found.")
    if row["revoked_at"]:
        raise ConflictError("That API key is already revoked.")
    now = utcnow()
    with conn:
        conn.execute("UPDATE api_keys SET revoked_at = ? WHERE id = ?", (now, key_id))
        record_audit(
            conn,
            tenant_id=row["tenant_id"],
            actor=actor,
            action="api_key.revoked",
            entity_type="api_key",
            entity_id=key_id,
            summary=f"Revoked API key '{row['label']}' ({row['key_prefix']}).",
            details={"label": row["label"], "prefix": row["key_prefix"]},
            created_at=now,
        )


def authenticate_api_key(
    conn: sqlite3.Connection, raw_key: str
) -> dict[str, Any] | None:
    if not raw_key or not is_api_key_format(raw_key):
        return None
    key_hash = hash_api_key(raw_key)
    row = conn.execute(
        """
        SELECT k.id AS key_id, k.label AS key_label, k.key_prefix, k.tenant_id, k.revoked_at, t.name AS tenant_name, t.slug AS tenant_slug
        FROM api_keys k JOIN tenants t ON t.id = k.tenant_id WHERE k.key_hash = ?
        """,
        (key_hash,),
    ).fetchone()
    if not row or row["revoked_at"]:
        return None
    # Update last-used at most once a minute to avoid a write on every request.
    now = utcnow()
    conn.execute(
        "UPDATE api_keys SET last_used_at = ? WHERE id = ? AND (last_used_at IS NULL OR last_used_at < ?)",
        (now, row["key_id"], now[:16] + ":00Z"),
    )
    conn.commit()
    return dict(row)


# ---- Policy settings -------------------------------------------------------


def get_tenant_settings(conn: sqlite3.Connection, tenant_id: str) -> dict[str, Any]:
    row = conn.execute(
        "SELECT settings_json FROM tenant_settings WHERE tenant_id = ?", (tenant_id,)
    ).fetchone()
    if not row:
        return default_settings()
    try:
        return normalize_settings(json.loads(row["settings_json"]))
    except (json.JSONDecodeError, TypeError):
        return default_settings()


def save_tenant_settings(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    raw_settings: dict[str, Any],
    actor: Actor,
    reset: bool = False,
    base_url: str = "",
) -> tuple[dict[str, Any], list[str]]:
    tenant = get_tenant(conn, tenant_id)
    if not tenant:
        raise NotFoundError("Tenant not found.")
    normalized: dict[str, Any]
    errors: list[str]
    if reset:
        normalized, errors = default_settings(), []
    else:
        normalized, errors = validate_settings(raw_settings)
    if errors:
        return normalize_settings(raw_settings), errors
    now = utcnow()
    with conn:
        conn.execute(
            """
            INSERT INTO tenant_settings(tenant_id, settings_json, updated_at, updated_by) VALUES (?, ?, ?, ?)
            ON CONFLICT(tenant_id) DO UPDATE SET settings_json = excluded.settings_json, updated_at = excluded.updated_at, updated_by = excluded.updated_by
            """,
            (tenant_id, json.dumps(normalized), now, actor.label),
        )
        action = "settings.reset" if reset else "settings.updated"
        summary = (
            f"{'Reset' if reset else 'Updated'} screening policy for {tenant['name']}."
        )
        record_audit(
            conn,
            tenant_id=tenant_id,
            actor=actor,
            action=action,
            entity_type="tenant_settings",
            entity_id=tenant_id,
            summary=summary,
            details={"settings": normalized},
            created_at=now,
        )
    return normalized, []
