"""Audit trail helpers. Every consequential action is written in the same transaction as the change."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any

from ..db import utcnow

ACTION_LABELS: dict[str, str] = {
    "memory.write_allowed": "Write allowed",
    "memory.write_quarantined": "Write quarantined",
    "memory.update_allowed": "Update allowed",
    "memory.update_quarantined": "Update quarantined",
    "memory.approved": "Memory approved",
    "memory.rejected": "Memory rejected",
    "memory.rolled_back": "Memory rolled back",
    "memory.deleted": "Memory deleted",
    "settings.updated": "Settings updated",
    "settings.reset": "Settings reset",
    "api_key.created": "API key created",
    "api_key.revoked": "API key revoked",
    "tenant.created": "Tenant created",
    "attack_lab.run": "Attack lab run",
    "user.login": "Signed in",
    "user.login_failed": "Sign-in failed",
    "user.logout": "Signed out",
    "user.password_changed": "Password changed",
    "user.password_reset": "Password reset",
    "user.created": "Account created",
    "system.bootstrap": "Admin account created",
    "system.seed": "Demo data loaded",
}


@dataclass(frozen=True)
class Actor:
    actor_type: str  # user | api_key | system
    label: str
    user_id: str | None = None
    tenant_id: str | None = None
    role: str | None = None
    key_id: str | None = None


def record_audit(
    conn: sqlite3.Connection,
    *,
    tenant_id: str | None,
    actor: Actor,
    action: str,
    entity_type: str,
    entity_id: str | None,
    summary: str,
    details: dict[str, Any] | None = None,
    created_at: str | None = None,
) -> int:
    cursor = conn.execute(
        """
        INSERT INTO audit_events(tenant_id, actor_type, actor, action, entity_type, entity_id, summary, details_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            tenant_id,
            actor.actor_type,
            actor.label,
            action,
            entity_type,
            entity_id,
            summary,
            json.dumps(details or {}, default=str, separators=(",", ":")),
            created_at or utcnow(),
        ),
    )
    return int(cursor.lastrowid or 0)


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _row_to_audit(row: sqlite3.Row) -> dict[str, Any]:
    item = dict(row)
    try:
        item["details"] = json.loads(item.pop("details_json") or "{}")
    except json.JSONDecodeError:
        item["details"] = {}
    item["action_label"] = ACTION_LABELS.get(item["action"], item["action"])
    return item


def list_audit_events(
    conn: sqlite3.Connection,
    *,
    tenant_id: str | None = None,
    action: str | None = None,
    search: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[dict[str, Any]], int]:
    limit = max(1, min(int(limit), 500))
    offset = max(0, int(offset))
    where: list[str] = []
    params: list[Any] = []
    if tenant_id:
        where.append("a.tenant_id = ?")
        params.append(tenant_id)
    if action:
        where.append("a.action = ?")
        params.append(action)
    if search:
        needle = f"%{_escape_like(search.strip().lower())}%"
        where.append(
            "(LOWER(a.actor) LIKE ? ESCAPE '\\' OR LOWER(a.summary) LIKE ? ESCAPE '\\' OR LOWER(COALESCE(a.entity_id, '')) LIKE ? ESCAPE '\\')"
        )
        params.extend([needle, needle, needle])
    clause = f"WHERE {' AND '.join(where)}" if where else ""
    total = int(
        conn.execute(
            f"SELECT COUNT(*) FROM audit_events a {clause}", params
        ).fetchone()[0]
    )
    rows = conn.execute(
        f"""
        SELECT a.*, t.name AS tenant_name
        FROM audit_events a LEFT JOIN tenants t ON t.id = a.tenant_id
        {clause}
        ORDER BY a.id DESC LIMIT ? OFFSET ?
        """,
        [*params, limit, offset],
    ).fetchall()
    return [_row_to_audit(row) for row in rows], total
