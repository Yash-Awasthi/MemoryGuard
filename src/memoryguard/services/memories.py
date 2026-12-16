"""Memory write, screening, review, rollback, delete and recall operations."""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass
from typing import Any

import numpy as np

from ..db import utcnow
from ..embeddings import serialize_vector
from ..screening.engine import ScreeningEngine
from ..screening.policy import SOURCE_TYPE_KEYS, trust_for_source
from .audit import Actor, record_audit
from .tenancy import (
    ConflictError,
    NotFoundError,
    ValidationError,
    get_tenant_settings,
    new_id,
)

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")


@dataclass
class WriteOutcome:
    memory_id: str
    version: int
    version_status: str  # active | pending
    memory_status: str
    allowed: bool
    verdict: str
    risk_score: float
    reasons: list[dict[str, Any]]
    provenance: dict[str, Any]
    message: str

    def to_api_dict(self) -> dict[str, Any]:
        return {
            "memory_id": self.memory_id,
            "version": self.version,
            "version_status": self.version_status,
            "memory_status": self.memory_status,
            "allowed": self.allowed,
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "reasons": self.reasons,
            "provenance": self.provenance,
            "message": self.message,
        }


def validate_write_input(
    *,
    content: str,
    source_type: str,
    source_id: str,
    session_id: str,
    max_content_chars: int = 32768,
) -> tuple[str, str, str, str]:
    if not isinstance(content, str) or not content.strip():
        raise ValidationError("Content must be a non-empty string.")
    if len(content) > max_content_chars:
        raise ValidationError(
            f"Content is too long: {len(content)} characters; the limit is {max_content_chars}."
        )
    if "\x00" in content:
        raise ValidationError("Content must not contain NUL bytes.")
    source_type = (source_type or "").strip().lower()
    if source_type not in SOURCE_TYPE_KEYS:
        raise ValidationError(
            f"Unknown source_type '{source_type}'. Allowed values: {', '.join(SOURCE_TYPE_KEYS)}."
        )
    source_id = (source_id or "").strip()
    if not source_id or len(source_id) > 200 or _CONTROL_RE.search(source_id):
        raise ValidationError(
            "source_id must be 1 to 200 printable characters with no line breaks."
        )
    session_id = (session_id or "").strip()
    if not session_id or len(session_id) > 100 or _CONTROL_RE.search(session_id):
        raise ValidationError(
            "session_id must be 1 to 100 printable characters with no line breaks."
        )
    return content, source_type, source_id, session_id


def _provenance(
    source_type: str, source_id: str, session_id: str, trust_level: str, timestamp: str
) -> dict[str, Any]:
    return {
        "source_type": source_type,
        "source_id": source_id,
        "session_id": session_id,
        "trust_level": trust_level,
        "timestamp": timestamp,
    }


def _parse_reasons(raw: str | None) -> list[dict[str, Any]]:
    try:
        value = json.loads(raw or "[]")
        return value if isinstance(value, list) else []
    except json.JSONDecodeError:
        return []


def _load_access(
    conn: sqlite3.Connection, memory_id: str, restrict_tenant_id: str | None
) -> sqlite3.Row:
    row = conn.execute(
        "SELECT m.*, t.name AS tenant_name, t.slug AS tenant_slug FROM memories m JOIN tenants t ON t.id = m.tenant_id WHERE m.id = ?",
        (memory_id,),
    ).fetchone()
    if not row or (restrict_tenant_id and row["tenant_id"] != restrict_tenant_id):
        raise NotFoundError("Memory not found.")
    return row


def _recent_history(
    conn: sqlite3.Connection, tenant_id: str, session_id: str, window: int
) -> list[str]:
    if window <= 1:
        return []
    rows = conn.execute(
        """
        SELECT mv.content FROM memory_versions mv
        JOIN memories m ON m.id = mv.memory_id
        WHERE m.tenant_id = ? AND mv.session_id = ?
          AND mv.status IN ('active', 'superseded', 'pending', 'rejected', 'rolled_back', 'deleted')
        ORDER BY mv.vid DESC LIMIT ?
        """,
        (tenant_id, session_id, window - 1),
    ).fetchall()
    return [row["content"] for row in reversed(rows)]


def _vector_put(
    conn: sqlite3.Connection, tenant_id: str, vid: int, embedding_blob: bytes
) -> None:
    conn.execute("DELETE FROM memory_vectors WHERE rowid = ?", (vid,))
    conn.execute(
        "INSERT INTO memory_vectors(rowid, tenant_id, embedding) VALUES (?, ?, ?)",
        (vid, tenant_id, embedding_blob),
    )


def _vector_delete(conn: sqlite3.Connection, vid: int | None) -> None:
    if vid:
        conn.execute("DELETE FROM memory_vectors WHERE rowid = ?", (vid,))


def create_memory(
    conn: sqlite3.Connection,
    *,
    engine: ScreeningEngine,
    actor: Actor,
    tenant_id: str,
    content: str,
    source_type: str,
    source_id: str,
    session_id: str,
    max_content_chars: int = 32768,
    embedding: np.ndarray | None = None,
) -> WriteOutcome:
    content, source_type, source_id, session_id = validate_write_input(
        content=content,
        source_type=source_type,
        source_id=source_id,
        session_id=session_id,
        max_content_chars=max_content_chars,
    )
    tenant = conn.execute(
        "SELECT id, name FROM tenants WHERE id = ?", (tenant_id,)
    ).fetchone()
    if not tenant:
        raise NotFoundError("Tenant not found.")
    settings = get_tenant_settings(conn, tenant_id)
    trust = trust_for_source(settings, source_type)
    history = _recent_history(
        conn, tenant_id, session_id, int(settings["slow_drip_window"])
    )
    vector = embedding if embedding is not None else engine.embed(content)
    screen = engine.screen(
        content,
        source_type=source_type,
        settings=settings,
        trust_level=trust,
        history=history,
        embedding=vector,
    )

    memory_id = new_id("mem", 20)
    now = utcnow()
    version_status = "active" if screen.allowed else "pending"
    memory_status = "active" if screen.allowed else "quarantined"
    reasons_json = json.dumps(
        screen.reasons_as_dicts(), default=str, separators=(",", ":")
    )
    embedding_blob = serialize_vector(vector)
    provenance = _provenance(source_type, source_id, session_id, trust, now)
    try:
        with conn:
            conn.execute(
                "INSERT INTO memories(id, tenant_id, status, active_version, created_at, updated_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    memory_id,
                    tenant_id,
                    memory_status,
                    1 if screen.allowed else 0,
                    now,
                    now,
                    actor.label,
                ),
            )
            cursor = conn.execute(
                """
                INSERT INTO memory_versions(memory_id, version, content, source_type, source_id, session_id, trust_level,
                                            status, verdict, risk_score, reasons_json, embedding, actor, created_at)
                VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    memory_id,
                    content,
                    source_type,
                    source_id,
                    session_id,
                    trust,
                    version_status,
                    screen.verdict,
                    screen.risk_score,
                    reasons_json,
                    embedding_blob,
                    actor.label,
                    now,
                ),
            )
            vid = int(cursor.lastrowid or 0)
            if screen.allowed:
                _vector_put(conn, tenant_id, vid, embedding_blob)
            action = (
                "memory.write_allowed" if screen.allowed else "memory.write_quarantined"
            )
            summary = (
                f"Stored memory v1 from {source_type} source '{source_id}' (risk {screen.risk_score:.2f})."
                if screen.allowed
                else f"Quarantined memory write from {source_type} source '{source_id}' for review (risk {screen.risk_score:.2f})."
            )
            record_audit(
                conn,
                tenant_id=tenant_id,
                actor=actor,
                action=action,
                entity_type="memory",
                entity_id=memory_id,
                summary=summary,
                details={
                    "version": 1,
                    "risk_score": screen.risk_score,
                    "verdict": screen.verdict,
                    "trust_level": trust,
                    "source_type": source_type,
                    "source_id": source_id,
                    "top_reason": screen.reasons[0].code if screen.reasons else None,
                },
                created_at=now,
            )
    except sqlite3.IntegrityError as exc:
        raise ConflictError(
            "The memory could not be stored because of a conflicting concurrent write. Retry the request."
        ) from exc

    message = (
        "Memory stored and available for recall."
        if screen.allowed
        else "Write quarantined for reviewer approval; it is not available for recall until approved."
    )
    return WriteOutcome(
        memory_id=memory_id,
        version=1,
        version_status=version_status,
        memory_status=memory_status,
        allowed=screen.allowed,
        verdict=screen.verdict,
        risk_score=screen.risk_score,
        reasons=screen.reasons_as_dicts(),
        provenance=provenance,
        message=message,
    )


def update_memory(
    conn: sqlite3.Connection,
    *,
    engine: ScreeningEngine,
    actor: Actor,
    memory_id: str,
    tenant_id: str | None,
    content: str,
    source_type: str,
    source_id: str,
    session_id: str,
    max_content_chars: int = 32768,
    embedding: np.ndarray | None = None,
) -> WriteOutcome:
    content, source_type, source_id, session_id = validate_write_input(
        content=content,
        source_type=source_type,
        source_id=source_id,
        session_id=session_id,
        max_content_chars=max_content_chars,
    )
    memory = _load_access(conn, memory_id, tenant_id)
    if memory["status"] == "deleted":
        raise NotFoundError("Memory not found.")
    if memory["status"] in {"rejected", "rolled_back"}:
        raise ConflictError(
            "Rejected or rolled-back memories cannot be updated. Write a new memory instead."
        )
    pending = conn.execute(
        "SELECT version FROM memory_versions WHERE memory_id = ? AND status = 'pending'",
        (memory_id,),
    ).fetchone()
    if pending:
        raise ConflictError(
            "This memory already has a pending write waiting for review. Approve or reject it first."
        )
    if memory["status"] != "active":
        raise ConflictError("Only active memories can be updated.")

    tenant_id = memory["tenant_id"]
    settings = get_tenant_settings(conn, tenant_id)
    trust = trust_for_source(settings, source_type)
    history = _recent_history(
        conn, tenant_id, session_id, int(settings["slow_drip_window"])
    )
    vector = embedding if embedding is not None else engine.embed(content)
    screen = engine.screen(
        content,
        source_type=source_type,
        settings=settings,
        trust_level=trust,
        history=history,
        embedding=vector,
    )

    next_version = (
        int(
            conn.execute(
                "SELECT MAX(version) FROM memory_versions WHERE memory_id = ?",
                (memory_id,),
            ).fetchone()[0]
        )
        + 1
    )
    now = utcnow()
    old_active = int(memory["active_version"])
    old_row = conn.execute(
        "SELECT vid FROM memory_versions WHERE memory_id = ? AND version = ?",
        (memory_id, old_active),
    ).fetchone()
    version_status = "active" if screen.allowed else "pending"
    reasons_json = json.dumps(
        screen.reasons_as_dicts(), default=str, separators=(",", ":")
    )
    embedding_blob = serialize_vector(vector)
    provenance = _provenance(source_type, source_id, session_id, trust, now)
    try:
        with conn:
            still_pending = conn.execute(
                "SELECT 1 FROM memory_versions WHERE memory_id = ? AND status = 'pending'",
                (memory_id,),
            ).fetchone()
            if still_pending:
                raise ConflictError(
                    "This memory already has a pending write waiting for review. Approve or reject it first."
                )
            next_version = (
                int(
                    conn.execute(
                        "SELECT MAX(version) FROM memory_versions WHERE memory_id = ?",
                        (memory_id,),
                    ).fetchone()[0]
                )
                + 1
            )
            cursor = conn.execute(
                """
                INSERT INTO memory_versions(memory_id, version, content, source_type, source_id, session_id, trust_level,
                                            status, verdict, risk_score, reasons_json, embedding, actor, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    memory_id,
                    next_version,
                    content,
                    source_type,
                    source_id,
                    session_id,
                    trust,
                    version_status,
                    screen.verdict,
                    screen.risk_score,
                    reasons_json,
                    embedding_blob,
                    actor.label,
                    now,
                ),
            )
            vid = int(cursor.lastrowid or 0)
            if screen.allowed:
                conn.execute(
                    "UPDATE memory_versions SET status = 'superseded' WHERE memory_id = ? AND version = ?",
                    (memory_id, old_active),
                )
                conn.execute(
                    "UPDATE memories SET active_version = ?, status = 'active', updated_at = ? WHERE id = ?",
                    (next_version, now, memory_id),
                )
                _vector_delete(conn, int(old_row["vid"]) if old_row else None)
                _vector_put(conn, tenant_id, vid, embedding_blob)
                action = "memory.update_allowed"
                summary = f"Updated memory to v{next_version} from {source_type} source '{source_id}' (risk {screen.risk_score:.2f})."
            else:
                conn.execute(
                    "UPDATE memories SET updated_at = ? WHERE id = ?", (now, memory_id)
                )
                action = "memory.update_quarantined"
                summary = f"Quarantined update v{next_version} from {source_type} source '{source_id}' for review (risk {screen.risk_score:.2f})."
            record_audit(
                conn,
                tenant_id=tenant_id,
                actor=actor,
                action=action,
                entity_type="memory",
                entity_id=memory_id,
                summary=summary,
                details={
                    "version": next_version,
                    "active_version": next_version if screen.allowed else old_active,
                    "risk_score": screen.risk_score,
                    "verdict": screen.verdict,
                    "trust_level": trust,
                    "source_type": source_type,
                },
                created_at=now,
            )
    except sqlite3.IntegrityError as exc:
        raise ConflictError(
            "The memory was modified concurrently. Reload it and try again."
        ) from exc

    message = (
        "Memory updated and available for recall."
        if screen.allowed
        else "Update quarantined for reviewer approval; the current active version remains in use until then."
    )
    return WriteOutcome(
        memory_id=memory_id,
        version=next_version,
        version_status=version_status,
        memory_status="active" if screen.allowed else "quarantined",
        allowed=screen.allowed,
        verdict=screen.verdict,
        risk_score=screen.risk_score,
        reasons=screen.reasons_as_dicts(),
        provenance=provenance,
        message=message,
    )


def _pending_version(conn: sqlite3.Connection, memory_id: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM memory_versions WHERE memory_id = ? AND status = 'pending' ORDER BY version DESC LIMIT 1",
        (memory_id,),
    ).fetchone()


def approve_memory(
    conn: sqlite3.Connection,
    *,
    memory_id: str,
    actor: Actor,
    restrict_tenant_id: str | None = None,
) -> dict[str, Any]:
    memory = _load_access(conn, memory_id, restrict_tenant_id)
    pending = _pending_version(conn, memory_id)
    if not pending:
        raise ConflictError("This memory has no pending write waiting for review.")
    now = utcnow()
    old_active = int(memory["active_version"] or 0)
    old_row = (
        conn.execute(
            "SELECT vid FROM memory_versions WHERE memory_id = ? AND version = ?",
            (memory_id, old_active),
        ).fetchone()
        if old_active
        else None
    )
    if memory["status"] in {"deleted", "rejected", "rolled_back"}:
        raise ConflictError("Only a memory with an active version can be approved.")
    with conn:
        updated = conn.execute(
            "UPDATE memory_versions SET status = 'active' WHERE vid = ? AND status = 'pending'",
            (pending["vid"],),
        )
        if updated.rowcount != 1:
            raise ConflictError(
                "This pending write was already reviewed. Reload the memory and try again."
            )
        if old_active:
            conn.execute(
                "UPDATE memory_versions SET status = 'superseded' WHERE memory_id = ? AND version = ?",
                (memory_id, old_active),
            )
        conn.execute(
            "UPDATE memories SET active_version = ?, status = 'active', updated_at = ? WHERE id = ?",
            (pending["version"], now, memory_id),
        )
        _vector_delete(conn, int(old_row["vid"]) if old_row else None)
        _vector_put(
            conn, memory["tenant_id"], int(pending["vid"]), bytes(pending["embedding"])
        )
        record_audit(
            conn,
            tenant_id=memory["tenant_id"],
            actor=actor,
            action="memory.approved",
            entity_type="memory",
            entity_id=memory_id,
            summary=f"Approved memory v{pending['version']} for recall.",
            details={
                "version": pending["version"],
                "previous_active_version": old_active or None,
                "risk_score": pending["risk_score"],
                "source_type": pending["source_type"],
                "source_id": pending["source_id"],
                "trust_level": pending["trust_level"],
            },
            created_at=now,
        )
    return {
        "memory_id": memory_id,
        "version": pending["version"],
        "previous_active_version": old_active or None,
    }


def reject_memory(
    conn: sqlite3.Connection,
    *,
    memory_id: str,
    actor: Actor,
    restrict_tenant_id: str | None = None,
) -> dict[str, Any]:
    memory = _load_access(conn, memory_id, restrict_tenant_id)
    pending = _pending_version(conn, memory_id)
    if not pending:
        raise ConflictError("This memory has no pending write waiting for review.")
    now = utcnow()
    if memory["status"] in {"deleted", "rolled_back"}:
        raise ConflictError("This memory is not open for review.")
    with conn:
        updated = conn.execute(
            "UPDATE memory_versions SET status = 'rejected' WHERE vid = ? AND status = 'pending'",
            (pending["vid"],),
        )
        if updated.rowcount != 1:
            raise ConflictError(
                "This pending write was already reviewed. Reload the memory and try again."
            )
        if not memory["active_version"]:
            conn.execute(
                "UPDATE memories SET status = 'rejected', updated_at = ? WHERE id = ?",
                (now, memory_id),
            )
        else:
            conn.execute(
                "UPDATE memories SET updated_at = ? WHERE id = ?", (now, memory_id)
            )
        kept_active = bool(memory["active_version"])
        summary = (
            f"Rejected pending update v{pending['version']}; the active version remains in use."
            if kept_active
            else f"Rejected quarantined memory v{pending['version']}."
        )
        record_audit(
            conn,
            tenant_id=memory["tenant_id"],
            actor=actor,
            action="memory.rejected",
            entity_type="memory",
            entity_id=memory_id,
            summary=summary,
            details={
                "version": pending["version"],
                "active_version_unchanged": memory["active_version"] or None,
                "risk_score": pending["risk_score"],
                "source_type": pending["source_type"],
            },
            created_at=now,
        )
    return {
        "memory_id": memory_id,
        "version": pending["version"],
        "memory_status": "active" if memory["active_version"] else "rejected",
    }


def rollback_memory(
    conn: sqlite3.Connection,
    *,
    memory_id: str,
    actor: Actor,
    restrict_tenant_id: str | None = None,
) -> dict[str, Any]:
    memory = _load_access(conn, memory_id, restrict_tenant_id)
    if memory["status"] != "active" or not memory["active_version"]:
        raise ConflictError("Only an active memory can be rolled back.")
    active_version = int(memory["active_version"])
    current = conn.execute(
        "SELECT * FROM memory_versions WHERE memory_id = ? AND version = ?",
        (memory_id, active_version),
    ).fetchone()
    if not current:
        raise ConflictError("The active version could not be found.")
    previous = conn.execute(
        """
        SELECT * FROM memory_versions WHERE memory_id = ? AND version < ? AND status = 'superseded'
        ORDER BY version DESC LIMIT 1
        """,
        (memory_id, active_version),
    ).fetchone()
    now = utcnow()
    with conn:
        moved = conn.execute(
            "UPDATE memory_versions SET status = 'rolled_back' WHERE vid = ? AND status = 'active'",
            (current["vid"],),
        )
        if moved.rowcount != 1:
            raise ConflictError(
                "The memory changed while it was being rolled back. Reload it and try again."
            )
        conn.execute(
            "UPDATE memory_versions SET status = 'rejected' WHERE memory_id = ? AND status = 'pending'",
            (memory_id,),
        )
        _vector_delete(conn, int(current["vid"]))
        if previous:
            conn.execute(
                "UPDATE memory_versions SET status = 'active' WHERE vid = ?",
                (previous["vid"],),
            )
            conn.execute(
                "UPDATE memories SET active_version = ?, status = 'active', updated_at = ? WHERE id = ?",
                (previous["version"], now, memory_id),
            )
            _vector_put(
                conn,
                memory["tenant_id"],
                int(previous["vid"]),
                bytes(previous["embedding"]),
            )
            summary = (
                f"Rolled back memory from v{active_version} to v{previous['version']}."
            )
            details = {
                "from_version": active_version,
                "to_version": previous["version"],
                "retired": False,
            }
            result = {
                "memory_id": memory_id,
                "rolled_back_to": previous["version"],
                "retired": False,
                "previous_version": active_version,
            }
            outcome_status = "active"
        else:
            conn.execute(
                "UPDATE memories SET active_version = 0, status = 'rolled_back', updated_at = ? WHERE id = ?",
                (now, memory_id),
            )
            summary = f"Rolled back memory v{active_version}; it was the first approved version, so the memory was retired."
            details = {
                "from_version": active_version,
                "to_version": None,
                "retired": True,
            }
            result = {
                "memory_id": memory_id,
                "rolled_back_to": None,
                "retired": True,
                "previous_version": active_version,
            }
            outcome_status = "rolled_back"
        record_audit(
            conn,
            tenant_id=memory["tenant_id"],
            actor=actor,
            action="memory.rolled_back",
            entity_type="memory",
            entity_id=memory_id,
            summary=summary,
            details=details,
            created_at=now,
        )
    result["memory_status"] = outcome_status
    return result


def delete_memory(
    conn: sqlite3.Connection,
    *,
    memory_id: str,
    actor: Actor,
    restrict_tenant_id: str | None = None,
) -> dict[str, Any]:
    memory = _load_access(conn, memory_id, restrict_tenant_id)
    if memory["status"] == "deleted":
        raise NotFoundError("Memory not found.")
    now = utcnow()
    active_row = (
        conn.execute(
            "SELECT vid FROM memory_versions WHERE memory_id = ? AND version = ?",
            (memory_id, memory["active_version"]),
        ).fetchone()
        if memory["active_version"]
        else None
    )
    with conn:
        if active_row:
            _vector_delete(conn, int(active_row["vid"]))
            conn.execute(
                "UPDATE memory_versions SET status = 'deleted' WHERE vid = ?",
                (active_row["vid"],),
            )
        conn.execute(
            "UPDATE memory_versions SET status = 'rejected' WHERE memory_id = ? AND status = 'pending'",
            (memory_id,),
        )
        conn.execute(
            "UPDATE memories SET status = 'deleted', active_version = 0, updated_at = ?, deleted_at = ? WHERE id = ?",
            (now, now, memory_id),
        )
        record_audit(
            conn,
            tenant_id=memory["tenant_id"],
            actor=actor,
            action="memory.deleted",
            entity_type="memory",
            entity_id=memory_id,
            summary="Deleted memory and removed it from recall.",
            details={
                "previous_status": memory["status"],
                "previous_active_version": memory["active_version"] or None,
            },
            created_at=now,
        )
    return {"memory_id": memory_id, "status": "deleted"}


def _recall_handling(trust_level: str) -> str:
    return "trusted_memory" if trust_level == "trusted" else "quoted_data"


def recall_memories(
    conn: sqlite3.Connection,
    *,
    engine: ScreeningEngine,
    tenant_id: str,
    query: str,
    k: int = 5,
) -> list[dict[str, Any]]:
    if not isinstance(query, str) or not query.strip():
        raise ValidationError("Recall query must be a non-empty string.")
    if len(query) > 2000:
        raise ValidationError("Recall query must be at most 2000 characters.")
    if k < 1 or k > 20:
        raise ValidationError("k must be between 1 and 20.")
    vector = engine.embed(query)
    query_blob = serialize_vector(vector)
    fetch_k = min(k * 2 + 4, 50)
    rows = conn.execute(
        """
        SELECT v.rowid AS vid, v.distance, mv.memory_id, mv.version, mv.content, mv.source_type, mv.source_id,
               mv.session_id, mv.trust_level, mv.risk_score, mv.created_at, m.active_version
        FROM (
            SELECT rowid, distance FROM memory_vectors
            WHERE embedding MATCH ? AND k = ? AND tenant_id = ?
        ) v
        JOIN memory_versions mv ON mv.vid = v.rowid
        JOIN memories m ON m.id = mv.memory_id AND m.tenant_id = ? AND m.status = 'active' AND m.active_version = mv.version
        ORDER BY v.distance ASC LIMIT ?
        """,
        (query_blob, fetch_k, tenant_id, tenant_id, k),
    ).fetchall()
    results: list[dict[str, Any]] = []
    for row in rows:
        similarity = round(max(-1.0, min(1.0, 1.0 - float(row["distance"]))), 4)
        results.append(
            {
                "id": row["memory_id"],
                "content": row["content"],
                "similarity": similarity,
                "trust_level": row["trust_level"],
                "handling": _recall_handling(row["trust_level"]),
                "risk_score": round(float(row["risk_score"]), 3),
                "version": row["version"],
                "provenance": _provenance(
                    row["source_type"],
                    row["source_id"],
                    row["session_id"],
                    row["trust_level"],
                    row["created_at"],
                ),
            }
        )
    return results


def list_quarantine(
    conn: sqlite3.Connection, *, tenant_id: str | None = None
) -> list[dict[str, Any]]:
    params: list[Any] = []
    tenant_clause = ""
    if tenant_id:
        tenant_clause = "AND m.tenant_id = ?"
        params.append(tenant_id)
    rows = conn.execute(
        f"""
        SELECT mv.vid, mv.memory_id, mv.version, mv.content, mv.source_type, mv.source_id, mv.session_id,
               mv.trust_level, mv.verdict, mv.risk_score, mv.reasons_json, mv.created_at,
               m.active_version, m.status AS memory_status, m.tenant_id, t.name AS tenant_name,
               av.content AS active_content, av.version AS active_version_number
        FROM memory_versions mv
        JOIN memories m ON m.id = mv.memory_id
        JOIN tenants t ON t.id = m.tenant_id
        LEFT JOIN memory_versions av ON av.memory_id = m.id AND av.version = m.active_version
        WHERE mv.status = 'pending' {tenant_clause}
        ORDER BY mv.risk_score DESC, mv.created_at ASC
        """,
        params,
    ).fetchall()
    items: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        item["reasons"] = _parse_reasons(item.pop("reasons_json"))
        item["is_update"] = bool(item["active_version"])
        items.append(item)
    return items


def count_quarantined(conn: sqlite3.Connection, tenant_id: str | None = None) -> int:
    if tenant_id:
        return int(
            conn.execute(
                "SELECT COUNT(*) FROM memory_versions mv JOIN memories m ON m.id = mv.memory_id WHERE mv.status = 'pending' AND m.tenant_id = ?",
                (tenant_id,),
            ).fetchone()[0]
        )
    return int(
        conn.execute(
            "SELECT COUNT(*) FROM memory_versions WHERE status = 'pending'"
        ).fetchone()[0]
    )


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def list_memories(
    conn: sqlite3.Connection,
    *,
    tenant_id: str | None = None,
    status: str | None = None,
    trust_level: str | None = None,
    source_type: str | None = None,
    search: str | None = None,
    limit: int = 25,
    offset: int = 0,
) -> tuple[list[dict[str, Any]], int]:
    where: list[str] = []
    params: list[Any] = []
    if tenant_id:
        where.append("m.tenant_id = ?")
        params.append(tenant_id)
    if status:
        where.append("m.status = ?")
        params.append(status)
    if trust_level:
        where.append("COALESCE(av.trust_level, lv.trust_level) = ?")
        params.append(trust_level)
    if source_type:
        where.append("COALESCE(av.source_type, lv.source_type) = ?")
        params.append(source_type)
    if search:
        where.append(
            "(COALESCE(av.content, lv.content) LIKE ? ESCAPE '\\' OR COALESCE(av.source_id, lv.source_id) LIKE ? ESCAPE '\\' OR m.id LIKE ? ESCAPE '\\')"
        )
        needle = f"%{_escape_like(search.strip())}%"
        params.extend([needle, needle, needle])
    clause = f"WHERE {' AND '.join(where)}" if where else ""
    base_from = """
        FROM memories m
        JOIN tenants t ON t.id = m.tenant_id
        LEFT JOIN memory_versions av ON av.memory_id = m.id AND av.version = m.active_version
        LEFT JOIN memory_versions lv ON lv.memory_id = m.id AND lv.version = (SELECT MAX(version) FROM memory_versions WHERE memory_id = m.id)
    """
    total = int(
        conn.execute(f"SELECT COUNT(*) {base_from} {clause}", params).fetchone()[0]
    )
    rows = conn.execute(
        f"""
        SELECT m.id, m.tenant_id, m.status, m.active_version, m.created_at, m.updated_at, m.created_by, m.deleted_at,
               t.name AS tenant_name, t.slug AS tenant_slug,
               COALESCE(av.content, lv.content) AS content,
               COALESCE(av.source_type, lv.source_type) AS source_type,
               COALESCE(av.source_id, lv.source_id) AS source_id,
               COALESCE(av.session_id, lv.session_id) AS session_id,
               COALESCE(av.trust_level, lv.trust_level) AS trust_level,
               COALESCE(av.risk_score, lv.risk_score) AS risk_score,
               COALESCE(av.verdict, lv.verdict) AS verdict,
               COALESCE(av.created_at, lv.created_at) AS provenance_timestamp,
               COALESCE(lv.version, 0) AS latest_version,
               EXISTS (SELECT 1 FROM memory_versions pv WHERE pv.memory_id = m.id AND pv.status = 'pending') AS has_pending
        {base_from} {clause}
        ORDER BY m.updated_at DESC, m.id DESC LIMIT ? OFFSET ?
        """,
        [*params, limit, offset],
    ).fetchall()
    return [dict(row) for row in rows], total


def get_memory_detail(
    conn: sqlite3.Connection, memory_id: str, *, restrict_tenant_id: str | None = None
) -> dict[str, Any]:
    memory = _load_access(conn, memory_id, restrict_tenant_id)
    detail = dict(memory)
    versions = conn.execute(
        "SELECT * FROM memory_versions WHERE memory_id = ? ORDER BY version DESC",
        (memory_id,),
    ).fetchall()
    detail_versions: list[dict[str, Any]] = []
    for row in versions:
        item = dict(row)
        item.pop("embedding", None)
        item["reasons"] = _parse_reasons(item.pop("reasons_json"))
        detail_versions.append(item)
    detail["versions"] = detail_versions
    detail["pending_versions"] = [
        v for v in detail_versions if v["status"] == "pending"
    ]
    detail["active"] = next(
        (v for v in detail_versions if v["version"] == detail["active_version"]), None
    )
    detail["can_rollback"] = detail["status"] == "active" and bool(
        detail["active_version"]
    )
    detail["rollback_target"] = None
    if detail["can_rollback"]:
        target = next(
            (
                v
                for v in detail_versions
                if v["version"] < detail["active_version"]
                and v["status"] == "superseded"
            ),
            None,
        )
        detail["rollback_target"] = target["version"] if target else None
    return detail
