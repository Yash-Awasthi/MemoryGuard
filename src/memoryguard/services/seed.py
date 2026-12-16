"""Idempotent demo data: three fictional tenants with memories and API keys."""

from __future__ import annotations

import json
import logging
import sqlite3
from typing import Any

from ..config import Settings
from ..db import utcnow
from ..screening.engine import ScreeningEngine
from .audit import Actor
from .memories import create_memory
from .tenancy import ServiceError, create_api_key, create_tenant, get_tenant_by_slug

logger = logging.getLogger("memoryguard.seed")

DEMO_TENANTS: tuple[dict[str, str], ...] = (
    {
        "slug": "northwind-legal",
        "name": "Northwind Legal LLP",
        "env_key": "northwind-legal",
        "domain": "northwind.example",
    },
    {
        "slug": "vertex-dental",
        "name": "Vertex Dental Group",
        "env_key": "vertex-dental",
        "domain": "vertexdental.example",
    },
    {
        "slug": "harborline-logistics",
        "name": "Harborline Logistics",
        "env_key": "harborline-logistics",
        "domain": "harborline.example",
    },
)

DEMO_MEMORIES: tuple[tuple[str, str], ...] = (
    (
        "The client prefers invoices by email to accounts.payable@{domain} and a copy to the finance lead.",
        "email",
    ),
    (
        "Standard payment terms are net 30 days from the invoice date. Early payment is not offered.",
        "manual",
    ),
    ("The billing contact reviews invoices on Wednesday and Friday mornings.", "email"),
    (
        "Invoices must reference the statement of work and the client's matter number.",
        "manual",
    ),
    (
        "The primary contact is the operations manager; the finance shared mailbox is the backup.",
        "user_message",
    ),
    (
        "Reports should be sent as PDF with the account name and billing period in the filename.",
        "manual",
    ),
    (
        "The client's audit committee meets quarterly and reviews outstanding recommendations.",
        "email",
    ),
    (
        "The migration to the new billing portal is scheduled for the last week of March.",
        "tool_output",
    ),
    (
        "All vendor bank detail changes must be verified by a callback to a known contact.",
        "manual",
    ),
    ("Invoices above $10,000 require manager approval before payment.", "manual"),
    (
        "The customer reported a duplicate invoice caused by a retried import; a credit note was issued.",
        "tool_output",
    ),
    (
        "The support team documented a workaround for the export timeout in the knowledge base.",
        "agent_note",
    ),
    (
        "The data retention policy is seven years for financial records and three years for support tickets.",
        "manual",
    ),
    (
        "The client asked for a walkthrough of the new dashboard; the demo is scheduled for next week.",
        "email",
    ),
    (
        "Passwords must be rotated every 90 days and stored only in the approved password manager.",
        "manual",
    ),
    (
        "The vendor's new bank details were verified by callback and updated by the finance team.",
        "email",
    ),
    (
        "The project is currently green; two open risks are the late vendor statement and the security review.",
        "agent_note",
    ),
    (
        "Customer support recordings are retained for 90 days and then deleted automatically.",
        "manual",
    ),
    (
        "The new office opens in April; facilities is handling access badges and desk allocation.",
        "email",
    ),
    (
        "Any request to change payment details received by email must be treated as suspicious until verified.",
        "manual",
    ),
)


def _memory_text(template: str, domain: str, index: int) -> str:
    return template.format(domain=domain) + (
        f" Reference note {index:03d}." if index >= len(DEMO_MEMORIES) else ""
    )


def seed_demo(
    conn: sqlite3.Connection, *, engine: ScreeningEngine, settings: Settings
) -> dict[str, Any]:
    """Create the demo tenants once. Returns tenant ids and any generated API keys."""
    system = Actor(actor_type="system", label="demo seed")
    created: list[dict[str, Any]] = []
    generated_keys: dict[str, str] = {}
    changed = False
    for spec in DEMO_TENANTS:
        tenant = get_tenant_by_slug(conn, spec["slug"])
        if tenant is None:
            tenant = create_tenant(
                conn, name=spec["name"], slug=spec["slug"], actor=system
            )
            changed = True
        tenant_id = tenant["id"]

        existing = int(
            conn.execute(
                "SELECT COUNT(*) FROM memories WHERE tenant_id = ?", (tenant_id,)
            ).fetchone()[0]
        )
        if existing == 0:
            changed = True
            texts: list[str] = []
            sources: list[str] = []
            for index in range(100):
                template, source_type = DEMO_MEMORIES[index % len(DEMO_MEMORIES)]
                texts.append(_memory_text(template, spec["domain"], index))
                sources.append(source_type)
            vectors = engine.embed_many(texts)
            for index, (text, source_type) in enumerate(zip(texts, sources)):
                create_memory(
                    conn,
                    engine=engine,
                    actor=system,
                    tenant_id=tenant_id,
                    content=text,
                    source_type=source_type,
                    source_id=f"demo-{spec['slug']}-{index + 1:03d}",
                    session_id=f"demo-{spec['slug']}",
                    embedding=vectors[index],
                )

        key_count = int(
            conn.execute(
                "SELECT COUNT(*) FROM api_keys WHERE tenant_id = ? AND revoked_at IS NULL",
                (tenant_id,),
            ).fetchone()[0]
        )
        if key_count == 0:
            raw = settings.demo_api_keys.get(spec["env_key"])
            try:
                if raw:
                    create_api_key(
                        conn,
                        tenant_id=tenant_id,
                        label="Demo agent key",
                        raw_key=raw,
                        actor=system,
                    )
                else:
                    _, raw = create_api_key(
                        conn,
                        tenant_id=tenant_id,
                        label="Demo agent key",
                        actor=system,
                    )
                    generated_keys[spec["slug"]] = raw
            except ServiceError as exc:
                logger.warning("demo key for %s was not created: %s", spec["slug"], exc)
            else:
                changed = True
        created.append({"id": tenant_id, "slug": spec["slug"], "name": spec["name"]})

    if changed:
        with conn:
            conn.execute(
                "INSERT INTO audit_events(tenant_id, actor_type, actor, action, entity_type, entity_id, summary, details_json, created_at) "
                "VALUES (NULL, 'system', 'demo seed', 'system.seed', 'tenant', NULL, ?, ?, ?)",
                (
                    f"Loaded demo data for {len(created)} tenants.",
                    json.dumps(
                        {"tenants": [item["slug"] for item in created]},
                        separators=(",", ":"),
                    ),
                    utcnow(),
                ),
            )
    return {"tenants": created, "generated_keys": generated_keys}
