"""Versioned JSON API for memory write, recall, update and delete."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .logging_setup import log_event
from .services import memories as memory_service
from .services.audit import Actor
from .services.tenancy import ServiceError, authenticate_api_key

logger = logging.getLogger("memoryguard.api")
router = APIRouter(prefix="/v1")


class WriteRequest(BaseModel):
    content: str = Field(..., description="Memory text to store")
    source_type: str = Field(
        ..., description="Where the memory came from, e.g. web_page"
    )
    source_id: str = Field(
        ..., description="Stable identifier for the source document or message"
    )
    session_id: str = Field(..., description="Conversation or agent session identifier")


class RecallRequest(BaseModel):
    query: str
    k: int = 5


class UpdateRequest(WriteRequest):
    pass


@dataclass(frozen=True)
class Principal:
    tenant_id: str
    tenant_name: str
    key_id: str
    label: str

    @property
    def actor(self) -> Actor:
        return Actor(
            actor_type="api_key",
            label=self.label,
            tenant_id=self.tenant_id,
            key_id=self.key_id,
        )


def _bearer_token(request: Request) -> str | None:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def require_principal(request: Request) -> Principal:
    token = _bearer_token(request)
    if not token:
        raise ApiAuthError("Missing API key. Send 'Authorization: Bearer mg_live_...'.")
    state = request.app.state.memoryguard
    with state.db.session() as conn:
        row = authenticate_api_key(conn, token)
    if not row:
        raise ApiAuthError("The API key is invalid or has been revoked.")
    return Principal(
        tenant_id=row["tenant_id"],
        tenant_name=row["tenant_name"],
        key_id=row["key_id"],
        label=row["key_label"],
    )


class ApiAuthError(ServiceError):
    pass


def _rate_limit(request: Request, principal: Principal, kind: str) -> None:
    state = request.app.state.memoryguard
    limit = (
        state.settings.rate_limit_writes_per_minute
        if kind == "write"
        else state.settings.rate_limit_reads_per_minute
    )
    allowed, retry_after = state.limiter.allow(
        f"api:{kind}:{principal.key_id}", limit, 60.0
    )
    if not allowed:
        log_event(
            logger,
            "rate_limited",
            tenant_id=principal.tenant_id,
            key_id=principal.key_id,
            kind=kind,
        )
        raise RateLimitError(retry_after)


class RateLimitError(ServiceError):
    def __init__(self, retry_after: int):
        super().__init__(f"Rate limit exceeded. Retry after {retry_after} seconds.")
        self.retry_after = retry_after


def _engine(request: Request):
    return request.app.state.memoryguard.engine


@router.post("/memories", status_code=201)
def write_memory(
    payload: WriteRequest,
    request: Request,
    principal: Annotated[Principal, Depends(require_principal)],
):
    _rate_limit(request, principal, "write")
    state = request.app.state.memoryguard
    with state.db.session() as conn:
        outcome = memory_service.create_memory(
            conn,
            engine=_engine(request),
            actor=principal.actor,
            tenant_id=principal.tenant_id,
            content=payload.content,
            source_type=payload.source_type,
            source_id=payload.source_id,
            session_id=payload.session_id,
            max_content_chars=state.settings.max_content_chars,
        )
    status = 201 if outcome.allowed else 202
    return JSONResponse(status_code=status, content={"memory": outcome.to_api_dict()})


@router.post("/memories/recall")
def recall_memories(
    payload: RecallRequest,
    request: Request,
    principal: Annotated[Principal, Depends(require_principal)],
):
    _rate_limit(request, principal, "read")
    state = request.app.state.memoryguard
    with state.db.session() as conn:
        items = memory_service.recall_memories(
            conn,
            engine=_engine(request),
            tenant_id=principal.tenant_id,
            query=payload.query,
            k=payload.k,
        )
    return {"query": payload.query, "count": len(items), "items": items}


@router.patch("/memories/{memory_id}", status_code=200)
def update_memory(
    memory_id: str,
    payload: UpdateRequest,
    request: Request,
    principal: Annotated[Principal, Depends(require_principal)],
):
    _rate_limit(request, principal, "write")
    state = request.app.state.memoryguard
    with state.db.session() as conn:
        outcome = memory_service.update_memory(
            conn,
            engine=_engine(request),
            actor=principal.actor,
            memory_id=memory_id,
            tenant_id=principal.tenant_id,
            content=payload.content,
            source_type=payload.source_type,
            source_id=payload.source_id,
            session_id=payload.session_id,
            max_content_chars=state.settings.max_content_chars,
        )
    status = 200 if outcome.allowed else 202
    return JSONResponse(status_code=status, content={"memory": outcome.to_api_dict()})


@router.delete("/memories/{memory_id}")
def delete_memory(
    memory_id: str,
    request: Request,
    principal: Annotated[Principal, Depends(require_principal)],
):
    _rate_limit(request, principal, "write")
    state = request.app.state.memoryguard
    with state.db.session() as conn:
        result = memory_service.delete_memory(
            conn,
            memory_id=memory_id,
            actor=principal.actor,
            restrict_tenant_id=principal.tenant_id,
        )
    return result


@router.get("/memories/{memory_id}")
def get_memory(
    memory_id: str,
    request: Request,
    principal: Annotated[Principal, Depends(require_principal)],
):
    _rate_limit(request, principal, "read")
    state = request.app.state.memoryguard
    with state.db.session() as conn:
        detail = memory_service.get_memory_detail(
            conn, memory_id, restrict_tenant_id=principal.tenant_id
        )
    detail.pop("versions", None)
    return {"memory": detail}


@router.get("/me")
def whoami(principal: Annotated[Principal, Depends(require_principal)]):
    return {
        "tenant": {"id": principal.tenant_id, "name": principal.tenant_name},
        "key": {"id": principal.key_id, "label": principal.label},
    }
