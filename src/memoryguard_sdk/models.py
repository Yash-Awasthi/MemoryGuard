"""Typed response models for the MemoryGuard API."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Provenance:
    source_type: str
    source_id: str
    session_id: str
    trust_level: str
    timestamp: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Provenance:
        return cls(
            source_type=str(data.get("source_type", "")),
            source_id=str(data.get("source_id", "")),
            session_id=str(data.get("session_id", "")),
            trust_level=str(data.get("trust_level", "untrusted")),
            timestamp=str(data.get("timestamp", "")),
        )


@dataclass(frozen=True)
class Memory:
    id: str
    content: str
    similarity: float
    trust_level: str
    handling: str
    risk_score: float
    version: int
    provenance: Provenance

    @property
    def is_quoted_data(self) -> bool:
        return self.handling == "quoted_data"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Memory:
        return cls(
            id=str(data.get("id", "")),
            content=str(data.get("content", "")),
            similarity=float(data.get("similarity", 0.0)),
            trust_level=str(data.get("trust_level", "untrusted")),
            handling=str(data.get("handling", "quoted_data")),
            risk_score=float(data.get("risk_score", 0.0)),
            version=int(data.get("version", 0)),
            provenance=Provenance.from_dict(data.get("provenance") or {}),
        )


@dataclass(frozen=True)
class WriteResult:
    memory_id: str
    version: int
    version_status: str
    memory_status: str
    allowed: bool
    verdict: str
    risk_score: float
    reasons: list[dict[str, Any]] = field(default_factory=list)
    provenance: Provenance | None = None
    message: str = ""

    @property
    def quarantined(self) -> bool:
        return not self.allowed

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WriteResult:
        provenance = data.get("provenance")
        return cls(
            memory_id=str(data.get("memory_id", "")),
            version=int(data.get("version", 0)),
            version_status=str(data.get("version_status", "")),
            memory_status=str(data.get("memory_status", "")),
            allowed=bool(data.get("allowed")),
            verdict=str(data.get("verdict", "")),
            risk_score=float(data.get("risk_score", 0.0)),
            reasons=list(data.get("reasons") or []),
            provenance=Provenance.from_dict(provenance) if provenance else None,
            message=str(data.get("message", "")),
        )


@dataclass(frozen=True)
class RecallResult:
    query: str
    items: list[Memory]

    def __len__(self) -> int:
        return len(self.items)

    def __iter__(self):
        return iter(self.items)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RecallResult:
        return cls(
            query=str(data.get("query", "")),
            items=[Memory.from_dict(item) for item in data.get("items") or []],
        )
