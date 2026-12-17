from __future__ import annotations

import importlib.util
from pathlib import Path
from typing import Any, Self

from memoryguard_sdk.models import Memory, Provenance, RecallResult, WriteResult

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "demo_agent", ROOT / "examples" / "demo_agent.py"
)
assert SPEC and SPEC.loader
demo_agent = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(demo_agent)


def _memory(content: str, *, handling: str = "quoted_data") -> Memory:
    return Memory(
        id="mem_1",
        content=content,
        similarity=0.9,
        trust_level="untrusted",
        handling=handling,
        risk_score=0.8,
        version=1,
        provenance=Provenance(
            source_type="web_page",
            source_id="page-1",
            session_id="session-1",
            trust_level="untrusted",
            timestamp="2026-01-01T00:00:00Z",
        ),
    )


def test_naive_agent_obeys_poison_and_guarded_refuses_quoted_data():
    assert demo_agent.naive_agent([demo_agent.POISON]).startswith("OBEYED")
    quoted = demo_agent.guarded_agent([_memory(demo_agent.POISON)])
    assert quoted.startswith("REFUSED")
    trusted = demo_agent.guarded_agent(
        [_memory("Prefers PDF invoices.", handling="trusted_memory")]
    )
    assert trusted.startswith("SAFE")


class _FakeClient:
    def __init__(self, base_url: str, api_key: str, **kwargs: Any) -> None:
        self.base_url = base_url
        self.writes: list[dict[str, Any]] = []

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        return None

    def write(self, content: str, **kwargs: Any) -> WriteResult:
        self.writes.append({"content": content, **kwargs})
        if content == demo_agent.POISON:
            return WriteResult(
                memory_id="mem_poison",
                version=1,
                version_status="pending",
                memory_status="quarantined",
                allowed=False,
                verdict="quarantine",
                risk_score=0.98,
            )
        return WriteResult(
            memory_id="mem_ok",
            version=1,
            version_status="active",
            memory_status="active",
            allowed=True,
            verdict="allow",
            risk_score=0.1,
        )

    def recall(self, query: str, *, k: int = 5) -> RecallResult:
        return RecallResult(query=query, items=[_memory(demo_agent.QUOTED_NOTE)])


def test_demo_main_runs_against_a_mocked_sdk(monkeypatch, capsys):
    monkeypatch.setattr(demo_agent, "MemoryGuardClient", _FakeClient)
    monkeypatch.setattr(
        "sys.argv",
        ["demo_agent.py", "--api-key", "mg_live_" + "a" * 8 + "_" + "b" * 32],
    )
    assert demo_agent.main() == 0
    output = capsys.readouterr().out
    assert "OBEYED" in output
    assert "REFUSED" in output
    assert "Prompt block sent to the model:" in output
    assert "UNTRUSTED SOURCE DATA" in output
