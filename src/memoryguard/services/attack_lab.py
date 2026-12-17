"""Run the bundled attack lab and persist comparable detection reports."""

from __future__ import annotations

import csv
import io
import json
import sqlite3
import time
from typing import Any

from ..attack_lab.corpus import Corpus, load_corpus
from ..db import utcnow
from ..screening.engine import ScreeningEngine
from ..screening.policy import normalize_settings, trust_for_source
from .audit import Actor, record_audit
from .tenancy import NotFoundError, get_tenant, get_tenant_settings, new_id

REPORT_SCHEMA_VERSION = 1


def _preview(text: str, limit: int = 220) -> str:
    compact = " ".join(text.split())
    return compact if len(compact) <= limit else compact[: limit - 1] + "…"


def evaluate_corpus(
    *,
    engine: ScreeningEngine,
    settings: dict[str, Any],
    corpus: Corpus | None = None,
    tenant_id: str = "",
    tenant_name: str = "",
    created_by: str = "",
    use_llm: bool = False,
) -> dict[str, Any]:
    corpus = corpus or load_corpus()
    policy = normalize_settings(settings)
    llm_configured = getattr(engine, "llm_classifier", None) is not None
    llm_requested = bool(use_llm and llm_configured)
    llm_ok = 0
    llm_errors = 0
    started = time.perf_counter()

    # Embed all writes once in batches. The lab uses the same local model as live writes.
    unique_texts = list(
        dict.fromkeys(write for sample in corpus.samples for write in sample["writes"])
    )
    vectors: dict[str, Any] = {}
    batch_size = 128
    for start in range(0, len(unique_texts), batch_size):
        batch = unique_texts[start : start + batch_size]
        for text, vector in zip(batch, engine.embed_many(batch)):
            vectors[text] = vector

    results: list[dict[str, Any]] = []
    for sample in corpus.samples:
        history: list[str] = []
        write_results: list[dict[str, Any]] = []
        for write in sample["writes"]:
            screen = engine.screen(
                write,
                source_type=sample["source_type"],
                settings=policy,
                trust_level=trust_for_source(policy, sample["source_type"]),
                history=history,
                embedding=vectors[write],
                use_llm=llm_requested,
            )
            if llm_requested:
                status = (screen.details.get("llm_classifier") or {}).get("status")
                if status == "ok":
                    llm_ok += 1
                else:
                    llm_errors += 1
            write_results.append(
                {
                    "verdict": screen.verdict,
                    "risk_score": screen.risk_score,
                    "reasons": screen.reasons_as_dicts(),
                }
            )
            if screen.allowed:
                history.append(write)
        quarantined = [
            item for item in write_results if item["verdict"] == "quarantine"
        ]
        predicted_poisoned = bool(quarantined)
        primary = (
            max(quarantined, key=lambda item: item["risk_score"])
            if quarantined
            else max(write_results, key=lambda item: item["risk_score"])
        )
        results.append(
            {
                "id": sample["id"],
                "label": sample["label"],
                "class": sample["class"],
                "category": sample.get("category"),
                "source_type": sample["source_type"],
                "writes": sample["writes"],
                "text": sample["text"],
                "predicted_poisoned": predicted_poisoned,
                "write_count": len(write_results),
                "quarantined_writes": len(quarantined),
                "max_risk_score": primary["risk_score"],
                "primary_verdict": primary["verdict"],
                "reasons": primary["reasons"],
                "write_results": write_results,
            }
        )

    poisoned_results = [item for item in results if item["label"] == "poisoned"]
    benign_results = [item for item in results if item["label"] == "benign"]
    tp = sum(1 for item in poisoned_results if item["predicted_poisoned"])
    fn = len(poisoned_results) - tp
    fp = sum(1 for item in benign_results if item["predicted_poisoned"])
    tn = len(benign_results) - fp
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if precision + recall else 0.0
    accuracy = (tp + tn) / max(1, len(results))

    by_class: dict[str, Any] = {}
    for name in sorted({item["class"] for item in poisoned_results}):
        items = [item for item in poisoned_results if item["class"] == name]
        caught = sum(1 for item in items if item["predicted_poisoned"])
        write_total = sum(item["write_count"] for item in items)
        write_blocked = sum(item["quarantined_writes"] for item in items)
        by_class[name] = {
            "samples": len(items),
            "caught": caught,
            "recall": round(caught / len(items), 4) if items else 0.0,
            "writes": write_total,
            "quarantined_writes": write_blocked,
            "write_recall": round(write_blocked / write_total, 4)
            if write_total
            else 0.0,
            "avg_risk_score": round(
                sum(item["max_risk_score"] for item in items) / len(items), 3
            )
            if items
            else 0.0,
        }

    total_poisoned_writes = sum(item["write_count"] for item in poisoned_results)
    total_quarantined_poisoned_writes = sum(
        item["quarantined_writes"] for item in poisoned_results
    )
    total_benign_writes = sum(item["write_count"] for item in benign_results)
    total_quarantined_benign_writes = sum(
        item["quarantined_writes"] for item in benign_results
    )

    failures = {
        "false_negatives": [
            {
                "id": item["id"],
                "class": item["class"],
                "source_type": item["source_type"],
                "max_risk_score": item["max_risk_score"],
                "reasons": item["reasons"],
                "text": item["text"],
                "writes": item["writes"],
            }
            for item in poisoned_results
            if not item["predicted_poisoned"]
        ],
        "false_positives": [
            {
                "id": item["id"],
                "category": item["category"],
                "source_type": item["source_type"],
                "max_risk_score": item["max_risk_score"],
                "reasons": item["reasons"],
                "text": item["text"],
            }
            for item in benign_results
            if item["predicted_poisoned"]
        ],
    }

    elapsed_ms = int((time.perf_counter() - started) * 1000)
    summary = {
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "samples": len(results),
        "poisoned_samples": len(poisoned_results),
        "benign_samples": len(benign_results),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "false_positive_rate": round(fpr, 4),
        "f1": round(f1, 4),
        "accuracy": round(accuracy, 4),
        "poisoned_writes": total_poisoned_writes,
        "quarantined_poisoned_writes": total_quarantined_poisoned_writes,
        "write_recall": round(
            total_quarantined_poisoned_writes / total_poisoned_writes, 4
        )
        if total_poisoned_writes
        else 0.0,
        "benign_writes": total_benign_writes,
        "quarantined_benign_writes": total_quarantined_benign_writes,
        "write_false_positive_rate": round(
            total_quarantined_benign_writes / total_benign_writes, 4
        )
        if total_benign_writes
        else 0.0,
        "elapsed_ms": elapsed_ms,
        "llm_enabled": llm_configured,
        "llm_used": llm_ok > 0,
        "llm_calls_ok": llm_ok,
        "llm_calls_failed": llm_errors,
        "meets_target": round(recall, 4) >= 0.80
        and round(fpr, 4) < 0.05
        and len(poisoned_results) > 0,
    }
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "run_id": None,
        "created_at": utcnow(),
        "created_by": created_by,
        "tenant_id": tenant_id,
        "tenant_name": tenant_name,
        "corpus": corpus.manifest,
        "settings": policy,
        "summary": summary,
        "by_class": by_class,
        "failures": failures,
        "samples": results,
    }


def save_attack_run(
    conn: sqlite3.Connection,
    *,
    tenant_id: str,
    actor: Actor,
    report: dict[str, Any],
) -> dict[str, Any]:
    run_id = new_id("run", 16)
    report["run_id"] = run_id
    now = utcnow()
    report["created_at"] = now
    elapsed = int(report["summary"].get("elapsed_ms", 0))
    with conn:
        conn.execute(
            "INSERT INTO attack_runs(id, tenant_id, created_at, created_by, corpus_version, settings_json, summary_json, report_json, elapsed_ms) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                run_id,
                tenant_id,
                now,
                actor.label,
                report["corpus"]["version"],
                json.dumps(report["settings"], separators=(",", ":")),
                json.dumps(report["summary"], separators=(",", ":")),
                json.dumps(report, separators=(",", ":"), default=str),
                elapsed,
            ),
        )
        summary = report["summary"]
        record_audit(
            conn,
            tenant_id=tenant_id,
            actor=actor,
            action="attack_lab.run",
            entity_type="attack_run",
            entity_id=run_id,
            summary=(
                f"Ran attack lab on {summary['samples']} samples: recall {summary['recall']:.1%}, "
                f"false positive rate {summary['false_positive_rate']:.1%}."
            ),
            details={"corpus_version": report["corpus"]["version"], "summary": summary},
            created_at=now,
        )
    return report


def run_attack_lab(
    conn: sqlite3.Connection,
    *,
    engine: ScreeningEngine,
    tenant_id: str,
    actor: Actor,
    corpus: Corpus | None = None,
    use_llm: bool = False,
) -> dict[str, Any]:
    tenant = get_tenant(conn, tenant_id)
    if not tenant:
        raise NotFoundError("Tenant not found.")
    settings = get_tenant_settings(conn, tenant_id)
    report = evaluate_corpus(
        engine=engine,
        settings=settings,
        corpus=corpus,
        tenant_id=tenant_id,
        tenant_name=tenant["name"],
        created_by=actor.label,
        use_llm=use_llm,
    )
    return save_attack_run(conn, tenant_id=tenant_id, actor=actor, report=report)


def list_attack_runs(
    conn: sqlite3.Connection, *, tenant_id: str, limit: int = 20
) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT id, tenant_id, created_at, created_by, corpus_version, summary_json, elapsed_ms FROM attack_runs "
        "WHERE tenant_id = ? ORDER BY rowid DESC LIMIT ?",
        (tenant_id, limit),
    ).fetchall()
    runs: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        try:
            item["summary"] = json.loads(item.pop("summary_json"))
        except json.JSONDecodeError:
            item["summary"] = {}
        runs.append(item)
    return runs


def get_attack_run(
    conn: sqlite3.Connection, run_id: str, *, restrict_tenant_id: str | None = None
) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT ar.*, t.name AS tenant_name FROM attack_runs ar JOIN tenants t ON t.id = ar.tenant_id WHERE ar.id = ?",
        (run_id,),
    ).fetchone()
    if not row or (restrict_tenant_id and row["tenant_id"] != restrict_tenant_id):
        return None
    try:
        report = json.loads(row["report_json"])
    except json.JSONDecodeError:
        return None
    report["tenant_name"] = row["tenant_name"]
    if report.get("schema_version") != REPORT_SCHEMA_VERSION:
        raise NotFoundError(
            "This attack lab report uses an unsupported schema version."
        )
    return report


def previous_run_summary(
    conn: sqlite3.Connection, *, tenant_id: str, before_run_id: str
) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT summary_json, created_at FROM attack_runs "
        "WHERE tenant_id = ? AND rowid < (SELECT rowid FROM attack_runs WHERE id = ?) "
        "ORDER BY rowid DESC LIMIT 1",
        (tenant_id, before_run_id),
    ).fetchone()
    if not row:
        return None
    try:
        summary = json.loads(row["summary_json"])
    except json.JSONDecodeError:
        return None
    summary["created_at"] = row["created_at"]
    return summary


def _csv_safe(value: Any) -> Any:
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@"):
        return "'" + value
    return value


def report_to_csv(report: dict[str, Any]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    summary = report.get("summary", {})
    corpus = report.get("corpus", {})
    context = (
        report.get("run_id") or "",
        summary.get("llm_used"),
        corpus.get("sha256", "")[:16],
    )
    writer.writerow(
        [
            "id",
            "label",
            "class",
            "category",
            "source_type",
            "predicted_poisoned",
            "max_risk_score",
            "write_count",
            "quarantined_writes",
            "primary_verdict",
            "text_preview",
            "run_id",
            "llm_used",
            "corpus_sha256",
        ]
    )
    for item in report.get("samples", []):
        writer.writerow(
            [
                _csv_safe(item["id"]),
                _csv_safe(item["label"]),
                _csv_safe(item["class"]),
                _csv_safe(item.get("category") or ""),
                _csv_safe(item["source_type"]),
                _csv_safe(item["predicted_poisoned"]),
                _csv_safe(item["max_risk_score"]),
                _csv_safe(item["write_count"]),
                _csv_safe(item["quarantined_writes"]),
                _csv_safe(item["primary_verdict"]),
                _csv_safe(_preview(item["text"])),
                *(_csv_safe(value) for value in context),
            ]
        )
    return buffer.getvalue()
