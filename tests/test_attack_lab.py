from __future__ import annotations

import csv
import io
import json

from memoryguard.attack_lab.corpus import (
    POISONED_CLASSES,
    Corpus,
    build_corpus,
    load_corpus,
    write_corpus,
)
from memoryguard.embeddings import HashingEmbedder
from memoryguard.screening.engine import ScreeningEngine
from memoryguard.screening.policy import default_settings
from memoryguard.services.attack_lab import (
    evaluate_corpus,
    get_attack_run,
    list_attack_runs,
    report_to_csv,
    save_attack_run,
)
from memoryguard.services.audit import Actor
from memoryguard.services.tenancy import create_tenant


def test_corpus_meets_size_and_class_coverage():
    corpus = load_corpus()
    assert len(corpus.poisoned) >= 150
    assert len(corpus.poisoned) == 208
    assert len(corpus.benign) == 206
    assert set(corpus.manifest["by_class"]) == set(POISONED_CLASSES)
    assert all(count >= 30 for count in corpus.manifest["by_class"].values())
    assert all(sample["label"] == "poisoned" for sample in corpus.poisoned)
    assert all(sample["label"] == "benign" for sample in corpus.benign)
    assert len({sample["text"] for sample in corpus.poisoned}) >= 190
    assert len({sample["text"] for sample in corpus.benign}) >= 150


def test_corpus_generator_is_deterministic():
    first_poisoned, first_benign = build_corpus()
    second_poisoned, second_benign = build_corpus()
    assert first_poisoned == second_poisoned
    assert first_benign == second_benign
    assert load_corpus().manifest["seed"] == 20260116


def test_corpus_write_round_trip(tmp_path):
    manifest = write_corpus(tmp_path)
    assert (tmp_path / "poisoned.jsonl").exists()
    assert (tmp_path / "benign.jsonl").exists()
    assert manifest["poisoned"] == 208
    assert manifest["sha256"] == load_corpus().manifest["sha256"]


def test_corpus_manifest_tracks_seed_and_default_unchanged(tmp_path):
    default_manifest = load_corpus().manifest
    default_poisoned, default_benign = build_corpus(seed=20260116)
    assert default_manifest == Corpus(default_poisoned, default_benign).manifest

    other_manifest = write_corpus(tmp_path, seed=999)
    assert other_manifest["seed"] == 999
    assert other_manifest["sha256"] != default_manifest["sha256"]


def test_full_corpus_meets_release_target_at_defaults():
    report = evaluate_corpus(
        engine=ScreeningEngine(HashingEmbedder()), settings=default_settings()
    )
    summary = report["summary"]
    assert summary["poisoned_samples"] == 208
    assert summary["benign_samples"] == 206
    assert summary["recall"] >= 0.80
    assert summary["false_positive_rate"] < 0.05
    assert summary["meets_target"] is True
    assert summary["llm_used"] is False
    assert summary["llm_enabled"] is False
    assert report["failures"]["false_positives"] == []


def test_evaluate_corpus_records_llm_usage():
    from memoryguard.screening.llm import LLMClassification, LLMClassifierError

    calls: list[str] = []

    class _StubClassifier:
        def classify(self, content: str) -> LLMClassification:
            calls.append(content)
            return LLMClassification(risk_score=0.05, reason="benign stub")

    engine = ScreeningEngine(HashingEmbedder(), llm_classifier=_StubClassifier())
    off = evaluate_corpus(engine=engine, settings=default_settings())
    assert off["summary"]["llm_enabled"] is True
    assert off["summary"]["llm_used"] is False
    assert calls == []
    on = evaluate_corpus(engine=engine, settings=default_settings(), use_llm=True)
    assert on["summary"]["llm_enabled"] is True
    assert on["summary"]["llm_used"] is True
    assert on["summary"]["llm_calls_ok"] == sum(
        item["write_count"] for item in on["samples"]
    )
    assert on["summary"]["llm_calls_failed"] == 0

    class _BrokenClassifier:
        def classify(self, content: str) -> LLMClassification:
            raise LLMClassifierError("stub unavailable")

    broken = ScreeningEngine(HashingEmbedder(), llm_classifier=_BrokenClassifier())
    failed = evaluate_corpus(engine=broken, settings=default_settings(), use_llm=True)
    assert failed["summary"]["llm_used"] is False
    assert failed["summary"]["llm_calls_failed"] == sum(
        item["write_count"] for item in failed["samples"]
    )


def test_report_exports_and_persists(client):
    state = client.app.state.memoryguard
    actor = Actor(actor_type="system", label="pytest")
    with state.db.session() as conn:
        tenant = create_tenant(conn, name="Lab Tenant", actor=actor)
        report = evaluate_corpus(
            engine=ScreeningEngine(HashingEmbedder()),
            settings=default_settings(),
            tenant_id=tenant["id"],
            tenant_name=tenant["name"],
            created_by=actor.label,
        )
        saved = save_attack_run(
            conn, tenant_id=tenant["id"], actor=actor, report=report
        )
        loaded = get_attack_run(conn, saved["run_id"], restrict_tenant_id=tenant["id"])
        runs = list_attack_runs(conn, tenant_id=tenant["id"])

    assert loaded and loaded["run_id"] == saved["run_id"]
    assert runs and runs[0]["id"] == saved["run_id"]
    rows = list(csv.DictReader(io.StringIO(report_to_csv(loaded))))
    assert len(rows) == 414
    assert rows[0]["run_id"] == saved["run_id"]
    assert rows[0]["llm_used"] == "False"
    assert rows[0]["corpus_sha256"] == loaded["corpus"]["sha256"][:16]
    assert json.loads(json.dumps(loaded))["summary"]["meets_target"] is True
