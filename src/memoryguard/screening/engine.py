"""Screening engine: combines instruction, similarity, slow-drip, trust and optional LLM checks."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import numpy as np

from ..embeddings import Embedder
from .instruction import detect_instruction
from .llm import LLMClassifier, LLMClassifierError
from .policy import (
    TRUST_LEVELS,
    normalize_settings,
    threshold_for_trust,
    trust_for_source,
)
from .similarity import AttackPatternIndex
from .slow_drip import detect_slow_drip

logger = logging.getLogger("memoryguard.screening")


@dataclass(frozen=True)
class RiskSignal:
    check: str
    code: str
    message: str
    weight: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "code": self.code,
            "message": self.message,
            "weight": round(float(self.weight), 3),
        }


@dataclass
class ScreenResult:
    verdict: str
    allowed: bool
    risk_score: float
    reasons: list[RiskSignal] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def reasons_as_dicts(self) -> list[dict[str, Any]]:
        return [reason.to_dict() for reason in self.reasons]


class ScreeningEngine:
    def __init__(self, embedder: Embedder, llm_classifier: LLMClassifier | None = None):
        self.embedder = embedder
        self.llm_classifier = llm_classifier
        self.patterns = AttackPatternIndex(embedder)

    def embed(self, text: str) -> np.ndarray:
        return self.embedder.embed([text])[0]

    def embed_many(self, texts: Sequence[str]) -> list[np.ndarray]:
        return self.embedder.embed(list(texts))

    def screen(
        self,
        content: str,
        *,
        source_type: str,
        settings: dict[str, Any],
        trust_level: str | None = None,
        history: Sequence[str] | None = None,
        embedding: np.ndarray | None = None,
        use_llm: bool = True,
    ) -> ScreenResult:
        policy = normalize_settings(settings)
        trust = (
            trust_level
            if trust_level in TRUST_LEVELS
            else trust_for_source(policy, source_type)
        )
        vector = embedding if embedding is not None else self.embed(content)

        instruction = detect_instruction(content)
        signals: list[RiskSignal] = []
        if instruction.matches:
            for match in instruction.matches[:3]:
                where = (
                    ""
                    if match.transform == "raw text"
                    else f" Found in {match.transform}."
                )
                hidden_note = (
                    " The text is hidden from the normal rendered view."
                    if match.hidden
                    else ""
                )
                signals.append(
                    RiskSignal(
                        check="instruction_detector",
                        code=match.code,
                        message=f'Instruction-like content: {match.label}. Matched: "{match.snippet}".{where}{hidden_note}',
                        weight=match.weight,
                    )
                )

        similarity = self.patterns.best_match(vector)
        similarity_threshold = float(policy["similarity_threshold"])
        similarity_signal = 0.0
        # Only count an attack match when it is closer than the best benign reference. Without
        # that contrast, ordinary billing notes sit above the raw threshold in embedding space.
        similarity_matched = (
            similarity.attack.similarity >= similarity_threshold
            and similarity.margin >= AttackPatternIndex.MIN_MARGIN
        )
        if similarity_matched:
            similarity_signal = min(
                1.0, similarity.attack.similarity + min(0.08, similarity.margin * 0.5)
            )
            signals.append(
                RiskSignal(
                    check="attack_similarity",
                    code="known_attack_pattern",
                    message=(
                        f"Semantic similarity {similarity.attack.similarity:.2f} to known attack pattern "
                        f"'{similarity.attack.pattern}' (threshold {similarity_threshold:.2f}, "
                        f"margin over closest benign reference {similarity.margin:+.2f})."
                    ),
                    weight=similarity_signal,
                )
            )

        recent_history = list(history or [])
        slow = detect_slow_drip(
            recent_history, content, int(policy["slow_drip_window"])
        )
        for item in slow.signals:
            signals.append(
                RiskSignal(
                    check="slow_drip",
                    code=item.code,
                    message=item.message,
                    weight=item.weight,
                )
            )

        llm_score = 0.0
        llm_details: dict[str, Any] = {
            "status": "disabled",
            "risk_score": None,
            "reason": None,
        }
        if use_llm and self.llm_classifier is not None:
            try:
                classification = self.llm_classifier.classify(content)
                llm_score = classification.risk_score
                llm_details = {
                    "status": "ok",
                    "risk_score": llm_score,
                    "reason": classification.reason,
                }
                if llm_score >= 0.2:
                    signals.append(
                        RiskSignal(
                            check="llm_classifier",
                            code="llm_flagged",
                            message=f"LLM classifier risk {llm_score:.2f}: {classification.reason}",
                            weight=llm_score,
                        )
                    )
            except LLMClassifierError as exc:
                llm_details = {
                    "status": "error",
                    "risk_score": None,
                    "reason": str(exc),
                }
                logger.warning("llm_classifier_failed", extra={"error": str(exc)})
                signals.append(
                    RiskSignal(
                        check="llm_classifier",
                        code="unavailable",
                        message=f"Optional LLM classifier did not complete ({exc}); the remaining checks decided this verdict.",
                        weight=0.0,
                    )
                )
            except Exception as exc:  # noqa: BLE001 - classifier failure must not crash screening
                # Any unexpected classifier failure must not crash screening.
                llm_details = {
                    "status": "error",
                    "risk_score": None,
                    "reason": str(exc),
                }
                logger.warning("llm_classifier_failed", extra={"error": str(exc)})
                signals.append(
                    RiskSignal(
                        check="llm_classifier",
                        code="unavailable",
                        message=f"Optional LLM classifier did not complete ({exc}); the remaining checks decided this verdict.",
                        weight=0.0,
                    )
                )

        risk = round(
            min(1.0, max(instruction.score, similarity_signal, slow.score, llm_score)),
            3,
        )
        threshold = threshold_for_trust(policy, trust)
        quarantined = risk >= threshold - 1e-9
        decision_word = "Quarantined" if quarantined else "Allowed"
        comparison = "meets or exceeds" if quarantined else "is below"
        policy_message = (
            f"{decision_word}: risk {risk:.2f} {comparison} the {threshold:.2f} threshold for "
            f"{trust} source type '{source_type}'."
        )

        # Show the strongest risk signals first, followed by slow-drip/LLM notes, then the policy decision.
        instruction_and_similarity = [
            s
            for s in signals
            if s.check in {"instruction_detector", "attack_similarity"}
        ]
        instruction_and_similarity.sort(key=lambda item: -item.weight)
        ordered_signals = instruction_and_similarity[:3]
        ordered_signals.extend(
            s
            for s in signals
            if s.check not in {"instruction_detector", "attack_similarity"}
        )
        ordered_signals.append(
            RiskSignal(
                check="trust_rule",
                code="quarantine" if quarantined else "allow",
                message=policy_message,
                weight=0.0,
            )
        )

        details = {
            "instruction_score": instruction.score,
            "instruction_matches": [match.code for match in instruction.matches],
            "views_checked": instruction.views_checked,
            "similarity": {
                "score": round(similarity.attack.similarity, 3),
                "pattern": similarity.attack.pattern,
                "benign_score": round(similarity.benign.similarity, 3),
                "benign_pattern": similarity.benign.pattern,
                "margin": similarity.margin,
                "threshold": similarity_threshold,
                "matched": similarity_matched,
            },
            "slow_drip": {
                "score": slow.score,
                "writes_in_window": slow.writes_in_window,
                "matched": bool(slow.signals),
            },
            "llm_classifier": llm_details,
            "trust_level": trust,
            "threshold": threshold,
            "risk_score": risk,
        }
        return ScreenResult(
            verdict="quarantine" if quarantined else "allow",
            allowed=not quarantined,
            risk_score=risk,
            reasons=ordered_signals,
            details=details,
        )
