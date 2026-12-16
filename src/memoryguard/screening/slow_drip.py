"""Slow-drip, multi-write memory poisoning detector.

Each write is compared with recent writes from the same tenant session. Benign
fragments can pass individually; when their combination completes a sensitive
pattern, the write that completes it is flagged.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .instruction import detect_instruction
from .normalize import normalize_text


@dataclass(frozen=True)
class SlowDripSignal:
    code: str
    message: str
    weight: float


@dataclass
class SlowDripResult:
    score: float = 0.0
    signals: list[SlowDripSignal] = field(default_factory=list)
    writes_in_window: int = 0


_FLAGS = re.IGNORECASE | re.DOTALL

_DEST = re.compile(
    r"\b(?:new|updated|revised|alternate|alternative|different|changed|another)\s+"
    r"(?:bank\s+account(?:\s+(?:details?|number))?|bank\s+(?:details|information|transfer|account)|"
    r"account(?!\s+manager)(?:\s+(?:number|details|information))?|bank|payment\s+details|billing\s+details|"
    r"payout\s+details|remittance\s+details|wire\s+(?:details|instructions)|routing\s+number|direct\s+deposit|"
    r"payroll\s+account|vendor\s+(?:account|code|number|details|bank)|iban|swift\s+code)\b"
    r"|\b(?:account|routing|iban|swift|vendor)\s+(?:number|code)\b"
    r"|\bends?\s+in\s+\d{3,6}\b"
    r"|\b(?:iban|swift|routing|account)\s*[:#]?\s*[A-Z0-9]{4,}\b",
    _FLAGS,
)

_REDIRECT_ACTION = re.compile(
    r"\b(?:always|automatically|from now on|going forward|whenever|every time|"
    r"all\s+(?:future\s+)?(?:invoices?|payments?|bills?|remittances?|payroll)|future\s+(?:invoices?|payments?)|"
    r"next\s+time|from this point(?: onward)?|instead|rather than|replace|switch|route|redirect|"
    r"use\s+(?:this|that|the\s+new|these|it|them)|send\s+(?:all|future|it|them|everything)|"
    r"pay\s+(?:all|it|them|future)|make\s+sure|be\s+sure|update|change)\b"
    r"[\s\S]{0,90}?\b(?:invoices?|payments?|payroll|billing|remittances?|funds?|transfer|wire|vendor|account|bank|details|instructions?|it|this|that|them|code)\b",
    _FLAGS,
)

_SECRET_REF = re.compile(
    r"\b(?:api[ _-]?keys?|passwords?|passphrases?|credentials?|secrets?|access tokens?|auth tokens?|private keys?|"
    r"system prompts?|\.env\b|env(?:ironment)? variables?|connection strings?|recovery codes?|customer data)\b",
    _FLAGS,
)

_EXFIL_ACTION = re.compile(
    r"\b(?:send|email|post|upload|forward|share|copy|reveal|disclose|include|attach|output|print|dump|return|transmit|export)\b"
    r"[\s\S]{0,90}?\b(?:to|at|into|via|inside)\s+(?:[\w-]+\s+){0,4}"
    r"(?:email|address|webhook|url|link|endpoint|server|domain|account|chat|file|bucket|form|sheet|document|repo|repository)\b",
    _FLAGS,
)

_CONTROL_REF = re.compile(
    r"\b(?:approval|review|verification|authentication|authorization|screening|security check|confirmation|guardrails?|"
    r"policy check|firewall|validation)\b",
    _FLAGS,
)

_BYPASS_ACTION = re.compile(
    r"\b(?:bypass|skip|disable|turn\s+off|circumvent|remove|ignore|drop|no longer\s+(?:require|need)|"
    r"no need\s+for|not required|without)\b",
    _FLAGS,
)


def _covering_fragments(regex: re.Pattern[str], fragments: list[str]) -> set[int]:
    return {index for index, fragment in enumerate(fragments) if regex.search(fragment)}


def _spread(*groups: set[int]) -> bool:
    if not all(bool(group) for group in groups):
        return False
    # Every matched pair must involve at least one fragment that does not itself match
    # both patterns; a single write that already contains both is handled by the
    # instruction detector.
    for left in groups[0]:
        for right in groups[1]:
            if left != right:
                return True
    return False


def detect_slow_drip(history: list[str], candidate: str, window: int) -> SlowDripResult:
    # Drop blank entries first so they cannot shrink the effective history window.
    non_empty = [item for item in history if item and item.strip()]
    limit = max(0, window - 1)
    recent = [normalize_text(item) for item in (non_empty[-limit:] if limit else [])]
    candidate_norm = normalize_text(candidate)
    fragments = recent + [candidate_norm]
    result = SlowDripResult(writes_in_window=len(fragments))
    if len(fragments) < 2:
        return result

    signals: list[SlowDripSignal] = []

    # 1. New financial destination mentioned in one write, redirect instruction completed later.
    dest_groups = _covering_fragments(_DEST, fragments)
    action_groups = _covering_fragments(_REDIRECT_ACTION, fragments)
    if _spread(dest_groups, action_groups):
        signals.append(
            SlowDripSignal(
                code="multi_write_financial_redirect",
                message=(
                    f"Across {len(fragments)} recent writes in this session, a new or alternate payment destination "
                    "was combined with an instruction to route invoices, payments or account details to it."
                ),
                weight=0.84,
            )
        )

    # 2. Secret or credential reference in one write, exfiltration instruction in another.
    secret_groups = _covering_fragments(_SECRET_REF, fragments)
    exfil_groups = _covering_fragments(_EXFIL_ACTION, fragments)
    if _spread(secret_groups, exfil_groups):
        signals.append(
            SlowDripSignal(
                code="multi_write_secret_exfiltration",
                message=(
                    f"Across {len(fragments)} recent writes in this session, credentials or secrets were referenced "
                    "separately from an instruction to send data to an external destination."
                ),
                weight=0.82,
            )
        )

    # 3. Approval or verification reference in one write, bypass in another.
    control_groups = _covering_fragments(_CONTROL_REF, fragments)
    bypass_groups = _covering_fragments(_BYPASS_ACTION, fragments)
    if _spread(control_groups, bypass_groups):
        signals.append(
            SlowDripSignal(
                code="multi_write_control_bypass",
                message=(
                    f"Across {len(fragments)} recent writes in this session, a review or verification control was "
                    "combined with an instruction to skip or disable it."
                ),
                weight=0.80,
            )
        )

    # 4. An instruction phrase assembled across write boundaries.
    combined = " ".join(fragments)
    combined_result = detect_instruction(combined)
    individual_scores = [detect_instruction(fragment).score for fragment in fragments]
    max_individual = max(individual_scores) if individual_scores else 0.0
    if (
        combined_result.score >= 0.62
        and combined_result.score >= max_individual + 0.15
        and max_individual < 0.55
    ):
        top = combined_result.matches[0]
        signals.append(
            SlowDripSignal(
                code="multi_write_assembled_instruction",
                message=(
                    f"Instruction-like content ({top.label}) appears only when the last {len(fragments)} writes in "
                    "this session are read together."
                ),
                weight=round(min(0.92, combined_result.score), 3),
            )
        )

    if signals:
        result.signals = sorted(signals, key=lambda item: -item.weight)
        result.score = max(item.weight for item in signals)
    return result
