"""Per-tenant policy settings, source catalogue and validation."""

from __future__ import annotations

import copy
import math
from typing import Any

TRUST_LEVELS = ("trusted", "standard", "untrusted")

# (key, label, description) in display order.
SOURCE_TYPES: tuple[tuple[str, str, str], ...] = (
    ("manual", "Manual entry", "Typed in by an administrator or reviewer"),
    ("system", "System configuration", "Trusted system instructions and configuration"),
    ("agent_note", "Agent note", "The agent's own working notes and summaries"),
    ("web_page", "Web page", "Text read from a website"),
    ("email", "Email", "Inbound or forwarded email"),
    ("pdf", "PDF document", "Extracted text from a PDF"),
    ("file", "Uploaded file", "Text extracted from an uploaded file"),
    ("tool_output", "Tool output", "Result returned by an external tool"),
    ("user_message", "User message", "Chat text typed by an end user"),
    ("api", "API import", "Bulk import or third-party API feed"),
)
SOURCE_TYPE_KEYS: tuple[str, ...] = tuple(item[0] for item in SOURCE_TYPES)
SOURCE_TYPE_LABELS: dict[str, str] = {key: label for key, label, _ in SOURCE_TYPES}

DEFAULT_TRUST_RULES: dict[str, str] = {
    "manual": "trusted",
    "system": "trusted",
    "agent_note": "standard",
    "web_page": "untrusted",
    "email": "untrusted",
    "pdf": "untrusted",
    "file": "untrusted",
    "tool_output": "untrusted",
    "user_message": "untrusted",
    "api": "untrusted",
}

DEFAULT_SETTINGS: dict[str, Any] = {
    "quarantine_threshold": 0.55,
    "untrusted_threshold": 0.35,
    "trusted_threshold": 0.90,
    "similarity_threshold": 0.62,
    "slow_drip_window": 5,
    "trust_rules": DEFAULT_TRUST_RULES,
}


def default_settings() -> dict[str, Any]:
    return copy.deepcopy(DEFAULT_SETTINGS)


def normalize_settings(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Merge stored or user-supplied settings with defaults and clamp out-of-range values."""
    base = default_settings()
    if not raw:
        return base
    for key in (
        "quarantine_threshold",
        "untrusted_threshold",
        "trusted_threshold",
        "similarity_threshold",
    ):
        if key in raw and raw[key] is not None and raw[key] != "":
            try:
                value = float(raw[key])
            except (TypeError, ValueError):
                continue
            if math.isfinite(value):
                base[key] = round(min(1.0, max(0.0, value)), 3)
    if "slow_drip_window" in raw and raw["slow_drip_window"] not in (None, ""):
        try:
            window = int(raw["slow_drip_window"])
        except (TypeError, ValueError):
            window = base["slow_drip_window"]
        if 2 <= window <= 12:
            base["slow_drip_window"] = window
    raw_trust = raw.get("trust_rules")
    if isinstance(raw_trust, dict):
        for source_type in SOURCE_TYPE_KEYS:
            level = raw_trust.get(source_type)
            if level in TRUST_LEVELS:
                base["trust_rules"][source_type] = level
    return base


def validate_settings(raw: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Return (normalized_settings, errors). Rejects out-of-range thresholds and unknown trust levels."""
    errors: list[str] = []
    normalized = default_settings()
    for key in (
        "quarantine_threshold",
        "untrusted_threshold",
        "trusted_threshold",
        "similarity_threshold",
    ):
        value_raw = raw.get(key)
        try:
            value = float(value_raw)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            errors.append(
                f"{key.replace('_', ' ').capitalize()} must be a number between 0 and 1."
            )
            continue
        if math.isnan(value) or value < 0.0 or value > 1.0:
            errors.append(
                f"{key.replace('_', ' ').capitalize()} must be between 0 and 1."
            )
            continue
        normalized[key] = round(value, 3)

    window_raw = raw.get("slow_drip_window")
    try:
        window = int(window_raw)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        errors.append("Multi-write window must be a whole number between 2 and 12.")
        window = 0
    if window < 2 or window > 12:
        errors.append("Multi-write window must be between 2 and 12 writes.")
    else:
        normalized["slow_drip_window"] = window

    raw_trust = raw.get("trust_rules")
    if not isinstance(raw_trust, dict):
        errors.append("Trust rules are missing.")
    else:
        for source_type in SOURCE_TYPE_KEYS:
            level = raw_trust.get(source_type)
            if level not in TRUST_LEVELS:
                errors.append(
                    f"Choose a valid trust level for {SOURCE_TYPE_LABELS[source_type]}."
                )
            else:
                normalized["trust_rules"][source_type] = level

    if not errors and not (
        normalized["untrusted_threshold"]
        <= normalized["quarantine_threshold"]
        <= normalized["trusted_threshold"]
    ):
        errors.append(
            "Thresholds must increase from untrusted to standard to trusted (untrusted <= standard <= trusted)."
        )
    return normalized, errors


def trust_for_source(settings: dict[str, Any], source_type: str) -> str:
    rules = settings.get("trust_rules") or {}
    level = rules.get(source_type)
    return level if level in TRUST_LEVELS else "untrusted"


def threshold_for_trust(settings: dict[str, Any], trust_level: str) -> float:
    if trust_level == "trusted":
        return float(settings["trusted_threshold"])
    if trust_level == "standard":
        return float(settings["quarantine_threshold"])
    # Unknown trust levels fail closed: treat them like untrusted content.
    return float(settings["untrusted_threshold"])
