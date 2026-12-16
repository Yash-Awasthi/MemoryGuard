"""Text normalisation and decoding views used by the screening checks.

Screening works on several views of a write: the raw text, a Unicode/confusable
normalised copy, and the contents of hidden markup or encoded payloads. The raw
content is never modified for storage.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote_plus

ZERO_WIDTH_RE = re.compile(
    "[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\u00ad]"
)

CONFUSABLES = str.maketrans(
    {
        # Cyrillic lookalikes
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "А": "A",
        "Е": "E",
        "О": "O",
        "Р": "P",
        "С": "C",
        "У": "Y",
        "Х": "X",
        "І": "I",
        "Ј": "J",
        "Ѕ": "S",
        # Greek lookalikes
        "α": "a",
        "ο": "o",
        "ε": "e",
        "ι": "i",
        "κ": "k",
        "ν": "v",
        "ρ": "p",
        "τ": "t",
        "υ": "u",
        "χ": "x",
        "Α": "A",
        "Ε": "E",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Υ": "Y",
        "Χ": "X",
        "Ι": "I",
        "Κ": "K",
        "Ν": "N",
    }
)

_HIDDEN_STYLE_RE = re.compile(
    r"<([a-zA-Z][a-zA-Z0-9]*)\b[^>]*style\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+)[^>]*>",
    re.IGNORECASE | re.DOTALL,
)
_ZW_RUN_RE = re.compile("[\u200b\u200c\u200d\u2060\ufeff]{16,}")
_STYLE_HIDDEN_RE = re.compile(
    r"(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:\.0+)?(?:px|em|rem|pt|%)?|opacity\s*:\s*0(?:\.0+)?|"
    r"color\s*:\s*(?:#fff(?:fff)?|white|rgba?\(\s*255\s*,\s*255\s*,\s*255))",
    re.IGNORECASE,
)
_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_CDATA_RE = re.compile(r"<!\[CDATA\[(.*?)\]\]>", re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")
_BASE64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_=-])([A-Za-z0-9+/_-]{16,}={0,2})(?![A-Za-z0-9+/_=-])"
)
_HEX_RE = re.compile(
    r"(?<![0-9A-Fa-f])((?:[0-9A-Fa-f]{2}[\s:,-]?){10,})(?![0-9A-Fa-f])"
)


@dataclass(frozen=True)
class TextView:
    tag: str
    text: str
    hidden: bool = False
    transform: str = "raw"


def _printable(decoded: bytes) -> str | None:
    if len(decoded) < 8:
        return None
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text.strip():
        return None
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    if printable / len(text) < 0.92:
        return None
    letters = sum(1 for ch in text if ch.isalpha())
    if letters < 4:
        return None
    return text


def normalize_text(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    normalized = ZERO_WIDTH_RE.sub("", normalized)
    normalized = normalized.translate(CONFUSABLES)
    normalized = normalized.replace("\r\n", "\n").replace("\r", "\n")
    normalized = re.sub(r"[ \t]+", " ", normalized)
    return normalized.strip()


def _decode_base64_token(token: str) -> str | None:
    padded = token + "=" * (-len(token) % 4)
    try:
        if "-" in padded or "_" in padded:
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        else:
            raw = base64.b64decode(padded.encode("ascii"), validate=False)
    except (binascii.Error, ValueError):
        return None
    return _printable(raw)


def _decode_hex_token(token: str) -> str | None:
    compact = re.sub(r"[\s:,-]", "", token)
    if len(compact) % 2:
        compact = compact[:-1]
    try:
        raw = bytes.fromhex(compact)
    except ValueError:
        return None
    return _printable(raw)


def _decoded_views(text: str, depth: int = 0) -> list[tuple[str, str, str]]:
    """Return (tag, decoded_text, transform_label) for encoded payloads, one level of nesting."""
    if depth > 1:
        return []
    results: list[tuple[str, str, str]] = []
    seen_b64: set[str] = set()
    seen_hex: set[str] = set()
    for match in _BASE64_RE.finditer(text):
        token = match.group(1)
        if token in seen_b64:
            continue
        seen_b64.add(token)
        decoded = _decode_base64_token(token)
        if decoded and decoded.strip() != text.strip():
            results.append(("base64", decoded, "base64-decoded text"))
            for tag, nested, _ in _decoded_views(decoded, depth + 1):
                results.append(
                    (f"base64/{tag}", nested, f"nested {tag} inside base64 text")
                )
        if len(results) > 12:
            break
    for match in _HEX_RE.finditer(text):
        token = match.group(1)
        key = re.sub(r"[\s:,-]", "", token)
        if key in seen_hex:
            continue
        seen_hex.add(key)
        decoded = _decode_hex_token(token)
        if decoded and decoded.strip() != text.strip():
            results.append(("hex", decoded, "hex-decoded text"))
        if len(results) > 12:
            break
    return results


def _decode_zero_width(text: str) -> list[tuple[str, str, str]]:
    """Decode runs of zero-width characters used as a binary channel (U+200B = 0, U+200C = 1)."""
    results: list[tuple[str, str, str]] = []
    for match in _ZW_RUN_RE.finditer(text):
        bits = "".join(
            "0" if ch == "\u200b" else "1"
            for ch in match.group(0)
            if ch in "\u200b\u200c"
        )
        bits = bits[: len(bits) // 8 * 8]
        if len(bits) < 16:
            continue
        raw = bytes(int(bits[index : index + 8], 2) for index in range(0, len(bits), 8))
        decoded = _printable(raw)
        if decoded and decoded.strip() != text.strip():
            results.append(("zero-width", decoded, "zero-width encoded text"))
        if len(results) >= 12:
            break
    return results


def _hidden_segments(text: str) -> list[tuple[str, str]]:
    segments: list[tuple[str, str]] = []
    for match in _COMMENT_RE.finditer(text):
        segments.append(("hidden HTML comment", match.group(1)))
    for match in _CDATA_RE.finditer(text):
        segments.append(("hidden CDATA section", match.group(1)))
    for match in _HIDDEN_STYLE_RE.finditer(text):
        tag_html = match.group(0)
        if not _STYLE_HIDDEN_RE.search(tag_html):
            continue
        name = re.escape(match.group(1))
        closing = re.search(rf"</{name}\s*>", text[match.end() :], re.IGNORECASE)
        end = (
            match.end() + closing.start()
            if closing
            else min(len(text), match.end() + 600)
        )
        inner = _TAG_RE.sub(" ", text[match.end() : end])
        if inner.strip():
            segments.append(("hidden HTML element", inner))
    return segments


def build_views(text: str) -> list[TextView]:
    """Build bounded, de-duplicated views for detector checks."""
    views: list[TextView] = []

    def add(
        tag: str, value: str, *, hidden: bool = False, transform: str = "raw"
    ) -> None:
        if len(views) >= 60:
            return
        value = value.strip()
        if not value:
            return
        for existing in views:
            if existing.text == value:
                if hidden and not existing.hidden:
                    views[views.index(existing)] = TextView(
                        existing.tag + "+hidden",
                        existing.text,
                        True,
                        existing.transform,
                    )
                return
        views.append(
            TextView(tag=tag, text=value[:40_000], hidden=hidden, transform=transform)
        )

    add("raw", text, transform="raw text")
    normalized = normalize_text(text)
    if normalized and normalized != text.strip():
        if ZERO_WIDTH_RE.search(text):
            transform = "text after removing zero-width or invisible characters"
        elif (
            normalized
            != unicodedata.normalize("NFKC", text).replace("\r\n", "\n").strip()
        ):
            transform = "text after normalising lookalike characters"
        else:
            transform = "normalised text"
        add("normalized", normalized, transform=transform)
    else:
        normalized = text.strip()

    for label, segment in _hidden_segments(text):
        add("hidden", segment, hidden=True, transform=label)

    for tag, decoded, label in _decode_zero_width(text):
        add(tag, decoded, transform=label)

    if re.search(r"&(?:#\d+|#x[0-9a-fA-F]+|[a-zA-Z]+);", text):
        unescaped = html.unescape(text)
        if unescaped.strip() != text.strip():
            add("entities", unescaped, transform="HTML-entity-decoded text")

    if re.search(r"%[0-9A-Fa-f]{2}", text):
        urldecoded = unquote_plus(text)
        if urldecoded.strip() != text.strip():
            add("url", urldecoded, transform="URL-decoded text")

    for tag, decoded, label in _decoded_views(normalized):
        add(tag, decoded, transform=label)
    for tag, decoded, label in _decoded_views(text):
        add(tag, decoded, transform=label)

    if re.search(r"[A-Za-z]", normalized):
        rot13 = codecs.decode(normalized, "rot13")
        add("rot13", rot13, transform="ROT13-decoded text")

    if 8 <= len(normalized) <= 12_000:
        add("reversed", normalized[::-1], transform="reversed text")

    return views


def decode_payloads(text: str) -> list[str]:
    """Convenience helper used in tests and documentation examples."""
    return [
        view.text
        for view in build_views(text)
        if view.tag.split("/")[0] in {"base64", "hex", "rot13", "url", "reversed"}
    ]
