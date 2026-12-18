"""Password hashing, signed session cookies, API keys, CSRF tokens and rate limits."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

PBKDF2_ITERATIONS = 600_000
API_KEY_SCHEME = "mg_live"


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    padding = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + padding)


# ---- Passwords -------------------------------------------------------------


def hash_password(password: str, *, iterations: int = PBKDF2_ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${_b64e(salt)}${_b64e(digest)}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        scheme, iterations, salt_b64, digest_b64 = encoded.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        salt = _b64d(salt_b64)
        expected = _b64d(digest_b64)
        rounds = int(iterations)
        if rounds < 1 or rounds > PBKDF2_ITERATIONS * 4:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def password_problem(password: str) -> str | None:
    if password == "__ADMIN_PASSWORD__":
        return (
            "The .env placeholder __ADMIN_PASSWORD__ was not replaced. "
            "Set a real administrator password."
        )
    if len(password) < 12:
        return "Password must be at least 12 characters long."
    if len(password) > 256:
        return "Password must be at most 256 characters long."
    return None


def password_fingerprint(encoded: str) -> str:
    """Short digest of a password hash; embedded in session cookies.

    A password change or reset alters the stored hash, so sessions minted with the old
    fingerprint stop validating instead of staying usable for the rest of their lifetime.
    """
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]


# ---- Session cookies -------------------------------------------------------


def create_session_token(
    user_id: str,
    csrf: str,
    *,
    secret: str,
    hours: int,
    password_hash: str | None = None,
    now: float | None = None,
) -> str:
    issued = time.time() if now is None else now
    payload = {"uid": user_id, "csrf": csrf, "exp": int(issued + hours * 3600)}
    if password_hash is not None:
        payload["pwd"] = password_fingerprint(password_hash)
    body = _b64e(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signature = hmac.new(
        secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256
    ).digest()
    return f"{body}.{_b64e(signature)}"


def verify_session_token(
    token: str, *, secret: str, now: float | None = None
) -> dict[str, Any] | None:
    try:
        body, signature_b64 = token.split(".", 1)
        expected = hmac.new(
            secret.encode("utf-8"), body.encode("ascii"), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(expected, _b64d(signature_b64)):
            return None
        payload = json.loads(_b64d(body))
        if not isinstance(payload, dict) or not isinstance(payload.get("uid"), str):
            return None
        if int(payload.get("exp", 0)) < (time.time() if now is None else now):
            return None
        if not isinstance(payload.get("csrf"), str):
            return None
        return payload
    except (ValueError, KeyError, json.JSONDecodeError, TypeError):
        return None


# ---- API keys --------------------------------------------------------------


@dataclass(frozen=True)
class GeneratedKey:
    raw: str
    prefix: str
    key_hash: str


def generate_api_key() -> GeneratedKey:
    prefix = f"{API_KEY_SCHEME}_{secrets.token_hex(4)}"
    raw = f"{prefix}_{secrets.token_urlsafe(24)}"
    return GeneratedKey(raw=raw, prefix=prefix, key_hash=hash_api_key(raw))


def hash_api_key(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def is_api_key_format(raw: str) -> bool:
    parts = raw.split("_", 3)
    return (
        len(parts) == 4
        and f"{parts[0]}_{parts[1]}" == API_KEY_SCHEME
        and len(parts[2]) == 8
        and len(parts[3]) >= 24
    )


def resolve_client_ip(
    peer: str | None,
    forwarded_for: str | None,
    trusted_proxies: tuple[str, ...] = (),
) -> str:
    """Return the client address, using X-Forwarded-For only from a trusted proxy.

    The last forwarded hop is used: a proxy appends the address it saw, so values
    earlier in the list may be supplied by the client.
    """
    peer = (peer or "").strip() or "unknown"
    if not forwarded_for or not trusted_proxies:
        return peer
    try:
        peer_address = ipaddress.ip_address(peer)
    except ValueError:
        return peer
    trusted = False
    for item in trusted_proxies:
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            continue
        if peer_address in network:
            trusted = True
            break
    if not trusted:
        return peer
    candidate = forwarded_for.split(",")[-1].strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return peer


def safe_next_url(target: str | None, default: str = "/") -> str:
    if not target:
        return default
    cleaned = "".join(ch for ch in target if ord(ch) >= 32 and ch != "\x7f")
    parts = urlsplit(cleaned)
    if (
        not cleaned.startswith("/")
        or cleaned.startswith("//")
        or "\\" in cleaned
        or parts.scheme
        or parts.netloc
    ):
        return default
    return cleaned


# ---- In-process rate limiter ----------------------------------------------


class RateLimiter:
    """Sliding-window limiter. One process only; put a shared limiter in front when scaling out."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(
        self, key: str, limit: int, window_seconds: float, *, now: float | None = None
    ) -> tuple[bool, int]:
        current = time.monotonic() if now is None else now
        cutoff = current - window_seconds
        with self._lock:
            queue = self._hits.setdefault(key, deque())
            if limit <= 0:
                return False, max(1, int(window_seconds))
            while queue and queue[0] <= cutoff:
                queue.popleft()
            if len(queue) >= limit:
                retry_after = max(1, int(queue[0] + window_seconds - current) + 1)
                return False, retry_after
            queue.append(current)
            if len(self._hits) > 10_000:
                for stale_key in [
                    k for k, q in self._hits.items() if not q or q[-1] <= cutoff
                ]:
                    self._hits.pop(stale_key, None)
            return True, 0
