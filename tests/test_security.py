from __future__ import annotations

import time

import pytest

from memoryguard.config import Settings
from memoryguard.security import (
    RateLimiter,
    create_session_token,
    generate_api_key,
    hash_password,
    is_api_key_format,
    password_problem,
    resolve_client_ip,
    safe_next_url,
    verify_password,
    verify_session_token,
)

SECRET = "k" * 64


def test_password_round_trip_and_rejection():
    encoded = hash_password("correct horse battery staple")
    assert verify_password("correct horse battery staple", encoded)
    assert not verify_password("wrong password", encoded)
    assert not verify_password("x", "not-a-hash")


def test_password_policy():
    assert password_problem("short") is not None
    assert password_problem("a" * 13) is None
    assert password_problem("a" * 300) is not None
    assert password_problem("__ADMIN_PASSWORD__") is not None


def test_placeholder_secret_is_rejected():
    with pytest.raises(RuntimeError, match="placeholder"):
        Settings(secret_key="__SECRET__").require_valid_secret()
    with pytest.raises(RuntimeError, match="shorter than 32"):
        Settings(secret_key="short").require_valid_secret()
    Settings(secret_key="s" * 32).require_valid_secret()


def test_session_token_round_trip_and_tampering():
    token = create_session_token("usr_1", "csrf-token", secret=SECRET, hours=1)
    payload = verify_session_token(token, secret=SECRET)
    assert payload and payload["uid"] == "usr_1" and payload["csrf"] == "csrf-token"
    assert verify_session_token(token + "x", secret=SECRET) is None
    assert verify_session_token(token, secret="z" * 64) is None


def test_expired_session_is_rejected():
    token = create_session_token(
        "usr_1", "csrf", secret=SECRET, hours=1, now=time.time() - 7200
    )
    assert verify_session_token(token, secret=SECRET) is None


def test_api_key_generation_and_format():
    key = generate_api_key()
    assert is_api_key_format(key.raw)
    assert key.raw.startswith("mg_live_")
    assert key.prefix in key.raw
    assert not is_api_key_format("mg_live_short")
    assert not is_api_key_format("bearer_123")


def test_api_key_format_allows_underscores_and_dashes_in_the_secret():
    assert is_api_key_format("mg_live_1234abcd_" + "a_b-c" * 8)
    assert is_api_key_format("mg_live_1234abcd_" + "x" * 32)
    assert not is_api_key_format("mg_live_1234abcd_" + "x" * 12)


def test_safe_next_url_blocks_open_redirects():
    assert safe_next_url("/memories") == "/memories"
    assert safe_next_url("//evil.example") == "/"
    assert safe_next_url("https://evil.example") == "/"
    assert safe_next_url("/\\evil.example") == "/"
    assert safe_next_url("/\t/evil.example") == "/"
    assert safe_next_url("/%09/evil.example") == "/%09/evil.example"
    assert safe_next_url(None) == "/"


def test_rate_limiter_rejects_non_positive_limit_without_crashing():
    limiter = RateLimiter()
    allowed, retry = limiter.allow("k", 0, 60, now=100)
    assert not allowed and retry == 60
    allowed, _ = limiter.allow("k", -1, 60, now=100)
    assert not allowed


def test_password_hash_with_absurd_iterations_is_rejected():
    encoded = "pbkdf2_sha256$999999999999$c2FsdA$ZGlnZXN0"
    assert not verify_password("anything", encoded)


def test_rate_limiter_window():
    limiter = RateLimiter()
    assert limiter.allow("k", 2, 60, now=100)[0]
    assert limiter.allow("k", 2, 60, now=101)[0]
    allowed, retry = limiter.allow("k", 2, 60, now=102)
    assert not allowed and retry >= 1
    assert limiter.allow("k", 2, 60, now=200)[0]


def test_client_ip_uses_forwarded_for_only_from_a_trusted_proxy():
    assert resolve_client_ip("203.0.113.9", "198.51.100.7", ()) == "203.0.113.9"
    assert (
        resolve_client_ip("10.1.2.3", "198.51.100.7", ("10.0.0.0/8",)) == "198.51.100.7"
    )
    assert resolve_client_ip("10.1.2.3", None, ("10.0.0.0/8",)) == "10.1.2.3"


def test_client_ip_takes_the_last_hop_and_ignores_garbage():
    trusted = ("127.0.0.1", "::1")
    assert (
        resolve_client_ip("127.0.0.1", "1.2.3.4, 198.51.100.7", trusted)
        == "198.51.100.7"
    )
    assert resolve_client_ip("127.0.0.1", "not-an-ip", trusted) == "127.0.0.1"
    assert resolve_client_ip(None, "198.51.100.7", trusted) == "unknown"


def test_trusted_proxy_list_is_validated():
    parsed = Settings.from_env(
        {
            "MEMORYGUARD_TRUSTED_PROXIES": "127.0.0.1, 10.0.0.0/8",
        }
    )
    assert parsed.trusted_proxies == ("127.0.0.1", "10.0.0.0/8")
    with pytest.raises(ValueError, match="MEMORYGUARD_TRUSTED_PROXIES"):
        Settings.from_env({"MEMORYGUARD_TRUSTED_PROXIES": "proxy.local"})


def test_numeric_settings_are_validated():
    with pytest.raises(ValueError, match="at least 1"):
        Settings.from_env({"MEMORYGUARD_RATE_LIMIT_WRITES_PER_MINUTE": "0"})
    with pytest.raises(ValueError, match="positive number"):
        Settings.from_env({"MEMORYGUARD_LLM_TIMEOUT_SECONDS": "nan"})
    with pytest.raises(ValueError, match="positive number"):
        Settings.from_env({"MEMORYGUARD_LLM_TIMEOUT_SECONDS": "-5"})
