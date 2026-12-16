"""Synchronous MemoryGuard HTTP client."""

from __future__ import annotations

from typing import Any, Self
from urllib.parse import quote

import httpx

from .models import RecallResult, WriteResult


class MemoryGuardError(Exception):
    """Raised when the API rejects a request or cannot be reached."""

    def __init__(
        self, message: str, *, status_code: int | None = None, code: str | None = None
    ):
        super().__init__(message)
        self.status_code = status_code
        self.code = code


class MemoryGuardClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        timeout: float = 30.0,
        transport: httpx.BaseTransport | None = None,
    ):
        if not api_key.startswith("mg_live_"):
            raise ValueError("API key must start with mg_live_")
        self.base_url = base_url.rstrip("/")
        self._headers = {
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
        }
        self._client = httpx.Client(
            base_url=self.base_url,
            headers=self._headers,
            timeout=timeout,
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        try:
            response = self._client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise MemoryGuardError(
                f"Could not reach MemoryGuard at {self.base_url}: {exc}"
            ) from exc
        if response.status_code >= 400:
            code = None
            message = f"MemoryGuard returned HTTP {response.status_code}."
            try:
                payload = response.json()
                error = payload.get("error") if isinstance(payload, dict) else None
                error = error if isinstance(error, dict) else {}
                code = error.get("code")
                message = error.get("message") or message
            except ValueError:
                pass
            raise MemoryGuardError(message, status_code=response.status_code, code=code)
        if not response.content:
            return {}
        try:
            body = response.json()
        except ValueError as exc:
            raise MemoryGuardError(
                "MemoryGuard returned a response that was not JSON.",
                status_code=response.status_code,
            ) from exc
        if not isinstance(body, dict):
            raise MemoryGuardError(
                "MemoryGuard returned an unexpected response body.",
                status_code=response.status_code,
            )
        return body

    @staticmethod
    def _memory_payload(payload: dict[str, Any]) -> dict[str, Any]:
        memory = payload.get("memory")
        if not isinstance(memory, dict):
            raise MemoryGuardError(
                "Unexpected response from MemoryGuard: missing 'memory' object."
            )
        return memory

    def write(
        self, content: str, *, source_type: str, source_id: str, session_id: str
    ) -> WriteResult:
        payload = self._request(
            "POST",
            "/v1/memories",
            json={
                "content": content,
                "source_type": source_type,
                "source_id": source_id,
                "session_id": session_id,
            },
        )
        return WriteResult.from_dict(self._memory_payload(payload))

    def recall(self, query: str, *, k: int = 5) -> RecallResult:
        payload = self._request(
            "POST", "/v1/memories/recall", json={"query": query, "k": k}
        )
        return RecallResult.from_dict(payload)

    def update(
        self,
        memory_id: str,
        content: str,
        *,
        source_type: str,
        source_id: str,
        session_id: str,
    ) -> WriteResult:
        payload = self._request(
            "PATCH",
            f"/v1/memories/{quote(memory_id, safe='')}",
            json={
                "content": content,
                "source_type": source_type,
                "source_id": source_id,
                "session_id": session_id,
            },
        )
        return WriteResult.from_dict(self._memory_payload(payload))

    def delete(self, memory_id: str) -> dict[str, Any]:
        return self._request("DELETE", f"/v1/memories/{quote(memory_id, safe='')}")

    def get(self, memory_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/memories/{quote(memory_id, safe='')}")

    def whoami(self) -> dict[str, Any]:
        return self._request("GET", "/v1/me")
