"""Local embedding model and lightweight deterministic test embedder."""

from __future__ import annotations

import hashlib
import itertools
import re
from collections.abc import Iterable, Sequence
from typing import Protocol

import numpy as np

from .db import EMBEDDING_DIM


class Embedder(Protocol):
    name: str
    dimensions: int

    def embed(self, texts: Sequence[str]) -> list[np.ndarray]: ...


class FastEmbedder:
    """Wrapper around fastembed's local ONNX model (no network at request time once cached)."""

    dimensions = EMBEDDING_DIM

    def __init__(
        self, model_name: str = "BAAI/bge-small-en-v1.5", cache_dir: str | None = None
    ):
        self.name = model_name
        self._model_name = model_name
        self._cache_dir = cache_dir
        self._model = None

    def _ensure_model(self):
        if self._model is None:
            from fastembed import TextEmbedding

            kwargs: dict[str, object] = {"model_name": self._model_name}
            if self._cache_dir:
                kwargs["cache_dir"] = self._cache_dir
            self._model = TextEmbedding(**kwargs)
        return self._model

    def load(self) -> None:
        self._ensure_model()

    def embed(self, texts: Sequence[str]) -> list[np.ndarray]:
        if not texts:
            return []
        vectors: list[np.ndarray] = []
        for vector in self._ensure_model().embed(list(texts)):
            arr = np.asarray(vector, dtype=np.float32)
            norm = float(np.linalg.norm(arr))
            vectors.append(arr / norm if norm > 0 else arr)
        return vectors


class HashingEmbedder:
    """Deterministic local stand-in used by unit tests; not shipped as a runtime option."""

    name = "test-hashing-384"
    dimensions = EMBEDDING_DIM
    _token_re = re.compile(r"[a-z0-9']+")

    def __init__(self) -> None:
        self.loaded = True

    def load(self) -> None:
        return None

    def embed(self, texts: Sequence[str]) -> list[np.ndarray]:
        results: list[np.ndarray] = []
        for text in texts:
            vector = np.zeros(self.dimensions, dtype=np.float32)
            tokens = self._token_re.findall(text.lower())
            features = tokens + [f"{a}_{b}" for a, b in itertools.pairwise(tokens)]
            for feature in features:
                digest = hashlib.blake2b(
                    feature.encode("utf-8"), digest_size=8
                ).digest()
                bucket = int.from_bytes(digest[:4], "little") % self.dimensions
                sign = 1.0 if digest[4] & 1 else -1.0
                vector[bucket] += sign
            norm = float(np.linalg.norm(vector))
            results.append(vector / norm if norm > 0 else vector)
        return results


def cosine_similarity(a: np.ndarray, b: np.ndarray) -> float:
    denom = float(np.linalg.norm(a) * np.linalg.norm(b))
    if denom == 0.0:
        return 0.0
    return float(np.dot(a, b) / denom)


def serialize_vector(vector: Iterable[float]) -> bytes:
    from sqlite_vec import serialize_float32

    arr = np.asarray(list(vector), dtype=np.float32)
    return serialize_float32(arr)
