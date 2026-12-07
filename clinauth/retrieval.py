"""Retrievers. TF-IDF reproduces the browser demo; dense/vector-DB retrievers plug in later."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Iterable, Protocol, Sequence

from .types import Chunk, Scored

_MODEL_RE = re.compile(r"[a-z]+-?\d+[a-z0-9-]*")
_SPLIT_RE = re.compile(r"[^a-z0-9]+")


class Retriever(Protocol):
    def index(self, chunks: Iterable[Chunk]) -> None: ...
    def search(self, query: str, chunks: Sequence[Chunk], k: int) -> list[Scored]: ...


def tokenize(text: str) -> list[str]:
    """Same tokens as the demo: words, model numbers (GT-9000), their parts, and word bigrams."""
    lower = text.lower()
    models = _MODEL_RE.findall(lower)
    model_parts = []
    for m in models:
        parts = [p for p in _SPLIT_RE.split(m) if p]
        if len(parts) > 1:
            model_parts.extend(parts)
    words = [w for w in _SPLIT_RE.split(lower) if len(w) > 1]
    bigrams = [f"{a}_{b}" for a, b in zip(words, words[1:])]
    return words + models + model_parts + bigrams


class TfidfRetriever:
    """Sparse TF-IDF with sublinear TF and smoothed IDF, L2-normalised; cosine via dot product."""

    def __init__(self) -> None:
        self.doc_freq: Counter[str] = Counter()
        self.n_docs = 0

    def fit(self, texts: Iterable[str]) -> "TfidfRetriever":
        token_sets = [set(tokenize(t)) for t in texts]
        self.n_docs = len(token_sets)
        self.doc_freq = Counter(t for s in token_sets for t in s)
        return self

    def encode(self, text: str) -> dict[str, float]:
        tf = Counter(tokenize(text))
        vec = {}
        for term, count in tf.items():
            idf = math.log((1 + self.n_docs) / (1 + self.doc_freq.get(term, 0))) + 1
            vec[term] = (1 + math.log(count)) * idf
        norm = math.sqrt(sum(w * w for w in vec.values())) or 1.0
        return {t: w / norm for t, w in vec.items()}

    def index(self, chunks: Iterable[Chunk]) -> None:
        chunks = list(chunks)
        self.fit(f"{c.title} {c.text}" for c in chunks)
        for c in chunks:
            c.vector = self.encode(f"{c.title} {c.text}")

    def search(self, query: str, chunks: Sequence[Chunk], k: int = 5) -> list[Scored]:
        q = self.encode(query)
        scored = [Scored(c, sum(w * c.vector.get(t, 0.0) for t, w in q.items())) for c in chunks]
        scored.sort(key=lambda s: (-s.score, s.chunk.chunk_id))
        return scored[:k]
