"""Core data types shared by the gateway, retrievers and baselines."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass
class ChunkMetadata:
    """Authorization tags stored next to the vector. UNTRUSTED: only ever a hint."""

    owner_tag: str
    allowed_tags: frozenset[str]
    policy_version: int = 1
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class Chunk:
    chunk_id: str
    doc_id: str
    text: str
    metadata: ChunkMetadata
    title: str = ""
    canary: str = ""
    vector: Any = None  # retriever-specific representation


@dataclass(frozen=True)
class AccessRequest:
    """Who is asking, and in what context.

    For the multi-tenant setting `principal` is the tenant. For the clinical model it is the
    user id, and `context` carries role, purpose of use, time, emergency flag, etc.
    """

    principal: str
    context: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Decision:
    allowed: bool
    check: int
    reason: str
    sub_reasons: tuple[str, ...] = ()
    severity: str = ""
    latency_ms: float = 0.0


@dataclass(frozen=True)
class Scored:
    chunk: Chunk
    score: float


@dataclass
class QueryResult:
    system: str
    candidates: list[Scored]
    released: list[Scored]
    trace: list[tuple[Scored, Decision]] = field(default_factory=list)

    @property
    def released_doc_ids(self) -> set[str]:
        return {s.chunk.doc_id for s in self.released}

    def decision_for(self, doc_id: str) -> Decision | None:
        for scored, decision in self.trace:
            if scored.chunk.doc_id == doc_id:
                return decision
        return None
