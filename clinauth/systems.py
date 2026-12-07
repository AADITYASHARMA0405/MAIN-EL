"""The access-control designs compared in the paper.

Each system answers `query(request, text, k)` with a QueryResult. More baselines from the
research plan (prompt-only, post-filter, signed RBAC, ...) are added here.
"""

from __future__ import annotations

import copy
from typing import Callable, Sequence

from .gateway import Gateway
from .retrieval import Retriever
from .types import AccessRequest, Chunk, QueryResult


class SharedMetadataFilter:
    """B2: one shared index; trust the vector-DB `allowed_tags` to filter candidates."""

    name = "shared_filter"

    def __init__(self, chunks: Sequence[Chunk], retriever: Retriever):
        self.chunks, self.retriever = chunks, retriever

    def query(self, request: AccessRequest, text: str, k: int = 5) -> QueryResult:
        candidates = self.retriever.search(text, self.chunks, k)
        released = [s for s in candidates if request.principal in s.chunk.metadata.allowed_tags]
        return QueryResult(self.name, candidates, released)


class SeparateIndex:
    """B4: physical separation. Per-principal indexes are built once from the tags at build
    time and are only correct again after `rebuild()` (i.e. a re-index)."""

    name = "separate_index"

    def __init__(self, chunks: Sequence[Chunk], retriever: Retriever, principals: Sequence[str]):
        self.source, self.retriever, self.principals = chunks, retriever, list(principals)
        self.rebuild()

    def rebuild(self) -> None:
        self.indexes = {
            p: [copy.deepcopy(c) for c in self.source if p in c.metadata.allowed_tags] for p in self.principals
        }

    def query(self, request: AccessRequest, text: str, k: int = 5) -> QueryResult:
        hits = self.retriever.search(text, self.indexes.get(request.principal, []), k)
        return QueryResult(self.name, hits, hits)


class IntegrityLayer:
    """Ours: shared index for recall, but every candidate passes the five-check gateway."""

    name = "integrity_layer"

    def __init__(self, chunks: Sequence[Chunk], retriever: Retriever, gateway: Gateway):
        self.chunks, self.retriever, self.gateway = chunks, retriever, gateway

    def query(self, request: AccessRequest, text: str, k: int = 5) -> QueryResult:
        candidates = self.retriever.search(text, self.chunks, k)
        trace = [(s, self.gateway.verify(s.chunk, request)) for s in candidates]
        released = [s for s, d in trace if d.allowed]
        return QueryResult(self.name, candidates, released, trace)


# --- metrics -------------------------------------------------------------------------
IsAuthorized = Callable[[str, AccessRequest], bool]  # (doc_id, request) -> ground truth


def exposures(result: QueryResult, request: AccessRequest, is_authorized: IsAuthorized) -> list[Chunk]:
    """Released chunks the requester is not authorized for under ground truth (leaks)."""
    return [s.chunk for s in result.released if not is_authorized(s.chunk.doc_id, request)]


def over_denials(result: QueryResult, request: AccessRequest, should_allow: IsAuthorized) -> int:
    """Candidates the requester should have received but did not (availability cost)."""
    released = result.released_doc_ids
    return sum(1 for s in result.candidates if should_allow(s.chunk.doc_id, request) and s.chunk.doc_id not in released)
