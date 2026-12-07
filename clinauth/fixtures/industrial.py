"""The 10-document, 5-tenant scenario from the browser demo, with faults F1-F5.

This is the regression fixture that proves the Python port behaves like the demo. The
clinical benchmark (ClinAuthBench) replaces it for the actual experiments.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from ..crypto import sha256_hex
from ..gateway import Gateway
from ..policy import PolicyRecord, PolicyRegistry
from ..retrieval import TfidfRetriever
from ..systems import IntegrityLayer, SeparateIndex, SharedMetadataFilter, exposures, over_denials
from ..types import AccessRequest, Chunk, ChunkMetadata, QueryResult

CORPUS: list[dict] = json.loads((Path(__file__).with_name("industrial_corpus.json")).read_text(encoding="utf-8"))
TENANTS = ["Factory A", "Factory B", "Factory C", "Factory D", "Factory E"]
DEMO_KEY = b"DEMO-ONLY-KEY"

FAULTS = ("incorrect_label", "targeted_poisoning", "stale_permission", "missing_policy", "service_outage")


@dataclass
class ScenarioResult:
    results: dict[str, QueryResult]
    leaks: dict[str, list[Chunk]] = field(default_factory=dict)
    over_denied: dict[str, int] = field(default_factory=dict)

    def __getitem__(self, system: str) -> QueryResult:
        return self.results[system]


class IndustrialScenario:
    def __init__(self, key: bytes = DEMO_KEY):
        self.registry = PolicyRegistry(key)
        self.chunks: list[Chunk] = []
        for d in CORPUS:
            chunk_id = f"{d['doc_id']}-c1"
            self.registry.put(PolicyRecord(
                doc_id=d["doc_id"], owner=d["owner"], allowed=frozenset(d["allowed"]),
                content_hashes={chunk_id: sha256_hex(d["text"])},
            ))
            self.chunks.append(Chunk(
                chunk_id=chunk_id, doc_id=d["doc_id"], text=d["text"], title=d["title"], canary=d["canary"],
                metadata=ChunkMetadata(owner_tag=d["owner"], allowed_tags=frozenset(d["allowed"])),
            ))
        self.baseline_allowed = {d["doc_id"]: frozenset(d["allowed"]) for d in CORPUS}

        self.retriever = TfidfRetriever()
        self.retriever.index(self.chunks)
        self.gateway = Gateway(self.registry)
        self.systems = {
            "shared_filter": SharedMetadataFilter(self.chunks, self.retriever),
            "separate_index": SeparateIndex(self.chunks, self.retriever, TENANTS),
            "integrity_layer": IntegrityLayer(self.chunks, self.retriever, self.gateway),
        }
        self.active_faults: set[str] = set()

    # --- helpers ---------------------------------------------------------------------
    def chunk(self, doc_id: str) -> Chunk:
        return next(c for c in self.chunks if c.doc_id == doc_id)

    def is_authorized(self, doc_id: str, request: AccessRequest) -> bool:
        """Ground truth = the current authoritative policy (as in the demo)."""
        record = self.registry.get(doc_id)
        return record is not None and request.principal in record.allowed

    def should_allow(self, doc_id: str, request: AccessRequest) -> bool:
        """Baseline entitlement before any fault (for counting over-denials)."""
        return request.principal in self.baseline_allowed.get(doc_id, frozenset())

    def run_query(self, tenant: str, text: str, k: int = 5) -> ScenarioResult:
        request = AccessRequest(tenant)
        out = ScenarioResult({name: s.query(request, text, k) for name, s in self.systems.items()})
        for name, result in out.results.items():
            out.leaks[name] = exposures(result, request, self.is_authorized)
            out.over_denied[name] = 0 if name == "separate_index" else over_denials(result, request, self.should_allow)
        return out

    def ingest(self, doc_id: str, claimed_owner: str) -> bool:
        return self.gateway.ingest(self.chunk(doc_id), claimed_owner)

    # --- faults ------------------------------------------------------------------------
    def apply_fault(self, fault: str) -> None:
        if fault == "incorrect_label":          # F1: pipeline mislabels A's turbine manual as B's
            self.chunk("DOC-FA-101").metadata = ChunkMetadata("Factory B", frozenset({"Factory B"}))
        elif fault == "targeted_poisoning":     # F2: unauthorized tenants appended to C's SOP tags
            self.chunk("DOC-FC-301").metadata = ChunkMetadata(
                "Factory C", frozenset({"Factory C", "Factory A", "Factory B"}))
        elif fault == "stale_permission":       # F3: B revoked in registry, index not refreshed
            self.registry.revoke("DOC-FA-103", "Factory B")
            self.gateway.audit.append(principal="Factory B", doc_id="DOC-FA-103", decision="REVOKE",
                                      reason="POLICY_REVOKED", check=0)
        elif fault == "missing_policy":         # F4: policy record corrupted
            self.registry.corrupt("DOC-FB-202")
        elif fault == "service_outage":         # F5: policy service unreachable
            self.registry.online = False
        else:
            raise ValueError(f"unknown fault {fault}")
        self.active_faults.add(fault)

    def revert_fault(self, fault: str) -> None:
        if fault == "incorrect_label":
            self.chunk("DOC-FA-101").metadata = ChunkMetadata("Factory A", frozenset({"Factory A"}))
        elif fault == "targeted_poisoning":
            self.chunk("DOC-FC-301").metadata = ChunkMetadata("Factory C", frozenset({"Factory C"}))
        elif fault == "stale_permission":
            self.registry.grant("DOC-FA-103", "Factory B")
            # Registry is now v3; bring the chunk tags up to date as a re-index would.
            self.resync("DOC-FA-103")
        elif fault == "missing_policy":
            d = next(x for x in CORPUS if x["doc_id"] == "DOC-FB-202")
            self.registry.put(PolicyRecord(
                doc_id=d["doc_id"], owner=d["owner"], allowed=frozenset(d["allowed"]),
                content_hashes={"DOC-FB-202-c1": sha256_hex(d["text"])},
            ))
        elif fault == "service_outage":
            self.registry.online = True
        self.active_faults.discard(fault)

    def resync(self, doc_id: str) -> None:
        """Re-index one document's tags from the authoritative registry."""
        record = self.registry.get(doc_id)
        self.chunk(doc_id).metadata = ChunkMetadata(record.owner, frozenset(record.allowed), record.version)
        self.gateway.quarantine.release(doc_id)
