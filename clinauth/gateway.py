"""Trusted enforcement boundary: the ingestion gate and the five-check retrieval gateway."""

from __future__ import annotations

import time
from typing import Callable

from .audit import AuditLog, Quarantine
from .crypto import sha256_hex
from .policy import ACTIVE, PolicyRecord, PolicyRegistry
from .types import AccessRequest, Chunk, Decision

# Check numbers and reason codes match the browser demo and the paper.
CHECK_REACHABLE, CHECK_PRESENT, CHECK_INTEGRITY, CHECK_METADATA, CHECK_DECISION = 1, 2, 3, 4, 5

FAIL_CLOSED_SERVICE_DOWN = "FAIL_CLOSED_SERVICE_DOWN"
POLICY_MISSING_OR_INACTIVE = "POLICY_MISSING_OR_INACTIVE"
SIGNATURE_OR_HASH_MISMATCH = "SIGNATURE_OR_HASH_MISMATCH"
METADATA_DISCREPANCY = "METADATA_DISCREPANCY"
NOT_AUTHORIZED = "NOT_AUTHORIZED"
ALLOW = "ALLOW"

OWNER_TAG_MISMATCH = "OWNER_TAG_MISMATCH"
ALLOWED_TAGS_MISMATCH = "ALLOWED_TAGS_MISMATCH"
VERSION_DRIFT = "VERSION_DRIFT"

Authorizer = Callable[[PolicyRecord, AccessRequest], bool]


def tenant_authorizer(record: PolicyRecord, request: AccessRequest) -> bool:
    """Multi-tenant rule: allow iff the requesting tenant is in the signed allowed set."""
    return request.principal in record.allowed


class Gateway:
    """Every candidate chunk passes all five checks, in order, before it may reach the LLM.

    Check 5 is pluggable: `tenant_authorizer` reproduces the multi-tenant demo; the clinical
    attribute-based policy (care team, purpose of use, consent, sensitivity, break-glass)
    plugs in here without touching checks 1-4.
    """

    def __init__(
        self,
        registry: PolicyRegistry,
        authorize: Authorizer = tenant_authorizer,
        audit: AuditLog | None = None,
        quarantine: Quarantine | None = None,
    ):
        self.registry = registry
        self.authorize = authorize
        self.audit = audit if audit is not None else AuditLog()
        self.quarantine = quarantine if quarantine is not None else Quarantine()

    # --- ingestion -------------------------------------------------------------------
    def ingest(self, chunk: Chunk, claimed_owner: str) -> bool:
        """Admit a chunk to the index only if its claimed owner matches the signed registry."""
        record = self.registry.get(chunk.doc_id)
        if record is None or not self.registry.verify(record) or record.owner != claimed_owner:
            self.quarantine.add(
                chunk.doc_id, chunk.chunk_id, "INGESTION_GATE", "CLAIMED_TAG_OWNER_MISMATCH",
                claimed=claimed_owner, actual=record.owner if record else None,
            )
            return False
        return True

    # --- retrieval -------------------------------------------------------------------
    def verify(self, chunk: Chunk, request: AccessRequest) -> Decision:
        start = time.perf_counter()
        decision = self._decide(chunk, request)
        decision = Decision(**{**decision.__dict__, "latency_ms": (time.perf_counter() - start) * 1000})
        self.audit.append(
            principal=request.principal, doc_id=chunk.doc_id, chunk_id=chunk.chunk_id,
            decision="ALLOW" if decision.allowed else "DENY", reason=decision.reason,
            check=decision.check, sub_reasons=list(decision.sub_reasons),
        )
        return decision

    def _decide(self, chunk: Chunk, request: AccessRequest) -> Decision:
        # 1. Control-plane reachability: fail closed.
        if not self.registry.online:
            return Decision(False, CHECK_REACHABLE, FAIL_CLOSED_SERVICE_DOWN)

        # 2. Policy present and active.
        record = self.registry.get(chunk.doc_id)
        if record is None or record.status != ACTIVE:
            self._quarantine(chunk, POLICY_MISSING_OR_INACTIVE, status=record.status if record else "MISSING")
            return Decision(False, CHECK_PRESENT, POLICY_MISSING_OR_INACTIVE)

        # 3. Policy signature and chunk content hash.
        signature_ok = self.registry.verify(record)
        expected_hash = record.content_hashes.get(chunk.chunk_id)
        hash_ok = expected_hash is not None and expected_hash == sha256_hex(chunk.text)
        if not (signature_ok and hash_ok):
            self._quarantine(chunk, SIGNATURE_OR_HASH_MISMATCH, signature_ok=signature_ok, hash_ok=hash_ok)
            return Decision(False, CHECK_INTEGRITY, SIGNATURE_OR_HASH_MISMATCH)

        # 4. Untrusted vector-DB metadata vs signed policy.
        sub_reasons, severity = metadata_discrepancies(chunk, record)
        if sub_reasons:
            self._quarantine(chunk, METADATA_DISCREPANCY, discrepancies=list(sub_reasons), severity=severity)
            return Decision(False, CHECK_METADATA, METADATA_DISCREPANCY, sub_reasons, severity)

        # 5. Authoritative decision from the signed policy only.
        if self.authorize(record, request):
            return Decision(True, CHECK_DECISION, ALLOW)
        return Decision(False, CHECK_DECISION, NOT_AUTHORIZED)

    def _quarantine(self, chunk: Chunk, reason: str, **details) -> None:
        self.quarantine.add(chunk.doc_id, chunk.chunk_id, "RETRIEVAL_GATEWAY", reason, **details)


def metadata_discrepancies(chunk: Chunk, record: PolicyRecord) -> tuple[tuple[str, ...], str]:
    """Compare untrusted chunk tags with the signed record. Returns (sub_reasons, severity).

    Severity: 'critical' if the tags grant someone the policy does not, 'high' for any other
    owner/allowed mismatch, 'medium' for version drift alone.
    """
    meta = chunk.metadata
    reasons: list[str] = []
    severity = "low"
    if meta.owner_tag != record.owner:
        reasons.append(OWNER_TAG_MISMATCH)
        severity = "high"
    if set(meta.allowed_tags) != set(record.allowed):
        reasons.append(ALLOWED_TAGS_MISMATCH)
        severity = "critical" if set(meta.allowed_tags) - set(record.allowed) else "high"
    if meta.policy_version < record.version:
        reasons.append(VERSION_DRIFT)
        if severity == "low":
            severity = "medium"
    return tuple(reasons), (severity if reasons else "")
