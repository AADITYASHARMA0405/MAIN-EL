"""Trusted control plane: signed policy records and the registry that holds them."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any, Iterable, Mapping

from .crypto import canonical_json, constant_time_equal, hmac_sha256_hex

ACTIVE = "ACTIVE"


@dataclass(frozen=True)
class PolicyRecord:
    """Authoritative access policy for one document.

    `content_hashes` maps chunk_id -> SHA-256 of the chunk text, so the signature binds the
    policy to the exact content it governs. `attributes` carries domain-specific resource
    attributes (for the clinical model: patient_id, sensitivity tier, consent version, ...)
    and is covered by the signature too.
    """

    doc_id: str
    owner: str
    allowed: frozenset[str]
    version: int = 1
    status: str = ACTIVE
    content_hashes: Mapping[str, str] = field(default_factory=dict)
    attributes: Mapping[str, Any] = field(default_factory=dict)
    signature: str = ""

    def signed_fields(self) -> dict[str, Any]:
        return {
            "doc_id": self.doc_id,
            "owner": self.owner,
            "allowed": sorted(self.allowed),
            "version": self.version,
            "status": self.status,
            "content_hashes": dict(sorted(self.content_hashes.items())),
            "attributes": dict(self.attributes),
        }


class PolicyRegistry:
    """Holds the signing key and the signed policy records. Everything here is trusted."""

    def __init__(self, key: bytes):
        if not key:
            raise ValueError("signing key must not be empty")
        self._key = key
        self._records: dict[str, PolicyRecord] = {}
        self.online = True

    # --- signing -------------------------------------------------------------------
    def sign(self, record: PolicyRecord) -> str:
        return hmac_sha256_hex(self._key, canonical_json(record.signed_fields()))

    def verify(self, record: PolicyRecord) -> bool:
        return constant_time_equal(self.sign(record), record.signature)

    # --- administration -------------------------------------------------------------
    def put(self, record: PolicyRecord) -> PolicyRecord:
        signed = replace(record, signature="")
        signed = replace(signed, signature=self.sign(signed))
        self._records[record.doc_id] = signed
        return signed

    def get(self, doc_id: str) -> PolicyRecord | None:
        return self._records.get(doc_id)

    def __iter__(self):
        return iter(self._records.values())

    def __len__(self) -> int:
        return len(self._records)

    def set_allowed(self, doc_id: str, allowed: Iterable[str]) -> PolicyRecord:
        """Change the allowed set; bumps the version and re-signs."""
        current = self._require(doc_id)
        return self.put(replace(current, allowed=frozenset(allowed), version=current.version + 1))

    def revoke(self, doc_id: str, principal: str) -> PolicyRecord:
        current = self._require(doc_id)
        return self.set_allowed(doc_id, current.allowed - {principal})

    def grant(self, doc_id: str, principal: str) -> PolicyRecord:
        current = self._require(doc_id)
        return self.set_allowed(doc_id, current.allowed | {principal})

    # --- fault injection (experiments only) -------------------------------------------
    def corrupt(self, doc_id: str, status: str = "CORRUPTED") -> None:
        """Simulate a corrupted record: status changed and signature broken, without re-signing."""
        current = self._require(doc_id)
        self._records[doc_id] = replace(current, status=status, signature="f" * 64)

    def overwrite_unsigned(self, record: PolicyRecord) -> None:
        """Store a record as-is, without signing it (simulates tampering with the store)."""
        self._records[record.doc_id] = record

    def _require(self, doc_id: str) -> PolicyRecord:
        record = self._records.get(doc_id)
        if record is None:
            raise KeyError(f"no policy for {doc_id}")
        return record
