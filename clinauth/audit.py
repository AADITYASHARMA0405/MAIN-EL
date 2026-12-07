"""Append-only, SHA-256 hash-chained audit log and the quarantine vault."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .crypto import canonical_json, sha256_hex

GENESIS_HASH = "0" * 64


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class AuditLog:
    """Each entry stores the hash of the previous one, so any edit or deletion breaks `verify()`."""

    def __init__(self) -> None:
        self._entries: list[dict[str, Any]] = []

    @property
    def entries(self) -> list[dict[str, Any]]:
        return list(self._entries)

    @property
    def head(self) -> str:
        return self._entries[-1]["hash"] if self._entries else GENESIS_HASH

    def append(self, **fields: Any) -> dict[str, Any]:
        body = {"seq": len(self._entries) + 1, "ts": _now(), **fields, "prev_hash": self.head}
        entry = {**body, "hash": sha256_hex(canonical_json(body).decode("utf-8"))}
        self._entries.append(entry)
        return entry

    def verify(self) -> bool:
        prev = GENESIS_HASH
        for i, entry in enumerate(self._entries, start=1):
            body = {k: v for k, v in entry.items() if k != "hash"}
            if entry["seq"] != i or entry["prev_hash"] != prev:
                return False
            if sha256_hex(canonical_json(body).decode("utf-8")) != entry["hash"]:
                return False
            prev = entry["hash"]
        return True

    def __len__(self) -> int:
        return len(self._entries)


@dataclass
class QuarantineRecord:
    id: str
    doc_id: str
    chunk_id: str
    stage: str
    reason: str
    details: dict[str, Any] = field(default_factory=dict)
    ts: str = field(default_factory=_now)


class Quarantine:
    def __init__(self) -> None:
        self.records: list[QuarantineRecord] = []

    def add(self, doc_id: str, chunk_id: str, stage: str, reason: str, **details: Any) -> QuarantineRecord:
        record = QuarantineRecord(f"Q-{len(self.records) + 1}", doc_id, chunk_id, stage, reason, details)
        self.records.append(record)
        return record

    def release(self, doc_id: str) -> None:
        self.records = [r for r in self.records if r.doc_id != doc_id]

    def find(self, **match: Any) -> list[QuarantineRecord]:
        return [r for r in self.records if all(getattr(r, k) == v for k, v in match.items())]
