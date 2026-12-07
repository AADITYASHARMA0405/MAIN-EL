"""Hashing and signing primitives for the policy registry and audit log."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Iterable


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hmac_sha256_hex(key: bytes, message: bytes) -> str:
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def canonical_json(fields: Any) -> bytes:
    """Deterministic, unambiguous encoding used for everything that gets signed or hashed.

    Unlike joining fields with '|' and ',', JSON escaping means no field value can be
    crafted to collide with a different set of fields.
    """
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def constant_time_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def legacy_signature(key: bytes, doc_id: str, owner: str, allowed: Iterable[str], version: int) -> str:
    """Signature exactly as computed by the browser demo (demo/src_engine.js `computeSignature`).

    Kept only to check that the port matches the demo. Do not use for new policies: the
    '|'/',' joined message is ambiguous when names contain those characters.
    """
    message = "|".join([doc_id, owner, ",".join(sorted(allowed)), str(version)])
    return hmac_sha256_hex(key, message.encode("utf-8"))
