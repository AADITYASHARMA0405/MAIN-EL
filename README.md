# clinauth: Authorization Integrity for Clinical RAG

Research code for *Beyond Role Filters: Verifiable, Context-Aware Authorization for Clinical Retrieval-Augmented Generation*.

Clinical RAG systems usually trust the access tags stored in the vector database. When those tags are wrong — mislabeled, poisoned, or stale after a patient is transferred or withdraws consent — patient data reaches users who should not see it. This project puts a trusted enforcement boundary between retrieval and the LLM: every candidate chunk is checked against a signed, authoritative policy before it can enter the model's context, and every decision is written to a hash-chained audit log.

The full research plan is in [docs/research-plan-clinical-rag.md](docs/research-plan-clinical-rag.md).

## Status

| Stage | State |
|---|---|
| Python port of the 5-check engine, signed registry, audit log, baselines | done, 26 tests passing, cross-checked against the JS demo |
| Clinical attribute policy (care team, purpose of use, consent, sensitivity, break-glass) | next |
| ClinAuthBench: Synthea patients, hospital simulator, canaries, query set | planned |
| Dense retrieval + vector DBs (Qdrant, pgvector), local LLMs | planned |
| Experiments E1–E8, MIMIC-IV-Note replication | planned |

## The five checks

Every retrieved chunk must pass all of them, in order:

| # | Check | Deny reason |
|---|---|---|
| 1 | Policy service reachable (otherwise fail closed) | `FAIL_CLOSED_SERVICE_DOWN` |
| 2 | Policy record exists and is `ACTIVE` | `POLICY_MISSING_OR_INACTIVE` |
| 3 | Policy HMAC signature valid and chunk text matches the signed SHA-256 | `SIGNATURE_OR_HASH_MISMATCH` |
| 4 | Untrusted vector-DB tags agree with the signed policy | `METADATA_DISCREPANCY` (`OWNER_TAG_MISMATCH`, `ALLOWED_TAGS_MISMATCH`, `VERSION_DRIFT`) |
| 5 | The signed policy authorizes this request | `NOT_AUTHORIZED` |

Check 5 is pluggable (`Gateway(authorize=...)`): the multi-tenant rule is in place now; the clinical attribute-based rule plugs in there.

## Layout

```
clinauth/
  crypto.py        SHA-256, HMAC, canonical JSON signing
  policy.py        PolicyRecord, PolicyRegistry (trusted control plane)
  audit.py         hash-chained AuditLog, Quarantine
  gateway.py       ingestion gate + five-check retrieval gateway
  retrieval.py     TF-IDF retriever (dense retrievers to come)
  systems.py       compared designs (shared metadata filter, separate index, integrity layer) + leak metrics
  fixtures/        the demo's 10-document, 5-tenant scenario with faults F1–F5
tests/             demo acceptance tests (ported), unit tests, JS parity tests
demo/              the original interactive browser simulation (open demo/simulation.html)
docs/              research plan
```

## Running

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate    macOS/Linux: source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

The JS parity tests need Node.js and are skipped without it.

## Changes from the browser demo

- Policies are signed over canonical JSON instead of `doc|owner|a,b|version`. The old format is ambiguous: a tenant named `"B,C"` signs identically to tenants `B` and `C` (see `tests/test_core.py`).
- The signature now also covers the policy status and the per-chunk content hashes.
- Signatures are compared in constant time.
- The ingestion gate also verifies the policy signature before trusting its owner field.
