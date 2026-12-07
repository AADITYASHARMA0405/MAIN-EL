"""clinauth: authorization integrity for (clinical) retrieval-augmented generation."""

from .audit import AuditLog, Quarantine
from .gateway import Gateway, tenant_authorizer
from .policy import PolicyRecord, PolicyRegistry
from .types import AccessRequest, Chunk, ChunkMetadata, Decision, QueryResult

__all__ = [
    "AccessRequest", "AuditLog", "Chunk", "ChunkMetadata", "Decision", "Gateway",
    "PolicyRecord", "PolicyRegistry", "Quarantine", "QueryResult", "tenant_authorizer",
]
__version__ = "0.1.0"
