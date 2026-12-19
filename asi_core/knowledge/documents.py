from dataclasses import dataclass
@dataclass(frozen=True)
class KnowledgeDocument:
    tenant_id: str
    document_id: str
    text: str
    source: str
class KnowledgeCatalog:
    """Tenant-scoped in-process prototype; not durable production storage."""
    def __init__(self): self._docs = {}
    def add(self, doc: KnowledgeDocument):
        if not doc.tenant_id or not doc.document_id or len(doc.text) > 50000: raise ValueError("invalid document")
        bucket = self._docs.setdefault(doc.tenant_id, [])
        if any(x.document_id == doc.document_id for x in bucket): raise ValueError("duplicate document id")
        bucket.append(doc)
    def search(self, tenant_id: str, query: str, limit: int = 5):
        if not 1 <= limit <= 20: raise ValueError("limit must be 1..20")
        terms = set(query.lower().split())
        ranked = sorted(self._docs.get(tenant_id, []), key=lambda d: sum(t in d.text.lower() for t in terms), reverse=True)
        return [d for d in ranked if any(t in d.text.lower() for t in terms)][:limit]