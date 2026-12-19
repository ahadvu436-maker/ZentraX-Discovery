"""Tenant-scoped in-process document catalog for small development fixtures."""
from dataclasses import dataclass

@dataclass(frozen=True)
class KnowledgeDocument:
    tenant_id: str
    document_id: str
    text: str
    source: str

class KnowledgeCatalog:
    def __init__(self):
        self._docs: dict[str, list[KnowledgeDocument]] = {}

    def add(self, doc: KnowledgeDocument) -> None:
        if not isinstance(doc, KnowledgeDocument):
            raise TypeError("doc must be a KnowledgeDocument")
        if not doc.tenant_id or not doc.document_id or not doc.source:
            raise ValueError("tenant_id, document_id and source are required")
        if not isinstance(doc.text, str) or not doc.text.strip() or len(doc.text) > 50000:
            raise ValueError("document text must contain 1..50000 characters")
        bucket = self._docs.setdefault(doc.tenant_id, [])
        if any(item.document_id == doc.document_id for item in bucket):
            raise ValueError("duplicate document id for tenant")
        bucket.append(doc)

    def search(self, tenant_id: str, query: str, limit: int = 5) -> list[KnowledgeDocument]:
        if not tenant_id or not isinstance(query, str) or not query.strip():
            return []
        if not isinstance(limit, int) or not 1 <= limit <= 20:
            raise ValueError("limit must be 1..20")
        terms = set(query.lower().split())
        ranked = []
        for document in self._docs.get(tenant_id, []):
            text = document.text.lower()
            score = sum(text.count(term) for term in terms)
            if score:
                ranked.append((score, document.document_id, document))
        ranked.sort(key=lambda row: (-row[0], row[1]))
        return [row[2] for row in ranked[:limit]]

    def delete(self, tenant_id: str, document_id: str) -> bool:
        bucket = self._docs.get(tenant_id, [])
        for index, document in enumerate(bucket):
            if document.document_id == document_id:
                del bucket[index]
                return True
        return False
