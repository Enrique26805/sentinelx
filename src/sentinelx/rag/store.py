"""The knowledge base: Qdrant storage and retrieval with citations.

Qdrant is a vector database: it stores vectors with a JSON "payload" and finds
the nearest vectors to a query quickly. Each point here is one chunk, with two
named vectors ("dense" and "bm25") and the chunk's metadata as payload.

Where Qdrant runs:
  - default: in-process, in memory (`QdrantClient(":memory:")`). The corpus is
    small, so building the index takes about a second at startup and nothing
    needs installing or running. Tests and CI use this.
  - SENTINELX_QDRANT_URL=http://localhost:6333: a real Qdrant server, for
    example the `qdrant` service in docker-compose.yml. Same code.

Search modes:
  - dense:  semantic similarity only
  - sparse: BM25 keyword match only
  - hybrid: both, merged with Reciprocal Rank Fusion (RRF). RRF ignores the raw
    scores (which are on different scales) and adds 1 / (60 + rank) from each
    list, so a chunk ranked well by both rises to the top.

After retrieval, a small reranking step moves chunks tagged with an ATT&CK
technique ID that the query names to the front, because an analyst who types "T1110.003"
means exactly that technique.

Everything returned is labelled as retrieved knowledge with its source, so the
agent can keep it apart from observed evidence.
"""

import os
import re
import uuid
from typing import Any

from qdrant_client import QdrantClient, models

from sentinelx.rag.documents import TECHNIQUE_RE, Chunk, load_chunks
from sentinelx.rag.embeddings import BM25Encoder, DenseEmbedder, default_embedder

COLLECTION = "sentinelx_knowledge"
SEARCH_MODES = ("hybrid", "dense", "sparse")
SOURCE_TYPES = ("attack", "runbook", "incident", "playbook")
CANDIDATES = 20  # how many each retriever passes to fusion
TECHNIQUE_BOOST = 1.0  # adds the top score, so tagged chunks always rank first
MAX_LIMIT = 10
TACTIC_RE = re.compile(r"^[a-z-]+$")


def _point_id(chunk_id: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"sentinelx:{chunk_id}"))


class KnowledgeBase:
    def __init__(
        self,
        chunks: list[Chunk],
        *,
        embedder: DenseEmbedder | None = None,
        client: QdrantClient | None = None,
        collection: str = COLLECTION,
    ):
        if not chunks:
            raise ValueError("The knowledge base needs at least one chunk.")
        self.chunks = {c.chunk_id: c for c in chunks}
        self.collection = collection
        self.embedder = embedder or default_embedder()
        self.sparse = BM25Encoder()
        self.server_mode = client is None and bool(os.environ.get("SENTINELX_QDRANT_URL"))
        self.client = client or self._default_client()
        self._build(chunks)

    @staticmethod
    def _default_client() -> QdrantClient:
        url = os.environ.get("SENTINELX_QDRANT_URL")
        return QdrantClient(url=url) if url else QdrantClient(":memory:")

    @classmethod
    def from_repository(cls, **kwargs: Any) -> "KnowledgeBase":
        return cls(load_chunks(), **kwargs)

    # ----- indexing -------------------------------------------------------
    def _build(self, chunks: list[Chunk]) -> None:
        texts = [c.text for c in chunks]
        self.embedder.fit(texts)
        self.sparse.fit(texts)
        dense = self.embedder.embed_documents(texts)

        if self.client.collection_exists(self.collection):
            self.client.delete_collection(self.collection)
        self.client.create_collection(
            self.collection,
            vectors_config={
                "dense": models.VectorParams(
                    size=self.embedder.dimension, distance=models.Distance.COSINE
                )
            },
            sparse_vectors_config={"bm25": models.SparseVectorParams(modifier=models.Modifier.IDF)},
        )
        if self.server_mode:  # local mode filters without indexes (and warns if asked)
            for field in ("source_type", "techniques", "tactics", "doc_id"):
                self.client.create_payload_index(
                    self.collection, field, field_schema=models.PayloadSchemaType.KEYWORD
                )
        points = []
        for chunk, vector in zip(chunks, dense, strict=True):
            indices, values = self.sparse.encode_document(chunk.text)
            points.append(
                models.PointStruct(
                    id=_point_id(chunk.chunk_id),
                    vector={
                        "dense": [float(x) for x in vector],
                        "bm25": models.SparseVector(indices=indices, values=values),
                    },
                    payload=chunk.payload(),
                )
            )
        self.client.upsert(self.collection, points=points, wait=True)

    # ----- retrieval ------------------------------------------------------
    @staticmethod
    def _filter(
        source_type: str | None, technique: str | None, tactic: str | None
    ) -> models.Filter | None:
        conditions = []
        if source_type:
            if source_type not in SOURCE_TYPES:
                raise ValueError(f"source_type must be one of {', '.join(SOURCE_TYPES)}.")
            conditions.append(
                models.FieldCondition(key="source_type", match=models.MatchValue(value=source_type))
            )
        if technique:
            if not TECHNIQUE_RE.fullmatch(technique):
                raise ValueError("technique must look like T1110 or T1110.003.")
            conditions.append(
                models.FieldCondition(key="techniques", match=models.MatchValue(value=technique))
            )
        if tactic:
            if not TACTIC_RE.fullmatch(tactic):
                raise ValueError("tactic must be a lowercase ATT&CK tactic like credential-access.")
            conditions.append(
                models.FieldCondition(key="tactics", match=models.MatchValue(value=tactic))
            )
        return models.Filter(must=conditions) if conditions else None

    def search(
        self,
        query: str,
        *,
        limit: int = 5,
        mode: str = "hybrid",
        source_type: str | None = None,
        technique: str | None = None,
        tactic: str | None = None,
        rerank: bool = True,
    ) -> list[dict[str, Any]]:
        """Return the best chunks for `query`, each with its citation."""
        query = (query or "").strip()
        if not query:
            raise ValueError("query must not be empty.")
        if len(query) > 1000:
            raise ValueError("query must be at most 1000 characters.")
        if mode not in SEARCH_MODES:
            raise ValueError(f"mode must be one of {', '.join(SEARCH_MODES)}.")
        limit = max(1, min(int(limit), MAX_LIMIT))
        query_filter = self._filter(source_type, technique, tactic)

        dense = [float(x) for x in self.embedder.embed_query(query)]
        indices, values = self.sparse.encode_query(query)
        sparse = models.SparseVector(indices=indices, values=values)
        fetch = max(limit, CANDIDATES) if rerank else limit
        if mode == "dense":
            response = self.client.query_points(
                self.collection, query=dense, using="dense", limit=fetch, query_filter=query_filter
            )
        elif mode == "sparse":
            if not indices:
                return []
            response = self.client.query_points(
                self.collection, query=sparse, using="bm25", limit=fetch, query_filter=query_filter
            )
        else:
            prefetch = [
                models.Prefetch(query=dense, using="dense", limit=CANDIDATES, filter=query_filter)
            ]
            if indices:
                prefetch.append(
                    models.Prefetch(
                        query=sparse, using="bm25", limit=CANDIDATES, filter=query_filter
                    )
                )
            response = self.client.query_points(
                self.collection,
                prefetch=prefetch,
                query=models.FusionQuery(fusion=models.Fusion.RRF),
                limit=fetch,
            )

        results = [
            {"score": float(point.score), "payload": point.payload} for point in response.points
        ]
        if rerank:
            results = self._rerank(query, results)
        return [self._format(r, rank) for rank, r in enumerate(results[:limit], start=1)]

    @staticmethod
    def _rerank(query: str, results: list[dict]) -> list[dict]:
        named = {t.upper() for t in TECHNIQUE_RE.findall(query.upper())}
        if not named:
            return results
        top = max((r["score"] for r in results), default=1.0) or 1.0
        for r in results:
            tags = set(r["payload"].get("techniques") or [])
            # A parent id (T1110) also matches its sub-techniques (T1110.003).
            if any(t == n or t.startswith(n + ".") for t in tags for n in named):
                r["score"] += TECHNIQUE_BOOST * top
        return sorted(results, key=lambda r: r["score"], reverse=True)

    @staticmethod
    def _format(result: dict, rank: int) -> dict[str, Any]:
        p = result["payload"]
        return {
            "rank": rank,
            "score": round(result["score"], 4),
            "kind": "retrieved_knowledge",
            "text": p["text"],
            "citation": {
                "chunk_id": p["chunk_id"],
                "doc_id": p["doc_id"],
                "title": p["title"],
                "section": p["section"],
                "source_type": p["source_type"],
                "path": p["path"],
                "url": p.get("url"),
            },
            "techniques": p.get("techniques") or [],
        }

    def get_document(self, doc_id: str) -> dict[str, Any]:
        """All chunks of one document, in order, for reading a source in full."""
        chunks = [c for c in self.chunks.values() if c.doc_id == doc_id]
        if not chunks:
            raise KeyError(f"No document with id {doc_id!r}.")
        first = chunks[0]
        return {
            "doc_id": doc_id,
            "title": first.title,
            "source_type": first.source_type,
            "path": first.path,
            "url": first.url,
            "techniques": first.techniques,
            "sections": [{"section": c.section, "text": c.text} for c in chunks],
        }

    def stats(self) -> dict[str, Any]:
        by_type: dict[str, int] = {}
        docs = {c.doc_id: c.source_type for c in self.chunks.values()}
        for source_type in docs.values():
            by_type[source_type] = by_type.get(source_type, 0) + 1
        return {
            "documents": len(docs),
            "chunks": len(self.chunks),
            "documents_by_type": dict(sorted(by_type.items())),
            "embedder": self.embedder.name,
            "dimension": self.embedder.dimension,
            "qdrant": "server" if self.server_mode else "in-process",
        }
