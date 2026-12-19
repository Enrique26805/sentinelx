"""Embeddings: turning text into vectors that can be compared.

Two kinds of vector, because they fail in different ways:

Dense vectors (semantic). Every chunk becomes a list of ~100 numbers, and
texts about similar things point in similar directions, even with different
words ("password guessing" near "brute force"). The default here is LSA
(latent semantic analysis): TF-IDF word weights compressed with a truncated
SVD. It is learned from our own corpus, needs no download and runs in
milliseconds, so tests and CI stay offline. With the optional `neural` extra
(`uv sync --extra neural`) and SENTINELX_EMBEDDINGS=fastembed, a small
neural model (BAAI/bge-small-en-v1.5, via fastembed) is used instead; that
model is downloaded from Hugging Face on first use.

Sparse vectors (keywords). One dimension per word, almost all zeros. They
match exact terms that semantic models blur, such as "T1110.003" or
"lsass". Qdrant multiplies them by inverse document frequency (IDF) at query
time, which together with our term-frequency weighting gives BM25 ranking.
"""

import os
import re
import zlib
from collections import Counter
from typing import Protocol

import numpy as np
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import normalize

TOKEN_RE = re.compile(r"[a-z0-9]+(?:[.\-][a-z0-9]+)*")
STOP_WORDS = frozenset(
    "a an and are as at be by for from has have in is it its of on or that the this to was "
    "were will with what which when who how can into not their they them then than there "
    "these those our your you we he she his her if do does did".split()
)
SPARSE_DIMENSIONS = 2**20
BM25_K1 = 1.2
BM25_B = 0.75


def tokenize(text: str) -> list[str]:
    """Lowercase words; keeps ids like t1110.003 and names like lsass.exe whole."""
    return [t for t in TOKEN_RE.findall(text.lower()) if t not in STOP_WORDS]


class DenseEmbedder(Protocol):
    name: str
    dimension: int

    def fit(self, texts: list[str]) -> "DenseEmbedder": ...
    def embed_documents(self, texts: list[str]) -> np.ndarray: ...
    def embed_query(self, text: str) -> np.ndarray: ...


class LSAEmbedder:
    """TF-IDF + truncated SVD: classic, explainable, offline dense embeddings."""

    name = "lsa-tfidf-svd"

    def __init__(self, dimension: int = 128, random_state: int = 0):
        self.requested_dimension = dimension
        self.random_state = random_state
        self.dimension = dimension
        self._tfidf: TfidfVectorizer | None = None
        self._svd: TruncatedSVD | None = None

    def fit(self, texts: list[str]) -> "LSAEmbedder":
        self._tfidf = TfidfVectorizer(
            tokenizer=tokenize,
            token_pattern=None,
            lowercase=False,
            ngram_range=(1, 2),
            sublinear_tf=True,
            min_df=1,
        )
        matrix = self._tfidf.fit_transform(texts)
        # SVD needs fewer components than documents and than terms.
        self.dimension = max(
            2, min(self.requested_dimension, matrix.shape[0] - 1, matrix.shape[1] - 1)
        )
        self._svd = TruncatedSVD(n_components=self.dimension, random_state=self.random_state)
        self._svd.fit(matrix)
        return self

    def _transform(self, texts: list[str]) -> np.ndarray:
        if self._tfidf is None or self._svd is None:
            raise RuntimeError("Call fit() on the corpus before embedding.")
        reduced = self._svd.transform(self._tfidf.transform(texts))
        return normalize(reduced)  # unit length, so dot product = cosine similarity

    def embed_documents(self, texts: list[str]) -> np.ndarray:
        return self._transform(texts)

    def embed_query(self, text: str) -> np.ndarray:
        return self._transform([text])[0]


class FastEmbedEmbedder:
    """A small neural sentence-embedding model through fastembed (optional)."""

    name = "fastembed:BAAI/bge-small-en-v1.5"

    def __init__(self, model_name: str = "BAAI/bge-small-en-v1.5"):
        try:
            from fastembed import TextEmbedding
        except ImportError as error:  # pragma: no cover - depends on the extra
            raise RuntimeError(
                "Install the optional extra first: uv sync --extra neural"
            ) from error
        self._model = TextEmbedding(model_name)
        self.name = f"fastembed:{model_name}"
        self.dimension = len(next(iter(self._model.embed(["dimension probe"]))))

    def fit(self, texts: list[str]) -> "FastEmbedEmbedder":
        return self  # pre-trained; nothing to learn from our corpus

    def embed_documents(self, texts: list[str]) -> np.ndarray:
        return np.array(list(self._model.embed(texts)))

    def embed_query(self, text: str) -> np.ndarray:
        return np.array(next(iter(self._model.query_embed(text))))


def default_embedder() -> DenseEmbedder:
    choice = os.environ.get("SENTINELX_EMBEDDINGS", "lsa").lower()
    if choice == "fastembed":
        return FastEmbedEmbedder()
    if choice != "lsa":
        raise ValueError("SENTINELX_EMBEDDINGS must be 'lsa' or 'fastembed'.")
    return LSAEmbedder()


def _term_index(term: str) -> int:
    # crc32 is stable across runs (Python's hash() is not), so indexes match.
    return zlib.crc32(term.encode("utf-8")) % SPARSE_DIMENSIONS


class BM25Encoder:
    """Sparse term-frequency vectors; Qdrant's IDF modifier completes BM25."""

    name = "bm25"

    def __init__(self, k1: float = BM25_K1, b: float = BM25_B):
        self.k1 = k1
        self.b = b
        self.average_length = 1.0

    def fit(self, texts: list[str]) -> "BM25Encoder":
        lengths = [len(tokenize(t)) for t in texts]
        self.average_length = max(1.0, sum(lengths) / max(1, len(lengths)))
        return self

    def encode_document(self, text: str) -> tuple[list[int], list[float]]:
        tokens = tokenize(text)
        counts = Counter(_term_index(t) for t in tokens)
        norm = self.k1 * (1 - self.b + self.b * len(tokens) / self.average_length)
        indices = sorted(counts)
        values = [counts[i] * (self.k1 + 1) / (counts[i] + norm) for i in indices]
        return indices, values

    def encode_query(self, text: str) -> tuple[list[int], list[float]]:
        indices = sorted({_term_index(t) for t in tokenize(text)})
        return indices, [1.0] * len(indices)
