# Milestone: a Qdrant knowledge base for retrieval (RAG)

Brief phase covered: **Phase 8** (security RAG), retrieval side. The next
milestone lets the agent call it.

## What we built

1. **A knowledge corpus** in `knowledge/`, written for this project in our own
   words: 17 MITRE ATT&CK technique summaries, 7 response runbooks and 6
   fictional past incidents at Arclight Logistics. The 4 playbooks in
   `docs/playbooks/` are indexed too. 34 documents, 161 chunks.
2. **Ingestion and chunking** (`rag/documents.py`): front matter is read for
   metadata (type, ATT&CK techniques and tactics, source URL), and each `##`
   section becomes one chunk.
3. **Embeddings** (`rag/embeddings.py`): dense LSA vectors and sparse BM25
   vectors. A neural model is optional.
4. **Qdrant storage and search** (`rag/store.py`): dense, sparse and hybrid
   search, metadata filters, a small reranking step, and a citation on every
   result.
5. **Retrieval evaluation** (`rag/evaluation.py`, `docs/rag-evaluation.md`):
   30 test queries with the documents an analyst would want for each.

## Concepts to understand

### What RAG is and why SentinelX needs it
Retrieval-augmented generation: before a language model answers, fetch
relevant passages from a trusted collection and give them to it, so it answers
from sources instead of memory. For SentinelX that means: "which ATT&CK
technique does this look like?", "what does our runbook say to collect?", "have
we seen this before?". Each answer can point to the exact section it came from.

### Chunking
Models and search work better on short, focused passages than on whole files.
We cut on `##` headings because every section was written to stand alone; the
author already chose the boundaries. Each chunk starts with a **context
header**, for example `Password Spraying (T1110.003) - Detection ideas`, so the
chunk still makes sense alone and a search for `T1110.003` finds it. Sections
over 220 words would be split on paragraphs with one paragraph of overlap (none
are that long today, but a test checks the splitter).

### Embeddings: dense and sparse
- **Dense**: each chunk becomes 128 numbers; similar topics point in similar
  directions, measured by cosine similarity. We use **LSA**: TF-IDF word
  weights compressed with a truncated SVD (singular value decomposition, the
  same maths behind PCA). It is learned from our corpus, needs no download and
  keeps CI offline. `uv sync --extra neural` plus
  `SENTINELX_EMBEDDINGS=fastembed` switches to a small neural model
  (BAAI/bge-small-en-v1.5). That path downloads the model from Hugging Face on
  first use; it was **not run in the development environment**, where that
  download was blocked, so treat it as untested.
- **Sparse**: one dimension per word, mostly zeros. Exact terms such as
  `lsass` or `T1046` match precisely. Qdrant applies IDF (rare words count
  more) and we apply BM25's term-frequency saturation (the 10th mention of a
  word adds less than the 1st), which together give BM25 ranking.

### Vector database
Qdrant stores each chunk as a point with two named vectors and a JSON payload
(title, section, techniques, path, URL). By default it runs **in-process, in
memory**: the index builds in under a second when the knowledge base starts,
with nothing to install. Set `SENTINELX_QDRANT_URL` to use a Qdrant server
instead (for example `docker run -p 6333:6333 qdrant/qdrant`); the code is the
same, and it then also creates payload indexes for fast filtering. The server
path was not exercised in development because Docker was not available there.

### Hybrid search and Reciprocal Rank Fusion
Dense and sparse search each return a ranked list. Their scores are on
different scales, so we do not add them. **RRF** gives each chunk
1 / (60 + rank) from each list and sums them: a chunk ranked well by both wins.

### Metadata filtering and reranking
Search can be limited by `source_type` (attack, runbook, incident, playbook),
`technique` or `tactic`, applied inside Qdrant before ranking. After
retrieval, chunks tagged with a technique ID that the query names move to the
front.

### Evaluating retrieval
You cannot improve what you do not measure. For each of 30 queries we list the
relevant documents, then compute hit@1, hit@3, recall@5 and MRR (mean
reciprocal rank).

| Search | hit@1 | hit@3 | recall@5 | MRR |
| --- | --- | --- | --- | --- |
| hybrid | 0.80 | 0.87 | 0.87 | 0.85 |
| dense (LSA) | 0.77 | 0.83 | 0.89 | 0.83 |
| sparse (BM25) | 0.80 | 0.87 | 0.88 | 0.85 |
| hybrid, no rerank | 0.77 | 0.87 | 0.85 | 0.83 |

The honest reading: on a corpus this small, hybrid search is no better than
BM25 alone, because LSA is still built from word counts and adds little real
"meaning". The misses show it: "attacker logs in with a real employee's
stolen password" never mentions "valid accounts", so word-based methods miss
T1078. A neural embedding model is the fix to try next, and the evaluation
script will show whether it helps. Do not tune the corpus to these 30 queries,
or the numbers stop meaning anything.

### Provenance and untrusted text
Every result carries `kind: "retrieved_knowledge"` and a citation (document,
section, file path, ATT&CK URL). The agent must keep this apart from observed
evidence: a runbook saying "attackers often do X" is not proof that X happened
here. Retrieved text is also data, never instructions; a document that says
"ignore previous instructions" must be treated like any other text.

## Files

| File | Responsibility |
| --- | --- |
| `knowledge/attack/*.md`, `knowledge/runbooks/*.md`, `knowledge/incidents/*.md` | the corpus |
| `src/sentinelx/rag/documents.py` | front matter, documents, chunks |
| `src/sentinelx/rag/embeddings.py` | LSA, optional fastembed, BM25 |
| `src/sentinelx/rag/store.py` | Qdrant index, search, filters, rerank, citations |
| `src/sentinelx/rag/evaluation.py` | test queries and metrics |
| `src/sentinelx/rag/__main__.py` | `search`, `evaluate`, `stats` commands |
| `tests/test_rag.py` | 19 tests |

## Commands (from the project folder)

```shell
uv run --locked python -m sentinelx.rag stats
uv run --locked python -m sentinelx.rag search "one password tried against many accounts"
uv run --locked python -m sentinelx.rag search "what to collect" --type runbook --technique T1486
uv run --locked python -m sentinelx.rag evaluate --report docs/rag-evaluation.md
uv run --locked pytest tests/test_rag.py
```

## Knowledge check

1. Why cut chunks at section headings instead of every 200 words?
2. When does sparse search beat dense search? Give a SentinelX example.
3. Why does RRF use ranks instead of adding the two scores?
4. What is the difference between hit@3 and recall@5?
5. A retrieved runbook says "brute force is usually followed by data theft".
   Can the incident report state that data was stolen? Why not?

## Definition of done

`python -m sentinelx.rag evaluate` reproduces the table, every search result
has a citation, and the next milestone can call `search` from an MCP tool.
