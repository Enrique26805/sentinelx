"""Tests for the security knowledge base (sentinelx.rag)."""

import re

import pytest

from sentinelx.rag.documents import (
    Document,
    chunk_document,
    load_corpus,
    parse_front_matter,
)
from sentinelx.rag.embeddings import BM25Encoder, LSAEmbedder, tokenize
from sentinelx.rag.evaluation import EVAL_QUERIES, evaluate, render_markdown, score_query
from sentinelx.rag.store import SOURCE_TYPES, KnowledgeBase


@pytest.fixture(scope="module")
def kb():
    return KnowledgeBase.from_repository()


def test_front_matter_parses_scalars_and_lists():
    meta, body = parse_front_matter(
        "---\nid: T1\ntitle: Test\ntechniques: [T1110, T1078]\n---\n\n# Test\nbody"
    )
    assert meta == {"id": "T1", "title": "Test", "techniques": ["T1110", "T1078"]}
    assert body.startswith("# Test")


def test_every_corpus_document_is_well_formed():
    documents = load_corpus()
    assert len(documents) >= 30
    ids = [d.doc_id for d in documents]
    assert len(ids) == len(set(ids)), "document ids must be unique"
    for doc in documents:
        assert doc.source_type in SOURCE_TYPES
        assert doc.title
        assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", t) for t in doc.techniques)
        if doc.source_type == "attack":
            assert doc.url and doc.url.startswith("https://attack.mitre.org/techniques/")
            assert doc.techniques == [doc.doc_id]


def test_corpus_uses_only_documentation_addresses_and_example_domains():
    text = "\n".join(d.body for d in load_corpus())
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
        assert ip.startswith(("10.", "192.0.2.", "198.51.100.", "203.0.113.")), ip
    for domain in re.findall(r"\b[a-z0-9-]+\.(?:com|net|org|io|ru|cn)\b", text):
        pytest.fail(f"real-looking domain in corpus: {domain}")


def test_chunks_have_unique_ids_and_a_context_header():
    doc = load_corpus()[0]
    chunks = chunk_document(doc)
    assert len({c.chunk_id for c in chunks}) == len(chunks)
    for chunk in chunks:
        assert chunk.text.startswith(doc.title)
        assert f" - {chunk.section}\n" in chunk.text.split("\n", 1)[0] + "\n"
        for technique in doc.techniques[:4]:
            assert technique in chunk.text.split("\n", 1)[0]


def test_long_sections_are_split_with_overlap():
    paragraphs = [f"Paragraph {i} " + "word " * 80 for i in range(5)]
    doc = Document(
        doc_id="long",
        title="Long",
        source_type="runbook",
        path="x.md",
        body="# Long\n\n## Steps\n" + "\n\n".join(paragraphs),
    )
    chunks = chunk_document(doc, max_words=200)
    assert len(chunks) > 1
    assert chunks[1].chunk_id == "long#steps-2"
    first_tail = chunks[0].text.split("\n\n")[-1]
    assert first_tail in chunks[1].text  # one paragraph of overlap


def test_tokenizer_keeps_technique_ids_and_file_names_whole():
    assert tokenize("Detected T1110.003 via lsass.exe!") == [
        "detected",
        "t1110.003",
        "via",
        "lsass.exe",
    ]


def test_lsa_embeddings_are_unit_length_and_capture_shared_topics():
    texts = [
        "failed login password guessing brute force",
        "brute force failed password attempts",
        "ransomware encrypted files ransom note",
    ]
    embedder = LSAEmbedder(dimension=2).fit(texts)
    vectors = embedder.embed_documents(texts)
    assert vectors.shape == (3, 2)
    assert all(abs(float((v**2).sum()) - 1.0) < 1e-6 for v in vectors)
    query = embedder.embed_query("password brute force")
    assert float(query @ vectors[0]) > float(query @ vectors[2])


def test_bm25_document_weights_saturate():
    encoder = BM25Encoder().fit(["alpha beta", "alpha alpha alpha alpha alpha alpha"])
    _, once = encoder.encode_document("alpha beta")
    _, many = encoder.encode_document("alpha alpha alpha alpha alpha alpha")
    assert max(many) < 6 * max(once), "repeating a word must have diminishing returns"


def test_search_returns_cited_knowledge(kb):
    results = kb.search("one common password tried against many different accounts", limit=3)
    assert results[0]["citation"]["doc_id"] in {"T1110.003", "password-spray-response"}
    for r in results:
        assert r["kind"] == "retrieved_knowledge"
        assert {"chunk_id", "doc_id", "title", "section", "path"} <= set(r["citation"])


@pytest.mark.parametrize("mode", ["hybrid", "dense", "sparse"])
def test_every_mode_finds_the_brute_force_material(kb, mode):
    results = kb.search("many failed logins on one account then a success", mode=mode, limit=3)
    docs = {r["citation"]["doc_id"] for r in results}
    assert docs & {"T1110.001", "brute-force-response", "playbook-brute_force", "INC-2026-001"}


def test_metadata_filters(kb):
    runbooks = kb.search("what to do", source_type="runbook", limit=5)
    assert runbooks and all(r["citation"]["source_type"] == "runbook" for r in runbooks)
    tagged = kb.search("investigation", technique="T1486", limit=5)
    assert tagged and all("T1486" in r["techniques"] for r in tagged)
    tactic = kb.search("detect", tactic="lateral-movement", limit=5)
    assert tactic and all(r["citation"]["doc_id"] for r in tactic)


def test_technique_ids_in_the_query_are_boosted(kb):
    results = kb.search("T1046 false positives", limit=3)
    assert all(any(t == "T1046" for t in r["techniques"]) for r in results), (
        "every top result should be tagged with the named technique"
    )


def test_invalid_inputs_are_rejected(kb):
    for bad in (
        {"query": ""},
        {"query": "x" * 1001},
        {"query": "ok", "mode": "fuzzy"},
        {"query": "ok", "source_type": "blog"},
        {"query": "ok", "technique": "drop table"},
        {"query": "ok", "tactic": "Credential Access"},
    ):
        with pytest.raises(ValueError):
            kb.search(**bad)


def test_limit_is_capped(kb):
    assert len(kb.search("password", limit=500)) <= 10


def test_get_document_returns_every_section(kb):
    doc = kb.get_document("ransomware-response")
    assert doc["source_type"] == "runbook"
    assert [s["section"] for s in doc["sections"]][0] == "When to use"
    with pytest.raises(KeyError):
        kb.get_document("does-not-exist")


def test_score_query_metrics():
    scores = score_query(["a", "b", "c"], ["b", "z"])
    assert scores == {"hit@1": 0.0, "hit@3": 1.0, "recall@5": 0.5, "mrr": 0.5}


def test_retrieval_quality_does_not_regress(kb):
    report = evaluate(kb, EVAL_QUERIES)
    hybrid = report["configs"]["hybrid"]
    # Measured 0.90 hit@3 and 0.85 MRR when written; fail loudly if it drops far.
    assert hybrid["hit@3"] >= 0.8
    assert hybrid["mrr"] >= 0.75
    assert "| hybrid |" in render_markdown(report)
