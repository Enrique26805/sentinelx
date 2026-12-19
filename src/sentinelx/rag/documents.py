"""Document ingestion: read the knowledge base and cut it into chunks.

Sources (all written for this project, all in the repository):
  knowledge/attack/     MITRE ATT&CK technique summaries, in our own words
  knowledge/runbooks/   response runbooks for Arclight Logistics
  knowledge/incidents/  fictional past incidents
  docs/playbooks/       the playbooks the Incident Response server also serves

Chunking strategy: one chunk per "## " section. Our documents are written so
each section stands alone, which is the best chunking there is: the author has
already drawn the boundaries. Each chunk's text starts with the document title,
its ATT&CK technique IDs and the section name ("contextual chunk header"), so
"Detection ideas" from the brute-force page is not confused with "Detection
ideas" from the RDP page, and a search for "T1046" finds every T1046 section.
Sections longer than MAX_WORDS are split on paragraph breaks with one
paragraph of overlap.
"""

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from sentinelx.config import PROJECT_ROOT

KNOWLEDGE_DIR = PROJECT_ROOT / "knowledge"
PLAYBOOK_DIR = PROJECT_ROOT / "docs" / "playbooks"
MAX_WORDS = 220
TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


@dataclass
class Document:
    doc_id: str
    title: str
    source_type: str
    path: str
    techniques: list[str] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)
    url: str | None = None
    body: str = ""


@dataclass
class Chunk:
    chunk_id: str
    doc_id: str
    title: str
    section: str
    source_type: str
    path: str
    text: str
    techniques: list[str] = field(default_factory=list)
    tactics: list[str] = field(default_factory=list)
    url: str | None = None

    def payload(self) -> dict:
        return asdict(self)


def parse_front_matter(text: str) -> tuple[dict, str]:
    """Read the small `---` header at the top of a knowledge file.

    Only the shapes our files use are supported: `key: value` and
    `key: [a, b]`. A full YAML parser is not needed for that.
    """
    if not text.startswith("---\n"):
        return {}, text
    end = text.find("\n---", 4)
    if end == -1:
        raise ValueError("Front matter starts with --- but never ends.")
    meta: dict = {}
    for line in text[4:end].splitlines():
        line = line.split(" #", 1)[0].rstrip()
        if not line.strip():
            continue
        key, _, value = line.partition(":")
        value = value.strip()
        if value.startswith("[") and value.endswith("]"):
            meta[key.strip()] = [v.strip() for v in value[1:-1].split(",") if v.strip()]
        else:
            meta[key.strip()] = value
    return meta, text[end + 4 :].lstrip("\n")


def load_document(path: Path, root: Path = PROJECT_ROOT) -> Document:
    text = path.read_text(encoding="utf-8")
    meta, body = parse_front_matter(text)
    heading = re.search(r"^# (.+)$", body, flags=re.M)
    title = meta.get("title") or (heading.group(1).strip() if heading else path.stem)
    title = re.sub(r"^Playbook:\s*", "", title)
    try:
        rel = str(path.resolve().relative_to(root))
    except ValueError:
        rel = str(path)
    return Document(
        doc_id=meta.get("id") or f"playbook-{path.stem}",
        title=title,
        source_type=meta.get("source_type") or "playbook",
        path=rel,
        techniques=meta.get("techniques") or sorted(set(TECHNIQUE_RE.findall(body))),
        tactics=meta.get("tactics") or [],
        url=meta.get("url") or None,
        body=body,
    )


def load_corpus(
    knowledge_dir: Path = KNOWLEDGE_DIR, playbook_dir: Path | None = PLAYBOOK_DIR
) -> list[Document]:
    paths = sorted(knowledge_dir.glob("*/*.md"))
    if playbook_dir is not None and playbook_dir.exists():
        paths += sorted(playbook_dir.glob("*.md"))
    if not paths:
        raise FileNotFoundError(f"No knowledge documents found under {knowledge_dir}.")
    return [load_document(p) for p in paths]


def _split_long(text: str, max_words: int) -> list[str]:
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    pieces: list[str] = []
    current: list[str] = []
    for paragraph in paragraphs:
        words = sum(len(p.split()) for p in current) + len(paragraph.split())
        if current and words > max_words:
            pieces.append("\n\n".join(current))
            current = current[-1:]  # one paragraph of overlap keeps context
        current.append(paragraph)
    if current:
        pieces.append("\n\n".join(current))
    return pieces


def chunk_document(document: Document, max_words: int = MAX_WORDS) -> list[Chunk]:
    sections = re.split(r"^## ", document.body, flags=re.M)
    intro, sections = sections[0], sections[1:]
    if not sections:  # a file without "## " headings is one section
        sections = [f"Overview\n{intro}"]
    tags = ", ".join(document.techniques[:4])
    header = f"{document.title} ({tags})" if tags else document.title
    chunks = []
    for section in sections:
        name, _, content = section.partition("\n")
        name = name.strip()
        for i, piece in enumerate(_split_long(content.strip(), max_words)):
            suffix = f"-{i + 1}" if i else ""
            slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
            chunks.append(
                Chunk(
                    chunk_id=f"{document.doc_id}#{slug}{suffix}",
                    doc_id=document.doc_id,
                    title=document.title,
                    section=name,
                    source_type=document.source_type,
                    path=document.path,
                    text=f"{header} - {name}\n{piece}",
                    techniques=list(document.techniques),
                    tactics=list(document.tactics),
                    url=document.url,
                )
            )
    return chunks


def load_chunks(**kwargs) -> list[Chunk]:
    return [chunk for doc in load_corpus(**kwargs) for chunk in chunk_document(doc)]
