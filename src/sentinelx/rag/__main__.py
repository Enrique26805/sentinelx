"""Command line for the security knowledge base.

uv run --locked python -m sentinelx.rag search "one password against many accounts"
uv run --locked python -m sentinelx.rag search "isolation" --type runbook --technique T1486
uv run --locked python -m sentinelx.rag evaluate --report docs/rag-evaluation.md
uv run --locked python -m sentinelx.rag stats
"""

import argparse
import json
from pathlib import Path

from sentinelx.rag.evaluation import evaluate, render_markdown
from sentinelx.rag.store import SEARCH_MODES, SOURCE_TYPES, KnowledgeBase


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m sentinelx.rag", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    search = sub.add_parser("search", help="search the knowledge base")
    search.add_argument("query")
    search.add_argument("--limit", type=int, default=5)
    search.add_argument("--mode", choices=SEARCH_MODES, default="hybrid")
    search.add_argument("--type", choices=SOURCE_TYPES, dest="source_type")
    search.add_argument("--technique")
    search.add_argument("--tactic")
    search.add_argument("--json", action="store_true")
    evaluate_cmd = sub.add_parser("evaluate", help="measure retrieval quality")
    evaluate_cmd.add_argument("--report", type=Path)
    sub.add_parser("stats", help="show what is indexed")
    args = parser.parse_args(argv)

    kb = KnowledgeBase.from_repository()
    if args.command == "stats":
        print(json.dumps(kb.stats(), indent=2))
        return 0
    if args.command == "evaluate":
        report = evaluate(kb)
        for name, m in report["configs"].items():
            print(
                f"{name:20s} hit@1={m['hit@1']:.2f} hit@3={m['hit@3']:.2f} "
                f"recall@5={m['recall@5']:.2f} mrr={m['mrr']:.2f}"
            )
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(render_markdown(report), encoding="utf-8")
            print(f"Wrote {args.report}")
        return 0

    results = kb.search(
        args.query,
        limit=args.limit,
        mode=args.mode,
        source_type=args.source_type,
        technique=args.technique,
        tactic=args.tactic,
    )
    if args.json:
        print(json.dumps(results, indent=2))
        return 0
    for r in results:
        c = r["citation"]
        source = c["url"] or c["path"]
        print(f"{r['rank']}. [{c['source_type']}] {c['title']} > {c['section']}  ({source})")
        body = r["text"].split("\n", 1)[-1]
        print(f"   {body[:200]}{'...' if len(body) > 200 else ''}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
