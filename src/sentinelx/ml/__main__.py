"""Command line for the anomaly model.

uv run --locked python -m sentinelx.ml train      # learn the baseline, save the model
uv run --locked python -m sentinelx.ml evaluate   # metrics against the lab's answer key
uv run --locked python -m sentinelx.ml score      # list the lab week's most unusual windows
"""

import argparse
import json
import sys
from pathlib import Path

from sentinelx.ml.evaluate import evaluate, load_lab, render_markdown
from sentinelx.ml.model import AnomalyModel, default_model_path, train


def _target_or_none() -> dict | None:
    """The lab week as unlabelled training rows, if it has been generated."""
    try:
        lab = load_lab()
    except FileNotFoundError:
        return None
    return {key: lab[key] for key in ("auth", "endpoint", "flows")}


def _load_or_train(path: Path) -> AnomalyModel:
    if path.exists():
        return AnomalyModel.load(path)
    print(f"No saved model at {path}; training one now.", file=sys.stderr)
    model = train(target=_target_or_none())
    model.save(path)
    return model


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m sentinelx.ml", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    train_cmd = sub.add_parser("train", help="train on baseline weeks and save the model")
    train_cmd.add_argument("--weeks", type=int, default=8)
    train_cmd.add_argument("--percentile", type=float, default=99.0)
    train_cmd.add_argument(
        "--baseline-only",
        action="store_true",
        help="fit on baseline weeks only, not on the unlabelled lab week",
    )
    eval_cmd = sub.add_parser("evaluate", help="evaluate on the lab week")
    eval_cmd.add_argument("--report", type=Path, help="also write a Markdown report here")
    eval_cmd.add_argument("--json", action="store_true", help="print the full JSON report")
    score_cmd = sub.add_parser("score", help="show the most unusual windows in the lab")
    score_cmd.add_argument("--limit", type=int, default=10)
    for cmd in (train_cmd, eval_cmd, score_cmd):
        cmd.add_argument("--model", type=Path, default=None, help="model file path")
    args = parser.parse_args(argv)
    path = args.model or default_model_path()

    if args.command == "train":
        target = None if args.baseline_only else _target_or_none()
        model = train(weeks=args.weeks, threshold_percentile=args.percentile, target=target)
        saved = model.save(path)
        print(
            f"Trained on {model.metadata['training_windows']} baseline windows "
            f"+ {model.metadata['unlabelled_target_windows']} unlabelled lab windows."
        )
        print(f"Threshold (score >= flags a window): {model.threshold:.4f}")
        print(f"Saved model to {saved} and model card to {saved.with_suffix('.json')}")
        return 0

    model = _load_or_train(path)
    lab = load_lab()
    if args.command == "evaluate":
        baseline_only = train(threshold_percentile=model.metadata["threshold_percentile"])
        report = evaluate(model, lab, {"isolation_forest_baseline_only": baseline_only})
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            for name, m in report["methods"].items():
                print(
                    f"{name:22s} precision={m['precision']:.2f} recall={m['recall']:.2f} "
                    f"f1={m['f1']:.2f} fpr={m['false_positive_rate']:.3f}"
                )
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(render_markdown(report, model.metadata), encoding="utf-8")
            print(f"Wrote {args.report}")
        return 0

    results = model.score_events(lab["auth"], lab["endpoint"], lab["flows"])
    for r in results[: args.limit]:
        reasons = ", ".join(f"{f['feature']}={f['value']}" for f in r["top_features"])
        flag = "ANOMALY" if r["is_anomaly"] else "normal "
        print(f"{flag} {r['anomaly_score']:.3f} {r['entity']:15s} {r['window_start']}  {reasons}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
