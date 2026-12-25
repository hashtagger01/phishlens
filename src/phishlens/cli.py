from __future__ import annotations

import argparse
import json
from typing import Sequence

from .model import score_url, train_and_evaluate


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phishlens",
        description="ML-assisted static phishing URL risk classifier and FastAPI trainer.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("train", help="Train models, compare metrics, and persist the best pipeline.")

    scan_cmd = sub.add_parser("scan", help="Score a single URL for phishing indicators.")
    scan_cmd.add_argument("url", help="URL to inspect (static analysis; never fetches remote host)")
    scan_cmd.add_argument("--json", action="store_true", help="Print JSON output")

    serve_cmd = sub.add_parser("serve", help="Run the FastAPI web dashboard server.")
    serve_cmd.add_argument("--host", default="127.0.0.1")
    serve_cmd.add_argument("--port", type=int, default=8000)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "train":
        summary = train_and_evaluate()
        print(json.dumps(summary, indent=2))
        return 0

    if args.command == "scan":
        result = score_url(args.url)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(
                f"[{result['verdict']}] Risk: {result['risk_score']}/100 "
                f"(ML={result['ml_probability']:.2%}) -> {result['normalized_url']}"
            )
            for reason in result["reasons"]:
                print(f"  - {reason}")
        return 0

    if args.command == "serve":
        import uvicorn

        uvicorn.run("phishlens.api:app", host=args.host, port=args.port, reload=False)
        return 0

    return 1
