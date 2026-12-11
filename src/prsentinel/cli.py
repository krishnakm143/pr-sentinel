"""Command-line interface.

    prsentinel review --diff change.patch --format sarif|md|json [--repo .] [--min-confidence 0.5]
    git diff main | prsentinel review --diff - --format md
    prsentinel benchmark [--json results.json]
    prsentinel action           # inside GitHub Actions
    prsentinel graph            # print the LangGraph pipeline as mermaid
    prsentinel serve [--port 8000]
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from .models import Severity


def _cmd_review(args: argparse.Namespace) -> int:
    from .llm import LLMClient
    from .pipeline import run_review

    try:  # diffs may contain non-UTF-8 bytes (legacy encodings, binary-ish files): never crash on them
        raw = sys.stdin.buffer.read() if args.diff == "-" else Path(args.diff).read_bytes()
    except OSError as exc:
        print(f"prsentinel: cannot read diff: {exc}", file=sys.stderr)
        return 2
    diff = raw.decode("utf-8", errors="replace")
    llm = LLMClient(offline=True) if args.offline else LLMClient()
    result, outputs = run_review(
        diff, llm=llm, repo_root=args.repo, min_confidence=args.min_confidence,
        use_llm=not args.static_only, formats=[args.format],
    )
    text = outputs[args.format]
    if args.output:
        Path(args.output).write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
        print(f"wrote {args.format} report with {len(result.findings)} finding(s) to {args.output}", file=sys.stderr)
    else:
        print(text)
    if args.fail_on:
        threshold = Severity(args.fail_on).weight
        if any(f.severity.weight >= threshold for f in result.findings):
            return 1
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    from .evaluate import main as eval_main

    argv = ["--json", str(args.json)] if args.json else []
    if args.live:
        argv.append("--live")
    return eval_main(argv)


def _cmd_action(_: argparse.Namespace) -> int:
    from .action import run_action

    return run_action()


def _cmd_graph(_: argparse.Namespace) -> int:
    from .graph import mermaid

    print(mermaid())
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run("prsentinel.api:app", host=args.host, port=args.port)
    return 0


def _unit_interval(value: str) -> float:
    try:
        v = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not a number") from None
    if not 0.0 <= v <= 1.0:
        raise argparse.ArgumentTypeError(f"{value} is not between 0 and 1")
    return v


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="prsentinel", description="AI pull-request reviewer.")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="command", required=True)

    r = sub.add_parser("review", help="review a unified diff")
    r.add_argument("--diff", required=True, help="path to .patch/.diff file, or - for stdin")
    r.add_argument("--format", choices=["sarif", "md", "json"], default="md")
    r.add_argument("--repo", help="repository root with post-change files (enables full-file context)")
    r.add_argument("--min-confidence", type=_unit_interval, default=0.5)
    r.add_argument("--output", "-o", help="write report to this file instead of stdout")
    r.add_argument("--fail-on", choices=[s.value for s in Severity], help="exit 1 if a finding is at least this severe")
    r.add_argument("--offline", action="store_true", help="force the heuristic reviewer even if an API key is set")
    r.add_argument("--static-only", action="store_true", help="skip the LLM pass entirely")
    r.set_defaults(func=_cmd_review)

    b = sub.add_parser("benchmark", help="run the labelled benchmark")
    b.add_argument("--json", type=Path)
    b.add_argument("--live", action="store_true")
    b.set_defaults(func=_cmd_benchmark)

    sub.add_parser("action", help="GitHub Action entry point").set_defaults(func=_cmd_action)
    sub.add_parser("graph", help="print the pipeline graph (mermaid)").set_defaults(func=_cmd_graph)

    s = sub.add_parser("serve", help="run the FastAPI service")
    s.add_argument("--host", default="0.0.0.0")
    s.add_argument("--port", type=int, default=8000)
    s.set_defaults(func=_cmd_serve)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING, format="%(levelname)s %(message)s")
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
