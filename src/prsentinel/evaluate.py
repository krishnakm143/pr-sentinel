"""Benchmark evaluator: precision / recall / F1 per category on labelled synthetic PRs.

    python -m prsentinel.evaluate                      # offline, diff-only + full-file context
    python -m prsentinel.evaluate --live               # use the LLM if GROQ_API_KEY / ANTHROPIC_API_KEY is set
    python -m prsentinel.evaluate --json results.json

A prediction matches a label when file and category agree and the line is within
`LINE_TOLERANCE`; each label can be matched once.
"""
from __future__ import annotations

import argparse
import ast
import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from .analyzers import analyze_file
from .diff import parse_diff
from .llm import LLMClient
from .models import STATIC_CATEGORIES, Finding
from .pipeline import DEFAULT_MIN_CONFIDENCE, review_diff
from .source import PARSE_ERRORS, load_file

LINE_TOLERANCE = 1
DEFAULT_BENCH = Path(__file__).resolve().parents[2] / "data" / "benchmark"


@dataclass
class Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0

    def as_dict(self) -> dict:
        return {"tp": self.tp, "fp": self.fp, "fn": self.fn, "precision": round(self.precision, 3),
                "recall": round(self.recall, 3), "f1": round(self.f1, 3)}


@dataclass
class Report:
    mode: str
    per_category: dict[str, Counts] = field(default_factory=dict)
    clean_cases: int = 0
    clean_cases_flagged: int = 0
    errors: list[dict] = field(default_factory=list)
    ms_per_diff: float = 0.0
    llm_mode: str = ""
    suggestions_offered: int = 0
    suggestions_on_tp: int = 0
    suggestions_valid: int = 0  # applied to the post-change file: still parses and the rule no longer fires

    @property
    def overall(self) -> Counts:
        c = Counts()
        for v in self.per_category.values():
            c.tp, c.fp, c.fn = c.tp + v.tp, c.fp + v.fp, c.fn + v.fn
        return c

    def as_dict(self) -> dict:
        return {
            "mode": self.mode, "llm_mode": self.llm_mode,
            "overall": self.overall.as_dict(),
            "per_category": {k: v.as_dict() for k, v in sorted(self.per_category.items())},
            "clean_cases": self.clean_cases, "clean_cases_flagged": self.clean_cases_flagged,
            "ms_per_diff": round(self.ms_per_diff, 2), "errors": self.errors,
            "suggestions": {"offered": self.suggestions_offered, "on_true_positives": self.suggestions_on_tp,
                            "valid_after_apply": self.suggestions_valid},
        }


def suggestion_is_valid(f: Finding, post_change: str) -> bool:
    """Apply `f.suggestion` to the post-change file; valid if it still parses and `f.rule_id` is gone there."""
    lines = post_change.splitlines()
    if f.suggestion is None or not 1 <= f.line <= len(lines):
        return False
    lines[f.line - 1] = f.suggestion
    patched = "\n".join(lines) + "\n"
    if f.file.endswith(".py"):
        try:
            ast.parse(patched)
        except PARSE_ERRORS:
            return False
    body = "".join("+" + ln + "\n" for ln in lines)
    diff = f"--- /dev/null\n+++ b/{f.file}\n@@ -0,0 +1,{len(lines)} @@\n{body}"
    after = analyze_file(load_file(parse_diff(diff)[0]))
    return not any(g.rule_id == f.rule_id and g.line == f.line for g in after)


def evaluate(bench_dir: Path = DEFAULT_BENCH, use_repo: bool = False, llm: LLMClient | None = None,
             min_confidence: float = DEFAULT_MIN_CONFIDENCE) -> Report:
    manifest = json.loads((bench_dir / "labels.json").read_text())
    llm = llm or LLMClient(offline=True)
    report = Report(mode="full-file" if use_repo else "diff-only", llm_mode=llm.mode)
    report.per_category = {c: Counts() for c in STATIC_CATEGORIES}
    elapsed = 0.0
    for case in manifest["cases"]:
        diff = (bench_dir / case["patch"]).read_text()
        repo_root = bench_dir / "repo" / case["id"] if use_repo else None
        t0 = time.perf_counter()
        result = review_diff(diff, llm=llm, repo_root=repo_root, min_confidence=min_confidence)
        elapsed += time.perf_counter() - t0
        labels = list(case["bugs"])
        if not labels:
            report.clean_cases += 1
            report.clean_cases_flagged += bool(result.findings)
        unmatched = labels[:]
        for f in result.findings:
            counts = report.per_category.setdefault(f.category, Counts())
            hit = next((lb for lb in unmatched if lb["file"] == f.file and lb["category"] == f.category
                        and abs(lb["line"] - f.line) <= LINE_TOLERANCE), None)
            if f.suggestion is not None:
                report.suggestions_offered += 1
                report.suggestions_on_tp += hit is not None
                post = bench_dir / "repo" / case["id"] / f.file
                report.suggestions_valid += post.is_file() and suggestion_is_valid(f, post.read_text())
            if hit:
                unmatched.remove(hit)
                counts.tp += 1
            else:
                counts.fp += 1
                report.errors.append({"case": case["id"], "type": "FP", "file": f.file, "line": f.line,
                                      "category": f.category})
        for lb in unmatched:
            report.per_category.setdefault(lb["category"], Counts()).fn += 1
            report.errors.append({"case": case["id"], "type": "FN", **lb})
    report.ms_per_diff = 1000 * elapsed / max(len(manifest["cases"]), 1)
    return report


def format_report(r: Report) -> str:
    rows = [f"Mode: {r.mode}  (reviewer: {r.llm_mode})",
            f"{'category':<18}{'TP':>4}{'FP':>4}{'FN':>4}{'prec':>8}{'recall':>8}{'F1':>8}",
            "-" * 54]
    for cat, c in sorted(r.per_category.items()):
        rows.append(f"{cat:<18}{c.tp:>4}{c.fp:>4}{c.fn:>4}{c.precision:>8.2f}{c.recall:>8.2f}{c.f1:>8.2f}")
    o = r.overall
    rows += ["-" * 54,
             f"{'OVERALL (micro)':<18}{o.tp:>4}{o.fp:>4}{o.fn:>4}{o.precision:>8.2f}{o.recall:>8.2f}{o.f1:>8.2f}",
             f"clean PRs with any finding: {r.clean_cases_flagged}/{r.clean_cases}   "
             f"latency: {r.ms_per_diff:.1f} ms/diff",
             f"suggested changes: {r.suggestions_offered} offered ({r.suggestions_on_tp} on true positives), "
             f"{r.suggestions_valid}/{r.suggestions_offered} valid after apply (file parses, finding gone)"]
    if r.errors:
        rows.append("errors: " + "; ".join(f"{e['type']} {e['case']}:{e['line']} {e['category']}" for e in r.errors))
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Evaluate PR Sentinel on the labelled benchmark.")
    ap.add_argument("--bench", type=Path, default=DEFAULT_BENCH)
    ap.add_argument("--live", action="store_true", help="use the LLM when GROQ_API_KEY or ANTHROPIC_API_KEY is set")
    ap.add_argument("--min-confidence", type=float, default=DEFAULT_MIN_CONFIDENCE)
    ap.add_argument("--json", type=Path, help="write results JSON here")
    ap.add_argument("--min-f1", type=float, default=None,
                    help="exit 1 if overall F1 in either mode drops below this, or any suggestion fails to apply")
    args = ap.parse_args(argv)
    llm = LLMClient() if args.live else LLMClient(offline=True)
    reports = [evaluate(args.bench, use_repo=False, llm=llm, min_confidence=args.min_confidence),
               evaluate(args.bench, use_repo=True, llm=llm, min_confidence=args.min_confidence)]
    print("\n\n".join(format_report(r) for r in reports))
    if args.json:
        args.json.write_text(json.dumps([r.as_dict() for r in reports], indent=2) + "\n")
    if args.min_f1 is not None:
        failed = [f"{r.mode}: F1 {r.overall.f1:.3f} < {args.min_f1}" for r in reports if r.overall.f1 < args.min_f1]
        failed += [f"{r.mode}: {r.suggestions_offered - r.suggestions_valid} suggestion(s) do not apply cleanly"
                   for r in reports if r.suggestions_valid < r.suggestions_offered]
        if failed:
            print("\nEVAL GATE FAILED: " + "; ".join(failed))
            return 1
        print(f"\neval gate passed (min F1 {args.min_f1}, all suggestions valid)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
