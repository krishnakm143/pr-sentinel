"""LangGraph orchestration of the review pipeline.

    parse_diff --+--> static_analysis --+--> llm_review --> verify --+--> rank_dedupe --> format
                 +--> build_context ----+        ^                   |
                                                 +--- retry once ----+

* ``static_analysis`` and ``build_context`` run as parallel branches and join at ``llm_review``.
* ``verify`` drops findings whose line is not an added line, that are suppressed inline, or whose
  confidence is below the threshold. Files that end up with zero valid LLM findings while static
  analysis rated them high-risk are routed back to ``llm_review`` exactly once with a focused prompt.
* Every node records its wall-clock time in ``timings_ms`` (summed if a node runs twice).
"""
from __future__ import annotations

import operator
import time
from collections.abc import Callable
from functools import wraps
from pathlib import Path
from typing import Annotated, Any, TypedDict

from langgraph.graph import END, START, StateGraph

from .analyzers import analyze_file
from .context import HunkContext, build_contexts
from .diff import parse_diff
from .formatters import render
from .llm import LLMClient
from .models import Finding, ReviewResult
from .ranking import deduplicate, filter_confidence, is_suppressed, rank
from .reviewer import llm_review_file
from .source import LoadedFile, load_file

DEFAULT_MIN_CONFIDENCE = 0.5
UNCONFIRMED_PENALTY = 0.75  # static finding the live LLM did not confirm
MAX_LLM_PASSES = 2  # first pass + one focused retry
HIGH_RISK_WEIGHT = 4  # severity >= high
HIGH_RISK_CONFIDENCE = 0.7


def _merge_dicts(a: dict, b: dict) -> dict:
    return {**a, **b}


def _sum_timings(a: dict[str, float], b: dict[str, float]) -> dict[str, float]:
    out = dict(a)
    for k, v in b.items():
        out[k] = round(out.get(k, 0.0) + v, 3)
    return out


class ReviewState(TypedDict, total=False):
    # inputs
    diff_text: str
    repo_root: str | None
    min_confidence: float
    use_llm: bool
    formats: list[str]
    llm: Any  # LLMClient (kept in state: no checkpointer, never serialised)
    # parse_diff
    loaded: dict[str, LoadedFile]
    parse_modes: dict[str, str]
    added_lines: int
    # parallel branches
    static: dict[str, list[Finding]]
    contexts: dict[str, list[HunkContext]]
    # llm_review / verify loop
    llm_findings: Annotated[dict[str, list[Finding]], _merge_dicts]
    llm_fallback: Annotated[dict[str, bool], _merge_dicts]
    summaries: Annotated[dict[str, str], _merge_dicts]
    llm_passes: int
    retry_files: list[str]
    retried_files: Annotated[list[str], operator.add]
    verified: list[Finding]
    suppressed: int
    injected_files: list[str]
    # outputs
    result: ReviewResult
    outputs: dict[str, str]
    timings_ms: Annotated[dict[str, float], _sum_timings]


def timed(name: str) -> Callable:
    def deco(fn: Callable[[ReviewState], dict]) -> Callable[[ReviewState], dict]:
        @wraps(fn)
        def wrapper(state: ReviewState) -> dict:
            t0 = time.perf_counter()
            update = fn(state)
            update["timings_ms"] = {name: round((time.perf_counter() - t0) * 1000, 3)}
            return update
        return wrapper
    return deco


# ------------------------------------------------------------------------------- nodes
@timed("parse_diff")
def parse_diff_node(state: ReviewState) -> dict:
    patches = [p for p in parse_diff(state["diff_text"]) if not p.is_deleted and not p.is_binary and p.hunks]
    loaded = {p.path: load_file(p, state.get("repo_root")) for p in patches}
    return {
        "loaded": loaded,
        "parse_modes": {k: v.mode for k, v in loaded.items()},
        "added_lines": sum(len(v.patch.added_lines) for v in loaded.values()),
    }


@timed("static_analysis")
def static_analysis_node(state: ReviewState) -> dict:
    return {"static": {path: analyze_file(lf) for path, lf in state["loaded"].items()}}


@timed("build_context")
def build_context_node(state: ReviewState) -> dict:
    return {"contexts": {path: build_contexts(lf) for path, lf in state["loaded"].items()}}


@timed("llm_review")
def llm_review_node(state: ReviewState) -> dict:
    llm: LLMClient = state["llm"]
    retry = bool(state.get("retry_files"))
    targets = state["retry_files"] if retry else list(state["loaded"])
    findings: dict[str, list[Finding]] = {}
    fallback: dict[str, bool] = {}
    summaries: dict[str, str] = {}
    if state.get("use_llm", True):
        for path in targets:
            added = state["loaded"][path].patch.added_lines
            if not added:
                continue
            found, summary, used_fallback = llm_review_file(
                llm, path, state["contexts"].get(path, []), state["static"].get(path, []), set(added), retry=retry
            )
            findings[path], fallback[path], summaries[path] = found, used_fallback, summary
    else:  # static-only mode: the "LLM pass" is the static analyzer itself
        for path in targets:
            findings[path], fallback[path] = list(state["static"].get(path, [])), True
    return {
        "llm_findings": findings, "llm_fallback": fallback, "summaries": summaries,
        "llm_passes": state.get("llm_passes", 0) + 1,
        "retried_files": targets if retry else [],
        "retry_files": [],
    }


def _valid(f: Finding, added: dict[int, str], min_conf: float) -> bool:
    return f.line in added and f.confidence >= min_conf and not is_suppressed(added[f.line])


def _high_static_risk(static: list[Finding]) -> bool:
    return any(f.severity.weight >= HIGH_RISK_WEIGHT and f.confidence >= HIGH_RISK_CONFIDENCE for f in static)


def _confirmed(f: Finding, others: list[Finding]) -> bool:
    return any(g.category == f.category and abs(g.line - f.line) <= 1 for g in others)


@timed("verify")
def verify_node(state: ReviewState) -> dict:
    min_conf = state.get("min_confidence", DEFAULT_MIN_CONFIDENCE)
    verified: list[Finding] = []
    retry: list[str] = []
    suppressed = 0
    injected: list[str] = []
    for path, lf in state["loaded"].items():
        added = lf.patch.added_lines
        static = state["static"].get(path, [])
        llm_found = state.get("llm_findings", {}).get(path, [])
        valid_llm = [f for f in llm_found if _valid(f, added, min_conf)]
        suppressed += sum(1 for f in llm_found if f.line in added and is_suppressed(added[f.line]))
        # The diff tries to talk to the reviewer: the LLM's verdict on this file may be compromised, so it is
        # not allowed to down-weight deterministic findings (it can still add its own).
        is_injected = any(f.category == "prompt-injection" for f in static)
        if is_injected:
            injected.append(path)
        if state["llm_fallback"].get(path, True):
            candidates = valid_llm  # fallback == static findings
        else:
            # Live LLM is the verifier: unconfirmed static findings keep a reduced confidence.
            penalised = [
                f if _confirmed(f, llm_found) or is_injected
                else f.model_copy(update={"confidence": round(f.confidence * UNCONFIRMED_PENALTY, 3)})
                for f in static
            ]
            candidates = valid_llm + [f for f in penalised if _valid(f, added, min_conf)]
            if (not valid_llm and _high_static_risk(static)
                    and state.get("llm_passes", 0) < MAX_LLM_PASSES
                    and path not in state.get("retried_files", [])):
                retry.append(path)
        verified.extend(candidates)
    return {"verified": verified, "retry_files": retry, "suppressed": suppressed, "injected_files": injected}


def route_after_verify(state: ReviewState) -> str:
    return "llm_review" if state.get("retry_files") else "rank_dedupe"


@timed("rank_dedupe")
def rank_dedupe_node(state: ReviewState) -> dict:
    min_conf = state.get("min_confidence", DEFAULT_MIN_CONFIDENCE)
    static_all = [f for fs in state["static"].values() for f in fs]
    ranked = rank(deduplicate(state.get("verified", [])))
    final, _ = filter_confidence(ranked, min_conf)
    kept_keys = {(f.file, f.category, f.line) for f in final}
    dropped = sum(1 for f in static_all if (f.file, f.category, f.line) not in kept_keys
                  and f.confidence < min_conf)
    llm: LLMClient = state["llm"]
    injected = set(state.get("injected_files", []))
    # A model summary of a file that tried to steer the reviewer is not posted verbatim.
    live_summaries = [s for p, s in state.get("summaries", {}).items()
                      if not state["llm_fallback"].get(p, True) and p not in injected]
    result = ReviewResult(
        findings=final,
        summary=" ".join(live_summaries) if live_summaries else summarize(final, len(state["loaded"])),
        files_reviewed=len(state["loaded"]),
        added_lines=state.get("added_lines", 0),
        llm_mode=llm.mode if state.get("use_llm", True) else "static-only",
        parse_modes=state.get("parse_modes", {}),
        suppressed=state.get("suppressed", 0),
        filtered_low_confidence=dropped,
        llm_passes=state.get("llm_passes", 0),
        retried_files=sorted(set(state.get("retried_files", []))),
    )
    return {"result": result}


@timed("format")
def format_node(state: ReviewState) -> dict:
    result = state["result"].model_copy(update={"timings_ms": dict(state.get("timings_ms", {}))})
    return {"outputs": {fmt: render(result, fmt) for fmt in state.get("formats", [])}}


def summarize(findings: list[Finding], n_files: int) -> str:
    if not findings:
        return f"Reviewed {n_files} file(s): no issues found."
    by_cat: dict[str, int] = {}
    for f in findings:
        by_cat[f.category] = by_cat.get(f.category, 0) + 1
    top = ", ".join(f"{c} ({n})" for c, n in sorted(by_cat.items(), key=lambda kv: -kv[1]))
    return (f"Reviewed {n_files} file(s): {len(findings)} finding(s), highest severity "
            f"{findings[0].severity.value}. Categories: {top}.")


# ------------------------------------------------------------------------------- graph
def build_graph():
    g = StateGraph(ReviewState)
    g.add_node("parse_diff", parse_diff_node)
    g.add_node("static_analysis", static_analysis_node)
    g.add_node("build_context", build_context_node)
    g.add_node("llm_review", llm_review_node)
    g.add_node("verify", verify_node)
    g.add_node("rank_dedupe", rank_dedupe_node)
    g.add_node("format", format_node)
    g.add_edge(START, "parse_diff")
    g.add_edge("parse_diff", "static_analysis")
    g.add_edge("parse_diff", "build_context")
    g.add_edge(["static_analysis", "build_context"], "llm_review")  # join: waits for both branches
    g.add_edge("llm_review", "verify")
    g.add_conditional_edges("verify", route_after_verify, {"llm_review": "llm_review", "rank_dedupe": "rank_dedupe"})
    g.add_edge("rank_dedupe", "format")
    g.add_edge("format", END)
    return g.compile()


GRAPH = build_graph()


def run_review(
    diff_text: str,
    llm: LLMClient | None = None,
    repo_root: str | Path | None = None,
    min_confidence: float = DEFAULT_MIN_CONFIDENCE,
    use_llm: bool = True,
    formats: list[str] | None = None,
) -> tuple[ReviewResult, dict[str, str]]:
    """Run the graph; returns the result (with per-node timings) and rendered outputs."""
    state = GRAPH.invoke({
        "diff_text": diff_text,
        "repo_root": str(repo_root) if repo_root is not None else None,
        "min_confidence": min_confidence,
        "use_llm": use_llm,
        "formats": formats or [],
        "llm": llm or LLMClient(),
        "llm_passes": 0,
        "retry_files": [],
        "timings_ms": {},
    })
    result = state["result"].model_copy(update={"timings_ms": dict(state.get("timings_ms", {}))})
    return result, state.get("outputs", {})


def mermaid() -> str:
    return GRAPH.get_graph().draw_mermaid()
