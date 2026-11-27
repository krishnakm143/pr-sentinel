"""Public pipeline API. The orchestration itself lives in `graph.py` (LangGraph StateGraph)."""
from __future__ import annotations

from pathlib import Path

from .graph import DEFAULT_MIN_CONFIDENCE, run_review
from .llm import LLMClient
from .models import ReviewResult

__all__ = ["DEFAULT_MIN_CONFIDENCE", "review_diff", "run_review"]


def review_diff(
    diff_text: str,
    llm: LLMClient | None = None,
    repo_root: str | Path | None = None,
    min_confidence: float = DEFAULT_MIN_CONFIDENCE,
    use_llm: bool = True,
) -> ReviewResult:
    """Review a unified diff and return ranked, verified findings (with per-node timings)."""
    result, _ = run_review(diff_text, llm=llm, repo_root=repo_root, min_confidence=min_confidence, use_llm=use_llm)
    return result
