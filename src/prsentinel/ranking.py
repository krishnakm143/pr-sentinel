"""Deduplication, severity ranking and confidence filtering.

Static and LLM passes frequently report the same defect on the same (or an adjacent) line.
We merge findings of the same category within `LINE_WINDOW` lines, keep the higher severity,
and combine confidence as independent evidence: 1 - (1 - a)(1 - b) when sources differ.
"""
from __future__ import annotations

from .models import Finding

LINE_WINDOW = 1
SUPPRESS_MARKERS = ("prsentinel: ignore", "prsentinel:ignore", "noqa: prs")


def _merge(a: Finding, b: Finding) -> Finding:
    keep, other = (a, b) if (a.severity.weight, a.confidence) >= (b.severity.weight, b.confidence) else (b, a)
    sources = sorted(set(a.sources) | set(b.sources))
    if set(a.sources) != set(b.sources):
        conf = 1 - (1 - a.confidence) * (1 - b.confidence)
    else:
        conf = max(a.confidence, b.confidence)
    # Prefer the static rule id (stable for SARIF) and the more specific fix text.
    rule = a.rule_id if "static" in a.sources else b.rule_id
    fix = max((a.suggested_fix, b.suggested_fix), key=len)
    anchor = keep if "static" in keep.sources else other
    # A suggestion replaces one specific line: keep it only if it belongs to the line we anchor to.
    suggestion = next((x.suggestion for x in (anchor, keep, other) if x.suggestion and x.line == anchor.line), None)
    return keep.model_copy(update={
        "confidence": round(min(conf, 0.99), 3), "sources": sources, "rule_id": rule, "suggested_fix": fix,
        "line": anchor.line, "suggestion": suggestion,
    })


def deduplicate(findings: list[Finding]) -> list[Finding]:
    """Merge duplicates. Same result as comparing every pair, but indexed by (file, category, line): O(n)."""
    merged: list[Finding] = []
    index: dict[tuple[str, str, int], list[int]] = {}  # (file, category, line) -> positions in `merged`
    for f in sorted(findings, key=lambda x: (x.file, x.category, x.line)):
        candidates = sorted(
            i for d in range(-LINE_WINDOW, LINE_WINDOW + 1) for i in index.get((f.file, f.category, f.line + d), [])
        )
        for i in candidates:  # first match in insertion order, exactly like the pairwise scan
            m = merged[i]
            window = 0 if set(m.sources) == set(f.sources) else LINE_WINDOW  # adjacent same-source hits are distinct
            if abs(m.line - f.line) <= window:
                index[(m.file, m.category, m.line)].remove(i)
                merged[i] = _merge(m, f)
                index.setdefault((m.file, m.category, merged[i].line), []).append(i)
                break
        else:
            index.setdefault((f.file, f.category, f.line), []).append(len(merged))
            merged.append(f)
    return merged


def rank(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity.weight, -f.confidence, f.file, f.line))


def is_suppressed(line_text: str) -> bool:
    low = line_text.lower()
    return any(m in low for m in SUPPRESS_MARKERS)


def filter_confidence(findings: list[Finding], min_confidence: float) -> tuple[list[Finding], int]:
    kept = [f for f in findings if f.confidence >= min_confidence]
    return kept, len(findings) - len(kept)
