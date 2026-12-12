"""Output formats: GitHub pull-request review payload, SARIF 2.1.0 and a markdown summary."""
from __future__ import annotations

import hashlib
import json

from . import __version__
from .analyzers import RULES
from .context import code_fence
from .models import Finding, ReviewResult, Severity

SEVERITY_BADGE = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
MAX_INLINE_COMMENTS = 30


def comment_body(f: Finding) -> str:
    body = (
        f"**[{SEVERITY_BADGE[f.severity.value]}] {f.category}** `{f.rule_id}` "
        f"(confidence {f.confidence:.0%})\n\n{f.message}"
    )
    if f.suggested_fix:
        body += f"\n\n**Suggested fix:** {f.suggested_fix}"
    if f.suggestion is not None:  # one-click "Commit suggestion" on GitHub; replaces exactly this line
        fence = code_fence(f.suggestion)
        body += f"\n\n{fence}suggestion\n{f.suggestion}\n{fence}"
    body += f"\n\n<sub>PR Sentinel - sources: {', '.join(f.sources)}</sub>"
    return body


def review_event(result: ReviewResult, request_changes_on: str | None = None) -> str:
    if request_changes_on:
        threshold = Severity(request_changes_on).weight
        if any(f.severity.weight >= threshold for f in result.findings):
            return "REQUEST_CHANGES"
    return "COMMENT"


def to_github_review(
    result: ReviewResult, commit_id: str | None = None, request_changes_on: str | None = None
) -> dict:
    """Body for `POST /repos/{owner}/{repo}/pulls/{n}/reviews` (single-line RIGHT-side comments)."""
    comments = [
        {"path": f.file, "line": f.line, "side": "RIGHT", "body": comment_body(f)}
        for f in result.findings[:MAX_INLINE_COMMENTS]
    ]
    payload: dict = {
        "body": to_markdown(result, include_table=len(result.findings) > MAX_INLINE_COMMENTS),
        "event": review_event(result, request_changes_on),
        "comments": comments,
    }
    if commit_id:
        payload["commit_id"] = commit_id
    return payload


def _fingerprint(f: Finding) -> str:
    return hashlib.sha256(f"{f.file}:{f.rule_id}:{f.message}".encode()).hexdigest()[:32]


def _sarif_fix(f: Finding) -> dict:
    """SARIF 2.1.0 fix object: replace the whole line `f.line` with the suggestion."""
    return {
        "description": {"text": "Replace the line with the suggested change."},
        "artifactChanges": [{
            "artifactLocation": {"uri": f.file, "uriBaseId": "%SRCROOT%"},
            "replacements": [{
                "deletedRegion": {"startLine": f.line, "startColumn": 1, "endLine": f.line + 1, "endColumn": 1},
                "insertedContent": {"text": f"{f.suggestion}\n"},
            }],
        }],
    }


def to_sarif(result: ReviewResult) -> dict:
    rule_ids = sorted({f.rule_id for f in result.findings} | set(RULES))
    rules = []
    for rid in rule_ids:
        meta = RULES.get(rid, {"name": "llm-finding", "category": "llm", "description": "Finding raised by the LLM reviewer."})
        rules.append({
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["description"]},
            "properties": {"tags": [meta["category"]]},
        })
    index = {r["id"]: i for i, r in enumerate(rules)}
    results = [
        {
            "ruleId": f.rule_id,
            "ruleIndex": index[f.rule_id],
            "level": SARIF_LEVEL[f.severity.value],
            "message": {"text": f.message + (f" Fix: {f.suggested_fix}" if f.suggested_fix else "")},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": f.line},
                }
            }],
            "partialFingerprints": {"primaryLocationLineHash": _fingerprint(f)},
            **({"fixes": [_sarif_fix(f)]} if f.suggestion is not None else {}),
            "properties": {
                "severity": f.severity.value, "category": f.category,
                "confidence": f.confidence, "sources": f.sources,
            },
        }
        for f in result.findings
    ]
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "PR Sentinel",
                "version": __version__,
                "informationUri": "https://github.com/krishnakm143/pr-sentinel",
                "rules": rules,
            }},
            "results": results,
            "properties": {"llmMode": result.llm_mode, "parseModes": result.parse_modes,
                           "timingsMs": result.timings_ms, "llmPasses": result.llm_passes},
        }],
    }


def to_markdown(result: ReviewResult, include_table: bool = True) -> str:
    counts = result.counts_by_severity()
    lines = [
        "## PR Sentinel review",
        "",
        result.summary,
        "",
        "| Critical | High | Medium | Low | Info |",
        "|---:|---:|---:|---:|---:|",
        f"| {counts['critical']} | {counts['high']} | {counts['medium']} | {counts['low']} | {counts['info']} |",
        "",
        f"Files reviewed: {result.files_reviewed} - added lines: {result.added_lines} - "
        f"reviewer: `{result.llm_mode}` - suppressed: {result.suppressed} - "
        f"below confidence threshold: {result.filtered_low_confidence}",
    ]
    if result.timings_ms:
        stages = " -> ".join(f"{k} {v:.1f}ms" for k, v in result.timings_ms.items())
        lines += ["", f"<sub>Pipeline ({result.llm_passes} LLM pass(es)): {stages}</sub>"]
    if include_table and result.findings:
        lines += ["", "| Severity | Location | Category | Finding |", "|---|---|---|---|"]
        for f in result.findings:
            msg = f.message.replace("|", "\\|").replace("\n", " ")
            fixable = " (suggested change)" if f.suggestion is not None else ""
            lines.append(f"| {f.severity.value} | `{f.file}:{f.line}` | {f.category} | {msg}{fixable} |")
    return "\n".join(lines) + "\n"


def render(result: ReviewResult, fmt: str) -> str:
    if fmt == "sarif":
        return json.dumps(to_sarif(result), indent=2)
    if fmt == "json":
        return json.dumps(to_github_review(result), indent=2)
    if fmt == "md":
        return to_markdown(result)
    raise ValueError(f"unknown format: {fmt}")
