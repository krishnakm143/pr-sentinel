import json

from prsentinel.formatters import to_github_review, to_markdown, to_sarif
from prsentinel.models import Finding, ReviewResult, Severity
from prsentinel.ranking import deduplicate, filter_confidence, rank


def F(line, cat="sql-injection", sev=Severity.HIGH, conf=0.8, src="static", rule="PRS201"):
    return Finding(file="a.py", line=line, severity=sev, category=cat, message=f"m{line}",
                   confidence=conf, sources=[src], rule_id=rule)


def test_cross_source_merge_combines_confidence():
    out = deduplicate([F(10, conf=0.8), F(11, conf=0.5, src="llm", sev=Severity.CRITICAL, rule="PRS900")])
    assert len(out) == 1
    m = out[0]
    assert m.sources == ["llm", "static"] and m.confidence == 0.9
    assert m.severity is Severity.CRITICAL and m.rule_id == "PRS201" and m.line == 10


def test_adjacent_same_source_findings_stay_distinct():
    assert len(deduplicate([F(5, "hardcoded-secret"), F(6, "hardcoded-secret")])) == 2


def test_rank_and_confidence_filter():
    ranked = rank([F(1, sev=Severity.LOW), F(2, sev=Severity.CRITICAL), F(3, conf=0.3)])
    assert [f.line for f in ranked] == [2, 1, 3] or ranked[0].line == 2
    kept, dropped = filter_confidence(ranked, 0.5)
    assert dropped == 1 and all(f.confidence >= 0.5 for f in kept)


def _result():
    return ReviewResult(findings=[F(3), F(9, "error-handling", Severity.MEDIUM, rule="PRS101")],
                        summary="s", files_reviewed=1, added_lines=10, llm_mode="offline-heuristic",
                        timings_ms={"parse_diff": 1.0})


def test_github_review_payload():
    p = to_github_review(_result(), commit_id="abc", request_changes_on="high")
    assert p["event"] == "REQUEST_CHANGES" and p["commit_id"] == "abc"
    assert p["comments"][0] == {**p["comments"][0], "path": "a.py", "line": 3, "side": "RIGHT"}
    assert "Suggested fix" in p["comments"][0]["body"] or "PRS201" in p["comments"][0]["body"]


def test_sarif_is_valid_2_1_0_shape():
    s = json.loads(json.dumps(to_sarif(_result())))
    assert s["version"] == "2.1.0" and s["$schema"].endswith("sarif-2.1.0.json")
    run = s["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    for res in run["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in {"error", "warning", "note"}
        assert res["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
    assert run["properties"]["timingsMs"] == {"parse_diff": 1.0}


def test_markdown_summary_table():
    md = to_markdown(_result())
    assert "| 0 | 1 | 1 | 0 | 0 |" in md and "`a.py:3`" in md
