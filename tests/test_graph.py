"""Routing tests for the LangGraph pipeline (parallel branches, verify -> retry loop)."""
from conftest import FakeLLM, new_file_diff

from prsentinel.graph import GRAPH, mermaid, run_review
from prsentinel.models import LLMFinding, LLMReview

RISKY = new_file_diff("calc.py", "def calc(expr):\n    return eval(expr)\n")
BENIGN = new_file_diff("ok.py", "def add(a, b):\n    return a + b\n")
NODES = {"parse_diff", "static_analysis", "build_context", "llm_review", "verify", "rank_dedupe", "format"}


def empty(*_):
    return LLMReview(findings=[], summary="looks fine")


def confirm_on_retry(_system, prompt, call_no):
    if "previous review pass" not in prompt:
        return LLMReview(findings=[], summary="first pass missed it")
    return LLMReview(findings=[LLMFinding(file="calc.py", line=2, severity="critical", category="code-injection",
                                          message="eval on user input", suggested_fix="use ast.literal_eval",
                                          confidence=0.9)], summary="confirmed on retry")


def test_graph_has_expected_topology():
    g = GRAPH.get_graph()
    assert set(g.nodes) >= NODES
    edges = {(e.source, e.target) for e in g.edges}
    assert {("parse_diff", "static_analysis"), ("parse_diff", "build_context"),
            ("static_analysis", "llm_review"), ("build_context", "llm_review"),
            ("verify", "llm_review"), ("verify", "rank_dedupe")} <= edges
    assert "verify -.-> llm_review" in mermaid()


def test_offline_runs_single_pass_and_records_timings(offline_llm):
    result, outputs = run_review(RISKY, llm=offline_llm, formats=["md", "sarif"])
    assert result.llm_passes == 1 and result.retried_files == []
    assert NODES - {"format"} <= set(result.timings_ms)
    assert set(outputs) == {"md", "sarif"}
    assert [f.category for f in result.findings] == ["code-injection"]


def test_high_risk_file_with_no_llm_findings_is_retried_once():
    llm = FakeLLM(confirm_on_retry)
    result, _ = run_review(RISKY, llm=llm)
    assert result.llm_passes == 2 and result.retried_files == ["calc.py"]
    assert llm.stats.calls == 2
    top = result.findings[0]
    assert top.category == "code-injection" and set(top.sources) == {"llm", "static"}
    assert top.confidence > 0.9  # independent evidence combined


def test_retry_loop_is_bounded():
    llm = FakeLLM(empty)
    result, _ = run_review(RISKY, llm=llm)
    assert llm.stats.calls == 2 and result.llm_passes == 2
    # The unconfirmed static finding survives with a penalised confidence.
    (f,) = result.findings
    assert f.sources == ["static"] and f.confidence < 0.93


def test_no_retry_without_static_risk():
    llm = FakeLLM(empty)
    result, _ = run_review(BENIGN, llm=llm)
    assert llm.stats.calls == 1 and result.llm_passes == 1 and result.findings == []


def test_verify_drops_hallucinated_lines_and_low_confidence():
    def noisy(*_):
        return LLMReview(findings=[
            LLMFinding(file="ok.py", line=99, severity="high", category="logic", message="ghost line",
                       suggested_fix="", confidence=0.9),
            LLMFinding(file="ok.py", line=2, severity="low", category="maintainability", message="meh",
                       suggested_fix="", confidence=0.2),
            LLMFinding(file="ok.py", line=2, severity="medium", category="logic", message="no overflow check",
                       suggested_fix="validate inputs", confidence=0.7),
        ], summary="s")
    result, _ = run_review(BENIGN, llm=FakeLLM(noisy))
    assert [(f.line, f.category) for f in result.findings] == [(2, "logic")]
