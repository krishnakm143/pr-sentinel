"""Suggested-change blocks: safe one-line fixes rendered as GitHub ```suggestion blocks."""
import json

import pytest
from conftest import FakeLLM, new_file_diff

from prsentinel.evaluate import evaluate
from prsentinel.formatters import comment_body, to_github_review, to_markdown, to_sarif
from prsentinel.graph import run_review
from prsentinel.models import Finding, LLMFinding, LLMReview, Severity
from prsentinel.ranking import deduplicate
from prsentinel.suggestions import suggest


@pytest.mark.parametrize("rule,line,expected", [
    ("PRS401", "    r = requests.get(url)", "    r = requests.get(url, timeout=10)"),
    ("PRS401", "return requests.get()", "return requests.get(timeout=10)"),
    ("PRS401", '    requests.post(url, json={"a": "é"},)', '    requests.post(url, json={"a": "é"}, timeout=10)'),
    ("PRS401", 'r = requests.get("é", headers=h)  # call', 'r = requests.get("é", headers=h, timeout=10)  # call'),
    ("PRS401", "r = httpx.get(u, timeout=None)", "r = httpx.get(u, timeout=10)"),
    ("PRS401", "with requests.get(u) as r:  # stream", "with requests.get(u, timeout=10) as r:  # stream"),
    ("PRS401", "elif requests.get(u).ok:", "elif requests.get(u, timeout=10).ok:"),
    ("PRS101", "    except:", "    except Exception:"),
    ("PRS101", "except :  # noqa", "except Exception:  # noqa"),
    ("PRS203", '    subprocess.run("ls -la /tmp", shell=True, check=True)', '    subprocess.run(["ls", "-la", "/tmp"], check=True)'),
    ("PRS203", 'subprocess.call("git status", shell=True)', 'subprocess.call(["git", "status"])'),
])
def test_safe_single_line_fixes(rule, line, expected):
    assert suggest(rule, line) == expected


@pytest.mark.parametrize("rule,line", [
    ("PRS401", "r = requests.get("),                       # call continues on the next line
    ("PRS401", "x = requests.get(a) or requests.get(b)"),  # ambiguous: which call?
    ("PRS401", "r = requests.get(**kwargs)"),              # kwargs may already carry a timeout
    ("PRS203", 'subprocess.run("ls | wc -l", shell=True)'),  # needs a real shell
    ("PRS203", 'subprocess.run("rm $TARGET", shell=True)'),
    ("PRS203", "subprocess.run(cmd, shell=True)"),          # interpolated: fixing needs a human
    ("PRS301", 'cfg = {"token": "abc"}'),                   # not a simple assignment
    ("PRS202", "eval(x)"), ("PRS102", "def f(x=[]):"), ("PRS201", 'cur.execute(f"SELECT {x}")'),
    ("PRS401", "\x00garbage((("), ("PRS101", ""),
])
def test_no_suggestion_when_a_one_line_fix_is_not_safe(rule, line):
    assert suggest(rule, line) is None


def test_secret_to_env_only_when_module_imports_os():
    assert suggest("PRS301", 'API_KEY = "q8Zr2LmN0pXv7TyB4kWs"', imports_os=True) == 'API_KEY = os.environ["API_KEY"]'
    assert suggest("PRS301", 'API_KEY = "q8Zr2LmN0pXv7TyB4kWs"', imports_os=False) is None  # would be a NameError
    diff = new_file_diff("cfg.py", 'import os\n\nAPI_KEY = "q8Zr2LmN0pXv7TyB4kWsJ3"\n')
    (f,) = run_review(diff)[0].findings
    assert f.suggestion == 'API_KEY = os.environ["API_KEY"]'


def _finding(**kw) -> Finding:
    base = dict(file="a.py", line=3, severity=Severity.MEDIUM, category="reliability", message="m",
                rule_id="PRS401", suggestion="    r = requests.get(u, timeout=10)")
    return Finding(**{**base, **kw})


def test_comment_body_renders_suggestion_block_and_escapes_fences():
    body = comment_body(_finding())
    assert "```suggestion\n    r = requests.get(u, timeout=10)\n```" in body
    tricky = comment_body(_finding(suggestion='DOC = "```"'))
    assert '````suggestion\nDOC = "```"\n````' in tricky  # the suggestion cannot close its own block
    assert "```suggestion" not in comment_body(_finding(suggestion=None))


def test_review_payload_sarif_and_markdown_carry_the_fix():
    diff = new_file_diff("w.py", "import requests\n\ndef f(u):\n    return requests.get(u)\n")
    result, _ = run_review(diff)
    (comment,) = to_github_review(result)["comments"]
    assert comment["line"] == 4 and "```suggestion\n    return requests.get(u, timeout=10)\n```" in comment["body"]
    fix = to_sarif(result)["runs"][0]["results"][0]["fixes"][0]
    repl = fix["artifactChanges"][0]["replacements"][0]
    assert repl["deletedRegion"]["startLine"] == 4 and repl["insertedContent"]["text"].endswith("timeout=10)\n")
    assert "(suggested change)" in to_markdown(result)


def test_merge_keeps_suggestion_only_for_the_anchored_line():
    static = _finding(sources=["static"])
    llm_same = _finding(sources=["llm"], suggestion=None, confidence=0.9)
    llm_next = _finding(sources=["llm"], line=4, suggestion="something else", confidence=0.9)
    assert deduplicate([static, llm_same])[0].suggestion == static.suggestion
    (merged,) = deduplicate([static, llm_next])
    assert merged.line == 3 and merged.suggestion == static.suggestion


def test_live_llm_pass_keeps_static_suggestion():
    diff = new_file_diff("w.py", "import requests\n\ndef f(u):\n    return requests.get(u)\n")

    def confirms(*_):
        return LLMReview(findings=[LLMFinding(file="w.py", line=4, severity="medium", category="reliability",
                                              message="no timeout", suggested_fix="add timeout", confidence=0.8)],
                         summary="s")
    result, _ = run_review(diff, llm=FakeLLM(confirms))
    (f,) = result.findings
    assert set(f.sources) == {"llm", "static"} and f.suggestion == "    return requests.get(u, timeout=10)"


def test_benchmark_suggestions_all_apply_cleanly(bench_dir):
    full = evaluate(bench_dir, use_repo=True)
    assert full.suggestions_offered >= 8 and full.suggestions_valid == full.suggestions_offered
    assert json.dumps(full.as_dict()["suggestions"])  # serialisable for results.json
