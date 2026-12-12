"""Negative / adversarial inputs for the parser, source loader, analyzers and ranking.

Every case here either crashed, hung, ran out of memory or read the wrong file before the fix.
"""
import os
import time

import pytest
from conftest import new_file_diff

from prsentinel.diff import parse_diff
from prsentinel.models import Finding, Severity
from prsentinel.pipeline import review_diff
from prsentinel.ranking import deduplicate
from prsentinel.secrets import scan_line
from prsentinel.source import load_file


def cats(result):
    return [(f.file, f.line, f.category) for f in result.findings]


@pytest.mark.parametrize("diff", ["", "   \n\n", "hello\nworld\n@@ nope", "@@ -1 +1 @@\n+x = eval(y)\n",
                                  "--- a/x.py\n", "diff --git\n"])
def test_empty_and_garbage_diffs_review_cleanly(diff, offline_llm):
    result = review_diff(diff, llm=offline_llm)
    assert result.findings == [] and result.files_reviewed == 0


def test_binary_deleted_and_rename_only_files_are_skipped(offline_llm):
    diff = (
        "diff --git a/img.png b/img.png\nindex 1..2 100644\nBinary files a/img.png and b/img.png differ\n"
        "diff --git a/blob.bin b/blob.bin\nnew file mode 100644\nGIT binary patch\nliteral 12\nzcmV\n\n"
        "diff --git a/old.py b/old.py\ndeleted file mode 100644\n--- a/old.py\n+++ /dev/null\n"
        "@@ -1,1 +0,0 @@\n-eval(x)\n"
        "diff --git a/a.py b/b.py\nsimilarity index 100%\nrename from a.py\nrename to b.py\n"
    )
    patches = {p.path: p for p in parse_diff(diff)}
    assert patches["img.png"].is_binary and patches["blob.bin"].is_binary and patches["old.py"].is_deleted
    assert review_diff(diff, llm=offline_llm).files_reviewed == 0


def test_renamed_and_edited_file_is_reviewed_under_new_name(offline_llm):
    diff = ("diff --git a/a.py b/b.py\nsimilarity index 90%\nrename from a.py\nrename to b.py\n--- a/a.py\n+++ b/b.py\n"
            "@@ -1,1 +1,2 @@\n x = 1\n+y = eval(z)\n")
    assert cats(review_diff(diff, llm=offline_llm)) == [("b.py", 2, "code-injection")]


def test_git_quoted_non_ascii_path_is_decoded(offline_llm):
    q = '"b/caf\\303\\251.py"'
    diff = (f'diff --git "a/caf\\303\\251.py" {q}\n--- "a/caf\\303\\251.py"\n+++ {q}\n'
            "@@ -1,1 +1,2 @@\n x = 1\n+y = eval(z)\n")
    assert cats(review_diff(diff, llm=offline_llm)) == [("café.py", 2, "code-injection")]


def test_binary_file_followed_by_quoted_path_keeps_both(offline_llm):
    diff = ('diff --git a/i.png b/i.png\nBinary files a/i.png and b/i.png differ\n'
            'diff --git "a/\\303\\251.py" "b/\\303\\251.py"\nnew file mode 100644\n--- /dev/null\n+++ "b/\\303\\251.py"\n'
            "@@ -0,0 +1 @@\n+x = eval(y)\n")
    assert cats(review_diff(diff, llm=offline_llm)) == [("é.py", 1, "code-injection")]


def test_crlf_and_non_utf8_bytes(offline_llm):
    crlf = new_file_diff("a.py", "import os\ny = eval(z)\n").replace("\n", "\r\n")
    assert cats(review_diff(crlf, llm=offline_llm)) == [("a.py", 2, "code-injection")]
    raw = b"--- a/a.py\n+++ b/a.py\n@@ -0,0 +1,2 @@\n+s = '\xff\xfe'\n+y = eval(z)\n"
    assert cats(review_diff(raw.decode("utf-8", "replace"), llm=offline_llm)) == [("a.py", 2, "code-injection")]


def test_null_bytes_fall_back_to_regex_rules(offline_llm):
    result = review_diff(new_file_diff("a.py", "x = 1\x00\ny = eval(z)\n"), llm=offline_llm)
    assert cats(result) == [("a.py", 2, "code-injection")]


def test_truncated_hunk_does_not_crash(offline_llm):
    diff = "--- a/a.py\n+++ b/a.py\n@@ -1,10 +1,12 @@\n+y = eval(z)\n"
    assert cats(review_diff(diff, llm=offline_llm)) == [("a.py", 1, "code-injection")]


def test_absurd_hunk_line_number_does_not_allocate_a_giant_canvas(offline_llm):
    # Before: a 300M-entry list was built for reconstruction -> MemoryError / OOM kill.
    diff = "--- a/x.py\n+++ b/x.py\n@@ -1,1 +300000000,1 @@\n+x = eval(y)\n"
    t0 = time.perf_counter()
    assert cats(review_diff(diff, llm=offline_llm)) == [("x.py", 300000000, "code-injection")]
    assert time.perf_counter() - t0 < 2


@pytest.mark.parametrize("code", ["x = " + "-" * 200_000 + "1\n",          # parser: "too complex" MemoryError
                                  "x = " + "(" * 5000 + "1" + ")" * 5000 + "\n",
                                  "".join(" " * i + "if x:\n" for i in range(150)) + " " * 150 + "exec(y)\n"])
def test_pathologically_nested_code_never_crashes(code, offline_llm):
    review_diff(new_file_diff("deep.py", code), llm=offline_llm)  # must not raise


def test_long_minified_lines_are_scanned_in_linear_time(offline_llm):
    # Before: the generic secret regex backtracked quadratically (8k chars took 2.3s; 5 MB never finished).
    t0 = time.perf_counter()
    assert scan_line("x" * 2_000_000) is None and scan_line("password" + "a" * 2_000_000) is None
    diff = new_file_diff("bundle.js", "var a=" + "q" * 500_000 + ";\n" + "token = 'q8Zr2LmN0pXv7TyB4kWs'\n")
    assert cats(review_diff(diff, llm=offline_llm)) == [("bundle.js", 2, "hardcoded-secret")]
    assert time.perf_counter() - t0 < 5


def test_large_diff_reviews_in_reasonable_time(offline_llm):
    # 4,000 findings: dedup was O(n^2) (2.6s of 3.3s); now linear.
    code = "\n".join(f"def f{i}(x=[]):\n    return requests.get(x)" for i in range(2000))
    t0 = time.perf_counter()
    result = review_diff(new_file_diff("big.py", code), llm=offline_llm)
    assert len(result.findings) == 4000 and time.perf_counter() - t0 < 10


def test_dedup_is_linear_on_many_findings():
    # Was a pairwise scan: ~2.6s of a 3.3s review at 4,000 findings, minutes at 20,000.
    many = [Finding(file="a.py", line=i, severity=Severity.LOW, category="x", message="m") for i in range(0, 60_000, 3)]
    t0 = time.perf_counter()
    assert len(deduplicate(many)) == 20_000
    assert time.perf_counter() - t0 < 2


def test_dedup_merges_across_sources_only_within_window():
    def f(line, sources, conf=0.8):
        return Finding(file="a.py", line=line, severity=Severity.HIGH, category="x", message="m",
                       confidence=conf, sources=sources)
    out = deduplicate([f(10, ["static"]), f(11, ["llm"], 0.6), f(20, ["llm"]), f(21, ["llm"])])
    assert [(x.line, x.sources) for x in out] == [(10, ["llm", "static"]), (20, ["llm"]), (21, ["llm"])]
    assert out[0].confidence == pytest.approx(0.92)  # 1 - (1 - 0.8)(1 - 0.6)


def test_repo_root_path_traversal_is_refused(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("TOP SECRET\n")
    for rel in ("../secret.txt", str(outside)):
        patch = parse_diff(f"--- a/{rel}\n+++ b/{rel}\n@@ -1 +1 @@\n-x\n+y\n")[0]
        assert load_file(patch, repo).full_text is None  # never read outside the checkout


def test_symlink_in_pr_pointing_outside_repo_is_not_followed(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    target = tmp_path / "runner_token.py"
    target.write_text("TOKEN = 'ghp_" + "a" * 36 + "'\n")
    os.symlink(target, repo / "innocent.py")
    patch = parse_diff(new_file_diff("innocent.py", "x = 1\n"))[0]
    lf = load_file(patch, repo)
    assert lf.full_text is None and lf.mode != "full-file"


def test_in_repo_file_still_loads_full_file(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "m.py").write_text("import requests\n\ndef f(u):\n    return requests.get(u)\n")
    patch = parse_diff("--- a/pkg/m.py\n+++ b/pkg/m.py\n@@ -3,1 +3,2 @@\n def f(u):\n+    return requests.get(u)\n")[0]
    assert load_file(patch, tmp_path).mode == "full-file"
