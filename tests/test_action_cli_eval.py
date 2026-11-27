import json

import httpx
from conftest import new_file_diff

from prsentinel.action import run_action
from prsentinel.cli import main as cli_main
from prsentinel.evaluate import evaluate
from prsentinel.github import verify_signature
from prsentinel.llm import LLMClient

DIFF = new_file_diff("ops/run.py", "import subprocess\ndef go(c):\n    subprocess.run(f\"sh {c}\", shell=True)\n")


def test_action_posts_review_with_422_fallback(tmp_path):
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"number": 3, "head": {"sha": "f00"}},
                                 "repository": {"full_name": "acme/api"}}))
    posts = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, text=DIFF)
        posts.append(json.loads(request.content))
        return httpx.Response(422, json={"message": "line not in diff"}) if len(posts) == 1 else httpx.Response(200, json={})

    env = {"GITHUB_EVENT_PATH": str(event), "GITHUB_TOKEN": "x", "GITHUB_REPOSITORY": "acme/api",
           "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md"), "INPUT_SARIF_OUTPUT": str(tmp_path / "out.sarif"),
           "INPUT_FAIL_ON": "high", "INPUT_USE_WORKSPACE": "false"}
    code = run_action(env=env, transport=httpx.MockTransport(handler), llm=LLMClient(offline=True))
    assert code == 1  # high-severity command injection breaches fail-on
    assert posts[0]["comments"] and "comments" not in posts[1]
    assert json.loads((tmp_path / "out.sarif").read_text())["version"] == "2.1.0"
    assert "PR Sentinel review" in (tmp_path / "summary.md").read_text()


def test_signature_verification():
    import hashlib
    import hmac
    sig = "sha256=" + hmac.new(b"k", b"body", hashlib.sha256).hexdigest()
    assert verify_signature("k", b"body", sig)
    assert not verify_signature("k", b"body2", sig) and not verify_signature("", b"body", sig)


def test_cli_review_writes_sarif(tmp_path, capsys):
    patch = tmp_path / "c.patch"
    patch.write_text(DIFF)
    out = tmp_path / "r.sarif"
    assert cli_main(["review", "--diff", str(patch), "--format", "sarif", "--offline", "-o", str(out)]) == 0
    assert json.loads(out.read_text())["runs"][0]["results"][0]["ruleId"] == "PRS203"
    assert cli_main(["review", "--diff", str(patch), "--format", "md", "--offline", "--fail-on", "high"]) == 1
    assert "command-injection" in capsys.readouterr().out


def test_benchmark_metrics(bench_dir):
    labels = json.loads((bench_dir / "labels.json").read_text())
    assert len(labels["cases"]) >= 25
    diff_only = evaluate(bench_dir, use_repo=False)
    full = evaluate(bench_dir, use_repo=True)
    assert diff_only.overall.f1 >= 0.8 and full.overall.f1 >= diff_only.overall.f1
    assert full.per_category["complexity"].recall == 1.0
