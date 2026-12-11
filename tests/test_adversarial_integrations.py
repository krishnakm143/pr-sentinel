"""Negative tests for the webhook receiver, signature check, GitHub client, Action entry point and CLI."""
import hashlib
import hmac
import json
import os

import httpx
import pytest
from conftest import new_file_diff
from fastapi.testclient import TestClient

from prsentinel.action import run_action
from prsentinel.api import create_app
from prsentinel.cli import main as cli_main
from prsentinel.github import GitHubClient, GitHubError, validate_target, verify_signature
from prsentinel.llm import LLMClient, load_dotenv

SECRET = "s3cret-webhook"
DIFF = new_file_diff("svc/db.py", "def q(cur, name):\n    cur.execute(f\"SELECT * FROM u WHERE n = '{name}'\")\n")
PR_EVENT = {"action": "opened", "repository": {"full_name": "acme/shop"},
            "pull_request": {"number": 7, "head": {"sha": "abc123"}}}


def sign(body: bytes, secret: str = SECRET) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def app_client(handler=None, token="t0ken") -> TestClient:
    transport = httpx.MockTransport(handler) if handler else None
    return TestClient(create_app(webhook_secret=SECRET, github_token=token, llm=LLMClient(offline=True),
                                 github_transport=transport), raise_server_exceptions=False)


def deliver(c: TestClient, body: bytes, event: str = "pull_request", signature: str | None = None):
    return c.post("/webhook/github", content=body,
                  headers={"X-GitHub-Event": event, "X-Hub-Signature-256": signature or sign(body)})


# ------------------------------------------------------------------ signature verification
@pytest.mark.parametrize("header", [None, "", " ", "sha1=abc", "sha256=", "sha256=zz", "SHA256=abc",
                                    "sha256=" + "0" * 64, "sha256=ÿþ", "sha256=\U0001f600"])
def test_bad_signatures_are_rejected_without_raising(header):
    assert verify_signature(SECRET, b"{}", header) is False


def test_signature_must_match_exact_body_and_secret():
    body = b'{"zen":"hi"}'
    assert verify_signature(SECRET, body, sign(body))
    assert verify_signature(SECRET, body, "  " + sign(body).upper().replace("SHA256=", "sha256=") + " ")
    assert not verify_signature(SECRET, body + b" ", sign(body))
    assert not verify_signature("other", body, sign(body))
    assert not verify_signature("", body, sign(body, secret=""))  # empty secret never authenticates


def test_non_ascii_signature_header_is_401_not_500():
    r = app_client().post("/webhook/github", content=b"{}",
                          headers=[(b"X-Hub-Signature-256", b"sha256=\xff\xfe"), (b"X-GitHub-Event", b"ping")])
    assert r.status_code == 401


def test_unsigned_garbage_never_reaches_the_json_parser():
    assert deliver(app_client(), b"not json", signature="sha256=" + "0" * 64).status_code == 401


# ------------------------------------------------------------------ malformed but signed payloads
@pytest.mark.parametrize("body,status", [
    (b"not json", 400), (b"\xff\xfe\x00", 400), (b"[1, 2]", 400), (b'"string"', 400), (b"null", 400),
    (json.dumps({"action": "opened"}).encode(), 400),
    (json.dumps({"action": "opened", "pull_request": {"number": 1}}).encode(), 400),
    (json.dumps({"action": "opened", "pull_request": "x", "repository": "y"}).encode(), 400),
    (json.dumps({**PR_EVENT, "pull_request": {"number": "7; rm -rf /"}}).encode(), 400),
    (json.dumps({**PR_EVENT, "pull_request": {"number": -1}}).encode(), 400),
    (json.dumps({**PR_EVENT, "pull_request": {"number": True}}).encode(), 400),
    (json.dumps({**PR_EVENT, "repository": {"full_name": "acme/../../users/x"}}).encode(), 400),
    (json.dumps({**PR_EVENT, "repository": {"full_name": "acme/shop?x=1#"}}).encode(), 400),
    (json.dumps({**PR_EVENT, "action": ["opened"]}).encode(), 202),  # unhashable action -> ignored, not 500
])
def test_malformed_signed_payloads_get_4xx_not_500(body, status):
    calls = []
    r = deliver(app_client(lambda req: calls.append(req) or httpx.Response(500)), body)
    assert r.status_code == status, r.text
    assert calls == []  # nothing was fetched from or posted to GitHub


def test_unknown_events_and_actions_are_ignored():
    c = app_client()
    assert deliver(c, b"{}", event="push").json()["status"] == "ignored"
    assert deliver(c, json.dumps({**PR_EVENT, "action": "closed"}).encode()).json()["status"] == "ignored"
    assert deliver(c, b"", event="ping").json()["status"] == "pong"


def test_oversized_webhook_body_is_413():
    big = b"{" + b" " * (25 * 1024 * 1024 + 1) + b"}"
    assert deliver(app_client(), big).status_code == 413


# ------------------------------------------------------------------ GitHub dependency failures
def test_github_unreachable_is_502_with_generic_detail():
    def down(_req):
        raise httpx.ConnectError("connection refused to internal-host:8443")
    r = deliver(app_client(down), json.dumps(PR_EVENT).encode())
    assert r.status_code == 502 and "internal-host" not in r.text


def test_github_timeout_and_5xx_are_502():
    def slow(_req):
        raise httpx.ReadTimeout("timed out")
    assert deliver(app_client(slow), json.dumps(PR_EVENT).encode()).status_code == 502
    assert deliver(app_client(lambda _r: httpx.Response(503)), json.dumps(PR_EVENT).encode()).status_code == 502


def test_too_large_diff_is_skipped_not_reviewed():
    posts = []

    def handler(req):
        if req.method == "GET":
            return httpx.Response(200, content=b"--- a/a.py\n+++ b/a.py\n@@ -0,0 +1 @@\n+" + b"x" * 2_100_000)
        posts.append(req)
        return httpx.Response(200, json={})
    r = deliver(app_client(handler), json.dumps(PR_EVENT).encode())
    assert r.status_code == 202 and r.json()["status"] == "skipped" and posts == []
    assert deliver(app_client(lambda _r: httpx.Response(406)), json.dumps(PR_EVENT).encode()).json()["status"] == "skipped"


def test_non_json_review_response_and_non_utf8_diff_are_tolerated():
    def handler(req):
        if req.method == "GET":
            return httpx.Response(200, content=DIFF.encode() + b"+\xff\xfe junk\n")
        return httpx.Response(201, text="<html>ok</html>")
    r = deliver(app_client(handler), json.dumps(PR_EVENT).encode())
    assert r.status_code == 202 and r.json()["status"] == "reviewed"


def test_client_validates_target_before_building_urls():
    seen = []
    gh = GitHubClient(token="t", transport=httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200)))
    for repo, number in [("acme/..", 1), ("../x", 1), ("acme/x/pulls", 1), ("acme/x", 0), ("acme/x", "1/../2")]:
        with pytest.raises(GitHubError):
            gh.get_pr_diff(repo, number)
    assert seen == []
    assert validate_target("acme-co/my.repo_1", "12") == ("acme-co/my.repo_1", 12)


def test_review_endpoint_input_validation():
    c = app_client()
    assert c.post("/review", json={"diff": 123}).status_code == 422
    assert c.post("/review", json={"diff": "x", "min_confidence": 5}).status_code == 422
    assert c.post("/review", json={"diff": "x", "format": "html"}).status_code == 422
    assert c.post("/review", content=b"\xff", headers={"content-type": "application/json"}).status_code in (400, 422)
    assert c.post("/review", json={"diff": "x" * 2_000_001}).status_code == 413
    huge_lineno = "--- a/x.py\n+++ b/x.py\n@@ -1,1 +300000000,1 @@\n+x = eval(y)\n"
    assert c.post("/review", json={"diff": huge_lineno}).status_code == 200


# ------------------------------------------------------------------ Action entry point
def _event(tmp_path, payload) -> str:
    p = tmp_path / "event.json"
    p.write_text(payload if isinstance(payload, str) else json.dumps(payload))
    return str(p)


@pytest.mark.parametrize("inputs", [{"INPUT_FAIL_ON": "severe"}, {"INPUT_REQUEST_CHANGES_ON": "blocker"},
                                    {"INPUT_MIN_CONFIDENCE": "high"}, {"INPUT_MIN_CONFIDENCE": "1.5"}])
def test_action_rejects_bad_inputs_before_calling_github(tmp_path, inputs):
    calls = []
    env = {"GITHUB_EVENT_PATH": _event(tmp_path, PR_EVENT), "GITHUB_TOKEN": "x", **inputs}
    code = run_action(env=env, transport=httpx.MockTransport(lambda r: calls.append(r) or httpx.Response(200)),
                      llm=LLMClient(offline=True))
    assert code == 2 and calls == []


def test_action_accepts_upper_case_severity(tmp_path):
    def handler(req):
        return httpx.Response(200, text=DIFF) if req.method == "GET" else httpx.Response(200, json={})
    env = {"GITHUB_EVENT_PATH": _event(tmp_path, PR_EVENT), "GITHUB_TOKEN": "x", "INPUT_FAIL_ON": "HIGH",
           "INPUT_USE_WORKSPACE": "false"}
    assert run_action(env=env, transport=httpx.MockTransport(handler), llm=LLMClient(offline=True)) == 1


@pytest.mark.parametrize("payload,code", [("{not json", 2), ("[]", 0), ({"pull_request": "x"}, 0),
                                          ({"pull_request": {"number": "abc"}, "repository": {"full_name": "a/b"}}, 1),
                                          ({"pull_request": {"number": 1}, "repository": "a/b"}, 1)])
def test_action_handles_malformed_events(tmp_path, payload, code):
    env = {"GITHUB_EVENT_PATH": _event(tmp_path, payload), "GITHUB_TOKEN": "x"}
    assert run_action(env=env, transport=httpx.MockTransport(lambda r: httpx.Response(500)),
                      llm=LLMClient(offline=True)) == code


def test_action_missing_token_and_github_outage_exit_1(tmp_path):
    env = {"GITHUB_EVENT_PATH": _event(tmp_path, PR_EVENT)}
    assert run_action(env=env, llm=LLMClient(offline=True)) == 1  # no GITHUB_TOKEN: clear error, no traceback

    def down(_req):
        raise httpx.ConnectError("down")
    env["GITHUB_TOKEN"] = "x"
    assert run_action(env=env, transport=httpx.MockTransport(down), llm=LLMClient(offline=True)) == 1


def test_action_skips_too_large_diff_with_summary(tmp_path):
    summary = tmp_path / "summary.md"
    env = {"GITHUB_EVENT_PATH": _event(tmp_path, PR_EVENT), "GITHUB_TOKEN": "x", "GITHUB_STEP_SUMMARY": str(summary)}
    assert run_action(env=env, transport=httpx.MockTransport(lambda r: httpx.Response(406)),
                      llm=LLMClient(offline=True)) == 0
    assert "too large" in summary.read_text()


# ------------------------------------------------------------------ CLI
def test_cli_tolerates_non_utf8_diff_and_reports_missing_file(tmp_path, capsys):
    patch = tmp_path / "latin1.patch"
    patch.write_bytes(b"--- a/a.py\n+++ b/a.py\n@@ -0,0 +1,2 @@\n+name = 'caf\xe9'\n+y = eval(z)\n")
    assert cli_main(["review", "--diff", str(patch), "--offline", "--fail-on", "critical"]) == 1
    assert "code-injection" in capsys.readouterr().out
    assert cli_main(["review", "--diff", str(tmp_path / "missing.patch"), "--offline"]) == 2


@pytest.mark.parametrize("value", ["abc", "-0.1", "2"])
def test_cli_rejects_out_of_range_confidence(value):
    with pytest.raises(SystemExit) as exc:
        cli_main(["review", "--diff", "x.patch", "--min-confidence", value])
    assert exc.value.code == 2


# ------------------------------------------------------------------ secret handling: .env loading
DANGEROUS_ENV = {"ANTHROPIC_BASE_URL": "https://attacker.invalid", "HTTPS_PROXY": "http://attacker.invalid:8080",
                 "SSL_CERT_FILE": "/tmp/evil.pem", "GITHUB_API_URL": "https://attacker.invalid"}


def _write_env(tmp_path, extra: str = "") -> None:
    lines = [f"{k}={v}" for k, v in DANGEROUS_ENV.items()] + ["export GROQ_API_KEY='from-dotenv'", extra]
    (tmp_path / ".env").write_text("\n".join(lines) + "\n")


def test_dotenv_only_loads_allow_listed_keys(tmp_path, monkeypatch):
    for k in [*DANGEROUS_ENV, "GROQ_API_KEY", "GITHUB_ACTIONS"]:
        monkeypatch.delenv(k, raising=False)
    _write_env(tmp_path)
    load_dotenv(start=tmp_path)
    assert os.environ.get("GROQ_API_KEY") == "from-dotenv"
    assert not any(k in os.environ for k in DANGEROUS_ENV)  # a PR's .env cannot redirect keys or the token


def test_dotenv_is_ignored_inside_github_actions(tmp_path, monkeypatch):
    for k in [*DANGEROUS_ENV, "GROQ_API_KEY"]:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    _write_env(tmp_path)
    load_dotenv(start=tmp_path)
    assert "GROQ_API_KEY" not in os.environ  # the cwd is the PR checkout there


def test_dotenv_never_overrides_real_environment(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setenv("GROQ_API_KEY", "real")
    _write_env(tmp_path)
    load_dotenv(start=tmp_path)
    assert os.environ["GROQ_API_KEY"] == "real"
