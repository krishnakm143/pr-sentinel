import hashlib
import hmac
import json

import httpx
from conftest import new_file_diff
from fastapi.testclient import TestClient

from prsentinel.api import create_app
from prsentinel.llm import LLMClient

SECRET = "s3cret-webhook"
DIFF = new_file_diff("svc/db.py", "def q(cur, name):\n    cur.execute(f\"SELECT * FROM u WHERE n = '{name}'\")\n")


def sign(body: bytes) -> str:
    return "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()


def client(token: str = "", transport=None) -> TestClient:
    return TestClient(create_app(webhook_secret=SECRET, github_token=token, llm=LLMClient(offline=True),
                                 github_transport=transport))


def test_health_and_graph():
    c = client()
    assert c.get("/health").json()["status"] == "ok"
    g = c.get("/graph")
    assert g.status_code == 200 and "llm_review" in g.text and "graph TD" in g.text


def test_review_returns_findings_and_rendered_formats():
    c = client()
    r = c.post("/review", json={"diff": DIFF})
    body = r.json()
    assert r.status_code == 200 and body["findings"][0]["category"] == "sql-injection"
    assert "verify" in body["timings_ms"] and body["llm_passes"] == 1
    sarif = c.post("/review", json={"diff": DIFF, "format": "sarif"}).json()["rendered"]
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]
    assert c.post("/review", json={"diff": "  "}).status_code == 422


def test_webhook_rejects_bad_signature_and_unconfigured_secret():
    body = json.dumps({"zen": "hi"}).encode()
    assert client().post("/webhook/github", content=body,
                         headers={"X-Hub-Signature-256": "sha256=deadbeef", "X-GitHub-Event": "ping"}).status_code == 401
    unconfigured = TestClient(create_app(webhook_secret="", llm=LLMClient(offline=True)))
    assert unconfigured.post("/webhook/github", content=body).status_code == 503
    ok = client().post("/webhook/github", content=body, headers={"X-Hub-Signature-256": sign(body), "X-GitHub-Event": "ping"})
    assert ok.status_code == 202 and ok.json()["status"] == "pong"


def test_webhook_pull_request_fetches_diff_and_posts_review():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.method == "GET":
            assert request.headers["Accept"] == "application/vnd.github.v3.diff"
            return httpx.Response(200, text=DIFF)
        return httpx.Response(200, json={"id": 1})

    event = {"action": "opened", "repository": {"full_name": "acme/shop"},
             "pull_request": {"number": 7, "head": {"sha": "abc123"}}}
    body = json.dumps(event).encode()
    r = client(token="t0ken", transport=httpx.MockTransport(handler)).post(
        "/webhook/github", content=body,
        headers={"X-Hub-Signature-256": sign(body), "X-GitHub-Event": "pull_request"})
    assert r.status_code == 202 and r.json()["status"] == "reviewed" and r.json()["comments"] == 1
    posted = json.loads(calls[1].content)
    assert calls[1].url.path == "/repos/acme/shop/pulls/7/reviews"
    assert calls[1].headers["Authorization"] == "Bearer t0ken"
    assert posted["commit_id"] == "abc123" and posted["comments"][0]["line"] == 2
