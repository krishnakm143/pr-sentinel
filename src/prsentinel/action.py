"""GitHub Action entry point (`prsentinel action`).

Reads the `pull_request` event from `GITHUB_EVENT_PATH`, fetches the PR diff, reviews it,
posts inline comments via the REST API, optionally writes SARIF for code scanning, appends a
markdown summary to `GITHUB_STEP_SUMMARY`, and exits non-zero when `fail-on` is breached.
"""
from __future__ import annotations

import json
import logging
import os
from collections.abc import Mapping
from pathlib import Path

import httpx

from .formatters import to_github_review, to_markdown, to_sarif
from .github import GitHubClient
from .llm import LLMClient
from .models import Severity
from .pipeline import review_diff

log = logging.getLogger(__name__)


def _input(env: Mapping[str, str], name: str, default: str = "") -> str:
    # Composite actions expose `inputs.x` as INPUT_X env vars.
    return env.get(f"INPUT_{name.upper().replace('-', '_')}", default) or default


def run_action(
    env: Mapping[str, str] | None = None,
    transport: httpx.BaseTransport | None = None,
    llm: LLMClient | None = None,
) -> int:
    env = os.environ if env is None else env
    event_path = env.get("GITHUB_EVENT_PATH")
    if not event_path or not Path(event_path).is_file():
        log.error("GITHUB_EVENT_PATH is missing; this command must run inside GitHub Actions")
        return 2
    event = json.loads(Path(event_path).read_text())
    pr = event.get("pull_request")
    if not pr:
        log.info("event has no pull_request payload; nothing to review")
        return 0
    repo = env.get("GITHUB_REPOSITORY") or event["repository"]["full_name"]
    number = int(pr["number"])
    head_sha = pr.get("head", {}).get("sha")
    min_conf = float(_input(env, "min-confidence", "0.5"))
    fail_on = _input(env, "fail-on", "")
    request_changes_on = _input(env, "request-changes-on", "") or None

    with GitHubClient(token=env.get("GITHUB_TOKEN"), api_url=env.get("GITHUB_API_URL", "https://api.github.com"),
                      transport=transport) as gh:
        diff = gh.get_pr_diff(repo, number)
        repo_root = env.get("GITHUB_WORKSPACE") if _input(env, "use-workspace", "true") == "true" else None
        result = review_diff(diff, llm=llm, repo_root=repo_root, min_confidence=min_conf)
        payload = to_github_review(result, commit_id=head_sha, request_changes_on=request_changes_on)
        gh.post_review(repo, number, payload)

    sarif_path = _input(env, "sarif-output", "")
    if sarif_path:
        Path(sarif_path).write_text(json.dumps(to_sarif(result), indent=2))
    summary_path = env.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(to_markdown(result))
    log.info("posted review with %d inline comment(s) to %s#%d", len(payload["comments"]), repo, number)

    if fail_on:
        threshold = Severity(fail_on).weight
        if any(f.severity.weight >= threshold for f in result.findings):
            return 1
    return 0
