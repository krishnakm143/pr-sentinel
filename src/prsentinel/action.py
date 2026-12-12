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
from .github import DiffTooLarge, GitHubClient, GitHubError, validate_target
from .llm import LLMClient
from .models import Severity
from .pipeline import review_diff

log = logging.getLogger(__name__)


def _input(env: Mapping[str, str], name: str, default: str = "") -> str:
    # Composite actions expose `inputs.x` as INPUT_X env vars.
    return env.get(f"INPUT_{name.upper().replace('-', '_')}", default) or default


def _severity(value: str, name: str) -> str | None:
    value = value.strip().lower()
    if not value:
        return None
    if value not in {s.value for s in Severity}:
        raise ValueError(f"{name}={value!r}; expected one of {', '.join(s.value for s in Severity)}")
    return value


def _parse_inputs(env: Mapping[str, str]) -> tuple[float, str | None, str | None]:
    raw = _input(env, "min-confidence", "0.5")
    try:
        min_conf = float(raw)
    except ValueError:
        raise ValueError(f"min-confidence={raw!r} is not a number") from None
    if not 0.0 <= min_conf <= 1.0:
        raise ValueError(f"min-confidence={raw!r} must be between 0 and 1")
    return (min_conf, _severity(_input(env, "fail-on", ""), "fail-on"),
            _severity(_input(env, "request-changes-on", ""), "request-changes-on"))


def _append_summary(env: Mapping[str, str], text: str) -> None:
    summary_path = env.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(text)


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
    try:
        min_conf, fail_on, request_changes_on = _parse_inputs(env)
    except ValueError as exc:  # fail fast on a typo in the workflow, before any API call
        log.error("invalid action input: %s", exc)
        return 2
    try:
        event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        log.error("cannot read the event payload: %s", exc)
        return 2
    pr = event.get("pull_request") if isinstance(event, dict) else None
    if not isinstance(pr, dict):
        log.info("event has no pull_request payload; nothing to review")
        return 0
    head = pr.get("head")
    head_sha = head.get("sha") if isinstance(head, dict) else None
    repository = event.get("repository")
    full_name = repository.get("full_name") if isinstance(repository, dict) else None
    try:
        repo, number = validate_target(env.get("GITHUB_REPOSITORY") or full_name, pr.get("number"))
        with GitHubClient(token=env.get("GITHUB_TOKEN"), api_url=env.get("GITHUB_API_URL", "https://api.github.com"),
                          transport=transport) as gh:
            diff = gh.get_pr_diff(repo, number)
            repo_root = env.get("GITHUB_WORKSPACE") if _input(env, "use-workspace", "true").lower() == "true" else None
            result = review_diff(diff, llm=llm, repo_root=repo_root, min_confidence=min_conf)
            payload = to_github_review(result, commit_id=head_sha, request_changes_on=request_changes_on)
            gh.post_review(repo, number, payload)
    except DiffTooLarge as exc:
        log.warning("skipping review: %s", exc)
        _append_summary(env, "## PR Sentinel review\n\nSkipped: the pull request diff is too large to review.\n")
        return 0
    except GitHubError as exc:
        log.error("review failed: %s", exc)
        return 1

    sarif_path = _input(env, "sarif-output", "")
    if sarif_path:
        Path(sarif_path).write_text(json.dumps(to_sarif(result), indent=2))
    _append_summary(env, to_markdown(result))
    log.info("posted review with %d inline comment(s) to %s#%d", len(payload["comments"]), repo, number)

    if fail_on:
        threshold = Severity(fail_on).weight
        if any(f.severity.weight >= threshold for f in result.findings):
            return 1
    return 0
