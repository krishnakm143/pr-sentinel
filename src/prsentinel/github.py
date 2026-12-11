"""Minimal GitHub REST client (httpx) for fetching PR diffs and posting reviews.

The transport is injectable so tests run against `httpx.MockTransport` - no network.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re

import httpx

log = logging.getLogger(__name__)
API_URL = os.getenv("GITHUB_API_URL", "https://api.github.com")
MAX_DIFF_BYTES = 2_000_000  # larger PRs are skipped with a note instead of tying up a worker
# owner/name as GitHub allows them; anything else (`..`, `?`, `#`, `/`) would change the request path
REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")


class GitHubError(RuntimeError):
    pass


class DiffTooLarge(GitHubError):
    """The PR diff is bigger than MAX_DIFF_BYTES (or GitHub refused to render it)."""


def verify_signature(secret: str, body: bytes, signature_header: str | None) -> bool:
    """Validate `X-Hub-Signature-256: sha256=<hex>` in constant time.

    Never raises: a missing secret, a missing/oddly-prefixed header or non-ASCII junk is simply invalid
    (`hmac.compare_digest` raises TypeError on non-ASCII str, which used to surface as a 500).
    """
    if not secret or not signature_header:
        return False
    header = signature_header.strip()
    if not header.startswith("sha256="):
        return False
    try:
        given = header.removeprefix("sha256=").lower().encode("ascii")
    except UnicodeEncodeError:
        return False
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest().encode("ascii")
    return hmac.compare_digest(expected, given)


def validate_target(repo: object, number: object) -> tuple[str, int]:
    """Check an `owner/name` and a PR number taken from an event payload before they reach a URL."""
    if not isinstance(repo, str) or not REPO_RE.match(repo) or repo.split("/")[1] in {".", ".."}:
        raise GitHubError(f"invalid repository name: {str(repo)[:80]!r}")
    if isinstance(number, bool) or not isinstance(number, (int, str)) or not str(number).isdigit() or int(number) < 1:
        raise GitHubError(f"invalid pull request number: {str(number)[:20]!r}")
    return repo, int(number)


class GitHubClient:
    def __init__(
        self,
        token: str | None = None,
        api_url: str = API_URL,
        transport: httpx.BaseTransport | None = None,
        timeout: float = 20.0,
    ):
        token = token or os.getenv("GITHUB_TOKEN")
        if not token:
            raise GitHubError("GITHUB_TOKEN is not set")
        self._http = httpx.Client(
            base_url=api_url,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "pr-sentinel",
            },
            timeout=timeout,
            transport=transport,
        )

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> GitHubClient:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _request(self, method: str, url: str, **kw) -> httpx.Response:
        try:
            return self._http.request(method, url, **kw)
        except httpx.HTTPError as exc:  # DNS, connect, read timeout...: one error type for callers
            raise GitHubError(f"{method} {url} failed: {type(exc).__name__}") from exc

    def get_pr_diff(self, repo: str, number: int, max_bytes: int = MAX_DIFF_BYTES) -> str:
        repo, number = validate_target(repo, number)
        r = self._request("GET", f"/repos/{repo}/pulls/{number}", headers={"Accept": "application/vnd.github.v3.diff"})
        if r.status_code == 406:  # GitHub refuses to render very large diffs
            raise DiffTooLarge("GitHub declined to render the diff (too large)")
        if r.status_code != 200:
            raise GitHubError(f"fetching diff failed: HTTP {r.status_code}")
        if len(r.content) > max_bytes:
            raise DiffTooLarge(f"diff is {len(r.content)} bytes (limit {max_bytes})")
        return r.content.decode("utf-8", errors="replace")  # PRs can contain non-UTF-8 bytes

    def post_review(self, repo: str, number: int, payload: dict) -> dict:
        """Post an inline review; if GitHub rejects a comment anchor (422), retry as a summary-only review."""
        repo, number = validate_target(repo, number)
        url = f"/repos/{repo}/pulls/{number}/reviews"
        r = self._request("POST", url, json=payload)
        if r.status_code == 422 and payload.get("comments"):
            log.warning("inline comments rejected (%s); posting summary-only review", r.text[:200])
            fallback = {k: v for k, v in payload.items() if k != "comments"}
            r = self._request("POST", url, json=fallback)
        if r.status_code not in (200, 201):
            raise GitHubError(f"posting review failed: HTTP {r.status_code}: {r.text[:200]}")
        try:
            return r.json()
        except ValueError:
            return {}
