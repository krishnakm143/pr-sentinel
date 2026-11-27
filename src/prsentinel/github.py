"""Minimal GitHub REST client (httpx) for fetching PR diffs and posting reviews.

The transport is injectable so tests run against `httpx.MockTransport` - no network.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os

import httpx

log = logging.getLogger(__name__)
API_URL = os.getenv("GITHUB_API_URL", "https://api.github.com")


class GitHubError(RuntimeError):
    pass


def verify_signature(secret: str, body: bytes, signature_header: str | None) -> bool:
    """Validate `X-Hub-Signature-256: sha256=<hex>` in constant time."""
    if not secret or not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.removeprefix("sha256="))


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

    def get_pr_diff(self, repo: str, number: int) -> str:
        r = self._http.get(f"/repos/{repo}/pulls/{number}", headers={"Accept": "application/vnd.github.v3.diff"})
        if r.status_code != 200:
            raise GitHubError(f"fetching diff failed: HTTP {r.status_code}")
        return r.text

    def post_review(self, repo: str, number: int, payload: dict) -> dict:
        """Post an inline review; if GitHub rejects a comment anchor (422), retry as a summary-only review."""
        r = self._http.post(f"/repos/{repo}/pulls/{number}/reviews", json=payload)
        if r.status_code == 422 and payload.get("comments"):
            log.warning("inline comments rejected (%s); posting summary-only review", r.text[:200])
            fallback = {k: v for k, v in payload.items() if k != "comments"}
            r = self._http.post(f"/repos/{repo}/pulls/{number}/reviews", json=fallback)
        if r.status_code not in (200, 201):
            raise GitHubError(f"posting review failed: HTTP {r.status_code}: {r.text[:200]}")
        return r.json()
