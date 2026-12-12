"""FastAPI service: synchronous diff review + GitHub App/webhook receiver."""
from __future__ import annotations

import json
import logging
import os
from typing import Literal

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from . import __version__
from .formatters import to_github_review
from .github import MAX_DIFF_BYTES, DiffTooLarge, GitHubClient, GitHubError, validate_target, verify_signature
from .graph import mermaid
from .llm import LLMClient
from .models import Finding
from .pipeline import DEFAULT_MIN_CONFIDENCE, review_diff, run_review

log = logging.getLogger(__name__)
REVIEW_ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}
MAX_WEBHOOK_BYTES = 25 * 1024 * 1024  # GitHub caps webhook payloads at 25 MB


class ReviewRequest(BaseModel):
    diff: str = Field(..., description="Unified diff text (git diff / .patch)")
    format: Literal["findings", "json", "sarif", "md"] = "findings"
    min_confidence: float = Field(DEFAULT_MIN_CONFIDENCE, ge=0.0, le=1.0)
    use_llm: bool = True


class ReviewResponse(BaseModel):
    summary: str
    findings: list[Finding]
    files_reviewed: int
    added_lines: int
    llm_mode: str
    parse_modes: dict[str, str]
    llm_passes: int
    timings_ms: dict[str, float]
    rendered: dict | str | None = None


def create_app(
    webhook_secret: str | None = None,
    github_token: str | None = None,
    llm: LLMClient | None = None,
    github_transport: httpx.BaseTransport | None = None,
) -> FastAPI:
    app = FastAPI(
        title="PR Sentinel",
        version=__version__,
        description="AI pull-request reviewer: static analysis + LLM reasoning -> inline review comments.",
    )
    secret = webhook_secret if webhook_secret is not None else os.getenv("GITHUB_WEBHOOK_SECRET", "")
    token = github_token if github_token is not None else os.getenv("GITHUB_TOKEN", "")
    client = llm or LLMClient()

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "version": __version__, "llm_mode": client.mode,
                "webhook_configured": bool(secret), "github_token_configured": bool(token)}

    @app.get("/graph", response_class=PlainTextResponse)
    def graph() -> str:
        """The LangGraph review pipeline as a mermaid diagram."""
        return mermaid()

    @app.post("/review", response_model=ReviewResponse)
    def review(req: ReviewRequest) -> ReviewResponse:
        if len(req.diff.encode()) > MAX_DIFF_BYTES:
            raise HTTPException(413, "diff too large")
        if not req.diff.strip():
            raise HTTPException(422, "diff is empty")
        fmt = None if req.format == "findings" else req.format
        result, outputs = run_review(req.diff, llm=client, min_confidence=req.min_confidence,
                                     use_llm=req.use_llm, formats=[fmt] if fmt else [])
        rendered: dict | str | None = None
        if fmt in ("json", "sarif"):
            rendered = json.loads(outputs[fmt])
        elif fmt == "md":
            rendered = outputs[fmt]
        return ReviewResponse(
            summary=result.summary, findings=result.findings, files_reviewed=result.files_reviewed,
            added_lines=result.added_lines, llm_mode=result.llm_mode, parse_modes=result.parse_modes,
            llm_passes=result.llm_passes, timings_ms=result.timings_ms, rendered=rendered,
        )

    @app.post("/webhook/github", status_code=202)
    async def webhook(request: Request) -> dict:
        if not secret:
            raise HTTPException(503, "webhook secret not configured")
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > MAX_WEBHOOK_BYTES:
            raise HTTPException(413, "payload too large")
        body = await request.body()
        if len(body) > MAX_WEBHOOK_BYTES:
            raise HTTPException(413, "payload too large")
        # Authenticate before touching the payload: unsigned input never reaches the JSON parser.
        if not verify_signature(secret, body, request.headers.get("X-Hub-Signature-256")):
            raise HTTPException(401, "invalid signature")
        event = request.headers.get("X-GitHub-Event", "")
        delivery = request.headers.get("X-GitHub-Delivery", "-")
        try:
            payload = json.loads(body) if body else {}
        except (ValueError, UnicodeDecodeError) as exc:
            raise HTTPException(400, "body is not valid JSON") from exc
        if not isinstance(payload, dict):
            raise HTTPException(400, "payload must be a JSON object")
        if event == "ping":
            return {"status": "pong"}
        action = payload.get("action")
        if not isinstance(action, str):
            action = None
        if event != "pull_request" or action not in REVIEW_ACTIONS:
            return {"status": "ignored", "event": event, "action": action}
        pr = payload.get("pull_request")
        repository = payload.get("repository")
        try:
            if not isinstance(pr, dict) or not isinstance(repository, dict):
                raise GitHubError("missing pull_request or repository object")
            repo, number = validate_target(repository.get("full_name"), pr.get("number"))
        except GitHubError as exc:
            log.warning("delivery %s: malformed pull_request payload: %s", delivery, exc)
            raise HTTPException(400, "malformed pull_request payload") from exc
        head = pr.get("head")
        head_sha = head.get("sha") if isinstance(head, dict) and isinstance(head.get("sha"), str) else None
        if not token:
            return {"status": "accepted", "detail": "no GITHUB_TOKEN configured; review not posted",
                    "repository": repo, "pull_request": number}

        def _review_and_post() -> tuple[dict, str]:
            with GitHubClient(token=token, transport=github_transport) as gh:
                diff = gh.get_pr_diff(repo, number)
                result = review_diff(diff, llm=client)
                review_payload = to_github_review(result, commit_id=head_sha)
                gh.post_review(repo, number, review_payload)
                return review_payload, result.summary

        try:  # LLM + HTTP calls are blocking: keep them off the event loop
            review_payload, summary = await run_in_threadpool(_review_and_post)
        except DiffTooLarge as exc:
            log.info("delivery %s: skipped %s#%d: %s", delivery, repo, number, exc)
            return {"status": "skipped", "reason": "diff too large", "repository": repo, "pull_request": number}
        except GitHubError as exc:
            # Details (which may echo GitHub's response) go to the log, not back to the caller.
            log.error("delivery %s: webhook review failed: %s", delivery, exc)
            raise HTTPException(502, "GitHub API request failed") from exc
        return {"status": "reviewed", "repository": repo, "pull_request": number,
                "comments": len(review_payload["comments"]), "summary": summary}

    return app


app = create_app()
