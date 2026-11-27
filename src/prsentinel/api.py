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
from .github import GitHubClient, GitHubError, verify_signature
from .graph import mermaid
from .llm import LLMClient
from .models import Finding
from .pipeline import DEFAULT_MIN_CONFIDENCE, review_diff, run_review

log = logging.getLogger(__name__)
REVIEW_ACTIONS = {"opened", "synchronize", "reopened", "ready_for_review"}
MAX_DIFF_BYTES = 2_000_000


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
        body = await request.body()
        if not verify_signature(secret, body, request.headers.get("X-Hub-Signature-256")):
            raise HTTPException(401, "invalid signature")
        event = request.headers.get("X-GitHub-Event", "")
        payload = json.loads(body or b"{}")
        if event == "ping":
            return {"status": "pong"}
        if event != "pull_request" or payload.get("action") not in REVIEW_ACTIONS:
            return {"status": "ignored", "event": event, "action": payload.get("action")}
        pr = payload["pull_request"]
        repo = payload["repository"]["full_name"]
        number = int(pr["number"])
        if not token:
            return {"status": "accepted", "detail": "no GITHUB_TOKEN configured; review not posted",
                    "repository": repo, "pull_request": number}

        def _review_and_post() -> tuple[dict, str]:
            with GitHubClient(token=token, transport=github_transport) as gh:
                diff = gh.get_pr_diff(repo, number)
                result = review_diff(diff, llm=client)
                review_payload = to_github_review(result, commit_id=pr.get("head", {}).get("sha"))
                gh.post_review(repo, number, review_payload)
                return review_payload, result.summary

        try:  # LLM + HTTP calls are blocking: keep them off the event loop
            review_payload, summary = await run_in_threadpool(_review_and_post)
        except GitHubError as exc:
            log.error("webhook review failed: %s", exc)
            raise HTTPException(502, str(exc)) from exc
        return {"status": "reviewed", "repository": repo, "pull_request": number,
                "comments": len(review_payload["comments"]), "summary": summary}

    return app


app = create_app()
