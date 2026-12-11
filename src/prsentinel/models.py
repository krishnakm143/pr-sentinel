"""Core data types shared by every stage of the review pipeline."""
from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHT[self.value]


SEVERITY_WEIGHT = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

SeverityLiteral = Literal["critical", "high", "medium", "low", "info"]

# Categories produced by the static analyzers (and scored by the benchmark).
STATIC_CATEGORIES = (
    "error-handling",
    "bug-risk",
    "sql-injection",
    "code-injection",
    "command-injection",
    "hardcoded-secret",
    "reliability",
    "complexity",
)
# Reported by the static pass (PRS601) but not part of the labelled benchmark.
EXTRA_STATIC_CATEGORIES = ("prompt-injection",)
# Extra categories only the LLM pass is expected to emit.
LLM_ONLY_CATEGORIES = ("logic", "security", "performance", "maintainability")

CategoryLiteral = Literal[
    "error-handling",
    "bug-risk",
    "sql-injection",
    "code-injection",
    "command-injection",
    "hardcoded-secret",
    "reliability",
    "complexity",
    "prompt-injection",
    "logic",
    "security",
    "performance",
    "maintainability",
]


class Finding(BaseModel):
    """A single review comment anchored to a line on the RIGHT (new) side of the diff."""

    file: str
    line: int
    severity: Severity
    category: str
    message: str
    suggested_fix: str = ""
    confidence: float = Field(0.8, ge=0.0, le=1.0)
    rule_id: str = "PRS000"
    sources: list[str] = Field(default_factory=lambda: ["static"])
    # Replacement for the whole commented line (rendered as a GitHub ```suggestion block), if one is safe.
    suggestion: str | None = None

    @property
    def score(self) -> float:
        return self.severity.weight * self.confidence

    def key(self) -> tuple[str, int, str]:
        return (self.file, self.line, self.category)


class ReviewResult(BaseModel):
    findings: list[Finding]
    summary: str
    files_reviewed: int
    added_lines: int
    llm_mode: str
    parse_modes: dict[str, str] = Field(default_factory=dict)
    suppressed: int = 0
    filtered_low_confidence: int = 0
    llm_passes: int = 0
    retried_files: list[str] = Field(default_factory=list)
    timings_ms: dict[str, float] = Field(default_factory=dict)

    def counts_by_severity(self) -> dict[str, int]:
        out = {s.value: 0 for s in Severity}
        for f in self.findings:
            out[f.severity.value] += 1
        return out


# --------------------------------------------------------------------------------------
# Schemas for the structured LLM call (strict: extra="forbid", no numeric constraints).
# --------------------------------------------------------------------------------------
class LLMFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    file: str
    line: int
    severity: SeverityLiteral
    category: CategoryLiteral
    message: str
    suggested_fix: str
    confidence: float


class LLMReview(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings: list[LLMFinding]
    summary: str
