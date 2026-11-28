from __future__ import annotations

import os

os.environ["LLM_OFFLINE"] = "1"  # tests never call a live LLM, even when a local .env holds a key

from collections.abc import Callable
from pathlib import Path

import pytest

from prsentinel.llm import CallStats, LLMClient
from prsentinel.models import LLMReview

ROOT = Path(__file__).resolve().parents[1]
BENCH = ROOT / "data" / "benchmark"


def new_file_diff(path: str, code: str) -> str:
    lines = code.splitlines()
    body = "\n".join("+" + ln for ln in lines)
    return (f"diff --git a/{path} b/{path}\nnew file mode 100644\n--- /dev/null\n+++ b/{path}\n"
            f"@@ -0,0 +1,{len(lines)} @@\n{body}\n")


class FakeLLM:
    """Stand-in for a *live* LLMClient: scripted responses, no network."""

    def __init__(self, responder: Callable[[str, str, int], LLMReview]):
        self.responder = responder
        self.offline = False
        self.model = "fake-claude"
        self.stats = CallStats()
        self.prompts: list[str] = []

    @property
    def mode(self) -> str:
        return "anthropic:fake-claude"

    def structured(self, system, prompt, schema, fallback, effort="medium"):
        self.stats.calls += 1
        self.prompts.append(prompt)
        return self.responder(system, prompt, self.stats.calls)


@pytest.fixture
def offline_llm() -> LLMClient:
    return LLMClient(offline=True)


@pytest.fixture
def bench_dir() -> Path:
    return BENCH
