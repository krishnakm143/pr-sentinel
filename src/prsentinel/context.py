"""Context builder: for each hunk, find the enclosing function so the LLM sees whole units of logic."""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass

from .diff import Hunk
from .source import LoadedFile

DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s+(\w+)|^\s*class\s+(\w+)")
MAX_CONTEXT_LINES = 80


@dataclass
class HunkContext:
    file: str
    hunk: Hunk
    function: str | None
    start_line: int | None
    source: str  # enclosing function (or hunk post-image) with real line numbers prefixed

    def render(self) -> str:
        header = f"### {self.file}" + (f" :: {self.function}()" if self.function else "")
        fence = code_fence(self.source)
        return f"{header}\n{fence}python\n{self.source}\n{fence}"


def code_fence(text: str) -> str:
    """A backtick fence longer than any run inside `text`, so diff content cannot close it early."""
    longest = max((len(m) for m in re.findall(r"`+", text)), default=0)
    return "`" * max(3, longest + 1)


def _numbered(rows: list[tuple[int, str]], added: set[int]) -> str:
    return "\n".join(f"{n:>5} {'+' if n in added else ' '} {t}" for n, t in rows)


def build_contexts(lf: LoadedFile) -> list[HunkContext]:
    out: list[HunkContext] = []
    added = set(lf.patch.added_lines)
    for hunk in lf.patch.hunks:
        targets = sorted(hunk.added) or [hunk.new_start]
        anchor = targets[0]
        best: tuple[int, int, str] | None = None  # (start, end, name)
        for unit in lf.units:
            for node in ast.walk(unit.tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                start, end = unit.real(node.lineno), unit.real(getattr(node, "end_lineno", node.lineno))
                if start is None or end is None or not (start <= anchor <= end):
                    continue
                if best is None or (end - start) < (best[1] - best[0]):
                    best = (start, end, node.name)
        rows: list[tuple[int, str]]
        if best is not None:
            start, end, name = best
            if lf.full_text is not None:
                rows = [(i, lf.full_text[i - 1]) for i in range(start, min(end, len(lf.full_text)) + 1)]
            else:
                visible = {n: t for h in lf.patch.hunks for n, t in h.new_side}
                rows = [(i, visible[i]) for i in range(start, end + 1) if i in visible]
        else:
            name = None
            m = DEF_RE.match(hunk.section) if hunk.section else None
            if m:
                name = m.group(1) or m.group(2)
            else:
                for n, t in reversed(hunk.new_side):
                    if n <= anchor and (dm := DEF_RE.match(t)):
                        name = dm.group(1) or dm.group(2)
                        break
            start = hunk.new_start
            rows = hunk.new_side
        if len(rows) > MAX_CONTEXT_LINES:  # keep the window around the change
            idx = next((i for i, (n, _) in enumerate(rows) if n >= anchor), 0)
            lo = max(0, idx - MAX_CONTEXT_LINES // 2)
            rows = rows[lo:lo + MAX_CONTEXT_LINES]
        out.append(HunkContext(lf.patch.path, hunk, name, start, _numbered(rows, added)))
    return out
