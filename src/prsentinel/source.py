"""Turn a (possibly partial) file patch into parseable Python ASTs.

A diff rarely contains whole files: hunks start mid-function, mid-block, or even inside
an `else:` branch. We try progressively weaker strategies and record which one won so the
output can be honest about how much context the analyzers had:

1. ``full-file``      - the post-change file is available on disk (``--repo``).
2. ``reconstructed``  - all hunks laid out at their real line numbers, gaps blanked, then repaired.
3. ``per-hunk``       - each hunk repaired and parsed on its own.
4. ``regex``          - hunks that still do not parse fall back to line-level regex rules.

Repair = prepend synthetic ``if 1:`` headers so an indented first line is legal, open a
``try:``/``if`` for dangling ``except``/``else`` and add ``pass`` after a trailing ``def x():``.
Every synthetic line maps to ``None`` in ``linemap`` so findings never land on it.
"""
from __future__ import annotations

import ast
import logging
from dataclasses import dataclass, field
from pathlib import Path

from .diff import FilePatch, Hunk

log = logging.getLogger(__name__)

# The parser can fail in more ways than SyntaxError on hostile input: null bytes (ValueError on 3.11),
# "too complex to parse" (MemoryError) and very deep nesting (RecursionError).
PARSE_ERRORS = (SyntaxError, ValueError, MemoryError, RecursionError)
MAX_RECONSTRUCT_SPAN = 20_000  # lines; a hunk header like `+300000000,1` must not allocate a giant canvas
MAX_FULL_FILE_BYTES = 2_000_000  # larger files (generated/minified) fall back to the diff hunks


@dataclass
class ParsedUnit:
    tree: ast.AST
    linemap: list[int | None]  # index i -> real new-side line number of source line i+1
    lines: list[str]  # source lines as parsed (including synthetic ones)
    mode: str

    def real(self, lineno: int | None) -> int | None:
        if lineno is None or lineno < 1 or lineno > len(self.linemap):
            return None
        return self.linemap[lineno - 1]


@dataclass
class LoadedFile:
    patch: FilePatch
    units: list[ParsedUnit] = field(default_factory=list)
    unparsed_hunks: list[Hunk] = field(default_factory=list)
    full_text: list[str] | None = None  # post-change file lines when known
    mode: str = "regex"


def _indent(s: str) -> int:
    return len(s) - len(s.lstrip(" "))


def _is_code(s: str) -> bool:
    t = s.strip()
    return bool(t) and not t.startswith("#")


def repair(numbered: list[tuple[int | None, str]], mode: str) -> ParsedUnit | None:
    """Try to make a fragment of Python parse; return None if it cannot be repaired."""
    body = [(n, t.expandtabs(4)) for n, t in numbered]
    code = [t for _, t in body if _is_code(t)]
    if not code:
        return None
    first = code[0]
    k = _indent(first)
    pre: list[str] = []
    levels = sorted({0} | {_indent(t) for t in code if _indent(t) < k})
    if k > 0:
        pre = [" " * lv + "if 1:" for lv in levels]
    head = first.strip()
    if head.startswith(("elif ", "elif(", "else:", "else :")):
        pre += [" " * k + "if 1:", " " * (k + 4) + "pass"]
    elif head.startswith(("except", "finally")):
        pre += [" " * k + "try:", " " * (k + 4) + "pass"]
    post: list[str] = []
    last = code[-1]
    if last.rstrip().endswith(":"):
        post = [" " * (_indent(last) + 4) + "pass"]
    lines = pre + [t for _, t in body] + post
    linemap: list[int | None] = [None] * len(pre) + [n for n, _ in body] + [None] * len(post)
    try:
        tree = ast.parse("\n".join(lines) + "\n")
    except PARSE_ERRORS:
        return None
    return ParsedUnit(tree=tree, linemap=linemap, lines=lines, mode=mode)


def _repair_trimming(numbered: list[tuple[int, str]], added: set[int], mode: str) -> ParsedUnit | None:
    """Repair, and if that fails, peel context lines off either end (never added lines)."""
    unit = repair(numbered, mode)
    if unit is not None:
        return unit
    added_idx = [i for i, (n, _) in enumerate(numbered) if n in added]
    if not added_idx:
        return None
    lo_max, hi_min = added_idx[0], added_idx[-1]
    n = len(numbered)
    for lo in range(0, min(lo_max, 6) + 1):
        for hi in range(n, max(hi_min, n - 7), -1):
            if lo == 0 and hi == len(numbered):
                continue
            unit = repair(numbered[lo:hi], mode)
            if unit is not None:
                return unit
    return None


def safe_repo_path(repo_root: str | Path, rel: str) -> Path | None:
    """Resolve `rel` inside `repo_root`, refusing anything that escapes it.

    Diff paths come from the pull request author. `../../etc/passwd`, an absolute path, or a symlink
    committed in the PR that points at a runner file must never be read and sent to the LLM.
    """
    try:
        root = Path(repo_root).resolve()
        candidate = (root / rel).resolve()
    except (OSError, RuntimeError, ValueError):
        return None
    if not candidate.is_relative_to(root):
        log.warning("refusing to read %r: resolves outside the repository root", rel)
        return None
    return candidate


def load_file(patch: FilePatch, repo_root: str | Path | None = None) -> LoadedFile:
    lf = LoadedFile(patch=patch)
    if repo_root is not None:
        path = safe_repo_path(repo_root, patch.path)
        if path is not None and path.is_file() and path.stat().st_size <= MAX_FULL_FILE_BYTES:
            text = path.read_text(encoding="utf-8", errors="replace")
            lf.full_text = text.splitlines()
            if patch.is_python:
                try:
                    tree = ast.parse(text)
                    lines = lf.full_text
                    lf.units = [ParsedUnit(tree, list(range(1, len(lines) + 1)), lines, "full-file")]
                    lf.mode = "full-file"
                    return lf
                except PARSE_ERRORS:
                    pass
    if not patch.is_python or not patch.hunks:
        lf.unparsed_hunks = list(patch.hunks)
        lf.mode = "text" if not patch.is_python else "regex"
        return lf

    added = set(patch.added_lines)
    # Strategy 2: whole-file reconstruction from all hunks (skipped when the span is absurd).
    size = max(h.new_end for h in patch.hunks)
    first_line = max(min(h.new_start for h in patch.hunks), 1)
    if size - first_line < MAX_RECONSTRUCT_SPAN:
        canvas: list[tuple[int, str]] = [(i, "") for i in range(first_line, size + 1)]
        for h in patch.hunks:
            for n, t in h.new_side:
                if first_line <= n <= size:
                    canvas[n - first_line] = (n, t)
        unit = repair(canvas, "reconstructed")
        if unit is not None:
            lf.units = [unit]
            lf.mode = "reconstructed"
            return lf
    # Strategy 3: each hunk on its own.
    for h in patch.hunks:
        u = _repair_trimming(h.new_side, added, "per-hunk")
        if u is not None:
            lf.units.append(u)
            covered = {n for n in u.linemap if n is not None}
            if not set(h.added) <= covered:
                lf.unparsed_hunks.append(h)
        else:
            lf.unparsed_hunks.append(h)
    if lf.units and not lf.unparsed_hunks:
        lf.mode = "per-hunk"
    elif lf.units:
        lf.mode = "per-hunk+regex"
    else:
        lf.mode = "regex"
    return lf
