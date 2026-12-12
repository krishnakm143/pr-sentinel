"""Unified-diff parser.

Parses `git diff` / `diff -u` output into files and hunks, tracking the new-side
line number of every added line. Inline review comments can only be anchored to
lines that appear in the diff, so these numbers are the backbone of the pipeline.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@ ?(.*)$")
DIFF_GIT_RE = re.compile(r"^diff --git a/(.+?) b/(.+)$")
# git C-quotes paths with special characters: "a/caf\303\251.py" (octal escapes of UTF-8 bytes)
QUOTED_RE = re.compile(r'"(?:[^"\\]|\\.)*"')
_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


@dataclass
class DiffLine:
    kind: str  # "+", "-", " "
    text: str
    old_lineno: int | None
    new_lineno: int | None


@dataclass
class Hunk:
    old_start: int
    old_len: int
    new_start: int
    new_len: int
    section: str = ""  # text after the second @@ (git puts the enclosing def here)
    lines: list[DiffLine] = field(default_factory=list)

    @property
    def added(self) -> dict[int, str]:
        return {ln.new_lineno: ln.text for ln in self.lines if ln.kind == "+" and ln.new_lineno}

    @property
    def new_side(self) -> list[tuple[int, str]]:
        """(new_lineno, text) for context + added lines, i.e. the post-image of the hunk."""
        return [(ln.new_lineno, ln.text) for ln in self.lines if ln.kind in "+ " and ln.new_lineno]

    @property
    def new_end(self) -> int:
        return self.new_start + max(self.new_len, 1) - 1


@dataclass
class FilePatch:
    old_path: str | None
    new_path: str | None
    hunks: list[Hunk] = field(default_factory=list)
    is_binary: bool = False

    @property
    def path(self) -> str:
        return self.new_path or self.old_path or ""

    @property
    def is_deleted(self) -> bool:
        return self.new_path is None

    @property
    def is_new(self) -> bool:
        return self.old_path is None

    @property
    def added_lines(self) -> dict[int, str]:
        out: dict[int, str] = {}
        for h in self.hunks:
            out.update(h.added)
        return out

    @property
    def commentable_lines(self) -> set[int]:
        """Every RIGHT-side line visible in the diff (GitHub accepts comments on these)."""
        return {n for h in self.hunks for n, _ in h.new_side}

    @property
    def is_python(self) -> bool:
        return self.path.endswith(".py")


def _unquote(path: str) -> str:
    """Decode a git C-quoted path; unquoted paths are returned unchanged."""
    if len(path) < 2 or not (path.startswith('"') and path.endswith('"')):
        return path
    body, out, i = path[1:-1], bytearray(), 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            if len(body[i + 1:i + 4]) == 3 and all(c in "01234567" for c in body[i + 1:i + 4]):
                out.append(int(body[i + 1:i + 4], 8) & 0xFF)
                i += 4
                continue
            out.append(_ESCAPES.get(nxt, ord(nxt) & 0xFF))
            i += 2
            continue
        out += ch.encode("utf-8", "surrogateescape")
        i += 1
    return out.decode("utf-8", "replace")


def _git_header_paths(raw: str) -> tuple[str, str] | None:
    """Paths from a `diff --git a/x b/y` line, quoted or not."""
    rest = raw[len("diff --git "):]
    quoted = QUOTED_RE.findall(rest)
    if quoted:
        tokens: list[str] = []
        pos = 0
        for q in QUOTED_RE.finditer(rest):  # quoted and bare tokens can be mixed
            tokens += rest[pos:q.start()].split()
            tokens.append(_unquote(q.group(0)))
            pos = q.end()
        tokens += rest[pos:].split()
        if len(tokens) == 2 and tokens[0].startswith("a/") and tokens[1].startswith("b/"):
            return tokens[0][2:], tokens[1][2:]
        return None
    m = DIFF_GIT_RE.match(raw)
    return (m.group(1), m.group(2)) if m else None


def _strip_prefix(path: str) -> str | None:
    path = path.strip()
    path = _unquote(path) if path.startswith('"') else path.split("\t")[0]
    if path == "/dev/null":
        return None
    if path.startswith(("a/", "b/")):
        return path[2:]
    return path


def parse_diff(text: str) -> list[FilePatch]:
    """Parse a unified diff into FilePatch objects. Tolerant of git extended headers."""
    files: list[FilePatch] = []
    current: FilePatch | None = None
    hunk: Hunk | None = None
    old_no = new_no = 0
    old_left = new_left = 0

    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        i += 1
        if hunk is not None and (old_left > 0 or new_left > 0):
            if raw.startswith("\\"):  # "\ No newline at end of file"
                continue
            tag, body = (raw[:1] or " "), raw[1:]
            if tag == "+":
                hunk.lines.append(DiffLine("+", body, None, new_no))
                new_no += 1
                new_left -= 1
                continue
            if tag == "-":
                hunk.lines.append(DiffLine("-", body, old_no, None))
                old_no += 1
                old_left -= 1
                continue
            if tag == " " or raw == "":
                hunk.lines.append(DiffLine(" ", body, old_no, new_no))
                old_no += 1
                new_no += 1
                old_left -= 1
                new_left -= 1
                continue
            # Malformed/truncated hunk: fall through and treat as header.
        if raw.startswith("\\"):
            continue

        if raw.startswith("diff --git "):
            paths = _git_header_paths(raw)
            current = FilePatch(old_path=paths[0], new_path=paths[1]) if paths else FilePatch(None, None)
            files.append(current)
            hunk = None
            continue
        if raw.startswith("--- "):
            old = _strip_prefix(raw[4:])
            if i < len(lines) and lines[i].startswith("+++ "):
                new = _strip_prefix(lines[i][4:])
                i += 1
                if current is None or current.hunks:
                    current = FilePatch(old_path=old, new_path=new)
                    files.append(current)
                else:
                    current.old_path, current.new_path = old, new
                hunk = None
            continue
        if raw.startswith("new file mode") and current is not None:
            current.old_path = None
            continue
        if raw.startswith("deleted file mode") and current is not None:
            current.new_path = None
            continue
        if raw.startswith(("rename to ", "copy to ")) and current is not None and current.new_path is not None:
            current.new_path = _unquote(raw.split(" ", 2)[2])
            continue
        if raw.startswith(("Binary files", "GIT binary patch")) and current is not None:
            current.is_binary = True
            continue
        m = HUNK_RE.match(raw)
        if m and current is not None:
            old_start, old_len = int(m.group(1)), int(m.group(2) or 1)
            new_start, new_len = int(m.group(3)), int(m.group(4) or 1)
            hunk = Hunk(old_start, old_len, new_start, new_len, section=m.group(5).strip())
            current.hunks.append(hunk)
            old_no, new_no = old_start, new_start
            old_left, new_left = old_len, new_len
            continue
    return [f for f in files if f.path]
