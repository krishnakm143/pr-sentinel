"""One-line suggested changes (GitHub ```suggestion blocks) for deterministic fixes.

A suggestion replaces exactly the commented line, so it is only offered when the whole fix fits on that
line, the edit is mechanical, and the patched line still parses. Edits are text splices at AST offsets
(not `ast.unparse`), so the author's quoting and spacing are kept.

    PRS401  requests.get(url)               -> requests.get(url, timeout=10)
            httpx.get(url, timeout=None)    -> httpx.get(url, timeout=10)
    PRS101  except:                          -> except Exception:
    PRS203  subprocess.run("ls -la", shell=True) -> subprocess.run(["ls", "-la"])   (constant command only)
    PRS301  API_KEY = "..."                  -> API_KEY = os.environ["API_KEY"]    (module already imports os)
"""
from __future__ import annotations

import ast
import json
import re
import shlex

from .models import Finding

DEFAULT_TIMEOUT = "10"
SHELL_META = set("|&;<>()$`\\\"'*?[]#~=%{}!\n")
BARE_EXCEPT_RE = re.compile(r"^(\s*)except\s*:(.*)$")
SECRET_ASSIGN_RE = re.compile(r"""^(\s*)([A-Za-z_][A-Za-z0-9_]*)(\s*:\s*str)?\s*=\s*(["'])[^"'\\]*\4\s*(#.*)?$""")
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "request"}


def _parse_line(text: str) -> ast.Module | None:
    """Parse a single source line on its own (dedented; a trailing `:` gets a dummy body)."""
    src = text.strip()
    head = re.split(r"[\s:(]", src, maxsplit=1)[0] if src else ""
    if head in ("except", "finally"):  # clause lines only parse after the statement they belong to
        src = "try:\n    pass\n" + src
    elif head in ("elif", "else"):
        src = "if 1:\n    pass\n" + src
    for candidate in (src, src + "\n    pass"):  # a block opener (`with ...:  # c`) needs a body
        try:
            return ast.parse(candidate)
        except (SyntaxError, ValueError, MemoryError, RecursionError):
            continue
    return None


def _parses(text: str) -> bool:
    return _parse_line(text) is not None


def _char(s: str, byte_offset: int) -> int:
    """AST column offsets are UTF-8 byte offsets; convert to a str index."""
    return len(s.encode("utf-8")[:byte_offset].decode("utf-8", errors="ignore"))


def _splice(line: str, start: int, end: int, new: str) -> str:
    """Replace [start, end) of the *stripped* line, keeping the original indentation."""
    indent = line[: len(line) - len(line.lstrip())]
    body = line.strip()
    return indent + body[:start] + new + body[end:]


def _only(nodes: list) -> ast.AST | None:
    return nodes[0] if len(nodes) == 1 else None


def _timeout(line: str) -> str | None:
    tree = _parse_line(line)
    if tree is None:
        return None
    body = line.strip()
    calls = []
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, (ast.Attribute, ast.Name))):
            continue
        name = node.func.attr if isinstance(node.func, ast.Attribute) else node.func.id
        if name not in HTTP_METHODS or any(k.arg is None for k in node.keywords):
            continue
        timeout = next((k for k in node.keywords if k.arg == "timeout"), None)
        if timeout is None or (isinstance(timeout.value, ast.Constant) and timeout.value.value is None):
            calls.append((node, timeout))
    pick = _only(calls)
    if pick is None:
        return None
    node, timeout = pick
    if timeout is not None:  # timeout=None -> timeout=10
        v = timeout.value
        return _splice(line, _char(body, v.col_offset), _char(body, v.end_col_offset), DEFAULT_TIMEOUT)
    close = _char(body, node.end_col_offset) - 1
    if body[close] != ")":
        return None
    inner = body[_char(body, node.func.end_col_offset):close].strip()  # text between the call parens
    sep = "" if inner in ("(", "") else (" " if inner.endswith(",") else ", ")
    return _splice(line, close, close, f"{sep}timeout={DEFAULT_TIMEOUT}")


def _bare_except(line: str) -> str | None:
    m = BARE_EXCEPT_RE.match(line)
    return f"{m.group(1)}except Exception:{m.group(2)}" if m else None


def _shell_literal(line: str) -> str | None:
    tree = _parse_line(line)
    if tree is None:
        return None
    body = line.strip()
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and n.args
             and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str)
             and any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                     for k in n.keywords)]
    node = _only(calls)
    if node is None:
        return None
    cmd = node.args[0].value
    if not cmd.strip() or SHELL_META & set(cmd):  # pipes, redirects, globs, quoting: a shell is really needed
        return None
    try:
        argv = shlex.split(cmd)
    except ValueError:
        return None
    kw = next(k for k in node.keywords if k.arg == "shell")
    k_start, k_end = _char(body, kw.col_offset), _char(body, kw.end_col_offset)
    # drop the keyword together with the comma that separates it from the previous argument
    left = body[:k_start].rstrip()
    if left.endswith(","):
        k_start = len(left) - 1
    elif body[k_end:].lstrip().startswith(","):
        k_end = k_end + (len(body[k_end:]) - len(body[k_end:].lstrip())) + 1
    a_start, a_end = _char(body, node.args[0].col_offset), _char(body, node.args[0].end_col_offset)
    edited = body[:a_start] + json.dumps(argv, ensure_ascii=False) + body[a_end:k_start] + body[k_end:]
    indent = line[: len(line) - len(line.lstrip())]
    return indent + edited


def _secret_to_env(line: str, imports_os: bool) -> str | None:
    m = SECRET_ASSIGN_RE.match(line)
    if not m or not imports_os:
        return None
    indent, name, annotation = m.group(1), m.group(2), m.group(3) or ""
    return f'{indent}{name}{annotation} = os.environ["{name.upper()}"]'


def suggest(rule_id: str, line: str, imports_os: bool = False) -> str | None:
    """Replacement for `line` that fixes `rule_id`, or None when no safe one-line fix exists."""
    if rule_id == "PRS401":
        new = _timeout(line)
    elif rule_id == "PRS101":
        new = _bare_except(line)
    elif rule_id == "PRS203":
        new = _shell_literal(line)
    elif rule_id == "PRS301":
        new = _secret_to_env(line, imports_os)
    else:
        return None
    if new is None or new == line or not _parses(new):
        return None
    return new


def module_imports_os(trees: list[ast.AST]) -> bool:
    return any(isinstance(n, ast.Import) and any(a.name == "os" and a.asname is None for a in n.names)
               for t in trees for n in ast.walk(t))


def attach_suggestions(findings: list[Finding], added: dict[int, str], imports_os: bool) -> list[Finding]:
    out = []
    for f in findings:
        text = added.get(f.line)
        new = suggest(f.rule_id, text, imports_os) if text is not None else None
        out.append(f.model_copy(update={"suggestion": new}) if new is not None else f)
    return out
