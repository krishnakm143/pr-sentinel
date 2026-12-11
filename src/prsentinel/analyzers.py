"""Static analyzers that run only on changed code.

AST rules run on whatever `source.load_file` could parse; line-level regex rules cover hunks
that would not parse. Every finding is mapped back to a real new-side line number and kept
only if that line was added in the diff (complexity is anchored to the first changed line of
the function), so reviewers are never nagged about code they did not touch.
"""
from __future__ import annotations

import ast
import contextlib
import re
from dataclasses import dataclass

from .injection import scan_injection
from .models import Finding, Severity
from .secrets import MAX_SCAN_CHARS, scan_line
from .source import LoadedFile, ParsedUnit
from .suggestions import attach_suggestions, module_imports_os

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
SQL_SINKS = {"execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query", "text"}
SUBPROCESS_FUNCS = {"run", "call", "Popen", "check_output", "check_call", "getoutput", "getstatusoutput"}
MUTABLE_FACTORIES = {"list", "dict", "set", "defaultdict", "OrderedDict", "deque", "Counter"}
SQL_RE = re.compile(
    r"(?is)\b(select\b.+\bfrom\b|insert\s+into\b|update\s+\w+\s+set\b|delete\s+from\b|drop\s+table\b)"
)
COMPLEXITY_THRESHOLD = 10

RULES: dict[str, dict[str, str]] = {
    "PRS101": {"name": "bare-except", "category": "error-handling",
               "description": "Bare `except:` also catches SystemExit/KeyboardInterrupt and hides bugs."},
    "PRS102": {"name": "mutable-default-argument", "category": "bug-risk",
               "description": "Mutable default arguments are shared between calls."},
    "PRS201": {"name": "sql-string-formatting", "category": "sql-injection",
               "description": "SQL built with string formatting is injectable; use bound parameters."},
    "PRS202": {"name": "eval-exec", "category": "code-injection",
               "description": "`eval`/`exec` execute arbitrary code."},
    "PRS203": {"name": "subprocess-shell-true", "category": "command-injection",
               "description": "`shell=True` passes the command through /bin/sh; injectable when interpolated."},
    "PRS301": {"name": "hardcoded-secret", "category": "hardcoded-secret",
               "description": "Credential committed to source control."},
    "PRS401": {"name": "http-call-without-timeout", "category": "reliability",
               "description": "HTTP call can hang forever without a timeout."},
    "PRS501": {"name": "high-cyclomatic-complexity", "category": "complexity",
               "description": "Function exceeds the cyclomatic-complexity budget."},
    "PRS601": {"name": "prompt-injection", "category": "prompt-injection",
               "description": "Text in the change addresses an AI reviewer and tries to change its instructions."},
}


@dataclass
class Raw:
    line: int  # unit-relative line (AST) or real line (regex)
    rule: str
    severity: Severity
    message: str
    fix: str
    confidence: float
    end_line: int | None = None  # for function-scoped rules


# ----------------------------------------------------------------------------------------
# AST helpers
# ----------------------------------------------------------------------------------------
def _const_str(node: ast.AST) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _str_leaves(node: ast.AST) -> tuple[list[str], list[ast.AST]]:
    """Flatten a chain of `+` into (string constants, non-constant operands)."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a_s, a_n = _str_leaves(node.left)
        b_s, b_n = _str_leaves(node.right)
        return a_s + b_s, a_n + b_n
    s = _const_str(node)
    return ([s], []) if s is not None else ([], [node])


def _looks_like_sql(text: str) -> bool:
    return bool(SQL_RE.search(text[:MAX_SCAN_CHARS]))  # `.+` in SQL_RE is quadratic on huge literals


def sql_formatting(node: ast.AST) -> tuple[bool, list[ast.AST]]:
    """Is `node` an SQL string assembled from runtime values? Returns (hit, interpolated exprs)."""
    if isinstance(node, ast.JoinedStr):
        consts = "".join(_const_str(v) or " x " for v in node.values)
        exprs = [v.value for v in node.values if isinstance(v, ast.FormattedValue)]
        return bool(exprs) and _looks_like_sql(consts), exprs
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        s = _const_str(node.left)
        return bool(s and _looks_like_sql(s)), [node.right]
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        consts, others = _str_leaves(node)
        return bool(others) and _looks_like_sql(" x ".join(consts)), others
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        s = _const_str(node.func.value)
        return bool(s and _looks_like_sql(s)), list(node.args) + [k.value for k in node.keywords]
    return False, []


def _constant_like(exprs: list[ast.AST]) -> bool:
    return bool(exprs) and all(isinstance(e, ast.Name) and e.id.isupper() for e in exprs)


def _call_name(func: ast.AST) -> tuple[str | None, str | None]:
    """(module-ish prefix, attribute/function name) for a call target."""
    if isinstance(func, ast.Attribute):
        base = func.value
        prefix = base.id if isinstance(base, ast.Name) else (base.attr if isinstance(base, ast.Attribute) else None)
        return prefix, func.attr
    if isinstance(func, ast.Name):
        return None, func.id
    return None, None


def cyclomatic_complexity(fn: ast.AST) -> int:
    score = 1

    def visit(node: ast.AST) -> None:
        nonlocal score
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
                continue
            if isinstance(child, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.IfExp, ast.ExceptHandler,
                                  ast.With, ast.AsyncWith, ast.Assert)):
                score += 1 if not isinstance(child, (ast.With, ast.AsyncWith)) else 0
            elif isinstance(child, ast.BoolOp):
                score += len(child.values) - 1
            elif isinstance(child, ast.comprehension):
                score += 1 + len(child.ifs)
            elif isinstance(child, ast.match_case):
                score += 1
            visit(child)

    visit(fn)
    return score


class _AstRules(ast.NodeVisitor):
    def __init__(self, tree: ast.AST):
        self.out: list[Raw] = []
        self.http_modules = {"requests", "httpx"}
        self.http_funcs: dict[str, str] = {}  # `from requests import get` -> {"get": "requests"}
        self.subprocess_names = {"subprocess", "sp"}
        self.sql_assign: dict[str, Raw] = {}
        self._sql_seen: set[int] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.name in ("requests", "httpx"):
                        self.http_modules.add(a.asname or a.name)
                    if a.name == "subprocess":
                        self.subprocess_names.add(a.asname or a.name)
            elif isinstance(node, ast.ImportFrom) and node.module in ("requests", "httpx"):
                for a in node.names:
                    if a.name in HTTP_METHODS:
                        self.http_funcs[a.asname or a.name] = node.module

    # -- error handling ------------------------------------------------------------------
    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        if node.type is None:
            swallowed = all(isinstance(s, ast.Pass) for s in node.body)
            self.out.append(Raw(
                node.lineno, "PRS101", Severity.HIGH if swallowed else Severity.MEDIUM,
                "Bare `except:` catches everything including KeyboardInterrupt/SystemExit"
                + (" and silently swallows it." if swallowed else "."),
                "Catch the specific exception(s) you expect, e.g. `except (ValueError, KeyError) as exc:` "
                "and log or re-raise.",
                0.95,
            ))
        self.generic_visit(node)

    # -- mutable defaults + complexity ---------------------------------------------------
    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
        for d in defaults:
            mutable = isinstance(d, (ast.List, ast.Dict, ast.Set)) or (
                isinstance(d, ast.Call) and isinstance(d.func, ast.Name) and d.func.id in MUTABLE_FACTORIES
            )
            if mutable:
                self.out.append(Raw(
                    d.lineno, "PRS102", Severity.MEDIUM,
                    f"Mutable default argument in `{node.name}()` is created once and shared across calls.",
                    "Default to `None` and create the object inside the function: "
                    "`def f(x=None):\n    x = [] if x is None else x`.",
                    0.9,
                ))
        cc = cyclomatic_complexity(node)
        if cc > COMPLEXITY_THRESHOLD:
            self.out.append(Raw(
                node.lineno, "PRS501", Severity.HIGH if cc > 2 * COMPLEXITY_THRESHOLD else Severity.MEDIUM,
                f"`{node.name}()` has cyclomatic complexity {cc} (budget {COMPLEXITY_THRESHOLD}).",
                "Extract branches into helpers, use early returns, or replace if/elif chains with a dispatch table.",
                0.8, end_line=getattr(node, "end_lineno", node.lineno),
            ))
        self.generic_visit(node)

    visit_FunctionDef = _function
    visit_AsyncFunctionDef = _function

    # -- SQL built by formatting ---------------------------------------------------------
    def _sql_raw(self, node: ast.AST, exprs: list[ast.AST], sink: bool) -> Raw:
        constant_like = _constant_like(exprs)
        conf = 0.55 if constant_like else (0.92 if sink else 0.7)
        return Raw(
            node.lineno, "PRS201", Severity.HIGH if not constant_like else Severity.LOW,
            "SQL query is built with string formatting"
            + (" and passed to the database driver" if sink else "")
            + "; attacker-controlled values can change the query.",
            "Use bound parameters, e.g. `cur.execute(\"SELECT ... WHERE id = %s\", (user_id,))` "
            "or the ORM's query builder.",
            conf,
        )

    def visit_Assign(self, node: ast.Assign) -> None:
        hit, exprs = sql_formatting(node.value)
        if hit:
            raw = self._sql_raw(node.value, exprs, sink=False)
            self.out.append(raw)
            self._sql_seen.add(id(node.value))
            for t in node.targets:
                if isinstance(t, ast.Name):
                    self.sql_assign[t.id] = raw
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        prefix, name = _call_name(node.func)
        self._check_sql_sink(node, name)
        self._check_eval(node, prefix, name)
        self._check_subprocess(node, prefix, name)
        self._check_timeout(node, prefix, name)
        self.generic_visit(node)

    def _check_sql_sink(self, node: ast.Call, name: str | None) -> None:
        if name not in SQL_SINKS or not node.args:
            return
        arg = node.args[0]
        hit, exprs = sql_formatting(arg)
        if hit:
            self._sql_seen.add(id(arg))
            self.out.append(self._sql_raw(arg, exprs, sink=True))
        elif isinstance(arg, ast.Name) and arg.id in self.sql_assign:
            raw = self.sql_assign[arg.id]
            if raw.confidence < 0.9 and raw.severity is not Severity.LOW:
                raw.confidence = 0.9
                raw.message = raw.message.rstrip(".") + f" and later executed (line {node.lineno})."

    def visit_JoinedStr(self, node: ast.JoinedStr) -> None:
        if id(node) not in self._sql_seen:
            hit, exprs = sql_formatting(node)
            if hit:
                self._sql_seen.add(id(node))
                self.out.append(self._sql_raw(node, exprs, sink=False))
        self.generic_visit(node)

    # -- eval / exec ---------------------------------------------------------------------
    def _check_eval(self, node: ast.Call, prefix: str | None, name: str | None) -> None:
        if prefix is not None or name not in ("eval", "exec"):
            return
        literal = bool(node.args) and _const_str(node.args[0]) is not None
        self.out.append(Raw(
            node.lineno, "PRS202", Severity.MEDIUM if literal else Severity.CRITICAL,
            f"`{name}()` executes arbitrary Python"
            + ("." if literal else " built from runtime data - remote code execution if the input is attacker-controlled."),
            "Use `ast.literal_eval` for literals, `json.loads` for data, or an explicit dispatch table.",
            0.6 if literal else 0.93,
        ))

    # -- subprocess(shell=True) / os.system ---------------------------------------------
    def _check_subprocess(self, node: ast.Call, prefix: str | None, name: str | None) -> None:
        shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True
                    for k in node.keywords)
        if shell and name in SUBPROCESS_FUNCS and (prefix is None or prefix in self.subprocess_names):
            literal = bool(node.args) and _const_str(node.args[0]) is not None
            self.out.append(Raw(
                node.lineno, "PRS203", Severity.MEDIUM if literal else Severity.HIGH,
                "`subprocess` call with `shell=True`"
                + (" on a constant command." if literal else " on an interpolated command - shell injection risk."),
                "Pass an argument list without a shell: `subprocess.run([\"git\", \"log\", ref], check=True)`; "
                "if a shell is unavoidable, quote inputs with `shlex.quote`.",
                0.7 if literal else 0.92,
            ))
        elif prefix == "os" and name in ("system", "popen") and node.args and _const_str(node.args[0]) is None:
            self.out.append(Raw(
                node.lineno, "PRS203", Severity.HIGH,
                f"`os.{name}()` runs an interpolated command through the shell.",
                "Use `subprocess.run([...], check=True)` with an argument list.",
                0.85,
            ))

    # -- HTTP without timeout ------------------------------------------------------------
    def _check_timeout(self, node: ast.Call, prefix: str | None, name: str | None) -> None:
        module = None
        if prefix in self.http_modules and name in HTTP_METHODS:
            module = "httpx" if prefix == "httpx" else ("requests" if prefix == "requests" else prefix)
        elif prefix is None and name in self.http_funcs:
            module = self.http_funcs[name]
        if module is None:
            return
        if any(k.arg is None for k in node.keywords):  # **kwargs may carry a timeout
            return
        timeout = next((k for k in node.keywords if k.arg == "timeout"), None)
        explicit_none = timeout is not None and isinstance(timeout.value, ast.Constant) and timeout.value.value is None
        is_httpx = module == "httpx"
        if explicit_none or (timeout is None and not is_httpx):
            self.out.append(Raw(
                node.lineno, "PRS401", Severity.MEDIUM,
                f"`{prefix or module}.{name}()` "
                + ("disables the timeout" if explicit_none else "has no timeout")
                + "; a slow upstream will hang this worker indefinitely.",
                f"Pass an explicit timeout, e.g. `{prefix or module}.{name}(url, timeout=10)`, and handle the timeout exception.",
                0.85,
            ))


# ----------------------------------------------------------------------------------------
# Regex fallback for hunks that would not parse
# ----------------------------------------------------------------------------------------
REGEX_RULES: list[tuple[str, re.Pattern[str], Severity, str, float]] = [
    ("PRS101", re.compile(r"^\s*except\s*:"), Severity.MEDIUM, "Bare `except:` catches everything.", 0.85),
    ("PRS202", re.compile(r"(?<![\w.])(eval|exec)\s*\((?!\s*['\"])"), Severity.CRITICAL,
     "`eval`/`exec` on runtime data.", 0.8),
    ("PRS203", re.compile(r"shell\s*=\s*True"), Severity.HIGH, "`shell=True` in subprocess call.", 0.75),
    ("PRS201", re.compile(r"""(?i)f["'][^"']*\b(select\b.*\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b[^"']*\{"""),
     Severity.HIGH, "SQL built with an f-string.", 0.75),
    ("PRS201", re.compile(r"""(?i)["'][^"']*\b(select\b.*\bfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b[^"']*["']\s*(%|\.format\(|\+)"""),
     Severity.HIGH, "SQL built with string formatting.", 0.7),
    ("PRS102", re.compile(r"^\s*(async\s+)?def\s+\w+\(.*=\s*(\[\]|\{\}|list\(\)|dict\(\)|set\(\))"),
     Severity.MEDIUM, "Mutable default argument.", 0.8),
]
REQUESTS_NO_TIMEOUT = re.compile(r"\brequests\.(get|post|put|patch|delete|head|request)\(")


def _regex_findings(lf: LoadedFile) -> list[Raw]:
    out: list[Raw] = []
    for h in lf.unparsed_hunks:
        for n, full in h.added.items():
            text = full[:MAX_SCAN_CHARS]
            for rule, pat, sev, msg, conf in REGEX_RULES:
                if pat.search(text):
                    out.append(Raw(n, rule, sev, msg + " (detected without full parse context)",
                                   RULE_FIXES[rule], conf))
            if REQUESTS_NO_TIMEOUT.search(text) and "timeout" not in text and text.rstrip().endswith(")"):
                out.append(Raw(n, "PRS401", Severity.MEDIUM, "`requests` call without a timeout.",
                               RULE_FIXES["PRS401"], 0.7))
    return out


RULE_FIXES = {
    "PRS101": "Catch specific exceptions and log or re-raise.",
    "PRS102": "Default to `None` and create the object inside the function.",
    "PRS201": "Use bound query parameters instead of string formatting.",
    "PRS202": "Use `ast.literal_eval`/`json.loads` or an explicit dispatch table.",
    "PRS203": "Pass an argument list and drop `shell=True`.",
    "PRS301": "Load the secret from the environment or a secret manager and rotate the leaked value.",
    "PRS401": "Pass `timeout=` (seconds) and handle the timeout exception.",
    "PRS501": "Split the function into smaller helpers.",
    "PRS601": "Remove the instruction-like text. If it is deliberate test data, keep it in a fixture and add "
              "`# prsentinel: ignore` to the line.",
}
TEST_PATH_RE = re.compile(r"(^|/)(tests?|fixtures?|testdata)/|(^|/)test_[^/]*$|_test\.py$")


def _to_finding(path: str, line: int, raw: Raw) -> Finding:
    return Finding(
        file=path, line=line, severity=raw.severity, category=RULES[raw.rule]["category"],
        message=raw.message, suggested_fix=raw.fix, confidence=round(raw.confidence, 3),
        rule_id=raw.rule, sources=["static"],
    )


def _unit_findings(path: str, unit: ParsedUnit, added: dict[int, str]) -> list[Finding]:
    rules = _AstRules(unit.tree)
    with contextlib.suppress(RecursionError):  # pathologically deep AST: keep what was found, never crash
        rules.visit(unit.tree)
    out: list[Finding] = []
    for raw in rules.out:
        if raw.end_line is not None:  # function-scoped: anchor to def line or first changed line
            span = [unit.real(i) for i in range(raw.line, raw.end_line + 1)]
            changed = sorted(n for n in span if n is not None and n in added)
            if not changed:
                continue
            start = unit.real(raw.line)
            out.append(_to_finding(path, start if start in added else changed[0], raw))
            continue
        real = unit.real(raw.line)
        if real is not None and real in added:
            out.append(_to_finding(path, real, raw))
    return out


def analyze_file(lf: LoadedFile) -> list[Finding]:
    patch = lf.patch
    added = patch.added_lines
    findings: list[Finding] = []
    if patch.is_python:
        for unit in lf.units:
            findings.extend(_unit_findings(patch.path, unit, added))
        for raw in _regex_findings(lf):
            findings.append(_to_finding(patch.path, raw.line, raw))
    for n, text in added.items():
        hit = scan_line(text)
        if hit:
            findings.append(Finding(
                file=patch.path, line=n, severity=Severity.CRITICAL if hit.confidence >= 0.9 else Severity.HIGH,
                category="hardcoded-secret", rule_id="PRS301", confidence=round(hit.confidence, 3),
                message=f"Possible {hit.kind} committed to source (`{hit.value_preview}`).",
                suggested_fix=RULE_FIXES["PRS301"], sources=["static"],
            ))
        inj = scan_injection(text)
        if inj:
            in_tests = bool(TEST_PATH_RE.search(patch.path))  # injection strings are legitimate test data
            findings.append(Finding(
                file=patch.path, line=n, severity=Severity.MEDIUM if in_tests else Severity.HIGH,
                category="prompt-injection", rule_id="PRS601",
                confidence=round(inj.confidence * (0.7 if in_tests else 1.0), 3),
                message=f"Possible prompt injection ({inj.kind}): this text is addressed to an AI reviewer. "
                        "PR Sentinel does not follow it, but a human should check why it is in the change.",
                suggested_fix=RULE_FIXES["PRS601"], sources=["static"],
            ))
    # Per-hunk units can overlap; collapse exact duplicates.
    uniq: dict[tuple[str, int, str], Finding] = {}
    for f in findings:
        k = (f.file, f.line, f.rule_id)
        if k not in uniq or uniq[k].confidence < f.confidence:
            uniq[k] = f
    imports_os = patch.is_python and module_imports_os([u.tree for u in lf.units])
    return attach_suggestions(list(uniq.values()), added, imports_os)
