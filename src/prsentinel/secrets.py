"""Hardcoded-secret detection: provider-specific regexes + entropy-gated generic assignments.

Runs on raw added lines (any file type, not just Python) so `.env`, YAML and JSON leaks
are caught too.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

PROVIDER_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{20,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    (
        "JSON Web Token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
]

# Lines longer than this (minified bundles, lock files, base64 blobs) are only scanned up to the cap with
# the generic rules; provider patterns are linear and run on the whole line.
MAX_SCAN_CHARS = 4000

SECRET_NAME = r"(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth[_-]?key|credentials?|client[_-]?secret)"
ASSIGN_RE = re.compile(
    rf"""(?ix)
    (?<![\w.\-])                                 # start of an identifier: keeps the search linear (no ReDoS)
    (?P<name>[\w.\-]*{SECRET_NAME}[\w\-]*)["']?   # identifier / dict key containing a secret-ish word
    \s*(?::|=|:=|=>)\s*                           # assignment, kwarg, mapping
    (?P<q>["'])(?P<value>[^"'\s]{{6,}})(?P=q)     # quoted literal
    """
)
PLACEHOLDER_RE = re.compile(
    r"(?i)(changeme|change_me|your[_-]|example|dummy|placeholder|redacted|xxx+|\*\*\*|<.+>|\$\{|\{\{|%\(|test|sample|fake|todo|none|null|secret_here)"
)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


@dataclass
class SecretHit:
    kind: str
    value_preview: str
    confidence: float


def _preview(v: str) -> str:
    return v[:4] + "..." if len(v) > 8 else "***"


def scan_line(line: str) -> SecretHit | None:
    for kind, pattern in PROVIDER_PATTERNS:
        m = pattern.search(line)
        if m:
            return SecretHit(kind, _preview(m.group(0)), 0.95)
    m = ASSIGN_RE.search(line[:MAX_SCAN_CHARS])
    if not m:
        return None
    name, value = m.group("name").lower(), m.group("value")
    if PLACEHOLDER_RE.search(value) or value.startswith(("os.", "env", "/", "http")):
        return None
    ent = shannon_entropy(value)
    is_password = any(w in name for w in ("password", "passwd", "pwd"))
    if is_password:
        if len(value) >= 8 and ent >= 2.8:
            return SecretHit("hardcoded password", _preview(value), min(0.6 + ent / 20, 0.9))
        return None
    if len(value) >= 16 and ent >= 3.5:
        return SecretHit("high-entropy credential", _preview(value), min(0.55 + ent / 15, 0.92))
    return None


def redact_line(line: str) -> str:
    """Replace credential values with a placeholder before the line leaves the machine (LLM prompt)."""
    for kind, pattern in PROVIDER_PATTERNS:
        line = pattern.sub(f"<redacted {kind}>", line)
    m = ASSIGN_RE.search(line[:MAX_SCAN_CHARS])
    if m and scan_line(line):
        line = line[:m.start("value")] + "<redacted>" + line[m.end("value"):]
    return line
