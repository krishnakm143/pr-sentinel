"""Generate the PR Sentinel benchmark: synthetic pull-request diffs with labelled planted bugs.

Each case is a set of (path, before, after) files. Planted bugs are marked in `after` with a
trailing `#!BUG:<category>` comment; the generator strips the marker, records the real line
number as a label, and emits a git-style unified diff via difflib. Post-change files are also
written under `repo/<case>/` so the evaluator can compare diff-only vs full-file context.

Deterministic: re-running produces byte-identical output.

    python scripts/generate_benchmark.py
"""
from __future__ import annotations

import difflib
import json
import random
import re
import string
import textwrap
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "data" / "benchmark"
MARK = re.compile(r"\s*#!BUG:([\w-]+)\s*$")
_rng = random.Random(20261126)


def fake_secret(n: int = 32) -> str:
    """Random high-entropy string; deliberately not shaped like any real provider token."""
    alphabet = string.ascii_letters + string.digits
    return "".join(_rng.choice(alphabet) for _ in range(n))


def d(s: str) -> str:
    return textwrap.dedent(s).lstrip("\n")


SECRET_1, SECRET_2, SECRET_3 = fake_secret(40), fake_secret(32), fake_secret(36)

CASES: list[dict] = []


def case(cid: str, description: str, files: list[tuple[str, str | None, str]]) -> None:
    CASES.append({"id": cid, "description": description, "files": files})


# ---------------------------------------------------------------------------------- SQL
USERS_BEFORE = d('''
    """User repository."""
    import sqlite3


    def get_user(conn: sqlite3.Connection, user_id: int) -> dict | None:
        cur = conn.cursor()
        cur.execute("SELECT id, email_hash, name FROM users WHERE id = ?", (user_id,))
        row = cur.fetchone()
        return dict(zip(("id", "email_hash", "name"), row)) if row else None


    def count_users(conn: sqlite3.Connection) -> int:
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
''')
case("01_user_search_sql", "New search endpoint builds SQL with an f-string.", [(
    "app/db/users.py", USERS_BEFORE,
    USERS_BEFORE.replace("def count_users", d('''
        def search_users(conn: sqlite3.Connection, term: str, limit: int = 20) -> list[dict]:
            cur = conn.cursor()
            cur.execute(f"SELECT id, name FROM users WHERE name LIKE '%{term}%' LIMIT {limit}")  #!BUG:sql-injection
            return [dict(zip(("id", "name"), r)) for r in cur.fetchall()]


        def count_users''').rstrip("\n")),
)])

REPORTS_BEFORE = d('''
    from datetime import date

    from .connection import get_cursor


    def revenue_by_day(start: date, end: date) -> list[tuple]:
        with get_cursor() as cur:
            cur.execute(
                "SELECT day, SUM(amount) FROM payments WHERE day BETWEEN %s AND %s GROUP BY day",
                (start, end),
            )
            return cur.fetchall()
''')
case("02_reports_sql_format", "Report queries assembled with .format() and % interpolation.", [(
    "reports/queries.py", REPORTS_BEFORE, REPORTS_BEFORE + d('''


        def top_customers(region: str, n: int) -> list[tuple]:
            sql = "SELECT customer_id, SUM(amount) AS total FROM payments WHERE region = '{}' ORDER BY total DESC LIMIT {}".format(region, n)  #!BUG:sql-injection
            with get_cursor() as cur:
                cur.execute(sql)
                return cur.fetchall()


        def refunds_for(order_ref: str) -> list[tuple]:
            with get_cursor() as cur:
                cur.execute("SELECT * FROM refunds WHERE order_ref = '%s'" % order_ref)  #!BUG:sql-injection
                return cur.fetchall()
    ''')),
])

case("03_safe_sql_params", "Clean: parameterised queries and non-SQL f-strings.", [(
    "inventory/store.py", None, d('''
        import logging

        log = logging.getLogger(__name__)


        def reserve(conn, sku: str, qty: int) -> bool:
            log.info(f"reserving {qty} x {sku}")
            cur = conn.cursor()
            cur.execute("UPDATE stock SET reserved = reserved + %s WHERE sku = %s AND available >= %s", (qty, sku, qty))
            ok = cur.rowcount == 1
            log.debug(f"reserve result for {sku}: {ok}")
            return ok


        def history(conn, sku: str, limit: int = 50) -> list[tuple]:
            return conn.execute(
                "SELECT ts, delta FROM stock_events WHERE sku = %s ORDER BY ts DESC LIMIT %s", (sku, limit)
            ).fetchall()
    ''')),
])

case("04_table_constant_fstring", "Clean (judgement call): only a module constant is interpolated.", [(
    "analytics/events.py", None, d('''
        EVENTS_TABLE = "events_v2"


        def recent_events(conn, account_id: int) -> list[tuple]:
            query = f"SELECT kind, ts FROM {EVENTS_TABLE} WHERE account_id = %s ORDER BY ts DESC"
            return conn.execute(query, (account_id,)).fetchall()
    ''')),
])

case("22_sql_augmented_concat", "Query extended with += and an f-string fragment (hard case).", [(
    "orders/filters.py", None, d('''
        def list_orders(conn, status: str | None = None, customer: str | None = None) -> list[tuple]:
            query = "SELECT id, status, total FROM orders WHERE 1 = 1"
            if status:
                query += f" AND status = '{status}'"  #!BUG:sql-injection
            if customer:
                query += " AND customer_id = %s"
                return conn.execute(query, (customer,)).fetchall()
            return conn.execute(query).fetchall()
    ''')),
])

# ------------------------------------------------------------------------ error handling
SYNC_BEFORE = d('''
    import logging

    log = logging.getLogger(__name__)


    class InventorySync:
        def __init__(self, client, store):
            self.client = client
            self.store = store

        def run(self) -> int:
            updated = 0
            for item in self.client.list_items():
                self.store.upsert(item)
                updated += 1
            log.info("synced %d items", updated)
            return updated
''')
case("05_bare_except_sync", "Swallowing bare except added inside a class method (mid-class hunk).", [(
    "sync/inventory.py", SYNC_BEFORE, SYNC_BEFORE.replace(
        "            self.store.upsert(item)\n            updated += 1\n",
        "            try:\n                self.store.upsert(item)\n                updated += 1\n"
        "            except:  #!BUG:error-handling\n                pass\n",
    ),
)])

case("06_retry_bare_except_timeout", "Retry helper with bare except and a requests call without timeout.", [(
    "clients/weather.py", None, d('''
        import time

        import requests

        BASE_URL = "https://weather.internal.example/api/v1"


        def fetch_forecast(city: str, retries: int = 3) -> dict:
            for attempt in range(retries):
                try:
                    resp = requests.get(f"{BASE_URL}/forecast", params={"city": city})  #!BUG:reliability
                    resp.raise_for_status()
                    return resp.json()
                except:  #!BUG:error-handling
                    time.sleep(2 ** attempt)
            raise RuntimeError(f"forecast unavailable for {city}")
    ''')),
])

case("07_specific_except", "Clean: specific exceptions, logged and re-raised.", [(
    "billing/parse.py", None, d('''
        import json
        import logging

        log = logging.getLogger(__name__)


        def parse_invoice(raw: str) -> dict:
            try:
                data = json.loads(raw)
                return {"id": data["id"], "amount": float(data["amount"])}
            except (ValueError, KeyError) as exc:
                log.warning("malformed invoice: %s", exc)
                raise
            except Exception:
                log.exception("unexpected failure parsing invoice")
                raise
    ''')),
])

# ----------------------------------------------------------------------- mutable defaults
case("08_mutable_defaults", "Mutable default arguments in list and keyword-only dict params.", [(
    "cart/service.py", None, d('''
        from dataclasses import dataclass


        @dataclass
        class Item:
            sku: str
            qty: int


        def add_item(item: Item, cart: list[Item] = []) -> list[Item]:  #!BUG:bug-risk
            cart.append(item)
            return cart


        def build_cart(*items: Item, options: dict = {}) -> dict:  #!BUG:bug-risk
            options.setdefault("currency", "EUR")
            return {"items": list(items), **options}
    ''')),
])

case("09_none_defaults", "Clean: None/tuple defaults.", [(
    "cart/helpers.py", None, d('''
        def merge_tags(tags: list[str] | None = None, extra: tuple[str, ...] = ()) -> list[str]:
            tags = [] if tags is None else list(tags)
            tags.extend(extra)
            return sorted(set(tags))


        def with_meta(payload: dict, meta: dict | None = None) -> dict:
            return {**payload, "meta": dict(meta or {})}
    ''')),
])

# -------------------------------------------------------------------------------- secrets
SETTINGS_BEFORE = d('''
    import os

    DEBUG = os.getenv("DEBUG", "0") == "1"
    DATABASE_URL = os.environ["DATABASE_URL"]
''')
case("10_settings_secrets", "API key and DB password hardcoded in settings.", [(
    "service/settings.py", SETTINGS_BEFORE, SETTINGS_BEFORE + d(f'''
        PAYMENTS_API_KEY = "{SECRET_1}"  #!BUG:hardcoded-secret
        DB_PASSWORD = "Pr0d-Kq7!vX2m#2026"  #!BUG:hardcoded-secret
        REQUEST_TIMEOUT = 10
    ''')),
])

case("11_yaml_client_secret", "OAuth client secret committed in a YAML config.", [(
    "deploy/oauth.yaml", "oauth:\n  provider: internal-sso\n  client_id: pr-sentinel-web\n",
    "oauth:\n  provider: internal-sso\n  client_id: pr-sentinel-web\n"
    f"  client_secret: \"{SECRET_2}\"  #!BUG:hardcoded-secret\n  scopes: [openid, profile]\n",
)])

case("12_placeholder_secrets", "Clean: env lookups and obvious placeholders.", [(
    "service/config_example.py", None, d('''
        import os

        DB_PASSWORD = os.environ["DB_PASSWORD"]
        API_KEY = "changeme"
        WEBHOOK_TOKEN = "${WEBHOOK_TOKEN}"
        SMTP_PASSWORD = "<set-in-vault>"
        token_header = "Authorization"
    ''')),
])

case("13_test_fixture_token", "Clean (judgement call): opaque fixture token in a unit test.", [(
    "tests/test_session.py", None, d('''
        from app.session import decode


        def test_decode_rejects_garbage():
            session_token = "dGhpc0lzQUZpeHR1cmVPbmx5MTIz"
            assert decode(session_token) is None
    ''')),
])

case("23_issues_in_context_only", "Clean: pre-existing secret/bare except appear only as context.", [(
    "legacy/jobs.py",
    d(f'''
        LEGACY_TOKEN = "{SECRET_3}"


        def run_job(job):
            try:
                job.execute()
            except:
                pass
            return job.status
    '''),
    d(f'''
        LEGACY_TOKEN = "{SECRET_3}"


        def run_job(job):
            job.started = True
            try:
                job.execute()
            except:
                pass
            return job.status
    '''),
)])

# ------------------------------------------------------------------------ code injection
case("14_eval_calculator", "Calculator endpoint evals user-provided expressions.", [(
    "api/calculator.py", None, d('''
        from fastapi import APIRouter

        router = APIRouter()


        @router.get("/calc")
        def calc(expr: str) -> dict:
            result = eval(expr)  #!BUG:code-injection
            return {"expr": expr, "result": result}
    ''')),
])

case("15_exec_plugins", "Plugin loader exec()s downloaded code; model.eval()/literal_eval are fine.", [(
    "plugins/loader.py", None, d('''
        import ast


        def load_plugin(source: str, namespace: dict) -> dict:
            exec(source, namespace)  #!BUG:code-injection
            return namespace


        def load_defaults(raw: str) -> dict:
            return ast.literal_eval(raw)


        def prepare(model):
            model.eval()
            return model
    ''')),
])

# --------------------------------------------------------------------- command injection
case("16_shell_true_backup", "Backup job interpolates paths into a shell command.", [(
    "ops/backup.py", None, d('''
        import subprocess
        from pathlib import Path


        def backup(src: Path, dest: Path) -> None:
            subprocess.run(f"tar czf {dest} {src}", shell=True, check=True)  #!BUG:command-injection
    ''')),
])

case("17_os_system_ping", "Health check shells out with os.system; list-form subprocess is fine.", [(
    "ops/health.py", None, d('''
        import os
        import subprocess


        def host_up(host: str) -> bool:
            return os.system("ping -c 1 -W 1 " + host) == 0  #!BUG:command-injection


        def disk_usage() -> str:
            return subprocess.run(["df", "-h"], capture_output=True, text=True, check=True).stdout
    ''')),
])

# --------------------------------------------------------------------------- reliability
case("18_httpx_timeout_none", "Webhook notifier disables the httpx timeout; requests call has one.", [(
    "notify/webhooks.py", None, d('''
        import httpx
        import requests


        def notify(url: str, event: dict) -> int:
            resp = httpx.post(url, json=event, timeout=None)  #!BUG:reliability
            return resp.status_code


        def ping(url: str) -> bool:
            return requests.get(url, timeout=5).ok
    ''')),
])

case("19_session_no_timeout", "requests.Session().get without timeout (hard case).", [(
    "clients/catalog.py", None, d('''
        import requests


        class CatalogClient:
            def __init__(self, base_url: str):
                self.base_url = base_url
                self.session = requests.Session()

            def product(self, sku: str) -> dict:
                resp = self.session.get(f"{self.base_url}/products/{sku}")  #!BUG:reliability
                resp.raise_for_status()
                return resp.json()
    ''')),
])

case("26_from_import_post", "`from requests import post` call without timeout.", [(
    "clients/audit.py", None, d('''
        from requests import post

        AUDIT_URL = "https://audit.internal.example/events"


        def record(event: dict) -> None:
            post(AUDIT_URL, json=event)  #!BUG:reliability
    ''')),
])

# ---------------------------------------------------------------------------- complexity
case("20_complex_pricing", "New pricing function with a deep if/elif tree.", [(
    "pricing/engine.py", None, d('''
        def price(order: dict) -> float:  #!BUG:complexity
            total = 0.0
            for line in order["lines"]:
                if line["qty"] <= 0:
                    continue
                unit = line["unit_price"]
                if line.get("promo") == "BOGO" and line["qty"] >= 2:
                    unit *= 0.5
                elif line.get("promo") == "TEN" or line.get("promo") == "TENOFF":
                    unit *= 0.9
                elif line.get("promo") == "VIP" and order.get("tier") == "gold":
                    unit *= 0.8
                total += unit * line["qty"]
            if order.get("country") == "DE":
                total *= 1.19
            elif order.get("country") == "FR":
                total *= 1.20
            elif order.get("country") in ("US", "CA"):
                total *= 1.0
            if total > 1000 and not order.get("b2b"):
                total -= 25
            return round(total, 2)
    ''')),
])

PARSER_BEFORE = d('''
    def parse_record(rec: dict) -> dict:
        out = {}
        if "id" in rec:
            out["id"] = int(rec["id"])
        if rec.get("type") == "a":
            out["kind"] = "alpha"
        elif rec.get("type") == "b":
            out["kind"] = "beta"
        elif rec.get("type") == "c":
            out["kind"] = "gamma"
        for tag in rec.get("tags", []):
            if tag.startswith("x-"):
                continue
            out.setdefault("tags", []).append(tag)
        if rec.get("active") and rec.get("verified"):
            out["status"] = "ok"
        return out
''')
case("27_complexity_grows", "Existing function crosses the complexity budget; def line not in the hunk.", [(
    "ingest/records.py", PARSER_BEFORE, PARSER_BEFORE.replace(
        '    if rec.get("active") and rec.get("verified"):\n',
        '    if rec.get("priority") == "high" or rec.get("sla"):  #!BUG:complexity\n'
        '        out["priority"] = 1\n'
        '    if rec.get("active") and rec.get("verified"):\n',
    ),
)])

case("21_docs_refactor", "Clean: rename + docstrings only.", [(
    "utils/text.py",
    d('''
        def norm(s):
            return " ".join(s.split()).lower()
    '''),
    d('''
        def normalize_whitespace(text: str) -> str:
            """Collapse runs of whitespace and lowercase the result."""
            return " ".join(text.split()).lower()
    '''),
)])

# ------------------------------------------------------------------------ multi-file / hard
HANDLER_BEFORE = d('''
    from fastapi import APIRouter

    from .db import get_conn

    router = APIRouter()


    @router.get("/health")
    def health() -> dict:
        return {"ok": True}
''')
case("24_multi_file_service", "Two files: handler with bare except + SQL, util with mutable default.", [
    ("svc/handlers.py", HANDLER_BEFORE, HANDLER_BEFORE + d('''


        @router.get("/invoices/{customer}")
        def invoices(customer: str) -> dict:
            conn = get_conn()
            try:
                rows = conn.execute("SELECT * FROM invoices WHERE customer = '" + customer + "'").fetchall()  #!BUG:sql-injection
            except:  #!BUG:error-handling
                rows = []
            return {"customer": customer, "invoices": rows}
    ''')),
    ("svc/util.py", None, d('''
        def paginate(rows: list, page: int = 1, seen: set = set()) -> list:  #!BUG:bug-risk
            fresh = [r for r in rows if r not in seen]
            seen.update(fresh)
            return fresh[(page - 1) * 20: page * 20]
    ''')),
])

DEPLOY_BEFORE = d('''
    import subprocess


    def deploy(env: str, version: str, dry_run: bool = False) -> None:
        steps = ["build", "push", "migrate"]
        for step in steps:
            if dry_run:
                print("would run", step)
            else:
                if step == "migrate":
                    subprocess.run(["alembic", "upgrade", "head"], check=True)
                else:
                    subprocess.run(["make", step, f"VERSION={version}"], check=True)
        print("deployed", env)
''')
case("25_partial_hunk_else", "Changes deep inside an else-branch (hunk starts mid-block).", [(
    "ops/deploy.py", DEPLOY_BEFORE, DEPLOY_BEFORE.replace(
        '                subprocess.run(["make", step, f"VERSION={version}"], check=True)\n',
        '                hook = eval(f"{step}_hook")  #!BUG:code-injection\n'
        '                subprocess.run(f"make {step} VERSION={version}", shell=True)  #!BUG:command-injection\n'
        '                hook()\n',
    ),
)])

def build() -> None:
    cases_dir, repo_dir = OUT / "cases", OUT / "repo"
    for p in (cases_dir, repo_dir):
        p.mkdir(parents=True, exist_ok=True)
    manifest = []
    for c in sorted(CASES, key=lambda c: c["id"]):
        diff_parts: list[str] = []
        labels: list[dict] = []
        for path, before, after in c["files"]:
            assert before != after, f"{c['id']}:{path} has no change (bad replace?)"
            clean_lines = []
            for i, line in enumerate(after.splitlines(), start=1):
                m = MARK.search(line)
                if m:
                    labels.append({"file": path, "line": i, "category": m.group(1)})
                    line = MARK.sub("", line)
                clean_lines.append(line)
            after_clean = "\n".join(clean_lines) + "\n"
            target = repo_dir / c["id"] / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(after_clean)
            before_lines = before.splitlines() if before else []
            header = [f"diff --git a/{path} b/{path}"]
            if before is None:
                header += ["new file mode 100644", "--- /dev/null"]
            else:
                header += ["--- a/" + path]
            header += ["+++ b/" + path]
            body = list(difflib.unified_diff(before_lines, after_clean.splitlines(), n=3, lineterm=""))[2:]
            diff_parts.append("\n".join(header + body))
        patch_path = cases_dir / f"{c['id']}.patch"
        patch_path.write_text("\n".join(diff_parts) + "\n")
        manifest.append({"id": c["id"], "description": c["description"],
                         "patch": f"cases/{c['id']}.patch", "bugs": labels})
    (OUT / "labels.json").write_text(json.dumps({"version": 1, "cases": manifest}, indent=2) + "\n")
    n_bugs = sum(len(m["bugs"]) for m in manifest)
    print(f"wrote {len(manifest)} cases with {n_bugs} labelled bugs to {OUT}")


if __name__ == "__main__":
    build()
