from conftest import new_file_diff

from prsentinel.analyzers import analyze_file, cyclomatic_complexity
from prsentinel.diff import parse_diff
from prsentinel.secrets import scan_line, shannon_entropy
from prsentinel.source import load_file


def findings_for(code: str, path: str = "m.py"):
    patch = parse_diff(new_file_diff(path, code))[0]
    return analyze_file(load_file(patch))


def cats(code: str, path: str = "m.py") -> set[str]:
    return {f.category for f in findings_for(code, path)}


def test_each_rule_fires_on_planted_bug():
    code = (
        "import requests, subprocess\n"
        "def f(x, acc=[]):\n"
        "    try:\n"
        "        requests.get(x)\n"
        "    except:\n"
        "        pass\n"
        "    cur.execute(f\"SELECT * FROM t WHERE id = {x}\")\n"
        "    eval(x)\n"
        "    subprocess.run(f\"ls {x}\", shell=True)\n"
    )
    assert cats(code) == {"bug-risk", "reliability", "error-handling", "sql-injection",
                          "code-injection", "command-injection"}


def test_safe_equivalents_are_quiet():
    code = (
        "import requests, subprocess, ast\n"
        "def f(x, acc=None):\n"
        "    try:\n"
        "        requests.get(x, timeout=5)\n"
        "    except ValueError:\n"
        "        raise\n"
        "    cur.execute(\"SELECT * FROM t WHERE id = %s\", (x,))\n"
        "    ast.literal_eval(x)\n"
        "    model.eval()\n"
        "    subprocess.run([\"ls\", x])\n"
        "    log.info(f\"selected {x} from cache\")\n"
    )
    assert findings_for(code) == []


def test_sql_taint_through_variable_raises_confidence():
    code = "def q(db, name):\n    sql = \"DELETE FROM users WHERE name = '%s'\" % name\n    db.execute(sql)\n"
    (f,) = findings_for(code)
    assert f.category == "sql-injection" and f.line == 2 and f.confidence >= 0.9


def test_httpx_default_timeout_ok_but_none_flagged():
    assert cats("import httpx\nhttpx.get(u)\n") == set()
    assert cats("import httpx\nhttpx.get(u, timeout=None)\n") == {"reliability"}


def test_complexity_threshold():
    branches = "\n".join(f"    if x == {i}:\n        return {i}" for i in range(12))
    code = f"def big(x):\n{branches}\n    return -1\n"
    f = [f for f in findings_for(code) if f.category == "complexity"]
    assert f and f[0].line == 1 and "13" in f[0].message
    import ast
    assert cyclomatic_complexity(ast.parse("def g(a, b):\n    return a and b\n").body[0]) == 2


def test_secrets_provider_patterns_and_entropy():
    # Assemble token-shaped strings at runtime so the repo never contains them literally.
    aws = "AKIA" + "Q7XK2M4N9P3R5T8V"
    gh = "ghp" + "_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    assert scan_line(f'key = "{aws}"').kind == "AWS access key id"
    assert scan_line(f"TOKEN={gh}").kind == "GitHub token"
    assert scan_line('API_KEY = "f8Kq2Zr7Lm4Xw9Pv3Ns6Td1Yb5"') is not None
    assert scan_line('API_KEY = "changeme"') is None
    assert scan_line('password = os.environ["PW"]') is None
    assert shannon_entropy("aaaa") == 0.0 and shannon_entropy("abcd") == 2.0
    assert cats('client_secret: "f8Kq2Zr7Lm4Xw9Pv3Ns6Td1Yb5"\n', path="cfg.yaml") == {"hardcoded-secret"}


def test_only_added_lines_are_reported():
    diff = """--- a/j.py
+++ b/j.py
@@ -1,5 +1,6 @@
 def run(job):
+    job.started = True
     try:
         job.execute()
     except:
         pass
"""
    patch = parse_diff(diff)[0]
    assert analyze_file(load_file(patch)) == []


def test_partial_hunk_inside_else_is_repaired():
    diff = """--- a/d.py
+++ b/d.py
@@ -10,4 +10,5 @@
             if step == "migrate":
                 run_migrations()
             else:
+                hook = eval(name)
                 subprocess.run(cmd, shell=True)
"""
    lf = load_file(parse_diff(diff)[0])
    assert lf.mode in ("reconstructed", "per-hunk")
    assert {(f.line, f.category) for f in analyze_file(lf)} == {(13, "code-injection")}
