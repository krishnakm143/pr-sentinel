from conftest import new_file_diff

from prsentinel.diff import parse_diff

MODIFY = """diff --git a/app/x.py b/app/x.py
index 111..222 100644
--- a/app/x.py
+++ b/app/x.py
@@ -10,4 +10,5 @@ def handler(req):
     a = 1
-    b = 2
+    b = 3
+    c = 4
     return a
\\ No newline at end of file
diff --git a/old.py b/old.py
deleted file mode 100644
--- a/old.py
+++ /dev/null
@@ -1,2 +0,0 @@
-x = 1
-y = 2
"""


def test_added_line_numbers_and_section_header():
    files = parse_diff(MODIFY)
    assert [f.path for f in files] == ["app/x.py", "old.py"]
    x = files[0]
    assert x.added_lines == {11: "    b = 3", 12: "    c = 4"}
    assert x.hunks[0].section == "def handler(req):"
    assert x.commentable_lines == {10, 11, 12, 13}


def test_deleted_and_new_files():
    files = parse_diff(MODIFY)
    assert files[1].is_deleted and files[1].added_lines == {}
    new = parse_diff(new_file_diff("pkg/new.py", "a = 1\nb = 2\n"))[0]
    assert new.is_new and new.added_lines == {1: "a = 1", 2: "b = 2"}


def test_multiple_hunks_track_offsets():
    diff = """--- a/m.py
+++ b/m.py
@@ -1,2 +1,3 @@
 import os
+import sys
 x = 1
@@ -20,2 +21,2 @@
 def f():
-    return 1
+    return 2
"""
    f = parse_diff(diff)[0]
    assert f.added_lines == {2: "import sys", 22: "    return 2"}
