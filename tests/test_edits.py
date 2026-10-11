import shutil
import subprocess

import pytest

from aegis.edits import apply_edits, parse_edits

SRC = """import os


def read(base, name):
    path = os.path.join(base, name)
    return open(path).read()


def other():
    return 1
"""

GOOD = """Some chatter the model should not have written.
### FILE: app/files.py
<<<<<<< SEARCH
    path = os.path.join(base, name)
    return open(path).read()
=======
    path = os.path.realpath(os.path.join(base, name))
    if not path.startswith(os.path.realpath(base) + os.sep):
        raise ValueError("path traversal")
    return open(path).read()
>>>>>>> REPLACE
"""


def test_parse_ignores_chatter():
    edits = parse_edits(GOOD)
    assert len(edits) == 1
    assert edits[0].path == "app/files.py"
    assert "realpath" in edits[0].replace


def test_parse_incomplete_block_dropped():
    broken = "### FILE: a.py\n<<<<<<< SEARCH\nfoo\n=======\nbar\n"  # REPLACE yok
    assert parse_edits(broken) == []


def test_apply_ok_produces_diff():
    res = apply_edits({"app/files.py": SRC}, parse_edits(GOOD))
    assert res.ok
    assert res.diff.startswith("--- a/app/files.py\n+++ b/app/files.py\n")
    assert "+    if not path.startswith" in res.diff


def test_search_not_found_is_error():
    bad = GOOD.replace("os.path.join(base, name)\n    return", "os.path.join(base, XXX)\n    return", 1)
    res = apply_edits({"app/files.py": SRC}, parse_edits(bad))
    assert not res.ok
    assert "bulunamadi" in res.errors[0]


def test_ambiguous_search_is_error():
    src = "x = 1\nx = 1\n"
    edits = parse_edits("### FILE: a.py\n<<<<<<< SEARCH\nx = 1\n=======\nx = 2\n>>>>>>> REPLACE\n")
    res = apply_edits({"a.py": src}, edits)
    assert not res.ok and "belirsiz" in res.errors[0]


def test_unknown_file_is_error():
    res = apply_edits({"a.py": "x\n"}, parse_edits(GOOD))
    assert not res.ok and "baglamda yok" in res.errors[0]


def test_trailing_whitespace_tolerated():
    src = "def f():   \n    return 1\n"
    edits = parse_edits(
        "### FILE: a.py\n<<<<<<< SEARCH\ndef f():\n    return 1\n=======\ndef f():\n    return 2\n>>>>>>> REPLACE\n"
    )
    res = apply_edits({"a.py": src}, edits)
    assert res.ok and "+    return 2" in res.diff


@pytest.mark.skipif(shutil.which("git") is None, reason="git yok")
@pytest.mark.parametrize("trailing_newline", [True, False])
def test_diff_applies_with_git(tmp_path, trailing_newline):
    """Üretilen diff, harness'in kullandığı `git apply` ile gerçekten uygulanmalı."""
    src = SRC if trailing_newline else SRC.rstrip("\n")
    (tmp_path / "app").mkdir()
    target = tmp_path / "app" / "files.py"
    target.write_bytes(src.encode())
    res = apply_edits({"app/files.py": src}, parse_edits(GOOD))
    assert res.ok
    patch = tmp_path / "p.diff"
    patch.write_bytes(res.diff.encode())
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    r = subprocess.run(["git", "apply", "--check", "p.diff"], cwd=tmp_path, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    subprocess.run(["git", "apply", "p.diff"], cwd=tmp_path, check=True)
    assert "path traversal" in target.read_text()
