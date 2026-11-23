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


# --- Istem ayraci sizintisi toleransi (2026-11-23 karari) ---

def test_lines_suffix_in_file_header_is_stripped():
    text = GOOD.replace("### FILE: app/files.py", "### FILE: app/files.py (lines 4-6)")
    edits = parse_edits(text)
    assert len(edits) == 1
    assert edits[0].path == "app/files.py"
    assert edits[0].delimiter_fixed is True
    assert apply_edits({"app/files.py": SRC}, edits).ok


def test_lines_suffix_with_backticks_and_spaces():
    text = GOOD.replace("### FILE: app/files.py", "### FILE: `app/files.py` (lines 4 - 6)  ")
    assert parse_edits(text)[0].path == "app/files.py"


def test_trailing_end_delimiter_in_search_is_stripped():
    text = GOOD.replace("    return open(path).read()\n=======",
                        "    return open(path).read()\n--- END ---\n=======", 1)
    edits = parse_edits(text)
    assert edits[0].search.splitlines()[-1] == "    return open(path).read()"
    assert edits[0].delimiter_fixed is True
    assert apply_edits({"app/files.py": SRC}, edits).ok


def test_leading_file_delimiter_in_search_and_trailing_in_replace_stripped():
    text = GOOD.replace("<<<<<<< SEARCH\n",
                        "<<<<<<< SEARCH\n--- FILE: app/files.py (lines 4-6) ---\n", 1)
    text = text.replace("    return open(path).read()\n>>>>>>> REPLACE",
                        "    return open(path).read()\n--- END ---\n>>>>>>> REPLACE", 1)
    e = parse_edits(text)[0]
    assert not e.search.startswith("---")
    assert "--- END ---" not in e.replace
    res = apply_edits({"app/files.py": SRC}, [e])
    assert res.ok and "--- END ---" not in res.diff


def test_delimiter_in_middle_of_block_is_kept():
    text = GOOD.replace("    path = os.path.join(base, name)\n    return open(path).read()\n=======",
                        "    path = os.path.join(base, name)\n--- END ---\n    return open(path).read()\n=======", 1)
    e = parse_edits(text)[0]
    assert "--- END ---" in e.search
    assert e.delimiter_fixed is False
    assert not apply_edits({"app/files.py": SRC}, [e]).ok


def test_clean_response_not_marked_fixed():
    assert all(not e.delimiter_fixed for e in parse_edits(GOOD))


def test_header_that_is_only_lines_suffix_keeps_raw_path():
    text = GOOD.replace("### FILE: app/files.py", "### FILE: (lines 4-6)")
    e = parse_edits(text)[0]
    assert e.path == "(lines 4-6)"
    assert e.delimiter_fixed is False


def test_multiple_edge_delimiters_and_blank_lines_stripped():
    text = GOOD.replace(
        "<<<<<<< SEARCH\n",
        "<<<<<<< SEARCH\n--- FILE: app/files.py (lines 4-6) ---\n\n", 1,
    ).replace(
        "    return open(path).read()\n=======",
        "    return open(path).read()\n\n--- END ---\n--- END ---\n=======", 1,
    )
    e = parse_edits(text)[0]
    assert e.search == "    path = os.path.join(base, name)\n    return open(path).read()"
    assert e.delimiter_fixed is True
    assert apply_edits({"app/files.py": SRC}, [e]).ok


def test_edge_stripped_but_middle_delimiter_kept():
    text = GOOD.replace(
        "    path = os.path.join(base, name)\n    return open(path).read()\n=======",
        "--- END ---\n    path = os.path.join(base, name)\n--- END ---\n"
        "    return open(path).read()\n--- END ---\n=======", 1,
    )
    e = parse_edits(text)[0]
    assert e.search == (
        "    path = os.path.join(base, name)\n--- END ---\n    return open(path).read()"
    )
    res = apply_edits({"app/files.py": SRC}, [e])
    assert not res.ok and "bulunamadi" in res.errors[0]


def test_replace_made_only_of_delimiters_is_not_turned_into_deletion():
    text = (
        "### FILE: app/files.py\n<<<<<<< SEARCH\ndef other():\n    return 1\n"
        "=======\n--- END ---\n>>>>>>> REPLACE\n"
    )
    e = parse_edits(text)[0]
    # Tolerans uygulanmaz: REPLACE bos bir silmeye donusmez, oldugu gibi kalir.
    assert e.replace == "--- END ---"
    assert e.delimiter_fixed is False


def test_search_made_only_of_delimiters_is_kept_and_fails_closed():
    text = "### FILE: app/files.py\n<<<<<<< SEARCH\n--- END ---\n=======\nx = 1\n>>>>>>> REPLACE\n"
    e = parse_edits(text)[0]
    assert e.search == "--- END ---" and e.delimiter_fixed is False
    assert not apply_edits({"app/files.py": SRC}, [e]).ok


def test_crlf_response_with_leaks():
    text = (GOOD.replace("### FILE: app/files.py", "### FILE: app/files.py (lines 4-6)")
            .replace("    return open(path).read()\n=======",
                     "    return open(path).read()\n--- END ---\n=======", 1)
            .replace("\n", "\r\n"))
    e = parse_edits(text)[0]
    assert e.path == "app/files.py" and e.delimiter_fixed is True
    assert apply_edits({"app/files.py": SRC}, [e]).ok


def test_path_fixed_flag_resets_on_next_header():
    text = (
        "### FILE: a.py (lines 1-2)\n<<<<<<< SEARCH\nx = 1\n=======\nx = 2\n>>>>>>> REPLACE\n"
        "### FILE: a.py (lines 1-2)\n<<<<<<< SEARCH\ny = 1\n=======\ny = 2\n>>>>>>> REPLACE\n"
        "### FILE: b.py\n<<<<<<< SEARCH\nz = 1\n=======\nz = 2\n>>>>>>> REPLACE\n"
    )
    flags = [(e.path, e.delimiter_fixed) for e in parse_edits(text)]
    assert flags == [("a.py", True), ("a.py", True), ("b.py", False)]


def test_malformed_lines_suffix_not_stripped():
    for hdr in ("app/x (lines 1-2).py", "app/files.py (lines 4-)", "app/files.py (line 3)"):
        text = GOOD.replace("### FILE: app/files.py", f"### FILE: {hdr}")
        e = parse_edits(text)[0]
        assert e.path == hdr and e.delimiter_fixed is False


def test_python_comment_that_looks_like_delimiter_is_kept():
    text = GOOD.replace("    return open(path).read()\n=======",
                        "    return open(path).read()\n# --- END ---\n=======", 1)
    e = parse_edits(text)[0]
    assert e.search.endswith("# --- END ---") and e.delimiter_fixed is False
