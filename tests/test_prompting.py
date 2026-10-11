from aegis import prompting as P


def words(text: str) -> int:
    return len(text.split())


def _file(path, n_funcs, changed_func):
    lines = []
    ranges = []
    for i in range(n_funcs):
        start = len(lines) + 1
        lines += [f"def f{i}(x):"] + [f"    y{j} = x + {j}" for j in range(5)] + ["    return x", ""]
        if i == changed_func:
            ranges.append([start + 2, start + 2])
    return {"path": path, "content": "\n".join(lines), "changed_ranges": ranges}


def test_small_file_uses_whole_files():
    f = _file("a.py", 2, 0)
    strategy, ex = P.select_context([f], budget=10_000, count=words)
    assert strategy == "whole_files"
    assert ex[0].start == 1


def test_large_file_uses_enclosing_function_only():
    f = _file("a.py", 50, 25)
    strategy, ex = P.select_context([f], budget=200, count=words)
    assert strategy == "enclosing_functions"
    assert len(ex) == 1
    assert "def f25(x):" in ex[0].text
    assert "def f24(x):" not in ex[0].text


def test_oversized_function_is_truncated_around_change():
    body = ["def big(x):"] + [f"    v{i} = {i}" for i in range(2000)] + ["    return x"]
    content = "\n".join(body)
    f = {"path": "b.py", "content": content, "changed_ranges": [[1000, 1000]]}
    strategy, ex = P.select_context([f], budget=300, count=words)
    assert strategy == "truncated"
    assert ex[0].start <= 1000 <= ex[0].end
    assert words(ex[0].text) <= 300


def test_no_ranges_and_too_big_gives_empty():
    f = {"path": "c.py", "content": "\n".join(f"x{i} = {i}" for i in range(3000)), "changed_ranges": []}
    strategy, ex = P.select_context([f], budget=100, count=words)
    assert strategy == "empty" and ex == []


def test_prompt_never_mentions_fix_commit_or_variants():
    f = _file("a.py", 1, 0)
    _, ex = P.select_context([f], 10_000, words)
    text = P.SYSTEM_PROMPT + P.build_user_prompt("CVE-1", ["CWE-22"], "path traversal", ex)
    low = text.lower()
    assert "variant" not in low and "fix commit" not in low
    assert "CWE-22" in text
