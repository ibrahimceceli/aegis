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


# --- atlanan bloklar / pencere bütçesi (sahte sayaç: kelime sayısı) ---
# _file'daki bir fonksiyon bloğu 27 kelime, parça başlığı 9 kelime: blok başına 36.

def _two_changed_funcs(n_funcs, first, second):
    f = _file("a.py", n_funcs, first)
    f["changed_ranges"] += _file("a.py", n_funcs, second)["changed_ranges"]
    return f


def _long_func(name, n):
    # her satır ~100 kelime: en küçük pencere (±5 satır) bile birkaç yüz kelime
    return [f"def {name}(x):"] + ["    v = " + " + ".join(["1"] * 50) for _ in range(n)] + ["    return x"]


def test_skipped_block_is_reported_as_partial():
    f = _two_changed_funcs(50, 10, 30)
    sel = P.select_context_detailed([f], budget=50, count=words)  # tek blok sığar, iki blok sığmaz
    assert sel.strategy == "partial"
    assert len(sel.excerpts) == 1 and "def f10(x):" in sel.excerpts[0].text
    assert len(sel.skipped) == 1
    sk = sel.skipped[0]
    a, b = f["changed_ranges"][1]
    assert sk.reason == "budget" and sk.path == "a.py" and sk.start <= a <= sk.end
    assert sel.uncovered == [("a.py", a, b)]
    # geriye uyumlu arayüz aynı stratejiyi döner
    assert P.select_context([f], 50, words) == ("partial", sel.excerpts)


def test_all_blocks_fit_stays_enclosing_functions():
    f = _two_changed_funcs(50, 10, 30)
    sel = P.select_context_detailed([f], budget=80, count=words)
    assert sel.strategy == "enclosing_functions"
    assert len(sel.excerpts) == 2
    assert sel.skipped == [] and sel.uncovered == []


def test_window_mid_uses_blocks_own_changed_range():
    # ilk blok penceresi bile sığmaz (atlanır); ikinci, büyük fonksiyonun penceresi
    # dosyanın ilk değişen aralığına değil kendi değişen satırına (1500) ortalanmalı.
    first = _long_func("wide", 20)
    big = ["def big(x):"] + [f"    v{i} = {i}" for i in range(2000)] + ["    return x"]
    lines = first + [""] * 5 + big
    big_start = len(first) + 6
    change = big_start + 1000
    f = {"path": "b.py", "content": "\n".join(lines), "changed_ranges": [[10, 10], [change, change]]}
    sel = P.select_context_detailed([f], budget=300, count=words)
    assert sel.strategy == "truncated_partial"
    assert len(sel.excerpts) == 1
    x = sel.excerpts[0]
    assert x.start <= change <= x.end and x.start > big_start
    assert [s.reason for s in sel.skipped] == ["window_over_budget"]
    assert sel.uncovered == [("b.py", 10, 10)]


def test_window_over_budget_is_not_added():
    f = {"path": "c.py", "content": "\n".join(_long_func("big", 500)), "changed_ranges": [[250, 250]]}
    sel = P.select_context_detailed([f], budget=100, count=words)
    assert sel.strategy == "over_budget"
    assert sel.excerpts == []
    assert [s.reason for s in sel.skipped] == ["window_over_budget"]
    assert sel.uncovered == [("c.py", 250, 250)]
    assert P.select_context([f], 100, words) == ("over_budget", [])


def test_truncated_then_skipped_is_truncated_partial():
    big = ["def big(x):"] + [f"    v{i} = {i}" for i in range(2000)] + ["    return x"]
    small = ["def small(x):"] + [f"    w{i} = {i}" for i in range(30)] + ["    return x"]
    lines = big + [""] * 5 + small
    small_line = len(big) + 5 + 2
    f = {"path": "d.py", "content": "\n".join(lines), "changed_ranges": [[1000, 1000], [small_line, small_line]]}
    sel = P.select_context_detailed([f], budget=300, count=words)
    assert sel.strategy == "truncated_partial"
    assert len(sel.excerpts) == 1 and sel.excerpts[0].start <= 1000 <= sel.excerpts[0].end
    assert sum(words(x.text) for x in sel.excerpts) <= 300
    assert [s.reason for s in sel.skipped] == ["budget"]
    assert sel.uncovered == [("d.py", small_line, small_line)]
