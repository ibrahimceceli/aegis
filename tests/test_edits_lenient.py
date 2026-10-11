import shutil
import subprocess

import pytest

from aegis.edits import apply_edits, parse_edits

# Dosyada metot 4 boşluk girintili.
SRC = (
    "class A:\n"
    "    def f(self, x):\n"
    "        if x:\n"
    "            return 1\n"
    "        return 2\n"
)


def _blk(search: str, replace: str, path: str = "a.py") -> list:
    return parse_edits(
        f"### FILE: {path}\n<<<<<<< SEARCH\n{search}\n=======\n{replace}\n>>>>>>> REPLACE\n"
    )


def test_model_indents_block_deeper_by_4():
    # Model bloğu +4 fazla girintiyle yazmış (yeni satırlar da aynı kaymayla).
    search = "        def f(self, x):\n            if x:\n                return 1"
    replace = "        def f(self, x):\n            if x and x > 0:\n                return 1"
    res = apply_edits({"a.py": SRC}, _blk(search, replace))
    assert res.ok and res.lenient_edits == 1
    # REPLACE dosya girintisine geri kaydırılmış olmalı (4 boşluk), 8 değil.
    assert "+        if x and x > 0:" in res.diff
    assert "+            if x and x > 0:" not in res.diff


def test_model_dedents_block_by_4():
    search = "def f(self, x):\n    if x:\n        return 1"
    replace = "def f(self, x):\n    if x is not None:\n        return 1"
    res = apply_edits({"a.py": SRC}, _blk(search, replace))
    assert res.ok and res.lenient_edits == 1
    assert "+        if x is not None:" in res.diff


def test_strict_mode_rejects_shifted_block():
    search = "        def f(self, x):\n            if x:\n                return 1"
    res = apply_edits({"a.py": SRC}, _blk(search, "x"), lenient=False)
    assert not res.ok and "bulunamadi" in res.errors[0]


def test_inconsistent_shift_is_rejected():
    # İlk satır +4, ikinci satır +0: sabit kayma yok -> eşleşme reddedilir.
    search = "        def f(self, x):\n        if x:"
    res = apply_edits({"a.py": SRC}, _blk(search, "x"))
    assert not res.ok


def test_exact_match_counts_as_strict():
    search = "    def f(self, x):\n        if x:"
    replace = "    def f(self, x):\n        if x is True:"
    res = apply_edits({"a.py": SRC}, _blk(search, replace))
    assert res.ok and res.lenient_edits == 0


def test_ambiguous_lenient_match_rejected():
    src = "class A:\n    def f(self):\n        pass\n\nclass B:\n    def f(self):\n        pass\n"
    search = "def f(self):\n    pass"  # iki yerde, her ikisi de +4 kaymış
    res = apply_edits({"a.py": src}, _blk(search, "x"))
    assert not res.ok and "belirsiz" in res.errors[0]


@pytest.mark.skipif(shutil.which("git") is None, reason="git yok")
def test_lenient_diff_applies_with_git(tmp_path):
    search = "        def f(self, x):\n            if x:\n                return 1"
    replace = "        def f(self, x):\n            if x and x > 0:\n                return 1"
    res = apply_edits({"a.py": SRC}, _blk(search, replace))
    assert res.ok
    (tmp_path / "a.py").write_bytes(SRC.encode())
    (tmp_path / "p.diff").write_bytes(res.diff.encode())
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "apply", "p.diff"], cwd=tmp_path, check=True)
    out = (tmp_path / "a.py").read_text()
    assert "        if x and x > 0:\n" in out
    compile(out, "a.py", "exec")  # sözdizimi geçerli kalmalı
