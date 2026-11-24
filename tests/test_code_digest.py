"""aegis/code_digest.py: konteyner kod ozetinin belirlenimi ve duyarliligi (Is 8 denetim (B))."""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from aegis import code_digest as cd

ROOT = Path(__file__).resolve().parents[1]


def _make_root(tmp_path: Path) -> Path:
    root = tmp_path / "root"
    (root / "aegis" / "sub").mkdir(parents=True)
    (root / "aegis" / "__init__.py").write_bytes(b"")
    (root / "aegis" / "a.py").write_bytes(b"A = 1\n")
    (root / "aegis" / "sub" / "b.py").write_bytes(b"B = 2\n")
    (root / "scripts").mkdir()
    for rel in cd.CALLED_SCRIPTS:
        (root / rel).write_bytes(f"# {rel}\n".encode())
    (root / cd.RUN_MVP_EVAL_REL).write_bytes(b"#!/usr/bin/env bash\n")
    return root


def test_code_files_scope_recursive_sorted_and_skips_pycache(tmp_path: Path):
    root = _make_root(tmp_path)
    (root / "aegis" / "__pycache__").mkdir()
    (root / "aegis" / "__pycache__" / "x.py").write_bytes(b"cache\n")
    (root / "aegis" / "notes.txt").write_bytes(b"not code\n")
    files = cd.code_files(root)
    assert files == sorted(
        ["aegis/__init__.py", "aegis/a.py", "aegis/sub/b.py", *cd.CALLED_SCRIPTS]
    )


def test_digest_deterministic_and_sensitive_to_content_and_new_files(tmp_path: Path):
    root = _make_root(tmp_path)
    d0 = cd.aegis_code_sha256(root)
    assert d0 == cd.aegis_code_sha256(root)
    assert len(d0) == 64

    # __pycache__ ozeti degistirmez
    (root / "aegis" / "__pycache__").mkdir()
    (root / "aegis" / "__pycache__" / "a.cpython-312.py").write_bytes(b"x\n")
    assert cd.aegis_code_sha256(root) == d0

    # Alt paketteki icerik degisikligi ozeti degistirir
    (root / "aegis" / "sub" / "b.py").write_bytes(b"B = 3\n")
    d1 = cd.aegis_code_sha256(root)
    assert d1 != d0

    # Yeni dosya ozeti degistirir
    (root / "aegis" / "c.py").write_bytes(b"")
    d2 = cd.aegis_code_sha256(root)
    assert d2 not in (d0, d1)

    # Cagrilan betik degisikligi ozeti degistirir
    (root / cd.CALLED_SCRIPTS[0]).write_bytes(b"# degisti\n")
    assert cd.aegis_code_sha256(root) != d2

    # Yeniden adlandirma (ayni icerik) ozeti degistirir: yol da ozete girer
    d3 = cd.aegis_code_sha256(root)
    (root / "aegis" / "c.py").rename(root / "aegis" / "d.py")
    assert cd.aegis_code_sha256(root) != d3


def test_run_mvp_eval_sha256_is_plain_file_sha(tmp_path: Path):
    root = _make_root(tmp_path)
    expected = hashlib.sha256((root / cd.RUN_MVP_EVAL_REL).read_bytes()).hexdigest()
    assert cd.run_mvp_eval_sha256(root) == expected


def test_missing_inputs_raise(tmp_path: Path):
    root = _make_root(tmp_path)
    (root / cd.CALLED_SCRIPTS[1]).unlink()
    with pytest.raises(cd.CodeDigestError, match="bulunamadi"):
        cd.aegis_code_sha256(root)

    empty = tmp_path / "empty"
    (empty / "aegis").mkdir(parents=True)
    with pytest.raises(cd.CodeDigestError, match=r"\.py dosyasi yok"):
        cd.code_files(empty)
    with pytest.raises(cd.CodeDigestError, match="paket dizini"):
        cd.code_files(tmp_path / "yok")
    with pytest.raises(cd.CodeDigestError, match="bulunamadi"):
        cd.run_mvp_eval_sha256(empty)


def test_symlink_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = _make_root(tmp_path)
    target = root / "aegis" / "a.py"
    orig = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda self: True if self == target else orig(self))
    with pytest.raises(cd.CodeDigestError, match="sembolik bag"):
        cd.aegis_code_sha256(root)


def test_script_mode_matches_function_and_reports_errors(tmp_path: Path):
    """Betigin konteynerde yaptigi gibi `python -I code_digest.py <kok>` (aegis importu yok)."""
    root = _make_root(tmp_path)
    script = tmp_path / "code_digest.py"
    shutil.copyfile(ROOT / "aegis" / "code_digest.py", script)
    r = subprocess.run(
        [sys.executable, "-I", str(script), str(root)],
        capture_output=True, text=True, timeout=30,
    )
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == cd.aegis_code_sha256(root)

    r_bad = subprocess.run(
        [sys.executable, "-I", str(script), str(tmp_path / "yok")],
        capture_output=True, text=True, timeout=30,
    )
    assert r_bad.returncode == 2 and r_bad.stdout == "" and "HATA" in r_bad.stderr

    r_usage = subprocess.run(
        [sys.executable, "-I", str(script)], capture_output=True, text=True, timeout=30,
    )
    assert r_usage.returncode == 2 and "Kullanim" in r_usage.stderr


def test_called_scripts_cover_everything_run_mvp_eval_runs_in_repo():
    """run_mvp_eval.sh'in AEGIS kokunden calistirdigi ve bunlarin importlib ile yukledigi
    her `scripts/*.py` ozete girer; yeni bir betik eklenip CALLED_SCRIPTS unutulursa test duser."""
    sh = (ROOT / cd.RUN_MVP_EVAL_REL).read_text(encoding="utf-8")
    run_by_sh = set(re.findall(r'\$AEGIS_ROOT/(scripts/[A-Za-z0-9_]+\.py)', sh))
    assert run_by_sh, "run_mvp_eval.sh icinde $AEGIS_ROOT/scripts/*.py cagrisi bulunamadi"
    loaded: set[str] = set()
    for rel in run_by_sh:
        src = (ROOT / rel).read_text(encoding="utf-8")
        loaded.update(
            f"scripts/{name}"
            for name in re.findall(
                r'spec_from_file_location\(\s*"[^"]+",\s*ROOT\s*/\s*"scripts"\s*/\s*"([A-Za-z0-9_]+\.py)"',
                src,
            )
        )
    assert "scripts/run_variant_gate.py" in loaded
    assert run_by_sh | loaded <= set(cd.CALLED_SCRIPTS)

    files = cd.code_files(ROOT)
    assert "aegis/code_digest.py" in files and "aegis/pipeline.py" in files
    assert set(cd.CALLED_SCRIPTS) <= set(files)


def test_symlinked_subdir_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = _make_root(tmp_path)
    target = root / "aegis" / "sub"
    orig = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda self: True if self == target else orig(self))
    with pytest.raises(cd.CodeDigestError, match="sembolik bag dizin"):
        cd.code_files(root)


def test_control_char_path_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    root = _make_root(tmp_path)
    pkg = str(root / "aegis")
    monkeypatch.setattr(cd.os, "walk", lambda *a, **k: iter([(pkg, [], ["a.py", "x\ny.py"])]))
    with pytest.raises(cd.CodeDigestError, match="kontrol karakterli"):
        cd.code_files(root)
