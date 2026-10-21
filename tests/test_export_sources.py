"""Hafta 5 iş 1: export_sources.py (tmp_path'te sahte workspace, gerçek veri yok)."""
from __future__ import annotations

import builtins
import importlib.util
import json
import os
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

_spec = importlib.util.spec_from_file_location(
    "export_sources", ROOT / "scripts" / "export_sources.py"
)
es = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(es)

# geçersiz UTF-8 bayt (0xff) ve CRLF içeren dosya: errors="replace" örneği
BAD_UTF8 = b"x = 1\r\ns = '\xff'\r\n"


def _write(p: Path, data: bytes) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def _make_ws(root: Path) -> Path:
    ws = root / "workspaces"
    case = ws / "CVE-A"
    (case / "meta.json").parent.mkdir(parents=True)
    (case / "meta.json").write_text("{}", encoding="utf-8")
    v = case / "vulnerable"
    _write(v / "pkg" / "__init__.py", b"")
    _write(v / "pkg" / "core.py", b"def f():\n    return 1\n")
    _write(v / "pkg" / "bad.py", BAD_UTF8)
    _write(v / "pkg" / "noeol.py", b"a = 1\nb = 2")
    _write(v / "setup.py", b"print('s')\n")
    _write(v / "README.md", b"# not python\n")
    _write(v / "tests" / "test_core.py", b"def test(): pass\n")
    _write(v / "tests" / "helpers.py", b"H = 1\n")
    _write(v / "pkg" / "core_test.py", b"T = 1\n")
    _write(v / "conftest.py", b"C = 1\n")
    _write(v / "pkg" / "_vendor" / "six.py", b"V = 1\n")
    _write(v / "third_party" / "lib" / "x.py", b"V = 2\n")
    _write(v / "pkg" / "contest.py", b"N = 1\n")       # test değil
    _write(v / "pkg" / "latest.py", b"N = 2\n")        # test değil
    # atlanması gerekenler
    _write(v / ".git" / "hooks" / "h.py", b"G = 1\n")
    _write(v / "pkg" / "__pycache__" / "core.py", b"P = 1\n")
    _write(v / ".venv" / "lib" / "m.py", b"E = 1\n")
    _write(v / "venv" / "m.py", b"E = 2\n")
    _write(v / "lib" / "site-packages" / "dep" / "m.py", b"E = 3\n")
    _write(v / "myenv" / "pyvenv.cfg", b"home = /usr\n")
    _write(v / "myenv" / "lib" / "m.py", b"E = 4\n")
    # fixed/ asla okunmamalı
    _write(case / "fixed" / "pkg" / "core.py", b"def f():\n    return 2\n")
    _write(case / "fixed" / "pkg" / "only_fixed.py", b"F = 1\n")
    # ikinci örnek: meta.json yok
    _write(ws / "CVE-B" / "vulnerable" / "m.py", b"B = 1\n")
    # üçüncü örnek: .py yok
    (ws / "CVE-C").mkdir()
    (ws / "CVE-C" / "meta.json").write_text("{}", encoding="utf-8")
    _write(ws / "CVE-C" / "vulnerable" / "README", b"x\n")
    return ws


EXPECTED = {
    "conftest.py": (1, 0),
    "pkg/__init__.py": (0, 0),
    "pkg/_vendor/six.py": (0, 1),
    "pkg/bad.py": (0, 0),
    "pkg/contest.py": (0, 0),
    "pkg/core.py": (0, 0),
    "pkg/core_test.py": (1, 0),
    "pkg/latest.py": (0, 0),
    "pkg/noeol.py": (0, 0),
    "setup.py": (0, 0),
    "tests/helpers.py": (1, 0),
    "tests/test_core.py": (1, 0),
    "third_party/lib/x.py": (0, 1),
}


def _coverage(root: Path, ids) -> Path:
    p = root / "cov.tsv"
    p.write_text("cve_id\tcwe\n" + "".join(f"{i}\tCWE-1\n" for i in ids),
                 encoding="utf-8")
    return p


def _run(tmp_path: Path, out_name: str = "src", ids=("CVE-A",)) -> tuple[int, Path]:
    ws = tmp_path / "workspaces"
    if not ws.exists():
        _make_ws(tmp_path)
    out = tmp_path / out_name
    rc = es.main(["--workspace-root", str(ws), "--coverage",
                  str(_coverage(tmp_path, ids)), "--out", str(out)])
    return rc, out


def test_copies_bytes_and_manifest(tmp_path):
    rc, out = _run(tmp_path)
    assert rc == 0
    rows = es.read_manifest(out / "manifest.tsv")
    assert [r["path"] for r in rows] == sorted(EXPECTED)
    v = tmp_path / "workspaces" / "CVE-A" / "vulnerable"
    for r in rows:
        assert r["vuln_id"] == "CVE-A"
        data = (out / "CVE-A" / r["path"]).read_bytes()
        assert data == (v / r["path"]).read_bytes()
        assert r["sha256"] == es.hashlib.sha256(data).hexdigest()
        assert (int(r["is_test"]), int(r["is_vendor"])) == EXPECTED[r["path"]]
    by = {r["path"]: r for r in rows}
    assert by["pkg/core.py"]["n_lines"] == "2"
    assert by["pkg/noeol.py"]["n_lines"] == "2"
    assert by["pkg/__init__.py"]["n_lines"] == "0"
    assert by["pkg/bad.py"]["n_lines"] == "2"
    # CRLF ve geçersiz bayt korunur
    assert (out / "CVE-A" / "pkg" / "bad.py").read_bytes() == BAD_UTF8


def test_skipped_dirs_not_exported(tmp_path):
    _, out = _run(tmp_path)
    got = {p.relative_to(out / "CVE-A").as_posix()
           for p in (out / "CVE-A").rglob("*") if p.is_file()}
    assert got == set(EXPECTED)
    for bad in (".git", "__pycache__", ".venv", "venv", "site-packages", "myenv"):
        assert not any(bad in g.split("/") for g in got)


def test_fixed_dir_never_touched(tmp_path, monkeypatch):
    _make_ws(tmp_path)
    touched: list[str] = []

    def spy(fn):
        def wrapper(*a, **k):
            touched.extend(str(x) for x in a if isinstance(x, (str, Path)))
            return fn(*a, **k)
        return wrapper

    monkeypatch.setattr(builtins, "open", spy(builtins.open))
    monkeypatch.setattr(os, "walk", spy(os.walk))
    monkeypatch.setattr(os, "scandir", spy(os.scandir))
    monkeypatch.setattr(os, "stat", spy(os.stat))
    monkeypatch.setattr(os, "lstat", spy(os.lstat))
    monkeypatch.setattr(shutil, "copyfile", spy(shutil.copyfile))
    for name in ("read_bytes", "read_text", "is_file", "is_dir", "exists",
                 "is_symlink", "stat", "lstat", "iterdir", "glob", "rglob"):
        monkeypatch.setattr(Path, name, spy(getattr(Path, name)))
    rc, out = _run(tmp_path)
    assert rc == 0
    assert touched, "casus hiçbir çağrı yakalamadı"
    fixed = str(tmp_path / "workspaces" / "CVE-A" / "fixed")
    vuln = str(tmp_path / "workspaces" / "CVE-A" / "vulnerable")
    assert any(t.startswith(vuln) for t in touched)
    assert not [t for t in touched if t.startswith(fixed)]
    assert not (out / "CVE-A" / "pkg" / "only_fixed.py").exists()
    assert (out / "CVE-A" / "pkg" / "core.py").read_bytes() == b"def f():\n    return 1\n"


def test_symlinks_not_followed(tmp_path):
    ws = _make_ws(tmp_path)
    v = ws / "CVE-A" / "vulnerable"
    try:
        os.symlink(ws / "CVE-A" / "fixed", v / "linkdir", target_is_directory=True)
        os.symlink(ws / "CVE-A" / "fixed" / "pkg" / "core.py", v / "link.py")
    except (OSError, NotImplementedError):
        pytest.skip("bu ortamda sembolik bağ oluşturulamıyor")
    _, out = _run(tmp_path)
    paths = [r["path"] for r in es.read_manifest(out / "manifest.tsv")]
    assert paths == sorted(EXPECTED)


@pytest.mark.parametrize("rel,t,v", [
    ("tests/a.py", 1, 0), ("pkg/test/a.py", 1, 0), ("Testing/a.py", 1, 0),
    ("test_x.py", 1, 0), ("pkg/x_test.py", 1, 0), ("conftest.py", 1, 0),
    ("pkg/tests.py", 1, 0), ("pkg/testx.py", 0, 0), ("pkg/attest.py", 0, 0),
    ("pkg/protest_test_helpers.py", 0, 0), ("tests.d/a.py", 0, 0),
    ("vendor/a.py", 0, 1), ("pkg/_vendor/a.py", 0, 1), ("Third_Party/a.py", 0, 1),
    ("extern/a.py", 0, 1), ("pkg/vendor.py", 0, 0), ("vendor/tests/a.py", 1, 1),
])
def test_flag_rules(rel, t, v):
    assert (int(es.is_test(rel)), int(es.is_vendor(rel))) == (t, v)


def test_two_runs_identical_manifest(tmp_path):
    _, o1 = _run(tmp_path, "src1")
    _, o2 = _run(tmp_path, "src2")
    m1 = (o1 / "manifest.tsv").read_bytes()
    assert m1 == (o2 / "manifest.tsv").read_bytes()
    assert b"\r" not in m1
    assert m1.startswith(b"vuln_id\tpath\tsha256\tn_lines\tis_test\tis_vendor\n")


def test_missing_workspace_reported(tmp_path, capsys):
    rc, out = _run(tmp_path, ids=("CVE-A", "CVE-B", "CVE-C", "CVE-Z"))
    assert rc == 2
    miss = (out / "missing.tsv").read_bytes().decode("utf-8")
    assert miss == ("vuln_id\treason\n"
                    "CVE-B\tno_meta_json\n"
                    "CVE-C\tno_py_files\n"
                    "CVE-Z\tno_case_dir\n")
    rows = es.read_manifest(out / "manifest.tsv")
    assert {r["vuln_id"] for r in rows} == {"CVE-A"}
    assert "1/4 ornek" in capsys.readouterr().out


def test_missing_file_empty_when_complete(tmp_path):
    rc, out = _run(tmp_path)
    assert rc == 0
    assert (out / "missing.tsv").read_bytes() == b"vuln_id\treason\n"


def test_refuses_existing_case_dir(tmp_path):
    _run(tmp_path)
    with pytest.raises(SystemExit):
        _run(tmp_path)


def test_scope_reads_cve_id_column(tmp_path):
    p = tmp_path / "c.tsv"
    p.write_text("cwe\tcve_id\nX\tCVE-2\nY\tCVE-1\n", encoding="utf-8")
    assert es.read_scope(p) == ["CVE-1", "CVE-2"]
    p.write_text("cve_id\nCVE-1\nCVE-1\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        es.read_scope(p)
    p.write_text("id\nCVE-1\n", encoding="utf-8")
    with pytest.raises(SystemExit):
        es.read_scope(p)


def _export_jsonl(tmp_path: Path, rows) -> Path:
    p = tmp_path / "export.jsonl"
    p.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows),
                 encoding="utf-8")
    return p


def _decoded(p: Path) -> str:
    # export_workspaces.py ile aynı okuma
    return p.read_text(encoding="utf-8", errors="replace")


def test_verify_matches_with_errors_replace(tmp_path, capsys):
    _, out = _run(tmp_path)
    v = tmp_path / "workspaces" / "CVE-A" / "vulnerable"
    bad_text = _decoded(v / "pkg" / "bad.py")
    assert "�" in bad_text and "\r" not in bad_text
    jl = _export_jsonl(tmp_path, [
        {"vuln_id": "CVE-A", "python_version": "3.9", "files": [
            {"path": "pkg/core.py", "content": _decoded(v / "pkg" / "core.py"),
             "changed_ranges": [[2, 2]]},
            {"path": "pkg/bad.py", "content": bad_text, "changed_ranges": []},
        ]},
        # kapsam dışı örnek yok sayılır
        {"vuln_id": "CVE-OTHER", "python_version": "3.9", "files": [
            {"path": "x.py", "content": "zzz", "changed_ranges": []}]},
    ])
    res = es.verify(jl, out)
    assert res["content_total"] == 2 and res["content_bad"] == []
    assert res["sha_total"] == len(EXPECTED) and res["sha_bad"] == []
    assert res["not_in_manifest"] == [] and res["no_export_row"] == []
    assert es.main(["--verify-export", str(jl), "--out", str(out)]) == 0
    assert "eslesen 2/2" in capsys.readouterr().out
    # ham bayt karşılaştırması burada eşleşmezdi
    assert bad_text.encode("utf-8") != (out / "CVE-A" / "pkg" / "bad.py").read_bytes()


def test_verify_catches_mismatches(tmp_path, capsys):
    _, out = _run(tmp_path)
    v = tmp_path / "workspaces" / "CVE-A" / "vulnerable"
    jl = _export_jsonl(tmp_path, [
        {"vuln_id": "CVE-A", "python_version": "3.9", "files": [
            # fixed sürümün içeriği: eşleşmemeli
            {"path": "pkg/core.py", "content": "def f():\n    return 2\n",
             "changed_ranges": []},
            # ham baytın latin-1 çözümü: errors=replace ile aynı değil
            {"path": "pkg/bad.py", "content": BAD_UTF8.decode("latin-1"),
             "changed_ranges": []},
            {"path": "pkg/gone.py", "content": "", "changed_ranges": []},
            {"path": "setup.py", "content": _decoded(v / "setup.py"),
             "changed_ranges": []},
        ]},
    ])
    # diskte bozulma ve manifest dışı dosya
    (out / "CVE-A" / "pkg" / "latest.py").write_bytes(b"N = 3\n")
    (out / "CVE-A" / "pkg" / "extra.py").write_bytes(b"X = 1\n")
    res = es.verify(jl, out)
    assert res["content_total"] == 4
    assert sorted(res["content_bad"]) == [
        ("CVE-A", "pkg/bad.py", "content_differs"),
        ("CVE-A", "pkg/core.py", "content_differs"),
        ("CVE-A", "pkg/gone.py", "missing_in_src"),
    ]
    assert res["sha_bad"] == [("CVE-A", "pkg/latest.py", "sha256_differs")]
    assert res["not_in_manifest"] == [("CVE-A", "pkg/extra.py")]
    assert es.main(["--verify-export", str(jl), "--out", str(out)]) == 1
    text = capsys.readouterr().out
    assert "eslesen 1/4" in text and f"eslesen {len(EXPECTED) - 1}/{len(EXPECTED)}" in text


def test_verify_checks_coverage(tmp_path, capsys):
    _, out = _run(tmp_path)
    v = tmp_path / "workspaces" / "CVE-A" / "vulnerable"
    jl = _export_jsonl(tmp_path, [{"vuln_id": "CVE-A", "files": [
        {"path": "setup.py", "content": _decoded(v / "setup.py")}]}])
    full = _coverage(tmp_path, ("CVE-A",))
    assert es.main(["--verify-export", str(jl), "--out", str(out),
                    "--coverage", str(full)]) == 0
    wide = _coverage(tmp_path, ("CVE-A", "CVE-Z"))
    assert es.verify(jl, out, wide)["not_exported"] == ["CVE-Z"]
    assert es.main(["--verify-export", str(jl), "--out", str(out),
                    "--coverage", str(wide)]) == 1
    assert "CVE-Z" in capsys.readouterr().out


def test_unreadable_dir_raises(tmp_path, monkeypatch):
    _make_ws(tmp_path)
    real_walk = os.walk

    def walk(top, onerror=None, followlinks=False):
        onerror(PermissionError("okunamadi"))
        yield from real_walk(top, followlinks=followlinks)

    monkeypatch.setattr(os, "walk", walk)
    with pytest.raises(PermissionError):
        _run(tmp_path)


def test_verify_reports_missing_export_row(tmp_path):
    _, out = _run(tmp_path)
    jl = _export_jsonl(tmp_path, [])
    res = es.verify(jl, out)
    assert res["no_export_row"] == ["CVE-A"]
    assert es.main(["--verify-export", str(jl), "--out", str(out)]) == 1
