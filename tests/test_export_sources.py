"""Hafta 5 iş 1: export_sources.py (tmp_path'te sahte workspace ve git deposu,
gerçek veri yok)."""
from __future__ import annotations

import builtins
import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

_spec = importlib.util.spec_from_file_location(
    "export_sources", ROOT / "scripts" / "export_sources.py"
)
es = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(es)

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git yok")

# geçersiz UTF-8 bayt (0xff) ve CRLF içeren dosya: errors="replace" örneği
BAD_UTF8 = b"x = 1\r\ns = '\xff'\r\n"
CORE_VULN = b"def f():\n    return 1\n"
CORE_FIXED = b"def f():\n    return 2\n"
TEST_VULN = b"def test(): pass\n"
TEST_FIXED = b"def test_exploit(): assert False\n"


def _git(repo: Path, *args: str) -> str:
    cp = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com",
         "-c", "commit.gpgsign=false", "-C", str(repo), *args],
        capture_output=True, check=True)
    return cp.stdout.decode().strip()


def _write(p: Path, data: bytes) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def _repo(v: Path, files: dict[str, bytes]) -> str:
    v.mkdir(parents=True, exist_ok=True)
    _git(v, "init", "-q")
    _git(v, "config", "core.autocrlf", "false")
    for rel, data in files.items():
        _write(v / rel, data)
    _git(v, "add", "-A")
    _git(v, "commit", "-q", "-m", "c1")
    return _git(v, "rev-parse", "HEAD")


def _meta(case: Path, ref: str) -> None:
    (case / "meta.json").write_text(json.dumps({
        "vulnerable_ref": ref, "fixed_ref": "deadbeef"}), encoding="utf-8")


TRACKED = {
    "pkg/__init__.py": b"",
    "pkg/core.py": CORE_VULN,
    "pkg/bad.py": BAD_UTF8,
    "pkg/noeol.py": b"a = 1\nb = 2",
    "setup.py": b"print('s')\n",
    "README.md": b"# not python\n",
    "tests/test_core.py": TEST_VULN,
    "tests/helpers.py": b"H = 1\n",
    "pkg/core_test.py": b"T = 1\n",
    "conftest.py": b"C = 1\n",
    "pkg/_vendor/six.py": b"V = 1\n",
    "third_party/lib/x.py": b"V = 2\n",
    "pkg/contest.py": b"N = 1\n",        # test değil
    "pkg/latest.py": b"N = 2\n",         # test değil
    "pkg/çalış dosya.py": b"#!/usr/bin/env python\n",  # 100755, boşluk, Türkçe
    # izlenen ama atlanması gerekenler
    "pkg/__pycache__/core.py": b"P = 1\n",
    "venv/m.py": b"E = 2\n",
    "lib/site-packages/dep/m.py": b"E = 3\n",
    "myenv/pyvenv.cfg": b"home = /usr\n",
    "myenv/lib/m.py": b"E = 4\n",
    "backported_tests/t.py": b"B = 1\n",
}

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
    "pkg/çalış dosya.py": (0, 0),
    "setup.py": (0, 0),
    "tests/helpers.py": (1, 0),
    "tests/test_core.py": (1, 0),
    "third_party/lib/x.py": (0, 1),
}

SKIPPED = [
    ["CVE-A", "backported_tests/t.py", "skip_dir"],
    ["CVE-A", "lib/site-packages/dep/m.py", "skip_dir"],
    ["CVE-A", "link.py", "symlink"],
    ["CVE-A", "myenv/lib/m.py", "venv_dir"],
    ["CVE-A", "pkg/__pycache__/core.py", "skip_dir"],
    ["CVE-A", "sub", "submodule"],
    ["CVE-A", "venv/m.py", "skip_dir"],
]


_TEMPLATE: list[Path] = []


@pytest.fixture(scope="module", autouse=True)
def _ws_template(tmp_path_factory):
    # git depolarını bir kez kur; her test kendi kopyasını alır
    _TEMPLATE[:] = [_build_ws(tmp_path_factory.mktemp("tpl"))]
    yield
    _TEMPLATE.clear()


def _make_ws(root: Path) -> Path:
    ws = root / "workspaces"
    shutil.copytree(_TEMPLATE[0], ws, symlinks=True)
    return ws


def _build_ws(root: Path) -> Path:
    ws = root / "workspaces"
    case = ws / "CVE-A"
    v = case / "vulnerable"
    first = _repo(v, TRACKED)
    # sembolik bağ ve alt modül girdileri (dosya sisteminde bağ oluşturmadan)
    blob = subprocess.run(["git", "-C", str(v), "hash-object", "-w", "--stdin"],
                          input=b"../fixed/pkg/core.py", capture_output=True,
                          check=True).stdout.decode().strip()
    _git(v, "update-index", "--add", "--cacheinfo", f"120000,{blob},link.py")
    _git(v, "update-index", "--add", "--cacheinfo", f"160000,{first},sub")
    _git(v, "update-index", "--chmod=+x", "pkg/çalış dosya.py")
    _git(v, "commit", "-q", "-m", "c2")
    assert _git(v, "ls-tree", "HEAD", "pkg/çalış dosya.py").startswith("100755")
    _meta(case, _git(v, "rev-parse", "HEAD"))
    # Vul4Py'nin çalışma dizinine yaptıkları: hiçbiri dışa aktarılmamalı
    _write(v / "tests" / "test_core.py", TEST_FIXED)                # test overlay
    _write(v / "tests" / "test_new_exploit.py", TEST_FIXED)         # yeni test
    _write(v / "backported_support" / "pkg" / "core.py", CORE_FIXED)
    _write(v / ".venv" / "lib" / "m.py", b"E = 1\n")
    _write(v / "pkg" / "core.py", CORE_FIXED)                       # kirli dosya
    _git(v, "add", "pkg/core.py", "tests/test_new_exploit.py")      # index de kirli
    # fixed/ asla okunmamalı
    _write(case / "fixed" / "pkg" / "core.py", CORE_FIXED)
    _write(case / "fixed" / "pkg" / "only_fixed.py", b"F = 1\n")
    # CVE-B: meta.json yok
    _repo(ws / "CVE-B" / "vulnerable", {"m.py": b"B = 1\n"})
    # CVE-C: .py yok
    _meta(ws / "CVE-C", _repo(ws / "CVE-C" / "vulnerable", {"README": b"x\n"}))
    # CVE-D: git deposu değil
    _write(ws / "CVE-D" / "vulnerable" / "m.py", b"D = 1\n")
    _meta(ws / "CVE-D", "HEAD")
    # CVE-E: HEAD zafiyetli ref değil
    e = ws / "CVE-E" / "vulnerable"
    e_first = _repo(e, {"m.py": b"E = 1\n"})
    _write(e / "m.py", b"E = 2\n")
    _git(e, "commit", "-q", "-am", "c2")
    _meta(ws / "CVE-E", e_first)
    # CVE-F: ref çözülemiyor
    _repo(ws / "CVE-F" / "vulnerable", {"m.py": b"F = 1\n"})
    _meta(ws / "CVE-F", "0" * 40)
    return ws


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


def _tsv_rows(p: Path) -> list[list[str]]:
    lines = p.read_bytes().decode("utf-8").split("\n")
    assert lines[-1] == ""
    return [ln.split("\t") for ln in lines[1:-1]]


def test_exports_head_bytes_and_manifest(tmp_path):
    rc, out = _run(tmp_path)
    assert rc == 0
    rows = es.read_manifest(out / "manifest.tsv")
    assert [r["path"] for r in rows] == sorted(EXPECTED)
    for r in rows:
        assert r["vuln_id"] == "CVE-A"
        data = (out / "CVE-A" / r["path"]).read_bytes()
        assert data == TRACKED[r["path"]]
        assert r["sha256"] == es.hashlib.sha256(data).hexdigest()
        assert (int(r["is_test"]), int(r["is_vendor"])) == EXPECTED[r["path"]]
    by = {r["path"]: r for r in rows}
    assert by["pkg/core.py"]["n_lines"] == "2"
    assert by["pkg/noeol.py"]["n_lines"] == "2"
    assert by["pkg/__init__.py"]["n_lines"] == "0"
    assert by["pkg/bad.py"]["n_lines"] == "2"
    # CRLF ve geçersiz bayt korunur
    assert (out / "CVE-A" / "pkg" / "bad.py").read_bytes() == BAD_UTF8


def test_working_tree_changes_not_exported(tmp_path):
    """Vul4Py'nin çalışma dizinine koyduğu düzeltme kodu ve testleri sızmaz."""
    _, out = _run(tmp_path)
    got = {p.relative_to(out / "CVE-A").as_posix()
           for p in (out / "CVE-A").rglob("*") if p.is_file()}
    assert got == set(EXPECTED)
    assert (out / "CVE-A" / "pkg" / "core.py").read_bytes() == CORE_VULN
    assert (out / "CVE-A" / "tests" / "test_core.py").read_bytes() == TEST_VULN
    assert not (out / "CVE-A" / "backported_support").exists()
    assert not (out / "CVE-A" / "tests" / "test_new_exploit.py").exists()
    for f in got:
        assert (out / "CVE-A" / f).read_bytes() not in (CORE_FIXED, TEST_FIXED)


def test_skipped_and_heads_recorded(tmp_path):
    _, out = _run(tmp_path)
    assert _tsv_rows(out / "skipped.tsv") == SKIPPED
    head = _git(tmp_path / "workspaces" / "CVE-A" / "vulnerable", "rev-parse", "HEAD")
    assert _tsv_rows(out / "heads.tsv") == [["CVE-A", head, "vulnerable_ref"]]


def test_head_exceptions_constant():
    # tek istisna, tam commit kimlikleriyle (bkz. betik docstring'i)
    assert es.HEAD_EXCEPTIONS == {
        "CVE-2024-53861": ("783f324e5d2155462515ced45718fc164dd04db2",
                           "1570e708798aeec1c2af11fe264f3c84d6f8a93c"),
    }


def _export_f(tmp_path: Path, exceptions) -> tuple[int, int, Path]:
    ws = _make_ws(tmp_path)
    out = tmp_path / "src"
    ok, miss = es.export(ws, ["CVE-F"], out, exceptions)
    return ok, miss, out


def test_head_exception_accepts_recorded_head(tmp_path):
    # CVE-F: meta ref'i depoda yok (CVE-2024-53861 gibi)
    head_f = _git(_TEMPLATE[0] / "CVE-F" / "vulnerable", "rev-parse", "HEAD")
    ok, miss, out = _export_f(tmp_path, {"CVE-F": (head_f, "0" * 40)})
    assert (ok, miss) == (1, 0)
    assert _tsv_rows(out / "heads.tsv") == [["CVE-F", head_f, "head_exception"]]
    assert (out / "CVE-F" / "m.py").read_bytes() == b"F = 1\n"


@pytest.mark.parametrize("which", ["head", "ref"])
def test_head_exception_rejects_mismatch(tmp_path, which):
    head_f = _git(_TEMPLATE[0] / "CVE-F" / "vulnerable", "rev-parse", "HEAD")
    exc = ("1" * 40, "0" * 40) if which == "head" else (head_f, "2" * 40)
    ok, miss, out = _export_f(tmp_path, {"CVE-F": exc})
    assert (ok, miss) == (0, 1)
    assert _tsv_rows(out / "missing.tsv") == [["CVE-F", "head_exception_mismatch"]]
    assert _tsv_rows(out / "heads.tsv") == []
    assert not (out / "CVE-F").exists()


def test_head_exception_only_for_listed_id(tmp_path):
    head_f = _git(_TEMPLATE[0] / "CVE-F" / "vulnerable", "rev-parse", "HEAD")
    ws = _make_ws(tmp_path)
    out = tmp_path / "src"
    ok, miss = es.export(ws, ["CVE-E", "CVE-F"], out, {"CVE-X": (head_f, "0" * 40)})
    assert (ok, miss) == (0, 2)
    assert _tsv_rows(out / "missing.tsv") == [
        ["CVE-E", "head_not_vulnerable_ref"], ["CVE-F", "ref_unresolved"]]


def test_fixed_dir_never_touched(tmp_path, monkeypatch):
    _make_ws(tmp_path)
    touched: list[str] = []

    def record(x):
        if isinstance(x, (str, Path)):
            touched.append(str(x))
        elif isinstance(x, (list, tuple)):
            for y in x:
                record(y)

    def spy(fn):
        def wrapper(*a, **k):
            for x in list(a) + list(k.values()):
                record(x)
            return fn(*a, **k)
        return wrapper

    monkeypatch.setattr(builtins, "open", spy(builtins.open))
    monkeypatch.setattr(subprocess, "run", spy(subprocess.run))
    monkeypatch.setattr(os, "walk", spy(os.walk))
    monkeypatch.setattr(os, "scandir", spy(os.scandir))
    monkeypatch.setattr(os, "stat", spy(os.stat))
    monkeypatch.setattr(os, "lstat", spy(os.lstat))
    for name in ("read_bytes", "read_text", "is_file", "is_dir", "exists",
                 "is_symlink", "stat", "lstat", "iterdir", "glob", "rglob",
                 "resolve"):
        monkeypatch.setattr(Path, name, spy(getattr(Path, name)))
    rc, out = _run(tmp_path)
    assert rc == 0
    vuln = str(tmp_path / "workspaces" / "CVE-A" / "vulnerable")
    assert any(t.startswith(vuln) for t in touched)
    fixed = str(tmp_path / "workspaces" / "CVE-A" / "fixed")
    assert not [t for t in touched if t.startswith(fixed)]
    assert not [t for t in touched if "deadbeef" in t]  # fixed_ref kullanılmaz
    assert not (out / "CVE-A" / "pkg" / "only_fixed.py").exists()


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


def test_two_runs_identical_outputs(tmp_path):
    _, o1 = _run(tmp_path, "src1")
    _, o2 = _run(tmp_path, "src2")
    for name in ("manifest.tsv", "skipped.tsv", "heads.tsv", "missing.tsv"):
        assert (o1 / name).read_bytes() == (o2 / name).read_bytes()
    m1 = (o1 / "manifest.tsv").read_bytes()
    assert b"\r" not in m1
    assert m1.startswith(b"vuln_id\tpath\tsha256\tn_lines\tis_test\tis_vendor\n")


def test_missing_workspace_reported(tmp_path, capsys):
    rc, out = _run(tmp_path, ids=("CVE-A", "CVE-B", "CVE-C", "CVE-D", "CVE-E",
                                  "CVE-F", "CVE-Z"))
    assert rc == 2
    assert _tsv_rows(out / "missing.tsv") == [
        ["CVE-B", "no_meta_json"],
        ["CVE-C", "no_py_files"],
        ["CVE-D", "not_git_repo"],
        ["CVE-E", "head_not_vulnerable_ref"],
        ["CVE-F", "ref_unresolved"],
        ["CVE-Z", "no_case_dir"],
    ]
    rows = es.read_manifest(out / "manifest.tsv")
    assert {r["vuln_id"] for r in rows} == {"CVE-A"}
    assert [r[0] for r in _tsv_rows(out / "heads.tsv")] == ["CVE-A"]
    assert not (out / "CVE-E").exists()
    assert "1/7 ornek" in capsys.readouterr().out


def test_missing_file_empty_when_complete(tmp_path):
    rc, out = _run(tmp_path)
    assert rc == 0
    assert (out / "missing.tsv").read_bytes() == b"vuln_id\treason\n"


def test_refuses_existing_case_dir(tmp_path):
    _run(tmp_path)
    with pytest.raises(SystemExit):
        _run(tmp_path)


def test_git_failure_raises(tmp_path, monkeypatch):
    _make_ws(tmp_path)
    real = es.git

    def broken(repo, *args):
        if args[:1] == ("cat-file",):
            raise es.GitError("bozuk nesne")
        return real(repo, *args)

    monkeypatch.setattr(es, "git", broken)
    with pytest.raises(es.GitError):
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


def _decoded(data: bytes, tmp_path: Path) -> str:
    # export_workspaces.py ile aynı okuma (universal newline dahil)
    p = tmp_path / "_dec.py"
    p.write_bytes(data)
    return p.read_text(encoding="utf-8", errors="replace")


def test_verify_matches_with_errors_replace(tmp_path, capsys):
    _, out = _run(tmp_path)
    bad_text = _decoded(BAD_UTF8, tmp_path)
    assert "�" in bad_text and "\r" not in bad_text
    jl = _export_jsonl(tmp_path, [
        {"vuln_id": "CVE-A", "python_version": "3.9", "files": [
            {"path": "pkg/core.py", "content": _decoded(CORE_VULN, tmp_path),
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
    jl = _export_jsonl(tmp_path, [
        {"vuln_id": "CVE-A", "python_version": "3.9", "files": [
            # fixed sürümün içeriği: eşleşmemeli
            {"path": "pkg/core.py", "content": CORE_FIXED.decode(),
             "changed_ranges": []},
            # ham baytın latin-1 çözümü: errors=replace ile aynı değil
            {"path": "pkg/bad.py", "content": BAD_UTF8.decode("latin-1"),
             "changed_ranges": []},
            {"path": "pkg/gone.py", "content": "", "changed_ranges": []},
            {"path": "setup.py", "content": "print('s')\n",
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
    jl = _export_jsonl(tmp_path, [{"vuln_id": "CVE-A", "files": [
        {"path": "setup.py", "content": "print('s')\n"}]}])
    full = _coverage(tmp_path, ("CVE-A",))
    assert es.main(["--verify-export", str(jl), "--out", str(out),
                    "--coverage", str(full)]) == 0
    wide = _coverage(tmp_path, ("CVE-A", "CVE-Z"))
    assert es.verify(jl, out, wide)["not_exported"] == ["CVE-Z"]
    assert es.main(["--verify-export", str(jl), "--out", str(out),
                    "--coverage", str(wide)]) == 1
    assert "CVE-Z" in capsys.readouterr().out


def test_verify_reports_missing_export_row(tmp_path):
    _, out = _run(tmp_path)
    jl = _export_jsonl(tmp_path, [])
    res = es.verify(jl, out)
    assert res["no_export_row"] == ["CVE-A"]
    assert es.main(["--verify-export", str(jl), "--out", str(out)]) == 1


# ---- Hafta 6 iş 1: genişletilmiş is_test kuralı, IS_TEST_OVERRIDES, --relabel ----

@pytest.mark.parametrize("rel,t", [
    # genişletilmiş genel kural
    ("jwcrypto/tests-cookbook.py", 1), ("tests_website/server.py", 1),
    ("tests_website/data_to_json.py", 1), ("tests_website/open_test_page.py", 1),
    ("pkg/Tests_x/a.py", 1), ("pkg/tests-x.py", 1),
    ("examples/basic/test.py", 0),  # yalnız test.py adı test değil
    ("pkg/mytests-x.py", 0), ("pkg/x_tests_y/a.py", 0), ("tests_x.py", 0),
    ("pkg/tests_website.py", 0),  # tests_ yalnız dizin parçasında
])
def test_is_test_extended_rule(rel, t):
    assert int(es.is_test(rel)) == t


@pytest.mark.parametrize("rel", [
    "tests/test_exploit.py", "tests/unit/test_x.py", "tests/helpers.py",
    "test/test_x.py", "test/regress/a.py", "jwcrypto/tests.py",
    "src/pkg/tests/test_cve.py", "tests/conftest.py",
])
def test_exploit_test_paths_stay_test(rel):
    # exploit testleri graf dışında kalmalı
    assert es.is_test(rel) is True


def test_is_test_overrides_table(monkeypatch):
    table = dict(es.IS_TEST_OVERRIDES)
    assert {p: v for p, (v, _) in table.items()} == {
        "src/jinja2/tests.py": False,
        "aiohttp/test_utils.py": False,
        "src/fastmcp/utilities/tests.py": False,
        "docs/doctests.py": True,
    }
    for path, (val, why) in table.items():
        assert isinstance(val, bool) and why.strip() and "\n" not in why
        assert es.is_test(path) is val
    # tablo gereklidir: genel kural tek başına her satırda ters değeri verir
    monkeypatch.setattr(es, "IS_TEST_OVERRIDES", {})
    for path, (val, _) in table.items():
        assert es.is_test(path) is (not val)


def test_overrides_exact_path_only():
    # tablo depo yolu düzeyinde tam eşleşir; başka konumdaki aynı ad genel kurala gider
    assert es.is_test("other/jinja2/tests.py") is True
    assert es.is_test("src/Jinja2/tests.py") is True
    assert es.is_test("pkg/docs/doctests.py") is False


# manifest: (vuln_id, path, eski is_test); sha256/n_lines/is_vendor sabit
RELABEL_ROWS = [
    ("CVE-2018-7753", "bleach/__init__.py", "0"),
    ("CVE-2018-7753", "tests_website/data_to_json.py", "0"),
    ("CVE-2018-7753", "tests_website/open_test_page.py", "0"),
    ("CVE-2018-7753", "tests_website/server.py", "0"),
    ("CVE-2022-3102", "jwcrypto/tests-cookbook.py", "0"),
    ("CVE-2022-3102", "jwcrypto/tests.py", "1"),
    ("CVE-2024-42353", "docs/doctests.py", "0"),
    ("CVE-2024-52303", "aiohttp/test_utils.py", "1"),
    ("CVE-2024-56201", "src/jinja2/tests.py", "1"),
    ("CVE-2024-56201", "tests/test_security.py", "1"),
    ("CVE-2025-62800", "examples/basic/test.py", "0"),
    ("CVE-2025-62800", "src/fastmcp/utilities/tests.py", "1"),
    ("CVE-2025-62800", "src/fastmcp/server.py", "0"),
]


def _manifest_text(rows) -> str:
    lines = ["\t".join(es.MANIFEST_COLS)]
    for i, (vid, path, t) in enumerate(rows):
        lines.append("\t".join([vid, path, f"{i:064x}", str(10 + i), t, str(i % 2)]))
    return "\n".join(lines) + "\n"


def _write_manifest(out: Path, rows) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    m = out / "manifest.tsv"
    m.write_bytes(_manifest_text(rows).encode("utf-8"))
    return m


def test_relabel_changes_only_is_test(tmp_path, capsys):
    out = tmp_path / "src"
    m = _write_manifest(out, RELABEL_ROWS)
    before = m.read_bytes().decode("utf-8").split("\n")
    assert es.main(["--relabel", "--out", str(out)]) == 0
    after = m.read_bytes().decode("utf-8").split("\n")
    assert b"\r" not in m.read_bytes()
    assert len(before) == len(after) and before[0] == after[0]
    col = es.MANIFEST_COLS.index("is_test")
    changed = []
    for b, a in zip(before[1:-1], after[1:-1]):
        bs, as_ = b.split("\t"), a.split("\t")
        # vuln_id, path, sha256, n_lines, is_vendor ve sıra aynı
        assert bs[:col] + bs[col + 1:] == as_[:col] + as_[col + 1:]
        if bs[col] != as_[col]:
            changed.append((bs[0], bs[1], bs[col], as_[col]))
    expected = [
        ("CVE-2018-7753", "tests_website/data_to_json.py", "0", "1"),
        ("CVE-2018-7753", "tests_website/open_test_page.py", "0", "1"),
        ("CVE-2018-7753", "tests_website/server.py", "0", "1"),
        ("CVE-2022-3102", "jwcrypto/tests-cookbook.py", "0", "1"),
        ("CVE-2024-42353", "docs/doctests.py", "0", "1"),
        ("CVE-2024-52303", "aiohttp/test_utils.py", "1", "0"),
        ("CVE-2024-56201", "src/jinja2/tests.py", "1", "0"),
        ("CVE-2025-62800", "src/fastmcp/utilities/tests.py", "1", "0"),
    ]
    assert changed == expected
    stdout = capsys.readouterr().out.splitlines()
    assert stdout[0] == "vuln_id\tpath\told\tnew"
    assert [tuple(x.split("\t")) for x in stdout[1:]] == expected
    # ikinci koşu değişiklik bulmaz, dosya bayt bayt aynı kalır
    snap = m.read_bytes()
    assert es.main(["--relabel", "--out", str(out)]) == 0
    assert m.read_bytes() == snap
    assert capsys.readouterr().out.splitlines() == ["vuln_id\tpath\told\tnew"]


def test_relabel_keeps_row_order(tmp_path):
    # manifest sırası (vuln_id, path) dizisi olmasa da korunur
    rows = list(reversed(RELABEL_ROWS))
    m = _write_manifest(tmp_path, rows)
    es.relabel(m)
    got = [tuple(line.split("\t")[:2]) for line in m.read_text(encoding="utf-8").splitlines()[1:]]
    assert got == [(v, p) for v, p, _ in rows]


def test_relabel_missing_override_path_fails(tmp_path):
    rows = [r for r in RELABEL_ROWS if r[1] != "docs/doctests.py"]
    m = _write_manifest(tmp_path, rows)
    snap = m.read_bytes()
    with pytest.raises(SystemExit, match="docs/doctests.py"):
        es.relabel(m)
    assert m.read_bytes() == snap  # hata durumunda dosyaya yazılmaz


@pytest.mark.parametrize("text", [
    "vuln_id\tpath\tsha256\tis_test\tn_lines\tis_vendor\n",  # sütun sırası farklı
    _manifest_text(RELABEL_ROWS).replace("\t0\t", "\t2\t", 1),  # geçersiz is_test
    _manifest_text(RELABEL_ROWS).rstrip("\n"),  # son LF yok
])
def test_relabel_rejects_bad_manifest(tmp_path, text):
    m = tmp_path / "manifest.tsv"
    m.write_bytes(text.encode("utf-8"))
    with pytest.raises(SystemExit):
        es.relabel(m)
    assert m.read_bytes() == text.encode("utf-8")
