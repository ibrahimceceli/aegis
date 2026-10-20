"""6. adım (statik yeniden analiz): sahte Semgrep JSON'larıyla, Semgrep kurmadan."""
import shutil
import subprocess

import pytest

from aegis import static_check as sc
from aegis.static_check import PatchApplyError


def _result(sources, path, check_id, severity, snippet, nth=0):
    data = sources[path]
    pos = -1
    for _ in range(nth + 1):
        pos = data.index(snippet.encode(), pos + 1)
    end = pos + len(snippet.encode())
    line = data[:pos].count(b"\n") + 1
    return {
        "check_id": check_id, "path": path,
        "start": {"line": line, "col": 1, "offset": pos},
        "end": {"line": line + snippet.count("\n"), "col": 1, "offset": end},
        "extra": {"severity": severity, "lines": "requires login", "message": "m"},
    }


def _semgrep(sources, results, errors=(), scanned=None):
    return {
        "results": list(results), "errors": list(errors),
        "paths": {"scanned": sorted(sources) if scanned is None else scanned},
        "version": "1.0.0",
    }


VULN = {"pkg/a.py": b"import os\n\ndef f(x):\n    os.system(x)\n"}
# Yama üstte iki satır ekliyor: aynı çağrı iki satır aşağı kayıyor.
SHIFTED = {"pkg/a.py": b"import os\nimport shlex\n\n\ndef f(x):\n    os.system(x)\n"}


def _scan(sources, results, rc=0, **kw):
    return sc.scan_version(sources, _semgrep(sources, results, **kw), rc)


def test_line_shift_is_not_a_new_finding():
    v = _scan(VULN, [_result(VULN, "pkg/a.py", "r.os-system", "ERROR", "os.system(x)")])
    p = _scan(SHIFTED, [_result(SHIFTED, "pkg/a.py", "r.os-system", "ERROR", "os.system(x)")])
    assert v["findings"][0]["start_line"] != p["findings"][0]["start_line"]
    out = sc.evaluate(v, p)
    assert out["new_findings"] == [] and out["decision"] == "clean"


def test_whitespace_change_in_match_is_not_a_new_finding():
    a = {"m.py": b"eval( x )\n"}
    b = {"m.py": b"eval(\n    x\n)\n"}
    v = _scan(a, [_result(a, "m.py", "r.eval", "ERROR", "eval( x )")])
    p = _scan(b, [_result(b, "m.py", "r.eval", "ERROR", "eval(\n    x\n)")])
    assert sc.evaluate(v, p)["decision"] == "clean"


def test_only_error_severity_affects_decision():
    patched = {"pkg/a.py": VULN["pkg/a.py"] + b"\ndef g(y):\n    eval(y)\n    pickle.loads(y)\n"}
    v = _scan(VULN, [])
    warn = _scan(patched, [
        _result(patched, "pkg/a.py", "r.eval", "WARNING", "eval(y)"),
        _result(patched, "pkg/a.py", "r.pickle", "INFO", "pickle.loads(y)"),
    ])
    out = sc.evaluate(v, warn)
    assert len(out["new_findings"]) == 2
    assert out["n_new_critical"] == 0 and out["decision"] == "clean"
    assert out["new_severity_counts"] == {"INFO": 1, "WARNING": 1}

    err = _scan(patched, [_result(patched, "pkg/a.py", "r.eval", "ERROR", "eval(y)")])
    out = sc.evaluate(v, err)
    assert out["n_new_critical"] == 1 and out["decision"] == "new_critical"


def test_existing_error_finding_is_not_new():
    v = _scan(VULN, [_result(VULN, "pkg/a.py", "r.os-system", "ERROR", "os.system(x)")])
    p = _scan(VULN, [_result(VULN, "pkg/a.py", "r.os-system", "ERROR", "os.system(x)")])
    assert sc.evaluate(v, p)["decision"] == "clean"


def test_two_matches_same_rule_same_file_are_counted():
    one = {"a.py": b"def f(x):\n    eval(x)\n"}
    two = {"a.py": b"def f(x):\n    eval(x)\n\ndef g(x):\n    eval(x)\n"}
    v = _scan(one, [_result(one, "a.py", "r.eval", "ERROR", "eval(x)")])
    p = _scan(two, [_result(two, "a.py", "r.eval", "ERROR", "eval(x)", nth=0),
                    _result(two, "a.py", "r.eval", "ERROR", "eval(x)", nth=1)])
    out = sc.evaluate(v, p)
    assert len(out["new_findings"]) == 1 and out["decision"] == "new_critical"
    # İki eşleşmenin ikisi de zafiyetli sürümde varsa yeni bulgu yok.
    v2 = _scan(two, [_result(two, "a.py", "r.eval", "ERROR", "eval(x)", nth=0),
                     _result(two, "a.py", "r.eval", "ERROR", "eval(x)", nth=1)])
    assert sc.evaluate(v2, p)["new_findings"] == []
    # Farklı kod, aynı kural, aynı dosya: ayrı kimlikler.
    diff = {"a.py": b"eval(x)\neval(y)\n"}
    p3 = _scan(diff, [_result(diff, "a.py", "r.eval", "ERROR", "eval(x)"),
                      _result(diff, "a.py", "r.eval", "ERROR", "eval(y)")])
    v3 = _scan({"a.py": b"eval(x)\n"}, [_result({"a.py": b"eval(x)\n"}, "a.py", "r.eval", "ERROR", "eval(x)")])
    new = sc.evaluate(v3, p3)["new_findings"]
    assert [f["code"] for f in new] == ["eval(y)"]


def test_same_code_in_other_file_or_rule_is_new():
    srcs = {"a.py": b"eval(x)\n", "b.py": b"eval(x)\n"}
    v = _scan(srcs, [_result(srcs, "a.py", "r.eval", "ERROR", "eval(x)")])
    p = _scan(srcs, [_result(srcs, "a.py", "r.eval", "ERROR", "eval(x)"),
                     _result(srcs, "b.py", "r.eval", "ERROR", "eval(x)"),
                     _result(srcs, "a.py", "r.other", "ERROR", "eval(x)")])
    assert len(sc.evaluate(v, p)["new_findings"]) == 2


@pytest.mark.parametrize("make", [
    lambda s: (None, None),                                            # çıktı yok
    lambda s: (_semgrep(s, []), 2),                                    # hata kodu
    lambda s: ({"errors": [], "paths": {"scanned": sorted(s)}}, 0),     # results yok
    lambda s: ({"results": [], "errors": []}, 0),                      # paths.scanned yok
    lambda s: (_semgrep(s, [], scanned=[]), 0),                        # dosya taranmamış
    lambda s: (_semgrep(s, [], errors=[{"level": "error", "type": "Fatal", "message": "x"}]), 0),
    lambda s: (_semgrep(s, [], errors=[{"level": "warn", "type": "Syntax error",
                                        "path": "pkg/a.py", "message": "x"}]), 0),
])
def test_semgrep_failure_or_missing_output_is_infra_error(make):
    js, rc = make(VULN)
    ok = _scan(VULN, [])
    bad = sc.scan_version(VULN, js, rc)
    assert bad["problems"]
    assert sc.evaluate(ok, bad)["decision"] == "infra_error"
    assert sc.evaluate(bad, ok)["decision"] == "infra_error"
    # Sorun varken bulgu farkı hesaplanmaz.
    assert sc.evaluate(ok, bad)["new_findings"] == []


def test_warning_level_error_on_other_target_is_tolerated():
    js = _semgrep(VULN, [], errors=[{"level": "warn", "type": "Rule warning", "message": "x"}])
    assert sc.scan_version(VULN, js, 0)["problems"] == []


def test_finding_in_unscanned_file_is_infra_error():
    other = {"b.py": b"eval(x)\n"}
    js = _semgrep(VULN, [_result(other, "b.py", "r.eval", "ERROR", "eval(x)")])
    assert sc.scan_version(VULN, js, 0)["problems"]


def test_no_python_files_is_infra_error():
    empty = sc.scan_version({}, None, None)
    assert empty["problems"] == []
    assert sc.evaluate(empty, empty)["decision"] == "infra_error"


def test_new_file_findings_are_all_new():
    new_file = {"pkg/new.py": b"eval(x)\n"}
    v = sc.scan_version({}, None, None)  # zafiyetli sürümde dosya yok
    p = _scan(new_file, [_result(new_file, "pkg/new.py", "r.eval", "ERROR", "eval(x)")])
    assert sc.evaluate(v, p)["decision"] == "new_critical"


def test_utf8_offsets_are_bytes():
    s = {"a.py": "# çğü\neval(x)\n".encode()}
    p = _scan(s, [_result(s, "a.py", "r.eval", "ERROR", "eval(x)")])
    assert p["findings"][0]["code"] == "eval(x)"


def test_changed_py_files_from_diff():
    diff = (
        "--- a/pkg/a.py\n+++ b/pkg/a.py\n@@ -1 +1 @@\n-x\n+y\n"
        "--- /dev/null\n+++ b/pkg/new.py\t2024-01-01\n@@ -0,0 +1 @@\n+z\n"
        "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n"
        "--- a/old.py\n+++ /dev/null\n"
    )
    assert sc.changed_py_files(diff) == ["old.py", "pkg/a.py", "pkg/new.py"]


@pytest.mark.skipif(shutil.which("git") is None, reason="git yok")
def test_prepare_versions_applies_patch_only_to_copy(tmp_path):
    src = tmp_path / "src"
    (src / "pkg").mkdir(parents=True)
    (src / "pkg" / "a.py").write_bytes(b"x = 1\n")
    (src / "pkg" / "b.py").write_bytes(b"untouched\n")
    diff = ("--- a/pkg/a.py\n+++ b/pkg/a.py\n@@ -1 +1 @@\n-x = 1\n+x = 2\n"
            "--- /dev/null\n+++ b/pkg/new.py\n@@ -0,0 +1 @@\n+eval(x)\n")
    files, vdir, pdir = sc.prepare_versions(src, diff, tmp_path / "work")
    assert files == ["pkg/a.py", "pkg/new.py"]
    assert (src / "pkg" / "a.py").read_bytes() == b"x = 1\n"
    assert (vdir / "pkg" / "a.py").read_bytes() == b"x = 1\n"
    # Windows'ta core.autocrlf git apply'ın yazdığı satır sonunu CRLF yapabilir.
    assert (pdir / "pkg" / "a.py").read_bytes().replace(b"\r\n", b"\n") == b"x = 2\n"
    assert sc.read_sources(vdir, files) == {"pkg/a.py": b"x = 1\n"}
    assert set(sc.read_sources(pdir, files)) == {"pkg/a.py", "pkg/new.py"}
    assert not (pdir / "pkg" / "b.py").exists()

    with pytest.raises(PatchApplyError):
        sc.prepare_versions(src, diff.replace("-x = 1", "-x = 9"), tmp_path / "work2")


def test_static_check_does_not_load_variant_code():
    """6. adım varyant verisine bağlı değil: konteyner kopyasında data/variants yok."""
    import subprocess
    import sys
    code = ("import sys; import aegis.static_check; "
            "assert 'aegis.variant_gate' not in sys.modules, sorted(sys.modules)")
    root = __import__("pathlib").Path(__file__).resolve().parents[1]
    subprocess.run([sys.executable, "-c", code], cwd=root, check=True)
