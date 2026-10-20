"""2. adım (kur/içe aktar): decide() fail_import kuralı, log işaretleri, yama yeniden kurma ve denetim sınıflayıcısı."""
import importlib.util
import sys
from pathlib import Path

from aegis.edits import _unified_diff

ROOT = Path(__file__).resolve().parents[1]


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


ie = _load("ingest_evals")
audit = _load("audit_step2_import")

COLLECT_LOG = (
    "==================================== ERRORS ====================================\n"
    "_____________________ ERROR collecting tests/test_ui.py ______________________\n"
    "ImportError while importing test module '/w/tests/test_ui.py'.\n"
    "E   ModuleNotFoundError: No module named 'pkg.missing'\n"
    "!!!!!!!!!!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!!\n"
)
TEST_FAIL_LOG = "FAILED tests/test_a.py::test_x - AssertionError: assert 1 == 2\n1 failed, 3 passed\n"

ORIG = "def f(x):\n    return x\n\n\ndef g():\n    return 1\n"
BROKEN = "def f(x):\n    y = x\nreturn y\n\n\ndef g():\n    return 1\n"
GOOD = "import html\n\n\ndef f(x):\n    return html.escape(x)\n\n\ndef g():\n    return 1\n"


def _ev(f_rc, e_rc, plausible=False, notes=""):
    return {"apply_ok": True, "functional_rc": f_rc, "exploit_rc": e_rc,
            "plausible": plausible, "notes": notes}


# --- decide() ---------------------------------------------------------------

def test_rc2_with_import_error_is_fail_import():
    assert ie.decide(_ev(2, 2), COLLECT_LOG) == "fail_import"
    assert ie.decide(_ev(4, 2), "E   ImportError: cannot import name 'x'\n") == "fail_import"
    assert ie.decide(_ev(0, 2), COLLECT_LOG) == "fail_import"


def test_rc2_without_marker_stays_fail_both():
    assert ie.decide(_ev(2, 2), TEST_FAIL_LOG) == "fail_both"
    assert ie.decide(_ev(2, 2)) == "fail_both"


def test_rc1_test_failure_stays_fail_both():
    assert ie.decide(_ev(1, 1), TEST_FAIL_LOG) == "fail_both"
    # rc 1 + isaret: testin icindeki import olabilir, toplama hatasi degil.
    assert ie.decide(_ev(1, 1), COLLECT_LOG) == "fail_both"
    assert ie.decide(_ev(0, 1), COLLECT_LOG) == "fail_exploit"


def test_syntax_error_evidence_is_fail_import_regardless_of_rc():
    err = "pkg/m.py:3: IndentationError: unexpected indent"
    assert ie.decide(_ev(1, 1), None, err) == "fail_import"
    assert ie.decide(_ev(0, 1), None, err) == "fail_import"


def test_plausible_never_changes():
    err = "pkg/m.py:3: SyntaxError: invalid syntax"
    for log in (None, COLLECT_LOG, TEST_FAIL_LOG):
        for syn in (None, err):
            assert ie.decide(_ev(0, 0, plausible=True), log, syn) == "plausible"
            assert ie.decide(_ev(999, 0, plausible=True), log, syn) == "plausible"


def test_earlier_decisions_take_precedence():
    err = "pkg/m.py:3: SyntaxError: invalid syntax"
    assert ie.decide({"apply_ok": False}, COLLECT_LOG, err) == "apply_fail"
    assert ie.decide(_ev(2, 2, notes="timeout"), COLLECT_LOG, err) == "fail_timeout"
    assert ie.decide(_ev(None, 2), COLLECT_LOG, err) == "infra_error"


# --- log isaretleri -----------------------------------------------------------

def test_find_import_marker():
    assert "ERROR collecting" in ie.find_import_marker(COLLECT_LOG)
    assert ie.find_import_marker("E   SyntaxError: invalid syntax\n") == "E   SyntaxError: invalid syntax"
    assert ie.find_import_marker("  error: subprocess-exited-with-error\n")
    assert ie.find_import_marker(TEST_FAIL_LOG) is None
    assert ie.find_import_marker("") is None
    assert ie.find_import_marker(None) is None


# --- yamanin yeniden kurulmasi ve derleme -------------------------------------

def test_patched_files_roundtrip():
    files = {"pkg/m.py": ORIG, "pkg/other.py": "x = 1\n"}
    diff = _unified_diff("pkg/m.py", ORIG, GOOD)
    assert ie.patched_files(files, diff) == {"pkg/m.py": GOOD}


def test_patched_files_no_trailing_newline():
    old, new = "a = 1\nb = 2", "a = 1\nb = 3"
    diff = _unified_diff("m.py", old, new)
    assert "No newline at end of file" in diff
    assert ie.patched_files({"m.py": old}, diff) == {"m.py": new}


def test_patched_files_rejects_mismatch():
    diff = _unified_diff("pkg/m.py", ORIG, GOOD)
    assert ie.patched_files({"pkg/m.py": "def f(x):\n    return 2\n"}, diff) is None
    assert ie.patched_files({}, diff) is None
    assert ie.patched_files({"pkg/m.py": ORIG}, "") is None


def test_patched_syntax_error_blames_patch_only():
    files = {"pkg/m.py": ORIG}
    err = ie.patched_syntax_error(files, {"pkg/m.py": BROKEN}, "3.11")
    assert err.startswith("pkg/m.py:3: SyntaxError")
    assert ie.patched_syntax_error(files, {"pkg/m.py": GOOD}, "3.11") is None
    # Ozgun dosya da derlenmiyorsa (or. Python 2 kodu) yama sorumlu tutulmaz.
    py2 = {"pkg/m.py": "print 'x'\n"}
    assert ie.patched_syntax_error(py2, {"pkg/m.py": "print 'y'\n"}, "3.11") is None
    # .py olmayan dosyalar derlenmez.
    assert ie.patched_syntax_error({"a.txt": ""}, {"a.txt": "def ("}, None) is None


def test_static_import_error():
    rec = {"files": {"pkg/m.py": ORIG}, "python_version": "3.11"}
    assert "SyntaxError" in ie.static_import_error(rec, _unified_diff("pkg/m.py", ORIG, BROKEN))
    assert ie.static_import_error(rec, _unified_diff("pkg/m.py", ORIG, GOOD)) is None
    assert ie.static_import_error(None, "x") is None
    assert ie.static_import_error(rec, None) is None


# --- denetim siniflayicisi ---------------------------------------------------

def _row(f_rc, e_rc, new_src):
    return {"decision": "fail_both", "functional_rc": f_rc, "exploit_rc": e_rc,
            "patch_diff": _unified_diff("pkg/m.py", ORIG, new_src)}


REC = {"files": {"pkg/m.py": ORIG, "pkg/u.py": "import requests\n"}, "python_version": "3.11"}


def test_classify_syntax_error_is_import_error():
    cls, ev = audit.classify(_row(2, 2, BROKEN), REC, "rc=2\n")
    assert cls == "import_error"
    assert "pkg/m.py:3" in ev


def test_classify_collection_marker_is_import_error():
    cls, ev = audit.classify(_row(2, 2, GOOD), REC, COLLECT_LOG)
    assert cls == "import_error"
    assert "ERROR collecting" in ev


def test_classify_rc1_compiling_is_test_failure():
    cls, _ = audit.classify(_row(1, 1, GOOD), REC, TEST_FAIL_LOG)
    assert cls == "test_failure"


def test_classify_rc2_without_evidence_is_unclear():
    cls, _ = audit.classify(_row(4, 4, GOOD), REC, "rc=4\n")
    assert cls == "belirsiz"


def test_classify_unresolved_new_import_is_unclear():
    src = "import notarealdep\n" + ORIG
    cls, ev = audit.classify(_row(1, 1, src), REC, TEST_FAIL_LOG)
    assert cls == "belirsiz"
    assert "notarealdep" in ev
    # Ozgun dosyalarda zaten ice aktarilan ust paket cozumlu sayilir.
    cls, _ = audit.classify(_row(1, 1, "import requests.utils\n" + ORIG), REC, TEST_FAIL_LOG)
    assert cls == "test_failure"
    # stdlib'de olmayan ad.
    cls, ev = audit.classify(_row(1, 1, "from html import nosuchname\n" + ORIG), REC, TEST_FAIL_LOG)
    assert cls == "belirsiz"
    assert "stdlib'de yok" in ev


def test_classify_unrebuildable_patch_is_unclear():
    row = _row(1, 1, GOOD)
    rec = {"files": {"pkg/m.py": "other = 1\n"}, "python_version": "3.11"}
    assert audit.classify(row, rec, TEST_FAIL_LOG)[0] == "belirsiz"
    assert audit.classify(row, None, TEST_FAIL_LOG)[0] == "belirsiz"
