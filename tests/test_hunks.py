"""Plan 6.3.1 iş 1: gold diff hunk'ları ve hunk çıkarılmış yamalar (sentetik diff'ler)."""
import ast
import hashlib
import importlib.util
import inspect
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from aegis import hunks as H

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("make_partial_patches",
                                               ROOT / "scripts" / "make_partial_patches.py")
MP = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = MP  # dataclass, modülü sys.modules'ta arar
_spec.loader.exec_module(MP)


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def base(n=40, eol="\n", last_eol=True):
    lines = [f"line {i}{eol}" for i in range(n)]
    if not last_eol:
        lines[-1] = lines[-1].rstrip("\r\n")
    return lines


def edit(lines, changes):
    """changes: {satır_indeksi: yeni_satırlar (liste)}; yerine koyma."""
    out = []
    for i, ln in enumerate(lines):
        out.extend(changes[i] if i in changes else [ln])
    return "".join(out)


OLD = base()
OLD_TEXT = "".join(OLD)
CH1 = {5: ["changed 5\n", "extra 5\n"]}
CH2 = {20: []}
CH3 = {35: ["changed 35\n"]}
NEW_TEXT = edit(OLD, {**CH1, **CH2, **CH3})
NEW_FILE = "x = 1\ny = 2\n"


def gold_text():
    """controls.py düzeni: önce değişen dosya, sonra yeni dosya."""
    return H.udiff("pkg/m.py", OLD_TEXT, NEW_TEXT) + H.new_file_diff("pkg/new.py", NEW_FILE)


# --- ayrıştırma ----------------------------------------------------------------------

def test_parse_files_and_hunks():
    files = H.parse_diff(gold_text())
    assert [(f.path, f.is_new, len(f.hunks)) for f in files] == [
        ("pkg/m.py", False, 3), ("pkg/new.py", True, 1)]
    h1, h2, h3 = files[0].hunks
    assert (h1.old_start, h1.old_len, h1.new_start, h1.new_len) == (3, 7, 3, 8)
    assert (h1.added, h1.removed) == (2, 1)
    assert (h2.added, h2.removed) == (0, 1)
    assert (h3.added, h3.removed) == (1, 1)
    nh = files[1].hunks[0]
    assert (nh.old_start, nh.old_len, nh.new_start, nh.new_len) == (0, 0, 1, 2)
    assert nh.new_lines() == ["x = 1\n", "y = 2\n"]
    refs = H.hunk_refs(files)
    assert [(r.no, r.path, r.is_new) for r in refs] == [
        (1, "pkg/m.py", False), (2, "pkg/m.py", False), (3, "pkg/m.py", False),
        (4, "pkg/new.py", True)]


def test_parse_length_one_ranges():
    d = H.udiff("a.py", "a\n", "b\n")
    assert "@@ -1 +1 @@\n" in d
    (f,) = H.parse_diff(d)
    h = f.hunks[0]
    assert (h.old_start, h.old_len, h.new_start, h.new_len) == (1, 1, 1, 1)


def _replace_once(s, old, new):
    assert old in s
    return s.replace(old, new, 1)


@pytest.mark.parametrize("mangle", [
    lambda s: _replace_once(s, " line 3\n", ""),                          # eksik satır
    lambda s: _replace_once(s, " line 3\n", " line 3\n line 3b\n"),       # fazla satır
    lambda s: s + "\\ No newline at end of file\n",                       # difflib yazmaz
    lambda s: _replace_once(s, "+++ b/pkg/m.py", "+++ /dev/null"),         # silinen dosya
    lambda s: _replace_once(s, "--- a/pkg/m.py", "--- pkg/m.py"),          # a/ yok
    lambda s: _replace_once(s, "--- a/pkg/m.py", "--- a/pkg/other.py"),    # a/ b/ farklı
    lambda s: _replace_once(s, "@@ -3,7 +3,8 @@", "@@ -3,7 +4,8 @@"),       # yeni başlangıç
    lambda s: _replace_once(s, "@@ -3,7 +3,8 @@", "@@ -3,7 +3,8 @@ ctx"),   # başlık biçimi
    lambda s: s + s,                                                      # dosya iki kez
    lambda s: "garbage\n" + s,
])
def test_parse_rejects_malformed(mangle):
    with pytest.raises(H.HunkError):
        H.parse_diff(mangle(gold_text()))


def test_parse_keeps_crlf_and_missing_final_newline():
    old = "".join(base(eol="\r\n", last_eol=False))
    new = edit(base(eol="\r\n", last_eol=False), {37: ["changed\r\n"]})
    d = H.udiff("w.py", old, new)
    assert d.endswith(" line 39")          # son satır sonu olmadan
    (f,) = H.parse_diff(d)
    assert H.apply_hunks(old, f.hunks) == new


# --- yeniden kurulum ve leave-one-out ---------------------------------------------------

def test_rebuild_all_hunks_equals_gold_bytes():
    gold = gold_text()
    files = H.parse_diff(gold)
    assert H.rebuild(files, {"pkg/m.py": OLD_TEXT}).encode("utf-8") == gold.encode("utf-8")


def test_rebuild_crlf_two_files_equals_gold():
    old_a = "".join(base(eol="\r\n"))
    new_a = edit(base(eol="\r\n"), {2: ["p\r\n"], 30: ["q\r\n"]})
    old_b = "".join(base(12, last_eol=False))
    new_b = edit(base(12, last_eol=False), {10: ["r\n"]})
    gold = H.udiff("a.py", old_a, new_a) + H.udiff("b.py", old_b, new_b)
    files = H.parse_diff(gold)
    assert H.rebuild(files, {"a.py": old_a, "b.py": old_b}) == gold


@pytest.mark.parametrize("k,kept", [
    (1, {**CH2, **CH3}), (2, {**CH1, **CH3}), (3, {**CH1, **CH2})])
def test_leave_one_out_modified_hunk(k, kept):
    files = H.parse_diff(gold_text())
    got = H.rebuild(files, {"pkg/m.py": OLD_TEXT}, exclude=k)
    want = H.udiff("pkg/m.py", OLD_TEXT, edit(OLD, kept)) + H.new_file_diff("pkg/new.py", NEW_FILE)
    assert got == want


def test_leave_one_out_new_file_hunk_is_one_unit():
    files = H.parse_diff(gold_text())
    got = H.rebuild(files, {"pkg/m.py": OLD_TEXT}, exclude=4)
    assert got == H.udiff("pkg/m.py", OLD_TEXT, NEW_TEXT)
    assert "/dev/null" not in got


def test_leave_one_out_drops_file_without_remaining_changes():
    new = edit(OLD, CH1)
    gold = H.udiff("pkg/m.py", OLD_TEXT, new) + H.new_file_diff("pkg/new.py", NEW_FILE)
    files = H.parse_diff(gold)
    assert len(H.hunk_refs(files)) == 2
    assert H.rebuild(files, {"pkg/m.py": OLD_TEXT}, exclude=1) == H.new_file_diff("pkg/new.py", NEW_FILE)


def test_rebuild_rejects_bad_exclude_and_tree():
    files = H.parse_diff(gold_text())
    with pytest.raises(H.HunkError):
        H.rebuild(files, {"pkg/m.py": OLD_TEXT}, exclude=5)
    with pytest.raises(H.HunkError):                      # değişen dosya yok
        H.rebuild(files, {})
    with pytest.raises(H.HunkError):                      # yeni dosya zaten var
        H.rebuild(files, {"pkg/m.py": OLD_TEXT, "pkg/new.py": ""})


def test_apply_hunks_rejects_mismatching_source():
    (f, _) = H.parse_diff(gold_text())
    with pytest.raises(H.HunkError):
        H.apply_hunks(OLD_TEXT.replace("line 4\n", "line four\n"), f.hunks)


@pytest.mark.parametrize("k", [1, 2, 3, 4])
def test_partial_plus_removed_hunk_equals_gold(k):
    files = H.parse_diff(gold_text())
    sources = {"pkg/m.py": OLD_TEXT}
    partial = H.parse_diff(H.rebuild(files, sources, exclude=k))
    removed = H.hunk_refs(files)[k - 1]
    assert H.add_hunk_back(partial, removed, sources) == H.apply_files(files, sources)
    assert H.apply_files(files, sources) == {"pkg/m.py": NEW_TEXT, "pkg/new.py": NEW_FILE}


def test_add_hunk_back_detects_wrong_partial():
    files = H.parse_diff(gold_text())
    sources = {"pkg/m.py": OLD_TEXT}
    refs = H.hunk_refs(files)
    wrong = H.parse_diff(H.rebuild(files, sources, exclude=2))   # hunk 2 yok, hunk 1 var
    # hunk 1'i geri eklemek: kısmi yama zaten hunk 1'i içerdiği için oturmamalı
    with pytest.raises(H.HunkError):
        H.add_hunk_back(wrong, refs[0], sources)


# --- controls.py ile biçim eşitliği (AST; controls.py çalıştırılmaz) --------------------

def _controls_tree():
    return ast.parse((ROOT / "scripts" / "controls.py").read_text(encoding="utf-8"))


def _assign(tree, name):
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
                isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node.value
    raise AssertionError(name)


def _func(tree, name):
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(name)


def test_test_re_and_skip_dirs_match_controls():
    tree = _controls_tree()
    call = _assign(tree, "TEST_RE")
    assert call.args[0].value == H.TEST_RE.pattern
    assert ast.literal_eval(_assign(tree, "SKIP_DIRS")) == H.SKIP_DIRS


@pytest.mark.parametrize("name", ["udiff", "read"])
def test_functions_match_controls(name):
    ours = ast.parse(inspect.getsource(getattr(H, name))).body[0]
    assert ast.dump(ours) == ast.dump(_func(_controls_tree(), name))


class _Rename(ast.NodeTransformer):
    def visit_Name(self, node):
        return ast.Name(id={"p": "path"}.get(node.id, node.id), ctx=node.ctx)


def _devnull_call(tree):
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and isinstance(n.func, ast.Attribute) and n.func.attr == "unified_diff"
             and any(k.arg == "fromfile" and isinstance(k.value, ast.Constant)
                     and k.value.value == "/dev/null" for k in n.keywords)]
    assert len(calls) == 1
    return calls[0]


def test_new_file_call_matches_controls():
    theirs = _Rename().visit(_devnull_call(_controls_tree()))
    ours = _devnull_call(ast.parse(inspect.getsource(H.new_file_diff)))
    assert ast.dump(ours) == ast.dump(theirs)


@pytest.mark.parametrize("path,ok", [
    ("pkg/m.py", True), ("tests/x.py", False), ("pkg/test_x.py", False),
    ("pkg/x_test.py", False), ("conftest.py", False), ("pkg/testing/x.py", False),
    ("backported_support/x.py", False), ("pkg/x.txt", False), ("../x.py", False),
    ("/abs/x.py", False), ("pkg//x.py", False),
    ("C:/x.py", False), ("C:x.py", False), ("pkg/a:b.py", False), ("./x.py", False),
    ("pkg/./x.py", False), ("pkg/x\t.py", False), ("pkg/x\r.py", False), ("pkg/x\n.py", False),
    ("pkg/x\x01.py", False), ("pkg/.hidden.py", True), ("pkg/a.b/x.py", True),
    ("pkg/ünicode_m.py", True), ("pkg/a b.py", True), ("pkg/a\x7fb.py", False),
    ("pkg/a\x85b.py", False), ("pkg/a b.py", False), ("pkg/a b.py", False)])
def test_path_problem(path, ok):
    assert (H.path_problem(path) is None) == ok


# --- betik ---------------------------------------------------------------------------

def _write_case(gold_dir, src_root, vid, gold, sources):
    (gold_dir / f"{vid}.diff").write_bytes(gold.encode("utf-8"))
    d = src_root / vid
    for rel, text in sources.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))
    (d / "pkg").mkdir(parents=True, exist_ok=True)
    (d / "pkg" / "untouched.py").write_bytes(b"pass\n")


def _write_sha(gold_dir):
    lines = [f"{sha(p.read_bytes())}  {p.name}\n" for p in sorted(gold_dir.glob("*.diff"))]
    (gold_dir / "sha256.txt").write_text("".join(lines), encoding="utf-8", newline="\n")


@pytest.fixture
def env(tmp_path):
    gold_dir, src_root, out = tmp_path / "gold", tmp_path / "src", tmp_path / "out"
    gold_dir.mkdir()
    _write_case(gold_dir, src_root, "CVE-A", gold_text(), {"pkg/m.py": OLD_TEXT})
    _write_case(gold_dir, src_root, "CVE-B", H.udiff("pkg/m.py", OLD_TEXT, edit(OLD, CH1)),
                {"pkg/m.py": OLD_TEXT})
    _write_sha(gold_dir)
    return gold_dir, src_root, out


def _run(gold_dir, src_root, out, expect=None, extra_root=None):
    if expect is None:                             # sentetik düzenekte dizindeki diff sayısı
        expect = len(list(gold_dir.glob("*.diff")))
    if extra_root is None:
        extra_root = gold_dir.parent / "src_extra"
    return MP.main(["--gold", str(gold_dir), "--src", str(src_root), "--src-extra", str(extra_root),
                    "--out", str(out), "--expect", str(expect)])


def _snapshot(out):
    return {p.relative_to(out).as_posix(): p.read_bytes()
            for p in sorted(out.rglob("*")) if p.is_file()}


def _manifest(out):
    lines = (out / "manifest.tsv").read_bytes().decode("utf-8").split("\n")
    assert lines[-1] == ""
    return [ln.split("\t") for ln in lines[:-1]]


def test_script_end_to_end(env):
    gold_dir, src_root, out = env
    assert _run(*env) == 0
    snap = _snapshot(out)
    assert sorted(snap) == ["CVE-A/h01.diff", "CVE-A/h02.diff", "CVE-A/h03.diff",
                            "CVE-A/h04.diff", "manifest.tsv"]
    files = H.parse_diff(gold_text())
    for k in range(1, 5):
        assert snap[f"CVE-A/h{k:02d}.diff"] == H.rebuild(
            files, {"pkg/m.py": OLD_TEXT}, exclude=k).encode("utf-8")
    rows = _manifest(out)
    assert tuple(rows[0]) == MP.MANIFEST_COLUMNS
    assert rows[1:] == [
        ["CVE-A", "1", "pkg/m.py", "3", "7", "3", "8", "2", "1", "0",
         sha(snap["CVE-A/h01.diff"]), "uretildi"],
        ["CVE-A", "2", "pkg/m.py", "18", "7", "19", "6", "0", "1", "0",
         sha(snap["CVE-A/h02.diff"]), "uretildi"],
        ["CVE-A", "3", "pkg/m.py", "33", "7", "33", "7", "1", "1", "0",
         sha(snap["CVE-A/h03.diff"]), "uretildi"],
        ["CVE-A", "4", "pkg/new.py", "0", "0", "1", "2", "2", "0", "1",
         sha(snap["CVE-A/h04.diff"]), "uretildi"],
        ["CVE-B", "1", "pkg/m.py", "3", "7", "3", "8", "2", "1", "0", "", "tek_hunk"],
    ]
    assert b"\r" not in snap["manifest.tsv"]


def test_script_single_hunk_writes_no_patch(env):
    _run(*env)
    assert not (env[2] / "CVE-B").exists()


def test_script_is_deterministic(env, tmp_path):
    gold_dir, src_root, out = env
    assert _run(*env) == 0
    first = _snapshot(out)
    assert _run(*env) == 0                         # aynı dizine ikinci koşu
    assert _snapshot(out) == first
    other = tmp_path / "out2"
    assert _run(gold_dir, src_root, other) == 0    # başka dizine
    assert _snapshot(other) == first


def test_script_removes_stale_patches(env):
    gold_dir, src_root, out = env
    (out / "CVE-A").mkdir(parents=True)
    (out / "CVE-A" / "h09.diff").write_bytes(b"old\n")
    (out / "CVE-Z").mkdir()
    (out / "CVE-Z" / "h01.diff").write_bytes(b"old\n")
    assert _run(*env) == 0
    assert not (out / "CVE-A" / "h09.diff").exists()
    assert not (out / "CVE-Z").exists()


def test_script_refuses_unexpected_file_in_out(env, capsys):
    gold_dir, src_root, out = env
    out.mkdir()
    (out / "notes.txt").write_bytes(b"keep\n")
    assert _run(*env) == 2
    assert (out / "notes.txt").read_bytes() == b"keep\n"
    assert not (out / "manifest.tsv").exists()


@pytest.mark.parametrize("breaker", [
    lambda g: (g / "CVE-A.diff").write_bytes((g / "CVE-A.diff").read_bytes() + b" "),
    lambda g: (g / "sha256.txt").write_text(
        (g / "sha256.txt").read_text(encoding="utf-8").splitlines(keepends=True)[0],
        encoding="utf-8", newline="\n"),                          # kaydı olmayan diff
    lambda g: (g / "CVE-C.diff").write_bytes(b""),                # sha'sı olmayan diff
    lambda g: (g / "sha256.txt").write_text("not a sha line\n", encoding="utf-8"),
    lambda g: (g / "sha256.txt").unlink(),
])
def test_script_stops_on_sha_problem(env, breaker, capsys):
    gold_dir, src_root, out = env
    breaker(gold_dir)
    assert _run(*env) == 2
    assert not out.exists()
    assert "HATA (girdi)" in capsys.readouterr().err


def test_script_default_expect_is_15():
    assert MP.EXPECTED_CASES == 15


@pytest.mark.parametrize("expect", [1, 3])
def test_script_stops_on_unexpected_case_count(env, expect, capsys):
    gold_dir, src_root, out = env
    assert _run(gold_dir, src_root, out, expect=expect) == 2
    assert not out.exists()
    assert f"örnek sayısı 2 != beklenen {expect}" in capsys.readouterr().err


def _assert_env_error(env, capsys, needle):
    gold_dir, src_root, out = env
    out.mkdir()
    (out / "manifest.tsv").write_bytes(b"old\n")   # önceki koşunun çıktısı dokunulmadan kalır
    assert _run(*env) == 3
    err = capsys.readouterr().err
    assert "HATA (ortam)" in err and needle in err
    assert _snapshot(out) == {"manifest.tsv": b"old\n"}


def test_script_env_error_when_git_missing(env, capsys, monkeypatch):
    monkeypatch.setattr(MP.shutil, "which", lambda name: None)
    _assert_env_error(env, capsys, "git PATH'te yok")


@pytest.mark.parametrize("exc", [
    FileNotFoundError(2, "No such file", "git"),
    PermissionError(13, "denied"),
    subprocess.TimeoutExpired(["git"], MP.GIT_TIMEOUT_S),
])
def test_script_env_error_on_git_call_failure(env, capsys, monkeypatch, exc):
    def boom(*a, **k):
        raise exc
    monkeypatch.setattr(MP.subprocess, "run", boom)   # yalnız çok hunk'lı CVE-A çağırır
    _assert_env_error(env, capsys, f"CVE-A: {type(exc).__name__}")


def test_script_env_error_on_input_read_failure(env, capsys, monkeypatch):
    def boom(*a, **k):
        raise PermissionError(13, "denied")
    monkeypatch.setattr(MP, "load_gold", boom)
    _assert_env_error(env, capsys, "girdi okunamadı: PermissionError")


def test_script_rejects_non_utf8_sha_file(env, capsys):
    gold_dir, src_root, out = env
    (gold_dir / "sha256.txt").write_bytes(b"\xff\xfe\n")
    assert _run(*env) == 2
    assert not out.exists()
    assert "sha256.txt UTF-8 değil" in capsys.readouterr().err


def test_script_env_error_on_write_failure(env, capsys, monkeypatch):
    def boom(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(MP, "write_outputs", boom)
    assert _run(*env) == 3
    assert "çıktı dizini yarım olabilir" in capsys.readouterr().err


def test_script_env_error_on_copy_failure(env, capsys, monkeypatch):
    def boom(*a, **k):
        raise OSError(5, "I/O error")
    monkeypatch.setattr(MP.shutil, "copytree", boom)
    _assert_env_error(env, capsys, "OSError")


def test_git_apply_check_passes_timeout(tmp_path, monkeypatch):
    seen = {}

    def fake(cmd, **k):
        seen.update(k)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(MP.subprocess, "run", fake)
    MP.git_apply_check(tmp_path, b"", tmp_path, "h01.diff")
    assert seen["timeout"] == MP.GIT_TIMEOUT_S


def test_script_rejects_gold_touching_test_file(env, capsys):
    gold_dir, src_root, out = env
    gold = H.udiff("tests/test_m.py", OLD_TEXT, NEW_TEXT)
    _write_case(gold_dir, src_root, "CVE-T", gold, {"tests/test_m.py": OLD_TEXT})
    _write_sha(gold_dir)
    assert _run(*env) == 1
    assert not (out / "CVE-T").exists()
    row = [r for r in _manifest(out) if r[0] == "CVE-T"]
    assert len(row) == 1 and row[0][1:11] == [""] * 10
    assert row[0][11].startswith("durdu: gold izin verilmeyen dosyaya dokunuyor (test dosyası")
    assert "HATA (CVE-T)" in capsys.readouterr().err
    assert (out / "CVE-A" / "h01.diff").exists()   # diğer örnekler etkilenmez


def test_script_stops_case_when_source_differs_from_gold(env):
    gold_dir, src_root, out = env
    (src_root / "CVE-A" / "pkg" / "m.py").write_bytes(OLD_TEXT.replace("line 6\n", "line six\n").encode())
    assert _run(*env) == 1
    row = [r for r in _manifest(out) if r[0] == "CVE-A"]
    assert row[0][11].startswith("durdu: gold zafiyetli ağaca uygulanamadı")
    assert not (out / "CVE-A").exists()


def test_script_missing_tree_message_has_no_machine_path(env):
    gold_dir, src_root, out = env
    shutil.rmtree(src_root / "CVE-A")
    assert _run(*env) == 1
    row = [r for r in _manifest(out) if r[0] == "CVE-A"]
    assert row[0][11] == "durdu: zafiyetli ağaç yok: data/src/CVE-A"
    assert str(src_root) not in (out / "manifest.tsv").read_text(encoding="utf-8")


def test_script_stops_case_when_new_file_exists(env):
    gold_dir, src_root, out = env
    (src_root / "CVE-A" / "pkg" / "new.py").write_bytes(b"")
    assert _run(*env) == 1
    row = [r for r in _manifest(out) if r[0] == "CVE-A"]
    assert row[0][11] == "durdu: yeni dosya zafiyetli ağaçta zaten var: pkg/new.py"


def test_script_uses_src_extra_for_untracked_file(env):
    gold_dir, src_root, out = env
    extra_root = gold_dir.parent / "src_extra"
    gold = H.udiff("pkg/extra.py", OLD_TEXT, edit(OLD, {**CH1, **CH2}))
    _write_case(gold_dir, src_root, "CVE-E", gold, {})
    _write_sha(gold_dir)
    ep = extra_root / "CVE-E" / "pkg" / "extra.py"
    ep.parent.mkdir(parents=True, exist_ok=True)
    ep.write_bytes(OLD_TEXT.encode("utf-8"))
    assert _run(gold_dir, src_root, out, extra_root=extra_root) == 0
    assert (out / "CVE-E" / "h01.diff").is_file()
    assert (out / "CVE-E" / "h02.diff").is_file()
    rows = [r for r in _manifest(out) if r[0] == "CVE-E"]
    assert [r[11] for r in rows] == ["uretildi", "uretildi"]


def test_script_stops_when_src_extra_shadows_src(env):
    gold_dir, src_root, out = env
    extra_root = gold_dir.parent / "src_extra"
    ep = extra_root / "CVE-A" / "pkg" / "m.py"
    ep.parent.mkdir(parents=True, exist_ok=True)
    ep.write_bytes(OLD_TEXT.encode("utf-8"))
    assert _run(gold_dir, src_root, out, extra_root=extra_root) == 1
    row = [r for r in _manifest(out) if r[0] == "CVE-A"]
    assert row[0][11] == "durdu: ek kaynak zafiyetli ağaçtaki dosyayı gölgeliyor: pkg/m.py"
    assert not (out / "CVE-A").exists()


def test_script_stops_when_new_file_exists_in_src_extra(env):
    gold_dir, src_root, out = env
    extra_root = gold_dir.parent / "src_extra"
    ep = extra_root / "CVE-A" / "pkg" / "new.py"
    ep.parent.mkdir(parents=True, exist_ok=True)
    ep.write_bytes(b"")
    assert _run(gold_dir, src_root, out, extra_root=extra_root) == 1
    row = [r for r in _manifest(out) if r[0] == "CVE-A"]
    assert row[0][11] == "durdu: yeni dosya zafiyetli ağaçta zaten var: pkg/new.py"
    assert not (out / "CVE-A").exists()


def test_script_stops_when_src_extra_has_disallowed_path(env):
    gold_dir, src_root, out = env
    extra_root = gold_dir.parent / "src_extra"
    ep = extra_root / "CVE-A" / "tests" / "test_x.py"
    ep.parent.mkdir(parents=True, exist_ok=True)
    ep.write_bytes(b"pass\n")
    assert _run(gold_dir, src_root, out, extra_root=extra_root) == 1
    row = [r for r in _manifest(out) if r[0] == "CVE-A"]
    assert row[0][11].startswith("durdu: ek kaynakta izin verilmeyen dosya (")
    assert "tests/test_x.py" in row[0][11]
    assert not (out / "CVE-A").exists()


@pytest.mark.parametrize("setup_extra", [
    lambda er: er.write_bytes(b"not a dir\n"),
    lambda er: (er.mkdir(), (er / "stray.txt").write_bytes(b"x\n")),
    lambda er: (er / "CVE-Z").mkdir(parents=True),
])
def test_script_rejects_bad_src_extra_root(env, capsys, setup_extra):
    gold_dir, src_root, out = env
    extra_root = gold_dir.parent / "src_extra"
    setup_extra(extra_root)
    assert _run(gold_dir, src_root, out, extra_root=extra_root) == 2
    assert not out.exists()
    assert "HATA (girdi)" in capsys.readouterr().err


def test_script_stops_when_src_extra_dir_shadows_src_file(env):
    gold_dir, src_root, out = env
    (src_root / "CVE-A" / "pkg" / "sub").write_bytes(b"file in src\n")
    extra_root = gold_dir.parent / "src_extra"
    ep = extra_root / "CVE-A" / "pkg" / "sub" / "a.py"
    ep.parent.mkdir(parents=True, exist_ok=True)
    ep.write_bytes(b"x = 1\n")
    assert _run(gold_dir, src_root, out, extra_root=extra_root) == 1
    row = [r for r in _manifest(out) if r[0] == "CVE-A"]
    assert row[0][11] == "durdu: ek kaynak zafiyetli ağaçtaki dosyayı gölgeliyor: pkg/sub"
    assert not (out / "CVE-A").exists()


def test_script_env_error_when_src_extra_walk_fails(env, capsys, monkeypatch):
    gold_dir, src_root, out = env
    extra_root = gold_dir.parent / "src_extra"
    (extra_root / "CVE-A").mkdir(parents=True)

    def boom_walk(top, followlinks=False, onerror=None):
        onerror(PermissionError(13, "denied"))
        return iter(())

    monkeypatch.setattr(MP.os, "walk", boom_walk)
    _assert_env_error(env, capsys, "CVE-A: PermissionError")


def test_build_case_stops_when_extra_dir_is_file(tmp_path):
    src_dir = tmp_path / "src" / "CVE-A"
    (src_dir / "pkg").mkdir(parents=True)
    (src_dir / "pkg" / "m.py").write_bytes(OLD_TEXT.encode("utf-8"))
    extra_file = tmp_path / "not_a_dir"
    extra_file.write_bytes(b"x\n")
    res = MP.build_case("CVE-A", gold_text().encode("utf-8"), src_dir, extra_file)
    assert res.error is not None
    assert res.error.startswith("ek kaynak yolu dizin değil")
    assert res.rows == [("CVE-A",) + ("",) * (len(MP.MANIFEST_COLUMNS) - 2)
                        + (f"durdu: {res.error}",)]


def test_git_apply_check_failure_is_reported(tmp_path):
    tree = tmp_path / "tree"
    (tree / "pkg").mkdir(parents=True)
    (tree / "pkg" / "m.py").write_bytes(b"something else\n")
    scratch = tmp_path / "s"
    scratch.mkdir()
    with pytest.raises(MP.CaseError, match="git apply --check"):
        MP.git_apply_check(tree, H.udiff("pkg/m.py", OLD_TEXT, NEW_TEXT).encode(), scratch, "h01.diff")


def _crlf_check(tmp_path, last_eol):
    old = "".join(base(eol="\r\n", last_eol=last_eol))
    new = edit(base(eol="\r\n", last_eol=last_eol), {3: ["x\r\n"], 37: ["y\r\n"]})
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "w.py").write_bytes(old.encode())
    scratch = tmp_path / "s"
    scratch.mkdir()
    MP.git_apply_check(tree, H.udiff("w.py", old, new).encode(), scratch, "h01.diff")


def test_git_apply_check_passes_on_crlf_tree(tmp_path):
    _crlf_check(tmp_path, last_eol=True)


def test_git_apply_check_reports_missing_final_newline_in_context(tmp_path):
    # difflib '\ No newline at end of file' yazmaz; son satır bağlamdaysa git bozuk yama der.
    # controls.py biçiminin sınırı: sessizce geçmez, örnek durur.
    with pytest.raises(MP.CaseError, match="corrupt patch"):
        _crlf_check(tmp_path, last_eol=False)


# --- deney bütünlüğü: varyant, payload, exploit testi, advisory okunmaz -----------------

def _non_doc_strings(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    docs = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                docs.add(id(first.value))
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in docs:
            out.append(node.value.lower())
        elif isinstance(node, ast.Name):
            out.append(node.id.lower())
        elif isinstance(node, ast.Attribute):
            out.append(node.attr.lower())
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            out.extend((getattr(node, "module", None) or "").lower().split(".")
                       + [a.name.lower() for a in node.names])
    return out


@pytest.mark.parametrize("rel", ["aegis/hunks.py", "scripts/make_partial_patches.py"])
def test_no_variant_payload_exploit_or_advisory_access(rel):
    words = _non_doc_strings(ROOT / rel)
    for bad in ("variant", "payload", "exploit", "advisor", "aegis.db", "sqlite"):
        assert not [w for w in words if bad in w], (rel, bad)
