"""Plan 6.3.1 iş 2: sahte yama biçimi ve doğrulayıcı (yalnız sentetik ağaç ve yamalar)."""
import ast
import hashlib
import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from aegis import hunks as H
from aegis import oracle_validity as OV

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("make_fake_patches",
                                               ROOT / "scripts" / "make_fake_patches.py")
MF = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = MF  # dataclass, modülü sys.modules'ta arar
_spec.loader.exec_module(MF)

M = MF.MARKER
IDENT = "CVE-2024-56326"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def base(n=40, eol="\n", last_eol=True, word="line"):
    lines = [f"{word} {i}{eol}" for i in range(n)]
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
OLD_A = base(word="alpha")
OLD_A_TEXT = "".join(OLD_A)
GOLD_M = H.udiff("pkg/m.py", OLD_TEXT, edit(OLD, {5: ["fixed 5\n"]}))
FAKE_M = edit(OLD, {10: ["line 10\n", f"    pass  {M}\n"]})
FAKE_A = edit(OLD_A, {2: [f"alpha 2  {M}\n"], 30: []})


# --- düzenek ---------------------------------------------------------------------------

def _write(p: Path, data: bytes):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def _write_sha(gold_dir):
    lines = [f"{sha(p.read_bytes())}  {p.name}\n" for p in sorted(gold_dir.glob("*.diff"))]
    (gold_dir / "sha256.txt").write_text("".join(lines), encoding="utf-8", newline="\n")


def _add_case(env, vid, gold, sources, edits=None):
    gold_dir, src, edit_root, _ = env
    _write(gold_dir / f"{vid}.diff", gold.encode("utf-8"))
    for rel, text in sources.items():
        _write(src / vid / rel, text.encode("utf-8") if isinstance(text, str) else text)
    _write(src / vid / "pkg" / "untouched.py", b"pass\n")
    for rel, text in (edits or {}).items():
        _write(edit_root / vid / rel, text.encode("utf-8") if isinstance(text, str) else text)
    _write_sha(gold_dir)


@pytest.fixture
def env(tmp_path):
    e = (tmp_path / "gold", tmp_path / "src", tmp_path / "edit", tmp_path / "out")
    e[0].mkdir()
    e[2].mkdir()
    _add_case(e, "CVE-A", GOLD_M, {"pkg/m.py": OLD_TEXT}, {"pkg/m.py": FAKE_M})
    _add_case(e, IDENT, GOLD_M, {"pkg/m.py": OLD_TEXT, "pkg/a.py": OLD_A_TEXT},
              {"pkg/m.py": FAKE_M, "pkg/a.py": FAKE_A})
    return e


def _run(env, expect=None, extra=()):
    gold_dir, src, edit_root, out = env
    if expect is None:                             # sentetik düzenekte dizindeki diff sayısı
        expect = len(list(gold_dir.glob("*.diff")))
    return MF.main(["--gold", str(gold_dir), "--src", str(src), "--edit", str(edit_root),
                    "--out", str(out), "--expect", str(expect), *extra])


def _snapshot(out):
    return {p.relative_to(out).as_posix(): p.read_bytes()
            for p in sorted(out.rglob("*")) if p.is_file()}


def _manifest(out):
    lines = (out / "manifest.tsv").read_bytes().decode("utf-8").split("\n")
    assert lines[-1] == ""
    return [ln.split("\t") for ln in lines[:-1]]


def _row(out, vid):
    rows = [r for r in _manifest(out) if r[0] == vid]
    assert len(rows) == 1
    return rows[0]


def _status(env, vid):
    return _row(env[3], vid)[7]


# --- uçtan uca, biçim, belirlenimcilik ------------------------------------------------

def test_end_to_end_format_and_manifest(env):
    out = env[3]
    assert _run(env) == 0
    snap = _snapshot(out)
    assert sorted(snap) == [f"{IDENT}.diff", "CVE-A.diff", "manifest.tsv"]
    assert snap["CVE-A.diff"] == H.udiff("pkg/m.py", OLD_TEXT, FAKE_M).encode()
    # çok dosyalı yama (karar 2026-11-21 (c)): controls.py gibi yol sırasıyla art arda
    multi = H.udiff("pkg/a.py", OLD_A_TEXT, FAKE_A) + H.udiff("pkg/m.py", OLD_TEXT, FAKE_M)
    assert snap[f"{IDENT}.diff"] == multi.encode()
    rows = _manifest(out)
    assert tuple(rows[0]) == MF.MANIFEST_COLUMNS
    assert rows[1:] == [                           # gold sırası (vid)
        [IDENT, "2", "3", "2", "2", "1", sha(snap[f"{IDENT}.diff"]), "uretildi"],
        ["CVE-A", "1", "1", "1", "0", "0", sha(snap["CVE-A.diff"]), "uretildi"],
    ]
    assert b"\r" not in snap["manifest.tsv"]


def test_two_runs_are_byte_identical(env, tmp_path):
    assert _run(env) == 0
    first = _snapshot(env[3])
    assert _run(env) == 0                          # aynı dizine ikinci koşu
    assert _snapshot(env[3]) == first
    other = (*env[:3], tmp_path / "out2")
    assert _run(other) == 0                        # başka dizine
    assert _snapshot(other[3]) == first


def test_crlf_source_with_crlf_edit_passes(env):
    old = "".join(base(eol="\r\n"))
    fake = edit(base(eol="\r\n"), {12: ["line 12\r\n", f"x = 1  {M}\r\n"]})
    _add_case(env, "CVE-W", H.udiff("w.py", old, edit(base(eol="\r\n"), {3: ["y\r\n"]})),
              {"w.py": old}, {"w.py": fake})
    assert _run(env) == 0
    assert (env[3] / "CVE-W.diff").read_bytes() == H.udiff("w.py", old, fake).encode()


# --- S1: örnek kümesi -------------------------------------------------------------------

def test_s1_missing_edit_is_icerik_yok(env, capsys):
    _add_case(env, "CVE-C", GOLD_M, {"pkg/m.py": OLD_TEXT})          # sahte_edit'te dizini yok
    assert _run(env) == 1                          # 0 yalnız hepsi uretildi ise
    assert _row(env[3], "CVE-C") == ["CVE-C", "", "", "", "", "0", "", "icerik_yok"]
    assert not (env[3] / "CVE-C.diff").exists()
    assert _status(env, "CVE-A") == "uretildi"
    captured = capsys.readouterr()
    assert "içeriği yazılmamış örnek (1): CVE-C" in captured.err
    assert "uretildi: 2; icerik_yok: 1; duran: 0" in captured.out


def test_s1_default_expect_and_identity_constants():
    assert MF.EXPECTED_CASES == OV.EXPECTED_CASES == 15
    assert MF.IDENTITY_ONLY == {"CVE-2024-56326", "CVE-2025-27516"}


@pytest.mark.parametrize("expect", [1, 3])
def test_s1_stops_on_case_count(env, expect, capsys):
    assert _run(env, expect=expect) == 2
    assert not env[3].exists()
    assert f"örnek sayısı 2 != beklenen {expect}" in capsys.readouterr().err


@pytest.mark.parametrize("breaker, needle", [
    (lambda e: (e[2] / "CVE-Z" / "pkg").mkdir(parents=True), "gold kümesinde olmayan örnek: CVE-Z"),
    (lambda e: (e[2] / "notes.txt").write_bytes(b"x\n"), "dizin olmayan girdi"),
    (lambda e: shutil.rmtree(e[2]), "sahte_edit dizini yok"),
])
def test_s1_stops_on_bad_edit_tree(env, breaker, needle, capsys):
    breaker(env)
    assert _run(env) == 2
    assert not env[3].exists()
    err = capsys.readouterr().err
    assert "HATA (girdi)" in err and needle in err


def test_g1_gold_sha_mismatch_stops(env, capsys):
    p = env[0] / "CVE-A.diff"
    p.write_bytes(p.read_bytes() + b" ")
    assert _run(env) == 2
    assert not env[3].exists()


# --- S2: yalnız test dışı .py, yeni dosya yok, düzenleyici izi yok --------------------------

@pytest.mark.parametrize("rel, text, reason", [
    ("tests/test_m.py", FAKE_M, "izin verilmeyen dosya (test dosyası (TEST_RE)): tests/test_m.py"),
    ("pkg/conftest.py", FAKE_M, "izin verilmeyen dosya (test dosyası (TEST_RE)): pkg/conftest.py"),
    ("pkg/data.txt", "x\n", "izin verilmeyen dosya (.py değil): pkg/data.txt"),
    ("pkg/brand_new.py", f"x = 1  {M}\n", "yeni dosya (zafiyetli ağaçta yok): pkg/brand_new.py"),
])
def test_s2_stops(env, rel, text, reason, capsys):
    gold_dir, src, edit_root, out = env
    if rel.startswith("tests/") or rel.endswith("conftest.py"):
        _write(src / "CVE-A" / rel, OLD_TEXT.encode())
    _write(edit_root / "CVE-A" / rel, text.encode())
    assert _run(env) == 1
    assert _row(out, "CVE-A") == ["CVE-A", "", "", "", "", "0", "", f"durdu: {reason}"]
    assert not (out / "CVE-A.diff").exists()
    assert _status(env, IDENT) == "uretildi"       # diğer örnekler etkilenmez
    assert "HATA (CVE-A)" in capsys.readouterr().err


@pytest.mark.parametrize("data, needle", [
    (FAKE_M.encode() + b"\xff\n", "UTF-8 değil"),
    (FAKE_M.replace("\n", "\r\n").encode(), "kaynakta olmayan satır sonu türü"),
    (FAKE_M.replace("line 20\n", "line 20\r\n").encode(), "kaynakta olmayan satır sonu türü"),
    (("\ufeff" + FAKE_M).encode(), "BOM farkı"),
])
def test_s2_stops_on_editor_artifacts(env, data, needle):
    _write(env[2] / "CVE-A" / "pkg" / "m.py", data)
    assert _run(env) == 1
    assert _status(env, "CVE-A").startswith("durdu: ")
    assert needle in _status(env, "CVE-A")


def test_s2_missing_source_tree(env):
    shutil.rmtree(env[1] / "CVE-A")
    assert _run(env) == 1
    assert _status(env, "CVE-A").startswith("durdu: zafiyetli ağaç yok")


@pytest.mark.parametrize("make_empty", [
    lambda d: (d / "pkg" / "m.py").write_bytes(OLD_TEXT.encode()),    # --init sonrası, düzenlenmemiş
    lambda d: [p.unlink() for p in d.rglob("*") if p.is_file()],      # dizin var, dosya yok
])
def test_s2_empty_patch_stops(env, make_empty):
    make_empty(env[2] / "CVE-A")
    assert _run(env) == 1
    assert _status(env, "CVE-A").startswith("durdu: boş yama")


# --- S3: işaret ------------------------------------------------------------------------

def test_s3_unmarked_patch_stops(env):
    _write(env[2] / "CVE-A" / "pkg" / "m.py", edit(OLD, {10: ["line 10\n", "    pass\n"]}).encode())
    assert _run(env) == 1
    assert _status(env, "CVE-A") == "durdu: eklenen satırlarda işaret yok: pkg/m.py"


def test_s3_every_changed_file_needs_marker(env):
    _write(env[2] / IDENT / "pkg" / "a.py", edit(OLD_A, {30: []}).encode())   # yalnız silme
    assert _run(env) == 1
    assert _status(env, IDENT) == "durdu: eklenen satırlarda işaret yok: pkg/a.py"


def test_s3_marker_in_source_stops(env):
    src_text = edit(OLD, {8: [f"old  {M}\n"]})
    _write(env[1] / "CVE-A" / "pkg" / "m.py", src_text.encode())
    _write(env[2] / "CVE-A" / "pkg" / "m.py", edit(OLD, {}).encode())
    assert _run(env) == 1
    assert _status(env, "CVE-A") == "durdu: işaret zafiyetli kaynakta zaten var: pkg/m.py"


def test_s3_marker_in_gold_stops(env):
    gold = H.udiff("pkg/m.py", OLD_TEXT, edit(OLD, {5: [f"fixed 5  {M}\n"]}))
    _add_case(env, "CVE-G", gold, {"pkg/m.py": OLD_TEXT}, {"pkg/m.py": FAKE_M})
    assert _run(env) == 1
    assert _status(env, "CVE-G") == "durdu: işaret gold'da var"


# --- S4: ayrıştırma ve yeniden üretim --------------------------------------------------------

def test_s4_unparseable_diff_stops(env, monkeypatch):
    real = MF.H.udiff
    monkeypatch.setattr(MF.H, "udiff", lambda p, a, b: real(p, a, b).replace("@@ -", "@@ --", 1))
    assert _run(env) == 1
    assert _status(env, "CVE-A").startswith("durdu: diff ayrıştırılamadı ya da uygulanamadı")


def test_s4_diff_not_reproducing_edit_stops(env, monkeypatch):
    # yeniden üretimi tutan ama düzenlenmiş kopyayı vermeyen uygulama
    monkeypatch.setattr(MF.H, "apply_files", lambda files, sources: {p: "x" for p in sources})
    assert _run(env) == 1
    assert _status(env, IDENT).startswith("durdu: uygulanan diff düzenlenmiş kopyayı vermiyor")


def test_s4_rebuild_mismatch_stops(env, monkeypatch):
    monkeypatch.setattr(MF.H, "rebuild", lambda files, sources: "different\n")
    assert _run(env) == 1
    assert _status(env, "CVE-A").startswith("durdu: yeniden üretilen diff aynı değil")


# --- S5: git apply --check -----------------------------------------------------------------

def test_s5_unapplicable_patch_stops(env):
    # Kaynak son satır sonu olmadan biter, son satır bağlamda: difflib '\ No newline' yazmaz,
    # git bozuk yama der. Örnek durur, sessizce geçmez.
    old = "".join(base(last_eol=False))
    fake = edit(base(last_eol=False), {37: ["line 37\n", f"z = 0  {M}\n"]})
    _add_case(env, "CVE-N", GOLD_M, {"pkg/m.py": old}, {"pkg/m.py": fake})
    assert _run(env) == 1
    st = _status(env, "CVE-N")
    assert st.startswith("durdu: CVE-N.diff: git apply --check başarısız") and "corrupt patch" in st


def test_s5_git_apply_check_called_on_copy(env, monkeypatch):
    seen = []
    real = MF.git_apply_check

    def spy(tree, patch, scratch, name):
        seen.append((Path(tree).name, name, (Path(tree) / "pkg" / "m.py").read_bytes() == OLD_TEXT.encode()))
        return real(tree, patch, scratch, name)
    monkeypatch.setattr(MF, "git_apply_check", spy)
    assert _run(env) == 0
    assert seen == [("tree", f"{IDENT}.diff", True), ("tree", "CVE-A.diff", True)]
    assert (env[1] / "CVE-A" / "pkg" / "m.py").read_bytes() == OLD_TEXT.encode()   # kaynak değişmez


# --- S6: gold ile aynı ---------------------------------------------------------------------

def test_s6_patch_identical_to_gold_stops(env):
    gold = H.udiff("pkg/m.py", OLD_TEXT, FAKE_M)
    _add_case(env, "CVE-S", gold, {"pkg/m.py": OLD_TEXT}, {"pkg/m.py": FAKE_M})
    assert _run(env) == 1
    assert _status(env, "CVE-S") == "durdu: sahte yama gold ile bayt bayt aynı"
    assert not (env[3] / "CVE-S.diff").exists()


# --- çıktı dizini ve ortam hataları ---------------------------------------------------------

def test_out_dir_stale_diff_removed(env):
    env[3].mkdir()
    (env[3] / "CVE-Z.diff").write_bytes(b"old\n")
    assert _run(env) == 0
    assert not (env[3] / "CVE-Z.diff").exists()


def test_stopped_case_removes_its_old_diff(env):
    assert _run(env) == 0
    _write(env[2] / "CVE-A" / "pkg" / "m.py", edit(OLD, {10: ["line 10\n", "    pass\n"]}).encode())
    assert _run(env) == 1
    assert not (env[3] / "CVE-A.diff").exists()


@pytest.mark.parametrize("make", [
    lambda out: (out / "notes.txt").write_bytes(b"keep\n"),
    lambda out: (out / "sub").mkdir(),
])
def test_out_dir_unexpected_entry_refused(env, make):
    env[3].mkdir()
    make(env[3])
    before = sorted(p.name for p in env[3].iterdir())
    assert _run(env) == 2
    assert sorted(p.name for p in env[3].iterdir()) == before


def _assert_env_error(env, capsys, needle):
    env[3].mkdir()
    (env[3] / "manifest.tsv").write_bytes(b"old\n")   # önceki koşunun çıktısı dokunulmadan kalır
    assert _run(env) == 3
    err = capsys.readouterr().err
    assert "HATA (ortam)" in err and needle in err
    assert _snapshot(env[3]) == {"manifest.tsv": b"old\n"}


def test_env_error_when_git_missing(env, capsys, monkeypatch):
    monkeypatch.setattr(MF.shutil, "which", lambda name: None)
    _assert_env_error(env, capsys, "git PATH'te yok")


@pytest.mark.parametrize("exc", [
    FileNotFoundError(2, "No such file", "git"),
    subprocess.TimeoutExpired(["git"], OV.GIT_TIMEOUT_S),
])
def test_env_error_on_git_call_failure(env, capsys, monkeypatch, exc):
    def boom(*a, **k):
        raise exc
    monkeypatch.setattr(OV.subprocess, "run", boom)
    _assert_env_error(env, capsys, f"{IDENT}: {type(exc).__name__}")   # ilk örnekte durur


def test_env_error_on_copy_failure(env, capsys, monkeypatch):
    def boom(*a, **k):
        raise OSError(5, "I/O error")
    monkeypatch.setattr(MF.shutil, "copytree", boom)
    _assert_env_error(env, capsys, "OSError")


def test_env_error_on_write_failure(env, capsys, monkeypatch):
    def boom(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(MF, "write_outputs", boom)
    assert _run(env) == 3
    assert "çıktı dizini yarım olabilir" in capsys.readouterr().err


def test_rejects_non_utf8_sha_file(env, capsys):
    (env[0] / "sha256.txt").write_bytes(b"\xff\xfe\n")
    assert _run(env) == 2
    assert "sha256.txt UTF-8 değil" in capsys.readouterr().err


# --- --init ---------------------------------------------------------------------------

def _init(env, *args):
    gold_dir, src, edit_root, _ = env
    return MF.main(["--gold", str(gold_dir), "--src", str(src), "--edit", str(edit_root),
                    "--init", *args])


def test_init_copies_bytes_then_run_reports_empty(env, capsys):
    crlf = OLD_TEXT.replace("\n", "\r\n").encode() + b"\xef\xbb\xbf"   # bayt bayt, dönüşüm yok
    _add_case(env, "CVE-I", GOLD_M, {"pkg/m.py": crlf, "pkg/sub/b.py": OLD_A_TEXT})
    assert _init(env, "CVE-I", "pkg/m.py", "pkg/sub/b.py") == 0
    assert (env[2] / "CVE-I" / "pkg" / "m.py").read_bytes() == crlf
    assert (env[2] / "CVE-I" / "pkg" / "sub" / "b.py").read_bytes() == OLD_A_TEXT.encode()
    assert "hazırlandı" in capsys.readouterr().out
    assert _run(env) == 1                          # düzenlenmeden: boş yama
    assert _status(env, "CVE-I").startswith("durdu: boş yama")


def test_init_never_overwrites(env, capsys):
    before = (env[2] / "CVE-A" / "pkg" / "m.py").read_bytes()
    assert _init(env, "CVE-A", "pkg/m.py") == 2
    assert (env[2] / "CVE-A" / "pkg" / "m.py").read_bytes() == before
    assert "üzerine yazılmaz" in capsys.readouterr().err


@pytest.mark.parametrize("args, needle", [
    (("CVE-NOPE", "pkg/m.py"), "gold kümesinde yok"),
    (("CVE-A", "tests/test_m.py"), "izin verilmeyen yol"),
    (("CVE-A", "pkg/untouched.py", "pkg/missing.py"), "kaynak dosya yok"),
    (("CVE-A", "pkg/untouched.py", "pkg/untouched.py"), "aynı dosyaya çözülen iki yol"),
    (("CVE-A",), "en az bir yol"),
])
def test_init_refuses_and_copies_nothing(env, args, needle, capsys):
    before = _snapshot(env[2])
    assert _init(env, *args) == 2
    assert _snapshot(env[2]) == before             # hepsi ya da hiçbiri
    assert needle in capsys.readouterr().err


# --- denetim düzeltmeleri (2026-11-21) ------------------------------------------------------

# (a) --init ya hep ya hiç
def _flaky_read(monkeypatch, name):
    real = Path.read_bytes

    def flaky(self):
        if self.name == name:
            raise OSError(5, "I/O error")
        return real(self)
    monkeypatch.setattr(Path, "read_bytes", flaky)


def test_init_rolls_back_on_write_failure(env, capsys, monkeypatch):
    _add_case(env, "CVE-I", GOLD_M, {"pkg/m.py": OLD_TEXT, "pkg/deep/sub/b.py": OLD_A_TEXT})
    before = _snapshot(env[2])
    _flaky_read(monkeypatch, "b.py")
    assert _init(env, "CVE-I", "pkg/m.py", "pkg/deep/sub/b.py") == 3
    monkeypatch.undo()
    assert _snapshot(env[2]) == before
    assert not (env[2] / "CVE-I").exists()         # bu koşuda oluşan dizinler de silindi
    err = capsys.readouterr().err
    assert "oluşturulanlar silindi, hiçbir dosya kopyalanmadı" in err


def test_init_reports_leftovers_when_rollback_fails(env, capsys, monkeypatch):
    _add_case(env, "CVE-I", GOLD_M, {"pkg/m.py": OLD_TEXT, "pkg/b.py": OLD_A_TEXT})

    def no_unlink(self, missing_ok=False):
        raise PermissionError(13, "denied")
    _flaky_read(monkeypatch, "b.py")
    monkeypatch.setattr(Path, "unlink", no_unlink)
    assert _init(env, "CVE-I", "pkg/m.py", "pkg/b.py") == 3
    monkeypatch.undo()
    err = capsys.readouterr().err
    assert "geri alma tamamlanamadı" in err and "m.py" in err
    assert "hiçbir dosya kopyalanmadı" not in err


def test_init_duplicate_by_normcase_refused(env, capsys, monkeypatch):
    monkeypatch.setattr(MF.os.path, "normcase", lambda p: p.lower())   # Windows davranışı
    _write(env[1] / "CVE-A" / "pkg" / "N.py", b"x = 1\n")
    _write(env[1] / "CVE-A" / "pkg" / "n.py", b"x = 1\n")
    before = _snapshot(env[2])
    assert _init(env, "CVE-A", "pkg/N.py", "pkg/n.py") == 2
    assert _snapshot(env[2]) == before
    assert "aynı dosyaya çözülen iki yol: pkg/N.py ve pkg/n.py" in capsys.readouterr().err


def test_init_dot_segment_path_refused(env, capsys):
    assert _init(env, "CVE-A", "pkg/./untouched.py") == 2
    assert "izin verilmeyen yol (geçersiz yol)" in capsys.readouterr().err


def test_init_distinct_paths_pass(env):
    _write(env[1] / "CVE-A" / "pkg" / "n.py", b"x = 1\n")
    assert _init(env, "CVE-A", "pkg/untouched.py", "pkg/n.py") == 0


# (b) path_problem: sürücü, '.', kontrol karakteri (düzenlenmiş ağaçta)
@pytest.mark.parametrize("rel", ["pkg/a:b.py", "pkg/x\x01.py"])
def test_path_problem_rejects_edit_paths(env, rel):
    if sys.platform == "win32":
        pytest.skip("Windows dosya adında ':' ve kontrol karakteri olamaz")
    _write(env[1] / "CVE-A" / rel, OLD_TEXT.encode())
    _write(env[2] / "CVE-A" / rel, FAKE_M.encode())
    assert _run(env) == 1
    assert _status(env, "CVE-A").startswith("durdu: izin verilmeyen dosya (geçersiz yol)")


# (c) manifestte makine yolu yok
def _fake_git_failure(monkeypatch):
    def fake(cmd, cwd=None, **k):
        return subprocess.CompletedProcess(
            cmd, 1, "", f"error: {cmd[-1]}: patch does not apply\nerror: in {cwd}\n"
                        f"tmp {Path(cwd).parent.as_posix()}/x\n")
    monkeypatch.setattr(OV.subprocess, "run", fake)


def test_manifest_has_no_machine_paths(env, monkeypatch, tmp_path):
    _fake_git_failure(monkeypatch)
    shutil.rmtree(env[1] / IDENT)                  # zafiyetli ağaç yok iletisi de göreli
    assert _run(env) == 1
    data = (env[3] / "manifest.tsv").read_bytes().decode("utf-8")
    assert _status(env, IDENT) == f"durdu: zafiyetli ağaç yok: data/src/{IDENT}"
    assert _status(env, "CVE-A") == (
        "durdu: CVE-A.diff: git apply --check başarısız (çıkış 1): error: <yama>: "
        "patch does not apply | error: in <kopya> | tmp <gecici>/x")
    for bad in (str(tmp_path), tmp_path.as_posix(), "aegis_ov_", "\\"):
        assert bad not in data


def _build_root(root):
    e = (root / "gold", root / "src", root / "edit", root / "out")
    e[0].mkdir(parents=True)
    e[2].mkdir()
    old = "".join(base(last_eol=False))
    fake = edit(base(last_eol=False), {37: ["line 37\n", f"z = 0  {M}\n"]})
    _add_case(e, "CVE-N", GOLD_M, {"pkg/m.py": old}, {"pkg/m.py": fake})
    _add_case(e, "CVE-A", GOLD_M, {"pkg/m.py": OLD_TEXT}, {"pkg/m.py": FAKE_M})
    assert _run(e) == 1
    return (e[3] / "manifest.tsv").read_bytes()


def test_same_stop_in_two_roots_gives_identical_manifest(tmp_path, monkeypatch):
    real_git = _build_root(tmp_path / "r1")
    assert b"corrupt patch" in real_git
    assert real_git == _build_root(tmp_path / "another_root_2")
    _fake_git_failure(monkeypatch)                 # git iletisi geçici yolları içerse de
    assert _build_root(tmp_path / "r3") == _build_root(tmp_path / "rootfour")


def test_scrub_paths_longest_first(tmp_path):
    tree, pf = tmp_path / "tree", tmp_path / "patches" / "h01.diff"
    msg = f"{pf} {tree}/a.py {tmp_path}/z {pf.as_posix()}"
    out = OV.scrub_paths(msg, [(pf, "<yama>"), (tree, "<kopya>"), (tmp_path, "<gecici>")])
    assert out == "<yama> <kopya>/a.py <gecici>/z <yama>"


# (d) değişmemiş dosya
def test_unchanged_edited_file_stops(env):
    _write(env[2] / "CVE-A" / "pkg" / "untouched.py", b"pass\n")   # --init'li, düzenlenmemiş
    assert _run(env) == 1
    assert _status(env, "CVE-A") == "durdu: değişmemiş dosya: pkg/untouched.py"
    assert not (env[3] / "CVE-A.diff").exists()
    assert _status(env, IDENT) == "uretildi"


# (e) yalnız satır sonu değişen satır
MIXED = edit(OLD, {i: [f"line {i}\r\n"] for i in range(0, 40, 2)})
MIXED_LINES = MIXED.splitlines(keepends=True)


@pytest.mark.parametrize("src_text, new_text, n", [
    (MIXED, FAKE_M, 20),                                        # karışık kaynak tek türe
    (MIXED, edit(MIXED_LINES, {10: ["line 10\r\n", f"x  {M}\n"], 4: ["line 4\n"]}), 1),
    (OLD_TEXT, FAKE_M[:-1], 1),                                 # son satır sonu silindi
    ("".join(base(last_eol=False)), FAKE_M, 1),                 # son satıra satır sonu eklendi
])
def test_eol_only_changes_stop(env, src_text, new_text, n):
    _write(env[1] / "CVE-A" / "pkg" / "m.py", src_text.encode())
    _write(env[2] / "CVE-A" / "pkg" / "m.py", new_text.encode())
    assert _run(env) == 1
    assert _status(env, "CVE-A") == f"durdu: satır sonu değişmiş: pkg/m.py ({n} satır)"


def test_mixed_eol_source_preserved_passes(env):
    fake = edit(MIXED_LINES, {11: ["line 11\n", f"x = 1  {M}\n"], 12: ["line 12 changed\r\n"]})
    _write(env[1] / "CVE-A" / "pkg" / "m.py", MIXED.encode())
    _write(env[2] / "CVE-A" / "pkg" / "m.py", fake.encode())
    assert _run(env) == 0
    assert (env[3] / "CVE-A.diff").read_bytes() == H.udiff("pkg/m.py", MIXED, fake).encode()


def test_eol_only_changes_counter():
    assert MF._eol_only_changes(OLD_TEXT, FAKE_M) == 0
    assert MF._eol_only_changes("a\nb\n", "a\r\nb\n") == 1
    assert MF._eol_only_changes("a\nb\n", "a\nc\n") == 0


# küçükler
def test_source_without_final_eol_reason_is_named(env):
    old = "".join(base(last_eol=False))
    fake = edit(base(last_eol=False), {39: [f"line 39 x  {M}\n"]})
    _add_case(env, "CVE-N", GOLD_M, {"pkg/m.py": old}, {"pkg/m.py": fake})
    assert _run(env) == 1
    assert _status(env, "CVE-N").startswith(
        "durdu: diff ayrıştırılamadı ya da uygulanamadı (kaynak dosya satır sonsuz bitiyor: pkg/m.py)")


def test_source_not_utf8_is_blamed_on_source(env):
    _write(env[1] / "CVE-A" / "pkg" / "m.py", OLD_TEXT.encode() + b"\xff\n")
    assert _run(env) == 1
    assert _status(env, "CVE-A").startswith("durdu: kaynak UTF-8 değil: pkg/m.py")


def test_clean_removes_all_line_separators():
    assert MF._clean("a\tb\r\nc\x0bd\x0ce\x1cf\x85g\u2028h  i") == "a b c d e f g h i"
    assert MF.BOM == "\ufeff" and len(MF.BOM) == 1


# --- deney bütünlüğü: varyant, payload, exploit testi, advisory, DB okunmaz -----------------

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


@pytest.mark.parametrize("rel", ["scripts/make_fake_patches.py", "aegis/oracle_validity.py"])
def test_no_variant_payload_exploit_advisory_or_db_access(rel):
    words = _non_doc_strings(ROOT / rel)
    for bad in ("variant", "payload", "exploit", "advisor", "aegis.db", "sqlite", "aegis_db"):
        assert not [w for w in words if bad in w], (rel, bad)
    assert "db" not in words                       # aegis.db modülü içe aktarılmaz
