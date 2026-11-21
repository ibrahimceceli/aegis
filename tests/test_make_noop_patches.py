"""Plan 6.3.1 iş 4: noop kontrol yamaları (sentetik gold ve kaynak ağaçları)."""
import ast
import hashlib
import importlib.util
import shutil
import sys
from pathlib import Path

import pytest

from aegis import hunks as H

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("make_noop_patches",
                                               ROOT / "scripts" / "make_noop_patches.py")
MN = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = MN  # dataclass, modülü sys.modules'ta arar
_spec.loader.exec_module(MN)

needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git yok")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def base(n=40, word="line", eol="\n"):
    return [f"{word} {i}{eol}" for i in range(n)]


def edit(lines, changes):
    out = []
    for i, ln in enumerate(lines):
        out.extend(changes[i] if i in changes else [ln])
    return "".join(out)


A_TEXT = "".join(base(word="alpha"))
B_TEXT = "".join(base(word="beta"))
NEW_FILE = "x = 1\n"
# controls.py düzeni: değişen dosyalar ad sırasıyla, sonra yeni dosyalar.
GOLD_AB = (H.udiff("pkg/a.py", A_TEXT, edit(base(word="alpha"), {5: ["fixed\n"]}))
           + H.udiff("pkg/b.py", B_TEXT, edit(base(word="beta"), {7: []}))
           + H.new_file_diff("pkg/new.py", NEW_FILE))
GOLD_B = H.udiff("pkg/b.py", B_TEXT, edit(base(word="beta"), {3: ["fixed\n"]}))


def _write(p: Path, data: bytes):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def _write_sha(gold_dir):
    lines = [f"{sha(p.read_bytes())}  {p.name}\n" for p in sorted(gold_dir.glob("*.diff"))]
    (gold_dir / "sha256.txt").write_text("".join(lines), encoding="utf-8", newline="\n")


def _add_case(env, vid, gold, sources):
    gold_dir, src, _extra, _out = env
    _write(gold_dir / f"{vid}.diff", gold.encode("utf-8"))
    for rel, text in sources.items():
        _write(src / vid / rel, text.encode("utf-8") if isinstance(text, str) else text)
    _write_sha(gold_dir)


@pytest.fixture
def env(tmp_path):
    e = (tmp_path / "gold", tmp_path / "src", tmp_path / "extra", tmp_path / "out")
    e[0].mkdir()
    _add_case(e, "CVE-A", GOLD_AB, {"pkg/a.py": A_TEXT, "pkg/b.py": B_TEXT})
    _add_case(e, "CVE-B", GOLD_B, {"pkg/b.py": B_TEXT})
    return e


def _run(env, expect=None, extra=()):
    gold_dir, src, extra_dir, out = env
    if expect is None:
        expect = len(list(gold_dir.glob("*.diff")))
    return MN.main(["--gold", str(gold_dir), "--src", str(src), "--src-extra", str(extra_dir),
                    "--out", str(out), "--expect", str(expect), *extra])


def _snapshot(out):
    return {p.relative_to(out).as_posix(): p.read_bytes()
            for p in sorted(out.rglob("*")) if p.is_file()}


# --- uçtan uca, biçim, belirlenimcilik ------------------------------------------------

@needs_git
def test_end_to_end_controls_format(env):
    assert _run(env) == 0
    out = env[3]
    snap = _snapshot(out)
    assert sorted(snap) == ["CVE-A.diff", "CVE-B.diff", "sha256.txt"]
    # İlk değişen (yeni olmayan) dosya; controls.py: udiff(first, src, "# aegis-noop-control\n" + src)
    assert snap["CVE-A.diff"] == H.udiff("pkg/a.py", A_TEXT,
                                         "# aegis-noop-control\n" + A_TEXT).encode("utf-8")
    assert snap["CVE-B.diff"] == H.udiff("pkg/b.py", B_TEXT,
                                         "# aegis-noop-control\n" + B_TEXT).encode("utf-8")
    assert snap["CVE-A.diff"].startswith(b"--- a/pkg/a.py\n+++ b/pkg/a.py\n@@ -1,3 +1,4 @@\n"
                                         b"+# aegis-noop-control\n")
    assert snap["sha256.txt"] == (f"{sha(snap['CVE-A.diff'])}  CVE-A.diff\n"
                                  f"{sha(snap['CVE-B.diff'])}  CVE-B.diff\n").encode("utf-8")
    # sha256.txt load_gold (G1) biçiminde: stage betiği aynı denetimi kullanır.
    from aegis.oracle_validity import load_gold
    assert [v for v, _ in load_gold(out)] == ["CVE-A", "CVE-B"]


@needs_git
def test_two_runs_are_byte_identical(env):
    assert _run(env) == 0
    first = _snapshot(env[3])
    assert _run(env) == 0
    assert _snapshot(env[3]) == first


@needs_git
def test_crlf_source_keeps_line_endings(env):
    crlf = "".join(base(word="gamma", eol="\r\n"))
    gold = H.udiff("pkg/c.py", crlf, crlf.replace("gamma 4\r\n", "fixed\r\n"))
    _add_case(env, "CVE-C", gold, {"pkg/c.py": crlf})
    assert _run(env) == 0
    data = (env[3] / "CVE-C.diff").read_bytes()
    assert data == H.udiff("pkg/c.py", crlf, MN.NOOP_LINE + crlf).encode("utf-8")
    assert b"+# aegis-noop-control\n \"gamma 0\r\n" not in data and b" gamma 0\r\n" in data


@needs_git
def test_src_extra_used_for_missing_file(env):
    gold = H.udiff("pkg/gen.py", A_TEXT, A_TEXT.replace("alpha 2\n", "fixed\n"))
    _add_case(env, "CVE-X", gold, {"pkg/other.py": "pass\n"})
    _write(env[2] / "CVE-X" / "pkg" / "gen.py", A_TEXT.encode("utf-8"))
    assert _run(env) == 0
    assert (env[3] / "CVE-X.diff").read_bytes() == MN.noop_diff("pkg/gen.py", A_TEXT).encode("utf-8")


# --- örnek durması (çıkış 1) -----------------------------------------------------------

def _stopped(env, vid, capsys, needle):
    assert _run(env) == 1
    err = capsys.readouterr().err
    assert f"HATA ({vid})" in err and needle in err
    snap = _snapshot(env[3])
    assert f"{vid}.diff" not in snap
    assert vid not in snap["sha256.txt"].decode("utf-8")
    assert "CVE-A.diff" in snap                    # diğer örnekler yazılır


@needs_git
def test_only_new_files_stops(env, capsys):
    _add_case(env, "CVE-N", H.new_file_diff("pkg/n.py", NEW_FILE), {"pkg/other.py": "pass\n"})
    _stopped(env, "CVE-N", capsys, "yeni olmayan")


@needs_git
def test_missing_source_file_stops(env, capsys):
    _add_case(env, "CVE-M", GOLD_B, {"pkg/other.py": "pass\n"})
    _stopped(env, "CVE-M", capsys, "zafiyetli ağaçta yok: pkg/b.py")


@needs_git
def test_missing_source_tree_stops(env, capsys):
    _write(env[0] / "CVE-T.diff", GOLD_B.encode("utf-8"))
    _write_sha(env[0])
    _stopped(env, "CVE-T", capsys, "zafiyetli ağaç yok: data/src/CVE-T")


@needs_git
def test_gold_touching_test_file_stops(env, capsys):
    gold = H.udiff("tests/test_x.py", B_TEXT, B_TEXT.replace("beta 1\n", "x\n"))
    _add_case(env, "CVE-Q", gold, {"tests/test_x.py": B_TEXT})
    _stopped(env, "CVE-Q", capsys, "izin verilmeyen")


@needs_git
def test_extra_shadowing_source_stops(env, capsys):
    _write(env[2] / "CVE-B" / "pkg" / "b.py", B_TEXT.encode("utf-8"))
    assert _run(env) == 1
    assert "gölgeliyor" in capsys.readouterr().err


@needs_git
def test_short_source_without_final_newline_stops(env, capsys):
    # Son satırı satır sonusuz kısa dosya: difflib '\ No newline' yazmaz; git bozuk yama der
    # (controls.py biçiminin sınırı; sessizce geçmez, örnek durur).
    _add_case(env, "CVE-S", H.udiff("pkg/s.py", "a\nb\nc\nd\n", "z\nb\nc\nd\n"),
              {"pkg/s.py": "a\nb"})
    _stopped(env, "CVE-S", capsys, "corrupt patch")


@needs_git
def test_git_apply_failure_stops(env, capsys, monkeypatch):
    def fail(tree, patch, scratch, name):
        raise MN.CaseError(f"{name}: git apply --check başarısız (çıkış 1): x")
    monkeypatch.setattr(MN, "git_apply_check", fail)
    assert _run(env) == 1
    assert "git apply --check" in capsys.readouterr().err
    assert _snapshot(env[3])["sha256.txt"] == b""


# --- girdi (çıkış 2) ve ortam (çıkış 3): hiçbir şey yazılmaz ----------------------------

def _no_write(env, rc, capsys, needle, before=None):
    assert _run(env) == rc
    assert needle in capsys.readouterr().err
    if before is None:
        assert not env[3].exists()
    else:
        assert _snapshot(env[3]) == before


def test_g1_gold_sha_mismatch(env, capsys):
    (env[0] / "CVE-B.diff").write_bytes(GOLD_B.encode("utf-8") + b" ")
    _no_write(env, 2, capsys, "sha256")


def test_g3_case_count(env, capsys):
    assert _run(env, expect=15) == 2
    assert "beklenen 15" in capsys.readouterr().err
    assert not env[3].exists()


def test_default_expect_is_15():
    assert MN.EXPECTED_CASES == 15


@needs_git
def test_g2_unexpected_output_file(env, capsys):
    assert _run(env) == 0
    (env[3] / "notes.txt").write_bytes(b"x")
    before = _snapshot(env[3])
    _no_write(env, 2, capsys, "beklenmeyen", before)


def test_g4_extra_unknown_case(env, capsys):
    _write(env[2] / "CVE-Z" / "pkg" / "z.py", b"pass\n")
    _no_write(env, 2, capsys, "gold kümesinde olmayan")


def test_git_missing_is_env_error(env, capsys, monkeypatch):
    monkeypatch.setattr(MN.shutil, "which", lambda name: None)
    _no_write(env, 3, capsys, "git PATH'te yok")


@needs_git
def test_oserror_during_case_is_env_error(env, capsys, monkeypatch):
    def boom(p):
        raise PermissionError("izin yok")
    monkeypatch.setattr(MN.H, "read", boom)
    _no_write(env, 3, capsys, "CVE-A: PermissionError")


@needs_git
def test_write_failure_is_env_error(env, capsys, monkeypatch):
    def boom(*a, **k):
        raise OSError("disk dolu")
    monkeypatch.setattr(MN, "write_outputs", boom)
    assert _run(env) == 3
    assert "yarım" in capsys.readouterr().err


# --- controls.py ile kural eşitliği (AST; controls.py çalıştırılmaz) --------------------

def _controls_noop_call():
    tree = ast.parse((ROOT / "scripts" / "controls.py").read_text(encoding="utf-8"))
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and isinstance(n.func, ast.Name) and n.func.id == "udiff"
             and len(n.args) == 3 and isinstance(n.args[2], ast.BinOp)]
    assert len(calls) == 1
    return calls[0]


def test_noop_rule_matches_controls():
    call = _controls_noop_call()
    op = call.args[2]
    assert isinstance(op.op, ast.Add) and isinstance(op.left, ast.Constant)
    assert op.left.value == MN.NOOP_LINE
    # Üçüncü argüman `<sabit> + <ikinci argüman>`: işaret kaynağın başına eklenir.
    assert isinstance(op.right, ast.Name) and isinstance(call.args[1], ast.Name)
    assert op.right.id == call.args[1].id
    assert MN.noop_diff("p.py", "a\nb\nc\n") == H.udiff("p.py", "a\nb\nc\n", MN.NOOP_LINE + "a\nb\nc\n")


def test_controls_first_is_first_modified_file():
    # controls.py: first = files[0], files sıralı değişen (yeni olmayan) dosyalar.
    src = (ROOT / "scripts" / "controls.py").read_text(encoding="utf-8")
    assert "first = files[0]" in src and "return sorted(files), sorted(set(added))" in src


# --- deney bütünlüğü -------------------------------------------------------------------

def _non_doc_words(path):
    """test_hunks.py / test_fake_patches.py'deki AST taraması (docstring'ler hariç)."""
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


def test_no_variant_payload_exploit_advisory_or_db_access():
    words = _non_doc_words(ROOT / "scripts" / "make_noop_patches.py")
    for bad in ("variant", "payload", "exploit", "advisor", "aegis.db", "sqlite", "aegis_db"):
        assert not [w for w in words if bad in w], bad
    assert "db" not in words


# --- denetim düzeltmeleri (2026-11-21) --------------------------------------------------

@needs_git
def test_g2_diff_of_unknown_case_is_not_deleted(env, capsys):
    assert _run(env) == 0
    (env[3] / "CVE-OLD.diff").write_bytes(b"eski\n")
    before = _snapshot(env[3])
    _no_write(env, 2, capsys, "CVE-OLD.diff", before)


@needs_git
def test_g2_known_stale_files_are_replaced(env):
    assert _run(env) == 0
    (env[3] / "CVE-B.diff").write_bytes(b"eski\n")
    assert _run(env) == 0
    assert (env[3] / "CVE-B.diff").read_bytes() == MN.noop_diff("pkg/b.py", B_TEXT).encode("utf-8")


@needs_git
def test_unexpected_exception_is_exit_3_with_traceback(env, capsys, monkeypatch):
    def boom(*a, **k):
        raise KeyError("beklenmeyen")
    monkeypatch.setattr(MN, "build_case", boom)
    assert _run(env) == 3
    err = capsys.readouterr().err
    assert "Traceback" in err and "KeyError" in err and "beklenmeyen istisna" in err
    assert not env[3].exists()


@pytest.mark.parametrize("broken", ["spec_none", "loader_none"])
def test_partial_module_loader_checks_spec(monkeypatch, broken):
    # Davranışsal: iş 1 betiğinin spec'i alınamazsa make_noop temiz bir ImportError verir.
    real = importlib.util.spec_from_file_location

    class _NoLoader:
        loader = None

    def fake(name, path, *a, **k):
        if Path(path).name == "make_partial_patches.py":
            return None if broken == "spec_none" else _NoLoader()
        return real(name, path, *a, **k)

    monkeypatch.delitem(sys.modules, "make_partial_patches", raising=False)
    spec = real("make_noop_patches_yeniden", ROOT / "scripts" / "make_noop_patches.py")
    mod = importlib.util.module_from_spec(spec)
    monkeypatch.setattr(importlib.util, "spec_from_file_location", fake)
    with pytest.raises(ImportError, match="make_partial_patches.py yüklenemedi"):
        spec.loader.exec_module(mod)
    assert "make_partial_patches" not in sys.modules


def test_partial_rules_come_from_work1_script():
    # Kimlik değil köken: başka bir test make_partial_patches'i ayrıca yüklemiş olabilir
    # (sıra bağımlılığı); önemli olan iş 1'in kuralının kopyalanmadan kullanılması.
    want = (ROOT / "scripts" / "make_partial_patches.py").resolve()
    for fn in (MN.check_extra_dir, MN.collect_extra_files):
        assert Path(fn.__code__.co_filename).resolve() == want
