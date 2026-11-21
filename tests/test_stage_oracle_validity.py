"""Plan 6.3.1 iş 4: konteyner hazırlığı (sentetik $W ağacı ve sentetik yamalar).

run_oracle_validity_jobs.sh testte koşulmaz; yalnız `bash -n` ve metin denetimleri.
"""
import ast
import hashlib
import json
import os
import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # dataclass, modülü sys.modules'ta arar
    spec.loader.exec_module(mod)
    return mod


SO = _load("stage_oracle_validity")
SH = ROOT / "scripts" / "run_oracle_validity_jobs.sh"
VIDS = ("CVE-A", "CVE-B", "CVE-C")
# CVE-A: 3 hunk'lı (3 kısmi yama), CVE-B: 2 hunk'lı, CVE-C: tek hunk'lı.
PARTIALS = {"CVE-A": (1, 2, 3), "CVE-B": (1, 2), "CVE-C": ()}
N_PATCH = 3 + 3 + 3 + 5           # gold, noop, sahte, eksik
N_A = N_PATCH
N_B = 3 * 3 + 3 * 3 + 3 + 5


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _diff(tag: str) -> bytes:
    return f"--- a/pkg/m.py\n+++ b/pkg/m.py\n@@ -1,1 +1,1 @@\n-x\n+{tag}\n".encode("utf-8")


def _write(p: Path, data: bytes):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def _sha_dir(d: Path, tag: str):
    for v in VIDS:
        _write(d / f"{v}.diff", _diff(f"{tag} {v}"))
    lines = [f"{sha(p.read_bytes())}  {p.name}\n" for p in sorted(d.glob("*.diff"))]
    _write(d / "sha256.txt", "".join(lines).encode("utf-8"))


def _sahte(d: Path, status=None):
    rows = ["\t".join(SO.SAHTE_COLUMNS)]
    for v in VIDS:
        data = _diff(f"sahte {v}")
        _write(d / f"{v}.diff", data)
        ident = "1" if v == "CVE-B" else "0"
        rows.append("\t".join((v, "1", "1", "1", "1", ident, sha(data), (status or {}).get(v, "uretildi"))))
    _write(d / "manifest.tsv", ("\n".join(rows) + "\n").encode("utf-8"))


def _partial(d: Path):
    rows = ["\t".join(SO.PARTIAL_COLUMNS)]
    for v in VIDS:
        hs = PARTIALS[v]
        if not hs:
            rows.append("\t".join((v, "1", "pkg/m.py", "1", "1", "1", "1", "1", "1", "0", "", "tek_hunk")))
        for h in hs:
            data = _diff(f"eksik {v} {h}")
            _write(d / v / f"h{h:02d}.diff", data)
            rows.append("\t".join((v, str(h), "pkg/m.py", "1", "1", "1", "1", "1", "1", "0",
                                   sha(data), "uretildi")))
    _write(d / "manifest.tsv", ("\n".join(rows) + "\n").encode("utf-8"))


def _criteria(data: Path, extra=""):
    shas = [sha((data / "gold" / "sha256.txt").read_bytes()),
            sha((data / "noop" / "sha256.txt").read_bytes()),
            sha((data / "sahte" / "manifest.tsv").read_bytes()),
            sha((data / "partial" / "manifest.tsv").read_bytes())]
    body = "# CRITERIA (sentetik)\n" + "".join(f"- `{s}`\n" for s in shas) + extra
    _write(data / "CRITERIA.md", body.encode("utf-8"))


@pytest.fixture
def env(tmp_path):
    data, w = tmp_path / "ov", tmp_path / "w"
    _sha_dir(data / "gold", "gold")
    _sha_dir(data / "noop", "noop")
    _sahte(data / "sahte")
    _partial(data / "partial")
    _criteria(data)
    for v in VIDS:
        (w / "workspaces" / v / "vulnerable").mkdir(parents=True)
    _write(w / "scripts" / "evaluate.py", b"# oracle\n")
    (w / "runs").mkdir()
    _write(w / "runs" / "jobs.txt", b"ortak is listesi\n")
    _write(w / "runs" / "noop" / "CVE-A" / "patch.diff", (data / "noop" / "CVE-A.diff").read_bytes())
    _write(w / "runs" / "noop" / "CVE-B" / "patch.diff", b"eski\n")
    _write(w / "runs" / "gold2" / "CVE-A" / "patch.diff", b"eski gold\n")
    return data, w


def _crit_sha(data):
    p = data / "CRITERIA.md"
    return sha(p.read_bytes()) if p.is_file() else "0" * 64


def _run(env, *extra, expect=3, a=N_A, b=N_B, crit=True):
    """--criteria-sha zorunlu: varsayılan olarak diskteki CRITERIA.md'nin sha'sı verilir
    (extra'daki açık değer, argparse'ta son geçen kazandığı için onu ezer)."""
    data, w = env
    auto = ["--criteria-sha", _crit_sha(data)] if crit else []
    return SO.main(["--w", str(w), "--data", str(data), "--expect", str(expect),
                    "--expect-a", str(a), "--expect-b", str(b), *auto, *extra])


def _tree(root: Path):
    return {p.relative_to(root).as_posix(): (None if p.is_dir() else p.read_bytes())
            for p in sorted(root.rglob("*"))}


def _ov(w: Path):
    return {k: v for k, v in _tree(w / "runs").items() if k.split("/")[0].startswith("ov_")}


# --- uçtan uca ------------------------------------------------------------------------

def test_stage_writes_patches_and_job_lists(env, capsys):
    data, w = env
    before_shared = {k: v for k, v in _tree(w).items() if not k.startswith("runs/ov_")}
    assert _run(env) == 0
    out = capsys.readouterr().out
    runs = w / "runs"
    # Yalnız ov_* yazıldı; ortak jobs.txt ve eski kontroller aynı.
    after_shared = {k: v for k, v in _tree(w).items() if not k.startswith("runs/ov_")}
    assert after_shared == before_shared
    agents = sorted(p.name for p in runs.iterdir() if p.is_dir() and p.name.startswith("ov_"))
    assert agents == ["ov_eksik_h01", "ov_eksik_h02", "ov_eksik_h03", "ov_gold", "ov_noop", "ov_sahte"]
    assert (runs / "ov_gold" / "CVE-B" / "patch.diff").read_bytes() == (data / "gold" / "CVE-B.diff").read_bytes()
    assert (runs / "ov_eksik_h03" / "CVE-A" / "patch.diff").read_bytes() == \
        (data / "partial" / "CVE-A" / "h03.diff").read_bytes()
    assert not (runs / "ov_eksik_h01" / "CVE-C").exists()       # tek hunk: kısmi yama yok
    a = (runs / SO.JOBS_A).read_text(encoding="utf-8").splitlines()
    assert len(a) == N_A and len(set(a)) == N_A
    assert a[:3] == ["ov_gold CVE-A", "ov_gold CVE-B", "ov_gold CVE-C"]
    assert a[-5:] == ["ov_eksik_h01 CVE-A", "ov_eksik_h02 CVE-A", "ov_eksik_h03 CVE-A",
                      "ov_eksik_h01 CVE-B", "ov_eksik_h02 CVE-B"]
    for ln in a:                                   # her A işinin yaması yerinde
        agent, vid = ln.split(" ")
        assert (runs / agent / vid / "patch.diff").is_file()
    b = (runs / SO.JOBS_B).read_text(encoding="utf-8").splitlines()
    assert b[0] == "ajan\tvid\ttur\thunk_no\ttekrar\tsha256"
    rows = [r.split("\t") for r in b[1:]]
    assert len(rows) == N_B
    assert all(len(r) == 6 and "" not in r for r in rows)    # IFS=$'\t' read boş alanı yutar
    by = {}
    for ag, vid, tur, h, k, s in rows:
        by.setdefault(tur, []).append(k)
        assert s == sha((runs / ag / vid / "patch.diff").read_bytes())
        assert (h == "-") == (tur != "eksik")
    assert sorted(by["gold"]) == sorted(by["noop"]) == ["1"] * 3 + ["2"] * 3 + ["3"] * 3
    assert by["sahte"] == ["1"] * 3 and by["eksik"] == ["1"] * 5
    ks = [int(r[4]) for r in rows]
    assert ks == sorted(ks)                        # tekrarlar zamanca ayrık
    meta = dict(ln.split("\t") for ln in (runs / SO.STAGE_META).read_text(encoding="utf-8").splitlines())
    assert meta["criteria_sha256"] == sha((data / "CRITERIA.md").read_bytes())
    assert meta["is_A"] == str(N_A) and meta["is_B"] == str(N_B)
    assert meta["index_sha256_eksik"] == sha((data / "partial" / "manifest.tsv").read_bytes())
    # Eski noop karşılaştırması yalnız yazdırılır.
    assert "noop CVE-A:" in out and "AYNI" in out
    assert "noop CVE-B:" in out and "farkli" in out
    assert "noop CVE-C: runs/noop/CVE-C/patch.diff yok" in out


def test_two_runs_with_fresh_are_byte_identical(env):
    assert _run(env) == 0
    first = _ov(env[1])
    assert _run(env, "--fresh") == 0
    assert _ov(env[1]) == first


def test_real_counts_are_97_and_157():
    assert (SO.EXPECTED_A, SO.EXPECTED_B, SO.EXPECTED_CASES) == (97, 157, 15)
    assert 15 + 15 + 15 + 52 == SO.EXPECTED_A
    assert 15 * SO.REPEATS["gold"] + 15 * SO.REPEATS["noop"] + 15 * SO.REPEATS["sahte"] \
        + 52 * SO.REPEATS["eksik"] == SO.EXPECTED_B


def test_criteria_sha_option(env):
    good = sha((env[0] / "CRITERIA.md").read_bytes())
    assert _run(env, "--criteria-sha", good.upper()) == 0


def test_criteria_with_per_patch_shas_is_accepted(env):
    data = env[0]
    # Dizin dosyası sha'sı yerine her yamanın sha'sı yazılmışsa da dondurulmuş sayılır.
    pats = sorted(data.rglob("*.diff"))
    body = "".join(f"{sha(p.read_bytes())}\n" for p in pats)
    _write(data / "CRITERIA.md", body.encode("utf-8"))
    assert _run(env) == 0


def test_column_constants_match_scripts():
    mf = _load("make_fake_patches")
    mp = _load("make_partial_patches")
    assert SO.SAHTE_COLUMNS == mf.MANIFEST_COLUMNS
    assert SO.PARTIAL_COLUMNS == mp.MANIFEST_COLUMNS


def test_default_w_matches_run_eval_jobs():
    text = (ROOT / "scripts" / "run_eval_jobs.sh").read_text(encoding="utf-8")
    assert f"W=${{AEGIS_VUL4PY_ROOT:-{SO.DEFAULT_W}}}" in text
    assert f"W=${{AEGIS_VUL4PY_ROOT:-{SO.DEFAULT_W}}}" in SH.read_text(encoding="utf-8")


# --- çıkış 2 / 3: hiçbir şey yazılmaz --------------------------------------------------

def _refused(env, rc, needle, capsys, *extra, **kw):
    before = _tree(env[1])
    assert _run(env, *extra, **kw) == rc
    err = capsys.readouterr().err
    assert needle in err and "hiçbir şey yazılmadı" in err
    assert _tree(env[1]) == before


def test_gold_sha_mismatch(env, capsys):
    _write(env[0] / "gold" / "CVE-A.diff", b"degisti\n")
    _refused(env, 2, "gold: CVE-A.diff: sha256", capsys)


def test_noop_sha_mismatch(env, capsys):
    _write(env[0] / "noop" / "CVE-C.diff", b"degisti\n")
    _refused(env, 2, "noop: CVE-C.diff: sha256", capsys)


def test_noop_missing_case(env, capsys):
    d = env[0] / "noop"
    (d / "CVE-C.diff").unlink()
    lines = [ln for ln in (d / "sha256.txt").read_text(encoding="utf-8").splitlines(True) if "CVE-C" not in ln]
    _write(d / "sha256.txt", "".join(lines).encode("utf-8"))
    _refused(env, 2, "noop: örnek kümesi", capsys)


def test_sahte_sha_mismatch(env, capsys):
    _write(env[0] / "sahte" / "CVE-B.diff", b"degisti\n")
    _refused(env, 2, "sahte: CVE-B.diff: sha256", capsys)


@pytest.mark.parametrize("status", ["icerik_yok", "durdu: x"])
def test_sahte_not_produced(env, capsys, status):
    _sahte(env[0] / "sahte", {"CVE-C": status})
    _refused(env, 2, "üretilmemiş", capsys)


def test_sahte_missing_file(env, capsys):
    (env[0] / "sahte" / "CVE-A.diff").unlink()
    _refused(env, 2, "sahte: dosyası olmayan ['CVE-A.diff']", capsys)


def test_sahte_manifest_missing(env, capsys):
    (env[0] / "sahte" / "manifest.tsv").unlink()
    _refused(env, 2, "sahte: manifest.tsv yok", capsys)


def test_sahte_extra_file(env, capsys):
    _write(env[0] / "sahte" / "notes.txt", b"x")
    _refused(env, 2, "beklenmeyen", capsys)


def test_partial_sha_mismatch(env, capsys):
    _write(env[0] / "partial" / "CVE-B" / "h02.diff", b"degisti\n")
    _refused(env, 2, "partial: CVE-B/h02.diff: sha256", capsys)


def test_partial_missing_patch(env, capsys):
    (env[0] / "partial" / "CVE-A" / "h02.diff").unlink()
    _refused(env, 2, "dosyası olmayan ['CVE-A/h02.diff']", capsys)


def test_partial_unlisted_patch(env, capsys):
    _write(env[0] / "partial" / "CVE-C" / "h01.diff", b"x\n")
    _refused(env, 2, "kaydı olmayan ['CVE-C/h01.diff']", capsys)


def test_partial_stopped_case(env, capsys):
    d = env[0] / "partial" / "manifest.tsv"
    text = d.read_text(encoding="utf-8").replace("\ttek_hunk", "\tdurdu: E3")
    _write(d, text.encode("utf-8"))
    _criteria(env[0])
    _refused(env, 2, "durum 'durdu: E3'", capsys)


def test_partial_bad_header(env, capsys):
    d = env[0] / "partial" / "manifest.tsv"
    _write(d, d.read_bytes().replace(b"hunk_no", b"hunk", 1))
    _refused(env, 2, "başlığı", capsys)


def test_criteria_missing(env, capsys):
    (env[0] / "CRITERIA.md").unlink()
    _refused(env, 2, "CRITERIA.md yok", capsys)


def test_criteria_sha_mismatch(env, capsys):
    _refused(env, 2, "CRITERIA.md sha256", capsys, "--criteria-sha", "0" * 64)


def test_criteria_sha_bad_format(env, capsys):
    before = _tree(env[1])
    assert _run(env, "--criteria-sha", "abc") == 2
    assert "64 haneli" in capsys.readouterr().err
    assert _tree(env[1]) == before


def test_criteria_not_freezing_a_group(env, capsys):
    data = env[0]
    text = (data / "CRITERIA.md").read_text(encoding="utf-8")
    noop_sha = sha((data / "noop" / "sha256.txt").read_bytes())
    _write(data / "CRITERIA.md", text.replace(noop_sha, "").encode("utf-8"))
    _refused(env, 2, "CRITERIA.md'de noop dondurulmamış", capsys)


def test_patch_changed_after_freeze(env, capsys):
    # Yama ve dizin dosyası birlikte değişirse de CRITERIA.md'deki sha tutmaz.
    data = env[0]
    _write(data / "sahte" / "CVE-A.diff", b"yeni\n")
    _sahte_rows = (data / "sahte" / "manifest.tsv").read_text(encoding="utf-8")
    old = sha(_diff("sahte CVE-A"))
    _write(data / "sahte" / "manifest.tsv", _sahte_rows.replace(old, sha(b"yeni\n")).encode("utf-8"))
    _refused(env, 2, "CRITERIA.md'de sahte dondurulmamış", capsys)


def test_case_count(env, capsys):
    _refused(env, 2, "beklenen 15", capsys, expect=15)


def test_job_counts(env, capsys):
    _refused(env, 2, "iş sayısı", capsys, a=97, b=157)


def test_previous_ov_stops_without_fresh(env, capsys):
    assert _run(env) == 0
    capsys.readouterr()
    _refused(env, 2, "önceki ov_* var", capsys)


def test_fresh_removes_only_ov(env):
    w = env[1]
    _write(w / "runs" / "ov_eski" / "x" / "patch.diff", b"x")
    _write(w / "runs" / "ov_jobs_A.txt", b"eski\n")
    _write(w / "runs" / "keep_ov_" / "f", b"x")
    shared = {k: v for k, v in _tree(w).items() if not k.startswith("runs/ov_")}
    assert _run(env, "--fresh") == 0
    assert not (w / "runs" / "ov_eski").exists()
    assert (w / "runs" / "ov_jobs_A.txt").read_bytes() != b"eski\n"
    assert {k: v for k, v in _tree(w).items() if not k.startswith("runs/ov_")} == shared


def test_fresh_does_not_follow_symlinks(env, tmp_path):
    target = tmp_path / "outside"
    _write(target / "keep.txt", b"x")
    link = env[1] / "runs" / "ov_link"
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlink oluşturulamıyor")
    assert _run(env, "--fresh") == 0
    assert not link.exists() and not link.is_symlink()
    assert (target / "keep.txt").read_bytes() == b"x"


def test_remove_ov_refuses_other_paths(tmp_path):
    (tmp_path / "runs").mkdir()
    with pytest.raises(SO.EnvError):
        SO.remove_ov([tmp_path / "runs"])


@pytest.mark.parametrize("breaker,needle", [
    (lambda w: shutil.rmtree(w / "workspaces" / "CVE-B"), "vulnerable yok: ['CVE-B']"),
    (lambda w: (w / "scripts" / "evaluate.py").unlink(), "oracle yok"),
])
def test_env_errors(env, capsys, breaker, needle):
    breaker(env[1])
    _refused(env, 3, needle, capsys)


def test_missing_w(env, capsys, tmp_path):
    data = env[0]
    assert SO.main(["--w", str(tmp_path / "yok"), "--data", str(data), "--expect", "3",
                    "--expect-a", str(N_A), "--expect-b", str(N_B),
                    "--criteria-sha", _crit_sha(data)]) == 3
    assert "Vul4Py kökü yok" in capsys.readouterr().err
    assert not (tmp_path / "yok").exists()


def test_write_failure_is_env_error(env, capsys, monkeypatch):
    def boom(*a, **k):
        raise OSError("disk dolu")
    monkeypatch.setattr(SO, "write_stage", boom)
    assert _run(env) == 3
    assert "yarım olabilir" in capsys.readouterr().err


# --- bash betiği: sözdizimi ve sınırlar (koşulmaz) --------------------------------------

def _bash():
    b = shutil.which("bash")
    if b is None:
        pytest.skip("bash yok")
    return b


def test_bash_syntax():
    proc = subprocess.run([_bash(), "-n"], input=SH.read_bytes(), capture_output=True, timeout=60)
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")


def _code_lines():
    out = []
    for ln in SH.read_text(encoding="utf-8").splitlines():
        s = ln.strip()
        if s and not s.startswith("#"):
            out.append(s)
    return out


def test_bash_script_is_lf_and_strict():
    raw = SH.read_bytes()
    assert b"\r" not in raw and raw.startswith(b"#!/bin/bash\n")
    lines = _code_lines()
    assert "set -u" in lines and "set -o pipefail" in lines
    assert any("ALL_DONE hata=" in ln for ln in lines)


def test_bash_script_boundaries():
    lines = _code_lines()
    text = "\n".join(lines).lower()
    # Ortak runs/jobs.txt'ye dokunulmaz; yalnız ov_jobs_* okunur.
    assert "runs/jobs.txt" not in text and '"$w/runs/jobs.txt"' not in text
    assert "ov_jobs_a.txt" in text and "ov_jobs_b.tsv" in text
    # Varyantlara yalnız run_patch_variants.py dokunur; betik --generation-id vermez.
    assert "--generation-id" not in text
    for ln in lines:
        low = ln.lower()
        if "variant" in low:
            assert "run_patch_variants.py" in low or "variant_set" in low, ln
        # Yedek eval.json'daki "exploit_rc" alanı (run_eval_jobs.sh ile aynı) bir okuma değil.
        low = low.replace('"exploit_rc"', "")
        for bad in ("payload", "exploit", "advisor", "aegis.db", "sqlite", "data/variants"):
            assert bad not in low, (bad, ln)
    # Aşama A run_eval_jobs.sh düzeninde.
    assert "scripts/evaluate.py" in text and "flock" in text
    assert "a_timeout=${ov_a_timeout:-600}" in text and "b_timeout=${ov_b_timeout:-1800}" in text
    assert 'timeout -k "$kill_after" "$a_timeout"' in text and "kill_after=30" in text
    assert 'timeout -k "$kill_after" "$b_timeout"' in text
    assert "-p4" in text


# --- deney bütünlüğü: Python betikleri ---------------------------------------------------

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
    words = _non_doc_words(ROOT / "scripts" / "stage_oracle_validity.py")
    for bad in ("variant", "payload", "exploit", "advisor", "aegis.db", "sqlite", "aegis_db"):
        assert not [w for w in words if bad in w], bad
    assert "db" not in words


# --- denetim düzeltmeleri (2026-11-21): zorunlu --criteria-sha, vid, B sınıflandırıcı -------

def test_criteria_sha_is_required(env, capsys):
    before = _tree(env[1])
    assert _run(env, crit=False) == 2
    err = capsys.readouterr().err
    assert "--criteria-sha zorunlu" in err and "hiçbir şey yazılmadı" in err
    assert _tree(env[1]) == before


def test_criteria_changed_after_sha_taken(env, capsys):
    data = env[0]
    good = _crit_sha(data)
    _write(data / "CRITERIA.md", (data / "CRITERIA.md").read_bytes() + b"sonradan\n")
    _refused(env, 2, "CRITERIA.md sha256", capsys, "--criteria-sha", good)


@pytest.mark.parametrize("vid", ["CVE;rm", "CVE$x", "..", "."])
def test_bad_vid_is_refused(env, capsys, vid):
    # load_gold'un satır biçimini geçen (boşluksuz) ama dizin/iş satırına uygun olmayan adlar.
    d = env[0] / "gold"
    for p in list(d.glob("*.diff")):
        p.unlink()
    _write(d / f"{vid}.diff", _diff("g"))
    _write(d / "sha256.txt", f"{sha(_diff('g'))}  {vid}.diff\n".encode("utf-8"))
    before = _tree(env[1])
    rc = _run(env, expect=1)
    err = capsys.readouterr().err
    assert rc == 2
    assert _tree(env[1]) == before
    if vid not in (".", ".."):                     # ".diff"/"..diff" de reddedilir
        assert "izin verilmeyen karakter" in err


def test_vid_rule():
    assert SO.VID_RE.match("CVE-2025-24359") and SO.VID_RE.match("GHSA-3gf5-cxq9-w223")
    for bad in ("a/b", "a b", "a\tb", "a;b", "a$b", ""):
        assert not SO.VID_RE.match(bad), bad


def _rec(tmp_path, obj, raw=None):
    p = tmp_path / "r1.json"
    p.write_bytes(raw if raw is not None else json.dumps(obj).encode("utf-8"))
    return p


@pytest.mark.parametrize("obj,want", [
    ({"apply_ok": True, "infra_ids": [], "pgs": 0.5}, ("ok", "true", "0", "0.5")),
    ({"apply_ok": True, "infra_ids": [], "pgs": 0}, ("ok", "true", "0", "0")),
    ({"apply_ok": True, "infra_ids": ["v1"], "pgs": None}, ("infra", "true", "1", "null")),
    ({"apply_ok": True, "infra_ids": [], "pgs": None}, ("infra", "true", "0", "null")),
    ({"apply_ok": False, "infra_ids": [], "pgs": None}, ("apply_fail", "false", "0", "null")),
])
def test_classify_b(tmp_path, obj, want):
    assert SO.classify_b(_rec(tmp_path, obj))[:4] == want


@pytest.mark.parametrize("obj,raw,needle", [
    (None, b"{bozuk", "okunamadı"),
    (None, b"\xff\xfe", "okunamadı"),
    ([1, 2], None, "sözlük değil"),
    ({"infra_ids": [], "pgs": 1.0}, None, "apply_ok"),
    ({"apply_ok": "true", "infra_ids": [], "pgs": 1.0}, None, "apply_ok"),
    ({"apply_ok": True, "pgs": 1.0}, None, "infra_ids"),
    ({"apply_ok": True, "infra_ids": [], "pgs": "1"}, None, "pgs"),
    ({"apply_ok": True, "infra_ids": [], "pgs": True}, None, "pgs"),
])
def test_classify_b_broken(tmp_path, obj, raw, needle):
    row = SO.classify_b(_rec(tmp_path, obj, raw))
    assert row[0] == "bozuk" and needle in row[4]
    assert all("\t" not in c and "\n" not in c for c in row)


def test_classify_b_missing_file(tmp_path, capsys):
    assert SO.main(["--classify-b", str(tmp_path / "yok.json")]) == 0
    out = capsys.readouterr().out
    assert out.startswith("bozuk\t") and out.count("\t") == 4


# --- run_oracle_validity_jobs.sh davranışı: taklit oracle ve taklit 5. adımla gerçek koşu ----
# Taklitler stub.json'daki "ajan vid" anahtarına göre davranır. flock ve python3 PATH'e konan
# kabuk sarmalayıcılarıdır (Windows'ta Git Bash'te flock yok; kilit bu testlerde gerekmez).

STUB_EVAL = r'''import argparse, json, sys, time
from pathlib import Path
ap = argparse.ArgumentParser(); ap.add_argument("--agent"); ap.add_argument("--vuln-id")
a = ap.parse_args()
cfg = json.loads(Path("stub.json").read_text(encoding="utf-8")).get(f"{a.agent} {a.vuln_id}", "")
if cfg == "a_crash":
    sys.exit("taklit cokme")
if cfg == "a_sleep":
    time.sleep(20)
    sys.exit(0)
if cfg == "a_crit":                               # koşu sırasında CRITERIA.md değişir
    crit = Path(json.loads(Path("stub.json").read_text(encoding="utf-8"))["_crit"])
    crit.write_bytes(crit.read_bytes() + b"kosu sirasinda\n")
d = Path("runs") / a.agent / a.vuln_id
(d / "eval.json").write_text(json.dumps({"agent": a.agent, "plausible": True}) + "\n", encoding="utf-8")
(d / "eval.log").write_text("ok\n", encoding="utf-8")
'''

STUB_STEP5 = r'''import argparse, json
from pathlib import Path
ap = argparse.ArgumentParser()
for o in ("--src", "--patch", "--cve", "--out"):
    ap.add_argument(o)
a = ap.parse_args()
w = Path(a.src).parents[2]
agent = Path(a.patch).parent.parent.name
cfg = json.loads((w / "stub.json").read_text(encoding="utf-8")).get(f"{agent} {a.cve}", "")
rec = {"generation_id": None, "variant_set": "vs1", "cve_id": a.cve, "apply_ok": True,
       "infra_ids": [], "pgs": 1.0}
if cfg == "b_infra":
    rec.update(infra_ids=["v1"], pgs=None)
elif cfg == "b_apply_fail":
    rec.update(apply_ok=False, pgs=None)
elif cfg == "b_novs":
    rec["variant_set"] = None
elif cfg == "b_rc":
    raise SystemExit(3)
elif cfg == "b_sleep":
    import time
    time.sleep(20)
    raise SystemExit(0)
if cfg == "b_bozuk":
    Path(a.out).write_text("{bozuk", encoding="utf-8")
else:
    Path(a.out).write_text(json.dumps(rec) + "\n", encoding="utf-8")
print("taklit", cfg or "ok")
'''


def _git_bash():
    b = shutil.which("bash")
    if b is None or "system32" in b.lower():       # WSL bash Windows yollarını çözmez
        pytest.skip("Git Bash / bash yok")
    return b


@pytest.fixture
def kenv(env, tmp_path):
    data, w = env
    aegis = tmp_path / "aegis"
    shutil.copytree(ROOT / "aegis", aegis / "aegis", ignore=shutil.ignore_patterns("__pycache__"))
    for n in ("stage_oracle_validity.py", "run_oracle_validity_jobs.sh"):
        _write(aegis / "scripts" / n, (ROOT / "scripts" / n).read_bytes())
    _write(aegis / "scripts" / "run_patch_variants.py", STUB_STEP5.encode("utf-8"))
    _write(aegis / "patches" / "vul4py_oracle_v2.patch", b"taklit\n")
    shutil.copytree(data, aegis / "data" / "oracle_validity")
    _write(w / "scripts" / "evaluate.py", STUB_EVAL.encode("utf-8"))
    _write(w / "stub.json", b"{}")
    bindir = tmp_path / "bin"
    _write(bindir / "flock", b'#!/bin/bash\nshift\nexec "$@"\n')
    py = Path(sys.executable).as_posix()
    _write(bindir / "python3", f'#!/bin/bash\nexec "{py}" "$@"\n'.encode("utf-8"))
    for p in bindir.iterdir():
        p.chmod(0o755)
    assert SO.main(["--w", str(w), "--data", str(aegis / "data" / "oracle_validity"),
                    "--expect", "3", "--expect-a", str(N_A), "--expect-b", str(N_B),
                    "--criteria-sha", _crit_sha(data)]) == 0
    return {"aegis": aegis, "w": w, "out": tmp_path / "ov_out", "bin": bindir}


def _stub(k, cfg):
    _write(k["w"] / "stub.json", json.dumps(cfg).encode("utf-8"))


def _sh(k, **envx):
    bash = _git_bash()
    e = dict(os.environ)
    e["PATH"] = str(k["bin"]) + os.pathsep + e.get("PATH", "")
    e.update(AEGIS_VUL4PY_ROOT=k["w"].as_posix(), OV_OUT=k["out"].as_posix(),
             AEGIS_GIT_HEAD="a" * 40)
    for key, val in envx.items():                  # None: değişkeni kaldır
        if val is None:
            e.pop(key, None)
        else:
            e[key] = val
    return subprocess.run([bash, "scripts/run_oracle_validity_jobs.sh"], cwd=k["aegis"], env=e,
                          capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=600)


def _status(k):
    raw = (k["out"] / "status.tsv").read_bytes()
    assert b"\r" not in raw
    lines = raw.decode("utf-8").rstrip("\n").split("\n")
    head = lines[0].split("\t")
    return [dict(zip(head, ln.split("\t"))) for ln in lines[1:]]


def _meta(k):
    raw = (k["out"] / "meta.tsv").read_bytes()
    assert b"\r" not in raw
    return dict(ln.split("\t", 1) for ln in raw.decode("utf-8").rstrip("\n").split("\n")[1:])


def _last(proc):
    return proc.stdout.strip().splitlines()[-1]


def test_bash_success(kenv):
    proc = _sh(kenv)
    assert _last(proc) == "ALL_DONE hata=0 infra=0 apply_fail_sahte_eksik=0", proc.stdout
    assert proc.returncode == 0
    out = kenv["out"]
    assert len(list(out.glob("A/*/*/eval.json"))) == N_A
    assert len(list(out.glob("B/*/*/r*.json"))) == N_B
    assert sorted(p.name for p in out.glob("B/ov_gold/CVE-A/r*.json")) == ["r1.json", "r2.json", "r3.json"]
    st = _status(kenv)
    assert len(st) == N_A + N_B and all(r["durum"] == "ok" for r in st)
    assert {r["sinif"] for r in st if r["asama"] == "B"} == {"ok"}
    meta = _meta(kenv)
    assert meta["criteria_sha256"] == meta["criteria_sha256_son"] == \
        sha((kenv["aegis"] / "data" / "oracle_validity" / "CRITERIA.md").read_bytes())
    assert meta["variant_set"] == "vs1" and meta["aegis_git_head"] == "a" * 40
    assert meta["a_timeout_s"] == "600" and meta["kill_after_s"] == "30"
    assert meta["timeout_override"] == "0" and "UYARI: zaman asimi" not in proc.stdout
    assert all(v and v != "yok" for v in meta.values()), meta
    assert (out / "code_sha256.txt").stat().st_size > 0
    assert (out / "jobs_A.txt").read_bytes() == (kenv["w"] / "runs" / SO.JOBS_A).read_bytes()
    assert not list(out.glob(".*"))                # geçici dosyalar silindi
    # Ortak runs/jobs.txt'ye dokunulmadı.
    assert (kenv["w"] / "runs" / "jobs.txt").read_bytes() == b"ortak is listesi\n"


def test_bash_failures_are_counted(kenv):
    _stub(kenv, {
        "ov_sahte CVE-B": "a_crash",
        "ov_noop CVE-C": "a_sleep",
        "ov_gold CVE-A": "b_apply_fail",          # gold/noop'ta hata
        "ov_sahte CVE-C": "b_apply_fail",         # sahte/eksik'te ayrı sayım
        "ov_eksik_h02 CVE-A": "b_apply_fail",
        "ov_noop CVE-B": "b_infra",               # 3 tekrar
        "ov_eksik_h01 CVE-B": "b_bozuk",
        "ov_sahte CVE-A": "b_novs",
    })
    proc = _sh(kenv, OV_A_TIMEOUT="2")
    # hata: A çökme 1 + A zaman aşımı 1 + gold apply_fail 3 + bozuk 1 (+ variant_set 1)
    assert _last(proc) == "ALL_DONE hata=7 infra=3 apply_fail_sahte_eksik=2", proc.stdout
    assert proc.returncode == 1
    st = {(r["asama"], r["ajan"], r["vid"], r["tekrar"]): r for r in _status(kenv)}
    crash = st[("A", "ov_sahte", "CVE-B", "1")]
    assert crash["durum"] == "HATA_yedek_cokme" and crash["rc"] == "1"
    fb = json.loads((kenv["out"] / "A" / "ov_sahte" / "CVE-B" / "eval.json").read_text(encoding="utf-8"))
    assert fb["apply_ok"] is None and fb["notes"].startswith("cokme rc=1")
    slow = st[("A", "ov_noop", "CVE-C", "1")]
    assert slow["durum"] == "HATA_yedek_timeout" and slow["rc"] == "124"
    fb = json.loads((kenv["out"] / "A" / "ov_noop" / "CVE-C" / "eval.json").read_text(encoding="utf-8"))
    assert fb["notes"].startswith("timeout")
    assert st[("B", "ov_gold", "CVE-A", "2")]["durum"] == "HATA_apply_fail"
    assert st[("B", "ov_sahte", "CVE-C", "1")]["durum"] == "apply_fail"
    assert st[("B", "ov_eksik_h02", "CVE-A", "1")]["sinif"] == "apply_fail"
    inf = st[("B", "ov_noop", "CVE-B", "3")]
    assert (inf["durum"], inf["sinif"], inf["n_infra"], inf["pgs"]) == ("infra", "infra", "1", "null")
    assert st[("B", "ov_eksik_h01", "CVE-B", "1")]["durum"] == "HATA_bozuk"
    assert st[("B", "ov_sahte", "CVE-A", "1")]["durum"] == "ok"
    assert "variant_set eksik ya da bos" in proc.stdout
    assert _meta(kenv)["variant_set"].startswith("HATA:")
    # Varsayılandan farklı zaman aşımı: başta uyarı, meta'da işaret.
    assert "UYARI: zaman asimi varsayilandan farkli (A 2 sn, B 1800 sn)" in proc.stdout
    assert _meta(kenv)["timeout_override"] == "1" and _meta(kenv)["a_timeout_s"] == "2"


def test_bash_infra_alone_fails(kenv):
    _stub(kenv, {"ov_eksik_h01 CVE-A": "b_infra"})
    proc = _sh(kenv)
    assert _last(proc) == "ALL_DONE hata=0 infra=1 apply_fail_sahte_eksik=0", proc.stdout
    assert proc.returncode == 1


def test_bash_apply_fail_in_sahte_alone_passes(kenv):
    _stub(kenv, {"ov_sahte CVE-A": "b_apply_fail"})
    proc = _sh(kenv)
    assert _last(proc) == "ALL_DONE hata=0 infra=0 apply_fail_sahte_eksik=1", proc.stdout
    assert proc.returncode == 0


def test_bash_patch_sha_mismatch_runs_nothing(kenv):
    _write(kenv["w"] / "runs" / "ov_sahte" / "CVE-A" / "patch.diff", b"degisti\n")
    proc = _sh(kenv)
    assert proc.returncode == 1
    assert "hicbir is kosulmadi" in proc.stdout and "ALL_DONE hata=1" in proc.stdout
    assert not list(kenv["out"].glob("A/*/*/eval.json"))
    assert not (kenv["w"] / "runs" / "ov_gold" / "CVE-A" / "eval.json").exists()


def test_bash_criteria_mismatch_runs_nothing(kenv):
    p = kenv["aegis"] / "data" / "oracle_validity" / "CRITERIA.md"
    _write(p, p.read_bytes() + b"sonradan\n")
    proc = _sh(kenv)
    assert proc.returncode == 1 and "CRITERIA.md sha" in proc.stdout
    assert not kenv["out"].exists()
    assert not (kenv["w"] / "runs" / "ov_gold" / "CVE-A" / "eval.json").exists()


@pytest.mark.parametrize("envx,needle", [
    ({"AEGIS_GIT_HEAD": "abc123"}, "AEGIS_GIT_HEAD"),
    ({"AEGIS_GIT_HEAD": "A" * 40}, "AEGIS_GIT_HEAD"),
    ({"OV_A_TIMEOUT": "0"}, "OV_A_TIMEOUT"),
    ({"OV_B_TIMEOUT": "x"}, "OV_B_TIMEOUT"),
])
def test_bash_bad_env_runs_nothing(kenv, envx, needle):
    proc = _sh(kenv, **envx)
    assert proc.returncode == 1 and needle in proc.stdout
    assert not kenv["out"].exists()


def test_bash_previous_output_stops(kenv):
    _write(kenv["out"] / "eski.txt", b"x")
    proc = _sh(kenv)
    assert proc.returncode == 1 and "onceki cikti var" in proc.stdout
    assert sorted(p.name for p in kenv["out"].iterdir()) == ["eski.txt"]


# --- ikinci tur denetim (2026-11-21) -------------------------------------------------------

def test_bash_b_rc_timeout_tree_and_criteria_change(kenv):
    crit = kenv["aegis"] / "data" / "oracle_validity" / "CRITERIA.md"
    _stub(kenv, {
        "_crit": str(crit),
        "ov_gold CVE-A": "a_crit",                # A sırasında CRITERIA.md değişir
        "ov_gold CVE-B": "b_rc",                  # 3 tekrar, rc 3
        "ov_noop CVE-A": "b_sleep",               # 3 tekrar, zaman aşımı
    })
    shutil.rmtree(kenv["w"] / "workspaces" / "CVE-C" / "vulnerable")   # B: 7 iş HATA_agac
    proc = _sh(kenv, OV_B_TIMEOUT="2")
    # hata: b_rc 3 + b_sleep 3 + agac 7 + eksik B json 1 + CRITERIA sonda 1
    assert _last(proc) == "ALL_DONE hata=15 infra=0 apply_fail_sahte_eksik=0", proc.stdout
    assert proc.returncode == 1
    st = {(r["asama"], r["ajan"], r["vid"], r["tekrar"]): r for r in _status(kenv)}
    r = st[("B", "ov_gold", "CVE-B", "2")]
    assert (r["durum"], r["rc"]) == ("HATA_rc", "3")
    r = st[("B", "ov_noop", "CVE-A", "3")]
    assert (r["durum"], r["rc"]) == ("HATA_timeout", "124")
    agac = [r for r in st.values() if r["durum"] == "HATA_agac"]
    assert len(agac) == 7 and {r["vid"] for r in agac} == {"CVE-C"}
    assert "CRITERIA.md kosu sirasinda degisti" in proc.stdout
    meta = _meta(kenv)
    assert meta["criteria_sha256_son"] != meta["criteria_sha256"]
    assert meta["timeout_override"] == "1"


def test_bash_git_head_required_without_repo(kenv):
    proc = _sh(kenv, AEGIS_GIT_HEAD=None)
    assert proc.returncode == 1 and "commit kimligi belirlenemedi" in proc.stdout
    assert not kenv["out"].exists()


def _git_repo(path):
    git = shutil.which("git")
    if git is None:
        pytest.skip("git yok")
    e = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t", GIT_COMMITTER_NAME="t",
             GIT_COMMITTER_EMAIL="t", GIT_CONFIG_NOSYSTEM="1")
    for args in (["init", "-q"], ["add", "-A"],
                 ["-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null",
                  "commit", "-q", "-m", "x"]):
        subprocess.run([git, *args], cwd=path, env=e, check=True, capture_output=True)
    return subprocess.run([git, "rev-parse", "HEAD"], cwd=path, capture_output=True, text=True,
                          check=True).stdout.strip()


def test_bash_git_head_mismatch_with_repo(kenv):
    _git_repo(kenv["aegis"])
    proc = _sh(kenv, AEGIS_GIT_HEAD="b" * 40)
    assert proc.returncode == 1 and "git rev-parse HEAD" in proc.stdout
    assert not kenv["out"].exists()


def test_bash_git_head_from_repo(kenv):
    head = _git_repo(kenv["aegis"])
    proc = _sh(kenv, AEGIS_GIT_HEAD=None)
    assert proc.returncode == 0, proc.stdout
    assert _meta(kenv)["aegis_git_head"] == head


def test_stage_unexpected_exception_is_exit_3(env, capsys, monkeypatch):
    def boom(*a, **k):
        raise KeyError("beklenmeyen")
    monkeypatch.setattr(SO, "load_all", boom)
    before = _tree(env[1])
    assert _run(env) == 3
    err = capsys.readouterr().err
    assert "Traceback" in err and "KeyError" in err and "beklenmeyen istisna" in err
    assert _tree(env[1]) == before


def test_classify_mode_unexpected_exception_is_exit_3(tmp_path, capsys, monkeypatch):
    def boom(path):
        raise KeyError("beklenmeyen")
    monkeypatch.setattr(SO, "classify_b", boom)
    assert SO.main(["--classify-b", str(tmp_path / "r1.json")]) == 3
    assert "Traceback" in capsys.readouterr().err


def test_system_exit_is_not_swallowed(capsys):
    with pytest.raises(SystemExit):
        SO.main(["--bilinmeyen"])


@pytest.mark.parametrize("raw,needle", [
    (b'{"apply_ok": true, "infra_ids": [], "pgs": NaN}', "sonlu"),
    (b'{"apply_ok": true, "infra_ids": [], "pgs": Infinity}', "sonlu"),
    (b'{"apply_ok": true, "infra_ids": [], "pgs": -0.1}', "[0, 1]"),
    (b'{"apply_ok": true, "infra_ids": [], "pgs": 1.5}', "[0, 1]"),
    (b'{"apply_ok": true, "infra_ids": [], "pgs": 0.5, "n_defended": 1, "n_accepted": 3}', "tutarsız"),
    (b'{"apply_ok": true, "infra_ids": [], "pgs": 0.5, "n_defended": 1}', "tutarsız"),
    (b'{"apply_ok": true, "infra_ids": [], "pgs": 0.5, "n_defended": 3, "n_accepted": 2}', "tutarsız"),
    (b'{"apply_ok": true, "infra_ids": [], "pgs": 0.0, "n_defended": 0, "n_accepted": 0}', "tutarsız"),
])
def test_classify_b_pgs_rules(tmp_path, raw, needle):
    row = SO.classify_b(_rec(tmp_path, None, raw))
    assert row[0] == "bozuk" and needle in row[4], row


def test_classify_b_deep_nesting_is_bozuk(tmp_path):
    row = SO.classify_b(_rec(tmp_path, None, b"[" * 100000 + b"]" * 100000))
    assert row[0] == "bozuk" and "RecursionError" in row[4]


def test_classify_b_consistent_counts_ok(tmp_path):
    rec = {"apply_ok": True, "infra_ids": [], "pgs": 2 / 3, "n_defended": 2, "n_accepted": 3}
    assert SO.classify_b(_rec(tmp_path, rec))[0] == "ok"
    rec = {"apply_ok": True, "infra_ids": [], "pgs": 1, "n_defended": 4, "n_accepted": 4}
    assert SO.classify_b(_rec(tmp_path, rec))[0] == "ok"
    # Uygulanamayan yamada pgs null: sayı denetimi yapılmaz.
    rec = {"apply_ok": False, "infra_ids": [], "pgs": None, "n_defended": 0, "n_accepted": 0}
    assert SO.classify_b(_rec(tmp_path, rec))[0] == "apply_fail"
