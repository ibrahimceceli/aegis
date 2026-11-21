"""Plan 6.3.1 iş 4: konteyner hazırlığı (sentetik $W ağacı ve sentetik yamalar).

run_oracle_validity_jobs.sh testte koşulmaz; yalnız `bash -n` ve metin denetimleri.
"""
import ast
import hashlib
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


def _run(env, *extra, expect=3, a=N_A, b=N_B):
    data, w = env
    return SO.main(["--w", str(w), "--data", str(data), "--expect", str(expect),
                    "--expect-a", str(a), "--expect-b", str(b), *extra])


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
                    "--expect-a", str(N_A), "--expect-b", str(N_B)]) == 3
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
    assert "a_timeout=600" in text and 'timeout "$a_timeout"' in text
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
