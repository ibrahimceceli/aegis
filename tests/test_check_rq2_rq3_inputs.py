"""scripts/check_rq2_rq3_inputs.py birim ve sözleşme testleri."""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from aegis import db as DB
from aegis import pipeline as PL

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "check_rq2_rq3_inputs.py"

ALL_33_INPUT_PATHS: tuple[str, ...] = (
    "data/scan/usable32.txt",
    "data/src/manifest.tsv",
    "data/graphs/summary.tsv",
    "data/variants/accepted/manifest.json",
    "data/tokenizer/tokenizer.json",
    "data/results/evidence_baselines/selections.tsv",
    "data/results/evidence_baselines/summary.tsv",
    "data/results/evidence_ip/summary.tsv",
    "data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl",
    "data/prompts/aegis_evidence_v1_taint_topk_b6000.jsonl",
    "data/prompts/aegis_evidence_v1_loc_v2_b6000.jsonl",
    "data/results/mvp/w8-taint-v2-t0-p2/report/patches.tsv",
    "data/results/mvp/w8-taint-v2-t0-p2/report/summary.tsv",
    "data/results/mvp/w8-taint-v2-t0-p2/report/meta.tsv",
    "data/results/mvp/w8-taint-v2-t0-p2/out/meta.tsv",
    "data/results/mvp/w8-taint-topk-t0-p2/report/patches.tsv",
    "data/results/mvp/w8-taint-topk-t0-p2/report/summary.tsv",
    "data/results/mvp/w8-taint-topk-t0-p2/report/meta.tsv",
    "data/results/mvp/w8-taint-topk-t0-p2/out/meta.tsv",
    "data/results/mvp/w8-loc-v2-t0-p2/report/patches.tsv",
    "data/results/mvp/w8-loc-v2-t0-p2/report/summary.tsv",
    "data/results/mvp/w8-loc-v2-t0-p2/report/meta.tsv",
    "data/results/mvp/w8-loc-v2-t0-p2/out/meta.tsv",
    "data/results/mvp/w9-k3-typed-t0-r2/report/patches.tsv",
    "data/results/mvp/w9-k3-typed-t0-r2/report/summary.tsv",
    "data/results/mvp/w9-k3-typed-t0-r2/report/meta.tsv",
    "data/results/mvp/w9-k3-typed-t0-r2/out/meta.tsv",
    "data/results/mvp/w9-k3-typed-t0-r3/report/patches.tsv",
    "data/results/mvp/w9-k3-typed-t0-r3/report/summary.tsv",
    "data/results/mvp/w9-k3-typed-t0-r3/report/meta.tsv",
    "data/results/mvp/w9-k3-typed-t0-r3/out/meta.tsv",
    "data/results/rq4/trajectory_typed.tsv",
    "data/results/rq4/trajectory_typed.json",
)


def _load_script():
    spec = importlib.util.spec_from_file_location("check_rq2_rq3_inputs", SCRIPT_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Betik modülü yüklenemedi: {SCRIPT_PATH}")
    mod = importlib.util.module_from_spec(spec)
    had_prev = spec.name in sys.modules
    prev_mod = sys.modules.get(spec.name)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        if had_prev:
            sys.modules[spec.name] = prev_mod
        else:
            sys.modules.pop(spec.name, None)
        raise
    return mod


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _render_criteria(
    inputs: dict[str, str],
    *,
    variant_set: str | None,
    cve_sha: str | None = PL.CVE_58438_EXCLUSION_SHA256,
    section2_heading: str = "## 2. Örnek Kümesi, Devralınan Koşular ve Sabit Girdi SHA-256 Soykütüğü",
    extra_lines: list[str] | None = None,
) -> str:
    lines = [
        "# Test CRITERIA",
        "",
        section2_heading,
        "",
        "- **Sabit girdi SHA-256 özetleri (tam 64 hane, diskten doğrulanmış):**",
    ]
    for rel, sha in inputs.items():
        if rel == "data/variants/accepted/manifest.json" and variant_set is not None:
            lines.append(f"  - `{rel}`: `{sha}` (`variant_set = {variant_set}`)")
        else:
            lines.append(f"  - `{rel}`: `{sha}`")
    if cve_sha is not None:
        lines.append(
            f"  - `{PL.CVE_58438_EXCLUSION_REL}` (`v2.1` fonksiyonel hariç tutma): `{cve_sha}`"
        )
    if extra_lines:
        lines.extend(extra_lines)
    lines.extend(["", "## 3. RQ3 — Bütçe Tahsisi Ablasyonu (K2)", ""])
    return "\n".join(lines) + "\n"


def _setup_fake_repo(
    root: Path,
    mod,
    monkeypatch,
    *,
    variant_set: str | None = None,
    oracle_version: str = "v2.1",
) -> dict[str, str]:
    """Geçici dizinde sahte CRITERIA.md, 33 girdi dosyası ve 5 report/meta.tsv kurar."""
    vset = variant_set if variant_set is not None else mod.EXPECTED_VARIANT_SET
    meta_bytes = (
        "key\tvalue\n"
        f"oracle_version\t{oracle_version}\n"
        f"variant_set\t{vset}\n"
    ).encode("utf-8")

    expected_shas: dict[str, str] = {}
    for idx, rel in enumerate(ALL_33_INPUT_PATHS):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if rel.endswith("/report/meta.tsv"):
            payload = meta_bytes + f"row\t{idx}\n".encode("utf-8")
        elif rel == "data/variants/accepted/manifest.json":
            payload = b'{"synthetic_test_only": true}\n'
        else:
            payload = f"synthetic-{idx}-{rel}\n".encode("utf-8")
        p.write_bytes(payload)
        expected_shas[rel] = _sha256(payload)

    criteria_text = _render_criteria(
        expected_shas,
        variant_set=mod.EXPECTED_VARIANT_SET,
        cve_sha=mod.CVE_58438_EXCLUSION_SHA256,
    )
    criteria_bytes = criteria_text.encode("utf-8")
    criteria_p = root / mod.CRITERIA_PATH
    criteria_p.parent.mkdir(parents=True, exist_ok=True)
    criteria_p.write_bytes(criteria_bytes)

    monkeypatch.setattr(mod, "EXPECTED_INPUTS", expected_shas)
    monkeypatch.setattr(mod, "CRITERIA_SHA256", _sha256(criteria_bytes))
    return expected_shas


# ------------------------------------------------------------------ mutlu yol


def test_happy_path_reports_all_45_ok_and_skips_optional_checks(tmp_path, monkeypatch, capsys):
    mod = _load_script()
    expected = _setup_fake_repo(tmp_path, mod, monkeypatch)
    assert len(expected) == 33

    rc = mod.main(["--root", str(tmp_path)])
    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    lines = captured.out.strip().splitlines()
    assert "OK data/results/rq2_rq3/CRITERIA.md" in lines
    assert "OK data/results/rq2_rq3/CRITERIA.md#bolum2" in lines
    for rel in expected:
        assert f"OK {rel}" in lines
    for meta_rel in mod.INHERITED_REPORT_META_PATHS:
        posix = meta_rel.as_posix()
        assert f"OK {posix}#variant_set" in lines
        assert f"OK {posix}#oracle_version" in lines
    assert "ATLANDI cve_58438: konteynerde run_mvp_eval.sh denetler" in lines
    assert "ATLANDI git: --check-git verilmedi (calisma agaci temizligi denetlenmedi)" in lines
    assert lines[-1] == "OK rq2_rq3 girdileri: 45/45 (atlanan: 2: cve_58438, git)"


# ---------------------------------------------------------- girdi uyuşmazlığı


def test_single_byte_change_and_crlf_fail_but_report_all(tmp_path, monkeypatch, capsys):
    mod = _load_script()
    expected = _setup_fake_repo(tmp_path, mod, monkeypatch)

    # 1) Bir girdi dosyasında tek bayt değişimi -> çıkış 1, diğerleri yine raporlanır.
    target_rel = "data/src/manifest.tsv"
    target_path = tmp_path / target_rel
    orig_bytes = target_path.read_bytes()
    target_path.write_bytes(orig_bytes[:-1] + b"X")
    bad_sha = _sha256(target_path.read_bytes())

    rc = mod.main(["--root", str(tmp_path)])
    out_lines = capsys.readouterr().out.strip().splitlines()
    assert rc == 1
    assert f"HATA {target_rel}: beklenen={expected[target_rel]} bulunan={bad_sha}" in out_lines
    for rel in expected:
        if rel != target_rel:
            assert f"OK {rel}" in out_lines
    assert "ATLANDI cve_58438: konteynerde run_mvp_eval.sh denetler" in out_lines
    assert "ATLANDI git: --check-git verilmedi (calisma agaci temizligi denetlenmedi)" in out_lines
    assert out_lines[-1] == "HATA: 1 uyusmazlik (atlanan: 2: cve_58438, git)"

    # 2) LF -> CRLF normalizasyonu yapılmadığından yakalanır; ikinci hata eklenince 2 uyuşmazlık.
    second_rel = "data/scan/usable32.txt"
    second_path = tmp_path / second_rel
    second_path.write_bytes(second_path.read_bytes().replace(b"\n", b"\r\n"))

    rc2 = mod.main(["--root", str(tmp_path)])
    out_lines2 = capsys.readouterr().out.strip().splitlines()
    assert rc2 == 1
    assert any(ln.startswith(f"HATA {target_rel}:") for ln in out_lines2)
    assert any(ln.startswith(f"HATA {second_rel}:") for ln in out_lines2)
    assert out_lines2[-1] == "HATA: 2 uyusmazlik (atlanan: 2: cve_58438, git)"


def test_missing_and_directory_input_fail_without_traceback(tmp_path, monkeypatch, capsys):
    mod = _load_script()
    expected = _setup_fake_repo(tmp_path, mod, monkeypatch)

    missing_rel = "data/tokenizer/tokenizer.json"
    (tmp_path / missing_rel).unlink()

    dir_rel = "data/results/evidence_ip/summary.tsv"
    (tmp_path / dir_rel).unlink()
    (tmp_path / dir_rel).mkdir()

    rc = mod.main(["--root", str(tmp_path)])
    captured = capsys.readouterr()
    assert rc == 1
    assert "Traceback" not in captured.err and "Traceback" not in captured.out
    lines = captured.out.strip().splitlines()
    assert f"HATA {missing_rel}: beklenen={expected[missing_rel]} bulunan=YOK" in lines
    assert f"HATA {dir_rel}: beklenen={expected[dir_rel]} bulunan=DOSYA_DEGIL" in lines
    assert "OK data/src/manifest.tsv" in lines
    assert lines[-1] == "HATA: 2 uyusmazlik (atlanan: 2: cve_58438, git)"


def test_manifest_json_hashed_as_raw_bytes_even_if_invalid_json(tmp_path, monkeypatch, capsys):
    """data/variants/accepted/manifest.json bozuk JSON olsa bile ham bayt olarak özetlenir."""
    mod = _load_script()
    expected = _setup_fake_repo(tmp_path, mod, monkeypatch)

    manifest_rel = "data/variants/accepted/manifest.json"
    bad_json_bytes = b"{not valid json at all\n"
    (tmp_path / manifest_rel).write_bytes(bad_json_bytes)
    new_expected = dict(expected)
    new_expected[manifest_rel] = _sha256(bad_json_bytes)

    criteria_bytes = _render_criteria(
        new_expected,
        variant_set=mod.EXPECTED_VARIANT_SET,
        cve_sha=mod.CVE_58438_EXCLUSION_SHA256,
    ).encode("utf-8")
    (tmp_path / mod.CRITERIA_PATH).write_bytes(criteria_bytes)
    monkeypatch.setattr(mod, "EXPECTED_INPUTS", new_expected)
    monkeypatch.setattr(mod, "CRITERIA_SHA256", _sha256(criteria_bytes))

    rc = mod.main(["--root", str(tmp_path)])
    lines = capsys.readouterr().out.strip().splitlines()
    assert rc == 0
    assert f"OK {manifest_rel}" in lines
    assert lines[-1] == "OK rq2_rq3 girdileri: 45/45 (atlanan: 2: cve_58438, git)"


# ----------------------------------------------------------- CRITERIA denetimi


def test_criteria_modified_or_missing_fails(tmp_path, monkeypatch, capsys):
    mod = _load_script()
    _setup_fake_repo(tmp_path, mod, monkeypatch)

    criteria_p = tmp_path / mod.CRITERIA_PATH
    criteria_p.write_bytes(criteria_p.read_bytes() + b"\n")

    rc = mod.main(["--root", str(tmp_path)])
    lines = capsys.readouterr().out.strip().splitlines()
    assert rc == 1
    assert any(ln.startswith("HATA data/results/rq2_rq3/CRITERIA.md: beklenen=") for ln in lines)
    assert "OK data/results/rq2_rq3/CRITERIA.md#bolum2" in lines
    assert "OK data/src/manifest.tsv" in lines
    assert lines[-1] == "HATA: 1 uyusmazlik (atlanan: 2: cve_58438, git)"

    criteria_p.unlink()
    rc2 = mod.main(["--root", str(tmp_path)])
    captured2 = capsys.readouterr()
    assert rc2 == 1
    assert "Traceback" not in captured2.err
    lines2 = captured2.out.strip().splitlines()
    assert f"HATA data/results/rq2_rq3/CRITERIA.md: beklenen={mod.CRITERIA_SHA256} bulunan=YOK" in lines2
    assert any(
        ln.startswith("HATA data/results/rq2_rq3/CRITERIA.md#bolum2:") and "bulunan=YOK" in ln
        for ln in lines2
    )
    assert lines2[-1] == "HATA: 2 uyusmazlik (atlanan: 2: cve_58438, git)"


@pytest.mark.parametrize(
    "mode",
    [
        "diff_digest",
        "missing_path",
        "extra_path",
        "bad_variant_set",
        "missing_variant_set",
        "bad_cve_sha",
        "missing_cve_line",
        "duplicate_path",
        "no_sec2",
    ],
)
def test_criteria_section2_drift_protection(tmp_path, monkeypatch, capsys, mode):
    mod = _load_script()
    expected = _setup_fake_repo(tmp_path, mod, monkeypatch)

    drifted = dict(expected)
    vset: str | None = mod.EXPECTED_VARIANT_SET
    cve_sha: str | None = mod.CVE_58438_EXCLUSION_SHA256
    heading = "## 2. Örnek Kümesi"
    extra_lines: list[str] | None = None

    if mode == "diff_digest":
        drifted["data/src/manifest.tsv"] = "0" * 64
    elif mode == "missing_path":
        del drifted["data/graphs/summary.tsv"]
    elif mode == "extra_path":
        drifted["data/extra/unknown.txt"] = "a" * 64
    elif mode == "bad_variant_set":
        vset = "f" * 64
    elif mode == "missing_variant_set":
        vset = None
    elif mode == "bad_cve_sha":
        cve_sha = "1" * 64
    elif mode == "missing_cve_line":
        cve_sha = None
    elif mode == "duplicate_path":
        extra_lines = [f"  - `data/src/manifest.tsv`: `{expected['data/src/manifest.tsv']}`"]
    elif mode == "no_sec2":
        heading = "## 9. Başka Bölüm"

    new_bytes = _render_criteria(
        drifted,
        variant_set=vset,
        cve_sha=cve_sha,
        section2_heading=heading,
        extra_lines=extra_lines,
    ).encode("utf-8")
    (tmp_path / mod.CRITERIA_PATH).write_bytes(new_bytes)
    monkeypatch.setattr(mod, "CRITERIA_SHA256", _sha256(new_bytes))

    rc = mod.main(["--root", str(tmp_path)])
    lines = capsys.readouterr().out.strip().splitlines()
    assert rc == 1
    assert "OK data/results/rq2_rq3/CRITERIA.md" in lines
    assert any(ln.startswith("HATA data/results/rq2_rq3/CRITERIA.md#bolum2:") for ln in lines)


# ----------------------------------------------------------- devralınan meta.tsv


@pytest.mark.parametrize(
    "target_meta",
    [
        "data/results/mvp/w8-taint-v2-t0-p2/report/meta.tsv",
        "data/results/mvp/w8-taint-topk-t0-p2/report/meta.tsv",
        "data/results/mvp/w8-loc-v2-t0-p2/report/meta.tsv",
        "data/results/mvp/w9-k3-typed-t0-r2/report/meta.tsv",
        "data/results/mvp/w9-k3-typed-t0-r3/report/meta.tsv",
    ],
)
@pytest.mark.parametrize("kind", ["variant_set", "oracle_version", "missing_meta", "bad_header"])
def test_inherited_report_meta_mismatch_fails(tmp_path, monkeypatch, capsys, target_meta, kind):
    mod = _load_script()
    expected = _setup_fake_repo(tmp_path, mod, monkeypatch)
    meta_p = tmp_path / target_meta

    if kind == "variant_set":
        new_bytes = (
            b"key\tvalue\noracle_version\tv2.1\nvariant_set\t" + b"0" * 64 + b"\n"
        )
        meta_p.write_bytes(new_bytes)
    elif kind == "oracle_version":
        new_bytes = (
            "key\tvalue\noracle_version\tv2\nvariant_set\t" + mod.EXPECTED_VARIANT_SET + "\n"
        ).encode("utf-8")
        meta_p.write_bytes(new_bytes)
    elif kind == "missing_meta":
        meta_p.unlink()
        new_bytes = None
    elif kind == "bad_header":
        new_bytes = b"a\tb\n1\t2\n"
        meta_p.write_bytes(new_bytes)
    else:
        raise AssertionError(kind)

    # İzole meta.tsv alan testi için CRITERIA ve EXPECTED_INPUTS'u yeni dosya SHA'sına eşitle
    # (missing_meta hariç, çünkü dosya yok).
    if new_bytes is not None:
        updated_expected = dict(expected)
        updated_expected[target_meta] = _sha256(new_bytes)
        criteria_bytes = _render_criteria(
            updated_expected,
            variant_set=mod.EXPECTED_VARIANT_SET,
            cve_sha=mod.CVE_58438_EXCLUSION_SHA256,
        ).encode("utf-8")
        (tmp_path / mod.CRITERIA_PATH).write_bytes(criteria_bytes)
        monkeypatch.setattr(mod, "EXPECTED_INPUTS", updated_expected)
        monkeypatch.setattr(mod, "CRITERIA_SHA256", _sha256(criteria_bytes))

    rc = mod.main(["--root", str(tmp_path)])
    captured = capsys.readouterr()
    assert rc == 1
    assert "Traceback" not in captured.err
    lines = captured.out.strip().splitlines()
    if kind == "variant_set":
        assert any(ln.startswith(f"HATA {target_meta}#variant_set:") for ln in lines)
        assert lines[-1] == "HATA: 1 uyusmazlik (atlanan: 2: cve_58438, git)"
    elif kind == "oracle_version":
        assert any(ln.startswith(f"HATA {target_meta}#oracle_version:") for ln in lines)
        assert lines[-1] == "HATA: 1 uyusmazlik (atlanan: 2: cve_58438, git)"
    elif kind == "missing_meta":
        # Hem SHA hem variant_set hem oracle_version uyuşmazlığı raporlanır.
        assert any(ln.startswith(f"HATA {target_meta}:") for ln in lines)
        assert any(ln.startswith(f"HATA {target_meta}#variant_set:") for ln in lines)
        assert any(ln.startswith(f"HATA {target_meta}#oracle_version:") for ln in lines)
        assert lines[-1] == "HATA: 3 uyusmazlik (atlanan: 2: cve_58438, git)"
    else:
        assert any(ln.startswith(f"HATA {target_meta}#variant_set:") for ln in lines)
        assert any(ln.startswith(f"HATA {target_meta}#oracle_version:") for ln in lines)
        assert lines[-1] == "HATA: 2 uyusmazlik (atlanan: 2: cve_58438, git)"


# ------------------------------------------------------------ --vul4py-root


def test_vul4py_root_happy_wrong_sha_and_missing(tmp_path, monkeypatch, capsys):
    mod = _load_script()
    repo_root = tmp_path / "repo"
    _setup_fake_repo(repo_root, mod, monkeypatch)

    vul4py_root = tmp_path / "vul4py"
    excl_path = vul4py_root / mod.CVE_58438_EXCLUSION_REL
    excl_path.parent.mkdir(parents=True, exist_ok=True)
    excl_bytes = b"tests/cli/test_ia_download.py::test_no_args\n"
    excl_path.write_bytes(excl_bytes)
    monkeypatch.setattr(mod, "CVE_58438_EXCLUSION_SHA256", _sha256(excl_bytes))

    # CRITERIA Bölüm 2'deki cve_58438 özetini de aynı sahte özete göre güncelle.
    criteria_bytes = _render_criteria(
        mod.EXPECTED_INPUTS,
        variant_set=mod.EXPECTED_VARIANT_SET,
        cve_sha=mod.CVE_58438_EXCLUSION_SHA256,
    ).encode("utf-8")
    (repo_root / mod.CRITERIA_PATH).write_bytes(criteria_bytes)
    monkeypatch.setattr(mod, "CRITERIA_SHA256", _sha256(criteria_bytes))

    rc_ok = mod.main(["--root", str(repo_root), "--vul4py-root", str(vul4py_root)])
    lines_ok = capsys.readouterr().out.strip().splitlines()
    assert rc_ok == 0
    assert f"OK {mod.CVE_58438_EXCLUSION_REL}" in lines_ok
    assert not any(ln.startswith("ATLANDI cve_58438") for ln in lines_ok)
    assert "ATLANDI git: --check-git verilmedi (calisma agaci temizligi denetlenmedi)" in lines_ok
    assert lines_ok[-1] == "OK rq2_rq3 girdileri: 46/46 (atlanan: 1: git)"

    # CRLF veya içerik değişikliği hata verir.
    excl_path.write_bytes(excl_bytes.replace(b"\n", b"\r\n"))
    rc_bad = mod.main(["--root", str(repo_root), "--vul4py-root", str(vul4py_root)])
    lines_bad = capsys.readouterr().out.strip().splitlines()
    assert rc_bad == 1
    assert any(ln.startswith(f"HATA {mod.CVE_58438_EXCLUSION_REL}:") for ln in lines_bad)
    assert lines_bad[-1] == "HATA: 1 uyusmazlik (atlanan: 1: git)"

    # Dosya yokluğu hata verir.
    excl_path.unlink()
    rc_miss = mod.main(["--root", str(repo_root), "--vul4py-root", str(vul4py_root)])
    lines_miss = capsys.readouterr().out.strip().splitlines()
    assert rc_miss == 1
    assert any(
        ln.startswith(f"HATA {mod.CVE_58438_EXCLUSION_REL}:") and "bulunan=YOK" in ln
        for ln in lines_miss
    )


# --------------------------------------------------------------- --check-git


def _run_git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )


def test_check_git_clean_and_dirty_paths(tmp_path, monkeypatch, capsys):
    if shutil.which("git") is None:
        pytest.skip("git bulunamadı: --check-git depo testi atlandı")

    mod = _load_script()
    for var in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("GIT_LITERAL_PATHSPECS", "1")

    _setup_fake_repo(tmp_path, mod, monkeypatch)
    (tmp_path / ".gitignore").write_bytes(b"__pycache__/\n*.pyc\n*.ignored\n")
    code_file = tmp_path / "aegis" / "sample.py"
    code_file.parent.mkdir(parents=True, exist_ok=True)
    code_file.write_bytes(b"x = 1\n")
    doc_file = tmp_path / "docs" / "note.md"
    doc_file.parent.mkdir(parents=True, exist_ok=True)
    doc_file.write_bytes(b"not\n")

    _run_git(tmp_path, "init")
    _run_git(tmp_path, "config", "core.autocrlf", "false")
    _run_git(tmp_path, "config", "user.name", "Test User")
    _run_git(tmp_path, "config", "user.email", "test@example.com")
    _run_git(tmp_path, "config", "commit.gpgsign", "false")
    _run_git(tmp_path, "add", ".")
    _run_git(tmp_path, "commit", "-m", "init")

    # Temiz ağaç + kod dışı değişiklik/izlenmeyen + .gitignore'daki dosya -> geçer.
    doc_file.write_bytes(b"not degisti\n")
    (tmp_path / "docs" / "extra.md").write_bytes(b"ek belge\n")
    ignored_pyc = tmp_path / "aegis" / "__pycache__" / "sample.cpython-312.pyc"
    ignored_pyc.parent.mkdir(parents=True, exist_ok=True)
    ignored_pyc.write_bytes(b"pyc")
    ignored_local = tmp_path / "scripts" / "local.ignored"
    ignored_local.parent.mkdir(parents=True, exist_ok=True)
    ignored_local.write_bytes(b"yoksay\n")
    rc_clean = mod.main(["--root", str(tmp_path), "--check-git"])
    lines_clean = capsys.readouterr().out.strip().splitlines()
    assert rc_clean == 0
    assert "OK git" in lines_clean
    assert lines_clean[-1] == "OK rq2_rq3 girdileri: 46/46 (atlanan: 1: cve_58438)"

    # GIT_DIRTY_PATHS altında izlenmeyen yeni dosya -> çıkış 1.
    untracked_code = tmp_path / "aegis" / "untracked.py"
    untracked_code.write_bytes(b"y = 1\n")
    rc_untracked = mod.main(["--root", str(tmp_path), "--check-git"])
    untracked_code.unlink()
    lines_untracked = capsys.readouterr().out.strip().splitlines()
    assert rc_untracked == 1
    assert "HATA git: beklenen=GIT_DIRTY_PATHS temiz bulunan=?? aegis/untracked.py" in lines_untracked
    assert lines_untracked[-1] == "HATA: 1 uyusmazlik (atlanan: 1: cve_58438)"

    # GIT_DIRTY_PATHS altında izlenen dosya değişirse -> çıkış 1.
    code_file.write_bytes(b"x = 2\n")
    rc_dirty = mod.main(["--root", str(tmp_path), "--check-git"])
    lines_dirty = capsys.readouterr().out.strip().splitlines()
    assert rc_dirty == 1
    assert any(ln.startswith("HATA git: beklenen=GIT_DIRTY_PATHS temiz bulunan=") for ln in lines_dirty)
    assert lines_dirty[-1] == "HATA: 1 uyusmazlik (atlanan: 1: cve_58438)"


def test_check_git_missing_binary_or_non_repo_fails_cleanly(tmp_path, monkeypatch, capsys):
    mod = _load_script()
    _setup_fake_repo(tmp_path, mod, monkeypatch)

    def raise_missing(*args, **kwargs):
        raise FileNotFoundError("git")

    monkeypatch.setattr(mod.subprocess, "run", raise_missing)
    rc = mod.main(["--root", str(tmp_path), "--check-git"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "Traceback" not in captured.err
    lines = captured.out.strip().splitlines()
    assert any(ln.startswith("HATA git:") and "FileNotFoundError" in ln for ln in lines)
    assert lines[-1] == "HATA: 1 uyusmazlik (atlanan: 1: cve_58438)"

    def raise_non_repo(*args, **kwargs):
        raise subprocess.CalledProcessError(128, ["git"], stderr="fatal: not a git repository\r\n")

    monkeypatch.setattr(mod.subprocess, "run", raise_non_repo)
    rc_nr = mod.main(["--root", str(tmp_path), "--check-git"])
    captured_nr = capsys.readouterr()
    assert rc_nr == 1
    assert "Traceback" not in captured_nr.err
    lines_nr = captured_nr.out.strip().splitlines()
    assert "HATA git: beklenen=GIT_DIRTY_PATHS temiz bulunan=GIT_HATASI(rc=128: fatal: not a git repository)" in lines_nr
    assert lines_nr[-1] == "HATA: 1 uyusmazlik (atlanan: 1: cve_58438)"


def test_all_checks_enabled_has_no_skipped_suffix(tmp_path, monkeypatch, capsys):
    mod = _load_script()
    repo_root = tmp_path / "repo"
    _setup_fake_repo(repo_root, mod, monkeypatch)

    vul4py_root = tmp_path / "vul4py"
    excl_path = vul4py_root / mod.CVE_58438_EXCLUSION_REL
    excl_path.parent.mkdir(parents=True, exist_ok=True)
    excl_bytes = b"tests/cli/test_ia_download.py::test_no_args\n"
    excl_path.write_bytes(excl_bytes)
    monkeypatch.setattr(mod, "CVE_58438_EXCLUSION_SHA256", _sha256(excl_bytes))

    criteria_bytes = _render_criteria(
        mod.EXPECTED_INPUTS,
        variant_set=mod.EXPECTED_VARIANT_SET,
        cve_sha=mod.CVE_58438_EXCLUSION_SHA256,
    ).encode("utf-8")
    (repo_root / mod.CRITERIA_PATH).write_bytes(criteria_bytes)
    monkeypatch.setattr(mod, "CRITERIA_SHA256", _sha256(criteria_bytes))

    monkeypatch.setattr(
        mod.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, stdout="", stderr=""),
    )
    rc_ok = mod.main(
        ["--root", str(repo_root), "--vul4py-root", str(vul4py_root), "--check-git"]
    )
    lines_ok = capsys.readouterr().out.strip().splitlines()
    assert rc_ok == 0
    assert not any(ln.startswith("ATLANDI") for ln in lines_ok)
    assert "OK git" in lines_ok
    assert lines_ok[-1] == "OK rq2_rq3 girdileri: 47/47"

    monkeypatch.setattr(
        mod.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, stdout="?? aegis/new.py\n", stderr=""
        ),
    )
    rc_bad = mod.main(
        ["--root", str(repo_root), "--vul4py-root", str(vul4py_root), "--check-git"]
    )
    lines_bad = capsys.readouterr().out.strip().splitlines()
    assert rc_bad == 1
    assert not any(ln.startswith("ATLANDI") for ln in lines_bad)
    assert lines_bad[-1] == "HATA: 1 uyusmazlik"


def test_check_git_uses_timeout_constant_and_handles_timeout(tmp_path, monkeypatch, capsys):
    mod = _load_script()
    _setup_fake_repo(tmp_path, mod, monkeypatch)

    assert isinstance(mod.GIT_TIMEOUT_S, (int, float))
    assert not isinstance(mod.GIT_TIMEOUT_S, bool)
    assert mod.GIT_TIMEOUT_S > 0

    seen: dict[str, object] = {}

    def fake_timeout(cmd, *args, **kwargs):
        seen["cmd"] = cmd
        seen["timeout"] = kwargs.get("timeout")
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs.get("timeout", mod.GIT_TIMEOUT_S))

    monkeypatch.setattr(mod.subprocess, "run", fake_timeout)
    rc = mod.main(["--root", str(tmp_path), "--check-git"])
    captured = capsys.readouterr()
    assert rc == 1
    assert "Traceback" not in captured.err
    assert "--untracked-files=all" in seen["cmd"]
    assert "--untracked-files=no" not in seen["cmd"]
    assert seen["timeout"] == mod.GIT_TIMEOUT_S
    lines = captured.out.strip().splitlines()
    assert any(ln.startswith("HATA git:") and "TimeoutExpired" in ln for ln in lines)
    assert lines[-1] == "HATA: 1 uyusmazlik (atlanan: 1: cve_58438)"


# ----------------------------------------------------------- gerçek depo + AST


def test_real_repo_criteria_matches_constants():
    """Gerçek depoda yalnız CRITERIA.md okunur; data/ dosyaları açılmaz."""
    mod = _load_script()
    criteria_file = ROOT / mod.CRITERIA_PATH
    if not criteria_file.is_file():
        pytest.skip("data/results/rq2_rq3/CRITERIA.md bulunamadı")

    raw = criteria_file.read_bytes()
    assert _sha256(raw) == mod.CRITERIA_SHA256
    parsed_inputs, parsed_vset, parsed_cve_sha = mod.parse_criteria_section2(raw.decode("utf-8"))
    assert len(parsed_inputs) == 33
    assert set(parsed_inputs) == set(ALL_33_INPUT_PATHS)
    assert parsed_inputs == mod.EXPECTED_INPUTS
    assert parsed_vset == mod.EXPECTED_VARIANT_SET
    assert parsed_cve_sha == mod.CVE_58438_EXCLUSION_SHA256
    drift_item = mod._check_criteria_drift(criteria_file)
    assert drift_item.ok
    assert mod.CVE_58438_EXCLUSION_REL == PL.CVE_58438_EXCLUSION_REL
    assert mod.CVE_58438_EXCLUSION_SHA256 == PL.CVE_58438_EXCLUSION_SHA256


def _docstring_constant_ids(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                ids.add(id(first.value))
    return ids


def test_script_has_no_json_parsing_and_no_variant_oracle_imports():
    """Sızdırmazlık: betik hiç json ayrıştırma yapmaz ve varyant/oracle modülü içe aktarmaz."""
    src = SCRIPT_PATH.read_text(encoding="utf-8")
    tree = ast.parse(src)

    imported: set[str] = set()
    calls: list[str] = []
    names: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                calls.append(f"{node.func.value.id}.{node.func.attr}")
            elif isinstance(node.func, ast.Name):
                calls.append(node.func.id)
        elif isinstance(node, ast.Name):
            names.append(node.id)
        elif isinstance(node, ast.Attribute):
            names.append(node.attr)

    assert "json" not in imported
    assert "sqlite3" not in imported
    assert "dotenv" not in imported
    assert not any(c in {"json.load", "json.loads"} for c in calls)
    assert not {
        m for m in imported
        if m.startswith(("aegis.variants", "aegis.oracle", "aegis.gate", "aegis.accepted_set", "aegis.patch_variants"))
    }
    doc_ids = _docstring_constant_ids(tree)
    all_strings = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    code_strings = [
        n.value
        for n in ast.walk(tree)
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in doc_ids
    ]
    for forbidden in ("payload_expr", "evaluations", "pv/"):
        assert not any(forbidden in s for s in all_strings), forbidden
    assert not any(".env" in s for s in code_strings), ".env"
    for forbidden_name in ("payload_expr", "evaluations"):
        assert forbidden_name not in names, forbidden_name
    assert DB.GIT_DIRTY_PATHS == ("aegis", "scripts", "kaggle", "patches", "tests")
