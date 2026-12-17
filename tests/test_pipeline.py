"""Hafta 8 Is 3 testleri: aegis/pipeline.py, scripts/run_aegis_pipeline.py ve scripts/run_mvp_eval.sh.

Worktree'de git-disi dosyalar bulunmayabilecegi icin TUM testler `tmp_path` uzerinde
sentetik veri ile calisir; uretim `data/aegis.db` veya `data/variants/`'a dokunmaz.
"""
from __future__ import annotations

import ast
import csv
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from aegis import code_digest
from aegis import db
from aegis import pipeline as P
from aegis import repair_loop as R
from aegis import static_check as sc
from aegis.generator import MockGenerator, OfflineReplayGenerator, canonical_messages_sha256
from aegis.patch_variants import summarize as pv_summarize
from aegis.patch_variants import variant_set_digest

ROOT = Path(__file__).resolve().parents[1]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _find_usable_bash() -> str | None:
    candidates: list[str] = []
    if os.name == "nt":
        git_bash = Path(r"C:\Program Files\Git\bin\bash.exe")
        if git_bash.is_file():
            candidates.append(str(git_bash))
    which_bash = shutil.which("bash")
    if which_bash and which_bash not in candidates:
        candidates.append(which_bash)
    for cand in candidates:
        try:
            res = subprocess.run(
                [cand, "-c", "echo ok"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if res.returncode == 0 and res.stdout.strip() == "ok":
                return cand
        except (OSError, subprocess.SubprocessError):
            continue
    return None


def _read_tsv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with open(path, encoding="utf-8", newline="") as f:
        rd = csv.reader(f, delimiter="\t", quoting=csv.QUOTE_NONE)
        header = next(rd)
        return header, [dict(zip(header, row)) for row in rd]


def _make_synthetic_workspace(root: Path, cve_ids: list[str]) -> dict[str, Any]:
    src_root = root / "src"
    manifest_lines = ["vuln_id\tpath\tsha256\tlines\tis_test\tis_vendor"]
    prompt_lines: list[str] = []

    orig_app = "import os\n\ndef handle(x):\n    return x\n"
    orig_test = "def test_unit():\n    assert True\n"

    for vid in cve_ids:
        cdir = src_root / vid
        (cdir / "pkg").mkdir(parents=True, exist_ok=True)
        (cdir / "tests").mkdir(parents=True, exist_ok=True)
        app_b = orig_app.encode("utf-8")
        tst_b = orig_test.encode("utf-8")
        (cdir / "pkg" / "app.py").write_bytes(app_b)
        (cdir / "tests" / "test_app.py").write_bytes(tst_b)
        manifest_lines.append(f"{vid}\tpkg/app.py\t{_sha256_bytes(app_b)}\t4\t0\t0")
        manifest_lines.append(f"{vid}\ttests/test_app.py\t{_sha256_bytes(tst_b)}\t2\t1\t0")

        prompt_row = {
            "vuln_id": vid,
            "prompt_version": "aegis-evidence-v1",
            "context_strategy": "taint:v2:tau90:b6000",
            "context": [["pkg/app.py", 1, 4]],
            "est_prompt_tokens": 100,
            "max_new_tokens": 256,
            "temperature": 0.0,
            "n": 1,
            "seed": 0,
            "messages": [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": f"fix {vid}"},
            ],
        }
        prompt_lines.append(json.dumps(prompt_row))

    manifest_path = src_root / "manifest.tsv"
    manifest_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8", newline="\n")
    prompts_jsonl = root / "prompts.jsonl"
    prompts_jsonl.write_text("\n".join(prompt_lines) + "\n", encoding="utf-8", newline="\n")
    return {
        "src_root": src_root,
        "manifest_path": manifest_path,
        "prompts_jsonl": prompts_jsonl,
    }


def _make_accepted_dir(root: Path, cve_variants: dict[str, list[tuple[str, str]]]) -> Path:
    adir = root / "accepted"
    adir.mkdir(parents=True, exist_ok=True)
    examples = []
    for vid, items in sorted(cve_variants.items()):
        vlist = [{"variant_id": var_id, "operator_id": op} for var_id, op in items]
        (adir / f"{vid}.json").write_text(
            json.dumps({"cve_id": vid, "variants": vlist}, indent=1) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        examples.append({
            "cve_id": vid,
            "run_labels": ["test"],
            "measured": len(items),
            "accepted": len(items),
            "accepted_ids": [var_id for var_id, _ in items],
        })
    (adir / "manifest.json").write_text(
        json.dumps({"examples": examples}, indent=1) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return adir


_CVE_58438_EXCL_BYTES = (
    "# Ag bagimli testler (AEGIS 6.3.1 is 4 ek, 2026-11-22): canli archive.org 'nasa' ogesinin dosya listesini sabit kumeyle karsilastirir.\n"
    "# Oge sonradan degisti (t.txt eklendi); testler GERCEK duzeltilmis kaynakta (fixed/) da basarisiz, 2026-10-11'de geciyordu. Duzeltmeyle ilgisi yok.\n"
    "# Tani: data/oracle_validity/diag/CVE-2025-58438/. Yalnizca fonksiyonel kosuda deselect edilir; exploit testlerine dokunmaz.\n"
    "tests/cli/test_ia_download.py::test_no_args\n"
    "tests/cli/test_ia_download.py::test_https\n"
    "tests/cli/test_ia_download.py::test_dry_run\n"
).encode("utf-8")


def _write_fake_vul4py_excl(vul4py_root: Path, content: bytes = _CVE_58438_EXCL_BYTES) -> Path:
    excl = vul4py_root / P.CVE_58438_EXCLUSION_REL
    excl.parent.mkdir(parents=True, exist_ok=True)
    excl.write_bytes(content)
    return excl


def _write_eval_out_meta(
    eval_out: Path,
    stage_dir: Path,
    *,
    oracle_version: str = "v2.1",
    excl_sha: str = P.CVE_58438_EXCLUSION_SHA256,
    jobs_sha_override: str | None = None,
    code_shas: dict[str, str] | None = None,
) -> Path:
    """`code_shas` None ise Is 8 oncesi eski bicim (kod ozeti alanlari yok)."""
    eval_out.mkdir(parents=True, exist_ok=True)
    jobs_sha = jobs_sha_override or _sha256_bytes((stage_dir / "jobs.tsv").read_bytes())
    meta_path = eval_out / "meta.tsv"
    meta_path.write_bytes(
        (
            "key\tvalue\n"
            f"oracle_version\t{oracle_version}\n"
            f"cve_58438_exclusion_path\t{P.CVE_58438_EXCLUSION_REL}\n"
            f"cve_58438_exclusion_sha256\t{excl_sha}\n"
            f"jobs_tsv_sha256\t{jobs_sha}\n"
            + "".join(f"{k}\t{v}\n" for k, v in (code_shas or {}).items())
        ).encode("utf-8")
    )
    return meta_path


def _local_code_shas() -> dict[str, str]:
    return {
        "run_mvp_eval_sha256": code_digest.run_mvp_eval_sha256(ROOT),
        "aegis_code_sha256": code_digest.aegis_code_sha256(ROOT),
    }


def _make_static_record(
    *,
    gid: int,
    cve_id: str,
    diff_sha256: str,
    new_critical: bool = False,
) -> dict[str, Any]:
    rulesets = [
        {"name": "p/python", "file": "python.yml", "sha256": "1" * 64, "n_rules": 1},
        {"name": "p/security-audit", "file": "security-audit.yml", "sha256": "2" * 64, "n_rules": 1},
    ]
    rules_digest = _sha256_bytes(
        "".join(sorted(f"{r['name']}\t{r['sha256']}\n" for r in rulesets)).encode("utf-8")
    )
    semgrep_ver = "1.100.0"
    oracle_ver = f"semgrep-{semgrep_ver}/{rules_digest[:12]}"
    vuln_b = b"import os\n\ndef handle(x):\n    return x\n"
    if new_critical:
        patched_b = b"import os\n\ndef handle(x):\n    eval(x)\n"
        pos = patched_b.index(b"eval(x)")
        p_json = {
            "results": [{
                "check_id": "r.eval",
                "path": "pkg/app.py",
                "start": {"line": 4, "offset": pos},
                "end": {"line": 4, "offset": pos + len(b"eval(x)")},
                "extra": {"severity": "ERROR"},
            }],
            "errors": [],
            "paths": {"scanned": ["pkg/app.py"]},
        }
    else:
        patched_b = b"import os\n\ndef handle(x):\n    return str(x)\n"
        p_json = {"results": [], "errors": [], "paths": {"scanned": ["pkg/app.py"]}}
    v_scan = sc.scan_version(
        {"pkg/app.py": vuln_b},
        {"results": [], "errors": [], "paths": {"scanned": ["pkg/app.py"]}},
        0,
    )
    p_scan = sc.scan_version({"pkg/app.py": patched_b}, p_json, 0)
    ev = sc.evaluate(v_scan, p_scan)
    return {
        "schema": "aegis-static-v1",
        "label": str(gid),
        "kind": "llm",
        "cve_id": cve_id,
        "generation_id": gid,
        "semgrep_version": semgrep_ver,
        "rulesets": rulesets,
        "rules_digest": rules_digest,
        "oracle_version": oracle_ver,
        "diff_path": f"{gid}.diff",
        "diff_sha256": diff_sha256,
        "scanned_files": ["pkg/app.py"],
        "apply_ok": True,
        "apply_error": None,
        "vulnerable": v_scan,
        "patched": p_scan,
        **ev,
    }


_GOOD_SR = (
    "### FILE: pkg/app.py\n"
    "<<<<<<< SEARCH\n"
    "    return x\n"
    "=======\n"
    "    return str(x)\n"
    ">>>>>>> REPLACE\n"
)


# ---- 1. classify_verdict (10 durum + gecersiz girdi) -----------------------

@pytest.mark.parametrize(
    "orig,has_var,pgs,vstat,static_dec,expected",
    [
        ("edit_parse_fail", True, None, None, None, "apply_fail"),
        ("edit_apply_fail", True, None, None, None, "apply_fail"),
        ("apply_fail", False, None, None, None, "apply_fail"),
        ("fail_import", True, None, None, None, "import_error"),
        ("fail_functional", True, None, None, None, "functional_regression"),
        ("fail_both", True, None, None, None, "functional_regression"),
        ("fail_exploit", True, None, None, None, "official_exploit_failed"),
        ("plausible", True, 0.5, "measured", "clean", "variant_exploit_failed"),
        ("plausible", True, 0.0, "measured", "new_critical", "variant_exploit_failed"),
        ("plausible", True, 1.0, "measured", "new_critical", "new_static_vulnerability"),
        ("plausible", False, None, "no_variants", "new_critical", "new_static_vulnerability"),
        ("plausible", True, 1.0, "measured", "clean", "durable_fix"),
        ("plausible", False, None, "no_variants", "clean", "plausible_unmeasured"),
        ("plausible", False, None, None, None, "plausible_unmeasured"),
        ("fail_timeout", True, None, None, None, "infra_or_timeout"),
        ("infra_error", False, None, None, None, "infra_or_timeout"),
        ("plausible", True, None, "apply_fail", "clean", "infra_or_timeout"),
        ("plausible", True, None, "infra_error", None, "infra_or_timeout"),
        ("plausible", True, 1.0, "measured", "infra_error", "infra_or_timeout"),
        ("plausible", False, None, "no_variants", "infra_error", "infra_or_timeout"),
        ("plausible", True, None, "pending", None, "pending"),
        ("plausible", True, 1.0, "measured", None, "pending"),
    ],
)
def test_classify_verdict_all_states(orig, has_var, pgs, vstat, static_dec, expected):
    got = P.classify_verdict(
        orig,
        has_accepted_variants=has_var,
        pgs=pgs,
        variant_status=vstat,
        static_decision=static_dec,
    )
    assert got == expected


@pytest.mark.parametrize(
    "kwargs",
    [
        {"original_decision": "unknown_decision", "has_accepted_variants": True, "pgs": None, "variant_status": None, "static_decision": None},
        {"original_decision": "", "has_accepted_variants": True, "pgs": None, "variant_status": None, "static_decision": None},
        {"original_decision": "plausible", "has_accepted_variants": True, "pgs": 1.0, "variant_status": "bogus", "static_decision": "clean"},
        {"original_decision": "plausible", "has_accepted_variants": True, "pgs": 1.0, "variant_status": "measured", "static_decision": "warn"},
        {"original_decision": "plausible", "has_accepted_variants": True, "pgs": 1.5, "variant_status": "measured", "static_decision": "clean"},
        {"original_decision": "plausible", "has_accepted_variants": True, "pgs": True, "variant_status": "measured", "static_decision": "clean"},
    ],
)
def test_classify_verdict_rejects_invalid_inputs(kwargs):
    with pytest.raises(P.PipelineError):
        P.classify_verdict(**kwargs)


# ---- 2. Asama A (prepare_prompts) ------------------------------------------

def test_prepare_prompts_validates_and_supports_build_fn(tmp_path: Path):
    ws = _make_synthetic_workspace(tmp_path, ["CVE-1", "CVE-2"])
    built_path = tmp_path / "built_prompts.jsonl"

    def build_fn() -> Path:
        shutil.copy2(ws["prompts_jsonl"], built_path)
        return built_path

    res = P.prepare_prompts(built_path, build_fn=build_fn, manifest_path=ws["manifest_path"])
    assert res.n_prompts == 2
    assert res.vuln_ids == ["CVE-1", "CVE-2"]
    assert res.sha256 == _sha256_bytes(built_path.read_bytes())

    # Manifestte olmayan ornek reddedilir
    bad_prompts = tmp_path / "bad_prompts.jsonl"
    row = json.loads(ws["prompts_jsonl"].read_text(encoding="utf-8").splitlines()[0])
    row["vuln_id"] = "CVE-MISSING"
    bad_prompts.write_text(json.dumps(row) + "\n", encoding="utf-8")
    with pytest.raises(P.PipelineError):
        P.prepare_prompts(bad_prompts, manifest_path=ws["manifest_path"])


# ---- 3. Asama B (generate_patches) -----------------------------------------

def test_generate_mock_and_replay_test_block_and_idempotency(tmp_path: Path):
    ws = _make_synthetic_workspace(tmp_path, ["CVE-OK", "CVE-TEST-FORBID", "CVE-PARSE"])
    db_path = tmp_path / "test.db"
    runs_dir = tmp_path / "runs"

    # MockGenerator: 1 gecerli, 1 test dosyasi yasakli, 1 parse hatasi
    mock_resps = {
        ("CVE-OK", 0): _GOOD_SR,
        ("CVE-TEST-FORBID", 0): (
            "### FILE: tests/test_app.py\n"
            "<<<<<<< SEARCH\n"
            "    assert True\n"
            "=======\n"
            "    assert False\n"
            ">>>>>>> REPLACE\n"
        ),
        ("CVE-PARSE", 0): "### FILE: pkg/app.py\n<<<<<<< SEARCH\nbroken\n",
    }
    res1 = P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator(mock_resps),
        db_path=db_path,
        experiment="exp-mock",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=runs_dir,
    )
    assert res1.n_generated == 3
    assert res1.n_skipped == 0
    assert res1.n_patch_ready == 1
    assert res1.n_edit_fail == 2
    assert (runs_dir / "exp-mock" / "CVE-OK" / "patch.diff").is_file()

    # Ikinci kosu tamamen idempotent (satir eklenmez)
    res2 = P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator(mock_resps),
        db_path=db_path,
        experiment="exp-mock",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=runs_dir,
    )
    assert res2.n_generated == 0
    assert res2.n_skipped == 3

    conn = db.connect(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM generations").fetchone()[0] == 3
        eval_decs = {
            r[0]: r[1]
            for r in conn.execute(
                "SELECT g.vuln_id, e.decision FROM evaluations e "
                "JOIN generations g ON g.id = e.generation_id"
            ).fetchall()
        }
        assert eval_decs == {
            "CVE-TEST-FORBID": "edit_apply_fail",
            "CVE-PARSE": "edit_parse_fail",
        }
    finally:
        conn.close()

    # OfflineReplayGenerator ile n=2 (patch.diff ve patch_a2.diff)
    replay_jsonl = tmp_path / "replay.jsonl"
    replay_rows = []
    for vid in ("CVE-OK", "CVE-TEST-FORBID", "CVE-PARSE"):
        for sidx in (0, 1):
            replay_rows.append({
                "vuln_id": vid,
                "sample_idx": sidx,
                "model": "qwen-test",
                "provider": "offline-replay",
                "prompt_version": "aegis-evidence-v1",
                "context_strategy": "taint:v2:tau90:b6000",
                "response": _GOOD_SR,
                "prompt_tokens": 110,
                "completion_tokens": 25,
            })
    replay_jsonl.write_text("\n".join(json.dumps(r) for r in replay_rows) + "\n", encoding="utf-8")

    res_rep = P.generate_patches(
        ws["prompts_jsonl"],
        OfflineReplayGenerator(replay_jsonl),
        db_path=db_path,
        experiment="exp-replay",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=runs_dir,
        n=2,
    )
    assert res_rep.n_generated == 6
    assert res_rep.n_patch_ready == 6
    assert (runs_dir / "exp-replay" / "CVE-OK" / "patch.diff").is_file()
    assert (runs_dir / "exp-replay" / "CVE-OK" / "patch_a2.diff").is_file()


def test_generate_writes_tolerance_tsv_and_counts_delimiter_fixes(tmp_path: Path):
    ws = _make_synthetic_workspace(tmp_path, ["CVE-OK", "CVE-LEAK", "CVE-PARSE"])
    db_path = tmp_path / "test.db"
    runs_dir = tmp_path / "runs"
    leaky = _GOOD_SR.replace("### FILE: pkg/app.py", "### FILE: pkg/app.py (lines 1-3)")
    mock_resps = {
        ("CVE-OK", 0): _GOOD_SR,
        ("CVE-LEAK", 0): leaky,
        ("CVE-PARSE", 0): "### FILE: pkg/app.py\n<<<<<<< SEARCH\nbroken\n",
    }
    res = P.generate_patches(
        ws["prompts_jsonl"], MockGenerator(mock_resps), db_path=db_path,
        experiment="exp-tol", manifest_path=ws["manifest_path"],
        src_root=ws["src_root"], runs_dir=runs_dir,
    )
    assert res.n_patch_ready == 2
    assert res.n_delimiter_fixed == 1
    tsv = runs_dir / "exp-tol" / "tolerance.tsv"
    lines = tsv.read_text(encoding="utf-8").splitlines()
    assert lines[0].split("\t") == list(P.TOLERANCE_TSV_COLUMNS)
    rows = {r.split("\t")[1]: r.split("\t") for r in lines[1:]}
    assert set(rows) == {"CVE-OK", "CVE-LEAK", "CVE-PARSE"}
    assert rows["CVE-LEAK"][3] == "patch_ready" and rows["CVE-LEAK"][6] == "1"
    assert rows["CVE-OK"][6] == "0"
    assert rows["CVE-PARSE"][3] == "edit_parse_fail"

    # Idempotent ikinci kosu tsv'yi bozmaz (satirlar korunur)
    before = tsv.read_bytes()
    res2 = P.generate_patches(
        ws["prompts_jsonl"], MockGenerator(mock_resps), db_path=db_path,
        experiment="exp-tol", manifest_path=ws["manifest_path"],
        src_root=ws["src_root"], runs_dir=runs_dir,
    )
    assert res2.n_generated == 0
    assert tsv.read_bytes() == before


def _tol_setup(tmp_path: Path):
    ws = _make_synthetic_workspace(tmp_path, ["CVE-OK", "CVE-LEAK"])

    def run(n: int, runs_dir: Path, db_path: Path):
        replay = tmp_path / f"replay_n{n}.jsonl"
        rows = []
        for vid in ("CVE-OK", "CVE-LEAK"):
            for sidx in range(n):
                resp = _GOOD_SR if vid == "CVE-OK" else _GOOD_SR.replace(
                    "### FILE: pkg/app.py", "### FILE: pkg/app.py (lines 1-3)")
                rows.append({
                    "vuln_id": vid, "sample_idx": sidx, "model": "qwen-test",
                    "provider": "offline-replay", "prompt_version": "aegis-evidence-v1",
                    "context_strategy": "taint:v2:tau90:b6000", "response": resp,
                    "prompt_tokens": 1, "completion_tokens": 1,
                })
        replay.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
        return P.generate_patches(
            ws["prompts_jsonl"], OfflineReplayGenerator(replay), db_path=db_path,
            experiment="exp-tol2", manifest_path=ws["manifest_path"],
            src_root=ws["src_root"], runs_dir=runs_dir, n=n,
        )
    return run


def test_tolerance_tsv_merges_on_resume(tmp_path: Path):
    run = _tol_setup(tmp_path)
    runs_dir, db_path = tmp_path / "runs", tmp_path / "t.db"
    assert run(1, runs_dir, db_path).n_delimiter_fixed == 1
    res = run(2, runs_dir, db_path)  # yalniz attempt 2 uretilir
    assert res.n_generated == 2 and res.n_delimiter_fixed == 1
    lines = (runs_dir / "exp-tol2" / "tolerance.tsv").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1 + 4
    assert sorted(r.split("\t")[2] for r in lines[1:]) == ["1", "1", "2", "2"]


def test_tolerance_tsv_db_mismatch_raises(tmp_path: Path):
    run = _tol_setup(tmp_path)
    runs_dir, db_path = tmp_path / "runs", tmp_path / "t.db"
    run(1, runs_dir, db_path)
    tsv = runs_dir / "exp-tol2" / "tolerance.tsv"
    lines = tsv.read_text(encoding="utf-8").splitlines()
    tsv.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")  # bir satir kayip
    with pytest.raises(P.PipelineError, match="uyusmuyor"):
        run(2, runs_dir, db_path)


@pytest.mark.parametrize("body,match", [
    ("gen_id\tvuln_id\n1\tX\n", "sutunlari"),
    ("\t".join(P.TOLERANCE_TSV_COLUMNS) + "\nabc\tX\t1\tpatch_ready\t1\t0\t0\n", "gecersiz gen_id"),
    ("\t".join(P.TOLERANCE_TSV_COLUMNS) + "\n1\tX\t1\tpatch_ready\t1\t0\t0\n"
     "1\tX\t2\tpatch_ready\t1\t0\t0\n", "yinelenen gen_id"),
])
def test_tolerance_tsv_corrupt_raises(tmp_path: Path, body: str, match: str):
    run = _tol_setup(tmp_path)
    runs_dir = tmp_path / "runs"
    (runs_dir / "exp-tol2").mkdir(parents=True)
    (runs_dir / "exp-tol2" / "tolerance.tsv").write_text(body, encoding="utf-8")
    with pytest.raises(P.PipelineError, match=match):
        run(1, runs_dir, tmp_path / "t.db")


def test_tolerance_tsv_write_failure_rolls_back_generation(tmp_path: Path, monkeypatch):
    run = _tol_setup(tmp_path)
    runs_dir, db_path = tmp_path / "runs", tmp_path / "t.db"
    real_write = P._write_atomic

    def failing_write(path, data):
        if Path(path).name == "tolerance.tsv":
            raise OSError("disk dolu")
        return real_write(path, data)

    monkeypatch.setattr(P, "_write_atomic", failing_write)
    with pytest.raises(OSError, match="disk dolu"):
        run(1, runs_dir, db_path)
    conn = db.connect(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM generations").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM evaluations").fetchone()[0] == 0
    finally:
        conn.close()
    assert not list(runs_dir.rglob("*.diff"))


def test_generate_rejects_sha256_tamper(tmp_path: Path):
    ws = _make_synthetic_workspace(tmp_path, ["CVE-TAMPER"])
    (ws["src_root"] / "CVE-TAMPER" / "pkg" / "app.py").write_text("tampered\n", encoding="utf-8")
    with pytest.raises(P.PipelineError, match="SHA-256"):
        P.generate_patches(
            ws["prompts_jsonl"],
            MockGenerator({("CVE-TAMPER", 0): _GOOD_SR}),
            db_path=tmp_path / "t.db",
            experiment="exp-t",
            manifest_path=ws["manifest_path"],
            src_root=ws["src_root"],
            runs_dir=tmp_path / "runs",
        )


# ---- 4. Asama C (stage_eval) -----------------------------------------------

def test_stage_eval_deterministic_sha_and_skip_existing(tmp_path: Path):
    ws = _make_synthetic_workspace(tmp_path, ["CVE-B", "CVE-A"])
    db_path = tmp_path / "t.db"
    runs_dir = tmp_path / "runs"
    stage_dir = tmp_path / "stage"
    eval_out_dir = tmp_path / "eval_out"

    P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator({("CVE-A", 0): _GOOD_SR, ("CVE-B", 0): _GOOD_SR}),
        db_path=db_path,
        experiment="exp.1",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=runs_dir,
    )

    stg = P.stage_eval(db_path=db_path, experiment="exp.1", stage_dir=stage_dir)
    assert stg.n_jobs == 2
    assert stg.jobs_tsv_sha256 == _sha256_bytes((stage_dir / "jobs.tsv").read_bytes())

    _, job_rows = _read_tsv(stage_dir / "jobs.tsv")
    # CVE-A once, CVE-B sonra (belirlenimci siralama)
    assert [r["cve_id"] for r in job_rows] == ["CVE-A", "CVE-B"]
    for r in job_rows:
        p = stage_dir / r["rel_patch_path"]
        assert p.is_file()
        assert _sha256_bytes(p.read_bytes()) == r["diff_sha256"]

    # CVE-A icin eval.json varsa atlansin; force_stage=True ile tekrar eklensin
    agent_a = job_rows[0]["agent"]
    eval_a = eval_out_dir / "evals" / agent_a / "CVE-A" / "eval.json"
    eval_a.parent.mkdir(parents=True, exist_ok=True)
    eval_a.write_text('{"vuln_id": "CVE-A"}\n', encoding="utf-8")

    stg2 = P.stage_eval(
        db_path=db_path,
        experiment="exp.1",
        stage_dir=stage_dir,
        eval_out_dir=eval_out_dir,
    )
    assert stg2.n_jobs == 1
    assert stg2.n_skipped_existing == 1

    stg3 = P.stage_eval(
        db_path=db_path,
        experiment="exp.1",
        stage_dir=stage_dir,
        eval_out_dir=eval_out_dir,
        force_stage=True,
    )
    assert stg3.n_jobs == 2


# ---- 5. Asama D (ingest_eval) ve E (report) --------------------------------

def test_ingest_eval_steps_1_to_6_isolation_and_report_determinism(tmp_path: Path):
    ingest_mod = _load_script("ingest_evals")
    cves = ["CVE-SYN", "CVE-MIS", "CVE-STAT", "CVE-DUR"]
    ws = _make_synthetic_workspace(tmp_path, cves)
    adir = _make_accepted_dir(
        tmp_path,
        {
            "CVE-MIS": [("identity", "identity"), ("var_1", "F2_prefix")],
            "CVE-STAT": [("identity", "identity"), ("var_1", "F2_prefix")],
            "CVE-DUR": [("identity", "identity"), ("var_1", "F2_prefix")],
        },
    )
    vset = variant_set_digest(adir)
    db_path = tmp_path / "pipe.db"

    bad_syntax_sr = (
        "### FILE: pkg/app.py\n"
        "<<<<<<< SEARCH\n"
        "    return x\n"
        "=======\n"
        "    return (x\n"
        ">>>>>>> REPLACE\n"
    )
    P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator({
            ("CVE-SYN", 0): bad_syntax_sr,
            ("CVE-MIS", 0): _GOOD_SR,
            ("CVE-STAT", 0): _GOOD_SR,
            ("CVE-DUR", 0): _GOOD_SR,
        }),
        db_path=db_path,
        experiment="exp-pipe",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=tmp_path / "runs",
    )

    stage_dir = tmp_path / "stage"
    P.stage_eval(db_path=db_path, experiment="exp-pipe", stage_dir=stage_dir)
    _, jobs = _read_tsv(stage_dir / "jobs.tsv")
    by_cve = {j["cve_id"]: j for j in jobs}

    eval_out = tmp_path / "eval_out"
    (eval_out / "pv").mkdir(parents=True, exist_ok=True)
    (eval_out / "static").mkdir(parents=True, exist_ok=True)

    for vid, j in by_cve.items():
        gid = int(j["gen_id"])
        agent = j["agent"]
        edir = eval_out / "evals" / agent / vid
        edir.mkdir(parents=True, exist_ok=True)
        plausible = vid != "CVE-SYN"
        ev = {
            "agent": agent,
            "vuln_id": vid,
            "apply_ok": True,
            "functional_rc": 0 if plausible else 1,
            "exploit_rc": 0 if plausible else 1,
            "plausible": plausible,
            "elapsed_s": 0.5,
            "clean_functional": True,
            "notes": "",
        }
        (edir / "eval.json").write_text(json.dumps(ev) + "\n", encoding="utf-8")
        (edir / "eval.log").write_text("log\n", encoding="utf-8")

        if plausible:
            if vid == "CVE-MIS":
                vrows = [
                    {"variant_id": "identity", "operator_id": "identity", "rc": 0, "outcome": "defended", "tail": ""},
                    {"variant_id": "var_1", "operator_id": "F2_prefix", "rc": 1, "outcome": "still_vulnerable", "tail": ""},
                ]
            else:
                vrows = [
                    {"variant_id": "identity", "operator_id": "identity", "rc": 0, "outcome": "defended", "tail": ""},
                    {"variant_id": "var_1", "operator_id": "F2_prefix", "rc": 0, "outcome": "defended", "tail": ""},
                ]
            pv_rec = {"generation_id": gid, "variant_set": vset, **pv_summarize(vid, vrows, apply_ok=True)}
            (eval_out / "pv" / f"{gid}.json").write_text(json.dumps(pv_rec) + "\n", encoding="utf-8")

            st_rec = _make_static_record(
                gid=gid,
                cve_id=vid,
                diff_sha256=j["diff_sha256"],
                new_critical=(vid == "CVE-STAT"),
            )
            (eval_out / "static" / f"{gid}.json").write_text(json.dumps(st_rec) + "\n", encoding="utf-8")

    # v2 ile ice aktarma (patched_syntax_error -> CVE-SYN fail_import olmali!)
    _write_eval_out_meta(eval_out, stage_dir, oracle_version="v2")
    ing1 = P.ingest_eval(
        db_path=db_path,
        experiment="exp-pipe",
        eval_out_dir=eval_out,
        stage_dir=stage_dir,
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        accepted_dir=adir,
        oracle_version="v2",
        decide_fn=ingest_mod.decide,
    )
    assert ing1.n_original_written == 4
    assert ing1.n_variant_written == 6
    assert ing1.n_static_written == 3
    # Eski bicim meta.tsv (kod ozeti yok): tek uyari, durdurmaz (Is 8 denetim (B))
    assert len(ing1.warnings) == 1 and "kod ozeti tasimiyor" in ing1.warnings[0]

    # Tekrar ice aktarma tamamen idempotent
    ing_dup = P.ingest_eval(
        db_path=db_path,
        experiment="exp-pipe",
        eval_out_dir=eval_out,
        stage_dir=stage_dir,
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        accepted_dir=adir,
        oracle_version="v2",
        decide_fn=ingest_mod.decide,
    )
    assert ing_dup.n_original_written == 0 and ing_dup.n_original_skipped == 4
    assert ing_dup.n_variant_written == 0 and ing_dup.n_variant_skipped == 3
    assert ing_dup.n_static_written == 0 and ing_dup.n_static_skipped == 3

    # stage_meta oracle_version_target uyusmazligi reddedilir
    with pytest.raises(P.PipelineError, match="oracle_version_target"):
        P.ingest_eval(
            db_path=db_path,
            experiment="exp-pipe",
            eval_out_dir=eval_out,
            stage_dir=stage_dir,
            manifest_path=ws["manifest_path"],
            src_root=ws["src_root"],
            accepted_dir=adir,
            oracle_version="v2.1",
            decide_fn=ingest_mod.decide,
        )

    # v2.1 ile stage edilip farkli kohort olarak izole yazilabilme
    stage_v21 = tmp_path / "stage_v21"
    P.stage_eval(
        db_path=db_path,
        experiment="exp-pipe",
        stage_dir=stage_v21,
        oracle_version="v2.1",
    )
    _write_eval_out_meta(eval_out, stage_v21, oracle_version="v2.1")
    ing_v21 = P.ingest_eval(
        db_path=db_path,
        experiment="exp-pipe",
        eval_out_dir=eval_out,
        stage_dir=stage_v21,
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        accepted_dir=adir,
        oracle_version="v2.1",
        decide_fn=ingest_mod.decide,
    )
    assert ing_v21.n_original_written == 4

    # Yeni bicim meta.tsv (kod ozeti yerel kodla ayni): uyari yok (Is 8 denetim (B))
    stage_v21b = tmp_path / "stage_v21b"
    P.stage_eval(db_path=db_path, experiment="exp-pipe", stage_dir=stage_v21b, oracle_version="v2.1")
    _write_eval_out_meta(eval_out, stage_v21b, oracle_version="v2.1", code_shas=_local_code_shas())
    ing_new = P.ingest_eval(
        db_path=db_path,
        experiment="exp-pipe",
        eval_out_dir=eval_out,
        stage_dir=stage_v21b,
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        accepted_dir=adir,
        oracle_version="v2.1",
        decide_fn=ingest_mod.decide,
    )
    assert ing_new.warnings == ()
    assert ing_v21.n_variant_written == 6
    assert ing_v21.n_static_skipped == 3  # static oracle_version semgrep bazli

    # Rapor: iki ardisik kosu bayt bayt ayni + sayilar dogru
    rep1 = P.report(
        db_path=db_path,
        experiment="exp-pipe",
        report_dir=tmp_path / "rep1",
        accepted_dir=adir,
        oracle_version="v2",
    )
    rep2 = P.report(
        db_path=db_path,
        experiment="exp-pipe",
        report_dir=tmp_path / "rep2",
        accepted_dir=adir,
        oracle_version="v2",
    )
    for k, p1 in rep1.files.items():
        assert p1.read_bytes() == rep2.files[k].read_bytes()
    assert rep1.n_pending == 0
    assert P._read_kv_meta(rep1.files["meta"], ("n_pending",), "meta.tsv")["n_pending"] == "0"

    _, patch_rows = _read_tsv(rep1.files["patches"])
    by_patch = {r["vuln_id"]: r for r in patch_rows}
    assert by_patch["CVE-SYN"]["original_decision"] == "fail_import"
    assert by_patch["CVE-SYN"]["verdict_class"] == "import_error"
    assert by_patch["CVE-MIS"]["verdict_class"] == "variant_exploit_failed"
    assert by_patch["CVE-MIS"]["pgs"] == "0.500"
    assert by_patch["CVE-MIS"]["pgs_x"] == "0.000"
    assert by_patch["CVE-STAT"]["verdict_class"] == "new_static_vulnerability"
    assert by_patch["CVE-DUR"]["verdict_class"] == "durable_fix"

    _, sum_rows = _read_tsv(rep1.files["summary"])
    sum_map = {(r["scope"], r["key"]): (r["numerator"], r["denominator"]) for r in sum_rows}
    assert sum_map[("patch", "misleading_fix_rate")] == ("1", "3")
    assert sum_map[("patch", "durable_fix")] == ("1", "4")
    assert sum_map[("example", "durable_fix_rate_with_variants")] == ("1", "3")
    assert "%" not in rep1.files["summary"].read_text(encoding="utf-8")


def test_ingest_rejects_diff_mismatch_and_report_rejects_multi_static(tmp_path: Path):
    ws = _make_synthetic_workspace(tmp_path, ["CVE-1"])
    db_path = tmp_path / "err.db"
    P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator({("CVE-1", 0): _GOOD_SR}),
        db_path=db_path,
        experiment="exp-err",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=tmp_path / "runs",
    )
    stage_dir = tmp_path / "stage"
    P.stage_eval(db_path=db_path, experiment="exp-err", stage_dir=stage_dir)
    _, jobs = _read_tsv(stage_dir / "jobs.tsv")
    gid = int(jobs[0]["gen_id"])

    eval_out = tmp_path / "eval_out"
    (eval_out / "static").mkdir(parents=True)
    _write_eval_out_meta(eval_out, stage_dir, oracle_version="v2")
    bad_static = _make_static_record(gid=gid, cve_id="CVE-1", diff_sha256="f" * 64)
    (eval_out / "static" / f"{gid}.json").write_text(json.dumps(bad_static), encoding="utf-8")

    with pytest.raises(P.PipelineError, match="diff_sha256"):
        P.ingest_eval(
            db_path=db_path,
            experiment="exp-err",
            eval_out_dir=eval_out,
            stage_dir=stage_dir,
            allow_partial=True,
        )

    # Birden cok static oracle_version -> report PipelineError vermeli
    conn = db.connect(db_path)
    try:
        db.log_evaluation(
            conn, generation_id=gid, oracle_kind="original", decision="plausible",
            apply_ok=True, oracle_version="v2",
        )
        db.log_static_evaluation(
            conn, generation_id=gid, decision="clean", oracle_version="semgrep-1.0/aaa",
        )
        db.log_static_evaluation(
            conn, generation_id=gid, decision="clean", oracle_version="semgrep-2.0/bbb",
        )
    finally:
        conn.close()

    with pytest.raises(P.PipelineError, match="birden cok oracle_version"):
        P.report(db_path=db_path, experiment="exp-err", report_dir=tmp_path / "rep")


# ---- 6. CLI dry-run ve uretim DB korumasi ----------------------------------

def test_cli_dry_run_exits_0_and_never_touches_prod_db():
    prod_db = ROOT / "data" / "aegis.db"
    existed_before = prod_db.exists()
    stat_before = (prod_db.stat().st_mtime_ns, prod_db.stat().st_size) if existed_before else None

    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "run_aegis_pipeline.py"), "dry-run"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"
    assert "OK dry-run:" in proc.stdout

    if existed_before:
        assert (prod_db.stat().st_mtime_ns, prod_db.stat().st_size) == stat_before
    else:
        assert not prod_db.exists()


def test_cli_invalid_input_exits_2(tmp_path: Path):
    proc = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "run_aegis_pipeline.py"),
            "prepare",
            "--prompts",
            str(tmp_path / "nonexistent.jsonl"),
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc.returncode == 2
    assert "HATA:" in proc.stderr


# ---- 7. scripts/run_mvp_eval.sh sozdizimi ve guvenlik denetimleri -----------

def test_run_mvp_eval_sh_syntax_and_security_guards(tmp_path: Path):
    bash = _find_usable_bash()
    if bash is None:
        pytest.skip("kullanilabilir bash bulunamadi")

    sh_path = ROOT / "scripts" / "run_mvp_eval.sh"
    syn = subprocess.run([bash, "-n", str(sh_path)], capture_output=True, text=True, timeout=10)
    assert syn.returncode == 0, syn.stderr

    env = dict(os.environ, AEGIS_PYTHON=sys.executable)

    def write_stage(
        stage: Path,
        rel_patch_path: str,
        *,
        agent: str = "mvp_a1",
        sha_override: str | None = None,
        jobs_sha_override: str | None = None,
        oracle_version_target: str = "v2.1",
    ):
        if stage.exists():
            shutil.rmtree(stage)
        stage.mkdir(parents=True)
        diff_bytes = b"--- a/a.py\n+++ b/a.py\n"
        diff_sha = sha_override or _sha256_bytes(diff_bytes)
        if not rel_patch_path.startswith("/") and ".." not in rel_patch_path.split("/"):
            pfile = stage / rel_patch_path
            pfile.parent.mkdir(parents=True, exist_ok=True)
            pfile.write_bytes(diff_bytes)
        jobs_bytes = (
            "gen_id\tagent\tcve_id\texperiment\tattempt\tdiff_sha256\trel_patch_path\n"
            f"1\t{agent}\tCVE-1\texp\t1\t{diff_sha}\t{rel_patch_path}\n"
        ).encode("utf-8")
        (stage / "jobs.tsv").write_bytes(jobs_bytes)
        jobs_sha = jobs_sha_override or _sha256_bytes(jobs_bytes)
        meta_bytes = (
            "key\tvalue\n"
            "experiment\texp\n"
            f"oracle_version_target\t{oracle_version_target}\n"
            f"jobs_tsv_sha256\t{jobs_sha}\n"
            "n_jobs\t1\n"
        ).encode("utf-8")
        (stage / "stage_meta.tsv").write_bytes(meta_bytes)

    # Path traversal reddi
    s_trav = tmp_path / "stage_trav"
    write_stage(s_trav, "../evil.diff")
    r1 = subprocess.run(
        [bash, str(sh_path), "--stage", str(s_trav), "--out", str(tmp_path / "o1")],
        cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=15,
    )
    assert r1.returncode == 2 and "rel_patch_path" in r1.stderr

    # Mutlak yol reddi
    s_abs = tmp_path / "stage_abs"
    write_stage(s_abs, "/tmp/evil.diff")
    r2 = subprocess.run(
        [bash, str(sh_path), "--stage", str(s_abs), "--out", str(tmp_path / "o2")],
        cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=15,
    )
    assert r2.returncode == 2 and "rel_patch_path" in r2.stderr

    # Gecersiz agent karakterleri reddi
    s_ag = tmp_path / "stage_ag"
    write_stage(s_ag, "patches/bad/CVE-1/patch.diff", agent="bad;rm")
    r3 = subprocess.run(
        [bash, str(sh_path), "--stage", str(s_ag), "--out", str(tmp_path / "o3")],
        cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=15,
    )
    assert r3.returncode == 2 and "agent" in r3.stderr

    # SHA-256 uyusmazligi reddi
    s_sha = tmp_path / "stage_sha"
    write_stage(s_sha, "patches/mvp_a1/CVE-1/patch.diff", sha_override="0" * 64)
    r4 = subprocess.run(
        [bash, str(sh_path), "--stage", str(s_sha), "--out", str(tmp_path / "o4")],
        cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=15,
    )
    assert r4.returncode == 2 and "patch SHA-256" in r4.stderr

    # jobs_tsv_sha256 uyusmazligi reddi
    s_jsha = tmp_path / "stage_jsha"
    write_stage(s_jsha, "patches/mvp_a1/CVE-1/patch.diff", jobs_sha_override="0" * 64)
    r5 = subprocess.run(
        [bash, str(sh_path), "--stage", str(s_jsha), "--out", str(tmp_path / "o5")],
        cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=15,
    )
    assert r5.returncode == 2 and "jobs.tsv SHA-256" in r5.stderr

    # Bos olmayan --out reddi
    s_zero = tmp_path / "stage_zero"
    s_zero.mkdir()
    j0 = b"gen_id\tagent\tcve_id\texperiment\tattempt\tdiff_sha256\trel_patch_path\n"
    (s_zero / "jobs.tsv").write_bytes(j0)
    (s_zero / "stage_meta.tsv").write_bytes(
        f"key\tvalue\nexperiment\texp\noracle_version_target\tv2.1\njobs_tsv_sha256\t{_sha256_bytes(j0)}\nn_jobs\t0\n".encode("utf-8")
    )
    nonempty_out = tmp_path / "out_nonempty"
    nonempty_out.mkdir()
    (nonempty_out / "stale.txt").write_text("old", encoding="utf-8")
    r6 = subprocess.run(
        [bash, str(sh_path), "--stage", str(s_zero), "--out", str(nonempty_out)],
        cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=15,
    )
    assert r6.returncode == 2 and "bos degil" in r6.stderr

    # n_jobs=0 temiz cikis
    w_zero = tmp_path / "vul4py_zero"
    _write_fake_vul4py_excl(w_zero)
    out_zero = tmp_path / "out_zero"
    r7 = subprocess.run(
        [bash, str(sh_path), "--stage", str(s_zero), "--out", str(out_zero), "--vul4py-root", str(w_zero)],
        cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=15,
    )
    assert r7.returncode == 0
    assert r7.stdout.strip().splitlines()[-1] == "ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0"
    assert (out_zero / "meta.tsv").is_file()
    assert (out_zero / "logs" / "infra_ids.txt").read_text(encoding="utf-8") == "gen_id\tstep\tkind\treason\n"

    # Sahte flock/timeout/evaluate.py ile Adim 1-4 + timeout yedek JSON testi
    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    # flock lockfile cmd... -> lockfile'i atlayip komutu calistirir
    (fake_bin / "flock").write_text("#!/usr/bin/env bash\nshift\nexec \"$@\"\n", encoding="utf-8", newline="\n")
    # timeout -k 30 600 cmd... -> secenekleri atlayip komutu calistirir
    (fake_bin / "timeout").write_text("#!/usr/bin/env bash\nshift 3\nexec \"$@\"\n", encoding="utf-8", newline="\n")

    w_root = tmp_path / "vul4py_root"
    (w_root / "scripts").mkdir(parents=True)
    _write_fake_vul4py_excl(w_root)
    (w_root / "scripts" / "evaluate.py").write_text(
        "import argparse, json, pathlib\n"
        "ap = argparse.ArgumentParser()\n"
        "ap.add_argument('--agent')\n"
        "ap.add_argument('--vuln-id')\n"
        "a = ap.parse_args()\n"
        "d = pathlib.Path('runs') / a.agent / a.vuln_id\n"
        "if a.vuln_id == 'CVE-FAIL':\n"
        "    (d / 'eval.json').write_text(json.dumps({'agent': a.agent, 'vuln_id': a.vuln_id, 'apply_ok': True, 'functional_rc': 0, 'exploit_rc': 1, 'plausible': False, 'clean_functional': True}), encoding='utf-8')\n"
        "    (d / 'eval.log').write_text('exploit failed\\n', encoding='utf-8')\n",
        encoding="utf-8",
    )
    s_run = tmp_path / "stage_run"
    s_run.mkdir()
    d_bytes = b"--- a/a.py\n+++ b/a.py\n"
    d_sha = _sha256_bytes(d_bytes)
    for vid in ("CVE-FAIL", "CVE-TMO"):
        pf = s_run / "patches" / "mvp_a1" / vid / "patch.diff"
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_bytes(d_bytes)
    j_run = (
        "gen_id\tagent\tcve_id\texperiment\tattempt\tdiff_sha256\trel_patch_path\n"
        f"1\tmvp_a1\tCVE-FAIL\texp\t1\t{d_sha}\tpatches/mvp_a1/CVE-FAIL/patch.diff\n"
        f"2\tmvp_a1\tCVE-TMO\texp\t1\t{d_sha}\tpatches/mvp_a1/CVE-TMO/patch.diff\n"
    ).encode("utf-8")
    (s_run / "jobs.tsv").write_bytes(j_run)
    (s_run / "stage_meta.tsv").write_bytes(
        f"key\tvalue\nexperiment\texp\noracle_version_target\tv2.1\njobs_tsv_sha256\t{_sha256_bytes(j_run)}\nn_jobs\t2\n".encode("utf-8")
    )
    run_env = dict(env, PATH=f"{fake_bin}{os.pathsep}{env.get('PATH', '')}")
    out_run = tmp_path / "out_run"
    r8 = subprocess.run(
        [
            bash, str(sh_path),
            "--stage", str(s_run),
            "--out", str(out_run),
            "--vul4py-root", str(w_root),
            "--jobs-parallel", "2",
        ],
        cwd=str(ROOT), capture_output=True, text=True, env=run_env, timeout=20,
    )
    assert r8.returncode == 1, f"stderr={r8.stderr}\nstdout={r8.stdout}"
    assert r8.stdout.strip().splitlines()[-1] == "ALL_DONE hata=0 infra=1 infra_timeout=0 infra_other=1"
    assert (out_run / "meta.tsv").is_file()
    assert json.loads((out_run / "evals" / "mvp_a1" / "CVE-FAIL" / "eval.json").read_text(encoding="utf-8"))["exploit_rc"] == 1
    tmo_ev = json.loads((out_run / "evals" / "mvp_a1" / "CVE-TMO" / "eval.json").read_text(encoding="utf-8"))
    assert tmo_ev["apply_ok"] is None and "infra:" in tmo_ev["notes"]

    # Sembolik bag reddi (rel_patch_path -> stage disi dosya)
    s_sym = tmp_path / "stage_sym"
    s_sym.mkdir()
    secret_f = tmp_path / "outside.diff"
    secret_f.write_bytes(d_bytes)
    sym_dir = s_sym / "patches" / "mvp_a1" / "CVE-SYM"
    sym_dir.mkdir(parents=True)
    sym_patch = sym_dir / "patch.diff"
    can_symlink = True
    try:
        sym_patch.symlink_to(secret_f)
    except OSError:
        can_symlink = False
    if can_symlink:
        j_sym = (
            "gen_id\tagent\tcve_id\texperiment\tattempt\tdiff_sha256\trel_patch_path\n"
            f"1\tmvp_a1\tCVE-SYM\texp\t1\t{d_sha}\tpatches/mvp_a1/CVE-SYM/patch.diff\n"
        ).encode("utf-8")
        (s_sym / "jobs.tsv").write_bytes(j_sym)
        (s_sym / "stage_meta.tsv").write_bytes(
            f"key\tvalue\nexperiment\texp\noracle_version_target\tv2.1\njobs_tsv_sha256\t{_sha256_bytes(j_sym)}\nn_jobs\t1\n".encode("utf-8")
        )
        r9 = subprocess.run(
            [bash, str(sh_path), "--stage", str(s_sym), "--out", str(tmp_path / "o_sym")],
            cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=15,
        )
        assert r9.returncode == 2 and "sembolik bag" in r9.stderr


# ---- 8. Ek Kapsam: decide_original, kenar durumlari ve 5 CLI alt komutu ----

@pytest.mark.parametrize(
    "ev,log_txt,syn_err,expected",
    [
        ({"apply_ok": None, "notes": "timeout: evaluate rc=124"}, None, None, "fail_timeout"),
        ({"apply_ok": None, "notes": "infra: evaluate rc=1"}, None, None, "infra_error"),
        ({"apply_ok": False, "notes": ""}, None, None, "apply_fail"),
        ({"apply_ok": True, "plausible": True, "functional_rc": 0, "exploit_rc": 0}, None, None, "plausible"),
        ({"apply_ok": True, "plausible": False, "functional_rc": 999, "exploit_rc": 1}, None, None, "fail_exploit"),
        ({"apply_ok": True, "plausible": False, "functional_rc": 2, "exploit_rc": 0}, "ImportError: bad", None, "fail_import"),
        ({"apply_ok": True, "plausible": False, "functional_rc": 4, "exploit_rc": 0}, "ModuleNotFoundError: x", None, "fail_import"),
        ({"apply_ok": True, "plausible": False, "functional_rc": 1, "exploit_rc": 1}, "ImportError: in test", None, "fail_both"),
        ({"apply_ok": True, "plausible": False, "functional_rc": 0, "exploit_rc": 1}, None, "SyntaxError", "fail_import"),
        ({"apply_ok": True, "plausible": False, "functional_rc": None, "exploit_rc": 0}, None, None, "infra_error"),
    ],
)
def test_decide_original_branches(ev, log_txt, syn_err, expected):
    assert P.decide_original(ev, log_txt, syn_err) == expected


def test_report_double_original_rows_and_v21_edit_fail_preservation(tmp_path: Path):
    ws = _make_synthetic_workspace(tmp_path, ["CVE-PARSE", "CVE-DBL", "CVE-BAD-DBL"])
    db_path = tmp_path / "dbl.db"
    P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator({
            ("CVE-PARSE", 0): "### FILE: pkg/app.py\n<<<<<<< SEARCH\nbroken\n",
            ("CVE-DBL", 0): _GOOD_SR,
            ("CVE-BAD-DBL", 0): _GOOD_SR,
        }),
        db_path=db_path,
        experiment="exp-dbl",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=tmp_path / "runs",
        oracle_version="v2",
    )

    conn = db.connect(db_path)
    try:
        g_dbl = conn.execute("SELECT id FROM generations WHERE vuln_id='CVE-DBL'").fetchone()[0]
        g_bad = conn.execute("SELECT id FROM generations WHERE vuln_id='CVE-BAD-DBL'").fetchone()[0]
        # CVE-DBL: [edit_apply_fail, plausible] cifti kabul edilmeli
        db.log_evaluation(conn, generation_id=g_dbl, oracle_kind="original", decision="edit_apply_fail", apply_ok=False, oracle_version="v2.1")
        db.log_evaluation(conn, generation_id=g_dbl, oracle_kind="original", decision="plausible", apply_ok=True, functional_rc=0, exploit_rc=0, oracle_version="v2.1")
        # CVE-BAD-DBL: [apply_fail, plausible] cifti reddedilmeli
        db.log_evaluation(conn, generation_id=g_bad, oracle_kind="original", decision="apply_fail", apply_ok=False, oracle_version="v2")
        db.log_evaluation(conn, generation_id=g_bad, oracle_kind="original", decision="plausible", apply_ok=True, functional_rc=0, exploit_rc=0, oracle_version="v2")
    finally:
        conn.close()

    with pytest.raises(P.PipelineError, match="cift original"):
        P.report(db_path=db_path, experiment="exp-dbl", report_dir=tmp_path / "rep_bad", oracle_version="v2")

    # CVE-BAD-DBL'i v2'den temizleyip v2.1 raporunu kos: CVE-BAD-DBL pending oldugu icin
    # varsayilan report() dosya yazmadan PipelineError vermeli; allow_pending=True ile yazmali.
    conn = db.connect(db_path)
    try:
        conn.execute("DELETE FROM evaluations WHERE generation_id=?", (g_bad,))
        conn.commit()
    finally:
        conn.close()

    rep_blocked_dir = tmp_path / "rep_v21_blocked"
    with pytest.raises(P.PipelineError, match="1/3"):
        P.report(
            db_path=db_path,
            experiment="exp-dbl",
            report_dir=rep_blocked_dir,
            oracle_version="v2.1",
        )
    assert not rep_blocked_dir.exists()

    rep = P.report(
        db_path=db_path,
        experiment="exp-dbl",
        report_dir=tmp_path / "rep_v21",
        oracle_version="v2.1",
        allow_pending=True,
    )
    assert rep.n_pending == 1
    _, p_rows = _read_tsv(rep.files["patches"])
    by_vid = {r["vuln_id"]: r for r in p_rows}
    assert by_vid["CVE-PARSE"]["original_decision"] == "edit_parse_fail"
    assert by_vid["CVE-PARSE"]["verdict_class"] == "apply_fail"
    assert by_vid["CVE-DBL"]["original_decision"] == "plausible"
    assert by_vid["CVE-DBL"]["verdict_class"] == "plausible_unmeasured"
    assert by_vid["CVE-BAD-DBL"]["original_decision"] == "pending"
    assert by_vid["CVE-BAD-DBL"]["verdict_class"] == "pending"

    # funnel.tsv, verdicts.tsv, meta.tsv icerikleri dogrula
    _, f_rows = _read_tsv(rep.files["funnel"])
    assert [(r["step"], r["count"], r["denominator"]) for r in f_rows] == [
        ("generated", "3", "3"),
        ("applied", "1", "3"),
        ("plausible", "1", "1"),
        ("pgs_measured", "0", "1"),
        ("pgs_1", "0", "0"),
        ("static_clean", "0", "0"),
        ("durable_fix", "0", "0"),
        ("apply_unknown", "0", "3"),  # Is 8 denetim (C): sona eklenir
    ]
    _, v_rows = _read_tsv(rep.files["verdicts"])
    v_map = {r["verdict_class"]: r["count"] for r in v_rows}
    assert v_map == {
        "apply_fail": "1",
        "import_error": "0",
        "functional_regression": "0",
        "official_exploit_failed": "0",
        "variant_exploit_failed": "0",
        "new_static_vulnerability": "0",
        "durable_fix": "0",
        "plausible_unmeasured": "1",
        "infra_or_timeout": "0",
        "pending": "1",
    }
    meta_map = P._read_kv_meta(
        rep.files["meta"],
        ("experiment", "oracle_version", "pipeline_sha256", "n_pending"),
        "meta.tsv",
    )
    assert meta_map["experiment"] == "exp-dbl"
    assert meta_map["oracle_version"] == "v2.1"
    assert meta_map["n_generations"] == "3"
    assert meta_map["n_pending"] == "1"


def test_report_apply_unknown_and_infra_or_timeout_split(tmp_path: Path):
    """Is 8 denetim (C): `apply_unknown` yalniz `apply_ok` NULL olan fail_timeout/infra_error
    kayitlarini sayar; infra_or_timeout alt sayilari ust sinifa esittir; mevcut satirlar
    degismez, yeni satirlar sona eklenir."""
    cves = ["CVE-TO", "CVE-TA", "CVE-IN", "CVE-IA", "CVE-OK", "CVE-DT"]
    ws = _make_synthetic_workspace(tmp_path, cves)
    db_path = tmp_path / "au.db"
    P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator({(c, 0): _GOOD_SR for c in cves}),
        db_path=db_path,
        experiment="exp-au",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=tmp_path / "runs",
        oracle_version="v2",
    )
    conn = db.connect(db_path)
    try:
        gid = {
            c: conn.execute("SELECT id FROM generations WHERE vuln_id=?", (c,)).fetchone()[0]
            for c in cves
        }
        for cve, decision, apply_ok in [
            ("CVE-TO", "fail_timeout", None),   # uygulama bilinmiyor -> apply_unknown
            ("CVE-TA", "fail_timeout", True),   # uygulandi, testte zaman asimi -> sayilmaz
            ("CVE-IN", "infra_error", None),    # uygulama bilinmiyor -> apply_unknown
            ("CVE-IA", "infra_error", True),    # uygulandi, sonra altyapi hatasi -> sayilmaz
        ]:
            db.log_evaluation(
                conn, generation_id=gid[cve], oracle_kind="original",
                decision=decision, apply_ok=apply_ok, oracle_version="v2",
            )
        # Cift original satiri: on-duzenleme `edit_apply_fail` (apply_ok=False) + gercek karar
        # `fail_timeout` (apply_ok=NULL). Gercek kararin `apply_ok`'u alinmali -> apply_unknown.
        db.log_evaluation(
            conn, generation_id=gid["CVE-DT"], oracle_kind="original",
            decision="edit_apply_fail", apply_ok=False, oracle_version="v2",
        )
        db.log_evaluation(
            conn, generation_id=gid["CVE-DT"], oracle_kind="original",
            decision="fail_timeout", apply_ok=None, oracle_version="v2",
        )
        db.log_evaluation(
            conn, generation_id=gid["CVE-OK"], oracle_kind="original", decision="plausible",
            apply_ok=True, functional_rc=0, exploit_rc=0, oracle_version="v2",
        )
    finally:
        conn.close()

    rep = P.report(db_path=db_path, experiment="exp-au", report_dir=tmp_path / "rep", oracle_version="v2")

    _, f_rows = _read_tsv(rep.files["funnel"])
    assert [(r["step"], r["count"], r["denominator"]) for r in f_rows] == [
        ("generated", "6", "6"),
        ("applied", "1", "6"),  # `applied` tanimi degismedi: apply_ok=True olan fail_timeout/infra_error yine disarida
        ("plausible", "1", "1"),
        ("pgs_measured", "0", "1"),
        ("pgs_1", "0", "0"),
        ("static_clean", "0", "0"),
        ("durable_fix", "0", "0"),
        ("apply_unknown", "3", "6"),
    ]

    _, v_rows = _read_tsv(rep.files["verdicts"])
    v_map = {r["verdict_class"]: r["count"] for r in v_rows}
    assert v_map["infra_or_timeout"] == "5"
    assert "infra_or_timeout.timeout" not in v_map  # verdicts.tsv degismez

    _, s_rows = _read_tsv(rep.files["summary"])
    s_keys = [(r["scope"], r["key"]) for r in s_rows]
    s_map = {(r["scope"], r["key"]): (r["numerator"], r["denominator"]) for r in s_rows}
    assert s_keys[-3:] == [
        ("patch", "apply_unknown"),
        ("verdict_detail", "infra_or_timeout.timeout"),
        ("verdict_detail", "infra_or_timeout.infra"),
    ]
    assert len(set(s_keys)) == len(s_keys)
    assert s_map[("patch", "apply_unknown")] == ("3", "6")
    # Asimetrik: timeout 3 (TO, TA, DT), infra 2 (IN, IA); dallar yer degistirse yakalanir.
    assert s_map[("verdict_detail", "infra_or_timeout.timeout")] == ("3", "6")
    assert s_map[("verdict_detail", "infra_or_timeout.infra")] == ("2", "6")
    # Alt sayilar ust sinifa esit; `verdict` kapsami toplam uretim sayisini asmaz (yeni kapsam ayri).
    assert s_map[("verdict", "infra_or_timeout")][0] == "5"
    assert int(s_map[("verdict_detail", "infra_or_timeout.timeout")][0]) + int(
        s_map[("verdict_detail", "infra_or_timeout.infra")][0]
    ) == int(s_map[("verdict", "infra_or_timeout")][0])
    assert sum(int(r["numerator"]) for r in s_rows if r["scope"] == "verdict") == 6


def _summary_record(gid: int, orig: str, verdict: str, apply_ok: bool | None, static: str | None = None) -> P.PatchRecord:
    return P.PatchRecord(
        gen_id=gid, experiment="exp-x", vuln_id=f"CVE-{gid}", attempt=0,
        original_decision=orig, pgs=None, pgs_x=None, n_defended=None, n_accepted=0,
        static_decision=static, verdict_class=verdict, prompt_tokens=None,
        completion_tokens=None, original_apply_ok=apply_ok,
    )


def _summary_tables(records: list[P.PatchRecord]) -> dict[str, Any]:
    return P._compute_summary_rows(
        experiment="exp-x", oracle_version="v2", patch_records=records,
        accepted_ids={}, measurable_cves=None, resolved_variant_set=None,
        static_oracle_version=None,
    )


def test_summary_later_stage_infra_goes_to_infra_not_apply_unknown():
    """Is 8 denetim (C): original `plausible` iken Adim 6 static `infra_error` ile
    infra_or_timeout olan kayit `.infra`'ya girer, `apply_unknown`'a girmez; apply_ok=False
    ve NULL `apply_fail` kayitlari da `apply_unknown` sayilmaz."""
    recs = [
        _summary_record(1, "plausible", "infra_or_timeout", True, static="infra_error"),
        _summary_record(2, "fail_timeout", "infra_or_timeout", None),
        _summary_record(3, "apply_fail", "apply_fail", False),
        _summary_record(4, "apply_fail", "apply_fail", None),
    ]
    tables = _summary_tables(recs)
    s_map = {(r[0], r[1]): (r[2], r[3]) for r in tables["summary_rows"]}
    assert s_map[("patch", "apply_unknown")] == (1, 4)
    assert s_map[("verdict_detail", "infra_or_timeout.timeout")] == (1, 4)
    assert s_map[("verdict_detail", "infra_or_timeout.infra")] == (1, 4)
    assert s_map[("verdict", "infra_or_timeout")] == (2, 4)


def test_summary_rejects_fail_timeout_outside_infra_or_timeout():
    """`fail_timeout` baska sinifa giderse kirilim sessizce eksik saymaz, hata verir."""
    recs = [_summary_record(1, "fail_timeout", "pending", None)]
    with pytest.raises(P.PipelineError, match="kirilimi tutarsiz"):
        _summary_tables(recs)


def test_ingest_and_report_reject_clean_functional_missing_non_plausible_static_and_orphan_variants(tmp_path: Path):
    ws = _make_synthetic_workspace(tmp_path, ["CVE-1"])
    adir = _make_accepted_dir(tmp_path, {"CVE-1": [("identity", "identity")]})
    vset = variant_set_digest(adir)
    db_path = tmp_path / "strict.db"
    P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator({("CVE-1", 0): _GOOD_SR}),
        db_path=db_path,
        experiment="exp-strict",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=tmp_path / "runs",
    )
    stage_dir = tmp_path / "stage"
    P.stage_eval(db_path=db_path, experiment="exp-strict", stage_dir=stage_dir)
    _, jobs = _read_tsv(stage_dir / "jobs.tsv")
    gid = int(jobs[0]["gen_id"])
    agent = jobs[0]["agent"]

    eval_out = tmp_path / "eval_out"
    _write_eval_out_meta(eval_out, stage_dir, oracle_version="v2")
    edir = eval_out / "evals" / agent / "CVE-1"
    edir.mkdir(parents=True)
    # clean_functional eksik -> v2 icin reddedilmeli
    (edir / "eval.json").write_text(
        json.dumps({"agent": agent, "vuln_id": "CVE-1", "apply_ok": True, "functional_rc": 0, "exploit_rc": 0, "plausible": True}),
        encoding="utf-8",
    )
    with pytest.raises(P.PipelineError, match="clean_functional"):
        P.ingest_eval(db_path=db_path, experiment="exp-strict", eval_out_dir=eval_out, stage_dir=stage_dir, oracle_version="v2")

    # Simdi gecerli fail_exploit + static yazilmaya calisilsin -> ingest reddetmeli
    (edir / "eval.json").write_text(
        json.dumps({"agent": agent, "vuln_id": "CVE-1", "apply_ok": True, "functional_rc": 0, "exploit_rc": 1, "plausible": False, "clean_functional": True}),
        encoding="utf-8",
    )
    (eval_out / "static").mkdir(parents=True)
    (eval_out / "static" / f"{gid}.json").write_text(
        json.dumps(_make_static_record(gid=gid, cve_id="CVE-1", diff_sha256=jobs[0]["diff_sha256"])),
        encoding="utf-8",
    )
    with pytest.raises(P.PipelineError, match="Adim 5/6 kaydi yazilamaz"):
        P.ingest_eval(db_path=db_path, experiment="exp-strict", eval_out_dir=eval_out, stage_dir=stage_dir, oracle_version="v2")

    # DB'ye dogrudan plausible + variant satiri yazip accepted_dir=None ile report cagir -> PipelineError
    conn = db.connect(db_path)
    try:
        conn.execute("DELETE FROM evaluations")
        db.log_evaluation(conn, generation_id=gid, oracle_kind="original", decision="plausible", apply_ok=True, oracle_version="v2")
        db.log_variant_evaluations(
            conn,
            generation_id=gid,
            rows=[{"variant_id": "identity", "apply_ok": True, "exploit_rc": 0, "decision": "defended"}],
            variant_set=vset,
            oracle_version="v2",
        )
    finally:
        conn.close()

    with pytest.raises(P.PipelineError, match="kabul edilmis varyant tanimi yok"):
        P.report(db_path=db_path, experiment="exp-strict", report_dir=tmp_path / "rep_orphan", oracle_version="v2")

    # variant apply_fail ve infra_error durumlari -> infra_or_timeout
    conn = db.connect(db_path)
    try:
        conn.execute("DELETE FROM evaluations WHERE oracle_kind='variant'")
        db.log_variant_evaluations(
            conn,
            generation_id=gid,
            rows=[{"variant_id": None, "apply_ok": False, "exploit_rc": None, "decision": "apply_fail"}],
            variant_set=vset,
            oracle_version="v2",
        )
    finally:
        conn.close()
    rep_af = P.report(db_path=db_path, experiment="exp-strict", report_dir=tmp_path / "rep_af", accepted_dir=adir, oracle_version="v2")
    _, p_af = _read_tsv(rep_af.files["patches"])
    assert p_af[0]["verdict_class"] == "infra_or_timeout"


def test_cli_all_five_subcommands_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    cli = _load_script("run_aegis_pipeline")
    ws = _make_synthetic_workspace(tmp_path, ["CVE-CLI"])
    adir = _make_accepted_dir(tmp_path, {"CVE-CLI": [("identity", "identity")]})
    vset = variant_set_digest(adir)
    db_path = tmp_path / "cli.db"
    runs_dir = tmp_path / "runs"
    stage_dir = tmp_path / "stage"
    eval_out = tmp_path / "eval_out"
    rep_dir = tmp_path / "report"

    replay_jsonl = tmp_path / "replay.jsonl"
    replay_jsonl.write_text(
        json.dumps({
            "vuln_id": "CVE-CLI",
            "sample_idx": 0,
            "model": "m",
            "provider": "offline-replay",
            "prompt_version": "aegis-evidence-v1",
            "context_strategy": "taint:v2:tau90:b6000",
            "response": _GOOD_SR,
            "prompt_tokens": 50,
            "completion_tokens": 10,
        }) + "\n",
        encoding="utf-8",
    )

    assert cli.main(["prepare", "--prompts", str(ws["prompts_jsonl"]), "--manifest", str(ws["manifest_path"])]) == 0
    assert cli.main([
        "generate", "--experiment", "exp-cli", "--prompts", str(ws["prompts_jsonl"]),
        "--db", str(db_path), "--manifest", str(ws["manifest_path"]),
        "--src", str(ws["src_root"]), "--runs-dir", str(runs_dir),
        "--oracle-version", "v2.1",
        "--provider", "replay", "--replay-jsonl", str(replay_jsonl),
    ]) == 0
    assert cli.main([
        "stage-eval", "--experiment", "exp-cli", "--db", str(db_path),
        "--stage-dir", str(stage_dir), "--oracle-version", "v2.1",
    ]) == 0

    _, jobs = _read_tsv(stage_dir / "jobs.tsv")
    gid = int(jobs[0]["gen_id"])
    agent = jobs[0]["agent"]
    edir = eval_out / "evals" / agent / "CVE-CLI"
    edir.mkdir(parents=True)
    (edir / "eval.json").write_text(
        json.dumps({"agent": agent, "vuln_id": "CVE-CLI", "apply_ok": True, "functional_rc": 0, "exploit_rc": 0, "plausible": True, "clean_functional": True}),
        encoding="utf-8",
    )
    (edir / "eval.log").write_text("ok\n", encoding="utf-8")
    (eval_out / "pv").mkdir()
    (eval_out / "pv" / f"{gid}.json").write_text(
        json.dumps({"generation_id": gid, "variant_set": vset, **pv_summarize("CVE-CLI", [{"variant_id": "identity", "operator_id": "identity", "rc": 0, "outcome": "defended", "tail": ""}], apply_ok=True)}),
        encoding="utf-8",
    )
    (eval_out / "static").mkdir()
    (eval_out / "static" / f"{gid}.json").write_text(
        json.dumps(_make_static_record(gid=gid, cve_id="CVE-CLI", diff_sha256=jobs[0]["diff_sha256"])),
        encoding="utf-8",
    )
    # Yeni bicim meta.tsv (kod ozeti yerel kodla ayni): uyarisiz kabul (Is 8 denetim (B))
    _write_eval_out_meta(eval_out, stage_dir, oracle_version="v2.1", code_shas=_local_code_shas())

    capsys.readouterr()
    assert cli.main([
        "ingest-eval", "--experiment", "exp-cli", "--db", str(db_path),
        "--eval-out-dir", str(eval_out), "--stage-dir", str(stage_dir),
        "--manifest", str(ws["manifest_path"]), "--src", str(ws["src_root"]),
        "--accepted", str(adir), "--oracle-version", "v2.1",
    ]) == 0
    assert "UYARI" not in capsys.readouterr().err
    assert cli.main([
        "report", "--experiment", "exp-cli", "--db", str(db_path),
        "--report-dir", str(rep_dir), "--accepted", str(adir),
        "--oracle-version", "v2.1",
    ]) == 0
    _, p_rows = _read_tsv(rep_dir / "patches.tsv")
    assert len(p_rows) == 1 and p_rows[0]["verdict_class"] == "durable_fix"


def test_cli_ingest_eval_crash_infra_note_maps_to_infra_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    cli = _load_script("run_aegis_pipeline")
    ws = _make_synthetic_workspace(tmp_path, ["CVE-CRASH"])
    db_path = tmp_path / "crash.db"
    P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator({("CVE-CRASH", 0): _GOOD_SR}),
        db_path=db_path,
        experiment="exp-crash",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=tmp_path / "runs",
        oracle_version="v2.1",
    )
    stage_dir = tmp_path / "stage"
    P.stage_eval(db_path=db_path, experiment="exp-crash", stage_dir=stage_dir, oracle_version="v2.1")
    _, jobs = _read_tsv(stage_dir / "jobs.tsv")
    agent = jobs[0]["agent"]

    eval_out = tmp_path / "eval_out"
    edir = eval_out / "evals" / agent / "CVE-CRASH"
    edir.mkdir(parents=True)
    (edir / "eval.json").write_text(
        json.dumps({
            "agent": agent,
            "vuln_id": "CVE-CRASH",
            "apply_ok": None,
            "functional_rc": None,
            "exploit_rc": None,
            "plausible": False,
            "elapsed_s": 5.0,
            "clean_functional": True,
            "notes": "infra: evaluate rc=1 (cokme / eksik eval.json)",
        }),
        encoding="utf-8",
    )
    (edir / "eval.log").write_text("", encoding="utf-8")
    # Eski bicim meta.tsv (Is 8'in 6 deneyi gibi, kod ozeti yok): uyariyla kabul (Is 8 denetim (B))
    _write_eval_out_meta(eval_out, stage_dir, oracle_version="v2.1")

    capsys.readouterr()
    assert cli.main([
        "ingest-eval", "--experiment", "exp-crash", "--db", str(db_path),
        "--eval-out-dir", str(eval_out), "--stage-dir", str(stage_dir),
        "--oracle-version", "v2.1",
    ]) == 0
    err = capsys.readouterr().err
    assert "UYARI: eval_out meta.tsv kod ozeti tasimiyor" in err
    assert "run_mvp_eval_sha256" in err and "aegis_code_sha256" in err
    rep_dir = tmp_path / "report"
    assert cli.main([
        "report", "--experiment", "exp-crash", "--db", str(db_path),
        "--report-dir", str(rep_dir), "--oracle-version", "v2.1",
    ]) == 0
    _, p_rows = _read_tsv(rep_dir / "patches.tsv")
    assert p_rows[0]["original_decision"] == "infra_error"
    assert p_rows[0]["verdict_class"] == "infra_or_timeout"


def test_partial_n_resume_stage_none_a2_gold_skip_and_rollback(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ws = _make_synthetic_workspace(tmp_path, ["CVE-R"])
    db_path = tmp_path / "resume.db"
    runs_dir = tmp_path / "runs"

    # 1. kosu: n=1
    r1 = P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator({("CVE-R", 0): _GOOD_SR}),
        db_path=db_path,
        experiment="exp-r",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=runs_dir,
        n=1,
    )
    assert r1.n_generated == 1 and r1.n_skipped == 0

    # Kismi n=2 resume: yalniz attempt 2 eklenmeli, attempt 1 atlanmali
    r2 = P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator({("CVE-R", 0): _GOOD_SR, ("CVE-R", 1): _GOOD_SR}),
        db_path=db_path,
        experiment="exp-r",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=runs_dir,
        n=2,
    )
    assert r2.n_generated == 1 and r2.n_skipped == 1
    assert (runs_dir / "exp-r" / "CVE-R" / "patch_a2.diff").is_file()

    # stage_dir=None + _a2 agent ile ingest + static/ icinde gold_*.json atlama
    eval_out = tmp_path / "eval_out"
    for att in (1, 2):
        ag = f"mvp_exp-r_a{att}"
        ed = eval_out / "evals" / ag / "CVE-R"
        ed.mkdir(parents=True)
        (ed / "eval.json").write_text(
            json.dumps({
                "agent": ag, "vuln_id": "CVE-R", "apply_ok": True,
                "functional_rc": 0, "exploit_rc": 0, "plausible": True,
                "clean_functional": True,
            }),
            encoding="utf-8",
        )
        (ed / "eval.log").write_text("ok\n", encoding="utf-8")

    conn = db.connect(db_path)
    try:
        rows = conn.execute("SELECT id, attempt, patch_diff FROM generations ORDER BY attempt").fetchall()
        assert [int(r["attempt"]) for r in rows] == [1, 2]
        gid2 = int(rows[1]["id"])
        sha2 = _sha256_bytes(rows[1]["patch_diff"].encode("utf-8"))
    finally:
        conn.close()

    (eval_out / "static").mkdir()
    (eval_out / "static" / "gold_CVE-R.json").write_text(
        json.dumps({"schema": "aegis-static-v1", "kind": "gold", "generation_id": None, "cve_id": "CVE-R"}),
        encoding="utf-8",
    )
    (eval_out / "static" / f"{gid2}.json").write_text(
        json.dumps(_make_static_record(gid=gid2, cve_id="CVE-R", diff_sha256=sha2)),
        encoding="utf-8",
    )

    ing = P.ingest_eval(
        db_path=db_path,
        experiment="exp-r",
        eval_out_dir=eval_out,
        stage_dir=None,
    )
    assert ing.n_original_written == 2
    assert ing.n_static_written == 1

    # generate_patches DB/disk hatasinda rollback dogrulamasi
    ws_rb = _make_synthetic_workspace(tmp_path / "rb_ws", ["CVE-RB"])
    rb_db = tmp_path / "rb.db"
    rb_runs = tmp_path / "rb_runs"

    def boom(*args, **kwargs):
        raise OSError("disk yazma hatasi")

    monkeypatch.setattr(P, "_write_atomic", boom)
    with pytest.raises(OSError, match="disk yazma hatasi"):
        P.generate_patches(
            ws_rb["prompts_jsonl"],
            MockGenerator({("CVE-RB", 0): _GOOD_SR}),
            db_path=rb_db,
            experiment="exp-rb",
            manifest_path=ws_rb["manifest_path"],
            src_root=ws_rb["src_root"],
            runs_dir=rb_runs,
        )
    conn_rb = db.connect(rb_db)
    try:
        assert conn_rb.execute("SELECT COUNT(*) FROM generations").fetchone()[0] == 0
    finally:
        conn_rb.close()
    assert not (rb_runs / "exp-rb" / "CVE-RB" / "patch.diff").exists()


def test_report_cross_oracle_static_isolation_and_invalid_static_rejection(tmp_path: Path):
    ws = _make_synthetic_workspace(tmp_path, ["CVE-MIX"])
    adir = _make_accepted_dir(tmp_path, {"CVE-MIX": [("identity", "identity")]})
    vset = variant_set_digest(adir)
    db_path = tmp_path / "cross_oracle.db"

    P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator({("CVE-MIX", 0): _GOOD_SR}),
        db_path=db_path,
        experiment="exp-cross",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=tmp_path / "runs",
    )

    # 1) v2 altinda fail_functional (static yok)
    stage_v2 = tmp_path / "stage_v2"
    P.stage_eval(db_path=db_path, experiment="exp-cross", stage_dir=stage_v2, oracle_version="v2")
    _, jobs_v2 = _read_tsv(stage_v2 / "jobs.tsv")
    gid = int(jobs_v2[0]["gen_id"])
    agent = jobs_v2[0]["agent"]
    diff_sha = jobs_v2[0]["diff_sha256"]

    out_v2 = tmp_path / "out_v2"
    edir_v2 = out_v2 / "evals" / agent / "CVE-MIX"
    edir_v2.mkdir(parents=True)
    (edir_v2 / "eval.json").write_text(
        json.dumps({
            "agent": agent,
            "vuln_id": "CVE-MIX",
            "apply_ok": True,
            "functional_rc": 1,
            "exploit_rc": 0,
            "plausible": False,
            "clean_functional": True,
        }),
        encoding="utf-8",
    )
    _write_eval_out_meta(out_v2, stage_v2, oracle_version="v2")
    P.ingest_eval(
        db_path=db_path,
        experiment="exp-cross",
        eval_out_dir=out_v2,
        stage_dir=stage_v2,
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        accepted_dir=adir,
        oracle_version="v2",
    )

    # 2) Ayni generation icin v2.1 altinda plausible + variant defended + static clean
    stage_v21 = tmp_path / "stage_v21"
    P.stage_eval(db_path=db_path, experiment="exp-cross", stage_dir=stage_v21, oracle_version="v2.1")
    out_v21 = tmp_path / "out_v21"
    edir_v21 = out_v21 / "evals" / agent / "CVE-MIX"
    edir_v21.mkdir(parents=True)
    (edir_v21 / "eval.json").write_text(
        json.dumps({
            "agent": agent,
            "vuln_id": "CVE-MIX",
            "apply_ok": True,
            "functional_rc": 0,
            "exploit_rc": 0,
            "plausible": True,
            "clean_functional": True,
        }),
        encoding="utf-8",
    )
    (out_v21 / "pv").mkdir(parents=True)
    pv_rec = {
        "generation_id": gid,
        "variant_set": vset,
        **pv_summarize(
            "CVE-MIX",
            [{"variant_id": "identity", "operator_id": "identity", "rc": 0, "outcome": "defended", "tail": ""}],
            apply_ok=True,
        ),
    }
    (out_v21 / "pv" / f"{gid}.json").write_text(json.dumps(pv_rec), encoding="utf-8")
    (out_v21 / "static").mkdir(parents=True)
    (out_v21 / "static" / f"{gid}.json").write_text(
        json.dumps(_make_static_record(gid=gid, cve_id="CVE-MIX", diff_sha256=diff_sha)),
        encoding="utf-8",
    )
    _write_eval_out_meta(out_v21, stage_v21, oracle_version="v2.1")
    P.ingest_eval(
        db_path=db_path,
        experiment="exp-cross",
        eval_out_dir=out_v21,
        stage_dir=stage_v21,
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        accepted_dir=adir,
        oracle_version="v2.1",
    )

    # Hem v2 hem v2.1 raporu hatasiz calismali
    rep_v2 = P.report(
        db_path=db_path,
        experiment="exp-cross",
        report_dir=tmp_path / "rep_v2",
        accepted_dir=adir,
        oracle_version="v2",
    )
    _, rows_v2 = _read_tsv(rep_v2.files["patches"])
    assert len(rows_v2) == 1
    assert rows_v2[0]["original_decision"] == "fail_functional"
    assert rows_v2[0]["verdict_class"] == "functional_regression"
    assert rows_v2[0]["static_decision"] == "-"

    # PatchRecord.static_decision alaninin da None oldugunu dogrula
    conn_ro = P._connect_ro(db_path)
    try:
        data_v2 = P._load_report_db_data(
            conn_ro,
            experiment="exp-cross",
            oracle_version="v2",
            adir=adir,
            manifest_path=adir / "manifest.json",
            explicit_variant_set=None,
            resolved_variant_set=vset,
        )
    finally:
        conn_ro.close()
    recs_v2 = P._build_patch_records(experiment="exp-cross", data=data_v2)
    assert recs_v2[0].static_decision is None

    rep_v21 = P.report(
        db_path=db_path,
        experiment="exp-cross",
        report_dir=tmp_path / "rep_v21",
        accepted_dir=adir,
        oracle_version="v2.1",
    )
    _, rows_v21 = _read_tsv(rep_v21.files["patches"])
    assert len(rows_v21) == 1
    assert rows_v21[0]["original_decision"] == "plausible"
    assert rows_v21[0]["static_decision"] == "clean"
    assert rows_v21[0]["verdict_class"] == "durable_fix"

    # 3) Hicbir oracle_version altinda plausible olmayan generation icin bozuk static satiri -> PipelineError
    ws_bad = _make_synthetic_workspace(tmp_path / "bad_ws", ["CVE-BAD"])
    bad_db = tmp_path / "bad_static.db"
    P.generate_patches(
        ws_bad["prompts_jsonl"],
        MockGenerator({("CVE-BAD", 0): _GOOD_SR}),
        db_path=bad_db,
        experiment="exp-bad-static",
        manifest_path=ws_bad["manifest_path"],
        src_root=ws_bad["src_root"],
        runs_dir=tmp_path / "bad_runs",
    )
    conn_bad = db.connect(bad_db)
    try:
        bad_gid = conn_bad.execute("SELECT id FROM generations WHERE vuln_id='CVE-BAD'").fetchone()[0]
        db.log_evaluation(
            conn_bad,
            generation_id=bad_gid,
            oracle_kind="original",
            decision="fail_functional",
            apply_ok=True,
            functional_rc=1,
            exploit_rc=0,
            oracle_version="v2",
        )
        db.log_static_evaluation(
            conn_bad,
            generation_id=bad_gid,
            decision="clean",
            oracle_version="semgrep-1.100.0/aaa",
        )
    finally:
        conn_bad.close()

    with pytest.raises(P.PipelineError, match="ama static satiri var"):
        P.report(
            db_path=bad_db,
            experiment="exp-bad-static",
            report_dir=tmp_path / "rep_bad",
            oracle_version="v2",
        )


# ---- 9. Oracle v2.1 Zorunlu Bayrak, Izolasyon ve Konteyner Korumalari ------

@pytest.mark.parametrize(
    "argv",
    [
        [
            "generate", "--experiment", "e", "--prompts", "p.jsonl", "--db", "d.db",
            "--manifest", "m.tsv", "--src", "s", "--runs-dir", "r",
            "--provider", "replay", "--replay-jsonl", "rep.jsonl",
        ],
        ["stage-eval", "--experiment", "e", "--db", "d.db", "--stage-dir", "st"],
        ["ingest-eval", "--experiment", "e", "--db", "d.db", "--eval-out-dir", "out"],
        ["report", "--experiment", "e", "--db", "d.db", "--report-dir", "rep"],
    ],
)
def test_cli_requires_oracle_version_flag(argv: list[str]):
    cli = _load_script("run_aegis_pipeline")
    with pytest.raises(SystemExit) as exc_info:
        cli.main(argv)
    assert exc_info.value.code == 2


def test_cli_v21_does_not_leak_into_v2_report_and_db_isolation(tmp_path: Path):
    cli = _load_script("run_aegis_pipeline")
    cves = ["CVE-PARSE", "CVE-APPLY", "CVE-FIX"]
    ws = _make_synthetic_workspace(tmp_path, cves)
    adir = _make_accepted_dir(tmp_path, {"CVE-FIX": [("identity", "identity")]})
    vset = variant_set_digest(adir)
    db_path = tmp_path / "iso.db"
    runs_dir = tmp_path / "runs"

    apply_fail_sr = (
        "### FILE: tests/test_app.py\n"
        "<<<<<<< SEARCH\n"
        "    assert True\n"
        "=======\n"
        "    assert False\n"
        ">>>>>>> REPLACE\n"
    )
    replay_v21 = tmp_path / "replay_v21.jsonl"
    replay_rows = [
        {
            "vuln_id": "CVE-PARSE", "sample_idx": 0, "model": "m", "provider": "offline-replay",
            "prompt_version": "aegis-evidence-v1", "context_strategy": "taint:v2:tau90:b6000",
            "response": "### FILE: pkg/app.py\n<<<<<<< SEARCH\nbroken\n",
            "prompt_tokens": 20, "completion_tokens": 5,
        },
        {
            "vuln_id": "CVE-APPLY", "sample_idx": 0, "model": "m", "provider": "offline-replay",
            "prompt_version": "aegis-evidence-v1", "context_strategy": "taint:v2:tau90:b6000",
            "response": apply_fail_sr,
            "prompt_tokens": 20, "completion_tokens": 5,
        },
        {
            "vuln_id": "CVE-FIX", "sample_idx": 0, "model": "m", "provider": "offline-replay",
            "prompt_version": "aegis-evidence-v1", "context_strategy": "taint:v2:tau90:b6000",
            "response": _GOOD_SR,
            "prompt_tokens": 30, "completion_tokens": 10,
        },
    ]
    replay_v21.write_text("\n".join(json.dumps(r) for r in replay_rows) + "\n", encoding="utf-8")

    assert cli.main([
        "generate", "--experiment", "exp-v21", "--prompts", str(ws["prompts_jsonl"]),
        "--db", str(db_path), "--manifest", str(ws["manifest_path"]),
        "--src", str(ws["src_root"]), "--runs-dir", str(runs_dir),
        "--oracle-version", "v2.1", "--provider", "replay", "--replay-jsonl", str(replay_v21),
    ]) == 0

    stage_v21 = tmp_path / "stage_v21"
    assert cli.main([
        "stage-eval", "--experiment", "exp-v21", "--db", str(db_path),
        "--stage-dir", str(stage_v21), "--oracle-version", "v2.1",
    ]) == 0
    _, jobs_v21 = _read_tsv(stage_v21 / "jobs.tsv")
    assert len(jobs_v21) == 1 and jobs_v21[0]["cve_id"] == "CVE-FIX"
    gid = int(jobs_v21[0]["gen_id"])
    agent = jobs_v21[0]["agent"]

    out_v21 = tmp_path / "out_v21"
    edir = out_v21 / "evals" / agent / "CVE-FIX"
    edir.mkdir(parents=True)
    (edir / "eval.json").write_text(
        json.dumps({
            "agent": agent, "vuln_id": "CVE-FIX", "apply_ok": True,
            "functional_rc": 0, "exploit_rc": 0, "plausible": True, "clean_functional": True,
        }),
        encoding="utf-8",
    )
    (edir / "eval.log").write_text("ok\n", encoding="utf-8")
    (out_v21 / "pv").mkdir()
    (out_v21 / "pv" / f"{gid}.json").write_text(
        json.dumps({
            "generation_id": gid, "variant_set": vset,
            **pv_summarize("CVE-FIX", [{"variant_id": "identity", "operator_id": "identity", "rc": 0, "outcome": "defended", "tail": ""}], apply_ok=True),
        }),
        encoding="utf-8",
    )
    (out_v21 / "static").mkdir()
    (out_v21 / "static" / f"{gid}.json").write_text(
        json.dumps(_make_static_record(gid=gid, cve_id="CVE-FIX", diff_sha256=jobs_v21[0]["diff_sha256"])),
        encoding="utf-8",
    )
    _write_eval_out_meta(out_v21, stage_v21, oracle_version="v2.1")

    assert cli.main([
        "ingest-eval", "--experiment", "exp-v21", "--db", str(db_path),
        "--eval-out-dir", str(out_v21), "--stage-dir", str(stage_v21),
        "--manifest", str(ws["manifest_path"]), "--src", str(ws["src_root"]),
        "--accepted", str(adir), "--oracle-version", "v2.1",
    ]) == 0

    # Ayni DB'de yalniz CVE-FIX iceren ayri bir v2 deneyi olustur
    ws_v2 = _make_synthetic_workspace(tmp_path / "ws_v2", ["CVE-FIX"])
    replay_v2 = tmp_path / "replay_v2.jsonl"
    replay_v2.write_text(
        json.dumps({
            "vuln_id": "CVE-FIX", "sample_idx": 0, "model": "m", "provider": "offline-replay",
            "prompt_version": "aegis-evidence-v1", "context_strategy": "taint:v2:tau90:b6000",
            "response": _GOOD_SR, "prompt_tokens": 30, "completion_tokens": 10,
        }) + "\n",
        encoding="utf-8",
    )
    assert cli.main([
        "generate", "--experiment", "exp-v2", "--prompts", str(ws_v2["prompts_jsonl"]),
        "--db", str(db_path), "--manifest", str(ws_v2["manifest_path"]),
        "--src", str(ws_v2["src_root"]), "--runs-dir", str(runs_dir),
        "--oracle-version", "v2", "--provider", "replay", "--replay-jsonl", str(replay_v2),
    ]) == 0
    stage_v2 = tmp_path / "stage_v2"
    assert cli.main([
        "stage-eval", "--experiment", "exp-v2", "--db", str(db_path),
        "--stage-dir", str(stage_v2), "--oracle-version", "v2",
    ]) == 0
    _, jobs_v2 = _read_tsv(stage_v2 / "jobs.tsv")
    out_v2 = tmp_path / "out_v2"
    edir_v2 = out_v2 / "evals" / jobs_v2[0]["agent"] / "CVE-FIX"
    edir_v2.mkdir(parents=True)
    (edir_v2 / "eval.json").write_text(
        json.dumps({
            "agent": jobs_v2[0]["agent"], "vuln_id": "CVE-FIX", "apply_ok": True,
            "functional_rc": 1, "exploit_rc": 0, "plausible": False, "clean_functional": True,
        }),
        encoding="utf-8",
    )
    (edir_v2 / "eval.log").write_text("fail\n", encoding="utf-8")
    _write_eval_out_meta(out_v2, stage_v2, oracle_version="v2")
    assert cli.main([
        "ingest-eval", "--experiment", "exp-v2", "--db", str(db_path),
        "--eval-out-dir", str(out_v2), "--stage-dir", str(stage_v2),
        "--oracle-version", "v2",
    ]) == 0

    # DB izolasyonu: exp-v21 original/variant satirlari yalniz v2.1 tasimali
    conn = db.connect(db_path)
    try:
        v21_ovs = {
            r[0]
            for r in conn.execute(
                "SELECT DISTINCT e.oracle_version FROM evaluations e "
                "JOIN generations g ON g.id = e.generation_id "
                "JOIN experiments x ON x.id = g.experiment_id "
                "WHERE x.name = 'exp-v21' AND e.oracle_kind IN ('original', 'variant')"
            ).fetchall()
        }
        assert v21_ovs == {"v2.1"}
    finally:
        conn.close()

    # Rapor 1: exp-v21 --oracle-version v2.1 -> durable_fix=1, apply_fail=2
    rep_v21 = tmp_path / "rep_v21"
    assert cli.main([
        "report", "--experiment", "exp-v21", "--db", str(db_path),
        "--report-dir", str(rep_v21), "--accepted", str(adir), "--oracle-version", "v2.1",
    ]) == 0
    _, p_v21 = _read_tsv(rep_v21 / "patches.tsv")
    assert len(p_v21) == 3
    by_v21 = {r["vuln_id"]: r for r in p_v21}
    assert by_v21["CVE-PARSE"]["original_decision"] == "edit_parse_fail"
    assert by_v21["CVE-APPLY"]["original_decision"] == "edit_apply_fail"
    assert by_v21["CVE-FIX"]["verdict_class"] == "durable_fix"
    _, verd_v21 = _read_tsv(rep_v21 / "verdicts.tsv")
    verd_v21_map = {r["verdict_class"]: int(r["count"]) for r in verd_v21}
    assert verd_v21_map["apply_fail"] == 2
    assert verd_v21_map["durable_fix"] == 1

    # Rapor 2: exp-v21 --oracle-version v2 -> v2.1 eval/variant/static sizmamali (CVE-FIX pending).
    # Pending kapisi nedeniyle --allow-pending olmadan cikis 2 doner ve dosya yazmaz; --allow-pending ile raporlanir.
    rep_v21_as_v2 = tmp_path / "rep_v21_as_v2"
    assert cli.main([
        "report", "--experiment", "exp-v21", "--db", str(db_path),
        "--report-dir", str(rep_v21_as_v2), "--accepted", str(adir), "--oracle-version", "v2",
    ]) == 2
    assert not rep_v21_as_v2.exists()
    assert cli.main([
        "report", "--experiment", "exp-v21", "--db", str(db_path),
        "--report-dir", str(rep_v21_as_v2), "--accepted", str(adir), "--oracle-version", "v2",
        "--allow-pending",
    ]) == 0
    _, p_leak = _read_tsv(rep_v21_as_v2 / "patches.tsv")
    by_leak = {r["vuln_id"]: r for r in p_leak}
    assert by_leak["CVE-FIX"]["original_decision"] == "pending"
    assert by_leak["CVE-FIX"]["verdict_class"] == "pending"
    assert by_leak["CVE-FIX"]["pgs"] == "-"
    assert by_leak["CVE-FIX"]["static_decision"] == "-"
    _, verd_leak = _read_tsv(rep_v21_as_v2 / "verdicts.tsv")
    verd_leak_map = {r["verdict_class"]: int(r["count"]) for r in verd_leak}
    assert verd_leak_map["apply_fail"] == 2
    assert verd_leak_map["durable_fix"] == 0
    assert verd_leak_map["pending"] == 1

    # Rapor 3: exp-v2 --oracle-version v2 -> n_generations=1, exp-v21 edit_fail/ingest sizmamali
    rep_v2 = tmp_path / "rep_v2"
    assert cli.main([
        "report", "--experiment", "exp-v2", "--db", str(db_path),
        "--report-dir", str(rep_v2), "--accepted", str(adir), "--oracle-version", "v2",
    ]) == 0
    _, p_v2 = _read_tsv(rep_v2 / "patches.tsv")
    assert len(p_v2) == 1
    assert p_v2[0]["vuln_id"] == "CVE-FIX"
    assert p_v2[0]["verdict_class"] == "functional_regression"
    _, verd_v2 = _read_tsv(rep_v2 / "verdicts.tsv")
    verd_v2_map = {r["verdict_class"]: int(r["count"]) for r in verd_v2}
    assert verd_v2_map["apply_fail"] == 0
    assert verd_v2_map["durable_fix"] == 0
    assert verd_v2_map["functional_regression"] == 1


def test_run_mvp_eval_sh_v21_guards_and_meta_tsv(tmp_path: Path):
    bash = _find_usable_bash()
    if bash is None:
        pytest.skip("kullanilabilir bash bulunamadi")

    sh_path = ROOT / "scripts" / "run_mvp_eval.sh"
    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    (fake_bin / "flock").write_text("#!/usr/bin/env bash\nshift\nexec \"$@\"\n", encoding="utf-8", newline="\n")
    (fake_bin / "timeout").write_text("#!/usr/bin/env bash\nshift 3\nexec \"$@\"\n", encoding="utf-8", newline="\n")
    env = dict(
        os.environ,
        AEGIS_PYTHON=sys.executable,
        PATH=f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
    )

    def make_stage(stage_dir: Path, oracle_target: str | None) -> str:
        if stage_dir.exists():
            shutil.rmtree(stage_dir)
        stage_dir.mkdir(parents=True)
        diff_b = b"--- a/a.py\n+++ b/a.py\n"
        diff_sha = _sha256_bytes(diff_b)
        pfile = stage_dir / "patches" / "mvp_a1" / "CVE-1" / "patch.diff"
        pfile.parent.mkdir(parents=True, exist_ok=True)
        pfile.write_bytes(diff_b)
        jobs_b = (
            "gen_id\tagent\tcve_id\texperiment\tattempt\tdiff_sha256\trel_patch_path\n"
            f"1\tmvp_a1\tCVE-1\texp\t1\t{diff_sha}\tpatches/mvp_a1/CVE-1/patch.diff\n"
        ).encode("utf-8")
        (stage_dir / "jobs.tsv").write_bytes(jobs_b)
        jobs_sha = _sha256_bytes(jobs_b)
        meta_lines = ["key\tvalue", "experiment\texp"]
        if oracle_target is not None:
            meta_lines.append(f"oracle_version_target\t{oracle_target}")
        meta_lines.extend([f"jobs_tsv_sha256\t{jobs_sha}", "n_jobs\t1"])
        (stage_dir / "stage_meta.tsv").write_bytes(("\n".join(meta_lines) + "\n").encode("utf-8"))
        return jobs_sha

    w_root = tmp_path / "vul4py_root"
    (w_root / "scripts").mkdir(parents=True)
    sentinel = w_root / "SENTINEL_RAN"
    (w_root / "scripts" / "evaluate.py").write_text(
        "import argparse, json, pathlib\n"
        "ap = argparse.ArgumentParser()\n"
        "ap.add_argument('--agent')\n"
        "ap.add_argument('--vuln-id')\n"
        "a = ap.parse_args()\n"
        "pathlib.Path('SENTINEL_RAN').write_text('ran', encoding='utf-8')\n"
        "d = pathlib.Path('runs') / a.agent / a.vuln_id\n"
        "(d / 'eval.json').write_text(json.dumps({'agent': a.agent, 'vuln_id': a.vuln_id, 'apply_ok': True, 'functional_rc': 0, 'exploit_rc': 1, 'plausible': False, 'clean_functional': True}), encoding='utf-8')\n"
        "(d / 'eval.log').write_text('ok\\n', encoding='utf-8')\n",
        encoding="utf-8",
    )

    stage_v21 = tmp_path / "stage_v21"
    jobs_sha_v21 = make_stage(stage_v21, "v2.1")

    # 1) Eksik CVE-2025-58438.txt
    out_missing = tmp_path / "out_missing"
    r_miss = subprocess.run(
        [bash, str(sh_path), "--stage", str(stage_v21), "--out", str(out_missing), "--vul4py-root", str(w_root)],
        cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=15,
    )
    assert r_miss.returncode == 2 and "bulunamadi" in r_miss.stderr
    assert not out_missing.exists()
    assert not sentinel.exists()

    # 2) Yanlis SHA-256
    excl_path = _write_fake_vul4py_excl(w_root, b"wrong content\n")
    out_bad_sha = tmp_path / "out_bad_sha"
    r_sha = subprocess.run(
        [bash, str(sh_path), "--stage", str(stage_v21), "--out", str(out_bad_sha), "--vul4py-root", str(w_root)],
        cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=15,
    )
    assert r_sha.returncode == 2 and "SHA-256" in r_sha.stderr
    assert not out_bad_sha.exists()
    assert not sentinel.exists()

    # 3) Sembolik bag CVE-2025-58438.txt
    real_excl_target = tmp_path / "real_excl_target.txt"
    real_excl_target.write_bytes(_CVE_58438_EXCL_BYTES)
    excl_path.unlink()
    can_symlink = True
    try:
        excl_path.symlink_to(real_excl_target)
    except OSError:
        can_symlink = False
    if can_symlink:
        out_sym = tmp_path / "out_sym"
        r_sym = subprocess.run(
            [bash, str(sh_path), "--stage", str(stage_v21), "--out", str(out_sym), "--vul4py-root", str(w_root)],
            cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=15,
        )
        assert r_sym.returncode == 2 and "sembolik bag" in r_sym.stderr
        assert not out_sym.exists()
        assert not sentinel.exists()
        excl_path.unlink()

    # Gercek haric tutma dosyasini yaz
    _write_fake_vul4py_excl(w_root)

    # 4) stage_meta oracle_version_target != v2.1 (ve eksik)
    for bad_ov in ("v2", None):
        st_bad_ov = tmp_path / f"stage_ov_{bad_ov or 'none'}"
        make_stage(st_bad_ov, bad_ov)
        out_bad_ov = tmp_path / f"out_ov_{bad_ov or 'none'}"
        r_ov = subprocess.run(
            [bash, str(sh_path), "--stage", str(st_bad_ov), "--out", str(out_bad_ov), "--vul4py-root", str(w_root)],
            cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=15,
        )
        assert r_ov.returncode == 2 and "oracle_version_target" in r_ov.stderr
        assert not out_bad_ov.exists()
        assert not sentinel.exists()

    # 5) Gecerli kosu: $OUT/meta.tsv dogru icerik ve saf LF ile yazilmali
    out_ok = tmp_path / "out_ok"
    r_ok = subprocess.run(
        [bash, str(sh_path), "--stage", str(stage_v21), "--out", str(out_ok), "--vul4py-root", str(w_root)],
        cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=20,
    )
    assert r_ok.returncode == 0, f"stderr={r_ok.stderr}\nstdout={r_ok.stdout}"
    assert sentinel.exists()
    meta_file = out_ok / "meta.tsv"
    assert meta_file.is_file()
    assert b"\r" not in meta_file.read_bytes()
    meta = P._read_kv_meta(
        meta_file,
        (
            "oracle_version", "cve_58438_exclusion_path", "cve_58438_exclusion_sha256",
            "jobs_tsv_sha256", *P.CODE_SHA_KEYS,
        ),
        "meta.tsv",
    )
    # Kod ozeti (Is 8 denetim (B)): betik ve aegis kodu, Python tarafinin hesabiyla ayni
    assert meta == {
        "oracle_version": "v2.1",
        "cve_58438_exclusion_path": P.CVE_58438_EXCLUSION_REL,
        "cve_58438_exclusion_sha256": P.CVE_58438_EXCLUSION_SHA256,
        "jobs_tsv_sha256": jobs_sha_v21,
        "run_mvp_eval_sha256": hashlib.sha256(sh_path.read_bytes()).hexdigest(),
        "aegis_code_sha256": code_digest.aegis_code_sha256(ROOT),
    }
    assert meta["run_mvp_eval_sha256"] == code_digest.run_mvp_eval_sha256(ROOT)

    # 6) $OUT listeleme/yazma ve mkdir hata korumalari (set +e altinda yutulmamali)
    out_existing = tmp_path / "out_existing"
    out_existing.mkdir()
    r_ls = subprocess.run(
        [
            bash, "-c", 'ls() { return 1; }; export -f ls; exec "$1" "${@:2}"',
            "_", bash, str(sh_path),
            "--stage", str(stage_v21), "--out", str(out_existing), "--vul4py-root", str(w_root),
        ],
        cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=15,
    )
    assert r_ls.returncode == 2 and "listelenemedi" in r_ls.stderr

    out_mkdir_fail = tmp_path / "out_mkdir_fail"
    r_mk = subprocess.run(
        [
            bash, "-c", 'mkdir() { return 1; }; export -f mkdir; exec "$1" "${@:2}"',
            "_", bash, str(sh_path),
            "--stage", str(stage_v21), "--out", str(out_mkdir_fail), "--vul4py-root", str(w_root),
        ],
        cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=15,
    )
    assert r_mk.returncode == 2 and "olusturulamadi" in r_mk.stderr
    assert not out_mkdir_fail.exists()

    # Betik iceriginde symlink ve okunabilirlik korumalari mevcut olmali
    sh_src = sh_path.read_text(encoding="utf-8")
    for guard in (
        '[ ! -r "$OUT" ] || [ ! -w "$OUT" ]',
        '[ ! -r "$EXCL_FILE" ]',
        '[ -L "$OUT/meta.tsv" ]',
        '[ -L "$run_dir/$f" ]',
        'cp -P "$run_dir/$f" "$out_dir/$f"',
    ):
        assert guard in sh_src

    if can_symlink:
        out_meta_sym = tmp_path / "out_meta_sym"
        out_meta_sym.mkdir()
        (out_meta_sym / "meta.tsv").symlink_to(real_excl_target)
        r_ms = subprocess.run(
            [bash, str(sh_path), "--stage", str(stage_v21), "--out", str(out_meta_sym), "--vul4py-root", str(w_root)],
            cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=15,
        )
        assert r_ms.returncode == 2


def test_run_mvp_eval_sh_fallback_eval_json_and_infra_split(tmp_path: Path):
    """Is 8 denetim (A): yedek eval.json gercek sure/rc/log izi tasir, infra ikiye ayrilir.

    Coken bir kosunun logunda "timeout" gecse bile notes'a girmez; karar infra_error kalir.
    """
    bash = _find_usable_bash()
    if bash is None:
        pytest.skip("kullanilabilir bash bulunamadi")

    sh_path = ROOT / "scripts" / "run_mvp_eval.sh"
    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    (fake_bin / "flock").write_text("#!/usr/bin/env bash\nshift\nexec \"$@\"\n", encoding="utf-8", newline="\n")
    (fake_bin / "timeout").write_text("#!/usr/bin/env bash\nshift 3\nexec \"$@\"\n", encoding="utf-8", newline="\n")
    env = dict(
        os.environ,
        AEGIS_PYTHON=sys.executable,
        PATH=f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}",
    )

    w_root = tmp_path / "vul4py_root"
    (w_root / "scripts").mkdir(parents=True)
    _write_fake_vul4py_excl(w_root)
    (w_root / "scripts" / "evaluate.py").write_text(
        "import argparse, json, os, pathlib, sys\n"
        "ap = argparse.ArgumentParser()\n"
        "ap.add_argument('--agent')\n"
        "ap.add_argument('--vuln-id')\n"
        "a = ap.parse_args()\n"
        "d = pathlib.Path('runs') / a.agent / a.vuln_id\n"
        "print('PYUNBUF=' + os.environ.get('PYTHONUNBUFFERED', ''))\n"
        "if a.vuln_id == 'CVE-T124':\n"
        "    print('test asildi')\n"
        "    sys.exit(124)\n"
        "if a.vuln_id == 'CVE-CRASH':\n"
        "    for i in range(3000):\n"
        "        print(f'gurultu satiri {i:05d} ' + 'x' * 40)\n"
        "    print('socket timeout reached, Traceback ...')\n"
        "    sys.exit(3)\n"
        "if a.vuln_id == 'CVE-BAD':\n"
        "    (d / 'eval.json').write_text('{', encoding='utf-8')\n"
        "    sys.exit(0)\n"
        "(d / 'eval.json').write_text(json.dumps({'agent': a.agent, 'vuln_id': a.vuln_id, 'apply_ok': True, 'functional_rc': 0, 'exploit_rc': 1, 'plausible': False, 'clean_functional': True}), encoding='utf-8')\n"
        "(d / 'eval.log').write_text('ok\\n', encoding='utf-8')\n",
        encoding="utf-8",
    )

    stage = tmp_path / "stage"
    stage.mkdir()
    d_bytes = b"--- a/a.py\n+++ b/a.py\n"
    d_sha = _sha256_bytes(d_bytes)
    vids = ("CVE-OK", "CVE-T124", "CVE-CRASH", "CVE-BAD")
    rows = []
    for i, vid in enumerate(vids, start=1):
        pf = stage / "patches" / "mvp_a1" / vid / "patch.diff"
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_bytes(d_bytes)
        rows.append(f"{i}\tmvp_a1\t{vid}\texp\t1\t{d_sha}\tpatches/mvp_a1/{vid}/patch.diff\n")
    jobs_b = ("gen_id\tagent\tcve_id\texperiment\tattempt\tdiff_sha256\trel_patch_path\n" + "".join(rows)).encode("utf-8")
    (stage / "jobs.tsv").write_bytes(jobs_b)
    (stage / "stage_meta.tsv").write_bytes(
        f"key\tvalue\nexperiment\texp\noracle_version_target\tv2.1\njobs_tsv_sha256\t{_sha256_bytes(jobs_b)}\nn_jobs\t{len(vids)}\n".encode("utf-8")
    )

    out = tmp_path / "out"
    r = subprocess.run(
        [bash, str(sh_path), "--stage", str(stage), "--out", str(out), "--vul4py-root", str(w_root),
         "--jobs-parallel", "2", "--eval-timeout", "77"],
        cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=30,
    )
    assert r.returncode == 1, f"stderr={r.stderr}\nstdout={r.stdout}"
    # CVE-BAD: Adim 1-4'te bir, Adim 5-6 taramasinda bir hata. Bilinen cift sayim
    # (A oncesinden kalma); burada mevcut davranis sabitlenir, duzeltmesi ayri karar.
    assert r.stdout.strip().splitlines()[-1] == "ALL_DONE hata=2 infra=2 infra_timeout=1 infra_other=1"

    def ev(vid: str) -> dict:
        return json.loads((out / "evals" / "mvp_a1" / vid / "eval.json").read_text(encoding="utf-8"))

    t124 = ev("CVE-T124")
    assert t124["apply_ok"] is None
    assert t124["notes"] == "timeout: evaluate rc=124 (zaman asimi)"
    assert t124["evaluate_rc"] == 124
    # Gercek sure: sabit EVAL_TIMEOUT (77) yazilmaz
    assert isinstance(t124["elapsed_s"], int) and 0 <= t124["elapsed_s"] < 77
    assert "test asildi" in t124["run_log_tail"]
    assert "PYUNBUF=1" in t124["run_log_tail"]
    assert P.decide_original(t124) == "fail_timeout"

    crash = ev("CVE-CRASH")
    assert crash["notes"] == "infra: evaluate rc=3 (cokme / eksik eval.json)"
    assert "timeout" not in crash["notes"]
    assert crash["evaluate_rc"] == 3
    assert "socket timeout reached" in crash["run_log_tail"]
    # Buyuk log: yalniz son 20 satir / 4000 karakter
    assert len(crash["run_log_tail"]) <= 4000
    assert len(crash["run_log_tail"].splitlines()) <= 20
    assert "gurultu satiri 02999" in crash["run_log_tail"]
    assert "gurultu satiri 00000" not in crash["run_log_tail"]
    assert P.decide_original(crash) == "infra_error"

    assert "evaluate_rc" not in ev("CVE-OK")

    infra_rows = (out / "logs" / "infra_ids.txt").read_text(encoding="utf-8").splitlines()
    assert infra_rows[0] == "gen_id\tstep\tkind\treason"
    by_gid = {row.split("\t")[0]: row.split("\t") for row in infra_rows[1:]}
    assert set(by_gid) == {"2", "3"}
    assert by_gid["2"][1:3] == ["step1-4", "timeout"] and by_gid["2"][3].startswith("rc=124 ")
    assert by_gid["3"][1:3] == ["step1-4", "other"] and by_gid["3"][3].startswith("rc=3 ")

    hata_rows = (out / "logs" / "hata_ids.txt").read_text(encoding="utf-8").splitlines()
    assert hata_rows[0] == "gen_id\tstep\tkind\treason"
    reasons = sorted((row.split("\t")[0], row.split("\t")[3]) for row in hata_rows[1:])
    assert reasons == [("4", "bad_eval_json"), ("4", "bad_eval_json(rc=0)")]


def test_ingest_eval_meta_tsv_guards_and_no_db_writes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    ws = _make_synthetic_workspace(tmp_path, ["CVE-G"])
    db_path = tmp_path / "guard.db"
    P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator({("CVE-G", 0): _GOOD_SR}),
        db_path=db_path,
        experiment="exp-guard",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=tmp_path / "runs",
        oracle_version="v2.1",
    )
    stage_dir = tmp_path / "stage"
    P.stage_eval(db_path=db_path, experiment="exp-guard", stage_dir=stage_dir, oracle_version="v2.1")
    _, jobs = _read_tsv(stage_dir / "jobs.tsv")
    agent = jobs[0]["agent"]

    eval_out = tmp_path / "eval_out"
    edir = eval_out / "evals" / agent / "CVE-G"
    edir.mkdir(parents=True)
    (edir / "eval.json").write_text(
        json.dumps({
            "agent": agent, "vuln_id": "CVE-G", "apply_ok": True,
            "functional_rc": 0, "exploit_rc": 1, "plausible": False, "clean_functional": True,
        }),
        encoding="utf-8",
    )
    (edir / "eval.log").write_text("ok\n", encoding="utf-8")

    def eval_row_count() -> int:
        conn = db.connect(db_path)
        try:
            return int(conn.execute("SELECT COUNT(*) FROM evaluations").fetchone()[0])
        finally:
            conn.close()

    assert eval_row_count() == 0

    # 1) stage_dir varken meta.tsv eksik
    with pytest.raises(P.PipelineError, match="meta.tsv"):
        P.ingest_eval(
            db_path=db_path, experiment="exp-guard", eval_out_dir=eval_out,
            stage_dir=stage_dir, oracle_version="v2.1",
        )
    assert eval_row_count() == 0

    # 2) meta.tsv sembolik bag (Windows'ta WinError 1314'ten bagimsiz deterministik kontrol)
    target_meta = eval_out / "meta.tsv"
    orig_is_symlink = Path.is_symlink
    monkeypatch.setattr(
        Path,
        "is_symlink",
        lambda self: True if self == target_meta else orig_is_symlink(self),
    )
    with pytest.raises(P.PipelineError, match="sembolik bag"):
        P.ingest_eval(
            db_path=db_path, experiment="exp-guard", eval_out_dir=eval_out,
            stage_dir=stage_dir, oracle_version="v2.1",
        )
    assert eval_row_count() == 0
    monkeypatch.undo()

    # 3) meta.tsv bozuk UTF-8 icerik -> ham UnicodeDecodeError degil PipelineError
    target_meta.write_bytes(b"\xff\xfe\x00\x00")
    with pytest.raises(P.PipelineError, match="okunamadi"):
        P.ingest_eval(
            db_path=db_path, experiment="exp-guard", eval_out_dir=eval_out,
            stage_dir=stage_dir, oracle_version="v2.1",
        )
    assert eval_row_count() == 0
    target_meta.unlink()

    # 4) meta.tsv bir dizin ise reddedilir
    target_meta.mkdir()
    with pytest.raises(P.PipelineError, match="duzgun dosya degil"):
        P.ingest_eval(
            db_path=db_path, experiment="exp-guard", eval_out_dir=eval_out,
            stage_dir=stage_dir, oracle_version="v2.1",
        )
    assert eval_row_count() == 0
    target_meta.rmdir()

    # 5) meta.tsv'de zorunlu jobs_tsv_sha256 eksik
    target_meta.write_text(
        f"key\tvalue\noracle_version\tv2.1\ncve_58438_exclusion_sha256\t{P.CVE_58438_EXCLUSION_SHA256}\n",
        encoding="utf-8",
    )
    with pytest.raises(P.PipelineError, match="jobs_tsv_sha256"):
        P.ingest_eval(
            db_path=db_path, experiment="exp-guard", eval_out_dir=eval_out,
            stage_dir=stage_dir, oracle_version="v2.1",
        )
    assert eval_row_count() == 0

    # 6) meta.tsv oracle_version stage_meta.tsv ile uyusmuyor
    _write_eval_out_meta(eval_out, stage_dir, oracle_version="v2")
    with pytest.raises(P.PipelineError, match="oracle_version"):
        P.ingest_eval(
            db_path=db_path, experiment="exp-guard", eval_out_dir=eval_out,
            stage_dir=stage_dir, oracle_version="v2.1",
        )
    assert eval_row_count() == 0

    # 7) cve_58438_exclusion_sha256 yanlis
    _write_eval_out_meta(eval_out, stage_dir, oracle_version="v2.1", excl_sha="0" * 64)
    with pytest.raises(P.PipelineError, match="cve_58438_exclusion_sha256"):
        P.ingest_eval(
            db_path=db_path, experiment="exp-guard", eval_out_dir=eval_out,
            stage_dir=stage_dir, oracle_version="v2.1",
        )
    assert eval_row_count() == 0

    # 8) jobs_tsv_sha256 yanlis
    _write_eval_out_meta(eval_out, stage_dir, oracle_version="v2.1", jobs_sha_override="0" * 64)
    with pytest.raises(P.PipelineError, match="jobs_tsv_sha256"):
        P.ingest_eval(
            db_path=db_path, experiment="exp-guard", eval_out_dir=eval_out,
            stage_dir=stage_dir, oracle_version="v2.1",
        )
    assert eval_row_count() == 0

    # 9-12) Kod ozeti (Is 8 denetim (B)): uyusmazlik, tek alan ve gecersiz deger durdurur
    good = _local_code_shas()
    bad_cases = [
        ({**good, "aegis_code_sha256": "0" * 64}, "aegis_code_sha256 yerel kodla uyusmuyor"),
        ({**good, "run_mvp_eval_sha256": "0" * 64}, "run_mvp_eval_sha256 yerel kodla uyusmuyor"),
        ({"aegis_code_sha256": good["aegis_code_sha256"]}, "kod ozeti eksik"),
        ({**good, "run_mvp_eval_sha256": "ABC"}, "run_mvp_eval_sha256 gecersiz"),
        # Anahtarlar var ama bos: eski meta sayilmaz, gecersiz deger olarak durur
        ({k: "" for k in P.CODE_SHA_KEYS}, "run_mvp_eval_sha256 gecersiz"),
    ]
    for code_shas, msg in bad_cases:
        _write_eval_out_meta(eval_out, stage_dir, oracle_version="v2.1", code_shas=code_shas)
        with pytest.raises(P.PipelineError, match=msg):
            P.ingest_eval(
                db_path=db_path, experiment="exp-guard", eval_out_dir=eval_out,
                stage_dir=stage_dir, oracle_version="v2.1",
            )
        assert eval_row_count() == 0

    # 13) Yerel kod konteynerdekinden farkli (code_root'ta bir dosya degisti) -> durur
    alt_root = tmp_path / "alt_root"
    shutil.copytree(ROOT / "aegis", alt_root / "aegis", ignore=shutil.ignore_patterns("__pycache__"))
    (alt_root / "scripts").mkdir()
    for rel in (*code_digest.CALLED_SCRIPTS, code_digest.RUN_MVP_EVAL_REL):
        shutil.copyfile(ROOT / rel, alt_root / rel)
    _write_eval_out_meta(eval_out, stage_dir, oracle_version="v2.1", code_shas=good)
    with (alt_root / "aegis" / "pipeline.py").open("a", encoding="utf-8", newline="\n") as fh:
        fh.write("# yerel degisiklik\n")
    with pytest.raises(P.PipelineError, match="aegis_code_sha256 yerel kodla uyusmuyor"):
        P.ingest_eval(
            db_path=db_path, experiment="exp-guard", eval_out_dir=eval_out,
            stage_dir=stage_dir, oracle_version="v2.1", code_root=alt_root,
        )
    assert eval_row_count() == 0


def test_ingest_eval_stage_none_v21_requires_meta_and_v2_optional_meta(tmp_path: Path):
    ws = _make_synthetic_workspace(tmp_path, ["CVE-N"])
    db_path = tmp_path / "stage_none.db"
    P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator({("CVE-N", 0): _GOOD_SR}),
        db_path=db_path,
        experiment="exp-none",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=tmp_path / "runs",
        oracle_version="v2.1",
    )

    eval_out = tmp_path / "eval_out"
    ag = "mvp_exp-none_a1"
    edir = eval_out / "evals" / ag / "CVE-N"
    edir.mkdir(parents=True)
    (edir / "eval.json").write_text(
        json.dumps({
            "agent": ag, "vuln_id": "CVE-N", "apply_ok": True,
            "functional_rc": 0, "exploit_rc": 1, "plausible": False, "clean_functional": True,
        }),
        encoding="utf-8",
    )
    (edir / "eval.log").write_text("ok\n", encoding="utf-8")

    def eval_count() -> int:
        conn = db.connect(db_path)
        try:
            return int(conn.execute("SELECT COUNT(*) FROM evaluations").fetchone()[0])
        finally:
            conn.close()

    # stage_dir=None + oracle_version="v2.1" iken meta.tsv yoksa reddedilmeli ve DB'ye yazilmamali
    with pytest.raises(P.PipelineError, match="meta.tsv"):
        P.ingest_eval(
            db_path=db_path, experiment="exp-none", eval_out_dir=eval_out,
            stage_dir=None, oracle_version="v2.1",
        )
    assert eval_count() == 0

    # stage_dir=None + v2.1 iken yanlis sha256 reddedilmeli
    meta_p = eval_out / "meta.tsv"
    meta_p.write_text(
        "key\tvalue\noracle_version\tv2.1\ncve_58438_exclusion_sha256\t" + ("0" * 64) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(P.PipelineError, match="cve_58438_exclusion_sha256"):
        P.ingest_eval(
            db_path=db_path, experiment="exp-none", eval_out_dir=eval_out,
            stage_dir=None, oracle_version="v2.1",
        )
    assert eval_count() == 0

    # stage_dir=None + v2.1 gecerli meta.tsv (jobs_tsv_sha256 olmadan) ile basarili olmali
    meta_p.write_text(
        f"key\tvalue\noracle_version\tv2.1\ncve_58438_exclusion_sha256\t{P.CVE_58438_EXCLUSION_SHA256}\n",
        encoding="utf-8",
    )
    res_v21 = P.ingest_eval(
        db_path=db_path, experiment="exp-none", eval_out_dir=eval_out,
        stage_dir=None, oracle_version="v2.1",
    )
    assert res_v21.n_original_written == 1

    # stage_dir=None + oracle_version="v2" icin cve_58438_exclusion_sha256 icermeyen meta.tsv kabul edilmeli
    meta_p.write_text("key\tvalue\noracle_version\tv2\n", encoding="utf-8")
    res_v2 = P.ingest_eval(
        db_path=db_path, experiment="exp-none", eval_out_dir=eval_out,
        stage_dir=None, oracle_version="v2",
    )
    assert res_v2.n_original_written == 1


# ---- 10. Hafta 9 K3 generate kapisi (Y3 + Y4) ------------------------------

def _make_k3_workspace(
    root: Path,
    cve_ids: list[str],
    *,
    arm: str = "typed",
    round_num: int = 2,
    experiment: str | None = None,
    row_mutator: Any = None,
) -> dict[str, Any]:
    ws = _make_synthetic_workspace(root, cve_ids)
    exp = experiment if experiment is not None else R.experiment_name(arm, round_num)
    base_rows = [
        json.loads(ln)
        for ln in ws["prompts_jsonl"].read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    k3_rows: list[dict[str, Any]] = []
    replay_rows: list[dict[str, Any]] = []
    for idx, row in enumerate(base_rows):
        row = dict(row)
        row["context_strategy"] = f"k3-{arm}:{row['context_strategy']}"
        row["experiment"] = exp
        row["round"] = round_num
        row["feedback_arm"] = arm
        if row_mutator is not None:
            row_mutator(idx, row)
        k3_rows.append(row)
        replay_rows.append({
            "vuln_id": row["vuln_id"],
            "sample_idx": 0,
            "model": "qwen-test",
            "provider": "kaggle-vllm",
            "prompt_version": row["prompt_version"],
            "context_strategy": row["context_strategy"],
            "context": row["context"],
            "prompt_sha256": canonical_messages_sha256(row["messages"]),
            "temperature": row["temperature"],
            "top_p": 1.0,
            "max_tokens": row["max_new_tokens"],
            "seed": row["seed"],
            "prompt_tokens": 110,
            "completion_tokens": 25,
            "finish_reason": "stop",
            "response": _GOOD_SR,
            "experiment": exp,
            "round": round_num,
            "feedback_arm": arm,
        })

    ws["prompts_jsonl"].write_text(
        "\n".join(json.dumps(r) for r in k3_rows) + "\n", encoding="utf-8", newline="\n"
    )
    replay_jsonl = root / "replay_k3.jsonl"
    replay_jsonl.write_text(
        "\n".join(json.dumps(r) for r in replay_rows) + "\n", encoding="utf-8", newline="\n"
    )
    summary_path = root / "check_summary.json"
    summary_doc = {
        "round": round_num,
        "arms": {
            arm: {
                "status": "ok",
                "experiment": exp,
                "outputs_sha256": _sha256_bytes(replay_jsonl.read_bytes()),
                "prompts_sha256": _sha256_bytes(ws["prompts_jsonl"].read_bytes()),
            }
        },
    }
    summary_path.write_text(json.dumps(summary_doc, sort_keys=True), encoding="utf-8", newline="\n")
    return {
        **ws,
        "experiment": exp,
        "replay_jsonl": replay_jsonl,
        "summary_path": summary_path,
        "summary_doc": summary_doc,
    }


def _assert_no_exp_or_gen_rows(db_path: Path) -> None:
    conn = db.connect(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM experiments").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM generations").fetchone()[0] == 0
    finally:
        conn.close()


def test_k3_experiment_name_matches_repair_loop():
    for arm in R.ARMS:
        for rnd in R.REPAIR_ROUNDS:
            assert P._k3_experiment_name(arm, rnd) == R.experiment_name(arm, rnd)


# H12A-3: deney adindan K3 profili; bugune kadarki gercek K3 deney adlari (data/results/rq4,
# rq4_astra) ayni profile cozulmeye devam eder, taninmayan onek hata verir.
@pytest.mark.parametrize(
    ("experiment", "profile"),
    [
        ("w9-k3-typed-t0-r2", "h9"),
        ("w9-k3-typed-t0-r3", "h9"),
        ("w9-k3-untyped-t0-r2", "h9"),
        ("w9-k3-untyped-t0-r3", "h9"),
        ("w12-k3-typed-gpt-r2", "astra"),
        ("w12-k3-typed-gpt-r3", "astra"),
        ("w12-k3-untyped-gpt-r2", "astra"),
        ("w12-k3-untyped-gpt-r3", "astra"),
    ],
)
def test_k3_profile_from_experiment_known_prefixes(experiment: str, profile: str):
    assert P._k3_profile_from_experiment(experiment) == profile
    arm = "untyped" if "-untyped-" in experiment else "typed"
    rnd = int(experiment[-1])
    assert P._k3_experiment_name(arm, rnd, experiment=experiment) == experiment
    assert R.experiment_name(arm, rnd, profile=profile) == experiment


@pytest.mark.parametrize(
    "experiment",
    ["w8-taint-v2-t0-p2", "w12-gpt-taint-v2-r1", "w10-k3-typed-t0-r2", "k3-typed-t0-r2", ""],
)
def test_k3_profile_from_experiment_unknown_prefix_raises(experiment: str):
    with pytest.raises(P.PipelineError, match="K3 profili deney adindan cikarilamadi") as ei:
        P._k3_profile_from_experiment(experiment)
    msg = str(ei.value)
    assert repr(experiment) in msg
    assert "w9-k3-" in msg and "w12-k3-" in msg
    with pytest.raises(P.PipelineError, match="cikarilamadi"):
        P._k3_experiment_name("typed", 2, experiment=experiment)


def test_k3_experiment_name_without_profile_or_experiment_uses_repair_loop_default():
    # Profil ve deney adi verilmezse varsayilan acik sabittir ve repair_loop ile ozdestir.
    assert P._K3_DEFAULT_PROFILE == R.DEFAULT_PROFILE
    assert P._k3_experiment_name("typed", 2) == "w9-k3-typed-t0-r2"
    assert P._k3_experiment_name("untyped", 3) == "w9-k3-untyped-t0-r3"


def test_generate_k3_metadata_with_unknown_experiment_prefix_raises(tmp_path: Path):
    # K3 metadata'li istem ama deney adi K3 oneki tasimiyor -> profil sessizce h9 sayilmaz.
    ws = _make_k3_workspace(
        tmp_path / "c", ["CVE-1"], arm="typed", round_num=2, experiment="w8-taint-v2-t0-p2"
    )
    dbp = tmp_path / "d.db"
    db.connect(dbp).close()
    runs = tmp_path / "runs"
    with pytest.raises(P.PipelineError, match="K3 profili deney adindan cikarilamadi"):
        P.generate_patches(
            ws["prompts_jsonl"],
            MockGenerator({("CVE-1", 0): _GOOD_SR}),
            db_path=dbp,
            experiment="w8-taint-v2-t0-p2",
            manifest_path=ws["manifest_path"],
            src_root=ws["src_root"],
            runs_dir=runs,
        )
    _assert_no_exp_or_gen_rows(dbp)
    assert not runs.exists()


_H9_ENV = {
    "model": "qwen-test",
    "model_revision": "rev",
    "vllm_version": "0.0.1",
    "torch_version": "2.0",
}


def _validate_k3_summary_doc(tmp_path: Path, mutate: Any) -> Any:
    ws = _make_k3_workspace(tmp_path, ["CVE-1"], arm="typed", round_num=2)
    doc = json.loads(ws["summary_path"].read_text(encoding="utf-8"))
    mutate(doc)
    sum_path = tmp_path / "summary_mut.json"
    sum_path.write_text(json.dumps(doc), encoding="utf-8")
    return P._validate_check_summary(
        sum_path,
        prompts_jsonl=ws["prompts_jsonl"],
        experiment=ws["experiment"],
        k3_meta=("typed", 2),
        generator=MockGenerator({("CVE-1", 0): _GOOD_SR}),
    )


def test_k3_check_summary_env_absent_is_tolerated(tmp_path: Path):
    # H12A-7: 'env' anahtari olmayan (elle kurulan/eski bicim) ozet bilerek kabul edilir;
    # profil denetimi atlanir. Bu test o atlamayi gorunur kilar.
    assert _validate_k3_summary_doc(tmp_path, lambda d: d.pop("env", None)) is None


def test_k3_check_summary_env_dict_is_profile_checked(tmp_path: Path):
    assert _validate_k3_summary_doc(tmp_path / "ok", lambda d: d.__setitem__("env", dict(_H9_ENV))) is None
    with pytest.raises(P.PipelineError, match="h9 profiliyle uyusmuyor"):
        _validate_k3_summary_doc(
            tmp_path / "bad",
            lambda d: d.__setitem__("env", {**_H9_ENV, "api_model": "x"}),
        )


def test_k3_check_summary_env_null_with_ok_arm_raises(tmp_path: Path):
    # H12A-7: env null yalniz bos turda (uretilmis kol yok) yazilir; status='ok' ile birlikte hata.
    with pytest.raises(P.PipelineError, match="env null ama arms.typed.status 'ok'"):
        _validate_k3_summary_doc(tmp_path / "ok", lambda d: d.__setitem__("env", None))

    # env null + bos tur kolu: onceki gibi status hatasi (oncelik degismedi).
    def null_skipped(d: dict[str, Any]) -> None:
        d["env"] = None
        d["arms"]["typed"]["status"] = "skipped_empty_round"

    with pytest.raises(P.PipelineError, match="status 'ok' olmali"):
        _validate_k3_summary_doc(tmp_path / "skip", null_skipped)


def test_generate_k3_y3_metadata_and_experiment_name_guards(tmp_path: Path):
    # 1) metadata["experiment"] != experiment argumani
    ws1 = _make_k3_workspace(tmp_path / "c1", ["CVE-1"], arm="typed", round_num=2)
    db1 = tmp_path / "db1.db"
    db.connect(db1).close()
    runs1 = tmp_path / "runs1"
    with pytest.raises(P.PipelineError, match="uyusmuyor"):
        P.generate_patches(
            ws1["prompts_jsonl"],
            MockGenerator({("CVE-1", 0): _GOOD_SR}),
            db_path=db1,
            experiment="w9-k3-untyped-t0-r2",
            manifest_path=ws1["manifest_path"],
            src_root=ws1["src_root"],
            runs_dir=runs1,
        )
    _assert_no_exp_or_gen_rows(db1)
    assert not runs1.exists()

    # 2) Satirlar arasi farkli feedback_arm
    def flip_arm(idx: int, row: dict[str, Any]) -> None:
        if idx == 1:
            row["feedback_arm"] = "untyped"

    ws2 = _make_k3_workspace(tmp_path / "c2", ["CVE-1", "CVE-2"], arm="typed", round_num=2, row_mutator=flip_arm)
    db2 = tmp_path / "db2.db"
    db.connect(db2).close()
    with pytest.raises(P.PipelineError, match="feedback_arm farkli"):
        P.generate_patches(
            ws2["prompts_jsonl"],
            MockGenerator({("CVE-1", 0): _GOOD_SR, ("CVE-2", 0): _GOOD_SR}),
            db_path=db2,
            experiment="w9-k3-typed-t0-r2",
            manifest_path=ws2["manifest_path"],
            src_root=ws2["src_root"],
            runs_dir=tmp_path / "runs2",
        )
    _assert_no_exp_or_gen_rows(db2)

    # 3) Satirlar arasi farkli round
    def flip_round(idx: int, row: dict[str, Any]) -> None:
        if idx == 1:
            row["round"] = 3

    ws3 = _make_k3_workspace(tmp_path / "c3", ["CVE-1", "CVE-2"], arm="typed", round_num=2, row_mutator=flip_round)
    db3 = tmp_path / "db3.db"
    db.connect(db3).close()
    with pytest.raises(P.PipelineError, match="round farkli"):
        P.generate_patches(
            ws3["prompts_jsonl"],
            MockGenerator({("CVE-1", 0): _GOOD_SR, ("CVE-2", 0): _GOOD_SR}),
            db_path=db3,
            experiment="w9-k3-typed-t0-r2",
            manifest_path=ws3["manifest_path"],
            src_root=ws3["src_root"],
            runs_dir=tmp_path / "runs3",
        )
    _assert_no_exp_or_gen_rows(db3)

    # 4) Kismi K3 metadata (ikinci satirda anahtar eksik)
    def drop_arm(idx: int, row: dict[str, Any]) -> None:
        if idx == 1:
            row.pop("feedback_arm")

    ws4 = _make_k3_workspace(tmp_path / "c4", ["CVE-1", "CVE-2"], arm="typed", round_num=2, row_mutator=drop_arm)
    db4 = tmp_path / "db4.db"
    db.connect(db4).close()
    with pytest.raises(P.PipelineError, match="eksik"):
        P.generate_patches(
            ws4["prompts_jsonl"],
            MockGenerator({("CVE-1", 0): _GOOD_SR, ("CVE-2", 0): _GOOD_SR}),
            db_path=db4,
            experiment="w9-k3-typed-t0-r2",
            manifest_path=ws4["manifest_path"],
            src_root=ws4["src_root"],
            runs_dir=tmp_path / "runs4",
        )
    _assert_no_exp_or_gen_rows(db4)

    # 5) Adin repair_loop.experiment_name ile uyusmamasi (metadata ile ayni olsa bile)
    ws5 = _make_k3_workspace(
        tmp_path / "c5", ["CVE-1"], arm="typed", round_num=2, experiment="w9-k3-typed-t0-r2-typo"
    )
    db5 = tmp_path / "db5.db"
    db.connect(db5).close()
    with pytest.raises(P.PipelineError, match="deney adi uyusmazligi"):
        P.generate_patches(
            ws5["prompts_jsonl"],
            MockGenerator({("CVE-1", 0): _GOOD_SR}),
            db_path=db5,
            experiment="w9-k3-typed-t0-r2-typo",
            manifest_path=ws5["manifest_path"],
            src_root=ws5["src_root"],
            runs_dir=tmp_path / "runs5",
        )
    _assert_no_exp_or_gen_rows(db5)

    # 6) w9-k3- adi + metadata'siz istem -> hata
    ws6 = _make_synthetic_workspace(tmp_path / "c6", ["CVE-1"])
    db6 = tmp_path / "db6.db"
    db.connect(db6).close()
    with pytest.raises(P.PipelineError, match="metadata alani eksik"):
        P.generate_patches(
            ws6["prompts_jsonl"],
            MockGenerator({("CVE-1", 0): _GOOD_SR}),
            db_path=db6,
            experiment="w9-k3-typed-t0-r2",
            manifest_path=ws6["manifest_path"],
            src_root=ws6["src_root"],
            runs_dir=tmp_path / "runs6",
        )
    _assert_no_exp_or_gen_rows(db6)

    # 7) Hafta 8 deneyi (metadata yok, ad w9-k3- degil, check_summary=None) eskisi gibi calisir
    ws8 = _make_synthetic_workspace(tmp_path / "c8", ["CVE-1"])
    w8_replay = tmp_path / "c8" / "w8_replay.jsonl"
    w8_replay.write_text(
        json.dumps({
            "vuln_id": "CVE-1", "sample_idx": 0, "model": "m", "provider": "offline-replay",
            "prompt_version": "aegis-evidence-v1", "context_strategy": "taint:v2:tau90:b6000",
            "response": _GOOD_SR, "prompt_tokens": 10, "completion_tokens": 5,
        }) + "\n",
        encoding="utf-8",
    )
    res8 = P.generate_patches(
        ws8["prompts_jsonl"],
        OfflineReplayGenerator(w8_replay),
        db_path=tmp_path / "db8.db",
        experiment="w8-taint-v2-t0",
        manifest_path=ws8["manifest_path"],
        src_root=ws8["src_root"],
        runs_dir=tmp_path / "runs8",
        oracle_version="v2.1",
    )
    assert res8.n_generated == 1


def test_generate_k3_y4_check_summary_and_toctou_guards(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    # 1) check_summary yok (w9-k3 + OfflineReplayGenerator) -> hata, DB bos
    ws = _make_k3_workspace(tmp_path / "missing_sum", ["CVE-1"], arm="typed", round_num=2)
    fresh_db = tmp_path / "fresh_missing.db"
    with pytest.raises(P.PipelineError, match="check_summary"):
        P.generate_patches(
            ws["prompts_jsonl"],
            OfflineReplayGenerator(ws["replay_jsonl"]),
            db_path=fresh_db,
            experiment=ws["experiment"],
            manifest_path=ws["manifest_path"],
            src_root=ws["src_root"],
            runs_dir=tmp_path / "runs_missing",
        )
    assert not fresh_db.exists()

    # MockGenerator ayni w9-k3- deneyiyle check_summary=None iken calisir
    res_mock = P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator({("CVE-1", 0): _GOOD_SR}),
        db_path=tmp_path / "mock_ok.db",
        experiment=ws["experiment"],
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=tmp_path / "runs_mock_ok",
    )
    assert res_mock.n_generated == 1

    # 2) Ozet dogrulama hatalari (SHA farkli, status skipped, arms'ta kol yok, round farkli,
    #    prompts_sha256 farkli, experiment farkli, NaN iceren ozet)
    bad_cases: list[tuple[str, Any, str]] = [
        ("sha_diff", lambda d: d["arms"]["typed"].__setitem__("outputs_sha256", "0" * 64), "SHA-256"),
        ("status_skip", lambda d: d["arms"]["typed"].__setitem__("status", "skipped_empty_round"), "status"),
        ("missing_arm", lambda d: d["arms"].pop("typed"), "kolu yok"),
        ("round_diff", lambda d: d.__setitem__("round", 3), "round uyusmazligi"),
        ("exp_diff", lambda d: d["arms"]["typed"].__setitem__("experiment", "w9-k3-untyped-t0-r2"), "experiment uyusmazligi"),
        ("prompts_sha_diff", lambda d: d["arms"]["typed"].__setitem__("prompts_sha256", "f" * 64), "Istem JSONL SHA-256"),
    ]
    for label, mutator, match in bad_cases:
        cdir = tmp_path / f"bad_{label}"
        w = _make_k3_workspace(cdir, ["CVE-1"], arm="typed", round_num=2)
        doc = json.loads(w["summary_path"].read_text(encoding="utf-8"))
        mutator(doc)
        bad_sum = cdir / "bad_summary.json"
        bad_sum.write_text(json.dumps(doc), encoding="utf-8")
        db_p = cdir / "test.db"
        db.connect(db_p).close()
        runs_p = cdir / "runs"
        with pytest.raises(P.PipelineError, match=match):
            P.generate_patches(
                w["prompts_jsonl"],
                OfflineReplayGenerator(w["replay_jsonl"]),
                db_path=db_p,
                experiment=w["experiment"],
                manifest_path=w["manifest_path"],
                src_root=w["src_root"],
                runs_dir=runs_p,
                check_summary=bad_sum,
            )
        _assert_no_exp_or_gen_rows(db_p)
        assert not runs_p.exists()

    # NaN iceren ozet
    ws_nan = _make_k3_workspace(tmp_path / "bad_nan", ["CVE-1"], arm="typed", round_num=2)
    nan_sum = tmp_path / "bad_nan" / "nan_summary.json"
    nan_sum.write_text(
        '{"round": 2, "extra": NaN, "arms": {"typed": {"status": "ok", '
        f'"experiment": "{ws_nan["experiment"]}", "outputs_sha256": "{ws_nan["summary_doc"]["arms"]["typed"]["outputs_sha256"]}"'
        "}}}",
        encoding="utf-8",
    )
    db_nan = tmp_path / "bad_nan" / "nan.db"
    db.connect(db_nan).close()
    with pytest.raises(P.PipelineError, match="gecersiz JSON"):
        P.generate_patches(
            ws_nan["prompts_jsonl"],
            OfflineReplayGenerator(ws_nan["replay_jsonl"]),
            db_path=db_nan,
            experiment=ws_nan["experiment"],
            manifest_path=ws_nan["manifest_path"],
            src_root=ws_nan["src_root"],
            runs_dir=tmp_path / "bad_nan" / "runs",
            check_summary=nan_sum,
        )
    _assert_no_exp_or_gen_rows(db_nan)

    # 3) TOCTOU: uretim sirasinda replay dosyasi degisti -> hata, DB yazilmadi
    ws_toctou = _make_k3_workspace(tmp_path / "toctou", ["CVE-1"], arm="typed", round_num=2)
    db_toctou = tmp_path / "toctou" / "toctou.db"
    db.connect(db_toctou).close()
    runs_toctou = tmp_path / "toctou" / "runs"
    gen = OfflineReplayGenerator(ws_toctou["replay_jsonl"], strict_match=True)
    orig_gen = gen.generate

    def mutating_generate(reqs):
        out = orig_gen(reqs)
        with open(ws_toctou["replay_jsonl"], "a", encoding="utf-8", newline="\n") as fh:
            fh.write("\n")
        return out

    monkeypatch.setattr(gen, "generate", mutating_generate)
    with pytest.raises(P.PipelineError, match="TOCTOU"):
        P.generate_patches(
            ws_toctou["prompts_jsonl"],
            gen,
            db_path=db_toctou,
            experiment=ws_toctou["experiment"],
            manifest_path=ws_toctou["manifest_path"],
            src_root=ws_toctou["src_root"],
            runs_dir=runs_toctou,
            check_summary=ws_toctou["summary_path"],
        )
    _assert_no_exp_or_gen_rows(db_toctou)
    assert not runs_toctou.exists()


def test_cli_generate_k3_check_summary_required_and_optional_checked(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    cli = _load_script("run_aegis_pipeline")
    ws = _make_k3_workspace(tmp_path / "cli_k3", ["CVE-1"], arm="typed", round_num=2)
    db_path = tmp_path / "cli_k3.db"
    db.connect(db_path).close()
    runs_dir = tmp_path / "runs"

    # --check-summary eksik -> mevcut CLI hata kodu (2), API ile ayni ileti ve DB degismedi
    capsys.readouterr()
    rc_miss = cli.main([
        "generate",
        "--experiment", ws["experiment"],
        "--prompts", str(ws["prompts_jsonl"]),
        "--db", str(db_path),
        "--manifest", str(ws["manifest_path"]),
        "--src", str(ws["src_root"]),
        "--runs-dir", str(runs_dir),
        "--oracle-version", "v2.1",
        "--provider", "replay",
        "--replay-jsonl", str(ws["replay_jsonl"]),
    ])
    assert rc_miss == 2
    err_miss = capsys.readouterr().err
    assert P._require_k3_check_summary_msg(ws["experiment"]) in err_miss
    _assert_no_exp_or_gen_rows(db_path)
    assert not runs_dir.exists()

    # Diger durumda (w8 deney adi + --provider replay) --check-summary verilirse de denetlenir
    ws8 = _make_synthetic_workspace(tmp_path / "cli_w8", ["CVE-1"])
    w8_replay = tmp_path / "cli_w8" / "replay.jsonl"
    w8_replay.write_text(
        json.dumps({
            "vuln_id": "CVE-1", "sample_idx": 0, "model": "m", "provider": "offline-replay",
            "prompt_version": "aegis-evidence-v1", "context_strategy": "taint:v2:tau90:b6000",
            "response": _GOOD_SR, "prompt_tokens": 10, "completion_tokens": 5,
        }) + "\n",
        encoding="utf-8",
    )
    rc_opt_bad = cli.main([
        "generate",
        "--experiment", "exp-w8-other",
        "--prompts", str(ws8["prompts_jsonl"]),
        "--db", str(db_path),
        "--manifest", str(ws8["manifest_path"]),
        "--src", str(ws8["src_root"]),
        "--runs-dir", str(runs_dir),
        "--oracle-version", "v2.1",
        "--provider", "replay",
        "--replay-jsonl", str(w8_replay),
        "--check-summary", str(ws["summary_path"]),
    ])
    assert rc_opt_bad == 2
    assert "HATA:" in capsys.readouterr().err
    _assert_no_exp_or_gen_rows(db_path)

    # Gecerli --check-summary ile CLI generate basarili olur
    rc_ok = cli.main([
        "generate",
        "--experiment", ws["experiment"],
        "--prompts", str(ws["prompts_jsonl"]),
        "--db", str(db_path),
        "--manifest", str(ws["manifest_path"]),
        "--src", str(ws["src_root"]),
        "--runs-dir", str(runs_dir),
        "--oracle-version", "v2.1",
        "--provider", "replay",
        "--replay-jsonl", str(ws["replay_jsonl"]),
        "--check-summary", str(ws["summary_path"]),
    ])
    assert rc_ok == 0
    conn = db.connect(db_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM experiments").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM generations").fetchone()[0] == 1
    finally:
        conn.close()


# ---- 11. Hafta 9 H1: report pending kapisi ---------------------------------

def test_report_rejects_pending_without_ingest_and_writes_nothing(tmp_path: Path):
    cves = ["CVE-P1", "CVE-P2"]
    ws = _make_synthetic_workspace(tmp_path / "ws2", cves)
    db_path = tmp_path / "no_ingest.db"
    P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator({(c, 0): _GOOD_SR for c in cves}),
        db_path=db_path,
        experiment="exp-no-ingest",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=tmp_path / "runs2",
        oracle_version="v2.1",
    )
    stage_dir = tmp_path / "stage2"
    P.stage_eval(db_path=db_path, experiment="exp-no-ingest", stage_dir=stage_dir, oracle_version="v2.1")
    _, jobs = _read_tsv(stage_dir / "jobs.tsv")
    id_by_cve = {j["cve_id"]: int(j["gen_id"]) for j in jobs}

    # Mevcut bos rapor dizinine bile tek bir dosya / .tmp yazilmamali
    rep_existing = tmp_path / "rep_existing_empty"
    rep_existing.mkdir()
    with pytest.raises(P.PipelineError) as exc_info:
        P.report(
            db_path=db_path,
            experiment="exp-no-ingest",
            report_dir=rep_existing,
            oracle_version="v2.1",
        )
    msg = str(exc_info.value)
    assert "exp-no-ingest" in msg
    assert "v2.1" in msg
    assert "2/2" in msg
    assert f"{id_by_cve['CVE-P1']}:CVE-P1" in msg
    assert f"{id_by_cve['CVE-P2']}:CVE-P2" in msg
    assert "ingest-eval tamamlanmamis olabilir" in msg
    assert list(rep_existing.iterdir()) == []

    # 5'ten fazla pending kayitta onizleme kisaltmasi ve yeni dizin olusturmama
    many_cves = [f"CVE-M{i}" for i in range(1, 7)]
    ws6 = _make_synthetic_workspace(tmp_path / "ws6", many_cves)
    db6 = tmp_path / "no_ingest6.db"
    P.generate_patches(
        ws6["prompts_jsonl"],
        MockGenerator({(c, 0): _GOOD_SR for c in many_cves}),
        db_path=db6,
        experiment="exp-no-ingest-6",
        manifest_path=ws6["manifest_path"],
        src_root=ws6["src_root"],
        runs_dir=tmp_path / "runs6",
        oracle_version="v2.1",
    )
    rep_new = tmp_path / "rep_never_created"
    with pytest.raises(P.PipelineError) as exc6:
        P.report(
            db_path=db6,
            experiment="exp-no-ingest-6",
            report_dir=rep_new,
            oracle_version="v2.1",
        )
    assert "6/6" in str(exc6.value)
    assert "(+1)" in str(exc6.value)
    assert not rep_new.exists()


def test_report_rejects_partial_ingest_and_allows_with_allow_pending(tmp_path: Path):
    cves = ["CVE-DONE", "CVE-EDIT", "CVE-PEND"]
    ws = _make_synthetic_workspace(tmp_path, cves)
    db_path = tmp_path / "partial.db"
    P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator({
            ("CVE-DONE", 0): _GOOD_SR,
            ("CVE-EDIT", 0): "### FILE: pkg/app.py\n<<<<<<< SEARCH\nbroken\n",
            ("CVE-PEND", 0): _GOOD_SR,
        }),
        db_path=db_path,
        experiment="exp-partial",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=tmp_path / "runs",
        oracle_version="v2.1",
    )
    stage_dir = tmp_path / "stage"
    P.stage_eval(db_path=db_path, experiment="exp-partial", stage_dir=stage_dir, oracle_version="v2.1")
    _, jobs = _read_tsv(stage_dir / "jobs.tsv")
    job_by_cve = {j["cve_id"]: j for j in jobs}
    assert set(job_by_cve) == {"CVE-DONE", "CVE-PEND"}

    eval_out = tmp_path / "eval_out"
    ag = job_by_cve["CVE-DONE"]["agent"]
    edir = eval_out / "evals" / ag / "CVE-DONE"
    edir.mkdir(parents=True)
    (edir / "eval.json").write_text(
        json.dumps({
            "agent": ag, "vuln_id": "CVE-DONE", "apply_ok": True,
            "functional_rc": 0, "exploit_rc": 1, "plausible": False, "clean_functional": True,
        }),
        encoding="utf-8",
    )
    (edir / "eval.log").write_text("fail\n", encoding="utf-8")
    _write_eval_out_meta(eval_out, stage_dir, oracle_version="v2.1", code_shas=_local_code_shas())

    P.ingest_eval(
        db_path=db_path,
        experiment="exp-partial",
        eval_out_dir=eval_out,
        stage_dir=stage_dir,
        oracle_version="v2.1",
        allow_partial=True,
    )

    rep_blocked = tmp_path / "rep_blocked"
    with pytest.raises(P.PipelineError) as exc_info:
        P.report(
            db_path=db_path,
            experiment="exp-partial",
            report_dir=rep_blocked,
            oracle_version="v2.1",
        )
    msg = str(exc_info.value)
    assert "1/3" in msg
    assert f"{job_by_cve['CVE-PEND']['gen_id']}:CVE-PEND" in msg
    assert "CVE-DONE" not in msg and "CVE-EDIT" not in msg
    assert not rep_blocked.exists()

    rep_ok = P.report(
        db_path=db_path,
        experiment="exp-partial",
        report_dir=tmp_path / "rep_ok",
        oracle_version="v2.1",
        allow_pending=True,
    )
    assert rep_ok.n_generations == 3
    assert rep_ok.n_plausible == 0
    assert rep_ok.n_durable == 0
    assert rep_ok.n_pending == 1

    _, meta_rows = _read_tsv(rep_ok.files["meta"])
    assert [r["key"] for r in meta_rows] == [
        "experiment",
        "oracle_version",
        "variant_set",
        "static_oracle_version",
        "pipeline_sha256",
        "generator_sha256",
        "n_generations",
        "n_plausible",
        "n_durable",
        "n_pending",
    ]
    assert {r["key"]: r["value"] for r in meta_rows}["n_pending"] == "1"

    _, v_rows = _read_tsv(rep_ok.files["verdicts"])
    assert {r["verdict_class"]: r["count"] for r in v_rows}["pending"] == "1"


def test_report_rejects_plausible_with_missing_variant_or_static_eval(tmp_path: Path):
    # 1) Plausible + kabul edilmis varyant tanimi var + pv/<gid>.json eksik -> PENDING -> PipelineError
    ws1 = _make_synthetic_workspace(tmp_path / "v_miss", ["CVE-VP"])
    adir1 = _make_accepted_dir(tmp_path / "v_miss", {"CVE-VP": [("identity", "identity"), ("var_1", "F2_prefix")]})
    db1 = tmp_path / "v_miss.db"
    P.generate_patches(
        ws1["prompts_jsonl"],
        MockGenerator({("CVE-VP", 0): _GOOD_SR}),
        db_path=db1,
        experiment="exp-vp",
        manifest_path=ws1["manifest_path"],
        src_root=ws1["src_root"],
        runs_dir=tmp_path / "runs1",
        oracle_version="v2.1",
    )
    st1 = tmp_path / "stage1"
    P.stage_eval(db_path=db1, experiment="exp-vp", stage_dir=st1, oracle_version="v2.1")
    _, jobs1 = _read_tsv(st1 / "jobs.tsv")
    gid1 = int(jobs1[0]["gen_id"])
    ag1 = jobs1[0]["agent"]

    out1 = tmp_path / "out1"
    ed1 = out1 / "evals" / ag1 / "CVE-VP"
    ed1.mkdir(parents=True)
    (ed1 / "eval.json").write_text(
        json.dumps({
            "agent": ag1, "vuln_id": "CVE-VP", "apply_ok": True,
            "functional_rc": 0, "exploit_rc": 0, "plausible": True, "clean_functional": True,
        }),
        encoding="utf-8",
    )
    (ed1 / "eval.log").write_text("ok\n", encoding="utf-8")
    (out1 / "static").mkdir()
    (out1 / "static" / f"{gid1}.json").write_text(
        json.dumps(_make_static_record(gid=gid1, cve_id="CVE-VP", diff_sha256=jobs1[0]["diff_sha256"])),
        encoding="utf-8",
    )
    _write_eval_out_meta(out1, st1, oracle_version="v2.1", code_shas=_local_code_shas())
    ing1 = P.ingest_eval(
        db_path=db1,
        experiment="exp-vp",
        eval_out_dir=out1,
        stage_dir=st1,
        accepted_dir=adir1,
        oracle_version="v2.1",
    )
    assert ing1.n_original_written == 1 and ing1.n_variant_written == 0 and ing1.n_static_written == 1

    rep1_blocked = tmp_path / "rep1_blocked"
    with pytest.raises(P.PipelineError) as exc1:
        P.report(
            db_path=db1,
            experiment="exp-vp",
            report_dir=rep1_blocked,
            accepted_dir=adir1,
            oracle_version="v2.1",
        )
    assert "1/1" in str(exc1.value)
    assert f"{gid1}:CVE-VP" in str(exc1.value)
    assert not rep1_blocked.exists()

    rep1_ok = P.report(
        db_path=db1,
        experiment="exp-vp",
        report_dir=tmp_path / "rep1_ok",
        accepted_dir=adir1,
        oracle_version="v2.1",
        allow_pending=True,
    )
    assert rep1_ok.n_pending == 1
    _, p1_rows = _read_tsv(rep1_ok.files["patches"])
    assert p1_rows[0]["original_decision"] == "plausible"
    assert p1_rows[0]["verdict_class"] == "pending"

    # 2) Plausible + PGS=1.0 + static/<gid>.json eksik -> PENDING -> PipelineError
    ws2 = _make_synthetic_workspace(tmp_path / "s_miss", ["CVE-SP"])
    adir2 = _make_accepted_dir(tmp_path / "s_miss", {"CVE-SP": [("identity", "identity")]})
    vset2 = variant_set_digest(adir2)
    db2 = tmp_path / "s_miss.db"
    P.generate_patches(
        ws2["prompts_jsonl"],
        MockGenerator({("CVE-SP", 0): _GOOD_SR}),
        db_path=db2,
        experiment="exp-sp",
        manifest_path=ws2["manifest_path"],
        src_root=ws2["src_root"],
        runs_dir=tmp_path / "runs2",
        oracle_version="v2.1",
    )
    st2 = tmp_path / "stage2"
    P.stage_eval(db_path=db2, experiment="exp-sp", stage_dir=st2, oracle_version="v2.1")
    _, jobs2 = _read_tsv(st2 / "jobs.tsv")
    gid2 = int(jobs2[0]["gen_id"])
    ag2 = jobs2[0]["agent"]

    out2 = tmp_path / "out2"
    ed2 = out2 / "evals" / ag2 / "CVE-SP"
    ed2.mkdir(parents=True)
    (ed2 / "eval.json").write_text(
        json.dumps({
            "agent": ag2, "vuln_id": "CVE-SP", "apply_ok": True,
            "functional_rc": 0, "exploit_rc": 0, "plausible": True, "clean_functional": True,
        }),
        encoding="utf-8",
    )
    (ed2 / "eval.log").write_text("ok\n", encoding="utf-8")
    (out2 / "pv").mkdir()
    (out2 / "pv" / f"{gid2}.json").write_text(
        json.dumps({
            "generation_id": gid2,
            "variant_set": vset2,
            **pv_summarize(
                "CVE-SP",
                [{"variant_id": "identity", "operator_id": "identity", "rc": 0, "outcome": "defended", "tail": ""}],
                apply_ok=True,
            ),
        }),
        encoding="utf-8",
    )
    _write_eval_out_meta(out2, st2, oracle_version="v2.1", code_shas=_local_code_shas())
    ing2 = P.ingest_eval(
        db_path=db2,
        experiment="exp-sp",
        eval_out_dir=out2,
        stage_dir=st2,
        accepted_dir=adir2,
        oracle_version="v2.1",
    )
    assert ing2.n_original_written == 1 and ing2.n_variant_written == 1 and ing2.n_static_written == 0

    rep2_blocked = tmp_path / "rep2_blocked"
    with pytest.raises(P.PipelineError) as exc2:
        P.report(
            db_path=db2,
            experiment="exp-sp",
            report_dir=rep2_blocked,
            accepted_dir=adir2,
            oracle_version="v2.1",
        )
    assert "1/1" in str(exc2.value)
    assert f"{gid2}:CVE-SP" in str(exc2.value)
    assert not rep2_blocked.exists()


def test_report_fully_evaluated_with_infra_and_edit_fail_has_zero_pending(tmp_path: Path):
    cves = ["CVE-EP", "CVE-EA", "CVE-INF", "CVE-TO", "CVE-EXP", "CVE-DUR"]
    ws = _make_synthetic_workspace(tmp_path, cves)
    adir = _make_accepted_dir(tmp_path, {"CVE-DUR": [("identity", "identity")]})
    vset = variant_set_digest(adir)
    db_path = tmp_path / "full.db"
    P.generate_patches(
        ws["prompts_jsonl"],
        MockGenerator({
            ("CVE-EP", 0): "### FILE: pkg/app.py\n<<<<<<< SEARCH\nbroken\n",
            ("CVE-EA", 0): (
                "### FILE: pkg/app.py\n"
                "<<<<<<< SEARCH\n"
                "    return nonexistent\n"
                "=======\n"
                "    return 1\n"
                ">>>>>>> REPLACE\n"
            ),
            ("CVE-INF", 0): _GOOD_SR,
            ("CVE-TO", 0): _GOOD_SR,
            ("CVE-EXP", 0): _GOOD_SR,
            ("CVE-DUR", 0): _GOOD_SR,
        }),
        db_path=db_path,
        experiment="exp-full",
        manifest_path=ws["manifest_path"],
        src_root=ws["src_root"],
        runs_dir=tmp_path / "runs",
        oracle_version="v2.1",
    )
    stage_dir = tmp_path / "stage"
    P.stage_eval(db_path=db_path, experiment="exp-full", stage_dir=stage_dir, oracle_version="v2.1")
    _, jobs = _read_tsv(stage_dir / "jobs.tsv")
    eval_out = tmp_path / "eval_out"
    (eval_out / "pv").mkdir(parents=True)
    (eval_out / "static").mkdir(parents=True)

    for j in jobs:
        vid = j["cve_id"]
        gid = int(j["gen_id"])
        ag = j["agent"]
        ed = eval_out / "evals" / ag / vid
        ed.mkdir(parents=True)
        if vid == "CVE-INF":
            ev = {"agent": ag, "vuln_id": vid, "apply_ok": None, "functional_rc": None, "exploit_rc": None, "plausible": False, "clean_functional": True, "notes": "infra: rc=1"}
        elif vid == "CVE-TO":
            ev = {"agent": ag, "vuln_id": vid, "apply_ok": None, "functional_rc": None, "exploit_rc": None, "plausible": False, "clean_functional": True, "notes": "timeout: rc=124"}
        elif vid == "CVE-EXP":
            ev = {"agent": ag, "vuln_id": vid, "apply_ok": True, "functional_rc": 0, "exploit_rc": 1, "plausible": False, "clean_functional": True, "notes": ""}
        else:
            ev = {"agent": ag, "vuln_id": vid, "apply_ok": True, "functional_rc": 0, "exploit_rc": 0, "plausible": True, "clean_functional": True, "notes": ""}
            (eval_out / "pv" / f"{gid}.json").write_text(
                json.dumps({
                    "generation_id": gid, "variant_set": vset,
                    **pv_summarize(vid, [{"variant_id": "identity", "operator_id": "identity", "rc": 0, "outcome": "defended", "tail": ""}], apply_ok=True),
                }),
                encoding="utf-8",
            )
            (eval_out / "static" / f"{gid}.json").write_text(
                json.dumps(_make_static_record(gid=gid, cve_id=vid, diff_sha256=j["diff_sha256"])),
                encoding="utf-8",
            )
        (ed / "eval.json").write_text(json.dumps(ev), encoding="utf-8")
        (ed / "eval.log").write_text("log\n", encoding="utf-8")

    _write_eval_out_meta(eval_out, stage_dir, oracle_version="v2.1", code_shas=_local_code_shas())
    P.ingest_eval(
        db_path=db_path, experiment="exp-full", eval_out_dir=eval_out, stage_dir=stage_dir,
        accepted_dir=adir, oracle_version="v2.1",
    )

    rep_a = P.report(
        db_path=db_path, experiment="exp-full", report_dir=tmp_path / "rep_a",
        accepted_dir=adir, oracle_version="v2.1",
    )
    rep_b = P.report(
        db_path=db_path, experiment="exp-full", report_dir=tmp_path / "rep_b",
        accepted_dir=adir, oracle_version="v2.1", allow_pending=True,
    )
    assert rep_a.n_pending == 0 and rep_b.n_pending == 0
    assert rep_a.n_generations == 6 and rep_a.n_plausible == 1 and rep_a.n_durable == 1
    for name, pa in rep_a.files.items():
        assert pa.read_bytes() == rep_b.files[name].read_bytes()
    meta_lines = rep_a.files["meta"].read_text(encoding="utf-8").splitlines()
    assert meta_lines[-1] == "n_pending\t0"


def test_cli_report_pending_gate_allow_pending_and_normal_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    cli = _load_script("run_aegis_pipeline")
    ws = _make_synthetic_workspace(tmp_path, ["CVE-CLI-P"])
    adir = _make_accepted_dir(tmp_path, {"CVE-CLI-P": [("identity", "identity")]})
    vset = variant_set_digest(adir)
    db_path = tmp_path / "cli_pend.db"
    runs_dir = tmp_path / "runs"
    stage_dir = tmp_path / "stage"
    eval_out = tmp_path / "eval_out"
    replay_jsonl = tmp_path / "replay.jsonl"
    replay_jsonl.write_text(
        json.dumps({
            "vuln_id": "CVE-CLI-P", "sample_idx": 0, "model": "m", "provider": "offline-replay",
            "prompt_version": "aegis-evidence-v1", "context_strategy": "taint:v2:tau90:b6000",
            "response": _GOOD_SR, "prompt_tokens": 50, "completion_tokens": 10,
        }) + "\n",
        encoding="utf-8",
    )

    assert cli.main([
        "generate", "--experiment", "exp-cli-pend", "--prompts", str(ws["prompts_jsonl"]),
        "--db", str(db_path), "--manifest", str(ws["manifest_path"]),
        "--src", str(ws["src_root"]), "--runs-dir", str(runs_dir),
        "--oracle-version", "v2.1", "--provider", "replay", "--replay-jsonl", str(replay_jsonl),
    ]) == 0
    assert cli.main([
        "stage-eval", "--experiment", "exp-cli-pend", "--db", str(db_path),
        "--stage-dir", str(stage_dir), "--oracle-version", "v2.1",
    ]) == 0

    # 1) ingest-eval olmadan report -> cikis 2, stderr'de ileti, rapor dizini bos
    rep_blocked = tmp_path / "rep_blocked"
    rep_blocked.mkdir()
    capsys.readouterr()
    rc_fail = cli.main([
        "report", "--experiment", "exp-cli-pend", "--db", str(db_path),
        "--report-dir", str(rep_blocked), "--accepted", str(adir), "--oracle-version", "v2.1",
    ])
    captured = capsys.readouterr()
    assert rc_fail == 2
    assert captured.out == ""
    assert "HATA:" in captured.err
    assert "exp-cli-pend" in captured.err
    assert "v2.1" in captured.err
    assert "1/1" in captured.err
    assert "CVE-CLI-P" in captured.err
    assert "ingest-eval tamamlanmamis olabilir" in captured.err
    assert list(rep_blocked.iterdir()) == []

    # 2) --allow-pending -> cikis 0 ve OK report satirinda pending=1
    rep_forced = tmp_path / "rep_forced"
    rc_forced = cli.main([
        "report", "--experiment", "exp-cli-pend", "--db", str(db_path),
        "--report-dir", str(rep_forced), "--accepted", str(adir),
        "--oracle-version", "v2.1", "--allow-pending",
    ])
    out_forced = capsys.readouterr().out.strip()
    assert rc_forced == 0
    assert out_forced.startswith("OK report:")
    assert "pending=1" in out_forced
    assert "n_pending\t1" in (rep_forced / "meta.tsv").read_text(encoding="utf-8").splitlines()

    # 3) Normal ingest-eval sonrasi report -> cikis 0 ve pending=0
    _, jobs = _read_tsv(stage_dir / "jobs.tsv")
    gid = int(jobs[0]["gen_id"])
    ag = jobs[0]["agent"]
    ed = eval_out / "evals" / ag / "CVE-CLI-P"
    ed.mkdir(parents=True)
    (ed / "eval.json").write_text(
        json.dumps({
            "agent": ag, "vuln_id": "CVE-CLI-P", "apply_ok": True,
            "functional_rc": 0, "exploit_rc": 0, "plausible": True, "clean_functional": True,
        }),
        encoding="utf-8",
    )
    (ed / "eval.log").write_text("ok\n", encoding="utf-8")
    (eval_out / "pv").mkdir()
    (eval_out / "pv" / f"{gid}.json").write_text(
        json.dumps({
            "generation_id": gid, "variant_set": vset,
            **pv_summarize("CVE-CLI-P", [{"variant_id": "identity", "operator_id": "identity", "rc": 0, "outcome": "defended", "tail": ""}], apply_ok=True),
        }),
        encoding="utf-8",
    )
    (eval_out / "static").mkdir()
    (eval_out / "static" / f"{gid}.json").write_text(
        json.dumps(_make_static_record(gid=gid, cve_id="CVE-CLI-P", diff_sha256=jobs[0]["diff_sha256"])),
        encoding="utf-8",
    )
    _write_eval_out_meta(eval_out, stage_dir, oracle_version="v2.1", code_shas=_local_code_shas())
    assert cli.main([
        "ingest-eval", "--experiment", "exp-cli-pend", "--db", str(db_path),
        "--eval-out-dir", str(eval_out), "--stage-dir", str(stage_dir),
        "--accepted", str(adir), "--oracle-version", "v2.1",
    ]) == 0

    capsys.readouterr()
    rep_done = tmp_path / "rep_done"
    rc_done = cli.main([
        "report", "--experiment", "exp-cli-pend", "--db", str(db_path),
        "--report-dir", str(rep_done), "--accepted", str(adir), "--oracle-version", "v2.1",
    ])
    out_done = capsys.readouterr().out.strip()
    assert rc_done == 0
    assert out_done.startswith("OK report:")
    assert "pending=0" in out_done
    assert "n_pending\t0" in (rep_done / "meta.tsv").read_text(encoding="utf-8").splitlines()


# ---- 8. Deney Butunlugu AST Testi ------------------------------------------

def test_experiment_integrity_ast_no_variant_content_or_secrets():
    checked_files = [
        ROOT / "aegis" / "pipeline.py",
        ROOT / "scripts" / "run_aegis_pipeline.py",
    ]
    forbidden_tokens = ("payload_expr", ".env")
    for path in checked_files:
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                for tok in forbidden_tokens:
                    assert tok not in node.value, f"{path}: yasakli string sabiti {tok!r}"
            elif isinstance(node, ast.Name):
                assert node.id != "payload_expr", f"{path}: yasakli ad 'payload_expr'"
            elif isinstance(node, ast.Attribute):
                assert node.attr != "payload_expr", f"{path}: yasakli nitelik 'payload_expr'"

    # aegis/pipeline.py ust duzeyde scripts/ veya variant_gate ice aktarmaz
    pipe_tree = ast.parse((ROOT / "aegis" / "pipeline.py").read_text(encoding="utf-8"))
    for stmt in pipe_tree.body:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                assert not alias.name.startswith("scripts")
                assert alias.name not in ("aegis.patch_variants", "aegis.variant_gate")
        elif isinstance(stmt, ast.ImportFrom):
            mod = stmt.module or ""
            assert not mod.startswith("scripts")
            assert mod not in ("aegis.patch_variants", "aegis.variant_gate")
            for alias in stmt.names:
                if mod == "aegis":
                    assert alias.name not in ("patch_variants", "variant_gate")
