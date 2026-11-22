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

from aegis import db
from aegis import pipeline as P
from aegis import static_check as sc
from aegis.generator import MockGenerator, OfflineReplayGenerator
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

    def write_stage(stage: Path, rel_patch_path: str, *, agent: str = "mvp_a1", sha_override: str | None = None, jobs_sha_override: str | None = None):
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
            "oracle_version_target\tv2\n"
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
        f"key\tvalue\nexperiment\texp\noracle_version_target\tv2\njobs_tsv_sha256\t{_sha256_bytes(j0)}\nn_jobs\t0\n".encode("utf-8")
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
    r7 = subprocess.run(
        [bash, str(sh_path), "--stage", str(s_zero), "--out", str(tmp_path / "out_zero")],
        cwd=str(ROOT), capture_output=True, text=True, env=env, timeout=15,
    )
    assert r7.returncode == 0
    assert r7.stdout.strip().splitlines()[-1] == "ALL_DONE hata=0 infra=0"

    # Sahte flock/timeout/evaluate.py ile Adim 1-4 + timeout yedek JSON testi
    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir()
    # flock lockfile cmd... -> lockfile'i atlayip komutu calistirir
    (fake_bin / "flock").write_text("#!/usr/bin/env bash\nshift\nexec \"$@\"\n", encoding="utf-8", newline="\n")
    # timeout -k 30 600 cmd... -> secenekleri atlayip komutu calistirir
    (fake_bin / "timeout").write_text("#!/usr/bin/env bash\nshift 3\nexec \"$@\"\n", encoding="utf-8", newline="\n")

    w_root = tmp_path / "vul4py_root"
    (w_root / "scripts").mkdir(parents=True)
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
        f"key\tvalue\nexperiment\texp\noracle_version_target\tv2\njobs_tsv_sha256\t{_sha256_bytes(j_run)}\nn_jobs\t2\n".encode("utf-8")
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
    assert r8.stdout.strip().splitlines()[-1] == "ALL_DONE hata=0 infra=1"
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
            f"key\tvalue\nexperiment\texp\noracle_version_target\tv2\njobs_tsv_sha256\t{_sha256_bytes(j_sym)}\nn_jobs\t1\n".encode("utf-8")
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

    # CVE-BAD-DBL'i v2'den temizleyip v2.1 raporunu koș: CVE-PARSE edit_parse_fail korunmali, CVE-BAD-DBL pending kalmali
    conn = db.connect(db_path)
    try:
        conn.execute("DELETE FROM evaluations WHERE generation_id=?", (g_bad,))
        conn.commit()
    finally:
        conn.close()

    rep = P.report(
        db_path=db_path,
        experiment="exp-dbl",
        report_dir=tmp_path / "rep_v21",
        oracle_version="v2.1",
    )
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
    meta_map = P._read_kv_meta(rep.files["meta"], ("experiment", "oracle_version", "pipeline_sha256"), "meta.tsv")
    assert meta_map["experiment"] == "exp-dbl"
    assert meta_map["oracle_version"] == "v2.1"
    assert meta_map["n_generations"] == "3"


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


def test_cli_all_five_subcommands_end_to_end(tmp_path: Path):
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
        "--provider", "replay", "--replay-jsonl", str(replay_jsonl),
    ]) == 0
    assert cli.main([
        "stage-eval", "--experiment", "exp-cli", "--db", str(db_path), "--stage-dir", str(stage_dir),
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

    assert cli.main([
        "ingest-eval", "--experiment", "exp-cli", "--db", str(db_path),
        "--eval-out-dir", str(eval_out), "--stage-dir", str(stage_dir),
        "--manifest", str(ws["manifest_path"]), "--src", str(ws["src_root"]),
        "--accepted", str(adir),
    ]) == 0
    assert cli.main([
        "report", "--experiment", "exp-cli", "--db", str(db_path),
        "--report-dir", str(rep_dir), "--accepted", str(adir),
    ]) == 0
    _, p_rows = _read_tsv(rep_dir / "patches.tsv")
    assert len(p_rows) == 1 and p_rows[0]["verdict_class"] == "durable_fix"


def test_cli_ingest_eval_crash_infra_note_maps_to_infra_error(tmp_path: Path):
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
    )
    stage_dir = tmp_path / "stage"
    P.stage_eval(db_path=db_path, experiment="exp-crash", stage_dir=stage_dir)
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

    assert cli.main([
        "ingest-eval", "--experiment", "exp-crash", "--db", str(db_path),
        "--eval-out-dir", str(eval_out), "--stage-dir", str(stage_dir),
    ]) == 0
    rep_dir = tmp_path / "report"
    assert cli.main([
        "report", "--experiment", "exp-crash", "--db", str(db_path), "--report-dir", str(rep_dir),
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
