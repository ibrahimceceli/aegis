"""Hafta 9 K3 replay provasi: Kaggle outputs_<deney>.jsonl -> OfflineReplayGenerator -> A-E hatti.

`scripts/run_repair_loop.py dry-run` Tur 2 ve Tur 3'u `MockGenerator` ile sinar ve A-E
hattinin `prepare`/`stage-eval`/`ingest-eval`/`report` adimlarini dogrudan kurmaz.
Bu test takimi, `kaggle/generate_week9.py` bicimindeki `outputs_<deney>.jsonl` dosyalarini
once `aegis.k3_outputs.check_outputs` kapisindan, ardindan `OfflineReplayGenerator(..., strict_match=True)`
ile tam A-E hattindan (`prepare_prompts` -> `generate_patches` -> `stage_eval` -> sentetik
degerlendirme -> `ingest_eval` -> `report`) Tur 2 ve Tur 3 boyunca gecirip yorungeyi
birlestirir ve `MockGenerator` yoluyla esitligini dogrular. Tum testler gecici dizin ve
gecici SQLite DB kullanir; gercek DB'ye, `data/variants/`'a veya konteynere dokunmaz.

Provanin kapsamadiklari:
- Gercek tokenizer (`data/tokenizer/tokenizer.json`) ve gercek istem boyutlari
  (prova `_dry_count` sozcuk sayaci ve kucuk sentetik ornekler kullanir).
- Gercek vLLM motoru ve Kaggle notebook yazicisi (`kaggle/generate_week9.py` yalniz
  AST/dogrulayici yardimcilari ve cikti semasi uzerinden yuklenir).
- `kaggle/generate_week9.py` icindeki devamda yeni satir ekleme kodu (`needs_nl`
  ile `\\n` ve yeni satirlari ekleme) ayri bir fonksiyonda degil modul duzeyindeki
  ana dongunun icinde oldugu icin test 8'de ekleme islemini test kendisi yapar;
  devam dogrulamasi ise `kaggle/generate_week9.py`'den AST ile yuklenen
  `load_done` ve `prompt_sha256` uzerinden calistirilir.
- Konteyner (`[K]`) degerlendirmesi, gercek oracle/Semgrep ve gercek varyant olcumu
  (Adim 1-6 ciktilari sentetik `eval.json`, `pv/*.json`, `static/*.json` ve `meta.tsv`dir).
- `scripts/run_repair_loop.py trajectory` CLI alt komutu (yorunge birlestirme
  dogrudan `repair_loop.merge_trajectory` / `write_trajectory` ile sinanir).
"""
from __future__ import annotations

import ast
import csv
import hashlib
import importlib.util
import json
import sqlite3
from pathlib import Path
from typing import Any, Mapping, Sequence

import pytest

from aegis import code_digest
from aegis import feedback as F
from aegis import k3_outputs as KO
from aegis import pipeline as PL
from aegis import repair_loop as R
from aegis import static_check as sc
from aegis.generator import (
    GeneratorError,
    MockGenerator,
    OfflineReplayGenerator,
    load_prompt_jsonl,
)
from aegis.patch_variants import summarize as pv_summarize
from aegis.patch_variants import variant_set_digest
from aegis.pipeline import PipelineError

ROOT = Path(__file__).resolve().parents[1]
KAGGLE_W9 = ROOT / "kaggle" / "generate_week9.py"
ORACLE_VERSION = "v2.1"

# Dry-run senaryosu (`scripts/run_repair_loop.py:97-105`) `DRY-2`'ye typed kolunda
# `durable_fix`, untyped kolunda `plausible_unmeasured` verir; ancak varyant uyeligi
# kola degil CVE'ye bagli oldugu icin iki kolda farkli uyelik gercekte imkansizdir.
# Bu provada `DRY-2` iki kolda da kabul edilmis varyantsiz (`N_0`) tutulur; gercek
# `PL.report` hatti iki kolda tutarli bicimde `plausible_unmeasured` uretir ve
# typed final `durable_fix` orani `2/5` olur (dry-run'daki `3/5` yerine).
_ACCEPTED_DRY_VIDS = ("DRY-1", "DRY-3", "DRY-4", "DRY-5")


def _load_script(name: str):
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _kaggle_rec_base_keys() -> frozenset[str]:
    """`kaggle/generate_week9.py` icindeki `rec = {...}` dugumunden anahtar kumesini AST ile cikarir."""
    tree = ast.parse(KAGGLE_W9.read_text(encoding="utf-8"), filename=str(KAGGLE_W9))
    rec_dicts = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and len(node.targets) == 1
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == "rec"
        and isinstance(node.value, ast.Dict)
    ]
    assert len(rec_dicts) == 1
    keys = {
        k.value
        for k in rec_dicts[0].keys
        if isinstance(k, ast.Constant) and isinstance(k.value, str)
    }
    assert len(keys) == len(rec_dicts[0].keys)
    return frozenset(keys)


def _load_kaggle_helpers(round_num: int = 2) -> dict[str, Any]:
    """Verilen `round_num` icin `kaggle/generate_week9.py` sabit ve saf dogrulayicilarini taze yukler."""
    import math
    import os

    assert round_num in R.REPAIR_ROUNDS
    src = KAGGLE_W9.read_text(encoding="utf-8")
    tree = ast.parse(src, filename=str(KAGGLE_W9))
    assigns: dict[str, Any] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                assigns[node.targets[0].id] = ast.literal_eval(node.value)
            except ValueError:
                pass
    fn_names = {"experiment_name", "_num", "prompt_sha256", "validate_prompt_row", "load_done"}
    fns = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in fn_names]
    assert {f.name for f in fns} == fn_names

    ns: dict[str, Any] = {"math": math, "os": os, "json": json, "hashlib": hashlib}
    ns.update(assigns)
    ns.update({
        "ROUND": round_num,
        "MODEL_REVISION": "rev-rehearsal-0123456789abcdef",
        "VLLM_VERSION": "0.34.0",
        "TORCH_VERSION": "2.4.0",
    })
    exec(compile(ast.Module(body=fns, type_ignores=[]), str(KAGGLE_W9), "exec"), ns)
    return ns


def _make_accepted_dir(root: Path, cve_ids: Sequence[str]) -> Path:
    """Kural 1 uyumlu sentetik kabul paketi (`variant_id` + `operator_id` disi icerik yok)."""
    adir = root / "accepted"
    adir.mkdir(parents=True, exist_ok=True)
    examples = []
    for vid in sorted(cve_ids):
        vlist = [
            {"variant_id": "identity", "operator_id": "identity"},
            {"variant_id": "var_1", "operator_id": "F2_prefix"},
        ]
        (adir / f"{vid}.json").write_text(
            json.dumps({"cve_id": vid, "variants": vlist}, indent=1) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        examples.append({
            "cve_id": vid,
            "run_labels": ["rehearsal"],
            "measured": 2,
            "accepted": 2,
            "accepted_ids": ["identity", "var_1"],
        })
    (adir / "manifest.json").write_text(
        json.dumps({"examples": examples}, indent=1) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return adir


def _build_kaggle_output_records(
    *,
    prompts_path: Path,
    arm: str,
    round_num: int,
    responses: Mapping[str, str],
    overrides: Mapping[str, Mapping[str, Any]] | None = None,
    kaggle_ns: Mapping[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], Mapping[str, Any]]:
    """Istem JSONL'inden `kaggle/generate_week9.py` semasiyla kayit listesi kurar."""
    rows = [json.loads(ln) for ln in prompts_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert rows, f"bos istem paketi: {prompts_path}"

    ns = kaggle_ns if kaggle_ns is not None else _load_kaggle_helpers(round_num)
    assert ns["ROUND"] == round_num

    record_fields: tuple[str, ...] = tuple(ns["RECORD_FIELDS"])
    expected_keys = _kaggle_rec_base_keys() | frozenset(record_fields)
    records: list[dict[str, Any]] = []
    for lineno, r in enumerate(rows, start=1):
        ns["validate_prompt_row"](r, arm, lineno)
        vid = r["vuln_id"]
        resp = responses[vid]
        n_prompt = int(r["est_prompt_tokens"]) + 12
        rec: dict[str, Any] = {
            "vuln_id": vid,
            "sample_idx": 0,
            "model": ns["MODEL_NAME"],
            "model_revision": ns["MODEL_REVISION"],
            "provider": "kaggle-vllm",
            "prompt_version": r["prompt_version"],
            "context_strategy": r["context_strategy"],
            "context": r["context"],
            "prompt_sha256": ns["prompt_sha256"](r),
            "temperature": 0.0,
            "top_p": 1.0,
            "max_tokens": r["max_new_tokens"],
            "seed": 0,
            "vllm_version": ns["VLLM_VERSION"],
            "torch_version": ns["TORCH_VERSION"],
            "prompt_tokens": n_prompt,
            "completion_tokens": len(resp.split()),
            "finish_reason": "stop",
            "batch_wall_s": 1.25,
            "batch_size": len(rows),
            "response": resp,
        }
        for key in record_fields:
            rec[key] = r.get(key)
        if overrides and vid in overrides:
            rec.update(overrides[vid])
        assert set(rec) == expected_keys
        records.append(rec)
    by_vid = {r["vuln_id"]: r for r in rows}
    return records, by_vid, ns


def _build_kaggle_outputs_jsonl(
    *,
    prompts_path: Path,
    out_path: Path,
    arm: str,
    round_num: int,
    responses: Mapping[str, str],
    overrides: Mapping[str, Mapping[str, Any]] | None = None,
    kaggle_ns: Mapping[str, Any] | None = None,
) -> Path:
    """`kaggle/generate_week9.py` biciminde JSONL yazar ve `load_done` ile dogrular."""
    records, by_vid, ns = _build_kaggle_output_records(
        prompts_path=prompts_path,
        arm=arm,
        round_num=round_num,
        responses=responses,
        overrides=overrides,
        kaggle_ns=kaggle_ns,
    )
    out_lines = [json.dumps(rec, ensure_ascii=False) for rec in records]
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8", newline="\n")

    done, needs_nl = ns["load_done"](str(out_path), by_vid)
    assert done == {(vid, 0) for vid in by_vid}
    assert needs_nl is False
    return out_path


def _populate_k3_synthetic_eval_outputs(
    *,
    stage_dir: Path,
    eval_out_dir: Path,
    accepted_dir: Path,
    scenarios: Mapping[str, str],
    accepted_cves: set[str],
) -> None:
    """`stage_dir/jobs.tsv` icin sentetik Adim 1-6 JSON ve `meta.tsv` ciktilarini yazar."""
    vset = variant_set_digest(accepted_dir)
    _, jobs = PL._read_tsv(stage_dir / "jobs.tsv")

    rulesets = [
        {"name": "p/python", "file": "python.yml", "sha256": "a" * 64, "n_rules": 1},
        {"name": "p/security-audit", "file": "security-audit.yml", "sha256": "b" * 64, "n_rules": 1},
    ]
    rules_digest = PL._static_rules_digest(rulesets)
    semgrep_ver = "1.100.0"
    static_ov = f"semgrep-{semgrep_ver}/{rules_digest[:12]}"

    (eval_out_dir / "pv").mkdir(parents=True, exist_ok=True)
    (eval_out_dir / "static").mkdir(parents=True, exist_ok=True)

    vuln_bytes = b"line_12 = 12\n"
    patched_bytes = b"line_12 = 120\n"
    empty_semgrep = {"results": [], "errors": [], "paths": {"scanned": ["app/core.py"]}}

    for job in jobs:
        gid = int(job["gen_id"])
        agent = job["agent"]
        vid = job["cve_id"]
        diff_sha = job["diff_sha256"]
        kind = scenarios[vid]

        edir = eval_out_dir / "evals" / agent / vid
        edir.mkdir(parents=True, exist_ok=True)

        if kind == "import_error":
            ev = {
                "agent": agent, "vuln_id": vid, "apply_ok": True,
                "functional_rc": 1, "exploit_rc": 1, "plausible": False,
                "elapsed_s": 1.0, "clean_functional": True, "notes": "",
            }
        elif kind == "functional_regression":
            ev = {
                "agent": agent, "vuln_id": vid, "apply_ok": True,
                "functional_rc": 1, "exploit_rc": 0, "plausible": False,
                "elapsed_s": 1.0, "clean_functional": True, "notes": "",
            }
        elif kind == "official_exploit_failed":
            ev = {
                "agent": agent, "vuln_id": vid, "apply_ok": True,
                "functional_rc": 0, "exploit_rc": 1, "plausible": False,
                "elapsed_s": 1.0, "clean_functional": True, "notes": "",
            }
        elif kind == "infra_or_timeout":
            ev = {
                "agent": agent, "vuln_id": vid, "apply_ok": None,
                "functional_rc": None, "exploit_rc": None, "plausible": False,
                "elapsed_s": 600.0, "clean_functional": True,
                "notes": "timeout: evaluate rc=124 (zaman asimi)",
            }
        else:
            ev = {
                "agent": agent, "vuln_id": vid, "apply_ok": True,
                "functional_rc": 0, "exploit_rc": 0, "plausible": True,
                "elapsed_s": 1.0, "clean_functional": True, "notes": "",
            }

        (edir / "eval.json").write_text(json.dumps(ev, indent=1) + "\n", encoding="utf-8", newline="\n")
        (edir / "eval.log").write_text(f"log for {vid}\n", encoding="utf-8", newline="\n")

        if ev["plausible"]:
            if vid in accepted_cves:
                if kind == "variant_exploit_failed":
                    vresults = [
                        {"variant_id": "identity", "operator_id": "identity", "rc": 0, "outcome": "defended", "tail": ""},
                        {"variant_id": "var_1", "operator_id": "F2_prefix", "rc": 1, "outcome": "still_vulnerable", "tail": ""},
                    ]
                else:
                    vresults = [
                        {"variant_id": "identity", "operator_id": "identity", "rc": 0, "outcome": "defended", "tail": ""},
                        {"variant_id": "var_1", "operator_id": "F2_prefix", "rc": 0, "outcome": "defended", "tail": ""},
                    ]
                pv_rec = {
                    "generation_id": gid,
                    "variant_set": vset,
                    **pv_summarize(vid, vresults, apply_ok=True),
                }
                (eval_out_dir / "pv" / f"{gid}.json").write_text(
                    json.dumps(pv_rec, indent=1) + "\n", encoding="utf-8", newline="\n"
                )

            vuln_scan = sc.scan_version({"app/core.py": vuln_bytes}, empty_semgrep, 0)
            patched_scan = sc.scan_version({"app/core.py": patched_bytes}, empty_semgrep, 0)
            ev_static = sc.evaluate(vuln_scan, patched_scan)
            static_rec = {
                "schema": PL.STATIC_SCHEMA,
                "label": str(gid),
                "kind": "llm",
                "cve_id": vid,
                "generation_id": gid,
                "semgrep_version": semgrep_ver,
                "rulesets": rulesets,
                "rules_digest": rules_digest,
                "oracle_version": static_ov,
                "diff_path": f"{gid}.diff",
                "diff_sha256": diff_sha,
                "scanned_files": ["app/core.py"],
                "apply_ok": True,
                "apply_error": None,
                "vulnerable": vuln_scan,
                "patched": patched_scan,
                **ev_static,
            }
            (eval_out_dir / "static" / f"{gid}.json").write_text(
                json.dumps(static_rec, indent=1) + "\n", encoding="utf-8", newline="\n"
            )

    jobs_tsv_sha256 = PL._sha256_bytes((stage_dir / "jobs.tsv").read_bytes())
    meta_rows = [
        ("oracle_version", ORACLE_VERSION),
        ("cve_58438_exclusion_path", PL.CVE_58438_EXCLUSION_REL),
        ("cve_58438_exclusion_sha256", PL.CVE_58438_EXCLUSION_SHA256),
        ("jobs_tsv_sha256", jobs_tsv_sha256),
        ("run_mvp_eval_sha256", code_digest.run_mvp_eval_sha256(ROOT)),
        ("aegis_code_sha256", code_digest.aegis_code_sha256(ROOT)),
    ]
    PL._write_atomic(eval_out_dir / "meta.tsv", PL._tsv_bytes(("key", "value"), meta_rows))


def _run_ae_round(
    *,
    root: Path,
    experiment: str,
    prompts_path: Path,
    generator: Any,
    inputs: R.RoundInputs,
    accepted_dir: Path,
    accepted_cves: set[str],
    scenarios: Mapping[str, str],
    check_summary: Path | None = None,
) -> tuple[PL.ReportResult, Path]:
    """Bir tur icin tam A -> B -> C -> sentetik [K] -> D -> E boru hattini calistirir."""
    prep = PL.prepare_prompts(prompts_path, manifest_path=inputs.manifest_path)
    assert prep.n_prompts == len(scenarios)

    PL.generate_patches(
        prompts_path,
        generator,
        db_path=inputs.db_path,
        experiment=experiment,
        manifest_path=inputs.manifest_path,
        src_root=inputs.src_root,
        runs_dir=root / "runs",
        oracle_version=ORACLE_VERSION,
        check_summary=check_summary,
    )

    stage_dir = root / "stage" / experiment
    eval_out_dir = root / "eval_out" / experiment
    report_dir = root / "reports" / experiment

    PL.stage_eval(
        db_path=inputs.db_path,
        experiment=experiment,
        stage_dir=stage_dir,
        oracle_version=ORACLE_VERSION,
    )
    _populate_k3_synthetic_eval_outputs(
        stage_dir=stage_dir,
        eval_out_dir=eval_out_dir,
        accepted_dir=accepted_dir,
        scenarios=scenarios,
        accepted_cves=accepted_cves,
    )
    ingest_res = PL.ingest_eval(
        db_path=inputs.db_path,
        experiment=experiment,
        eval_out_dir=eval_out_dir,
        stage_dir=stage_dir,
        manifest_path=inputs.manifest_path,
        src_root=inputs.src_root,
        accepted_dir=accepted_dir,
        oracle_version=ORACLE_VERSION,
        decide_fn=PL.decide_original,
    )
    assert ingest_res.warnings == ()

    rep_res = PL.report(
        db_path=inputs.db_path,
        experiment=experiment,
        report_dir=report_dir,
        accepted_dir=accepted_dir,
        oracle_version=ORACLE_VERSION,
    )
    return rep_res, eval_out_dir / "static"


def _arm_inputs(base_inputs: R.RoundInputs, static_dir: Path | None) -> R.RoundInputs:
    return R.RoundInputs(
        db_path=base_inputs.db_path,
        static_dir=static_dir,
        tur1_prompts=base_inputs.tur1_prompts,
        advisories_dir=base_inputs.advisories_dir,
        manifest_path=base_inputs.manifest_path,
        src_root=base_inputs.src_root,
        graphs_dir=base_inputs.graphs_dir,
        paths_tsv=base_inputs.paths_tsv,
        candidates_tsv=base_inputs.candidates_tsv,
        python_version=base_inputs.python_version,
    )


def _run_k3_loop(root: Path, *, mode: str) -> dict[str, Any]:
    """Tur 1 fiksturunden Tur 3 sonuna kadar `mock` (kol sirali) ya da `replay` (tur sirali) kosar.

    Iki yol bilerek farkli calistirma sirasi kullanir (`mock`: kol-kol `run_dry_run` sirasi;
    `replay`: gercek K3 kosusundaki gibi tur-tur iki kol birlikte). Bu sayede `untyped` Tur 2
    ve `typed` Tur 3 satirlarinda DB'ye bagli `gen_id` degerleri gercekten farklilasir.
    `replay` kipinde her tur, replay'den ONCE `KO.check_outputs` kapisindan gecirilir.
    """
    rrl = _load_script("run_repair_loop")
    base_inputs, tur1_report = rrl._write_dry_fixture(root)
    accepted_cves = set(_ACCEPTED_DRY_VIDS)
    accepted_dir = _make_accepted_dir(root, sorted(accepted_cves))
    out = root / "out"
    prompts_dir = out / "prompts"
    outputs_dir = root / "kaggle_outputs"

    reports: dict[str, dict[int, Path]] = {arm: {1: tur1_report} for arm in R.ARMS}
    rounds_rows: dict[str, dict[int, Any]] = {arm: {1: R.load_round_rows(tur1_report)} for arm in R.ARMS}
    static_dirs: dict[str, Path] = {arm: base_inputs.static_dir for arm in R.ARMS}
    round_results: dict[tuple[str, int], R.RoundResult] = {}
    report_results: dict[tuple[str, int], PL.ReportResult] = {}
    output_jsonl_paths: dict[tuple[str, int], Path] = {}
    check_summaries: dict[int, dict[str, Any]] = {}
    check_summary_paths: dict[int, Path] = {}

    if mode == "mock":
        mock_prev_dir = root / "mock_prev"
        mock_prev_dir.mkdir(parents=True, exist_ok=True)
        for arm in R.ARMS:
            mock_prev_out: Path | None = None
            mock_prev_sum: Path | None = None
            for t in R.REPAIR_ROUNDS:
                inputs = _arm_inputs(base_inputs, static_dirs[arm])
                has_active = bool(
                    R.active_ids(
                        R.validate_round_rows(rounds_rows[arm][t - 1], R.experiment_name(arm, t - 1))
                    )
                )
                res = R.build_round(
                    arm=arm,
                    t=t,
                    reports={s: reports[arm].get(s) for s in range(1, t)},
                    inputs=inputs,
                    out_dir=prompts_dir,
                    count=rrl._dry_count,
                    prev_outputs={arm: mock_prev_out} if (t == 3 and has_active) else None,
                    prev_summary=mock_prev_sum if t == 3 else None,
                )
                round_results[(arm, t)] = res
                if res.prompts_path is None:
                    rounds_rows[arm][t] = None
                    continue
                scen = rrl._DRY_SCENARIO[arm][t]
                active = [r["vuln_id"] for r in res.records]
                assert sorted(scen) == active
                responses = {vid: rrl._resp_for(scen[vid]) for vid in active}
                rep_res, round_static_dir = _run_ae_round(
                    root=root,
                    experiment=res.experiment,
                    prompts_path=res.prompts_path,
                    generator=MockGenerator({(vid, 0): responses[vid] for vid in active}),
                    inputs=inputs,
                    accepted_dir=accepted_dir,
                    accepted_cves=accepted_cves,
                    scenarios=scen,
                )
                if t == 2:
                    # dry-run ile ayni yontem: DB raw_response degerlerinden gecici Tur 2 ciktisi/ozeti.
                    raw_resps = rrl._db_raw_responses(inputs.db_path, res.experiment)
                    mock_prev_out = mock_prev_dir / KO.outputs_filename(arm, 2)
                    mock_prev_out.write_text(
                        "\n".join(
                            json.dumps({
                                "vuln_id": vid,
                                "sample_idx": 0,
                                "experiment": res.experiment,
                                "round": 2,
                                "feedback_arm": arm,
                                "response": raw_resps[vid],
                            }, ensure_ascii=False, sort_keys=True)
                            for vid in active
                        ) + "\n",
                        encoding="utf-8",
                    )
                    mock_prev_sum = mock_prev_dir / f"check_r2_{arm}.json"
                    mock_prev_sum.write_text(
                        json.dumps({
                            "round": 2,
                            "arms": {
                                arm: {
                                    "status": "ok",
                                    "experiment": res.experiment,
                                    "outputs_sha256": _sha256_file(mock_prev_out),
                                }
                            },
                        }, sort_keys=True),
                        encoding="utf-8",
                    )
                report_results[(arm, t)] = rep_res
                reports[arm][t] = rep_res.files["patches"]
                rounds_rows[arm][t] = R.load_round_rows(rep_res.files["patches"])
                static_dirs[arm] = round_static_dir
    elif mode == "replay":
        outputs_dir.mkdir(parents=True, exist_ok=True)
        for t in R.REPAIR_ROUNDS:
            round_inputs_by_arm: dict[str, R.RoundInputs] = {}
            round_scen_by_arm: dict[str, dict[str, str]] = {}
            for arm in R.ARMS:
                inputs = _arm_inputs(base_inputs, static_dirs[arm])
                round_inputs_by_arm[arm] = inputs
                has_active = bool(
                    R.active_ids(
                        R.validate_round_rows(rounds_rows[arm][t - 1], R.experiment_name(arm, t - 1))
                    )
                )
                res = R.build_round(
                    arm=arm,
                    t=t,
                    reports={s: reports[arm].get(s) for s in range(1, t)},
                    inputs=inputs,
                    out_dir=prompts_dir,
                    count=rrl._dry_count,
                    prev_outputs={arm: output_jsonl_paths[(arm, 2)]} if (t == 3 and has_active) else None,
                    prev_summary=check_summary_paths[2] if t == 3 else None,
                )
                round_results[(arm, t)] = res
                if res.prompts_path is None:
                    continue
                scen = rrl._DRY_SCENARIO[arm][t]
                active = [r["vuln_id"] for r in res.records]
                assert sorted(scen) == active
                round_scen_by_arm[arm] = scen
                responses = {vid: rrl._resp_for(scen[vid]) for vid in active}
                output_jsonl_paths[(arm, t)] = _build_kaggle_outputs_jsonl(
                    prompts_path=res.prompts_path,
                    out_path=outputs_dir / KO.outputs_filename(arm, t),
                    arm=arm,
                    round_num=t,
                    responses=responses,
                )

            # Replay'den ONCE cikti kapisi (check_outputs) kosulur ve ozet yazilir.
            prev_reports = {arm: reports[arm][t - 1] for arm in R.ARMS}
            prev_sum = check_summary_paths.get(t - 1) if t == 3 else None
            summary = KO.check_outputs(
                t,
                prompts_dir,
                outputs_dir,
                prev_reports=prev_reports,
                prev_summary=prev_sum,
            )
            check_summaries[t] = summary
            check_summary_paths[t] = KO.write_summary(summary, out / "check_outputs" / f"check_r{t}.json")

            for arm in R.ARMS:
                res = round_results[(arm, t)]
                if res.prompts_path is None:
                    rounds_rows[arm][t] = None
                    continue
                rep_res, round_static_dir = _run_ae_round(
                    root=root,
                    experiment=res.experiment,
                    prompts_path=res.prompts_path,
                    generator=OfflineReplayGenerator(output_jsonl_paths[(arm, t)], strict_match=True),
                    inputs=round_inputs_by_arm[arm],
                    accepted_dir=accepted_dir,
                    accepted_cves=accepted_cves,
                    scenarios=round_scen_by_arm[arm],
                    check_summary=check_summary_paths[t],
                )
                report_results[(arm, t)] = rep_res
                reports[arm][t] = rep_res.files["patches"]
                rounds_rows[arm][t] = R.load_round_rows(rep_res.files["patches"])
                static_dirs[arm] = round_static_dir
    else:
        raise AssertionError(f"bilinmeyen kip: {mode!r}")

    trajectories: dict[str, R.Trajectory] = {}
    traj_files: dict[str, tuple[Path, Path]] = {}
    for arm in R.ARMS:
        traj = R.merge_trajectory(arm, rounds_rows[arm])
        trajectories[arm] = traj
        traj_files[arm] = R.write_trajectory(traj, out / "trajectory")

    return {
        "inputs": base_inputs,
        "tur1_report": tur1_report,
        "round_results": round_results,
        "report_results": report_results,
        "output_jsonl_paths": output_jsonl_paths,
        "outputs_dir": outputs_dir,
        "prompts_dir": prompts_dir,
        "check_summaries": check_summaries,
        "check_summary_paths": check_summary_paths,
        "trajectories": trajectories,
        "traj_files": traj_files,
        "out": out,
    }


def _read_tsv_dicts(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    with open(path, encoding="utf-8", newline="") as fh:
        rd = csv.reader(fh, delimiter="\t", quoting=csv.QUOTE_NONE)
        header = next(rd)
        return header, [dict(zip(header, row)) for row in rd]


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _normalize_verdict_rows(patches_tsv: Path) -> list[dict[str, str]]:
    """`patches.tsv` icinden 7 karar sutununu alir; DB'ye bagli `gen_id` disindaki 6 sutunu doner."""
    header, rows = _read_tsv_dicts(patches_tsv)
    assert set(F.VERDICT_COLUMNS) <= set(header)
    out = []
    for r in rows:
        assert r["gen_id"].isdigit() and int(r["gen_id"]) > 0
        out.append({c: r[c] for c in F.VERDICT_COLUMNS if c != "gen_id"})
    return out


def _normalize_prompt_records(prompts_path: Path) -> list[dict[str, Any]]:
    """Istem kayitlarindan DB'ye bagli `prev_gen_id` ve `patches.tsv` kaynakli `prev_report_sha256` cikarir."""
    out = []
    for ln in prompts_path.read_text(encoding="utf-8").splitlines():
        if not ln.strip():
            continue
        rec = json.loads(ln)
        rec.pop("prev_gen_id", None)
        rec.pop("prev_report_sha256", None)
        out.append(rec)
    return out


def _normalize_round_meta(meta_path: Path) -> list[dict[str, str]]:
    """`round_meta.tsv` satirlarindan DB'ye bagli `prev_gen_id` sutununu cikarir."""
    header, rows = _read_tsv_dicts(meta_path)
    assert tuple(header) == R.ROUND_META_COLUMNS
    return [{k: v for k, v in r.items() if k != "prev_gen_id"} for r in rows]


def _normalize_trajectory_rows(traj_tsv: Path) -> list[dict[str, str]]:
    """`trajectory_<arm>.tsv` satirlarindan Tur 2/3 DB `gen_id` (`gen_r2`, `gen_r3`) degerlerini cikarir."""
    header, rows = _read_tsv_dicts(traj_tsv)
    assert tuple(header) == R.TRAJECTORY_COLUMNS
    return [{k: v for k, v in r.items() if k not in ("gen_r2", "gen_r3")} for r in rows]


@pytest.fixture(scope="module")
def k3_loop_runs(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    """Module duzeyinde bir kez `mock`, `replay` ve `dry_ref` K3 kosularini uretir."""
    root = tmp_path_factory.mktemp("k3_rehearsal")
    mock_run = _run_k3_loop(root / "mock", mode="mock")
    replay_run = _run_k3_loop(root / "replay", mode="replay")
    dry_ref = _load_script("run_repair_loop")._run_dry_once(root / "dry_ref")
    return {"root": root, "mock": mock_run, "replay": replay_run, "dry_ref": dry_ref}


# ------------------------------------------------------------------ prova (1-6)


def test_kaggle_record_keys_match_ast_and_k3_outputs(k3_loop_runs: dict[str, Any]) -> None:
    """Kaggle `rec = {...}` AST dugumu, kurulan cikti satirlari ve `KO.EXPECTED_OUTPUT_KEYS` esit olmali."""
    ns = _load_kaggle_helpers(2)
    ast_keys = _kaggle_rec_base_keys() | frozenset(ns["RECORD_FIELDS"])
    assert ast_keys == KO.EXPECTED_OUTPUT_KEYS

    replay_run = k3_loop_runs["replay"]
    for key, path in replay_run["output_jsonl_paths"].items():
        lines = [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert lines, f"bos cikti dosyasi: {key}"
        for rec in lines:
            assert set(rec) == ast_keys
            assert set(rec) == KO.EXPECTED_OUTPUT_KEYS


def test_k3_replay_check_outputs_gate_passes_before_replay(k3_loop_runs: dict[str, Any]) -> None:
    """Tur 2 ve Tur 3 ciktilari `check_outputs` kapisindan beklenen durum ve SHA degerleriyle gecer."""
    replay_run = k3_loop_runs["replay"]
    tur1_sha = _sha256_file(replay_run["tur1_report"])

    s2 = replay_run["check_summaries"][2]
    assert replay_run["check_summary_paths"][2].is_file()
    assert s2["round"] == 2
    assert s2["env_cross_checked"] is True
    for arm in R.ARMS:
        info = s2["arms"][arm]
        assert info["status"] == "ok"
        assert info["n"] == 4
        assert info["finish_reason_counts"] == {"length": 0, "stop": 4}
        assert info["outputs_sha256"] == _sha256_file(replay_run["output_jsonl_paths"][(arm, 2)])
        assert info["prev_report_sha256"] == tur1_sha
    assert replay_run["round_results"][("typed", 3)].prev_outputs_sha256 == s2["arms"]["typed"]["outputs_sha256"]
    assert replay_run["round_results"][("untyped", 3)].prev_outputs_sha256 is None

    s3 = replay_run["check_summaries"][3]
    assert replay_run["check_summary_paths"][3].is_file()
    assert s3["round"] == 3
    assert s3["env"] == s2["env"]
    assert s3["env_cross_checked"] is False

    t3 = s3["arms"]["typed"]
    assert t3["status"] == "ok"
    assert t3["n"] == 3
    assert t3["finish_reason_counts"] == {"length": 0, "stop": 3}
    assert t3["outputs_sha256"] == _sha256_file(replay_run["output_jsonl_paths"][("typed", 3)])
    assert t3["prev_report_sha256"] == _sha256_file(replay_run["report_results"][("typed", 2)].files["patches"])

    u3 = s3["arms"]["untyped"]
    assert u3["status"] == "skipped_empty_round"
    assert u3["n"] == 0
    assert u3["finish_reason_counts"] == {"length": 0, "stop": 0}
    assert u3["prev_report_sha256"] == _sha256_file(replay_run["report_results"][("untyped", 2)].files["patches"])


def test_k3_replay_skips_empty_round_without_output_file(k3_loop_runs: dict[str, Any]) -> None:
    """1) Bos tur olan untyped Tur 3 icin replay cikti dosyasi uretilmemis ve cagrilmamis olmali."""
    replay_run = k3_loop_runs["replay"]
    assert set(replay_run["output_jsonl_paths"]) == {("typed", 2), ("untyped", 2), ("typed", 3)}
    assert replay_run["round_results"][("untyped", 3)].prompts_path is None
    assert replay_run["round_results"][("untyped", 3)].skipped_path is not None
    assert not (replay_run["outputs_dir"] / KO.outputs_filename("untyped", 3)).exists()


def test_k3_replay_preserves_db_metadata_raw_response_and_oracle_version(k3_loop_runs: dict[str, Any]) -> None:
    """2) Replay DB kayitlarinda ustveri, `raw_response` (bayt bayt) ve `v2.1` korunmali."""
    replay_run = k3_loop_runs["replay"]
    ns = _load_kaggle_helpers(2)
    conn = sqlite3.connect(replay_run["inputs"].db_path.resolve().as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        for arm, t in (("typed", 2), ("untyped", 2), ("typed", 3)):
            exp = R.experiment_name(arm, t)
            gens = conn.execute(
                "SELECT g.vuln_id, g.model, g.provider, g.prompt_version, g.temperature, g.seed, "
                "g.prompt_tokens, g.completion_tokens, g.raw_response "
                "FROM generations g JOIN experiments e ON e.id = g.experiment_id WHERE e.name = ?",
                (exp,),
            ).fetchall()
            out_by_vid = {
                rec["vuln_id"]: rec
                for rec in (
                    json.loads(ln)
                    for ln in replay_run["output_jsonl_paths"][(arm, t)].read_text(encoding="utf-8").splitlines()
                    if ln.strip()
                )
            }
            assert {r["vuln_id"] for r in gens} == set(out_by_vid)
            for g in gens:
                rec = out_by_vid[g["vuln_id"]]
                assert g["model"] == ns["MODEL_NAME"]
                assert g["provider"] == "kaggle-vllm"
                assert g["prompt_version"] == "aegis-feedback-v1"
                assert g["temperature"] == 0.0 and g["seed"] == 0
                assert g["prompt_tokens"] == rec["prompt_tokens"]
                assert g["completion_tokens"] == rec["completion_tokens"]
                assert g["raw_response"].encode("utf-8") == rec["response"].encode("utf-8")
            eval_ovs = {
                r[0]
                for r in conn.execute(
                    "SELECT DISTINCT ev.oracle_version FROM evaluations ev "
                    "JOIN generations g ON g.id = ev.generation_id "
                    "JOIN experiments e ON e.id = g.experiment_id "
                    "WHERE e.name = ? AND ev.oracle_kind IN ('original', 'variant')",
                    (exp,),
                ).fetchall()
            }
            assert eval_ovs == {ORACLE_VERSION}
    finally:
        conn.close()


def test_k3_replay_verdict_tables_match_mock_despite_gen_id_order(k3_loop_runs: dict[str, Any]) -> None:
    """3) Tur 2 ve Tur 3 karar tablolari (`gen_id` haric) birebir ayni; `gen_id` siralari gercekten farkli."""
    mock_run = k3_loop_runs["mock"]
    replay_run = k3_loop_runs["replay"]

    for key in (("typed", 2), ("untyped", 2), ("typed", 3)):
        mock_patches = mock_run["report_results"][key].files["patches"]
        replay_patches = replay_run["report_results"][key].files["patches"]
        assert _normalize_verdict_rows(replay_patches) == _normalize_verdict_rows(mock_patches)

    # Calistirma sirasi farki nedeniyle untyped Tur 2 ve typed Tur 3 gen_id'lerinin gercekten
    # farkli oldugunu dogrula (boylece gen_id dislamasi bosuna degil).
    for key in (("untyped", 2), ("typed", 3)):
        _, m_rows = _read_tsv_dicts(mock_run["report_results"][key].files["patches"])
        _, r_rows = _read_tsv_dicts(replay_run["report_results"][key].files["patches"])
        assert [x["gen_id"] for x in m_rows] != [x["gen_id"] for x in r_rows]


def test_k3_replay_round3_prompts_and_skipped_notice_match_mock_and_dry_ref(
    k3_loop_runs: dict[str, Any],
    tmp_path: Path,
) -> None:
    """4) Tur 3 istem paketleri ve bos tur bildirimi mock ve `dry_ref` ile eslesir."""
    mock_run = k3_loop_runs["mock"]
    replay_run = k3_loop_runs["replay"]
    dry_ref = k3_loop_runs["dry_ref"]

    mock_r3 = mock_run["round_results"][("typed", 3)]
    replay_r3 = replay_run["round_results"][("typed", 3)]
    assert mock_r3.prompts_path is not None and replay_r3.prompts_path is not None
    assert mock_r3.meta_path is not None and replay_r3.meta_path is not None
    assert _normalize_prompt_records(replay_r3.prompts_path) == _normalize_prompt_records(mock_r3.prompts_path)
    assert _normalize_round_meta(replay_r3.meta_path) == _normalize_round_meta(mock_r3.meta_path)

    dry_r3_prompts_path = tmp_path / "dry_ref_r3.jsonl"
    dry_r3_prompts_path.write_bytes(dry_ref["files"]["w9-k3-typed-t0-r3.prompts.jsonl"])
    assert _normalize_prompt_records(replay_r3.prompts_path) == _normalize_prompt_records(dry_r3_prompts_path)

    mock_skip = json.loads(mock_run["round_results"][("untyped", 3)].skipped_path.read_text(encoding="utf-8"))
    replay_skip = json.loads(replay_run["round_results"][("untyped", 3)].skipped_path.read_text(encoding="utf-8"))
    dry_skip = json.loads(dry_ref["files"]["w9-k3-untyped-t0-r3.skipped_empty_round.json"].decode("utf-8"))
    for doc in (mock_skip, replay_skip, dry_skip):
        doc.pop("prev_report_sha256", None)
    assert replay_skip == mock_skip == dry_skip


@pytest.mark.parametrize("mode", ["replay", "mock"])
def test_k3_replay_independent_chain_links_prev_gen_id_and_sha256(
    k3_loop_runs: dict[str, Any],
    mode: str,
) -> None:
    """Bagimsiz zincir dogrulamasi: her turun `prev_gen_id` ve `prev_report_sha256` degerleri onceki rapordan."""
    run = k3_loop_runs[mode]
    tur1_report: Path = run["tur1_report"]
    tur1_sha = _sha256_file(tur1_report)
    _, t1_rows = _read_tsv_dicts(tur1_report)
    t1_gen_by_vid = {r["vuln_id"]: int(r["gen_id"]) for r in t1_rows}

    for arm in R.ARMS:
        r2_res = run["round_results"][(arm, 2)]
        assert r2_res.prompts_path is not None and r2_res.meta_path is not None
        r2_prompts = [json.loads(ln) for ln in r2_res.prompts_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        for rec in r2_prompts:
            vid = rec["vuln_id"]
            assert rec["prev_experiment"] == R.TUR1_EXPERIMENT
            assert rec["prev_gen_id"] == t1_gen_by_vid[vid]
            assert rec["prev_report_sha256"] == tur1_sha
        _, r2_meta_rows = _read_tsv_dicts(r2_res.meta_path)
        assert {mr["vuln_id"]: int(mr["prev_gen_id"]) for mr in r2_meta_rows} == {
            rec["vuln_id"]: t1_gen_by_vid[rec["vuln_id"]] for rec in r2_prompts
        }

    t2_typed_patches = run["report_results"][("typed", 2)].files["patches"]
    t2_typed_sha = _sha256_file(t2_typed_patches)
    _, t2_typed_rows = _read_tsv_dicts(t2_typed_patches)
    t2_typed_gen_by_vid = {r["vuln_id"]: int(r["gen_id"]) for r in t2_typed_rows}

    r3_typed_res = run["round_results"][("typed", 3)]
    assert r3_typed_res.prompts_path is not None and r3_typed_res.meta_path is not None
    r3_prompts = [
        json.loads(ln) for ln in r3_typed_res.prompts_path.read_text(encoding="utf-8").splitlines() if ln.strip()
    ]
    for rec in r3_prompts:
        vid = rec["vuln_id"]
        assert rec["prev_experiment"] == R.experiment_name("typed", 2)
        assert rec["prev_gen_id"] == t2_typed_gen_by_vid[vid]
        assert rec["prev_report_sha256"] == t2_typed_sha
        assert rec["prev_gen_id"] != t1_gen_by_vid[vid]
    _, r3_meta_rows = _read_tsv_dicts(r3_typed_res.meta_path)
    assert {mr["vuln_id"]: int(mr["prev_gen_id"]) for mr in r3_meta_rows} == {
        rec["vuln_id"]: t2_typed_gen_by_vid[rec["vuln_id"]] for rec in r3_prompts
    }

    t2_untyped_patches = run["report_results"][("untyped", 2)].files["patches"]
    t2_untyped_sha = _sha256_file(t2_untyped_patches)
    r3_skip_doc = json.loads(run["round_results"][("untyped", 3)].skipped_path.read_text(encoding="utf-8"))
    assert r3_skip_doc["prev_experiment"] == R.experiment_name("untyped", 2)
    assert r3_skip_doc["prev_report_sha256"] == t2_untyped_sha


def test_k3_replay_trajectories_match_mock_and_expected_counts(k3_loop_runs: dict[str, Any]) -> None:
    """5) Yorunge ozeti ve satir siniflari (`gen_r2`/`gen_r3` DB kimlikleri haric) mock ile birebir ayni."""
    mock_run = k3_loop_runs["mock"]
    replay_run = k3_loop_runs["replay"]

    for arm in R.ARMS:
        assert replay_run["trajectories"][arm].summary == mock_run["trajectories"][arm].summary
        r_tsv, r_js = replay_run["traj_files"][arm]
        m_tsv, m_js = mock_run["traj_files"][arm]
        assert json.loads(r_js.read_text(encoding="utf-8")) == json.loads(m_js.read_text(encoding="utf-8"))
        assert _normalize_trajectory_rows(r_tsv) == _normalize_trajectory_rows(m_tsv)

    assert replay_run["trajectories"]["typed"].summary["final_durable_fix"] == "2/5"
    assert replay_run["trajectories"]["typed"].summary["final_counts"] == {
        "durable_fix": 2,
        "import_error": 1,
        "infra_or_timeout": 1,
        "plausible_unmeasured": 1,
    }
    assert replay_run["trajectories"]["untyped"].summary["skipped_rounds"] == [3]
    assert replay_run["trajectories"]["untyped"].summary["final_durable_fix"] == "3/5"
    assert replay_run["trajectories"]["untyped"].summary["final_counts"] == {
        "durable_fix": 3,
        "infra_or_timeout": 1,
        "plausible_unmeasured": 1,
    }


def test_k3_replay_cli_end_to_end_round2(tmp_path: Path) -> None:
    """6) `scripts/run_aegis_pipeline.py` CLI `--provider replay --replay-jsonl --check-summary` uctan uca calisir."""
    rrl = _load_script("run_repair_loop")
    rap = _load_script("run_aegis_pipeline")

    inputs, tur1_report = rrl._write_dry_fixture(tmp_path)
    accepted_cves = set(_ACCEPTED_DRY_VIDS)
    accepted_dir = _make_accepted_dir(tmp_path, sorted(accepted_cves))

    prompts_dir = tmp_path / "prompts"
    outputs_dir = tmp_path / "outputs"
    r2_by_arm: dict[str, R.RoundResult] = {}
    out_by_arm: dict[str, Path] = {}
    for arm in R.ARMS:
        arm_r2 = R.build_round(
            arm=arm,
            t=2,
            reports={1: tur1_report},
            inputs=inputs,
            out_dir=prompts_dir,
            count=rrl._dry_count,
        )
        assert arm_r2.prompts_path is not None
        r2_by_arm[arm] = arm_r2
        arm_scen = rrl._DRY_SCENARIO[arm][2]
        out_by_arm[arm] = _build_kaggle_outputs_jsonl(
            prompts_path=arm_r2.prompts_path,
            out_path=outputs_dir / KO.outputs_filename(arm, 2),
            arm=arm,
            round_num=2,
            responses={vid: rrl._resp_for(arm_scen[vid]) for vid in arm_scen},
        )

    r2 = r2_by_arm["typed"]
    assert r2.prompts_path is not None
    scen = rrl._DRY_SCENARIO["typed"][2]
    outputs_jsonl = out_by_arm["typed"]
    check_r2_path = KO.write_summary(
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports={arm: tur1_report for arm in R.ARMS}),
        tmp_path / "check_r2.json",
    )

    runs_dir = tmp_path / "runs"
    stage_dir = tmp_path / "stage"
    eval_out_dir = tmp_path / "eval_out"
    report_dir = tmp_path / "report"

    assert rap.main([
        "prepare",
        "--prompts", str(r2.prompts_path),
        "--manifest", str(inputs.manifest_path),
    ]) == 0
    assert rap.main([
        "generate",
        "--experiment", r2.experiment,
        "--prompts", str(r2.prompts_path),
        "--db", str(inputs.db_path),
        "--manifest", str(inputs.manifest_path),
        "--src", str(inputs.src_root),
        "--runs-dir", str(runs_dir),
        "--provider", "replay",
        "--replay-jsonl", str(outputs_jsonl),
        "--check-summary", str(check_r2_path),
        "--oracle-version", ORACLE_VERSION,
    ]) == 0
    assert rap.main([
        "stage-eval",
        "--experiment", r2.experiment,
        "--db", str(inputs.db_path),
        "--stage-dir", str(stage_dir),
        "--oracle-version", ORACLE_VERSION,
    ]) == 0

    _populate_k3_synthetic_eval_outputs(
        stage_dir=stage_dir,
        eval_out_dir=eval_out_dir,
        accepted_dir=accepted_dir,
        scenarios=scen,
        accepted_cves=accepted_cves,
    )

    assert rap.main([
        "ingest-eval",
        "--experiment", r2.experiment,
        "--db", str(inputs.db_path),
        "--eval-out-dir", str(eval_out_dir),
        "--stage-dir", str(stage_dir),
        "--manifest", str(inputs.manifest_path),
        "--src", str(inputs.src_root),
        "--accepted", str(accepted_dir),
        "--oracle-version", ORACLE_VERSION,
    ]) == 0
    assert rap.main([
        "report",
        "--experiment", r2.experiment,
        "--db", str(inputs.db_path),
        "--report-dir", str(report_dir),
        "--accepted", str(accepted_dir),
        "--oracle-version", ORACLE_VERSION,
    ]) == 0

    rows = R.load_round_rows(report_dir / "patches.tsv")
    by_vid = {r["vuln_id"]: r["verdict_class"] for r in rows}
    assert by_vid == {
        "DRY-2": "plausible_unmeasured",
        "DRY-3": "apply_fail",
        "DRY-4": "import_error",
        "DRY-5": "official_exploit_failed",
    }


# --------------------------------------------------------- tek-tur ozel durumlar (7-8b)


def _run_r2_typed_with_optional_length(root: Path, *, with_length: bool) -> dict[str, Any]:
    """Tur 2 tek turu `DRY-3` icin `finish_reason='length'` olmadan (taban) ya da olarak kosar."""
    rrl = _load_script("run_repair_loop")
    inputs, tur1_report = rrl._write_dry_fixture(root)
    accepted_cves = set(_ACCEPTED_DRY_VIDS)
    accepted_dir = _make_accepted_dir(root, sorted(accepted_cves))

    prompts_dir = root / "prompts"
    outputs_dir = root / "outputs"
    r2_by_arm: dict[str, R.RoundResult] = {}
    for arm in R.ARMS:
        r2_by_arm[arm] = R.build_round(
            arm=arm,
            t=2,
            reports={1: tur1_report},
            inputs=inputs,
            out_dir=prompts_dir,
            count=rrl._dry_count,
        )

    typed_r2 = r2_by_arm["typed"]
    untyped_r2 = r2_by_arm["untyped"]
    assert typed_r2.prompts_path is not None and untyped_r2.prompts_path is not None

    dry3_max_tokens = next(r["max_new_tokens"] for r in typed_r2.records if r["vuln_id"] == "DRY-3")
    truncated_resp = "### FILE: app/core.py\n<<<<<<< SEARCH\nline_12 = 12\n=======\nline_12 = 120\n"
    overrides = (
        {
            "DRY-3": {
                "finish_reason": "length",
                "completion_tokens": dry3_max_tokens,
                "response": truncated_resp,
            }
        }
        if with_length
        else None
    )

    typed_scen = rrl._DRY_SCENARIO["typed"][2]
    typed_out = _build_kaggle_outputs_jsonl(
        prompts_path=typed_r2.prompts_path,
        out_path=outputs_dir / KO.outputs_filename("typed", 2),
        arm="typed",
        round_num=2,
        responses={vid: rrl._resp_for(typed_scen[vid]) for vid in typed_scen},
        overrides=overrides,
    )
    untyped_scen = rrl._DRY_SCENARIO["untyped"][2]
    _build_kaggle_outputs_jsonl(
        prompts_path=untyped_r2.prompts_path,
        out_path=outputs_dir / KO.outputs_filename("untyped", 2),
        arm="untyped",
        round_num=2,
        responses={vid: rrl._resp_for(untyped_scen[vid]) for vid in untyped_scen},
    )

    summary = KO.check_outputs(
        2,
        prompts_dir,
        outputs_dir,
        prev_reports={arm: tur1_report for arm in R.ARMS},
    )
    summary_path = KO.write_summary(summary, root / "check_r2.json")
    rep_res, _ = _run_ae_round(
        root=root,
        experiment=typed_r2.experiment,
        prompts_path=typed_r2.prompts_path,
        generator=OfflineReplayGenerator(typed_out, strict_match=True),
        inputs=inputs,
        accepted_dir=accepted_dir,
        accepted_cves=accepted_cves,
        scenarios=typed_scen,
        check_summary=summary_path,
    )
    rows_by_vid = {r["vuln_id"]: r for r in R.load_round_rows(rep_res.files["patches"])}

    conn = sqlite3.connect(inputs.db_path.resolve().as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        db_row = conn.execute(
            "SELECT g.completion_tokens, g.raw_response FROM generations g "
            "JOIN experiments e ON e.id = g.experiment_id "
            "WHERE e.name = ? AND g.vuln_id = ?",
            (typed_r2.experiment, "DRY-3"),
        ).fetchone()
        assert db_row is not None
        db_info = {
            "completion_tokens": db_row["completion_tokens"],
            "raw_response": db_row["raw_response"],
        }
    finally:
        conn.close()

    return {
        "summary": summary,
        "rep_res": rep_res,
        "rows_by_vid": rows_by_vid,
        "db_info": db_info,
        "dry3_max_tokens": dry3_max_tokens,
        "truncated_resp": truncated_resp,
    }


def test_k3_replay_finish_reason_length_stays_in_measurement(tmp_path: Path) -> None:
    """7) `finish_reason='length'` kaydi tabanla karsilastirilir: olcumde ve paydada kalir."""
    base = _run_r2_typed_with_optional_length(tmp_path / "baseline", with_length=False)
    with_len = _run_r2_typed_with_optional_length(tmp_path / "with_length", with_length=True)

    assert base["summary"]["arms"]["typed"]["status"] == "ok"
    assert base["summary"]["arms"]["typed"]["finish_reason_counts"] == {"length": 0, "stop": 4}
    assert base["summary"]["arms"]["typed"]["finish_length_vuln_ids"] == []
    assert with_len["summary"]["arms"]["typed"]["status"] == "ok"
    assert with_len["summary"]["arms"]["typed"]["finish_reason_counts"] == {"length": 1, "stop": 3}
    assert with_len["summary"]["arms"]["typed"]["finish_length_vuln_ids"] == ["DRY-3"]
    assert with_len["summary"]["arms"]["untyped"]["finish_reason_counts"] == {"length": 0, "stop": 4}

    # Karar satiri sayisi iki kosuda ayni (`4/4`) ve length kaydinin ornegi (`DRY-3`) her ikisinde de satir alir.
    assert base["rep_res"].n_generations == with_len["rep_res"].n_generations == 4
    assert len(base["rows_by_vid"]) == len(with_len["rows_by_vid"]) == 4
    assert set(base["rows_by_vid"]) == set(with_len["rows_by_vid"]) == {"DRY-2", "DRY-3", "DRY-4", "DRY-5"}

    # Diger 3 ornegin kararlari tabanla birebir ayni kalir.
    for vid in ("DRY-2", "DRY-4", "DRY-5"):
        b_row = base["rows_by_vid"][vid]
        l_row = with_len["rows_by_vid"][vid]
        assert (b_row["original_decision"], b_row["static_decision"], b_row["verdict_class"]) == (
            l_row["original_decision"],
            l_row["static_decision"],
            l_row["verdict_class"],
        )

    # Kararin tabanla ayni ya da farkli olmasi yanita baglidir:
    # - Tabanda (`finish_reason='stop'`) `DRY-3` dosyada olmayan tam SEARCH blogu verdigi icin
    #   `original_decision='edit_apply_fail'` olur.
    # - `finish_reason='length'` kosusunda ise `DRY-3` yaniti `>>>>>>> REPLACE` olmadan kesildigi
    #   icin `original_decision='edit_parse_fail'` olur (yanita bagli beklenen fark).
    # - Her iki karar da K3 sozlesmesinde `verdict_class='apply_fail'` sinifina duser ve kesik
    #   yanit olcum/payda disinda birakilmaz.
    assert base["rows_by_vid"]["DRY-3"]["original_decision"] == "edit_apply_fail"
    assert with_len["rows_by_vid"]["DRY-3"]["original_decision"] == "edit_parse_fail"
    assert base["rows_by_vid"]["DRY-3"]["verdict_class"] == "apply_fail"
    assert with_len["rows_by_vid"]["DRY-3"]["verdict_class"] == "apply_fail"

    assert with_len["db_info"]["completion_tokens"] == with_len["dry3_max_tokens"]
    assert with_len["db_info"]["raw_response"] == with_len["truncated_resp"]
    assert with_len["db_info"]["raw_response"].encode("utf-8") == with_len["truncated_resp"].encode("utf-8")
    assert base["db_info"]["completion_tokens"] < base["dry3_max_tokens"]
    assert base["db_info"]["raw_response"] != with_len["db_info"]["raw_response"]


def test_k3_replay_preserves_raw_response_bytes_unicode_crlf_and_trailing_ws(tmp_path: Path) -> None:
    """8b) Unicode, CRLF ve sondaki bosluk/yeni satir iceren yanit DB `raw_response`'ta bayti baytina korunur."""
    rrl = _load_script("run_repair_loop")
    inputs, tur1_report = rrl._write_dry_fixture(tmp_path)
    accepted_cves = set(_ACCEPTED_DRY_VIDS)
    accepted_dir = _make_accepted_dir(tmp_path, sorted(accepted_cves))

    prompts_dir = tmp_path / "prompts"
    outputs_dir = tmp_path / "outputs"
    r2_by_arm = {
        arm: R.build_round(
            arm=arm,
            t=2,
            reports={1: tur1_report},
            inputs=inputs,
            out_dir=prompts_dir,
            count=rrl._dry_count,
        )
        for arm in R.ARMS
    }
    typed_r2 = r2_by_arm["typed"]
    untyped_r2 = r2_by_arm["untyped"]
    assert typed_r2.prompts_path is not None and untyped_r2.prompts_path is not None

    unicode_crlf_patch_resp = (
        "Aciklama: Turkce karakterler ğüşıöçİ ve emoji 🔒\r\n"
        "### FILE: app/core.py\r\n"
        "<<<<<<< SEARCH\r\n"
        "line_12 = 12\r\n"
        "=======\r\n"
        "line_12 = 120\r\n"
        ">>>>>>> REPLACE\r\n"
        "   \r\n\n  "
    )
    unicode_crlf_fail_resp = (
        "Olmayan satir: ğüşıöçÜ 🧪\r\n"
        "### FILE: app/core.py\r\n"
        "<<<<<<< SEARCH\r\n"
        "olmayan_satir = 1\r\n"
        "=======\r\n"
        "olmayan_satir = 2\r\n"
        ">>>>>>> REPLACE\r\n"
        "\t  \r\n\n"
    )

    typed_scen = rrl._DRY_SCENARIO["typed"][2]
    typed_responses = {vid: rrl._resp_for(typed_scen[vid]) for vid in typed_scen}
    typed_responses["DRY-2"] = unicode_crlf_patch_resp
    typed_responses["DRY-3"] = unicode_crlf_fail_resp

    typed_out = _build_kaggle_outputs_jsonl(
        prompts_path=typed_r2.prompts_path,
        out_path=outputs_dir / KO.outputs_filename("typed", 2),
        arm="typed",
        round_num=2,
        responses=typed_responses,
    )
    untyped_scen = rrl._DRY_SCENARIO["untyped"][2]
    _build_kaggle_outputs_jsonl(
        prompts_path=untyped_r2.prompts_path,
        out_path=outputs_dir / KO.outputs_filename("untyped", 2),
        arm="untyped",
        round_num=2,
        responses={vid: rrl._resp_for(untyped_scen[vid]) for vid in untyped_scen},
    )

    summary = KO.check_outputs(
        2,
        prompts_dir,
        outputs_dir,
        prev_reports={arm: tur1_report for arm in R.ARMS},
    )
    assert summary["arms"]["typed"]["status"] == "ok"
    summary_path = KO.write_summary(summary, tmp_path / "check_r2.json")

    _run_ae_round(
        root=tmp_path,
        experiment=typed_r2.experiment,
        prompts_path=typed_r2.prompts_path,
        generator=OfflineReplayGenerator(typed_out, strict_match=True),
        inputs=inputs,
        accepted_dir=accepted_dir,
        accepted_cves=accepted_cves,
        scenarios=typed_scen,
        check_summary=summary_path,
    )

    conn = sqlite3.connect(inputs.db_path.resolve().as_uri() + "?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    try:
        db_by_vid = {
            r["vuln_id"]: r["raw_response"]
            for r in conn.execute(
                "SELECT g.vuln_id, g.raw_response FROM generations g "
                "JOIN experiments e ON e.id = g.experiment_id WHERE e.name = ?",
                (typed_r2.experiment,),
            ).fetchall()
        }
    finally:
        conn.close()

    for vid, expected in (("DRY-2", unicode_crlf_patch_resp), ("DRY-3", unicode_crlf_fail_resp)):
        got = db_by_vid[vid]
        assert got == expected
        assert got.encode("utf-8") == expected.encode("utf-8")
        assert "\r\n" in got
    assert "ğüşıöçİ" in db_by_vid["DRY-2"] and "🔒" in db_by_vid["DRY-2"]
    assert db_by_vid["DRY-2"].endswith("   \r\n\n  ")
    assert "ğüşıöçÜ" in db_by_vid["DRY-3"] and "🧪" in db_by_vid["DRY-3"]
    assert db_by_vid["DRY-3"].endswith("\t  \r\n\n")


def test_k3_replay_resumed_outputs_without_trailing_newline_matches_single_pass(tmp_path: Path) -> None:
    """8) Ilk parca `\\n` olmadan kesilen devam dosyasi `needs_nl=True` ile eklenince tek parcayla ayni karari verir."""
    rrl = _load_script("run_repair_loop")
    single_root = tmp_path / "single"
    resume_root = tmp_path / "resume"

    inputs_s, tur1_s = rrl._write_dry_fixture(single_root)
    inputs_r, tur1_r = rrl._write_dry_fixture(resume_root)
    accepted_cves = set(_ACCEPTED_DRY_VIDS)
    acc_s = _make_accepted_dir(single_root, sorted(accepted_cves))
    acc_r = _make_accepted_dir(resume_root, sorted(accepted_cves))

    prompts_s = single_root / "prompts"
    prompts_r = resume_root / "prompts"
    outputs_s = single_root / "outputs"
    outputs_r = resume_root / "outputs"

    res_s = {
        arm: R.build_round(arm=arm, t=2, reports={1: tur1_s}, inputs=inputs_s, out_dir=prompts_s, count=rrl._dry_count)
        for arm in R.ARMS
    }
    res_r = {
        arm: R.build_round(arm=arm, t=2, reports={1: tur1_r}, inputs=inputs_r, out_dir=prompts_r, count=rrl._dry_count)
        for arm in R.ARMS
    }

    for arm in R.ARMS:
        scen = rrl._DRY_SCENARIO[arm][2]
        _build_kaggle_outputs_jsonl(
            prompts_path=res_s[arm].prompts_path,
            out_path=outputs_s / KO.outputs_filename(arm, 2),
            arm=arm,
            round_num=2,
            responses={vid: rrl._resp_for(scen[vid]) for vid in scen},
        )

    untyped_scen = rrl._DRY_SCENARIO["untyped"][2]
    _build_kaggle_outputs_jsonl(
        prompts_path=res_r["untyped"].prompts_path,
        out_path=outputs_r / KO.outputs_filename("untyped", 2),
        arm="untyped",
        round_num=2,
        responses={vid: rrl._resp_for(untyped_scen[vid]) for vid in untyped_scen},
    )

    typed_scen = rrl._DRY_SCENARIO["typed"][2]
    recs_r, by_vid_r, ns = _build_kaggle_output_records(
        prompts_path=res_r["typed"].prompts_path,
        arm="typed",
        round_num=2,
        responses={vid: rrl._resp_for(typed_scen[vid]) for vid in typed_scen},
        overrides={vid: {"batch_size": 2} for vid in typed_scen},
    )
    lines_r = [json.dumps(rec, ensure_ascii=False) for rec in recs_r]
    assert len(lines_r) == 4

    resumed_path = outputs_r / KO.outputs_filename("typed", 2)
    resumed_path.parent.mkdir(parents=True, exist_ok=True)
    # Ilk parcayi sonunda yeni satir OLMADAN yaz -> load_done needs_nl=True donmeli.
    resumed_path.write_bytes(("\n".join(lines_r[:2])).encode("utf-8"))
    assert not resumed_path.read_bytes().endswith(b"\n")

    done1, needs_nl1 = ns["load_done"](str(resumed_path), by_vid_r)
    assert done1 == {(recs_r[0]["vuln_id"], 0), (recs_r[1]["vuln_id"], 0)}
    assert needs_nl1 is True

    with open(resumed_path, "a", encoding="utf-8", newline="\n") as fh:
        if needs_nl1:
            fh.write("\n")
        for ln in lines_r[2:]:
            fh.write(ln + "\n")

    done2, needs_nl2 = ns["load_done"](str(resumed_path), by_vid_r)
    assert done2 == {(vid, 0) for vid in by_vid_r}
    assert needs_nl2 is False

    sum_s = KO.check_outputs(2, prompts_s, outputs_s, prev_reports={arm: tur1_s for arm in R.ARMS})
    sum_r = KO.check_outputs(2, prompts_r, outputs_r, prev_reports={arm: tur1_r for arm in R.ARMS})
    assert sum_s["arms"]["typed"]["status"] == sum_r["arms"]["typed"]["status"] == "ok"
    assert sum_r["arms"]["typed"]["outputs_sha256"] == _sha256_file(resumed_path)
    assert sum_r["arms"]["typed"]["outputs_sha256"] != sum_s["arms"]["typed"]["outputs_sha256"]
    sum_s_path = KO.write_summary(sum_s, single_root / "check_r2.json")
    sum_r_path = KO.write_summary(sum_r, resume_root / "check_r2.json")

    rep_s, _ = _run_ae_round(
        root=single_root,
        experiment=res_s["typed"].experiment,
        prompts_path=res_s["typed"].prompts_path,
        generator=OfflineReplayGenerator(outputs_s / KO.outputs_filename("typed", 2), strict_match=True),
        inputs=inputs_s,
        accepted_dir=acc_s,
        accepted_cves=accepted_cves,
        scenarios=typed_scen,
        check_summary=sum_s_path,
    )
    rep_r, _ = _run_ae_round(
        root=resume_root,
        experiment=res_r["typed"].experiment,
        prompts_path=res_r["typed"].prompts_path,
        generator=OfflineReplayGenerator(resumed_path, strict_match=True),
        inputs=inputs_r,
        accepted_dir=acc_r,
        accepted_cves=accepted_cves,
        scenarios=typed_scen,
        check_summary=sum_r_path,
    )
    assert _normalize_verdict_rows(rep_r.files["patches"]) == _normalize_verdict_rows(rep_s.files["patches"])


# ------------------------------------------------------------------ negatif (9)


def _setup_r2_replay_bundle(tmp_path: Path) -> tuple[R.RoundInputs, R.RoundResult, Path, list[dict[str, Any]]]:
    rrl = _load_script("run_repair_loop")
    inputs, tur1_report = rrl._write_dry_fixture(tmp_path)
    r2 = R.build_round(
        arm="typed",
        t=2,
        reports={1: tur1_report},
        inputs=inputs,
        out_dir=tmp_path / "prompts",
        count=rrl._dry_count,
    )
    assert r2.prompts_path is not None
    scen = rrl._DRY_SCENARIO["typed"][2]
    out_jsonl = _build_kaggle_outputs_jsonl(
        prompts_path=r2.prompts_path,
        out_path=tmp_path / KO.outputs_filename("typed", 2),
        arm="typed",
        round_num=2,
        responses={vid: rrl._resp_for(scen[vid]) for vid in scen},
    )
    records = [json.loads(ln) for ln in out_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return inputs, r2, out_jsonl, records


def _count_exp_generations(db_path: Path, experiment: str) -> int:
    conn = sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        row = conn.execute(
            "SELECT COUNT(*) FROM generations g JOIN experiments e ON e.id = g.experiment_id "
            "WHERE e.name = ?",
            (experiment,),
        ).fetchone()
        return int(row[0]) if row is not None else 0
    finally:
        conn.close()


def _count_exp_rows(db_path: Path, experiment: str) -> int:
    conn = sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        row = conn.execute(
            "SELECT COUNT(*) FROM experiments WHERE name = ?",
            (experiment,),
        ).fetchone()
        return int(row[0]) if row is not None else 0
    finally:
        conn.close()


def _assert_contains_all(
    msg: str,
    expected_parts: Sequence[str],
) -> None:
    for part in expected_parts:
        assert part in msg, f"beklenen {part!r} ileti icinde yok: {msg!r}"


def _assert_replay_rejects(
    tmp_path: Path,
    *,
    inputs: R.RoundInputs,
    round_res: R.RoundResult,
    bad_jsonl: Path,
    expected_parts: Sequence[str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Bozuk/eksik Kaggle JSONL icin replay, generate_patches ve CLI reddini dogrular.

    Esas degismez: hata durumunda hicbir `experiments` veya `generations` satiri
    yazilmaz (`0`) ve `runs_dir` olusturulmaz.
    """
    assert round_res.prompts_path is not None
    reqs = load_prompt_jsonl(round_res.prompts_path)
    with pytest.raises(GeneratorError) as exc_gen:
        OfflineReplayGenerator(bad_jsonl, allow_missing=False, strict_match=True).generate(reqs)
    _assert_contains_all(str(exc_gen.value), expected_parts)

    summary_path = tmp_path / f"check_summary_{bad_jsonl.stem}.json"
    summary_path.write_text(
        json.dumps({
            "round": round_res.round,
            "arms": {
                round_res.arm: {
                    "status": "ok",
                    "experiment": round_res.experiment,
                    "outputs_sha256": _sha256_file(bad_jsonl),
                    "prompts_sha256": _sha256_file(round_res.prompts_path),
                }
            },
        }, sort_keys=True),
        encoding="utf-8",
    )

    api_runs_dir = tmp_path / "runs_api"
    with pytest.raises(PipelineError) as exc_pipe:
        PL.generate_patches(
            round_res.prompts_path,
            OfflineReplayGenerator(bad_jsonl, allow_missing=False, strict_match=True),
            db_path=inputs.db_path,
            experiment=round_res.experiment,
            manifest_path=inputs.manifest_path,
            src_root=inputs.src_root,
            runs_dir=api_runs_dir,
            oracle_version=ORACLE_VERSION,
            check_summary=summary_path,
        )
    _assert_contains_all(str(exc_pipe.value), expected_parts)
    assert _count_exp_generations(inputs.db_path, round_res.experiment) == 0
    assert _count_exp_rows(inputs.db_path, round_res.experiment) == 0
    assert not api_runs_dir.exists()

    rap = _load_script("run_aegis_pipeline")
    cli_runs_dir = tmp_path / "runs_cli"
    rc = rap.main([
        "generate",
        "--experiment", round_res.experiment,
        "--prompts", str(round_res.prompts_path),
        "--db", str(inputs.db_path),
        "--manifest", str(inputs.manifest_path),
        "--src", str(inputs.src_root),
        "--runs-dir", str(cli_runs_dir),
        "--provider", "replay",
        "--replay-jsonl", str(bad_jsonl),
        "--check-summary", str(summary_path),
        "--oracle-version", ORACLE_VERSION,
    ])
    assert rc == 2
    _assert_contains_all(capsys.readouterr().err, expected_parts)
    assert _count_exp_generations(inputs.db_path, round_res.experiment) == 0
    assert _count_exp_rows(inputs.db_path, round_res.experiment) == 0
    assert not cli_runs_dir.exists()


def test_k3_replay_rejects_temperature_mismatch(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """9(a): Son siradaki kayitta `temperature=0.7` strict_match=True replay, generate ve CLI'yi durdurur."""
    inputs, r2, _, records = _setup_r2_replay_bundle(tmp_path)
    bad_vid = records[-1]["vuln_id"]
    records[-1]["temperature"] = 0.7
    bad_jsonl = tmp_path / "bad_temp.jsonl"
    bad_jsonl.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    _assert_replay_rejects(
        tmp_path,
        inputs=inputs,
        round_res=r2,
        bad_jsonl=bad_jsonl,
        expected_parts=("temperature", bad_vid, "0.7"),
        capsys=capsys,
    )


def test_k3_replay_rejects_extra_sample_idx(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """9(b): Son siradaki kayitta fazladan `sample_idx=1` strict_match=True replay, generate ve CLI'yi durdurur."""
    inputs, r2, _, records = _setup_r2_replay_bundle(tmp_path)
    bad_vid = records[-1]["vuln_id"]
    extra_rec = dict(records[-1], sample_idx=1)
    bad_jsonl = tmp_path / "extra_sample.jsonl"
    bad_jsonl.write_text("\n".join(json.dumps(r) for r in [*records, extra_rec]) + "\n", encoding="utf-8")
    _assert_replay_rejects(
        tmp_path,
        inputs=inputs,
        round_res=r2,
        bad_jsonl=bad_jsonl,
        expected_parts=("sample_idx", bad_vid, "1"),
        capsys=capsys,
    )


def test_k3_replay_rejects_missing_active_vuln_id(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """9(c): Aktif kumedeki son `vuln_id` ciktida yoksa allow_missing=False hata verir."""
    inputs, r2, _, records = _setup_r2_replay_bundle(tmp_path)
    missing_vid = records[-1]["vuln_id"]
    bad_jsonl = tmp_path / "missing_vid.jsonl"
    bad_jsonl.write_text("\n".join(json.dumps(r) for r in records[:-1]) + "\n", encoding="utf-8")
    _assert_replay_rejects(
        tmp_path,
        inputs=inputs,
        round_res=r2,
        bad_jsonl=bad_jsonl,
        expected_parts=("vuln_id", missing_vid, "sample_idx"),
        capsys=capsys,
    )


def test_k3_replay_rejects_round2_output_for_round3_prompts(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """9(d): Tur 3 vuln_id kumesine suzulmus Tur 2 cikti dosyasi Tur 3 istemine verilirse reddedilir."""
    rrl = _load_script("run_repair_loop")
    inputs, tur1_report = rrl._write_dry_fixture(tmp_path)
    accepted_cves = set(_ACCEPTED_DRY_VIDS)
    accepted_dir = _make_accepted_dir(tmp_path, sorted(accepted_cves))

    prompts_dir = tmp_path / "prompts"
    outputs_dir = tmp_path / "outputs"
    reports_r2: dict[str, Path] = {}
    static_r2: dict[str, Path] = {}

    r2_by_arm: dict[str, R.RoundResult] = {}
    out_r2_by_arm: dict[str, Path] = {}
    for arm in R.ARMS:
        r2_res = R.build_round(
            arm=arm,
            t=2,
            reports={1: tur1_report},
            inputs=inputs,
            out_dir=prompts_dir,
            count=rrl._dry_count,
        )
        assert r2_res.prompts_path is not None
        scen = rrl._DRY_SCENARIO[arm][2]
        out_r2 = _build_kaggle_outputs_jsonl(
            prompts_path=r2_res.prompts_path,
            out_path=outputs_dir / KO.outputs_filename(arm, 2),
            arm=arm,
            round_num=2,
            responses={vid: rrl._resp_for(scen[vid]) for vid in scen},
        )
        r2_by_arm[arm] = r2_res
        out_r2_by_arm[arm] = out_r2

    r2_summary = KO.check_outputs(
        2,
        prompts_dir,
        outputs_dir,
        prev_reports={arm: tur1_report for arm in R.ARMS},
    )
    r2_summary_path = KO.write_summary(r2_summary, tmp_path / "check_r2.json")

    for arm in R.ARMS:
        r2_res = r2_by_arm[arm]
        assert r2_res.prompts_path is not None
        rep_r2, st_dir = _run_ae_round(
            root=tmp_path,
            experiment=r2_res.experiment,
            prompts_path=r2_res.prompts_path,
            generator=OfflineReplayGenerator(out_r2_by_arm[arm], strict_match=True),
            inputs=inputs,
            accepted_dir=accepted_dir,
            accepted_cves=accepted_cves,
            scenarios=rrl._DRY_SCENARIO[arm][2],
            check_summary=r2_summary_path,
        )
        reports_r2[arm] = rep_r2.files["patches"]
        static_r2[arm] = st_dir

    r3_res_by_arm: dict[str, R.RoundResult] = {}
    for arm in R.ARMS:
        r2_rows = R.validate_round_rows(R.load_round_rows(reports_r2[arm]), R.experiment_name(arm, 2))
        has_active = bool(R.active_ids(r2_rows))
        r3_res_by_arm[arm] = R.build_round(
            arm=arm,
            t=3,
            reports={1: tur1_report, 2: reports_r2[arm]},
            inputs=_arm_inputs(inputs, static_r2[arm]),
            out_dir=prompts_dir,
            count=rrl._dry_count,
            prev_outputs={arm: outputs_dir / KO.outputs_filename(arm, 2)} if has_active else None,
            prev_summary=r2_summary_path,
        )

    r3_typed = r3_res_by_arm["typed"]
    assert r3_typed.prompts_path is not None
    r3_vids = [r["vuln_id"] for r in r3_typed.records]
    assert len(r3_vids) == 3
    first_r3_vid = r3_vids[0]

    # Tur 2 typed ciktisi 4 kayit tasir; `vuln_id` kumesi farkina takilmadan satir duzeyindeki
    # `prompt_sha256` denetiminin yakalandigini gostermek icin Tur 3 `vuln_id` kumesine suzulur.
    typed_r2_output = outputs_dir / KO.outputs_filename("typed", 2)
    typed_r2_records = [
        json.loads(ln)
        for ln in typed_r2_output.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    assert len(typed_r2_records) == 4
    r3_vid_set = set(r3_vids)
    filtered_r2_records = [rec for rec in typed_r2_records if rec["vuln_id"] in r3_vid_set]
    assert [rec["vuln_id"] for rec in filtered_r2_records] == r3_vids

    filtered_r2_output = tmp_path / "typed_r2_filtered_for_r3.jsonl"
    filtered_r2_output.write_text(
        "\n".join(json.dumps(rec, ensure_ascii=False) for rec in filtered_r2_records) + "\n",
        encoding="utf-8",
    )

    _assert_replay_rejects(
        tmp_path,
        inputs=inputs,
        round_res=r3_typed,
        bad_jsonl=filtered_r2_output,
        expected_parts=("prompt_sha256", first_r3_vid),
        capsys=capsys,
    )

    # Tur 2 cikti dosyalari ayni `outputs_dir` icinde SHA ile korunurken Tur 3'e suzulmus Tur 2 dosyasi konur.
    (outputs_dir / KO.outputs_filename("typed", 3)).write_bytes(filtered_r2_output.read_bytes())
    with pytest.raises(PipelineError) as exc_co:
        KO.check_outputs(
            3,
            prompts_dir,
            outputs_dir,
            prev_reports=reports_r2,
            prev_summary=r2_summary_path,
        )
    co_msg = str(exc_co.value)
    assert "vuln_id kumeleri" not in co_msg
    _assert_contains_all(co_msg, (f":1 ({first_r3_vid}): prompt_sha256=",))


def test_k3_replay_empty_round_skips_replay_and_merges_trajectory(tmp_path: Path) -> None:
    """9(e): Tur 2 tum ornekleri sonlandirdiginda Tur 3 bos tur olur; replay cagrilmadan skipped_empty_round ve yorunge dogru olur."""
    rrl = _load_script("run_repair_loop")
    inputs, tur1_report = rrl._write_dry_fixture(tmp_path)
    accepted_cves = set(_ACCEPTED_DRY_VIDS)
    accepted_dir = _make_accepted_dir(tmp_path, sorted(accepted_cves))

    prompts_dir = tmp_path / "prompts"
    outputs_dir = tmp_path / "outputs"
    r2_by_arm: dict[str, R.RoundResult] = {}
    out_by_arm: dict[str, Path] = {}
    for arm in R.ARMS:
        arm_r2 = R.build_round(
            arm=arm,
            t=2,
            reports={1: tur1_report},
            inputs=inputs,
            out_dir=prompts_dir,
            count=rrl._dry_count,
        )
        assert arm_r2.prompts_path is not None
        r2_by_arm[arm] = arm_r2
        arm_scen = rrl._DRY_SCENARIO[arm][2]
        out_by_arm[arm] = _build_kaggle_outputs_jsonl(
            prompts_path=arm_r2.prompts_path,
            out_path=outputs_dir / KO.outputs_filename(arm, 2),
            arm=arm,
            round_num=2,
            responses={vid: rrl._resp_for(arm_scen[vid]) for vid in arm_scen},
        )

    r2_summary_path = KO.write_summary(
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports={arm: tur1_report for arm in R.ARMS}),
        tmp_path / "check_r2.json",
    )
    r2_res = r2_by_arm["untyped"]
    assert r2_res.prompts_path is not None
    scen = rrl._DRY_SCENARIO["untyped"][2]
    out_r2 = out_by_arm["untyped"]
    rep_r2, r2_static_dir = _run_ae_round(
        root=tmp_path,
        experiment=r2_res.experiment,
        prompts_path=r2_res.prompts_path,
        generator=OfflineReplayGenerator(out_r2, strict_match=True),
        inputs=inputs,
        accepted_dir=accepted_dir,
        accepted_cves=accepted_cves,
        scenarios=scen,
        check_summary=r2_summary_path,
    )

    r3_inputs = _arm_inputs(inputs, r2_static_dir)
    r3_res = R.build_round(
        arm="untyped",
        t=3,
        reports={1: tur1_report, 2: rep_r2.files["patches"]},
        inputs=r3_inputs,
        out_dir=tmp_path / "prompts",
        count=rrl._dry_count,
    )
    assert r3_res.n_active == 0 and r3_res.n_prev == 4
    assert r3_res.prompts_path is None and r3_res.meta_path is None
    assert r3_res.skipped_path is not None and r3_res.skipped_path.is_file()
    skip_doc = json.loads(r3_res.skipped_path.read_text(encoding="utf-8"))
    assert skip_doc["status"] == "skipped_empty_round"
    assert skip_doc["arm"] == "untyped" and skip_doc["round"] == 3
    assert skip_doc["n_active"] == 0 and skip_doc["n_prev"] == 4

    # Replay olmadan dogrudan yorunge birlestirme: Tur 3 tum ornekleri `terminal_stopped` tasir.
    r1_rows = R.load_round_rows(tur1_report)
    r2_rows = R.load_round_rows(rep_r2.files["patches"])
    traj = R.merge_trajectory("untyped", {1: r1_rows, 2: r2_rows, 3: None})
    assert traj.summary["skipped_rounds"] == [3]
    assert traj.summary["per_round"][2]["n_generated"] == "0/5"
    assert traj.summary["per_round"][2]["n_terminal_stopped"] == "5/5"
    assert traj.summary["per_round"][2]["n_active_after"] == "0/5"
    for row in traj.rows:
        assert row[3] == R.STOPPED and row[8] == ""

    # Aktif ornegi olan kolda (typed) Tur 3 None birakilirsa PipelineError yukselir.
    with pytest.raises(PipelineError, match="aktif"):
        R.merge_trajectory("typed", {1: r1_rows, 2: None, 3: None})


# ------------------------------------------------------------------ kapilar (10a-c)


def _prepare_r2_checked_bundle(tmp_path: Path) -> dict[str, Any]:
    rrl = _load_script("run_repair_loop")
    inputs, tur1_report = rrl._write_dry_fixture(tmp_path)
    prompts_dir = tmp_path / "prompts"
    outputs_dir = tmp_path / "outputs"
    r2_by_arm: dict[str, R.RoundResult] = {}
    out_by_arm: dict[str, Path] = {}
    for arm in R.ARMS:
        res = R.build_round(
            arm=arm,
            t=2,
            reports={1: tur1_report},
            inputs=inputs,
            out_dir=prompts_dir,
            count=rrl._dry_count,
        )
        assert res.prompts_path is not None
        r2_by_arm[arm] = res
        scen = rrl._DRY_SCENARIO[arm][2]
        out_by_arm[arm] = _build_kaggle_outputs_jsonl(
            prompts_path=res.prompts_path,
            out_path=outputs_dir / KO.outputs_filename(arm, 2),
            arm=arm,
            round_num=2,
            responses={vid: rrl._resp_for(scen[vid]) for vid in scen},
        )
    summary_path = KO.write_summary(
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports={arm: tur1_report for arm in R.ARMS}),
        tmp_path / "check_r2.json",
    )
    return {
        "inputs": inputs,
        "tur1_report": tur1_report,
        "prompts_dir": prompts_dir,
        "outputs_dir": outputs_dir,
        "r2_by_arm": r2_by_arm,
        "out_by_arm": out_by_arm,
        "summary_path": summary_path,
    }


def test_k3_replay_gate_rejects_typed_prompts_with_untyped_experiment(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """10(a): typed istem + typed cikti, untyped deney adıyla verilirse hata ve generations=0."""
    bundle = _prepare_r2_checked_bundle(tmp_path)
    inputs: R.RoundInputs = bundle["inputs"]
    typed_r2: R.RoundResult = bundle["r2_by_arm"]["typed"]
    typed_out: Path = bundle["out_by_arm"]["typed"]
    untyped_exp = R.experiment_name("untyped", 2)
    summary_path: Path = bundle["summary_path"]
    assert typed_r2.prompts_path is not None

    api_runs = tmp_path / "runs_api"
    with pytest.raises(PipelineError, match="uyusmuyor"):
        PL.generate_patches(
            typed_r2.prompts_path,
            OfflineReplayGenerator(typed_out, strict_match=True),
            db_path=inputs.db_path,
            experiment=untyped_exp,
            manifest_path=inputs.manifest_path,
            src_root=inputs.src_root,
            runs_dir=api_runs,
            oracle_version=ORACLE_VERSION,
            check_summary=summary_path,
        )
    assert _count_exp_generations(inputs.db_path, untyped_exp) == 0
    assert _count_exp_rows(inputs.db_path, untyped_exp) == 0
    assert not api_runs.exists()

    rap = _load_script("run_aegis_pipeline")
    cli_runs = tmp_path / "runs_cli"
    rc = rap.main([
        "generate",
        "--experiment", untyped_exp,
        "--prompts", str(typed_r2.prompts_path),
        "--db", str(inputs.db_path),
        "--manifest", str(inputs.manifest_path),
        "--src", str(inputs.src_root),
        "--runs-dir", str(cli_runs),
        "--provider", "replay",
        "--replay-jsonl", str(typed_out),
        "--check-summary", str(summary_path),
        "--oracle-version", ORACLE_VERSION,
    ])
    assert rc == 2
    assert "uyusmuyor" in capsys.readouterr().err
    assert _count_exp_generations(inputs.db_path, untyped_exp) == 0
    assert _count_exp_rows(inputs.db_path, untyped_exp) == 0
    assert not cli_runs.exists()


def test_k3_replay_gate_rejects_modified_replay_after_check_outputs(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """10(b): check_outputs sonrasi replay dosyasina satir eklenirse generate hata, generations=0."""
    bundle = _prepare_r2_checked_bundle(tmp_path)
    inputs: R.RoundInputs = bundle["inputs"]
    typed_r2: R.RoundResult = bundle["r2_by_arm"]["typed"]
    typed_out: Path = bundle["out_by_arm"]["typed"]
    summary_path: Path = bundle["summary_path"]
    assert typed_r2.prompts_path is not None

    first_rec = json.loads(typed_out.read_text(encoding="utf-8").splitlines()[0])
    extra_rec = dict(first_rec, vuln_id="DRY-TAMPER")
    with open(typed_out, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(extra_rec, ensure_ascii=False) + "\n")

    api_runs = tmp_path / "runs_api"
    with pytest.raises(PipelineError, match="SHA-256"):
        PL.generate_patches(
            typed_r2.prompts_path,
            OfflineReplayGenerator(typed_out, strict_match=True),
            db_path=inputs.db_path,
            experiment=typed_r2.experiment,
            manifest_path=inputs.manifest_path,
            src_root=inputs.src_root,
            runs_dir=api_runs,
            oracle_version=ORACLE_VERSION,
            check_summary=summary_path,
        )
    assert _count_exp_generations(inputs.db_path, typed_r2.experiment) == 0
    assert _count_exp_rows(inputs.db_path, typed_r2.experiment) == 0
    assert not api_runs.exists()

    rap = _load_script("run_aegis_pipeline")
    cli_runs = tmp_path / "runs_cli"
    rc = rap.main([
        "generate",
        "--experiment", typed_r2.experiment,
        "--prompts", str(typed_r2.prompts_path),
        "--db", str(inputs.db_path),
        "--manifest", str(inputs.manifest_path),
        "--src", str(inputs.src_root),
        "--runs-dir", str(cli_runs),
        "--provider", "replay",
        "--replay-jsonl", str(typed_out),
        "--check-summary", str(summary_path),
        "--oracle-version", ORACLE_VERSION,
    ])
    assert rc == 2
    assert "SHA-256" in capsys.readouterr().err
    assert _count_exp_generations(inputs.db_path, typed_r2.experiment) == 0
    assert _count_exp_rows(inputs.db_path, typed_r2.experiment) == 0
    assert not cli_runs.exists()


def test_k3_replay_gate_rejects_wrong_round_summary(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """10(c): Tur 3 replay generate cagrisina Tur 2 ozeti verilirse hata ve generations=0."""
    rrl = _load_script("run_repair_loop")
    bundle = _prepare_r2_checked_bundle(tmp_path)
    inputs: R.RoundInputs = bundle["inputs"]
    tur1_report: Path = bundle["tur1_report"]
    r2_summary_path: Path = bundle["summary_path"]
    accepted_cves = set(_ACCEPTED_DRY_VIDS)
    accepted_dir = _make_accepted_dir(tmp_path, sorted(accepted_cves))

    reports_r2: dict[str, Path] = {}
    static_r2: dict[str, Path] = {}
    for arm in R.ARMS:
        r2_res = bundle["r2_by_arm"][arm]
        rep_r2, st_dir = _run_ae_round(
            root=tmp_path,
            experiment=r2_res.experiment,
            prompts_path=r2_res.prompts_path,
            generator=OfflineReplayGenerator(bundle["out_by_arm"][arm], strict_match=True),
            inputs=inputs,
            accepted_dir=accepted_dir,
            accepted_cves=accepted_cves,
            scenarios=rrl._DRY_SCENARIO[arm][2],
            check_summary=r2_summary_path,
        )
        reports_r2[arm] = rep_r2.files["patches"]
        static_r2[arm] = st_dir

    r3_typed = R.build_round(
        arm="typed",
        t=3,
        reports={1: tur1_report, 2: reports_r2["typed"]},
        inputs=_arm_inputs(inputs, static_r2["typed"]),
        out_dir=bundle["prompts_dir"],
        count=rrl._dry_count,
        prev_outputs={"typed": bundle["out_by_arm"]["typed"]},
        prev_summary=r2_summary_path,
    )
    assert r3_typed.prompts_path is not None
    r3_scen = rrl._DRY_SCENARIO["typed"][3]
    out_r3 = _build_kaggle_outputs_jsonl(
        prompts_path=r3_typed.prompts_path,
        out_path=bundle["outputs_dir"] / KO.outputs_filename("typed", 3),
        arm="typed",
        round_num=3,
        responses={vid: rrl._resp_for(r3_scen[vid]) for vid in r3_scen},
    )

    api_runs = tmp_path / "runs_r3_api"
    with pytest.raises(PipelineError, match="round"):
        PL.generate_patches(
            r3_typed.prompts_path,
            OfflineReplayGenerator(out_r3, strict_match=True),
            db_path=inputs.db_path,
            experiment=r3_typed.experiment,
            manifest_path=inputs.manifest_path,
            src_root=inputs.src_root,
            runs_dir=api_runs,
            oracle_version=ORACLE_VERSION,
            check_summary=r2_summary_path,
        )
    assert _count_exp_generations(inputs.db_path, r3_typed.experiment) == 0
    assert _count_exp_rows(inputs.db_path, r3_typed.experiment) == 0
    assert not api_runs.exists()

    rap = _load_script("run_aegis_pipeline")
    cli_runs = tmp_path / "runs_r3_cli"
    rc = rap.main([
        "generate",
        "--experiment", r3_typed.experiment,
        "--prompts", str(r3_typed.prompts_path),
        "--db", str(inputs.db_path),
        "--manifest", str(inputs.manifest_path),
        "--src", str(inputs.src_root),
        "--runs-dir", str(cli_runs),
        "--provider", "replay",
        "--replay-jsonl", str(out_r3),
        "--check-summary", str(r2_summary_path),
        "--oracle-version", ORACLE_VERSION,
    ])
    assert rc == 2
    assert "round" in capsys.readouterr().err
    assert _count_exp_generations(inputs.db_path, r3_typed.experiment) == 0
    assert _count_exp_rows(inputs.db_path, r3_typed.experiment) == 0
    assert not cli_runs.exists()
