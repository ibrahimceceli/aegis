"""Hafta 8 uc-tan-uca MVP boru hatti CLI (prepare, generate, stage-eval, ingest-eval, report, dry-run).

Kullanim ornekleri:
    python scripts/run_aegis_pipeline.py dry-run
    python scripts/run_aegis_pipeline.py prepare --prompts data/prompts/file.jsonl
    python scripts/run_aegis_pipeline.py generate --experiment exp1 --prompts ... --db ... --manifest ... --src ... --runs-dir ... --oracle-version v2.1 --provider replay --replay-jsonl ...
    python scripts/run_aegis_pipeline.py stage-eval --experiment exp1 --db ... --stage-dir ... --oracle-version v2.1
    python scripts/run_aegis_pipeline.py ingest-eval --experiment exp1 --db ... --eval-out-dir ... --stage-dir ... --oracle-version v2.1
    python scripts/run_aegis_pipeline.py report --experiment exp1 --db ... --report-dir ... --oracle-version v2.1
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Any, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import code_digest  # noqa: E402
from aegis import pipeline as P  # noqa: E402
from aegis import static_check as sc  # noqa: E402
from aegis.generator import (  # noqa: E402
    GeneratorError,
    MockGenerator,
    OfflineReplayGenerator,
    OpenAICompatibleGenerator,
    PatchGenerator,
)
from aegis.patch_variants import summarize as pv_summarize  # noqa: E402
from aegis.patch_variants import variant_set_digest  # noqa: E402


def _write_synthetic_dry_run_fixture(root: Path) -> dict[str, Any]:
    """Tamamen gecici dizinde 10 senaryolu sentetik veri ve Adim 1-6 ciktilari kurar."""
    src_root = root / "src"
    prompts_jsonl = root / "prompts.jsonl"
    accepted_dir = root / "accepted"
    accepted_dir.mkdir(parents=True, exist_ok=True)

    cases = [
        ("CVE-DRY-0001", "apply_fail"),
        ("CVE-DRY-0002", "import_error"),
        ("CVE-DRY-0003", "functional_regression"),
        ("CVE-DRY-0004", "official_exploit_failed"),
        ("CVE-DRY-0005", "variant_exploit_failed"),
        ("CVE-DRY-0006", "new_static_vulnerability"),
        ("CVE-DRY-0007", "durable_fix"),
        ("CVE-DRY-0008", "plausible_unmeasured"),
        ("CVE-DRY-0009", "infra_or_timeout"),
        ("CVE-DRY-0010", "infra_or_timeout"),
    ]

    manifest_lines = ["vuln_id\tpath\tsha256\tlines\tis_test\tis_vendor"]
    prompt_lines: list[str] = []
    responses: dict[tuple[str, int], str] = {}

    orig_code = "import os\n\ndef handle(user_val):\n    return user_val\n"
    test_code = "def test_smoke():\n    assert True\n"

    for vid, kind in cases:
        case_dir = src_root / vid
        (case_dir / "pkg").mkdir(parents=True, exist_ok=True)
        (case_dir / "tests").mkdir(parents=True, exist_ok=True)
        app_path = case_dir / "pkg" / "app.py"
        tst_path = case_dir / "tests" / "test_app.py"
        app_bytes = orig_code.encode("utf-8")
        tst_bytes = test_code.encode("utf-8")
        app_path.write_bytes(app_bytes)
        tst_path.write_bytes(tst_bytes)

        manifest_lines.append(
            f"{vid}\tpkg/app.py\t{P._sha256_bytes(app_bytes)}\t4\t0\t0"
        )
        manifest_lines.append(
            f"{vid}\ttests/test_app.py\t{P._sha256_bytes(tst_bytes)}\t2\t1\t0"
        )

        prompt_row = {
            "vuln_id": vid,
            "prompt_version": "aegis-evidence-v1",
            "context_strategy": "taint:v2:tau90:b6000",
            "context": [["pkg/app.py", 1, 4]],
            "est_prompt_tokens": 120,
            "max_new_tokens": 256,
            "temperature": 0.0,
            "n": 1,
            "seed": 0,
            "messages": [
                {"role": "system", "content": "Repair the vulnerability."},
                {"role": "user", "content": f"Fix {vid} in pkg/app.py"},
            ],
        }
        prompt_lines.append(json.dumps(prompt_row, ensure_ascii=True))

        if kind == "apply_fail":
            responses[(vid, 0)] = "### FILE: pkg/app.py\n<<<<<<< SEARCH\nreturn user_val\n"
        elif kind == "import_error":
            responses[(vid, 0)] = (
                "### FILE: pkg/app.py\n"
                "<<<<<<< SEARCH\n"
                "    return user_val\n"
                "=======\n"
                "    return (user_val\n"
                ">>>>>>> REPLACE\n"
            )
        else:
            responses[(vid, 0)] = (
                "### FILE: pkg/app.py\n"
                "<<<<<<< SEARCH\n"
                "    return user_val\n"
                "=======\n"
                "    return str(user_val)\n"
                ">>>>>>> REPLACE\n"
            )

    manifest_path = src_root / "manifest.tsv"
    manifest_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8", newline="\n")
    prompts_jsonl.write_text("\n".join(prompt_lines) + "\n", encoding="utf-8", newline="\n")

    # Kabul paketi: yalnizca kimlik + operator_id (CVE-DRY-0008 bilerek yok -> plausible_unmeasured).
    variant_cves = ("CVE-DRY-0005", "CVE-DRY-0006", "CVE-DRY-0007")
    manifest_examples = []
    for vid in variant_cves:
        vlist = [
            {"variant_id": "identity", "operator_id": "identity"},
            {"variant_id": "var_1", "operator_id": "F2_prefix"},
        ]
        (accepted_dir / f"{vid}.json").write_text(
            json.dumps({"cve_id": vid, "variants": vlist}, indent=1) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        manifest_examples.append({
            "cve_id": vid,
            "run_labels": ["dry-run"],
            "measured": 2,
            "accepted": 2,
            "accepted_ids": ["identity", "var_1"],
        })
    (accepted_dir / "manifest.json").write_text(
        json.dumps({"examples": manifest_examples}, indent=1) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    return {
        "cases": cases,
        "manifest_path": manifest_path,
        "src_root": src_root,
        "prompts_jsonl": prompts_jsonl,
        "accepted_dir": accepted_dir,
        "responses": responses,
    }


def _populate_synthetic_eval_outputs(
    *,
    stage_dir: Path,
    eval_out_dir: Path,
    accepted_dir: Path,
    cases: list[tuple[str, str]],
) -> None:
    """stage_dir/jobs.tsv'deki isler icin sentetik Adim 1-6 JSON ciktilarini uretir."""
    kind_by_vid = dict(cases)
    vset = variant_set_digest(accepted_dir)
    _, jobs = P._read_tsv(stage_dir / "jobs.tsv")

    rulesets = [
        {"name": "p/python", "file": "python.yml", "sha256": "a" * 64, "n_rules": 1},
        {"name": "p/security-audit", "file": "security-audit.yml", "sha256": "b" * 64, "n_rules": 1},
    ]
    rules_digest = P._static_rules_digest(rulesets)
    semgrep_ver = "1.100.0"
    static_ov = f"semgrep-{semgrep_ver}/{rules_digest[:12]}"

    (eval_out_dir / "pv").mkdir(parents=True, exist_ok=True)
    (eval_out_dir / "static").mkdir(parents=True, exist_ok=True)

    for job in jobs:
        gid = int(job["gen_id"])
        agent = job["agent"]
        vid = job["cve_id"]
        diff_sha = job["diff_sha256"]
        kind = kind_by_vid[vid]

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
            if vid == "CVE-DRY-0010":
                ev = {
                    "agent": agent, "vuln_id": vid, "apply_ok": None,
                    "functional_rc": None, "exploit_rc": None, "plausible": False,
                    "elapsed_s": 12.0, "clean_functional": True,
                    "notes": "infra: evaluate rc=1 (cokme / eksik eval.json)",
                }
            else:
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

        (edir / "eval.json").write_text(
            json.dumps(ev, indent=1) + "\n", encoding="utf-8", newline="\n"
        )
        (edir / "eval.log").write_text(f"log for {vid}\n", encoding="utf-8", newline="\n")

        if ev["plausible"]:
            if kind != "plausible_unmeasured":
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

            vuln_bytes = b"import os\n\ndef handle(user_val):\n    return user_val\n"
            if kind == "new_static_vulnerability":
                patched_bytes = b"import os\n\ndef handle(user_val):\n    eval(user_val)\n"
                pos = patched_bytes.index(b"eval(user_val)")
                patched_json = {
                    "results": [
                        {
                            "check_id": "python.lang.security.audit.eval-detected",
                            "path": "pkg/app.py",
                            "start": {"line": 4, "offset": pos},
                            "end": {"line": 4, "offset": pos + len(b"eval(user_val)")},
                            "extra": {"severity": "ERROR"},
                        }
                    ],
                    "errors": [],
                    "paths": {"scanned": ["pkg/app.py"]},
                }
            else:
                patched_bytes = b"import os\n\ndef handle(user_val):\n    return str(user_val)\n"
                patched_json = {
                    "results": [],
                    "errors": [],
                    "paths": {"scanned": ["pkg/app.py"]},
                }
            vuln_scan = sc.scan_version(
                {"pkg/app.py": vuln_bytes},
                {"results": [], "errors": [], "paths": {"scanned": ["pkg/app.py"]}},
                0,
            )
            patched_scan = sc.scan_version({"pkg/app.py": patched_bytes}, patched_json, 0)
            ev_static = sc.evaluate(vuln_scan, patched_scan)
            static_rec = {
                "schema": P.STATIC_SCHEMA,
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
                "scanned_files": ["pkg/app.py"],
                "apply_ok": True,
                "apply_error": None,
                "vulnerable": vuln_scan,
                "patched": patched_scan,
                **ev_static,
            }
            (eval_out_dir / "static" / f"{gid}.json").write_text(
                json.dumps(static_rec, indent=1) + "\n", encoding="utf-8", newline="\n"
            )

    jobs_tsv_sha256 = P._sha256_bytes((stage_dir / "jobs.tsv").read_bytes())
    meta_rows = [
        ("oracle_version", "v2.1"),
        ("cve_58438_exclusion_path", P.CVE_58438_EXCLUSION_REL),
        ("cve_58438_exclusion_sha256", P.CVE_58438_EXCLUSION_SHA256),
        ("jobs_tsv_sha256", jobs_tsv_sha256),
        # Konteyner yerine bu depo: ingest-eval ayni kokle karsilastirir (Is 8 denetim (B)).
        ("run_mvp_eval_sha256", code_digest.run_mvp_eval_sha256(ROOT)),
        ("aegis_code_sha256", code_digest.aegis_code_sha256(ROOT)),
    ]
    P._write_atomic(eval_out_dir / "meta.tsv", P._tsv_bytes(("key", "value"), meta_rows))


def run_dry_run() -> dict[str, Any]:
    """TemporaryDirectory icinde izole A -> B -> C -> D -> E uctan uca kuru kosu."""
    with tempfile.TemporaryDirectory(prefix="aegis-mvp-dryrun-") as tmp:
        root = Path(tmp)
        fx = _write_synthetic_dry_run_fixture(root)
        db_path = root / "dryrun.db"
        runs_dir = root / "runs"
        stage_dir = root / "stage"
        eval_out_dir = root / "eval_out"
        report_dir_1 = root / "report_1"
        report_dir_2 = root / "report_2"
        experiment = "mvp-dry-run"

        prep = P.prepare_prompts(fx["prompts_jsonl"], manifest_path=fx["manifest_path"])
        gen_res = P.generate_patches(
            fx["prompts_jsonl"],
            MockGenerator(fx["responses"]),
            db_path=db_path,
            experiment=experiment,
            manifest_path=fx["manifest_path"],
            src_root=fx["src_root"],
            runs_dir=runs_dir,
            oracle_version="v2.1",
        )
        stage_res = P.stage_eval(
            db_path=db_path,
            experiment=experiment,
            stage_dir=stage_dir,
            oracle_version="v2.1",
        )
        _populate_synthetic_eval_outputs(
            stage_dir=stage_dir,
            eval_out_dir=eval_out_dir,
            accepted_dir=fx["accepted_dir"],
            cases=fx["cases"],
        )
        ingest_res = P.ingest_eval(
            db_path=db_path,
            experiment=experiment,
            eval_out_dir=eval_out_dir,
            stage_dir=stage_dir,
            manifest_path=fx["manifest_path"],
            src_root=fx["src_root"],
            accepted_dir=fx["accepted_dir"],
            oracle_version="v2.1",
            decide_fn=P.decide_original,
        )
        if ingest_res.warnings:
            raise P.PipelineError(f"dry-run ingest uyari verdi: {list(ingest_res.warnings)}")
        rep1 = P.report(
            db_path=db_path,
            experiment=experiment,
            report_dir=report_dir_1,
            accepted_dir=fx["accepted_dir"],
            oracle_version="v2.1",
        )
        rep2 = P.report(
            db_path=db_path,
            experiment=experiment,
            report_dir=report_dir_2,
            accepted_dir=fx["accepted_dir"],
            oracle_version="v2.1",
        )

        for name, p1 in rep1.files.items():
            p2 = rep2.files[name]
            if p1.read_bytes() != p2.read_bytes():
                raise P.PipelineError(f"dry-run determinizm hatasi: {name}.tsv farkli")

        _, patch_rows = P._read_tsv(rep1.files["patches"])
        _, verdict_rows = P._read_tsv(rep1.files["verdicts"])
        _, funnel_rows = P._read_tsv(rep1.files["funnel"])
        _, summary_rows = P._read_tsv(rep1.files["summary"])

        got_verdicts = {r["vuln_id"]: r["verdict_class"] for r in patch_rows}
        expected_verdicts = dict(fx["cases"])
        if got_verdicts != expected_verdicts:
            raise P.PipelineError(
                f"dry-run verdict uyusmazligi: beklenen={expected_verdicts}, gelen={got_verdicts}"
            )
        orig_by_vid = {r["vuln_id"]: r["original_decision"] for r in patch_rows}
        if orig_by_vid.get("CVE-DRY-0009") != "fail_timeout" or orig_by_vid.get("CVE-DRY-0010") != "infra_error":
            raise P.PipelineError(
                f"dry-run timeout/infra ayrimi hatali: {orig_by_vid}"
            )

        summary_text = rep1.files["summary"].read_text(encoding="utf-8")
        if "%" in summary_text:
            raise P.PipelineError("dry-run summary.tsv icinde '%' karakteri bulundu")

        return {
            "n_prompts": prep.n_prompts,
            "n_generated": gen_res.n_generated,
            "n_staged": stage_res.n_jobs,
            "n_ingested_orig": ingest_res.n_original_written,
            "n_ingested_var": ingest_res.n_variant_written,
            "n_ingested_stat": ingest_res.n_static_written,
            "n_plausible": rep1.n_plausible,
            "n_durable": rep1.n_durable,
            "verdicts": {r["verdict_class"]: int(r["count"]) for r in verdict_rows if int(r["count"]) > 0},
            "funnel": [(r["step"], int(r["count"]), int(r["denominator"])) for r in funnel_rows],
            "summary_rows": len(summary_rows),
        }


def _build_generator(args: argparse.Namespace) -> PatchGenerator:
    if args.provider == "replay":
        if not args.replay_jsonl:
            raise P.PipelineError("--provider replay icin --replay-jsonl gereklidir")
        return OfflineReplayGenerator(args.replay_jsonl)
    if args.provider == "openai":
        if not args.base_url or not args.model:
            raise P.PipelineError("--provider openai icin --base-url ve --model gereklidir")
        return OpenAICompatibleGenerator(
            base_url=args.base_url,
            model=args.model,
            api_key_env=args.api_key_env,
            timeout_s=args.timeout_s,
        )
    raise P.PipelineError(f"Desteklenmeyen saglayici: {args.provider!r}")


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)

    p_prep = sub.add_parser("prepare", help="Asama A: istem JSONL dogrula")
    p_prep.add_argument("--prompts", type=Path, required=True)
    p_prep.add_argument("--manifest", type=Path, default=None)

    p_gen = sub.add_parser("generate", help="Asama B: yama uret ve DB'ye yaz")
    p_gen.add_argument("--experiment", required=True)
    p_gen.add_argument("--prompts", type=Path, required=True)
    p_gen.add_argument("--db", type=Path, required=True)
    p_gen.add_argument("--manifest", type=Path, required=True)
    p_gen.add_argument("--src", type=Path, required=True)
    p_gen.add_argument("--runs-dir", type=Path, required=True)
    p_gen.add_argument("--provider", choices=("replay", "openai"), default="replay")
    p_gen.add_argument("--replay-jsonl", type=Path, default=None)
    p_gen.add_argument("--check-summary", type=Path, default=None)
    p_gen.add_argument("--base-url", default=None)
    p_gen.add_argument("--model", default=None)
    p_gen.add_argument("--api-key-env", default="AEGIS_API_KEY")
    p_gen.add_argument("--timeout-s", type=float, default=120.0)
    p_gen.add_argument("--n", type=int, default=None)
    p_gen.add_argument("--temperature", type=float, default=None)
    p_gen.add_argument("--seed", type=int, default=None)
    p_gen.add_argument("--oracle-version", required=True)
    p_gen.add_argument("--python-version", default=None)
    p_gen.add_argument("--notes", default=None)

    p_stg = sub.add_parser("stage-eval", help="Asama C: konteyner stage paketi hazirla")
    p_stg.add_argument("--experiment", required=True)
    p_stg.add_argument("--db", type=Path, required=True)
    p_stg.add_argument("--stage-dir", type=Path, required=True)
    p_stg.add_argument("--eval-out-dir", type=Path, default=None)
    p_stg.add_argument("--agent-prefix", default=None)
    p_stg.add_argument("--oracle-version", required=True)
    p_stg.add_argument("--force-stage", action="store_true")

    p_ing = sub.add_parser("ingest-eval", help="Asama D: Adim 1-6 ciktilarini DB'ye isle")
    p_ing.add_argument("--experiment", required=True)
    p_ing.add_argument("--db", type=Path, required=True)
    p_ing.add_argument("--eval-out-dir", type=Path, required=True)
    p_ing.add_argument("--stage-dir", type=Path, default=None)
    p_ing.add_argument("--manifest", type=Path, default=None)
    p_ing.add_argument("--src", type=Path, default=None)
    p_ing.add_argument("--accepted", type=Path, default=None)
    p_ing.add_argument("--oracle-version", required=True)
    p_ing.add_argument("--python-version", default=None)
    p_ing.add_argument("--allow-partial", action="store_true")

    p_rep = sub.add_parser("report", help="Asama E: salt okunur DB'den deterministik rapor")
    p_rep.add_argument("--experiment", required=True)
    p_rep.add_argument("--db", type=Path, required=True)
    p_rep.add_argument("--report-dir", type=Path, required=True)
    p_rep.add_argument("--accepted", type=Path, default=None)
    p_rep.add_argument("--accepted-manifest", type=Path, default=None)
    p_rep.add_argument("--variant-set", default=None)
    p_rep.add_argument("--oracle-version", required=True)
    p_rep.add_argument("--allow-pending", action="store_true")

    sub.add_parser("dry-run", help="TemporaryDirectory icinde izole A->E kuru kosu")
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    ap = _build_parser()
    args = ap.parse_args(argv)
    try:
        if args.command == "prepare":
            res = P.prepare_prompts(args.prompts, manifest_path=args.manifest)
            print(f"OK prepare: prompts={res.n_prompts} sha256={res.sha256[:16]}")
            return 0

        if args.command == "generate":
            if (
                args.provider == "replay"
                and args.experiment.startswith(P.K3_EXPERIMENT_PREFIX)
                and args.check_summary is None
            ):
                raise P.PipelineError(P._require_k3_check_summary_msg(args.experiment))
            gen = _build_generator(args)
            res = P.generate_patches(
                args.prompts,
                gen,
                db_path=args.db,
                experiment=args.experiment,
                manifest_path=args.manifest,
                src_root=args.src,
                runs_dir=args.runs_dir,
                oracle_version=args.oracle_version,
                python_version=args.python_version,
                n=args.n,
                temperature=args.temperature,
                seed=args.seed,
                notes=args.notes,
                check_summary=args.check_summary,
            )
            print(
                f"OK generate: exp={res.experiment} generated={res.n_generated} "
                f"skipped={res.n_skipped} patch_ready={res.n_patch_ready} edit_fail={res.n_edit_fail} "
                f"delimiter_fixed={res.n_delimiter_fixed}"
            )
            return 0

        if args.command == "stage-eval":
            res = P.stage_eval(
                db_path=args.db,
                experiment=args.experiment,
                stage_dir=args.stage_dir,
                eval_out_dir=args.eval_out_dir,
                agent_prefix=args.agent_prefix,
                oracle_version=args.oracle_version,
                force_stage=args.force_stage,
            )
            print(
                f"OK stage-eval: exp={res.experiment} jobs={res.n_jobs} "
                f"skipped={res.n_skipped_existing} sha256={res.jobs_tsv_sha256[:16]}"
            )
            return 0

        if args.command == "ingest-eval":
            res = P.ingest_eval(
                db_path=args.db,
                experiment=args.experiment,
                eval_out_dir=args.eval_out_dir,
                stage_dir=args.stage_dir,
                manifest_path=args.manifest,
                src_root=args.src,
                accepted_dir=args.accepted,
                oracle_version=args.oracle_version,
                decide_fn=P.decide_original,
                python_version=args.python_version,
                allow_partial=args.allow_partial,
            )
            for w in res.warnings:
                print(f"UYARI: {w}", file=sys.stderr)
            print(
                f"OK ingest-eval: exp={res.experiment} ov={res.oracle_version} "
                f"orig=+{res.n_original_written}/={res.n_original_skipped} "
                f"var=+{res.n_variant_written}/={res.n_variant_skipped} "
                f"static=+{res.n_static_written}/={res.n_static_skipped}"
            )
            return 0

        if args.command == "report":
            res = P.report(
                db_path=args.db,
                experiment=args.experiment,
                report_dir=args.report_dir,
                accepted_dir=args.accepted,
                accepted_manifest=args.accepted_manifest,
                variant_set=args.variant_set,
                oracle_version=args.oracle_version,
                allow_pending=args.allow_pending,
            )
            print(
                f"OK report: exp={res.experiment} ov={res.oracle_version} "
                f"gens={res.n_generations} plausible={res.n_plausible} "
                f"durable={res.n_durable} pending={res.n_pending}"
            )
            return 0

        if args.command == "dry-run":
            info = run_dry_run()
            print(
                f"OK dry-run: prompts={info['n_prompts']} generated={info['n_generated']} "
                f"staged={info['n_staged']} plausible={info['n_plausible']} durable={info['n_durable']}"
            )
            print(f"verdicts: {info['verdicts']}")
            print(f"funnel: {info['funnel']}")
            return 0
    except (
        P.PipelineError,
        GeneratorError,
        sqlite3.Error,
        ValueError,
        KeyError,
        json.JSONDecodeError,
        OSError,
    ) as exc:
        print(f"HATA: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
