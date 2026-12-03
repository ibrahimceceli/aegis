"""Hafta 10 birlesik RQ2 + RQ3 analiz CLI (`run` ve `dry-run`).

Sozlesme: `data/results/rq2_rq3/CRITERIA.md` ve `CLAUDE.md` Kurallar 1-6.
Kullanim ornekleri:
    python scripts/analyze_rq2_rq3.py dry-run
    python scripts/analyze_rq2_rq3.py run --out data/results/rq2_rq3
"""
from __future__ import annotations

import argparse
import csv
import json
import sqlite3
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import rq2_rq3_analysis as AN  # noqa: E402
from aegis.rq2_rq3_analysis import AnalysisError  # noqa: E402


def _inherited_arm_specs(root: Path) -> list[AN.ArmSpec]:
    mvp = root / "data" / "results" / "mvp"
    outs = root / "data" / "outputs"
    return [
        AN.ArmSpec(
            name=AN.ARM_TAINT_V2,
            label="taint_v2 (AEGIS-1T)",
            kind="single",
            patches_paths=(mvp / AN.ARM_TAINT_V2 / "report" / "patches.tsv",),
            meta_paths=(mvp / AN.ARM_TAINT_V2 / "report" / "meta.tsv",),
            output_jsonl_paths=(outs / "outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl",),
            tolerance_paths=(mvp / AN.ARM_TAINT_V2 / "runs" / AN.ARM_TAINT_V2 / "tolerance.tsv",),
        ),
        AN.ArmSpec(
            name=AN.ARM_TAINT_TOPK,
            label="taint_topk",
            kind="single",
            patches_paths=(mvp / AN.ARM_TAINT_TOPK / "report" / "patches.tsv",),
            meta_paths=(mvp / AN.ARM_TAINT_TOPK / "report" / "meta.tsv",),
            output_jsonl_paths=(outs / "outputs_aegis_evidence_v1_taint_topk_b6000_t0.jsonl",),
            tolerance_paths=(mvp / AN.ARM_TAINT_TOPK / "runs" / AN.ARM_TAINT_TOPK / "tolerance.tsv",),
        ),
        AN.ArmSpec(
            name=AN.ARM_LOC_V2,
            label="loc_v2",
            kind="single",
            patches_paths=(mvp / AN.ARM_LOC_V2 / "report" / "patches.tsv",),
            meta_paths=(mvp / AN.ARM_LOC_V2 / "report" / "meta.tsv",),
            output_jsonl_paths=(outs / "outputs_aegis_evidence_v1_loc_v2_b6000_t0.jsonl",),
            tolerance_paths=(mvp / AN.ARM_LOC_V2 / "runs" / AN.ARM_LOC_V2 / "tolerance.tsv",),
        ),
        AN.ArmSpec(
            name=AN.ARM_K3_TYPED,
            label="AEGIS-K3 (typed)",
            kind="k3",
            patches_paths=(
                mvp / AN.ARM_TAINT_V2 / "report" / "patches.tsv",
                mvp / "w9-k3-typed-t0-r2" / "report" / "patches.tsv",
                mvp / "w9-k3-typed-t0-r3" / "report" / "patches.tsv",
            ),
            meta_paths=(
                mvp / AN.ARM_TAINT_V2 / "report" / "meta.tsv",
                mvp / "w9-k3-typed-t0-r2" / "report" / "meta.tsv",
                mvp / "w9-k3-typed-t0-r3" / "report" / "meta.tsv",
            ),
            output_jsonl_paths=(
                outs / "outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl",
                outs / "outputs_w9-k3-typed-t0-r2.jsonl",
                outs / "outputs_w9-k3-typed-t0-r3.jsonl",
            ),
            tolerance_paths=(
                mvp / AN.ARM_TAINT_V2 / "runs" / AN.ARM_TAINT_V2 / "tolerance.tsv",
                mvp / "w9-k3-typed-t0-r2" / "runs" / "w9-k3-typed-t0-r2" / "tolerance.tsv",
                mvp / "w9-k3-typed-t0-r3" / "runs" / "w9-k3-typed-t0-r3" / "tolerance.tsv",
            ),
            trajectory_json_path=root / "data" / "results" / "rq4" / "trajectory_typed.json",
        ),
    ]


@dataclass(frozen=True)
class SkippedArm:
    """Otomatik secimde veya --omit-* ile atlanan istege bagli kol kaydi."""

    name: str
    reason: str


@dataclass(frozen=True)
class SkippedOptionalFile:
    """Bulunamayip atlanan istege bagli dosya kaydi."""

    scope: str
    kind: str
    path: Path


@dataclass(frozen=True)
class ArmInventory:
    """`run` komutu icin kol ve istege bagli dosya envanteri."""

    included_arms: tuple[str, ...]
    skipped_arms: tuple[SkippedArm, ...] = ()
    skipped_files: tuple[SkippedOptionalFile, ...] = ()


def format_arm_inventory(inventory: ArmInventory) -> str:
    """Kol ve istege bagli dosya envanterini stderr icin bicimlendirir."""
    lines = [f"dahil: {', '.join(inventory.included_arms)}"]
    for sa in inventory.skipped_arms:
        lines.append(f"atlandi (kol): {sa.name} ({sa.reason})")
    for sf in inventory.skipped_files:
        lines.append(f"atlandi (dosya): {sf.scope} {sf.kind}: {sf.path}")
    return "\n".join(lines)


def _require_explicit_file(path: Path, flag: str) -> Path:
    p = Path(path)
    if p.is_symlink():
        raise AnalysisError(f"{flag} sembolik bag olamaz: {p}")
    if not p.is_file():
        raise AnalysisError(f"{flag} dosyasi bulunamadi: {p}")
    return p


def _require_explicit_dir(path: Path, flag: str) -> Path:
    p = Path(path)
    if p.is_symlink():
        raise AnalysisError(f"{flag} sembolik bag olamaz: {p}")
    if not p.is_dir():
        raise AnalysisError(f"{flag} dizini bulunamadi: {p}")
    return p


def _resolve_arm_optional_files(
    arm_name: str,
    *,
    output_path: Path,
    tolerance_path: Path,
    prompt_path: Path | None = None,
    include_output_if_exists: bool = True,
) -> tuple[tuple[Path, ...], tuple[Path, ...], Path | None, list[SkippedOptionalFile]]:
    skipped: list[SkippedOptionalFile] = []
    if include_output_if_exists:
        if output_path.exists():
            outputs: tuple[Path, ...] = (output_path,)
        else:
            outputs = ()
            skipped.append(SkippedOptionalFile(scope=arm_name, kind="output_jsonl", path=output_path))
    else:
        outputs = (output_path,)

    if tolerance_path.exists():
        tolerances: tuple[Path, ...] = (tolerance_path,)
    else:
        tolerances = ()
        skipped.append(SkippedOptionalFile(scope=arm_name, kind="tolerance", path=tolerance_path))

    resolved_prompt: Path | None = None
    if prompt_path is not None:
        if prompt_path.exists():
            resolved_prompt = prompt_path
        else:
            skipped.append(SkippedOptionalFile(scope=arm_name, kind="prompt_jsonl", path=prompt_path))

    return outputs, tolerances, resolved_prompt, skipped


def resolve_optional_summary_paths(
    root: Path,
    *,
    evidence_eval_summary_path: Path | None = None,
    evidence_baselines_summary_path: Path | None = None,
) -> tuple[Path | None, Path | None, tuple[SkippedOptionalFile, ...]]:
    """Istege bagli cevrimdisi ozet dosyalarini cozumler; acik verilen yol yoksa hata verir."""
    skipped: list[SkippedOptionalFile] = []

    if evidence_eval_summary_path is not None:
        eval_resolved: Path | None = _require_explicit_file(
            evidence_eval_summary_path, "--evidence-eval-summary"
        )
    else:
        eval_default = root / "data" / "results" / "evidence_eval" / "summary.tsv"
        if eval_default.is_file():
            eval_resolved = eval_default
        else:
            eval_resolved = None
            skipped.append(
                SkippedOptionalFile(
                    scope="analiz", kind="evidence_eval_summary", path=eval_default
                )
            )

    if evidence_baselines_summary_path is not None:
        base_resolved: Path | None = _require_explicit_file(
            evidence_baselines_summary_path, "--evidence-baselines-summary"
        )
    else:
        base_default = root / "data" / "results" / "evidence_baselines" / "summary.tsv"
        if base_default.is_file():
            base_resolved = base_default
        else:
            base_resolved = None
            skipped.append(
                SkippedOptionalFile(
                    scope="analiz", kind="evidence_baselines_summary", path=base_default
                )
            )

    return eval_resolved, base_resolved, tuple(skipped)


def resolve_arm_specs(
    root: Path,
    *,
    w10_loc_naive_dir: Path | None = None,
    w10_loc_naive_output: Path | None = None,
    w10_loc_naive_prompt: Path | None = None,
    w10_taint_naive_dir: Path | None = None,
    w10_taint_naive_output: Path | None = None,
    w10_taint_naive_prompt: Path | None = None,
    w10_agent_a1_dir: Path | None = None,
    w10_agent_a1_output: Path | None = None,
    w10_agent_a1_p2_dir: Path | None = None,
    w10_agent_a1_p2_output: Path | None = None,
    include_taint_naive: bool | None = None,
    include_agent_a1_p2: bool | None = None,
) -> tuple[list[AN.ArmSpec], ArmInventory]:
    """Devralinan + Hafta 10 kollarini cozumler ve kol/dosya envanterini dondurur."""
    if w10_loc_naive_dir is not None:
        _require_explicit_dir(w10_loc_naive_dir, "--w10-loc-naive-dir")
    if w10_loc_naive_output is not None:
        _require_explicit_file(w10_loc_naive_output, "--w10-loc-naive-output")
    if w10_loc_naive_prompt is not None:
        _require_explicit_file(w10_loc_naive_prompt, "--w10-loc-naive-prompt")

    if w10_taint_naive_dir is not None:
        _require_explicit_dir(w10_taint_naive_dir, "--w10-taint-naive-dir")
        if include_taint_naive is not False:
            _require_explicit_file(
                w10_taint_naive_dir / "report" / "patches.tsv",
                "--w10-taint-naive-dir (patches.tsv)",
            )
    if w10_taint_naive_output is not None:
        _require_explicit_file(w10_taint_naive_output, "--w10-taint-naive-output")
    if w10_taint_naive_prompt is not None:
        _require_explicit_file(w10_taint_naive_prompt, "--w10-taint-naive-prompt")

    if w10_agent_a1_dir is not None:
        _require_explicit_dir(w10_agent_a1_dir, "--w10-agent-a1-dir")
    if w10_agent_a1_output is not None:
        _require_explicit_file(w10_agent_a1_output, "--w10-agent-a1-output")

    if w10_agent_a1_p2_dir is not None:
        _require_explicit_dir(w10_agent_a1_p2_dir, "--w10-agent-a1-p2-dir")
        if include_agent_a1_p2 is not False:
            _require_explicit_file(
                w10_agent_a1_p2_dir / "report" / "patches.tsv",
                "--w10-agent-a1-p2-dir (patches.tsv)",
            )
    if w10_agent_a1_p2_output is not None:
        _require_explicit_file(w10_agent_a1_p2_output, "--w10-agent-a1-p2-output")

    mvp = root / "data" / "results" / "mvp"
    outs = root / "data" / "outputs"
    prompts = root / "data" / "prompts"

    specs = _inherited_arm_specs(root)
    skipped_arms: list[SkippedArm] = []
    skipped_files: list[SkippedOptionalFile] = []

    loc_dir = w10_loc_naive_dir or (mvp / AN.ARM_LOC_NAIVE)
    loc_out = w10_loc_naive_output or (outs / f"outputs_{AN.ARM_LOC_NAIVE}.jsonl")
    loc_prompt = w10_loc_naive_prompt or (prompts / "aegis_evidence_v1_loc_naive_b6000.jsonl")
    loc_outs, loc_tols, loc_p_res, loc_skip = _resolve_arm_optional_files(
        AN.ARM_LOC_NAIVE,
        output_path=loc_out,
        tolerance_path=loc_dir / "runs" / AN.ARM_LOC_NAIVE / "tolerance.tsv",
        prompt_path=loc_prompt,
    )
    skipped_files.extend(loc_skip)
    specs.append(
        AN.ArmSpec(
            name=AN.ARM_LOC_NAIVE,
            label="loc_naive",
            kind="single",
            patches_paths=(loc_dir / "report" / "patches.tsv",),
            meta_paths=(loc_dir / "report" / "meta.tsv",),
            output_jsonl_paths=loc_outs,
            tolerance_paths=loc_tols,
            prompt_jsonl_path=loc_p_res,
        )
    )

    taint_dir = w10_taint_naive_dir or (mvp / AN.ARM_TAINT_NAIVE)
    taint_out = w10_taint_naive_output or (outs / f"outputs_{AN.ARM_TAINT_NAIVE}.jsonl")
    taint_prompt = w10_taint_naive_prompt or (prompts / "aegis_evidence_v1_taint_naive_b6000.jsonl")
    taint_patches = taint_dir / "report" / "patches.tsv"
    has_taint = taint_patches.is_file()
    want_taint = has_taint if include_taint_naive is None else include_taint_naive
    if want_taint:
        taint_outs, taint_tols, taint_p_res, taint_skip = _resolve_arm_optional_files(
            AN.ARM_TAINT_NAIVE,
            output_path=taint_out,
            tolerance_path=taint_dir / "runs" / AN.ARM_TAINT_NAIVE / "tolerance.tsv",
            prompt_path=taint_prompt,
        )
        skipped_files.extend(taint_skip)
        specs.append(
            AN.ArmSpec(
                name=AN.ARM_TAINT_NAIVE,
                label="taint_naive",
                kind="single",
                patches_paths=(taint_patches,),
                meta_paths=(taint_dir / "report" / "meta.tsv",),
                output_jsonl_paths=taint_outs,
                tolerance_paths=taint_tols,
                prompt_jsonl_path=taint_p_res,
            )
        )
    else:
        reason = "--omit-taint-naive" if include_taint_naive is False else f"rapor yok: {taint_patches}"
        skipped_arms.append(SkippedArm(name=AN.ARM_TAINT_NAIVE, reason=reason))

    a1_dir = w10_agent_a1_dir or (mvp / AN.ARM_AGENT_A1)
    a1_out = w10_agent_a1_output or (outs / f"outputs_{AN.ARM_AGENT_A1}.jsonl")
    a1_outs, a1_tols, _, a1_skip = _resolve_arm_optional_files(
        AN.ARM_AGENT_A1,
        output_path=a1_out,
        tolerance_path=a1_dir / "runs" / AN.ARM_AGENT_A1 / "tolerance.tsv",
        include_output_if_exists=False,
    )
    skipped_files.extend(a1_skip)
    specs.append(
        AN.ArmSpec(
            name=AN.ARM_AGENT_A1,
            label="A1 (salt-okunur kesif)",
            kind="agent_a1",
            patches_paths=(a1_dir / "report" / "patches.tsv",),
            meta_paths=(a1_dir / "report" / "meta.tsv",),
            output_jsonl_paths=a1_outs,
            tolerance_paths=a1_tols,
        )
    )

    a1_p2_dir = w10_agent_a1_p2_dir or (mvp / AN.ARM_AGENT_A1_P2)
    a1_p2_out = w10_agent_a1_p2_output or (outs / f"outputs_{AN.ARM_AGENT_A1_P2}.jsonl")
    a1_p2_patches = a1_p2_dir / "report" / "patches.tsv"
    has_a1_p2 = a1_p2_patches.is_file()
    want_a1_p2 = has_a1_p2 if include_agent_a1_p2 is None else include_agent_a1_p2
    if want_a1_p2:
        p2_outs, p2_tols, _, p2_skip = _resolve_arm_optional_files(
            AN.ARM_AGENT_A1_P2,
            output_path=a1_p2_out,
            tolerance_path=a1_p2_dir / "runs" / AN.ARM_AGENT_A1_P2 / "tolerance.tsv",
            include_output_if_exists=False,
        )
        skipped_files.extend(p2_skip)
        specs.append(
            AN.ArmSpec(
                name=AN.ARM_AGENT_A1_P2,
                label="A1 -p2 (post-hoc ayristirici toleransi)",
                kind="agent_a1",
                patches_paths=(a1_p2_patches,),
                meta_paths=(a1_p2_dir / "report" / "meta.tsv",),
                output_jsonl_paths=p2_outs,
                tolerance_paths=p2_tols,
            )
        )
    else:
        reason = "--omit-agent-a1-p2" if include_agent_a1_p2 is False else f"rapor yok: {a1_p2_patches}"
        skipped_arms.append(SkippedArm(name=AN.ARM_AGENT_A1_P2, reason=reason))

    inventory = ArmInventory(
        included_arms=tuple(s.name for s in specs),
        skipped_arms=tuple(skipped_arms),
        skipped_files=tuple(skipped_files),
    )
    return specs, inventory


def build_default_arm_specs(
    root: Path,
    *,
    w10_loc_naive_dir: Path | None = None,
    w10_loc_naive_output: Path | None = None,
    w10_loc_naive_prompt: Path | None = None,
    w10_taint_naive_dir: Path | None = None,
    w10_taint_naive_output: Path | None = None,
    w10_taint_naive_prompt: Path | None = None,
    w10_agent_a1_dir: Path | None = None,
    w10_agent_a1_output: Path | None = None,
    w10_agent_a1_p2_dir: Path | None = None,
    w10_agent_a1_p2_output: Path | None = None,
    include_taint_naive: bool | None = None,
    include_agent_a1_p2: bool | None = None,
) -> list[AN.ArmSpec]:
    """Devralinan Hafta 8-9 + Hafta 10 kollarinin ArmSpec listesini olusturur."""
    specs, _ = resolve_arm_specs(
        root,
        w10_loc_naive_dir=w10_loc_naive_dir,
        w10_loc_naive_output=w10_loc_naive_output,
        w10_loc_naive_prompt=w10_loc_naive_prompt,
        w10_taint_naive_dir=w10_taint_naive_dir,
        w10_taint_naive_output=w10_taint_naive_output,
        w10_taint_naive_prompt=w10_taint_naive_prompt,
        w10_agent_a1_dir=w10_agent_a1_dir,
        w10_agent_a1_output=w10_agent_a1_output,
        w10_agent_a1_p2_dir=w10_agent_a1_p2_dir,
        w10_agent_a1_p2_output=w10_agent_a1_p2_output,
        include_taint_naive=include_taint_naive,
        include_agent_a1_p2=include_agent_a1_p2,
    )
    return specs


def run_cli_analysis(
    *,
    root: Path,
    out_dir: Path,
    overwrite: bool = False,
    usable32_path: Path | None = None,
    db_path: Path | None = None,
    evidence_ip_summary_path: Path | None = None,
    evidence_eval_summary_path: Path | None = None,
    evidence_baselines_summary_path: Path | None = None,
    arm_specs: Sequence[AN.ArmSpec] | None = None,
    include_taint_naive: bool | None = None,
) -> dict[str, Path]:
    """Gercek/verilen girdiler uzerinden analizi calistirir ve ciktilari atomik yazar."""
    specs = (
        list(arm_specs)
        if arm_specs is not None
        else build_default_arm_specs(root, include_taint_naive=include_taint_naive)
    )
    eval_resolved, base_resolved, _ = resolve_optional_summary_paths(
        root,
        evidence_eval_summary_path=evidence_eval_summary_path,
        evidence_baselines_summary_path=evidence_baselines_summary_path,
    )
    bundle = AN.run_analysis(
        usable32_path=usable32_path or (root / "data" / "scan" / "usable32.txt"),
        arm_specs=specs,
        evidence_ip_summary_path=evidence_ip_summary_path
        or (root / "data" / "results" / "evidence_ip" / "summary.tsv"),
        evidence_eval_summary_path=eval_resolved,
        evidence_baselines_summary_path=base_resolved,
        historical_db_path=db_path or (root / "data" / "aegis.db"),
    )
    return AN.write_analysis_outputs(bundle, out_dir, overwrite=overwrite)


# ---- dry-run (gercek Hafta 7-9 + sentetik Hafta 10) --------------------------

def _write_synthetic_w10_arm(
    tmp_root: Path,
    *,
    arm_name: str,
    usable32: Sequence[str],
    accepted_counts: dict[str, int],
    gen_id_start: int,
    outcomes: dict[str, tuple[str, str, int | None, str | None, str]],
    is_a1: bool = False,
    prompt_jsonl_path: Path | None = None,
) -> AN.ArmSpec:
    """Sentetik Week 10 kolunu gecici dizinde olusturur (gercek N_V=15 accepted sayilariyla)."""
    exp_dir = tmp_root / arm_name
    rep_dir = exp_dir / "report"
    run_dir = exp_dir / "runs" / arm_name
    rep_dir.mkdir(parents=True, exist_ok=True)
    run_dir.mkdir(parents=True, exist_ok=True)
    out_jsonl = tmp_root / f"outputs_{arm_name}.jsonl"

    patch_cols = (
        "gen_id", "experiment", "vuln_id", "attempt", "original_decision",
        "pgs", "pgs_x", "n_defended", "n_accepted", "static_decision",
        "verdict_class", "prompt_tokens", "completion_tokens",
    )
    tol_cols = (
        "gen_id", "vuln_id", "attempt", "decision", "strict_ok",
        "lenient_edits", "delimiter_fixed_edits",
    )
    patch_rows: list[list[Any]] = []
    tol_rows: list[list[Any]] = []
    jsonl_lines: list[str] = []

    n_plaus = 0
    n_durable = 0
    for idx, vid in enumerate(usable32):
        gid = gen_id_start + idx
        n_acc = accepted_counts[vid]
        orig_dec, vc, n_def, static_dec, fr = outcomes.get(
            vid, ("fail_exploit", "official_exploit_failed", None, None, "stop")
        )
        if orig_dec == "plausible":
            n_plaus += 1
        if vc == "durable_fix":
            n_durable += 1
        pgs_s = f"{(n_def / n_acc):.3f}" if (n_def is not None and n_acc > 0) else "-"

        if is_a1:
            steps = 3 if idx % 2 == 0 else 4
            s_pts = [400 + idx] * steps
            s_cts = [150] * (steps - 1) + [1536 if fr == "length" else 120]
            s_frs = ["stop"] * (steps - 1) + [fr]
            pt = sum(s_pts)
            ct = sum(s_cts)
            rec = {
                "vuln_id": vid,
                "sample_idx": 0,
                "model": "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ",
                "model_revision": "dry-rev",
                "provider": "kaggle-vllm",
                "prompt_version": "aegis-agent-a1-v1",
                "context_strategy": "agent-a1:steps8:b8192",
                "context": [["pkg/app.py", 1, 10]],
                "temperature": 0.0,
                "top_p": 1.0,
                "max_tokens": 1536,
                "seed": 0,
                "vllm_version": "0.34.0",
                "torch_version": "2.14.0+cu130",
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "finish_reason": fr,
                "latency_s": 12.5,
                "response": "### FILE: pkg/app.py",
                "n_agent_steps": steps,
                "n_tool_calls": steps - 1,
                "n_list_files": 1,
                "n_search_code": 1,
                "n_read_file": steps - 3,
                "n_invalid_tool_calls": 0,
                "n_forbidden_path_attempts": 0,
                "context_compacted": 0,
                "step_prompt_tokens": s_pts,
                "step_completion_tokens": s_cts,
                "finish_reasons": s_frs,
                "trajectory": [],
            }
        else:
            pt = 4200 + idx
            ct = 1536 if fr == "length" else 200
            rec = {
                "vuln_id": vid,
                "sample_idx": 0,
                "model": "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ",
                "model_revision": "dry-rev",
                "provider": "kaggle-vllm",
                "prompt_version": "aegis-evidence-v1",
                "context_strategy": "naive:b6000",
                "context": [],
                "temperature": 0.0,
                "top_p": 1.0,
                "max_tokens": 1536,
                "seed": 0,
                "vllm_version": "0.34.0",
                "torch_version": "2.14.0+cu130",
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "finish_reason": fr,
                "batch_wall_s": 100.0,
                "batch_size": 16,
                "response": "### FILE: pkg/app.py",
            }
        jsonl_lines.append(json.dumps(rec, sort_keys=True))
        patch_rows.append([
            gid, arm_name, vid, 1, orig_dec, pgs_s, pgs_s,
            n_def if n_def is not None else "-", n_acc,
            static_dec or "-", vc, pt, ct,
        ])
        tol_dec = "edit_apply_fail" if orig_dec == "edit_apply_fail" else "patch_ready"
        tol_rows.append([gid, vid, 1, tol_dec, 1 if tol_dec == "patch_ready" else 0, 0, 0])

    (rep_dir / "patches.tsv").write_text(
        "\n".join(["\t".join(patch_cols)] + ["\t".join(map(str, r)) for r in patch_rows]) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    meta_lines = [
        "key\tvalue",
        f"experiment\t{arm_name}",
        f"oracle_version\t{AN.EXPECTED_ORACLE_VERSION}",
        f"variant_set\t{AN.EXPECTED_VARIANT_SET}",
        "static_oracle_version\tsemgrep-1.100.0/678a59d39081",
        f"n_generations\t{len(usable32)}",
        f"n_plausible\t{n_plaus}",
        f"n_durable\t{n_durable}",
        "n_pending\t0",
    ]
    (rep_dir / "meta.tsv").write_text("\n".join(meta_lines) + "\n", encoding="utf-8", newline="\n")
    (run_dir / "tolerance.tsv").write_text(
        "\n".join(["\t".join(tol_cols)] + ["\t".join(map(str, r)) for r in tol_rows]) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    out_jsonl.write_text("\n".join(jsonl_lines) + "\n", encoding="utf-8", newline="\n")

    return AN.ArmSpec(
        name=arm_name,
        label=arm_name,
        kind="agent_a1" if is_a1 else "single",
        patches_paths=(rep_dir / "patches.tsv",),
        meta_paths=(rep_dir / "meta.tsv",),
        output_jsonl_paths=(out_jsonl,),
        tolerance_paths=(run_dir / "tolerance.tsv",),
        prompt_jsonl_path=prompt_jsonl_path,
    )


def _run_dry_once(root: Path, tmp_dir: Path) -> dict[str, bytes]:
    usable32 = AN.load_usable32(root / "data" / "scan" / "usable32.txt")
    taint_patches = root / "data" / "results" / "mvp" / AN.ARM_TAINT_V2 / "report" / "patches.tsv"
    with open(taint_patches, encoding="utf-8", newline="") as fh:
        accepted_counts = {
            r["vuln_id"]: int(r["n_accepted"])
            for r in csv.DictReader(fh, delimiter="\t")
        }

    prompts = root / "data" / "prompts"
    specs = _inherited_arm_specs(root)
    specs.append(
        _write_synthetic_w10_arm(
            tmp_dir,
            arm_name=AN.ARM_LOC_NAIVE,
            usable32=usable32,
            accepted_counts=accepted_counts,
            gen_id_start=9001,
            outcomes={"CVE-2023-30608": ("edit_apply_fail", "apply_fail", None, None, "stop")},
            is_a1=False,
            prompt_jsonl_path=prompts / "aegis_evidence_v1_loc_naive_b6000.jsonl",
        )
    )
    specs.append(
        _write_synthetic_w10_arm(
            tmp_dir,
            arm_name=AN.ARM_TAINT_NAIVE,
            usable32=usable32,
            accepted_counts=accepted_counts,
            gen_id_start=9101,
            outcomes={"CVE-2018-7753": ("edit_apply_fail", "apply_fail", None, None, "length")},
            is_a1=False,
            prompt_jsonl_path=prompts / "aegis_evidence_v1_taint_naive_b6000.jsonl",
        )
    )
    specs.append(
        _write_synthetic_w10_arm(
            tmp_dir,
            arm_name=AN.ARM_AGENT_A1,
            usable32=usable32,
            accepted_counts=accepted_counts,
            gen_id_start=9201,
            outcomes={
                "CVE-2024-6844": ("plausible", "plausible_unmeasured", None, "clean", "stop"),
            },
            is_a1=True,
        )
    )

    out_dir = tmp_dir / "out"
    written = run_cli_analysis(root=root, out_dir=out_dir, arm_specs=specs)
    md_text = written["RQ2_RQ3_SONUC.md"].read_text(encoding="utf-8")
    if "%" in md_text:
        raise AnalysisError("dry-run RQ2_RQ3_SONUC.md icinde '%' karakteri bulundu")
    return {name: path.read_bytes() for name, path in written.items()}


def run_dry_run(root: Path | None = None) -> dict[str, Any]:
    """Gercek Hafta 7-9 + sentetik Hafta 10 ile iki gecici dizinde deterministik kuru kosu."""
    base_root = ROOT if root is None else Path(root)
    with tempfile.TemporaryDirectory(prefix="aegis-rq23-dry-a-") as a, \
            tempfile.TemporaryDirectory(prefix="aegis-rq23-dry-b-") as b:
        ra = _run_dry_once(base_root, Path(a))
        rb = _run_dry_once(base_root, Path(b))

    if sorted(ra) != sorted(rb):
        raise AnalysisError("dry-run determinizm hatasi: dosya kumeleri farkli")
    for fname in sorted(ra):
        if ra[fname] != rb[fname]:
            raise AnalysisError(f"dry-run determinizm hatasi: {fname} bayt bayt esit degil")

    summary = json.loads(ra["summary.json"].decode("utf-8"))
    return {
        "status": "ok",
        "files": sorted(ra.keys()),
        "n_arms": len(summary["arms"]),
        "hypotheses": {h["hypothesis_id"]: h["decision"] for h in summary["hypotheses"]},
        "zero_percent_ok": True,
    }


# ---- CLI ---------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Gercek Hafta 7-10 verileri uzerinde RQ2+RQ3 analizini calistir")
    p_run.add_argument("--root", type=Path, default=ROOT)
    p_run.add_argument("--out", type=Path, required=True)
    p_run.add_argument("--overwrite", action="store_true")
    p_run.add_argument("--usable32", type=Path, default=None)
    p_run.add_argument("--db", type=Path, default=None)
    p_run.add_argument("--evidence-ip-summary", type=Path, default=None)
    p_run.add_argument("--evidence-eval-summary", type=Path, default=None)
    p_run.add_argument("--evidence-baselines-summary", type=Path, default=None)
    p_run.add_argument("--w10-loc-naive-dir", type=Path, default=None)
    p_run.add_argument("--w10-loc-naive-output", type=Path, default=None)
    p_run.add_argument("--w10-loc-naive-prompt", type=Path, default=None)
    p_run.add_argument("--w10-taint-naive-dir", type=Path, default=None)
    p_run.add_argument("--w10-taint-naive-output", type=Path, default=None)
    p_run.add_argument("--w10-taint-naive-prompt", type=Path, default=None)
    p_run.add_argument("--omit-taint-naive", action="store_true")
    p_run.add_argument("--w10-agent-a1-dir", type=Path, default=None)
    p_run.add_argument("--w10-agent-a1-output", type=Path, default=None)
    p_run.add_argument("--w10-agent-a1-p2-dir", type=Path, default=None)
    p_run.add_argument("--w10-agent-a1-p2-output", type=Path, default=None)
    p_run.add_argument("--omit-agent-a1-p2", action="store_true")

    p_dry = sub.add_parser(
        "dry-run",
        help="Gercek Hafta 7-9 + sentetik Hafta 10 ile cift gecici dizinde bayt-esit kuru kosu",
    )
    p_dry.add_argument("--root", type=Path, default=ROOT)
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "dry-run":
            res = run_dry_run(args.root)
            print(json.dumps(res, indent=2, sort_keys=True, ensure_ascii=False))
            print("OK dry-run: iki kosu bayt bayt ayni")
            return 0
        if args.command == "run":
            include_taint: bool | None = False if args.omit_taint_naive else None
            include_a1_p2: bool | None = False if args.omit_agent_a1_p2 else None
            specs, arm_inv = resolve_arm_specs(
                args.root,
                w10_loc_naive_dir=args.w10_loc_naive_dir,
                w10_loc_naive_output=args.w10_loc_naive_output,
                w10_loc_naive_prompt=args.w10_loc_naive_prompt,
                w10_taint_naive_dir=args.w10_taint_naive_dir,
                w10_taint_naive_output=args.w10_taint_naive_output,
                w10_taint_naive_prompt=args.w10_taint_naive_prompt,
                w10_agent_a1_dir=args.w10_agent_a1_dir,
                w10_agent_a1_output=args.w10_agent_a1_output,
                w10_agent_a1_p2_dir=args.w10_agent_a1_p2_dir,
                w10_agent_a1_p2_output=args.w10_agent_a1_p2_output,
                include_taint_naive=include_taint,
                include_agent_a1_p2=include_a1_p2,
            )
            _, _, summary_skipped = resolve_optional_summary_paths(
                args.root,
                evidence_eval_summary_path=args.evidence_eval_summary,
                evidence_baselines_summary_path=args.evidence_baselines_summary,
            )
            written = run_cli_analysis(
                root=args.root,
                out_dir=args.out,
                overwrite=args.overwrite,
                usable32_path=args.usable32,
                db_path=args.db,
                evidence_ip_summary_path=args.evidence_ip_summary,
                evidence_eval_summary_path=args.evidence_eval_summary,
                evidence_baselines_summary_path=args.evidence_baselines_summary,
                arm_specs=specs,
            )
            inventory = ArmInventory(
                included_arms=arm_inv.included_arms,
                skipped_arms=arm_inv.skipped_arms,
                skipped_files=arm_inv.skipped_files + summary_skipped,
            )
            print(format_arm_inventory(inventory), file=sys.stderr)
            print(f"OK run: {len(written)} dosya yazildi -> {args.out}")
            return 0
    except (AnalysisError, OSError, ValueError, sqlite3.Error) as exc:
        print(f"HATA: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    raise AssertionError(f"bilinmeyen komut: {args.command}")


if __name__ == "__main__":
    raise SystemExit(main())
