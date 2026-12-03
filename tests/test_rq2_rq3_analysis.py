"""`aegis/rq2_rq3_analysis.py` ve `scripts/analyze_rq2_rq3.py` birim ve sozlesme testleri."""
from __future__ import annotations

import ast
import csv
import dataclasses
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from aegis import db as DB
from aegis import pipeline as PL
from aegis import rq2_rq3_analysis as AN
from aegis.rq2_rq3_analysis import AnalysisError

ROOT = Path(__file__).resolve().parents[1]
ANALYZER_PATH = ROOT / "aegis" / "rq2_rq3_analysis.py"
CLI_PATH = ROOT / "scripts" / "analyze_rq2_rq3.py"

SYNTH_USABLE32: tuple[str, ...] = tuple(f"CVE-2025-{1000 + i:04d}" for i in range(32))
SYNTH_NV: tuple[str, ...] = SYNTH_USABLE32[:15]
SYNTH_N0: tuple[str, ...] = SYNTH_USABLE32[15:]
SYNTH_NV_SET: frozenset[str] = frozenset(SYNTH_NV)


def _load_cli_module():
    spec = importlib.util.spec_from_file_location("analyze_rq2_rq3", CLI_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"CLI modulu yuklenemedi: {CLI_PATH}")
    mod = importlib.util.module_from_spec(spec)
    had_prev = spec.name in sys.modules
    prev = sys.modules.get(spec.name)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        if had_prev:
            sys.modules[spec.name] = prev
        else:
            sys.modules.pop(spec.name, None)
        raise
    return mod


def _write_tsv(path: Path, columns: tuple[str, ...], rows: list[list[Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["\t".join(columns)] + ["\t".join(str(x) for x in r) for r in rows]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def _write_meta(
    path: Path,
    *,
    experiment: str,
    oracle_version: str = AN.EXPECTED_ORACLE_VERSION,
    variant_set: str = AN.EXPECTED_VARIANT_SET,
    n_pending: int = 0,
) -> None:
    rows = [
        ["experiment", experiment],
        ["oracle_version", oracle_version],
        ["variant_set", variant_set],
        ["static_oracle_version", "semgrep-1.100.0/test"],
        ["n_generations", 32],
        ["n_pending", n_pending],
    ]
    _write_tsv(path, ("key", "value"), rows)


def _write_evidence_ip_summary(path: Path) -> None:
    rows: list[list[Any]] = []
    for arm in ("taint", "loc"):
        for b in (2000, 4000, 6000):
            rows.append(["ALL", f"status=optimal;arm={arm};B={b}", 14, 14])
        rows.append(["ALL", f"final_at_opt;arm={arm};B=6000", 6, 14])
        rows.append(["ALL", f"trivial;arm={arm};B=6000", 2, 14])
        rows.append(["ALL", f"final_gap_le_1pct;arm={arm};B=6000", 14, 14])
        rows.append(["ALL", f"final_gap_le_5pct;arm={arm};B=6000", 14, 14])
    _write_tsv(path, ("scope", "key", "numerator", "denominator"), rows)


def _default_outcome_for_vid(vid: str) -> tuple[str, str, int | None, str | None, str]:
    return ("fail_exploit", "official_exploit_failed", None, None, "stop")


def _build_single_arm_files(
    base_dir: Path,
    *,
    arm_name: str,
    label: str,
    usable32: tuple[str, ...] = SYNTH_USABLE32,
    nv_set: frozenset[str] = SYNTH_NV_SET,
    outcomes: dict[str, tuple[str, str, int | None, str | None, str]] | None = None,
    accepted_per_nv: dict[str, int] | None = None,
    pt_base: int = 4000,
    ct_base: int = 200,
    is_a1: bool = False,
    empty_vids: set[str] | None = None,
    oracle_version: str = AN.EXPECTED_ORACLE_VERSION,
    variant_set: str = AN.EXPECTED_VARIANT_SET,
    n_pending: int = 0,
    gen_id_start: int = 1000,
) -> AN.ArmSpec:
    exp_dir = base_dir / arm_name
    patches_path = exp_dir / "report" / "patches.tsv"
    meta_path = exp_dir / "report" / "meta.tsv"
    tol_path = exp_dir / "runs" / arm_name / "tolerance.tsv"
    out_jsonl = base_dir / f"outputs_{arm_name}.jsonl"
    prompt_jsonl = base_dir / f"prompts_{arm_name}.jsonl" if empty_vids is not None else None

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
    out_lines: list[str] = []
    prompt_lines: list[str] = []

    outcomes = outcomes or {}
    accepted_per_nv = accepted_per_nv or {}

    for idx, vid in enumerate(usable32):
        gid = gen_id_start + idx
        n_acc = accepted_per_nv.get(vid, 2) if vid in nv_set else 0
        orig_dec, vc, n_def, static_dec, fr = outcomes.get(vid, _default_outcome_for_vid(vid))
        pgs_s = f"{(n_def / n_acc):.3f}" if (n_def is not None and n_acc > 0) else "-"

        if is_a1:
            steps = 3 if idx % 2 == 0 else 4
            s_pts = [500 + idx] * steps
            s_cts = [100] * (steps - 1) + [1536 if fr == "length" else 120]
            s_frs = ["stop"] * (steps - 1) + [fr]
            pt = sum(s_pts)
            ct = sum(s_cts)
            rec: dict[str, Any] = {
                "vuln_id": vid,
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "finish_reason": fr,
                "latency_s": 5.0,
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
            }
        else:
            pt = pt_base + idx
            ct = 1536 if fr == "length" else ct_base
            rec = {
                "vuln_id": vid,
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "finish_reason": fr,
                "batch_wall_s": 50.0,
            }
        out_lines.append(json.dumps(rec, sort_keys=True))

        if prompt_jsonl is not None:
            is_empty = vid in (empty_vids or set())
            prompt_lines.append(json.dumps({
                "vuln_id": vid,
                "context_strategy": "empty" if is_empty else "naive:b6000",
                "context": [] if is_empty else [["app.py", 1, 5]],
            }, sort_keys=True))

        patch_rows.append([
            gid, arm_name, vid, 1, orig_dec, pgs_s, pgs_s,
            n_def if n_def is not None else "-", n_acc,
            static_dec if static_dec is not None else "-", vc, pt, ct,
        ])
        tol_dec = "edit_apply_fail" if orig_dec == "edit_apply_fail" else "patch_ready"
        tol_rows.append([gid, vid, 1, tol_dec, 1 if tol_dec == "patch_ready" else 0, 0, 0])

    _write_tsv(patches_path, patch_cols, patch_rows)
    _write_meta(
        meta_path,
        experiment=arm_name,
        oracle_version=oracle_version,
        variant_set=variant_set,
        n_pending=n_pending,
    )
    _write_tsv(tol_path, tol_cols, tol_rows)
    out_jsonl.write_text("\n".join(out_lines) + "\n", encoding="utf-8", newline="\n")
    if prompt_jsonl is not None:
        prompt_jsonl.write_text("\n".join(prompt_lines) + "\n", encoding="utf-8", newline="\n")

    return AN.ArmSpec(
        name=arm_name,
        label=label,
        kind="agent_a1" if is_a1 else "single",
        patches_paths=(patches_path,),
        meta_paths=(meta_path,),
        output_jsonl_paths=(out_jsonl,),
        tolerance_paths=(tol_path,),
        prompt_jsonl_path=prompt_jsonl,
    )


def _build_k3_arm_files(
    base_dir: Path,
    *,
    taint_spec: AN.ArmSpec,
    r1_outcomes: dict[str, tuple[str, str, int | None, str | None, str]],
    r2_outcomes: dict[str, tuple[str, str, int | None, str | None, str]] | None = None,
    r3_outcomes: dict[str, tuple[str, str, int | None, str | None, str]] | None = None,
    usable32: tuple[str, ...] = SYNTH_USABLE32,
    nv_set: frozenset[str] = SYNTH_NV_SET,
    accepted_per_nv: dict[str, int] | None = None,
) -> AN.ArmSpec:
    patch_cols = (
        "gen_id", "experiment", "vuln_id", "attempt", "original_decision",
        "pgs", "pgs_x", "n_defended", "n_accepted", "static_decision",
        "verdict_class", "prompt_tokens", "completion_tokens",
    )
    tol_cols = (
        "gen_id", "vuln_id", "attempt", "decision", "strict_ok",
        "lenient_edits", "delimiter_fixed_edits",
    )
    accepted_per_nv = accepted_per_nv or {}
    r2_outcomes = r2_outcomes or {}
    r3_outcomes = r3_outcomes or {}

    terminal = {"durable_fix", "plausible_unmeasured", "infra_or_timeout"}
    r1_active = [vid for vid in usable32 if r1_outcomes.get(vid, _default_outcome_for_vid(vid))[1] not in terminal]

    round_specs: list[tuple[str, list[str], dict[str, tuple[str, str, int | None, str | None, str]], int]] = []
    round_specs.append(("w9-k3-typed-t0-r2", r1_active, r2_outcomes, 5000))
    r2_active = [vid for vid in r1_active if r2_outcomes.get(vid, _default_outcome_for_vid(vid))[1] not in terminal]
    round_specs.append(("w9-k3-typed-t0-r3", r2_active, r3_outcomes, 6000))

    patches_paths = [taint_spec.patches_paths[0]]
    meta_paths = [taint_spec.meta_paths[0]]
    out_paths = [taint_spec.output_jsonl_paths[0]]
    tol_paths = [taint_spec.tolerance_paths[0]]

    final_verdicts: dict[str, str] = {
        vid: r1_outcomes.get(vid, _default_outcome_for_vid(vid))[1] for vid in usable32
    }
    for exp_name, active_vids, outs_map, gid_base in round_specs:
        edir = base_dir / exp_name
        ppath = edir / "report" / "patches.tsv"
        mpath = edir / "report" / "meta.tsv"
        tpath = edir / "runs" / exp_name / "tolerance.tsv"
        opath = base_dir / f"outputs_{exp_name}.jsonl"

        prows: list[list[Any]] = []
        trows: list[list[Any]] = []
        olines: list[str] = []
        for idx, vid in enumerate(active_vids):
            gid = gid_base + idx
            n_acc = accepted_per_nv.get(vid, 2) if vid in nv_set else 0
            orig_dec, vc, n_def, static_dec, fr = outs_map.get(vid, _default_outcome_for_vid(vid))
            final_verdicts[vid] = vc
            pgs_s = f"{(n_def / n_acc):.3f}" if (n_def is not None and n_acc > 0) else "-"
            pt = 5200 + idx
            ct = 250
            prows.append([
                gid, exp_name, vid, 1, orig_dec, pgs_s, pgs_s,
                n_def if n_def is not None else "-", n_acc,
                static_dec if static_dec is not None else "-", vc, pt, ct,
            ])
            trows.append([gid, vid, 1, "patch_ready", 1, 0, 0])
            olines.append(json.dumps({
                "vuln_id": vid,
                "prompt_tokens": pt,
                "completion_tokens": ct,
                "finish_reason": fr,
                "batch_wall_s": 25.0,
            }, sort_keys=True))

        _write_tsv(ppath, patch_cols, prows)
        _write_meta(mpath, experiment=exp_name)
        _write_tsv(tpath, tol_cols, trows)
        opath.write_text("\n".join(olines) + "\n", encoding="utf-8", newline="\n")

        patches_paths.append(ppath)
        meta_paths.append(mpath)
        tol_paths.append(tpath)
        out_paths.append(opath)

    counts: dict[str, int] = {}
    for vc in final_verdicts.values():
        counts[vc] = counts.get(vc, 0) + 1
    traj_path = base_dir / "trajectory_typed.json"
    traj_path.write_text(json.dumps({"final_counts": counts}, sort_keys=True), encoding="utf-8")

    return AN.ArmSpec(
        name=AN.ARM_K3_TYPED,
        label="AEGIS-K3 (typed)",
        kind="k3",
        patches_paths=tuple(patches_paths),
        meta_paths=tuple(meta_paths),
        output_jsonl_paths=tuple(out_paths),
        tolerance_paths=tuple(tol_paths),
        trajectory_json_path=traj_path,
    )


def _build_synthetic_world(
    tmp_path: Path,
    *,
    include_taint_naive: bool = False,
    taint_v2_outcomes: dict[str, tuple[str, str, int | None, str | None, str]] | None = None,
    taint_topk_outcomes: dict[str, tuple[str, str, int | None, str | None, str]] | None = None,
    loc_v2_outcomes: dict[str, tuple[str, str, int | None, str | None, str]] | None = None,
    loc_naive_outcomes: dict[str, tuple[str, str, int | None, str | None, str]] | None = None,
    taint_naive_outcomes: dict[str, tuple[str, str, int | None, str | None, str]] | None = None,
    a1_outcomes: dict[str, tuple[str, str, int | None, str | None, str]] | None = None,
    k3_r2_outcomes: dict[str, tuple[str, str, int | None, str | None, str]] | None = None,
    k3_r3_outcomes: dict[str, tuple[str, str, int | None, str | None, str]] | None = None,
    accepted_per_nv: dict[str, int] | None = None,
) -> tuple[Path, Path, list[AN.ArmSpec]]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    usable_path = tmp_path / "usable32.txt"
    usable_path.write_text("\n".join(SYNTH_USABLE32) + "\n", encoding="utf-8", newline="\n")
    ip_path = tmp_path / "evidence_ip_summary.tsv"
    _write_evidence_ip_summary(ip_path)

    tv2_outs = taint_v2_outcomes or {
        SYNTH_NV[0]: ("plausible", "durable_fix", 2, "clean", "stop"),
    }
    taint_spec = _build_single_arm_files(
        tmp_path,
        arm_name=AN.ARM_TAINT_V2,
        label="taint_v2 (AEGIS-1T)",
        outcomes=tv2_outs,
        accepted_per_nv=accepted_per_nv,
        pt_base=5000,
        ct_base=300,
        gen_id_start=100,
    )
    topk_spec = _build_single_arm_files(
        tmp_path,
        arm_name=AN.ARM_TAINT_TOPK,
        label="taint_topk",
        outcomes=taint_topk_outcomes or {},
        accepted_per_nv=accepted_per_nv,
        pt_base=4900,
        ct_base=280,
        gen_id_start=200,
    )
    loc_v2_spec = _build_single_arm_files(
        tmp_path,
        arm_name=AN.ARM_LOC_V2,
        label="loc_v2",
        outcomes=loc_v2_outcomes or {},
        accepted_per_nv=accepted_per_nv,
        pt_base=4800,
        ct_base=270,
        gen_id_start=300,
    )
    loc_naive_spec = _build_single_arm_files(
        tmp_path,
        arm_name=AN.ARM_LOC_NAIVE,
        label="loc_naive",
        outcomes=loc_naive_outcomes or {},
        accepted_per_nv=accepted_per_nv,
        pt_base=4200,
        ct_base=200,
        empty_vids={SYNTH_N0[0]},
        gen_id_start=400,
    )
    k3_spec = _build_k3_arm_files(
        tmp_path,
        taint_spec=taint_spec,
        r1_outcomes=tv2_outs,
        r2_outcomes=k3_r2_outcomes,
        r3_outcomes=k3_r3_outcomes,
        accepted_per_nv=accepted_per_nv,
    )
    a1_spec = _build_single_arm_files(
        tmp_path,
        arm_name=AN.ARM_AGENT_A1,
        label="A1",
        outcomes=a1_outcomes or {},
        accepted_per_nv=accepted_per_nv,
        is_a1=True,
        gen_id_start=700,
    )

    specs = [taint_spec, topk_spec, loc_v2_spec, loc_naive_spec, k3_spec, a1_spec]
    if include_taint_naive:
        specs.append(
            _build_single_arm_files(
                tmp_path,
                arm_name=AN.ARM_TAINT_NAIVE,
                label="taint_naive",
                outcomes=taint_naive_outcomes or {},
                accepted_per_nv=accepted_per_nv,
                pt_base=3900,
                ct_base=180,
                empty_vids=set(SYNTH_N0),
                gen_id_start=800,
            )
        )
    return usable_path, ip_path, specs


def _make_historical_records(
    *,
    durable_nv_indices: tuple[int, ...] = (0, 1),
    n0_unmeasured_indices: tuple[int, ...] = (0,),
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    durable_vids = {SYNTH_NV[i] for i in durable_nv_indices}
    unmeasured_vids = {SYNTH_N0[i] for i in n0_unmeasured_indices}
    for idx, vid in enumerate(SYNTH_USABLE32):
        if vid in durable_vids:
            records.append({
                "gen_id": 9000 + idx,
                "vuln_id": vid,
                "original_decision": "plausible",
                "pgs": 1.0,
                "n_defended": 2,
                "n_accepted": 2,
                "static_decision": "clean",
                "prompt_tokens": 3500 + idx,
                "completion_tokens": 200,
            })
        elif vid in unmeasured_vids:
            records.append({
                "gen_id": 9000 + idx,
                "vuln_id": vid,
                "original_decision": "plausible",
                "pgs": None,
                "n_defended": None,
                "n_accepted": 0,
                "static_decision": None,
                "prompt_tokens": 3500 + idx,
                "completion_tokens": 200,
            })
        else:
            records.append({
                "gen_id": 9000 + idx,
                "vuln_id": vid,
                "original_decision": "fail_exploit",
                "pgs": None,
                "n_defended": None,
                "n_accepted": 2 if vid in SYNTH_NV_SET else 0,
                "static_decision": None,
                "prompt_tokens": 3500 + idx,
                "completion_tokens": 200,
            })
    return records


# ------------------------------------------------------------------ 1. A3_pareto 27/27


def test_classify_pareto_3d_all_27_combinations_exact_cases():
    """(C, T, M) isaret uzayindaki tum 27 kombinasyon 4 ayrik ve kapsayici duruma eslenir."""
    case_counts = {1: 0, 2: 0, 3: 0, 4: 0}
    c_a1, t_a1, m_a1 = 5, 100_000, 50

    for c_sign in (-1, 0, 1):
        for t_sign in (-1, 0, 1):
            for m_sign in (-1, 0, 1):
                c_x = c_a1 + c_sign
                t_x = t_a1 + 1_000 * t_sign
                m_x = m_a1 + 10 * m_sign

                is_case1 = (
                    c_x >= c_a1
                    and t_x <= t_a1
                    and m_x <= m_a1
                    and (c_x > c_a1 or t_x < t_a1 or m_x < m_a1)
                )
                is_case2 = (
                    c_a1 >= c_x
                    and t_a1 <= t_x
                    and m_a1 <= m_x
                    and (c_a1 > c_x or t_a1 < t_x or m_a1 < m_x)
                )
                is_case3 = c_x == c_a1 and t_x == t_a1 and m_x == m_a1
                is_case4 = not (is_case1 or is_case2 or is_case3)

                # Karsilikli ayriklik ve kapsayicilik
                assert sum((is_case1, is_case2, is_case3, is_case4)) == 1

                res = AN.classify_pareto_3d(c_x, t_x, m_x, c_a1, t_a1, m_a1)
                case_counts[res.case] += 1

                if is_case1:
                    assert res.case == 1
                    assert res.decision == "tuttu"
                    assert res.label == "X_pareto_dominant"
                elif is_case2:
                    assert res.case == 2
                    assert res.decision == "tutmadı"
                    assert res.label == "A1_pareto_dominant"
                elif is_case3:
                    assert res.case == 3
                    assert res.decision == "tutmadı"
                    assert res.label == "equal_all_axes"
                    assert res.accuracy_tie is True
                    assert AN.TIE_PHRASE in res.note
                else:
                    assert res.case == 4
                    assert res.decision == "tutmadı"
                    assert res.label == "pareto_tradeoff"

                assert res.accuracy_tie is (c_sign == 0)
                if c_sign == 0:
                    assert AN.TIE_PHRASE in res.note
                else:
                    assert AN.TIE_PHRASE not in res.note

    assert sum(case_counts.values()) == 27
    assert case_counts == {1: 7, 2: 7, 3: 1, 4: 12}


def test_classify_pareto_3d_concrete_tradeoff_examples():
    # X daha az token ve cagri kullaniyor ama A1 daha fazla onardi -> Durum 4 degis-tokusu
    tradeoff = AN.classify_pareto_3d(1, 192664, 32, 2, 250000, 96)
    assert tradeoff.case == 4
    assert tradeoff.decision == "tutmadı"
    assert tradeoff.accuracy_tie is False

    # X esit onarimda kesinlikle daha ucuz -> Durum 1 tuttu + iki kol ayirt edilemedi notu
    dom_tie_c = AN.classify_pareto_3d(1, 192664, 32, 1, 200000, 32)
    assert dom_tie_c.case == 1
    assert dom_tie_c.decision == "tuttu"
    assert dom_tie_c.accuracy_tie is True
    assert AN.TIE_PHRASE in dom_tie_c.note


# ------------------------------------------------------------------ 2. Eslesmis kesin isaret testi


def test_exact_binomial_two_sided_p_values():
    assert AN.exact_binomial_two_sided_p(0, 0) == 1.0
    assert AN.exact_binomial_two_sided_p(1, 0) == 1.0
    assert AN.exact_binomial_two_sided_p(0, 1) == 1.0
    assert AN.exact_binomial_two_sided_p(3, 0) == pytest.approx(0.25)
    assert AN.exact_binomial_two_sided_p(0, 3) == pytest.approx(0.25)
    assert AN.exact_binomial_two_sided_p(2, 2) == 1.0
    assert AN.exact_binomial_two_sided_p(4, 0) == pytest.approx(0.125)
    assert AN.exact_binomial_two_sided_p(5, 0) == pytest.approx(0.0625)

    with pytest.raises(AnalysisError):
        AN.exact_binomial_two_sided_p(-1, 0)
    with pytest.raises(AnalysisError):
        AN.exact_binomial_two_sided_p(0, -1)


def test_paired_sign_test_ties_and_infra_discordant_tracking():
    nv = SYNTH_NV
    base_false = {vid: False for vid in nv}

    # n=0 -> p=1.0 + "iki kol ayırt edilemedi"
    tie_zero = AN.paired_sign_test(base_false, base_false, nv)
    assert tie_zero.n == 0
    assert tie_zero.wins == 0
    assert tie_zero.losses == 0
    assert tie_zero.p_value == 1.0
    assert tie_zero.tie is True
    assert tie_zero.note == AN.TIE_PHRASE
    assert tie_zero.infra_discordant_ids == ()

    # 1 vs 0 -> p=1.0
    a_one = {**base_false, nv[0]: True}
    one_zero = AN.paired_sign_test(a_one, base_false, nv)
    assert one_zero.n == 1
    assert one_zero.wins == 1
    assert one_zero.losses == 0
    assert one_zero.p_value == 1.0
    assert one_zero.tie is False
    assert one_zero.win_ids == (nv[0],)

    # 3 vs 0 -> p=0.25
    a_three = {**base_false, nv[0]: True, nv[1]: True, nv[2]: True}
    three_zero = AN.paired_sign_test(a_three, base_false, nv)
    assert three_zero.n == 3
    assert three_zero.wins == 3
    assert three_zero.losses == 0
    assert three_zero.p_value == pytest.approx(0.25)
    assert three_zero.tie is False

    # 1 vs 1 + infra uyumsuz cift takibi (yalnizca durable_fix vs infra_or_timeout ciftleri)
    a_map = {**base_false, nv[0]: True, nv[2]: True}
    b_map = {**base_false, nv[1]: True}
    verdicts_a = {vid: "official_exploit_failed" for vid in nv}
    verdicts_b = {vid: "official_exploit_failed" for vid in nv}
    verdicts_a[nv[0]] = "durable_fix"
    verdicts_b[nv[0]] = "infra_or_timeout"  # win + infra discordant
    verdicts_a[nv[1]] = "infra_or_timeout"
    verdicts_b[nv[1]] = "durable_fix"       # loss + infra discordant
    verdicts_a[nv[2]] = "durable_fix"
    verdicts_b[nv[2]] = "official_exploit_failed"  # normal win (infra degil)
    verdicts_a[nv[3]] = "infra_or_timeout"
    verdicts_b[nv[3]] = "infra_or_timeout"  # her ikisi infra -> uyumsuz cift degil

    res = AN.paired_sign_test(a_map, b_map, nv, verdicts_a=verdicts_a, verdicts_b=verdicts_b)
    assert res.wins == 2
    assert res.losses == 1
    assert res.n == 3
    assert res.p_value == 1.0
    assert res.win_ids == (nv[0], nv[2])
    assert res.loss_ids == (nv[1],)
    assert res.infra_discordant_ids == (nv[0], nv[1])

    # Esit ama sifir olmayan (1 vs 1) -> tie=True ve iki kol ayirt edilemedi
    res_tie = AN.paired_sign_test(
        {**base_false, nv[0]: True},
        {**base_false, nv[1]: True},
        nv,
    )
    assert res_tie.n == 2
    assert res_tie.wins == 1
    assert res_tie.losses == 1
    assert res_tie.p_value == 1.0
    assert res_tie.tie is True
    assert res_tie.note == AN.TIE_PHRASE

    with pytest.raises(AnalysisError):
        AN.paired_sign_test({nv[0]: True}, base_false, nv)


# ------------------------------------------------------------------ 3. Dogrulama kapilari


def test_n0_plausible_with_missing_static_decision_raises_and_valid_static_passes(tmp_path):
    # N_0 = 17 icinde plausible + static_decision == "-" -> AnalysisError
    d_bad = tmp_path / "bad_dash"
    usable_path, ip_path, specs = _build_synthetic_world(
        d_bad,
        loc_naive_outcomes={SYNTH_N0[0]: ("plausible", "plausible_unmeasured", None, "-", "stop")},
    )
    with pytest.raises(AnalysisError, match="static_decision"):
        AN.run_analysis(
            usable32_path=usable_path,
            arm_specs=specs,
            evidence_ip_summary_path=ip_path,
        )

    # N_0 = 17 icinde plausible + static_decision == "" -> AnalysisError
    d_empty = tmp_path / "bad_empty"
    usable_path2, ip_path2, specs2 = _build_synthetic_world(
        d_empty,
        loc_naive_outcomes={SYNTH_N0[0]: ("plausible", "plausible_unmeasured", None, "", "stop")},
    )
    with pytest.raises(AnalysisError, match="static_decision"):
        AN.run_analysis(
            usable32_path=usable_path2,
            arm_specs=specs2,
            evidence_ip_summary_path=ip_path2,
        )

    # N_0 = 17 icinde plausible + gecerli static_decision ("clean", "new_critical", "infra_error") -> basarili
    d_ok = tmp_path / "ok_n0"
    usable_path3, ip_path3, specs3 = _build_synthetic_world(
        d_ok,
        loc_naive_outcomes={
            SYNTH_N0[0]: ("plausible", "plausible_unmeasured", None, "clean", "stop"),
            SYNTH_N0[1]: ("plausible", "new_static_vulnerability", None, "new_critical", "stop"),
            SYNTH_N0[2]: ("plausible", "infra_or_timeout", None, "infra_error", "stop"),
        },
    )
    bundle = AN.run_analysis(
        usable32_path=usable_path3,
        arm_specs=specs3,
        evidence_ip_summary_path=ip_path3,
    )
    loc_naive = bundle.arms[AN.ARM_LOC_NAIVE]
    assert loc_naive.plausible_unmeasured_n0 == 1
    assert loc_naive.plausible_n32 == 3


def test_validation_guards_pending_oracle_variant_set_and_missing_row(tmp_path):
    # 1) pending > 0 (patches.tsv verdict_class='pending' VE meta.tsv n_pending=1)
    d_pend = tmp_path / "pend_patch"
    usable, ip_p, specs = _build_synthetic_world(
        d_pend,
        loc_naive_outcomes={SYNTH_N0[0]: ("pending", "pending", None, None, "stop")},
    )
    with pytest.raises(AnalysisError, match="pending"):
        AN.run_analysis(usable32_path=usable, arm_specs=specs, evidence_ip_summary_path=ip_p)

    d_meta_pend = tmp_path / "pend_meta"
    d_meta_pend.mkdir()
    spec_pend = _build_single_arm_files(d_meta_pend, arm_name="x", label="x", n_pending=1)
    with pytest.raises(AnalysisError, match="n_pending"):
        AN.load_arm_summary(spec_pend, SYNTH_USABLE32)

    # 2) oracle_version != "v2.1"
    d_ov = tmp_path / "bad_ov"
    d_ov.mkdir()
    spec_ov = _build_single_arm_files(d_ov, arm_name="x", label="x", oracle_version="v2")
    with pytest.raises(AnalysisError, match="oracle_version"):
        AN.load_arm_summary(spec_ov, SYNTH_USABLE32)

    # 3) variant_set uyusmazligi (meta.tsv + kollar arasi N_V farki)
    d_vs = tmp_path / "bad_vset"
    d_vs.mkdir()
    spec_vs = _build_single_arm_files(d_vs, arm_name="x", label="x", variant_set="deadbeef" * 8)
    with pytest.raises(AnalysisError, match="variant_set"):
        AN.load_arm_summary(spec_vs, SYNTH_USABLE32)

    d_nv_mismatch = tmp_path / "nv_mismatch"
    d_nv_mismatch.mkdir()
    arm_a = AN.load_arm_summary(
        _build_single_arm_files(d_nv_mismatch / "a", arm_name="a", label="a", nv_set=frozenset(SYNTH_USABLE32[:15])),
        SYNTH_USABLE32,
    )
    arm_b = AN.load_arm_summary(
        _build_single_arm_files(d_nv_mismatch / "b", arm_name="b", label="b", nv_set=frozenset(SYNTH_USABLE32[1:16])),
        SYNTH_USABLE32,
    )
    with pytest.raises(AnalysisError, match="N_V=15"):
        AN.validate_shared_nv_ids([arm_a, arm_b])

    # 4) usable32 satir eksikligi (patches.tsv icinde 31 satir)
    d_miss = tmp_path / "missing_row"
    d_miss.mkdir()
    spec_miss = _build_single_arm_files(d_miss, arm_name="x", label="x")
    p_path = spec_miss.patches_paths[0]
    p_lines = p_path.read_text(encoding="utf-8").splitlines()
    p_path.write_text("\n".join(p_lines[:-1]) + "\n", encoding="utf-8")
    with pytest.raises(AnalysisError, match="usable32"):
        AN.load_arm_summary(spec_miss, SYNTH_USABLE32)

    # 5) load_usable32 eksik veya yinelenen satir
    bad_u = tmp_path / "bad_u32.txt"
    bad_u.write_text("\n".join(SYNTH_USABLE32[:31]) + "\n", encoding="utf-8")
    with pytest.raises(AnalysisError, match="32"):
        AN.load_usable32(bad_u)

    dup_u = tmp_path / "dup_u32.txt"
    dup_u.write_text("\n".join(list(SYNTH_USABLE32[:31]) + [SYNTH_USABLE32[0]]) + "\n", encoding="utf-8")
    with pytest.raises(AnalysisError, match="yinelenen"):
        AN.load_usable32(dup_u)


def test_k3_chain_mismatch_and_jsonl_token_mismatch_raise(tmp_path):
    usable, ip_p, specs = _build_synthetic_world(tmp_path)
    k3_spec = next(s for s in specs if s.name == AN.ARM_K3_TYPED)

    # JSONL token toplami patches.tsv ile uyusmazsa AnalysisError
    a1_spec = next(s for s in specs if s.name == AN.ARM_AGENT_A1)
    jpath = a1_spec.output_jsonl_paths[0]
    rows = [json.loads(line) for line in jpath.read_text(encoding="utf-8").splitlines() if line.strip()]
    rows[0]["step_prompt_tokens"][0] += 1
    rows[0]["prompt_tokens"] += 1
    jpath.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    with pytest.raises(AnalysisError, match="token toplami"):
        AN.load_arm_summary(a1_spec, SYNTH_USABLE32)

    # K3 Tur 2 satirindan biri silinirse uyelik zinciri hatasi
    r2_patches = k3_spec.patches_paths[1]
    r2_lines = r2_patches.read_text(encoding="utf-8").splitlines()
    r2_patches.write_text("\n".join(r2_lines[:-1]) + "\n", encoding="utf-8")
    with pytest.raises(AnalysisError, match="uyelik zinciri"):
        AN.load_arm_summary(k3_spec, SYNTH_USABLE32)


# ------------------------------------------------------------------ 4. Opsiyonel taint_naive ve tarihsel kol


def test_optional_taint_naive_present_vs_omitted(tmp_path):
    d_omit = tmp_path / "omit"
    u1, ip1, specs_omit = _build_synthetic_world(d_omit, include_taint_naive=False)
    b_omit = AN.run_analysis(usable32_path=u1, arm_specs=specs_omit, evidence_ip_summary_path=ip1)
    hyp_ids_omit = [h.hypothesis_id for h in b_omit.hypotheses]
    assert hyp_ids_omit == ["A1_loc", "A2_taint", "A3_pareto", "A3_pareto_k3"]
    assert AN.ARM_TAINT_NAIVE not in b_omit.arms
    assert AN.ARM_TAINT_NAIVE not in b_omit.pareto_tsv
    a1_loc = next(h for h in b_omit.hypotheses if h.hypothesis_id == "A1_loc")
    assert a1_loc.decision == "tutmadı"
    assert a1_loc.sign_test.n == 0
    assert a1_loc.sign_test.p_value == 1.0
    assert AN.TIE_PHRASE in a1_loc.note
    a2_taint = next(h for h in b_omit.hypotheses if h.hypothesis_id == "A2_taint")
    assert a2_taint.decision == "tuttu"
    assert a2_taint.sign_test.wins == 1 and a2_taint.sign_test.losses == 0
    assert a2_taint.sign_test.p_value == 1.0
    assert a2_taint.pre_observed is True

    d_inc = tmp_path / "include"
    u2, ip2, specs_inc = _build_synthetic_world(d_inc, include_taint_naive=True)
    b_inc = AN.run_analysis(usable32_path=u2, arm_specs=specs_inc, evidence_ip_summary_path=ip2)
    hyp_ids_inc = [h.hypothesis_id for h in b_inc.hypotheses]
    assert hyp_ids_inc == ["A1_loc", "A2_taint", "A2_taint_naive", "A3_pareto", "A3_pareto_k3"]
    sec = next(h for h in b_inc.hypotheses if h.hypothesis_id == "A2_taint_naive")
    assert sec.role == "secondary"
    assert sec.decision == "tuttu"
    assert b_inc.arms[AN.ARM_TAINT_NAIVE].empty_no_seed == 17
    assert b_inc.arms[AN.ARM_LOC_NAIVE].empty_none_fit == 1
    assert f"{AN.ARM_TAINT_NAIVE}\tv2.1\tcontext\tempty=no_seed\t17\t32\t17/32" in b_inc.verdicts_tsv
    assert f"{AN.ARM_LOC_NAIVE}\tv2.1\tcontext\tempty=none_fit\t1\t32\t1/32" in b_inc.verdicts_tsv


def test_historical_baseline_strictly_excluded_from_v21_hypotheses(tmp_path):
    u, ip_p, specs = _build_synthetic_world(tmp_path)
    hist_2 = AN.build_historical_baseline_from_records(
        _make_historical_records(durable_nv_indices=(0, 1), n0_unmeasured_indices=(0,)),
        SYNTH_USABLE32,
        SYNTH_NV_SET,
    )
    hist_15 = AN.build_historical_baseline_from_records(
        _make_historical_records(durable_nv_indices=tuple(range(15)), n0_unmeasured_indices=(0,)),
        SYNTH_USABLE32,
        SYNTH_NV_SET,
    )

    b_none = AN.run_analysis(usable32_path=u, arm_specs=specs, evidence_ip_summary_path=ip_p)
    b_hist2 = AN.run_analysis(
        usable32_path=u, arm_specs=specs, evidence_ip_summary_path=ip_p, historical_baseline=hist_2
    )
    b_hist15 = AN.run_analysis(
        usable32_path=u, arm_specs=specs, evidence_ip_summary_path=ip_p, historical_baseline=hist_15
    )

    # Hipotez sonuclari tarihsel referanstan tamamen bagimsizdir
    assert b_hist2.hypotheses == b_none.hypotheses
    assert b_hist15.hypotheses == b_none.hypotheses
    assert AN.HISTORICAL_EXPERIMENT not in b_hist2.hypotheses_tsv
    assert AN.HISTORICAL_EXPERIMENT not in {h.arm_a for h in b_hist2.hypotheses}
    assert AN.HISTORICAL_EXPERIMENT not in {h.arm_b for h in b_hist2.hypotheses}

    # Tarihsel referans pareto/k1_pgs/rapor icinde ayri v2 satiri olarak yer alir
    assert hist_2.durable_nv == 2
    assert hist_2.plausible_n32 == 3
    assert hist_2.plausible_unmeasured_n0 == 1
    assert f"{AN.HISTORICAL_EXPERIMENT}\ttarihsel referans (mukemmel lokalizasyon, v2)\tall_32\tv2\t1\t" in b_hist2.pareto_tsv
    assert f"{AN.HISTORICAL_EXPERIMENT}\tv2\tarm_summary\tdurable_fix_nv\tALL\t-\t2\t15\t2/15" in b_hist2.k1_pgs_tsv
    assert AN.HISTORICAL_EXPERIMENT in b_hist2.report_markdown


def test_load_historical_baseline_from_sqlite_readonly(tmp_path):
    db_path = tmp_path / "hist.db"
    conn = DB.connect(db_path)
    try:
        exp_id = DB.get_or_create_experiment(conn, AN.HISTORICAL_EXPERIMENT)
        for idx, vid in enumerate(SYNTH_USABLE32):
            gid = DB.log_generation(
                conn,
                experiment_id=exp_id,
                vuln_id=vid,
                attempt=1,
                model="m",
                provider="p",
                prompt_version="v1",
                prompt_tokens=3000 + idx,
                completion_tokens=150,
            )
            if vid == SYNTH_NV[0]:
                # Eski edit_apply_fail satirinin uzerine en guncel v2 karari yazilir
                DB.log_evaluation(
                    conn, generation_id=gid, oracle_kind="original",
                    decision="edit_apply_fail", oracle_version="v2",
                )
                DB.log_evaluation(
                    conn, generation_id=gid, oracle_kind="original",
                    decision="plausible", oracle_version="v2",
                )
                DB.log_evaluation(
                    conn, generation_id=gid, oracle_kind="variant",
                    variant_id="v1", decision="defended", apply_ok=True,
                    oracle_version="v2", variant_set=AN.EXPECTED_VARIANT_SET,
                )
                DB.log_static_evaluation(
                    conn, generation_id=gid, decision="clean", oracle_version="semgrep-1.100.0/test"
                )
            elif vid == SYNTH_N0[0]:
                # v2 doneminde N_0 plausible icin static kaydi olmayabilir
                DB.log_evaluation(
                    conn, generation_id=gid, oracle_kind="original",
                    decision="plausible", oracle_version="v2",
                )
            else:
                DB.log_evaluation(
                    conn, generation_id=gid, oracle_kind="original",
                    decision="fail_exploit", oracle_version="v2",
                )
    finally:
        conn.close()

    hist = AN.load_historical_baseline(db_path, SYNTH_USABLE32, SYNTH_NV_SET)
    assert hist.oracle_version == "v2"
    assert hist.durable_nv == 1
    assert hist.plausible_n32 == 2
    assert hist.plausible_unmeasured_n0 == 1
    assert hist.unmeasured_plausible_ids == (SYNTH_N0[0],)


# ------------------------------------------------------------------ 5. Sifir '%' ve K1/PGS yama vs ornek duzeyi


def test_zero_percent_in_report_and_write_guard(tmp_path):
    u, ip_p, specs = _build_synthetic_world(tmp_path)
    bundle = AN.run_analysis(usable32_path=u, arm_specs=specs, evidence_ip_summary_path=ip_p)
    assert "%" not in bundle.report_markdown

    bad_bundle = dataclasses.replace(bundle, report_markdown=bundle.report_markdown + "\n50% yasak\n")
    with pytest.raises(AnalysisError, match="'%'"):
        AN.write_analysis_outputs(bad_bundle, tmp_path / "bad_out")


def test_k1_pgs_patch_level_vs_sample_level_misleading_fix_rate(tmp_path):
    """K3 yorungesinde ayni ornekten birden cok yaniltici plausible yama uretildiginde
    yama duzeyi ile ornek duzeyi yaniltici onarım orani dogru ayrisir.
    """
    accepted_counts = {vid: (4 if vid == SYNTH_NV[0] else 2) for vid in SYNTH_NV}
    r1_outs = {
        # Ornek 1 (N_V): Tur 1 yaniltici plausible (1/4 defended, PGS=0.25) -> Tur 2'ye gecer
        SYNTH_NV[0]: ("plausible", "variant_exploit_failed", 1, "clean", "stop"),
        # Ornek 2 (N_V): Tur 1 PGS=1.0 ama new_static_vulnerability (yaniltici degil)
        SYNTH_NV[1]: ("plausible", "new_static_vulnerability", 2, "new_critical", "stop"),
        # Ornek 3 (N_0): Tur 1 plausible_unmeasured (n_accepted=0 -> PGS paydasina girmez)
        SYNTH_N0[0]: ("plausible", "plausible_unmeasured", None, "clean", "stop"),
    }
    r2_outs = {
        # Ornek 1 (N_V): Tur 2 yine yaniltici plausible (2/4 defended, PGS=0.50) -> Tur 3'e gecer
        SYNTH_NV[0]: ("plausible", "variant_exploit_failed", 2, "clean", "stop"),
    }
    r3_outs = {
        # Ornek 1 (N_V): Tur 3 durable_fix (4/4 defended, PGS=1.00)
        SYNTH_NV[0]: ("plausible", "durable_fix", 4, "clean", "stop"),
    }

    u, ip_p, specs = _build_synthetic_world(
        tmp_path,
        taint_v2_outcomes=r1_outs,
        k3_r2_outcomes=r2_outs,
        k3_r3_outcomes=r3_outs,
        accepted_per_nv=accepted_counts,
    )
    bundle = AN.run_analysis(usable32_path=u, arm_specs=specs, evidence_ip_summary_path=ip_p)
    k3 = bundle.arms[AN.ARM_K3_TYPED]

    # Olculen plausible yamalar: NV[0] Tur 1 (1/4), NV[1] Tur 1 (2/2), NV[0] Tur 2 (2/4), NV[0] Tur 3 (4/4) -> 4 yama, 2'si yaniltici
    assert k3.k1_patch_measured == 4
    assert k3.k1_patch_misleading == 2
    # Olculen plausible ornekler: {NV[0], NV[1]} -> 2 ornek, 1'i yaniltici
    assert k3.k1_sample_measured == 2
    assert k3.k1_sample_misleading == 1
    assert k3.k1_variant_defended == 1 + 2 + 2 + 4
    assert k3.k1_variant_accepted == 4 + 2 + 4 + 4

    with open(tmp_path / "k1_check.tsv", "w", encoding="utf-8", newline="") as fh:
        fh.write(bundle.k1_pgs_tsv)
    rows = list(csv.DictReader((tmp_path / "k1_check.tsv").read_text(encoding="utf-8").splitlines(), delimiter="\t"))
    k3_patch_row = next(
        r for r in rows if r["arm"] == AN.ARM_K3_TYPED and r["metric"] == "misleading_fix_rate_patch"
    )
    k3_sample_row = next(
        r for r in rows if r["arm"] == AN.ARM_K3_TYPED and r["metric"] == "misleading_fix_rate_sample"
    )
    assert k3_patch_row["ratio"] == "2/4"
    assert k3_sample_row["ratio"] == "1/2"


# ------------------------------------------------------------------ 6. AST sizinti testi


def test_ast_zero_leakage_in_analyzer_and_cli():
    """Analiz modulu ve CLI AST icinde varyant/payload/patch/log referansi icermemelidir."""
    forbidden_terms = (
        "data/variants",
        "payload_expr",
        "pv/",
        "patches/",
        "eval.log",
        "run.log",
    )
    hits: list[tuple[str, str, str]] = []
    for fpath in (ANALYZER_PATH, CLI_PATH):
        tree = ast.parse(fpath.read_text(encoding="utf-8"), filename=str(fpath))
        for node in ast.walk(tree):
            candidates: list[str] = []
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                candidates.append(node.value)
            elif isinstance(node, ast.Name):
                candidates.append(node.id)
            elif isinstance(node, ast.Attribute):
                candidates.append(node.attr)
            elif isinstance(node, ast.alias):
                candidates.append(node.name)
                if node.asname:
                    candidates.append(node.asname)
            for text in candidates:
                for term in forbidden_terms:
                    if term in text:
                        hits.append((fpath.name, term, text))
    assert hits == []


# ------------------------------------------------------------------ 7. End-to-end dry-run ve CLI run --overwrite


def test_dry_run_end_to_end_determinism_and_readonly_prod():
    cli = _load_cli_module()
    prod_rq23 = ROOT / "data" / "results" / "rq2_rq3"
    before_files = sorted(p.name for p in prod_rq23.iterdir()) if prod_rq23.exists() else []
    db_path = ROOT / "data" / "aegis.db"
    db_mtime_before = db_path.stat().st_mtime_ns if db_path.exists() else None

    res = cli.run_dry_run(ROOT)
    assert res["status"] == "ok"
    assert res["zero_percent_ok"] is True
    assert res["n_arms"] == 7
    assert res["files"] == sorted(AN.OUTPUT_FILENAMES)

    proc = subprocess.run(
        [sys.executable, str(CLI_PATH), "dry-run"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert "OK dry-run: iki kosu bayt bayt ayni" in proc.stdout

    after_files = sorted(p.name for p in prod_rq23.iterdir()) if prod_rq23.exists() else []
    assert after_files == before_files
    if db_mtime_before is not None:
        assert db_path.stat().st_mtime_ns == db_mtime_before


def test_cli_run_determinism_and_overwrite_guard(tmp_path):
    cli = _load_cli_module()
    world_dir = tmp_path / "world"
    u, ip_p, specs = _build_synthetic_world(world_dir, include_taint_naive=True)

    db_path = tmp_path / "aegis.db"
    conn = DB.connect(db_path)
    try:
        exp_id = DB.get_or_create_experiment(conn, AN.HISTORICAL_EXPERIMENT)
        for rec in _make_historical_records():
            gid = DB.log_generation(
                conn,
                experiment_id=exp_id,
                vuln_id=rec["vuln_id"],
                attempt=1,
                model="m",
                provider="p",
                prompt_version="v1",
                prompt_tokens=rec["prompt_tokens"],
                completion_tokens=rec["completion_tokens"],
            )
            DB.log_evaluation(
                conn,
                generation_id=gid,
                oracle_kind="original",
                decision=rec["original_decision"],
                oracle_version="v2",
            )
            if rec["original_decision"] == "plausible" and rec["vuln_id"] in SYNTH_NV_SET:
                DB.log_evaluation(
                    conn,
                    generation_id=gid,
                    oracle_kind="variant",
                    variant_id="v1",
                    decision="defended",
                    apply_ok=True,
                    oracle_version="v2",
                    variant_set=AN.EXPECTED_VARIANT_SET,
                )
                DB.log_static_evaluation(
                    conn, generation_id=gid, decision="clean", oracle_version="semgrep-1.100.0/test"
                )
    finally:
        conn.close()

    out_a = tmp_path / "out_a"
    out_b = tmp_path / "out_b"

    written_a = cli.run_cli_analysis(
        root=world_dir,
        out_dir=out_a,
        overwrite=False,
        usable32_path=u,
        db_path=db_path,
        evidence_ip_summary_path=ip_p,
        arm_specs=specs,
    )
    written_b = cli.run_cli_analysis(
        root=world_dir,
        out_dir=out_b,
        overwrite=False,
        usable32_path=u,
        db_path=db_path,
        evidence_ip_summary_path=ip_p,
        arm_specs=specs,
    )

    assert sorted(written_a) == sorted(AN.OUTPUT_FILENAMES)
    for fn in AN.OUTPUT_FILENAMES:
        assert written_a[fn].read_bytes() == written_b[fn].read_bytes()
    assert "%" not in written_a["RQ2_RQ3_SONUC.md"].read_text(encoding="utf-8")

    # --overwrite olmadan tekrar yazim engellenmeli
    sentinel_before = written_a["summary.json"].read_bytes()
    with pytest.raises(AnalysisError, match="--overwrite"):
        cli.run_cli_analysis(
            root=world_dir,
            out_dir=out_a,
            overwrite=False,
            usable32_path=u,
            db_path=db_path,
            evidence_ip_summary_path=ip_p,
            arm_specs=specs,
        )
    assert written_a["summary.json"].read_bytes() == sentinel_before

    bundle = AN.run_analysis(
        usable32_path=u,
        arm_specs=specs,
        evidence_ip_summary_path=ip_p,
        historical_db_path=db_path,
    )
    AN.write_analysis_outputs(bundle, out_a, overwrite=True)
    assert written_a["summary.json"].read_bytes() == sentinel_before

    # CLI run --overwrite guard'ini gercek argparser uzerinden test et (gecici root duzeniyle)
    cli_root = tmp_path / "cli_root"
    mvp = cli_root / "data" / "results" / "mvp"
    outs = cli_root / "data" / "outputs"
    prompts = cli_root / "data" / "prompts"
    (cli_root / "data" / "scan").mkdir(parents=True)
    (cli_root / "data" / "results" / "evidence_ip").mkdir(parents=True)
    (cli_root / "data" / "results" / "rq4").mkdir(parents=True)
    mvp.mkdir(parents=True)
    outs.mkdir(parents=True)
    prompts.mkdir(parents=True)
    (cli_root / "data" / "scan" / "usable32.txt").write_text(
        u.read_text(encoding="utf-8"), encoding="utf-8"
    )
    (cli_root / "data" / "results" / "evidence_ip" / "summary.tsv").write_text(
        ip_p.read_text(encoding="utf-8"), encoding="utf-8"
    )
    import shutil
    shutil.copy2(db_path, cli_root / "data" / "aegis.db")
    for s in specs:
        if s.kind == "k3":
            for idx, rname in enumerate((AN.ARM_TAINT_V2, "w9-k3-typed-t0-r2", "w9-k3-typed-t0-r3")):
                (mvp / rname / "report").mkdir(parents=True, exist_ok=True)
                (mvp / rname / "runs" / rname).mkdir(parents=True, exist_ok=True)
                shutil.copy2(s.patches_paths[idx], mvp / rname / "report" / "patches.tsv")
                shutil.copy2(s.meta_paths[idx], mvp / rname / "report" / "meta.tsv")
                shutil.copy2(s.tolerance_paths[idx], mvp / rname / "runs" / rname / "tolerance.tsv")
                out_name = (
                    "outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl"
                    if idx == 0
                    else f"outputs_{rname}.jsonl"
                )
                shutil.copy2(s.output_jsonl_paths[idx], outs / out_name)
            shutil.copy2(s.trajectory_json_path, cli_root / "data" / "results" / "rq4" / "trajectory_typed.json")
        else:
            (mvp / s.name / "report").mkdir(parents=True, exist_ok=True)
            (mvp / s.name / "runs" / s.name).mkdir(parents=True, exist_ok=True)
            shutil.copy2(s.patches_paths[0], mvp / s.name / "report" / "patches.tsv")
            shutil.copy2(s.meta_paths[0], mvp / s.name / "report" / "meta.tsv")
            shutil.copy2(s.tolerance_paths[0], mvp / s.name / "runs" / s.name / "tolerance.tsv")
            out_map = {
                AN.ARM_TAINT_V2: "outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl",
                AN.ARM_TAINT_TOPK: "outputs_aegis_evidence_v1_taint_topk_b6000_t0.jsonl",
                AN.ARM_LOC_V2: "outputs_aegis_evidence_v1_loc_v2_b6000_t0.jsonl",
            }
            shutil.copy2(s.output_jsonl_paths[0], outs / out_map.get(s.name, f"outputs_{s.name}.jsonl"))
            if s.prompt_jsonl_path is not None:
                p_name = (
                    "aegis_evidence_v1_loc_naive_b6000.jsonl"
                    if s.name == AN.ARM_LOC_NAIVE
                    else "aegis_evidence_v1_taint_naive_b6000.jsonl"
                )
                shutil.copy2(s.prompt_jsonl_path, prompts / p_name)

    cli_out = tmp_path / "cli_out"
    assert cli.main(["run", "--root", str(cli_root), "--out", str(cli_out)]) == 0
    assert cli.main(["run", "--root", str(cli_root), "--out", str(cli_out)]) == 1
    assert cli.main(["run", "--root", str(cli_root), "--out", str(cli_out), "--overwrite"]) == 0


def test_agent_a1_p2_separate_secondary_reporting_and_no_p2_identical(tmp_path):
    d_base = tmp_path / "without_p2"
    u_base, ip_base, specs_base = _build_synthetic_world(
        d_base,
        taint_v2_outcomes={SYNTH_NV[0]: ("plausible", "durable_fix", 2, "clean", "stop")},
        a1_outcomes={},
    )
    b_without = AN.run_analysis(
        usable32_path=u_base, arm_specs=specs_base, evidence_ip_summary_path=ip_base
    )
    assert [h.hypothesis_id for h in b_without.hypotheses] == [
        "A1_loc",
        "A2_taint",
        "A3_pareto",
        "A3_pareto_k3",
    ]
    assert AN.ARM_AGENT_A1_P2 not in b_without.arms
    assert AN.ARM_AGENT_A1_P2 not in b_without.report_markdown
    assert "Post-Hoc" not in b_without.report_markdown
    a3_plain = next(h for h in b_without.hypotheses if h.hypothesis_id == "A3_pareto")
    assert a3_plain.note == a3_plain.pareto.note

    # -p2 kolu eklendiginde ayri ikincil satir/bolum olarak raporlanir ve ana A1 ile toplanmaz.
    d_p2 = tmp_path / "with_p2"
    u_p2, ip_p2, specs_p2 = _build_synthetic_world(
        d_p2,
        taint_v2_outcomes={SYNTH_NV[0]: ("plausible", "durable_fix", 2, "clean", "stop")},
        a1_outcomes={},
    )
    p2_spec = _build_single_arm_files(
        d_p2,
        arm_name=AN.ARM_AGENT_A1_P2,
        label="A1 -p2 (post-hoc ayristirici toleransi)",
        outcomes={
            SYNTH_NV[0]: ("plausible", "durable_fix", 2, "clean", "stop"),
            SYNTH_NV[1]: ("plausible", "durable_fix", 2, "clean", "stop"),
        },
        is_a1=True,
        gen_id_start=950,
    )
    # -p2 JSONL kayitlarina zorunlu tool_call_parser ve n_bare_json_tool_calls ekle.
    p2_jsonl = p2_spec.output_jsonl_paths[0]
    p2_rows = [json.loads(ln) for ln in p2_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
    for r in p2_rows:
        r["tool_call_parser"] = AN.TOOL_CALL_PARSER_P2
        r["n_bare_json_tool_calls"] = 1
    p2_jsonl.write_text("\n".join(json.dumps(r, sort_keys=True) for r in p2_rows) + "\n", encoding="utf-8", newline="\n")

    b_with = AN.run_analysis(
        usable32_path=u_p2,
        arm_specs=[*specs_p2, p2_spec],
        evidence_ip_summary_path=ip_p2,
    )
    assert "%" not in b_with.report_markdown
    assert [h.hypothesis_id for h in b_with.hypotheses] == [
        "A1_loc",
        "A2_taint",
        "A3_pareto",
        "A3_pareto_k3",
        "A3_pareto_p2",
        "A3_pareto_k3_p2",
    ]
    a3_main = next(h for h in b_with.hypotheses if h.hypothesis_id == "A3_pareto")
    a3_p2 = next(h for h in b_with.hypotheses if h.hypothesis_id == "A3_pareto_p2")
    assert a3_main.role == "primary"
    assert a3_main.arm_b == AN.ARM_AGENT_A1
    assert a3_main.c_b_nv == 0
    assert "birincil karar" in a3_main.note

    assert a3_p2.role == "secondary"
    assert a3_p2.arm_b == AN.ARM_AGENT_A1_P2
    assert a3_p2.c_b_nv == 2
    assert "post-hoc ayrıştırıcı toleransı" in a3_p2.note
    # taint_v2 (C=1) vs A1 -p2 (C=2, daha fazla cagri/token) -> A1 Pareto baskin degil ama Durum 4 degis-tokusu (tutmadi) veya Durum 2 (A1 baskin)
    assert a3_p2.pareto is not None

    # Ana A1 ve -p2 satirlari ayridir ve toplanmaz.
    assert b_with.arms[AN.ARM_AGENT_A1].durable_nv == 0
    assert b_with.arms[AN.ARM_AGENT_A1_P2].durable_nv == 2
    assert b_with.arms[AN.ARM_AGENT_A1_P2].a1_metrics["n_bare_json_tool_calls"] == 32
    assert f"{AN.ARM_AGENT_A1_P2}\tv2.1\ta1_parser\tn_bare_json_tool_calls\t32\t" in b_with.verdicts_tsv
    assert "post-hoc ayrıştırıcı toleransı" in b_with.report_markdown
    assert f"## 8. Post-Hoc Ayrıştırıcı Toleransı (`{AN.ARM_AGENT_A1_P2}`)" in b_with.report_markdown

    # pareto.tsv icinde her iki kol ayri satirda ve kendi durable_fix degerleriyle olmali.
    par_rows = list(csv.DictReader(b_with.pareto_tsv.splitlines(), delimiter="\t"))
    a1_par = next(r for r in par_rows if r["arm"] == AN.ARM_AGENT_A1 and r["subset"] == "all_32")
    p2_par = next(r for r in par_rows if r["arm"] == AN.ARM_AGENT_A1_P2 and r["subset"] == "all_32")
    assert a1_par["durable_fix_nv"] == "0/15"
    assert p2_par["durable_fix_nv"] == "2/15"

    # CLI build_default_arm_specs: -p2 dosyasi varsa dahil eder, --omit varsa atlar.
    cli = _load_cli_module()
    mvp = d_p2 / "data" / "results" / "mvp"
    outs = d_p2 / "data" / "outputs"
    (mvp / AN.ARM_AGENT_A1_P2 / "report").mkdir(parents=True, exist_ok=True)
    outs.mkdir(parents=True, exist_ok=True)
    (mvp / AN.ARM_AGENT_A1_P2 / "report" / "patches.tsv").write_text(
        p2_spec.patches_paths[0].read_text(encoding="utf-8"), encoding="utf-8"
    )
    (mvp / AN.ARM_AGENT_A1_P2 / "report" / "meta.tsv").write_text(
        p2_spec.meta_paths[0].read_text(encoding="utf-8"), encoding="utf-8"
    )
    (outs / f"outputs_{AN.ARM_AGENT_A1_P2}.jsonl").write_text(
        p2_jsonl.read_text(encoding="utf-8"), encoding="utf-8"
    )
    auto_specs = cli.build_default_arm_specs(d_p2)
    assert any(s.name == AN.ARM_AGENT_A1_P2 for s in auto_specs)
    omit_specs = cli.build_default_arm_specs(d_p2, include_agent_a1_p2=False)
    assert all(s.name != AN.ARM_AGENT_A1_P2 for s in omit_specs)


# ------------------------------------------------------------------ 8. H10-5 & H10-2


def _make_p2_spec(
    base_dir: Path,
    *,
    outcomes: dict[str, tuple[str, str, int | None, str | None, str]],
    prompt_tokens_per_step: int | None = None,
) -> AN.ArmSpec:
    p2_spec = _build_single_arm_files(
        base_dir,
        arm_name=AN.ARM_AGENT_A1_P2,
        label="A1 -p2 (post-hoc ayristirici toleransi)",
        outcomes=outcomes,
        is_a1=True,
        gen_id_start=950,
    )
    p2_jsonl = p2_spec.output_jsonl_paths[0]
    p2_rows = [json.loads(ln) for ln in p2_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
    pt_by_vid: dict[str, int] = {}
    for rec in p2_rows:
        rec["tool_call_parser"] = AN.TOOL_CALL_PARSER_P2
        rec["n_bare_json_tool_calls"] = 1
        if prompt_tokens_per_step is not None:
            s_pts = [prompt_tokens_per_step] * int(rec["n_agent_steps"])
            rec["step_prompt_tokens"] = s_pts
            rec["prompt_tokens"] = sum(s_pts)
        pt_by_vid[rec["vuln_id"]] = int(rec["prompt_tokens"])
    p2_jsonl.write_text(
        "\n".join(json.dumps(r, sort_keys=True) for r in p2_rows) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    if prompt_tokens_per_step is not None:
        p_path = p2_spec.patches_paths[0]
        lines = p_path.read_text(encoding="utf-8").splitlines()
        header = lines[0].split("\t")
        pt_idx = header.index("prompt_tokens")
        vid_idx = header.index("vuln_id")
        updated = [lines[0]]
        for ln in lines[1:]:
            cols = ln.split("\t")
            cols[pt_idx] = str(pt_by_vid[cols[vid_idx]])
            updated.append("\t".join(cols))
        p_path.write_text("\n".join(updated) + "\n", encoding="utf-8", newline="\n")
    return p2_spec


def _populate_cli_root(
    cli_root: Path,
    *,
    u_path: Path,
    ip_path: Path,
    specs: list[AN.ArmSpec],
    include_eval_summary: bool = False,
    include_baselines_summary: bool = False,
) -> None:
    import shutil

    mvp = cli_root / "data" / "results" / "mvp"
    outs = cli_root / "data" / "outputs"
    prompts = cli_root / "data" / "prompts"
    (cli_root / "data" / "scan").mkdir(parents=True, exist_ok=True)
    (cli_root / "data" / "results" / "evidence_ip").mkdir(parents=True, exist_ok=True)
    (cli_root / "data" / "results" / "rq4").mkdir(parents=True, exist_ok=True)
    mvp.mkdir(parents=True, exist_ok=True)
    outs.mkdir(parents=True, exist_ok=True)
    prompts.mkdir(parents=True, exist_ok=True)
    (cli_root / "data" / "scan" / "usable32.txt").write_text(
        u_path.read_text(encoding="utf-8"), encoding="utf-8", newline="\n"
    )
    (cli_root / "data" / "results" / "evidence_ip" / "summary.tsv").write_text(
        ip_path.read_text(encoding="utf-8"), encoding="utf-8", newline="\n"
    )

    db_path = cli_root / "data" / "aegis.db"
    conn = DB.connect(db_path)
    try:
        exp_id = DB.get_or_create_experiment(conn, AN.HISTORICAL_EXPERIMENT)
        for rec in _make_historical_records():
            gid = DB.log_generation(
                conn,
                experiment_id=exp_id,
                vuln_id=rec["vuln_id"],
                attempt=1,
                model="m",
                provider="p",
                prompt_version="v1",
                prompt_tokens=rec["prompt_tokens"],
                completion_tokens=rec["completion_tokens"],
            )
            DB.log_evaluation(
                conn,
                generation_id=gid,
                oracle_kind="original",
                decision=rec["original_decision"],
                oracle_version="v2",
            )
            if rec["original_decision"] == "plausible" and rec["vuln_id"] in SYNTH_NV_SET:
                DB.log_evaluation(
                    conn,
                    generation_id=gid,
                    oracle_kind="variant",
                    variant_id="v1",
                    decision="defended",
                    apply_ok=True,
                    oracle_version="v2",
                    variant_set=AN.EXPECTED_VARIANT_SET,
                )
                DB.log_static_evaluation(
                    conn, generation_id=gid, decision="clean", oracle_version="semgrep-1.100.0/test"
                )
    finally:
        conn.close()

    out_map = {
        AN.ARM_TAINT_V2: "outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl",
        AN.ARM_TAINT_TOPK: "outputs_aegis_evidence_v1_taint_topk_b6000_t0.jsonl",
        AN.ARM_LOC_V2: "outputs_aegis_evidence_v1_loc_v2_b6000_t0.jsonl",
    }
    for s in specs:
        if s.kind == "k3":
            for idx, rname in enumerate((AN.ARM_TAINT_V2, "w9-k3-typed-t0-r2", "w9-k3-typed-t0-r3")):
                (mvp / rname / "report").mkdir(parents=True, exist_ok=True)
                (mvp / rname / "runs" / rname).mkdir(parents=True, exist_ok=True)
                shutil.copy2(s.patches_paths[idx], mvp / rname / "report" / "patches.tsv")
                shutil.copy2(s.meta_paths[idx], mvp / rname / "report" / "meta.tsv")
                shutil.copy2(s.tolerance_paths[idx], mvp / rname / "runs" / rname / "tolerance.tsv")
                out_name = out_map[AN.ARM_TAINT_V2] if idx == 0 else f"outputs_{rname}.jsonl"
                shutil.copy2(s.output_jsonl_paths[idx], outs / out_name)
            shutil.copy2(s.trajectory_json_path, cli_root / "data" / "results" / "rq4" / "trajectory_typed.json")
        else:
            (mvp / s.name / "report").mkdir(parents=True, exist_ok=True)
            (mvp / s.name / "runs" / s.name).mkdir(parents=True, exist_ok=True)
            shutil.copy2(s.patches_paths[0], mvp / s.name / "report" / "patches.tsv")
            shutil.copy2(s.meta_paths[0], mvp / s.name / "report" / "meta.tsv")
            if s.tolerance_paths:
                shutil.copy2(s.tolerance_paths[0], mvp / s.name / "runs" / s.name / "tolerance.tsv")
            if s.output_jsonl_paths:
                shutil.copy2(s.output_jsonl_paths[0], outs / out_map.get(s.name, f"outputs_{s.name}.jsonl"))
            if s.prompt_jsonl_path is not None:
                p_name = (
                    "aegis_evidence_v1_loc_naive_b6000.jsonl"
                    if s.name == AN.ARM_LOC_NAIVE
                    else "aegis_evidence_v1_taint_naive_b6000.jsonl"
                )
                shutil.copy2(s.prompt_jsonl_path, prompts / p_name)

    if include_eval_summary:
        eval_rows = [
            ["ALL", "gap_median;algo=final;arm=taint;B=6000", "0.000274"],
            ["ALL", "gap_max;algo=final;arm=taint;B=6000", "0.003228"],
            ["ALL", "gap_median;algo=final;arm=loc;B=6000", "0.000625"],
            ["ALL", "gap_max;algo=final;arm=loc;B=6000", "0.002948"],
        ]
        _write_tsv(
            cli_root / "data" / "results" / "evidence_eval" / "summary.tsv",
            ("scope", "key", "value"),
            eval_rows,
        )

    if include_baselines_summary:
        base_rows = [
            ["ALL", "empty;base=naive;arm=loc;B=6000", 1, 32],
            ["ALL", "empty;base=naive;arm=taint;B=6000", len(SYNTH_N0), 32],
        ]
        _write_tsv(
            cli_root / "data" / "results" / "evidence_baselines" / "summary.tsv",
            ("scope", "key", "numerator", "denominator"),
            base_rows,
        )


def test_a1_loc_decision_rules_win_loss_and_nonzero_tie(tmp_path):
    # 1) kazanma > kaybetme -> tuttu
    u1, ip1, specs1 = _build_synthetic_world(
        tmp_path / "win",
        loc_v2_outcomes={
            SYNTH_NV[0]: ("plausible", "durable_fix", 2, "clean", "stop"),
            SYNTH_NV[1]: ("plausible", "durable_fix", 2, "clean", "stop"),
        },
        loc_naive_outcomes={
            SYNTH_NV[2]: ("plausible", "durable_fix", 2, "clean", "stop"),
        },
    )
    b1 = AN.run_analysis(usable32_path=u1, arm_specs=specs1, evidence_ip_summary_path=ip1)
    h1 = next(h for h in b1.hypotheses if h.hypothesis_id == "A1_loc")
    assert h1.decision == "tuttu"
    assert h1.c_a_nv == 2
    assert h1.c_b_nv == 1
    assert h1.sign_test.wins == 2
    assert h1.sign_test.losses == 1
    assert h1.sign_test.tie is False

    # 2) kaybetme > kazanma -> tutmadi
    u2, ip2, specs2 = _build_synthetic_world(
        tmp_path / "loss",
        loc_v2_outcomes={
            SYNTH_NV[0]: ("plausible", "durable_fix", 2, "clean", "stop"),
        },
        loc_naive_outcomes={
            SYNTH_NV[1]: ("plausible", "durable_fix", 2, "clean", "stop"),
            SYNTH_NV[2]: ("plausible", "durable_fix", 2, "clean", "stop"),
        },
    )
    b2 = AN.run_analysis(usable32_path=u2, arm_specs=specs2, evidence_ip_summary_path=ip2)
    h2 = next(h for h in b2.hypotheses if h.hypothesis_id == "A1_loc")
    assert h2.decision == "tutmadı"
    assert h2.c_a_nv == 1
    assert h2.c_b_nv == 2
    assert h2.sign_test.wins == 1
    assert h2.sign_test.losses == 2
    assert h2.sign_test.tie is False
    assert AN.TIE_PHRASE not in h2.note

    # 3) kazanma = kaybetme > 0 -> tutmadi ve 'iki kol ayirt edilemedi' dili
    u3, ip3, specs3 = _build_synthetic_world(
        tmp_path / "tie_nonzero",
        loc_v2_outcomes={
            SYNTH_NV[0]: ("plausible", "durable_fix", 2, "clean", "stop"),
        },
        loc_naive_outcomes={
            SYNTH_NV[1]: ("plausible", "durable_fix", 2, "clean", "stop"),
        },
    )
    b3 = AN.run_analysis(usable32_path=u3, arm_specs=specs3, evidence_ip_summary_path=ip3)
    h3 = next(h for h in b3.hypotheses if h.hypothesis_id == "A1_loc")
    assert h3.decision == "tutmadı"
    assert h3.c_a_nv == 1
    assert h3.c_b_nv == 1
    assert h3.sign_test.wins == 1
    assert h3.sign_test.losses == 1
    assert h3.sign_test.n == 2
    assert h3.sign_test.tie is True
    assert AN.TIE_PHRASE in h3.note
    assert AN.TIE_PHRASE in b3.report_markdown


def test_a3_pareto_p2_and_k3_p2_case1_and_case4(tmp_path):
    # Durum 1 (X baskin -> tuttu): taint_v2 (C=2) ve k3 (C=3), A1-p2 (C=1, daha yuksek token ve cagri)
    d1 = tmp_path / "case1"
    u1, ip1, specs1 = _build_synthetic_world(
        d1,
        taint_v2_outcomes={
            SYNTH_NV[0]: ("plausible", "durable_fix", 2, "clean", "stop"),
            SYNTH_NV[1]: ("plausible", "durable_fix", 2, "clean", "stop"),
        },
        k3_r2_outcomes={
            SYNTH_NV[2]: ("plausible", "durable_fix", 2, "clean", "stop"),
        },
    )
    p2_case1 = _make_p2_spec(
        d1,
        outcomes={SYNTH_NV[0]: ("plausible", "durable_fix", 2, "clean", "stop")},
        prompt_tokens_per_step=6000,
    )
    b1 = AN.run_analysis(usable32_path=u1, arm_specs=[*specs1, p2_case1], evidence_ip_summary_path=ip1)
    h1_p2 = next(h for h in b1.hypotheses if h.hypothesis_id == "A3_pareto_p2")
    h1_k3_p2 = next(h for h in b1.hypotheses if h.hypothesis_id == "A3_pareto_k3_p2")
    assert h1_p2.role == "secondary"
    assert h1_p2.decision == "tuttu"
    assert h1_p2.pareto is not None
    assert h1_p2.pareto.case == 1
    assert h1_p2.pareto.label == "X_pareto_dominant"
    assert h1_k3_p2.role == "secondary"
    assert h1_k3_p2.decision == "tuttu"
    assert h1_k3_p2.pareto is not None
    assert h1_k3_p2.pareto.case == 1
    assert h1_k3_p2.pareto.label == "X_pareto_dominant"

    # Durum 4 (Pareto degis-tokusu -> tutmadi): A1-p2 daha yuksek C ve daha dusuk token, X daha az cagri
    d4 = tmp_path / "case4"
    u4, ip4, specs4 = _build_synthetic_world(
        d4,
        taint_v2_outcomes={
            SYNTH_NV[0]: ("plausible", "durable_fix", 2, "clean", "stop"),
        },
        k3_r2_outcomes={
            SYNTH_NV[1]: ("plausible", "durable_fix", 2, "clean", "stop"),
        },
    )
    p2_case4 = _make_p2_spec(
        d4,
        outcomes={
            SYNTH_NV[0]: ("plausible", "durable_fix", 2, "clean", "stop"),
            SYNTH_NV[1]: ("plausible", "durable_fix", 2, "clean", "stop"),
            SYNTH_NV[2]: ("plausible", "durable_fix", 2, "clean", "stop"),
        },
    )
    b4 = AN.run_analysis(usable32_path=u4, arm_specs=[*specs4, p2_case4], evidence_ip_summary_path=ip4)
    h4_p2 = next(h for h in b4.hypotheses if h.hypothesis_id == "A3_pareto_p2")
    h4_k3_p2 = next(h for h in b4.hypotheses if h.hypothesis_id == "A3_pareto_k3_p2")
    assert h4_p2.role == "secondary"
    assert h4_p2.decision == "tutmadı"
    assert h4_p2.pareto is not None
    assert h4_p2.pareto.case == 4
    assert h4_p2.pareto.label == "pareto_tradeoff"
    assert h4_k3_p2.role == "secondary"
    assert h4_k3_p2.decision == "tutmadı"
    assert h4_k3_p2.pareto is not None
    assert h4_k3_p2.pareto.case == 4
    assert h4_k3_p2.pareto.label == "pareto_tradeoff"


def test_format_arm_inventory_pure_function(tmp_path):
    cli = _load_cli_module()
    inv_clean = cli.ArmInventory(included_arms=(AN.ARM_TAINT_V2, AN.ARM_LOC_NAIVE))
    txt_clean = cli.format_arm_inventory(inv_clean)
    assert txt_clean == f"dahil: {AN.ARM_TAINT_V2}, {AN.ARM_LOC_NAIVE}"
    assert "atlandi" not in txt_clean

    inv_skip = cli.ArmInventory(
        included_arms=(AN.ARM_TAINT_V2,),
        skipped_arms=(
            cli.SkippedArm(name=AN.ARM_TAINT_NAIVE, reason="rapor yok"),
            cli.SkippedArm(name=AN.ARM_AGENT_A1_P2, reason="--omit-agent-a1-p2"),
        ),
        skipped_files=(
            cli.SkippedOptionalFile(
                scope=AN.ARM_LOC_NAIVE,
                kind="tolerance",
                path=tmp_path / "tolerance.tsv",
            ),
        ),
    )
    txt_skip = cli.format_arm_inventory(inv_skip)
    lines = txt_skip.splitlines()
    assert lines[0] == f"dahil: {AN.ARM_TAINT_V2}"
    assert f"atlandi (kol): {AN.ARM_TAINT_NAIVE} (rapor yok)" in lines[1]
    assert f"atlandi (kol): {AN.ARM_AGENT_A1_P2} (--omit-agent-a1-p2)" in lines[2]
    assert f"atlandi (dosya): {AN.ARM_LOC_NAIVE} tolerance: {tmp_path / 'tolerance.tsv'}" in lines[3]


def test_cli_explicit_missing_paths_raise_error(tmp_path, capsys):
    cli = _load_cli_module()
    world_dir = tmp_path / "world"
    u, ip_p, specs = _build_synthetic_world(world_dir, include_taint_naive=False)
    cli_root = tmp_path / "cli_root"
    _populate_cli_root(cli_root, u_path=u, ip_path=ip_p, specs=specs)

    missing_file = tmp_path / "missing.jsonl"
    missing_dir = tmp_path / "missing_dir"
    empty_dir = tmp_path / "empty_taint_dir"
    empty_dir.mkdir()

    for flag, bad_path in (
        ("--w10-loc-naive-output", missing_file),
        ("--w10-loc-naive-prompt", missing_file),
        ("--w10-loc-naive-dir", missing_dir),
        ("--w10-taint-naive-dir", missing_dir),
        ("--w10-taint-naive-dir", empty_dir),
        ("--w10-taint-naive-output", missing_file),
        ("--w10-taint-naive-prompt", missing_file),
        ("--w10-agent-a1-dir", missing_dir),
        ("--w10-agent-a1-output", missing_file),
        ("--w10-agent-a1-p2-dir", missing_dir),
        ("--w10-agent-a1-p2-dir", empty_dir),
        ("--w10-agent-a1-p2-output", missing_file),
        ("--evidence-eval-summary", tmp_path / "missing_eval.tsv"),
        ("--evidence-baselines-summary", tmp_path / "missing_base.tsv"),
    ):
        out_err = tmp_path / "out_err"
        rc = cli.main(["run", "--root", str(cli_root), "--out", str(out_err), flag, str(bad_path)])
        captured = capsys.readouterr()
        assert rc == 1
        assert "HATA: AnalysisError" in captured.err
        assert not out_err.exists()

    with pytest.raises(AnalysisError):
        cli.build_default_arm_specs(cli_root, w10_loc_naive_output=missing_file)
    with pytest.raises(AnalysisError):
        cli.build_default_arm_specs(cli_root, w10_taint_naive_dir=empty_dir)


def test_cli_auto_inventory_taint_naive_missing_and_all_present(tmp_path, capsys):
    cli = _load_cli_module()

    # 1) Otomatik secimde taint_naive raporu yokken envanterde 'atlandi' satiri ve ciktilar uretilir
    world_no_taint = tmp_path / "world_no_taint"
    u1, ip1, specs1 = _build_synthetic_world(world_no_taint, include_taint_naive=False)
    cli_no_taint = tmp_path / "cli_no_taint"
    _populate_cli_root(cli_no_taint, u_path=u1, ip_path=ip1, specs=specs1)

    out_no_taint = tmp_path / "out_no_taint"
    rc1 = cli.main(["run", "--root", str(cli_no_taint), "--out", str(out_no_taint)])
    cap1 = capsys.readouterr()
    assert rc1 == 0
    assert "dahil:" in cap1.err
    assert f"atlandi (kol): {AN.ARM_TAINT_NAIVE} (rapor yok" in cap1.err
    assert f"atlandi (kol): {AN.ARM_AGENT_A1_P2} (rapor yok" in cap1.err
    for fn in AN.OUTPUT_FILENAMES:
        assert (out_no_taint / fn).is_file()
    assert "atlandi" not in (out_no_taint / "RQ2_RQ3_SONUC.md").read_text(encoding="utf-8")

    # 2) Tum kollar ve istege bagli dosyalar varken envanterde atlanan yok (yalniz 'dahil: ...')
    world_all = tmp_path / "world_all"
    u2, ip2, specs2 = _build_synthetic_world(world_all, include_taint_naive=True)
    p2_spec = _make_p2_spec(
        world_all,
        outcomes={SYNTH_NV[1]: ("plausible", "durable_fix", 2, "clean", "stop")},
    )
    cli_all = tmp_path / "cli_all"
    _populate_cli_root(
        cli_all,
        u_path=u2,
        ip_path=ip2,
        specs=[*specs2, p2_spec],
        include_eval_summary=True,
        include_baselines_summary=True,
    )

    out_all = tmp_path / "out_all"
    rc2 = cli.main(["run", "--root", str(cli_all), "--out", str(out_all)])
    cap2 = capsys.readouterr()
    assert rc2 == 0
    err_lines = cap2.err.strip().splitlines()
    assert len(err_lines) == 1
    assert err_lines[0].startswith("dahil: ")
    assert AN.ARM_TAINT_NAIVE in err_lines[0]
    assert AN.ARM_AGENT_A1_P2 in err_lines[0]
    assert "atlandi" not in cap2.err
