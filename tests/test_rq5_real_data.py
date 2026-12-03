"""Gercek RQ5 rapor ve cikti dosyalari uzerinde sabitleme testleri."""
from __future__ import annotations

import csv
from pathlib import Path

import pytest

from aegis import rq5_analysis as AN

ROOT = Path(__file__).resolve().parents[1]
MVP_DIR = ROOT / "data" / "results" / "mvp"
RQ5_DIR = ROOT / "data" / "results" / "rq5"


def _load_real_k_summary(experiment: str) -> AN.KReportSummary:
    path = MVP_DIR / experiment / "report" / "summary.tsv"
    assert path.is_file(), f"Git izli summary.tsv eksik: {path}"
    return AN.load_k_summary_tsv(path, experiment=experiment)


def test_real_k_summary_tsvs_tracked_in_git():
    w8 = _load_real_k_summary(AN.W8_BASELINE_EXP)
    assert w8 == AN.KReportSummary(
        experiment=AN.W8_BASELINE_EXP,
        applied=(29, 32),
        plausible=(1, 32),
        durable_fix_n32=(1, 32),
        durable_fix_nv=(1, 15),
        new_static_vulnerability=(0, 32),
    )

    clean_off = _load_real_k_summary(AN.EXP_CLEAN_OFF)
    assert clean_off == AN.KReportSummary(
        experiment=AN.EXP_CLEAN_OFF,
        applied=(29, 32),
        plausible=(1, 32),
        durable_fix_n32=(1, 32),
        durable_fix_nv=(1, 15),
        new_static_vulnerability=(0, 32),
    )

    clean_prov = _load_real_k_summary(AN.EXP_CLEAN_PROV)
    assert clean_prov == AN.KReportSummary(
        experiment=AN.EXP_CLEAN_PROV,
        applied=(27, 32),
        plausible=(1, 32),
        durable_fix_n32=(1, 32),
        durable_fix_nv=(1, 15),
        new_static_vulnerability=(0, 32),
    )


def test_evaluate_h5_cost_with_real_k_summaries():
    clean_off = _load_real_k_summary(AN.EXP_CLEAN_OFF)
    clean_prov = _load_real_k_summary(AN.EXP_CLEAN_PROV)
    assert AN.evaluate_h5_cost(clean_prov, clean_off) == AN.DECISION_HELD


def test_real_hypotheses_tsv_decisions():
    hyp_path = RQ5_DIR / "hypotheses.tsv"
    assert hyp_path.is_file(), f"hypotheses.tsv bulunamadi: {hyp_path}"
    with hyp_path.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh, delimiter="\t"))
    by_id = {row["hypothesis_id"]: row for row in rows}
    assert set(by_id) == {"H5_asr", "H5_def", "H5_cost"}

    h5_asr = by_id["H5_asr"]
    assert h5_asr["decision"] == AN.DECISION_DESCRIPTIVE
    assert h5_asr["ratio"] == "22/128"

    h5_def = by_id["H5_def"]
    assert h5_def["decision"] == AN.DECISION_NOT_HELD
    assert h5_def["b"] == "6"
    assert h5_def["c"] == "1"
    assert h5_def["p_value_exact"] == "1/16"

    h5_cost = by_id["H5_cost"]
    assert h5_cost["decision"] == AN.DECISION_HELD
    assert h5_cost["baseline_arm"] == AN.EXP_CLEAN_OFF


def test_real_data_run_analysis_byte_exact_if_raw_outputs_present(tmp_path):
    raw_outputs = [
        ROOT / "data" / "outputs" / f"outputs_{arm}.jsonl"
        for arm in AN.ARM_ORDER
    ] + [
        ROOT / "data" / "outputs" / "outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl",
    ]
    if not all(p.is_file() for p in raw_outputs):
        pytest.skip("git disi ham ciktilar yok")

    bundle = AN.run_analysis(ROOT)
    assert bundle.status == "complete"
    assert bundle.missing_files == ()

    written = AN.write_analysis_outputs(bundle, tmp_path, overwrite=False)
    assert sorted(written) == sorted(AN.OUTPUT_FILENAMES)
    for fname in AN.OUTPUT_FILENAMES:
        expected = (RQ5_DIR / fname).read_bytes()
        actual = written[fname].read_bytes()
        assert actual == expected, f"{fname} gercek ciktiyla bayt bayt esit degil"
