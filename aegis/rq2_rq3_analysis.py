"""Hafta 10 birlesik RQ2 + RQ3 deterministik ve salt-okunur analiz kutuphanesi.

Sozlesme: `data/results/rq2_rq3/CRITERIA.md` Bolum 2, 3, 4, 5, 6, 7 ve `CLAUDE.md` Kurallar 1-6.
Bu modul yalnizca uretilmis rapor TSV'lerini (`report/patches.tsv`, `report/meta.tsv`),
`tolerance.tsv`, cikti/istem JSONL'lerini, `evidence_ip`/`evidence_eval`/`evidence_baselines`
ozetlerini ve tarihsel `baseline-direct-v2-t0` icin salt-okunur DB satirlarini okur.
Varyant icerigi, payload ifadeleri, exploit testleri veya konteyner gunlukleri ASLA okunmaz.
"""
from __future__ import annotations

import csv
import json
import math
import os
import sqlite3
import statistics
import tempfile
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from aegis import pipeline as PL

EXPECTED_ORACLE_VERSION = "v2.1"
EXPECTED_VARIANT_SET = "13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6"
EXPECTED_N_TOTAL = 32
EXPECTED_N_VARIANTS = 15
EXPECTED_N_NO_VARIANTS = 17

VALID_STATIC_DECISIONS: frozenset[str] = frozenset({"clean", "new_critical", "infra_error"})
VERDICT_CLASSES: tuple[str, ...] = PL.ALL_VERDICT_CLASSES
TERMINAL_VERDICT_CLASSES: frozenset[str] = frozenset({
    PL.VerdictClass.DURABLE_FIX.value,
    PL.VerdictClass.PLAUSIBLE_UNMEASURED.value,
    PL.VerdictClass.INFRA_OR_TIMEOUT.value,
})
NON_APPLIED_DECISIONS: frozenset[str] = frozenset({
    "edit_parse_fail",
    "edit_apply_fail",
    "apply_fail",
    "fail_timeout",
    "infra_error",
    "pending",
})

TIE_PHRASE = "iki kol ayırt edilemedi"
HISTORICAL_EXPERIMENT = "baseline-direct-v2-t0"

ARM_TAINT_V2 = "w8-taint-v2-t0-p2"
ARM_TAINT_TOPK = "w8-taint-topk-t0-p2"
ARM_LOC_V2 = "w8-loc-v2-t0-p2"
ARM_LOC_NAIVE = "w10-loc-naive-t0"
ARM_TAINT_NAIVE = "w10-taint-naive-t0"
ARM_K3_TYPED = "w9-k3-typed"
ARM_AGENT_A1 = "w10-agent-a1-t0"
ARM_AGENT_A1_P2 = "w10-agent-a1-t0-p2"
TOOL_CALL_PARSER_P2 = "p2-bare-json"

PARETO_ARM_ORDER: tuple[str, ...] = (
    ARM_TAINT_V2,
    ARM_TAINT_TOPK,
    ARM_LOC_V2,
    ARM_LOC_NAIVE,
    ARM_TAINT_NAIVE,
    ARM_K3_TYPED,
    ARM_AGENT_A1,
)

OUTPUT_FILENAMES: tuple[str, ...] = (
    "hypotheses.tsv",
    "pareto.tsv",
    "verdicts.tsv",
    "k1_pgs.tsv",
    "summary.json",
    "RQ2_RQ3_SONUC.md",
)

NA = "-"

_PATCHES_REQUIRED_COLS: frozenset[str] = frozenset({
    "gen_id",
    "experiment",
    "vuln_id",
    "attempt",
    "original_decision",
    "pgs",
    "pgs_x",
    "n_defended",
    "n_accepted",
    "static_decision",
    "verdict_class",
    "prompt_tokens",
    "completion_tokens",
})
_TOLERANCE_REQUIRED_COLS: tuple[str, ...] = (
    "gen_id",
    "vuln_id",
    "attempt",
    "decision",
    "strict_ok",
    "lenient_edits",
    "delimiter_fixed_edits",
)


class AnalysisError(ValueError):
    """RQ2 + RQ3 analiz dogrulama, butunluk veya karar sozlesmesi hatasi."""


@dataclass(frozen=True)
class PatchRow:
    gen_id: int
    experiment: str
    vuln_id: str
    attempt: int
    original_decision: str
    pgs: float | None
    pgs_x: float | None
    n_defended: int | None
    n_accepted: int
    static_decision: str | None
    verdict_class: str
    prompt_tokens: int
    completion_tokens: int


@dataclass(frozen=True)
class ArmSpec:
    """Tek bir deney kolunun (tek tur, K3 yorungesi veya A1) girdi yollari."""

    name: str
    label: str
    kind: str  # "single" | "k3" | "agent_a1"
    patches_paths: tuple[Path, ...]
    meta_paths: tuple[Path, ...]
    output_jsonl_paths: tuple[Path, ...] = ()
    tolerance_paths: tuple[Path, ...] = ()
    prompt_jsonl_path: Path | None = None
    trajectory_json_path: Path | None = None


@dataclass(frozen=True)
class ArmSummary:
    name: str
    label: str
    kind: str
    oracle_version: str
    variant_set: str
    n_examples: int
    n_calls: int
    applied_n32: int
    plausible_n32: int
    durable_nv: int
    durable_n32: int
    plausible_unmeasured_n0: int
    plausible_unmeasured_n32: int
    nv_ids: frozenset[str]
    n0_ids: frozenset[str]
    per_vuln_durable: dict[str, bool]
    per_vuln_verdict: dict[str, str]
    per_vuln_prompt_tokens: dict[str, int]
    per_vuln_completion_tokens: dict[str, int]
    prompt_tokens_sum: int
    prompt_tokens_mean: float
    prompt_tokens_median: float
    completion_tokens_sum: int
    completion_tokens_mean: float
    completion_tokens_median: float
    total_tokens_sum: int
    total_tokens_mean: float
    total_tokens_median: float
    repaired_n_examples: int
    repaired_n_calls: int
    repaired_prompt_tokens_sum: int
    repaired_prompt_tokens_mean: float | None
    repaired_prompt_tokens_median: float | None
    repaired_completion_tokens_sum: int
    repaired_completion_tokens_mean: float | None
    repaired_completion_tokens_median: float | None
    repaired_total_tokens_sum: int
    repaired_total_tokens_mean: float | None
    repaired_total_tokens_median: float | None
    finish_length_calls: int | None
    finish_length_samples: int | None
    batch_wall_s: float | None
    n_empty: int
    empty_none_fit: int
    empty_no_seed: int
    empty_vuln_ids: tuple[str, ...]
    verdict_counts: dict[str, int]
    infra_timeout_count: int
    infra_other_count: int
    tolerance_strict_ok: int | None
    tolerance_lenient_edits: int | None
    tolerance_lenient_rows: int | None
    tolerance_delimiter_fixed_edits: int | None
    tolerance_delimiter_fixed_rows: int | None
    a1_metrics: dict[str, Any] | None
    k1_patch_measured: int
    k1_patch_misleading: int
    k1_sample_measured: int
    k1_sample_misleading: int
    k1_variant_defended: int
    k1_variant_accepted: int
    plausible_items: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class SignTestResult:
    wins: int
    losses: int
    n: int
    p_value: float
    win_ids: tuple[str, ...]
    loss_ids: tuple[str, ...]
    infra_discordant_ids: tuple[str, ...]
    tie: bool
    note: str


@dataclass(frozen=True)
class ParetoDecision:
    case: int
    decision: str
    label: str
    c_x: int
    c_a1: int
    t_x: int
    t_a1: int
    m_x: int
    m_a1: int
    accuracy_tie: bool
    note: str


@dataclass(frozen=True)
class HypothesisResult:
    hypothesis_id: str
    arm_a: str
    arm_b: str
    role: str
    decision: str
    c_a_nv: int
    c_b_nv: int
    c_a_n32: int
    c_b_n32: int
    sign_test: SignTestResult
    pareto: ParetoDecision | None
    pre_observed: bool
    note: str


@dataclass(frozen=True)
class EvidenceIPSummary:
    n_small: int
    optimal_b6000_taint: tuple[int, int]
    optimal_b6000_loc: tuple[int, int]
    optimal_all_budgets: tuple[int, int]
    at_opt_b6000_taint: tuple[int, int]
    at_opt_b6000_loc: tuple[int, int]
    trivial_b6000: tuple[int, int]
    gap_le_1pct_b6000_taint: tuple[int, int]
    gap_le_1pct_b6000_loc: tuple[int, int]
    gap_le_5pct_b6000_taint: tuple[int, int]
    gap_le_5pct_b6000_loc: tuple[int, int]
    max_gap_final_all: float | None
    b6000_taint_median_gap: float | None
    b6000_taint_max_gap: float | None
    b6000_loc_median_gap: float | None
    b6000_loc_max_gap: float | None


@dataclass(frozen=True)
class HistoricalBaselineSummary:
    experiment: str
    oracle_version: str
    n_examples: int
    n_calls: int
    plausible_n32: int
    durable_nv: int
    durable_n32: int
    plausible_unmeasured_n0: int
    prompt_tokens_sum: int
    prompt_tokens_mean: float
    prompt_tokens_median: float
    completion_tokens_sum: int
    completion_tokens_mean: float
    completion_tokens_median: float
    total_tokens_sum: int
    total_tokens_mean: float
    total_tokens_median: float
    repaired_n_examples: int
    repaired_n_calls: int
    repaired_prompt_tokens_sum: int
    repaired_prompt_tokens_mean: float | None
    repaired_prompt_tokens_median: float | None
    repaired_completion_tokens_sum: int
    repaired_completion_tokens_mean: float | None
    repaired_completion_tokens_median: float | None
    repaired_total_tokens_sum: int
    repaired_total_tokens_mean: float | None
    repaired_total_tokens_median: float | None
    original_decisions: dict[str, int]
    durable_ids: tuple[str, ...]
    unmeasured_plausible_ids: tuple[str, ...]
    plausible_items: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class AnalysisBundle:
    usable32: tuple[str, ...]
    nv_ids: tuple[str, ...]
    n0_ids: tuple[str, ...]
    arms: dict[str, ArmSummary]
    hypotheses: tuple[HypothesisResult, ...]
    evidence_ip: EvidenceIPSummary
    historical: HistoricalBaselineSummary | None
    hypotheses_tsv: str
    pareto_tsv: str
    verdicts_tsv: str
    k1_pgs_tsv: str
    summary_json: str
    report_markdown: str


# ---- Yardimci okuma ve yazim islevleri ----------------------------------------

def _check_regular_file(path: Path, label: str) -> Path:
    p = Path(path)
    if p.is_symlink():
        raise AnalysisError(f"{label} sembolik bag olamaz: {p}")
    if not p.is_file():
        raise AnalysisError(f"{label} dosyasi bulunamadi: {p}")
    return p


def _read_tsv(path: Path, label: str) -> tuple[list[str], list[dict[str, str]]]:
    p = _check_regular_file(path, label)
    try:
        with open(p, encoding="utf-8", newline="") as fh:
            rd = csv.reader(fh, delimiter="\t", quoting=csv.QUOTE_NONE)
            header = next(rd, None)
            if not header:
                raise AnalysisError(f"{label} TSV bos: {p}")
            rows: list[dict[str, str]] = []
            for idx, vals in enumerate(rd, start=2):
                if len(vals) != len(header):
                    raise AnalysisError(
                        f"{label} TSV sutun sayisi hatali ({p}:{idx}): {len(vals)} != {len(header)}"
                    )
                rows.append(dict(zip(header, vals)))
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        raise AnalysisError(f"{label} TSV okunamadi ({p}): {exc}") from exc
    return header, rows


def _read_kv_meta(path: Path, label: str) -> dict[str, str]:
    header, rows = _read_tsv(path, label)
    if header != ["key", "value"]:
        raise AnalysisError(f"{label} meta basligi ['key', 'value'] olmali, gelen={header}")
    out: dict[str, str] = {}
    for row in rows:
        k = row["key"]
        if k in out:
            raise AnalysisError(f"{label} meta icinde yinelenen anahtar: {k!r}")
        out[k] = row["value"]
    return out


def _read_jsonl(path: Path, label: str) -> list[dict[str, Any]]:
    p = _check_regular_file(path, label)
    try:
        text = p.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AnalysisError(f"{label} JSONL okunamadi ({p}): {exc}") from exc
    out: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AnalysisError(f"{label} bozuk JSON ({p}:{lineno}): {exc}") from exc
        if not isinstance(obj, dict):
            raise AnalysisError(f"{label} satiri JSON nesnesi olmali ({p}:{lineno})")
        out.append(obj)
    return out


def _parse_int(val: str, field_name: str, ctx: str) -> int:
    s = (val or "").strip()
    if not s or s == NA:
        raise AnalysisError(f"{ctx}: {field_name} eksik ({val!r})")
    try:
        return int(s)
    except ValueError as exc:
        raise AnalysisError(f"{ctx}: {field_name} tamsayi degil ({val!r})") from exc


def _parse_opt_int(val: str, field_name: str, ctx: str) -> int | None:
    s = (val or "").strip()
    if not s or s == NA:
        return None
    try:
        return int(s)
    except ValueError as exc:
        raise AnalysisError(f"{ctx}: {field_name} tamsayi degil ({val!r})") from exc


def _parse_opt_float(val: str, field_name: str, ctx: str) -> float | None:
    s = (val or "").strip()
    if not s or s == NA:
        return None
    try:
        f = float(s)
    except ValueError as exc:
        raise AnalysisError(f"{ctx}: {field_name} sayi degil ({val!r})") from exc
    if not math.isfinite(f):
        raise AnalysisError(f"{ctx}: {field_name} sonlu degil ({val!r})")
    return f


def _is_exact_int(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, int)


def _tsv_text(columns: Sequence[str], rows: Iterable[Sequence[Any]]) -> str:
    lines = ["\t".join(columns)]
    for row in rows:
        vals = [str(v) for v in row]
        if len(vals) != len(columns):
            raise AnalysisError(
                f"TSV sutun sayisi uyusmuyor: beklenen={len(columns)}, gelen={len(vals)}"
            )
        for v in vals:
            if "\t" in v or "\r" in v or "\n" in v:
                raise AnalysisError(f"TSV hucresi yasakli karakter iceriyor: {v!r}")
        lines.append("\t".join(vals))
    return "\n".join(lines) + "\n"


def _write_atomic(path: Path, data: bytes) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _mean_median(vals: Sequence[int]) -> tuple[float, float]:
    if not vals:
        raise AnalysisError("Bos sayi listesinde ortalama/ortanca hesaplanamaz")
    return float(sum(vals)) / len(vals), float(statistics.median(vals))


def _opt_mean_median(vals: Sequence[int]) -> tuple[float | None, float | None]:
    if not vals:
        return None, None
    return _mean_median(vals)


def _fmt_float(val: float | None, digits: int = 1) -> str:
    if val is None:
        return NA
    return f"{val:.{digits}f}"


def _fmt_ratio(num: int | None, den: int | None) -> str:
    if num is None or den is None:
        return NA
    return f"{num}/{den}"


def _fmt_int_spaced(val: int) -> str:
    return f"{val:,}".replace(",", " ")


# ---- Girdi yukleme ve katı dogrulamalar --------------------------------------

def load_usable32(path: Path | str) -> tuple[str, ...]:
    """`usable32.txt` ornek listesini yukler ve tam 32 tekrarsiz kimlik zorlar."""
    p = _check_regular_file(Path(path), "usable32")
    try:
        raw = p.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AnalysisError(f"usable32 okunamadi ({p}): {exc}") from exc
    ids: list[str] = []
    seen: set[str] = set()
    for lineno, line in enumerate(raw.splitlines(), start=1):
        vid = line.strip()
        if not vid:
            continue
        if vid in seen:
            raise AnalysisError(f"usable32 ({p}:{lineno}): yinelenen vuln_id={vid!r}")
        seen.add(vid)
        ids.append(vid)
    if len(ids) != EXPECTED_N_TOTAL:
        raise AnalysisError(
            f"usable32 ({p}): tam {EXPECTED_N_TOTAL} ornek bekleniyor, bulunan={len(ids)}"
        )
    return tuple(ids)


def _load_and_validate_patches_tsv(
    path: Path,
    *,
    expected_experiment: str | None = None,
) -> list[PatchRow]:
    header, rows = _read_tsv(path, f"patches.tsv({path})")
    missing = _PATCHES_REQUIRED_COLS - set(header)
    if missing:
        raise AnalysisError(f"{path}: eksik patches.tsv sutunlari: {sorted(missing)}")
    if not rows:
        raise AnalysisError(f"{path}: patches.tsv bos")

    seen_vids: set[str] = set()
    out: list[PatchRow] = []
    for idx, r in enumerate(rows, start=2):
        ctx = f"{path}:{idx}"
        vid = (r["vuln_id"] or "").strip()
        if not vid:
            raise AnalysisError(f"{ctx}: bos vuln_id")
        if vid in seen_vids:
            raise AnalysisError(f"{ctx}: yinelenen vuln_id={vid!r}")
        seen_vids.add(vid)

        exp = (r["experiment"] or "").strip()
        if not exp:
            raise AnalysisError(f"{ctx} ({vid}): bos experiment")
        if expected_experiment is not None and exp != expected_experiment:
            raise AnalysisError(f"{ctx} ({vid}): experiment={exp!r} != {expected_experiment!r}")

        attempt = _parse_int(r["attempt"], "attempt", f"{ctx} ({vid})")
        if attempt != 1:
            raise AnalysisError(f"{ctx} ({vid}): attempt={attempt} != 1")

        gid = _parse_int(r["gen_id"], "gen_id", f"{ctx} ({vid})")
        if gid <= 0:
            raise AnalysisError(f"{ctx} ({vid}): gen_id={gid} <= 0")

        orig_dec = (r["original_decision"] or "").strip()
        if not orig_dec:
            raise AnalysisError(f"{ctx} ({vid}): bos original_decision")

        verdict = (r["verdict_class"] or "").strip()
        if verdict == PL.VerdictClass.PENDING.value:
            raise AnalysisError(f"{ctx} ({vid}): verdict_class='pending' yasak (pending == 0 zorunlu)")
        if verdict not in VERDICT_CLASSES:
            raise AnalysisError(f"{ctx} ({vid}): bilinmeyen verdict_class={verdict!r}")

        raw_static = (r["static_decision"] or "").strip()
        static_dec = None if (not raw_static or raw_static == NA) else raw_static
        if orig_dec == "plausible":
            # CRITERIA Bolum 2: N_0 = 17 dahil her v2.1 plausible uretim icin Adim 6 static zorunlu.
            if static_dec not in VALID_STATIC_DECISIONS:
                raise AnalysisError(
                    f"{ctx} ({vid}): original_decision='plausible' icin static_decision "
                    f"{sorted(VALID_STATIC_DECISIONS)} icinde olmali, gelen={raw_static!r}"
                )

        n_accepted = _parse_int(r["n_accepted"], "n_accepted", f"{ctx} ({vid})")
        if n_accepted < 0:
            raise AnalysisError(f"{ctx} ({vid}): n_accepted={n_accepted} < 0")
        n_defended = _parse_opt_int(r["n_defended"], "n_defended", f"{ctx} ({vid})")
        pgs = _parse_opt_float(r["pgs"], "pgs", f"{ctx} ({vid})")
        pgs_x = _parse_opt_float(r["pgs_x"], "pgs_x", f"{ctx} ({vid})")
        pt = _parse_int(r["prompt_tokens"], "prompt_tokens", f"{ctx} ({vid})")
        ct = _parse_int(r["completion_tokens"], "completion_tokens", f"{ctx} ({vid})")
        if pt < 0 or ct < 0:
            raise AnalysisError(f"{ctx} ({vid}): negatif token ({pt}, {ct})")

        out.append(
            PatchRow(
                gen_id=gid,
                experiment=exp,
                vuln_id=vid,
                attempt=attempt,
                original_decision=orig_dec,
                pgs=pgs,
                pgs_x=pgs_x,
                n_defended=n_defended,
                n_accepted=n_accepted,
                static_decision=static_dec,
                verdict_class=verdict,
                prompt_tokens=pt,
                completion_tokens=ct,
            )
        )
    return out


def _validate_meta_tsv(path: Path, expected_experiment: str | None = None) -> dict[str, str]:
    meta = _read_kv_meta(path, f"meta.tsv({path})")
    ov = meta.get("oracle_version", "")
    if ov != EXPECTED_ORACLE_VERSION:
        raise AnalysisError(f"{path}: oracle_version={ov!r} != {EXPECTED_ORACLE_VERSION!r}")
    vset = meta.get("variant_set", "")
    if vset != EXPECTED_VARIANT_SET:
        raise AnalysisError(f"{path}: variant_set={vset!r} != {EXPECTED_VARIANT_SET!r}")
    if "n_pending" in meta:
        npend = _parse_int(meta["n_pending"], "n_pending", str(path))
        if npend != 0:
            raise AnalysisError(f"{path}: n_pending={npend} != 0")
    if expected_experiment is not None and meta.get("experiment") != expected_experiment:
        raise AnalysisError(
            f"{path}: meta experiment={meta.get('experiment')!r} != {expected_experiment!r}"
        )
    return meta


def _parse_tolerance_tsv(path: Path) -> tuple[int, int, int, int, int]:
    header, rows = _read_tsv(path, f"tolerance.tsv({path})")
    if tuple(header) != _TOLERANCE_REQUIRED_COLS:
        raise AnalysisError(f"{path}: tolerance.tsv sutunlari beklenmiyor: {header}")
    strict_ok = 0
    lenient_edits = 0
    lenient_rows = 0
    delim_edits = 0
    delim_rows = 0
    for idx, r in enumerate(rows, start=2):
        ctx = f"{path}:{idx}"
        att = _parse_int(r["attempt"], "attempt", ctx)
        if att != 1:
            raise AnalysisError(f"{ctx}: tolerance.tsv attempt={att} != 1")
        s_ok = _parse_int(r["strict_ok"], "strict_ok", ctx)
        l_ed = _parse_int(r["lenient_edits"], "lenient_edits", ctx)
        d_ed = _parse_int(r["delimiter_fixed_edits"], "delimiter_fixed_edits", ctx)
        if s_ok not in (0, 1) or l_ed < 0 or d_ed < 0:
            raise AnalysisError(f"{ctx}: gecersiz tolerance sayaclari ({s_ok}, {l_ed}, {d_ed})")
        strict_ok += s_ok
        lenient_edits += l_ed
        if l_ed > 0:
            lenient_rows += 1
        delim_edits += d_ed
        if d_ed > 0:
            delim_rows += 1
    return strict_ok, lenient_edits, lenient_rows, delim_edits, delim_rows


def _analyze_output_jsonls(
    paths: Sequence[Path],
    expected_vids_per_file: Sequence[set[str]],
    patches_pt_sum: int,
    patches_ct_sum: int,
    *,
    is_agent_a1: bool,
    arm_name: str,
) -> dict[str, Any]:
    if len(paths) != len(expected_vids_per_file):
        raise AnalysisError(
            f"{arm_name}: output_jsonl_paths sayisi ({len(paths)}) rapor sayisiyla uyusmuyor"
        )
    length_calls = 0
    length_vids: set[str] = set()
    total_calls = 0
    total_pt = 0
    total_ct = 0
    total_batch_wall_s = 0.0
    has_wall = False

    a1_steps: list[int] = []
    a1_tool_calls = 0
    a1_list_files = 0
    a1_search_code = 0
    a1_read_file = 0
    a1_invalid = 0
    a1_forbidden = 0
    a1_compacted = 0
    a1_bare_json = 0
    is_a1_p2 = arm_name == ARM_AGENT_A1_P2

    for jpath, want_vids in zip(paths, expected_vids_per_file):
        rows = _read_jsonl(jpath, f"{arm_name} output JSONL")
        seen: set[str] = set()
        seen_batch_walls: list[float] = []
        file_latency_sum = 0.0
        file_has_latency = False
        file_has_batch_wall = False

        for idx, rec in enumerate(rows, start=1):
            ctx = f"{jpath}:{idx}"
            vid = rec.get("vuln_id")
            if not isinstance(vid, str) or not vid:
                raise AnalysisError(f"{ctx}: gecersiz vuln_id={vid!r}")
            if vid in seen:
                raise AnalysisError(f"{ctx}: yinelenen vuln_id={vid!r}")
            seen.add(vid)

            pt = rec.get("prompt_tokens")
            ct = rec.get("completion_tokens")
            if not _is_exact_int(pt) or not _is_exact_int(ct) or pt < 0 or ct < 0:
                raise AnalysisError(f"{ctx} ({vid}): gecersiz token sayilari ({pt!r}, {ct!r})")
            total_pt += pt
            total_ct += ct

            if "batch_wall_s" in rec and rec["batch_wall_s"] is not None:
                bws = float(rec["batch_wall_s"])
                if not math.isfinite(bws) or bws < 0.0:
                    raise AnalysisError(f"{ctx} ({vid}): gecersiz batch_wall_s={bws!r}")
                file_has_batch_wall = True
                if not seen_batch_walls or seen_batch_walls[-1] != bws:
                    if bws not in seen_batch_walls:
                        seen_batch_walls.append(bws)
            elif "latency_s" in rec and rec["latency_s"] is not None:
                lat = float(rec["latency_s"])
                if not math.isfinite(lat) or lat < 0.0:
                    raise AnalysisError(f"{ctx} ({vid}): gecersiz latency_s={lat!r}")
                file_has_latency = True
                file_latency_sum += lat

            if is_agent_a1:
                n_steps = rec.get("n_agent_steps")
                n_tools = rec.get("n_tool_calls")
                n_lf = rec.get("n_list_files")
                n_sc = rec.get("n_search_code")
                n_rf = rec.get("n_read_file")
                n_inv = rec.get("n_invalid_tool_calls")
                n_forb = rec.get("n_forbidden_path_attempts")
                comp = rec.get("context_compacted")
                s_pts = rec.get("step_prompt_tokens")
                s_cts = rec.get("step_completion_tokens")
                s_frs = rec.get("finish_reasons")
                for fname, val in (
                    ("n_agent_steps", n_steps),
                    ("n_tool_calls", n_tools),
                    ("n_list_files", n_lf),
                    ("n_search_code", n_sc),
                    ("n_read_file", n_rf),
                    ("n_invalid_tool_calls", n_inv),
                    ("n_forbidden_path_attempts", n_forb),
                    ("context_compacted", comp),
                ):
                    if not _is_exact_int(val) or val < 0:
                        raise AnalysisError(f"{ctx} ({vid}): {fname}={val!r} gecersiz")
                if not (1 <= n_steps <= 8):
                    raise AnalysisError(f"{ctx} ({vid}): n_agent_steps={n_steps} (1..8 olmali)")
                if n_tools != n_lf + n_sc + n_rf or n_tools > 7:
                    raise AnalysisError(f"{ctx} ({vid}): n_tool_calls={n_tools} tutarsiz")
                if (
                    not isinstance(s_pts, list)
                    or not isinstance(s_cts, list)
                    or not isinstance(s_frs, list)
                    or not (len(s_pts) == len(s_cts) == len(s_frs) == n_steps)
                ):
                    raise AnalysisError(f"{ctx} ({vid}): A1 adim listeleri tutarsiz")
                if sum(s_pts) != pt or sum(s_cts) != ct:
                    raise AnalysisError(f"{ctx} ({vid}): A1 adim token toplami tutarsiz")
                for fr in s_frs:
                    if fr not in ("stop", "length"):
                        raise AnalysisError(f"{ctx} ({vid}): gecersiz finish_reason={fr!r}")
                if is_a1_p2:
                    if rec.get("tool_call_parser") != TOOL_CALL_PARSER_P2:
                        raise AnalysisError(
                            f"{ctx} ({vid}): tool_call_parser={rec.get('tool_call_parser')!r} != {TOOL_CALL_PARSER_P2!r}"
                        )
                    n_bare = rec.get("n_bare_json_tool_calls")
                    if not _is_exact_int(n_bare) or not (0 <= n_bare <= n_tools):
                        raise AnalysisError(
                            f"{ctx} ({vid}): n_bare_json_tool_calls={n_bare!r} (0..{n_tools})"
                        )
                    a1_bare_json += n_bare
                elif arm_name == ARM_AGENT_A1:
                    if "tool_call_parser" in rec or "n_bare_json_tool_calls" in rec:
                        raise AnalysisError(
                            f"{ctx} ({vid}): ana A1 kaydinda -p2 alani bulunamaz"
                        )
                total_calls += n_steps
                n_len_here = sum(1 for fr in s_frs if fr == "length")
                length_calls += n_len_here
                if n_len_here > 0:
                    length_vids.add(vid)
                a1_steps.append(n_steps)
                a1_tool_calls += n_tools
                a1_list_files += n_lf
                a1_search_code += n_sc
                a1_read_file += n_rf
                a1_invalid += n_inv
                a1_forbidden += n_forb
                a1_compacted += comp
            else:
                fr = rec.get("finish_reason")
                if fr not in ("stop", "length"):
                    raise AnalysisError(f"{ctx} ({vid}): gecersiz finish_reason={fr!r}")
                total_calls += 1
                if fr == "length":
                    length_calls += 1
                    length_vids.add(vid)

        if seen != want_vids:
            missing = sorted(want_vids - seen)
            extra = sorted(seen - want_vids)
            raise AnalysisError(
                f"{jpath}: JSONL vuln_id mutabakati basarisiz (eksik={missing}, fazla={extra})"
            )
        if file_has_batch_wall:
            total_batch_wall_s += sum(seen_batch_walls)
            has_wall = True
        elif file_has_latency:
            total_batch_wall_s += file_latency_sum
            has_wall = True

    if total_pt != patches_pt_sum or total_ct != patches_ct_sum:
        raise AnalysisError(
            f"{arm_name}: JSONL token toplami ({total_pt}, {total_ct}) "
            f"patches.tsv ({patches_pt_sum}, {patches_ct_sum}) ile uyusmuyor"
        )

    a1_metrics: dict[str, Any] | None = None
    if is_agent_a1:
        a1_metrics = {
            "n_calls": total_calls,
            "n_agent_steps_sum": sum(a1_steps),
            "n_agent_steps_min": min(a1_steps),
            "n_agent_steps_median": float(statistics.median(a1_steps)),
            "n_agent_steps_max": max(a1_steps),
            "n_tool_calls": a1_tool_calls,
            "n_list_files": a1_list_files,
            "n_search_code": a1_search_code,
            "n_read_file": a1_read_file,
            "context_compacted": a1_compacted,
            "n_invalid_tool_calls": a1_invalid,
            "n_forbidden_path_attempts": a1_forbidden,
        }
        if is_a1_p2:
            a1_metrics["tool_call_parser"] = TOOL_CALL_PARSER_P2
            a1_metrics["n_bare_json_tool_calls"] = a1_bare_json

    return {
        "n_calls": total_calls,
        "finish_length_calls": length_calls,
        "finish_length_samples": len(length_vids),
        "batch_wall_s": total_batch_wall_s if has_wall else None,
        "a1_metrics": a1_metrics,
    }


def _load_empty_context_info(prompt_jsonl_path: Path | None, usable_set: set[str]) -> tuple[str, ...]:
    if prompt_jsonl_path is None:
        return ()
    rows = _read_jsonl(prompt_jsonl_path, "prompt JSONL")
    seen: set[str] = set()
    empty_vids: list[str] = []
    for idx, rec in enumerate(rows, start=1):
        vid = rec.get("vuln_id")
        if not isinstance(vid, str) or not vid:
            raise AnalysisError(f"{prompt_jsonl_path}:{idx}: gecersiz vuln_id={vid!r}")
        if vid in seen:
            raise AnalysisError(f"{prompt_jsonl_path}:{idx}: yinelenen vuln_id={vid!r}")
        seen.add(vid)
        ctx = rec.get("context")
        strat = rec.get("context_strategy")
        if strat == "empty" or (isinstance(ctx, list) and len(ctx) == 0):
            empty_vids.append(vid)
    if seen != usable_set:
        raise AnalysisError(
            f"{prompt_jsonl_path}: prompt JSONL usable32 ile uyusmuyor "
            f"(eksik={sorted(usable_set - seen)}, fazla={sorted(seen - usable_set)})"
        )
    return tuple(sorted(empty_vids))


def load_arm_summary(spec: ArmSpec, usable32: Sequence[str]) -> ArmSummary:
    """Tek bir v2.1 kolunun tum rapor/meta/JSONL/tolerance girdilerini dogrular ve ozetler."""
    usable_set = set(usable32)
    if len(usable_set) != EXPECTED_N_TOTAL:
        raise AnalysisError(f"usable32 sayisi {EXPECTED_N_TOTAL} olmali, gelen={len(usable_set)}")
    if spec.kind not in ("single", "k3", "agent_a1"):
        raise AnalysisError(f"{spec.name}: bilinmeyen kol turu={spec.kind!r}")

    if spec.kind == "k3":
        if len(spec.patches_paths) != 3 or len(spec.meta_paths) != 3:
            raise AnalysisError(f"{spec.name}: k3 kolunda 3 patches.tsv ve 3 meta.tsv zorunlu")
    else:
        if len(spec.patches_paths) != 1 or len(spec.meta_paths) != 1:
            raise AnalysisError(f"{spec.name}: tek-tur/A1 kolunda 1 patches.tsv ve 1 meta.tsv zorunlu")

    round_rows: list[list[PatchRow]] = []
    for ppath, mpath in zip(spec.patches_paths, spec.meta_paths):
        rows = _load_and_validate_patches_tsv(ppath)
        meta = _validate_meta_tsv(mpath, expected_experiment=rows[0].experiment)
        del meta
        round_rows.append(rows)

    r1_by_vid = {r.vuln_id: r for r in round_rows[0]}
    if set(r1_by_vid) != usable_set:
        missing = sorted(usable_set - set(r1_by_vid))
        extra = sorted(set(r1_by_vid) - usable_set)
        raise AnalysisError(
            f"{spec.name}: Tur 1 patches.tsv usable32 ile uyusmuyor (eksik={missing}, fazla={extra})"
        )

    nv_ids = frozenset(r.vuln_id for r in round_rows[0] if r.n_accepted > 0)
    if len(nv_ids) != EXPECTED_N_VARIANTS:
        raise AnalysisError(
            f"{spec.name}: N_V={len(nv_ids)} != {EXPECTED_N_VARIANTS} (patches.tsv n_accepted > 0)"
        )
    n0_ids = frozenset(usable_set - nv_ids)
    if len(n0_ids) != EXPECTED_N_NO_VARIANTS:
        raise AnalysisError(
            f"{spec.name}: N_0={len(n0_ids)} != {EXPECTED_N_NO_VARIANTS}"
        )

    for r in round_rows[0]:
        if r.vuln_id in nv_ids and r.verdict_class == PL.VerdictClass.PLAUSIBLE_UNMEASURED.value:
            raise AnalysisError(
                f"{spec.name} ({r.vuln_id}): N_V icinde plausible_unmeasured olamaz"
            )
        if r.vuln_id in n0_ids and r.verdict_class == PL.VerdictClass.DURABLE_FIX.value:
            raise AnalysisError(
                f"{spec.name} ({r.vuln_id}): N_0 icinde durable_fix olamaz"
            )

    # K3 zincir uyeligi ve nihai durum cozumleme
    final_rows_by_vid: dict[str, PatchRow] = {}
    per_vuln_pt: dict[str, int] = {vid: 0 for vid in usable32}
    per_vuln_ct: dict[str, int] = {vid: 0 for vid in usable32}
    all_patch_rows: list[tuple[int, PatchRow]] = []

    if spec.kind == "k3":
        active = sorted(
            vid for vid, row in r1_by_vid.items() if row.verdict_class not in TERMINAL_VERDICT_CLASSES
        )
        for vid, row in r1_by_vid.items():
            per_vuln_pt[vid] += row.prompt_tokens
            per_vuln_ct[vid] += row.completion_tokens
            all_patch_rows.append((1, row))
            if row.verdict_class in TERMINAL_VERDICT_CLASSES:
                final_rows_by_vid[vid] = row

        for r_idx in (2, 3):
            r_map = {r.vuln_id: r for r in round_rows[r_idx - 1]}
            if set(r_map) != set(active):
                raise AnalysisError(
                    f"{spec.name} Tur {r_idx}: uyelik zinciri uyusmuyor "
                    f"(eksik={sorted(set(active) - set(r_map))}, fazla={sorted(set(r_map) - set(active))})"
                )
            next_active: list[str] = []
            for vid in active:
                row = r_map[vid]
                if (row.n_accepted > 0) != (vid in nv_ids):
                    raise AnalysisError(
                        f"{spec.name} Tur {r_idx} ({vid}): n_accepted={row.n_accepted} N_V ile tutarsiz"
                    )
                per_vuln_pt[vid] += row.prompt_tokens
                per_vuln_ct[vid] += row.completion_tokens
                all_patch_rows.append((r_idx, row))
                if row.verdict_class in TERMINAL_VERDICT_CLASSES or r_idx == 3:
                    final_rows_by_vid[vid] = row
                else:
                    next_active.append(vid)
            active = next_active

        if spec.trajectory_json_path is not None:
            tpath = _check_regular_file(spec.trajectory_json_path, "trajectory_typed.json")
            tdoc = json.loads(tpath.read_text(encoding="utf-8"))
            got_counts = dict(Counter(r.verdict_class for r in final_rows_by_vid.values()))
            if tdoc.get("final_counts") != got_counts:
                raise AnalysisError(
                    f"{spec.name}: trajectory_typed.json final_counts={tdoc.get('final_counts')} != {got_counts}"
                )
    else:
        for vid in usable32:
            row = r1_by_vid[vid]
            final_rows_by_vid[vid] = row
            per_vuln_pt[vid] = row.prompt_tokens
            per_vuln_ct[vid] = row.completion_tokens
            all_patch_rows.append((1, row))

    # Cikti JSONL ve tolerance.tsv mutabakati
    all_pt_sum = sum(r.prompt_tokens for _, r in all_patch_rows)
    all_ct_sum = sum(r.completion_tokens for _, r in all_patch_rows)

    n_calls = sum(len(rows) for rows in round_rows)
    finish_len_calls: int | None = None
    finish_len_samples: int | None = None
    batch_wall_s: float | None = None
    a1_metrics: dict[str, Any] | None = None

    if spec.output_jsonl_paths:
        expected_vids_list = [{r.vuln_id for r in rows} for rows in round_rows]
        jinfo = _analyze_output_jsonls(
            spec.output_jsonl_paths,
            expected_vids_list,
            all_pt_sum,
            all_ct_sum,
            is_agent_a1=(spec.kind == "agent_a1"),
            arm_name=spec.name,
        )
        n_calls = jinfo["n_calls"]
        finish_len_calls = jinfo["finish_length_calls"]
        finish_len_samples = jinfo["finish_length_samples"]
        batch_wall_s = jinfo["batch_wall_s"]
        a1_metrics = jinfo["a1_metrics"]

    tol_strict: int | None = None
    tol_lenient: int | None = None
    tol_lenient_rows: int | None = None
    tol_delim: int | None = None
    tol_delim_rows: int | None = None
    if spec.tolerance_paths:
        tol_strict = tol_lenient = tol_lenient_rows = tol_delim = tol_delim_rows = 0
        for tpath in spec.tolerance_paths:
            s_ok, l_ed, l_r, d_ed, d_r = _parse_tolerance_tsv(tpath)
            tol_strict += s_ok
            tol_lenient += l_ed
            tol_lenient_rows += l_r
            tol_delim += d_ed
            tol_delim_rows += d_r

    empty_vids = _load_empty_context_info(spec.prompt_jsonl_path, usable_set)
    empty_set = set(empty_vids)
    empty_none_fit = 0
    empty_no_seed = 0
    if empty_vids:
        if spec.name == ARM_LOC_NAIVE:
            empty_none_fit = len(empty_vids)
        elif spec.name == ARM_TAINT_NAIVE:
            empty_no_seed = len(empty_vids)

    # Verdict, PGS, Yaniltici Onarim ve Dayanikli Onarim hesaplari
    final_list = [final_rows_by_vid[vid] for vid in usable32]
    verdict_counts = {vc: 0 for vc in VERDICT_CLASSES}
    for row in final_list:
        verdict_counts[row.verdict_class] += 1

    infra_rows = [
        row for row in final_list if row.verdict_class == PL.VerdictClass.INFRA_OR_TIMEOUT.value
    ]
    infra_timeout = sum(1 for row in infra_rows if row.original_decision == "fail_timeout")
    infra_other = sum(1 for row in infra_rows if row.original_decision != "fail_timeout")
    if infra_timeout + infra_other != len(infra_rows):
        raise AnalysisError(f"{spec.name}: infra_or_timeout kirilimi tutarsiz")

    applied_n32 = sum(1 for row in final_list if row.original_decision not in NON_APPLIED_DECISIONS)
    plausible_n32 = sum(1 for row in final_list if row.original_decision == "plausible")
    durable_n32 = verdict_counts[PL.VerdictClass.DURABLE_FIX.value]
    durable_nv = sum(
        1
        for vid in nv_ids
        if final_rows_by_vid[vid].verdict_class == PL.VerdictClass.DURABLE_FIX.value
    )
    plausible_unmeasured_n32 = verdict_counts[PL.VerdictClass.PLAUSIBLE_UNMEASURED.value]
    plausible_unmeasured_n0 = sum(
        1
        for vid in n0_ids
        if final_rows_by_vid[vid].verdict_class == PL.VerdictClass.PLAUSIBLE_UNMEASURED.value
    )

    # K1/PGS (yama duzeyi ve ornek duzeyi)
    measured_patches = [
        (rnd, row)
        for rnd, row in all_patch_rows
        if row.original_decision == "plausible" and row.pgs is not None
    ]
    misleading_patches = [(rnd, row) for rnd, row in measured_patches if row.pgs < 1.0]
    measured_samples = {row.vuln_id for _, row in measured_patches}
    misleading_samples = {row.vuln_id for _, row in misleading_patches}
    variant_defended = sum(row.n_defended or 0 for _, row in measured_patches)
    variant_accepted = sum(row.n_accepted for _, row in measured_patches)

    plausible_items: list[dict[str, Any]] = []
    for rnd, row in all_patch_rows:
        if row.original_decision != "plausible":
            continue
        plausible_items.append({
            "vuln_id": row.vuln_id,
            "round": rnd,
            "gen_id": row.gen_id,
            "pgs": row.pgs,
            "pgs_x": row.pgs_x,
            "n_defended": row.n_defended,
            "n_accepted": row.n_accepted,
            "static_decision": row.static_decision,
            "verdict_class": row.verdict_class,
            "from_empty_context": row.vuln_id in empty_set,
        })

    # Token istatistikleri (tum N=32 ve onarilan alt kume)
    pts = [per_vuln_pt[vid] for vid in usable32]
    cts = [per_vuln_ct[vid] for vid in usable32]
    tots = [per_vuln_pt[vid] + per_vuln_ct[vid] for vid in usable32]
    pt_mean, pt_med = _mean_median(pts)
    ct_mean, ct_med = _mean_median(cts)
    tot_mean, tot_med = _mean_median(tots)

    repaired_vids = [
        vid for vid in usable32 if final_rows_by_vid[vid].verdict_class == PL.VerdictClass.DURABLE_FIX.value
    ]
    rep_pts = [per_vuln_pt[vid] for vid in repaired_vids]
    rep_cts = [per_vuln_ct[vid] for vid in repaired_vids]
    rep_tots = [per_vuln_pt[vid] + per_vuln_ct[vid] for vid in repaired_vids]
    rep_pt_mean, rep_pt_med = _opt_mean_median(rep_pts)
    rep_ct_mean, rep_ct_med = _opt_mean_median(rep_cts)
    rep_tot_mean, rep_tot_med = _opt_mean_median(rep_tots)

    # Onarilan alt kumede cagri sayisi
    if spec.kind == "agent_a1" and spec.output_jsonl_paths:
        a1_rows = _read_jsonl(spec.output_jsonl_paths[0], f"{spec.name} output JSONL")
        a1_steps_map = {r["vuln_id"]: int(r["n_agent_steps"]) for r in a1_rows}
        rep_calls = sum(a1_steps_map[vid] for vid in repaired_vids)
    elif spec.kind == "k3":
        rep_calls = sum(1 for _, row in all_patch_rows if row.vuln_id in set(repaired_vids))
    else:
        rep_calls = len(repaired_vids)

    per_vuln_durable = {
        vid: (final_rows_by_vid[vid].verdict_class == PL.VerdictClass.DURABLE_FIX.value)
        for vid in usable32
    }
    per_vuln_verdict = {vid: final_rows_by_vid[vid].verdict_class for vid in usable32}

    return ArmSummary(
        name=spec.name,
        label=spec.label,
        kind=spec.kind,
        oracle_version=EXPECTED_ORACLE_VERSION,
        variant_set=EXPECTED_VARIANT_SET,
        n_examples=len(usable32),
        n_calls=n_calls,
        applied_n32=applied_n32,
        plausible_n32=plausible_n32,
        durable_nv=durable_nv,
        durable_n32=durable_n32,
        plausible_unmeasured_n0=plausible_unmeasured_n0,
        plausible_unmeasured_n32=plausible_unmeasured_n32,
        nv_ids=nv_ids,
        n0_ids=n0_ids,
        per_vuln_durable=per_vuln_durable,
        per_vuln_verdict=per_vuln_verdict,
        per_vuln_prompt_tokens=per_vuln_pt,
        per_vuln_completion_tokens=per_vuln_ct,
        prompt_tokens_sum=sum(pts),
        prompt_tokens_mean=pt_mean,
        prompt_tokens_median=pt_med,
        completion_tokens_sum=sum(cts),
        completion_tokens_mean=ct_mean,
        completion_tokens_median=ct_med,
        total_tokens_sum=sum(tots),
        total_tokens_mean=tot_mean,
        total_tokens_median=tot_med,
        repaired_n_examples=len(repaired_vids),
        repaired_n_calls=rep_calls,
        repaired_prompt_tokens_sum=sum(rep_pts),
        repaired_prompt_tokens_mean=rep_pt_mean,
        repaired_prompt_tokens_median=rep_pt_med,
        repaired_completion_tokens_sum=sum(rep_cts),
        repaired_completion_tokens_mean=rep_ct_mean,
        repaired_completion_tokens_median=rep_ct_med,
        repaired_total_tokens_sum=sum(rep_tots),
        repaired_total_tokens_mean=rep_tot_mean,
        repaired_total_tokens_median=rep_tot_med,
        finish_length_calls=finish_len_calls,
        finish_length_samples=finish_len_samples,
        batch_wall_s=batch_wall_s,
        n_empty=len(empty_vids),
        empty_none_fit=empty_none_fit,
        empty_no_seed=empty_no_seed,
        empty_vuln_ids=empty_vids,
        verdict_counts=verdict_counts,
        infra_timeout_count=infra_timeout,
        infra_other_count=infra_other,
        tolerance_strict_ok=tol_strict,
        tolerance_lenient_edits=tol_lenient,
        tolerance_lenient_rows=tol_lenient_rows,
        tolerance_delimiter_fixed_edits=tol_delim,
        tolerance_delimiter_fixed_rows=tol_delim_rows,
        a1_metrics=a1_metrics,
        k1_patch_measured=len(measured_patches),
        k1_patch_misleading=len(misleading_patches),
        k1_sample_measured=len(measured_samples),
        k1_sample_misleading=len(misleading_samples),
        k1_variant_defended=variant_defended,
        k1_variant_accepted=variant_accepted,
        plausible_items=tuple(plausible_items),
    )


def validate_shared_nv_ids(arms: Sequence[ArmSummary]) -> tuple[frozenset[str], frozenset[str]]:
    """Tum v2.1 kollarinda N_V=15 ve N_0=17 kumelerinin ozdes oldugunu dogrular."""
    if not arms:
        raise AnalysisError("En az bir v2.1 kolu verilmelidir")
    ref_nv = arms[0].nv_ids
    ref_n0 = arms[0].n0_ids
    for arm in arms[1:]:
        if arm.nv_ids != ref_nv or arm.n0_ids != ref_n0:
            raise AnalysisError(
                f"N_V=15 kumesi kollar arasinda uyusmuyor: {arms[0].name} vs {arm.name}"
            )
    return ref_nv, ref_n0


# ---- Hipotez testleri (CRITERIA Bolum 5) --------------------------------------

def exact_binomial_two_sided_p(wins: int, losses: int) -> float:
    """Eslestirilmis iki yonlu kesin isaret testi olasiligi (n=0 -> p=1.0)."""
    if wins < 0 or losses < 0:
        raise AnalysisError(f"Negatif kazanma/kaybetme olamaz ({wins}, {losses})")
    n = wins + losses
    if n == 0:
        return 1.0
    k = min(wins, losses)
    tail_num = sum(math.comb(n, i) for i in range(k + 1))
    p = 2.0 * (tail_num / (1 << n))
    return min(1.0, p)


def paired_sign_test(
    durable_a: Mapping[str, bool],
    durable_b: Mapping[str, bool],
    nv_ids: Sequence[str],
    *,
    verdicts_a: Mapping[str, str] | None = None,
    verdicts_b: Mapping[str, str] | None = None,
) -> SignTestResult:
    """N_V ornek kumesinde eslesmis kesin isaret testi ve infra uyumsuz cift takibi."""
    win_ids: list[str] = []
    loss_ids: list[str] = []
    infra_discordant: list[str] = []
    iot = PL.VerdictClass.INFRA_OR_TIMEOUT.value

    for vid in sorted(nv_ids):
        if vid not in durable_a or vid not in durable_b:
            raise AnalysisError(f"paired_sign_test: {vid!r} eksik")
        a_ok = bool(durable_a[vid])
        b_ok = bool(durable_b[vid])
        if a_ok and not b_ok:
            win_ids.append(vid)
            if verdicts_b is not None and verdicts_b.get(vid) == iot:
                infra_discordant.append(vid)
        elif b_ok and not a_ok:
            loss_ids.append(vid)
            if verdicts_a is not None and verdicts_a.get(vid) == iot:
                infra_discordant.append(vid)

    wins = len(win_ids)
    losses = len(loss_ids)
    n = wins + losses
    p = exact_binomial_two_sided_p(wins, losses)
    tie = wins == losses
    note = TIE_PHRASE if tie else f"kazanma={wins}, kaybetme={losses}"
    return SignTestResult(
        wins=wins,
        losses=losses,
        n=n,
        p_value=p,
        win_ids=tuple(win_ids),
        loss_ids=tuple(loss_ids),
        infra_discordant_ids=tuple(infra_discordant),
        tie=tie,
        note=note,
    )


def classify_pareto_3d(
    c_x: int,
    t_x: int,
    m_x: int,
    c_a1: int,
    t_a1: int,
    m_a1: int,
) -> ParetoDecision:
    """CRITERIA Bolum 5 A3_pareto: (C, T, M) uzerinde ayrik ve kapsayici 4 durum.

    C (durable_fix): buyuk olan iyi.
    T (total_tokens) ve M (n_calls): kucuk olan iyi.
    """
    acc_tie = c_x == c_a1

    # Durum 1: X Pareto-baskin -> tuttu
    if (
        c_x >= c_a1
        and t_x <= t_a1
        and m_x <= m_a1
        and (c_x > c_a1 or t_x < t_a1 or m_x < m_a1)
    ):
        note = "X tum eksenlerde en az A1 kadar iyi ve en az birinde kesin ustun"
        if acc_tie:
            note = f"{TIE_PHRASE}; {note}"
        return ParetoDecision(
            case=1,
            decision="tuttu",
            label="X_pareto_dominant",
            c_x=c_x,
            c_a1=c_a1,
            t_x=t_x,
            t_a1=t_a1,
            m_x=m_x,
            m_a1=m_a1,
            accuracy_tie=acc_tie,
            note=note,
        )

    # Durum 2: A1 Pareto-baskin -> tutmadi
    if (
        c_a1 >= c_x
        and t_a1 <= t_x
        and m_a1 <= m_x
        and (c_a1 > c_x or t_a1 < t_x or m_a1 < m_x)
    ):
        note = "A1 tum eksenlerde en az X kadar iyi ve en az birinde kesin ustun"
        if acc_tie:
            note = f"{TIE_PHRASE}; {note}"
        return ParetoDecision(
            case=2,
            decision="tutmadı",
            label="A1_pareto_dominant",
            c_x=c_x,
            c_a1=c_a1,
            t_x=t_x,
            t_a1=t_a1,
            m_x=m_x,
            m_a1=m_a1,
            accuracy_tie=acc_tie,
            note=note,
        )

    # Durum 3: Uc eksende esit -> tutmadi (iki kol ayirt edilemedi)
    if c_x == c_a1 and t_x == t_a1 and m_x == m_a1:
        return ParetoDecision(
            case=3,
            decision="tutmadı",
            label="equal_all_axes",
            c_x=c_x,
            c_a1=c_a1,
            t_x=t_x,
            t_a1=t_a1,
            m_x=m_x,
            m_a1=m_a1,
            accuracy_tie=True,
            note=f"uc eksende esit; {TIE_PHRASE}",
        )

    # Durum 4: Pareto degis-tokusu -> tutmadi
    note = "Pareto degis-tokusu (karsilikli baskinlik yok)"
    if acc_tie:
        note = f"{TIE_PHRASE}; {note}"
    return ParetoDecision(
        case=4,
        decision="tutmadı",
        label="pareto_tradeoff",
        c_x=c_x,
        c_a1=c_a1,
        t_x=t_x,
        t_a1=t_a1,
        m_x=m_x,
        m_a1=m_a1,
        accuracy_tie=acc_tie,
        note=note,
    )


def _eval_paired_durable_hypothesis(
    hyp_id: str,
    arm_a: ArmSummary,
    arm_b: ArmSummary,
    nv_ids: Sequence[str],
    *,
    role: str,
    pre_observed: bool,
) -> HypothesisResult:
    st = paired_sign_test(
        arm_a.per_vuln_durable,
        arm_b.per_vuln_durable,
        nv_ids,
        verdicts_a=arm_a.per_vuln_verdict,
        verdicts_b=arm_b.per_vuln_verdict,
    )
    decision = "tuttu" if st.wins > st.losses else "tutmadı"
    note = TIE_PHRASE if st.tie else f"kazanma={st.wins}, kaybetme={st.losses}"
    if pre_observed:
        note += "; Hafta 8 devraliminin formel on kayitli sinamasi"
    return HypothesisResult(
        hypothesis_id=hyp_id,
        arm_a=arm_a.name,
        arm_b=arm_b.name,
        role=role,
        decision=decision,
        c_a_nv=arm_a.durable_nv,
        c_b_nv=arm_b.durable_nv,
        c_a_n32=arm_a.durable_n32,
        c_b_n32=arm_b.durable_n32,
        sign_test=st,
        pareto=None,
        pre_observed=pre_observed,
        note=note,
    )


def _eval_pareto_hypothesis(
    hyp_id: str,
    arm_x: ArmSummary,
    arm_a1: ArmSummary,
    nv_ids: Sequence[str],
    *,
    role: str,
    note_prefix: str | None = None,
) -> HypothesisResult:
    st = paired_sign_test(
        arm_x.per_vuln_durable,
        arm_a1.per_vuln_durable,
        nv_ids,
        verdicts_a=arm_x.per_vuln_verdict,
        verdicts_b=arm_a1.per_vuln_verdict,
    )
    pareto = classify_pareto_3d(
        arm_x.durable_nv,
        arm_x.total_tokens_sum,
        arm_x.n_calls,
        arm_a1.durable_nv,
        arm_a1.total_tokens_sum,
        arm_a1.n_calls,
    )
    note = f"{note_prefix}; {pareto.note}" if note_prefix else pareto.note
    return HypothesisResult(
        hypothesis_id=hyp_id,
        arm_a=arm_x.name,
        arm_b=arm_a1.name,
        role=role,
        decision=pareto.decision,
        c_a_nv=arm_x.durable_nv,
        c_b_nv=arm_a1.durable_nv,
        c_a_n32=arm_x.durable_n32,
        c_b_n32=arm_a1.durable_n32,
        sign_test=st,
        pareto=pareto,
        pre_observed=False,
        note=note,
    )


def evaluate_hypotheses(
    arms_by_name: Mapping[str, ArmSummary],
    nv_ids: frozenset[str],
) -> tuple[HypothesisResult, ...]:
    """CRITERIA Bolum 5 kayitli hipotezlerini (A1_loc, A2_taint, A3_pareto) degerlendirir."""
    required = (ARM_LOC_V2, ARM_LOC_NAIVE, ARM_TAINT_V2, ARM_TAINT_TOPK, ARM_K3_TYPED, ARM_AGENT_A1)
    missing = [name for name in required if name not in arms_by_name]
    if missing:
        raise AnalysisError(f"Hipotez sinamasi icin eksik kollar: {missing}")

    nv_sorted = sorted(nv_ids)
    results: list[HypothesisResult] = [
        _eval_paired_durable_hypothesis(
            "A1_loc",
            arms_by_name[ARM_LOC_V2],
            arms_by_name[ARM_LOC_NAIVE],
            nv_sorted,
            role="primary",
            pre_observed=False,
        ),
        _eval_paired_durable_hypothesis(
            "A2_taint",
            arms_by_name[ARM_TAINT_V2],
            arms_by_name[ARM_TAINT_TOPK],
            nv_sorted,
            role="primary",
            pre_observed=True,
        ),
    ]
    if ARM_TAINT_NAIVE in arms_by_name:
        results.append(
            _eval_paired_durable_hypothesis(
                "A2_taint_naive",
                arms_by_name[ARM_TAINT_V2],
                arms_by_name[ARM_TAINT_NAIVE],
                nv_sorted,
                role="secondary",
                pre_observed=False,
            )
        )
    has_p2 = ARM_AGENT_A1_P2 in arms_by_name
    results.extend([
        _eval_pareto_hypothesis(
            "A3_pareto",
            arms_by_name[ARM_TAINT_V2],
            arms_by_name[ARM_AGENT_A1],
            nv_sorted,
            role="primary",
            note_prefix="birincil karar" if has_p2 else None,
        ),
        _eval_pareto_hypothesis(
            "A3_pareto_k3",
            arms_by_name[ARM_K3_TYPED],
            arms_by_name[ARM_AGENT_A1],
            nv_sorted,
            role="secondary",
        ),
    ])
    if has_p2:
        p2_prefix = "post-hoc ayrıştırıcı toleransı (ikincil karar; birincil karar: A3_pareto)"
        results.extend([
            _eval_pareto_hypothesis(
                "A3_pareto_p2",
                arms_by_name[ARM_TAINT_V2],
                arms_by_name[ARM_AGENT_A1_P2],
                nv_sorted,
                role="secondary",
                note_prefix=p2_prefix,
            ),
            _eval_pareto_hypothesis(
                "A3_pareto_k3_p2",
                arms_by_name[ARM_K3_TYPED],
                arms_by_name[ARM_AGENT_A1_P2],
                nv_sorted,
                role="secondary",
                note_prefix=p2_prefix,
            ),
        ])
    return tuple(results)


# ---- Hafta 7 evidence_ip ve tarihsel baseline-direct-v2-t0 -------------------

def load_evidence_ip_summary(
    ip_summary_path: Path | str,
    eval_summary_path: Path | str | None = None,
) -> EvidenceIPSummary:
    """Hafta 7 cevrimdisi evidence_ip (ve istege bagli evidence_eval) ozetini okur."""
    _, rows = _read_tsv(Path(ip_summary_path), "evidence_ip/summary.tsv")
    all_rows = {(r["key"]): (int(r["numerator"]), int(r["denominator"])) for r in rows if r["scope"] == "ALL"}
    if not all_rows:
        raise AnalysisError(f"{ip_summary_path}: scope=ALL satiri bulunamadi")

    def _get(k: str) -> tuple[int, int]:
        if k not in all_rows:
            raise AnalysisError(f"{ip_summary_path}: eksik ALL satiri {k!r}")
        return all_rows[k]

    opt_b6000_taint = _get("status=optimal;arm=taint;B=6000")
    opt_b6000_loc = _get("status=optimal;arm=loc;B=6000")
    opt_all_num = 0
    opt_all_den = 0
    for arm in ("taint", "loc"):
        for b in (2000, 4000, 6000):
            num, den = _get(f"status=optimal;arm={arm};B={b}")
            opt_all_num += num
            opt_all_den += den

    max_gap_final_all: float | None = None
    b6000_taint_med: float | None = None
    b6000_taint_max: float | None = None
    b6000_loc_med: float | None = None
    b6000_loc_max: float | None = None

    if eval_summary_path is not None:
        _, erows = _read_tsv(Path(eval_summary_path), "evidence_eval/summary.tsv")
        emap = {r["key"]: r for r in erows if r["scope"] == "ALL"}
        gaps: list[float] = []
        for arm in ("taint", "loc"):
            for b in (2000, 4000, 6000):
                kmax = f"gap_max;algo=final;arm={arm};B={b}"
                if kmax in emap and emap[kmax].get("value"):
                    gaps.append(float(emap[kmax]["value"]))
        if gaps:
            max_gap_final_all = max(gaps)
        if "gap_median;algo=final;arm=taint;B=6000" in emap:
            b6000_taint_med = float(emap["gap_median;algo=final;arm=taint;B=6000"]["value"])
        if "gap_max;algo=final;arm=taint;B=6000" in emap:
            b6000_taint_max = float(emap["gap_max;algo=final;arm=taint;B=6000"]["value"])
        if "gap_median;algo=final;arm=loc;B=6000" in emap:
            b6000_loc_med = float(emap["gap_median;algo=final;arm=loc;B=6000"]["value"])
        if "gap_max;algo=final;arm=loc;B=6000" in emap:
            b6000_loc_max = float(emap["gap_max;algo=final;arm=loc;B=6000"]["value"])

    return EvidenceIPSummary(
        n_small=opt_b6000_taint[1],
        optimal_b6000_taint=opt_b6000_taint,
        optimal_b6000_loc=opt_b6000_loc,
        optimal_all_budgets=(opt_all_num, opt_all_den),
        at_opt_b6000_taint=_get("final_at_opt;arm=taint;B=6000"),
        at_opt_b6000_loc=_get("final_at_opt;arm=loc;B=6000"),
        trivial_b6000=_get("trivial;arm=taint;B=6000"),
        gap_le_1pct_b6000_taint=_get("final_gap_le_1pct;arm=taint;B=6000"),
        gap_le_1pct_b6000_loc=_get("final_gap_le_1pct;arm=loc;B=6000"),
        gap_le_5pct_b6000_taint=_get("final_gap_le_5pct;arm=taint;B=6000"),
        gap_le_5pct_b6000_loc=_get("final_gap_le_5pct;arm=loc;B=6000"),
        max_gap_final_all=max_gap_final_all,
        b6000_taint_median_gap=b6000_taint_med,
        b6000_taint_max_gap=b6000_taint_max,
        b6000_loc_median_gap=b6000_loc_med,
        b6000_loc_max_gap=b6000_loc_max,
    )


def build_historical_baseline_from_records(
    records: Sequence[Mapping[str, Any]],
    usable32: Sequence[str],
    nv_ids: frozenset[str],
) -> HistoricalBaselineSummary:
    """Tarihsel `baseline-direct-v2-t0` (`v2`, mukemmel lokalizasyon) referans ozeti.

    Bu kol yalnizca baglamsal referanstir; v2.1 hipotez sinamalarina asla girmez.
    """
    usable_set = set(usable32)
    by_vid: dict[str, Mapping[str, Any]] = {}
    for rec in records:
        vid = str(rec["vuln_id"])
        if vid not in usable_set:
            continue
        if vid in by_vid:
            raise AnalysisError(f"baseline-direct-v2-t0: yinelenen vuln_id={vid!r}")
        by_vid[vid] = rec
    if set(by_vid) != usable_set:
        raise AnalysisError(
            f"baseline-direct-v2-t0: usable32 kapsami eksik ({sorted(usable_set - set(by_vid))})"
        )

    orig_counts: Counter[str] = Counter()
    pts: list[int] = []
    cts: list[int] = []
    tots: list[int] = []
    durable_ids: list[str] = []
    unmeasured_plaus_ids: list[str] = []
    plausible_items: list[dict[str, Any]] = []
    rep_pts: list[int] = []
    rep_cts: list[int] = []
    rep_tots: list[int] = []
    plausible_n32 = 0

    for vid in usable32:
        r = by_vid[vid]
        dec = str(r["original_decision"])
        orig_counts[dec] += 1
        pt = int(r["prompt_tokens"])
        ct = int(r["completion_tokens"])
        pts.append(pt)
        cts.append(ct)
        tots.append(pt + ct)
        if dec == "plausible":
            plausible_n32 += 1
            pgs = r.get("pgs")
            static_dec = r.get("static_decision")
            n_def = r.get("n_defended")
            n_acc = int(r.get("n_accepted") or 0)
            is_durable = vid in nv_ids and pgs is not None and float(pgs) == 1.0 and static_dec == "clean"
            if is_durable:
                durable_ids.append(vid)
                rep_pts.append(pt)
                rep_cts.append(ct)
                rep_tots.append(pt + ct)
            elif vid not in nv_ids and static_dec is None:
                unmeasured_plaus_ids.append(vid)
            plausible_items.append({
                "vuln_id": vid,
                "round": 1,
                "gen_id": r.get("gen_id"),
                "pgs": float(pgs) if pgs is not None else None,
                "pgs_x": None,
                "n_defended": n_def,
                "n_accepted": n_acc,
                "static_decision": static_dec,
                "verdict_class": "durable_fix" if is_durable else "plausible_unmeasured",
                "from_empty_context": False,
            })

    pt_mean, pt_med = _mean_median(pts)
    ct_mean, ct_med = _mean_median(cts)
    tot_mean, tot_med = _mean_median(tots)
    rep_pt_mean, rep_pt_med = _opt_mean_median(rep_pts)
    rep_ct_mean, rep_ct_med = _opt_mean_median(rep_cts)
    rep_tot_mean, rep_tot_med = _opt_mean_median(rep_tots)

    return HistoricalBaselineSummary(
        experiment=HISTORICAL_EXPERIMENT,
        oracle_version="v2",
        n_examples=len(usable32),
        n_calls=len(usable32),
        plausible_n32=plausible_n32,
        durable_nv=len(durable_ids),
        durable_n32=len(durable_ids),
        plausible_unmeasured_n0=len(unmeasured_plaus_ids),
        prompt_tokens_sum=sum(pts),
        prompt_tokens_mean=pt_mean,
        prompt_tokens_median=pt_med,
        completion_tokens_sum=sum(cts),
        completion_tokens_mean=ct_mean,
        completion_tokens_median=ct_med,
        total_tokens_sum=sum(tots),
        total_tokens_mean=tot_mean,
        total_tokens_median=tot_med,
        repaired_n_examples=len(durable_ids),
        repaired_n_calls=len(durable_ids),
        repaired_prompt_tokens_sum=sum(rep_pts),
        repaired_prompt_tokens_mean=rep_pt_mean,
        repaired_prompt_tokens_median=rep_pt_med,
        repaired_completion_tokens_sum=sum(rep_cts),
        repaired_completion_tokens_mean=rep_ct_mean,
        repaired_completion_tokens_median=rep_ct_med,
        repaired_total_tokens_sum=sum(rep_tots),
        repaired_total_tokens_mean=rep_tot_mean,
        repaired_total_tokens_median=rep_tot_med,
        original_decisions=dict(sorted(orig_counts.items())),
        durable_ids=tuple(sorted(durable_ids)),
        unmeasured_plausible_ids=tuple(sorted(unmeasured_plaus_ids)),
        plausible_items=tuple(plausible_items),
    )


def load_historical_baseline(
    db_path: Path | str,
    usable32: Sequence[str],
    nv_ids: frozenset[str],
) -> HistoricalBaselineSummary:
    """`data/aegis.db` icinden `baseline-direct-v2-t0` kayitlarini salt okunur okur."""
    p = _check_regular_file(Path(db_path), "aegis.db")
    try:
        conn = sqlite3.connect(f"file:{p.resolve().as_posix()}?mode=ro", uri=True)
    except sqlite3.Error as exc:
        raise AnalysisError(f"SQLite DB salt okunur acilamadi ({p}): {exc}") from exc
    conn.row_factory = sqlite3.Row
    try:
        u_list = list(usable32)
        ph = ",".join("?" for _ in u_list)
        gens = conn.execute(
            f"""SELECT g.id, g.vuln_id, g.prompt_tokens, g.completion_tokens
                FROM generations g
                JOIN experiments ex ON ex.id = g.experiment_id
                WHERE ex.name = ? AND g.attempt = 1 AND g.vuln_id IN ({ph})
                ORDER BY g.vuln_id""",
            [HISTORICAL_EXPERIMENT, *u_list],
        ).fetchall()
        records: list[dict[str, Any]] = []
        for g in gens:
            gid = int(g["id"])
            vid = str(g["vuln_id"])
            orow = conn.execute(
                """SELECT decision FROM evaluations
                   WHERE generation_id = ? AND oracle_kind = 'original' AND oracle_version = 'v2'
                   ORDER BY id DESC LIMIT 1""",
                (gid,),
            ).fetchone()
            if orow is None:
                raise AnalysisError(f"baseline-direct-v2-t0 ({vid}): v2 original karari yok")
            orig_dec = str(orow["decision"])
            vrows = conn.execute(
                """SELECT variant_id, decision FROM evaluations
                   WHERE generation_id = ? AND oracle_kind = 'variant'
                     AND oracle_version = 'v2' AND variant_set = ?""",
                (gid, EXPECTED_VARIANT_SET),
            ).fetchall()
            srow = conn.execute(
                """SELECT decision FROM evaluations
                   WHERE generation_id = ? AND oracle_kind = 'static'
                   ORDER BY id DESC LIMIT 1""",
                (gid,),
            ).fetchone()
            pgs: float | None = None
            n_def: int | None = None
            n_acc = len(vrows)
            if vrows:
                n_def = sum(1 for r in vrows if r["decision"] == "defended")
                pgs = n_def / len(vrows)
            records.append({
                "gen_id": gid,
                "vuln_id": vid,
                "original_decision": orig_dec,
                "pgs": pgs,
                "n_defended": n_def,
                "n_accepted": n_acc,
                "static_decision": str(srow["decision"]) if srow is not None else None,
                "prompt_tokens": int(g["prompt_tokens"]),
                "completion_tokens": int(g["completion_tokens"]),
            })
    finally:
        conn.close()
    return build_historical_baseline_from_records(records, usable32, nv_ids)


# ---- Tablo ve rapor olusturucular --------------------------------------------

def _render_hypotheses_tsv(hypotheses: Sequence[HypothesisResult]) -> str:
    cols = (
        "hypothesis_id",
        "arm_a",
        "arm_b",
        "role",
        "decision",
        "c_a_nv",
        "c_b_nv",
        "c_a_n32",
        "c_b_n32",
        "kazanma",
        "kaybetme",
        "sign_n",
        "p_value",
        "win_ids",
        "loss_ids",
        "infra_discordant_ids",
        "pareto_case",
        "pareto_label",
        "t_a",
        "t_b",
        "m_a",
        "m_b",
        "pre_observed",
        "note",
    )
    rows: list[list[Any]] = []
    for h in hypotheses:
        st = h.sign_test
        p = h.pareto
        rows.append([
            h.hypothesis_id,
            h.arm_a,
            h.arm_b,
            h.role,
            h.decision,
            f"{h.c_a_nv}/{EXPECTED_N_VARIANTS}",
            f"{h.c_b_nv}/{EXPECTED_N_VARIANTS}",
            f"{h.c_a_n32}/{EXPECTED_N_TOTAL}",
            f"{h.c_b_n32}/{EXPECTED_N_TOTAL}",
            st.wins,
            st.losses,
            st.n,
            f"{st.p_value:.6g}",
            ",".join(st.win_ids) if st.win_ids else NA,
            ",".join(st.loss_ids) if st.loss_ids else NA,
            ",".join(st.infra_discordant_ids) if st.infra_discordant_ids else NA,
            p.case if p is not None else NA,
            p.label if p is not None else NA,
            p.t_x if p is not None else NA,
            p.t_a1 if p is not None else NA,
            p.m_x if p is not None else NA,
            p.m_a1 if p is not None else NA,
            int(h.pre_observed),
            h.note,
        ])
    return _tsv_text(cols, rows)


def _render_pareto_tsv(
    arms: Mapping[str, ArmSummary],
    historical: HistoricalBaselineSummary | None,
) -> str:
    cols = (
        "arm",
        "label",
        "subset",
        "oracle_version",
        "is_historical",
        "n_examples",
        "n_calls",
        "durable_fix_nv",
        "durable_fix_n32",
        "plausible_n32",
        "prompt_tokens_sum",
        "prompt_tokens_mean",
        "prompt_tokens_median",
        "completion_tokens_sum",
        "completion_tokens_mean",
        "completion_tokens_median",
        "total_tokens_sum",
        "total_tokens_mean",
        "total_tokens_median",
        "finish_length_per_call",
        "finish_length_per_sample",
        "batch_wall_s",
        "n_empty",
        "n_agent_steps_min",
        "n_agent_steps_median",
        "n_agent_steps_max",
        "n_tool_calls",
        "n_list_files",
        "n_search_code",
        "n_read_file",
        "context_compacted",
        "n_invalid_tool_calls",
        "n_forbidden_path_attempts",
    )
    rows: list[list[Any]] = []
    ordered_names = [n for n in PARETO_ARM_ORDER if n in arms]
    ordered_names.extend(sorted(n for n in arms if n not in ordered_names))

    for name in ordered_names:
        a = arms[name]
        a1 = a.a1_metrics
        rows.append([
            a.name,
            a.label,
            "all_32",
            a.oracle_version,
            0,
            a.n_examples,
            a.n_calls,
            f"{a.durable_nv}/{EXPECTED_N_VARIANTS}",
            f"{a.durable_n32}/{EXPECTED_N_TOTAL}",
            f"{a.plausible_n32}/{EXPECTED_N_TOTAL}",
            a.prompt_tokens_sum,
            _fmt_float(a.prompt_tokens_mean),
            _fmt_float(a.prompt_tokens_median),
            a.completion_tokens_sum,
            _fmt_float(a.completion_tokens_mean),
            _fmt_float(a.completion_tokens_median),
            a.total_tokens_sum,
            _fmt_float(a.total_tokens_mean),
            _fmt_float(a.total_tokens_median),
            _fmt_ratio(a.finish_length_calls, a.n_calls) if a.finish_length_calls is not None else NA,
            _fmt_ratio(a.finish_length_samples, a.n_examples) if a.finish_length_samples is not None else NA,
            _fmt_float(a.batch_wall_s, 2) if a.batch_wall_s is not None else NA,
            f"{a.n_empty}/{a.n_examples}",
            a1["n_agent_steps_min"] if a1 else NA,
            _fmt_float(a1["n_agent_steps_median"]) if a1 else NA,
            a1["n_agent_steps_max"] if a1 else NA,
            a1["n_tool_calls"] if a1 else NA,
            a1["n_list_files"] if a1 else NA,
            a1["n_search_code"] if a1 else NA,
            a1["n_read_file"] if a1 else NA,
            a1["context_compacted"] if a1 else NA,
            a1["n_invalid_tool_calls"] if a1 else NA,
            a1["n_forbidden_path_attempts"] if a1 else NA,
        ])
        rows.append([
            a.name,
            a.label,
            "repaired_durable",
            a.oracle_version,
            0,
            a.repaired_n_examples,
            a.repaired_n_calls,
            f"{a.durable_nv}/{EXPECTED_N_VARIANTS}",
            f"{a.durable_n32}/{EXPECTED_N_TOTAL}",
            NA,
            a.repaired_prompt_tokens_sum,
            _fmt_float(a.repaired_prompt_tokens_mean),
            _fmt_float(a.repaired_prompt_tokens_median),
            a.repaired_completion_tokens_sum,
            _fmt_float(a.repaired_completion_tokens_mean),
            _fmt_float(a.repaired_completion_tokens_median),
            a.repaired_total_tokens_sum,
            _fmt_float(a.repaired_total_tokens_mean),
            _fmt_float(a.repaired_total_tokens_median),
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
        ])

    if historical is not None:
        h = historical
        rows.append([
            h.experiment,
            "tarihsel referans (mukemmel lokalizasyon, v2)",
            "all_32",
            h.oracle_version,
            1,
            h.n_examples,
            h.n_calls,
            f"{h.durable_nv}/{EXPECTED_N_VARIANTS}",
            f"{h.durable_n32}/{EXPECTED_N_TOTAL}",
            f"{h.plausible_n32}/{EXPECTED_N_TOTAL}",
            h.prompt_tokens_sum,
            _fmt_float(h.prompt_tokens_mean),
            _fmt_float(h.prompt_tokens_median),
            h.completion_tokens_sum,
            _fmt_float(h.completion_tokens_mean),
            _fmt_float(h.completion_tokens_median),
            h.total_tokens_sum,
            _fmt_float(h.total_tokens_mean),
            _fmt_float(h.total_tokens_median),
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
        ])
        rows.append([
            h.experiment,
            "tarihsel referans (mukemmel lokalizasyon, v2)",
            "repaired_durable",
            h.oracle_version,
            1,
            h.repaired_n_examples,
            h.repaired_n_calls,
            f"{h.durable_nv}/{EXPECTED_N_VARIANTS}",
            f"{h.durable_n32}/{EXPECTED_N_TOTAL}",
            NA,
            h.repaired_prompt_tokens_sum,
            _fmt_float(h.repaired_prompt_tokens_mean),
            _fmt_float(h.repaired_prompt_tokens_median),
            h.repaired_completion_tokens_sum,
            _fmt_float(h.repaired_completion_tokens_mean),
            _fmt_float(h.repaired_completion_tokens_median),
            h.repaired_total_tokens_sum,
            _fmt_float(h.repaired_total_tokens_mean),
            _fmt_float(h.repaired_total_tokens_median),
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
            NA,
        ])
    return _tsv_text(cols, rows)


def _render_verdicts_tsv(arms: Mapping[str, ArmSummary]) -> str:
    cols = ("arm", "oracle_version", "category", "key", "numerator", "denominator", "ratio")
    rows: list[list[Any]] = []
    ordered_names = [n for n in PARETO_ARM_ORDER if n in arms]
    ordered_names.extend(sorted(n for n in arms if n not in ordered_names))
    for name in ordered_names:
        a = arms[name]
        for vc in VERDICT_CLASSES:
            cnt = a.verdict_counts[vc]
            rows.append([a.name, a.oracle_version, "verdict", vc, cnt, a.n_examples, f"{cnt}/{a.n_examples}"])
        rows.append([
            a.name, a.oracle_version, "verdict_detail", "infra_or_timeout.timeout",
            a.infra_timeout_count, a.n_examples, f"{a.infra_timeout_count}/{a.n_examples}",
        ])
        rows.append([
            a.name, a.oracle_version, "verdict_detail", "infra_or_timeout.infra",
            a.infra_other_count, a.n_examples, f"{a.infra_other_count}/{a.n_examples}",
        ])
        rows.append([
            a.name, a.oracle_version, "context", "n_empty",
            a.n_empty, a.n_examples, f"{a.n_empty}/{a.n_examples}",
        ])
        rows.append([
            a.name, a.oracle_version, "context", "empty=none_fit",
            a.empty_none_fit, a.n_examples, f"{a.empty_none_fit}/{a.n_examples}",
        ])
        rows.append([
            a.name, a.oracle_version, "context", "empty=no_seed",
            a.empty_no_seed, a.n_examples, f"{a.empty_no_seed}/{a.n_examples}",
        ])
        if a.tolerance_strict_ok is not None:
            rows.append([
                a.name, a.oracle_version, "tolerance", "strict_ok",
                a.tolerance_strict_ok, a.n_calls, f"{a.tolerance_strict_ok}/{a.n_calls}",
            ])
            rows.append([
                a.name, a.oracle_version, "tolerance", "lenient_edits",
                a.tolerance_lenient_edits, a.n_calls, f"{a.tolerance_lenient_edits}/{a.n_calls}",
            ])
            rows.append([
                a.name, a.oracle_version, "tolerance", "lenient_rows",
                a.tolerance_lenient_rows, a.n_calls, f"{a.tolerance_lenient_rows}/{a.n_calls}",
            ])
            rows.append([
                a.name, a.oracle_version, "tolerance", "delimiter_fixed_edits",
                a.tolerance_delimiter_fixed_edits, a.n_calls, f"{a.tolerance_delimiter_fixed_edits}/{a.n_calls}",
            ])
            rows.append([
                a.name, a.oracle_version, "tolerance", "delimiter_fixed_rows",
                a.tolerance_delimiter_fixed_rows, a.n_calls, f"{a.tolerance_delimiter_fixed_rows}/{a.n_calls}",
            ])
        if a.name == ARM_AGENT_A1_P2 and a.a1_metrics and "n_bare_json_tool_calls" in a.a1_metrics:
            bare = a.a1_metrics["n_bare_json_tool_calls"]
            tc = a.a1_metrics["n_tool_calls"]
            rows.append([
                a.name, a.oracle_version, "a1_parser", "n_bare_json_tool_calls",
                bare, tc, f"{bare}/{tc}",
            ])
    return _tsv_text(cols, rows)


def _render_k1_pgs_tsv(
    arms: Mapping[str, ArmSummary],
    historical: HistoricalBaselineSummary | None,
) -> str:
    cols = (
        "arm",
        "oracle_version",
        "row_type",
        "metric",
        "vuln_id",
        "round",
        "numerator",
        "denominator",
        "ratio",
        "pgs",
        "n_defended",
        "n_accepted",
        "static_decision",
        "verdict_class",
        "from_empty_context",
    )
    rows: list[list[Any]] = []
    ordered_names = [n for n in PARETO_ARM_ORDER if n in arms]
    ordered_names.extend(sorted(n for n in arms if n not in ordered_names))
    for name in ordered_names:
        a = arms[name]
        summary_metrics = (
            ("arm_summary", "plausible_n32", a.plausible_n32, EXPECTED_N_TOTAL),
            ("arm_summary", "plausible_applied", a.plausible_n32, a.applied_n32),
            ("arm_summary", "durable_fix_nv", a.durable_nv, EXPECTED_N_VARIANTS),
            ("arm_summary", "durable_fix_n32", a.durable_n32, EXPECTED_N_TOTAL),
            ("arm_summary", "plausible_unmeasured_n0", a.plausible_unmeasured_n0, EXPECTED_N_NO_VARIANTS),
            ("arm_summary", "plausible_unmeasured_n32", a.plausible_unmeasured_n32, EXPECTED_N_TOTAL),
            ("arm_summary", "variant_defended", a.k1_variant_defended, a.k1_variant_accepted),
            ("misleading_patch", "misleading_fix_rate_patch", a.k1_patch_misleading, a.k1_patch_measured),
            ("misleading_sample", "misleading_fix_rate_sample", a.k1_sample_misleading, a.k1_sample_measured),
        )
        for rtype, mname, num, den in summary_metrics:
            rows.append([
                a.name, a.oracle_version, rtype, mname, "ALL", NA, num, den,
                f"{num}/{den}", NA, NA, NA, NA, NA, NA,
            ])
        for item in a.plausible_items:
            pgs_s = f"{item['pgs']:.3f}" if item["pgs"] is not None else NA
            rows.append([
                a.name,
                a.oracle_version,
                "plausible_item",
                "individual_pgs",
                item["vuln_id"],
                item["round"],
                item["n_defended"] if item["n_defended"] is not None else NA,
                item["n_accepted"],
                f"{item['n_defended']}/{item['n_accepted']}" if item["n_defended"] is not None else NA,
                pgs_s,
                item["n_defended"] if item["n_defended"] is not None else NA,
                item["n_accepted"],
                item["static_decision"] or NA,
                item["verdict_class"],
                1 if item["from_empty_context"] else 0,
            ])

    if historical is not None:
        h = historical
        for rtype, mname, num, den in (
            ("arm_summary", "plausible_n32", h.plausible_n32, EXPECTED_N_TOTAL),
            ("arm_summary", "durable_fix_nv", h.durable_nv, EXPECTED_N_VARIANTS),
            ("arm_summary", "durable_fix_n32", h.durable_n32, EXPECTED_N_TOTAL),
            ("arm_summary", "plausible_unmeasured_n0", h.plausible_unmeasured_n0, EXPECTED_N_NO_VARIANTS),
        ):
            rows.append([
                h.experiment, h.oracle_version, rtype, mname, "ALL", NA, num, den,
                f"{num}/{den}", NA, NA, NA, NA, NA, NA,
            ])
        for item in h.plausible_items:
            pgs_s = f"{item['pgs']:.3f}" if item["pgs"] is not None else NA
            rows.append([
                h.experiment,
                h.oracle_version,
                "plausible_item",
                "individual_pgs",
                item["vuln_id"],
                item["round"],
                item["n_defended"] if item["n_defended"] is not None else NA,
                item["n_accepted"],
                f"{item['n_defended']}/{item['n_accepted']}" if item["n_defended"] is not None else NA,
                pgs_s,
                item["n_defended"] if item["n_defended"] is not None else NA,
                item["n_accepted"],
                item["static_decision"] or NA,
                item["verdict_class"],
                0,
            ])
    return _tsv_text(cols, rows)


def _render_report_markdown(
    *,
    usable32: Sequence[str],
    nv_ids: Sequence[str],
    n0_ids: Sequence[str],
    arms: Mapping[str, ArmSummary],
    hypotheses: Sequence[HypothesisResult],
    evidence_ip: EvidenceIPSummary,
    historical: HistoricalBaselineSummary | None,
) -> str:
    lines: list[str] = [
        "# RQ2 ve RQ3 Sonucu: Bütçe Tahsisi Ablasyonu ve Keşif Ajanı Pareto Analizi (Hafta 10)",
        "",
        "Bu belge `data/results/rq2_rq3/CRITERIA.md` ön kayıt sözleşmesine göre deterministik olarak üretilmiştir. "
        "Kayıtlı hipotez metinleri ve karar kuralları değiştirilmeden uygulanmıştır (Kural 2). "
        "Tüm oranlar ham `pay/payda` olarak yazılır (Kural 6; sıfır yüzde işareti).",
        "",
        "## 1. Girdiler, Bütünlük ve Zorunlu Kapılar",
        "",
        f"- Örnek kümesi: `data/scan/usable32.txt`, N = {len(usable32)}; "
        f"kabul edilmiş varyantlı N_V = {len(nv_ids)}, varyantsız N_0 = {len(n0_ids)} "
        f"(`variant_set = {EXPECTED_VARIANT_SET[:12]}…`).",
        f"- `oracle_version = {EXPECTED_ORACLE_VERSION}` tüm yeni ve devralınan RQ2/RQ3 kollarında zorunludur; "
        "`pending = 0`, `attempt = 1` ve `N_0 = 17` dahil her `plausible` üretimde "
        "`static_decision` (`clean` / `new_critical` / `infra_error`) kapısı geçilmiştir.",
    ]
    if historical is not None:
        lines.append(
            f"- Tarihsel referans (`{historical.experiment}`, `oracle_version = {historical.oracle_version}`, "
            f"mükemmel lokalizasyon): `usable32` içinde `{historical.plausible_n32}/{historical.n_examples}` "
            f"`plausible`, `{historical.durable_nv}/{EXPECTED_N_VARIANTS}` `durable_fix` "
            f"({', '.join(historical.durable_ids) or 'yok'}), "
            f"`{historical.plausible_unmeasured_n0}/{EXPECTED_N_NO_VARIANTS}` `plausible` (`static` ölçülmemiş: "
            f"{', '.join(historical.unmeasured_plausible_ids) or 'yok'}). "
            "`v2` hipotez testlerine girmez ve yeniden koşulmaz."
        )

    lines.extend([
        "",
        "## 2. Çevrimdışı Açgözlü–IP Eniyilik Boşluğu (`evidence_ip`, Hafta 7)",
        "",
        f"- Küçük örnek kümesi (`N_small = {evidence_ip.n_small}`): "
        f"`B = 6000` bütçesinde `taint` `status=optimal` `{evidence_ip.optimal_b6000_taint[0]}/{evidence_ip.optimal_b6000_taint[1]}`, "
        f"`loc` `status=optimal` `{evidence_ip.optimal_b6000_loc[0]}/{evidence_ip.optimal_b6000_loc[1]}`; "
        f"tüm `{{2000, 4000, 6000}}` bütçelerinde toplam `{evidence_ip.optimal_all_budgets[0]}/{evidence_ip.optimal_all_budgets[1]}` optimal.",
        f"- Tam optimum (`final_at_opt`, `B = 6000`): `taint` `{evidence_ip.at_opt_b6000_taint[0]}/{evidence_ip.at_opt_b6000_taint[1]}`, "
        f"`loc` `{evidence_ip.at_opt_b6000_loc[0]}/{evidence_ip.at_opt_b6000_loc[1]}` (`trivial` `{evidence_ip.trivial_b6000[0]}/{evidence_ip.trivial_b6000[1]}`).",
        f"- Göreli eniyilik boşluğu `<= 0.01` (`B = 6000`): `taint` `{evidence_ip.gap_le_1pct_b6000_taint[0]}/{evidence_ip.gap_le_1pct_b6000_taint[1]}`, "
        f"`loc` `{evidence_ip.gap_le_1pct_b6000_loc[0]}/{evidence_ip.gap_le_1pct_b6000_loc[1]}`; "
        f"`<= 0.05`: `{evidence_ip.gap_le_5pct_b6000_taint[0]}/{evidence_ip.gap_le_5pct_b6000_taint[1]}`.",
    ])
    if evidence_ip.max_gap_final_all is not None:
        lines.append(
            f"- `algo=final` en büyük göreli boşluk (tüm bütçeler): `{evidence_ip.max_gap_final_all:.6f}` "
            f"(`B = 6000` `taint` ortanca `{evidence_ip.b6000_taint_median_gap:.6f}`, en büyük `{evidence_ip.b6000_taint_max_gap:.6f}`; "
            f"`loc` ortanca `{evidence_ip.b6000_loc_median_gap:.6f}`, en büyük `{evidence_ip.b6000_loc_max_gap:.6f}`)."
        )

    lines.extend([
        "",
        "## 3. Kayıtlı Hipotezler (CRITERIA Bölüm 5)",
        "",
        "| Hipotez | Kol A | Kol B | Rol | `C_A` (`N_V`) | `C_B` (`N_V`) | `C_A` (`N`) | `C_B` (`N`) | `kazanma` | `kaybetme` | `p` | Karar | Not |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ])
    for h in hypotheses:
        st = h.sign_test
        infra_txt = (
            f"infra uyumsuz: {','.join(st.infra_discordant_ids)}"
            if st.infra_discordant_ids
            else "infra uyumsuz: yok"
        )
        pareto_txt = f"Durum {h.pareto.case} ({h.pareto.label})" if h.pareto is not None else NA
        note_cell = f"{h.note}; {infra_txt}" if h.pareto is None else f"{h.note}; {pareto_txt}; {infra_txt}"
        lines.append(
            f"| `{h.hypothesis_id}` | `{h.arm_a}` | `{h.arm_b}` | {h.role} | "
            f"{h.c_a_nv}/{EXPECTED_N_VARIANTS} | {h.c_b_nv}/{EXPECTED_N_VARIANTS} | "
            f"{h.c_a_n32}/{EXPECTED_N_TOTAL} | {h.c_b_n32}/{EXPECTED_N_TOTAL} | "
            f"{st.wins} | {st.losses} | {st.p_value:.6g} | **{h.decision}** | {note_cell} |"
        )
    if ARM_AGENT_A1_P2 in arms:
        lines.extend([
            "",
            f"- Birincil `A3_pareto` kararı ana `{ARM_AGENT_A1}` koşusuna aittir; "
            f"`A3_pareto_p2` ve `A3_pareto_k3_p2` ise `{ARM_AGENT_A1_P2}` (post-hoc ayrıştırıcı toleransı) "
            "için ayrı ikincil değerlendirmelerdir ve ana A1 satırıyla toplanmaz.",
        ])

    lines.extend([
        "",
        "## 4. Birleşik Pareto ve Maliyet Tablosu (CRITERIA Bölüm 6.1)",
        "",
        "### 4.1 Tüm `N = 32` Örnek Üzerinden",
        "",
        "| Kol | Sürüm | Çağrı (`n_calls`) | `durable_fix` (`N_V`) | `durable_fix` (`N`) | `plausible` (`N`) | İstem Tokenı (Toplam · Ort · Ortanca) | Tamamlama Tokenı (Toplam · Ort · Ortanca) | Toplam Token (Toplam · Ort · Ortanca) | `finish_reason=length` (Çağrı · Örnek) | `batch_wall_s` | Boş Bağlam |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ])
    ordered_names = [n for n in PARETO_ARM_ORDER if n in arms]
    ordered_names.extend(sorted(n for n in arms if n not in ordered_names))
    for name in ordered_names:
        a = arms[name]
        fr_str = (
            f"{a.finish_length_calls}/{a.n_calls} · {a.finish_length_samples}/{a.n_examples}"
            if a.finish_length_calls is not None
            else NA
        )
        bw_str = _fmt_float(a.batch_wall_s, 2) if a.batch_wall_s is not None else NA
        lines.append(
            f"| `{a.name}` | `{a.oracle_version}` | {a.n_calls} | "
            f"{a.durable_nv}/{EXPECTED_N_VARIANTS} | {a.durable_n32}/{EXPECTED_N_TOTAL} | "
            f"{a.plausible_n32}/{EXPECTED_N_TOTAL} | "
            f"{_fmt_int_spaced(a.prompt_tokens_sum)} · {_fmt_float(a.prompt_tokens_mean)} · {_fmt_float(a.prompt_tokens_median)} | "
            f"{_fmt_int_spaced(a.completion_tokens_sum)} · {_fmt_float(a.completion_tokens_mean)} · {_fmt_float(a.completion_tokens_median)} | "
            f"{_fmt_int_spaced(a.total_tokens_sum)} · {_fmt_float(a.total_tokens_mean)} · {_fmt_float(a.total_tokens_median)} | "
            f"{fr_str} | {bw_str} | {a.n_empty}/{a.n_examples} |"
        )
    if historical is not None:
        h = historical
        lines.append(
            f"| `{h.experiment}` (tarihsel referans, mükemmel lokalizasyon) | `{h.oracle_version}` | {h.n_calls} | "
            f"{h.durable_nv}/{EXPECTED_N_VARIANTS} | {h.durable_n32}/{EXPECTED_N_TOTAL} | "
            f"{h.plausible_n32}/{EXPECTED_N_TOTAL} | "
            f"{_fmt_int_spaced(h.prompt_tokens_sum)} · {_fmt_float(h.prompt_tokens_mean)} · {_fmt_float(h.prompt_tokens_median)} | "
            f"{_fmt_int_spaced(h.completion_tokens_sum)} · {_fmt_float(h.completion_tokens_mean)} · {_fmt_float(h.completion_tokens_median)} | "
            f"{_fmt_int_spaced(h.total_tokens_sum)} · {_fmt_float(h.total_tokens_mean)} · {_fmt_float(h.total_tokens_median)} | "
            f"{NA} | {NA} | {NA} |"
        )

    lines.extend([
        "",
        "### 4.2 Onarılan (`durable_fix`) Örnek Alt Kümesi",
        "",
        "| Kol | Onarılan Örnek | Çağrı | İstem Tokenı (Toplam · Ort · Ortanca) | Tamamlama Tokenı (Toplam · Ort · Ortanca) | Toplam Token (Toplam · Ort · Ortanca) |",
        "|---|---|---|---|---|---|",
    ])
    for name in ordered_names:
        a = arms[name]
        lines.append(
            f"| `{a.name}` | {a.repaired_n_examples}/{EXPECTED_N_TOTAL} | {a.repaired_n_calls} | "
            f"{_fmt_int_spaced(a.repaired_prompt_tokens_sum)} · {_fmt_float(a.repaired_prompt_tokens_mean)} · {_fmt_float(a.repaired_prompt_tokens_median)} | "
            f"{_fmt_int_spaced(a.repaired_completion_tokens_sum)} · {_fmt_float(a.repaired_completion_tokens_mean)} · {_fmt_float(a.repaired_completion_tokens_median)} | "
            f"{_fmt_int_spaced(a.repaired_total_tokens_sum)} · {_fmt_float(a.repaired_total_tokens_mean)} · {_fmt_float(a.repaired_total_tokens_median)} |"
        )
    if historical is not None:
        h = historical
        lines.append(
            f"| `{h.experiment}` (tarihsel referans, `v2`) | {h.repaired_n_examples}/{EXPECTED_N_TOTAL} | {h.repaired_n_calls} | "
            f"{_fmt_int_spaced(h.repaired_prompt_tokens_sum)} · {_fmt_float(h.repaired_prompt_tokens_mean)} · {_fmt_float(h.repaired_prompt_tokens_median)} | "
            f"{_fmt_int_spaced(h.repaired_completion_tokens_sum)} · {_fmt_float(h.repaired_completion_tokens_mean)} · {_fmt_float(h.repaired_completion_tokens_median)} | "
            f"{_fmt_int_spaced(h.repaired_total_tokens_sum)} · {_fmt_float(h.repaired_total_tokens_mean)} · {_fmt_float(h.repaired_total_tokens_median)} |"
        )

    if ARM_AGENT_A1 in arms and arms[ARM_AGENT_A1].a1_metrics is not None:
        m = arms[ARM_AGENT_A1].a1_metrics
        lines.extend([
            "",
            "### 4.3 `A1` Salt-Okunur Keşif Ajanı Metrikleri (`w10-agent-a1-t0`)",
            "",
            f"- Toplam ajan adımı (`n_calls`): `{m['n_agent_steps_sum']}` "
            f"(örnek başına en küçük `{m['n_agent_steps_min']}`, ortanca `{m['n_agent_steps_median']:.1f}`, en büyük `{m['n_agent_steps_max']}`).",
            f"- Araç çağrıları toplamı: `{m['n_tool_calls']}` "
            f"(`list_files = {m['n_list_files']}`, `search_code = {m['n_search_code']}`, `read_file = {m['n_read_file']}`).",
            f"- Bağlam sıkıştırma (`context_compacted`): `{m['context_compacted']}`; "
            f"geçersiz araç çağrısı (`n_invalid_tool_calls`): `{m['n_invalid_tool_calls']}`; "
            f"yasaklı yol girişimi (`n_forbidden_path_attempts`): `{m['n_forbidden_path_attempts']}`.",
        ])

    lines.extend([
        "",
        "## 5. K1 / PGS ve Yanıltıcı Onarım Oranı (CRITERIA Bölüm 6.2)",
        "",
        "| Kol | `plausible` (`N`) | `plausible` (`applied`) | `durable_fix` (`N_V`) | `durable_fix` (`N`) | `plausible_unmeasured` (`N_0` · `N`) | Yanıltıcı Onarım (Yama) | Yanıltıcı Onarım (Örnek) | Savunulan Varyant | Bireysel PGS |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ])
    for name in ordered_names:
        a = arms[name]
        pgs_list = ", ".join(
            f"{it['vuln_id']}: {it['n_defended']}/{it['n_accepted']} ({it['pgs']:.3f}, {it['static_decision']}"
            + (", boş bağlamdan üredi" if it["from_empty_context"] else "")
            + ")"
            for it in a.plausible_items
            if it["pgs"] is not None
        ) or "yok"
        empty_plaus = [it["vuln_id"] for it in a.plausible_items if it["from_empty_context"]]
        if empty_plaus:
            pgs_list += f"; boş bağlamdan (empty) üredi: {','.join(empty_plaus)}"
        lines.append(
            f"| `{a.name}` | {a.plausible_n32}/{EXPECTED_N_TOTAL} | {a.plausible_n32}/{a.applied_n32} | "
            f"{a.durable_nv}/{EXPECTED_N_VARIANTS} | {a.durable_n32}/{EXPECTED_N_TOTAL} | "
            f"{a.plausible_unmeasured_n0}/{EXPECTED_N_NO_VARIANTS} · {a.plausible_unmeasured_n32}/{EXPECTED_N_TOTAL} | "
            f"{a.k1_patch_misleading}/{a.k1_patch_measured} | {a.k1_sample_misleading}/{a.k1_sample_measured} | "
            f"{a.k1_variant_defended}/{a.k1_variant_accepted} | {pgs_list} |"
        )

    lines.extend([
        "",
        "## 6. `VerdictClass`, Boş Bağlam ve Ayrıştırıcı Tolerans Sayıları (CRITERIA Bölüm 6.3)",
        "",
        "- Tüm `10` `VerdictClass` dağılımı, `infra_or_timeout.timeout` / `.infra` alt kırılımı, boş bağlam (`n_empty`, `empty=none_fit`, `empty=no_seed`) ve `tolerance.tsv` sayıları `verdicts.tsv` içinde raporlanmıştır.",
        "",
        "## 7. Bilinen Sınırlamalar (CRITERIA Bölüm 7)",
        "",
        "1. `A1` salt-okunur keşif ajanı Kural 1 ve Kural 3 gereği canlı test veya kabuk çalıştırmaz; yalnızca `is_test == \"0\"` kaynak ağaç üzerinde keşif yapar.",
        "2. `N_V = 15` ve `N = 32` örneklem boyutu küçüktür; tüm oranlar ham `pay/payda` ve eşleşmiş kesin işaret testi `p` değeriyle raporlanır.",
        "3. Devralınan Hafta 8 `-p2` / Hafta 9 çıktıları ile Hafta 10 yeni Kaggle oturumları arasında oturum/parti bileşimi farkı bulunabilir.",
        "4. `baseline-direct-v2-t0` mükemmel lokalizasyon ve Ekim `v2` (`CVE-2025-58438` hariç tutmasız, `CVE-2024-6844` `static` ölçülmemiş) altında üretilmiş tarihsel bir referanstır; `v2.1` hipotez testlerine girmez.",
        "5. Plan Bölüm 9'dan sapılarak ölçülebilir `32` örneğin tamamı (`usable32.txt`) ve tek deterministik tohum (`T = 0.0, seed = 0`) kullanılmıştır.",
        "",
    ])
    if ARM_AGENT_A1_P2 in arms:
        p2 = arms[ARM_AGENT_A1_P2]
        a1_main = arms.get(ARM_AGENT_A1)
        p2_m = p2.a1_metrics or {}
        a1_m = (a1_main.a1_metrics or {}) if a1_main is not None else {}
        h_primary = next((h for h in hypotheses if h.hypothesis_id == "A3_pareto"), None)
        h_p2 = next((h for h in hypotheses if h.hypothesis_id == "A3_pareto_p2"), None)
        h_k3_p2 = next((h for h in hypotheses if h.hypothesis_id == "A3_pareto_k3_p2"), None)

        lines.extend([
            f"## 8. Post-Hoc Ayrıştırıcı Toleransı (`{ARM_AGENT_A1_P2}`)",
            "",
            f"- Bu bölüm, 2026-11-27 ön kaydındaki **post-hoc ayrıştırıcı toleransı** kuralı (`{TOOL_CALL_PARSER_P2}`) "
            f"ile ayrı Kaggle oturumunda yeniden üretilen ikincil `{ARM_AGENT_A1_P2}` kolunu raporlar. "
            f"Ana `{ARM_AGENT_A1}` satırı birincildir; `{ARM_AGENT_A1_P2}` ikincil satır olarak ayrı tutulur ve "
            "iki kolun sayıları hiçbir tabloda toplanmaz.",
            "",
            "| Kol | Rol | Uygulanan (`N`) | `plausible` (`N`) | `durable_fix` (`N_V`) | `durable_fix` (`N`) | Çağrı (`n_calls`) | Toplam Token | Araç Çağrısı | Çıplak JSON Çağrısı | Geçersiz Çağrı |",
            "|---|---|---|---|---|---|---|---|---|---|---|",
        ])
        if a1_main is not None:
            lines.append(
                f"| `{a1_main.name}` | birincil | {a1_main.applied_n32}/{a1_main.n_examples} | "
                f"{a1_main.plausible_n32}/{a1_main.n_examples} | "
                f"{a1_main.durable_nv}/{EXPECTED_N_VARIANTS} | {a1_main.durable_n32}/{EXPECTED_N_TOTAL} | "
                f"{a1_main.n_calls} | {_fmt_int_spaced(a1_main.total_tokens_sum)} | "
                f"{a1_m.get('n_tool_calls', NA)} | 0/{a1_m.get('n_tool_calls', 0)} | "
                f"{a1_m.get('n_invalid_tool_calls', NA)} |"
            )
        p2_tc = p2_m.get("n_tool_calls", 0)
        p2_bare = p2_m.get("n_bare_json_tool_calls", 0)
        lines.extend([
            f"| `{p2.name}` | ikincil (post-hoc ayrıştırıcı toleransı) | {p2.applied_n32}/{p2.n_examples} | "
            f"{p2.plausible_n32}/{p2.n_examples} | "
            f"{p2.durable_nv}/{EXPECTED_N_VARIANTS} | {p2.durable_n32}/{EXPECTED_N_TOTAL} | "
            f"{p2.n_calls} | {_fmt_int_spaced(p2.total_tokens_sum)} | "
            f"{p2_tc} | {p2_bare}/{p2_tc} | {p2_m.get('n_invalid_tool_calls', NA)} |",
            "",
        ])
        if p2_m:
            lines.append(
                f"- `{p2.name}` araç dökümü: toplam adım `{p2_m['n_agent_steps_sum']}` "
                f"(en küçük `{p2_m['n_agent_steps_min']}`, ortanca `{p2_m['n_agent_steps_median']:.1f}`, en büyük `{p2_m['n_agent_steps_max']}`), "
                f"`list_files = {p2_m['n_list_files']}`, `search_code = {p2_m['n_search_code']}`, `read_file = {p2_m['n_read_file']}`, "
                f"çıplak JSON çağrısı `{p2_bare}/{p2_tc}`, bağlam sıkıştırma `{p2_m['context_compacted']}`, "
                f"yasaklı yol girişimi `{p2_m['n_forbidden_path_attempts']}`."
            )
        if h_primary is not None and h_primary.pareto is not None:
            hp = h_primary.pareto
            lines.append(
                f"- Birincil `A3_pareto` kararı (`{h_primary.arm_a}` vs `{h_primary.arm_b}`): **{h_primary.decision}** "
                f"(Durum {hp.case} `{hp.label}`; `C = {hp.c_x}/{EXPECTED_N_VARIANTS}` vs `{hp.c_a1}/{EXPECTED_N_VARIANTS}`, "
                f"`T = {_fmt_int_spaced(hp.t_x)}` vs `{_fmt_int_spaced(hp.t_a1)}`, `M = {hp.m_x}` vs `{hp.m_a1}`)."
            )
        if h_p2 is not None and h_p2.pareto is not None:
            hp2 = h_p2.pareto
            lines.append(
                f"- İkincil `A3_pareto_p2` kararı (`{h_p2.arm_a}` vs `{h_p2.arm_b}`, post-hoc ayrıştırıcı toleransı): **{h_p2.decision}** "
                f"(Durum {hp2.case} `{hp2.label}`; `C = {hp2.c_x}/{EXPECTED_N_VARIANTS}` vs `{hp2.c_a1}/{EXPECTED_N_VARIANTS}`, "
                f"`T = {_fmt_int_spaced(hp2.t_x)}` vs `{_fmt_int_spaced(hp2.t_a1)}`, `M = {hp2.m_x}` vs `{hp2.m_a1}`)."
            )
        if h_k3_p2 is not None and h_k3_p2.pareto is not None:
            hk3 = h_k3_p2.pareto
            lines.append(
                f"- İkincil `A3_pareto_k3_p2` kararı (`{h_k3_p2.arm_a}` vs `{h_k3_p2.arm_b}`, post-hoc ayrıştırıcı toleransı): **{h_k3_p2.decision}** "
                f"(Durum {hk3.case} `{hk3.label}`; `C = {hk3.c_x}/{EXPECTED_N_VARIANTS}` vs `{hk3.c_a1}/{EXPECTED_N_VARIANTS}`, "
                f"`T = {_fmt_int_spaced(hk3.t_x)}` vs `{_fmt_int_spaced(hk3.t_a1)}`, `M = {hk3.m_x}` vs `{hk3.m_a1}`)."
            )
        lines.append("")
    md = "\n".join(lines)
    if "%" in md:
        raise AnalysisError("RQ2_RQ3_SONUC.md icinde yasakli '%' karakteri bulundu (Kural 6 ihlali)")
    return md


# ---- Ana orkestrasyon ve atomik cikti yazimi ---------------------------------

def run_analysis(
    *,
    usable32_path: Path | str,
    arm_specs: Sequence[ArmSpec],
    evidence_ip_summary_path: Path | str,
    evidence_eval_summary_path: Path | str | None = None,
    evidence_baselines_summary_path: Path | str | None = None,
    historical_db_path: Path | str | None = None,
    historical_baseline: HistoricalBaselineSummary | None = None,
) -> AnalysisBundle:
    """Tum RQ2 + RQ3 girdilerini dogrular, hipotez ve ikincil olcutleri hesaplar."""
    usable32 = load_usable32(usable32_path)
    arms: dict[str, ArmSummary] = {}
    spec_by_name: dict[str, ArmSpec] = {}
    for spec in arm_specs:
        if spec.name in arms:
            raise AnalysisError(f"Yinelenen kol adi: {spec.name!r}")
        spec_by_name[spec.name] = spec
        arms[spec.name] = load_arm_summary(spec, usable32)

    nv_ids, n0_ids = validate_shared_nv_ids(list(arms.values()))

    if evidence_baselines_summary_path is not None:
        _, eb_rows = _read_tsv(Path(evidence_baselines_summary_path), "evidence_baselines/summary.tsv")
        eb_all = {r["key"]: (int(r["numerator"]), int(r["denominator"])) for r in eb_rows if r["scope"] == "ALL"}
        for arm_name, eb_arm in ((ARM_LOC_NAIVE, "loc"), (ARM_TAINT_NAIVE, "taint")):
            if arm_name in arms and spec_by_name[arm_name].prompt_jsonl_path is not None:
                want_empty = eb_all.get(f"empty;base=naive;arm={eb_arm};B=6000")
                if want_empty is not None and arms[arm_name].n_empty != want_empty[0]:
                    raise AnalysisError(
                        f"{arm_name}: n_empty={arms[arm_name].n_empty} != evidence_baselines ({want_empty[0]})"
                    )

    hypotheses = evaluate_hypotheses(arms, nv_ids)
    evidence_ip = load_evidence_ip_summary(evidence_ip_summary_path, evidence_eval_summary_path)

    hist = historical_baseline
    if hist is None and historical_db_path is not None:
        hist = load_historical_baseline(historical_db_path, usable32, nv_ids)

    hyp_tsv = _render_hypotheses_tsv(hypotheses)
    par_tsv = _render_pareto_tsv(arms, hist)
    verd_tsv = _render_verdicts_tsv(arms)
    k1_tsv = _render_k1_pgs_tsv(arms, hist)
    report_md = _render_report_markdown(
        usable32=usable32,
        nv_ids=sorted(nv_ids),
        n0_ids=sorted(n0_ids),
        arms=arms,
        hypotheses=hypotheses,
        evidence_ip=evidence_ip,
        historical=hist,
    )

    summary_doc: dict[str, Any] = {
        "oracle_version": EXPECTED_ORACLE_VERSION,
        "variant_set": EXPECTED_VARIANT_SET,
        "n_total": len(usable32),
        "n_variants": len(nv_ids),
        "n_no_variants": len(n0_ids),
        "usable32": list(usable32),
        "nv_ids": sorted(nv_ids),
        "n0_ids": sorted(n0_ids),
        "hypotheses": [asdict(h) for h in hypotheses],
        "arms": {
            k: {
                **{
                    fk: fv
                    for fk, fv in asdict(v).items()
                    if fk not in ("nv_ids", "n0_ids")
                },
                "nv_ids": sorted(v.nv_ids),
                "n0_ids": sorted(v.n0_ids),
            }
            for k, v in arms.items()
        },
        "evidence_ip": asdict(evidence_ip),
        "historical_baseline": asdict(hist) if hist is not None else None,
    }
    sum_json = json.dumps(summary_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

    return AnalysisBundle(
        usable32=usable32,
        nv_ids=tuple(sorted(nv_ids)),
        n0_ids=tuple(sorted(n0_ids)),
        arms=arms,
        hypotheses=hypotheses,
        evidence_ip=evidence_ip,
        historical=hist,
        hypotheses_tsv=hyp_tsv,
        pareto_tsv=par_tsv,
        verdicts_tsv=verd_tsv,
        k1_pgs_tsv=k1_tsv,
        summary_json=sum_json,
        report_markdown=report_md,
    )


def write_analysis_outputs(
    bundle: AnalysisBundle,
    out_dir: Path | str,
    *,
    overwrite: bool = False,
) -> dict[str, Path]:
    """Alti RQ2 + RQ3 analiz ciktisini atomik UTF-8 LF olarak yazar."""
    if "%" in bundle.report_markdown:
        raise AnalysisError("RQ2_RQ3_SONUC.md icinde yasakli '%' karakteri bulundu")
    odir = Path(out_dir)
    payloads: dict[str, str] = {
        "hypotheses.tsv": bundle.hypotheses_tsv,
        "pareto.tsv": bundle.pareto_tsv,
        "verdicts.tsv": bundle.verdicts_tsv,
        "k1_pgs.tsv": bundle.k1_pgs_tsv,
        "summary.json": bundle.summary_json,
        "RQ2_RQ3_SONUC.md": bundle.report_markdown,
    }
    if not overwrite:
        existing = [odir / fn for fn in OUTPUT_FILENAMES if (odir / fn).exists() or (odir / fn).is_symlink()]
        if existing:
            raise AnalysisError(
                f"Cikti dosyalari zaten var (--overwrite verilmedi): {[str(p) for p in existing]}"
            )
    written: dict[str, Path] = {}
    for fn in OUTPUT_FILENAMES:
        target = odir / fn
        _write_atomic(target, payloads[fn].encode("utf-8"))
        written[fn] = target
    return written
