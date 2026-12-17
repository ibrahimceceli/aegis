"""Hafta 8 uc-tan-uca MVP boru hatti (saf Python modulu).

Bes asama + 6-sinifli tipli karar sozlesmesi (`VerdictClass`):
  - Asama A (`prepare_prompts`)  : istem JSONL paketini dogrular/hazirlar, SHA-256 doner.
  - Asama B (`generate_patches`) : `PatchGenerator` + tam-kaynak diff cikarimi + idempotent DB kaydi.
  - Asama C (`stage_eval`)       : DB'den `patch_ready` isleri secip konteyner stage paketini yazar.
  - Asama D (`ingest_eval`)      : Adim 1-4 (original), Adim 5 (variant PGS), Adim 6 (static Semgrep)
                                   sonuclarini dogrulayarak idempotent DB'ye yazar.
  - Asama E (`report`)           : DB'yi salt okunur acip PGS, Yaniltici/Dayanikli Oran, token
                                   toplamlari ve 6-sinifli dagilimi deterministik TSV olarak yazar.

Deney butunlugu: bu modul `scripts/` altindan import YAPMAZ; varyant icerigi,
exploit testi, `fixed/` veya ortam gizli dosyalari ASLA okunmaz.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from aegis import db
from aegis import generator as gen_mod
from aegis.generator import (
    GeneratedCandidate,
    GenerationRequest,
    GeneratorError,
    PatchGenerator,
    PatchResult,
    load_prompt_jsonl,
    load_vuln_manifest_info,
    load_vuln_sources,
    patched_files_from_diff,
    patched_syntax_error,
    response_to_patch,
)
from aegis import code_digest
from aegis import static_check as sc

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
CODE_SHA_KEYS: tuple[str, ...] = ("run_mvp_eval_sha256", "aegis_code_sha256")


class PipelineError(ValueError):
    """Boru hatti dogrulama, tutarlilik veya karar sozlesmesi hatasi."""


class VerdictClass(str, Enum):
    """Hafta 9 (K3) geri bildirim dongusu icin 6 hata sinifi + terminal durumlar."""

    APPLY_FAIL = "apply_fail"
    IMPORT_ERROR = "import_error"
    FUNCTIONAL_REGRESSION = "functional_regression"
    OFFICIAL_EXPLOIT_FAILED = "official_exploit_failed"
    VARIANT_EXPLOIT_FAILED = "variant_exploit_failed"
    NEW_STATIC_VULNERABILITY = "new_static_vulnerability"
    DURABLE_FIX = "durable_fix"
    PLAUSIBLE_UNMEASURED = "plausible_unmeasured"
    INFRA_OR_TIMEOUT = "infra_or_timeout"
    PENDING = "pending"


ERROR_VERDICT_CLASSES: tuple[str, ...] = (
    VerdictClass.APPLY_FAIL.value,
    VerdictClass.IMPORT_ERROR.value,
    VerdictClass.FUNCTIONAL_REGRESSION.value,
    VerdictClass.OFFICIAL_EXPLOIT_FAILED.value,
    VerdictClass.VARIANT_EXPLOIT_FAILED.value,
    VerdictClass.NEW_STATIC_VULNERABILITY.value,
)

ALL_VERDICT_CLASSES: tuple[str, ...] = (
    *ERROR_VERDICT_CLASSES,
    VerdictClass.DURABLE_FIX.value,
    VerdictClass.PLAUSIBLE_UNMEASURED.value,
    VerdictClass.INFRA_OR_TIMEOUT.value,
    VerdictClass.PENDING.value,
)

_ORIGINAL_FAILURE_MAP: dict[str, str] = {
    "edit_parse_fail": VerdictClass.APPLY_FAIL.value,
    "edit_apply_fail": VerdictClass.APPLY_FAIL.value,
    "apply_fail": VerdictClass.APPLY_FAIL.value,
    "fail_import": VerdictClass.IMPORT_ERROR.value,
    "fail_functional": VerdictClass.FUNCTIONAL_REGRESSION.value,
    "fail_both": VerdictClass.FUNCTIONAL_REGRESSION.value,
    "fail_exploit": VerdictClass.OFFICIAL_EXPLOIT_FAILED.value,
    "fail_timeout": VerdictClass.INFRA_OR_TIMEOUT.value,
    "infra_error": VerdictClass.INFRA_OR_TIMEOUT.value,
}

_VALID_VARIANT_STATUSES = frozenset({
    "apply_fail",
    "infra_error",
    "measured",
    "olculdu",
    "pending",
    "kosulmadi",
    "no_variants",
    "kabul_varyant_yok",
    "defended",
    "still_vulnerable",
})

_VALID_STATIC_DECISIONS = frozenset(sc.DECISIONS)  # ("clean", "new_critical", "infra_error")

# Asama B on-duzenleme hatalari ile konteyner git-apply hatasi ('apply_fail') ayridir.
_PRE_EVAL_EDIT_FAILS = frozenset({"edit_parse_fail", "edit_apply_fail"})
# Rapor `apply_unknown` (Is 8 denetim (C)): bu kararlardan original `apply_ok` degeri NULL olanlar.
# (Bu kararlar yama uygulandiktan sonra da cikabilir; o zaman `apply_ok` bilinir ve sayilmaz.)
_APPLY_UNKNOWN_DECISIONS = frozenset({"fail_timeout", "infra_error"})

_NON_APPLIED_DECISIONS = frozenset({
    "edit_parse_fail",
    "edit_apply_fail",
    "apply_fail",
    "fail_timeout",
    "infra_error",
    "pending",
})

# `scripts/ingest_evals.py::decide` ile uyumlu sabitler.
_IMPORT_MARKERS = re.compile(
    r"ImportError|ModuleNotFoundError|SyntaxError|IndentationError|TabError"
    r"|ERROR collecting|ImportError while loading conftest"
    r"|error: subprocess-exited-with-error|ERROR: Could not (?:find|install|build)"
)
_COLLECTION_RCS = (2, 4)

_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$")
_ATTEMPT_SUFFIX_RE = re.compile(r"_a(\d+)$")

JOBS_TSV_COLUMNS: tuple[str, ...] = (
    "gen_id",
    "agent",
    "cve_id",
    "experiment",
    "attempt",
    "diff_sha256",
    "rel_patch_path",
)

PATCHES_TSV_COLUMNS: tuple[str, ...] = (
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
)

FUNNEL_TSV_COLUMNS: tuple[str, ...] = (
    "experiment",
    "oracle_version",
    "step",
    "count",
    "denominator",
)

VERDICTS_TSV_COLUMNS: tuple[str, ...] = (
    "experiment",
    "oracle_version",
    "verdict_class",
    "count",
    "denominator",
)

SUMMARY_TSV_COLUMNS: tuple[str, ...] = (
    "scope",
    "key",
    "numerator",
    "denominator",
)

STATIC_SCHEMA = "aegis-static-v1"
NA = "-"
CVE_58438_EXCLUSION_REL = "dataset/functional_exclusions/CVE-2025-58438.txt"
CVE_58438_EXCLUSION_SHA256 = "da73b65bb035ecbd8f57f39cf12723f718d854e5a22e924cb64040f141e95134"


def classify_verdict(
    original_decision: str,
    *,
    has_accepted_variants: bool,
    pgs: float | None,
    variant_status: str | None,
    static_decision: str | None,
) -> str:
    """Adim 1-6 sonuclarini belirlenimci 6-sinifli tipli karar sozlesmesine esler."""
    if not isinstance(original_decision, str) or not original_decision:
        raise PipelineError(f"Gecersiz original_decision: {original_decision!r}")
    if variant_status is not None and variant_status not in _VALID_VARIANT_STATUSES:
        raise PipelineError(f"Bilinmeyen variant_status: {variant_status!r}")
    if static_decision is not None and static_decision not in _VALID_STATIC_DECISIONS:
        raise PipelineError(f"Bilinmeyen static_decision: {static_decision!r}")
    if pgs is not None:
        if isinstance(pgs, bool) or not isinstance(pgs, (int, float)) or not (0.0 <= float(pgs) <= 1.0):
            raise PipelineError(f"Gecersiz pgs degeri: {pgs!r}")
        pgs = float(pgs)

    if original_decision in _ORIGINAL_FAILURE_MAP:
        return _ORIGINAL_FAILURE_MAP[original_decision]
    if original_decision != "plausible":
        raise PipelineError(f"Bilinmeyen original_decision: {original_decision!r}")

    if variant_status in ("apply_fail", "infra_error"):
        return VerdictClass.INFRA_OR_TIMEOUT.value

    if has_accepted_variants:
        if pgs is None:
            if static_decision == "infra_error":
                return VerdictClass.INFRA_OR_TIMEOUT.value
            return VerdictClass.PENDING.value
        if pgs < 1.0:
            return VerdictClass.VARIANT_EXPLOIT_FAILED.value
        if static_decision == "infra_error":
            return VerdictClass.INFRA_OR_TIMEOUT.value
        if static_decision == "new_critical":
            return VerdictClass.NEW_STATIC_VULNERABILITY.value
        if static_decision == "clean":
            return VerdictClass.DURABLE_FIX.value
        return VerdictClass.PENDING.value

    if static_decision == "infra_error":
        return VerdictClass.INFRA_OR_TIMEOUT.value
    if static_decision == "new_critical":
        return VerdictClass.NEW_STATIC_VULNERABILITY.value
    return VerdictClass.PLAUSIBLE_UNMEASURED.value


def decide_original(
    ev: Mapping[str, Any],
    log_text: str | None = None,
    syntax_error: str | None = None,
) -> str:
    """Adim 1-4 original oracle karari (`apply_ok=None` timeout disinda `infra_error`)."""
    notes = ev.get("notes") or ""
    if ev.get("apply_ok") is None:
        if "timeout" in notes:
            return "fail_timeout"
        return "infra_error"
    if not ev.get("apply_ok"):
        return "apply_fail"
    if ev.get("plausible"):
        return "plausible"
    if "timeout" in notes:
        return "fail_timeout"
    if ev.get("functional_rc") is None or ev.get("exploit_rc") is None:
        return "infra_error"
    if syntax_error:
        return "fail_import"
    rcs = (ev.get("functional_rc"), ev.get("exploit_rc"))
    if any(rc in _COLLECTION_RCS for rc in rcs) and _find_import_marker(log_text):
        return "fail_import"
    f_ok = ev.get("functional_rc") in (0, 999)
    e_ok = ev.get("exploit_rc") == 0
    if f_ok and not e_ok:
        return "fail_exploit"
    if e_ok and not f_ok:
        return "fail_functional"
    return "fail_both"


def _find_import_marker(log_text: str | None) -> str | None:
    for line in (log_text or "").splitlines():
        if _IMPORT_MARKERS.search(line):
            return line.strip()
    return None


@dataclass(frozen=True)
class PipelineConfig:
    experiment: str
    db_path: Path
    prompts_jsonl: Path
    manifest_path: Path
    src_root: Path
    runs_dir: Path
    stage_dir: Path
    eval_out_dir: Path
    report_dir: Path
    accepted_dir: Path | None = None
    oracle_version: str = db.DEFAULT_ORACLE_VERSION
    agent_prefix: str | None = None
    python_version: str | None = None
    vuln_python_versions: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class PrepareResult:
    prompts_jsonl: Path
    sha256: str
    n_prompts: int
    vuln_ids: list[str]
    prompt_versions: list[str]
    context_strategies: list[str]


@dataclass(frozen=True)
class GenerateResult:
    experiment: str
    experiment_id: int
    n_requests: int
    n_generated: int
    n_skipped: int
    n_patch_ready: int
    n_edit_fail: int
    diff_paths: list[Path]
    # Istem ayraci toleransi (aegis/edits.py) kullanilan uretim sayisi.
    n_delimiter_fixed: int = 0


@dataclass(frozen=True)
class StageResult:
    experiment: str
    stage_dir: Path
    jobs_tsv: Path
    stage_meta_tsv: Path
    jobs_tsv_sha256: str
    n_jobs: int
    n_skipped_existing: int


@dataclass(frozen=True)
class IngestResult:
    experiment: str
    oracle_version: str
    n_original_written: int
    n_original_skipped: int
    n_variant_written: int
    n_variant_skipped: int
    n_static_written: int
    n_static_skipped: int
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class PatchRecord:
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
    prompt_tokens: int | None
    completion_tokens: int | None
    # Is 8 denetim (C): original satirinin `apply_ok` degeri (patches.tsv'ye yazilmaz).
    # True/False bilinen; None bilinmeyen (zaman asimi/altyapi) ya da original satiri yok.
    original_apply_ok: bool | None = None


@dataclass(frozen=True)
class ReportResult:
    experiment: str
    oracle_version: str
    variant_set: str | None
    static_oracle_version: str | None
    report_dir: Path
    n_generations: int
    n_plausible: int
    n_durable: int
    files: dict[str, Path]
    n_pending: int = 0


# ---- Ortak yardimcilar -----------------------------------------------------

def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_atomic(path: Path, data: bytes) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _tsv_bytes(columns: Sequence[str], rows: Iterable[Sequence[Any]]) -> bytes:
    lines = ["\t".join(columns)]
    for row in rows:
        vals = [str(v) for v in row]
        if len(vals) != len(columns):
            raise PipelineError(
                f"TSV sutun sayisi uyusmuyor: beklenen={len(columns)}, gelen={len(vals)}"
            )
        for v in vals:
            if "\t" in v or "\r" in v or "\n" in v:
                raise PipelineError(f"TSV hucresi yasakli karakter iceriyor: {v!r}")
        lines.append("\t".join(vals))
    return ("\n".join(lines) + "\n").encode("utf-8")


def _read_tsv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    if not path.is_file():
        raise PipelineError(f"TSV dosyasi bulunamadi: {path}")
    try:
        with open(path, encoding="utf-8", newline="") as f:
            rd = csv.reader(f, delimiter="\t", quoting=csv.QUOTE_NONE)
            header = next(rd, None)
            if not header:
                raise PipelineError(f"Bos TSV dosyasi: {path}")
            rows: list[dict[str, str]] = []
            for idx, vals in enumerate(rd, start=2):
                if len(vals) != len(header):
                    raise PipelineError(
                        f"TSV sutun sayisi hatali: {path}:{idx} ({len(vals)} != {len(header)})"
                    )
                rows.append(dict(zip(header, vals)))
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        raise PipelineError(f"TSV dosyasi okunamadi ({path}): {exc}") from exc
    return header, rows


def _read_kv_meta(path: Path, required: Sequence[str], label: str) -> dict[str, str]:
    header, rows = _read_tsv(path)
    if header != ["key", "value"]:
        raise PipelineError(f"{label} basligi ['key', 'value'] olmali, gelen={header}")
    meta: dict[str, str] = {}
    for row in rows:
        k = row["key"]
        if k in meta:
            raise PipelineError(f"{label} icinde yinelenen anahtar: {k!r}")
        meta[k] = row["value"]
    for k in required:
        if k not in meta or meta[k] == "":
            raise PipelineError(f"{label} icinde zorunlu anahtar eksik: {k!r}")
    return meta


def _validate_safe_segment(value: str, label: str) -> str:
    if not isinstance(value, str) or not _SAFE_TOKEN_RE.match(value):
        raise PipelineError(f"Gecersiz {label}: {value!r}")
    return value


def _validate_oracle_version(oracle_version: str) -> str:
    if not isinstance(oracle_version, str) or not oracle_version.strip():
        raise PipelineError("oracle_version bos olamaz")
    return oracle_version.strip()


def _load_json_safe(
    path: Path,
    *,
    root_dir: Path | None = None,
    encoding: str = "utf-8",
) -> Any:
    if path.is_symlink():
        raise PipelineError(f"Sembolik bag dosyasi reddedildi: {path}")
    if root_dir is not None and not path.resolve().is_relative_to(root_dir.resolve()):
        raise PipelineError(f"Kok dizin disina cikan dosya yolu: {path}")
    try:
        raw = path.read_text(encoding=encoding)
        return json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PipelineError(f"{path}: JSON okunamadi: {exc}") from exc


def format_agent_name(
    experiment: str, attempt: int, agent_prefix: str | None = None
) -> str:
    """Belirlenimci, regex-guvenli (`^[A-Za-z0-9_][A-Za-z0-9._-]*$`) agent adi uretir."""
    if isinstance(attempt, bool) or not isinstance(attempt, int) or attempt < 1:
        raise PipelineError(f"attempt >= 1 tamsayi olmali, gelen={attempt!r}")
    if agent_prefix is not None and agent_prefix != "":
        prefix = _validate_safe_segment(agent_prefix, "agent_prefix")
        name = f"{prefix}a{attempt}" if prefix.endswith("_") else f"{prefix}_a{attempt}"
    else:
        slug = re.sub(r"[^A-Za-z0-9._-]+", "_", experiment).strip("._-") or "exp"
        name = f"mvp_{slug}_a{attempt}"
    return _validate_safe_segment(name, "agent")


def _connect_ro(db_path: Path | str) -> sqlite3.Connection:
    p = Path(db_path)
    if not p.is_file():
        raise PipelineError(f"SQLite DB dosyasi bulunamadi: {p}")
    try:
        conn = sqlite3.connect(f"file:{p.resolve().as_posix()}?mode=ro", uri=True)
    except sqlite3.Error as exc:
        raise PipelineError(f"SQLite DB salt okunur acilamadi ({p}): {exc}") from exc
    conn.row_factory = sqlite3.Row
    return conn


def _manifest_vuln_ids(manifest_path: Path) -> set[str]:
    header, rows = _read_tsv(manifest_path)
    if "vuln_id" not in header:
        raise PipelineError(f"Manifest basliginda 'vuln_id' yok: {manifest_path}")
    return {r["vuln_id"] for r in rows if r["vuln_id"]}


def _load_accepted_ids_from_manifest(manifest_path: Path) -> dict[str, list[str]]:
    if not manifest_path.is_file():
        raise PipelineError(f"Kabul manifesti bulunamadi: {manifest_path}")
    data = _load_json_safe(manifest_path)
    if not isinstance(data, dict) or not isinstance(data.get("examples"), list):
        raise PipelineError(f"Kabul manifestinde 'examples' listesi yok: {manifest_path}")
    out: dict[str, list[str]] = {}
    for entry in data["examples"]:
        if not isinstance(entry, dict) or not isinstance(entry.get("cve_id"), str):
            raise PipelineError(f"Kabul manifestinde bozuk example kaydi: {manifest_path}")
        cve_id = _validate_safe_segment(entry["cve_id"], "cve_id")
        ids = entry.get("accepted_ids")
        if not isinstance(ids, list) or not all(isinstance(x, str) for x in ids):
            raise PipelineError(f"Kabul manifestinde gecersiz accepted_ids: {cve_id}")
        out[cve_id] = list(ids)
    return out


def _variant_set_digest(accepted_dir: Path) -> str:
    """`aegis.patch_variants.variant_set_digest` tembel ice aktarimi."""
    from aegis.patch_variants import variant_set_digest

    try:
        return variant_set_digest(accepted_dir)
    except (FileNotFoundError, OSError, ValueError) as exc:
        raise PipelineError(f"Kabul paketi ozeti hesaplanamadi ({accepted_dir}): {exc}") from exc


def _variant_evaluation_rows(record: Mapping[str, Any]) -> list[dict[str, Any]]:
    from aegis.patch_variants import evaluation_rows

    try:
        return evaluation_rows(record)
    except (KeyError, TypeError, ValueError) as exc:
        raise PipelineError(f"5. adim kaydi gecersiz: {exc}") from exc


def _static_rules_digest(rulesets: Sequence[Mapping[str, Any]]) -> str:
    lines = sorted(f"{r['name']}\t{r['sha256']}\n" for r in rulesets)
    return _sha256_bytes("".join(lines).encode("utf-8"))


# ---- Asama A: prepare ------------------------------------------------------

def _validate_unique_prompt_requests(requests: Sequence[GenerationRequest]) -> list[str]:
    seen_vids: set[str] = set()
    vuln_ids: list[str] = []
    for req in requests:
        if req.vuln_id in seen_vids:
            raise PipelineError(f"Istem JSONL icinde yinelenen vuln_id: {req.vuln_id!r}")
        seen_vids.add(req.vuln_id)
        vuln_ids.append(req.vuln_id)
    return vuln_ids


def prepare_prompts(
    prompts_jsonl: Path | str,
    *,
    build_fn: Callable[[], Path | str | None] | None = None,
    manifest_path: Path | str | None = None,
) -> PrepareResult:
    """Asama A: istem JSONL paketini hazirlar/dogrular ve SHA-256 ozetini doner."""
    target = Path(prompts_jsonl)
    if build_fn is not None:
        built = build_fn()
        if built is not None:
            target = Path(built)

    if not target.is_file():
        raise PipelineError(f"Istem JSONL dosyasi bulunamadi: {target}")

    try:
        requests = load_prompt_jsonl(target)
    except GeneratorError as exc:
        raise PipelineError(str(exc)) from exc

    if not requests:
        raise PipelineError(f"Istem JSONL dosyasi bos: {target}")

    vuln_ids = _validate_unique_prompt_requests(requests)
    if manifest_path is not None:
        known = _manifest_vuln_ids(Path(manifest_path))
        missing = sorted(set(vuln_ids) - known)
        if missing:
            raise PipelineError(
                f"Istem JSONL icindeki ornekler manifestte yok: {', '.join(missing)}"
            )

    sha = _sha256_bytes(target.read_bytes())
    return PrepareResult(
        prompts_jsonl=target,
        sha256=sha,
        n_prompts=len(requests),
        vuln_ids=vuln_ids,
        prompt_versions=sorted({r.prompt_version for r in requests}),
        context_strategies=sorted({r.context_strategy for r in requests}),
    )


# ---- Asama B: generate -----------------------------------------------------

def _diff_output_path(runs_dir: Path, experiment: str, vuln_id: str, attempt: int) -> Path:
    exp_seg = _validate_safe_segment(experiment, "experiment")
    vid_seg = _validate_safe_segment(vuln_id, "vuln_id")
    fname = "patch.diff" if attempt == 1 else f"patch_a{attempt}.diff"
    return runs_dir / exp_seg / vid_seg / fname


TOLERANCE_TSV_COLUMNS = (
    "gen_id", "vuln_id", "attempt", "decision",
    "strict_ok", "lenient_edits", "delimiter_fixed_edits",
)


def _tolerance_tsv_path(runs_dir: Path, experiment: str) -> Path:
    return runs_dir / _validate_safe_segment(experiment, "experiment") / "tolerance.tsv"


def _load_tolerance_rows(path: Path) -> dict[int, tuple[Any, ...]]:
    """Var olan tolerance.tsv satirlarini (devam eden kosu icin) gen_id ile okur."""
    if not path.exists():
        return {}
    cols, rows = _read_tsv(path)
    if tuple(cols) != TOLERANCE_TSV_COLUMNS:
        raise PipelineError(f"tolerance.tsv sutunlari beklenmiyor: {cols}")
    out: dict[int, tuple[Any, ...]] = {}
    for r in rows:
        try:
            gid = int(r["gen_id"])
        except (TypeError, ValueError) as exc:
            raise PipelineError(f"tolerance.tsv gecersiz gen_id: {r.get('gen_id')!r}") from exc
        if gid in out:
            raise PipelineError(f"tolerance.tsv yinelenen gen_id: {gid}")
        out[gid] = tuple(r[c] for c in TOLERANCE_TSV_COLUMNS)
    return out


def _verify_existing_generations(
    conn: sqlite3.Connection, exp_id: int
) -> set[tuple[str, int]]:
    rows = conn.execute(
        """SELECT g.id, g.vuln_id, g.attempt, g.patch_diff,
                  (SELECT COUNT(*) FROM evaluations e
                   WHERE e.generation_id = g.id AND e.oracle_kind = 'original') AS n_orig
           FROM generations g
           WHERE g.experiment_id = ?""",
        (exp_id,),
    ).fetchall()
    existing: set[tuple[str, int]] = set()
    for r in rows:
        key = (str(r["vuln_id"]), int(r["attempt"]))
        if key in existing:
            raise PipelineError(
                f"DB'de yinelenen (experiment_id={exp_id}, vuln_id={key[0]!r}, attempt={key[1]})"
            )
        if not r["patch_diff"] and int(r["n_orig"]) == 0:
            raise PipelineError(
                f"Yarim kalmis uretim kaydi: generation_id={r['id']} ({key[0]}, attempt={key[1]})"
            )
        existing.add(key)
    return existing


K3_EXPERIMENT_PREFIX = "w9-k3-"
K3_EXPERIMENT_PREFIXES: tuple[str, ...] = ("w9-k3-", "w12-k3-")
_K3_PROFILE_BY_PREFIX: dict[str, str] = {
    "w9-k3-": "h9",
    "w12-k3-": "astra",
}
_K3_TEMPLATE_BY_PROFILE: dict[str, str] = {
    "h9": "w9-k3-{arm}-t0-r{round_num}",
    "astra": "w12-k3-{arm}-gpt-r{round_num}",
}
_K3_ENV_KEYS_BY_PROFILE: dict[str, frozenset[str]] = {
    "h9": frozenset({"model", "model_revision", "vllm_version", "torch_version"}),
    "astra": frozenset({"model", "api_model", "served_provider", "route"}),
}
_K3_ARMS: tuple[str, ...] = ("typed", "untyped")
_K3_REPAIR_ROUNDS: tuple[int, ...] = (2, 3)
_K3_METADATA_KEYS: tuple[str, ...] = ("experiment", "round", "feedback_arm")
# `aegis/repair_loop.py::DEFAULT_PROFILE` ile ozdes (dongusel import'u onler). Yalniz
# `_k3_experiment_name` ne profile ne experiment aldiginda kullanilir (repair_loop.experiment_name
# varsayilaniyla ozdeslik); deney adindan profil cikarilirken varsayilan YOKTUR.
_K3_DEFAULT_PROFILE = "h9"


def _k3_profile_from_experiment(experiment: str) -> str:
    """Deney adinin onekinden K3 profilini dondurur; taninmayan onek `PipelineError`."""
    for prefix, profile in _K3_PROFILE_BY_PREFIX.items():
        if experiment.startswith(prefix):
            return profile
    raise PipelineError(
        f"K3 profili deney adindan cikarilamadi: experiment={experiment!r}, "
        f"taninan onekler={tuple(_K3_PROFILE_BY_PREFIX)!r}"
    )


def _k3_experiment_name(
    arm: str,
    round_num: int,
    profile: str | None = None,
    *,
    experiment: str | None = None,
) -> str:
    """`aegis/repair_loop.py::experiment_name` ile ozdes K3 deney adi (dongusel import'u onler)."""
    if arm not in _K3_ARMS:
        raise PipelineError(f"Gecersiz K3 feedback_arm: {arm!r}")
    if isinstance(round_num, bool) or not isinstance(round_num, int) or round_num not in _K3_REPAIR_ROUNDS:
        raise PipelineError(f"Gecersiz K3 round: {round_num!r}")
    if profile is None:
        if experiment is not None:
            prof = _k3_profile_from_experiment(experiment)
        else:
            # Ne profile ne experiment: repair_loop.experiment_name(arm, t) varsayilaniyla ozdes.
            prof = _K3_DEFAULT_PROFILE
    else:
        if profile not in _K3_TEMPLATE_BY_PROFILE:
            raise PipelineError(f"Gecersiz K3 profile: {profile!r}")
        prof = profile
    return _K3_TEMPLATE_BY_PROFILE[prof].format(arm=arm, round_num=round_num)


def _require_k3_check_summary_msg(experiment: str) -> str:
    return f"K3 replay uretimi icin check_summary (--check-summary) zorunlu: {experiment!r}"


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"gecersiz JSON sabiti: {token}")


def _hash_regular_file(path: Path, label: str) -> str:
    if path.is_symlink():
        raise PipelineError(f"{label} sembolik bag olamaz: {path}")
    if not path.is_file():
        raise PipelineError(f"{label} bulunamadi: {path}")
    try:
        return _sha256_bytes(path.read_bytes())
    except OSError as exc:
        raise PipelineError(f"{label} okunamadi ({path}): {exc}") from exc


def _validate_k3_prompt_metadata(
    requests: Sequence[GenerationRequest],
    experiment: str,
) -> tuple[str, int] | None:
    """K3 istem metadata'si ile `experiment` argumaninin tutarliligini denetler."""
    has_k3_meta = any(
        key in req.metadata for req in requests for key in _K3_METADATA_KEYS
    )
    is_k3_exp = experiment.startswith(K3_EXPERIMENT_PREFIXES)
    if not has_k3_meta and not is_k3_exp:
        return None

    expected_arm: str | None = None
    expected_round: int | None = None
    for req in requests:
        for key in _K3_METADATA_KEYS:
            if key not in req.metadata:
                raise PipelineError(
                    f"K3 isteminde zorunlu metadata alani eksik ({req.vuln_id}): {key!r}"
                )
        meta_exp = req.metadata["experiment"]
        if not isinstance(meta_exp, str) or not meta_exp.strip():
            raise PipelineError(
                f"K3 isteminde gecersiz metadata['experiment'] ({req.vuln_id}): {meta_exp!r}"
            )
        if meta_exp != experiment:
            raise PipelineError(
                f"Istem metadata['experiment'] deney adiyla uyusmuyor ({req.vuln_id}): "
                f"metadata={meta_exp!r}, experiment={experiment!r}"
            )

        arm = req.metadata["feedback_arm"]
        if not isinstance(arm, str) or arm not in _K3_ARMS:
            raise PipelineError(
                f"K3 isteminde gecersiz metadata['feedback_arm'] ({req.vuln_id}): {arm!r}"
            )
        round_num = req.metadata["round"]
        if (
            isinstance(round_num, bool)
            or not isinstance(round_num, int)
            or round_num not in _K3_REPAIR_ROUNDS
        ):
            raise PipelineError(
                f"K3 isteminde gecersiz metadata['round'] ({req.vuln_id}): {round_num!r}"
            )

        if expected_arm is None:
            expected_arm = arm
            expected_round = round_num
        else:
            if arm != expected_arm:
                raise PipelineError(
                    f"Istem satirlari arasinda feedback_arm farkli ({req.vuln_id}): "
                    f"{arm!r} != {expected_arm!r}"
                )
            if round_num != expected_round:
                raise PipelineError(
                    f"Istem satirlari arasinda round farkli ({req.vuln_id}): "
                    f"{round_num!r} != {expected_round!r}"
                )

    if expected_arm is None or expected_round is None:
        raise PipelineError("K3 istem listesi bos olamaz")
    want_exp = _k3_experiment_name(expected_arm, expected_round, experiment=experiment)
    if experiment != want_exp:
        raise PipelineError(
            f"K3 deney adi uyusmazligi: experiment={experiment!r}, "
            f"beklenen={want_exp!r} (feedback_arm={expected_arm!r}, round={expected_round})"
        )
    return expected_arm, expected_round


def _validate_check_summary(
    check_summary: Path | str | None,
    *,
    prompts_jsonl: Path,
    experiment: str,
    k3_meta: tuple[str, int] | None,
    generator: PatchGenerator,
) -> tuple[Path, str] | None:
    """`check-outputs` ozetini dogrular; replay kullaniliyorsa `(replay_path, pre_sha)` doner."""
    is_replay = isinstance(generator, gen_mod.OfflineReplayGenerator)
    if check_summary is None:
        if is_replay and experiment.startswith(K3_EXPERIMENT_PREFIXES):
            raise PipelineError(_require_k3_check_summary_msg(experiment))
        return None

    if isinstance(check_summary, str) and not check_summary.strip():
        raise PipelineError(f"Gecersiz check_summary yolu: {check_summary!r}")
    summary_path = Path(check_summary)
    if isinstance(check_summary, Path) and not str(summary_path).strip():
        raise PipelineError(f"Gecersiz check_summary yolu: {check_summary!r}")
    if summary_path.is_symlink():
        raise PipelineError(f"check_summary sembolik bag olamaz: {summary_path}")
    if not summary_path.is_file():
        raise PipelineError(f"check_summary dosyasi bulunamadi: {summary_path}")

    try:
        raw_bytes = summary_path.read_bytes()
    except OSError as exc:
        raise PipelineError(f"check_summary dosyasi okunamadi ({summary_path}): {exc}") from exc
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PipelineError(
            f"check_summary UTF-8 olarak cozulemedi ({summary_path}): {exc}"
        ) from exc
    try:
        doc = json.loads(text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        raise PipelineError(f"check_summary gecersiz JSON ({summary_path}): {exc}") from None
    if not isinstance(doc, dict):
        raise PipelineError(f"check_summary JSON nesnesi (dict) bekleniyor: {summary_path}")

    arms = doc.get("arms")
    if not isinstance(arms, Mapping):
        raise PipelineError(
            f"check_summary icinde 'arms' nesnesi eksik veya gecersiz: {summary_path}"
        )

    # K3 env denetimi yalniz env bir nesneyken yapilir. Iki atlama bilerek korunur:
    # - 'env' anahtari yok: elle kurulan/eski bicim ozetler (k3_outputs.check_outputs her zaman
    #   yazar); profil denetimi yapilmaz.
    # - env null: k3_outputs yalniz hicbir kol uretilmediginde (bos tur) null yazar; secilen kol
    #   status='ok' ise asagida reddedilir (k3_outputs._check_prev_summary ile ayni kural).
    if "env" in doc and doc["env"] is not None and experiment.startswith(K3_EXPERIMENT_PREFIXES):
        prof = _k3_profile_from_experiment(experiment)
        want_env_keys = _K3_ENV_KEYS_BY_PROFILE[prof]
        env_obj = doc["env"]
        if not isinstance(env_obj, Mapping) or set(env_obj) != want_env_keys:
            raise PipelineError(
                f"check_summary env alanlari {prof} profiliyle uyusmuyor ({summary_path})"
            )
        for env_key in sorted(want_env_keys):
            env_val = env_obj.get(env_key)
            if not isinstance(env_val, str) or not env_val.strip():
                raise PipelineError(
                    f"check_summary env.{env_key} bos veya gecersiz ({summary_path}): {env_val!r}"
                )

    if k3_meta is not None:
        arm, round_num = k3_meta
        doc_round = doc.get("round")
        if isinstance(doc_round, bool) or not isinstance(doc_round, int) or doc_round != round_num:
            raise PipelineError(
                f"check_summary round uyusmazligi ({summary_path}): "
                f"ozet={doc_round!r}, istem={round_num!r}"
            )
        if arm not in arms or not isinstance(arms[arm], Mapping):
            raise PipelineError(
                f"check_summary arms icinde {arm!r} kolu yok veya gecersiz: {summary_path}"
            )
        arm_info = arms[arm]
        arm_label = f"arms.{arm}"
    else:
        matches = [
            (k, v)
            for k, v in arms.items()
            if isinstance(v, Mapping) and v.get("experiment") == experiment
        ]
        if len(matches) != 1:
            raise PipelineError(
                f"check_summary icinde {experiment!r} deneyine eslesen tek kol bulunamadi: {summary_path}"
            )
        arm, arm_info = matches[0]
        arm_label = f"arms.{arm}"

    status = arm_info.get("status")
    if status != "ok":
        raise PipelineError(
            f"check_summary {arm_label}.status 'ok' olmali ({summary_path}): gelen={status!r}"
        )
    if "env" in doc and doc["env"] is None and experiment.startswith(K3_EXPERIMENT_PREFIXES):
        raise PipelineError(
            f"check_summary env null ama {arm_label}.status 'ok' (uretilmis kol) ({summary_path})"
        )
    sum_exp = arm_info.get("experiment")
    if sum_exp != experiment:
        raise PipelineError(
            f"check_summary {arm_label}.experiment uyusmazligi ({summary_path}): "
            f"ozet={sum_exp!r}, beklenen={experiment!r}"
        )

    if "prompts_sha256" in arm_info:
        want_prompts_sha = arm_info["prompts_sha256"]
        if not isinstance(want_prompts_sha, str) or not _SHA256_HEX_RE.match(want_prompts_sha):
            raise PipelineError(
                f"check_summary {arm_label}.prompts_sha256 gecersiz ({summary_path}): {want_prompts_sha!r}"
            )
        actual_prompts_sha = _hash_regular_file(prompts_jsonl, "Istem JSONL dosyasi")
        if actual_prompts_sha != want_prompts_sha:
            raise PipelineError(
                f"Istem JSONL SHA-256 check_summary ile uyusmuyor ({prompts_jsonl}): "
                f"dosya={actual_prompts_sha}, ozet={want_prompts_sha}"
            )

    if not is_replay:
        return None

    want_outputs_sha = arm_info.get("outputs_sha256")
    if not isinstance(want_outputs_sha, str) or not _SHA256_HEX_RE.match(want_outputs_sha):
        raise PipelineError(
            f"check_summary {arm_label}.outputs_sha256 gecersiz ({summary_path}): {want_outputs_sha!r}"
        )
    replay_path = Path(generator.jsonl_path)
    pre_replay_sha = _hash_regular_file(replay_path, "Replay dosyasi")
    if pre_replay_sha != want_outputs_sha:
        raise PipelineError(
            f"Replay dosyasi SHA-256 check_summary ile uyusmuyor ({replay_path}): "
            f"dosya={pre_replay_sha}, ozet={want_outputs_sha}"
        )
    return replay_path, pre_replay_sha


def generate_patches(
    prompts_jsonl: Path | str,
    generator: PatchGenerator,
    *,
    db_path: Path | str,
    experiment: str,
    manifest_path: Path | str,
    src_root: Path | str,
    runs_dir: Path | str,
    oracle_version: str = db.DEFAULT_ORACLE_VERSION,
    python_version: str | None = None,
    vuln_python_versions: Mapping[str, str] | None = None,
    n: int | None = None,
    temperature: float | None = None,
    seed: int | None = None,
    notes: str | None = None,
    check_summary: Path | str | None = None,
) -> GenerateResult:
    """Asama B: istemlerden yama uretir, tam-kaynak diff cikarir ve idempotent DB'ye yazar."""
    oracle_version = _validate_oracle_version(oracle_version)
    _validate_safe_segment(experiment, "experiment")
    prompts_path = Path(prompts_jsonl)
    try:
        requests = load_prompt_jsonl(
            prompts_path, n=n, temperature=temperature, seed=seed
        )
    except GeneratorError as exc:
        raise PipelineError(str(exc)) from exc

    if not requests:
        raise PipelineError(f"Istem JSONL dosyasi bos: {prompts_jsonl}")
    _validate_unique_prompt_requests(requests)
    k3_meta = _validate_k3_prompt_metadata(requests, experiment)
    if (
        k3_meta is not None
        and isinstance(generator, gen_mod.OfflineReplayGenerator)
        and not generator.strict_match
    ):
        raise PipelineError("K3 replay strict_match=False ile yapilamaz")
    replay_guard = _validate_check_summary(
        check_summary,
        prompts_jsonl=prompts_path,
        experiment=experiment,
        k3_meta=k3_meta,
        generator=generator,
    )

    mpath = Path(manifest_path)
    sroot = Path(src_root)
    rdir = Path(runs_dir)
    py_map = dict(vuln_python_versions or {})

    loaded_sources: dict[str, tuple[dict[str, str], set[str]]] = {}
    for req in requests:
        try:
            loaded_sources[req.vuln_id] = load_vuln_manifest_info(req.vuln_id, mpath, sroot)
        except GeneratorError as exc:
            raise PipelineError(str(exc)) from exc

    conn: sqlite3.Connection | None = None
    exp_id: int | None = None
    existing_attempts: set[tuple[str, int]] = set()
    db_file = Path(db_path)
    try:
        if db_file.is_file():
            conn = db.connect(db_file)
            row = conn.execute(
                "SELECT id FROM experiments WHERE name = ?", (experiment,)
            ).fetchone()
            if row is not None:
                exp_id = int(row["id"])
                existing_attempts = _verify_existing_generations(conn, exp_id)

        pending_requests: list[GenerationRequest] = []
        expected_new_keys: set[tuple[str, int]] = set()
        n_skipped = 0
        for req in requests:
            needed = [
                a for a in range(1, req.n + 1)
                if (req.vuln_id, a) not in existing_attempts
            ]
            n_skipped += req.n - len(needed)
            if not needed:
                continue
            for a in needed:
                expected_new_keys.add((req.vuln_id, a))
            pending_requests.append(req)

        candidates: list[GeneratedCandidate] = (
            generator.generate(pending_requests) if pending_requests else []
        )

        if replay_guard is not None:
            replay_path, pre_replay_sha = replay_guard
            post_replay_sha = _hash_regular_file(replay_path, "Replay dosyasi")
            if post_replay_sha != pre_replay_sha:
                raise PipelineError(
                    f"Replay dosyasi uretim sirasinda degisti (TOCTOU, {replay_path}): "
                    f"once={pre_replay_sha}, sonra={post_replay_sha}"
                )

        cand_by_key: dict[tuple[str, int], GeneratedCandidate] = {}
        for cand in candidates:
            if cand.vuln_id not in loaded_sources:
                raise PipelineError(
                    f"Uretici istenmeyen vuln_id dondu: {cand.vuln_id!r}"
                )
            attempt = cand.sample_idx + 1
            key = (cand.vuln_id, attempt)
            if key in cand_by_key:
                raise PipelineError(f"Uretici yinelenen aday dondu: {key}")
            cand_by_key[key] = cand

        missing_keys = sorted(expected_new_keys - set(cand_by_key))
        if missing_keys:
            raise PipelineError(
                f"Uretici beklenen adaylari donmedi: {missing_keys}"
            )

        tol_path = _tolerance_tsv_path(rdir, experiment)
        tol_rows = _load_tolerance_rows(tol_path)
        if tol_path.exists():
            # Uzlastirma: tsv varsa bu deneyin DB uretimleriyle birebir ayni
            # gen_id kumesini tasimali (kesilen kosu ya da eski DB'ye donus).
            db_gids = (
                {
                    int(r[0]) for r in conn.execute(
                        "SELECT id FROM generations WHERE experiment_id=?", (exp_id,)
                    )
                }
                if (conn is not None and exp_id is not None)
                else set()
            )
            if set(tol_rows) != db_gids:
                raise PipelineError(
                    f"tolerance.tsv ile DB uyusmuyor ({tol_path}): "
                    f"yalniz_tsv={sorted(set(tol_rows) - db_gids)[:10]} "
                    f"yalniz_db={sorted(db_gids - set(tol_rows))[:10]}"
                )

        if conn is None:
            conn = db.connect(db_file)
        if exp_id is None:
            exp_id = db.get_or_create_experiment(conn, experiment, notes=notes)

        # Ingest sonrasi ayri bir DB <-> dosya dogrulama komutu gerekmez:
        # K3 replay uretimi, check_outputs ozetindeki outputs_sha256 ile uretim
        # oncesi ve sonrasi (TOCTOU) dogrulanmis dosyadan strict_match=True ile
        # okunan cand.response degerini dogrudan DB raw_response sutununa yazar.
        n_generated = 0
        n_patch_ready = 0
        n_edit_fail = 0
        n_delimiter_fixed = 0
        diff_paths: list[Path] = []

        for key in sorted(expected_new_keys):
            cand = cand_by_key[key]
            vid, attempt = key
            sources, test_paths = loaded_sources[vid]
            py_ver = py_map.get(vid, python_version)
            patch_res: PatchResult = response_to_patch(
                cand.response,
                sources,
                forbidden_paths=test_paths,
                python_version=py_ver,
            )

            out_path: Path | None = None
            gid = db.log_generation(
                conn,
                experiment_id=exp_id,
                vuln_id=vid,
                attempt=attempt,
                seed=cand.seed,
                model=cand.model,
                provider=cand.provider,
                prompt_version=cand.prompt_version,
                context_strategy=cand.context_strategy,
                context=cand.context,
                temperature=cand.temperature,
                prompt_tokens=cand.prompt_tokens,
                completion_tokens=cand.completion_tokens,
                latency_s=cand.latency_s,
                raw_response=cand.response,
                patch_diff=patch_res.diff,
            )
            try:
                if patch_res.decision == "patch_ready" and patch_res.diff:
                    out_path = _diff_output_path(rdir, experiment, vid, attempt)
                    _write_atomic(out_path, patch_res.diff.encode("utf-8"))
                    diff_paths.append(out_path)
                    n_patch_ready += 1
                else:
                    db.log_evaluation(
                        conn,
                        generation_id=gid,
                        oracle_kind="original",
                        decision=patch_res.decision,
                        apply_ok=False,
                        oracle_version=oracle_version,
                    )
                    n_edit_fail += 1
                # Tolerans sayaclari DB semasinda yok; her uretimden sonra atomik
                # olarak runs/<exp>/tolerance.tsv'ye yazilir (2026-11-23 karari).
                # Yazim hatasinda uretim asagidaki except blogunda geri alinir.
                tol_rows[gid] = (
                    gid, vid, attempt, patch_res.decision, int(patch_res.strict_ok),
                    patch_res.lenient_edits, patch_res.delimiter_fixed_edits,
                )
                _write_atomic(tol_path, _tsv_bytes(
                    TOLERANCE_TSV_COLUMNS, [tol_rows[k] for k in sorted(tol_rows)]
                ))
            except Exception:
                tol_rows.pop(gid, None)
                conn.execute("DELETE FROM evaluations WHERE generation_id=?", (gid,))
                conn.execute("DELETE FROM generations WHERE id=?", (gid,))
                conn.commit()
                if out_path is not None:
                    out_path.unlink(missing_ok=True)
                raise

            if patch_res.delimiter_fixed_edits:
                n_delimiter_fixed += 1
            existing_attempts.add(key)
            n_generated += 1

        return GenerateResult(
            experiment=experiment,
            experiment_id=exp_id,
            n_requests=len(requests),
            n_generated=n_generated,
            n_skipped=n_skipped,
            n_patch_ready=n_patch_ready,
            n_edit_fail=n_edit_fail,
            diff_paths=diff_paths,
            n_delimiter_fixed=n_delimiter_fixed,
        )
    except GeneratorError as exc:
        raise PipelineError(str(exc)) from exc
    finally:
        if conn is not None:
            conn.close()


generate = generate_patches


# ---- Asama C: stage_eval ---------------------------------------------------

def stage_eval(
    *,
    db_path: Path | str,
    experiment: str,
    stage_dir: Path | str,
    eval_out_dir: Path | str | None = None,
    agent_prefix: str | None = None,
    oracle_version: str = db.DEFAULT_ORACLE_VERSION,
    force_stage: bool = False,
) -> StageResult:
    """Asama C: `patch_diff` dolu uretimleri konteyner stage dizinine yazar."""
    oracle_version = _validate_oracle_version(oracle_version)
    sdir = Path(stage_dir)
    evals_dir = Path(eval_out_dir) / "evals" if eval_out_dir is not None else None

    conn = _connect_ro(Path(db_path))
    try:
        exp = conn.execute(
            "SELECT id FROM experiments WHERE name=?", (experiment,)
        ).fetchone()
        if exp is None:
            raise PipelineError(f"Deney bulunamadi: {experiment!r}")
        exp_id = int(exp["id"])
        rows = conn.execute(
            """SELECT id AS gen_id, vuln_id, attempt, patch_diff
               FROM generations
               WHERE experiment_id = ?
                 AND patch_diff IS NOT NULL
                 AND patch_diff != ''
               ORDER BY vuln_id ASC, attempt ASC, id ASC""",
            (exp_id,),
        ).fetchall()
    finally:
        conn.close()

    jobs: list[tuple[int, str, str, str, int, str, str]] = []
    staged_blobs: list[tuple[Path, bytes]] = []
    seen_agent_cve: set[tuple[str, str]] = set()
    n_skipped = 0

    for row in rows:
        gen_id = int(row["gen_id"])
        cve_id = _validate_safe_segment(str(row["vuln_id"]), "vuln_id")
        attempt = int(row["attempt"])
        agent = format_agent_name(experiment, attempt, agent_prefix)
        if (agent, cve_id) in seen_agent_cve:
            raise PipelineError(f"Stage sirasinda yinelenen (agent, cve_id): {(agent, cve_id)}")
        seen_agent_cve.add((agent, cve_id))
        if not force_stage and evals_dir is not None:
            if (evals_dir / agent / cve_id / "eval.json").is_file():
                n_skipped += 1
                continue
        diff_bytes = str(row["patch_diff"]).encode("utf-8")
        diff_sha = _sha256_bytes(diff_bytes)
        rel_patch_path = f"patches/{agent}/{cve_id}/patch.diff"
        staged_blobs.append((sdir / rel_patch_path, diff_bytes))
        jobs.append((gen_id, agent, cve_id, experiment, attempt, diff_sha, rel_patch_path))

    jobs_bytes = _tsv_bytes(JOBS_TSV_COLUMNS, jobs)
    jobs_sha = _sha256_bytes(jobs_bytes)
    meta_rows = [
        ("experiment", experiment),
        ("oracle_version_target", oracle_version),
        ("jobs_tsv_sha256", jobs_sha),
        ("n_jobs", str(len(jobs))),
    ]
    meta_bytes = _tsv_bytes(("key", "value"), meta_rows)

    patches_root = sdir / "patches"
    if patches_root.is_symlink():
        raise PipelineError(f"Stage patches dizini sembolik bag olamaz: {patches_root}")
    if patches_root.exists():
        shutil.rmtree(patches_root)

    sdir.mkdir(parents=True, exist_ok=True)
    for dst, blob in staged_blobs:
        _write_atomic(dst, blob)

    jobs_tsv_path = sdir / "jobs.tsv"
    meta_tsv_path = sdir / "stage_meta.tsv"
    _write_atomic(jobs_tsv_path, jobs_bytes)
    _write_atomic(meta_tsv_path, meta_bytes)

    return StageResult(
        experiment=experiment,
        stage_dir=sdir,
        jobs_tsv=jobs_tsv_path,
        stage_meta_tsv=meta_tsv_path,
        jobs_tsv_sha256=jobs_sha,
        n_jobs=len(jobs),
        n_skipped_existing=n_skipped,
    )


# ---- Asama D: ingest_eval --------------------------------------------------

def _validate_stage_rel_patch_path(stage_dir: Path, rel: str) -> Path:
    if not rel or rel.startswith("/") or "\\" in rel:
        raise PipelineError(f"Gecersiz rel_patch_path: {rel!r}")
    if len(rel) >= 2 and rel[1] == ":" and rel[0].isalpha():
        raise PipelineError(f"Surucu harfli rel_patch_path yasak: {rel!r}")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise PipelineError(f"Gecersiz veya traversal rel_patch_path: {rel!r}")

    cur = stage_dir
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            raise PipelineError(f"Stage yolunda sembolik bag yasak: {cur}")
    if not cur.is_file():
        raise PipelineError(f"Stage yama dosyasi yok: {cur}")
    if not cur.resolve().is_relative_to(stage_dir.resolve()):
        raise PipelineError(f"Stage koku disina cikan yol: {rel!r}")
    return cur


def _load_and_verify_stage(
    stage_dir: Path,
    experiment: str,
    *,
    expected_oracle_version: str | None = None,
) -> tuple[dict[tuple[str, str], dict[str, str]], dict[str, str]]:
    meta_path = stage_dir / "stage_meta.tsv"
    jobs_path = stage_dir / "jobs.tsv"
    if meta_path.is_symlink() or jobs_path.is_symlink():
        raise PipelineError(f"Stage metadata dosyalari sembolik bag olamaz: {stage_dir}")
    meta = _read_kv_meta(
        meta_path,
        ("experiment", "oracle_version_target", "jobs_tsv_sha256", "n_jobs"),
        "stage_meta.tsv",
    )
    if meta["experiment"] != experiment:
        raise PipelineError(
            f"stage_meta experiment uyusmuyor: {meta['experiment']!r} != {experiment!r}"
        )
    if expected_oracle_version is not None and meta["oracle_version_target"] != expected_oracle_version:
        raise PipelineError(
            f"stage_meta oracle_version_target uyusmuyor: "
            f"{meta['oracle_version_target']!r} != {expected_oracle_version!r}"
        )
    if not jobs_path.is_file():
        raise PipelineError(f"stage jobs.tsv bulunamadi: {jobs_path}")
    actual_sha = _sha256_bytes(jobs_path.read_bytes())
    if actual_sha != meta["jobs_tsv_sha256"]:
        raise PipelineError(
            f"jobs.tsv SHA-256 uyusmazligi: kayitli={meta['jobs_tsv_sha256']}, "
            f"gercek={actual_sha}"
        )
    header, rows = _read_tsv(jobs_path)
    if tuple(header) != JOBS_TSV_COLUMNS:
        raise PipelineError(f"jobs.tsv basligi beklenmiyor: {header}")
    if str(len(rows)) != meta["n_jobs"]:
        raise PipelineError(
            f"jobs.tsv satir sayisi ({len(rows)}) != stage_meta n_jobs ({meta['n_jobs']})"
        )

    by_key: dict[tuple[str, str], dict[str, str]] = {}
    for row in rows:
        if row["experiment"] != experiment:
            raise PipelineError(
                f"jobs.tsv experiment uyusmuyor: {row['experiment']!r} != {experiment!r}"
            )
        if not row["gen_id"].isdigit() or int(row["gen_id"]) < 1:
            raise PipelineError(f"Gecersiz gen_id: {row['gen_id']!r}")
        if not row["attempt"].isdigit() or int(row["attempt"]) < 1:
            raise PipelineError(f"Gecersiz attempt: {row['attempt']!r}")
        agent = _validate_safe_segment(row["agent"], "agent")
        cve_id = _validate_safe_segment(row["cve_id"], "cve_id")
        patch_file = _validate_stage_rel_patch_path(stage_dir, row["rel_patch_path"])
        file_sha = _sha256_bytes(patch_file.read_bytes())
        if file_sha != row["diff_sha256"]:
            raise PipelineError(
                f"Stage yama SHA-256 uyusmazligi ({agent}/{cve_id}): "
                f"{file_sha} != {row['diff_sha256']}"
            )
        key = (agent, cve_id)
        if key in by_key:
            raise PipelineError(f"jobs.tsv icinde yinelenen (agent, cve_id): {key}")
        by_key[key] = row
    return by_key, meta


def _verify_eval_out_meta(
    out_dir: Path,
    *,
    expected_oracle_version: str,
    expected_jobs_sha: str | None = None,
    require_meta: bool,
    code_root: Path,
) -> list[str]:
    """`$OUT/meta.tsv`'yi dogrular; uyarilari (eski meta.tsv) dondurur."""
    meta_path = out_dir / "meta.tsv"
    if meta_path.is_symlink():
        raise PipelineError(f"eval_out meta.tsv sembolik bag olamaz: {meta_path}")
    if not meta_path.exists():
        if require_meta:
            raise PipelineError(f"eval_out meta.tsv bulunamadi: {meta_path}")
        return []
    if not meta_path.is_file():
        raise PipelineError(f"eval_out meta.tsv duzgun dosya degil: {meta_path}")
    req_keys: list[str] = ["oracle_version"]
    if expected_oracle_version == "v2.1":
        req_keys.append("cve_58438_exclusion_sha256")
    if expected_jobs_sha is not None:
        req_keys.append("jobs_tsv_sha256")
    meta = _read_kv_meta(meta_path, tuple(req_keys), "meta.tsv")
    if meta["oracle_version"] != expected_oracle_version:
        raise PipelineError(
            f"eval_out meta.tsv oracle_version uyusmuyor: "
            f"{meta['oracle_version']!r} != {expected_oracle_version!r}"
        )
    if (
        expected_oracle_version == "v2.1"
        and meta["cve_58438_exclusion_sha256"] != CVE_58438_EXCLUSION_SHA256
    ):
        raise PipelineError(
            f"eval_out meta.tsv cve_58438_exclusion_sha256 uyusmuyor: "
            f"{meta['cve_58438_exclusion_sha256']!r} != {CVE_58438_EXCLUSION_SHA256!r}"
        )
    if expected_jobs_sha is not None and meta["jobs_tsv_sha256"] != expected_jobs_sha:
        raise PipelineError(
            f"eval_out meta.tsv jobs_tsv_sha256 uyusmuyor: "
            f"{meta['jobs_tsv_sha256']!r} != {expected_jobs_sha!r}"
        )
    return _verify_eval_out_code_shas(meta, code_root=code_root, meta_path=meta_path)


def _verify_eval_out_code_shas(
    meta: Mapping[str, str], *, code_root: Path, meta_path: Path
) -> list[str]:
    """Konteynerde kosan kodun ozetini yerel kodla karsilastirir (Is 8 denetim (B)).

    Iki anahtar da yoksa (Is 8 oncesi eski meta.tsv) uyariyla kabul edilir;
    yalniz biri varsa, deger bos ya da gecersizse ya da uyusmuyorsa durur.
    """
    present = [k for k in CODE_SHA_KEYS if k in meta]
    if not present:
        return [
            f"eval_out meta.tsv kod ozeti tasimiyor ({', '.join(CODE_SHA_KEYS)}); "
            f"konteynerde kosan kodla yerel kod karsilastirilamadi: {meta_path}"
        ]
    if len(present) != len(CODE_SHA_KEYS):
        missing = [k for k in CODE_SHA_KEYS if k not in present]
        raise PipelineError(f"eval_out meta.tsv kod ozeti eksik: {missing}")
    for k in CODE_SHA_KEYS:
        if not _SHA256_HEX_RE.fullmatch(meta[k]):
            raise PipelineError(f"eval_out meta.tsv {k} gecersiz: {meta[k]!r}")
    try:
        local = {
            "run_mvp_eval_sha256": code_digest.run_mvp_eval_sha256(code_root),
            "aegis_code_sha256": code_digest.aegis_code_sha256(code_root),
        }
    except (code_digest.CodeDigestError, OSError) as exc:
        raise PipelineError(f"yerel kod ozeti hesaplanamadi ({code_root}): {exc}") from exc
    for k in CODE_SHA_KEYS:
        if meta[k] != local[k]:
            raise PipelineError(
                f"eval_out meta.tsv {k} yerel kodla uyusmuyor: konteyner={meta[k]}, "
                f"yerel={local[k]} (konteynerdeki kod ile bu calisma agaci farkli)"
            )
    return []


def _check_static_record(record: Mapping[str, Any]) -> None:
    if not isinstance(record, Mapping):
        raise PipelineError("Static kaydi JSON nesnesi (dict) olmali")
    label = record.get("label")
    if record.get("schema") != STATIC_SCHEMA:
        raise PipelineError(f"{label}: gecersiz static sema {record.get('schema')!r}")
    gid = record.get("generation_id")
    if isinstance(gid, bool) or not isinstance(gid, int) or record.get("kind") != "llm":
        raise PipelineError(f"{label}: generation_id yok veya kind != 'llm'")
    if record.get("decision") not in sc.DECISIONS:
        raise PipelineError(f"{label}: gecersiz static karari {record.get('decision')!r}")

    rulesets = record.get("rulesets")
    if not isinstance(rulesets, list):
        raise PipelineError(f"{label}: rulesets liste olmali")
    for r in rulesets:
        if not isinstance(r, Mapping) or not isinstance(r.get("name"), str) or not isinstance(r.get("sha256"), str):
            raise PipelineError(f"{label}: rulesets ogesi bozuk")
    names = sorted(r["name"] for r in rulesets)
    if names != sorted(sc.RULESETS):
        raise PipelineError(f"{label}: kural setleri {names} != {sorted(sc.RULESETS)}")

    digest = _static_rules_digest(rulesets)
    if digest != record.get("rules_digest"):
        raise PipelineError(f"{label}: rules_digest uyusmuyor")
    semgrep_ver = record.get("semgrep_version")
    if not isinstance(semgrep_ver, str) or not semgrep_ver.strip():
        raise PipelineError(f"{label}: semgrep_version gecersiz")
    want_ov = f"semgrep-{semgrep_ver}/{digest[:12]}"
    if record.get("oracle_version") != want_ov:
        raise PipelineError(
            f"{label}: oracle_version {record.get('oracle_version')!r} != {want_ov!r}"
        )

    vuln = record.get("vulnerable")
    patched = record.get("patched")
    if vuln is not None and patched is not None:
        if not isinstance(vuln, Mapping) or not isinstance(patched, Mapping):
            raise PipelineError(f"{label}: vulnerable/patched tarama yapisi gecersiz")
        try:
            again = sc.evaluate(vuln, patched)["decision"]
        except (KeyError, TypeError, ValueError) as exc:
            raise PipelineError(f"{label}: static tarama alani bozuk: {exc}") from exc
        if again != record["decision"]:
            raise PipelineError(
                f"{label}: static karar yeniden hesaplaninca {again!r}, kayitta {record['decision']!r}"
            )
    elif record["decision"] != "infra_error":
        raise PipelineError(f"{label}: tarama yok ama karar {record['decision']!r}")


def _norm_log_path(raw: str | None) -> str | None:
    if raw is None:
        return None
    return os.path.normpath(os.path.abspath(raw))


def _resolve_original_generation(
    conn: sqlite3.Connection,
    *,
    p: Path,
    exp_id: int,
    experiment: str,
    agent: str,
    vid: str,
    staged_jobs: Mapping[tuple[str, str], Mapping[str, str]] | None,
) -> tuple[int, str | None]:
    if staged_jobs is not None:
        job = staged_jobs.get((agent, vid))
        if job is None:
            raise PipelineError(f"{p}: stage jobs.tsv icinde ({agent}, {vid}) isi yok")
        gid = int(job["gen_id"])
        gen = conn.execute(
            "SELECT id, experiment_id, vuln_id, attempt, patch_diff FROM generations WHERE id=?",
            (gid,),
        ).fetchone()
        if gen is None or int(gen["experiment_id"]) != exp_id:
            raise PipelineError(f"{p}: generations.id={gid} bu deneye ait degil")
        if gen["vuln_id"] != vid:
            raise PipelineError(f"{p}: generations.id={gid} vuln_id={gen['vuln_id']!r} != {vid!r}")
        if not gen["patch_diff"]:
            raise PipelineError(f"{p}: generations.id={gid} patch_diff bos")
        db_sha = _sha256_bytes(str(gen["patch_diff"]).encode("utf-8"))
        if db_sha != job["diff_sha256"]:
            raise PipelineError(
                f"{p}: DB patch_diff sha256 ({db_sha}) != stage ({job['diff_sha256']})"
            )
        return gid, str(gen["patch_diff"])

    m = _ATTEMPT_SUFFIX_RE.search(agent)
    attempt = int(m.group(1)) if m else 1
    gen = conn.execute(
        "SELECT id, vuln_id, attempt, patch_diff FROM generations "
        "WHERE experiment_id=? AND vuln_id=? AND attempt=? ORDER BY id DESC LIMIT 1",
        (exp_id, vid, attempt),
    ).fetchone()
    if gen is None:
        raise PipelineError(
            f"{p}: DB'de uretim bulunamadi ({experiment}, {vid}, attempt={attempt})"
        )
    return int(gen["id"]), (str(gen["patch_diff"]) if gen["patch_diff"] is not None else None)


def _ingest_original_evals(
    conn: sqlite3.Connection,
    *,
    out_dir: Path,
    exp_id: int,
    experiment: str,
    oracle_version: str,
    staged_jobs: Mapping[tuple[str, str], Mapping[str, str]] | None,
    allow_partial: bool,
    manifest_path: Path | str | None,
    src_root: Path | str | None,
    decider: Callable[[Mapping[str, Any], str | None, str | None], str],
    python_version: str | None,
    py_map: Mapping[str, str],
) -> tuple[int, int]:
    evals_dir = out_dir / "evals"
    if not evals_dir.is_dir():
        if staged_jobs and not allow_partial:
            raise PipelineError(f"evals dizini bulunamadi (stage {len(staged_jobs)} is iceriyor): {evals_dir}")
        return 0, 0

    source_cache: dict[str, dict[str, str]] = {}
    written = skipped = 0
    seen_staged: set[tuple[str, str]] = set()

    for p in sorted(evals_dir.glob("*/*/eval.json")):
        ev = _load_json_safe(p, root_dir=evals_dir, encoding="utf-8-sig")
        if not isinstance(ev, Mapping):
            raise PipelineError(f"{p}: eval.json JSON nesnesi (dict) olmali")
        agent_dir = _validate_safe_segment(p.parent.parent.name, "agent")
        vid_dir = _validate_safe_segment(p.parent.name, "vuln_id")
        vid = ev.get("vuln_id")
        agent = ev.get("agent") or agent_dir
        if vid != vid_dir:
            raise PipelineError(f"{p}: vuln_id uyusmazligi ({vid!r} != {vid_dir!r})")
        if agent != agent_dir:
            raise PipelineError(f"{p}: agent uyusmazligi ({agent!r} != {agent_dir!r})")
        _validate_safe_segment(agent, "agent")
        _validate_safe_segment(vid, "vuln_id")

        if oracle_version.startswith("v2") and ev.get("clean_functional") is not True:
            raise PipelineError(
                f"{p}: clean_functional=True olmadan oracle_version={oracle_version!r} yazilamaz"
            )

        gid, patch_diff = _resolve_original_generation(
            conn,
            p=p,
            exp_id=exp_id,
            experiment=experiment,
            agent=agent,
            vid=vid,
            staged_jobs=staged_jobs,
        )
        seen_staged.add((agent, vid))

        syntax_err: str | None = None
        if manifest_path is not None and src_root is not None and patch_diff:
            if vid not in source_cache:
                try:
                    source_cache[vid] = load_vuln_sources(vid, manifest_path, src_root)
                except GeneratorError as exc:
                    raise PipelineError(str(exc)) from exc
            patched = patched_files_from_diff(source_cache[vid], patch_diff)
            if patched is not None:
                syntax_err = patched_syntax_error(
                    source_cache[vid], patched, py_map.get(vid, python_version)
                )

        log_file = p.parent / "eval.log"
        if log_file.is_symlink():
            raise PipelineError(f"Sembolik bag dosyasi reddedildi: {log_file}")
        if log_file.exists():
            if not log_file.resolve().is_relative_to(evals_dir.resolve()):
                raise PipelineError(f"Kok dizin disina cikan dosya yolu: {log_file}")
            log_text = log_file.read_text(encoding="utf-8", errors="replace")
        else:
            log_text = None
        decision = decider(ev, log_text, syntax_err)
        log_path_str = str(log_file)

        existing_rows = conn.execute(
            "SELECT decision, log_path, apply_ok, functional_rc, exploit_rc, duration_s "
            "FROM evaluations "
            "WHERE generation_id=? AND oracle_kind='original' AND oracle_version=?",
            (gid, oracle_version),
        ).fetchall()
        if existing_rows:
            if len(existing_rows) != 1:
                raise PipelineError(
                    f"generation_id={gid}, oracle_version={oracle_version!r} icin "
                    "birden cok original kaydi var"
                )
            ex = existing_rows[0]
            ex_apply = None if ex["apply_ok"] is None else bool(ex["apply_ok"])
            ev_apply = None if ev.get("apply_ok") is None else bool(ev.get("apply_ok"))
            ex_dur = ex["duration_s"]
            ev_dur = ev.get("elapsed_s")
            dur_same = (
                (ex_dur is None and ev_dur is None)
                or (ex_dur is not None and ev_dur is not None and abs(float(ex_dur) - float(ev_dur)) <= 1e-9)
            )
            if (
                _norm_log_path(ex["log_path"]) == _norm_log_path(log_path_str)
                and ex["decision"] == decision
                and ex_apply == ev_apply
                and ex["functional_rc"] == ev.get("functional_rc")
                and ex["exploit_rc"] == ev.get("exploit_rc")
                and dur_same
            ):
                skipped += 1
                continue
            raise PipelineError(
                f"generation_id={gid}, oracle_version={oracle_version!r} icin tutarsiz "
                f"original kaydi zaten var (mevcut={ex['decision']!r}/{ex['log_path']!r}, "
                f"yeni={decision!r}/{log_path_str!r})"
            )

        db.log_evaluation(
            conn,
            generation_id=gid,
            oracle_kind="original",
            decision=decision,
            apply_ok=ev.get("apply_ok"),
            functional_rc=ev.get("functional_rc"),
            exploit_rc=ev.get("exploit_rc"),
            duration_s=ev.get("elapsed_s"),
            log_path=log_path_str,
            oracle_version=oracle_version,
        )
        written += 1

    if staged_jobs and not allow_partial:
        missing = sorted(set(staged_jobs) - seen_staged)
        if missing:
            raise PipelineError(f"Stage edilen islerin eval.json ciktisi eksik: {missing}")

    return written, skipped


def _require_plausible_if_evaluated(
    conn: sqlite3.Connection, gid: int, oracle_version: str, ctx: Path
) -> None:
    orig_rows = conn.execute(
        "SELECT decision FROM evaluations "
        "WHERE generation_id=? AND oracle_kind='original' AND oracle_version=?",
        (gid, oracle_version),
    ).fetchall()
    if orig_rows and any(r["decision"] != "plausible" for r in orig_rows):
        decs = [r["decision"] for r in orig_rows]
        raise PipelineError(
            f"{ctx}: generation_id={gid} original={decs} iken Adim 5/6 kaydi yazilamaz"
        )


def _ingest_variant_evals(
    conn: sqlite3.Connection,
    *,
    out_dir: Path,
    exp_id: int,
    oracle_version: str,
    staged_gen_ids: set[int] | None,
    local_variant_set: str | None,
    accepted_ids_map: Mapping[str, list[str]] | None,
) -> tuple[int, int]:
    pv_dir = out_dir / "pv"
    if not pv_dir.is_dir():
        return 0, 0

    written = skipped = 0
    for p in sorted(pv_dir.glob("*.json")):
        record = _load_json_safe(p, root_dir=pv_dir)
        if not isinstance(record, Mapping):
            raise PipelineError(f"{p}: JSON nesnesi (dict) olmali")
        cve_id = record.get("cve_id")
        gid = record.get("generation_id")
        if isinstance(gid, bool) or not isinstance(gid, int):
            raise PipelineError(f"{p}: generation_id tamsayi degil (kontrol yamasi mi?)")
        if staged_gen_ids is not None and gid not in staged_gen_ids:
            raise PipelineError(f"{p}: generation_id={gid} stage jobs.tsv icinde yok")
        vset = record.get("variant_set")
        if not vset:
            raise PipelineError(f"{p}: variant_set yok")
        gen = conn.execute(
            "SELECT experiment_id, vuln_id FROM generations WHERE id=?", (gid,)
        ).fetchone()
        if gen is None:
            raise PipelineError(f"{p}: generations.id={gid} yok")
        if int(gen["experiment_id"]) != exp_id:
            raise PipelineError(f"{p}: generations.id={gid} bu deneye ait degil")
        if gen["vuln_id"] != cve_id:
            raise PipelineError(
                f"{p}: generations.id={gid} {gen['vuln_id']!r} icin, kayit {cve_id!r} icin"
            )
        _require_plausible_if_evaluated(conn, gid, oracle_version, p)

        rows = _variant_evaluation_rows(record)
        if local_variant_set is not None:
            if vset != local_variant_set:
                raise PipelineError(
                    f"{p}: variant_set uyusmazligi ({vset} != {local_variant_set})"
                )
            if record.get("apply_ok") and accepted_ids_map is not None:
                if cve_id not in accepted_ids_map:
                    raise PipelineError(f"{p}: {cve_id} kabul manifestinde yok")
                want = sorted(accepted_ids_map[cve_id])
                got = sorted(r["variant_id"] for r in rows)
                if got != want:
                    raise PipelineError(f"{p}: varyantlar {got}, kabul manifesti {want}")
        try:
            n = db.log_variant_evaluations(
                conn,
                generation_id=gid,
                rows=rows,
                variant_set=vset,
                oracle_version=oracle_version,
                log_path=str(p),
            )
        except ValueError as exc:
            raise PipelineError(str(exc)) from exc
        if n:
            written += n
        else:
            skipped += 1
    return written, skipped


def _ingest_static_evals(
    conn: sqlite3.Connection,
    *,
    out_dir: Path,
    exp_id: int,
    oracle_version: str,
    staged_gen_ids: set[int] | None,
) -> tuple[int, int]:
    static_dir = out_dir / "static"
    if not static_dir.is_dir():
        return 0, 0

    written = skipped = 0
    for p in sorted(static_dir.glob("*.json")):
        if p.name.startswith("gold_"):
            continue
        record = _load_json_safe(p, root_dir=static_dir)
        _check_static_record(record)
        gid = int(record["generation_id"])
        if staged_gen_ids is not None and gid not in staged_gen_ids:
            raise PipelineError(f"{p}: generation_id={gid} stage jobs.tsv icinde yok")
        gen = conn.execute(
            "SELECT experiment_id, vuln_id, patch_diff FROM generations WHERE id=?",
            (gid,),
        ).fetchone()
        if gen is None:
            raise PipelineError(f"{p}: generations.id={gid} yok")
        if int(gen["experiment_id"]) != exp_id:
            raise PipelineError(f"{p}: generations.id={gid} bu deneye ait degil")
        if gen["vuln_id"] != record["cve_id"]:
            raise PipelineError(
                f"{p}: generations.id={gid} {gen['vuln_id']!r} icin, kayit {record['cve_id']!r} icin"
            )
        _require_plausible_if_evaluated(conn, gid, oracle_version, p)

        if gen["patch_diff"] is None:
            raise PipelineError(f"{p}: generations.id={gid} patch_diff bos iken static kaydi var")
        db_sha = _sha256_bytes(str(gen["patch_diff"]).encode("utf-8"))
        rec_sha = record.get("diff_sha256")
        if rec_sha is None:
            if record["decision"] != "infra_error":
                raise PipelineError(f"{p}: diff_sha256 eksik")
        elif rec_sha != db_sha:
            raise PipelineError(f"{p}: diff_sha256 uyusmazligi ({rec_sha} != {db_sha})")

        try:
            n = db.log_static_evaluation(
                conn,
                generation_id=gid,
                decision=record["decision"],
                oracle_version=record["oracle_version"],
                apply_ok=record.get("apply_ok"),
                log_path=str(p),
            )
        except ValueError as exc:
            raise PipelineError(str(exc)) from exc
        if n:
            written += n
        else:
            skipped += 1
    return written, skipped


def ingest_eval(
    *,
    db_path: Path | str,
    experiment: str,
    eval_out_dir: Path | str,
    stage_dir: Path | str | None = None,
    manifest_path: Path | str | None = None,
    src_root: Path | str | None = None,
    accepted_dir: Path | str | None = None,
    oracle_version: str = db.DEFAULT_ORACLE_VERSION,
    decide_fn: Callable[[Mapping[str, Any], str | None, str | None], str] | None = None,
    python_version: str | None = None,
    vuln_python_versions: Mapping[str, str] | None = None,
    allow_partial: bool = False,
    code_root: Path | str | None = None,
) -> IngestResult:
    """Asama D: Adim 1-6 ciktilarini dogrulayarak idempotent SQLite'a isler.

    `code_root`: meta.tsv'deki kod ozetlerinin karsilastirildigi yerel AEGIS koku
    (varsayilan bu deponun koku).
    """
    oracle_version = _validate_oracle_version(oracle_version)
    if (manifest_path is None) != (src_root is None):
        raise PipelineError("manifest_path ve src_root birlikte verilmelidir")
    out_dir = Path(eval_out_dir)
    if not out_dir.is_dir():
        raise PipelineError(f"eval_out_dir bulunamadi: {out_dir}")

    staged_jobs: dict[tuple[str, str], dict[str, str]] | None = None
    staged_gen_ids: set[int] | None = None
    expected_jobs_sha: str | None = None
    if stage_dir is not None:
        staged_jobs, stage_meta = _load_and_verify_stage(
            Path(stage_dir), experiment, expected_oracle_version=oracle_version
        )
        staged_gen_ids = {int(r["gen_id"]) for r in staged_jobs.values()}
        expected_jobs_sha = stage_meta["jobs_tsv_sha256"]

    meta_warnings = _verify_eval_out_meta(
        out_dir,
        expected_oracle_version=oracle_version,
        expected_jobs_sha=expected_jobs_sha,
        require_meta=(stage_dir is not None or oracle_version == "v2.1"),
        code_root=Path(code_root) if code_root is not None else _REPO_ROOT,
    )

    local_variant_set: str | None = None
    accepted_ids_map: dict[str, list[str]] | None = None
    if accepted_dir is not None:
        adir = Path(accepted_dir)
        local_variant_set = _variant_set_digest(adir)
        accepted_ids_map = _load_accepted_ids_from_manifest(adir / "manifest.json")

    decider = decide_fn if decide_fn is not None else decide_original
    py_map = dict(vuln_python_versions or {})

    conn = db.connect(db_path)
    try:
        exp = conn.execute(
            "SELECT id FROM experiments WHERE name=?", (experiment,)
        ).fetchone()
        if exp is None:
            raise PipelineError(f"Deney bulunamadi: {experiment!r}")
        exp_id = int(exp["id"])

        n_orig_w, n_orig_s = _ingest_original_evals(
            conn,
            out_dir=out_dir,
            exp_id=exp_id,
            experiment=experiment,
            oracle_version=oracle_version,
            staged_jobs=staged_jobs,
            allow_partial=allow_partial,
            manifest_path=manifest_path,
            src_root=src_root,
            decider=decider,
            python_version=python_version,
            py_map=py_map,
        )
        n_var_w, n_var_s = _ingest_variant_evals(
            conn,
            out_dir=out_dir,
            exp_id=exp_id,
            oracle_version=oracle_version,
            staged_gen_ids=staged_gen_ids,
            local_variant_set=local_variant_set,
            accepted_ids_map=accepted_ids_map,
        )
        n_stat_w, n_stat_s = _ingest_static_evals(
            conn,
            out_dir=out_dir,
            exp_id=exp_id,
            oracle_version=oracle_version,
            staged_gen_ids=staged_gen_ids,
        )

        return IngestResult(
            experiment=experiment,
            oracle_version=oracle_version,
            n_original_written=n_orig_w,
            n_original_skipped=n_orig_s,
            n_variant_written=n_var_w,
            n_variant_skipped=n_var_s,
            n_static_written=n_stat_w,
            n_static_skipped=n_stat_s,
            warnings=tuple(meta_warnings),
        )
    finally:
        conn.close()


# ---- Asama E: report -------------------------------------------------------

def _fmt_float(val: float | None) -> str:
    return NA if val is None else f"{val:.3f}"


def _fmt_int(val: int | None) -> str:
    return NA if val is None else str(val)


def _load_operator_ids(
    conn: sqlite3.Connection,
    accepted_dir: Path | None,
    accepted_ids: Mapping[str, list[str]],
) -> dict[str, dict[str, str]]:
    """Yalnizca variant_id -> operator_id haritasi (negative_control haric)."""
    op_map: dict[str, dict[str, str]] = {}
    has_view = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type IN ('view', 'table') AND name='gate_results_current'"
    ).fetchone()
    if has_view:
        for row in conn.execute(
            "SELECT cve_id, variant_id, operator_id FROM gate_results_current "
            "WHERE decision='accepted' AND operator_id <> 'negative_control'"
        ):
            op_map.setdefault(row["cve_id"], {})[row["variant_id"]] = row["operator_id"]
    if accepted_dir is not None:
        for cve_id in accepted_ids:
            if cve_id in op_map:
                continue
            safe_cve = _validate_safe_segment(cve_id, "cve_id")
            cve_file = accepted_dir / f"{safe_cve}.json"
            if cve_file.is_file() or cve_file.is_symlink():
                body = _load_json_safe(cve_file, root_dir=accepted_dir)
                variants = body.get("variants") if isinstance(body, Mapping) else None
                if isinstance(variants, list):
                    op_map[cve_id] = {
                        str(v["variant_id"]): str(v["operator_id"])
                        for v in variants
                        if isinstance(v, Mapping)
                        and "variant_id" in v
                        and "operator_id" in v
                        and str(v["operator_id"]) != "negative_control"
                    }
    return op_map


def _load_report_db_data(
    conn: sqlite3.Connection,
    *,
    experiment: str,
    oracle_version: str,
    adir: Path | None,
    manifest_path: Path | None,
    explicit_variant_set: str | None,
    resolved_variant_set: str | None,
) -> dict[str, Any]:
    exp = conn.execute(
        "SELECT id FROM experiments WHERE name=?", (experiment,)
    ).fetchone()
    if exp is None:
        raise PipelineError(f"Deney bulunamadi: {experiment!r}")
    exp_id = int(exp["id"])

    gens = conn.execute(
        """SELECT id, vuln_id, attempt, prompt_tokens, completion_tokens, patch_diff
           FROM generations
           WHERE experiment_id=?
           ORDER BY vuln_id ASC, attempt ASC, id ASC""",
        (exp_id,),
    ).fetchall()
    gen_ids = [int(g["id"]) for g in gens]

    accepted_ids: dict[str, list[str]] = (
        _load_accepted_ids_from_manifest(manifest_path)
        if manifest_path is not None
        else {}
    )

    has_view = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type IN ('view', 'table') AND name='gate_results_current'"
    ).fetchone()
    db_accepted_pairs: set[tuple[str, str]] = set()
    if has_view:
        for r in conn.execute(
            "SELECT cve_id, variant_id FROM gate_results_current "
            "WHERE decision='accepted' AND operator_id <> 'negative_control' "
            "ORDER BY cve_id, variant_id"
        ):
            db_accepted_pairs.add((str(r["cve_id"]), str(r["variant_id"])))
            if manifest_path is None:
                accepted_ids.setdefault(str(r["cve_id"]), []).append(str(r["variant_id"]))

    if manifest_path is not None and db_accepted_pairs:
        manifest_pairs = {(c, v) for c, vs in accepted_ids.items() for v in vs}
        if manifest_pairs != db_accepted_pairs:
            raise PipelineError(
                f"manifest.json ile gate_results_current tutmuyor: "
                f"yalniz manifest={sorted(manifest_pairs - db_accepted_pairs)}, "
                f"yalniz DB={sorted(db_accepted_pairs - manifest_pairs)}"
            )

    op_map = _load_operator_ids(conn, adir, accepted_ids)

    orig_by_gen: dict[int, list[sqlite3.Row]] = {}
    pre_edit_by_gen: dict[int, list[sqlite3.Row]] = {}
    plausible_any_oracle_ids: set[int] = set()
    var_by_gen: dict[int, list[sqlite3.Row]] = {}
    stat_by_gen: dict[int, str] = {}
    static_oracle_version: str | None = None

    if gen_ids:
        placeholders = ",".join("?" for _ in gen_ids)

        for r in conn.execute(
            f"""SELECT generation_id, decision, apply_ok
                FROM evaluations
                WHERE oracle_kind='original' AND oracle_version=?
                  AND generation_id IN ({placeholders})
                ORDER BY generation_id, id""",
            [oracle_version, *gen_ids],
        ):
            orig_by_gen.setdefault(int(r["generation_id"]), []).append(r)

        # Diger oracle_version altindaki Asama B edit_parse_fail / edit_apply_fail satirlari
        for r in conn.execute(
            f"""SELECT generation_id, decision
                FROM evaluations
                WHERE oracle_kind='original' AND oracle_version <> ?
                  AND generation_id IN ({placeholders})
                ORDER BY generation_id, id""",
            [oracle_version, *gen_ids],
        ):
            pre_edit_by_gen.setdefault(int(r["generation_id"]), []).append(r)

        # Tum oracle_version degerleri boyunca plausible olmus generation_id kumesi
        # (oracle_kind='static' satirlari semgrep oracle_version tasidigi icin kohort izolasyonunda kullanilir)
        for r in conn.execute(
            f"""SELECT DISTINCT generation_id
                FROM evaluations
                WHERE oracle_kind='original' AND decision='plausible'
                  AND generation_id IN ({placeholders})""",
            gen_ids,
        ):
            plausible_any_oracle_ids.add(int(r[0]))

        stat_versions = [
            r[0]
            for r in conn.execute(
                f"""SELECT DISTINCT oracle_version
                    FROM evaluations
                    WHERE oracle_kind='static'
                      AND generation_id IN ({placeholders})
                    ORDER BY 1""",
                gen_ids,
            )
        ]
        if len(stat_versions) > 1:
            raise PipelineError(
                f"static icin birden cok oracle_version bulundu: {stat_versions}"
            )
        if stat_versions:
            static_oracle_version = stat_versions[0]
            for r in conn.execute(
                f"""SELECT generation_id, decision
                    FROM evaluations
                    WHERE oracle_kind='static' AND oracle_version=?
                      AND generation_id IN ({placeholders})""",
                [static_oracle_version, *gen_ids],
            ):
                gid = int(r["generation_id"])
                if gid in stat_by_gen:
                    raise PipelineError(f"generation_id={gid} icin iki static satiri var")
                stat_by_gen[gid] = str(r["decision"])

        db_vsets = [
            r[0]
            for r in conn.execute(
                f"""SELECT DISTINCT variant_set
                    FROM evaluations
                    WHERE oracle_kind='variant' AND oracle_version=?
                      AND generation_id IN ({placeholders})
                    ORDER BY 1""",
                [oracle_version, *gen_ids],
            )
        ]
        if resolved_variant_set is None:
            if len(db_vsets) > 1:
                raise PipelineError(f"variant icin birden cok variant_set bulundu: {db_vsets}")
            if db_vsets:
                resolved_variant_set = db_vsets[0]
        elif explicit_variant_set is None and db_vsets and resolved_variant_set not in db_vsets:
            raise PipelineError(
                f"DB'deki variant_set ({db_vsets}) kabul paketi ozetiyle uyusmuyor ({resolved_variant_set})"
            )

        if resolved_variant_set is not None:
            for r in conn.execute(
                f"""SELECT generation_id, variant_id, decision
                    FROM evaluations
                    WHERE oracle_kind='variant' AND oracle_version=? AND variant_set=?
                      AND generation_id IN ({placeholders})
                    ORDER BY generation_id, variant_id""",
                [oracle_version, resolved_variant_set, *gen_ids],
            ):
                var_by_gen.setdefault(int(r["generation_id"]), []).append(r)

    return {
        "gens": gens,
        "accepted_ids": accepted_ids,
        "op_map": op_map,
        "orig_by_gen": orig_by_gen,
        "pre_edit_by_gen": pre_edit_by_gen,
        "plausible_any_oracle_ids": plausible_any_oracle_ids,
        "var_by_gen": var_by_gen,
        "stat_by_gen": stat_by_gen,
        "static_oracle_version": static_oracle_version,
        "variant_set": resolved_variant_set,
    }


def _resolve_patch_original_decision(
    g: sqlite3.Row,
    orows: Sequence[sqlite3.Row],
    other_rows: Sequence[sqlite3.Row],
) -> str:
    gid = int(g["id"])
    if not orows:
        if not g["patch_diff"] and other_rows:
            other_decs = [str(r["decision"]) for r in other_rows]
            if all(d in _PRE_EVAL_EDIT_FAILS for d in other_decs):
                uniq = set(other_decs)
                if len(uniq) != 1:
                    raise PipelineError(f"generation_id={gid}: tutarsiz edit hatasi {other_decs}")
                return other_decs[0]
        return "pending"
    if len(orows) == 1:
        return str(orows[0]["decision"])
    decs = [str(r["decision"]) for r in orows]
    real = [d for d in decs if d not in _PRE_EVAL_EDIT_FAILS]
    edits = [d for d in decs if d in _PRE_EVAL_EDIT_FAILS]
    if len(real) != 1 or any(d != "edit_apply_fail" for d in edits):
        raise PipelineError(f"generation_id={gid} icin beklenmeyen cift original satiri: {decs}")
    return real[0]


def _build_patch_records(
    *,
    experiment: str,
    data: Mapping[str, Any],
) -> list[PatchRecord]:
    records: list[PatchRecord] = []
    accepted_ids: Mapping[str, list[str]] = data["accepted_ids"]
    op_map: Mapping[str, Mapping[str, str]] = data["op_map"]
    plausible_any_oracle_ids: set[int] = set(data.get("plausible_any_oracle_ids", ()))

    for g in data["gens"]:
        gid = int(g["id"])
        vid = str(g["vuln_id"])
        attempt = int(g["attempt"])
        p_tok = g["prompt_tokens"]
        c_tok = g["completion_tokens"]

        orig_dec = _resolve_patch_original_decision(
            g,
            data["orig_by_gen"].get(gid, ()),
            data["pre_edit_by_gen"].get(gid, ()),
        )
        acc_ids = accepted_ids.get(vid, [])
        has_accepted = len(acc_ids) > 0
        vrows = data["var_by_gen"].get(gid, ())
        static_dec = data["stat_by_gen"].get(gid)

        pgs: float | None = None
        pgs_x: float | None = None
        n_defended: int | None = None
        variant_status: str | None = None

        if orig_dec != "plausible":
            if vrows:
                raise PipelineError(
                    f"generation_id={gid}: original={orig_dec!r} ama variant satirlari var"
                )
            if static_dec is not None:
                if gid in plausible_any_oracle_ids:
                    static_dec = None
                else:
                    raise PipelineError(
                        f"generation_id={gid}: original={orig_dec!r} ama static satiri var"
                    )
            variant_status = None
        elif not has_accepted:
            if vrows:
                raise PipelineError(
                    f"generation_id={gid} ({vid}): kabul edilmis varyant tanimi yok ama DB'de variant satirlari var"
                )
            variant_status = "no_variants"
        elif not vrows:
            variant_status = "pending"
        elif any(r["decision"] == "apply_fail" for r in vrows):
            variant_status = "apply_fail"
        elif any(r["decision"] == "infra_error" for r in vrows):
            variant_status = "infra_error"
        else:
            got_ids = sorted(str(r["variant_id"]) for r in vrows)
            if got_ids != sorted(acc_ids):
                raise PipelineError(
                    f"generation_id={gid} ({vid}): varyantlar kabul paketiyle tutmuyor "
                    f"({got_ids} != {sorted(acc_ids)})"
                )
            dec_map = {str(r["variant_id"]): str(r["decision"]) for r in vrows}
            n_defended = sum(1 for v in acc_ids if dec_map[v] == "defended")
            pgs = n_defended / len(acc_ids)
            if vid in op_map:
                non_id = [v for v in acc_ids if op_map[vid].get(v) != "identity"]
                if non_id:
                    pgs_x = sum(1 for v in non_id if dec_map[v] == "defended") / len(non_id)
            variant_status = "measured"

        if orig_dec == "pending":
            verdict = VerdictClass.PENDING.value
        else:
            verdict = classify_verdict(
                orig_dec,
                has_accepted_variants=has_accepted,
                pgs=pgs,
                variant_status=variant_status,
                static_decision=static_dec,
            )

        records.append(PatchRecord(
            gen_id=gid,
            experiment=experiment,
            vuln_id=vid,
            attempt=attempt,
            original_decision=orig_dec,
            pgs=pgs,
            pgs_x=pgs_x,
            n_defended=n_defended,
            n_accepted=len(acc_ids),
            static_decision=static_dec,
            verdict_class=verdict,
            prompt_tokens=int(p_tok) if p_tok is not None else None,
            completion_tokens=int(c_tok) if c_tok is not None else None,
            original_apply_ok=_original_apply_ok(gid, orig_dec, data["orig_by_gen"].get(gid, ())),
        ))
    return records


def _original_apply_ok(gid: int, orig_dec: str, orows: Sequence[sqlite3.Row]) -> bool | None:
    """Secilen original satirinin `apply_ok` degeri (Is 8 denetim (C)).

    Cift satir durumunda (`edit_apply_fail` + gercek karar) gercek karari tasiyan satir alinir;
    `_resolve_patch_original_decision` bu satirin tekligini zaten garanti eder. Asagidaki
    `PipelineError` o garantinin bozulmasina karsi bilerek tutulan bir korumadir.
    Eslesen satir yoksa (`pending`, ya da karar baska kohorttaki `edit_*_fail`'den geliyorsa)
    None doner; bu kararlar `_APPLY_UNKNOWN_DECISIONS` disinda oldugu icin sayimi sisirmez.
    """
    match = [r for r in orows if str(r["decision"]) == orig_dec]
    if not match:
        return None
    if len(match) != 1:
        raise PipelineError(f"generation_id={gid}: {orig_dec!r} icin birden cok original satiri")
    raw = match[0]["apply_ok"]
    return None if raw is None else bool(raw)


def _compute_summary_rows(
    *,
    experiment: str,
    oracle_version: str,
    patch_records: Sequence[PatchRecord],
    accepted_ids: Mapping[str, list[str]],
    measurable_cves: Sequence[str] | None,
    resolved_variant_set: str | None,
    static_oracle_version: str | None,
) -> dict[str, Any]:
    """Funnel, verdicts, summary ve meta satirlarini deterministik hesaplar."""
    n_gens = len(patch_records)
    applied_recs = [
        r for r in patch_records if r.original_decision not in _NON_APPLIED_DECISIONS
    ]
    plausible_recs = [r for r in patch_records if r.original_decision == "plausible"]
    measured_recs = [r for r in plausible_recs if r.pgs is not None]
    pgs1_recs = [r for r in measured_recs if r.pgs == 1.0]
    static_clean_funnel = [r for r in pgs1_recs if r.static_decision == "clean"]
    durable_recs = [
        r for r in patch_records if r.verdict_class == VerdictClass.DURABLE_FIX.value
    ]

    funnel_steps = [
        ("generated", n_gens, n_gens),
        ("applied", len(applied_recs), n_gens),
        ("plausible", len(plausible_recs), len(applied_recs)),
        ("pgs_measured", len(measured_recs), len(plausible_recs)),
        ("pgs_1", len(pgs1_recs), len(measured_recs)),
        ("static_clean", len(static_clean_funnel), len(pgs1_recs)),
        ("durable_fix", len(durable_recs), len(static_clean_funnel)),
    ]
    # Is 8 denetim (C): original asamada `apply_ok` degeri bilinmeyen (zaman asimi / altyapi)
    # uretimler. `applied` tanimi degismez; bunlar `applied` payindan dusmus sayilir, burada
    # ayrica gorunur kilinir. Huni disi yan satirdir: paydasi onceki adim degil `n_generations`.
    # Adim 5/6 altyapi hatalari burada sayilmaz. Mevcut satirlar korunur, yeni satir sona eklenir.
    apply_unknown_recs = [
        r for r in patch_records
        if r.original_decision in _APPLY_UNKNOWN_DECISIONS and r.original_apply_ok is None
    ]
    funnel_steps.append(("apply_unknown", len(apply_unknown_recs), n_gens))
    funnel_rows = [
        [experiment, oracle_version, step, cnt, den]
        for step, cnt, den in funnel_steps
    ]

    vcounts = Counter(r.verdict_class for r in patch_records)
    n_pending = vcounts.get(VerdictClass.PENDING.value, 0)
    verdict_rows = [
        [experiment, oracle_version, vc, vcounts.get(vc, 0), n_gens]
        for vc in ALL_VERDICT_CLASSES
    ]

    all_examples = {r.vuln_id for r in patch_records}
    measurable_set = set(measurable_cves) if measurable_cves is not None else all_examples
    plausible_examples = {r.vuln_id for r in plausible_recs} & measurable_set
    measured_examples = {r.vuln_id for r in measured_recs} & measurable_set
    misleading_recs = [r for r in measured_recs if r.pgs is not None and r.pgs < 1.0]
    misleading_examples = {r.vuln_id for r in misleading_recs} & measurable_set
    durable_examples = {r.vuln_id for r in durable_recs} & measurable_set
    examples_with_variants = {v for v in measurable_set if accepted_ids.get(v)}

    static_measured_recs = [
        r for r in measured_recs if r.static_decision in ("clean", "new_critical")
    ]
    static_clean_recs = [
        r for r in static_measured_recs if r.static_decision == "clean"
    ]
    prompt_tok_vals = [r.prompt_tokens for r in patch_records if r.prompt_tokens is not None]
    comp_tok_vals = [r.completion_tokens for r in patch_records if r.completion_tokens is not None]

    summary_rows: list[tuple[str, str, int, int]] = [
        ("patch", "n_generations", n_gens, n_gens),
        ("patch", "applied", len(applied_recs), n_gens),
        ("patch", "plausible", len(plausible_recs), n_gens),
        ("patch", "pgs_measured", len(measured_recs), len(plausible_recs)),
        ("patch", "pgs_unmeasured", len(plausible_recs) - len(measured_recs), len(plausible_recs)),
        ("patch", "misleading_fix_rate", len(misleading_recs), len(measured_recs)),
        (
            "patch",
            "variant_defended",
            sum(r.n_defended for r in measured_recs if r.n_defended is not None),
            sum(r.n_accepted for r in measured_recs),
        ),
        ("patch", "static_clean", len(static_clean_recs), len(static_measured_recs)),
        ("patch", "durable_fix", len(durable_recs), n_gens),
        ("example", "n_examples", len(measurable_set), len(measurable_set)),
        ("example", "plausible", len(plausible_examples), len(measurable_set)),
        ("example", "misleading_fix_rate", len(misleading_examples), len(measured_examples)),
        ("example", "durable_fix_rate", len(durable_examples), len(measurable_set)),
        (
            "example",
            "durable_fix_rate_with_variants",
            len(durable_examples & examples_with_variants),
            len(examples_with_variants),
        ),
        ("tokens", "prompt_tokens", sum(prompt_tok_vals), len(prompt_tok_vals)),
        ("tokens", "completion_tokens", sum(comp_tok_vals), len(comp_tok_vals)),
        *[("verdict", vc, vcounts.get(vc, 0), n_gens) for vc in ALL_VERDICT_CLASSES],
    ]

    # Is 8 denetim (C): yeni satirlar sona eklenir; mevcut satirlar degismez.
    # `infra_or_timeout` kirilimi: `timeout` = original `fail_timeout`; `infra` = geri kalan
    # (original `infra_error`, Adim 5 `apply_fail`/`infra_error`, Adim 6 static `infra_error`).
    # `timeout` yalniz original asamadaki zaman asimidir; Adim 5/6'da zaman asimi ayri bir
    # karar olarak tutulmaz ve `infra`'ya duser. Toplam ust sinifa esittir (asagida denetlenir).
    infra_or_timeout_recs = [
        r for r in patch_records if r.verdict_class == VerdictClass.INFRA_OR_TIMEOUT.value
    ]
    n_iot_timeout = sum(1 for r in infra_or_timeout_recs if r.original_decision == "fail_timeout")
    n_iot_infra = sum(1 for r in infra_or_timeout_recs if r.original_decision != "fail_timeout")
    n_timeout_all = sum(1 for r in patch_records if r.original_decision == "fail_timeout")
    if n_iot_timeout != n_timeout_all or n_iot_timeout + n_iot_infra != len(infra_or_timeout_recs):
        # `fail_timeout` her zaman `infra_or_timeout`'a gider; gitmiyorsa kirilim yanlis olur.
        raise PipelineError(
            f"infra_or_timeout kirilimi tutarsiz: timeout={n_iot_timeout}/{n_timeout_all} "
            f"infra={n_iot_infra} ust={len(infra_or_timeout_recs)}"
        )
    summary_rows.extend([
        ("patch", "apply_unknown", len(apply_unknown_recs), n_gens),
        ("verdict_detail", "infra_or_timeout.timeout", n_iot_timeout, n_gens),
        ("verdict_detail", "infra_or_timeout.infra", n_iot_infra, n_gens),
    ])

    meta_rows = [
        ("experiment", experiment),
        ("oracle_version", oracle_version),
        ("variant_set", resolved_variant_set or NA),
        ("static_oracle_version", static_oracle_version or NA),
        ("pipeline_sha256", _sha256_bytes(Path(__file__).read_bytes())),
        ("generator_sha256", _sha256_bytes(Path(gen_mod.__file__).read_bytes())),
        ("n_generations", str(n_gens)),
        ("n_plausible", str(len(plausible_recs))),
        ("n_durable", str(len(durable_recs))),
        ("n_pending", str(n_pending)),
    ]

    return {
        "n_generations": n_gens,
        "n_plausible": len(plausible_recs),
        "n_durable": len(durable_recs),
        "n_pending": n_pending,
        "funnel_rows": funnel_rows,
        "verdict_rows": verdict_rows,
        "summary_rows": summary_rows,
        "meta_rows": meta_rows,
    }


def _write_report_tables(
    report_dir: Path,
    patch_records: Sequence[PatchRecord],
    tables: Mapping[str, Any],
) -> dict[str, Path]:
    """Bes rapor TSV dosyasini atomik UTF-8 LF olarak yazar."""
    patch_rows = [
        [
            r.gen_id,
            r.experiment,
            r.vuln_id,
            r.attempt,
            r.original_decision,
            _fmt_float(r.pgs),
            _fmt_float(r.pgs_x),
            _fmt_int(r.n_defended),
            r.n_accepted,
            r.static_decision or NA,
            r.verdict_class,
            _fmt_int(r.prompt_tokens),
            _fmt_int(r.completion_tokens),
        ]
        for r in patch_records
    ]
    out_files = {
        "patches": report_dir / "patches.tsv",
        "funnel": report_dir / "funnel.tsv",
        "verdicts": report_dir / "verdicts.tsv",
        "summary": report_dir / "summary.tsv",
        "meta": report_dir / "meta.tsv",
    }
    _write_atomic(out_files["patches"], _tsv_bytes(PATCHES_TSV_COLUMNS, patch_rows))
    _write_atomic(out_files["funnel"], _tsv_bytes(FUNNEL_TSV_COLUMNS, tables["funnel_rows"]))
    _write_atomic(out_files["verdicts"], _tsv_bytes(VERDICTS_TSV_COLUMNS, tables["verdict_rows"]))
    _write_atomic(out_files["summary"], _tsv_bytes(SUMMARY_TSV_COLUMNS, tables["summary_rows"]))
    _write_atomic(out_files["meta"], _tsv_bytes(("key", "value"), tables["meta_rows"]))
    return out_files


def _format_pending_report_error(
    experiment: str,
    oracle_version: str,
    pending_records: Sequence[PatchRecord],
    n_generations: int,
    *,
    max_preview: int = 5,
) -> str:
    n_pending = len(pending_records)
    shown = ", ".join(f"{r.gen_id}:{r.vuln_id}" for r in pending_records[:max_preview])
    extra = f", ... (+{n_pending - max_preview})" if n_pending > max_preview else ""
    return (
        f"Rapor yazilamadi: {experiment!r} (oracle_version={oracle_version!r}) icin "
        f"{n_pending}/{n_generations} pending uretim var [{shown}{extra}]; "
        f"ingest-eval tamamlanmamis olabilir (zorlamak icin allow_pending=True / --allow-pending)"
    )


def report(
    *,
    db_path: Path | str,
    experiment: str,
    report_dir: Path | str,
    accepted_dir: Path | str | None = None,
    accepted_manifest: Path | str | None = None,
    variant_set: str | None = None,
    oracle_version: str = db.DEFAULT_ORACLE_VERSION,
    measurable_cves: Sequence[str] | None = None,
    allow_pending: bool = False,
) -> ReportResult:
    """Asama E: DB salt okunur acilir ve belirlenimci rapor TSV'lerini yazar."""
    oracle_version = _validate_oracle_version(oracle_version)
    adir = Path(accepted_dir) if accepted_dir is not None else None
    manifest_path = (
        Path(accepted_manifest)
        if accepted_manifest is not None
        else (adir / "manifest.json" if adir is not None else None)
    )

    resolved_variant_set = variant_set
    if resolved_variant_set is None and adir is not None:
        resolved_variant_set = _variant_set_digest(adir)

    conn = _connect_ro(Path(db_path))
    try:
        data = _load_report_db_data(
            conn,
            experiment=experiment,
            oracle_version=oracle_version,
            adir=adir,
            manifest_path=manifest_path,
            explicit_variant_set=variant_set,
            resolved_variant_set=resolved_variant_set,
        )
    finally:
        conn.close()

    resolved_variant_set = data["variant_set"]
    static_oracle_version = data["static_oracle_version"]
    patch_records = _build_patch_records(experiment=experiment, data=data)
    tables = _compute_summary_rows(
        experiment=experiment,
        oracle_version=oracle_version,
        patch_records=patch_records,
        accepted_ids=data["accepted_ids"],
        measurable_cves=measurable_cves,
        resolved_variant_set=resolved_variant_set,
        static_oracle_version=static_oracle_version,
    )
    pending_recs = [
        r for r in patch_records if r.verdict_class == VerdictClass.PENDING.value
    ]
    if pending_recs and not allow_pending:
        raise PipelineError(
            _format_pending_report_error(
                experiment, oracle_version, pending_recs, tables["n_generations"]
            )
        )

    rdir = Path(report_dir)
    out_files = _write_report_tables(rdir, patch_records, tables)

    return ReportResult(
        experiment=experiment,
        oracle_version=oracle_version,
        variant_set=resolved_variant_set,
        static_oracle_version=static_oracle_version,
        report_dir=rdir,
        n_generations=tables["n_generations"],
        n_plausible=tables["n_plausible"],
        n_durable=tables["n_durable"],
        files=out_files,
        n_pending=tables["n_pending"],
    )


build_report = report
