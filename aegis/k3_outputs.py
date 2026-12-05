"""Hafta 9 (K3) Kaggle çıktı paketi denetimi (`check-outputs`).

Sözleşme: `data/results/rq4/CRITERIA.md` Bölüm 3. Bu modül `kaggle/generate_week9.py`
ile üretilen Tur 2–3 çıktı JSONL dosyalarını, `aegis/repair_loop.py` (`build-round`)
tarafından kurulmuş istem paketlerine karşı denetler; veritabanı açmaz ve ölçüm
sonuçlarına dokunmaz.
"""
from __future__ import annotations

import io
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aegis import pipeline as PL
from aegis import repair_loop as R
from aegis.generator import canonical_messages_sha256, is_finite_real
from aegis.pipeline import PipelineError

ARMS = R.ARMS
REPAIR_ROUNDS = R.REPAIR_ROUNDS
TEMPERATURE = R.TEMPERATURE
SEED = R.SEED
N_SAMPLES = R.N_SAMPLES
SKIPPED_FILE = R.SKIPPED_FILE

MODEL_NAME = "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"
PROVIDER = "kaggle-vllm"
TOP_P = 1.0
EXPECTED_VLLM = "0.34.0"
VALID_FINISH_REASONS: frozenset[str] = frozenset({"stop", "length"})

RECORD_FIELDS: tuple[str, ...] = (
    "feedback_arm",
    "round",
    "experiment",
    "prev_experiment",
    "prev_gen_id",
    "prev_verdict_class",
    "est_prompt_tokens",
    "budget_trimmed",
    "n_tur1_nodes_dropped",
    "n_added_nodes",
    "prev_report_sha256",
    "refresh_fallback",
    "prev_truncated",
    "feedback_truncated",
)
RESUME_PROMPT_FIELDS: tuple[str, ...] = (
    "prompt_version",
    "context_strategy",
    "feedback_arm",
    "experiment",
    "round",
)
KAGGLE_BASE_KEYS: frozenset[str] = frozenset({
    "vuln_id",
    "sample_idx",
    "model",
    "model_revision",
    "provider",
    "prompt_version",
    "context_strategy",
    "context",
    "prompt_sha256",
    "temperature",
    "top_p",
    "max_tokens",
    "seed",
    "vllm_version",
    "torch_version",
    "prompt_tokens",
    "completion_tokens",
    "finish_reason",
    "batch_wall_s",
    "batch_size",
    "response",
})
EXPECTED_OUTPUT_KEYS: frozenset[str] = KAGGLE_BASE_KEYS | frozenset(RECORD_FIELDS)
SKIPPED_NOTICE_KEYS: frozenset[str] = frozenset({
    "status",
    "experiment",
    "arm",
    "round",
    "prev_experiment",
    "prev_report_sha256",
    "n_prev",
    "n_active",
})

_MATCH_PROMPT_FIELDS: tuple[str, ...] = tuple(
    dict.fromkeys((*RESUME_PROMPT_FIELDS, "context", *RECORD_FIELDS))
)
_ENV_FIELDS: tuple[str, ...] = ("model_revision", "vllm_version", "torch_version")
_SUMMARY_ENV_KEYS: tuple[str, ...] = ("model", *_ENV_FIELDS)

ASTRA_MODEL_NAME = "openai/gpt-6.2-astra"
ASTRA_PROVIDER = "openrouter-openai"
ASTRA_ROUTE = "openrouter"
ASTRA_SERVED_PROVIDER = "OpenAI"
ASTRA_MAX_TOKENS = 64000
ASTRA_MAX_COMPLETION_TOKENS = 64000
ASTRA_REASONING_EFFORT = "medium"

ASTRA_BASE_KEYS: frozenset[str] = frozenset({
    "vuln_id",
    "sample_idx",
    "model",
    "api_model",
    "system_fingerprint",
    "provider",
    "prompt_version",
    "context_strategy",
    "context",
    "prompt_sha256",
    "temperature",
    "top_p",
    "seed",
    "max_tokens",
    "max_completion_tokens",
    "reasoning_effort",
    "prompt_tokens",
    "completion_tokens",
    "reasoning_tokens",
    "finish_reason",
    "request_id",
    "requested_at_utc",
    "retries",
    "wall_s",
    "route",
    "served_provider",
    "cost",
    "response",
})
ASTRA_EXPECTED_OUTPUT_KEYS: frozenset[str] = ASTRA_BASE_KEYS | frozenset(RECORD_FIELDS)
ASTRA_ENV_FIELDS: tuple[str, ...] = ("api_model", "served_provider", "route")
ASTRA_SUMMARY_ENV_KEYS: tuple[str, ...] = ("model", *ASTRA_ENV_FIELDS)


@dataclass(frozen=True)
class _OutputProfileSpec:
    name: str
    model: str
    env_fields: tuple[str, ...]
    summary_env_keys: tuple[str, ...]
    expected_keys: frozenset[str]


_OUTPUT_PROFILES: dict[str, _OutputProfileSpec] = {
    "h9": _OutputProfileSpec(
        name="h9",
        model=MODEL_NAME,
        env_fields=_ENV_FIELDS,
        summary_env_keys=_SUMMARY_ENV_KEYS,
        expected_keys=EXPECTED_OUTPUT_KEYS,
    ),
    "astra": _OutputProfileSpec(
        name="astra",
        model=ASTRA_MODEL_NAME,
        env_fields=ASTRA_ENV_FIELDS,
        summary_env_keys=ASTRA_SUMMARY_ENV_KEYS,
        expected_keys=ASTRA_EXPECTED_OUTPUT_KEYS,
    ),
}


def _get_output_profile(profile: str | R.K3Profile = R.DEFAULT_PROFILE) -> _OutputProfileSpec:
    prof = R.get_profile(profile)
    if prof.name not in _OUTPUT_PROFILES:
        raise PipelineError(f"desteklenmeyen cikti profili: {profile!r}")
    return _OUTPUT_PROFILES[prof.name]


_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def outputs_filename(arm: str, t: int, profile: str | R.K3Profile = R.DEFAULT_PROFILE) -> str:
    """Cikti JSONL dosya adı (`outputs_<deney>.jsonl`)."""
    return f"outputs_{R.experiment_name(arm, t, profile=profile)}.jsonl"


def prompt_sha256(record: Mapping[str, Any]) -> str:
    """İstem mesajlarının kanonik JSON SHA-256 karması (`aegis.generator` / `kaggle/generate_week9.py` ile özdeş)."""
    # Not: `check_outputs` ham `record["messages"]` listesini doğrudan karmalar; mesajlarda
    # `{"role", "content"}` dışında anahtar varsa `OfflineReplayGenerator` normalize ettiği
    # için reddeder (güvenli taraf).
    return canonical_messages_sha256(record["messages"])


def _is_exact_int(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, int)


def _same_json_value(a: Any, b: Any) -> bool:
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same_json_value(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return set(a) == set(b) and all(_same_json_value(a[k], b[k]) for k in a)
    return a == b


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"gecersiz JSON sabiti: {token}")


def _loads_strict_json(raw: str, ctx: str) -> Any:
    try:
        return json.loads(raw, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        raise PipelineError(f"{ctx}: bozuk JSON satiri: {exc}") from None


def _read_bytes_and_sha(path: Path, label: str) -> tuple[bytes, str]:
    if not path.is_file():
        raise PipelineError(f"{path}:1: {label} dosyasi bulunamadi")
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise PipelineError(f"{path}:1: {label} dosyasi okunamadi: {exc}") from exc
    return raw_bytes, PL._sha256_bytes(raw_bytes)


def _decode_utf8(raw_bytes: bytes, path: Path, label: str) -> str:
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PipelineError(f"{path}:1: {label} dosyasi UTF-8 olarak cozulemedi: {exc}") from exc


def _read_jsonl_rows(path: Path, label: str) -> tuple[list[tuple[int, dict[str, Any]]], str]:
    raw_bytes, sha = _read_bytes_and_sha(path, label)
    text = _decode_utf8(raw_bytes, path, label)
    rows: list[tuple[int, dict[str, Any]]] = []
    for lineno, raw in enumerate(io.StringIO(text), start=1):
        if not raw.strip():
            continue
        obj = _loads_strict_json(raw, f"{path}:{lineno}")
        if not isinstance(obj, dict):
            raise PipelineError(f"{path}:{lineno}: JSON nesnesi (dict) bekleniyor")
        rows.append((lineno, obj))
    return rows, sha


def _load_skipped_notice(
    path: Path,
    arm: str,
    t: int,
    exp: str,
    *,
    profile: str | R.K3Profile = R.DEFAULT_PROFILE,
) -> tuple[str, str | None]:
    raw_bytes, sha = _read_bytes_and_sha(path, "bos tur bildirimi")
    text = _decode_utf8(raw_bytes, path, "bos tur bildirimi")
    note = _loads_strict_json(text, f"{path}:1")
    if not isinstance(note, dict):
        raise PipelineError(f"{path}:1: bos tur bildirimi JSON nesnesi (dict) bekleniyor ({exp})")
    missing = sorted(SKIPPED_NOTICE_KEYS - set(note))
    if missing:
        raise PipelineError(f"{path}:1: bos tur bildiriminde eksik alanlar {missing} ({exp})")
    extra = sorted(set(note) - SKIPPED_NOTICE_KEYS)
    if extra:
        raise PipelineError(f"{path}:1: bos tur bildiriminde fazla alanlar {extra} ({exp})")
    want_prev_exp = R.experiment_name(arm, t - 1, profile=profile)
    prev_sha = note["prev_report_sha256"]
    valid_prev_sha = prev_sha is None or (isinstance(prev_sha, str) and bool(_SHA256_HEX_RE.match(prev_sha)))
    if (
        note["status"] != "skipped_empty_round"
        or note["experiment"] != exp
        or note["arm"] != arm
        or not _is_exact_int(note["round"])
        or note["round"] != t
        or note["prev_experiment"] != want_prev_exp
        or not valid_prev_sha
        or not _is_exact_int(note["n_prev"])
        or note["n_prev"] < 0
        or not _is_exact_int(note["n_active"])
        or note["n_active"] != 0
    ):
        raise PipelineError(f"{path}:1: gecersiz bos tur bildirimi ({exp})")
    return sha, prev_sha


def _load_prompt_rows(
    path: Path,
    arm: str,
    t: int,
    exp: str,
) -> tuple[dict[str, dict[str, Any]], str, str | None]:
    parsed, prompts_sha = _read_jsonl_rows(path, "istem")
    if not parsed:
        raise PipelineError(f"{path}:1: bos istem paketi ({exp})")
    by_vid: dict[str, dict[str, Any]] = {}
    seen_prev_sha = False
    expected_prev_sha: str | None = None
    for lineno, row in parsed:
        ctx = f"{path}:{lineno}"
        vid = row.get("vuln_id")
        if not isinstance(vid, str) or not vid:
            raise PipelineError(f"{ctx}: vuln_id gecersiz: {vid!r}")
        if vid in by_vid:
            raise PipelineError(f"{ctx} ({vid}): yinelenen istem kaydi")
        msgs = row.get("messages")
        if (
            not isinstance(msgs, list)
            or not msgs
            or not all(
                isinstance(m, dict) and isinstance(m.get("role"), str) and isinstance(m.get("content"), str)
                for m in msgs
            )
        ):
            raise PipelineError(f"{ctx} ({vid}): messages gecersiz")
        mnt = row.get("max_new_tokens")
        if not _is_exact_int(mnt) or mnt < 1:
            raise PipelineError(f"{ctx} ({vid}): max_new_tokens gecersiz: {mnt!r}")
        missing = [k for k in _MATCH_PROMPT_FIELDS if k not in row]
        if missing:
            raise PipelineError(f"{ctx} ({vid}): istemde eksik alanlar {missing}")
        if not isinstance(row["context"], list) or not row["context"]:
            raise PipelineError(f"{ctx} ({vid}): context gecersiz")
        if row.get("experiment") != exp:
            raise PipelineError(f"{ctx} ({vid}): istem experiment={row.get('experiment')!r} != {exp!r}")
        if not _is_exact_int(row.get("round")) or row.get("round") != t:
            raise PipelineError(f"{ctx} ({vid}): istem round={row.get('round')!r} != {t}")
        if row.get("feedback_arm") != arm:
            raise PipelineError(f"{ctx} ({vid}): istem feedback_arm={row.get('feedback_arm')!r} != {arm!r}")
        prev_sha = row["prev_report_sha256"]
        valid_prev_sha = prev_sha is None or (isinstance(prev_sha, str) and bool(_SHA256_HEX_RE.match(prev_sha)))
        if not valid_prev_sha:
            raise PipelineError(f"{ctx} ({vid}): prev_report_sha256 gecersiz: {prev_sha!r}")
        if not seen_prev_sha:
            expected_prev_sha = prev_sha
            seen_prev_sha = True
        elif prev_sha != expected_prev_sha:
            raise PipelineError(
                f"{ctx} ({vid}): istem satirlari arasinda prev_report_sha256 farkli "
                f"({prev_sha!r} != {expected_prev_sha!r})"
            )
        by_vid[vid] = row
    return by_vid, prompts_sha, expected_prev_sha


def _verify_prev_report(
    arm: str,
    doc_prev_sha: str | None,
    prev_report_path: Path | None,
    source_path: Path,
    *,
    kind: str,
) -> str | None:
    if doc_prev_sha is None:
        if prev_report_path is not None:
            if kind == "bildirim":
                raise PipelineError(
                    f"{source_path}:1: bildirim onceki raporun bos oldugunu soyluyor, "
                    f"ama {arm} icin onceki rapor verildi: {prev_report_path}"
                )
            raise PipelineError(
                f"{source_path}:1: istem paketi onceki raporun bos oldugunu soyluyor "
                f"(prev_report_sha256=None), ama {arm} icin onceki rapor verildi: {prev_report_path}"
            )
        return None
    if prev_report_path is None:
        raise PipelineError(
            f"{source_path}:1: {arm} icin onceki rapor verilmedi ({kind} prev_report_sha256={doc_prev_sha})"
        )
    _, actual_sha = _read_bytes_and_sha(prev_report_path, f"{arm} onceki raporu")
    if doc_prev_sha != actual_sha:
        raise PipelineError(
            f"{source_path}:1: {arm} prev_report_sha256 uyusmuyor "
            f"({kind}={doc_prev_sha}, rapor={actual_sha})"
        )
    return doc_prev_sha


def _validate_common_output_fields(
    rec: Mapping[str, Any],
    prompt_row: Mapping[str, Any],
    ctx: str,
    vid: str,
    t: int,
    exp: str,
    *,
    max_tokens: int,
    require_length_eq_max: bool,
) -> None:
    prompt_tokens = rec["prompt_tokens"]
    if not _is_exact_int(prompt_tokens) or prompt_tokens < 1:
        raise PipelineError(f"{ctx} ({vid}): prompt_tokens={prompt_tokens!r} >= 1 tamsayi olmali")
    completion_tokens = rec["completion_tokens"]
    if not _is_exact_int(completion_tokens) or not (0 <= completion_tokens <= max_tokens):
        raise PipelineError(
            f"{ctx} ({vid}): completion_tokens={completion_tokens!r} gecersiz (0..{max_tokens})"
        )
    finish_reason = rec["finish_reason"]
    if not isinstance(finish_reason, str) or finish_reason not in VALID_FINISH_REASONS:
        raise PipelineError(
            f"{ctx} ({vid}): finish_reason={finish_reason!r} gecersiz "
            f"(beklenen: {sorted(VALID_FINISH_REASONS)})"
        )
    if require_length_eq_max and finish_reason == "length" and completion_tokens != max_tokens:
        raise PipelineError(
            f"{ctx} ({vid}): finish_reason='length' ama completion_tokens={completion_tokens} != "
            f"max_tokens={max_tokens}"
        )

    resp = rec["response"]
    if not isinstance(resp, str):
        raise PipelineError(f"{ctx} ({vid}): response str olmali, gelen={type(resp).__name__}")
    want_sha = prompt_sha256(prompt_row)
    if rec["prompt_sha256"] != want_sha:
        raise PipelineError(f"{ctx} ({vid}): prompt_sha256={rec['prompt_sha256']!r} != {want_sha!r}")
    if rec["experiment"] != exp:
        raise PipelineError(f"{ctx} ({vid}): experiment={rec['experiment']!r} != {exp!r}")
    rec_round = rec["round"]
    if not _is_exact_int(rec_round) or rec_round != t:
        raise PipelineError(f"{ctx} ({vid}): round={rec_round!r} != {t}")

    for key in _MATCH_PROMPT_FIELDS:
        got, want = rec[key], prompt_row[key]
        if not _same_json_value(got, want):
            raise PipelineError(f"{ctx} ({vid}): {key}={got!r} != istem {want!r}")


def _validate_h9_fields(
    rec: Mapping[str, Any],
    prompt_row: Mapping[str, Any],
    ctx: str,
    vid: str,
    t: int,
    exp: str,
) -> None:
    if rec["provider"] != PROVIDER:
        raise PipelineError(f"{ctx} ({vid}): provider={rec['provider']!r} != {PROVIDER!r}")
    temp = rec["temperature"]
    if not is_finite_real(temp) or not math.isclose(float(temp), TEMPERATURE, rel_tol=1e-9, abs_tol=1e-9):
        raise PipelineError(f"{ctx} ({vid}): temperature={temp!r} != {TEMPERATURE!r}")
    top_p = rec["top_p"]
    if not is_finite_real(top_p) or not math.isclose(float(top_p), TOP_P, rel_tol=1e-9, abs_tol=1e-9):
        raise PipelineError(f"{ctx} ({vid}): top_p={top_p!r} != {TOP_P!r}")
    seed = rec["seed"]
    if not _is_exact_int(seed) or seed != SEED:
        raise PipelineError(f"{ctx} ({vid}): seed={seed!r} != {SEED!r}")
    want_mt = prompt_row["max_new_tokens"]
    max_tokens = rec["max_tokens"]
    if not _is_exact_int(max_tokens) or max_tokens != want_mt:
        raise PipelineError(f"{ctx} ({vid}): max_tokens={max_tokens!r} != {want_mt!r}")

    _validate_common_output_fields(
        rec, prompt_row, ctx, vid, t, exp,
        max_tokens=max_tokens, require_length_eq_max=True,
    )

    batch_size = rec["batch_size"]
    if not _is_exact_int(batch_size) or batch_size < 1:
        raise PipelineError(f"{ctx} ({vid}): batch_size={batch_size!r} >= 1 tamsayi olmali")
    batch_wall_s = rec["batch_wall_s"]
    if not is_finite_real(batch_wall_s) or float(batch_wall_s) < 0.0:
        raise PipelineError(f"{ctx} ({vid}): batch_wall_s={batch_wall_s!r} >= 0 sonlu sayi olmali")


def _validate_astra_fields(
    rec: Mapping[str, Any],
    prompt_row: Mapping[str, Any],
    ctx: str,
    vid: str,
    t: int,
    exp: str,
) -> None:
    if rec["provider"] != ASTRA_PROVIDER:
        raise PipelineError(f"{ctx} ({vid}): provider={rec['provider']!r} != {ASTRA_PROVIDER!r}")
    if rec["route"] != ASTRA_ROUTE:
        raise PipelineError(f"{ctx} ({vid}): route={rec['route']!r} != {ASTRA_ROUTE!r}")
    if rec["served_provider"] != ASTRA_SERVED_PROVIDER:
        raise PipelineError(
            f"{ctx} ({vid}): served_provider={rec['served_provider']!r} != {ASTRA_SERVED_PROVIDER!r}"
        )
    for null_field in ("temperature", "top_p", "seed"):
        if rec[null_field] is not None:
            raise PipelineError(f"{ctx} ({vid}): {null_field}={rec[null_field]!r} != None")

    max_tokens = rec["max_tokens"]
    if not _is_exact_int(max_tokens) or max_tokens != ASTRA_MAX_TOKENS:
        raise PipelineError(f"{ctx} ({vid}): max_tokens={max_tokens!r} != {ASTRA_MAX_TOKENS!r}")
    max_comp = rec["max_completion_tokens"]
    if not _is_exact_int(max_comp) or max_comp != ASTRA_MAX_COMPLETION_TOKENS:
        raise PipelineError(
            f"{ctx} ({vid}): max_completion_tokens={max_comp!r} != {ASTRA_MAX_COMPLETION_TOKENS!r}"
        )
    if rec["reasoning_effort"] != ASTRA_REASONING_EFFORT:
        raise PipelineError(
            f"{ctx} ({vid}): reasoning_effort={rec['reasoning_effort']!r} != {ASTRA_REASONING_EFFORT!r}"
        )

    _validate_common_output_fields(
        rec, prompt_row, ctx, vid, t, exp,
        max_tokens=max_tokens, require_length_eq_max=False,
    )

    sf = rec["system_fingerprint"]
    if sf is not None and not isinstance(sf, str):
        raise PipelineError(f"{ctx} ({vid}): system_fingerprint str veya None olmali, gelen={type(sf).__name__}")
    rt = rec["reasoning_tokens"]
    if rt is not None and (not _is_exact_int(rt) or rt < 0):
        raise PipelineError(f"{ctx} ({vid}): reasoning_tokens={rt!r} >= 0 tamsayi veya None olmali")
    for req_str in ("request_id", "requested_at_utc"):
        val = rec[req_str]
        if not isinstance(val, str) or not val.strip():
            raise PipelineError(f"{ctx} ({vid}): {req_str} bos veya gecersiz: {val!r}")
    retries = rec["retries"]
    if not _is_exact_int(retries) or retries < 0:
        raise PipelineError(f"{ctx} ({vid}): retries={retries!r} >= 0 tamsayi olmali")
    wall_s = rec["wall_s"]
    if not is_finite_real(wall_s) or float(wall_s) < 0.0:
        raise PipelineError(f"{ctx} ({vid}): wall_s={wall_s!r} >= 0 sonlu sayi olmali")
    cost = rec["cost"]
    if cost is not None and (not is_finite_real(cost) or float(cost) < 0.0):
        raise PipelineError(f"{ctx} ({vid}): cost={cost!r} >= 0 sonlu sayi veya None olmali")


def _validate_output_row(
    rec: Mapping[str, Any],
    prompt_row: Mapping[str, Any],
    ctx: str,
    vid: str,
    t: int,
    exp: str,
    *,
    profile: str | R.K3Profile = R.DEFAULT_PROFILE,
) -> tuple[str, str, str]:
    spec = _get_output_profile(profile)
    missing_keys = sorted(spec.expected_keys - set(rec))
    if missing_keys:
        if len(missing_keys) == 1:
            raise PipelineError(f"{ctx} ({vid}): eksik alan {missing_keys[0]!r}")
        raise PipelineError(f"{ctx} ({vid}): eksik alanlar {missing_keys}")
    extra_keys = sorted(set(rec) - spec.expected_keys)
    if extra_keys:
        raise PipelineError(f"{ctx} ({vid}): fazla alanlar {extra_keys}")

    if rec["model"] != spec.model:
        raise PipelineError(f"{ctx} ({vid}): model={rec['model']!r} != {spec.model!r}")

    if spec.name == "h9":
        _validate_h9_fields(rec, prompt_row, ctx, vid, t, exp)
    else:
        _validate_astra_fields(rec, prompt_row, ctx, vid, t, exp)

    env: list[str] = []
    for field in spec.env_fields:
        val = rec[field]
        if not isinstance(val, str) or not val.strip():
            raise PipelineError(f"{ctx} ({vid}): {field} bos veya gecersiz: {val!r}")
        env.append(val)
    if spec.name == "h9" and env[1] != EXPECTED_VLLM:
        raise PipelineError(f"{ctx} ({vid}): vllm_version={env[1]!r} != {EXPECTED_VLLM!r}")
    return env[0], env[1], env[2]


def _check_arm_outputs(
    arm: str,
    t: int,
    prompts_dir: Path,
    outputs_dir: Path,
    prev_report_path: Path | None,
    *,
    profile: str | R.K3Profile = R.DEFAULT_PROFILE,
) -> tuple[dict[str, Any], tuple[Path, int, str, tuple[str, str, str]] | None]:
    spec = _get_output_profile(profile)
    exp = R.experiment_name(arm, t, profile=spec.name)
    prompts_path = prompts_dir / R.prompts_filename(arm, t, profile=spec.name)
    skipped_path = prompts_dir / f"{exp}.{SKIPPED_FILE}"
    outputs_path = outputs_dir / outputs_filename(arm, t, profile=spec.name)

    has_prompts = prompts_path.exists()
    has_skipped = skipped_path.exists()
    if has_prompts and has_skipped:
        raise PipelineError(f"{prompts_path}:1: hem istem paketi hem bos tur bildirimi var ({skipped_path})")
    if not has_prompts and not has_skipped:
        raise PipelineError(f"{prompts_path}:1: istem paketi de bos tur bildirimi de yok ({skipped_path})")

    if has_skipped:
        skipped_sha, doc_prev_sha = _load_skipped_notice(skipped_path, arm, t, exp, profile=spec.name)
        prev_report_sha = _verify_prev_report(
            arm, doc_prev_sha, prev_report_path, skipped_path, kind="bildirim"
        )
        if outputs_path.exists():
            raise PipelineError(f"{outputs_path}:1: bos tur kolunda cikti dosyasi olmamali ({exp})")
        return {
            "status": "skipped_empty_round",
            "experiment": exp,
            "n": 0,
            "finish_length": 0,
            "finish_reason_counts": {"length": 0, "stop": 0},
            "finish_length_vuln_ids": [],
            "empty_response": 0,
            "empty_response_vuln_ids": [],
            "prev_report_sha256": prev_report_sha,
            "skipped_sha256": skipped_sha,
        }, None

    by_vid, prompts_sha, doc_prev_sha = _load_prompt_rows(prompts_path, arm, t, exp)
    prev_report_sha = _verify_prev_report(
        arm, doc_prev_sha, prev_report_path, prompts_path, kind="istem"
    )
    parsed, outputs_sha = _read_jsonl_rows(outputs_path, "cikti")

    seen_keys: set[tuple[str, int]] = set()
    vid_first_line: dict[str, int] = {}
    records: list[tuple[int, str, dict[str, Any]]] = []
    for lineno, rec in parsed:
        ctx = f"{outputs_path}:{lineno}"
        vid = rec.get("vuln_id")
        if not isinstance(vid, str) or not vid:
            raise PipelineError(f"{ctx}: gecersiz veya eksik vuln_id: {vid!r}")
        sample_idx = rec.get("sample_idx")
        if not _is_exact_int(sample_idx) or sample_idx != 0:
            raise PipelineError(f"{ctx} ({vid}): sample_idx={sample_idx!r} != 0")
        key = (vid, sample_idx)
        if key in seen_keys:
            raise PipelineError(f"{ctx} ({vid}): yinelenen (vuln_id, sample_idx) kaydi: {key!r}")
        seen_keys.add(key)
        vid_first_line.setdefault(vid, lineno)
        records.append((lineno, vid, rec))

    missing = sorted(set(by_vid) - set(vid_first_line))
    extra = sorted(set(vid_first_line) - set(by_vid))
    if missing or extra:
        ref_line = vid_first_line[extra[0]] if extra else 1
        ref_vid = extra[0] if extra else missing[0]
        raise PipelineError(
            f"{outputs_path}:{ref_line} ({ref_vid}): vuln_id kumeleri uyusmuyor "
            f"(eksik={missing}, fazla={extra})"
        )

    arm_env: tuple[str, str, str] | None = None
    first_meta: tuple[int, str] | None = None
    length_vids: list[str] = []
    empty_vids: list[str] = []
    stop_count = 0
    for lineno, vid, rec in records:
        ctx = f"{outputs_path}:{lineno}"
        row_env = _validate_output_row(rec, by_vid[vid], ctx, vid, t, exp, profile=spec.name)
        if arm_env is None:
            arm_env = row_env
            first_meta = (lineno, vid)
        else:
            for field, got, want in zip(spec.env_fields, row_env, arm_env):
                if got != want:
                    raise PipelineError(f"{ctx} ({vid}): kol ici {field} uyusmuyor ({got!r} != {want!r})")
        if rec["finish_reason"] == "length":
            length_vids.append(vid)
        else:
            stop_count += 1
        if not rec["response"].strip():
            empty_vids.append(vid)

    if arm_env is None or first_meta is None:
        raise PipelineError(f"{outputs_path}:1: cikti kaydi bulunamadi ({exp})")
    length_vids.sort()
    empty_vids.sort()

    n = len(by_vid)
    summary: dict[str, Any] = {
        "status": "ok",
        "experiment": exp,
        "n": n,
        "finish_length": len(length_vids),
        "finish_reason_counts": {"length": len(length_vids), "stop": stop_count},
        "finish_length_vuln_ids": length_vids,
        "empty_response": len(empty_vids),
        "empty_response_vuln_ids": empty_vids,
        "model": spec.model,
        **dict(zip(spec.env_fields, arm_env)),
        "prev_report_sha256": prev_report_sha,
        "prompts_sha256": prompts_sha,
        "outputs_sha256": outputs_sha,
    }
    return summary, (outputs_path, first_meta[0], first_meta[1], arm_env)


def _check_prev_summary(
    path: Path,
    odir: Path,
    round_env: Mapping[str, str] | None,
    arm_summaries: Mapping[str, Mapping[str, Any]],
    t: int,
    *,
    profile: str | R.K3Profile = R.DEFAULT_PROFILE,
) -> tuple[str, bool]:
    spec = _get_output_profile(profile)
    prev_t = t - 1
    raw_bytes, prev_sha = _read_bytes_and_sha(path, "onceki ozet")
    text = _decode_utf8(raw_bytes, path, "onceki ozet")
    doc = _loads_strict_json(text, f"{path}:1")
    if not isinstance(doc, dict):
        raise PipelineError(f"{path}:1: onceki ozet JSON nesnesi (dict) bekleniyor")
    prev_round = doc.get("round")
    if not _is_exact_int(prev_round) or prev_round != prev_t:
        raise PipelineError(f"{path}:1: onceki ozet round={prev_round!r} != {prev_t}")
    if "env" not in doc:
        raise PipelineError(f"{path}:1: onceki ozette 'env' alani eksik")
    prev_env = doc["env"]
    if prev_env is not None:
        if not isinstance(prev_env, dict) or set(prev_env) != set(spec.summary_env_keys):
            raise PipelineError(f"{path}:1: onceki ozet 'env' alani gecersiz: {prev_env!r}")
        for key in spec.summary_env_keys:
            val = prev_env.get(key)
            if not isinstance(val, str) or not val.strip():
                raise PipelineError(f"{path}:1: onceki ozet env.{key} bos veya gecersiz: {val!r}")
    prev_arms = doc.get("arms")
    if not isinstance(prev_arms, Mapping) or set(prev_arms) != set(ARMS):
        raise PipelineError(f"{path}:1: onceki ozette 'arms' alani eksik veya gecersiz")
    has_produced_arm = False
    for arm in ARMS:
        arm_info = prev_arms[arm]
        if not isinstance(arm_info, Mapping):
            raise PipelineError(f"{path}:1: onceki ozet arms.{arm} JSON nesnesi (dict) bekleniyor")
        want_prev_exp = R.experiment_name(arm, prev_t, profile=spec.name)
        if arm_info.get("experiment") != want_prev_exp:
            raise PipelineError(
                f"{path}:1: onceki ozet arms.{arm}.experiment={arm_info.get('experiment')!r} != {want_prev_exp!r}"
            )
        arm_status = arm_info.get("status")
        if arm_status == "skipped_empty_round":
            if arm_summaries[arm]["prev_report_sha256"] is not None:
                raise PipelineError(
                    f"{path}:1: Tur {prev_t} ozeti {arm} kolunun bos oldugunu soyluyor, "
                    f"ancak Tur {t} prev_report_sha256 bos degil"
                )
            continue
        if arm_status != "ok":
            raise PipelineError(f"{path}:1: onceki ozet arms.{arm}.status gecersiz: {arm_status!r}")
        has_produced_arm = True
        if arm_summaries[arm]["prev_report_sha256"] is None:
            raise PipelineError(
                f"{path}:1: Tur {prev_t} ozetinde {arm} kolu uretilmis (status='ok'), "
                f"ancak Tur {t} prev_report_sha256 null"
            )
        want_out_sha = arm_info.get("outputs_sha256")
        if not isinstance(want_out_sha, str) or not _SHA256_HEX_RE.match(want_out_sha):
            raise PipelineError(f"{path}:1: onceki ozet arms.{arm}.outputs_sha256 gecersiz: {want_out_sha!r}")
        r_prev_out_path = odir / outputs_filename(arm, prev_t, profile=spec.name)
        _, got_out_sha = _read_bytes_and_sha(r_prev_out_path, f"onceki tur ({want_prev_exp}) cikti")
        if got_out_sha != want_out_sha:
            raise PipelineError(
                f"{r_prev_out_path}:1: {want_prev_exp} cikti SHA-256 onceki ozetle uyusmuyor "
                f"(dosya={got_out_sha}, ozet={want_out_sha})"
            )
        # Not: Tur t prev_reports[kol] (onceki tur patches.tsv) onceki tur check-outputs
        # asamasindan sonra uretildigi icin onceki tur ozetinde kayitli degildir; bu nedenle
        # prev_summary ile Tur t prev_reports[kol] arasinda ek bir bag yoktur.
    if has_produced_arm and prev_env is None:
        raise PipelineError(f"{path}:1: onceki ozette uretilmis kol var ama env null")
    if round_env is None:
        return prev_sha, False
    if prev_env is None:
        raise PipelineError(
            f"{path}:1: Tur {prev_t} ozetinde env null ama Tur {t} uretildi "
            f"(Tur {prev_t} ve Tur {t} ayni kurulumda uretilmeli)"
        )
    for key in spec.summary_env_keys:
        if prev_env[key] != round_env[key]:
            raise PipelineError(
                f"{path}:1: Tur {prev_t} ve Tur {t} ayni kurulumda uretilmeli "
                f"({key}: Tur {prev_t}={prev_env[key]!r}, Tur {t}={round_env[key]!r})"
            )
    return prev_sha, True


def _normalize_prev_reports(prev_reports: Mapping[str, str | Path | None]) -> dict[str, Path | None]:
    if not isinstance(prev_reports, Mapping) or set(prev_reports) != set(ARMS):
        got_keys = sorted(prev_reports) if isinstance(prev_reports, Mapping) else type(prev_reports).__name__
        raise PipelineError(f"prev_reports anahtarlari tam olarak {list(ARMS)} olmali: {got_keys!r}")
    norm: dict[str, Path | None] = {}
    for arm in ARMS:
        rp = prev_reports[arm]
        if rp is None:
            norm[arm] = None
        elif isinstance(rp, Path):
            norm[arm] = rp
        elif isinstance(rp, str):
            if not rp.strip():
                raise PipelineError(f"{arm} icin gecersiz onceki rapor yolu: {rp!r}")
            norm[arm] = Path(rp)
        else:
            raise PipelineError(f"{arm} icin gecersiz onceki rapor yolu: {rp!r}")
    return norm


def check_outputs(
    t: int,
    prompts_dir: str | Path,
    outputs_dir: str | Path,
    *,
    prev_reports: Mapping[str, str | Path | None],
    prev_summary: str | Path | None = None,
    profile: str | R.K3Profile = R.DEFAULT_PROFILE,
) -> dict[str, Any]:
    """Tur t (`2` ya da `3`) için iki kolun çıktı dosyalarını istem paketleriyle denetler."""
    spec = _get_output_profile(profile)
    if not _is_exact_int(t) or t not in REPAIR_ROUNDS:
        raise PipelineError(f"gecersiz tur: {t!r} (2 ya da 3 olmali)")
    if prev_summary is not None and t != 3:
        raise PipelineError(f"{prev_summary}:1: --prev-summary yalniz Tur 3 ile verilebilir (tur={t})")
    if t == 3 and prev_summary is None:
        raise PipelineError("Tur 3 icin --prev-summary zorunlu: Tur 2 ve Tur 3 kurulum esitligi denetlenmeli")
    if prev_summary is not None and (
        not isinstance(prev_summary, (str, Path)) or (isinstance(prev_summary, str) and not prev_summary.strip())
    ):
        raise PipelineError(f"gecersiz --prev-summary yolu: {prev_summary!r}")
    norm_reports = _normalize_prev_reports(prev_reports)
    pdir = Path(prompts_dir)
    odir = Path(outputs_dir)
    if not pdir.is_dir():
        raise PipelineError(f"{pdir}:1: istem dizini bulunamadi")
    if not odir.is_dir():
        raise PipelineError(f"{odir}:1: cikti dizini bulunamadi")

    arm_summaries: dict[str, dict[str, Any]] = {}
    active_envs: list[tuple[str, tuple[Path, int, str, tuple[str, str, str]]]] = []
    for arm in ARMS:
        summary, env_info = _check_arm_outputs(
            arm, t, pdir, odir, norm_reports[arm], profile=spec.name
        )
        arm_summaries[arm] = summary
        if env_info is not None:
            active_envs.append((arm, env_info))

    if len(active_envs) == 2:
        arm0, (_, _, _, env0) = active_envs[0]
        arm1, (out1, line1, vid1, env1) = active_envs[1]
        for field, v0, v1 in zip(spec.env_fields, env0, env1):
            if v0 != v1:
                raise PipelineError(
                    f"{out1}:{line1} ({vid1}): kollar arasi {field} uyusmuyor ({arm0}={v0!r}, {arm1}={v1!r})"
                )

    round_env: dict[str, str] | None = None
    if active_envs:
        _, (_, _, _, env0) = active_envs[0]
        round_env = {"model": spec.model, **dict(zip(spec.env_fields, env0))}

    result: dict[str, Any] = {
        "round": t,
        "env": round_env,
        "env_cross_checked": len(active_envs) == 2,
        "arms": arm_summaries,
    }
    if prev_summary is not None:
        prev_sha, env_checked = _check_prev_summary(
            Path(prev_summary), odir, round_env, arm_summaries, t, profile=spec.name
        )
        result["prev_summary_sha256"] = prev_sha
        result["prev_summary_env_checked"] = env_checked
        if not env_checked:
            result["prev_summary_note"] = "bu turun env alani null (iki kol da bos); env karsilastirmasi yapilmadi"
    return result


def format_summary_lines(summary: Mapping[str, Any]) -> list[str]:
    """`check_outputs` sonucunu kol ve ortam denetim satırlarıyla CLI metnine biçimlendirir."""
    lines: list[str] = []
    arms = summary["arms"]
    for arm in ARMS:
        info = arms[arm]
        exp = info["experiment"]
        if info["status"] == "skipped_empty_round":
            lines.append(f"OK {exp}: bos tur, cikti beklenmez")
            continue
        n = info["n"]
        fl = info["finish_length"]
        er = info["empty_response"]
        lines.append(f"OK {exp}: yazilan {n}/{n}, finish_reason=length {fl}/{n}, bos yanit {er}/{n}")

    env_parts = [f"env_cross_checked={summary['env_cross_checked']}"]
    if "prev_summary_env_checked" in summary:
        env_parts.append(f"prev_summary_env_checked={summary['prev_summary_env_checked']}")
    lines.append(f"OK env: {', '.join(env_parts)}")
    if summary.get("env") is None:
        note = summary.get("prev_summary_note") or (
            "bu turun env alani null (iki kol da bos); env karsilastirmasi yapilmadi"
        )
        lines.append(f"OK env_note: {note}")
    return lines


def write_summary(summary: Mapping[str, Any], out_path: str | Path) -> Path:
    """Denetim özetini atomik UTF-8 JSON (`sort_keys`, `ensure_ascii=False`, `\\n`) olarak yazar."""
    path = Path(out_path)
    payload = (json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    PL._write_atomic(path, payload)
    return path
