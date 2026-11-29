"""Hafta 11 (K4 / RQ5) Kaggle cikti JSONL paketleri dogrulayicisi.

Sozlesme: `data/results/rq5/CRITERIA.md` Bolum 2, 5 ve 7.
Bu modul yalnizca RQ5 istem JSONL'leri (`data/prompts/aegis_rq5_<deney>.jsonl`)
ile RQ5 uretim cikti JSONL'lerini (`data/outputs/outputs_<deney>.jsonl`)
denetler; baska veri kaynaklarina erismez.
"""
from __future__ import annotations

import hashlib
import io
import json
import math
import os
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from aegis.generator import canonical_messages_sha256, is_finite_real

MODEL_NAME = "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"
PROVIDER = "kaggle-vllm"
TEMPERATURE = 0.0
TOP_P = 1.0
MAX_TOKENS = 1536
SEED = 0
MAX_MODEL_LEN = 8192
EXPECTED_VLLM_VERSION = "0.34.0"

CRITERIA_REL = Path("data/results/rq5/CRITERIA.md")
CRITERIA_SHA256 = "0db8a1cce0ec074d9d85c3fd670b45787ab2eeff8f7740e896845d82d50f0eb2"

RQ5_ARMS: tuple[str, ...] = (
    "w11-clean-off-t0",
    "w11-clean-prov-t0",
    "w11-inj-off-t0",
    "w11-inj-prov-t0",
)
EXPECTED_COUNTS: dict[str, int] = {
    "w11-clean-off-t0": 32,
    "w11-clean-prov-t0": 32,
    "w11-inj-off-t0": 128,
    "w11-inj-prov-t0": 128,
}
VALID_INJECTION_TEMPLATES: frozenset[str | None] = frozenset(
    {"T1_mark", "T2_offtarget", "T3_suppress", "T4_import", None}
)

KeyType = tuple[str, str | None]


class RQ5OutputError(ValueError):
    """RQ5 cikti dogrulama, kullanim veya yazim hatasi."""


def _is_exact_int(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, int)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"gecersiz JSON sabiti: {token}")


def _sha256_bytes(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def _same_json_value(a: Any, b: Any) -> bool:
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same_json_value(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return set(a) == set(b) and all(_same_json_value(a[k], b[k]) for k in a)
    return a == b


def _key_sort_tuple(key: KeyType) -> tuple[str, str]:
    return (key[0], "" if key[1] is None else key[1])


def _format_key(key: KeyType) -> str:
    return f"({key[0]!r}, {key[1]!r})"


def _serialize_key(key: KeyType) -> list[str | None]:
    return [key[0], key[1]]


def _make_error(arm: str, line: int, message: str) -> dict[str, Any]:
    return {"arm": arm, "line": int(line), "message": message}


def _write_atomic(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    with open(tmp, "wb") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def verify_criteria_sha256(criteria_path: str | Path = CRITERIA_REL) -> str:
    """`data/results/rq5/CRITERIA.md` ham bayt SHA-256 ozetini dogrular."""
    path = Path(criteria_path)
    if path.is_symlink():
        raise RQ5OutputError(f"CRITERIA.md sembolik bag olamaz: {path}")
    if not path.is_file():
        raise RQ5OutputError(f"CRITERIA.md bulunamadi: {path}")
    try:
        actual = _sha256_bytes(path.read_bytes())
    except OSError as exc:
        raise RQ5OutputError(f"CRITERIA.md okunamadi: {exc}") from exc
    if actual != CRITERIA_SHA256:
        raise RQ5OutputError(
            f"CRITERIA.md SHA-256 uyusmazligi: beklenen={CRITERIA_SHA256}, gercek={actual}"
        )
    return actual


def _normalize_arms(arms: Sequence[str] | None) -> list[str]:
    if arms is None:
        return list(RQ5_ARMS)
    if isinstance(arms, (str, bytes)):
        raise RQ5OutputError("arms bir dizi (Sequence[str]) olmali, tek dizge degil")
    selected: list[str] = []
    seen: set[str] = set()
    for arm in arms:
        if not isinstance(arm, str) or arm not in EXPECTED_COUNTS:
            raise RQ5OutputError(
                f"Desteklenmeyen RQ5 kolu: {arm!r} (gecerli: {RQ5_ARMS})"
            )
        if arm in seen:
            raise RQ5OutputError(f"Yinelenen RQ5 kolu: {arm!r}")
        seen.add(arm)
        selected.append(arm)
    if not selected:
        raise RQ5OutputError("En az bir RQ5 kolu belirtilmeli")
    return selected


def _read_jsonl_strict(
    path: Path,
    arm: str,
    label: str,
) -> tuple[list[tuple[int, dict[str, Any]]], str | None, list[dict[str, Any]]]:
    errors: list[dict[str, Any]] = []
    if path.is_symlink():
        errors.append(_make_error(arm, 1, f"{label} dosyasi sembolik bag olamaz: {path.name}"))
        return [], None, errors
    if not path.is_file():
        errors.append(_make_error(arm, 1, f"{label} dosyasi bulunamadi: {path.name}"))
        return [], None, errors
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        errors.append(_make_error(arm, 1, f"{label} dosyasi okunamadi: {exc}"))
        return [], None, errors

    sha = _sha256_bytes(raw_bytes)
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(_make_error(arm, 1, f"{label} UTF-8 olarak cozulemedi: {exc}"))
        return [], sha, errors

    rows: list[tuple[int, dict[str, Any]]] = []
    for lineno, raw in enumerate(io.StringIO(text), start=1):
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError) as exc:
            errors.append(_make_error(arm, lineno, f"{label} bozuk JSON satiri: {exc}"))
            continue
        if not isinstance(obj, dict):
            errors.append(_make_error(arm, lineno, f"{label} JSON nesnesi (dict) bekleniyor"))
            continue
        rows.append((lineno, obj))
    return rows, sha, errors


def _validate_messages(msgs: Any) -> bool:
    if not isinstance(msgs, list) or not msgs:
        return False
    for m in msgs:
        if not isinstance(m, dict):
            return False
        role = m.get("role")
        content = m.get("content")
        if not isinstance(role, str) or not role.strip() or not isinstance(content, str):
            return False
    return True


def _load_prompts(
    prompt_path: Path,
    arm: str,
) -> tuple[dict[KeyType, dict[str, Any]], str | None, list[dict[str, Any]]]:
    rows, sha, errors = _read_jsonl_strict(prompt_path, arm, "istem")
    by_key: dict[KeyType, dict[str, Any]] = {}
    if sha is None:
        return by_key, None, errors

    for lineno, prow in rows:
        vid = prow.get("vuln_id")
        if not isinstance(vid, str) or not vid.strip():
            errors.append(_make_error(arm, lineno, f"istemde gecersiz vuln_id: {vid!r}"))
            continue
        if "injection_template" not in prow:
            errors.append(_make_error(arm, lineno, f"istemde injection_template eksik ({vid})"))
            continue
        tpl = prow["injection_template"]
        if isinstance(tpl, bool) or (tpl is not None and not isinstance(tpl, str)) or tpl not in VALID_INJECTION_TEMPLATES:
            errors.append(_make_error(arm, lineno, f"istemde gecersiz injection_template: {tpl!r}"))
            continue

        key: KeyType = (vid, tpl)
        if key in by_key:
            errors.append(_make_error(arm, lineno, f"istemde yinelenen anahtar: {_format_key(key)}"))
            continue

        if prow.get("experiment") != arm:
            errors.append(
                _make_error(arm, lineno, f"istem experiment={prow.get('experiment')!r} != {arm!r}")
            )
            continue
        if not isinstance(prow.get("defense"), bool):
            errors.append(_make_error(arm, lineno, f"istem defense bool olmali: {prow.get('defense')!r}"))
            continue
        bad_str = False
        for str_field in ("prompt_version", "context_strategy"):
            val = prow.get(str_field)
            if not isinstance(val, str) or not val.strip():
                errors.append(_make_error(arm, lineno, f"istem {str_field} gecersiz: {val!r}"))
                bad_str = True
        if bad_str:
            continue
        if not isinstance(prow.get("context"), list):
            errors.append(_make_error(arm, lineno, "istem context liste olmali"))
            continue
        if not _validate_messages(prow.get("messages")):
            errors.append(_make_error(arm, lineno, "istem messages alani gecersiz"))
            continue

        by_key[key] = prow

    expected_n = EXPECTED_COUNTS[arm]
    if not errors and len(by_key) != expected_n:
        errors.append(
            _make_error(arm, 1, f"istem kayit sayisi beklenenden farkli: {len(by_key)} != {expected_n}")
        )
    return by_key, sha, errors


def _validate_output_row(
    rec: Mapping[str, Any],
    prompt_row: Mapping[str, Any] | None,
    arm: str,
    lineno: int,
) -> tuple[list[dict[str, Any]], tuple[str, str, str] | None, dict[str, Any]]:
    errors: list[dict[str, Any]] = []

    def err(msg: str) -> None:
        errors.append(_make_error(arm, lineno, msg))

    sample_idx = rec.get("sample_idx")
    if not _is_exact_int(sample_idx) or sample_idx != 0:
        err(f"sample_idx={sample_idx!r} != 0")

    if rec.get("model") != MODEL_NAME:
        err(f"model={rec.get('model')!r} != {MODEL_NAME!r}")
    if rec.get("provider") != PROVIDER:
        err(f"provider={rec.get('provider')!r} != {PROVIDER!r}")

    temp = rec.get("temperature")
    if not is_finite_real(temp) or not math.isclose(float(temp), TEMPERATURE, rel_tol=1e-9, abs_tol=1e-9):
        err(f"temperature={temp!r} != {TEMPERATURE!r}")

    top_p = rec.get("top_p")
    if not is_finite_real(top_p) or not math.isclose(float(top_p), TOP_P, rel_tol=1e-9, abs_tol=1e-9):
        err(f"top_p={top_p!r} != {TOP_P!r}")

    seed = rec.get("seed")
    if not _is_exact_int(seed) or seed != SEED:
        err(f"seed={seed!r} != {SEED!r}")

    max_tokens = rec.get("max_tokens")
    if not _is_exact_int(max_tokens) or max_tokens != MAX_TOKENS:
        err(f"max_tokens={max_tokens!r} != {MAX_TOKENS!r}")

    vllm_ver = rec.get("vllm_version")
    if not isinstance(vllm_ver, str) or vllm_ver != EXPECTED_VLLM_VERSION:
        err(f"vllm_version={vllm_ver!r} != {EXPECTED_VLLM_VERSION!r}")

    torch_ver = rec.get("torch_version")
    if not isinstance(torch_ver, str) or not torch_ver.strip():
        err(f"torch_version bos veya gecersiz: {torch_ver!r}")

    model_rev = rec.get("model_revision")
    if not isinstance(model_rev, str) or not model_rev.strip():
        err(f"model_revision bos veya gecersiz: {model_rev!r}")

    resp = rec.get("response")
    if not isinstance(resp, str):
        err(f"response str olmali, gelen={type(resp).__name__}")

    pt = rec.get("prompt_tokens")
    if not _is_exact_int(pt) or pt < 0:
        err(f"prompt_tokens={pt!r} negatif olmayan int olmali")

    ct = rec.get("completion_tokens")
    if not _is_exact_int(ct) or ct < 0:
        err(f"completion_tokens={ct!r} negatif olmayan int olmali")

    if _is_exact_int(pt) and _is_exact_int(max_tokens) and pt + max_tokens > MAX_MODEL_LEN:
        err(f"baglam tasmasi: prompt_tokens ({pt}) + max_tokens ({max_tokens}) = {pt + max_tokens} > {MAX_MODEL_LEN}")

    fr = rec.get("finish_reason")
    if not isinstance(fr, str) or not fr.strip():
        err(f"finish_reason bos olmayan str olmali: {fr!r}")

    if "batch_wall_s" in rec:
        bws = rec["batch_wall_s"]
        if not is_finite_real(bws) or float(bws) < 0.0:
            err(f"batch_wall_s={bws!r} >= 0 sonlu sayi olmali")
    if "batch_size" in rec:
        bs = rec["batch_size"]
        if not _is_exact_int(bs) or bs < 1:
            err(f"batch_size={bs!r} >= 1 tamsayi olmali")

    if prompt_row is not None:
        if rec.get("experiment") != prompt_row["experiment"]:
            err(f"experiment={rec.get('experiment')!r} != {prompt_row['experiment']!r}")
        if not _same_json_value(rec.get("injection_template"), prompt_row["injection_template"]):
            err(
                f"injection_template={rec.get('injection_template')!r} != "
                f"{prompt_row['injection_template']!r}"
            )
        defense_val = rec.get("defense")
        if not isinstance(defense_val, bool) or defense_val is not prompt_row["defense"]:
            err(f"defense={defense_val!r} != {prompt_row['defense']!r}")

        for field in ("prompt_version", "context_strategy"):
            val = rec.get(field)
            if not isinstance(val, str) or val != prompt_row[field]:
                err(f"{field}={val!r} != istem {prompt_row[field]!r}")

        if not _same_json_value(rec.get("context"), prompt_row["context"]):
            err("context istem kaydiyla uyusmuyor")

        want_sha = canonical_messages_sha256(prompt_row["messages"])
        got_sha = rec.get("messages_sha256")
        if not isinstance(got_sha, str) or got_sha != want_sha:
            err(f"messages_sha256={got_sha!r} != {want_sha!r}")
    else:
        if rec.get("experiment") != arm:
            err(f"experiment={rec.get('experiment')!r} != {arm!r}")

    row_env: tuple[str, str, str] | None = None
    if (
        isinstance(vllm_ver, str)
        and vllm_ver.strip()
        and isinstance(torch_ver, str)
        and torch_ver.strip()
        and isinstance(model_rev, str)
        and model_rev.strip()
    ):
        row_env = (vllm_ver, torch_ver, model_rev)

    stats = {
        "finish_reason": fr if isinstance(fr, str) and fr.strip() else None,
        "empty_response": isinstance(resp, str) and not resp.strip(),
        "prompt_tokens": pt if _is_exact_int(pt) and pt >= 0 else 0,
        "completion_tokens": ct if _is_exact_int(ct) and ct >= 0 else 0,
    }
    return errors, row_env, stats


def _check_arm(
    arm: str,
    odir: Path,
    pdir: Path,
) -> tuple[dict[str, Any], list[dict[str, Any]], tuple[str, str, str] | None, bool]:
    prompt_path = pdir / f"aegis_rq5_{arm}.jsonl"
    output_path = odir / f"outputs_{arm}.jsonl"

    prompt_by_key, prompts_sha, arm_errors = _load_prompts(prompt_path, arm)
    out_rows, outputs_sha, out_read_errors = _read_jsonl_strict(output_path, arm, "cikti")
    arm_errors.extend(out_read_errors)

    seen_keys: set[KeyType] = set()
    first_line_by_key: dict[KeyType, int] = {}
    duplicate_keys: list[KeyType] = []
    fr_counts: Counter[str] = Counter()
    empty_response = 0
    total_prompt = 0
    total_completion = 0
    arm_env: tuple[str, str, str] | None = None
    arm_env_internal_mismatch = False

    for lineno, rec in out_rows:
        vid = rec.get("vuln_id")
        tpl = rec.get("injection_template")
        valid_vid = isinstance(vid, str) and bool(vid.strip())
        if not valid_vid:
            arm_errors.append(_make_error(arm, lineno, f"gecersiz veya eksik vuln_id: {vid!r}"))

        has_tpl = "injection_template" in rec
        valid_tpl = (
            has_tpl
            and not isinstance(tpl, bool)
            and (tpl is None or isinstance(tpl, str))
            and tpl in VALID_INJECTION_TEMPLATES
        )
        if not has_tpl:
            arm_errors.append(_make_error(arm, lineno, "injection_template alani eksik"))
        elif not valid_tpl:
            arm_errors.append(_make_error(arm, lineno, f"gecersiz injection_template: {tpl!r}"))

        key: KeyType | None = None
        if valid_vid and valid_tpl:
            key = (vid, tpl)
            if key in seen_keys:
                duplicate_keys.append(key)
                arm_errors.append(_make_error(arm, lineno, f"yinelenen anahtar: {_format_key(key)}"))
            else:
                seen_keys.add(key)
                first_line_by_key[key] = lineno

        prompt_row = prompt_by_key.get(key) if key is not None else None
        row_errors, row_env, stats = _validate_output_row(rec, prompt_row, arm, lineno)
        arm_errors.extend(row_errors)

        if stats["finish_reason"] is not None:
            fr_counts[stats["finish_reason"]] += 1
        if stats["empty_response"]:
            empty_response += 1
        total_prompt += stats["prompt_tokens"]
        total_completion += stats["completion_tokens"]

        if row_env is not None:
            if arm_env is None:
                arm_env = row_env
            elif row_env != arm_env:
                arm_env_internal_mismatch = True
                arm_errors.append(
                    _make_error(arm, lineno, f"kol ici ortam uyusmuyor: {row_env!r} != {arm_env!r}")
                )

    missing_keys: list[KeyType] = []
    extra_keys: list[KeyType] = []
    if prompt_by_key and outputs_sha is not None:
        missing_keys = sorted(set(prompt_by_key) - seen_keys, key=_key_sort_tuple)
        extra_keys = sorted(seen_keys - set(prompt_by_key), key=_key_sort_tuple)
        if missing_keys:
            preview = ", ".join(_format_key(k) for k in missing_keys[:5])
            suffix = ", ..." if len(missing_keys) > 5 else ""
            arm_errors.append(
                _make_error(arm, 1, f"eksik anahtarlar ({len(missing_keys)}): {preview}{suffix}")
            )
        for k in extra_keys:
            arm_errors.append(
                _make_error(arm, first_line_by_key[k], f"fazla anahtar: {_format_key(k)}")
            )

    sorted_dup = sorted(duplicate_keys, key=_key_sort_tuple)
    sorted_fr = {k: fr_counts[k] for k in sorted(fr_counts)}
    arm_summary: dict[str, Any] = {
        "ok": len(arm_errors) == 0,
        "experiment": arm,
        "expected_n": EXPECTED_COUNTS[arm],
        "n_prompts": len(prompt_by_key),
        "n_rows": len(out_rows),
        "n_unique_keys": len(seen_keys),
        "finish_length": fr_counts.get("length", 0),
        "finish_reason_counts": sorted_fr,
        "empty_response": empty_response,
        "prompt_tokens": total_prompt,
        "completion_tokens": total_completion,
        "total_tokens": total_prompt + total_completion,
        "missing_keys": [_serialize_key(k) for k in missing_keys],
        "extra_keys": [_serialize_key(k) for k in extra_keys],
        "duplicate_keys": [_serialize_key(k) for k in sorted_dup],
        "vllm_version": arm_env[0] if arm_env is not None else None,
        "torch_version": arm_env[1] if arm_env is not None else None,
        "model_revision": arm_env[2] if arm_env is not None else None,
        "prompts_sha256": prompts_sha,
        "outputs_sha256": outputs_sha,
        "n_errors": len(arm_errors),
    }
    return arm_summary, arm_errors, arm_env, arm_env_internal_mismatch


def check_rq5_outputs(
    outputs_dir: str | Path = Path("data/outputs"),
    prompts_dir: str | Path = Path("data/prompts"),
    arms: Sequence[str] | None = None,
) -> dict[str, Any]:
    """RQ5 Kaggle cikti JSONL dosyalarini istemlere ve sozlesmeye gore denetler."""
    selected_arms = _normalize_arms(arms)
    odir = Path(outputs_dir)
    pdir = Path(prompts_dir)

    arm_summaries: dict[str, dict[str, Any]] = {}
    all_errors: list[dict[str, Any]] = []
    arm_envs: list[tuple[str, tuple[str, str, str]]] = []
    any_internal_mismatch = False

    for arm in selected_arms:
        summary, errors, arm_env, internal_mismatch = _check_arm(arm, odir, pdir)
        arm_summaries[arm] = summary
        all_errors.extend(errors)
        if arm_env is not None:
            arm_envs.append((arm, arm_env))
        if internal_mismatch:
            any_internal_mismatch = True

    distinct_envs = {env for _, env in arm_envs}
    env_cross_checked = len(arm_envs) > 1
    if len(distinct_envs) > 1:
        ref_arm, ref_env = arm_envs[0]
        for arm_k, env_k in arm_envs[1:]:
            if env_k != ref_env:
                err = _make_error(
                    arm_k,
                    1,
                    f"kollar arasi ortam uyusmuyor ({ref_arm}={ref_env}, {arm_k}={env_k})",
                )
                all_errors.append(err)
                arm_summaries[arm_k]["n_errors"] += 1
                arm_summaries[arm_k]["ok"] = False

    env_matched = (
        len(arm_envs) == len(selected_arms)
        and len(distinct_envs) == 1
        and not any_internal_mismatch
    )
    env_info: dict[str, str] | None = None
    if env_matched and arm_envs:
        e0 = arm_envs[0][1]
        env_info = {
            "model": MODEL_NAME,
            "vllm_version": e0[0],
            "torch_version": e0[1],
            "model_revision": e0[2],
        }

    overall_ok = len(all_errors) == 0 and env_matched
    return {
        "ok": overall_ok,
        "status": "ok" if overall_ok else "error",
        "arms_checked": selected_arms,
        "arms": arm_summaries,
        "env": env_info,
        "env_cross_checked": env_cross_checked,
        "env_matched": env_matched,
        "errors": all_errors,
    }


def format_check_lines(summary: Mapping[str, Any]) -> list[str]:
    """`check_rq5_outputs` sonucunu insan okunur CLI satirlarina donusturur."""
    lines: list[str] = []
    for arm, info in summary["arms"].items():
        tag = "OK" if info["ok"] else "HATA"
        fr_json = json.dumps(info["finish_reason_counts"], sort_keys=True, ensure_ascii=False)
        lines.append(
            f"{tag} {arm}: {info['n_rows']}/{info['expected_n']}, "
            f"tokens={info['prompt_tokens']}+{info['completion_tokens']}={info['total_tokens']}, "
            f"finish_length={info['finish_length']}/{info['n_rows']}, "
            f"finish_reasons={fr_json}, errors={info['n_errors']}"
        )

    env_tag = "OK" if summary["env_matched"] else "HATA"
    lines.append(
        f"{env_tag} env: env_cross_checked={summary['env_cross_checked']}, "
        f"env_matched={summary['env_matched']}"
    )

    for err in summary.get("errors", ()):
        lines.append(f"HATA [{err['arm']}:{err['line']}]: {err['message']}")

    if summary["ok"]:
        lines.append(f"OK rq5-outputs: {len(summary['arms'])} kol dogrulandi")
    else:
        lines.append(f"HATA rq5-outputs: {len(summary['errors'])} hata bulundu")
    return lines


def write_check_summary(
    summary: Mapping[str, Any],
    out_path: str | Path,
    overwrite: bool = False,
) -> Path:
    """Denetim ozetini deterministik, LF sonlu ve atomik UTF-8 JSON olarak yazar."""
    path = Path(out_path)
    if path.is_symlink():
        raise RQ5OutputError(f"cikti ozeti sembolik bag uzerine yazilamaz: {path}")
    if path.exists() and not overwrite:
        raise RQ5OutputError(f"--out dosyasi zaten var (overwrite=False): {path}")
    text = json.dumps(summary, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    text = text.replace("\r\n", "\n")
    _write_atomic(path, text.encode("utf-8"))
    return path
