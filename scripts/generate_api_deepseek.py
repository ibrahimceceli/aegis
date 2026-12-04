"""AEGIS Hafta 12 ucuncu model kolu (DeepSeek V4.1 Flash, API) uretim betigi.

Kipler (`--mode`):
  - `probe` (varsayilan): Istem dosyasinin SHA-256 ve satir sayisini dogrular;
    istem dosyasindan olmayan sabit kisa bir mesajla API yapilandirmasini ve
    dusunme kipinin kapali oldugunu denetler, sonucu `probe_w12-ds.json`'a yazar.
  - `run`: `w12-ds-taint-v2-t0` (`T=0.0`, `n=1`) kolu icin 32 istemi sirayla
    DeepSeek `/chat/completions` uc noktasina gonderir ve JSONL olarak yazar.

Deney butunlugu (Kural 1): Bu betik yalnizca istem dosyasini okur; baska hicbir
veri veya degerlendirme kaynagi acilmaz.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import math
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

try:
    from dotenv import load_dotenv as _dotenv_load
except ImportError:  # pragma: no cover - python-dotenv opsiyonel olabilir
    _dotenv_load = None

# ---- Sabitler --------------------------------------------------------------

ROOT = Path(__file__).resolve().parents[1]

PROMPTS_FILE = Path("data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl")
EXPECTED_PROMPTS_SHA256 = "0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8"
EXPECTED_PROMPTS_COUNT = 32

TAG = "w12-ds-taint-v2-t0"
DEFAULT_OUT = Path(f"data/outputs/outputs_{TAG}.jsonl")
DEFAULT_PROBE_OUT = Path("data/results/model3/probe_w12-ds.json")

BASE_URL = "https://api.deepseek.com"
CHAT_COMPLETIONS_PATH = "/chat/completions"
MODEL = "deepseek-flash"
PROVIDER = "deepseek-api"
TEMPERATURE = 0.0
MAX_RETRIES = 5
REQUEST_TIMEOUT_S = 300.0
BASE_BACKOFF_S = 2.0
MAX_BACKOFF_S = 60.0

PROBE_MAX_TOKENS = 16
PROBE_MESSAGES: list[dict[str, str]] = [
    {"role": "system", "content": "You are a helpful assistant."},
    {"role": "user", "content": "Reply with the single word: OK"},
]

EVIDENCE_FIELDS: tuple[str, ...] = (
    "evidence_arm",
    "evidence_selector",
    "evidence_budget",
    "evidence_tau_q",
    "budget_trimmed",
)

API_KEY_ENV = "DEEPSEEK_API_KEY"
_UNSET = object()

_BEARER_RE = re.compile(r"(?i)(bearer\s+)[^\s\"',;]+")
_AUTH_HEADER_RE = re.compile(r"(?i)(authorization\s*[:=]\s*)[^\r\n\"',;]+")
_AUTH_JSON_RE = re.compile(
    r"""(?i)(["'](?:authorization|api_key|x-api-key)["']\s*:\s*["'])([^"']*)(["'])"""
)

PostJsonFn = Callable[
    [str, dict[str, str], dict[str, Any], float],
    tuple[int, dict[str, Any] | str],
]


class DeepSeekError(RuntimeError):
    """Yapilandirma, istem dogrulama veya durdurma kosulu hatasi."""


# ---- Yardimcilar -----------------------------------------------------------


def redact_secrets(text: str, api_key: str | None) -> str:
    """Metindeki Bearer/Authorization basliklarini ve API anahtarini maskeler."""
    cleaned = _AUTH_JSON_RE.sub(r"\1[REDACTED]\3", text)
    cleaned = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    if api_key:
        cleaned = cleaned.replace(api_key, "[REDACTED]")
    return cleaned


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"gecersiz JSON sabiti: {token}")


def _loads_strict_json(raw: str, ctx: str) -> Any:
    try:
        return json.loads(raw, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        raise DeepSeekError(f"{ctx}: bozuk JSON satiri: {exc}") from None


def _is_exact_int(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, int)


def _is_finite_real(val: Any) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    try:
        return math.isfinite(float(val))
    except OverflowError:
        return False


def _optional_exact_int(val: Any, field_name: str, ctx: str) -> int | None:
    if val is None:
        return None
    if not _is_exact_int(val):
        raise DeepSeekError(f"{ctx}: {field_name!r} tamsayi veya None olmali, gelen={val!r}")
    return int(val)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _default_backoff(attempt: int) -> float:
    return min(MAX_BACKOFF_S, BASE_BACKOFF_S * (2**attempt))


def resolve_api_key(*, allow_dotenv: bool = True, dotenv_path: Path | None = None) -> str:
    """`DEEPSEEK_API_KEY` degerini ortamdan veya (iznin varsa) `.env` dosyasindan alir."""
    key = (os.environ.get(API_KEY_ENV) or "").strip()
    if not key and allow_dotenv and _dotenv_load is not None:
        env_file = dotenv_path if dotenv_path is not None else (ROOT / ".env")
        if env_file.is_file():
            _dotenv_load(dotenv_path=env_file, override=False)
            key = (os.environ.get(API_KEY_ENV) or "").strip()
    if not key:
        raise DeepSeekError(
            f"API anahtari eksik: {API_KEY_ENV} ortamda veya .env dosyasinda tanimli degil"
        )
    return key


def load_and_verify_prompts(prompts_path: Path) -> tuple[list[dict[str, Any]], str]:
    """Istem dosyasinin SHA-256 ozetini, satir sayisini ve alanlarini dogrular."""
    if not prompts_path.is_file():
        raise DeepSeekError(f"Istem dosyasi bulunamadi: {prompts_path}")
    raw_bytes = prompts_path.read_bytes()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if sha256 != EXPECTED_PROMPTS_SHA256:
        raise DeepSeekError(
            f"{prompts_path}: istem SHA-256 uyusmuyor "
            f"(beklenen={EXPECTED_PROMPTS_SHA256}, gelen={sha256})"
        )

    text = raw_bytes.decode("utf-8")
    rows: list[dict[str, Any]] = []
    seen_vids: set[str] = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        ctx = f"{prompts_path}:{lineno}"
        obj = _loads_strict_json(line, ctx)
        if not isinstance(obj, dict):
            raise DeepSeekError(f"{ctx}: JSON nesnesi (dict) bekleniyor")
        vid = obj.get("vuln_id")
        if not isinstance(vid, str) or not vid.strip():
            raise DeepSeekError(f"{ctx}: vuln_id eksik veya bos")
        if vid in seen_vids:
            raise DeepSeekError(f"{ctx}: yinelenen vuln_id: {vid}")
        seen_vids.add(vid)
        max_new = obj.get("max_new_tokens")
        if not _is_exact_int(max_new) or max_new <= 0:
            raise DeepSeekError(f"{ctx}: max_new_tokens gecersiz: {max_new!r}")
        msgs = obj.get("messages")
        if (
            not isinstance(msgs, list)
            or not msgs
            or not all(
                isinstance(m, dict)
                and isinstance(m.get("role"), str)
                and m["role"].strip()
                and isinstance(m.get("content"), str)
                for m in msgs
            )
        ):
            raise DeepSeekError(f"{ctx}: messages gecersiz")
        rows.append(obj)

    if len(rows) != EXPECTED_PROMPTS_COUNT:
        raise DeepSeekError(
            f"{prompts_path}: istem satir sayisi uyusmuyor "
            f"(beklenen={EXPECTED_PROMPTS_COUNT}, gelen={len(rows)})"
        )
    return rows, sha256


def build_request_body(messages: list[dict[str, Any]], max_tokens: int) -> dict[str, Any]:
    """On kayit 3.2 sozlesmesine uygun tam istek govdesini kurar."""
    return {
        "model": MODEL,
        "messages": messages,
        "temperature": TEMPERATURE,
        "max_tokens": max_tokens,
        "thinking": {"type": "disabled"},
        "stream": False,
    }


def default_post_json(
    url: str,
    headers: dict[str, str],
    body: dict[str, Any],
    timeout: float,
) -> tuple[int, dict[str, Any] | str]:
    """Standart kutuphane `urllib.request` ile JSON POST istegi gonderir."""
    raw_body = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=raw_body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", None) or resp.getcode() or 200)
            raw_text = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        try:
            err_raw = exc.read()
            err_text = (
                err_raw.decode("utf-8", errors="replace")
                if isinstance(err_raw, (bytes, bytearray))
                else str(err_raw)
            )
        except (OSError, ValueError, http.client.HTTPException) as read_exc:
            err_text = f"<govde okunamadi: {type(read_exc).__name__}>"
        finally:
            exc.close()
        try:
            parsed_err = json.loads(err_text)
            if isinstance(parsed_err, dict):
                return int(exc.code), parsed_err
        except json.JSONDecodeError:
            pass
        return int(exc.code), err_text

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError:
        return status, raw_text
    if isinstance(parsed, dict):
        return status, parsed
    return status, raw_text


def _format_error_detail(body: dict[str, Any] | str, api_key: str) -> str:
    raw = json.dumps(body, ensure_ascii=False) if isinstance(body, dict) else str(body)
    return redact_secrets(raw, api_key)[:500]


def _post_with_retries(
    *,
    post_json: PostJsonFn,
    sleep_fn: Callable[[float], None],
    url: str,
    headers: dict[str, str],
    body: dict[str, Any],
    api_key: str,
    label: str,
) -> tuple[dict[str, Any], int, float] | None:
    """Istegi gonderir; ag/zaman asimi/429/5xx durumunda en fazla MAX_RETRIES kez dener.

    Donus: `(yanit_sozlugu, tekrar_sayisi, toplam_sure_sn)` veya tum denemeler
    tukendiyse `None`. 429 disi 4xx veya gecersiz 200 yanitinda `DeepSeekError` firlatir.
    """
    t_start = time.monotonic()
    for attempt in range(MAX_RETRIES + 1):
        retryable_reason: str | None = None
        try:
            status, resp_body = post_json(url, headers, body, REQUEST_TIMEOUT_S)
        except (
            urllib.error.URLError,
            TimeoutError,
            http.client.HTTPException,
            OSError,
        ) as exc:
            retryable_reason = redact_secrets(f"{type(exc).__name__}: {exc}", api_key)
        else:
            if status == 200:
                if not isinstance(resp_body, dict):
                    detail = redact_secrets(str(resp_body), api_key)[:300]
                    raise DeepSeekError(f"{label}: HTTP 200 JSON nesnesi degil: {detail}")
                return resp_body, attempt, time.monotonic() - t_start
            if status == 429 or 500 <= status < 600:
                retryable_reason = f"HTTP {status}: {_format_error_detail(resp_body, api_key)}"
            elif 400 <= status < 500:
                detail = _format_error_detail(resp_body, api_key)
                raise DeepSeekError(
                    f"{label}: yeniden denenmeyen HTTP {status} hatasi: {detail}"
                )
            else:
                detail = _format_error_detail(resp_body, api_key)
                raise DeepSeekError(f"{label}: beklenmeyen HTTP {status} yaniti: {detail}")

        if attempt < MAX_RETRIES:
            sleep_fn(_default_backoff(attempt))
            continue
        print(
            f"UYARI ({label}): {MAX_RETRIES} yeniden deneme sonrasi basarisiz ({retryable_reason})",
            file=sys.stderr,
        )
        return None
    return None


def _parse_chat_completion(
    resp_data: dict[str, Any],
    label: str,
) -> dict[str, Any]:
    """Chat completions yanitini ayristirir ve `reasoning_content` kuralini denetler."""
    choices = resp_data.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise DeepSeekError(f"{label}: API yanitinda gecerli choices[0] yok")
    choice0 = choices[0]
    msg = choice0.get("message")
    if not isinstance(msg, dict):
        raise DeepSeekError(f"{label}: API yanitinda choices[0].message dict degil")

    rc = msg.get("reasoning_content")
    reasoning_empty = rc is None or rc == ""

    content_raw = msg.get("content")
    if content_raw is None:
        content = ""
    elif isinstance(content_raw, str):
        content = content_raw
    else:
        raise DeepSeekError(
            f"{label}: choices[0].message.content dize veya None olmali, gelen={type(content_raw).__name__}"
        )

    api_model = resp_data.get("model")
    if not isinstance(api_model, str) or not api_model.strip():
        raise DeepSeekError(f"{label}: API yanitinda gecerli 'model' alani yok: {api_model!r}")

    sys_fp = resp_data.get("system_fingerprint")
    if sys_fp is not None and not isinstance(sys_fp, str):
        raise DeepSeekError(
            f"{label}: API yanitinda gecersiz 'system_fingerprint': {sys_fp!r}"
        )

    usage_raw = resp_data.get("usage")
    if usage_raw is None:
        usage: dict[str, Any] = {}
    elif isinstance(usage_raw, dict):
        usage = usage_raw
    else:
        raise DeepSeekError(f"{label}: API yanitinda gecersiz 'usage' alani")

    prompt_tokens = _optional_exact_int(usage.get("prompt_tokens"), "prompt_tokens", label)
    completion_tokens = _optional_exact_int(
        usage.get("completion_tokens"), "completion_tokens", label
    )

    finish_reason = choice0.get("finish_reason")
    if finish_reason is not None and not isinstance(finish_reason, str):
        raise DeepSeekError(f"{label}: gecersiz finish_reason: {finish_reason!r}")

    request_id = resp_data.get("id")
    if request_id is not None and not isinstance(request_id, str):
        request_id = str(request_id)

    return {
        "api_model": api_model,
        "system_fingerprint": sys_fp,
        "finish_reason": finish_reason,
        "usage": usage,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "request_id": request_id,
        "reasoning_empty": reasoning_empty,
        "content": content,
    }


def _needs_leading_newline(path: Path) -> bool:
    if not path.is_file() or path.stat().st_size == 0:
        return False
    with open(path, "rb") as fb:
        fb.seek(-1, os.SEEK_END)
        return fb.read(1) != b"\n"


def _append_jsonl_synced(
    out_path: Path,
    record: Mapping[str, Any],
    needs_nl: bool,
) -> bool:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "a", encoding="utf-8", newline="\n") as fh:
        if needs_nl:
            fh.write("\n")
            needs_nl = False
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    return needs_nl


def _load_resume_state(
    out_path: Path,
    expected_max_tokens: Mapping[str, int],
) -> tuple[set[tuple[str, int]], Any, Any, bool]:
    """Mevcut cikti JSONL'sini dogrular ve tamamlanmis `(vuln_id, sample_idx)` kumesini doner."""
    done: set[tuple[str, int]] = set()
    expected_api_model: Any = _UNSET
    expected_sys_fp: Any = _UNSET

    if not out_path.exists():
        return done, expected_api_model, expected_sys_fp, False

    with open(out_path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            ctx = f"{out_path}:{lineno}"
            rec = _loads_strict_json(line, ctx)
            if not isinstance(rec, dict):
                raise DeepSeekError(f"{ctx}: JSON nesnesi (dict) bekleniyor")

            vid = rec.get("vuln_id")
            sample_idx = rec.get("sample_idx")
            if (
                not isinstance(vid, str)
                or vid not in expected_max_tokens
                or not _is_exact_int(sample_idx)
                or sample_idx != 0
            ):
                raise DeepSeekError(
                    f"{ctx}: devam kaydi gecersiz kimlik (vuln_id={vid!r}, sample_idx={sample_idx!r})"
                )

            key = (vid, sample_idx)
            if key in done:
                raise DeepSeekError(f"{ctx}: yinelenen kayit {key}")

            rec_temp = rec.get("temperature")
            rec_max_tok = rec.get("max_tokens")
            same = (
                rec.get("model") == MODEL
                and rec.get("provider") == PROVIDER
                and _is_finite_real(rec_temp)
                and math.isclose(float(rec_temp), TEMPERATURE, rel_tol=1e-9, abs_tol=1e-9)
                and _is_exact_int(rec_max_tok)
                and rec_max_tok == int(expected_max_tokens[vid])
            )
            if not same:
                raise DeepSeekError(
                    f"{ctx}: devam uyumsuzlugu (model={rec.get('model')!r}, "
                    f"provider={rec.get('provider')!r}, temperature={rec_temp!r}, "
                    f"max_tokens={rec_max_tok!r})"
                )

            rec_api_model = rec.get("api_model")
            if not isinstance(rec_api_model, str) or not rec_api_model.strip():
                raise DeepSeekError(f"{ctx}: devam kaydinda gecerli api_model yok")
            rec_sys_fp = rec.get("system_fingerprint")
            if rec_sys_fp is not None and not isinstance(rec_sys_fp, str):
                raise DeepSeekError(f"{ctx}: devam kaydinda gecersiz system_fingerprint")

            if expected_api_model is _UNSET:
                expected_api_model = rec_api_model
                expected_sys_fp = rec_sys_fp
            else:
                if rec_api_model != expected_api_model:
                    raise DeepSeekError(
                        f"{ctx}: mevcut kayitlarda api_model tutarsiz "
                        f"({expected_api_model!r} != {rec_api_model!r})"
                    )
                if rec_sys_fp != expected_sys_fp:
                    raise DeepSeekError(
                        f"{ctx}: mevcut kayitlarda system_fingerprint tutarsiz "
                        f"({expected_sys_fp!r} != {rec_sys_fp!r})"
                    )

            done.add(key)

    return done, expected_api_model, expected_sys_fp, _needs_leading_newline(out_path)


def _summarize_output_file(out_path: Path) -> tuple[int, int, int, int, int]:
    """Cikti JSONL dosyasindan ozet sayaclari hesaplar."""
    n_rows = n_length = n_empty = total_pt = total_ct = 0
    if not out_path.exists():
        return n_rows, n_length, n_empty, total_pt, total_ct
    with open(out_path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            rec = _loads_strict_json(line, f"{out_path}:{lineno}")
            n_rows += 1
            n_length += int(rec.get("finish_reason") == "length")
            n_empty += int(not (rec.get("response") or "").strip())
            total_pt += int(rec.get("prompt_tokens") or 0)
            total_ct += int(rec.get("completion_tokens") or 0)
    return n_rows, n_length, n_empty, total_pt, total_ct


# ---- Kipler ----------------------------------------------------------------


def run_probe(
    *,
    prompts_path: Path,
    probe_out: Path,
    api_key: str,
    post_json: PostJsonFn,
    sleep_fn: Callable[[float], None],
) -> int:
    """Istem dosyasini yalnizca SHA/satir icin dogrular ve sabit deneme istegi gonderir."""
    rows, prompts_sha256 = load_and_verify_prompts(prompts_path)
    url = f"{BASE_URL.rstrip('/')}{CHAT_COMPLETIONS_PATH}"
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": f"Bearer {api_key}",
    }
    req_body = build_request_body(PROBE_MESSAGES, PROBE_MAX_TOKENS)
    requested_at_utc = _utc_now_iso()

    res = _post_with_retries(
        post_json=post_json,
        sleep_fn=sleep_fn,
        url=url,
        headers=headers,
        body=req_body,
        api_key=api_key,
        label="probe",
    )
    if res is None:
        raise DeepSeekError("probe: yeniden denemeler tukendi, API yanit vermedi")

    resp_data, retries, wall_s = res
    parsed = _parse_chat_completion(resp_data, "probe")
    preview = redact_secrets(parsed["content"][:200], api_key)

    probe_doc: dict[str, Any] = {
        "mode": "probe",
        "tag": TAG,
        "model": MODEL,
        "provider": PROVIDER,
        "base_url": BASE_URL,
        "prompts_file": str(PROMPTS_FILE.as_posix()),
        "prompts_sha256": prompts_sha256,
        "n_prompts": len(rows),
        "requested_at_utc": requested_at_utc,
        "request_id": parsed["request_id"],
        "api_model": parsed["api_model"],
        "system_fingerprint": parsed["system_fingerprint"],
        "finish_reason": parsed["finish_reason"],
        "usage": parsed["usage"],
        "reasoning_content_empty": parsed["reasoning_empty"],
        "response_preview": preview,
        "retries": retries,
        "wall_s": round(wall_s, 4),
    }

    probe_out.parent.mkdir(parents=True, exist_ok=True)
    probe_out.write_text(
        json.dumps(probe_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    print(
        f"PROBE: api_model={parsed['api_model']}, "
        f"system_fingerprint={parsed['system_fingerprint']!r}, "
        f"finish_reason={parsed['finish_reason']!r}, "
        f"reasoning_content_bos={parsed['reasoning_empty']}, "
        f"usage={json.dumps(parsed['usage'], ensure_ascii=False)}"
    )
    print(f"PROBE yanit_onizleme (<=200): {preview!r}")
    print(f"PROBE yazildi -> {probe_out}")

    if not parsed["reasoning_empty"]:
        print(
            "HATA (probe): reasoning_content bos degil; dusunme kipi kapanmamis!",
            file=sys.stderr,
        )
        return 1
    return 0


def run_production(
    *,
    prompts_path: Path,
    out_path: Path,
    api_key: str,
    post_json: PostJsonFn,
    sleep_fn: Callable[[float], None],
) -> int:
    """32 istemi sirayla API'ye gonderir, her yaniti aninda diske yazar."""
    rows, _ = load_and_verify_prompts(prompts_path)
    expected_max_tokens = {r["vuln_id"]: int(r["max_new_tokens"]) for r in rows}

    done, expected_api_model, expected_sys_fp, needs_nl = _load_resume_state(
        out_path, expected_max_tokens
    )

    url = f"{BASE_URL.rstrip('/')}{CHAT_COMPLETIONS_PATH}"
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": f"Bearer {api_key}",
    }

    todo = [r for r in rows if (r["vuln_id"], 0) not in done]
    print(
        f"BASLA ({TAG}): toplam={len(rows)}, daha_once_tamamlanan={len(done)}, "
        f"gonderilecek={len(todo)}"
    )

    for idx, r in enumerate(todo, start=1):
        vid = r["vuln_id"]
        req_body = build_request_body(r["messages"], int(r["max_new_tokens"]))
        requested_at_utc = _utc_now_iso()

        res = _post_with_retries(
            post_json=post_json,
            sleep_fn=sleep_fn,
            url=url,
            headers=headers,
            body=req_body,
            api_key=api_key,
            label=vid,
        )
        if res is None:
            continue

        resp_data, retries, wall_s = res
        parsed = _parse_chat_completion(resp_data, vid)

        if not parsed["reasoning_empty"]:
            raise DeepSeekError(
                f"{vid}: reasoning_content bos degil; kosu durduruldu"
            )

        if expected_api_model is _UNSET:
            expected_api_model = parsed["api_model"]
            expected_sys_fp = parsed["system_fingerprint"]
        else:
            if parsed["api_model"] != expected_api_model:
                raise DeepSeekError(
                    f"{vid}: api_model degisti ({expected_api_model!r} -> {parsed['api_model']!r})"
                )
            if parsed["system_fingerprint"] != expected_sys_fp:
                raise DeepSeekError(
                    f"{vid}: system_fingerprint degisti "
                    f"({expected_sys_fp!r} -> {parsed['system_fingerprint']!r})"
                )

        rec: dict[str, Any] = {
            "vuln_id": vid,
            "sample_idx": 0,
            "model": MODEL,
            "api_model": parsed["api_model"],
            "system_fingerprint": parsed["system_fingerprint"],
            "provider": PROVIDER,
            "prompt_version": r["prompt_version"],
            "context_strategy": r["context_strategy"],
            "context": r["context"],
            "temperature": TEMPERATURE,
            "top_p": None,
            "max_tokens": int(r["max_new_tokens"]),
            "seed": None,
            "prompt_tokens": parsed["prompt_tokens"],
            "completion_tokens": parsed["completion_tokens"],
            "finish_reason": parsed["finish_reason"],
            "request_id": parsed["request_id"],
            "requested_at_utc": requested_at_utc,
            "retries": retries,
            "wall_s": round(wall_s, 4),
            "response": parsed["content"],
        }
        for key in EVIDENCE_FIELDS:
            if key in r:
                rec[key] = r[key]

        needs_nl = _append_jsonl_synced(out_path, rec, needs_nl)
        done.add((vid, 0))
        print(
            f"[{idx}/{len(todo)}] {vid}: finish_reason={parsed['finish_reason']}, "
            f"retries={retries}, wall_s={rec['wall_s']}"
        )

    n_rows, n_length, n_empty, total_pt, total_ct = _summarize_output_file(out_path)
    final_missing = [r["vuln_id"] for r in rows if (r["vuln_id"], 0) not in done]
    print(
        f"OZET ({TAG}): yazilan={n_rows}/{EXPECTED_PROMPTS_COUNT}, "
        f"eksik={len(final_missing)}, "
        f"finish_reason=length={n_length}/{n_rows}, "
        f"bos_yanit={n_empty}/{n_rows}, "
        f"prompt_tokens={total_pt}, completion_tokens={total_ct}"
    )
    if final_missing:
        print(f"EKSIK ({len(final_missing)}): {', '.join(final_missing)}")
        return 2
    return 0


# ---- CLI -------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="AEGIS DeepSeek V4.1 Flash API uretim ve probe betigi."
    )
    ap.add_argument(
        "--mode",
        choices=("probe", "run"),
        default="probe",
        help="Calisma kipi: probe (deneme istegi) veya run (32 istem tam kosu)",
    )
    ap.add_argument(
        "--prompts",
        type=Path,
        default=None,
        help=f"Istem JSONL yolu (varsayilan: {PROMPTS_FILE.as_posix()})",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=None,
        help=f"Cikti JSONL yolu (varsayilan: {DEFAULT_OUT.as_posix()})",
    )
    ap.add_argument(
        "--probe-out",
        type=Path,
        default=None,
        help=f"Probe JSON yolu (varsayilan: {DEFAULT_PROBE_OUT.as_posix()})",
    )
    ap.add_argument(
        "--no-dotenv",
        action="store_true",
        help=".env yuklemesini devre disi birak (yalnizca ortam degiskeni kullan)",
    )
    return ap


def main(
    argv: Sequence[str] | None = None,
    *,
    post_json: PostJsonFn | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    dotenv_path: Path | None = None,
) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(list(argv) if argv is not None else None)

    prompts_path = args.prompts if args.prompts is not None else (ROOT / PROMPTS_FILE)
    out_path = args.out if args.out is not None else (ROOT / DEFAULT_OUT)
    probe_out = args.probe_out if args.probe_out is not None else (ROOT / DEFAULT_PROBE_OUT)
    transport = post_json if post_json is not None else default_post_json
    sleeper = sleep_fn if sleep_fn is not None else time.sleep

    resolved_key: str | None = None
    try:
        resolved_key = resolve_api_key(
            allow_dotenv=not args.no_dotenv,
            dotenv_path=dotenv_path,
        )
        if args.mode == "probe":
            return run_probe(
                prompts_path=prompts_path,
                probe_out=probe_out,
                api_key=resolved_key,
                post_json=transport,
                sleep_fn=sleeper,
            )
        return run_production(
            prompts_path=prompts_path,
            out_path=out_path,
            api_key=resolved_key,
            post_json=transport,
            sleep_fn=sleeper,
        )
    except (DeepSeekError, OSError, ValueError, RuntimeError) as exc:
        secret = resolved_key or os.environ.get(API_KEY_ENV)
        safe_msg = redact_secrets(str(exc), secret)
        print(f"HATA: {safe_msg}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
