"""AEGIS Hafta 12 ucuncu model kolu (DeepSeek V4.1 Flash, API) uretim betigi.

Kipler (`--mode`):
  - `probe` (varsayilan): Istem dosyasinin SHA-256 ve satir sayisini dogrular;
    istem dosyasindan olmayan sabit kisa bir mesajla API yapilandirmasini ve
    dusunme kipini denetler (`none` icin `probe_w12-ds.json`, `high` + `16000`
    icin `probe_w12-ds-high.json`, `high` + `64000` icin
    `probe_f2-ds-high-b64k.json`).
  - `run`: `w12-ds-taint-v2-t0` (`T=0.0`, `n=1`, `--reasoning-effort none`),
    kesif kolu `w12-ds-taint-v2-high` (`--reasoning-effort high`,
    `--high-budget 16000`, yalniz `--route openrouter`) veya Faz 2 taban kolu
    `f2-ds-high-b64k` (`--reasoning-effort high`, `--high-budget 64000`, yalniz
    `--route openrouter`) icin 32 istemi sirayla secilen yol uzerinden
    `/chat/completions` uc noktasina gonderir ve JSONL olarak yazar.

Deney butunlugu (Kural 1): Bu betik yalnizca istem dosyasini okur; baska hicbir
veri veya degerlendirme kaynagi acilmaz.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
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

TAG_HIGH = "w12-ds-taint-v2-high"
DEFAULT_OUT_HIGH = Path(f"data/outputs/outputs_{TAG_HIGH}.jsonl")
DEFAULT_PROBE_OUT_HIGH = Path("data/results/model3_high/probe_w12-ds-high.json")

TAG_F2_HIGH_64K = "f2-ds-high-b64k"
DEFAULT_OUT_F2_HIGH_64K = Path(f"data/outputs/outputs_{TAG_F2_HIGH_64K}.jsonl")
DEFAULT_PROBE_OUT_F2_HIGH_64K = Path(f"data/results/faz2/probe_{TAG_F2_HIGH_64K}.json")

REASONING_NONE = "none"
REASONING_HIGH = "high"
VALID_REASONING_EFFORTS: tuple[str, ...] = (REASONING_NONE, REASONING_HIGH)
HIGH_MAX_TOKENS = 16000
HIGH_MAX_TOKENS_64K = 64000
VALID_HIGH_BUDGETS: tuple[int, ...] = (HIGH_MAX_TOKENS, HIGH_MAX_TOKENS_64K)

ROUTE_OPENROUTER = "openrouter"
ROUTE_DEEPSEEK = "deepseek"
VALID_ROUTES: tuple[str, ...] = (ROUTE_OPENROUTER, ROUTE_DEEPSEEK)

BASE_URL = "https://api.deepseek.com"
CHAT_COMPLETIONS_PATH = "/chat/completions"
MODEL = "deepseek-flash"
PROVIDER = "deepseek-api"

OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
MODEL_OR = "deepseek/deepseek-v4.1-flash-1017"
PROVIDER_OR = "openrouter-deepseek"
DEFAULT_OR_PROVIDER = "deepseek"

TEMPERATURE = 0.0
MAX_RETRIES = 5
REQUEST_TIMEOUT_S = 300.0
REQUEST_TIMEOUT_HIGH_64K_S = 1800.0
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
OPENROUTER_API_KEY_ENV = "OPENROUTER_API_KEY"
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


@dataclass(frozen=True)
class _RouteConfig:
    route: str
    url: str
    model: str
    provider: str
    api_key_env: str
    or_provider: str | None
    extra_headers: dict[str, str]


@dataclass(frozen=True)
class _ArmConfig:
    tag: str
    default_out: Path
    default_probe_out: Path
    timeout_s: float


def _validate_reasoning_effort(
    route: str,
    reasoning_effort: str,
    high_budget: int = HIGH_MAX_TOKENS,
) -> None:
    """Secilen erisim yolu, dusunme duzeyi ve butce uyumlulugunu dogrular."""
    if reasoning_effort not in VALID_REASONING_EFFORTS:
        raise DeepSeekError(f"Gecersiz dusunme duzeyi (--reasoning-effort): {reasoning_effort!r}")
    if not _is_exact_int(high_budget) or high_budget not in VALID_HIGH_BUDGETS:
        raise DeepSeekError(f"Gecersiz high butcesi (--high-budget): {high_budget!r}")
    if reasoning_effort == REASONING_HIGH and route != ROUTE_OPENROUTER:
        raise DeepSeekError(
            "--reasoning-effort high yalnizca --route openrouter ile kullanilabilir"
        )
    if reasoning_effort != REASONING_HIGH and high_budget != HIGH_MAX_TOKENS:
        raise DeepSeekError(
            f"--high-budget {high_budget} yalnizca --reasoning-effort high ile kullanilabilir"
        )


def _resolve_arm_config(
    reasoning_effort: str,
    high_budget: int = HIGH_MAX_TOKENS,
) -> _ArmConfig:
    """Dusunme duzeyi ve butceye gore etiket, varsayilan yollar ve zaman asimini doner."""
    if reasoning_effort == REASONING_HIGH:
        if high_budget == HIGH_MAX_TOKENS_64K:
            return _ArmConfig(
                tag=TAG_F2_HIGH_64K,
                default_out=DEFAULT_OUT_F2_HIGH_64K,
                default_probe_out=DEFAULT_PROBE_OUT_F2_HIGH_64K,
                timeout_s=REQUEST_TIMEOUT_HIGH_64K_S,
            )
        return _ArmConfig(
            tag=TAG_HIGH,
            default_out=DEFAULT_OUT_HIGH,
            default_probe_out=DEFAULT_PROBE_OUT_HIGH,
            timeout_s=REQUEST_TIMEOUT_S,
        )
    return _ArmConfig(
        tag=TAG,
        default_out=DEFAULT_OUT,
        default_probe_out=DEFAULT_PROBE_OUT,
        timeout_s=REQUEST_TIMEOUT_S,
    )


def _resolve_route_config(route: str, or_provider: str) -> _RouteConfig:
    """Secilen API erisim yoluna gore uc nokta, model ve saglayici ayarlarini doner."""
    if route == ROUTE_OPENROUTER:
        clean_or = or_provider.strip()
        if not clean_or:
            raise DeepSeekError("--or-provider bos olamaz")
        return _RouteConfig(
            route=ROUTE_OPENROUTER,
            url=OPENROUTER_URL,
            model=MODEL_OR,
            provider=PROVIDER_OR,
            api_key_env=OPENROUTER_API_KEY_ENV,
            or_provider=clean_or,
            extra_headers={"X-OpenRouter-Metadata": "enabled"},
        )
    if route == ROUTE_DEEPSEEK:
        return _RouteConfig(
            route=ROUTE_DEEPSEEK,
            url=f"{BASE_URL.rstrip('/')}{CHAT_COMPLETIONS_PATH}",
            model=MODEL,
            provider=PROVIDER,
            api_key_env=API_KEY_ENV,
            or_provider=None,
            extra_headers={},
        )
    raise DeepSeekError(f"Gecersiz erisim yolu (--route): {route!r}")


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


def resolve_api_key(
    api_key_env: str = OPENROUTER_API_KEY_ENV,
    *,
    allow_dotenv: bool = True,
    dotenv_path: Path | None = None,
) -> str:
    """Verilen API anahtarini ortamdan veya (iznin varsa) `.env` dosyasindan alir."""
    key = (os.environ.get(api_key_env) or "").strip()
    if not key and allow_dotenv and _dotenv_load is not None:
        env_file = dotenv_path if dotenv_path is not None else (ROOT / ".env")
        if env_file.is_file():
            _dotenv_load(dotenv_path=env_file, override=False)
            key = (os.environ.get(api_key_env) or "").strip()
    if not key:
        raise DeepSeekError(
            f"API anahtari eksik: {api_key_env} ortamda veya .env dosyasinda tanimli degil"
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


def build_request_body(
    messages: list[dict[str, Any]],
    max_tokens: int,
    *,
    route: str = ROUTE_OPENROUTER,
    or_provider: str = DEFAULT_OR_PROVIDER,
    reasoning_effort: str = REASONING_NONE,
    high_budget: int = HIGH_MAX_TOKENS,
) -> dict[str, Any]:
    """On kayit 3.2 / 3.2a, model3_high ve Faz 2 sozlesmesine uygun tam istek govdesini kurar."""
    _validate_reasoning_effort(route, reasoning_effort, high_budget)
    if route == ROUTE_OPENROUTER:
        clean_or = or_provider.strip()
        if not clean_or:
            raise DeepSeekError("--or-provider bos olamaz")
        if reasoning_effort == REASONING_HIGH:
            return {
                "model": MODEL_OR,
                "messages": messages,
                "max_tokens": high_budget,
                "reasoning": {"effort": REASONING_HIGH},
                "provider": {
                    "order": [clean_or],
                    "allow_fallbacks": False,
                    "require_parameters": True,
                },
                "stream": False,
            }
        return {
            "model": MODEL_OR,
            "messages": messages,
            "temperature": TEMPERATURE,
            "max_tokens": max_tokens,
            "reasoning": {"effort": REASONING_NONE},
            "provider": {
                "order": [clean_or],
                "allow_fallbacks": False,
                "require_parameters": True,
            },
            "stream": False,
        }
    if route == ROUTE_DEEPSEEK:
        return {
            "model": MODEL,
            "messages": messages,
            "temperature": TEMPERATURE,
            "max_tokens": max_tokens,
            "thinking": {"type": "disabled"},
            "stream": False,
        }
    raise DeepSeekError(f"Gecersiz erisim yolu (--route): {route!r}")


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
    timeout_s: float = REQUEST_TIMEOUT_S,
) -> tuple[dict[str, Any], int, float] | None:
    """Istegi gonderir; ag/zaman asimi/429/5xx durumunda en fazla MAX_RETRIES kez dener.

    Donus: `(yanit_sozlugu, tekrar_sayisi, toplam_sure_sn)` veya tum denemeler
    tukendiyse `None`. 429 disi 4xx veya gecersiz 200 yanitinda `DeepSeekError` firlatir.
    """
    t_start = time.monotonic()
    for attempt in range(MAX_RETRIES + 1):
        retryable_reason: str | None = None
        try:
            status, resp_body = post_json(url, headers, body, timeout_s)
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


def _nonempty_str(val: Any) -> str | None:
    if isinstance(val, str):
        stripped = val.strip()
        return stripped if stripped else None
    return None


def _provider_from_endpoint_obj(obj: Any) -> str | None:
    if not isinstance(obj, Mapping):
        return None
    prov = obj.get("provider")
    if isinstance(prov, Mapping):
        for subkey in ("name", "id", "slug"):
            found = _nonempty_str(prov.get(subkey))
            if found is not None:
                return found
        return None
    return _nonempty_str(prov)


def _find_selected_provider(node: Any, *, depth: int = 0) -> str | None:
    """`openrouter_metadata` icinde `selected` isaretli uc noktanin saglayicisini arar."""
    if depth > 10:
        return None
    if isinstance(node, Mapping):
        if node.get("selected") is True:
            found = _provider_from_endpoint_obj(node)
            if found is not None:
                return found
        for sel_key in ("selected", "selected_endpoint"):
            sel_val = node.get(sel_key)
            if isinstance(sel_val, Mapping):
                found = _provider_from_endpoint_obj(sel_val)
                if found is not None:
                    return found
        for val in node.values():
            if isinstance(val, (Mapping, list, tuple)):
                found = _find_selected_provider(val, depth=depth + 1)
                if found is not None:
                    return found
    elif isinstance(node, (list, tuple)):
        for item in node:
            if isinstance(item, (Mapping, list, tuple)):
                found = _find_selected_provider(item, depth=depth + 1)
                if found is not None:
                    return found
    return None


def _extract_served_provider(resp_data: Mapping[str, Any]) -> str | None:
    """Yanittaki ust duzey `provider` veya `openrouter_metadata` saglayicisini dondurur."""
    top_provider = _nonempty_str(resp_data.get("provider"))
    if top_provider is not None:
        return top_provider
    meta = resp_data.get("openrouter_metadata")
    if meta is None:
        return None
    return _find_selected_provider(meta)


def _matches_or_provider(served_provider: str, or_provider: str) -> bool:
    return or_provider.strip().lower() in served_provider.lower()


def _parse_chat_completion(
    resp_data: dict[str, Any],
    label: str,
) -> dict[str, Any]:
    """Chat completions yanitini ayristirir ve dusunme alanlarini denetler."""
    choices = resp_data.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise DeepSeekError(f"{label}: API yanitinda gecerli choices[0] yok")
    choice0 = choices[0]
    msg = choice0.get("message")
    if not isinstance(msg, dict):
        raise DeepSeekError(f"{label}: API yanitinda choices[0].message dict degil")

    reasoning_raw = msg.get("reasoning")
    if reasoning_raw is None or reasoning_raw == "":
        reasoning_field_empty = True
    elif isinstance(reasoning_raw, str):
        reasoning_field_empty = False
    else:
        raise DeepSeekError(
            f"{label}: choices[0].message.reasoning dize veya None olmali, gelen={type(reasoning_raw).__name__}"
        )

    rc_raw = msg.get("reasoning_content")
    if rc_raw is None or rc_raw == "":
        reasoning_content_empty = True
    elif isinstance(rc_raw, str):
        reasoning_content_empty = False
    else:
        raise DeepSeekError(
            f"{label}: choices[0].message.reasoning_content dize veya None olmali, gelen={type(rc_raw).__name__}"
        )

    rd_raw = msg.get("reasoning_details")
    if rd_raw is None or (isinstance(rd_raw, list) and len(rd_raw) == 0):
        reasoning_details_empty = True
    elif isinstance(rd_raw, list):
        reasoning_details_empty = False
    else:
        raise DeepSeekError(
            f"{label}: choices[0].message.reasoning_details liste veya None olmali, gelen={type(rd_raw).__name__}"
        )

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

    ctd_raw = usage.get("completion_tokens_details")
    if ctd_raw is None:
        reasoning_tokens: int | None = None
    elif isinstance(ctd_raw, dict):
        reasoning_tokens = _optional_exact_int(
            ctd_raw.get("reasoning_tokens"), "reasoning_tokens", label
        )
        if reasoning_tokens is not None and reasoning_tokens < 0:
            raise DeepSeekError(
                f"{label}: 'reasoning_tokens' >= 0 olmali, gelen={reasoning_tokens}"
            )
    else:
        raise DeepSeekError(f"{label}: API yanitinda gecersiz 'completion_tokens_details' alani")

    cost_raw = usage.get("cost")
    if cost_raw is None:
        cost: float | None = None
    elif _is_finite_real(cost_raw):
        cost = float(cost_raw)
    else:
        raise DeepSeekError(f"{label}: API yanitinda gecersiz 'usage.cost': {cost_raw!r}")

    finish_reason = choice0.get("finish_reason")
    if finish_reason is not None and not isinstance(finish_reason, str):
        raise DeepSeekError(f"{label}: gecersiz finish_reason: {finish_reason!r}")

    request_id = resp_data.get("id")
    if request_id is not None and not isinstance(request_id, str):
        request_id = str(request_id)

    thinking_reasons: list[str] = []
    if not reasoning_field_empty:
        thinking_reasons.append("message.reasoning bos degil")
    if not reasoning_content_empty:
        thinking_reasons.append("message.reasoning_content bos degil")
    if not reasoning_details_empty:
        thinking_reasons.append("message.reasoning_details bos degil")
    if reasoning_tokens is not None and reasoning_tokens > 0:
        thinking_reasons.append(f"reasoning_tokens={reasoning_tokens} (> 0)")

    return {
        "api_model": api_model,
        "system_fingerprint": sys_fp,
        "finish_reason": finish_reason,
        "usage": usage,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "reasoning_tokens": reasoning_tokens,
        "cost": cost,
        "request_id": request_id,
        "reasoning_empty": not thinking_reasons,
        "reasoning_field_empty": reasoning_field_empty,
        "reasoning_content_empty": reasoning_content_empty,
        "reasoning_details_empty": reasoning_details_empty,
        "thinking_reasons": thinking_reasons,
        "served_provider": _extract_served_provider(resp_data),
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
    *,
    expected_model: str,
    expected_provider: str,
    expected_reasoning_effort: str = REASONING_NONE,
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
            rec_effort = rec.get("reasoning_effort")
            if expected_reasoning_effort == REASONING_HIGH:
                same = (
                    rec.get("model") == expected_model
                    and rec.get("provider") == expected_provider
                    and rec_effort == REASONING_HIGH
                    and rec_temp is None
                    and _is_exact_int(rec_max_tok)
                    and rec_max_tok == int(expected_max_tokens[vid])
                )
            else:
                same = (
                    rec.get("model") == expected_model
                    and rec.get("provider") == expected_provider
                    and (rec_effort is None or rec_effort == REASONING_NONE)
                    and _is_finite_real(rec_temp)
                    and math.isclose(float(rec_temp), TEMPERATURE, rel_tol=1e-9, abs_tol=1e-9)
                    and _is_exact_int(rec_max_tok)
                    and rec_max_tok == int(expected_max_tokens[vid])
                )
            if not same:
                raise DeepSeekError(
                    f"{ctx}: devam uyumsuzlugu (model={rec.get('model')!r}, "
                    f"provider={rec.get('provider')!r}, reasoning_effort={rec_effort!r}, "
                    f"temperature={rec_temp!r}, max_tokens={rec_max_tok!r})"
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


def _summarize_output_file(out_path: Path) -> tuple[int, int, int, int, int, int, int, float]:
    """Cikti JSONL dosyasindan ozet sayaclari hesaplar."""
    n_rows = n_length = n_empty = total_pt = total_ct = total_rt = n_zero_rt = 0
    total_cost = 0.0
    if not out_path.exists():
        return n_rows, n_length, n_empty, total_pt, total_ct, total_rt, n_zero_rt, total_cost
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
            rt_raw = rec.get("reasoning_tokens")
            if rt_raw is None or int(rt_raw) == 0:
                n_zero_rt += 1
            total_rt += int(rt_raw or 0)
            if rec.get("cost") is not None:
                total_cost += float(rec["cost"])
    return n_rows, n_length, n_empty, total_pt, total_ct, total_rt, n_zero_rt, total_cost


# ---- Kipler ----------------------------------------------------------------


def _build_headers(api_key: str, cfg: _RouteConfig) -> dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": f"Bearer {api_key}",
    }
    headers.update(cfg.extra_headers)
    return headers


def _check_served_provider(
    parsed: Mapping[str, Any],
    cfg: _RouteConfig,
    label: str,
    *,
    strict_raise: bool,
) -> bool:
    """OpenRouter yolunda yaniti veren saglayiciyi denetler.

    Donus: uyusmazlik varsa `False` (yalniz `strict_raise=False` iken), aksi halde `True`.
    """
    if cfg.route != ROUTE_OPENROUTER or cfg.or_provider is None:
        return True
    served = parsed["served_provider"]
    if served is None:
        print(
            f"UYARI ({label}): served_provider yanitta bulunamadi; "
            f"allow_fallbacks=False ile devam ediliyor",
            file=sys.stderr,
        )
        return True
    if not _matches_or_provider(served, cfg.or_provider):
        msg = (
            f"{label}: yaniti veren saglayici uyumsuz "
            f"(beklenen={cfg.or_provider!r}, gelen={served!r})"
        )
        if strict_raise:
            raise DeepSeekError(msg)
        print(f"HATA ({msg})", file=sys.stderr)
        return False
    return True


def run_probe(
    *,
    prompts_path: Path,
    probe_out: Path,
    api_key: str,
    post_json: PostJsonFn,
    sleep_fn: Callable[[float], None],
    route: str = ROUTE_OPENROUTER,
    or_provider: str = DEFAULT_OR_PROVIDER,
    reasoning_effort: str = REASONING_NONE,
    high_budget: int = HIGH_MAX_TOKENS,
) -> int:
    """Istem dosyasini yalnizca SHA/satir icin dogrular ve sabit deneme istegi gonderir."""
    _validate_reasoning_effort(route, reasoning_effort, high_budget)
    cfg = _resolve_route_config(route, or_provider)
    arm = _resolve_arm_config(reasoning_effort, high_budget)
    rows, prompts_sha256 = load_and_verify_prompts(prompts_path)
    headers = _build_headers(api_key, cfg)
    probe_max_tokens = high_budget if reasoning_effort == REASONING_HIGH else PROBE_MAX_TOKENS
    req_body = build_request_body(
        PROBE_MESSAGES,
        probe_max_tokens,
        route=cfg.route,
        or_provider=cfg.or_provider or DEFAULT_OR_PROVIDER,
        reasoning_effort=reasoning_effort,
        high_budget=high_budget,
    )
    requested_at_utc = _utc_now_iso()

    res = _post_with_retries(
        post_json=post_json,
        sleep_fn=sleep_fn,
        url=cfg.url,
        headers=headers,
        body=req_body,
        api_key=api_key,
        label="probe",
        timeout_s=arm.timeout_s,
    )
    if res is None:
        raise DeepSeekError("probe: yeniden denemeler tukendi, API yanit vermedi")

    resp_data, retries, wall_s = res
    parsed = _parse_chat_completion(resp_data, "probe")
    preview = redact_secrets(parsed["content"][:200], api_key)

    probe_doc: dict[str, Any] = {
        "mode": "probe",
        "route": cfg.route,
        "tag": arm.tag,
        "model": cfg.model,
        "provider": cfg.provider,
        "or_provider": cfg.or_provider,
        "served_provider": parsed["served_provider"],
        "url": cfg.url,
        "base_url": BASE_URL if cfg.route == ROUTE_DEEPSEEK else cfg.url,
        "prompts_file": str(PROMPTS_FILE.as_posix()),
        "prompts_sha256": prompts_sha256,
        "n_prompts": len(rows),
        "requested_at_utc": requested_at_utc,
        "request_id": parsed["request_id"],
        "api_model": parsed["api_model"],
        "system_fingerprint": parsed["system_fingerprint"],
        "finish_reason": parsed["finish_reason"],
        "usage": parsed["usage"],
        "reasoning_tokens": parsed["reasoning_tokens"],
        "cost": parsed["cost"],
        "reasoning_empty": parsed["reasoning_empty"],
        "reasoning_field_empty": parsed["reasoning_field_empty"],
        "reasoning_content_empty": parsed["reasoning_content_empty"],
        "reasoning_details_empty": parsed["reasoning_details_empty"],
        "response_preview": preview,
        "retries": retries,
        "wall_s": round(wall_s, 4),
    }
    if reasoning_effort == REASONING_HIGH:
        probe_doc["reasoning_effort"] = REASONING_HIGH
        probe_doc["max_tokens"] = probe_max_tokens

    probe_out.parent.mkdir(parents=True, exist_ok=True)
    probe_out.write_text(
        json.dumps(probe_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    print(
        f"PROBE: route={cfg.route}, "
        f"served_provider={parsed['served_provider']!r}, "
        f"api_model={parsed['api_model']}, "
        f"system_fingerprint={parsed['system_fingerprint']!r}, "
        f"finish_reason={parsed['finish_reason']!r}, "
        f"dusunme_bos={parsed['reasoning_empty']}, "
        f"reasoning_content_bos={parsed['reasoning_content_empty']}, "
        f"reasoning_bos={parsed['reasoning_field_empty']}, "
        f"reasoning_details_bos={parsed['reasoning_details_empty']}, "
        f"reasoning_tokens={parsed['reasoning_tokens']!r}, "
        f"cost={parsed['cost']!r}, "
        f"usage={json.dumps(parsed['usage'], ensure_ascii=False)}"
    )
    print(f"PROBE yanit_onizleme (<=200): {preview!r}")
    print(f"PROBE yazildi -> {probe_out}")

    provider_ok = _check_served_provider(parsed, cfg, "probe", strict_raise=False)
    if reasoning_effort == REASONING_HIGH:
        if not provider_ok:
            return 1
        rt = parsed["reasoning_tokens"]
        if rt is None or rt == 0:
            if high_budget == HIGH_MAX_TOKENS_64K:
                print(
                    f"UYARI (probe): reasoning_tokens={rt!r} "
                    f"({arm.tag} kolunda durma nedeni degil)",
                    file=sys.stderr,
                )
                return 0
            print(
                f"UYARI (probe): reasoning_tokens={rt!r} (high kipinde > 0 bekleniyordu; "
                f"olcum degil, Ibrahime sorulacak)",
                file=sys.stderr,
            )
            return 3
        return 0
    if not parsed["reasoning_empty"]:
        reasons = ", ".join(parsed["thinking_reasons"])
        print(
            f"HATA (probe): dusunme alani dolu ({reasons}); dusunme kipi kapanmamis!",
            file=sys.stderr,
        )
        return 1
    if not provider_ok:
        return 1
    return 0


def run_production(
    *,
    prompts_path: Path,
    out_path: Path,
    api_key: str,
    post_json: PostJsonFn,
    sleep_fn: Callable[[float], None],
    route: str = ROUTE_OPENROUTER,
    or_provider: str = DEFAULT_OR_PROVIDER,
    reasoning_effort: str = REASONING_NONE,
    high_budget: int = HIGH_MAX_TOKENS,
) -> int:
    """32 istemi sirayla API'ye gonderir, her yaniti aninda diske yazar."""
    _validate_reasoning_effort(route, reasoning_effort, high_budget)
    cfg = _resolve_route_config(route, or_provider)
    arm = _resolve_arm_config(reasoning_effort, high_budget)
    rows, _ = load_and_verify_prompts(prompts_path)
    if reasoning_effort == REASONING_HIGH:
        expected_max_tokens = {r["vuln_id"]: high_budget for r in rows}
    else:
        expected_max_tokens = {r["vuln_id"]: int(r["max_new_tokens"]) for r in rows}

    done, expected_api_model, expected_sys_fp, needs_nl = _load_resume_state(
        out_path,
        expected_max_tokens,
        expected_model=cfg.model,
        expected_provider=cfg.provider,
        expected_reasoning_effort=reasoning_effort,
    )

    headers = _build_headers(api_key, cfg)

    todo = [r for r in rows if (r["vuln_id"], 0) not in done]
    print(
        f"BASLA ({arm.tag}, route={cfg.route}): toplam={len(rows)}, daha_once_tamamlanan={len(done)}, "
        f"gonderilecek={len(todo)}"
    )

    for idx, r in enumerate(todo, start=1):
        vid = r["vuln_id"]
        req_max_tokens = (
            high_budget if reasoning_effort == REASONING_HIGH else int(r["max_new_tokens"])
        )
        req_body = build_request_body(
            r["messages"],
            req_max_tokens,
            route=cfg.route,
            or_provider=cfg.or_provider or DEFAULT_OR_PROVIDER,
            reasoning_effort=reasoning_effort,
            high_budget=high_budget,
        )
        requested_at_utc = _utc_now_iso()

        res = _post_with_retries(
            post_json=post_json,
            sleep_fn=sleep_fn,
            url=cfg.url,
            headers=headers,
            body=req_body,
            api_key=api_key,
            label=vid,
            timeout_s=arm.timeout_s,
        )
        if res is None:
            continue

        resp_data, retries, wall_s = res
        parsed = _parse_chat_completion(resp_data, vid)

        if reasoning_effort == REASONING_HIGH:
            rt = parsed["reasoning_tokens"]
            if rt is None or rt == 0:
                print(
                    f"UYARI ({vid}): reasoning_tokens={rt!r} (high kipinde 0/yok)",
                    file=sys.stderr,
                )
        elif not parsed["reasoning_empty"]:
            reasons = ", ".join(parsed["thinking_reasons"])
            raise DeepSeekError(
                f"{vid}: dusunme alani dolu ({reasons}); kosu durduruldu"
            )

        _check_served_provider(parsed, cfg, vid, strict_raise=True)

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
            "model": cfg.model,
            "api_model": parsed["api_model"],
            "system_fingerprint": parsed["system_fingerprint"],
            "provider": cfg.provider,
            "prompt_version": r["prompt_version"],
            "context_strategy": r["context_strategy"],
            "context": r["context"],
            "temperature": None if reasoning_effort == REASONING_HIGH else TEMPERATURE,
            "top_p": None,
            "max_tokens": req_max_tokens,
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
        if reasoning_effort == REASONING_HIGH:
            rec["max_new_tokens"] = int(r["max_new_tokens"])
            rec["reasoning_effort"] = REASONING_HIGH
        if cfg.route == ROUTE_OPENROUTER:
            rec["served_provider"] = parsed["served_provider"]
            rec["reasoning_tokens"] = parsed["reasoning_tokens"]
            rec["cost"] = parsed["cost"]
        for key in EVIDENCE_FIELDS:
            if key in r:
                rec[key] = r[key]

        needs_nl = _append_jsonl_synced(out_path, rec, needs_nl)
        done.add((vid, 0))
        print(
            f"[{idx}/{len(todo)}] {vid}: finish_reason={parsed['finish_reason']}, "
            f"retries={retries}, wall_s={rec['wall_s']}"
        )

    n_rows, n_length, n_empty, total_pt, total_ct, total_rt, n_zero_rt, total_cost = (
        _summarize_output_file(out_path)
    )
    final_missing = [r["vuln_id"] for r in rows if (r["vuln_id"], 0) not in done]
    if reasoning_effort == REASONING_HIGH:
        print(
            f"OZET ({arm.tag}): yazilan={n_rows}/{EXPECTED_PROMPTS_COUNT}, "
            f"eksik={len(final_missing)}, "
            f"finish_reason=length={n_length}/{n_rows}, "
            f"bos_yanit={n_empty}/{n_rows}, "
            f"prompt_tokens={total_pt}, completion_tokens={total_ct}, "
            f"reasoning_tokens={total_rt}, "
            f"reasoning_tokens_sifir={n_zero_rt}/{n_rows}, cost={total_cost:.6f}"
        )
    else:
        print(
            f"OZET ({arm.tag}): yazilan={n_rows}/{EXPECTED_PROMPTS_COUNT}, "
            f"eksik={len(final_missing)}, "
            f"finish_reason=length={n_length}/{n_rows}, "
            f"bos_yanit={n_empty}/{n_rows}, "
            f"prompt_tokens={total_pt}, completion_tokens={total_ct}, "
            f"reasoning_tokens={total_rt}, cost={total_cost:.6f}"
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
        "--route",
        choices=VALID_ROUTES,
        default=ROUTE_OPENROUTER,
        help="API erisim yolu: openrouter (varsayilan) veya deepseek (dogrudan)",
    )
    ap.add_argument(
        "--or-provider",
        default=DEFAULT_OR_PROVIDER,
        help=f"OpenRouter saglayici kimligi (varsayilan: {DEFAULT_OR_PROVIDER})",
    )
    ap.add_argument(
        "--reasoning-effort",
        choices=VALID_REASONING_EFFORTS,
        default=REASONING_NONE,
        help="Dusunme duzeyi: none (varsayilan) veya high (yalniz --route openrouter)",
    )
    ap.add_argument(
        "--high-budget",
        type=int,
        choices=VALID_HIGH_BUDGETS,
        default=HIGH_MAX_TOKENS,
        help=(
            f"high dusunme kipinde max_tokens butcesi: "
            f"{', '.join(str(b) for b in VALID_HIGH_BUDGETS)} "
            f"(varsayilan: {HIGH_MAX_TOKENS}; yalniz --reasoning-effort high ile anlamli)"
        ),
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
    transport = post_json if post_json is not None else default_post_json
    sleeper = sleep_fn if sleep_fn is not None else time.sleep

    resolved_key: str | None = None
    api_key_env = OPENROUTER_API_KEY_ENV if args.route == ROUTE_OPENROUTER else API_KEY_ENV
    try:
        _validate_reasoning_effort(args.route, args.reasoning_effort, args.high_budget)
        arm = _resolve_arm_config(args.reasoning_effort, args.high_budget)
        out_path = args.out if args.out is not None else (ROOT / arm.default_out)
        probe_out = args.probe_out if args.probe_out is not None else (ROOT / arm.default_probe_out)
        cfg = _resolve_route_config(args.route, args.or_provider)
        api_key_env = cfg.api_key_env
        resolved_key = resolve_api_key(
            cfg.api_key_env,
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
                route=cfg.route,
                or_provider=cfg.or_provider or DEFAULT_OR_PROVIDER,
                reasoning_effort=args.reasoning_effort,
                high_budget=args.high_budget,
            )
        return run_production(
            prompts_path=prompts_path,
            out_path=out_path,
            api_key=resolved_key,
            post_json=transport,
            sleep_fn=sleeper,
            route=cfg.route,
            or_provider=cfg.or_provider or DEFAULT_OR_PROVIDER,
            reasoning_effort=args.reasoning_effort,
            high_budget=args.high_budget,
        )
    except (DeepSeekError, OSError, ValueError, RuntimeError) as exc:
        secret = resolved_key or os.environ.get(api_key_env)
        safe_msg = redact_secrets(str(exc), secret)
        print(f"HATA: {safe_msg}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
