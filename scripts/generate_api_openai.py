"""AEGIS Hafta 12 K1 kapasite kolu, RQ2/RQ3 Astra kollari ve RQ4 K3 (GPT-6.2 Astra, API) uretim betigi.

Kipler (`--mode`):
  - `probe` (varsayilan): Istem dosyasinin SHA-256 ve satir sayisini dogrular;
    istem dosyasindan olmayan sabit kisa bir mesajla API yapilandirmasini
    denetler, sonucu `probe_w12-gpt.json` (veya `--evidence-arm` icin
    `data/results/rq23_astra/probe_<deney>.json`) dosyasina yazar.
  - `run`: Varsayilan olarak `w12-gpt-taint-v2-r1` (`reasoning_effort=medium`, `n=1`)
    kolu icin 32 istemi sirayla secilen yol uzerinden (`openrouter` varsayilan veya
    `openai`) `/chat/completions` uc noktasina gonderir ve JSONL olarak yazar.
  - `--evidence-arm {taint_topk,loc_v2,loc_naive,taint_naive}` (yalnizca
    `--route openrouter`; `--mode probe` ve `--mode run`): RQ2/RQ3 Astra
    kolunun sabit 32 satirlik istem dosyasini on kayit SHA-256 ozetiyle
    dogrular, Tur 1 sema ve devam kurallariyla OpenRouter uzerinden uretir.
  - `--k3-round {2,3} --k3-arm {typed,untyped}` (yalnizca `--mode run` ve
    `--route openrouter`): `w12-k3-{arm}-gpt-r{t}` deneyinin tur istem dosyasini
    dogrulayarak OpenRouter uzerinden uretim yapar.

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
from typing import Any, Callable, Iterator, Mapping, Sequence

try:
    from dotenv import load_dotenv as _dotenv_load
except ImportError:  # pragma: no cover - python-dotenv opsiyonel olabilir
    _dotenv_load = None

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis.generator import canonical_messages_sha256  # noqa: E402
from aegis.k3_outputs import RECORD_FIELDS  # noqa: E402

# ---- Sabitler --------------------------------------------------------------

PROMPTS_FILE = Path("data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl")
EXPECTED_PROMPTS_SHA256 = "0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8"
EXPECTED_PROMPTS_COUNT = 32

TAG = "w12-gpt-taint-v2-r1"
DEFAULT_OUT = Path(f"data/outputs/outputs_{TAG}.jsonl")
DEFAULT_PROBE_OUT = Path("data/results/model4/probe_w12-gpt.json")

ROUTE_OPENROUTER = "openrouter"
ROUTE_OPENAI = "openai"
VALID_ROUTES: tuple[str, ...] = (ROUTE_OPENROUTER, ROUTE_OPENAI)

BASE_URL = "https://api.openai.com/v1"
CHAT_COMPLETIONS_PATH = "/chat/completions"
MODEL = "gpt-6.2-astra"
PROVIDER = "openai-api"

OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"
MODEL_OR = "openai/gpt-6.2-astra"
PROVIDER_OR = "openrouter-openai"
OR_PROVIDER = "openai"

REASONING_EFFORT = "medium"
MAX_COMPLETION_TOKENS = 64000
MAX_RETRIES = 5
REQUEST_TIMEOUT_S = 1800.0
BASE_BACKOFF_S = 2.0
MAX_BACKOFF_S = 60.0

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

K3_ROUNDS: tuple[int, ...] = (2, 3)
K3_ARMS: tuple[str, ...] = ("typed", "untyped")
K3_PROMPTS_DIR = Path("data/prompts/k3_astra")


@dataclass(frozen=True)
class EvidenceArmSpec:
    """RQ2/RQ3 Astra kanit secim kolunun sabit on kayit girdileri."""

    arm: str
    experiment: str
    prompts_file: Path
    expected_sha256: str


EVIDENCE_ARMS: dict[str, EvidenceArmSpec] = {
    "taint_topk": EvidenceArmSpec(
        arm="taint_topk",
        experiment="w12-gpt-taint-topk-r1",
        prompts_file=Path("data/prompts/aegis_evidence_v1_taint_topk_b6000.jsonl"),
        expected_sha256="f887889317fd466733861aee024935ad36e6733f8489ae5285c9502fdb5fe69a",
    ),
    "loc_v2": EvidenceArmSpec(
        arm="loc_v2",
        experiment="w12-gpt-loc-v2-r1",
        prompts_file=Path("data/prompts/aegis_evidence_v1_loc_v2_b6000.jsonl"),
        expected_sha256="3c097ee55b2ceb3cb30e3b89b5330f3a519d6cf3da7964b4aee79c0a5c554aac",
    ),
    "loc_naive": EvidenceArmSpec(
        arm="loc_naive",
        experiment="w12-gpt-loc-naive-r1",
        prompts_file=Path("data/prompts/aegis_evidence_v1_loc_naive_b6000.jsonl"),
        expected_sha256="2eab9765539b1223ac1ee7cb4ae2e2fdb84849c28c3a211aecd617735d343a8b",
    ),
    "taint_naive": EvidenceArmSpec(
        arm="taint_naive",
        experiment="w12-gpt-taint-naive-r1",
        prompts_file=Path("data/prompts/aegis_evidence_v1_taint_naive_b6000.jsonl"),
        expected_sha256="fda59f7aca4efde6ae646827245318ac66ee9ed038d4f21d17c6febcf2267e16",
    ),
}
EVIDENCE_ARM_NAMES: tuple[str, ...] = tuple(EVIDENCE_ARMS.keys())
RQ23_PROBE_DIR = Path("data/results/rq23_astra")

API_KEY_ENV = "OPENAI_API_KEY"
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


class OpenAIError(RuntimeError):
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


def _resolve_route_config(route: str) -> _RouteConfig:
    """Secilen API erisim yoluna gore uc nokta, model ve saglayici ayarlarini doner."""
    if route == ROUTE_OPENROUTER:
        return _RouteConfig(
            route=ROUTE_OPENROUTER,
            url=OPENROUTER_URL,
            model=MODEL_OR,
            provider=PROVIDER_OR,
            api_key_env=OPENROUTER_API_KEY_ENV,
            or_provider=OR_PROVIDER,
            extra_headers={"X-OpenRouter-Metadata": "enabled"},
        )
    if route == ROUTE_OPENAI:
        return _RouteConfig(
            route=ROUTE_OPENAI,
            url=f"{BASE_URL.rstrip('/')}{CHAT_COMPLETIONS_PATH}",
            model=MODEL,
            provider=PROVIDER,
            api_key_env=API_KEY_ENV,
            or_provider=None,
            extra_headers={},
        )
    raise OpenAIError(f"Gecersiz erisim yolu (--route): {route!r}")


# ---- Yardimcilar -----------------------------------------------------------


def redact_secrets(text: str, api_key: str | Sequence[str | None] | None) -> str:
    """Metindeki Bearer/Authorization basliklarini ve API anahtarlarini maskeler."""
    cleaned = _AUTH_JSON_RE.sub(r"\1[REDACTED]\3", text)
    cleaned = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    keys: Sequence[str | None]
    if api_key is None:
        keys = ()
    elif isinstance(api_key, str):
        keys = (api_key,)
    else:
        keys = api_key
    for key in keys:
        if key:
            cleaned = cleaned.replace(key, "[REDACTED]")
    return cleaned


def _secret_candidates(primary_key: str | None = None) -> tuple[str | None, ...]:
    return (
        primary_key,
        os.environ.get(API_KEY_ENV),
        os.environ.get(OPENROUTER_API_KEY_ENV),
    )


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"gecersiz JSON sabiti: {token}")


def _loads_strict_json(raw: str, ctx: str) -> Any:
    try:
        return json.loads(raw, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        raise OpenAIError(f"{ctx}: bozuk JSON satiri: {exc}") from None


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
        raise OpenAIError(f"{ctx}: {field_name!r} tamsayi veya None olmali, gelen={val!r}")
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
        raise OpenAIError(
            f"API anahtari eksik: {api_key_env} ortamda veya .env dosyasinda tanimli degil"
        )
    return key


def k3_experiment_name(arm: str, repair_round: int) -> str:
    """RQ4 Astra tur deney adini doner: `w12-k3-{arm}-gpt-r{t}`."""
    if arm not in K3_ARMS:
        raise OpenAIError(f"Gecersiz --k3-arm: {arm!r}")
    if not _is_exact_int(repair_round) or repair_round not in K3_ROUNDS:
        raise OpenAIError(f"Gecersiz --k3-round: {repair_round!r}")
    return f"w12-k3-{arm}-gpt-r{repair_round}"


def default_k3_paths(arm: str, repair_round: int) -> tuple[str, Path, Path]:
    """K3 turu icin `(deney_adi, goreli_istem_yolu, goreli_cikti_yolu)` doner."""
    exp = k3_experiment_name(arm, repair_round)
    return (
        exp,
        K3_PROMPTS_DIR / f"{exp}.prompts.jsonl",
        Path(f"data/outputs/outputs_{exp}.jsonl"),
    )


def get_evidence_arm_spec(arm: str) -> EvidenceArmSpec:
    """Verilen `--evidence-arm` kolunun sabit esleme kaydini doner."""
    if arm not in EVIDENCE_ARMS:
        raise OpenAIError(f"Gecersiz --evidence-arm: {arm!r}")
    return EVIDENCE_ARMS[arm]


def default_evidence_paths(arm: str) -> tuple[str, Path, Path, Path]:
    """RQ2/RQ3 Astra kolu icin `(deney_adi, istem, cikti, probe)` goreli yollarini doner."""
    spec = get_evidence_arm_spec(arm)
    return (
        spec.experiment,
        spec.prompts_file,
        Path(f"data/outputs/outputs_{spec.experiment}.jsonl"),
        RQ23_PROBE_DIR / f"probe_{spec.experiment}.json",
    )


def _validate_messages(msgs: Any, ctx: str, *, strict_keys: bool = False) -> None:
    if not isinstance(msgs, list) or not msgs:
        raise OpenAIError(f"{ctx}: messages gecersiz")
    for m in msgs:
        if not isinstance(m, dict):
            raise OpenAIError(f"{ctx}: messages gecersiz")
        if strict_keys and set(m.keys()) != {"role", "content"}:
            raise OpenAIError(f"{ctx}: messages gecersiz")
        role = m.get("role")
        content = m.get("content")
        if not isinstance(role, str) or not role.strip() or not isinstance(content, str):
            raise OpenAIError(f"{ctx}: messages gecersiz")


def _split_jsonl_lines(text: str) -> list[str]:
    """JSONL metnini yalnizca `\\n` (ve `\\r\\n`) satir sonlarinda boler.

    `str.splitlines` U+2028, U+2029, U+0085, `\\x0b`, `\\x0c` ve `\\x1c`-`\\x1e`
    karakterlerinde de boler; JSON dizesinde kacissiz gecen boyle bir karakter
    kaydi ikiye ayirirdi. Sondaki bos parca ve bos satirlar cagiranda atlanir.
    """
    return [ln[:-1] if ln.endswith("\r") else ln for ln in text.split("\n")]


def load_and_verify_prompts(
    prompts_path: Path,
    *,
    expected_sha256: str = EXPECTED_PROMPTS_SHA256,
    expected_count: int = EXPECTED_PROMPTS_COUNT,
) -> tuple[list[dict[str, Any]], str]:
    """Istem dosyasinin SHA-256 ozetini, satir sayisini ve alanlarini dogrular."""
    if not prompts_path.is_file():
        raise OpenAIError(f"Istem dosyasi bulunamadi: {prompts_path}")
    raw_bytes = prompts_path.read_bytes()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if sha256 != expected_sha256:
        raise OpenAIError(
            f"{prompts_path}: istem SHA-256 uyusmuyor "
            f"(beklenen={expected_sha256}, gelen={sha256})"
        )

    text = raw_bytes.decode("utf-8")
    rows: list[dict[str, Any]] = []
    seen_vids: set[str] = set()
    for lineno, line in enumerate(_split_jsonl_lines(text), start=1):
        if not line.strip():
            continue
        ctx = f"{prompts_path}:{lineno}"
        obj = _loads_strict_json(line, ctx)
        if not isinstance(obj, dict):
            raise OpenAIError(f"{ctx}: JSON nesnesi (dict) bekleniyor")
        vid = obj.get("vuln_id")
        if not isinstance(vid, str) or not vid.strip():
            raise OpenAIError(f"{ctx}: vuln_id eksik veya bos")
        if vid in seen_vids:
            raise OpenAIError(f"{ctx}: yinelenen vuln_id: {vid}")
        seen_vids.add(vid)
        max_new = obj.get("max_new_tokens")
        if not _is_exact_int(max_new) or max_new <= 0:
            raise OpenAIError(f"{ctx}: max_new_tokens gecersiz: {max_new!r}")
        _validate_messages(obj.get("messages"), ctx, strict_keys=False)
        rows.append(obj)

    if len(rows) != expected_count:
        raise OpenAIError(
            f"{prompts_path}: istem satir sayisi uyusmuyor "
            f"(beklenen={expected_count}, gelen={len(rows)})"
        )
    return rows, sha256


def load_and_verify_k3_prompts(
    prompts_path: Path,
    *,
    arm: str,
    repair_round: int,
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    """RQ4 K3 tur istem JSONL dosyasini deney, tur, kol ve kayit alanlariyla dogrular."""
    exp_name = k3_experiment_name(arm, repair_round)
    if not prompts_path.is_file():
        raise OpenAIError(f"Istem dosyasi bulunamadi: {prompts_path}")
    try:
        text = prompts_path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise OpenAIError(f"{prompts_path}: UTF-8 okuma hatasi: {exc}") from None

    rows: list[dict[str, Any]] = []
    sha_by_vid: dict[str, str] = {}
    for lineno, line in enumerate(_split_jsonl_lines(text), start=1):
        if not line.strip():
            continue
        ctx = f"{prompts_path}:{lineno}"
        obj = _loads_strict_json(line, ctx)
        if not isinstance(obj, dict):
            raise OpenAIError(f"{ctx}: JSON nesnesi (dict) bekleniyor")
        vid = obj.get("vuln_id")
        if not isinstance(vid, str) or not vid.strip():
            raise OpenAIError(f"{ctx}: vuln_id eksik veya bos")
        if vid in sha_by_vid:
            raise OpenAIError(f"{ctx}: yinelenen vuln_id: {vid}")
        if obj.get("experiment") != exp_name:
            raise OpenAIError(
                f"{ctx} ({vid}): experiment={obj.get('experiment')!r} != {exp_name!r}"
            )
        rec_round = obj.get("round")
        if not _is_exact_int(rec_round) or rec_round != repair_round:
            raise OpenAIError(f"{ctx} ({vid}): round={rec_round!r} != {repair_round}")
        if obj.get("feedback_arm") != arm:
            raise OpenAIError(
                f"{ctx} ({vid}): feedback_arm={obj.get('feedback_arm')!r} != {arm!r}"
            )
        _validate_messages(obj.get("messages"), ctx, strict_keys=True)
        for str_field in ("prompt_version", "context_strategy"):
            val = obj.get(str_field)
            if not isinstance(val, str) or not val.strip():
                raise OpenAIError(f"{ctx} ({vid}): {str_field} eksik veya bos")
        if "context" not in obj or not isinstance(obj["context"], list):
            raise OpenAIError(f"{ctx} ({vid}): context liste olmali")
        missing_rec = [k for k in RECORD_FIELDS if k not in obj]
        if missing_rec:
            raise OpenAIError(f"{ctx} ({vid}): eksik K3 alanlari: {missing_rec}")
        sha_by_vid[vid] = canonical_messages_sha256(obj["messages"])
        rows.append(obj)

    if not rows:
        raise OpenAIError(f"{prompts_path}: bos tur: skipped_empty_round dosyasini kullan")
    return rows, sha_by_vid


def build_request_body(
    messages: list[dict[str, Any]],
    *,
    route: str = ROUTE_OPENROUTER,
) -> dict[str, Any]:
    """On kayit Bolum 3.2, 3.2a ve 3.2b sozlesmesine uygun tam istek govdesini kurar."""
    if route == ROUTE_OPENROUTER:
        return {
            "model": MODEL_OR,
            "messages": messages,
            "reasoning": {"effort": REASONING_EFFORT},
            "max_tokens": MAX_COMPLETION_TOKENS,
            "provider": {
                "order": [OR_PROVIDER],
                "allow_fallbacks": False,
                "require_parameters": True,
            },
        }
    if route == ROUTE_OPENAI:
        return {
            "model": MODEL,
            "messages": messages,
            "reasoning_effort": REASONING_EFFORT,
            "max_completion_tokens": MAX_COMPLETION_TOKENS,
        }
    raise OpenAIError(f"Gecersiz erisim yolu (--route): {route!r}")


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
    return redact_secrets(raw, _secret_candidates(api_key))[:500]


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
    tukendiyse `None`. 429 disi 4xx veya gecersiz 200 yanitinda `OpenAIError` firlatir.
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
            retryable_reason = redact_secrets(
                f"{type(exc).__name__}: {exc}", _secret_candidates(api_key)
            )
        else:
            if status == 200:
                if not isinstance(resp_body, dict):
                    detail = redact_secrets(str(resp_body), _secret_candidates(api_key))[:300]
                    raise OpenAIError(f"{label}: HTTP 200 JSON nesnesi degil: {detail}")
                return resp_body, attempt, time.monotonic() - t_start
            if status == 429 or 500 <= status < 600:
                retryable_reason = f"HTTP {status}: {_format_error_detail(resp_body, api_key)}"
            elif 400 <= status < 500:
                detail = _format_error_detail(resp_body, api_key)
                raise OpenAIError(
                    f"{label}: yeniden denenmeyen HTTP {status} hatasi: {detail}"
                )
            else:
                detail = _format_error_detail(resp_body, api_key)
                raise OpenAIError(f"{label}: beklenmeyen HTTP {status} yaniti: {detail}")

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
    return served_provider.strip().lower() == or_provider.strip().lower()


def _parse_chat_completion(
    resp_data: dict[str, Any],
    label: str,
) -> dict[str, Any]:
    """Chat completions yanitini ve `usage.completion_tokens_details.reasoning_tokens`'i ayristirir."""
    choices = resp_data.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise OpenAIError(f"{label}: API yanitinda gecerli choices[0] yok")
    choice0 = choices[0]
    msg = choice0.get("message")
    if not isinstance(msg, dict):
        raise OpenAIError(f"{label}: API yanitinda choices[0].message dict degil")

    content_raw = msg.get("content")
    if content_raw is None:
        content = ""
    elif isinstance(content_raw, str):
        content = content_raw
    else:
        raise OpenAIError(
            f"{label}: choices[0].message.content dize veya None olmali, gelen={type(content_raw).__name__}"
        )

    api_model = resp_data.get("model")
    if not isinstance(api_model, str) or not api_model.strip():
        raise OpenAIError(f"{label}: API yanitinda gecerli 'model' alani yok: {api_model!r}")

    sys_fp = resp_data.get("system_fingerprint")
    if sys_fp is not None and not isinstance(sys_fp, str):
        raise OpenAIError(
            f"{label}: API yanitinda gecersiz 'system_fingerprint': {sys_fp!r}"
        )

    usage_raw = resp_data.get("usage")
    if usage_raw is None:
        usage: dict[str, Any] = {}
    elif isinstance(usage_raw, dict):
        usage = usage_raw
    else:
        raise OpenAIError(f"{label}: API yanitinda gecersiz 'usage' alani")

    prompt_tokens = _optional_exact_int(usage.get("prompt_tokens"), "prompt_tokens", label)
    completion_tokens = _optional_exact_int(
        usage.get("completion_tokens"), "completion_tokens", label
    )

    details_raw = usage.get("completion_tokens_details")
    if details_raw is None:
        reasoning_tokens: int | None = None
    elif isinstance(details_raw, dict):
        reasoning_tokens = _optional_exact_int(
            details_raw.get("reasoning_tokens"), "reasoning_tokens", label
        )
    else:
        raise OpenAIError(f"{label}: API yanitinda gecersiz 'completion_tokens_details' alani")

    cost_raw = usage.get("cost")
    if cost_raw is None:
        cost: float | None = None
    elif _is_finite_real(cost_raw):
        cost = float(cost_raw)
    else:
        raise OpenAIError(f"{label}: API yanitinda gecersiz 'usage.cost': {cost_raw!r}")

    finish_reason = choice0.get("finish_reason")
    if finish_reason is not None and not isinstance(finish_reason, str):
        raise OpenAIError(f"{label}: gecersiz finish_reason: {finish_reason!r}")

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
        "reasoning_tokens": reasoning_tokens,
        "cost": cost,
        "request_id": request_id,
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


def _iter_resume_records(
    out_path: Path,
    valid_vids: Mapping[str, Any],
) -> Iterator[tuple[str, dict[str, Any], str, tuple[str, int]]]:
    with open(out_path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            ctx = f"{out_path}:{lineno}"
            rec = _loads_strict_json(line, ctx)
            if not isinstance(rec, dict):
                raise OpenAIError(f"{ctx}: JSON nesnesi (dict) bekleniyor")
            vid = rec.get("vuln_id")
            sample_idx = rec.get("sample_idx")
            if (
                not isinstance(vid, str)
                or vid not in valid_vids
                or not _is_exact_int(sample_idx)
                or sample_idx != 0
            ):
                raise OpenAIError(
                    f"{ctx}: devam kaydi gecersiz kimlik (vuln_id={vid!r}, sample_idx={sample_idx!r})"
                )
            yield ctx, rec, vid, (vid, sample_idx)


def _check_resume_model_fp(
    rec: Mapping[str, Any],
    expected_api_model: Any,
    ctx: str,
) -> Any:
    rec_api_model = rec.get("api_model")
    if not isinstance(rec_api_model, str) or not rec_api_model.strip():
        raise OpenAIError(f"{ctx}: devam kaydinda gecerli api_model yok")
    rec_sys_fp = rec.get("system_fingerprint")
    if rec_sys_fp is not None and not isinstance(rec_sys_fp, str):
        raise OpenAIError(f"{ctx}: devam kaydinda gecersiz system_fingerprint")
    if expected_api_model is _UNSET:
        return rec_api_model
    if rec_api_model != expected_api_model:
        raise OpenAIError(
            f"{ctx}: mevcut kayitlarda api_model tutarsiz "
            f"({expected_api_model!r} != {rec_api_model!r})"
        )
    return expected_api_model


_PROVENANCE_FIELDS: tuple[str, ...] = ("prompt_version", "context_strategy", "context")


def _check_resume_provenance(
    rec: Mapping[str, Any],
    prompt_row: Mapping[str, Any],
    ctx: str,
    *,
    expected_experiment: str | None,
    evidence_arm: str | None,
) -> None:
    """Tur 1 / `--evidence-arm` devam kaydini simdi yuklenen istem satiriyla eslestirir.

    `_build_tur1_output_record` istem satirindan `prompt_version`, `context_strategy`,
    `context` ve (satirda varsa) `EVIDENCE_FIELDS` alanlarini birebir kopyalar;
    `prompt_sha256` ve `experiment` yazmaz. Bu alanlar burada ayni kuralla
    karsilastirilir; kayitta yine de `prompt_sha256` veya `experiment` varsa
    simdiki istemin ozetiyle ve deney adiyla eslesmelidir.
    """
    for key in _PROVENANCE_FIELDS:
        if key not in rec or rec[key] != prompt_row.get(key, _UNSET):
            raise OpenAIError(
                f"{ctx}: devam uyumsuzlugu (istem alani {key!r}: "
                f"kayit={rec.get(key, '<yok>')!r}, istem={prompt_row.get(key, '<yok>')!r})"
            )
    for key in EVIDENCE_FIELDS:
        if (key in rec) != (key in prompt_row) or rec.get(key) != prompt_row.get(key):
            raise OpenAIError(
                f"{ctx}: devam uyumsuzlugu (kanit alani {key!r}: "
                f"kayit={rec.get(key, '<yok>')!r}, istem={prompt_row.get(key, '<yok>')!r})"
            )
    if evidence_arm is not None:
        rec_ev_arm = rec.get("evidence_arm")
        rec_ev_sel = rec.get("evidence_selector")
        if (
            not isinstance(rec_ev_arm, str)
            or not rec_ev_arm.strip()
            or not isinstance(rec_ev_sel, str)
            or not rec_ev_sel.strip()
            or f"{rec_ev_arm}_{rec_ev_sel}" != evidence_arm
        ):
            raise OpenAIError(
                f"{ctx}: devam uyumsuzlugu (evidence_arm={rec_ev_arm!r}, "
                f"evidence_selector={rec_ev_sel!r}, --evidence-arm={evidence_arm!r})"
            )
    if "prompt_sha256" in rec:
        exp_sha = canonical_messages_sha256(prompt_row["messages"])
        if rec["prompt_sha256"] != exp_sha:
            raise OpenAIError(
                f"{ctx}: devam uyumsuzlugu (prompt_sha256={rec['prompt_sha256']!r} != {exp_sha!r})"
            )
    if "experiment" in rec and rec["experiment"] != expected_experiment:
        raise OpenAIError(
            f"{ctx}: devam uyumsuzlugu (experiment={rec['experiment']!r} != {expected_experiment!r})"
        )


def _load_resume_state(
    out_path: Path,
    expected_max_new_tokens: Mapping[str, int],
    *,
    expected_route: str = ROUTE_OPENAI,
    expected_model: str = MODEL,
    expected_provider: str = PROVIDER,
    expected_rows: Mapping[str, Mapping[str, Any]] | None = None,
    expected_experiment: str | None = None,
    evidence_arm: str | None = None,
) -> tuple[set[tuple[str, int]], Any, bool]:
    """Mevcut cikti JSONL'sini dogrular ve tamamlanmis `(vuln_id, sample_idx)` kumesini doner.

    `expected_rows` verilirse her kayit ayrica `_check_resume_provenance` ile
    o `vuln_id` icin simdi yuklenen istem satiriyla karsilastirilir.
    """
    done: set[tuple[str, int]] = set()
    expected_api_model: Any = _UNSET

    if not out_path.exists():
        return done, expected_api_model, False

    for ctx, rec, vid, key in _iter_resume_records(out_path, expected_max_new_tokens):
        if key in done:
            raise OpenAIError(f"{ctx}: yinelenen kayit {key}")

        rec_route = rec.get("route")
        rec_effort = rec.get("reasoning_effort")
        rec_max_comp = rec.get("max_completion_tokens")
        rec_max_tok = rec.get("max_tokens")
        rec_max_new = rec.get("max_new_tokens")
        if expected_route == ROUTE_OPENROUTER:
            same = (
                rec_route == ROUTE_OPENROUTER
                and rec.get("model") == expected_model
                and rec.get("provider") == expected_provider
                and rec_effort == REASONING_EFFORT
                and rec.get("temperature") is None
                and rec.get("top_p") is None
                and rec.get("seed") is None
                and _is_exact_int(rec_max_comp)
                and rec_max_comp == MAX_COMPLETION_TOKENS
                and _is_exact_int(rec_max_tok)
                and rec_max_tok == MAX_COMPLETION_TOKENS
                and _is_exact_int(rec_max_new)
                and rec_max_new == int(expected_max_new_tokens[vid])
            )
        else:
            same = (
                rec_route is None
                and rec.get("model") == expected_model
                and rec.get("provider") == expected_provider
                and rec_effort == REASONING_EFFORT
                and rec.get("temperature") is None
                and rec.get("top_p") is None
                and rec.get("seed") is None
                and "max_tokens" not in rec
                and _is_exact_int(rec_max_comp)
                and rec_max_comp == MAX_COMPLETION_TOKENS
                and _is_exact_int(rec_max_new)
                and rec_max_new == int(expected_max_new_tokens[vid])
            )
        if not same:
            raise OpenAIError(
                f"{ctx}: devam uyumsuzlugu (route={rec_route!r}, model={rec.get('model')!r}, "
                f"provider={rec.get('provider')!r}, reasoning_effort={rec_effort!r}, "
                f"max_completion_tokens={rec_max_comp!r}, max_tokens={rec_max_tok!r}, "
                f"max_new_tokens={rec_max_new!r})"
            )
        if expected_rows is not None:
            _check_resume_provenance(
                rec,
                expected_rows[vid],
                ctx,
                expected_experiment=expected_experiment,
                evidence_arm=evidence_arm,
            )

        expected_api_model = _check_resume_model_fp(rec, expected_api_model, ctx)
        done.add(key)

    return done, expected_api_model, _needs_leading_newline(out_path)


def _load_k3_resume_state(
    out_path: Path,
    *,
    expected_prompt_sha256: Mapping[str, str],
    expected_experiment: str,
    expected_round: int,
    expected_arm: str,
) -> tuple[set[tuple[str, int]], Any, bool]:
    """K3 cikti JSONL'sini dogrular ve tamamlanmis `(vuln_id, sample_idx)` kumesini doner."""
    done: set[tuple[str, int]] = set()
    expected_api_model: Any = _UNSET

    if not out_path.exists():
        return done, expected_api_model, False

    for ctx, rec, vid, key in _iter_resume_records(out_path, expected_prompt_sha256):
        if key in done:
            raise OpenAIError(f"{ctx}: yinelenen kayit {key}")

        rec_exp = rec.get("experiment")
        rec_round = rec.get("round")
        rec_arm = rec.get("feedback_arm")
        rec_sha = rec.get("prompt_sha256")
        rec_route = rec.get("route")
        rec_max_comp = rec.get("max_completion_tokens")
        rec_max_tok = rec.get("max_tokens")
        same = (
            rec_exp == expected_experiment
            and _is_exact_int(rec_round)
            and rec_round == expected_round
            and rec_arm == expected_arm
            and rec_sha == expected_prompt_sha256[vid]
            and rec_route == ROUTE_OPENROUTER
            and rec.get("model") == MODEL_OR
            and rec.get("provider") == PROVIDER_OR
            and rec.get("reasoning_effort") == REASONING_EFFORT
            and rec.get("temperature") is None
            and rec.get("top_p") is None
            and rec.get("seed") is None
            and _is_exact_int(rec_max_comp)
            and rec_max_comp == MAX_COMPLETION_TOKENS
            and _is_exact_int(rec_max_tok)
            and rec_max_tok == MAX_COMPLETION_TOKENS
        )
        if not same:
            raise OpenAIError(
                f"{ctx}: devam uyumsuzlugu (experiment={rec_exp!r}, round={rec_round!r}, "
                f"feedback_arm={rec_arm!r}, prompt_sha256={rec_sha!r}, route={rec_route!r})"
            )

        expected_api_model = _check_resume_model_fp(rec, expected_api_model, ctx)
        done.add(key)

    return done, expected_api_model, _needs_leading_newline(out_path)


def _summarize_output_file(
    out_path: Path,
) -> tuple[int, int, int, int, int, int, float, int, list[str | None]]:
    """Cikti JSONL dosyasindan ozet sayaclari, toplam maliyeti ve farkli system_fingerprint listesini hesaplar.

    Toplam maliyet yalnizca bilinen `cost` degerlerinden hesaplanir; `cost`
    alani olmayan veya `None` olan kayitlar ayrica `n_cost_missing` ile sayilir.
    """
    n_rows = n_length = n_empty = total_pt = total_ct = total_rt = n_cost_missing = 0
    total_cost = 0.0
    distinct_fps: list[str | None] = []
    seen_fps: set[str | None] = set()
    if not out_path.exists():
        return (
            n_rows, n_length, n_empty, total_pt, total_ct, total_rt,
            total_cost, n_cost_missing, distinct_fps,
        )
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
            total_rt += int(rec.get("reasoning_tokens") or 0)
            if rec.get("cost") is not None:
                total_cost += float(rec["cost"])
            else:
                n_cost_missing += 1
            fp = rec.get("system_fingerprint")
            if fp not in seen_fps:
                seen_fps.add(fp)
                distinct_fps.append(fp)
    return (
        n_rows, n_length, n_empty, total_pt, total_ct, total_rt,
        total_cost, n_cost_missing, distinct_fps,
    )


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
) -> None:
    """OpenRouter yolunda yaniti sunan saglayicinin OpenAI oldugunu dogrular."""
    if cfg.route != ROUTE_OPENROUTER or cfg.or_provider is None:
        return
    served = parsed["served_provider"]
    if served is None:
        print(
            f"UYARI ({label}): served_provider yanitta bulunamadi; "
            f"allow_fallbacks=False ile devam ediliyor",
            file=sys.stderr,
        )
        return
    if not _matches_or_provider(served, cfg.or_provider):
        raise OpenAIError(
            f"{label}: yaniti veren saglayici uyumsuz "
            f"(beklenen={cfg.or_provider!r}, gelen={served!r})"
        )


def run_probe(
    *,
    prompts_path: Path,
    probe_out: Path,
    api_key: str,
    post_json: PostJsonFn,
    sleep_fn: Callable[[float], None],
    route: str = ROUTE_OPENROUTER,
    evidence_arm: str | None = None,
) -> int:
    """Istem dosyasini yalnizca SHA/satir icin dogrular ve sabit deneme istegi gonderir."""
    if evidence_arm is not None:
        if route != ROUTE_OPENROUTER:
            raise OpenAIError("--evidence-arm yalnizca --route openrouter ile kullanilabilir")
        spec = get_evidence_arm_spec(evidence_arm)
        tag_name = spec.experiment
        prompts_file_label = spec.prompts_file.as_posix()
        expected_sha256 = spec.expected_sha256
    else:
        tag_name = TAG
        prompts_file_label = PROMPTS_FILE.as_posix()
        expected_sha256 = EXPECTED_PROMPTS_SHA256

    cfg = _resolve_route_config(route)
    rows, prompts_sha256 = load_and_verify_prompts(
        prompts_path,
        expected_sha256=expected_sha256,
        expected_count=EXPECTED_PROMPTS_COUNT,
    )
    headers = _build_headers(api_key, cfg)
    req_body = build_request_body(PROBE_MESSAGES, route=cfg.route)
    requested_at_utc = _utc_now_iso()

    res = _post_with_retries(
        post_json=post_json,
        sleep_fn=sleep_fn,
        url=cfg.url,
        headers=headers,
        body=req_body,
        api_key=api_key,
        label="probe",
    )
    if res is None:
        raise OpenAIError("probe: yeniden denemeler tukendi, API yanit vermedi")

    resp_data, retries, wall_s = res
    parsed = _parse_chat_completion(resp_data, "probe")
    _check_served_provider(parsed, cfg, "probe")
    preview = redact_secrets(parsed["content"][:200], _secret_candidates(api_key))

    probe_doc: dict[str, Any] = {
        "mode": "probe",
        "tag": tag_name,
        "model": cfg.model,
        "provider": cfg.provider,
        "base_url": BASE_URL if cfg.route == ROUTE_OPENAI else cfg.url,
        "reasoning_effort": REASONING_EFFORT,
        "max_completion_tokens": MAX_COMPLETION_TOKENS,
        "prompts_file": prompts_file_label,
        "prompts_sha256": prompts_sha256,
        "n_prompts": len(rows),
        "requested_at_utc": requested_at_utc,
        "request_id": parsed["request_id"],
        "api_model": parsed["api_model"],
        "system_fingerprint": parsed["system_fingerprint"],
        "finish_reason": parsed["finish_reason"],
        "usage": parsed["usage"],
        "reasoning_tokens": parsed["reasoning_tokens"],
        "response_preview": preview,
        "retries": retries,
        "wall_s": round(wall_s, 4),
    }
    if cfg.route == ROUTE_OPENROUTER:
        probe_doc["route"] = cfg.route
        probe_doc["or_provider"] = cfg.or_provider
        probe_doc["served_provider"] = parsed["served_provider"]
        probe_doc["cost"] = parsed["cost"]
        probe_doc["max_tokens"] = MAX_COMPLETION_TOKENS

    probe_out.parent.mkdir(parents=True, exist_ok=True)
    probe_out.write_text(
        json.dumps(probe_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    if cfg.route == ROUTE_OPENROUTER:
        print(
            f"PROBE: route={cfg.route}, "
            f"served_provider={parsed['served_provider']!r}, "
            f"api_model={parsed['api_model']}, "
            f"system_fingerprint={parsed['system_fingerprint']!r}, "
            f"finish_reason={parsed['finish_reason']!r}, "
            f"reasoning_tokens={parsed['reasoning_tokens']!r}, "
            f"cost={parsed['cost']!r}, "
            f"usage={json.dumps(parsed['usage'], ensure_ascii=False)}"
        )
    else:
        print(
            f"PROBE: api_model={parsed['api_model']}, "
            f"system_fingerprint={parsed['system_fingerprint']!r}, "
            f"finish_reason={parsed['finish_reason']!r}, "
            f"reasoning_tokens={parsed['reasoning_tokens']!r}, "
            f"usage={json.dumps(parsed['usage'], ensure_ascii=False)}"
        )
    print(f"PROBE yanit_onizleme (<=200): {preview!r}")
    print(f"PROBE yazildi -> {probe_out}")
    return 0


def _build_tur1_output_record(
    *,
    prompt_row: Mapping[str, Any],
    cfg: _RouteConfig,
    parsed: Mapping[str, Any],
    requested_at_utc: str,
    retries: int,
    wall_s: float,
) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "vuln_id": prompt_row["vuln_id"],
        "sample_idx": 0,
        "model": cfg.model,
        "api_model": parsed["api_model"],
        "system_fingerprint": parsed["system_fingerprint"],
        "provider": cfg.provider,
        "prompt_version": prompt_row["prompt_version"],
        "context_strategy": prompt_row["context_strategy"],
        "context": prompt_row["context"],
        "temperature": None,
        "top_p": None,
        "max_completion_tokens": MAX_COMPLETION_TOKENS,
        "max_new_tokens": int(prompt_row["max_new_tokens"]),
        "reasoning_effort": REASONING_EFFORT,
        "seed": None,
        "prompt_tokens": parsed["prompt_tokens"],
        "completion_tokens": parsed["completion_tokens"],
        "reasoning_tokens": parsed["reasoning_tokens"],
        "finish_reason": parsed["finish_reason"],
        "request_id": parsed["request_id"],
        "requested_at_utc": requested_at_utc,
        "retries": retries,
        "wall_s": round(wall_s, 4),
        "response": parsed["content"],
    }
    if cfg.route == ROUTE_OPENROUTER:
        rec["route"] = cfg.route
        rec["served_provider"] = parsed["served_provider"]
        rec["cost"] = parsed["cost"]
        rec["max_tokens"] = MAX_COMPLETION_TOKENS
    for key in EVIDENCE_FIELDS:
        if key in prompt_row:
            rec[key] = prompt_row[key]
    return rec


def _build_k3_output_record(
    *,
    prompt_row: Mapping[str, Any],
    prompt_sha256_hex: str,
    cfg: _RouteConfig,
    parsed: Mapping[str, Any],
    requested_at_utc: str,
    retries: int,
    wall_s: float,
) -> dict[str, Any]:
    """Astra K3 cikti kaydi sozlesmesine birebir uyan 42 alanli kaydi kurar."""
    rec: dict[str, Any] = {
        "vuln_id": prompt_row["vuln_id"],
        "sample_idx": 0,
        "model": cfg.model,
        "api_model": parsed["api_model"],
        "system_fingerprint": parsed["system_fingerprint"],
        "provider": cfg.provider,
        "prompt_version": prompt_row["prompt_version"],
        "context_strategy": prompt_row["context_strategy"],
        "context": prompt_row["context"],
        "prompt_sha256": prompt_sha256_hex,
        "temperature": None,
        "top_p": None,
        "seed": None,
        "max_tokens": MAX_COMPLETION_TOKENS,
        "max_completion_tokens": MAX_COMPLETION_TOKENS,
        "reasoning_effort": REASONING_EFFORT,
        "prompt_tokens": parsed["prompt_tokens"],
        "completion_tokens": parsed["completion_tokens"],
        "reasoning_tokens": parsed["reasoning_tokens"],
        "finish_reason": parsed["finish_reason"],
        "request_id": parsed["request_id"],
        "requested_at_utc": requested_at_utc,
        "retries": retries,
        "wall_s": round(wall_s, 4),
        "route": cfg.route,
        "served_provider": parsed["served_provider"],
        "cost": parsed["cost"],
        "response": parsed["content"],
    }
    for key in RECORD_FIELDS:
        rec[key] = prompt_row[key]
    return rec


def run_production(
    *,
    prompts_path: Path,
    out_path: Path,
    api_key: str,
    post_json: PostJsonFn,
    sleep_fn: Callable[[float], None],
    route: str = ROUTE_OPENROUTER,
    k3_round: int | None = None,
    k3_arm: str | None = None,
    evidence_arm: str | None = None,
) -> int:
    """Istemleri sirayla API'ye gonderir, her yaniti aninda diske yazar."""
    if evidence_arm is not None and (k3_round is not None or k3_arm is not None):
        raise OpenAIError("--evidence-arm ile --k3-round/--k3-arm birlikte kullanilamaz")
    if (k3_round is None) != (k3_arm is None):
        raise OpenAIError("--k3-round ve --k3-arm birlikte verilmelidir")
    is_k3 = k3_round is not None
    if is_k3 and route != ROUTE_OPENROUTER:
        raise OpenAIError("--k3-round/--k3-arm yalnizca --route openrouter ile kullanilabilir")
    if evidence_arm is not None and route != ROUTE_OPENROUTER:
        raise OpenAIError("--evidence-arm yalnizca --route openrouter ile kullanilabilir")

    cfg = _resolve_route_config(route)
    sha_by_vid: dict[str, str] = {}
    if is_k3:
        if k3_arm is None or k3_round is None:
            raise OpenAIError("--k3-round ve --k3-arm birlikte verilmelidir")
        exp_name = k3_experiment_name(k3_arm, k3_round)
        rows, sha_by_vid = load_and_verify_k3_prompts(
            prompts_path,
            arm=k3_arm,
            repair_round=k3_round,
        )
        done, expected_api_model, needs_nl = _load_k3_resume_state(
            out_path,
            expected_prompt_sha256=sha_by_vid,
            expected_experiment=exp_name,
            expected_round=k3_round,
            expected_arm=k3_arm,
        )
        expected_total = len(rows)
    else:
        if evidence_arm is not None:
            spec = get_evidence_arm_spec(evidence_arm)
            exp_name = spec.experiment
            expected_sha256 = spec.expected_sha256
        else:
            exp_name = TAG
            expected_sha256 = EXPECTED_PROMPTS_SHA256
        rows, _ = load_and_verify_prompts(
            prompts_path,
            expected_sha256=expected_sha256,
            expected_count=EXPECTED_PROMPTS_COUNT,
        )
        expected_max_new_tokens = {r["vuln_id"]: int(r["max_new_tokens"]) for r in rows}
        done, expected_api_model, needs_nl = _load_resume_state(
            out_path,
            expected_max_new_tokens,
            expected_route=cfg.route,
            expected_model=cfg.model,
            expected_provider=cfg.provider,
            expected_rows={r["vuln_id"]: r for r in rows},
            expected_experiment=exp_name,
            evidence_arm=evidence_arm,
        )
        expected_total = EXPECTED_PROMPTS_COUNT

    headers = _build_headers(api_key, cfg)

    todo = [r for r in rows if (r["vuln_id"], 0) not in done]
    print(
        f"BASLA ({exp_name}, route={cfg.route}): toplam={len(rows)}, "
        f"daha_once_tamamlanan={len(done)}, gonderilecek={len(todo)}"
    )

    for idx, r in enumerate(todo, start=1):
        vid = r["vuln_id"]
        req_body = build_request_body(r["messages"], route=cfg.route)
        requested_at_utc = _utc_now_iso()

        res = _post_with_retries(
            post_json=post_json,
            sleep_fn=sleep_fn,
            url=cfg.url,
            headers=headers,
            body=req_body,
            api_key=api_key,
            label=vid,
        )
        if res is None:
            continue

        resp_data, retries, wall_s = res
        parsed = _parse_chat_completion(resp_data, vid)
        _check_served_provider(parsed, cfg, vid)

        if expected_api_model is _UNSET:
            expected_api_model = parsed["api_model"]
        elif parsed["api_model"] != expected_api_model:
            raise OpenAIError(
                f"{vid}: api_model degisti ({expected_api_model!r} -> {parsed['api_model']!r})"
            )

        if is_k3:
            rec = _build_k3_output_record(
                prompt_row=r,
                prompt_sha256_hex=sha_by_vid[vid],
                cfg=cfg,
                parsed=parsed,
                requested_at_utc=requested_at_utc,
                retries=retries,
                wall_s=wall_s,
            )
        else:
            rec = _build_tur1_output_record(
                prompt_row=r,
                cfg=cfg,
                parsed=parsed,
                requested_at_utc=requested_at_utc,
                retries=retries,
                wall_s=wall_s,
            )

        needs_nl = _append_jsonl_synced(out_path, rec, needs_nl)
        done.add((vid, 0))
        print(
            f"[{idx}/{len(todo)}] {vid}: finish_reason={parsed['finish_reason']}, "
            f"retries={retries}, wall_s={rec['wall_s']}"
        )

    (
        n_rows, n_length, n_empty, total_pt, total_ct, total_rt,
        total_cost, n_cost_missing, distinct_fps,
    ) = _summarize_output_file(out_path)
    final_missing = [r["vuln_id"] for r in rows if (r["vuln_id"], 0) not in done]
    cost_part = (
        f", cost={total_cost:.6f}, cost_eksik={n_cost_missing}/{n_rows}"
        if cfg.route == ROUTE_OPENROUTER
        else ""
    )
    print(
        f"OZET ({exp_name}): yazilan={n_rows}/{expected_total}, "
        f"eksik={len(final_missing)}, "
        f"finish_reason=length={n_length}/{n_rows}, "
        f"bos_yanit={n_empty}/{n_rows}, "
        f"prompt_tokens={total_pt}, completion_tokens={total_ct}, "
        f"reasoning_tokens={total_rt}"
        f"{cost_part}, "
        f"system_fingerprints={len(distinct_fps)} {json.dumps(distinct_fps, ensure_ascii=False)}"
    )
    if final_missing:
        print(f"EKSIK ({len(final_missing)}): {', '.join(final_missing)}")
        return 2
    return 0


# ---- CLI -------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="AEGIS GPT-6.2 Astra API uretim ve probe betigi."
    )
    ap.add_argument(
        "--mode",
        choices=("probe", "run"),
        default="probe",
        help="Calisma kipi: probe (deneme istegi) veya run (istem tam kosu)",
    )
    ap.add_argument(
        "--route",
        choices=VALID_ROUTES,
        default=ROUTE_OPENROUTER,
        help="API erisim yolu: openrouter (varsayilan) veya openai (dogrudan)",
    )
    ap.add_argument(
        "--k3-round",
        type=int,
        choices=K3_ROUNDS,
        default=None,
        help="RQ4 K3 tur numarasi (2 veya 3; --k3-arm ile birlikte, yalnizca --mode run ve --route openrouter)",
    )
    ap.add_argument(
        "--k3-arm",
        choices=K3_ARMS,
        default=None,
        help="RQ4 K3 geri bildirim kolu (typed veya untyped; --k3-round ile birlikte)",
    )
    ap.add_argument(
        "--evidence-arm",
        choices=EVIDENCE_ARM_NAMES,
        default=None,
        help=(
            "RQ2/RQ3 Astra kanit secim kolu "
            "(taint_topk, loc_v2, loc_naive veya taint_naive; yalnizca --route openrouter)"
        ),
    )
    ap.add_argument(
        "--prompts",
        type=Path,
        default=None,
        help=f"Istem JSONL yolu (Tur 1 varsayilan: {PROMPTS_FILE.as_posix()})",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=None,
        help=f"Cikti JSONL yolu (Tur 1 varsayilan: {DEFAULT_OUT.as_posix()})",
    )
    ap.add_argument(
        "--probe-out",
        type=Path,
        default=None,
        help=f"Probe JSON yolu (Tur 1 varsayilan: {DEFAULT_PROBE_OUT.as_posix()})",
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

    if args.evidence_arm is not None and (args.k3_round is not None or args.k3_arm is not None):
        ap.error("--evidence-arm ile --k3-round/--k3-arm birlikte kullanilamaz")
    if (args.k3_round is None) != (args.k3_arm is None):
        ap.error("--k3-round ve --k3-arm birlikte verilmelidir")
    is_k3 = args.k3_round is not None
    if is_k3:
        if args.mode != "run":
            ap.error("--k3-round/--k3-arm yalnizca --mode run ile kullanilabilir")
        if args.route != ROUTE_OPENROUTER:
            ap.error("--k3-round/--k3-arm yalnizca --route openrouter ile kullanilabilir")
        _, default_prompts_rel, default_out_rel = default_k3_paths(args.k3_arm, args.k3_round)
        default_probe_rel = DEFAULT_PROBE_OUT
    elif args.evidence_arm is not None:
        if args.route != ROUTE_OPENROUTER:
            ap.error("--evidence-arm yalnizca --route openrouter ile kullanilabilir")
        _, default_prompts_rel, default_out_rel, default_probe_rel = default_evidence_paths(
            args.evidence_arm
        )
    else:
        default_prompts_rel = PROMPTS_FILE
        default_out_rel = DEFAULT_OUT
        default_probe_rel = DEFAULT_PROBE_OUT

    prompts_path = args.prompts if args.prompts is not None else (ROOT / default_prompts_rel)
    out_path = args.out if args.out is not None else (ROOT / default_out_rel)
    probe_out = args.probe_out if args.probe_out is not None else (ROOT / default_probe_rel)
    transport = post_json if post_json is not None else default_post_json
    sleeper = sleep_fn if sleep_fn is not None else time.sleep

    resolved_key: str | None = None
    try:
        cfg = _resolve_route_config(args.route)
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
                evidence_arm=args.evidence_arm,
            )
        return run_production(
            prompts_path=prompts_path,
            out_path=out_path,
            api_key=resolved_key,
            post_json=transport,
            sleep_fn=sleeper,
            route=cfg.route,
            k3_round=args.k3_round,
            k3_arm=args.k3_arm,
            evidence_arm=args.evidence_arm,
        )
    except (OpenAIError, OSError, ValueError, RuntimeError) as exc:
        safe_msg = redact_secrets(str(exc), _secret_candidates(resolved_key))
        print(f"HATA: {safe_msg}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
