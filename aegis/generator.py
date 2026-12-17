"""Hafta 8 yama uretici katmani, OpenAI-uyumlu istemci ve tam-kaynak diff cikarici.

Uc saglayici tek bir `PatchGenerator` protokolu altinda birlesir:
  - `OfflineReplayGenerator`    : Kaggle (`kaggle/generate*.py`) cikti JSONL'lerini okur.
  - `MockGenerator`             : birim ve dry-run testleri icin belirlenimci yanitlar.
  - `OpenAICompatibleGenerator` : yalnizca standart kutuphane (`urllib.request`,
                                  `http.client`) ile yerel vLLM veya uzak OpenAI-uyumlu
                                  uc noktalar.

Tam-kaynak diff cikarici:
  - `load_vuln_sources` / `load_vuln_manifest_info`: `data/src/manifest.tsv` uzerinden
    yalnizca `is_test == "0"` dosyalarini SHA-256 dogrulamasi ve yol guvenligi ile yukler.
  - `patched_files_from_diff` / `patched_syntax_error`: unified diff yeniden uygulama ve
    degisen `.py` dosyalarinda `compile()` sozdizimi denetimi (Dalga 2 `aegis/pipeline.py`
    tarafindan dogrudan kullanilir; `scripts/ingest_evals.py` icindeki yardimcilarla
    ortusme nedeni `aegis/` paketinin `scripts/` altindan ice aktarma yapamamasidir).
  - `response_to_patch`: `aegis/edits.py` ile kati + girinti-toleransli diff uretir,
    kapanmamis SEARCH bloklarini, yol kacislarini ve yasakli (orn. test) dosyalari
    reddeder, degisen `.py` dosyalarinda sozdizimi denetimi yapar.

Deney butunlugu: bu modul varyant, `payload_expr`, `fixed/` veya `.env` ASLA okumaz.
"""
from __future__ import annotations

import ast
import contextlib
import csv
import hashlib
import http.client
import inspect
import io
import json
import math
import os
import re
import sys
import time
import tokenize
import urllib.error
import urllib.parse
import urllib.request
import warnings
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Iterable, Iterator, Mapping, Protocol, Sequence, runtime_checkable

from aegis.edits import Edit, _unified_diff, apply_edits, parse_edits


class GeneratorError(ValueError):
    """Yama uretimi, JSONL ayristirma veya kaynak yukleme sirasindaki acik hata."""


@dataclass
class GenerationRequest:
    vuln_id: str
    prompt_version: str
    context_strategy: str
    context: list[Any]
    messages: list[dict[str, str]]
    temperature: float = 0.0
    n: int = 1
    seed: int = 0
    max_new_tokens: int = 1536
    est_prompt_tokens: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class GeneratedCandidate:
    vuln_id: str
    sample_idx: int
    model: str
    provider: str
    prompt_version: str
    context_strategy: str
    context: list[Any]
    temperature: float
    seed: int
    prompt_tokens: int | None
    completion_tokens: int | None
    finish_reason: str | None
    latency_s: float | None
    response: str
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class PatchResult:
    """`response_to_patch` sonucu.

    Not: Yamali `.py` dosyasinda sozdizimi hatasi (`syntax_error != None`) ciksa bile
    diff uretilebildiyse `decision == "patch_ready"` kalir; cunku sozdizimi hatasi
    degerlendirme hattinin 2. adiminda `fail_import` olarak ayrilir ve orijinal
    kayitlarla tutarli saklanir. Cagricilar derleme temizligi icin `syntax_error`
    alanini ayri denetlemelidir.
    """

    decision: str  # "patch_ready" | "edit_parse_fail" | "edit_apply_fail"
    diff: str | None
    strict_ok: bool
    lenient_edits: int
    edited_files: list[str]
    syntax_error: str | None
    errors: list[str] = field(default_factory=list)
    # Istem ayraci sizintisi toleransiyla (aegis/edits.py) duzeltilen edit sayisi.
    delimiter_fixed_edits: int = 0


@runtime_checkable
class PatchGenerator(Protocol):
    def generate(self, requests: Sequence[GenerationRequest]) -> list[GeneratedCandidate]:
        ...


_CORE_PROMPT_KEYS = frozenset({
    "vuln_id",
    "prompt_version",
    "context_strategy",
    "context",
    "messages",
    "temperature",
    "n",
    "seed",
    "max_new_tokens",
    "est_prompt_tokens",
    "metadata",
})

_REPLAY_KNOWN_KEYS = frozenset({
    "vuln_id",
    "sample_idx",
    "model",
    "provider",
    "prompt_version",
    "context_strategy",
    "context",
    "temperature",
    "seed",
    "prompt_tokens",
    "completion_tokens",
    "finish_reason",
    "latency_s",
    "response",
})


def _require_non_empty_str(val: Any, field_name: str, ctx: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise GeneratorError(f"{ctx}: zorunlu alan {field_name!r} bos veya string degil")
    return val


def _require_int(val: Any, field_name: str, ctx: str, *, minimum: int | None = None) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise GeneratorError(f"{ctx}: {field_name!r} tamsayi olmali, gelen={type(val).__name__}")
    if minimum is not None and val < minimum:
        raise GeneratorError(f"{ctx}: {field_name!r} >= {minimum} olmali, gelen={val}")
    return val


def _require_non_negative_float(val: Any, field_name: str, ctx: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or val < 0:
        raise GeneratorError(f"{ctx}: {field_name!r} >= 0 sayi olmali")
    return float(val)


def _optional_int(val: Any, field_name: str, ctx: str) -> int | None:
    if val is None:
        return None
    return _require_int(val, field_name, ctx)


def _optional_float(val: Any, field_name: str, ctx: str) -> float | None:
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise GeneratorError(f"{ctx}: {field_name!r} sayi olmali, gelen={type(val).__name__}")
    return float(val)


def _iter_jsonl_objects(path: Path, label: str) -> Iterator[tuple[str, dict[str, Any]]]:
    if not path.is_file():
        raise GeneratorError(f"{label} JSONL dosyasi bulunamadi: {path}")
    with open(path, encoding="utf-8") as f:
        for lineno, raw in enumerate(f, start=1):
            if not raw.strip():
                continue
            ctx = f"{path}:{lineno}"
            try:
                row = json.loads(raw)
            except json.JSONDecodeError as e:
                raise GeneratorError(f"{ctx}: bozuk JSON: {e}") from None
            if not isinstance(row, dict):
                raise GeneratorError(f"{ctx}: JSON nesnesi (dict) bekleniyor")
            yield ctx, row


def load_prompt_jsonl(
    path: Path | str,
    *,
    n: int | None = None,
    temperature: float | None = None,
    seed: int | None = None,
) -> list[GenerationRequest]:
    """Istem JSONL dosyasini okur, zorunlu alanlari dogrular ve istege bagli
    `n` / `temperature` / `seed` gecersiz kilmalarini uygular."""
    n_override = _require_int(n, "n", "load_prompt_jsonl", minimum=1) if n is not None else None
    temp_override = (
        _require_non_negative_float(temperature, "temperature", "load_prompt_jsonl")
        if temperature is not None
        else None
    )
    seed_override = _require_int(seed, "seed", "load_prompt_jsonl") if seed is not None else None

    p = Path(path)
    requests: list[GenerationRequest] = []
    for ctx, row in _iter_jsonl_objects(p, "Istem"):
        vuln_id = _require_non_empty_str(row.get("vuln_id"), "vuln_id", ctx)
        prompt_version = _require_non_empty_str(row.get("prompt_version"), "prompt_version", ctx)
        context_strategy = _require_non_empty_str(
            row.get("context_strategy"), "context_strategy", ctx
        )
        context = row.get("context")
        if not isinstance(context, list):
            raise GeneratorError(f"{ctx}: 'context' liste olmali")
        messages = row.get("messages")
        if not isinstance(messages, list) or not messages:
            raise GeneratorError(f"{ctx}: 'messages' bos olmayan liste olmali")
        norm_messages: list[dict[str, str]] = []
        for idx, m in enumerate(messages):
            if not isinstance(m, dict):
                raise GeneratorError(f"{ctx}: messages[{idx}] dict olmali")
            role = _require_non_empty_str(m.get("role"), f"messages[{idx}].role", ctx)
            content = m.get("content")
            if not isinstance(content, str):
                raise GeneratorError(f"{ctx}: messages[{idx}].content string olmali")
            norm_messages.append({"role": role, "content": content})

        row_temp = _require_non_negative_float(row.get("temperature", 0.0), "temperature", ctx)
        row_n = _require_int(row.get("n", 1), "n", ctx, minimum=1)
        row_seed = _require_int(row.get("seed", 0), "seed", ctx)
        max_new_tokens = _require_int(
            row.get("max_new_tokens", 1536), "max_new_tokens", ctx, minimum=1
        )
        est_prompt_tokens = _optional_int(row.get("est_prompt_tokens"), "est_prompt_tokens", ctx)

        raw_meta = row.get("metadata")
        if raw_meta is not None and not isinstance(raw_meta, dict):
            raise GeneratorError(f"{ctx}: 'metadata' dict olmali")
        meta: dict[str, Any] = dict(raw_meta) if raw_meta else {}
        for k, v in row.items():
            if k not in _CORE_PROMPT_KEYS:
                meta[k] = v

        requests.append(GenerationRequest(
            vuln_id=vuln_id,
            prompt_version=prompt_version,
            context_strategy=context_strategy,
            context=list(context),
            messages=norm_messages,
            temperature=temp_override if temp_override is not None else row_temp,
            n=n_override if n_override is not None else row_n,
            seed=seed_override if seed_override is not None else row_seed,
            max_new_tokens=max_new_tokens,
            est_prompt_tokens=est_prompt_tokens,
            metadata=meta,
        ))
    return requests


def canonical_messages_sha256(messages: Sequence[Mapping[str, str]]) -> str:
    """`kaggle/generate_week9.py::prompt_sha256` ile ozdes kanonik JSON SHA-256 karmasi.

    Bilinen fark, guvenli taraf (replay durur): `load_prompt_jsonl` her mesaji
    `{"role", "content"}` sozlugune indirgedigi icin ham istem satirindaki bir
    mesajda fazladan anahtar varsa Kaggle ve `check_outputs` ham mesajlardan
    hesapladigi karmayi kabul etse bile `OfflineReplayGenerator` bunu reddeder.
    """
    blob = json.dumps(list(messages), ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def is_finite_real(val: Any) -> bool:
    """`bool` haric sonlu gercek sayi (`int`/`float`, NaN/inf ve tasmasiz) mi?"""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    try:
        return math.isfinite(float(val))
    except OverflowError:
        return False


_K3_METADATA_KEYS: tuple[str, ...] = ("experiment", "round", "feedback_arm")
_K3_STRATEGY_PREFIX = "k3-"
_K3_API_PROVIDER = "openrouter-openai"
_K3_API_ROUTE = "openrouter"
_K3_API_MAX_TOKENS = 64000
_K3_API_REASONING_EFFORT = "medium"
_K3_API_NULL_FIELDS: tuple[str, ...] = ("temperature", "top_p", "seed")
# H12A-2: Astra API K3 dar istisnasi yalniz bu onekli deneylerde
# (`scripts/generate_api_openai.py::k3_experiment_name` -> `w12-k3-{arm}-gpt-r{t}`).
_K3_API_EXPERIMENT_PREFIX = "w12-k3-"
# H12A-5: K3 disi replay'de kayitta `temperature`/`seed` None yalniz API kollarinda.
# - Astra OpenRouter: `_is_k3_api_row` (provider + route).
# - Astra dogrudan OpenAI (`scripts/generate_api_openai.py` `--route openai`, route
#   alani yazilmaz): provider "openai-api" ve `reasoning_effort == "medium"`.
# - DeepSeek (`scripts/generate_api_deepseek.py`, iki rota): `seed` her zaman None,
#   `temperature` yalniz `reasoning_effort == "high"` iken None.
_OPENAI_DIRECT_PROVIDER = "openai-api"
_DEEPSEEK_API_PROVIDERS: tuple[str, ...] = ("deepseek-api", "openrouter-deepseek")
_DEEPSEEK_NULL_TEMP_EFFORT = "high"
_TUR1_SAMPLING_FIELDS: tuple[str, ...] = ("temperature", "seed")
# Hafta 8 `context_strategy` degerleri (`aegis/prompting.py` icindeki "whole_files",
# "enclosing_functions", "truncated", "partial", "truncated_partial", "over_budget",
# "empty" ile `aegis/evidence_prompt.py` icindeki "empty", "over_budget" ve
# `{taint,loc}:{v2,v2a,v2b,v1,topk,naive,whole_file}:...`) hicbiri "k3-" ile baslamaz.


def _is_k3_api_row(row: Mapping[str, Any]) -> bool:
    """OpenRouter Astra API kolu kaydini (yalniz provider ve route tam str eslesince) tanir."""
    provider = row.get("provider")
    route = row.get("route")
    return (
        type(provider) is str
        and provider == _K3_API_PROVIDER
        and type(route) is str
        and route == _K3_API_ROUTE
    )


def _tur1_null_sampling_allowed(row: Mapping[str, Any], field_name: str) -> bool:
    """K3 disi kayitta `temperature`/`seed` alaninin tam None olmasina izin verilir mi?"""
    if _is_k3_api_row(row):
        return True
    provider = row.get("provider")
    effort = row.get("reasoning_effort")
    if type(provider) is not str:
        return False
    if provider == _OPENAI_DIRECT_PROVIDER:
        return type(effort) is str and effort == _K3_API_REASONING_EFFORT
    if provider not in _DEEPSEEK_API_PROVIDERS:
        return False
    if field_name == "seed":
        return True
    return type(effort) is str and effort == _DEEPSEEK_NULL_TEMP_EFFORT


def _validate_tur1_null_sampling(
    row: Mapping[str, Any],
    req: GenerationRequest,
    key: tuple[str, int],
) -> None:
    """K3 disi siki replay: kayitta acik None ornekleme alani yalniz API kollarinda."""
    for field_name in _TUR1_SAMPLING_FIELDS:
        if field_name not in row or row[field_name] is not None:
            continue
        if _tur1_null_sampling_allowed(row, field_name):
            continue
        req_val = getattr(req, field_name)
        raise GeneratorError(
            f"Offline replay {field_name} gecersiz ({key}): kayitta None yalniz "
            f"Astra API (provider={_K3_API_PROVIDER!r} + route={_K3_API_ROUTE!r} ya da "
            f"provider={_OPENAI_DIRECT_PROVIDER!r} + reasoning_effort={_K3_API_REASONING_EFFORT!r}) "
            f"veya DeepSeek API (provider {_DEEPSEEK_API_PROVIDERS!r}; temperature icin "
            f"reasoning_effort={_DEEPSEEK_NULL_TEMP_EFFORT!r}) kaydinda kabul edilir "
            f"(provider={row.get('provider')!r}, route={row.get('route')!r}, "
            f"reasoning_effort={row.get('reasoning_effort')!r}); "
            f"istek={req_val!r}, kayit=None"
        )


def _has_k3_strategy(val: Any) -> bool:
    return isinstance(val, str) and val.startswith(_K3_STRATEGY_PREFIX)


def _is_k3_replay_pair(req: GenerationRequest, row: Mapping[str, Any]) -> bool:
    """Istek veya kayit K3 izi tasiyorsa K3 kipini secer."""
    return (
        any(k in req.metadata for k in _K3_METADATA_KEYS)
        or any(k in row for k in _K3_METADATA_KEYS)
        or "prompt_sha256" in row
        or _has_k3_strategy(req.context_strategy)
        or _has_k3_strategy(row.get("context_strategy"))
    )


def _normalize_context(ctx: Sequence[Any]) -> list[Any]:
    # JSON yalniz list uretir; Python tarafinda req.context ic ogeleri tuple olarak
    # kurulmus olsa bile JSON'dan gelen ic listelerle karsilastirilabilsin diye iki
    # taraf da list(list(...)) bicimine normalize edilir.
    return [_normalize_context(x) if isinstance(x, (list, tuple)) else x for x in ctx]


def _same_context_values(a: Any, b: Any) -> bool:
    """Python'da `True == 1` tuzagina dusmeden normalize edilmis context esitligi."""
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same_context_values(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return set(a) == set(b) and all(_same_context_values(a[k], b[k]) for k in a)
    return a == b


def _validate_k3_record_str(
    row: Mapping[str, Any],
    key: tuple[str, int],
    field_name: str,
) -> None:
    if field_name not in row:
        raise GeneratorError(
            f"Offline replay {field_name} eksik ({key}): "
            f"K3 kaydinda '{field_name}' eksik, kayit=<eksik>"
        )
    val = row[field_name]
    if not isinstance(val, str) or not val.strip():
        raise GeneratorError(
            f"Offline replay {field_name} gecersiz ({key}): "
            f"K3 kaydinda '{field_name}' bos olmayan str olmali, kayit={val!r}"
        )


def _validate_k3_str_match(
    row: Mapping[str, Any],
    key: tuple[str, int],
    field_name: str,
    expected: str,
) -> None:
    if field_name not in row:
        raise GeneratorError(
            f"Offline replay {field_name} eksik ({key}): "
            f"istek={expected!r}, kayit=<eksik>"
        )
    rec_val = row[field_name]
    if not isinstance(rec_val, str) or not rec_val.strip():
        raise GeneratorError(
            f"Offline replay {field_name} gecersiz ({key}): "
            f"istek={expected!r}, kayit={rec_val!r}"
        )
    if rec_val != expected:
        raise GeneratorError(
            f"Offline replay {field_name} uyusmazligi ({key}): "
            f"istek={expected!r}, kayit={rec_val!r}"
        )


def _validate_k3_real_match(
    row: Mapping[str, Any],
    key: tuple[str, int],
    field_name: str,
    expected: float,
) -> None:
    if field_name not in row:
        raise GeneratorError(
            f"Offline replay {field_name} eksik ({key}): "
            f"istek={expected!r}, kayit=<eksik>"
        )
    rec_val = row[field_name]
    if not is_finite_real(rec_val):
        raise GeneratorError(
            f"Offline replay {field_name} gecersiz ({key}): "
            f"istek={expected!r}, kayit={rec_val!r}"
        )
    if not math.isclose(float(rec_val), float(expected), rel_tol=1e-9, abs_tol=1e-9):
        raise GeneratorError(
            f"Offline replay {field_name} uyusmazligi ({key}): "
            f"istek={expected!r}, kayit={rec_val!r}"
        )


def _validate_k3_int_match(
    row: Mapping[str, Any],
    key: tuple[str, int],
    field_name: str,
    expected: int,
) -> None:
    if field_name not in row:
        raise GeneratorError(
            f"Offline replay {field_name} eksik ({key}): "
            f"istek={expected!r}, kayit=<eksik>"
        )
    rec_val = row[field_name]
    if isinstance(rec_val, bool) or not isinstance(rec_val, int):
        raise GeneratorError(
            f"Offline replay {field_name} gecersiz ({key}): "
            f"istek={expected!r}, kayit={rec_val!r}"
        )
    if rec_val != expected:
        raise GeneratorError(
            f"Offline replay {field_name} uyusmazligi ({key}): "
            f"istek={expected!r}, kayit={rec_val!r}"
        )


def _validate_k3_null_field(
    row: Mapping[str, Any],
    key: tuple[str, int],
    field_name: str,
) -> None:
    if field_name not in row:
        raise GeneratorError(
            f"Offline replay {field_name} eksik ({key}): "
            f"istek=None, kayit=<eksik>"
        )
    rec_val = row[field_name]
    if rec_val is not None:
        raise GeneratorError(
            f"Offline replay {field_name} gecersiz ({key}): "
            f"istek=None, kayit={rec_val!r}"
        )


def _validate_k3_replay_row(
    row: Mapping[str, Any],
    req: GenerationRequest,
    key: tuple[str, int],
) -> None:
    """Hafta 9 K3 istek veya kayitlari icin siki replay denetimi."""
    want_sha = canonical_messages_sha256(req.messages)
    if "prompt_sha256" not in row:
        raise GeneratorError(
            f"Offline replay prompt_sha256 eksik ({key}): "
            f"K3 istemi icin kayitta prompt_sha256 yok (istek={want_sha!r}, kayit=<eksik>)"
        )
    _validate_k3_str_match(row, key, "prompt_sha256", want_sha)

    for meta_key in _K3_METADATA_KEYS:
        in_row = meta_key in row
        in_meta = meta_key in req.metadata
        if in_row and not in_meta:
            raise GeneratorError(
                f"Offline replay {meta_key} eksik ({key}): "
                f"istek=<eksik: istem paketinde {meta_key} yok>, kayit={row[meta_key]!r}"
            )
        if in_meta and not in_row:
            raise GeneratorError(
                f"Offline replay {meta_key} eksik ({key}): "
                f"istek={req.metadata[meta_key]!r}, kayit=<eksik>"
            )
        if not in_row:
            raise GeneratorError(
                f"Offline replay {meta_key} eksik ({key}): "
                f"hem istekte hem kayitta {meta_key} eksik (istek=<eksik>, kayit=<eksik>)"
            )
        req_val = req.metadata[meta_key]
        rec_val = row[meta_key]
        if meta_key == "round":
            if (
                isinstance(rec_val, bool)
                or not isinstance(rec_val, int)
                or isinstance(req_val, bool)
                or not isinstance(req_val, int)
            ):
                raise GeneratorError(
                    f"Offline replay round gecersiz ({key}): "
                    f"istek={req_val!r}, kayit={rec_val!r}"
                )
            if rec_val != req_val:
                raise GeneratorError(
                    f"Offline replay round uyusmazligi ({key}): "
                    f"istek={req_val!r}, kayit={rec_val!r}"
                )
        else:
            if (
                not isinstance(rec_val, str)
                or not rec_val.strip()
                or not isinstance(req_val, str)
                or not req_val.strip()
            ):
                raise GeneratorError(
                    f"Offline replay {meta_key} gecersiz ({key}): "
                    f"istek={req_val!r}, kayit={rec_val!r}"
                )
            if rec_val != req_val:
                raise GeneratorError(
                    f"Offline replay {meta_key} uyusmazligi ({key}): "
                    f"istek={req_val!r}, kayit={rec_val!r}"
                )

    for rec_str_field in ("model", "provider"):
        _validate_k3_record_str(row, key, rec_str_field)

    if "context" not in row:
        raise GeneratorError(
            f"Offline replay context eksik ({key}): "
            f"istek={req.context!r}, kayit=<eksik>"
        )
    if not isinstance(row["context"], list):
        raise GeneratorError(
            f"Offline replay context gecersiz ({key}): "
            f"istek={req.context!r}, kayit={row['context']!r}"
        )
    if not isinstance(req.context, (list, tuple)):
        raise GeneratorError(
            f"Offline replay context gecersiz ({key}): "
            f"istek={req.context!r} liste olmali, kayit={row['context']!r}"
        )
    norm_req_ctx = _normalize_context(req.context)
    norm_rec_ctx = _normalize_context(row["context"])
    if not _same_context_values(norm_rec_ctx, norm_req_ctx):
        raise GeneratorError(
            f"Offline replay context uyusmazligi ({key}): "
            f"istek={norm_req_ctx!r}, kayit={norm_rec_ctx!r}"
        )

    _validate_k3_str_match(row, key, "prompt_version", req.prompt_version)
    _validate_k3_str_match(row, key, "context_strategy", req.context_strategy)
    if _is_k3_api_row(row):
        # 2026-12-05 dar istisna: Astra API kolunda ornekleme alanlari istekte
        # gonderilmedigi icin kayitta tam None, cikti tavanlari 64000 ve akil
        # yurutme duzeyi "medium" olmali.
        for null_field in _K3_API_NULL_FIELDS:
            _validate_k3_null_field(row, key, null_field)
        _validate_k3_int_match(row, key, "max_tokens", _K3_API_MAX_TOKENS)
        _validate_k3_int_match(row, key, "max_completion_tokens", _K3_API_MAX_TOKENS)
        _validate_k3_str_match(row, key, "reasoning_effort", _K3_API_REASONING_EFFORT)
        # H12A-2: istisna satirin provider/route alanlarina ek olarak deney adina
        # baglidir; onek disi deneyde Astra bicimli kayit H9 dalina dusmez, reddedilir.
        # `experiment` yukarida str ve istekle esit olarak dogrulandi.
        rec_exp = row["experiment"]
        if not rec_exp.startswith(_K3_API_EXPERIMENT_PREFIX):
            raise GeneratorError(
                f"Offline replay experiment gecersiz ({key}): Astra API K3 kaydi "
                f"(provider={_K3_API_PROVIDER!r}, route={_K3_API_ROUTE!r}) yalniz "
                f"{_K3_API_EXPERIMENT_PREFIX!r} onekli deneyde kabul edilir; "
                f"istek={req.metadata['experiment']!r}, kayit={rec_exp!r}"
            )
    else:
        _validate_k3_real_match(row, key, "temperature", req.temperature)
        _validate_k3_int_match(row, key, "seed", req.seed)
        _validate_k3_real_match(row, key, "top_p", 1.0)
        _validate_k3_int_match(row, key, "max_tokens", req.max_new_tokens)


class OfflineReplayGenerator:
    """`kaggle/generate*.py` cikti JSONL dosyasini belirlenimci tekrar oynatir."""

    def __init__(
        self,
        jsonl_path: Path | str,
        *,
        allow_missing: bool = False,
        strict_match: bool = True,
    ) -> None:
        self.jsonl_path = Path(jsonl_path)
        self.allow_missing = allow_missing
        self.strict_match = strict_match
        self._records: dict[tuple[str, int], dict[str, Any]] = {}
        self._sample_indices_by_vuln: dict[str, list[int]] = {}
        self._load()

    def _load(self) -> None:
        for ctx, row in _iter_jsonl_objects(self.jsonl_path, "Offline replay"):
            vid = _require_non_empty_str(row.get("vuln_id"), "vuln_id", ctx)
            if "response" not in row or not isinstance(row["response"], str):
                raise GeneratorError(f"{ctx}: zorunlu alan 'response' eksik veya string degil")
            sample_idx = _require_int(row.get("sample_idx", 0), "sample_idx", ctx, minimum=0)
            key = (vid, sample_idx)
            if key in self._records:
                raise GeneratorError(f"{ctx}: yinelenen (vuln_id, sample_idx) kaydi: {key}")
            self._records[key] = row
            self._sample_indices_by_vuln.setdefault(vid, []).append(sample_idx)

    def generate(self, requests: Sequence[GenerationRequest]) -> list[GeneratedCandidate]:
        out: list[GeneratedCandidate] = []
        ctx = str(self.jsonl_path)
        for req in requests:
            if req.n < 1:
                raise GeneratorError(f"{req.vuln_id}: n >= 1 olmali, gelen={req.n}")
            if self.strict_match:
                extra_indices = sorted(
                    idx
                    for idx in self._sample_indices_by_vuln.get(req.vuln_id, ())
                    if idx >= req.n
                )
                if extra_indices:
                    raise GeneratorError(
                        f"Offline replay fazla ornek kaydi ({req.vuln_id}): "
                        f"istek n={req.n}, kayitta sample_idx>={req.n} olan ornekler var: {extra_indices}"
                    )
            for sample_idx in range(req.n):
                key = (req.vuln_id, sample_idx)
                row = self._records.get(key)
                if row is None:
                    if self.allow_missing:
                        continue
                    raise GeneratorError(
                        f"Offline replay kaydi bulunamadi: vuln_id={req.vuln_id!r}, sample_idx={sample_idx}"
                    )

                is_k3 = _is_k3_replay_pair(req, row)
                if is_k3 and not self.strict_match:
                    raise GeneratorError(
                        f"K3 replay strict_match=False ile yapilamaz ({key})"
                    )
                if self.strict_match and is_k3:
                    _validate_k3_replay_row(row, req, key)

                rec_pv = row.get("prompt_version")
                rec_cs = row.get("context_strategy")
                temp_val = _optional_float(row.get("temperature"), "temperature", ctx)
                seed_val = _optional_int(row.get("seed"), "seed", ctx)
                if self.strict_match and not is_k3:
                    # H12A-5 (a): kayitta `prompt_sha256` varsa `_is_k3_replay_pair` K3
                    # kipini secer ve `_validate_k3_replay_row` karmayi siki denetler;
                    # bu dala `prompt_sha256` tasiyan kayit ulasmaz.
                    # H12A-5 (b): acik None ornekleme alani yalniz API kollarinda.
                    _validate_tur1_null_sampling(row, req, key)
                    if rec_pv is not None and rec_pv != req.prompt_version:
                        raise GeneratorError(
                            f"Offline replay prompt_version uyusmazligi ({key}): "
                            f"istek={req.prompt_version!r}, kayit={rec_pv!r}"
                        )
                    if rec_cs is not None and rec_cs != req.context_strategy:
                        raise GeneratorError(
                            f"Offline replay context_strategy uyusmazligi ({key}): "
                            f"istek={req.context_strategy!r}, kayit={rec_cs!r}"
                        )
                    if temp_val is not None and not math.isclose(
                        temp_val, float(req.temperature), rel_tol=1e-9, abs_tol=1e-9
                    ):
                        raise GeneratorError(
                            f"Offline replay temperature uyusmazligi ({key}): "
                            f"istek={req.temperature!r}, kayit={temp_val!r}"
                        )
                    if seed_val is not None and seed_val != req.seed:
                        raise GeneratorError(
                            f"Offline replay seed uyusmazligi ({key}): "
                            f"istek={req.seed!r}, kayit={seed_val!r}"
                        )
                extra = {k: v for k, v in row.items() if k not in _REPLAY_KNOWN_KEYS}
                if self.strict_match and is_k3:
                    cand_model = row["model"]
                    cand_provider = row["provider"]
                    cand_context = list(row["context"])
                else:
                    cand_model = str(row.get("model") or "unknown")
                    cand_provider = str(row.get("provider") or "offline-replay")
                    cand_context = (
                        list(row["context"])
                        if isinstance(row.get("context"), list)
                        else list(req.context)
                    )
                out.append(GeneratedCandidate(
                    vuln_id=req.vuln_id,
                    sample_idx=sample_idx,
                    model=cand_model,
                    provider=cand_provider,
                    prompt_version=str(rec_pv if rec_pv is not None else req.prompt_version),
                    context_strategy=str(rec_cs if rec_cs is not None else req.context_strategy),
                    context=cand_context,
                    # Not (H12A-5): API kolunda kayittaki None istekteki degerle
                    # doldurulmaya devam eder; ham None `extra` disinda kalir ama
                    # API betik testleri (`tests/test_generate_api_*.py`) ve DB
                    # kayitlari bu dolduruma dayanir.
                    temperature=temp_val if temp_val is not None else req.temperature,
                    seed=seed_val if seed_val is not None else req.seed,
                    prompt_tokens=_optional_int(row.get("prompt_tokens"), "prompt_tokens", ctx),
                    completion_tokens=_optional_int(row.get("completion_tokens"), "completion_tokens", ctx),
                    finish_reason=row.get("finish_reason"),
                    latency_s=_optional_float(row.get("latency_s"), "latency_s", ctx),
                    response=row["response"],
                    extra=extra,
                ))
        return out


class MockGenerator:
    """Birim ve dry-run testleri icin belirlenimci sahte yama uretici."""

    def __init__(
        self,
        responses: Mapping[tuple[str, int], str] | Callable[[GenerationRequest, int], str],
        model: str = "mock-coder",
        provider: str = "mock",
        default_response: str | None = None,
    ) -> None:
        self.responses = responses
        self.model = model
        self.provider = provider
        self.default_response = default_response

    def generate(self, requests: Sequence[GenerationRequest]) -> list[GeneratedCandidate]:
        out: list[GeneratedCandidate] = []
        for req in requests:
            if req.n < 1:
                raise GeneratorError(f"{req.vuln_id}: n >= 1 olmali, gelen={req.n}")
            for sample_idx in range(req.n):
                if callable(self.responses):
                    resp = self.responses(req, sample_idx)
                    if not isinstance(resp, str):
                        raise GeneratorError(
                            f"MockGenerator callable str donmeli, gelen={type(resp).__name__}"
                        )
                else:
                    key = (req.vuln_id, sample_idx)
                    if key in self.responses:
                        resp = self.responses[key]
                    elif self.default_response is not None:
                        resp = self.default_response
                    else:
                        raise GeneratorError(f"MockGenerator yaniti eksik: {key}")
                out.append(GeneratedCandidate(
                    vuln_id=req.vuln_id,
                    sample_idx=sample_idx,
                    model=self.model,
                    provider=self.provider,
                    prompt_version=req.prompt_version,
                    context_strategy=req.context_strategy,
                    context=list(req.context),
                    temperature=req.temperature,
                    seed=req.seed,
                    prompt_tokens=req.est_prompt_tokens,
                    completion_tokens=len(resp.split()),
                    finish_reason="stop",
                    latency_s=0.0,
                    response=resp,
                    extra={},
                ))
        return out


_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_BEARER_RE = re.compile(r"(?i)(bearer\s+)[^\s\"',;]+")
_AUTH_HEADER_RE = re.compile(r"(?i)(authorization\s*[:=]\s*)[^\r\n\"',;]+")
_AUTH_JSON_RE = re.compile(r"""(?i)(["'](?:authorization|api_key|x-api-key)["']\s*:\s*["'])([^"']*)(["'])""")


def _is_local_url(base_url: str) -> bool:
    parsed = urllib.parse.urlparse(base_url)
    host = (parsed.hostname or "").lower()
    return host in _LOCAL_HOSTS


def _redact_secrets(text: str, api_key: str | None) -> str:
    cleaned = _AUTH_JSON_RE.sub(r"\1[REDACTED]\3", text)
    cleaned = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", cleaned)
    cleaned = _BEARER_RE.sub(r"\1[REDACTED]", cleaned)
    if api_key:
        cleaned = cleaned.replace(api_key, "[REDACTED]")
    return cleaned


class OpenAICompatibleGenerator:
    """Standart kutuphane ile OpenAI-uyumlu (/v1/chat/completions) uretici.

    API anahtari yalnizca `os.environ.get(api_key_env)` ile alinir; `.env` dosyasi
    ASLA okunmaz ve anahtar hata mesajina veya `GeneratedCandidate.extra`'ya yazilmaz.
    """

    def __init__(
        self,
        base_url: str,
        model: str,
        api_key_env: str = "AEGIS_API_KEY",
        timeout_s: float = 120.0,
        provider: str = "openai-compat",
        opener: Callable[..., Any] | None = None,
        require_api_key: bool | None = None,
    ) -> None:
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise GeneratorError(f"Gecersiz base_url: {base_url!r}")
        if parsed.username is not None or parsed.password is not None:
            raise GeneratorError("base_url kullanici adi veya parola iceremez")
        if parsed.query or parsed.fragment:
            raise GeneratorError("base_url sorgu veya fragment iceremez")
        if not model.strip():
            raise GeneratorError("model bos olamaz")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key_env = api_key_env
        self.timeout_s = float(timeout_s)
        self.provider = provider
        self.opener = opener
        self.require_api_key = (
            (not _is_local_url(self.base_url)) if require_api_key is None else bool(require_api_key)
        )

    def _endpoint(self) -> str:
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        return f"{self.base_url}/chat/completions"

    def _resolve_api_key(self) -> str | None:
        key = os.environ.get(self.api_key_env)
        if key is not None:
            key = key.strip()
        if not key:
            if self.require_api_key:
                raise GeneratorError(
                    f"API anahtari eksik: ortam degiskeni {self.api_key_env!r} tanimli degil"
                )
            return None
        return key

    def _call_opener(self, http_req: urllib.request.Request) -> bytes:
        opener = self.opener if self.opener is not None else urllib.request.urlopen
        takes_timeout = True
        if self.opener is not None:
            try:
                sig = inspect.signature(opener)
                params = sig.parameters.values()
                has_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params)
                has_timeout = "timeout" in sig.parameters
                takes_timeout = has_timeout or has_kw or len(sig.parameters) >= 2
            except (TypeError, ValueError):
                takes_timeout = True
        resp = opener(http_req, timeout=self.timeout_s) if takes_timeout else opener(http_req)
        if hasattr(resp, "__enter__"):
            with resp as stream:
                raw = stream.read()
        elif hasattr(resp, "close"):
            with contextlib.closing(resp):
                raw = resp.read()
        else:
            raw = resp.read()
        if isinstance(raw, str):
            return raw.encode("utf-8")
        return bytes(raw)

    def _post_json(self, payload: dict[str, Any], api_key: str | None) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        http_req = urllib.request.Request(
            self._endpoint(), data=body, headers=headers, method="POST"
        )
        try:
            raw = self._call_opener(http_req)
        except urllib.error.HTTPError as e:
            err_body = ""
            try:
                err_raw = e.read()
                if isinstance(err_raw, bytes):
                    err_body = err_raw.decode("utf-8", errors="replace")
                elif isinstance(err_raw, str):
                    err_body = err_raw
            except (OSError, ValueError, http.client.HTTPException) as read_exc:
                err_body = f"<govde okunamadi: {type(read_exc).__name__}>"
            finally:
                e.close()
            detail = _redact_secrets(f"{e.reason} {err_body}".strip(), api_key)[:500]
            raise GeneratorError(f"OpenAI-uyumlu HTTP hatasi ({e.code}): {detail}") from None
        except urllib.error.URLError as e:
            reason = _redact_secrets(str(e.reason), api_key)
            raise GeneratorError(f"OpenAI-uyumlu baglanti hatasi: {reason}") from None
        except (http.client.HTTPException, TimeoutError, OSError) as e:
            msg = _redact_secrets(str(e), api_key)
            raise GeneratorError(f"OpenAI-uyumlu istek hatasi: {msg}") from None

        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            raise GeneratorError(f"Gecersiz JSON yaniti: {e}") from None
        if not isinstance(data, dict):
            raise GeneratorError("OpenAI-uyumlu yanit JSON nesnesi (dict) olmali")
        return data

    def generate(self, requests: Sequence[GenerationRequest]) -> list[GeneratedCandidate]:
        if not requests:
            return []
        api_key = self._resolve_api_key()
        out: list[GeneratedCandidate] = []
        for req in requests:
            if req.n < 1:
                raise GeneratorError(f"{req.vuln_id}: n >= 1 olmali, gelen={req.n}")
            payload = {
                "model": self.model,
                "messages": req.messages,
                "temperature": req.temperature,
                "top_p": 1.0 if req.temperature == 0 else 0.95,
                "n": req.n,
                "seed": req.seed,
                "max_tokens": req.max_new_tokens,
            }
            t0 = time.monotonic()
            data = self._post_json(payload, api_key)
            latency = time.monotonic() - t0

            choices = data.get("choices")
            if not isinstance(choices, list) or len(choices) != req.n:
                got = len(choices) if isinstance(choices, list) else type(choices).__name__
                raise GeneratorError(
                    f"{req.vuln_id}: beklenen choices={req.n}, gelen={got}"
                )

            ordered = _order_choices(choices, req.n, req.vuln_id)
            usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
            prompt_tokens = _optional_int(usage.get("prompt_tokens"), "prompt_tokens", req.vuln_id)
            total_completion_tokens = _optional_int(
                usage.get("completion_tokens"), "completion_tokens", req.vuln_id
            )
            resp_model = str(data.get("model") or self.model)
            base_extra: dict[str, Any] = {}
            if isinstance(data.get("id"), str):
                base_extra["response_id"] = data["id"]
            if req.n > 1 and total_completion_tokens is not None:
                base_extra["total_completion_tokens"] = total_completion_tokens

            cand_completion_tokens = total_completion_tokens if req.n == 1 else None
            for sample_idx, choice in enumerate(ordered):
                msg = choice.get("message")
                if not isinstance(msg, dict) or not isinstance(msg.get("content"), str):
                    raise GeneratorError(
                        f"{req.vuln_id}: choices[{sample_idx}].message.content string olmali"
                    )
                out.append(GeneratedCandidate(
                    vuln_id=req.vuln_id,
                    sample_idx=sample_idx,
                    model=resp_model,
                    provider=self.provider,
                    prompt_version=req.prompt_version,
                    context_strategy=req.context_strategy,
                    context=list(req.context),
                    temperature=req.temperature,
                    seed=req.seed,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=cand_completion_tokens,
                    finish_reason=choice.get("finish_reason"),
                    latency_s=latency,
                    response=msg["content"],
                    extra=dict(base_extra),
                ))
        return out


def _order_choices(choices: list[Any], expected_n: int, vuln_id: str) -> list[dict[str, Any]]:
    for i, c in enumerate(choices):
        if not isinstance(c, dict):
            raise GeneratorError(f"{vuln_id}: choices[{i}] dict olmali")
    has_idx = ["index" in c for c in choices]
    if any(has_idx):
        if not all(has_idx):
            raise GeneratorError(f"{vuln_id}: choices icinde kismi 'index' alani")
        by_idx: dict[int, dict[str, Any]] = {}
        for c in choices:
            idx = _require_int(c["index"], "choices[].index", vuln_id, minimum=0)
            if idx >= expected_n or idx in by_idx:
                raise GeneratorError(f"{vuln_id}: gecersiz veya yinelenen choice index={idx}")
            by_idx[idx] = c
        return [by_idx[i] for i in range(expected_n)]
    return choices


# ---- Tam-kaynak yukleyici ve diff cikarici ---------------------------------

def _strip_dot_slash(raw_path: str) -> str:
    cleaned = str(raw_path).strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _validate_rel_posix_path(raw_path: str) -> str:
    """Manifest veya edit yolunu denetler; guvensizse GeneratorError firlatir."""
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise GeneratorError("Bos dosya yolu")
    cleaned = raw_path.strip().replace("\\", "/")
    if cleaned.startswith("/"):
        raise GeneratorError(f"Mutlak dosya yolu yasak: {raw_path!r}")
    parts = cleaned.split("/")
    if len(parts[0]) >= 2 and parts[0][1] == ":" and parts[0][0].isalpha():
        raise GeneratorError(f"Surucu koklu dosya yolu yasak: {raw_path!r}")
    if any(p in ("", ".", "..") for p in parts):
        raise GeneratorError(f"Gecersiz veya traversal dosya yolu: {raw_path!r}")
    return PurePosixPath(*parts).as_posix()


def _validate_vuln_id(vuln_id: str, sroot: Path) -> Path:
    if (
        not isinstance(vuln_id, str)
        or not vuln_id
        or vuln_id in (".", "..")
        or "/" in vuln_id
        or "\\" in vuln_id
        or ".." in vuln_id
        or "\x00" in vuln_id
        or any(ch.isspace() for ch in vuln_id)
    ):
        raise GeneratorError(f"Gecersiz vuln_id: {vuln_id!r}")
    root_resolved = sroot.resolve()
    case_dir = (root_resolved / vuln_id).resolve()
    if case_dir == root_resolved or not case_dir.is_relative_to(root_resolved):
        raise GeneratorError(f"Gecersiz vuln_id yolu: {vuln_id!r}")
    return case_dir


def _decode_source_text(raw: bytes) -> str:
    """`codegraph._decode_lines` uyumlu kod cozme ve LF normalizasyonu."""
    try:
        enc, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
        text = raw.decode(enc, errors="replace")
    except (SyntaxError, LookupError):
        text = raw.decode("utf-8", errors="replace")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def load_vuln_manifest_info(
    vuln_id: str, manifest_path: Path | str, src_root: Path | str
) -> tuple[dict[str, str], set[str]]:
    """`manifest.tsv`'den `vuln_id` icin test-disi kaynaklari ve test yollarini dondurur.

    - Yalnizca `is_test == "0"` dosyalarin icerigi yuklenir (`is_test == "1"` ayri kume).
    - `vuln_id` ve `path` yol guvenligi (`..`, mutlak yol, kok disi symlink), TSV sutun
      butunlugu (`None not in row`) ve SHA-256 dogrulamasi yapilir.
    """
    mpath = Path(manifest_path)
    sroot = Path(src_root)
    if not mpath.is_file():
        raise GeneratorError(f"Manifest dosyasi bulunamadi: {mpath}")
    case_dir = _validate_vuln_id(vuln_id, sroot)
    if not case_dir.is_dir():
        raise GeneratorError(f"Kaynak dizini bulunamadi: {sroot / vuln_id}")

    sources: dict[str, str] = {}
    test_paths: set[str] = set()
    seen_paths: set[str] = set()

    with open(mpath, encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f, delimiter="\t")
        required_cols = {"vuln_id", "path", "sha256", "is_test"}
        if not reader.fieldnames or not required_cols.issubset(set(reader.fieldnames)):
            raise GeneratorError(f"Manifest basligi eksik: {mpath}")
        for row in reader:
            if None in row or any(v is None for v in row.values()):
                raise GeneratorError(
                    f"Manifest satiri bozuk (eksik veya fazla sekme): {mpath}:{reader.line_num}"
                )
            if row["vuln_id"] != vuln_id:
                continue
            rel = _validate_rel_posix_path(row["path"])
            if rel in seen_paths:
                raise GeneratorError(f"Manifestte yinelenen yol ({vuln_id}): {rel}")
            seen_paths.add(rel)

            is_test = str(row["is_test"])
            if is_test not in ("0", "1"):
                raise GeneratorError(f"Gecersiz is_test ({vuln_id}/{rel}): {row['is_test']!r}")
            if is_test == "1":
                test_paths.add(rel)
                continue

            disk_path = (case_dir / rel).resolve()
            if not disk_path.is_relative_to(case_dir):
                raise GeneratorError(f"Kaynak koku disina cikan yol: {rel}")
            if not disk_path.is_file():
                raise GeneratorError(f"Manifestteki dosya diskte yok: {sroot / vuln_id / rel}")

            raw = disk_path.read_bytes()
            actual_sha = hashlib.sha256(raw).hexdigest()
            expected_sha = (row["sha256"] or "").strip().lower()
            if actual_sha != expected_sha:
                raise GeneratorError(
                    f"SHA-256 uyusmazligi ({vuln_id}/{rel}): beklenen={expected_sha}, disk={actual_sha}"
                )
            sources[rel] = _decode_source_text(raw)

    if not seen_paths:
        raise GeneratorError(f"Manifestte {vuln_id!r} icin satir bulunamadi")
    return sources, test_paths


def load_vuln_sources(vuln_id: str, manifest_path: Path | str, src_root: Path | str) -> dict[str, str]:
    """`manifest.tsv`'den `vuln_id` ve `is_test == "0"` kaynak dosyalarini yukler."""
    sources, _ = load_vuln_manifest_info(vuln_id, manifest_path, src_root)
    return sources


def _diff_sections(diff: str) -> dict[str, str]:
    """`aegis/edits.py` unified diff metnini dosya -> bolum eslemesine ayirir."""
    out: dict[str, str] = {}
    cur: str | None = None
    lines = diff.splitlines(keepends=True)
    for i, line in enumerate(lines):
        if line.startswith("--- a/") and i + 1 < len(lines) and lines[i + 1].startswith("+++ b/"):
            cur = lines[i + 1][len("+++ b/"):].rstrip("\n")
            out[cur] = ""
        if cur is not None:
            out[cur] += line
    return out


_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@")


def _apply_section(old: str, section: str) -> str | None:
    a = old.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    prev = ""
    for line in section.splitlines(keepends=True)[2:]:
        m = _HUNK_RE.match(line)
        if m:
            start = int(m.group(1)) - (0 if m.group(2) == "0" else 1)
            if start < i:
                return None
            out.extend(a[i:start])
            i = start
            continue
        tag, text = line[:1], line[1:]
        if tag == "\\":
            if prev in (" ", "+") and out:
                out[-1] = out[-1].rstrip("\n")
            continue
        if tag in (" ", "-"):
            if i >= len(a) or a[i].rstrip("\n") != text.rstrip("\n"):
                return None
            if tag == " ":
                out.append(a[i])
            i += 1
        elif tag == "+":
            out.append(text)
        else:
            return None
        prev = tag
    out.extend(a[i:])
    return "".join(out)


def patched_files_from_diff(files: Mapping[str, str], diff: str) -> dict[str, str] | None:
    """Ozgun dosyalara unified diff'i uygular; yalnizca degisen dosyalari dondurur.

    Sonuc `aegis/edits.py` ile ayni diff'i yeniden uretmiyorsa `None` dondurur.
    (`scripts/ingest_evals.py::patched_files` ile ayni mantik; `aegis/` paketi
    `scripts/` altindan ice aktarma yapmadigi icin burada genel yardimci olarak sunulur.)
    """
    sections = _diff_sections(diff)
    if not sections:
        return None
    out: dict[str, str] = {}
    for path, sec in sections.items():
        if path not in files:
            return None
        new = _apply_section(files[path], sec)
        if new is None or _unified_diff(path, files[path], new) != sec:
            return None
        out[path] = new
    return out


def _syntax_error(src: str, path: str, py_minor: int | None) -> str | None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            compile(src, path, "exec", dont_inherit=True)
            if py_minor is not None and py_minor < sys.version_info.minor:
                ast.parse(src, filename=path, feature_version=(3, max(py_minor, 7)))
    except SyntaxError as e:
        return f"{path}:{e.lineno}: {type(e).__name__}: {e.msg}"
    return None


def patched_syntax_error(
    files: Mapping[str, str],
    patched: Mapping[str, str],
    python_version: str | None = None,
) -> str | None:
    """Degisen `.py` dosyalarindan biri derlenmiyor ve ozgunu derleniyorsa hatayi dondurur.

    Ozgun dosya da derlenmiyorsa yama sorumlu tutulmaz (`None`).
    (`scripts/ingest_evals.py::patched_syntax_error` ile uyumlu genel yardimci.)
    """
    m = re.match(r"3\.(\d+)", python_version or "")
    minor = int(m.group(1)) if m else None
    for path in sorted(patched):
        if not path.endswith(".py"):
            continue
        err = _syntax_error(patched[path], path, minor)
        if err and _syntax_error(files[path], path, minor) is None:
            return err
    return None


def _normalize_forbidden(forbidden_paths: Iterable[str]) -> set[str]:
    out: set[str] = set()
    for p in forbidden_paths:
        norm = _strip_dot_slash(p)
        if norm:
            out.add(norm)
    return out


_FILE_HDR_RE = re.compile(r"^\s*###\s*FILE:\s*(.+?)\s*$")


def _has_incomplete_edit_block(text: str) -> str | None:
    """Kapanmamis veya `### FILE:` oncesi sahipsiz SEARCH blogunu yakalar."""
    lines = text.splitlines()
    has_file = False
    i = 0
    while i < len(lines):
        if _FILE_HDR_RE.match(lines[i]):
            has_file = True
            i += 1
            continue
        if lines[i].strip() == "<<<<<<< SEARCH":
            if not has_file:
                return "### FILE: oncesinde sahipsiz SEARCH blogu"
            j = i + 1
            while j < len(lines) and lines[j].strip() != "=======":
                j += 1
            if j >= len(lines):
                return "kapanmamis SEARCH blogu ('=======' eksik)"
            k = j + 1
            while k < len(lines) and lines[k].strip() != ">>>>>>> REPLACE":
                k += 1
            if k >= len(lines):
                return "kapanmamis SEARCH blogu ('>>>>>>> REPLACE' eksik)"
            i = k + 1
            continue
        i += 1
    return None


def response_to_patch(
    response: str,
    files: Mapping[str, str],
    *,
    forbidden_paths: Iterable[str] = (),
    python_version: str | None = None,
) -> PatchResult:
    """Model yanitini tam-kaynak diff'e cevirir ve guvenlik/sozdizimi denetimi yapar."""
    incomplete_err = _has_incomplete_edit_block(response)
    if incomplete_err is not None:
        return PatchResult(
            decision="edit_parse_fail",
            diff=None,
            strict_ok=False,
            lenient_edits=0,
            edited_files=[],
            syntax_error=None,
            errors=[incomplete_err],
        )

    edits = parse_edits(response)
    n_delim_fixed = sum(1 for e in edits if e.delimiter_fixed)
    if not edits:
        return PatchResult(
            decision="edit_parse_fail",
            diff=None,
            strict_ok=False,
            lenient_edits=0,
            edited_files=[],
            syntax_error=None,
            errors=["gecerli SEARCH/REPLACE blogu yok"],
        )

    forbidden_set = _normalize_forbidden(forbidden_paths)
    norm_edits: list[Edit] = []
    pre_errors: list[str] = []

    for edit in edits:
        cleaned = _strip_dot_slash(edit.path)
        try:
            norm_path = _validate_rel_posix_path(cleaned)
        except GeneratorError as e:
            pre_errors.append(str(e))
            continue
        if norm_path in forbidden_set:
            pre_errors.append(f"{norm_path}: yasakli dosya yolu (test veya kapsam disi)")
            continue
        if norm_path not in files:
            pre_errors.append(f"{norm_path}: dosya kaynak agacinda yok")
            continue
        norm_edits.append(Edit(path=norm_path, search=edit.search, replace=edit.replace,
                               delimiter_fixed=edit.delimiter_fixed))

    if pre_errors:
        return PatchResult(
            decision="edit_apply_fail",
            diff=None,
            strict_ok=False,
            lenient_edits=0,
            edited_files=[],
            syntax_error=None,
            errors=pre_errors,
            delimiter_fixed_edits=n_delim_fixed,
        )

    strict = apply_edits(dict(files), norm_edits, lenient=False)
    res = strict if strict.ok else apply_edits(dict(files), norm_edits, lenient=True)

    if res.errors or not res.diff:
        errs = list(res.errors) if res.errors else ["degisiklik uretilmedi (diff bos)"]
        return PatchResult(
            decision="edit_apply_fail",
            diff=None,
            strict_ok=False,
            lenient_edits=res.lenient_edits,
            edited_files=[],
            syntax_error=None,
            errors=errs,
            delimiter_fixed_edits=n_delim_fixed,
        )

    patched = patched_files_from_diff(files, res.diff)
    if patched is None:
        return PatchResult(
            decision="edit_apply_fail",
            diff=None,
            strict_ok=False,
            lenient_edits=res.lenient_edits,
            edited_files=[],
            syntax_error=None,
            errors=["uretilen diff yeniden uygulanamadi"],
            delimiter_fixed_edits=n_delim_fixed,
        )

    edited_files = list(patched.keys())
    syntax_err = patched_syntax_error(files, patched, python_version)
    return PatchResult(
        decision="patch_ready",
        diff=res.diff,
        strict_ok=strict.ok,
        lenient_edits=res.lenient_edits,
        edited_files=edited_files,
        syntax_error=syntax_err,
        errors=[],
        delimiter_fixed_edits=n_delim_fixed,
    )
