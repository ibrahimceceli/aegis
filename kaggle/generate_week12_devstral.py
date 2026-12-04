# AEGIS - Kaggle Hafta 12 ikinci model kolu (Devstral Small 2) uretim betigi.
# Notebook'a TEK hucre olarak yapistirilir.
# Onkosul: vLLM (vllm==0.34.0) kurulu, `llm` nesnesi onceki hucrede yuklenmis.
# Girdi  : /kaggle/input altinda `aegis_evidence_v1_taint_v2_b6000.jsonl` (32 satir).
# Kipler :
#   - AEGIS_W12_MODE="probe" (varsayilan): 32 istemin token sayimi, baglam onerisi,
#     ilk 2 istemde tekrar denetimi ve `OUT_DIR/probe_w12-dev.json` yazimi.
#   - AEGIS_W12_MODE="run": `w12-dev-taint-v2-t0` (T=0.0, top_p=1.0, n=1) ve
#     `w12-dev-taint-v2-t07-n4` (T=0.7, top_p=0.95, n=4) kollarinin uretimi.
#
# VARYANT SIZDIRMA YASAGI (Kural 1): bu betik yalnizca istem dosyasini okur;
# baska hicbir veri kaynagi veya eval/kaynak dosyasi acilmaz ve okunmaz.

from __future__ import annotations

import glob
import hashlib
import importlib
import importlib.metadata
import json
import math
import os
import statistics
import sys
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

try:
    from vllm import SamplingParams as _VLLM_SAMPLING_PARAMS
except ImportError:
    _VLLM_SAMPLING_PARAMS = None

# ---- AYARLAR ---------------------------------------------------------------
DEFAULT_DATA_DIR = "/kaggle/input/datasets/ibrahimceceli/aegis-prompts"
DEFAULT_OUT_DIR = "/kaggle/working"

PROMPTS_FILE = "aegis_evidence_v1_taint_v2_b6000.jsonl"
EXPECTED_PROMPTS_SHA256 = "0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8"
EXPECTED_PROMPTS_COUNT = 32

ALLOWED_MODELS: tuple[str, ...] = (
    "cyankiwi/Devstral-Small-2-24B-Instruct-2512-AWQ-4bit",
    "btbtyler09/Devstral-Small-2-24B-Instruct-INT4-INT8-Mixed-GPTQ",
)
ALLOWED_MAX_MODEL_LENS: tuple[int, ...] = (8192, 12288)
ALLOWED_MODES: tuple[str, ...] = ("probe", "run")

EXPECTED_VLLM = "0.34.0"
PROVIDER = "kaggle-vllm"
CHUNK = 16
PROBE_SAMPLE_COUNT = 2
PROBE_FILENAME = "probe_w12-dev.json"
PROBE_MAX_REPETITION_PERIOD = 5
PROBE_MIN_REPETITION_COUNT = 5

EVIDENCE_FIELDS: tuple[str, ...] = (
    "evidence_arm",
    "evidence_selector",
    "evidence_budget",
    "evidence_tau_q",
    "budget_trimmed",
)

RUNS: tuple[dict[str, Any], ...] = (
    {
        "tag": "w12-dev-taint-v2-t0",
        "temperature": 0.0,
        "top_p": 1.0,
        "n": 1,
        "seed": 0,
    },
    {
        "tag": "w12-dev-taint-v2-t07-n4",
        "temperature": 0.7,
        "top_p": 0.95,
        "n": 4,
        "seed": 0,
    },
)

DATA_DIR = os.environ.get("AEGIS_KAGGLE_DATA_DIR", DEFAULT_DATA_DIR)
OUT_DIR = os.environ.get("AEGIS_KAGGLE_OUT_DIR", DEFAULT_OUT_DIR)
MODEL_NAME = os.environ.get("AEGIS_W12_MODEL", ALLOWED_MODELS[0])
MODE = os.environ.get("AEGIS_W12_MODE", "probe")
# ----------------------------------------------------------------------------


def _resolve_version(pkg_name: str) -> str | None:
    if pkg_name in sys.modules:
        mod = sys.modules[pkg_name]
        if mod is None:
            return None
        ver = getattr(mod, "__version__", None)
        if isinstance(ver, str) and ver.strip():
            return ver.strip()
    try:
        ver = importlib.metadata.version(pkg_name)
        if isinstance(ver, str) and ver.strip():
            return ver.strip()
    except importlib.metadata.PackageNotFoundError:
        pass
    if pkg_name not in sys.modules:
        try:
            mod = importlib.import_module(pkg_name)
        except ImportError:
            return None
        ver = getattr(mod, "__version__", None)
        if isinstance(ver, str) and ver.strip():
            return ver.strip()
    return None


def resolve_model_revision(model_name: str) -> str:
    """HuggingFace onbellegindeki `refs/main` commit karmasini okur."""
    roots: list[str] = []
    for env in ("HF_HUB_CACHE", "HUGGINGFACE_HUB_CACHE"):
        val = os.environ.get(env)
        if val:
            roots.append(val)
    hf_home = os.environ.get("HF_HOME")
    if hf_home:
        roots.append(os.path.join(hf_home, "hub"))
    roots.append(os.path.join(os.path.expanduser("~"), ".cache", "huggingface", "hub"))
    folder = "models--" + model_name.replace("/", "--")
    for root in roots:
        ref = os.path.join(root, folder, "refs", "main")
        if os.path.isfile(ref):
            with open(ref, encoding="utf-8") as fh:
                rev = fh.read().strip()
            if rev:
                return rev
    raise RuntimeError(f"model_revision okunamadi: {folder}/refs/main yok (aranan: {roots})")


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"gecersiz JSON sabiti: {token}")


def _loads_strict_json(raw: str, ctx: str) -> Any:
    try:
        return json.loads(raw, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"{ctx}: bozuk JSON satiri: {exc}") from None


def _is_exact_int(val: Any) -> bool:
    return not isinstance(val, bool) and isinstance(val, int)


def _is_finite_real(val: Any) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    try:
        return math.isfinite(float(val))
    except OverflowError:
        return False


def find_prompts(name: str, data_dir: str | Path | None = None) -> str:
    base = str(data_dir) if data_dir is not None else os.environ.get("AEGIS_KAGGLE_DATA_DIR", DEFAULT_DATA_DIR)
    p = os.path.join(base, name)
    if os.path.exists(p):
        return p
    hits = sorted(glob.glob(f"/kaggle/input/**/{name}", recursive=True))
    if not hits:
        raise FileNotFoundError(f"{name} dataset'te yok - dataset'e yeni dosyayi eklediniz mi?")
    if len(hits) > 1:
        raise RuntimeError(f"{name} icin birden fazla dataset eslesmesi bulundu: {hits}")
    return hits[0]


def load_and_verify_prompts(prompts_path: str | Path) -> tuple[list[dict[str, Any]], str]:
    """Istem dosyasinin SHA-256 ozetini, satir sayisini ve temel alanlarini dogrular."""
    p = Path(prompts_path)
    raw_bytes = p.read_bytes()
    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    if sha256 != EXPECTED_PROMPTS_SHA256:
        raise RuntimeError(
            f"{p}: istem SHA-256 uyusmuyor "
            f"(beklenen={EXPECTED_PROMPTS_SHA256}, gelen={sha256})"
        )

    text = raw_bytes.decode("utf-8")
    rows: list[dict[str, Any]] = []
    seen_vids: set[str] = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        obj = _loads_strict_json(line, f"{p}:{lineno}")
        if not isinstance(obj, dict):
            raise ValueError(f"{p}:{lineno}: JSON nesnesi (dict) bekleniyor")
        vid = obj.get("vuln_id")
        if not isinstance(vid, str) or not vid.strip():
            raise ValueError(f"{p}:{lineno}: vuln_id eksik veya bos")
        if vid in seen_vids:
            raise ValueError(f"{p}:{lineno}: yinelenen vuln_id: {vid}")
        seen_vids.add(vid)
        max_new = obj.get("max_new_tokens")
        if not _is_exact_int(max_new) or max_new <= 0:
            raise ValueError(f"{p}:{lineno}: max_new_tokens gecersiz: {max_new!r}")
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
            raise ValueError(f"{p}:{lineno}: messages gecersiz")
        rows.append(obj)

    if len(rows) != EXPECTED_PROMPTS_COUNT:
        raise RuntimeError(
            f"{p}: istem satir sayisi uyusmuyor "
            f"(beklenen={EXPECTED_PROMPTS_COUNT}, gelen={len(rows)})"
        )
    return rows, sha256


def render_prompt_token_ids(tok: Any, messages: Sequence[Mapping[str, Any]]) -> list[int]:
    """Modelin sohbet sablonunu uygulayip dogrudan token kimliklerini doner."""
    raw = tok.apply_chat_template(list(messages), tokenize=True, add_generation_prompt=True)
    if hasattr(raw, "keys"):
        try:
            raw = raw["input_ids"]
        except (KeyError, TypeError) as exc:
            raise RuntimeError(f"apply_chat_template input_ids donmedi: {exc}") from None
    if isinstance(raw, (str, bytes, bytearray)):
        raise RuntimeError(f"apply_chat_template token listesi donmedi: {type(raw).__name__}")
    try:
        items = list(raw)
    except TypeError:
        raise RuntimeError(
            f"apply_chat_template yinelenebilir token dizisi donmedi: {type(raw).__name__}"
        ) from None
    token_ids: list[int] = []
    for item in items:
        if isinstance(item, bool):
            raise RuntimeError(f"apply_chat_template gecersiz token kimligi dondu: {item!r}")
        if isinstance(item, int):
            token_ids.append(int(item))
        elif hasattr(item, "__index__"):
            token_ids.append(int(item.__index__()))
        else:
            raise RuntimeError(f"apply_chat_template int olmayan token dondu: {type(item).__name__}")
    return token_ids


def _require_bos_token_id(tok: Any) -> int:
    bos_token_id = getattr(tok, "bos_token_id", None)
    if not _is_exact_int(bos_token_id):
        raise RuntimeError(f"Tokenizer bos_token_id tam sayi degil: {bos_token_id!r}")
    return int(bos_token_id)


def _safe_decode_head(tok: Any, head_ids: Sequence[int]) -> str | None:
    decode_fn = getattr(tok, "decode", None)
    if not callable(decode_fn):
        return None
    try:
        decoded = decode_fn(list(head_ids))
    except Exception:
        return None
    if decoded is None:
        return None
    return decoded if isinstance(decoded, str) else str(decoded)


def count_leading_bos(token_ids: Sequence[int], bos_token_id: Any) -> int:
    """Token dizisinin basindaki ardisik BOS sayisini doner."""
    if not _is_exact_int(bos_token_id):
        return 0
    count = 0
    for tid in token_ids:
        if tid == bos_token_id:
            count += 1
        else:
            break
    return count


def _verify_returned_prompt_tokens(
    out_obj: Any,
    expected_token_ids: Sequence[int],
    vuln_id: str,
) -> int:
    n_prompt = len(expected_token_ids)
    pt_ids = getattr(out_obj, "prompt_token_ids", None)
    if pt_ids is not None:
        pt_list = list(pt_ids)
        if len(pt_list) != n_prompt or pt_list != list(expected_token_ids):
            raise RuntimeError(
                f"vLLM prompt_token_ids uyusmuyor ({vuln_id}): "
                f"beklenen_uzunluk={n_prompt}, gelen_uzunluk={len(pt_list)}"
            )
    return n_prompt


def detect_trailing_repetition(text: str) -> dict[str, Any]:
    """Yanitin sonundaki bos olmayan satirlarda 1..5 satirlik blok tekrarini (5+ kez) saptar."""
    lines = [ln for ln in text.splitlines() if ln.strip()]
    n = len(lines)
    if n == 0:
        return {"period": 0, "repeats": 0, "repetitive": False}

    best_period = 1
    best_repeats = 1
    for period in range(1, PROBE_MAX_REPETITION_PERIOD + 1):
        if n < period:
            continue
        block = lines[n - period : n]
        repeats = 0
        pos = n
        while pos >= period and lines[pos - period : pos] == block:
            repeats += 1
            pos -= period
        if repeats > best_repeats:
            best_repeats = repeats
            best_period = period

    return {
        "period": best_period,
        "repeats": best_repeats,
        "repetitive": best_repeats >= PROBE_MIN_REPETITION_COUNT,
    }


def _needs_leading_newline(path: Path) -> bool:
    if not path.exists() or path.stat().st_size == 0:
        return False
    with open(path, "rb") as fb:
        fb.seek(-1, os.SEEK_END)
        return fb.read(1) != b"\n"


def _append_jsonl_synced(
    out_path: Path,
    records: Sequence[Mapping[str, Any]],
    needs_nl: bool,
) -> bool:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "a", encoding="utf-8", newline="\n") as fh:
        if needs_nl:
            fh.write("\n")
            needs_nl = False
        for rec in records:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    return needs_nl


def _validate_resume_record(
    rec: Mapping[str, Any],
    out_path: Path,
    lineno: int,
    *,
    expected_model: str,
    expected_model_revision: str,
    expected_temp: float,
    expected_top_p: float,
    expected_seed: int,
    expected_n: int,
    expected_max_tokens: Mapping[str, int],
    expected_max_model_len: int,
    expected_vllm_version: str,
    expected_torch_version: str,
) -> tuple[str, int]:
    vid = rec.get("vuln_id")
    sample_idx = rec.get("sample_idx")
    if (
        not isinstance(vid, str)
        or vid not in expected_max_tokens
        or not _is_exact_int(sample_idx)
        or sample_idx < 0
        or sample_idx >= expected_n
    ):
        raise ValueError(
            f"{out_path}:{lineno}: devam kaydi gecersiz kimlik (vuln_id={vid!r}, sample_idx={sample_idx!r})"
        )

    rec_temp = rec.get("temperature")
    rec_top_p = rec.get("top_p")
    rec_seed = rec.get("seed")
    rec_max_tok = rec.get("max_tokens")
    rec_mml = rec.get("max_model_len")

    same = (
        rec.get("model") == expected_model
        and rec.get("model_revision") == expected_model_revision
        and _is_finite_real(rec_temp)
        and math.isclose(float(rec_temp), float(expected_temp), rel_tol=1e-9, abs_tol=1e-9)
        and _is_finite_real(rec_top_p)
        and math.isclose(float(rec_top_p), float(expected_top_p), rel_tol=1e-9, abs_tol=1e-9)
        and _is_exact_int(rec_seed)
        and rec_seed == int(expected_seed)
        and _is_exact_int(rec_max_tok)
        and rec_max_tok == int(expected_max_tokens[vid])
        and _is_exact_int(rec_mml)
        and rec_mml == int(expected_max_model_len)
        and rec.get("vllm_version") == expected_vllm_version
        and rec.get("torch_version") == expected_torch_version
    )
    if not same:
        raise ValueError(
            f"{out_path}:{lineno}: devam uyumsuzlugu "
            f"(model={rec.get('model')!r}, model_revision={rec.get('model_revision')!r}, "
            f"temperature={rec_temp!r}, top_p={rec_top_p!r}, seed={rec_seed!r}, "
            f"max_tokens={rec_max_tok!r}, max_model_len={rec_mml!r}, "
            f"vllm_version={rec.get('vllm_version')!r}, torch_version={rec.get('torch_version')!r})"
        )
    return vid, sample_idx


def load_done_state(
    out_path: Path,
    *,
    expected_model: str,
    expected_model_revision: str,
    expected_temp: float,
    expected_top_p: float,
    expected_seed: int,
    expected_n: int,
    expected_max_tokens: Mapping[str, int],
    expected_max_model_len: int,
    expected_vllm_version: str,
    expected_torch_version: str,
) -> tuple[set[tuple[str, int]], bool]:
    done: set[tuple[str, int]] = set()
    if not out_path.exists():
        return done, False
    with open(out_path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            if not line.strip():
                continue
            rec = _loads_strict_json(line, f"{out_path}:{lineno}")
            if not isinstance(rec, dict):
                raise ValueError(f"{out_path}:{lineno}: JSON nesnesi (dict) bekleniyor")
            key = _validate_resume_record(
                rec,
                out_path,
                lineno,
                expected_model=expected_model,
                expected_model_revision=expected_model_revision,
                expected_temp=expected_temp,
                expected_top_p=expected_top_p,
                expected_seed=expected_seed,
                expected_n=expected_n,
                expected_max_tokens=expected_max_tokens,
                expected_max_model_len=expected_max_model_len,
                expected_vllm_version=expected_vllm_version,
                expected_torch_version=expected_torch_version,
            )
            if key in done:
                raise ValueError(f"{out_path}:{lineno}: yinelenen kayit {key}")
            done.add(key)
    return done, _needs_leading_newline(out_path)


def _resolve_config(
    *,
    model: str | None = None,
    max_model_len: int | str | None = None,
    mode: str | None = None,
) -> tuple[str, int, str]:
    model_name = model if model is not None else os.environ.get("AEGIS_W12_MODEL", ALLOWED_MODELS[0])
    if model_name not in ALLOWED_MODELS:
        raise ValueError(
            f"Gecersiz AEGIS_W12_MODEL: {model_name!r} (izin verilen: {ALLOWED_MODELS})"
        )

    raw_mml = max_model_len if max_model_len is not None else os.environ.get("AEGIS_W12_MAX_MODEL_LEN", "8192")
    if isinstance(raw_mml, bool):
        raise ValueError(f"Gecersiz AEGIS_W12_MAX_MODEL_LEN: {raw_mml!r}")
    try:
        mml = int(raw_mml)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Gecersiz AEGIS_W12_MAX_MODEL_LEN: {raw_mml!r}") from exc
    if mml not in ALLOWED_MAX_MODEL_LENS:
        raise ValueError(
            f"Gecersiz AEGIS_W12_MAX_MODEL_LEN: {mml!r} (izin verilen: {ALLOWED_MAX_MODEL_LENS})"
        )

    run_mode = mode if mode is not None else os.environ.get("AEGIS_W12_MODE", "probe")
    if run_mode not in ALLOWED_MODES:
        raise ValueError(
            f"Gecersiz AEGIS_W12_MODE: {run_mode!r} (izin verilen: {ALLOWED_MODES})"
        )

    return model_name, mml, run_mode


def _run_probe(
    *,
    llm: Any,
    tok: Any,
    sampling_cls: Any,
    rows: list[dict[str, Any]],
    prompts_sha256: str,
    out_dir: Path,
    model_name: str,
    model_revision: str,
    max_model_len: int,
    vllm_version: str,
    torch_version: str,
) -> dict[str, Any]:
    bos_token_id = _require_bos_token_id(tok)
    rendered: list[tuple[dict[str, Any], list[int]]] = []
    counts: list[int] = []
    totals: list[int] = []
    leading_bos_counts: list[int] = []
    for r in rows:
        token_ids = render_prompt_token_ids(tok, r["messages"])
        n_prompt = len(token_ids)
        rendered.append((r, token_ids))
        counts.append(n_prompt)
        totals.append(n_prompt + r["max_new_tokens"])
        leading_bos_counts.append(count_leading_bos(token_ids, bos_token_id))

    min_pt = min(counts)
    median_pt = float(statistics.median(counts))
    max_pt = max(counts)
    max_total_1536 = max_pt + 1536
    max_total_actual = max(totals)
    leading_bos_min = min(leading_bos_counts)
    leading_bos_max = max(leading_bos_counts)

    print(
        f"Token sayimi (32 istem): min={min_pt}, ortanca={median_pt:g}, "
        f"en_buyuk={max_pt}, max(n_prompt)+1536={max_total_1536}"
    )
    print(
        f"BOS: bastaki_bos_en_az={leading_bos_min} en_cok={leading_bos_max} "
        f"(bos_token_id={bos_token_id})"
    )
    if leading_bos_min != 1 or leading_bos_max != 1:
        raise RuntimeError(
            f"Hatali BOS sayisi (bos_token_id={bos_token_id!r}): "
            f"leading_bos_min={leading_bos_min}, leading_bos_max={leading_bos_max} (tam 1 olmali)"
        )

    if max_total_actual <= 8192:
        recommended_len = 8192
    elif max_total_actual <= 12288:
        recommended_len = 12288
    else:
        raise RuntimeError(
            f"Baglam siniri 12288 asildi: max(n_prompt + max_new_tokens)={max_total_actual} > 12288"
        )

    print(f"ONERI: AEGIS_W12_MAX_MODEL_LEN={recommended_len}")
    if max_model_len < recommended_len:
        print(
            f"UYARI: yuklu MAX_MODEL_LEN={max_model_len} oneri={recommended_len} altinda; "
            f"tam kosu icin modeli MAX_MODEL_LEN={recommended_len} ile yeniden yukleyin"
        )

    probe_items = rendered[:PROBE_SAMPLE_COUNT]
    to_generate: list[tuple[int, dict[str, Any], list[int]]] = []
    results_by_idx: dict[int, dict[str, Any]] = {}

    for idx, (r, token_ids) in enumerate(probe_items):
        n_prompt = len(token_ids)
        total = n_prompt + r["max_new_tokens"]
        if total > max_model_len:
            print(
                f"PROBE atlandi ({r['vuln_id']}): baglama sigmiyor "
                f"({n_prompt} + {r['max_new_tokens']} = {total} > {max_model_len})"
            )
            results_by_idx[idx] = {
                "vuln_id": r["vuln_id"],
                "prompt_tokens": n_prompt,
                "max_new_tokens": r["max_new_tokens"],
                "skipped": True,
                "reason": f"context_overflow:{total}>{max_model_len}",
                "completion_tokens": None,
                "finish_reason": None,
                "repetition": None,
                "response": None,
            }
        else:
            to_generate.append((idx, r, token_ids))

    if to_generate:
        params = [
            sampling_cls(
                temperature=0.0,
                top_p=1.0,
                max_tokens=r["max_new_tokens"],
                n=1,
                seed=0,
            )
            for _, r, _ in to_generate
        ]
        outs = llm.generate(
            [{"prompt_token_ids": token_ids} for _, _, token_ids in to_generate],
            params,
        )
        if len(outs) != len(to_generate):
            raise RuntimeError(
                f"vLLM probe cikti sayisi uyusmuyor: beklenen={len(to_generate)}, gelen={len(outs)}"
            )
        for (idx, r, token_ids), o in zip(to_generate, outs):
            if len(o.outputs) != 1:
                raise RuntimeError(
                    f"vLLM probe ornek sayisi uyusmuyor ({r['vuln_id']}): beklenen=1, gelen={len(o.outputs)}"
                )
            c = o.outputs[0]
            actual_pt = _verify_returned_prompt_tokens(o, token_ids, r["vuln_id"])
            rep = detect_trailing_repetition(c.text)
            comp_toks = len(c.token_ids)
            print(
                f"PROBE ornek {r['vuln_id']}: prompt_tokens={actual_pt}, "
                f"completion_tokens={comp_toks}, finish_reason={c.finish_reason}, "
                f"repetitive={rep['repetitive']} (period={rep['period']}, repeats={rep['repeats']})"
            )
            results_by_idx[idx] = {
                "vuln_id": r["vuln_id"],
                "prompt_tokens": actual_pt,
                "max_new_tokens": r["max_new_tokens"],
                "skipped": False,
                "completion_tokens": comp_toks,
                "finish_reason": c.finish_reason,
                "repetition": rep,
                "response": c.text,
            }

    samples = [results_by_idx[i] for i in range(len(probe_items))]
    any_repetitive = any(
        bool(s["repetition"]["repetitive"]) for s in samples if not s["skipped"] and s["repetition"] is not None
    )

    first_head_ids = list(rendered[0][1][:8])
    first_head_decoded = _safe_decode_head(tok, first_head_ids)
    tokenizer_type = f"{type(tok).__module__}.{type(tok).__name__}"

    probe_doc: dict[str, Any] = {
        "mode": "probe",
        "model": model_name,
        "model_revision": model_revision,
        "vllm_version": vllm_version,
        "torch_version": torch_version,
        "tokenizer_type": tokenizer_type,
        "bos_token_id": bos_token_id,
        "max_model_len": max_model_len,
        "prompts_file": PROMPTS_FILE,
        "prompts_sha256": prompts_sha256,
        "n_prompts": len(rows),
        "first_prompt_head_ids": first_head_ids,
        "first_prompt_head_decoded": first_head_decoded,
        "token_stats": {
            "min_prompt_tokens": min_pt,
            "median_prompt_tokens": median_pt,
            "max_prompt_tokens": max_pt,
            "max_prompt_plus_1536": max_total_1536,
            "max_total_tokens": max_total_actual,
            "leading_bos_min": leading_bos_min,
            "leading_bos_max": leading_bos_max,
        },
        "recommended_max_model_len": recommended_len,
        "samples": samples,
    }

    probe_path = out_dir / PROBE_FILENAME
    probe_path.parent.mkdir(parents=True, exist_ok=True)
    probe_path.write_text(json.dumps(probe_doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"PROBE yazildi -> {probe_path}")
    print(f"PROBE: yukleme=ok, oneri={recommended_len}, tekrar={'var' if any_repetitive else 'yok'}")
    return probe_doc


def _run_production(
    *,
    llm: Any,
    tok: Any,
    sampling_cls: Any,
    rows: list[dict[str, Any]],
    out_dir: Path,
    model_name: str,
    model_revision: str,
    max_model_len: int,
    vllm_version: str,
    torch_version: str,
) -> dict[str, Any]:
    bos_token_id = _require_bos_token_id(tok)
    expected_max_tokens = {r["vuln_id"]: r["max_new_tokens"] for r in rows}
    outputs: list[Path] = []
    summary: dict[str, dict[str, int]] = {}

    for run in RUNS:
        tag = run["tag"]
        temperature = float(run["temperature"])
        top_p = float(run["top_p"])
        n_samples = int(run["n"])
        seed = int(run["seed"])
        out_path = out_dir / f"outputs_{tag}.jsonl"

        print(f"\n===== {tag}  (T={temperature}, top_p={top_p}, n={n_samples}, seed={seed}) =====")
        done, needs_nl = load_done_state(
            out_path,
            expected_model=model_name,
            expected_model_revision=model_revision,
            expected_temp=temperature,
            expected_top_p=top_p,
            expected_seed=seed,
            expected_n=n_samples,
            expected_max_tokens=expected_max_tokens,
            expected_max_model_len=max_model_len,
            expected_vllm_version=vllm_version,
            expected_torch_version=torch_version,
        )

        todo: list[tuple[dict[str, Any], list[int]]] = []
        for r in rows:
            if all((r["vuln_id"], k) in done for k in range(n_samples)):
                continue
            token_ids = render_prompt_token_ids(tok, r["messages"])
            leading_bos = count_leading_bos(token_ids, bos_token_id)
            if leading_bos != 1:
                raise RuntimeError(
                    f"Hatali BOS sayisi ({r['vuln_id']}, bos_token_id={bos_token_id!r}): "
                    f"leading_bos={leading_bos} (tam 1 olmali)"
                )
            n_prompt = len(token_ids)
            if n_prompt + r["max_new_tokens"] > max_model_len:
                raise ValueError(
                    f"Baglam asimi: {r['vuln_id']} ({n_prompt} + {r['max_new_tokens']} > {max_model_len})"
                )
            todo.append((r, token_ids))

        total_samples = len(rows) * n_samples
        done_samples = sum(1 for r in rows for k in range(n_samples) if (r["vuln_id"], k) in done)
        print(
            f"toplam istem: {len(rows)} ({total_samples} ornek), "
            f"uretilecek istem: {len(todo)}, daha once yapilan ornek: {done_samples}/{total_samples}"
        )

        t_start = time.time()
        for i in range(0, len(todo), CHUNK):
            chunk = todo[i : i + CHUNK]
            params = [
                sampling_cls(
                    temperature=temperature,
                    top_p=top_p,
                    max_tokens=r["max_new_tokens"],
                    n=n_samples,
                    seed=seed,
                )
                for r, _ in chunk
            ]
            t0 = time.time()
            outs = llm.generate([{"prompt_token_ids": token_ids} for _, token_ids in chunk], params)
            wall = time.time() - t0
            if len(outs) != len(chunk):
                raise RuntimeError(
                    f"vLLM cikti sayisi uyusmuyor: beklenen={len(chunk)}, gelen={len(outs)}"
                )

            batch_recs: list[dict[str, Any]] = []
            for (r, token_ids), o in zip(chunk, outs):
                if len(o.outputs) != n_samples:
                    raise RuntimeError(
                        f"vLLM ornek sayisi uyusmuyor ({r['vuln_id']}): "
                        f"beklenen={n_samples}, gelen={len(o.outputs)}"
                    )
                actual_pt = _verify_returned_prompt_tokens(o, token_ids, r["vuln_id"])
                for k, c in enumerate(o.outputs):
                    if (r["vuln_id"], k) in done:
                        continue
                    rec: dict[str, Any] = {
                        "vuln_id": r["vuln_id"],
                        "sample_idx": k,
                        "model": model_name,
                        "model_revision": model_revision,
                        "provider": PROVIDER,
                        "prompt_version": r["prompt_version"],
                        "context_strategy": r["context_strategy"],
                        "context": r["context"],
                        "temperature": temperature,
                        "top_p": top_p,
                        "max_tokens": r["max_new_tokens"],
                        "max_model_len": max_model_len,
                        "seed": seed,
                        "vllm_version": vllm_version,
                        "torch_version": torch_version,
                        "prompt_tokens": actual_pt,
                        "completion_tokens": len(c.token_ids),
                        "finish_reason": c.finish_reason,
                        "batch_wall_s": wall,
                        "batch_size": len(chunk),
                        "response": c.text,
                    }
                    for key in EVIDENCE_FIELDS:
                        if key in r:
                            rec[key] = r[key]
                    batch_recs.append(rec)

            if batch_recs:
                needs_nl = _append_jsonl_synced(out_path, batch_recs, needs_nl)
                for rec in batch_recs:
                    done.add((rec["vuln_id"], rec["sample_idx"]))
            print(
                f"[{min(i + CHUNK, len(todo))}/{len(todo)}] parca {wall:.0f} sn | "
                f"toplam {time.time() - t_start:.0f} sn"
            )

        if len(done) != total_samples:
            raise RuntimeError(f"{tag}: {len(done)}/{total_samples} ornek yazildi")

        n_rows = n_length = n_empty = total_pt = total_ct = 0
        with open(out_path, encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                rec = json.loads(line)
                n_rows += 1
                n_length += int(rec.get("finish_reason") == "length")
                n_empty += int(not (rec.get("response") or "").strip())
                total_pt += int(rec.get("prompt_tokens") or 0)
                total_ct += int(rec.get("completion_tokens") or 0)

        summary[tag] = {
            "n": n_rows,
            "finish_length": n_length,
            "empty_response": n_empty,
            "prompt_tokens": total_pt,
            "completion_tokens": total_ct,
        }
        outputs.append(out_path)
        print(
            f"BITTI -> {out_path}  (satir={n_rows}, finish_reason=length: {n_length}/{n_rows}, "
            f"bos yanit: {n_empty}/{n_rows})"
        )

    print("\nTUM CALISTIRMALAR BITTI. Kol ozetleri:")
    for run in RUNS:
        tag = run["tag"]
        st = summary[tag]
        print(
            f"  {tag}: satir={st['n']}, finish_reason=length={st['finish_length']}/{st['n']}, "
            f"bos_yanit={st['empty_response']}/{st['n']}, "
            f"tokens={st['prompt_tokens']}+{st['completion_tokens']}"
        )
    print("Indirilecek dosyalar:")
    for p in outputs:
        print(f"  {p}")

    return {
        "mode": "run",
        "model": model_name,
        "model_revision": model_revision,
        "max_model_len": max_model_len,
        "vllm_version": vllm_version,
        "torch_version": torch_version,
        "outputs": [str(p) for p in outputs],
        "summary": summary,
    }


def run_week12(
    *,
    llm: Any,
    data_dir: str | Path | None = None,
    out_dir: str | Path | None = None,
    model: str | None = None,
    max_model_len: int | str | None = None,
    mode: str | None = None,
    sampling_params_cls: Any = None,
) -> dict[str, Any]:
    """Hafta 12 Devstral Small 2 probe veya tam uretim akisini calistirir."""
    model_name, resolved_mml, run_mode = _resolve_config(
        model=model,
        max_model_len=max_model_len,
        mode=mode,
    )

    vllm_mod = sys.modules.get("vllm")
    sampling_cls = (
        sampling_params_cls
        if sampling_params_cls is not None
        else (getattr(vllm_mod, "SamplingParams", None) if vllm_mod is not None else _VLLM_SAMPLING_PARAMS)
    )
    if sampling_cls is None:
        raise RuntimeError("vllm.SamplingParams bulunamadi (vllm==0.34.0 kurulu olmali)")

    vllm_version = _resolve_version("vllm")
    torch_version = _resolve_version("torch")
    if vllm_version != EXPECTED_VLLM:
        raise RuntimeError(f"vllm surumu {vllm_version!r} != {EXPECTED_VLLM!r}")
    if torch_version is None:
        raise RuntimeError("torch surumu okunamadi")
    model_revision = resolve_model_revision(model_name)

    print(
        f"Ortam: mode={run_mode}, model={model_name}, model_revision={model_revision}, "
        f"max_model_len={resolved_mml}, vllm={vllm_version}, torch={torch_version}"
    )

    tok = llm.get_tokenizer()
    if not callable(getattr(tok, "apply_chat_template", None)):
        raise RuntimeError("Tokenizer'da apply_chat_template yok; modeli tokenizer_mode=auto ile yukleyin")
    _require_bos_token_id(tok)

    resolved_data_dir = (
        Path(data_dir)
        if data_dir is not None
        else Path(os.environ.get("AEGIS_KAGGLE_DATA_DIR", DEFAULT_DATA_DIR))
    )
    resolved_out_dir = (
        Path(out_dir)
        if out_dir is not None
        else Path(os.environ.get("AEGIS_KAGGLE_OUT_DIR", DEFAULT_OUT_DIR))
    )
    resolved_out_dir.mkdir(parents=True, exist_ok=True)

    prompts_path = find_prompts(PROMPTS_FILE, resolved_data_dir)
    rows, prompts_sha256 = load_and_verify_prompts(prompts_path)

    if run_mode == "probe":
        return _run_probe(
            llm=llm,
            tok=tok,
            sampling_cls=sampling_cls,
            rows=rows,
            prompts_sha256=prompts_sha256,
            out_dir=resolved_out_dir,
            model_name=model_name,
            model_revision=model_revision,
            max_model_len=resolved_mml,
            vllm_version=vllm_version,
            torch_version=torch_version,
        )

    return _run_production(
        llm=llm,
        tok=tok,
        sampling_cls=sampling_cls,
        rows=rows,
        out_dir=resolved_out_dir,
        model_name=model_name,
        model_revision=model_revision,
        max_model_len=resolved_mml,
        vllm_version=vllm_version,
        torch_version=torch_version,
    )


if __name__ == "__main__" or "llm" in globals():
    if "llm" not in globals():
        raise RuntimeError("HATA: once model yukleme hucresi ile `llm` nesnesi olusturulmalidir")
    run_week12(llm=llm)  # noqa: F821
