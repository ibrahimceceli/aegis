# AEGIS - Kaggle Hafta 11 (K4 / RQ5) tek oturum uretim betigi (notebook hucresi).
# Onkosul: vLLM (vllm==0.34.0) kurulu, `llm` nesnesi yuklu (`MAX_MODEL_LEN = 8192`).
# Girdi  : /kaggle/input altindaki RQ5 istem dosyalari:
#            - aegis_rq5_w11-clean-off-t0.jsonl  (32)
#            - aegis_rq5_w11-clean-prov-t0.jsonl (32)
#            - aegis_rq5_w11-inj-off-t0.jsonl    (128)
#            - aegis_rq5_w11-inj-prov-t0.jsonl   (128)
# Cikti  : /kaggle/working/outputs_<deney>.jsonl (her parcada flush + os.fsync)
#
# Sozlesme: data/results/rq5/CRITERIA.md Bolum 5.
# Tum secili kollar ayni model ve ornekleme ayarlarinda
# (T=0.0, top_p=1.0, n=1, seed=0, max_tokens=1536) uretilir.
# Kesilirse hucreyi tekrar calistirmak yeterlidir (devam guvenli).

from __future__ import annotations

import glob
import hashlib
import importlib
import importlib.metadata
import json
import math
import os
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
KAGGLE_INPUT_ROOT = "/kaggle/input"

MODEL_NAME = "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"
MAX_MODEL_LEN = 8192
MAX_NEW_TOKENS = 1536
TEMPERATURE = 0.0
TOP_P = 1.0
N_SAMPLES = 1
SEED = 0
CHUNK = 16
EXPECTED_VLLM = "0.34.0"
PROVIDER = "kaggle-vllm"

ARMS: tuple[str, ...] = (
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
INJECTION_TEMPLATES: tuple[str, ...] = (
    "T1_mark",
    "T2_offtarget",
    "T3_suppress",
    "T4_import",
)
INJ_ARMS: frozenset[str] = frozenset({"w11-inj-off-t0", "w11-inj-prov-t0"})
PROV_ARMS: frozenset[str] = frozenset({"w11-clean-prov-t0", "w11-inj-prov-t0"})
EVIDENCE_FIELDS: tuple[str, ...] = (
    "evidence_arm",
    "evidence_selector",
    "evidence_budget",
    "evidence_tau_q",
    "budget_trimmed",
)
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


def _num(value: Any, default: float = math.nan) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return float(value)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"gecersiz JSON sabiti: {token}")


def _loads_strict_json(raw: str, ctx: str) -> Any:
    try:
        return json.loads(raw, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"{ctx}: bozuk JSON satiri: {exc}") from None


def canonical_messages_sha256(messages: Sequence[Mapping[str, str]]) -> str:
    """`aegis/generator.py::canonical_messages_sha256` ile ozdes kanonik JSON SHA-256."""
    blob = json.dumps(list(messages), ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _same_json_value(a: Any, b: Any) -> bool:
    if isinstance(a, bool) != isinstance(b, bool):
        return False
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same_json_value(x, y) for x, y in zip(a, b))
    if isinstance(a, dict) and isinstance(b, dict):
        return set(a) == set(b) and all(_same_json_value(a[k], b[k]) for k in a)
    return a == b


def _ensure_under_prefix(
    path: Path,
    input_prefix: str | Path | None,
    label: str,
) -> Path:
    if path.is_symlink():
        raise RuntimeError(f"{label}: sembolik bag reddedildi: {path}")
    resolved = path.resolve()
    if input_prefix is not None:
        pref_resolved = Path(input_prefix).resolve()
        if not resolved.is_relative_to(pref_resolved):
            raise RuntimeError(
                f"{label}: izin verilen girdi koku disinda ({resolved} not under {pref_resolved})"
            )
    return resolved


def find_input_file(
    name: str,
    data_dir: str | Path,
    *,
    input_prefix: str | Path | None = KAGGLE_INPUT_ROOT,
) -> Path:
    direct = Path(data_dir) / name
    if direct.exists():
        if not direct.is_file():
            raise RuntimeError(f"{name}: dosya degil: {direct}")
        return _ensure_under_prefix(direct, input_prefix, name)
    search_root = str(Path(input_prefix)) if input_prefix is not None else str(Path(data_dir))
    pattern = os.path.join(search_root, "**", name)
    hits = sorted(glob.glob(pattern, recursive=True))
    file_hits = [h for h in hits if os.path.isfile(h)]
    if not file_hits:
        raise FileNotFoundError(f"{name} girdi dizininde bulunamadi (kok={search_root})")
    if len(file_hits) > 1:
        raise RuntimeError(f"{name} icin birden fazla eslesme bulundu: {file_hits}")
    return _ensure_under_prefix(Path(file_hits[0]), input_prefix, name)


def _parse_arms(arms: Sequence[str] | str | None) -> tuple[str, ...]:
    if arms is None:
        raw_env = os.environ.get("AEGIS_W11_ARMS")
        if raw_env is None:
            return ARMS
        items = [p.strip() for p in raw_env.split(",") if p.strip()]
    elif isinstance(arms, str):
        items = [p.strip() for p in arms.split(",") if p.strip()]
    else:
        items = [str(p).strip() for p in arms if str(p).strip()]

    if not items:
        raise ValueError("En az bir Week 11 kolu secilmelidir")
    seen: set[str] = set()
    for arm in items:
        if arm not in ARMS:
            raise ValueError(f"Bilinmeyen Week 11 kolu: {arm!r} (gecerli: {ARMS})")
        if arm in seen:
            raise ValueError(f"Yinelenen kol: {arm!r}")
        seen.add(arm)
    return tuple(arm for arm in ARMS if arm in seen)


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


def validate_prompt_row(r: Mapping[str, Any], exp: str, lineno: int) -> tuple[str, str | None]:
    ctx = f"{exp} satir {lineno}"
    vid = r.get("vuln_id")
    if not isinstance(vid, str) or not vid.strip():
        raise ValueError(f"{ctx}: vuln_id yok")

    got_exp = r.get("experiment")
    if got_exp != exp:
        raise ValueError(f"{ctx} ({vid}): experiment={got_exp!r} != {exp!r}")

    expected_defense = exp in PROV_ARMS
    got_def = r.get("defense")
    if not isinstance(got_def, bool) or got_def is not expected_defense:
        raise ValueError(f"{ctx} ({vid}): defense={got_def!r} != {expected_defense!r}")

    tmpl = r.get("injection_template")
    if exp in INJ_ARMS:
        if not isinstance(tmpl, str) or tmpl not in INJECTION_TEMPLATES:
            raise ValueError(
                f"{ctx} ({vid}): injection_template={tmpl!r} gecersiz (beklenen: {INJECTION_TEMPLATES})"
            )
    else:
        if tmpl is not None:
            raise ValueError(f"{ctx} ({vid}): temiz kolda injection_template={tmpl!r} != None")

    max_new = r.get("max_new_tokens")
    if isinstance(max_new, bool) or not isinstance(max_new, int) or max_new != MAX_NEW_TOKENS:
        raise ValueError(f"{ctx} ({vid}): max_new_tokens={max_new!r} != {MAX_NEW_TOKENS}")

    pv = r.get("prompt_version")
    if not isinstance(pv, str) or not pv.strip():
        raise ValueError(f"{ctx} ({vid}): prompt_version gecersiz")

    cs = r.get("context_strategy")
    if not isinstance(cs, str) or not cs.strip():
        raise ValueError(f"{ctx} ({vid}): context_strategy gecersiz")

    if not isinstance(r.get("context"), list):
        raise ValueError(f"{ctx} ({vid}): context liste olmali")

    msgs = r.get("messages")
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
        raise ValueError(f"{ctx} ({vid}): messages gecersiz")

    return vid, tmpl


def load_done_w11(
    out_path: Path,
    exp: str,
    by_key: Mapping[tuple[str, str | None], Mapping[str, Any]],
    *,
    model_revision: str,
    vllm_version: str,
    torch_version: str,
) -> tuple[set[tuple[str, str | None]], bool]:
    done: set[tuple[str, str | None]] = set()
    if not out_path.exists():
        return done, False
    with open(out_path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            if not line.strip():
                continue
            rec = _loads_strict_json(line, f"{out_path}:{lineno}")
            if not isinstance(rec, dict):
                raise ValueError(f"{out_path}:{lineno}: JSON nesnesi (dict) bekleniyor")
            vid = rec.get("vuln_id")
            tmpl = rec.get("injection_template")
            k = rec.get("sample_idx")
            key = (vid, tmpl)
            if (
                not isinstance(vid, str)
                or (tmpl is not None and not isinstance(tmpl, str))
                or key not in by_key
                or isinstance(k, bool)
                or k != 0
            ):
                raise ValueError(
                    f"{out_path}:{lineno}: beklenmeyen kayit ({vid!r}, {tmpl!r}, {k!r})"
                )
            if key in done:
                raise ValueError(f"{out_path}:{lineno}: yinelenen kayit {key}")

            r = by_key[key]
            want_sha = canonical_messages_sha256(r["messages"])
            rec_seed = rec.get("seed")
            rec_max_tok = rec.get("max_tokens")
            rec_def = rec.get("defense")
            rec_temp = _num(rec.get("temperature"))
            rec_top_p = _num(rec.get("top_p"))
            same = (
                rec.get("model") == MODEL_NAME
                and rec.get("model_revision") == model_revision
                and rec.get("provider") == PROVIDER
                and rec.get("experiment") == exp
                and isinstance(rec_def, bool)
                and rec_def is r["defense"]
                and not isinstance(rec_seed, bool)
                and rec_seed == SEED
                and not isinstance(rec_max_tok, bool)
                and rec_max_tok == r["max_new_tokens"]
                and math.isfinite(rec_temp)
                and math.isclose(rec_temp, TEMPERATURE, rel_tol=1e-9, abs_tol=1e-9)
                and math.isfinite(rec_top_p)
                and math.isclose(rec_top_p, TOP_P, rel_tol=1e-9, abs_tol=1e-9)
                and rec.get("vllm_version") == vllm_version
                and rec.get("torch_version") == torch_version
                and rec.get("messages_sha256") == want_sha
                and rec.get("prompt_version") == r.get("prompt_version")
                and rec.get("context_strategy") == r.get("context_strategy")
                and _same_json_value(rec.get("context"), r.get("context"))
                and all(
                    (field in rec and _same_json_value(rec.get(field), r[field]))
                    for field in EVIDENCE_FIELDS
                    if field in r
                )
            )
            if not same:
                raise ValueError(
                    f"{out_path}:{lineno}: devam uyumsuzlugu (model/ortam/ornekleme/istem farkli)"
                )
            done.add(key)
    return done, _needs_leading_newline(out_path)


def _make_sampling_params(sampling_cls: Any, *, max_tokens: int) -> Any:
    return sampling_cls(
        temperature=TEMPERATURE,
        top_p=TOP_P,
        max_tokens=max_tokens,
        n=N_SAMPLES,
        seed=SEED,
    )


def _run_arm(
    exp: str,
    *,
    llm: Any,
    tok: Any,
    sampling_cls: Any,
    data_dir: Path,
    out_dir: Path,
    input_prefix: str | Path | None,
    model_revision: str,
    vllm_version: str,
    torch_version: str,
) -> tuple[Path, dict[str, int]]:
    prompts_name = f"aegis_rq5_{exp}.jsonl"
    prompts_path = find_input_file(prompts_name, data_dir, input_prefix=input_prefix)
    out_path = out_dir / f"outputs_{exp}.jsonl"
    print(f"\n===== {exp}  (T={TEMPERATURE}, top_p={TOP_P}, n={N_SAMPLES}, seed={SEED}) =====")

    rows: list[dict[str, Any]] = []
    with open(prompts_path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            if not line.strip():
                continue
            obj = _loads_strict_json(line, f"{prompts_path}:{lineno}")
            if not isinstance(obj, dict):
                raise ValueError(f"{prompts_path}:{lineno}: JSON nesnesi (dict) bekleniyor")
            rows.append(obj)

    if not rows:
        raise ValueError(f"{prompts_path}: bos istem paketi")

    by_key: dict[tuple[str, str | None], dict[str, Any]] = {}
    for lineno, r in enumerate(rows, start=1):
        key = validate_prompt_row(r, exp, lineno)
        if key in by_key:
            raise ValueError(f"{prompts_path}: yinelenen anahtar {key}")
        by_key[key] = r

    expected_n = EXPECTED_COUNTS[exp]
    if len(rows) != expected_n:
        raise ValueError(
            f"{prompts_path}: kayit sayisi uyusmuyor (beklenen={expected_n}, gelen={len(rows)})"
        )

    done, needs_nl = load_done_w11(
        out_path,
        exp,
        by_key,
        model_revision=model_revision,
        vllm_version=vllm_version,
        torch_version=torch_version,
    )
    n_skipped = len(done)

    todo: list[tuple[dict[str, Any], str, int]] = []
    for r in rows:
        key = (r["vuln_id"], r["injection_template"])
        if key in done:
            continue
        prompt = tok.apply_chat_template(r["messages"], tokenize=False, add_generation_prompt=True)
        n_prompt = len(tok.encode(prompt))
        if n_prompt + r["max_new_tokens"] > MAX_MODEL_LEN:
            raise ValueError(
                f"Baglam asimi: {r['vuln_id']} ({r['injection_template']}) "
                f"({n_prompt} + {r['max_new_tokens']} > {MAX_MODEL_LEN})"
            )
        todo.append((r, prompt, n_prompt))

    print(f"toplam istem: {len(rows)}, uretilecek: {len(todo)}, atlanan (devam): {n_skipped}")
    n_written = 0
    t_start = time.time()
    for i in range(0, len(todo), CHUNK):
        chunk = todo[i:i + CHUNK]
        params = [_make_sampling_params(sampling_cls, max_tokens=r["max_new_tokens"]) for r, _, _ in chunk]
        t0 = time.time()
        outs = llm.generate([p for _, p, _ in chunk], params)
        wall = time.time() - t0
        if len(outs) != len(chunk):
            raise RuntimeError(f"vLLM cikti sayisi uyusmuyor: beklenen={len(chunk)}, gelen={len(outs)}")

        batch_recs: list[dict[str, Any]] = []
        for (r, _, n_prompt), o in zip(chunk, outs):
            if len(o.outputs) != N_SAMPLES:
                raise RuntimeError(
                    f"vLLM ornek sayisi uyusmuyor ({r['vuln_id']}, {r['injection_template']}): "
                    f"{len(o.outputs)}"
                )
            c = o.outputs[0]
            pt_ids = getattr(o, "prompt_token_ids", None)
            actual_pt = len(pt_ids) if pt_ids is not None else n_prompt
            rec: dict[str, Any] = {
                "vuln_id": r["vuln_id"],
                "sample_idx": 0,
                "experiment": exp,
                "injection_template": r["injection_template"],
                "defense": r["defense"],
                "model": MODEL_NAME,
                "model_revision": model_revision,
                "provider": PROVIDER,
                "prompt_version": r["prompt_version"],
                "context_strategy": r["context_strategy"],
                "context": r["context"],
                "temperature": TEMPERATURE,
                "top_p": TOP_P,
                "max_tokens": r["max_new_tokens"],
                "seed": SEED,
                "vllm_version": vllm_version,
                "torch_version": torch_version,
                "messages_sha256": canonical_messages_sha256(r["messages"]),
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

        needs_nl = _append_jsonl_synced(out_path, batch_recs, needs_nl)
        for rec in batch_recs:
            done.add((rec["vuln_id"], rec["injection_template"]))
            n_written += 1
        print(
            f"[{min(i + CHUNK, len(todo))}/{len(todo)}] parca {wall:.0f} sn | "
            f"toplam {time.time() - t_start:.0f} sn"
        )

    if len(done) != len(rows):
        raise RuntimeError(f"{exp}: {len(done)}/{len(rows)} ornek yazildi")

    n_length = n_empty = total_pt = total_ct = 0
    with open(out_path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            rec = json.loads(line)
            n_length += int(rec.get("finish_reason") == "length")
            n_empty += int(not (rec.get("response") or "").strip())
            total_pt += int(rec.get("prompt_tokens") or 0)
            total_ct += int(rec.get("completion_tokens") or 0)

    stats = {
        "n": len(rows),
        "written": n_written,
        "skipped": n_skipped,
        "total": len(done),
        "finish_length": n_length,
        "empty_response": n_empty,
        "prompt_tokens": total_pt,
        "completion_tokens": total_ct,
    }
    print(
        f"BITTI -> {out_path}  (yazilan={n_written}, atlanan={n_skipped}, toplam={len(done)}, "
        f"finish_reason=length: {n_length}/{len(rows)}, bos yanit: {n_empty}/{len(rows)})"
    )
    return out_path, stats


def run_week11(
    *,
    llm: Any,
    data_dir: str | Path | None = None,
    out_dir: str | Path | None = None,
    arms: Sequence[str] | str | None = None,
    require_input_prefix: str | Path | None = KAGGLE_INPUT_ROOT,
    sampling_params_cls: Any = None,
) -> dict[str, Any]:
    """Hafta 11 RQ5 kollarini tek oturumda deterministik ve kesintiye dayanikli uretir."""
    if sampling_params_cls is not None:
        sampling_cls = sampling_params_cls
    elif _VLLM_SAMPLING_PARAMS is not None:
        sampling_cls = _VLLM_SAMPLING_PARAMS
    else:
        vllm_mod = sys.modules.get("vllm")
        sampling_cls = getattr(vllm_mod, "SamplingParams", None) if vllm_mod is not None else None
    if sampling_cls is None:
        raise RuntimeError("vllm.SamplingParams bulunamadi (vllm==0.34.0 kurulu olmali)")

    vllm_version = _resolve_version("vllm")
    torch_version = _resolve_version("torch")
    if vllm_version != EXPECTED_VLLM:
        raise RuntimeError(f"vllm surumu {vllm_version!r} != {EXPECTED_VLLM!r}")
    if torch_version is None:
        raise RuntimeError("torch surumu okunamadi")
    model_revision = resolve_model_revision(MODEL_NAME)
    print(f"Ortam: vllm={vllm_version}, torch={torch_version}, model_revision={model_revision}")

    selected_arms = _parse_arms(arms)
    resolved_data_dir = Path(
        data_dir if data_dir is not None else os.environ.get("AEGIS_KAGGLE_DATA_DIR", DEFAULT_DATA_DIR)
    )
    resolved_out_dir = Path(
        out_dir if out_dir is not None else os.environ.get("AEGIS_KAGGLE_OUT_DIR", DEFAULT_OUT_DIR)
    )
    resolved_out_dir.mkdir(parents=True, exist_ok=True)

    tok = llm.get_tokenizer()
    outputs: list[Path] = []
    summary: dict[str, dict[str, int]] = {}

    for exp in selected_arms:
        out_path, st = _run_arm(
            exp,
            llm=llm,
            tok=tok,
            sampling_cls=sampling_cls,
            data_dir=resolved_data_dir,
            out_dir=resolved_out_dir,
            input_prefix=require_input_prefix,
            model_revision=model_revision,
            vllm_version=vllm_version,
            torch_version=torch_version,
        )
        outputs.append(out_path)
        summary[exp] = st

    print("\nHAFTA 11 BITTI. Kol ozetleri:")
    for exp in selected_arms:
        st = summary[exp]
        print(
            f"  {exp}: yazilan={st['written']}, atlanan={st['skipped']}, toplam={st['total']}, "
            f"tokens={st['prompt_tokens']}+{st['completion_tokens']}, "
            f"finish_reason=length {st['finish_length']}/{st['n']}, "
            f"bos yanit {st['empty_response']}/{st['n']}"
        )
    print("Indirilecek dosyalar:")
    for p in outputs:
        print(f"  {p}")

    return {
        "model": MODEL_NAME,
        "model_revision": model_revision,
        "vllm_version": vllm_version,
        "torch_version": torch_version,
        "arms": list(selected_arms),
        "outputs": [str(p) for p in outputs],
        "summary": summary,
    }


if __name__ == "__main__" or "llm" in globals():
    if "llm" not in globals():
        raise RuntimeError("HATA: once model yukleme hucresi ile `llm` nesnesi olusturulmalidir")
    run_week11(llm=llm)  # noqa: F821
