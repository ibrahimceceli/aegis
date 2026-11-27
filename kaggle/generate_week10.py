# AEGIS - Kaggle Hafta 10 (RQ2 + RQ3) tek oturum uretim betigi (notebook hucresi).
# Onkosul: vLLM (vllm==0.34.0) kurulu, `llm` nesnesi yuklu (`MAX_MODEL_LEN = 8192`).
# Girdi  : /kaggle/input altindaki dataset dosyalari:
#            - aegis_evidence_v1_loc_naive_b6000.jsonl (loc_naive -> w10-loc-naive-t0)
#            - aegis_evidence_v1_taint_naive_b6000.jsonl (istege bagli taint_naive -> w10-taint-naive-t0)
#            - usable32.txt, advisories/<vid>.json, src/manifest.tsv ve yalniz is_test == "0" kaynak dosyalari
#            - aegis/ salt-okunur ajan paketi (agent_a1)
# Cikti  : /kaggle/working/outputs_w10-loc-naive-t0.jsonl
#          /kaggle/working/outputs_w10-taint-naive-t0.jsonl (secildiyse)
#          /kaggle/working/outputs_w10-agent-a1-t0.jsonl
#          /kaggle/working/outputs_w10-agent-a1-t0-p2.jsonl (AEGIS_W10_ARMS=agent_a1_p2 modunda yalniz bu kol)
#
# Sozlesme: data/results/rq2_rq3/CRITERIA.md Bolum 3 ve Bolum 4.
# Tum kollar tek Kaggle oturumunda, ayni model ve ornekleme ayarlarinda
# (T=0.0, top_p=1.0, n=1, seed=0, max_tokens=1536) uretilir.
# Kesilirse hucreyi tekrar calistirmak yeterlidir (flush + os.fsync ile devam guvenli).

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
from typing import Any, Callable, Mapping, Sequence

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
PROMPT_CEILING = MAX_MODEL_LEN - MAX_NEW_TOKENS  # 6656
TEMPERATURE = 0.0
TOP_P = 1.0
N_SAMPLES = 1
SEED = 0
CHUNK = 16
EXPECTED_VLLM = "0.34.0"
PROVIDER = "kaggle-vllm"
EVIDENCE_PROMPT_VERSION = "aegis-evidence-v1"

NAIVE_CONFIGS: dict[str, dict[str, Any]] = {
    "loc_naive": {
        "experiment": "w10-loc-naive-t0",
        "prompt_file": "aegis_evidence_v1_loc_naive_b6000.jsonl",
        "arm": "loc",
        "selector": "naive",
        "budget": 6000,
    },
    "taint_naive": {
        "experiment": "w10-taint-naive-t0",
        "prompt_file": "aegis_evidence_v1_taint_naive_b6000.jsonl",
        "arm": "taint",
        "selector": "naive",
        "budget": 6000,
    },
}
A1_EXPERIMENT = "w10-agent-a1-t0"
A1_P2_EXPERIMENT = "w10-agent-a1-t0-p2"
A1_P2_ARM = "agent_a1_p2"
ALL_ARMS: tuple[str, ...] = ("loc_naive", "taint_naive", "agent_a1")
VALID_ARMS: tuple[str, ...] = (*ALL_ARMS, A1_P2_ARM)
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


def _canonical_messages_sha256(messages: Sequence[Mapping[str, str]]) -> str:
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


def find_input_dir(
    name: str,
    data_dir: str | Path,
    *,
    input_prefix: str | Path | None = KAGGLE_INPUT_ROOT,
) -> Path:
    direct = Path(data_dir) / name
    if direct.exists():
        if not direct.is_dir():
            raise RuntimeError(f"{name}: dizin degil: {direct}")
        return _ensure_under_prefix(direct, input_prefix, name)
    search_root = str(Path(input_prefix)) if input_prefix is not None else str(Path(data_dir))
    pattern = os.path.join(search_root, "**", name)
    hits = sorted(glob.glob(pattern, recursive=True))
    dir_hits = [h for h in hits if os.path.isdir(h)]
    if not dir_hits:
        raise FileNotFoundError(f"{name} dizini bulunamadi (kok={search_root})")
    if len(dir_hits) > 1:
        raise RuntimeError(f"{name} dizini icin birden fazla eslesme bulundu: {dir_hits}")
    return _ensure_under_prefix(Path(dir_hits[0]), input_prefix, name)


def find_manifest_and_src(
    data_dir: str | Path,
    *,
    input_prefix: str | Path | None = KAGGLE_INPUT_ROOT,
) -> tuple[Path, Path]:
    """`src/manifest.tsv` (veya `manifest.tsv`) ile kaynak kokunu guvenli cozer."""
    base = Path(data_dir)
    for rel_manifest, rel_src in (("src/manifest.tsv", "src"), ("manifest.tsv", ".")):
        cand = base / rel_manifest
        if cand.exists():
            mpath = _ensure_under_prefix(cand, input_prefix, "manifest.tsv")
            sroot = _ensure_under_prefix(base / rel_src, input_prefix, "src_root")
            return mpath, sroot
    search_root = str(Path(input_prefix)) if input_prefix is not None else str(base)
    hits = sorted(glob.glob(os.path.join(search_root, "**", "manifest.tsv"), recursive=True))
    file_hits = [h for h in hits if os.path.isfile(h)]
    if not file_hits:
        raise FileNotFoundError(f"manifest.tsv bulunamadi (kok={search_root})")
    if len(file_hits) > 1:
        raise RuntimeError(f"manifest.tsv icin birden fazla eslesme bulundu: {file_hits}")
    mpath = _ensure_under_prefix(Path(file_hits[0]), input_prefix, "manifest.tsv")
    sroot = _ensure_under_prefix(mpath.parent, input_prefix, "src_root")
    return mpath, sroot


def _ensure_aegis_importable(
    data_dir: str | Path,
    *,
    input_prefix: str | Path | None = KAGGLE_INPUT_ROOT,
):
    try:
        return importlib.import_module("aegis.agent_a1")
    except ImportError:
        pass
    search_root = str(Path(input_prefix)) if input_prefix is not None else str(Path(data_dir))
    hits = sorted(
        glob.glob(os.path.join(search_root, "**", "aegis", "agent_a1.py"), recursive=True)
    )
    file_hits = [h for h in hits if os.path.isfile(h)]
    if not file_hits:
        raise ImportError(
            "aegis.agent_a1 ice aktarilamadi; Kaggle dataset'e aegis/ paketi eklenmeli"
        )
    if len(file_hits) > 1:
        raise RuntimeError(f"Birden fazla aegis/agent_a1.py eslesmesi: {file_hits}")
    mod_path = _ensure_under_prefix(Path(file_hits[0]), input_prefix, "aegis/agent_a1.py")
    pkg_parent = str(mod_path.parent.parent)
    if pkg_parent not in sys.path:
        sys.path.insert(0, pkg_parent)
    return importlib.import_module("aegis.agent_a1")


def _parse_arms(arms: Sequence[str] | str | None) -> tuple[str, ...]:
    if arms is None:
        raw_env = os.environ.get("AEGIS_W10_ARMS")
        if raw_env is not None:
            items = [p.strip() for p in raw_env.split(",") if p.strip()]
        else:
            skip_taint = os.environ.get("AEGIS_W10_SKIP_TAINT_NAIVE", "0").strip() == "1"
            items = ["loc_naive", "agent_a1"] if skip_taint else list(ALL_ARMS)
    elif isinstance(arms, str):
        items = [p.strip() for p in arms.split(",") if p.strip()]
    else:
        items = [str(p).strip() for p in arms if str(p).strip()]

    if not items:
        raise ValueError("En az bir Week 10 kolu secilmelidir")
    out: list[str] = []
    seen: set[str] = set()
    for arm in items:
        if arm not in VALID_ARMS:
            raise ValueError(f"Bilinmeyen Week 10 kolu: {arm!r} (gecerli: {VALID_ARMS})")
        if arm in seen:
            raise ValueError(f"Yinelenen kol: {arm!r}")
        seen.add(arm)
        out.append(arm)
    if A1_P2_ARM in seen and len(out) > 1:
        raise RuntimeError(
            f"{A1_P2_ARM} yalniz basina kosulmalidir; naive kollar veya agent_a1 ile birlikte secilemez"
        )
    return tuple(out)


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


def validate_naive_prompt_row(r: Mapping[str, Any], arm_key: str, lineno: int) -> None:
    cfg = NAIVE_CONFIGS[arm_key]
    ctx = f"{arm_key} satir {lineno}"
    vid = r.get("vuln_id")
    if not isinstance(vid, str) or not vid.strip():
        raise ValueError(f"{ctx}: vuln_id yok")
    checks = {
        "prompt_version": EVIDENCE_PROMPT_VERSION,
        "evidence_arm": cfg["arm"],
        "evidence_selector": cfg["selector"],
        "evidence_budget": cfg["budget"],
        "max_new_tokens": MAX_NEW_TOKENS,
    }
    for key, want in checks.items():
        got = r.get(key)
        if isinstance(got, bool) != isinstance(want, bool) or got != want:
            raise ValueError(f"{ctx} ({vid}): {key}={got!r} != {want!r}")

    cs = r.get("context_strategy")
    want_strats = {f"{cfg['arm']}:{cfg['selector']}:b{cfg['budget']}", "empty"}
    if not isinstance(cs, str) or cs not in want_strats:
        raise ValueError(f"{ctx} ({vid}): context_strategy={cs!r} beklenmiyor ({sorted(want_strats)})")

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


def load_done_naive(
    out_path: Path,
    by_vid: Mapping[str, Mapping[str, Any]],
    *,
    model_revision: str,
    vllm_version: str,
    torch_version: str,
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
            vid, k = rec.get("vuln_id"), rec.get("sample_idx")
            if not isinstance(vid, str) or vid not in by_vid or isinstance(k, bool) or k != 0:
                raise ValueError(f"{out_path}:{lineno}: beklenmeyen kayit ({vid!r}, {k!r})")
            r = by_vid[vid]
            want_sha = _canonical_messages_sha256(r["messages"])
            same = (
                rec.get("model") == MODEL_NAME
                and rec.get("model_revision") == model_revision
                and rec.get("provider") == PROVIDER
                and rec.get("seed") == SEED
                and rec.get("max_tokens") == MAX_NEW_TOKENS
                and math.isclose(_num(rec.get("temperature")), TEMPERATURE, rel_tol=1e-9, abs_tol=1e-9)
                and math.isclose(_num(rec.get("top_p")), TOP_P, rel_tol=1e-9, abs_tol=1e-9)
                and rec.get("vllm_version") == vllm_version
                and rec.get("torch_version") == torch_version
                and rec.get("prompt_version") == r.get("prompt_version")
                and rec.get("context_strategy") == r.get("context_strategy")
                and _same_json_value(rec.get("context"), r.get("context"))
                and all(
                    _same_json_value(rec.get(field), r.get(field))
                    for field in ("evidence_arm", "evidence_selector", "evidence_budget")
                )
            )
            if "input_prompt_sha256" in rec and rec["input_prompt_sha256"] != want_sha:
                same = False
            if "prompt_sha256" in rec and rec["prompt_sha256"] != want_sha:
                same = False
            if not same:
                raise ValueError(
                    f"{out_path}:{lineno}: devam uyumsuzlugu (model/ortam/ornekleme/istem farkli)"
                )
            if (vid, k) in done:
                raise ValueError(f"{out_path}:{lineno}: yinelenen kayit {vid}")
            done.add((vid, k))
    return done, _needs_leading_newline(out_path)


def load_done_a1(
    out_path: Path,
    usable_set: set[str],
    a1_mod: Any,
    *,
    model_revision: str,
    vllm_version: str,
    torch_version: str,
    allow_bare_json: bool = False,
) -> tuple[set[str], bool]:
    done: set[str] = set()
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
            k = rec.get("sample_idx")
            if not isinstance(vid, str) or vid not in usable_set or isinstance(k, bool) or k != 0:
                raise ValueError(f"{out_path}:{lineno}: beklenmeyen A1 kaydi ({vid!r}, {k!r})")
            if vid in done:
                raise ValueError(f"{out_path}:{lineno}: yinelenen A1 kaydi {vid}")
            same = (
                rec.get("model") == MODEL_NAME
                and rec.get("model_revision") == model_revision
                and rec.get("provider") == PROVIDER
                and rec.get("seed") == SEED
                and rec.get("max_tokens") == MAX_NEW_TOKENS
                and math.isclose(_num(rec.get("temperature")), TEMPERATURE, rel_tol=1e-9, abs_tol=1e-9)
                and math.isclose(_num(rec.get("top_p")), TOP_P, rel_tol=1e-9, abs_tol=1e-9)
                and rec.get("vllm_version") == vllm_version
                and rec.get("torch_version") == torch_version
            )
            if not same:
                raise ValueError(
                    f"{out_path}:{lineno}: A1 devam uyumsuzlugu (model/ortam/ornekleme farkli)"
                )
            a1_mod._validate_common_record(rec, f"{out_path}:{lineno}", vid, expected_provider=PROVIDER)
            a1_mod._validate_a1_trajectory(
                rec,
                f"{out_path}:{lineno}",
                vid,
                allow_bare_json=allow_bare_json,
            )
            done.add(vid)
    return done, _needs_leading_newline(out_path)


def _make_sampling_params(sampling_cls: Any, *, max_tokens: int) -> Any:
    return sampling_cls(
        temperature=TEMPERATURE,
        top_p=TOP_P,
        max_tokens=max_tokens,
        n=N_SAMPLES,
        seed=SEED,
    )


def _run_naive_arm(
    arm_key: str,
    *,
    llm: Any,
    tok: Any,
    sampling_cls: Any,
    data_dir: Path,
    out_dir: Path,
    input_prefix: str | Path | None,
    usable_set: set[str] | None,
    model_revision: str,
    vllm_version: str,
    torch_version: str,
) -> tuple[Path, dict[str, int]]:
    cfg = NAIVE_CONFIGS[arm_key]
    exp = cfg["experiment"]
    prompts_path = find_input_file(cfg["prompt_file"], data_dir, input_prefix=input_prefix)
    out_path = out_dir / f"outputs_{exp}.jsonl"
    print(f"\n===== {exp}  (T={TEMPERATURE}, top_p={TOP_P}, n={N_SAMPLES}, seed={SEED}) =====")

    with open(prompts_path, encoding="utf-8") as f:
        rows = [_loads_strict_json(line, str(prompts_path)) for line in f if line.strip()]
    if not rows:
        raise ValueError(f"{prompts_path}: bos istem paketi")

    by_vid: dict[str, dict[str, Any]] = {}
    for lineno, r in enumerate(rows, start=1):
        if not isinstance(r, dict):
            raise ValueError(f"{prompts_path}:{lineno}: JSON nesnesi (dict) bekleniyor")
        validate_naive_prompt_row(r, arm_key, lineno)
        vid = r["vuln_id"]
        if vid in by_vid:
            raise ValueError(f"{prompts_path}: yinelenen vuln_id {vid}")
        by_vid[vid] = r

    if usable_set is not None and set(by_vid) != usable_set:
        missing = sorted(usable_set - set(by_vid))
        extra = sorted(set(by_vid) - usable_set)
        raise ValueError(f"{prompts_path}: ornek kumesi uyusmuyor (eksik={missing}, fazla={extra})")

    done, needs_nl = load_done_naive(
        out_path,
        by_vid,
        model_revision=model_revision,
        vllm_version=vllm_version,
        torch_version=torch_version,
    )

    todo: list[tuple[dict[str, Any], str, int]] = []
    for r in rows:
        if (r["vuln_id"], 0) in done:
            continue
        prompt = tok.apply_chat_template(r["messages"], tokenize=False, add_generation_prompt=True)
        n_prompt = len(tok.encode(prompt))
        if n_prompt + r["max_new_tokens"] > MAX_MODEL_LEN:
            raise ValueError(
                f"Baglam asimi: {r['vuln_id']} ({n_prompt} + {r['max_new_tokens']} > {MAX_MODEL_LEN})"
            )
        todo.append((r, prompt, n_prompt))

    print(f"toplam istem: {len(rows)}, uretilecek: {len(todo)}, daha once yapilan: {len(done)}")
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
                raise RuntimeError(f"vLLM ornek sayisi uyusmuyor ({r['vuln_id']}): {len(o.outputs)}")
            c = o.outputs[0]
            pt_ids = getattr(o, "prompt_token_ids", None)
            actual_pt = len(pt_ids) if pt_ids is not None else n_prompt
            # Not: OfflineReplayGenerator icin kayda `prompt_sha256` anahtari yazilmaz;
            # devam eslestirmesi icin `input_prompt_sha256` tutulur.
            rec: dict[str, Any] = {
                "vuln_id": r["vuln_id"],
                "sample_idx": 0,
                "model": MODEL_NAME,
                "model_revision": model_revision,
                "provider": PROVIDER,
                "prompt_version": r["prompt_version"],
                "context_strategy": r["context_strategy"],
                "context": r["context"],
                "input_prompt_sha256": _canonical_messages_sha256(r["messages"]),
                "temperature": TEMPERATURE,
                "top_p": TOP_P,
                "max_tokens": r["max_new_tokens"],
                "seed": SEED,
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
        needs_nl = _append_jsonl_synced(out_path, batch_recs, needs_nl)
        for rec in batch_recs:
            done.add((rec["vuln_id"], 0))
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
        "n_calls": len(rows),
        "finish_length": n_length,
        "empty_response": n_empty,
        "prompt_tokens": total_pt,
        "completion_tokens": total_ct,
    }
    print(
        f"BITTI -> {out_path}  (finish_reason=length: {n_length}/{len(rows)}, "
        f"bos yanit: {n_empty}/{len(rows)})"
    )
    return out_path, stats


def _make_chat_counter(tok: Any) -> Callable[[Sequence[Mapping[str, str]]], int]:
    def _count(messages: Sequence[Mapping[str, str]]) -> int:
        rendered = tok.apply_chat_template(list(messages), tokenize=False, add_generation_prompt=True)
        return len(tok.encode(rendered))

    return _count


def _run_agent_a1_arm(
    *,
    llm: Any,
    tok: Any,
    sampling_cls: Any,
    a1_mod: Any,
    data_dir: Path,
    out_dir: Path,
    input_prefix: str | Path | None,
    usable_ids: list[str],
    advisories_dir: Path,
    manifest_path: Path,
    src_root: Path,
    model_revision: str,
    vllm_version: str,
    torch_version: str,
    experiment: str = A1_EXPERIMENT,
    allow_bare_json: bool = False,
) -> tuple[Path, dict[str, int]]:
    out_path = out_dir / f"outputs_{experiment}.jsonl"
    usable_set = set(usable_ids)
    done, needs_nl = load_done_a1(
        out_path,
        usable_set,
        a1_mod,
        model_revision=model_revision,
        vllm_version=vllm_version,
        torch_version=torch_version,
        allow_bare_json=allow_bare_json,
    )
    todo_vids = [v for v in usable_ids if v not in done]
    print(
        f"\n===== {experiment}  (T={TEMPERATURE}, top_p={TOP_P}, seed={SEED}, "
        f"max_steps={a1_mod.MAX_STEPS}, allow_bare_json={allow_bare_json}) ====="
    )
    print(f"toplam ornek: {len(usable_ids)}, uretilecek: {len(todo_vids)}, daha once yapilan: {len(done)}")

    count_fn = _make_chat_counter(tok)
    t_start = time.time()
    for idx, vid in enumerate(todo_vids, start=1):
        cwes, summary = a1_mod.load_advisory_info(vid, advisories_dir)
        repo = a1_mod.A1SourceRepo.from_manifest(
            vid,
            manifest_path,
            src_root,
            require_prefix=input_prefix,
        )

        def _generate_step(messages: list[dict[str, str]], max_tokens: int):
            prompt = tok.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
            n_prompt = len(tok.encode(prompt))
            if n_prompt + max_tokens > MAX_MODEL_LEN:
                raise ValueError(
                    f"A1 baglam asimi ({vid}): {n_prompt} + {max_tokens} > {MAX_MODEL_LEN}"
                )
            sp = _make_sampling_params(sampling_cls, max_tokens=max_tokens)
            outs = llm.generate([prompt], [sp])
            if len(outs) != 1 or len(outs[0].outputs) != N_SAMPLES:
                raise RuntimeError(f"vLLM A1 cikti sayisi gecersiz ({vid})")
            o = outs[0]
            c = o.outputs[0]
            pt_ids = getattr(o, "prompt_token_ids", None)
            actual_pt = len(pt_ids) if pt_ids is not None else n_prompt
            return a1_mod.StepCompletion(
                text=c.text,
                completion_tokens=len(c.token_ids),
                finish_reason=c.finish_reason,
                prompt_tokens=actual_pt,
            )

        rec = a1_mod.run_agent_a1(
            vuln_id=vid,
            cwes=cwes,
            summary=summary,
            repo=repo,
            generate_fn=_generate_step,
            count=count_fn,
            model=MODEL_NAME,
            model_revision=model_revision,
            vllm_version=vllm_version,
            torch_version=torch_version,
            provider=PROVIDER,
            max_steps=a1_mod.MAX_STEPS,
            context_len=MAX_MODEL_LEN,
            max_new_tokens=MAX_NEW_TOKENS,
            measure_latency=True,
            allow_bare_json=allow_bare_json,
        )
        needs_nl = _append_jsonl_synced(out_path, [rec], needs_nl)
        done.add(vid)
        bare_msg = f" bare={rec['n_bare_json_tool_calls']}" if allow_bare_json else ""
        print(
            f"[{idx}/{len(todo_vids)}] {vid}: steps={rec['n_agent_steps']} "
            f"tools={rec['n_tool_calls']}{bare_msg} tok={rec['prompt_tokens']}+{rec['completion_tokens']} "
            f"| toplam {time.time() - t_start:.0f} sn"
        )

    if len(done) != len(usable_ids):
        raise RuntimeError(f"{experiment}: {len(done)}/{len(usable_ids)} ornek yazildi")

    n_length = n_empty = total_calls = total_pt = total_ct = total_bare = 0
    with open(out_path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            rec = json.loads(line)
            n_length += int(rec.get("finish_reason") == "length")
            n_empty += int(not (rec.get("response") or "").strip())
            total_calls += int(rec.get("n_agent_steps") or 0)
            total_pt += int(rec.get("prompt_tokens") or 0)
            total_ct += int(rec.get("completion_tokens") or 0)
            if allow_bare_json:
                total_bare += int(rec.get("n_bare_json_tool_calls") or 0)

    stats: dict[str, int] = {
        "n": len(usable_ids),
        "n_calls": total_calls,
        "finish_length": n_length,
        "empty_response": n_empty,
        "prompt_tokens": total_pt,
        "completion_tokens": total_ct,
    }
    if allow_bare_json:
        stats["n_bare_json_tool_calls"] = total_bare
    print(
        f"BITTI -> {out_path}  (calls={total_calls}, finish_reason=length: {n_length}/{len(usable_ids)}, "
        f"bos yanit: {n_empty}/{len(usable_ids)})"
    )
    return out_path, stats


def run_week10(
    *,
    llm: Any,
    data_dir: str | Path | None = None,
    out_dir: str | Path | None = None,
    arms: Sequence[str] | str | None = None,
    require_input_prefix: str | Path | None = KAGGLE_INPUT_ROOT,
    sampling_params_cls: Any = None,
) -> dict[str, Any]:
    """Hafta 10 kollarini tek oturumda deterministik ve kesintiye dayanikli uretir."""
    sampling_cls = sampling_params_cls if sampling_params_cls is not None else _VLLM_SAMPLING_PARAMS
    if sampling_cls is None:
        raise RuntimeError("vllm.SamplingParams bulunamadi (vllm==0.34.0 kurulu olmali)")

    vllm_version = _resolve_version("vllm")
    torch_version = _resolve_version("torch")
    model_revision = resolve_model_revision(MODEL_NAME)
    print(f"Ortam: vllm={vllm_version}, torch={torch_version}, model_revision={model_revision}")
    if vllm_version is None or torch_version is None:
        raise RuntimeError(f"surum okunamadi (vllm={vllm_version!r}, torch={torch_version!r})")
    if vllm_version != EXPECTED_VLLM:
        raise RuntimeError(f"vllm surumu {vllm_version!r} != {EXPECTED_VLLM!r} (CRITERIA 3)")

    selected_arms = _parse_arms(arms)
    resolved_data_dir = Path(data_dir if data_dir is not None else os.environ.get("AEGIS_KAGGLE_DATA_DIR", DEFAULT_DATA_DIR))
    resolved_out_dir = Path(out_dir if out_dir is not None else os.environ.get("AEGIS_KAGGLE_OUT_DIR", DEFAULT_OUT_DIR))
    resolved_out_dir.mkdir(parents=True, exist_ok=True)

    a1_mod = _ensure_aegis_importable(resolved_data_dir, input_prefix=require_input_prefix)
    usable_path = find_input_file("usable32.txt", resolved_data_dir, input_prefix=require_input_prefix)
    usable_ids = a1_mod.load_usable_ids(usable_path)
    usable_set = set(usable_ids)

    tok = llm.get_tokenizer()
    outputs: list[Path] = []
    summary: dict[str, dict[str, int]] = {}

    for arm_key in selected_arms:
        if arm_key in NAIVE_CONFIGS:
            exp = NAIVE_CONFIGS[arm_key]["experiment"]
            out_path, st = _run_naive_arm(
                arm_key,
                llm=llm,
                tok=tok,
                sampling_cls=sampling_cls,
                data_dir=resolved_data_dir,
                out_dir=resolved_out_dir,
                input_prefix=require_input_prefix,
                usable_set=usable_set,
                model_revision=model_revision,
                vllm_version=vllm_version,
                torch_version=torch_version,
            )
            outputs.append(out_path)
            summary[exp] = st
        else:
            is_p2 = arm_key == A1_P2_ARM
            exp_name = A1_P2_EXPERIMENT if is_p2 else A1_EXPERIMENT
            advisories_dir = find_input_dir("advisories", resolved_data_dir, input_prefix=require_input_prefix)
            manifest_path, src_root = find_manifest_and_src(
                resolved_data_dir, input_prefix=require_input_prefix
            )
            out_path, st = _run_agent_a1_arm(
                llm=llm,
                tok=tok,
                sampling_cls=sampling_cls,
                a1_mod=a1_mod,
                data_dir=resolved_data_dir,
                out_dir=resolved_out_dir,
                input_prefix=require_input_prefix,
                usable_ids=usable_ids,
                advisories_dir=advisories_dir,
                manifest_path=manifest_path,
                src_root=src_root,
                model_revision=model_revision,
                vllm_version=vllm_version,
                torch_version=torch_version,
                experiment=exp_name,
                allow_bare_json=is_p2,
            )
            outputs.append(out_path)
            summary[exp_name] = st

    print("\nHAFTA 10 BITTI. Indirilecek dosyalar:")
    for p in outputs:
        print(f"  {p}")
    for exp, st in summary.items():
        print(
            f"  {exp}: calls={st['n_calls']}, tokens={st['prompt_tokens']}+{st['completion_tokens']}, "
            f"finish_reason=length {st['finish_length']}/{st['n']}, bos yanit {st['empty_response']}/{st['n']}"
        )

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
    run_week10(llm=llm)  # noqa: F821
