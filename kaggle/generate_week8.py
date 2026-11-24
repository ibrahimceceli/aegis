# AEGIS - Kaggle Hafta 8 yama üretim betiği (notebook'a TEK hücre olarak yapıştırılır).
# Önkoşul: vLLM kurulu, `llm` nesnesi yüklü (model yükleme hücresi çalışmış).
# Girdi : Kaggle Dataset içindeki Hafta 8 kanıt-temelli istem dosyaları (aşağıdaki RUNS listesi)
# Çıktı : /kaggle/working/outputs_<TAG>.jsonl  (her parçadan sonra eklenir; kesintiye dayanıklı)
#
# VARYANT SIZDIRMA YASAĞI: bu betik yalnızca istemleri okur; varyant verisi,
# `data/variants` veya `payload_expr` buraya hiç girmez ve ASLA okunmaz.
#
# Birden çok çalıştırma ardışık yapılır. Kesilirse hücreyi tekrar çalıştırmak yeterli:
# her çıktı dosyasında zaten yazılmış (vuln_id, sample_idx) çiftleri atlanır.

import glob
import importlib
import importlib.metadata
import json
import math
import os
import sys
import time

from vllm import SamplingParams

# ---- AYARLAR ---------------------------------------------------------------
# Dataset ve çıktı klasörü. Yol farklıysa: !find /kaggle/input -name "*.jsonl"
DATA_DIR = os.environ.get("AEGIS_KAGGLE_DATA_DIR", "/kaggle/input/datasets/ibrahimceceli/aegis-prompts")
OUT_DIR = os.environ.get("AEGIS_KAGGLE_OUT_DIR", "/kaggle/working")

RUNS = [
    # 1) taint kolu - v2 seçici (B=6000)
    dict(
        prompts="aegis_evidence_v1_taint_v2_b6000.jsonl",
        tag="aegis_evidence_v1_taint_v2_b6000_t0",
        temperature=0.0,
        n=1,
        seed=0,
    ),
    dict(
        prompts="aegis_evidence_v1_taint_v2_b6000.jsonl",
        tag="aegis_evidence_v1_taint_v2_b6000_t07_n4",
        temperature=0.7,
        n=4,
        seed=0,
    ),
    # 2) taint kolu - top-k seçici (B=6000)
    dict(
        prompts="aegis_evidence_v1_taint_topk_b6000.jsonl",
        tag="aegis_evidence_v1_taint_topk_b6000_t0",
        temperature=0.0,
        n=1,
        seed=0,
    ),
    dict(
        prompts="aegis_evidence_v1_taint_topk_b6000.jsonl",
        tag="aegis_evidence_v1_taint_topk_b6000_t07_n4",
        temperature=0.7,
        n=4,
        seed=0,
    ),
    # 3) loc kolu - v2 seçici (B=6000)
    dict(
        prompts="aegis_evidence_v1_loc_v2_b6000.jsonl",
        tag="aegis_evidence_v1_loc_v2_b6000_t0",
        temperature=0.0,
        n=1,
        seed=0,
    ),
    dict(
        prompts="aegis_evidence_v1_loc_v2_b6000.jsonl",
        tag="aegis_evidence_v1_loc_v2_b6000_t07_n4",
        temperature=0.7,
        n=4,
        seed=0,
    ),
]
CHUNK = 16                         # aynı anda gönderilen istem sayısı
MODEL_NAME = "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"
MAX_MODEL_LEN = 8192               # model yükleme hücresiyle aynı olmalı
EVIDENCE_FIELDS = (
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


VLLM_VERSION = _resolve_version("vllm")
TORCH_VERSION = _resolve_version("torch")
print(f"Ortam: vllm={VLLM_VERSION}, torch={TORCH_VERSION}")
if VLLM_VERSION is None or TORCH_VERSION is None:
    print(f"UYARI: surum okunamadi (vllm={VLLM_VERSION!r}, torch={TORCH_VERSION!r})")

tok = llm.get_tokenizer()


def find_prompts(name: str) -> str:
    p = os.path.join(DATA_DIR, name)
    if os.path.exists(p):
        return p
    hits = sorted(glob.glob(f"/kaggle/input/**/{name}", recursive=True))
    if not hits:
        raise FileNotFoundError(f"{name} dataset'te yok - dataset'e yeni dosyayi eklediniz mi?")
    if len(hits) > 1:
        raise RuntimeError(f"{name} icin birden fazla dataset eslesmesi bulundu: {hits}")
    return hits[0]


def _validate_resume_record(
    rec: dict,
    out_path: str,
    lineno: int,
    expected_model: str,
    expected_temp: float,
    expected_seed: int,
    expected_top_p: float,
    expected_max_tokens: dict[str, int] | None = None,
) -> tuple[str, int]:
    vid = rec.get("vuln_id")
    sample_idx = rec.get("sample_idx")
    if (
        not isinstance(vid, str)
        or not vid.strip()
        or isinstance(sample_idx, bool)
        or not isinstance(sample_idx, int)
        or sample_idx < 0
    ):
        raise ValueError(
            f"{out_path}:{lineno}: devam kaydi gecersiz kimlik (vuln_id={vid!r}, sample_idx={sample_idx!r})"
        )

    rec_temp = rec.get("temperature")
    rec_seed = rec.get("seed")
    temp_bad = (
        isinstance(rec_temp, bool)
        or not isinstance(rec_temp, (int, float))
        or not math.isfinite(float(rec_temp))
        or not math.isclose(float(rec_temp), float(expected_temp), rel_tol=1e-9, abs_tol=1e-9)
    )
    seed_bad = (
        isinstance(rec_seed, bool)
        or not isinstance(rec_seed, int)
        or rec_seed != int(expected_seed)
    )
    top_p_bad = False
    rec_top_p = rec.get("top_p")
    if "top_p" in rec:
        top_p_bad = (
            rec_top_p is None
            or isinstance(rec_top_p, bool)
            or not isinstance(rec_top_p, (int, float))
            or not math.isfinite(float(rec_top_p))
            or not math.isclose(float(rec_top_p), float(expected_top_p), rel_tol=1e-9, abs_tol=1e-9)
        )
    max_tok_bad = False
    rec_max_tok = rec.get("max_tokens")
    if "max_tokens" in rec and expected_max_tokens and vid in expected_max_tokens:
        max_tok_bad = (
            rec_max_tok is None
            or isinstance(rec_max_tok, bool)
            or not isinstance(rec_max_tok, int)
            or rec_max_tok != int(expected_max_tokens[vid])
        )

    if rec.get("model") != expected_model or temp_bad or seed_bad or top_p_bad or max_tok_bad:
        raise ValueError(
            f"{out_path}:{lineno}: devam uyumsuzlugu "
            f"(model={rec.get('model')!r}, temperature={rec_temp!r}, "
            f"seed={rec_seed!r}, top_p={rec_top_p!r}, max_tokens={rec_max_tok!r})"
        )
    return vid, sample_idx


def load_done_state(
    out_path: str,
    expected_model: str,
    expected_temp: float,
    expected_seed: int,
    expected_top_p: float,
    expected_max_tokens: dict[str, int] | None = None,
) -> tuple[set[tuple[str, int]], bool]:
    done: set[tuple[str, int]] = set()
    needs_leading_newline = False
    warned_pairs: set[tuple[str | None, str | None]] = set()
    if not os.path.exists(out_path):
        return done, needs_leading_newline
    with open(out_path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                raise ValueError(f"{out_path}:{lineno}: bozuk JSON satiri: {e}") from None
            if not isinstance(rec, dict):
                raise ValueError(f"{out_path}:{lineno}: JSON nesnesi (dict) bekleniyor")
            key = _validate_resume_record(
                rec,
                out_path,
                lineno,
                expected_model,
                expected_temp,
                expected_seed,
                expected_top_p,
                expected_max_tokens,
            )
            has_vllm = "vllm_version" in rec
            has_torch = "torch_version" in rec
            prev_vllm = rec.get("vllm_version")
            prev_torch = rec.get("torch_version")
            vllm_diff = has_vllm and prev_vllm != VLLM_VERSION
            torch_diff = has_torch and prev_torch != TORCH_VERSION
            if vllm_diff or torch_diff:
                pair = (prev_vllm if has_vllm else "<yok>", prev_torch if has_torch else "<yok>")
                if pair not in warned_pairs:
                    print(
                        f"UYARI: {out_path}: surum farki ile devam ediliyor "
                        f"(onceki vllm={pair[0]!r}/torch={pair[1]!r}, "
                        f"simdi vllm={VLLM_VERSION!r}/torch={TORCH_VERSION!r})"
                    )
                    warned_pairs.add(pair)
            done.add(key)
    if os.path.getsize(out_path) > 0:
        with open(out_path, "rb") as fb:
            fb.seek(-1, os.SEEK_END)
            needs_leading_newline = fb.read(1) != b"\n"
    return done, needs_leading_newline


for run in RUNS:
    PROMPTS = find_prompts(run["prompts"])
    TAG, TEMPERATURE, N_SAMPLES, SEED = run["tag"], run["temperature"], run["n"], run["seed"]
    TOP_P = 1.0 if TEMPERATURE == 0 else 0.95
    OUT = os.path.join(OUT_DIR, f"outputs_{TAG}.jsonl")
    print(f"\n===== {TAG}  (T={TEMPERATURE}, top_p={TOP_P}, n={N_SAMPLES}, seed={SEED}) =====")

    with open(PROMPTS, encoding="utf-8") as f:
        rows = [json.loads(l) for l in f if l.strip()]

    # Devam: daha önce yazılmış (vuln_id, sample_idx) çiftlerini doğrula ve atla.
    expected_max_tokens = {r["vuln_id"]: r["max_new_tokens"] for r in rows}
    done, needs_leading_newline = load_done_state(
        OUT, MODEL_NAME, TEMPERATURE, SEED, TOP_P, expected_max_tokens
    )

    todo = []
    for r in rows:
        if all((r["vuln_id"], k) in done for k in range(N_SAMPLES)):
            continue
        prompt = tok.apply_chat_template(r["messages"], tokenize=False, add_generation_prompt=True)
        n_prompt = len(tok.encode(prompt))
        if n_prompt + r["max_new_tokens"] > MAX_MODEL_LEN:
            raise ValueError(
                f"Baglam asimi: {r['vuln_id']} ({n_prompt} + {r['max_new_tokens']} > {MAX_MODEL_LEN})"
            )
        todo.append((r, prompt, n_prompt))

    total_samples = len(rows) * N_SAMPLES
    done_samples = sum(1 for r in rows for k in range(N_SAMPLES) if (r["vuln_id"], k) in done)
    print(
        f"toplam istem: {len(rows)} ({total_samples} ornek), "
        f"uretilecek istem: {len(todo)}, daha once yapilan ornek: {done_samples}/{total_samples}"
    )

    t_start = time.time()
    for i in range(0, len(todo), CHUNK):
        chunk = todo[i:i + CHUNK]
        params = [
            SamplingParams(
                temperature=TEMPERATURE,
                top_p=TOP_P,
                max_tokens=r["max_new_tokens"],
                n=N_SAMPLES,
                seed=SEED,
            )
            for r, _, _ in chunk
        ]
        t0 = time.time()
        outs = llm.generate([p for _, p, _ in chunk], params)
        wall = time.time() - t0
        if len(outs) != len(chunk):
            raise RuntimeError(
                f"vLLM cikti sayisi uyusmuyor: beklenen={len(chunk)}, gelen={len(outs)}"
            )
        with open(OUT, "a", encoding="utf-8") as f:
            if needs_leading_newline:
                f.write("\n")
                needs_leading_newline = False
            for (r, _, n_prompt), o in zip(chunk, outs):
                if len(o.outputs) != N_SAMPLES:
                    raise RuntimeError(
                        f"vLLM ornek sayisi uyusmuyor ({r['vuln_id']}): "
                        f"beklenen={N_SAMPLES}, gelen={len(o.outputs)}"
                    )
                for k, c in enumerate(o.outputs):
                    if (r["vuln_id"], k) in done:
                        continue
                    rec = {
                        "vuln_id": r["vuln_id"],
                        "sample_idx": k,
                        "model": MODEL_NAME,
                        "provider": "kaggle-vllm",
                        "prompt_version": r["prompt_version"],
                        "context_strategy": r["context_strategy"],
                        "context": r["context"],
                        "temperature": TEMPERATURE,
                        "top_p": TOP_P,
                        "max_tokens": r["max_new_tokens"],
                        "seed": SEED,
                        "vllm_version": VLLM_VERSION,
                        "torch_version": TORCH_VERSION,
                        "prompt_tokens": n_prompt,
                        "completion_tokens": len(c.token_ids),
                        "finish_reason": c.finish_reason,
                        "batch_wall_s": wall,       # toplu çalıştığı için istek başına süre yok
                        "batch_size": len(chunk),
                        "response": c.text,
                    }
                    for key in EVIDENCE_FIELDS:
                        if key in r:
                            rec[key] = r[key]
                    f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                    done.add((r["vuln_id"], k))
        print(f"[{min(i + CHUNK, len(todo))}/{len(todo)}] parca {wall:.0f} sn | toplam {time.time() - t_start:.0f} sn")

    print("BITTI ->", OUT)

print("\nTUM CALISTIRMALAR BITTI. Indirilecek dosyalar:")
for run in RUNS:
    print("  " + os.path.join(OUT_DIR, f"outputs_{run['tag']}.jsonl"))
