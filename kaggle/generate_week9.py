# AEGIS - Kaggle Hafta 9 (K3) onarım turu üretim betiği (notebook'a TEK hücre olarak yapıştırılır).
# Önkoşul: vLLM kurulu (vllm==0.34.0), `llm` nesnesi yüklü (model yükleme hücresi çalışmış,
#          `kaggle/load_model_week8.md` ile aynı ayarlar).
# Girdi : Kaggle Dataset içindeki tur istem paketleri (scripts/run_repair_loop.py build-round çıktısı):
#           w9-k3-typed-t0-r<ROUND>.prompts.jsonl, w9-k3-untyped-t0-r<ROUND>.prompts.jsonl
#         Bir kolun turu boşsa paket yerine w9-k3-<kol>-t0-r<ROUND>.skipped_empty_round.json bulunur.
# Çıktı : /kaggle/working/outputs_w9-k3-<kol>-t0-r<ROUND>.jsonl  (her parçadan sonra eklenir)
#
# Sözleşme: data/results/rq4/CRITERIA.md Bölüm 3. İki kol aynı oturumda, aynı model ve
# örnekleme ayarlarıyla (T=0, top_p=1, n=1, seed=0) üretilir.
#
# VARYANT SIZDIRMA YASAĞI: bu betik yalnızca istem paketlerini okur; varyant verisi,
# payload ifadeleri, oracle çıktıları ve konteyner günlükleri buraya hiç girmez.
#
# Kesilirse hücreyi tekrar çalıştırmak yeterli: yazılmış (vuln_id, sample_idx) çiftleri atlanır.

import glob
import hashlib
import importlib
import importlib.metadata
import json
import math
import os
import sys
import time

from vllm import SamplingParams

# ---- AYARLAR ---------------------------------------------------------------
DATA_DIR = os.environ.get("AEGIS_KAGGLE_DATA_DIR", "/kaggle/input/datasets/ibrahimceceli/aegis-prompts")
OUT_DIR = os.environ.get("AEGIS_KAGGLE_OUT_DIR", "/kaggle/working")
ROUND = int(os.environ.get("AEGIS_K3_ROUND", "2"))   # 2 ya da 3; her tur ayrı oturumda koşulur
ARMS = ("typed", "untyped")
CHUNK = 16
MODEL_NAME = "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"
MAX_MODEL_LEN = 8192
TEMPERATURE = 0.0
TOP_P = 1.0
N_SAMPLES = 1
SEED = 0
PROMPT_VERSION = "aegis-feedback-v1"
EXPECTED_VLLM = "0.34.0"
RECORD_FIELDS = (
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
# Devam (resume) karşılaştırmasında istem paketinden gelen ve çıktıda aynı kalması gereken alanlar.
RESUME_PROMPT_FIELDS = ("prompt_version", "context_strategy", "feedback_arm", "experiment", "round")
# ----------------------------------------------------------------------------

if ROUND not in (2, 3):
    raise ValueError(f"AEGIS_K3_ROUND 2 ya da 3 olmali: {ROUND!r}")


def experiment_name(arm: str, t: int) -> str:
    # aegis/repair_loop.py::experiment_name ile aynı kural (testte eşitlenir).
    return f"w9-k3-{arm}-t0-r{t}"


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
    """HuggingFace önbelleğindeki `refs/main` commit karması (bulunamazsa hata)."""
    roots = []
    for env in ("HF_HUB_CACHE", "HUGGINGFACE_HUB_CACHE"):
        if os.environ.get(env):
            roots.append(os.environ[env])
    if os.environ.get("HF_HOME"):
        roots.append(os.path.join(os.environ["HF_HOME"], "hub"))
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


VLLM_VERSION = _resolve_version("vllm")
TORCH_VERSION = _resolve_version("torch")
MODEL_REVISION = resolve_model_revision(MODEL_NAME)
print(f"Ortam: vllm={VLLM_VERSION}, torch={TORCH_VERSION}, model_revision={MODEL_REVISION}")
if VLLM_VERSION is None or TORCH_VERSION is None:
    raise RuntimeError(f"surum okunamadi (vllm={VLLM_VERSION!r}, torch={TORCH_VERSION!r})")
if VLLM_VERSION != EXPECTED_VLLM:
    raise RuntimeError(f"vllm surumu {VLLM_VERSION!r} != {EXPECTED_VLLM!r} (CRITERIA 3)")

tok = llm.get_tokenizer()  # noqa: F821 - model yükleme hücresinde tanımlı


def _num(value, default: float = math.nan) -> float:
    """Sayı olmayan (None, bool, metin) değerde `default`; float(None) TypeError vermez."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return float(value)


def prompt_sha256(r: dict) -> str:
    """İstem mesajlarının kanonik JSON karması (devamda paket değişmiş mi diye bakılır)."""
    blob = json.dumps(r["messages"], ensure_ascii=False, sort_keys=True).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def find_file(name: str) -> str | None:
    p = os.path.join(DATA_DIR, name)
    if os.path.exists(p):
        return p
    hits = sorted(glob.glob(f"/kaggle/input/**/{name}", recursive=True))
    if len(hits) > 1:
        raise RuntimeError(f"{name} icin birden fazla dataset eslesmesi bulundu: {hits}")
    if hits and not os.path.realpath(hits[0]).startswith("/kaggle/input/"):
        raise RuntimeError(f"{name}: /kaggle/input disina cikan yol: {hits[0]}")
    return hits[0] if hits else None


def validate_prompt_row(r: dict, arm: str, lineno: int) -> None:
    ctx = f"{arm} satir {lineno}"
    exp = experiment_name(arm, ROUND)
    if not isinstance(r.get("vuln_id"), str) or not r["vuln_id"]:
        raise ValueError(f"{ctx}: vuln_id yok")
    checks = {
        "prompt_version": PROMPT_VERSION,
        "feedback_arm": arm,
        "round": ROUND,
        "experiment": exp,
        "n": N_SAMPLES,
        "seed": SEED,
    }
    for key, want in checks.items():
        if r.get(key) != want:
            raise ValueError(f"{ctx} ({r['vuln_id']}): {key}={r.get(key)!r} != {want!r}")
    temp = r.get("temperature")
    if isinstance(temp, bool) or not isinstance(temp, (int, float)) or not math.isclose(float(temp), TEMPERATURE):
        raise ValueError(f"{ctx} ({r['vuln_id']}): temperature={temp!r}")
    mnt = r.get("max_new_tokens")
    if isinstance(mnt, bool) or not isinstance(mnt, int) or mnt < 1:
        raise ValueError(f"{ctx} ({r['vuln_id']}): max_new_tokens={mnt!r}")
    if not isinstance(r.get("context_strategy"), str) or not r["context_strategy"]:
        raise ValueError(f"{ctx} ({r['vuln_id']}): context_strategy yok")
    # context: [[yol, başlangıç, bitiş], ...] aralık listesi (build_round çıktısı).
    spans = r.get("context")
    if (not isinstance(spans, list) or not spans
            or not all(isinstance(s, list) and len(s) == 3 and isinstance(s[0], str) for s in spans)):
        raise ValueError(f"{ctx} ({r['vuln_id']}): context gecersiz")
    msgs = r.get("messages")
    if (not isinstance(msgs, list) or not msgs
            or not all(isinstance(m, dict) and isinstance(m.get("role"), str)
                       and isinstance(m.get("content"), str) for m in msgs)):
        raise ValueError(f"{ctx} ({r['vuln_id']}): messages gecersiz")
    missing = [k for k in RECORD_FIELDS if k not in r]
    if missing:
        raise ValueError(f"{ctx} ({r['vuln_id']}): eksik alanlar {missing}")


def load_done(out_path: str, by_vid: dict[str, dict]) -> tuple[set[tuple[str, int]], bool]:
    """Önceki çıktı satırlarını denetler; model/ortam/örnekleme ya da istem farklıysa durur."""
    done: set[tuple[str, int]] = set()
    if not os.path.exists(out_path):
        return done, False
    with open(out_path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as e:
                raise ValueError(f"{out_path}:{lineno}: bozuk JSON satiri: {e}") from None
            vid, k = rec.get("vuln_id"), rec.get("sample_idx")
            if vid not in by_vid or k != 0:
                raise ValueError(f"{out_path}:{lineno}: beklenmeyen kayit ({vid!r}, {k!r})")
            r = by_vid[vid]
            same = (
                rec.get("model") == MODEL_NAME
                and rec.get("model_revision") == MODEL_REVISION
                and rec.get("seed") == SEED
                and rec.get("max_tokens") == r["max_new_tokens"]
                and math.isclose(_num(rec.get("temperature")), TEMPERATURE)
                and math.isclose(_num(rec.get("top_p")), TOP_P)
                and rec.get("vllm_version") == VLLM_VERSION
                and rec.get("torch_version") == TORCH_VERSION
                and rec.get("prompt_sha256") == prompt_sha256(r)
                and all(rec.get(key) == r.get(key) for key in RESUME_PROMPT_FIELDS)
            )
            if not same:
                raise ValueError(f"{out_path}:{lineno}: devam uyumsuzlugu (model/ortam/ornekleme/istem farkli)")
            if (vid, k) in done:
                raise ValueError(f"{out_path}:{lineno}: yinelenen kayit {vid}")
            done.add((vid, k))
    needs_nl = False
    if os.path.getsize(out_path) > 0:
        with open(out_path, "rb") as fb:
            fb.seek(-1, os.SEEK_END)
            needs_nl = fb.read(1) != b"\n"
    return done, needs_nl


outputs = []
skipped_arms = []
quality: dict[str, dict[str, int]] = {}
for arm in ARMS:
    exp = experiment_name(arm, ROUND)
    prompts_path = find_file(f"{exp}.prompts.jsonl")
    skipped_path = find_file(f"{exp}.skipped_empty_round.json")
    if prompts_path and skipped_path:
        raise RuntimeError(f"{exp}: hem istem paketi hem bos tur bildirimi var")
    if not prompts_path:
        if not skipped_path:
            raise FileNotFoundError(f"{exp}: istem paketi de bos tur bildirimi de yok")
        with open(skipped_path, encoding="utf-8") as fh:
            note = json.load(fh)
        if (note.get("status") != "skipped_empty_round" or note.get("experiment") != exp
                or note.get("arm") != arm or note.get("round") != ROUND or note.get("n_active") != 0):
            raise ValueError(f"{skipped_path}: gecersiz bos tur bildirimi")
        print(f"\n===== {exp}: bos tur (aktif ornek 0), uretim yok =====")
        skipped_arms.append(exp)
        continue

    out_path = os.path.join(OUT_DIR, f"outputs_{exp}.jsonl")
    print(f"\n===== {exp}  (T={TEMPERATURE}, top_p={TOP_P}, n={N_SAMPLES}, seed={SEED}) =====")
    with open(prompts_path, encoding="utf-8") as f:
        rows = [json.loads(line) for line in f if line.strip()]
    if not rows:
        raise ValueError(f"{prompts_path}: bos istem paketi")
    seen = set()
    for lineno, r in enumerate(rows, start=1):
        validate_prompt_row(r, arm, lineno)
        if r["vuln_id"] in seen:
            raise ValueError(f"{prompts_path}: yinelenen vuln_id {r['vuln_id']}")
        seen.add(r["vuln_id"])

    by_vid = {r["vuln_id"]: r for r in rows}
    done, needs_nl = load_done(out_path, by_vid)
    todo = []
    for r in rows:
        if (r["vuln_id"], 0) in done:
            continue
        prompt = tok.apply_chat_template(r["messages"], tokenize=False, add_generation_prompt=True)
        n_prompt = len(tok.encode(prompt))
        if n_prompt + r["max_new_tokens"] > MAX_MODEL_LEN:
            raise ValueError(f"Baglam asimi: {r['vuln_id']} ({n_prompt} + {r['max_new_tokens']} > {MAX_MODEL_LEN})")
        todo.append((r, prompt, n_prompt))
    print(f"toplam istem: {len(rows)}, uretilecek: {len(todo)}, daha once yapilan: {len(done)}")

    t_start = time.time()
    for i in range(0, len(todo), CHUNK):
        chunk = todo[i:i + CHUNK]
        params = [
            SamplingParams(temperature=TEMPERATURE, top_p=TOP_P, max_tokens=r["max_new_tokens"],
                           n=N_SAMPLES, seed=SEED)
            for r, _, _ in chunk
        ]
        t0 = time.time()
        outs = llm.generate([p for _, p, _ in chunk], params)  # noqa: F821
        wall = time.time() - t0
        if len(outs) != len(chunk):
            raise RuntimeError(f"vLLM cikti sayisi uyusmuyor: beklenen={len(chunk)}, gelen={len(outs)}")
        with open(out_path, "a", encoding="utf-8") as f:
            if needs_nl:
                f.write("\n")
                needs_nl = False
            for (r, _, n_prompt), o in zip(chunk, outs):
                if len(o.outputs) != N_SAMPLES:
                    raise RuntimeError(f"vLLM ornek sayisi uyusmuyor ({r['vuln_id']}): {len(o.outputs)}")
                c = o.outputs[0]
                rec = {
                    "vuln_id": r["vuln_id"],
                    "sample_idx": 0,
                    "model": MODEL_NAME,
                    "model_revision": MODEL_REVISION,
                    "provider": "kaggle-vllm",
                    "prompt_version": r["prompt_version"],
                    "context_strategy": r["context_strategy"],
                    "context": r["context"],
                    "prompt_sha256": prompt_sha256(r),
                    "temperature": TEMPERATURE,
                    "top_p": TOP_P,
                    "max_tokens": r["max_new_tokens"],
                    "seed": SEED,
                    "vllm_version": VLLM_VERSION,
                    "torch_version": TORCH_VERSION,
                    "prompt_tokens": n_prompt,
                    "completion_tokens": len(c.token_ids),
                    "finish_reason": c.finish_reason,
                    "batch_wall_s": wall,
                    "batch_size": len(chunk),
                    "response": c.text,
                }
                for key in RECORD_FIELDS:
                    rec[key] = r.get(key)
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
                done.add((r["vuln_id"], 0))
        print(f"[{min(i + CHUNK, len(todo))}/{len(todo)}] parca {wall:.0f} sn | toplam {time.time() - t_start:.0f} sn")
    if len(done) != len(rows):
        raise RuntimeError(f"{exp}: {len(done)}/{len(rows)} ornek yazildi")
    # Dosyanın tamamı (önceki oturumlar dahil) üzerinden kesilme ve boş yanıt sayımı.
    n_length = n_empty = 0
    with open(out_path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            rec = json.loads(line)
            n_length += rec.get("finish_reason") == "length"
            n_empty += not (rec.get("response") or "").strip()
    quality[exp] = {"n": len(rows), "finish_length": n_length, "empty_response": n_empty}
    outputs.append(out_path)
    print(f"BITTI -> {out_path}  (finish_reason=length: {n_length}/{len(rows)}, bos yanit: {n_empty}/{len(rows)})")

print("\nTUR", ROUND, "BITTI. Indirilecek dosyalar:")
for p in outputs:
    print("  " + p)
if skipped_arms:
    print("Bos tur (uretim yok):", ", ".join(skipped_arms))
for exp, q in quality.items():
    print(f"  {exp}: finish_reason=length {q['finish_length']}/{q['n']}, bos yanit {q['empty_response']}/{q['n']}")
