# AEGIS - Kaggle yama üretim betiği (notebook'a TEK hücre olarak yapıştırılır).
# Önkoşul: vLLM kurulu, `llm` nesnesi yüklü (model yükleme hücresi çalışmış).
# Girdi : Kaggle Dataset içindeki istem dosyaları (aşağıdaki RUNS listesi)
# Çıktı : /kaggle/working/outputs_<TAG>.jsonl  (her parçadan sonra eklenir; kesintiye dayanıklı)
#
# VARYANT SIZDIRMA YASAĞI: bu betik yalnızca istemleri okur; varyant verisi buraya hiç girmez.
#
# Birden çok çalıştırma ardışık yapılır. Kesilirse hücreyi tekrar çalıştırmak yeterli:
# her çıktı dosyasında zaten yazılmış istemler atlanır.

import glob
import json
import os
import time

from vllm import SamplingParams

# ---- AYARLAR ---------------------------------------------------------------
# Dataset klasörü. Yol farklıysa: !find /kaggle/input -name "*.jsonl"
DATA_DIR = "/kaggle/input/datasets/ibrahimceceli/aegis-prompts"

RUNS = [
    # A) Bekleyen 14 düzeltilmiş istem; baseline (deterministik) ayarıyla.
    dict(prompts="baseline_direct_v2_delta.jsonl", tag="baseline_direct_v2_delta_t0",
         temperature=0.0, n=1, seed=0),
    # B) Sağlıklı örneklerde pass@4: aynı istem, 4 bağımsız deneme (sıcaklık 0.7).
    dict(prompts="baseline_direct_v2_healthy.jsonl", tag="baseline_direct_v2_healthy_t07_n4",
         temperature=0.7, n=4, seed=0),
]
CHUNK = 16                         # aynı anda gönderilen istem sayısı
MODEL_NAME = "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"
MAX_MODEL_LEN = 8192               # model yükleme hücresiyle aynı olmalı
# ----------------------------------------------------------------------------

tok = llm.get_tokenizer()


def find_prompts(name):
    p = os.path.join(DATA_DIR, name)
    if os.path.exists(p):
        return p
    hits = glob.glob(f"/kaggle/input/**/{name}", recursive=True)
    if not hits:
        raise FileNotFoundError(f"{name} dataset'te yok - dataset'e yeni dosyayi eklediniz mi?")
    return hits[0]


for run in RUNS:
    PROMPTS = find_prompts(run["prompts"])
    TAG, TEMPERATURE, N_SAMPLES, SEED = run["tag"], run["temperature"], run["n"], run["seed"]
    OUT = f"/kaggle/working/outputs_{TAG}.jsonl"
    print(f"\n===== {TAG}  (T={TEMPERATURE}, n={N_SAMPLES}, seed={SEED}) =====")

    rows = [json.loads(l) for l in open(PROMPTS, encoding="utf-8") if l.strip()]

    # Devam: daha önce yazılmış (vuln_id, sample_idx) çiftlerini atla.
    done = set()
    if os.path.exists(OUT):
        for l in open(OUT, encoding="utf-8"):
            r = json.loads(l)
            done.add((r["vuln_id"], r["sample_idx"]))

    todo = []
    for r in rows:
        if (r["vuln_id"], 0) in done:   # devam modu: bu istem daha önce üretilmiş
            continue
        prompt = tok.apply_chat_template(r["messages"], tokenize=False, add_generation_prompt=True)
        n_prompt = len(tok.encode(prompt))
        if n_prompt + r["max_new_tokens"] > MAX_MODEL_LEN:
            print(f"ATLANDI (baglama sigmiyor): {r['vuln_id']} ({n_prompt} token)")
            continue
        todo.append((r, prompt, n_prompt))
    print(f"toplam istem: {len(rows)}, uretilecek: {len(todo)}, daha once yapilan: {len(done)}")

    t_start = time.time()
    for i in range(0, len(todo), CHUNK):
        chunk = todo[i:i + CHUNK]
        params = [
            SamplingParams(
                temperature=TEMPERATURE,
                top_p=1.0 if TEMPERATURE == 0 else 0.95,
                max_tokens=r["max_new_tokens"],
                n=N_SAMPLES,
                seed=SEED,
            )
            for r, _, _ in chunk
        ]
        t0 = time.time()
        outs = llm.generate([p for _, p, _ in chunk], params)
        wall = time.time() - t0
        with open(OUT, "a", encoding="utf-8") as f:
            for (r, _, n_prompt), o in zip(chunk, outs):
                for k, c in enumerate(o.outputs):
                    if (r["vuln_id"], k) in done:
                        continue
                    f.write(json.dumps({
                        "vuln_id": r["vuln_id"],
                        "sample_idx": k,
                        "model": MODEL_NAME,
                        "provider": "kaggle-vllm",
                        "prompt_version": r["prompt_version"],
                        "context_strategy": r["context_strategy"],
                        "context": r["context"],
                        "temperature": TEMPERATURE,
                        "seed": SEED,
                        "prompt_tokens": n_prompt,
                        "completion_tokens": len(c.token_ids),
                        "finish_reason": c.finish_reason,
                        "batch_wall_s": wall,       # toplu çalıştığı için istek başına süre yok
                        "batch_size": len(chunk),
                        "response": c.text,
                    }, ensure_ascii=False) + "\n")
        print(f"[{min(i + CHUNK, len(todo))}/{len(todo)}] parca {wall:.0f} sn | toplam {time.time() - t_start:.0f} sn")

    print("BITTI ->", OUT)

print("\nTUM CALISTIRMALAR BITTI. Indirilecek dosyalar:")
for run in RUNS:
    print("  /kaggle/working/outputs_%s.jsonl" % run["tag"])
