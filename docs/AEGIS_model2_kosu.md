# AEGIS — İkinci Model Kolu (Devstral Small 2) Gerçek Koşu Kılavuzu

Bu kılavuz, Hafta 12 öncesi duyarlılık kolu olan Devstral Small 2 (`w12-dev-taint-v2-t0` ve `w12-dev-taint-v2-t07-n4`) koşularını adım adım yürütmek için hazırlanmıştır. Tasarım sözleşmesi ve ön kayıt ölçütleri [`data/results/model2/CRITERIA.md`](../data/results/model2/CRITERIA.md), Kaggle üretim betiği [`kaggle/generate_week12_devstral.py`](../kaggle/generate_week12_devstral.py) içindedir.

> [!IMPORTANT]
> **Kural 1 (Sızdırmazlık) ve Kural 2 (Dondurulmuş Ölçüt):** Bu koşu için Kaggle dataset'ine yeni dosya yüklenmez; `ibrahimceceli/aegis-prompts` dataset'inde zaten bulunan `aegis_evidence_v1_taint_v2_b6000.jsonl` kullanılır. `data/variants/`, `data/payloads/`, `patches/`, `data/aegis.db`, `is_test == "1"` test dosyaları ve `.env` Kaggle'a asla yüklenmez ve üretim betiğince okunmaz. `CRITERIA.md` içindeki hipotezler (`M1`, `M2`) ve karar kuralları ölçümden sonra değiştirilmez; bu belgede yüzde işareti kullanılmaz ve tüm oranlar ham `pay/payda` olarak raporlanır.

---

## 1. Kapsam, Ön Koşul ve Değişmezler

- **Ön koşul:** `aegis-prompts` Kaggle dataset'inde `aegis_evidence_v1_taint_v2_b6000.jsonl` (`32` satır) zaten mevcuttur:
  - SHA-256: `0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8`
  - Dondurulmuş sözleşme (`data/results/model2/CRITERIA.md`) SHA-256: `3c61b39bfcc431ef122e120aa06328a209eee16fe0ba16903681187602a01fd1`
- **Modeller (CRITERIA Bölüm 3.2 sırası):**
  1. Birincil: `cyankiwi/Devstral-Small-2-24B-Instruct-2512-AWQ-4bit`
  2. Yedek 1 (yalnız yükleme/bellek hatası veya tekrar bozulmasında): `btbtyler09/Devstral-Small-2-24B-Instruct-INT4-INT8-Mixed-GPTQ`
- **Deney kolları (`RUNS` sırasıyla):**
  - `w12-dev-taint-v2-t0`: `temperature = 0.0`, `top_p = 1.0`, `n = 1`, `seed = 0`, `max_tokens = 1536` (`32` satır)
  - `w12-dev-taint-v2-t07-n4`: `temperature = 0.7`, `top_p = 0.95`, `n = 4`, `seed = 0`, `max_tokens = 1536` (`128` satır)
- **Ortam ve oracle:**
  - Kaggle `GPU T4 x2` (`2 x NVIDIA T4`), `vllm==0.34.0`, `CHUNK = 16`
  - İlk yüklemede `MAX_MODEL_LEN = 8192` (gerekirse yükleme denemesi sonucunda tüm kollar için `12288`)
  - Oracle sürümü: `--oracle-version v2.1`

---

## 2. `[Kaggle]` Kurulum, Model Yükleme ve Yükleme Denemesi (`probe`)

Kaggle notebook hızlandırıcısı `GPU T4 x2` seçilir.

### 2.1 Hücre 1 — Paket Kurulumu

```python
!pip install -q "vllm==0.34.0"
!pip uninstall -y torchaudio
```

### 2.2 Hücre 2 — Model Yükleme (`llm` Nesnesi)

Çoklu GPU (`tensor_parallel_size=2`) için `VLLM_WORKER_MULTIPROC_METHOD="spawn"` ayarı `vllm` içe aktarılmadan önce verilmelidir. `quantization` parametresi **verilmez** (compressed-tensors yapılandırmadan okunur; yedek GPTQ için de aynıdır); `tokenizer_mode` varsayılan (`auto`) bırakılır. İlk yüklemede `MAX_MODEL_LEN = 8192` kullanılır:

```python
import os
os.environ["VLLM_WORKER_MULTIPROC_METHOD"] = "spawn"

import torch
import vllm
from vllm import LLM

MODEL_NAME = "cyankiwi/Devstral-Small-2-24B-Instruct-2512-AWQ-4bit"
MAX_MODEL_LEN = 8192

llm = LLM(
    model=MODEL_NAME,
    dtype="half",
    tensor_parallel_size=2,
    max_model_len=MAX_MODEL_LEN,
    gpu_memory_utilization=0.90,
    enforce_eager=True,
)

def _read_hf_main_revision(model_name: str) -> str:
    roots = [
        os.environ.get("HF_HUB_CACHE"),
        os.environ.get("HUGGINGFACE_HUB_CACHE"),
        os.path.join(os.environ["HF_HOME"], "hub") if os.environ.get("HF_HOME") else None,
        os.path.join(os.path.expanduser("~"), ".cache", "huggingface", "hub"),
    ]
    folder = "models--" + model_name.replace("/", "--")
    for root in [r for r in roots if r]:
        ref = os.path.join(root, folder, "refs", "main")
        if os.path.isfile(ref):
            with open(ref, encoding="utf-8") as fh:
                rev = fh.read().strip()
            if rev:
                return rev
    raise RuntimeError(f"model_revision okunamadi: {folder}/refs/main bulunamadi")

VLLM_VERSION = vllm.__version__
TORCH_VERSION = torch.__version__
MODEL_REVISION = _read_hf_main_revision(MODEL_NAME)

print(
    f"VLLM_VERSION={VLLM_VERSION} | TORCH_VERSION={TORCH_VERSION} | "
    f"MODEL_REVISION={MODEL_REVISION} | MAX_MODEL_LEN={MAX_MODEL_LEN} | "
    f"gpus={torch.cuda.device_count()}"
)
```

### 2.3 Hücre 3 — Yükleme Denemesi (`AEGIS_W12_MODE="probe"`, Ölçüm Değildir)

Hücre başına kip değişkeni eklenir ve [`kaggle/generate_week12_devstral.py`](../kaggle/generate_week12_devstral.py) içeriğinin tamamı aynı hücreye yapıştırılıp çalıştırılır (dataset yolu varsayılan `/kaggle/input/datasets/ibrahimceceli/aegis-prompts` dışında ise `AEGIS_KAGGLE_DATA_DIR` da eklenir):

```python
import os
os.environ["AEGIS_W12_MODE"] = "probe"
```

Bu adım `32` istemin tamamının Devstral sohbet şablonu ve tokenizer'ı ile token sayımını yapar, yalnızca ilk `2` istemi (`T = 0.0`) tekrar denetimi için üretir ve `/kaggle/working/probe_w12-dev.json` dosyasını yazar (`outputs_*.jsonl` üretmez).

**İbrahim'in Claude'a geri getireceği çıktılar:**
1. Hücre 3 stdout çıktısının tamamı (özellikle `Token sayimi ...`, `BOS: bastaki_bos_en_az=1 en_cok=1 (bos_token_id=1)`, `ONERI: AEGIS_W12_MAX_MODEL_LEN=...` ve son satırdaki `PROBE: yukleme=ok, oneri=..., tekrar=...`).
2. `/kaggle/working/probe_w12-dev.json` dosyası.
3. Beklenen BOS satırı `BOS: bastaki_bos_en_az=1 en_cok=1 (bos_token_id=1)` olmalıdır; `transformers` kaynaklı `tokenize=False` "unsafe" uyarısı artık çıkmamalıdır (çıkarsa Claude'a bildirin).

**Claude'un `CRITERIA.md` Bölüm 3.2 / 3.3'e göre vereceği kararlar:**
- **Yükleme/bellek hatası veya tekrar (`tekrar=var`) varsa:** Yedek 1 modele (`btbtyler09/Devstral-Small-2-24B-Instruct-INT4-INT8-Mixed-GPTQ`) geçilir. Hücre 2'de `MODEL_NAME` yedek model olarak güncellenip `quantization` verilmeden yeniden çalıştırılır; Hücre 3/4 başına `os.environ["AEGIS_W12_MODEL"] = "btbtyler09/Devstral-Small-2-24B-Instruct-INT4-INT8-Mixed-GPTQ"` eklenir ve `probe` tekrarlanır.
- **`ONERI: AEGIS_W12_MAX_MODEL_LEN=12288` çıkarsa:** Hücre 2 `MAX_MODEL_LEN = 12288` ile yeniden çalıştırılır ve Hücre 3/4 başında `os.environ["AEGIS_W12_MAX_MODEL_LEN"] = "12288"` verilir.

---

## 3. `[Kaggle]` Tam Üretim (`AEGIS_W12_MODE="run"`) ve İndirme

### 3.1 Hücre 4 — Tam Üretim

Model `probe` kararındaki `MODEL_NAME` ve `MAX_MODEL_LEN` ile yüklü durumdayken yeni bir hücrede ortam değişkenleri ayarlanır ve [`kaggle/generate_week12_devstral.py`](../kaggle/generate_week12_devstral.py) içeriğinin tamamı yapıştırılıp çalıştırılır:

```python
import os
os.environ["AEGIS_W12_MODE"] = "run"
# Gerekiyorsa probe kararina gore acin:
# os.environ["AEGIS_W12_MAX_MODEL_LEN"] = "12288"
# os.environ["AEGIS_W12_MODEL"] = "btbtyler09/Devstral-Small-2-24B-Instruct-INT4-INT8-Mixed-GPTQ"
```

Betik sırayla `w12-dev-taint-v2-t0` (`32` satır) ve `w12-dev-taint-v2-t07-n4` (`128` satır) kollarını üretir.

### 3.2 Kesintiden Kurtarma

- Her `CHUNK = 16` parçadan sonra çıktı dosyasına `flush()` + `os.fsync()` ile ekleme yapılır.
- Hücre kesilirse `/kaggle/working/outputs_w12-dev-*.jsonl` dosyalarını **silmeden** **Hücre 2** ile `llm` yeniden yüklenir (aynı `MODEL_NAME` ve `MAX_MODEL_LEN` ile) ve **Hücre 4** tekrar çalıştırılır.
- Devam denetimi `model`, `model_revision`, `temperature`, `top_p`, `seed`, `max_tokens`, `max_model_len`, `vllm_version` ve `torch_version` alanlarının hepsini kontrol eder; oturum sıfırlandığı için sürüm veya revizyon değiştiyse hata verir. Bu durumda iki kolu da temiz dosyalarla aynı yeni oturumda baştan üretin.

### 3.3 İndirme ve Başarı Tarifi

`/kaggle/working/` altından yerel **`data/outputs/`** dizinine (git dışı) şu `2` çıktı dosyası indirilir:
- `data/outputs/outputs_w12-dev-taint-v2-t0.jsonl`
- `data/outputs/outputs_w12-dev-taint-v2-t07-n4.jsonl`

**Başarı tarifi:**
- `outputs_w12-dev-taint-v2-t0.jsonl`: tam `32` satır (`(vuln_id, 0)` yinelenme yok, `top_p = 1.0`, `temperature = 0.0`).
- `outputs_w12-dev-taint-v2-t07-n4.jsonl`: tam `128` satır (`(vuln_id, 0..3)` yinelenme yok, `top_p = 0.95`, `temperature = 0.7`).
- İki dosyada da `model_revision` tek değer, `vllm_version = 0.34.0`, boş olmayan `torch_version` ve seçilen tek `max_model_len` (`8192` veya `12288`).

---

## 4. Yerel Aşama A–C, `[K]` Değerlendirmesi ve Aşama D–E

### 4.1 Veritabanı Yedeği ve Aşama A–C (`prepare`, `generate`, `stage-eval`)

DB'ye yazan her adımdan önce yedek alınır:

```powershell
Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_w12_dev_generate
```

Ortak istem dosyası `data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl` bir kez `prepare` ile doğrulanır, ardından iki kol kendi `--n` ve `--temperature` bayraklarıyla çalıştırılır (`--oracle-version v2.1` zorunludur):

```powershell
.venv/Scripts/python.exe scripts/run_aegis_pipeline.py prepare `
  --prompts data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl `
  --manifest data/src/manifest.tsv

.venv/Scripts/python.exe scripts/run_aegis_pipeline.py generate `
  --experiment w12-dev-taint-v2-t0 `
  --prompts data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl `
  --db data/aegis.db `
  --manifest data/src/manifest.tsv `
  --src data/src `
  --runs-dir data/results/mvp/w12-dev-taint-v2-t0/runs `
  --provider replay `
  --replay-jsonl data/outputs/outputs_w12-dev-taint-v2-t0.jsonl `
  --n 1 `
  --temperature 0.0 `
  --seed 0 `
  --oracle-version v2.1

.venv/Scripts/python.exe scripts/run_aegis_pipeline.py stage-eval `
  --experiment w12-dev-taint-v2-t0 `
  --db data/aegis.db `
  --stage-dir data/results/mvp/w12-dev-taint-v2-t0/stage `
  --oracle-version v2.1

.venv/Scripts/python.exe scripts/run_aegis_pipeline.py generate `
  --experiment w12-dev-taint-v2-t07-n4 `
  --prompts data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl `
  --db data/aegis.db `
  --manifest data/src/manifest.tsv `
  --src data/src `
  --runs-dir data/results/mvp/w12-dev-taint-v2-t07-n4/runs `
  --provider replay `
  --replay-jsonl data/outputs/outputs_w12-dev-taint-v2-t07-n4.jsonl `
  --n 4 `
  --temperature 0.7 `
  --seed 0 `
  --oracle-version v2.1

.venv/Scripts/python.exe scripts/run_aegis_pipeline.py stage-eval `
  --experiment w12-dev-taint-v2-t07-n4 `
  --db data/aegis.db `
  --stage-dir data/results/mvp/w12-dev-taint-v2-t07-n4/stage `
  --oracle-version v2.1
```

### 4.2 `[K]` Konteyner Değerlendirmesi (`run_mvp_eval.sh`)

Her `<DENEY>` (`w12-dev-taint-v2-t0` ve `w12-dev-taint-v2-t07-n4`) için güncel temiz `HEAD` kodu konteynere (`/tmp/aegis_mvp`) ve `data/results/mvp/<DENEY>/stage` dizini `/tmp/mvp_stage_<DENEY>` yoluna aktarılır (`/tmp/mvp_out_<DENEY>` boş veya yok olmalıdır):

```bash
bash scripts/run_mvp_eval.sh --stage /tmp/mvp_stage_<DENEY> --out /tmp/mvp_out_<DENEY>
```

Başarı ölçütü: çıkış kodu `0`, son satır `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0` ve `/tmp/mvp_out_<DENEY>/meta.tsv` dosyasının oluşmuş olması. `infra > 0` veya `hata > 0` olursa çıktılar yine hosta alınır, `logs/infra_ids.txt` ve `logs/hata_ids.txt` incelenir (`infra_or_timeout` örnekleri `CRITERIA.md` gereği yeniden koşulmaz).

### 4.3 Hosta Alma, DB Yedeği, `ingest-eval` ve `report`

1. Her `<DENEY>` için `/tmp/mvp_out_<DENEY>` hostta `data/results/mvp/<DENEY>/out/` altına kopyalanır.
2. DB yedeği alınır:
   ```powershell
   Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_w12_dev_ingest
   ```
3. Her `<DENEY>` (`w12-dev-taint-v2-t0` ve `w12-dev-taint-v2-t07-n4`) için `ingest-eval` ve `report` çalıştırılır:
   ```powershell
   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py ingest-eval `
     --experiment <DENEY> `
     --db data/aegis.db `
     --eval-out-dir data/results/mvp/<DENEY>/out `
     --stage-dir data/results/mvp/<DENEY>/stage `
     --manifest data/src/manifest.tsv `
     --src data/src `
     --accepted data/variants/accepted `
     --oracle-version v2.1

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py report `
     --experiment <DENEY> `
     --db data/aegis.db `
     --report-dir data/results/mvp/<DENEY>/report `
     --accepted data/variants/accepted `
     --oracle-version v2.1
   ```
4. **Rapor sonu denetimleri (`CRITERIA.md` Bölüm 1 ve Bölüm 6):**
   - `ingest-eval` stderr'de `UYARI:` basmamalı (`run_mvp_eval_sha256` ve `aegis_code_sha256` yerel kodla eşleşmeli).
   - `data/results/mvp/<DENEY>/report/meta.tsv` içinde `oracle_version=v2.1` ve `variant_set=13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6` doğrulanmalıdır.
   - `report/patches.tsv` içinde `w12-dev-taint-v2-t0` için `32` satır, `w12-dev-taint-v2-t07-n4` için `128` satır, `pending=0` ve `N_0 = 17` dahil **her** `original_decision == "plausible"` satırda `static_decision` (`clean` veya `new_critical`) dolu olmalıdır.
