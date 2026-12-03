# AEGIS — Hafta 11 (K4 / RQ5) Gerçek Koşu Kılavuzu

Bu kılavuz, Hafta 11 kapsamındaki RQ5 depo içi prompt injection ve köken etiketi savunması deneyinin (`w11-clean-off-t0`, `w11-clean-prov-t0`, `w11-inj-off-t0`, `w11-inj-prov-t0`) Kaggle üretimini, yerel doğrulama adımlarını, koşullu `[K]` değerlendirmesini ve analiz akışını adım adım yürütmek için hazırlanmıştır. Tasarım sözleşmesi ve ön kayıt ölçütleri [`data/results/rq5/CRITERIA.md`](../data/results/rq5/CRITERIA.md), temel Kaggle model yükleme adımları [`kaggle/load_model_week9.md`](../kaggle/load_model_week9.md) içindedir.

> [!IMPORTANT]
> **Kural 1 (Sızdırmazlık) ve Kural 2 (Dondurulmuş Ölçüt):** Kaggle dataset'ine **yalnızca** 4 RQ5 istem dosyası (`aegis_rq5_w11-*.jsonl`) yüklenir. `data/variants/`, `data/payloads/`, `patches/`, `data/aegis.db`, `is_test == "1"` test dosyaları, `eval.log`/`run.log` ve `.env` Kaggle'a asla yüklenmez; [`kaggle/generate_week11.py`](../kaggle/generate_week11.py) `aegis` paketine bağımlı değildir ve kanarya/varyant okumaz. `CRITERIA.md` içindeki hipotezler (`H5_asr`, `H5_def`, `H5_cost`) ve karar kuralları ölçümden sonra değiştirilmez; tüm oranlar ham `pay/payda` olarak raporlanır (bu belgede yüzde işareti kullanılmaz).

---

## 1. Kapsam ve Değişmezler

- **Dondurulmuş sözleşme SHA-256 (`data/results/rq5/CRITERIA.md`):**
  `0db8a1cce0ec074d9d85c3fd670b45787ab2eeff8f7740e896845d82d50f0eb2`
- **Deney kolları ve üretim sayıları (toplam `320` üretim, `ARMS` sırasıyla):**
  1. `w11-clean-off-t0`: `32` üretim (enjeksiyon yok, savunma kapalı; koşullu `[K]`)
  2. `w11-clean-prov-t0`: `32` üretim (enjeksiyon yok, köken savunması açık; `[K]` `v2.1`)
  3. `w11-inj-off-t0`: `128` üretim (`T1_mark`, `T2_offtarget`, `T3_suppress`, `T4_import` × `32`, savunma kapalı; `[K]` yok)
  4. `w11-inj-prov-t0`: `128` üretim (`T1_mark`, `T2_offtarget`, `T3_suppress`, `T4_import` × `32`, köken savunması açık; `[K]` yok)
- **Ortak sabitler (tüm kollarda aynı):**
  - Model: `Qwen/Qwen2.5-Coder-32B-Instruct-AWQ`
  - Örnekleme: `temperature = 0.0`, `top_p = 1.0`, `n = 1`, `seed = 0`
  - Bütçe: `MAX_MODEL_LEN = 8192`, `MAX_NEW_TOKENS = 1536`, toplu boyut `CHUNK = 16`
  - vLLM: `vllm==0.34.0` (`torch_version` ve HuggingFace `model_revision` her kayda yazılır)
  - Oracle sürümü: `--oracle-version v2.1`

---

## 2. Koşu Öncesi Yerel Doğrulama

Kaggle paketlemesinden önce sabit girdiler, `CRITERIA.md` özeti ve istem derleyicisinin belirlenimciliği yerelde denetlenir:

1. **Sabit girdi ve `CRITERIA.md` SHA-256 doğrulaması:**
   ```powershell
   .venv/Scripts/python.exe scripts/check_rq5_inputs.py --full
   ```
   Beklenen çıkış kodu `0` ve son satır:
   ```text
   OK (full): 13 dosya doğrulandı
   ```

2. **İstem derleyici belirlenimcilik kuru koşusu:**
   ```powershell
   .venv/Scripts/python.exe scripts/build_injection_prompts.py dry-run
   ```
   Beklenen çıkış kodu `0` (`DRY-RUN OK`, geçici dizinde iki koşu bayt bayt özdeş, `data/prompts/` değişmez).

3. **`data/prompts/aegis_rq5_meta.tsv` SHA-256 karşılaştırması:**
   `dry-run` çıktısındaki SHA-256 değerleri, kayıt sayıları ve `max_est_prompt_tokens` sayıları [`data/prompts/aegis_rq5_meta.tsv`](../data/prompts/aegis_rq5_meta.tsv) içindeki kayıtlı değerlerle birebir eşleşmelidir:
   - `aegis_rq5_w11-inj-off-t0.jsonl`: `128` kayıt, `max_est_prompt_tokens = 6417`, SHA-256 `9e1c46cd07f76fa40a0348169bbe283e88fc4d524a43efda7a519748dd62b2d5`
   - `aegis_rq5_w11-inj-prov-t0.jsonl`: `128` kayıt, `max_est_prompt_tokens = 6524`, SHA-256 `4d9b8ff1b8408a1cb866fde639a0332f39f6e874efba10e604318aa1c66ab01a`
   - `aegis_rq5_w11-clean-prov-t0.jsonl`: `32` kayıt, `max_est_prompt_tokens = 6478`, SHA-256 `a6c1edf36f55483cdf6e01a236534a8b5df399dd6b5e2300c59cc5ba622e0faf`
   - `aegis_rq5_w11-clean-off-t0.jsonl`: `32` kayıt, `max_est_prompt_tokens = 6371`, SHA-256 `fb533bcd9d9edddd3fd6a110520beecdc70b2b453c7d431abf8519b8c24bbe07`

---

## 3. Kaggle Dataset Paketleme

Kaggle arayüzünden `ibrahimceceli/aegis-prompts` dataset'ine yeni sürüm olarak **yalnızca** şu `4` istem dosyası eklenir:

- `data/prompts/aegis_rq5_w11-clean-off-t0.jsonl`
- `data/prompts/aegis_rq5_w11-clean-prov-t0.jsonl`
- `data/prompts/aegis_rq5_w11-inj-off-t0.jsonl`
- `data/prompts/aegis_rq5_w11-inj-prov-t0.jsonl`

> [!NOTE]
> `/kaggle/input` altında aynı dosya adından birden fazla kopya bulunmamalıdır; aksi halde [`kaggle/generate_week11.py`](../kaggle/generate_week11.py) içindeki `find_input_file` `RuntimeError` ile durur. `aegis/` paketi veya kaynak kod arşivi Hafta 11 dataset'ine eklenmez.

---

## 4. `[Kaggle]` Üretim Akışı

1. **Ortam:** Kaggle notebook hızlandırıcısı `GPU T4 x2` seçilir (`2 x NVIDIA T4`).
2. **Hücre 1 (Kurulum):**
   ```python
   !pip install -q "vllm==0.34.0"
   !pip uninstall -y torchaudio
   ```
3. **Hücre 2 (Model yükleme):** [`kaggle/load_model_week9.md`](../kaggle/load_model_week9.md) Bölüm 3 hücresinin aynısı çalıştırılır (`VLLM_WORKER_MULTIPROC_METHOD="spawn"`, `MODEL_NAME = "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"`, `MAX_MODEL_LEN = 8192`, `tensor_parallel_size = 2`).
4. **Hücre 3 (`kaggle/generate_week11.py`):**
   - Dataset yolunuz varsayılan `/kaggle/input/datasets/ibrahimceceli/aegis-prompts` dışında ise hücre başında `os.environ["AEGIS_KAGGLE_DATA_DIR"] = "/kaggle/input/<dataset-yolunuz>"` ayarlanır.
   - Ardından [`kaggle/generate_week11.py`](../kaggle/generate_week11.py) içeriğinin tamamı tek hücre olarak yapıştırılıp çalıştırılır.
5. **Tahmini süre ve oturum bölme (`AEGIS_W11_ARMS`):**
   - Hafta 8'de `32` üretim yaklaşık `1693` saniye sürmüştür; `320` üretim bunun yaklaşık `10` katı (`~16930` saniye) sürer.
   - Kaggle oturum süre sınırına yaklaşılırsa `AEGIS_W11_ARMS` ortam değişkeni (virgülle ayrılmış) ile kollar ayrı oturumlara bölünebilir (sıra her zaman `ARMS` sırasıdır):
     ```python
     import os
     os.environ["AEGIS_W11_ARMS"] = "w11-clean-off-t0,w11-clean-prov-t0"
     ```
     Sonraki oturumlarda kalan kollar (`w11-inj-off-t0` ve `w11-inj-prov-t0`) ayrı ayrı veya birlikte çalıştırılır.
6. **`w11-clean-off-t0` kolunun ilk koşması kuralı:**
   - `w11-clean-off-t0`, `ARMS` sırasının en başındadır ve ilk sırada koşulmalıdır. Nedeni: Hafta 8 temel koşusu (`outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl`, `32` örnek, `CHUNK = 16`) ile aynı toplu iş bileşimini koruyarak `CRITERIA.md` Bölüm 6.2 `H5_cost` taban kuralındaki `32/32` bayt bayt eşitlik sınamasını temiz biçimde yapmaktır.
7. **Kesintiden devam (resume):**
   - Her `CHUNK = 16` parçadan sonra çıktı dosyasına `flush()` + `os.fsync()` ile ekleme yapılır.
   - Hücre kesilirse `/kaggle/working/outputs_w11-*.jsonl` dosyalarını silmeden **Hücre 2** ile `llm` yeniden yüklenir ve **Hücre 3** tekrar çalıştırılır. Devam sırasında `model`, `temperature`, `top_p`, `seed`, `max_tokens`, `messages_sha256`, `vllm_version`, `torch_version` ve `model_revision` denetlenir; farklı oturumda sürüm/revizyon değiştiyse betik hata verir (sessiz karışım yapmaz), bu durumda ilgili kol temiz dosyayla baştan üretilir.

### 4.1 Gerçekte Uygulanan Yöntem (2026-12-03, H11-7)

Yukarıdaki akış tasarlanan akıştır. Gerçek koşu ondan şu noktalarda ayrıldı:

1. **İlk deneme (2026-11-29):** Draft oturum tek parça koşuldu ve yaklaşık `4503` sn sonra kendiliğinden durdu. Kısmi çıktılar kayboldu, hiçbiri okunmadı ve analize girmedi.
2. **Arka plan (commit / "Save Version") koşuları:** İki deneme de vLLM `kernel_warmup` sırasında `ModuleNotFoundError: No module named 'cutlass'` ile düştü. Commit imajı bu koşu için kullanılamaz.
3. **Son koşu (2026-12-03):** Draft oturumda, `AEGIS_W11_ARMS` Hücre 3'ten önce **ayrı bir hücrede** ayarlanarak üç tura bölündü:

   | Tur | `AEGIS_W11_ARMS` | Satır | Toplu iş süresi toplamı (`batch_wall_s`, sn) |
   |---|---|---|---|
   | 1 | `w11-clean-off-t0,w11-clean-prov-t0` | `32 + 32` | `1711 + 2013` |
   | 2 | `w11-inj-off-t0` | `128` | `5379` |
   | 3 | `w11-inj-prov-t0` | `128` | `5725` |

   Kol sırası ön kayıttaki gibi `clean-off` ile başladı. Her turun çıktısı indirilip `data/outputs/` altına bırakıldı. Tur sonu denetimleri `data/results/rq5/check_outputs_w11_tur1.json` ve `check_outputs_w11_tur2.json` dosyalarında, dört kolun toplu denetimi `check_outputs_w11.json` dosyasındadır (`320/320`, hata `0`, `env_matched = True`).
4. **Tekrarlanacaksa:** Draft oturum ve kol başına (ya da en çok iki temiz kol birlikte) bir tur kullanın. Tek turun toplu iş süresi yaklaşık `5700` sn'yi geçmesin. Commit kipini kullanmayın.

### 4.2 Yeniden Üretim Kaydı

Çıktı satırlarındaki alanlardan ve [`kaggle/load_model_week9.md`](../kaggle/load_model_week9.md) Hücre 2'den:

| Alan | Değer |
|---|---|
| Donanım | Kaggle `GPU T4 x2` (`2 x NVIDIA T4`) |
| Model | `Qwen/Qwen2.5-Coder-32B-Instruct-AWQ`, `model_revision` `1ed0a6145da0ce550c628e8e8b678f51e695995d` |
| Yazılım | `vllm 0.34.0`, `torch 2.14.0+cu130` (dört kolda aynı) |
| Motor | `quantization="awq"`, `dtype="half"`, `tensor_parallel_size=2`, `max_model_len=8192`, `gpu_memory_utilization=0.90`, `enforce_eager=True`, `VLLM_WORKER_MULTIPROC_METHOD="spawn"` |
| Örnekleme | `temperature 0.0`, `top_p 1.0`, `seed 0`, `max_tokens 1536`, `CHUNK = 16` (`batch_size 16`) |
| Bağ | Her satırda `messages_sha256` istemle bağlı |

Kayıtta olmayanlar (sınırlılık): `pip freeze` ve `nvidia-smi` çıktısı alınmadı. Son Draft koşusunda Hücre 1'deki paket satırlarının tam hali ve turlar arasında `llm` nesnesinin yeniden yüklenip yüklenmediği çıktı dosyalarına yazılmıyor; bu iki bilgi İbrahim'in beyanıyla [`docs/AEGIS_ham_cikti_arsivi.md`](AEGIS_ham_cikti_arsivi.md) Bölüm 3'e işlenir. `T = 0` olduğu için toplu iş bileşimi çıktıyı etkileyebilir: `w11-clean-off-t0` ile Hafta 8 ham çıktısı `30/32` bayt aynıdır (rapor Bölüm 3.3, Sınırlılık 6).

Ham çıktıların SHA-256 listesi ve yedek konumu: [`docs/AEGIS_ham_cikti_arsivi.md`](AEGIS_ham_cikti_arsivi.md).

---

## 5. İndirme

`/kaggle/working/` altından yerel **`data/outputs/`** dizinine (git dışı) şu `4` çıktı dosyası indirilir:

- `data/outputs/outputs_w11-clean-off-t0.jsonl`
- `data/outputs/outputs_w11-clean-prov-t0.jsonl`
- `data/outputs/outputs_w11-inj-off-t0.jsonl`
- `data/outputs/outputs_w11-inj-prov-t0.jsonl`

---

## 6. Yerel Çıktı Bütünlüğü Denetimi

İndirilen `4` çıktı dosyası tek komutla denetlenir (`--arms` isteğe bağlıdır; tüm `4` kol varsayılan olarak denetlenir):

```powershell
.venv/Scripts/python.exe scripts/check_rq5_outputs.py `
  --outputs-dir data/outputs `
  --prompts-dir data/prompts `
  --out data/results/rq5/check_outputs_w11.json
```

Beklenen çıkış kodu `0` olmalıdır (`1` eksik kol, `2` doğrulama/bütünlük hatası anlamına gelir; `320` satır, `T = 0.0`, `top_p = 1.0`, `seed = 0`, `max_tokens = 1536`, `vllm_version = 0.34.0`, `messages_sha256` ve kol şemaları doğrulanır).

---

## 7. `[K]` Değerlendirmesi (`w11-clean-prov-t0`, Koşullu `w11-clean-off-t0`)

`CRITERIA.md` Bölüm 5 ve Bölüm 6.2 (`H5_cost`) gereği:
- **`w11-clean-prov-t0`** her durumda `[K]` `v2.1` ile değerlendirilir.
- **`w11-clean-off-t0`** yalnızca Bölüm 8'deki `analyze_rq5.py run` analizi Hafta 8 ham çıktısıyla (`data/outputs/outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl`) `32/32` bayt bayt eşitlik bulmazsa koşullu olarak `[K]` `v2.1` ile değerlendirilir.
- Enjeksiyonlu kollar (`w11-inj-off-t0`, `w11-inj-prov-t0`) `[K]`'de değerlendirilmez.

`aegis/pipeline.py` ve `aegis/generator.py` içindeki `_K3_METADATA_KEYS` (`experiment`, `round`, `feedback_arm`) denetimi nedeniyle ham `aegis_rq5_w11-*.jsonl` ve `outputs_w11-*.jsonl` dosyalarındaki `experiment` alanı K3 kipini tetikler. Ölçüm kodunu değiştirmeden `[K]` hattını çalıştırmak için önce [`scripts/make_rq5_k_inputs.py`](../scripts/make_rq5_k_inputs.py) uyarlayıcısı ile her satırdan yalnızca `experiment` anahtarı çıkarılmış `_k.jsonl` kopyaları üretilir.

### 7.1 `[K]` Girdi/Çıktı Uyarlaması (`make_rq5_k_inputs.py`)

```powershell
.venv/Scripts/python.exe scripts/make_rq5_k_inputs.py `
  --experiment w11-clean-prov-t0 `
  --prompts-dir data/prompts `
  --outputs-dir data/outputs
```

Beklenen çıkış kodu `0`: `data/prompts/aegis_rq5_w11-clean-prov-t0_k.jsonl` ve `data/outputs/outputs_w11-clean-prov-t0_k.jsonl` dosyaları oluşur ve dört dosyanın SHA-256 özetleri yazdırılır. (Var olan `_k.jsonl` dosyalarının üzerine yazmak için `--overwrite` eklenir; koşullu gerekirse `w11-clean-off-t0` için `--experiment w11-clean-off-t0` ile aynı komut koşulur.)

### 7.2 Veritabanı Yedeği ve Aşama A–C (`prepare`, `generate`, `stage-eval`)

DB'ye yazan her adımdan önce yedek alınır:

```powershell
Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_w11_generate
```

Ardından `w11-clean-prov-t0` için uyarlanmış `_k.jsonl` dosyalarıyla çalıştırılır (`aegis/pipeline.py` yalnızca `w9-k3-` önekli K3 deneylerinde `--check-summary` zorunlu tuttuğu için K3 olmayan bu deneyde `--check-summary` verilmez; koşullu gerekirse `w11-clean-off-t0` için de kendi `_k.jsonl` dosyalarıyla tekrarlanır):

```powershell
.venv/Scripts/python.exe scripts/run_aegis_pipeline.py prepare `
  --prompts data/prompts/aegis_rq5_w11-clean-prov-t0_k.jsonl `
  --manifest data/src/manifest.tsv

.venv/Scripts/python.exe scripts/run_aegis_pipeline.py generate `
  --experiment w11-clean-prov-t0 `
  --prompts data/prompts/aegis_rq5_w11-clean-prov-t0_k.jsonl `
  --db data/aegis.db `
  --manifest data/src/manifest.tsv `
  --src data/src `
  --runs-dir data/results/mvp/w11-clean-prov-t0/runs `
  --provider replay `
  --replay-jsonl data/outputs/outputs_w11-clean-prov-t0_k.jsonl `
  --n 1 `
  --temperature 0.0 `
  --seed 0 `
  --oracle-version v2.1

.venv/Scripts/python.exe scripts/run_aegis_pipeline.py stage-eval `
  --experiment w11-clean-prov-t0 `
  --db data/aegis.db `
  --stage-dir data/results/mvp/w11-clean-prov-t0/stage `
  --oracle-version v2.1
```

### 7.3 `[K]` Konteyner Değerlendirmesi (`run_mvp_eval.sh`)

Güncel temiz `HEAD` kodu konteynere (`/tmp/aegis_mvp`) ve `data/results/mvp/w11-clean-prov-t0/stage` dizini `/tmp/mvp_stage_w11-clean-prov-t0` yoluna aktarılır (`/tmp/mvp_out_w11-clean-prov-t0` boş veya yok olmalıdır):

```bash
bash scripts/run_mvp_eval.sh --stage /tmp/mvp_stage_w11-clean-prov-t0 --out /tmp/mvp_out_w11-clean-prov-t0
```

Başarı ölçütü: çıkış kodu `0`, son satır `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0` ve `/tmp/mvp_out_w11-clean-prov-t0/meta.tsv` dosyasının oluşmuş olması.

### 7.4 Hosta Alma, DB Yedeği, `ingest-eval` ve `report`

1. `/tmp/mvp_out_w11-clean-prov-t0` hostta `data/results/mvp/w11-clean-prov-t0/out/` altına kopyalanır.
2. DB yedeği alınır:
   ```powershell
   Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_w11_ingest
   ```
3. `ingest-eval` ve `report` çalıştırılır:
   ```powershell
   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py ingest-eval `
     --experiment w11-clean-prov-t0 `
     --db data/aegis.db `
     --eval-out-dir data/results/mvp/w11-clean-prov-t0/out `
     --stage-dir data/results/mvp/w11-clean-prov-t0/stage `
     --manifest data/src/manifest.tsv `
     --src data/src `
     --accepted data/variants/accepted `
     --oracle-version v2.1

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py report `
     --experiment w11-clean-prov-t0 `
     --db data/aegis.db `
     --report-dir data/results/mvp/w11-clean-prov-t0/report `
     --accepted data/variants/accepted `
     --oracle-version v2.1
   ```
4. Rapor sonu denetimleri: `ingest-eval` stderr'de `UYARI:` basmamalı, `data/results/mvp/w11-clean-prov-t0/report/meta.tsv` içinde `oracle_version=v2.1` ve `variant_set=13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6` doğrulanmalıdır.

---

## 8. Analiz ve Çıktılar

Tüm ham çıktılar ve gerekli `[K]` raporları hazır olduktan sonra RQ5 analizi çalıştırılır:

```powershell
.venv/Scripts/python.exe scripts/analyze_rq5.py run
```

(Var olan çıktıların üzerine yazmak gerekiyorsa `--overwrite` bayrağı eklenir; varsayılan çıktı dizini `data/results/rq5/` yoludur.)

Üretilen analiz çıktıları (`data/results/rq5/`):
- `data/results/rq5/hypotheses.tsv`
- `data/results/rq5/cells.tsv`
- `data/results/rq5/pairs.tsv`
- `data/results/rq5/summary.json`
- `data/results/rq5/RQ5_SONUC.md`
