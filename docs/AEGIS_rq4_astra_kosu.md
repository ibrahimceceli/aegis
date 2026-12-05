# AEGIS — RQ4 Astra Kolu (K3 — GPT-6.2 Astra) Koşu Kılavuzu

Bu kılavuz, GPT-6.2 Astra modeli üzerinde `K = 3` turlu tipli geri bildirim döngüsünün (`typed` ve `untyped`) gerçek Tur 2 ve Tur 3 API üretimlerini ve `[K]` değerlendirme adımlarını yürütmek için hazırlanmıştır. Ön kayıt sözleşmesi ve hipotezler [`data/results/rq4_astra/CRITERIA.md`](../data/results/rq4_astra/CRITERIA.md) (SHA-256 `5bc42cf8…`), temel API üretim betiği [`scripts/generate_api_openai.py`](../scripts/generate_api_openai.py) içindedir.

> [!IMPORTANT]
> **Kural 1 (Sızdırmazlık) ve Kural 2 (Dondurulmuş Ölçüt):** Üretim betiği (`scripts/generate_api_openai.py`) yalnızca `data/prompts/k3_astra/` altındaki `.prompts.jsonl` dosyasını okur; `data/variants/`, `data/payloads/`, `patches/`, `data/aegis.db` ve test dosyalarını okumaz. `data/results/rq4_astra/CRITERIA.md` içindeki hipotezler (`R1`, `R2`) ve karar kuralları değiştirilmez; tüm oranlar ham `pay/payda` olarak raporlanır.

---

## 1. Kapsam, Ortak Tur 1 ve Değişmezler

- **Ortak Tur 1 (yeniden koşulmaz):** `w12-gpt-taint-v2-r1` (`32` örnek, `oracle_version = v2.1`). Tur 1 sonunda `7/32` örnek `durable_fix` (`7/15`), `3/32` örnek `plausible_unmeasured` (`3/17`), `0/32` `infra_or_timeout` ile tamamlanmıştır; kalan **`22/32`** aktif örnek (`19` `official_exploit_failed`, `3` `functional_regression`; $N_V$ içinde `8`, $N_0$ içinde `14`) Tur 2'ye devreder.
- **Deney adları (`4` yeni DB deneyi):**
  - `typed` kolu: `w12-k3-typed-gpt-r2` (Tur 2), `w12-k3-typed-gpt-r3` (Tur 3).
  - `untyped` kolu: `w12-k3-untyped-gpt-r2` (Tur 2), `w12-k3-untyped-gpt-r3` (Tur 3).
- **Model ve API değişmezleri (tüm turlarda sabit):**
  - **Model ve rota:** `openai/gpt-6.2-astra`, OpenRouter (`--route openrouter`), yalnızca `openai` sağlayıcı uç noktası (`allow_fallbacks = false`, `require_parameters = true`). `Azure`, `Google`, `Amazon Bedrock` veya `fast`/`ultrafast` uç noktaları reddedilir; sunan sağlayıcı `OpenAI` değilse veya `api_model` değişirse koşu durur.
  - **Parametreler:** `reasoning.effort = "medium"`, `max_tokens = 64000`, `max_completion_tokens = 64000`, istek zaman aşımı `1800` sn. `temperature`, `top_p`, `seed` ve `n` API isteğinde gönderilmez; çıktı kaydında `null` yazılır. Düşünme metni kaydedilmez.
  - **Simetri:** Aynı turun `typed` ve `untyped` istekleri aynı gün, aynı betik ve aynı ayarla gönderilir; iki kol da tamamlanmadan `[K]` değerlendirmesine geçilmez.
  - **Oracle ve derleme:** `oracle_version = v2.1` (`--oracle-version v2.1` zorunlu), `--python-version` verilmez (`None` korunur).
- **Tahmini maliyet ve bakiye notu:**
  - **Tahmini maliyet:** Tur 1 istek başına ortalama yaklaşık `0.08` USD tutmuştur. Tur 2 toplam `44` istek (`22 × 2` kol), Tur 3 en çok `44` istektir. Toplam tahmini maliyet `5`–`8` USD aralığındadır.
  - **Parça parça koşu ve bakiye:** Her başarılı HTTP `200` yanıtı anında diske (`flush` + `fsync`) yazılır. OpenRouter bakiyesi biterse (veya ağ kesintisi olursa) mevcut çıktı dosyası silinmeden bakiye eklendikten sonra **aynı komutla devam** edilir; betik tamamlanmış `(vuln_id, 0)` kayıtlarını doğrulayıp atlar ve yalnızca eksik örnekleri gönderir.

---

## 2. Ön Koşullar ve Her DB Yazımından Önce Yedek

1. **API anahtarı (`.env`):** Proje kökündeki `.env` dosyasında `OPENROUTER_API_KEY` tanımlı olmalıdır (anahtar sohbete yapıştırılmaz ve commit edilmez).
2. **Çalışma ağacı ve ön doğrulayıcı:** Hem Tur 2'den hem Tur 3'ten önce aşağıdaki komut çalıştırılır (çıkış kodu `0` olmadan tura başlanmaz):
   ```powershell
   .venv/Scripts/python.exe scripts/check_rq4_inputs.py --profile astra --check-git
   ```
3. **`[K]` konteyneri (`aegis-prep`):** `$VUL4PY_ROOT/dataset/functional_exclusions/CVE-2025-58438.txt` dosyası ve güncel temiz `HEAD` kodu hazır olmalıdır.
4. **DB yedek kuralı:** Veritabanına (`data/aegis.db`) yazan her `generate` ve `ingest-eval` adımından hemen önce tarihli yedek alınır:
   ```powershell
   Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_<etiket>
   ```
5. **Tur 2 çıktılarını koruma:** `data/outputs/outputs_w12-k3-typed-gpt-r2.jsonl` ve `data/outputs/outputs_w12-k3-untyped-gpt-r2.jsonl` dosyaları Tur 3 bitene kadar değiştirilmeden saklanır; Tur 3 `build-round` ve `check-outputs` adımları bu dosyaları SHA-256 ile bağlar.

---

## 3. Tur 2 Çalıştırma Akışı (`r2`)

### 3.1 Yerelde Tur 2 İstem Paketlerini Oluşturma (`build-round`)

```powershell
.venv/Scripts/python.exe scripts/run_repair_loop.py build-round `
  --profile astra `
  --round 2 `
  --static-dir data/results/mvp/w12-gpt-taint-v2-r1/out/static `
  --out-dir data/prompts/k3_astra
```

- **Üretilen dosyalar (`data/prompts/k3_astra/`):** `w12-k3-typed-gpt-r2.prompts.jsonl`, `w12-k3-typed-gpt-r2.round_meta.tsv`, `w12-k3-untyped-gpt-r2.prompts.jsonl` ve `w12-k3-untyped-gpt-r2.round_meta.tsv`.
- **Başarı ölçütü:** Çıkış kodu `0`; iki kolda da aktif örnek sayısı `22/32` ve `max_est <= 6656` olmalıdır.

### 3.2 Tur 2 API Üretimi (`generate_api_openai.py`)

İki kol aynı gün sırayla çalıştırılır:

```powershell
.venv/Scripts/python.exe scripts/generate_api_openai.py --mode run --k3-round 2 --k3-arm typed
.venv/Scripts/python.exe scripts/generate_api_openai.py --mode run --k3-round 2 --k3-arm untyped
```

- **Varsayılan yollar:** İstemleri `data/prompts/k3_astra/w12-k3-<kol>-gpt-r2.prompts.jsonl` dosyasından okur ve çıktıları `data/outputs/outputs_w12-k3-<kol>-gpt-r2.jsonl` dosyasına yazar.
- **Kesintiden devam ve bakiye:** Bakiye yetersizliği veya ağ hatası nedeniyle koşu durursa dosya silinmeden **aynı komutla devam** edilir; betik `experiment`, `round`, `feedback_arm`, `prompt_sha256` ve `route` alanlarını doğrulayıp yalnızca eksik `vuln_id` örneklerini ister.
- **Başarı ölçütü:** Her iki kolda da çıkış kodu `0` ve özet satırında `yazilan=22/22, eksik=0` görünmelidir.

### 3.3 Yerelde Tur 2 Çıktı Bütünlüğü Denetimi (`check-outputs`)

```powershell
.venv/Scripts/python.exe scripts/run_repair_loop.py check-outputs `
  --profile astra `
  --round 2 `
  --prompts-dir data/prompts/k3_astra `
  --outputs-dir data/outputs `
  --out data/results/rq4_astra/check_r2.json
```

- **Not:** Mevcut `data/results/rq4_astra/check_r2.json` dosyasının üzerine yalnızca o turun sonraki adımları (`generate`, `build-round`) henüz koşulmadıysa `--overwrite` ile yazılır; aksi hâlde durulur ve ana oturuma bildirilir.

### 3.4 Yerelde Aşama A–C (`prepare`, `generate`, `stage-eval`)

Önce DB yedeği alınır:

```powershell
Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_astra_r2_generate
```

Ardından her iki kol için sırayla (`<DENEY>` = `w12-k3-typed-gpt-r2`, sonra `w12-k3-untyped-gpt-r2`) çalıştırılır:

```powershell
.venv/Scripts/python.exe scripts/run_aegis_pipeline.py prepare `
  --prompts data/prompts/k3_astra/<DENEY>.prompts.jsonl `
  --manifest data/src/manifest.tsv

.venv/Scripts/python.exe scripts/run_aegis_pipeline.py generate `
  --experiment <DENEY> `
  --prompts data/prompts/k3_astra/<DENEY>.prompts.jsonl `
  --db data/aegis.db `
  --manifest data/src/manifest.tsv `
  --src data/src `
  --runs-dir data/results/mvp/<DENEY>/runs `
  --provider replay `
  --replay-jsonl data/outputs/outputs_<DENEY>.jsonl `
  --check-summary data/results/rq4_astra/check_r2.json `
  --n 1 `
  --temperature 0.0 `
  --seed 0 `
  --oracle-version v2.1

.venv/Scripts/python.exe scripts/run_aegis_pipeline.py stage-eval `
  --experiment <DENEY> `
  --db data/aegis.db `
  --stage-dir data/results/mvp/<DENEY>/stage `
  --oracle-version v2.1
```

> [!NOTE]
> **Replay bayrakları notu:** `--n 1`, `--temperature 0.0` ve `--seed 0` bayrakları yalnızca `OfflineReplayGenerator` ile istem satırlarını eşleştirmek içindir. API isteğinde `temperature` ve `seed` gönderilmemiştir; ham JSONL kaydında bu alanlar `null` olarak saklanır.

### 3.5 `[K]` Konteyner Değerlendirmesi (`run_mvp_eval.sh`)

Her iki deney için temiz, commit'li `HEAD` kodu `/tmp/aegis_mvp` içine ve `data/results/mvp/<DENEY>/stage` dizini `/tmp/mvp_stage_<DENEY>` yoluna kopyalanır (`/tmp/mvp_out_<DENEY>` boş veya yok olmalıdır):

```bash
bash scripts/run_mvp_eval.sh --stage /tmp/mvp_stage_<DENEY> --out /tmp/mvp_out_<DENEY>
```

- **Başarı ölçütü:** Çıkış kodu `0`, son satır `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0` ve `/tmp/mvp_out_<DENEY>/meta.tsv` oluşmuş olmalıdır. `infra > 0` veya `hata > 0` olursa çıktılar yine hosta alınır, `logs/infra_ids.txt` ve `logs/hata_ids.txt` incelenir (`infra_or_timeout` yeniden koşulmaz).

### 3.6 Hosta Alma, `ingest-eval` ve `report` (Aşama D–E)

1. `/tmp/mvp_out_<DENEY>` dizini hostta `data/results/mvp/<DENEY>/out/` altına kopyalanır.
2. DB yedeği alınır:
   ```powershell
   Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_astra_r2_ingest
   ```
3. Her iki kol için sırayla (`<DENEY>` = `w12-k3-typed-gpt-r2`, sonra `w12-k3-untyped-gpt-r2`) çalıştırılır:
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
4. **Tur 2 sonu doğrulaması:** `ingest-eval` stderr'e `UYARI:` basmamalı; `report/meta.tsv` içinde `oracle_version=v2.1` ve `variant_set` değeri Tur 1 ile (`13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6`) aynı olmalıdır. `report/patches.tsv` içinde `22` satır, `pending=0` ve tüm `plausible` satırlarda `static_decision` dolu olmalıdır. İzlenen Tur 2 dosyaları Tur 3 öncesi commit edilir.

---

## 4. Tur 3 Çalıştırma Akışı (`r3`)

### 4.1 Ön Doğrulama ve Tur 3 İstem Paketleri (`build-round`)

Tur 2 sonu commit'inden sonra ön doğrulayıcı yeniden çalıştırılır:

```powershell
.venv/Scripts/python.exe scripts/check_rq4_inputs.py --profile astra --check-git
```

Ardından Tur 2 raporları, çıktı JSONL dosyaları, `check_r2.json` özeti ve statik dizinleri `kol=yol` biçiminde verilerek Tur 3 paketleri oluşturulur:

```powershell
.venv/Scripts/python.exe scripts/run_repair_loop.py build-round `
  --profile astra `
  --round 3 `
  --report2 typed=data/results/mvp/w12-k3-typed-gpt-r2/report/patches.tsv `
  --report2 untyped=data/results/mvp/w12-k3-untyped-gpt-r2/report/patches.tsv `
  --prev-outputs typed=data/outputs/outputs_w12-k3-typed-gpt-r2.jsonl `
  --prev-outputs untyped=data/outputs/outputs_w12-k3-untyped-gpt-r2.jsonl `
  --prev-summary data/results/rq4_astra/check_r2.json `
  --static-dir typed=data/results/mvp/w12-k3-typed-gpt-r2/out/static `
  --static-dir untyped=data/results/mvp/w12-k3-untyped-gpt-r2/out/static `
  --out-dir data/prompts/k3_astra
```

- **Boş tur kolu notu:** Tur 2 sonunda bir kolda aktif hata kalmadıysa `data/prompts/k3_astra/w12-k3-<kol>-gpt-r3.skipped_empty_round.json` yazılır. O kol için sonraki adımlarda API üretimi, `prepare`/`generate`/`stage-eval`, `[K]`, `ingest-eval` ve `report` çalıştırılmaz.

### 4.2 Tur 3 API Üretimi (`generate_api_openai.py`)

Yalnızca `.prompts.jsonl` dosyası oluşan aktif kollar için çalıştırılır:

```powershell
.venv/Scripts/python.exe scripts/generate_api_openai.py --mode run --k3-round 3 --k3-arm typed
.venv/Scripts/python.exe scripts/generate_api_openai.py --mode run --k3-round 3 --k3-arm untyped
```

- **Bakiye veya kesinti:** Aynı komutla devam edilir; tamamlanmış kayıtlar atlanır ve yalnızca eksik `vuln_id` örnekleri gönderilir.

### 4.3 Tur 3 Çıktı Denetimi (`check-outputs`)

```powershell
.venv/Scripts/python.exe scripts/run_repair_loop.py check-outputs `
  --profile astra `
  --round 3 `
  --prompts-dir data/prompts/k3_astra `
  --outputs-dir data/outputs `
  --report2 typed=data/results/mvp/w12-k3-typed-gpt-r2/report/patches.tsv `
  --report2 untyped=data/results/mvp/w12-k3-untyped-gpt-r2/report/patches.tsv `
  --prev-summary data/results/rq4_astra/check_r2.json `
  --out data/results/rq4_astra/check_r3.json
```

### 4.4 Tur 3 Aşama A–E ve `[K]`

Aktif her `<DENEY>` (`w12-k3-typed-gpt-r3` ve/veya `w12-k3-untyped-gpt-r3`) için DB yedeği alındıktan sonra Tur 2 ile aynı `prepare` → `generate` (`--check-summary data/results/rq4_astra/check_r3.json`) → `stage-eval` → `[K]` `run_mvp_eval.sh` → DB yedeği → `ingest-eval` → `report` adımları yürütülür:

```powershell
Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_astra_r3_generate

.venv/Scripts/python.exe scripts/run_aegis_pipeline.py prepare `
  --prompts data/prompts/k3_astra/<DENEY>.prompts.jsonl `
  --manifest data/src/manifest.tsv

.venv/Scripts/python.exe scripts/run_aegis_pipeline.py generate `
  --experiment <DENEY> `
  --prompts data/prompts/k3_astra/<DENEY>.prompts.jsonl `
  --db data/aegis.db `
  --manifest data/src/manifest.tsv `
  --src data/src `
  --runs-dir data/results/mvp/<DENEY>/runs `
  --provider replay `
  --replay-jsonl data/outputs/outputs_<DENEY>.jsonl `
  --check-summary data/results/rq4_astra/check_r3.json `
  --n 1 `
  --temperature 0.0 `
  --seed 0 `
  --oracle-version v2.1

.venv/Scripts/python.exe scripts/run_aegis_pipeline.py stage-eval `
  --experiment <DENEY> `
  --db data/aegis.db `
  --stage-dir data/results/mvp/<DENEY>/stage `
  --oracle-version v2.1
```

Konteynerde `bash scripts/run_mvp_eval.sh --stage /tmp/mvp_stage_<DENEY> --out /tmp/mvp_out_<DENEY>` tamamlanıp çıktılar `data/results/mvp/<DENEY>/out/` altına alındıktan sonra:

```powershell
Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_astra_r3_ingest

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

---

## 5. Yörünge Birleştirme (`trajectory`)

Tur 2 ve Tur 3 raporları tamamlandıktan sonra iki kol için yörünge birleştirilir (bir kolda Tur 3 boş geçtiyse o kolun komutundan `--round3` çıkarılır):

```powershell
.venv/Scripts/python.exe scripts/run_repair_loop.py trajectory `
  --profile astra `
  --arm typed `
  --round1 data/results/mvp/w12-gpt-taint-v2-r1/report/patches.tsv `
  --round2 data/results/mvp/w12-k3-typed-gpt-r2/report/patches.tsv `
  --round3 data/results/mvp/w12-k3-typed-gpt-r3/report/patches.tsv `
  --out-dir data/results/rq4_astra

.venv/Scripts/python.exe scripts/run_repair_loop.py trajectory `
  --profile astra `
  --arm untyped `
  --round1 data/results/mvp/w12-gpt-taint-v2-r1/report/patches.tsv `
  --round2 data/results/mvp/w12-k3-untyped-gpt-r2/report/patches.tsv `
  --round3 data/results/mvp/w12-k3-untyped-gpt-r3/report/patches.tsv `
  --out-dir data/results/rq4_astra
```

- **Üretilen dosyalar (`data/results/rq4_astra/`):** `trajectory_typed.tsv`, `trajectory_typed.json`, `trajectory_untyped.tsv`, `trajectory_untyped.json`.
- **Başarı ölçütü:** Her iki kolda `OK trajectory <arm>: n=32 ...` çıktısı ve izlenen tüm Tur 3 + yörünge dosyalarının commit edilmesi.
