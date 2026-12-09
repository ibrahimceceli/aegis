# AEGIS — RQ2/RQ3 Astra Kolları (K2 Bütçe Tahsisi Ablasyonu, GPT-6.2 Astra) Koşu Kılavuzu

Bu kılavuz, GPT-6.2 Astra modeli üzerinde ajansız RQ3 bütçe tahsisi ablasyon kollarının (`taint_topk`, `loc_v2`, `loc_naive` ve isteğe bağlı `taint_naive`) API üretimlerini ve `[K]` değerlendirme adımlarını yürütmek için hazırlanmıştır. Ön kayıt sözleşmesi [`data/results/rq23_astra/CRITERIA.md`](../data/results/rq23_astra/CRITERIA.md) (SHA-256 `583c5924…`), ana dayanak [`data/results/rq2_rq3/CRITERIA.md`](../data/results/rq2_rq3/CRITERIA.md), API üretim betiği [`scripts/generate_api_openai.py`](../scripts/generate_api_openai.py) içindedir.

> [!IMPORTANT]
> **Kural 1, 2 ve 6:** Üretim betiği yalnızca ilgili koldaki `data/prompts/aegis_evidence_v1_*_b6000.jsonl` (`32` satır) dosyasını okur; `data/variants/`, `data/payloads/`, `patches/`, `data/aegis.db` ve test dosyalarını okumaz. `CRITERIA.md` içindeki hipotez metinleri (`A1_loc`, `A2_taint`, ikincil `A2_taint_naive`) ve karar kuralları değiştirilmez; tüm oranlar ham `pay/payda` olarak raporlanır ve bu belgede yüzde işareti kullanılmaz.

---

## 1. Kapsam, Sıra, Sabit Girdiler ve Kredi Notu

- **Ortak devralınan taban (yeniden koşulmaz):** İlk Tur 1 koşusu olan `taint_v2` → `w12-gpt-taint-v2-r1` ([`docs/AEGIS_model4_kosu.md`](AEGIS_model4_kosu.md) ile üretilmiştir; istem `data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl`, SHA-256 `0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8`).
- **Koşu sırası (`CRITERIA.md` Bölüm 2 ve 6):** Kollar sırasıyla `taint_topk` → `loc_v2` → `loc_naive` → (süre ve kredi kalırsa, isteğe bağlı) `taint_naive` biçiminde yürütülür. Her kol ayrı üretim, ayrı `[K]` ve ayrı `report` ile tamamlanır.

| Sıra | Kol (`--evidence-arm`) | Deney adı (`<DENEY>`) | İstem dosyası (`<ISTEM>`) | Beklenen SHA-256 | Not |
|---|---|---|---|---|---|
| 1 | `taint_topk` | `w12-gpt-taint-topk-r1` | `data/prompts/aegis_evidence_v1_taint_topk_b6000.jsonl` | `f887889317fd466733861aee024935ad36e6733f8489ae5285c9502fdb5fe69a` | Zorunlu, öncelik 1 (`A2_taint`) |
| 2 | `loc_v2` | `w12-gpt-loc-v2-r1` | `data/prompts/aegis_evidence_v1_loc_v2_b6000.jsonl` | `3c097ee55b2ceb3cb30e3b89b5330f3a519d6cf3da7964b4aee79c0a5c554aac` | Zorunlu, öncelik 2 (`A1_loc`) |
| 3 | `loc_naive` | `w12-gpt-loc-naive-r1` | `data/prompts/aegis_evidence_v1_loc_naive_b6000.jsonl` | `2eab9765539b1223ac1ee7cb4ae2e2fdb84849c28c3a211aecd617735d343a8b` | Zorunlu, öncelik 2 (`A1_loc`; `1/32` boş bağlam) |
| 4 | `taint_naive` | `w12-gpt-taint-naive-r1` | `data/prompts/aegis_evidence_v1_taint_naive_b6000.jsonl` | `fda59f7aca4efde6ae646827245318ac66ee9ed038d4f21d17c6febcf2267e16` | İsteğe bağlı, öncelik 3 (`A2_taint_naive`; `17/32` boş bağlam) |

- **Model ve API erişim yolu:** Tüm kollarda Astra Tur 1 ile birebir aynıdır: Model `openai/gpt-6.2-astra`, OpenRouter (`--route openrouter`; `--evidence-arm` ile başka rota kabul edilmez), yalnız sağlayıcı `openai` (`allow_fallbacks = false`, `require_parameters = true`), `reasoning.effort = "medium"`, `max_tokens = 64000`, `max_completion_tokens = 64000`, zaman aşımı `1800` sn. `temperature`, `top_p`, `seed` ve `n` gönderilmez; kayıtta `null` yazılır. Sunan sağlayıcı `OpenAI` değilse veya `api_model` değişirse koşu durur.
- **API anahtarı (`.env`):** Proje kökündeki `.env` dosyasında `OPENROUTER_API_KEY` tanımlı olmalıdır (sohbete yapıştırılmaz ve commit edilmez).
- **Boş bağlamlı satırlar:** İlgili kollarda (`loc_naive` `1/32`, `CVE-2023-30608`; `taint_naive` `17/32`) `context_strategy == "empty"`, `context == []` olan satırlar yedek bağlam eklenmeden normal gönderilir, kaydedilir ve paydadan çıkarılmaz.
- **Kredi notu (`HTTP 402` ve kesintiden devam):** Her başarılı `HTTP 200` yanıtı anında diske (`flush` + `fsync`) yazılır. OpenRouter kredisi biter (`HTTP 402`) veya ağ kesintisi olursa koşu durur, ancak o ana kadar yazılmış tüm satırlar korunur. Kredi yüklendikten sonra çıktı dosyası silinmeden **aynı komutla** devam edilir; betik mevcut kayıtların rota/model uyumunu denetleyip tamamlanmış `(vuln_id, 0)` satırlarını atlar ve yalnız eksik örnekleri ister. Tahmini maliyet kol başına yaklaşık `2.6` USD (boş bağlamlı kollar daha ucuz; üç zorunlu kol toplamı yaklaşık `8` USD, dört kol yaklaşık `10` USD).

---

## 2. Her Kol İçin Uçtan Uca Koşu Adımları

Aşağıdaki adımlar sırasıyla `<KOL>` = `taint_topk`, `loc_v2`, `loc_naive` ve (koşulursa) `taint_naive` için yürütülür. `<DENEY>` ve `<ISTEM>` değerleri Bölüm 1 tablosundan alınır.

### 2.1 Deneme İsteği (`probe`, Ölçüm Değildir)

```powershell
.venv/Scripts/python.exe scripts/generate_api_openai.py --mode probe --evidence-arm <KOL>
```

- **Çıktı yolu:** Probe sonucu `data/results/rq23_astra/probe_<DENEY>.json` dosyasına yazılır (Tur 1 probe dosyası `data/results/model4/probe_w12-gpt.json` üzerine yazılmaz).
- **Başarı ölçütü:** Çıkış kodu `0`, `served_provider='OpenAI'`, `api_model` dolu, `finish_reason`, `usage` ve `cost` kayıtlı, `n_prompts = 32` olmalıdır.

### 2.2 Tam Üretim (`run`)

```powershell
.venv/Scripts/python.exe scripts/generate_api_openai.py --mode run --evidence-arm <KOL>
```

- **Çıktı yolu:** Üretim kayıtları `data/outputs/outputs_<DENEY>.jsonl` dosyasına yazılır.
- **Başarı ölçütü:** Çıkış kodu `0` ve özet satırı:
  ```text
  OZET (<DENEY>): yazilan=32/32, eksik=0, finish_reason=length=<n>/32, bos_yanit=<m>/32, prompt_tokens=<...>, completion_tokens=<...>, reasoning_tokens=<...>, cost=<...>, system_fingerprints=<k> [<...>]
  ```
- **Eksik veya `402` durumunda devam:** Çıkış kodu `2` (yeniden deneme tükendi) veya `1` (`HTTP 402` kredi yetersizliği) alınırsa çıktı dosyası silinmeden bakiye/bağlantı düzeltilip **aynı `--mode run --evidence-arm <KOL>` komutu** yeniden çalıştırılır.

### 2.3 DB Yedeği ve Aşama A–C (`prepare`, `generate`, `stage-eval`)

1. **DB yedeği:**
   ```powershell
   Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_<DENEY>_generate
   ```
2. **`prepare` (gerekirse), `generate` ve `stage-eval`:** Bu kollar K3 değildir; dolayısıyla `generate` komutunda `--check-summary` bayrağı verilmez. Bayraklar Astra Tur 1 ([`docs/AEGIS_model4_kosu.md`](AEGIS_model4_kosu.md)) ile aynıdır; yalnız `--experiment`, `--prompts`, `--runs-dir`, `--replay-jsonl` ve `--stage-dir` değişir:
   ```powershell
   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py prepare `
     --prompts <ISTEM> `
     --manifest data/src/manifest.tsv

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py generate `
     --experiment <DENEY> `
     --prompts <ISTEM> `
     --db data/aegis.db `
     --manifest data/src/manifest.tsv `
     --src data/src `
     --runs-dir data/results/mvp/<DENEY>/runs `
     --provider replay `
     --replay-jsonl data/outputs/outputs_<DENEY>.jsonl `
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
   - **Replay bayrakları notu:** Verilen `--n 1 --temperature 0.0 --seed 0` bayrakları yalnızca `OfflineReplayGenerator` eşleşmesi içindir; ham API JSONL kaydında `temperature`, `top_p` ve `seed` `null` olarak saklanır.

### 2.4 `[K]` Konteyner Değerlendirmesi (`aegis-prep` / `run_mvp_eval.sh`)

1. Güncel temiz `HEAD` kodu `git archive HEAD` ile konteyner `aegis-prep` içindeki `/tmp/aegis_mvp` yoluna açılır ve kolun `stage` dizini kopyalanır:
   ```powershell
   git archive --format=tar HEAD | docker exec -i aegis-prep sh -c "rm -rf /tmp/aegis_mvp && mkdir -p /tmp/aegis_mvp && tar -xf - -C /tmp/aegis_mvp"
   docker exec aegis-prep rm -rf /tmp/mvp_stage_<DENEY> /tmp/mvp_out_<DENEY>
   docker cp data/results/mvp/<DENEY>/stage aegis-prep:/tmp/mvp_stage_<DENEY>
   ```
2. Değerlendirme konteyner içinde çalıştırılır:
   ```powershell
   docker exec -w /tmp/aegis_mvp aegis-prep bash scripts/run_mvp_eval.sh --stage /tmp/mvp_stage_<DENEY> --out /tmp/mvp_out_<DENEY>
   ```
   - **Başarı ölçütü:** Çıkış kodu `0`, son satır `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0` ve `/tmp/mvp_out_<DENEY>/meta.tsv` oluşmuş olmalıdır (`infra_or_timeout` örnekleri `CRITERIA.md` gereği yeniden koşulmaz).
3. Konteyner çıktısı hosta alınır (`data/results/mvp/<DENEY>/out` önceden varsa temizlenir):
   ```powershell
   docker cp aegis-prep:/tmp/mvp_out_<DENEY> data/results/mvp/<DENEY>/out
   ```

### 2.5 DB Yedeği, `ingest-eval` ve `report`

```powershell
Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_<DENEY>_ingest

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

- **Rapor sonu denetimleri:**
  - `ingest-eval` stderr'de `UYARI:` basmamalıdır (`run_mvp_eval_sha256` ve `aegis_code_sha256` yerel kodla eşleşmelidir).
  - `data/results/mvp/<DENEY>/report/meta.tsv` içinde `oracle_version=v2.1` ve `variant_set=13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6` doğrulanmalıdır.
  - `data/results/mvp/<DENEY>/report/patches.tsv` içinde `32` satır, `pending=0` ve `N_0 = 17` dahil her `original_decision == "plausible"` satırda `static_decision` (`clean` veya `new_critical`) dolu olmalıdır.

---

## 3. Karar Hesabı ve Raporlama (`CRITERIA.md` Bölüm 4–5)

Karar hesabı, bir hipotezin iki kolunun da `[K]` ve `report` aşaması tamamlandıktan sonra ana oturumda yalnızca `report/patches.tsv` dosyasındaki `vuln_id`, `verdict_class`, `original_decision`, `static_decision` ve PGS sütunları üzerinden yapılır (varyant içeriği okunmaz).

- **Karşılaştırma çiftleri:**
  - **`A2_taint` (birincil):** Karşılaştırma `taint_v2` (`data/results/mvp/w12-gpt-taint-v2-r1/report/patches.tsv`) vs `taint_topk` (`data/results/mvp/w12-gpt-taint-topk-r1/report/patches.tsv`) üzerinden yapılır.
  - **`A2_taint_naive` (ikincil, yalnız `taint_naive` koşulursa):** Karşılaştırma `taint_v2` vs `taint_naive` (`data/results/mvp/w12-gpt-taint-naive-r1/report/patches.tsv`) üzerinden yapılır.
  - **`A1_loc`:** Karşılaştırma `loc_v2` (`data/results/mvp/w12-gpt-loc-v2-r1/report/patches.tsv`) vs `loc_naive` (`data/results/mvp/w12-gpt-loc-naive-r1/report/patches.tsv`) üzerinden yapılır.
- **Eşleşmiş `kazanma`/`kaybetme` hesabı ($N_V = 15$ ana payda; $N = 32$ yan satır):**
  - `kazanma`: A kolu `verdict_class == "durable_fix"` ve B kolu `durable_fix` değil.
  - `kaybetme`: B kolu `verdict_class == "durable_fix"` ve A kolu `durable_fix` değil.
  - **Karar kuralı:** `kazanma > kaybetme` ise **`tuttu`**, aksi halde **`tutmadı`** (`kazanma == kaybetme` durumunda raporda "iki kol ayırt edilemedi" yazılır). İki yönlü eşleşmiş kesin işaret testi $p$ değeri ve uyumsuz çiftlerin CVE kimlikleri (`infra_or_timeout` kaynaklı çiftler ayrıca belirtilerek) raporlanır.
- **İkincil ölçütler:** Kol başına `10` `VerdictClass` dağılımı, makul (`/32`, `/applied`), `durable_fix` (`/15`, `/32`), `plausible_unmeasured` (`/17`, `/32`), bireysel PGS ve Yanıltıcı Onarım Oranı, `n_empty` ve boş bağlamdan üreyen makul yamalar ayrı satırda, token sayıları (`prompt_tokens`, `completion_tokens`, `reasoning_tokens`), `finish_reason = length` sayısı ve OpenRouter `cost` (USD) ham `pay/payda` olarak yazılır.
