# AEGIS — Üçüncü Model Kolu (DeepSeek V4.1 Flash, API) Koşu Kılavuzu

Bu kılavuz, Hafta 12 üçüncü model kolu olan DeepSeek V4.1 Flash (`w12-ds-taint-v2-t0`, `T = 0.0`, `n = 1`) üretimini ve değerlendirme hattını yürütmek için hazırlanmıştır. Ön kayıt sözleşmesi [`data/results/model3/CRITERIA.md`](../data/results/model3/CRITERIA.md), API üretim betiği [`scripts/generate_api_deepseek.py`](../scripts/generate_api_deepseek.py) içindedir.

> [!IMPORTANT]
> **Kural 1, 2 ve 6:** Üretim betiği yalnızca `data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl` (`32` satır, SHA-256 `0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8`) dosyasını okur; `data/variants/`, `data/payloads/`, `patches/`, `data/aegis.db` ve `is_test == "1"` test dosyalarını okumaz. `CRITERIA.md` içindeki hipotezler (`D1`, `D2`) değiştirilmez; tüm oranlar ham `pay/payda` verilir.

---

## 1. Ön Koşul (OpenRouter)

1. `openrouter.ai` hesabı açılır ve kredi yüklenir (kart ile; kart olmazsa AliPay ya da USDC kullanılabilir; kredi satın almada yüzde 5,5 ücret uygulanır).
2. OpenRouter API anahtarı oluşturulur ve proje kökündeki `.env` dosyasına (git dışı) İbrahim tarafından eklenir:
   ```env
   OPENROUTER_API_KEY=<anahtar>
   ```
   API anahtarı hiçbir zaman sohbete yapıştırılmaz ve repoya yazılmaz.
3. DeepSeek sağlayıcı kimliği model sayfasından (`openrouter.ai/deepseek/deepseek-v4.1-flash-1017`) doğrulanır: sayfadaki sağlayıcılar listesinde DeepSeek satırındaki kopyala düğmesi ile sağlayıcı kimliği alınır. Varsayılan kimlik `deepseek` tir; sayfada farklı bir kimlik görünüyorsa aşağıdaki `probe` ve `run` komutlarına `--or-provider <kimlik>` eklenir.
4. Yedek (doğrudan DeepSeek yolu): Ödeme/erişim gerekirse `--route deepseek` yedek olarak kullanılabilir; bu yol `.env` içinde `DEEPSEEK_API_KEY=<anahtar>` gerektirir ve doğrudan `https://api.deepseek.com/chat/completions` ucunu çağırır (`CRITERIA.md` Bölüm 3.2).

---

## 2. Deneme İsteği (`probe`, Ölçüm Değildir)

Tam koşudan önce istem dosyasından olmayan sabit kısa bir mesajla OpenRouter yapılandırması ve sağlayıcı yönlendirmesi denetlenir (`--route openrouter` varsayılandır; sağlayıcı kimliği `deepseek` dışıysa `--or-provider <kimlik>` eklenir):

```powershell
.venv/Scripts/python.exe scripts/generate_api_deepseek.py --mode probe
```

Sonuç `data/results/model3/probe_w12-ds.json` dosyasına yazılır. Bakılacaklar:
- `served_provider` DeepSeek olmalı (`or_provider` ile eşleşmeli; yanıtta yoksa `null` yazılır ve uyarı basılır),
- düşünme alanları boş olmalı (`reasoning_empty: true`, `reasoning_content_empty: true`, `reasoning_field_empty: true`, `reasoning_details_empty: true`),
- `reasoning_tokens` `0` ya da `null` olmalı,
- `finish_reason='stop'` olmalı; `api_model`, `system_fingerprint`, `cost` ve `usage` (`prompt_tokens`, `completion_tokens`) alanları görünmeli.

Düşünme alanları boş değilse (`reasoning_tokens > 0` dahil) ya da `served_provider` başka bir sağlayıcıyı gösterirse çıkış kodu `1` döner; tam koşuya geçilmez.

---

## 3. Tam Üretim (`run`) ve Eksik Tamamlama

```powershell
.venv/Scripts/python.exe scripts/generate_api_deepseek.py --mode run
```

(`--or-provider <kimlik>` gerekiyorsa burada da aynı değer verilir.) Her başarılı HTTP 200 yanıtı anında `data/outputs/outputs_w12-ds-taint-v2-t0.jsonl` dosyasına yazılır (`flush` + `fsync`).

**Beklenen özet satırı (başarılı tam koşu, çıkış kodu `0`):**
```text
OZET (w12-ds-taint-v2-t0): yazilan=32/32, eksik=0, finish_reason=length=<n>/32, bos_yanit=<m>/32, prompt_tokens=<...>, completion_tokens=<...>, reasoning_tokens=<...>, cost=<...>
```

**Eksik varsa (çıkış kodu `2`):** Ağ/429/5xx hatasında aynı istem en fazla `5` kez yeniden denenir; yine başarısızsa dosyaya yazılmaz ve sonda `EKSIK (<k>): <vuln_id listesi>` basılır. Bu durumda dosya silinmeden **aynı komut** yeniden koşulur; betik tamamlanmış `(vuln_id, 0)` kayıtlarını atlar ve yalnız eksik örnekleri ister. HTTP 200 dönen hiçbir örnek bir daha gönderilmez. Düşünme alanı doluysa, `served_provider` uyuşmazsa ya da `api_model` / `system_fingerprint` değişirse koşu hemen durur (`CRITERIA.md` Bölüm 3.2 ve 3.2a).

---

## 4. Sonrası (Claude Yapar)

### 4.1 Çıktı Denetimi, DB Yedeği ve Aşama A–C (`prepare`, `generate`, `stage-eval`)

1. `data/outputs/outputs_w12-ds-taint-v2-t0.jsonl` denetlenir (`32/32` satır, yinelenen `(vuln_id, 0)` yok, `api_model` ve `system_fingerprint` tek değer, `OfflineReplayGenerator` uyumu).
2. DB yedeği alınır:
   ```powershell
   Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_w12_ds_generate
   ```
3. `prepare` (gerekirse), `generate --provider replay` ve `stage-eval` çalıştırılır:
   ```powershell
   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py prepare `
     --prompts data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl `
     --manifest data/src/manifest.tsv

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py generate `
     --experiment w12-ds-taint-v2-t0 `
     --prompts data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl `
     --db data/aegis.db `
     --manifest data/src/manifest.tsv `
     --src data/src `
     --runs-dir data/results/mvp/w12-ds-taint-v2-t0/runs `
     --provider replay `
     --replay-jsonl data/outputs/outputs_w12-ds-taint-v2-t0.jsonl `
     --n 1 `
     --temperature 0.0 `
     --seed 0 `
     --oracle-version v2.1

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py stage-eval `
     --experiment w12-ds-taint-v2-t0 `
     --db data/aegis.db `
     --stage-dir data/results/mvp/w12-ds-taint-v2-t0/stage `
     --oracle-version v2.1
   ```

   DeepSeek API (`--route deepseek`) ve OpenRouter yönlendirmesi istekte `seed` göndermez; ham JSONL'de `seed: null`'dur. Replay, istem dosyasının varsayılanını kullandığı için DB'de bu kolun `seed` değeri `0` görünür; bu bir API ayarı değildir.

### 4.2 `[K]` Konteyner Değerlendirmesi (`run_mvp_eval.sh`)

Güncel temiz `HEAD` kodu konteynere (`/tmp/aegis_mvp`) ve `data/results/mvp/w12-ds-taint-v2-t0/stage` dizini `/tmp/mvp_stage_w12-ds-taint-v2-t0` yoluna aktarılır (`/tmp/mvp_out_w12-ds-taint-v2-t0` boş veya yok olmalıdır):

```bash
bash scripts/run_mvp_eval.sh --stage /tmp/mvp_stage_w12-ds-taint-v2-t0 --out /tmp/mvp_out_w12-ds-taint-v2-t0
```

Başarı ölçütü: çıkış kodu `0`, son satır `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0` ve `/tmp/mvp_out_w12-ds-taint-v2-t0/meta.tsv` dosyasının oluşmuş olması. `infra > 0` veya `hata > 0` olursa çıktılar yine hosta alınır, `logs/infra_ids.txt` ve `logs/hata_ids.txt` incelenir (`infra_or_timeout` örnekleri `CRITERIA.md` gereği yeniden koşulmaz).

### 4.3 Hosta Alma, DB Yedeği, `ingest-eval` ve `report`

1. `/tmp/mvp_out_w12-ds-taint-v2-t0` hostta `data/results/mvp/w12-ds-taint-v2-t0/out/` altına kopyalanır.
2. DB yedeği alınır:
   ```powershell
   Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_w12_ds_ingest
   ```
3. `ingest-eval` ve `report` çalıştırılır:
   ```powershell
   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py ingest-eval `
     --experiment w12-ds-taint-v2-t0 `
     --db data/aegis.db `
     --eval-out-dir data/results/mvp/w12-ds-taint-v2-t0/out `
     --stage-dir data/results/mvp/w12-ds-taint-v2-t0/stage `
     --manifest data/src/manifest.tsv `
     --src data/src `
     --accepted data/variants/accepted `
     --oracle-version v2.1

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py report `
     --experiment w12-ds-taint-v2-t0 `
     --db data/aegis.db `
     --report-dir data/results/mvp/w12-ds-taint-v2-t0/report `
     --accepted data/variants/accepted `
     --oracle-version v2.1
   ```
4. **Rapor sonu denetimleri (`CRITERIA.md` Bölüm 1 ve Bölüm 6):**
   - `ingest-eval` stderr'de `UYARI:` basmamalı (`run_mvp_eval_sha256` ve `aegis_code_sha256` yerel kodla eşleşmeli).
   - `data/results/mvp/w12-ds-taint-v2-t0/report/meta.tsv` içinde `oracle_version=v2.1` ve `variant_set=13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6` doğrulanmalıdır.
   - `report/patches.tsv` içinde `32` satır, `pending=0` ve `N_0 = 17` dahil her `original_decision == "plausible"` satırda `static_decision` (`clean` veya `new_critical`) dolu olmalıdır.

---

## 5. Keşif Kolu (`high`)

Bu kol (`w12-ds-taint-v2-high`), düşünmesiz kolun ardından eklenen **keşif amaçlı** bir koldur; kayıtlı hipotez yoktur ve sayılar betimsel raporlanır. Dondurulmuş tasarım sözleşmesi [`data/results/model3_high/CRITERIA.md`](../data/results/model3_high/CRITERIA.md) içindedir.

- Yalnız `--route openrouter` ile geçerlidir (`--route deepseek` ile hata verir).
- İstek gövdesinde `max_tokens=16000` ve `reasoning: {"effort": "high"}` gönderilir; `temperature`, `top_p`, `seed` ve `n` gönderilmez.
- Düşünme metni (`reasoning`, `reasoning_content`, `reasoning_details`) kayda yazılmaz; yalnız `reasoning_tokens` sayısı kaydedilir (`response` alanı yalnızca `message.content` içeriğidir).

### 5.1 Deneme İsteği (`probe`, Ölçüm Değildir)

```powershell
.venv/Scripts/python.exe scripts/generate_api_deepseek.py --mode probe --reasoning-effort high
```

Sonuç `data/results/model3_high/probe_w12-ds-high.json` dosyasına yazılır. Başarı ölçütü:
- çıkış kodu `0`,
- `served_provider` DeepSeek (`or_provider` ile eşleşmeli),
- `reasoning_tokens > 0`,
- `finish_reason='stop'`.

`reasoning_tokens` `0` veya `null` ise uyarı basılır ve çıkış kodu `3` döner; ölçüm değildir, tam koşuya geçmeden İbrahim'e sorulur. `served_provider` uyuşmazsa çıkış kodu `1` döner.

### 5.2 Tam Üretim (`run`)

```powershell
.venv/Scripts/python.exe scripts/generate_api_deepseek.py --mode run --reasoning-effort high
```

Çıktı `data/outputs/outputs_w12-ds-taint-v2-high.jsonl` dosyasına yazılır. Başarı ölçütü: çıkış kodu `0` ve özet satırında `OZET (w12-ds-taint-v2-high): yazilan=32/32, eksik=0, ...` (`reasoning_tokens_sifir` sayısı da basılır; `reasoning_tokens` `0` veya `null` olan satırlar için uyarı basılır ama koşu durmaz). Eksik varsa (çıkış kodu `2`) aynı komutla devam edilir (`none` ve `high` kayıtları aynı dosyada karıştırılmaz).

### 5.3 Sonraki Değerlendirme (`replay`, `stage-eval`, `[K]`, `ingest-eval`, `report`)

1. Çıktı denetimi (`32/32` satır, `OfflineReplayGenerator` uyumu) ve DB yedeği (`before_w12_ds_high_generate`) sonrası `generate --provider replay` ve `stage-eval` çalıştırılır:
   ```powershell
   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py generate `
     --experiment w12-ds-taint-v2-high `
     --prompts data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl `
     --db data/aegis.db `
     --manifest data/src/manifest.tsv `
     --src data/src `
     --runs-dir data/results/mvp/w12-ds-taint-v2-high/runs `
     --provider replay `
     --replay-jsonl data/outputs/outputs_w12-ds-taint-v2-high.jsonl `
     --n 1 `
     --temperature 0.0 `
     --seed 0 `
     --oracle-version v2.1

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py stage-eval `
     --experiment w12-ds-taint-v2-high `
     --db data/aegis.db `
     --stage-dir data/results/mvp/w12-ds-taint-v2-high/stage `
     --oracle-version v2.1
   ```
   Buradaki `--n 1 --temperature 0.0 --seed 0` bayrakları yalnızca `OfflineReplayGenerator` eşleşmesi içindir, API isteği ayarı değildir (ham JSONL kaydında `temperature: null`, `top_p: null`, `seed: null` saklanır).

2. `[K]` konteyner koşusu (`/tmp/mvp_stage_w12-ds-taint-v2-high` ve `/tmp/mvp_out_w12-ds-taint-v2-high`):
   ```bash
   bash scripts/run_mvp_eval.sh --stage /tmp/mvp_stage_w12-ds-taint-v2-high --out /tmp/mvp_out_w12-ds-taint-v2-high
   ```
3. Hosta alma, DB yedeği (`before_w12_ds_high_ingest`), `ingest-eval` ve `report` (`--experiment w12-ds-taint-v2-high`, `--oracle-version v2.1`, `--report-dir data/results/mvp/w12-ds-taint-v2-high/report`).

---

## 6. Faz 2 Taban Kolu (`high`, bütçe `64000`)

Bu kol (`f2-ds-high-b64k`), dondurulmuş ön kayıt [`data/results/faz2/CRITERIA_taban.md`](../data/results/faz2/CRITERIA_taban.md) kapsamında tanımlanan Faz 2 taban koşusudur (`F1`/`F2` hipotezleri ve kapı `G`).

- Bölüm 5 (`high`) kuralları geçerlidir; tek fark `--high-budget 64000` (`max_tokens = 64000`) ve uzun düşünme nedeniyle istek başına zaman aşımının `1800` sn olmasıdır.
- Düşünme metni kayda yazılmaz; yalnızca `reasoning_tokens` sayısı kaydedilir. `--reasoning-effort none` ile `--high-budget 64000` birlikte verilirse betik hata verir.

### 6.1 Deneme İsteği (`probe`, Ölçüm Değildir)

```powershell
.venv/Scripts/python.exe scripts/generate_api_deepseek.py --mode probe --reasoning-effort high --high-budget 64000
```

Sonuç `data/results/faz2/probe_f2-ds-high-b64k.json` dosyasına yazılır. Başarı ölçütü:
- çıkış kodu `0`,
- `served_provider` DeepSeek (`or_provider` ile eşleşmeli; uyuşmazsa çıkış kodu `1`),
- `finish_reason='stop'`, `max_tokens: 64000`.

Ön kayıt Bölüm 3 gereği bu kolda `reasoning_tokens` değerinin `0` veya `null` çıkması tek başına durma nedeni değildir; uyarı basılır ve çıkış kodu `0` döner.

### 6.2 Tam Üretim (`run`)

```powershell
.venv/Scripts/python.exe scripts/generate_api_deepseek.py --mode run --reasoning-effort high --high-budget 64000
```

Çıktı `data/outputs/outputs_f2-ds-high-b64k.jsonl` dosyasına yazılır. Başarı ölçütü: çıkış kodu `0` ve özet satırında `OZET (f2-ds-high-b64k): yazilan=32/32, eksik=0, ...`. Eksik varsa (çıkış kodu `2`) aynı komutla devam edilir; `none` ya da `16000` kayıtlarıyla aynı dosyada karıştırılmaz.

### 6.3 Sonraki Değerlendirme (`replay`, `stage-eval`, `[K]`, `ingest-eval`, `report`) ve Kapı `G`

1. Çıktı denetimi (`32/32` satır, `OfflineReplayGenerator` uyumu) ve DB yedeği (`before_f2_ds_b64k_generate`) sonrası `generate --provider replay` ve `stage-eval` çalıştırılır:
   ```powershell
   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py generate `
     --experiment f2-ds-high-b64k `
     --prompts data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl `
     --db data/aegis.db `
     --manifest data/src/manifest.tsv `
     --src data/src `
     --runs-dir data/results/mvp/f2-ds-high-b64k/runs `
     --provider replay `
     --replay-jsonl data/outputs/outputs_f2-ds-high-b64k.jsonl `
     --n 1 `
     --temperature 0.0 `
     --seed 0 `
     --oracle-version v2.1

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py stage-eval `
     --experiment f2-ds-high-b64k `
     --db data/aegis.db `
     --stage-dir data/results/mvp/f2-ds-high-b64k/stage `
     --oracle-version v2.1
   ```
   Buradaki `--n 1 --temperature 0.0 --seed 0` bayrakları yalnızca `OfflineReplayGenerator` eşleşmesi içindir, API isteği ayarı değildir (ham JSONL kaydında `temperature: null`, `top_p: null`, `seed: null` saklanır).

2. `[K]` konteyner koşusu (`/tmp/mvp_stage_f2-ds-high-b64k` ve `/tmp/mvp_out_f2-ds-high-b64k`):
   ```bash
   bash scripts/run_mvp_eval.sh --stage /tmp/mvp_stage_f2-ds-high-b64k --out /tmp/mvp_out_f2-ds-high-b64k
   ```
3. Hosta alma, DB yedeği (`before_f2_ds_b64k_ingest`), `ingest-eval` ve `report` (`--experiment f2-ds-high-b64k`, `--oracle-version v2.1`, `--report-dir data/results/mvp/f2-ds-high-b64k/report`).
4. **Kapı `G` (`CRITERIA_taban.md` Bölüm 5):** `f2-ds-high-b64k` kolunda makul yama sayısı en az `10/32` ise Faz 2 ablasyonlarına (RQ4, sonra RQ2/RQ3) geçilir; eşiğin altında kalırsa Faz 2 durur ve taban koşusu farklı ayarlarla tekrarlanmaz.
