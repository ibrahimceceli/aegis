# AEGIS — K1 Kapasite Kolu (GPT-6.2 Astra, API) Koşu Kılavuzu

Bu kılavuz, Hafta 12 K1 kapasite kolu olan GPT-6.2 Astra (`w12-gpt-taint-v2-r1`, `reasoning_effort = medium`, `max_completion_tokens = 64000`, istek zaman aşımı `1800` sn, `n = 1`) üretimini ve değerlendirme hattını yürütmek için hazırlanmıştır. Ön kayıt sözleşmesi [`data/results/model4/CRITERIA.md`](../data/results/model4/CRITERIA.md) (Bölüm 3.2 ve ölçüm öncesi düzeltmeler Bölüm 3.2a, 3.2b), API üretim betiği [`scripts/generate_api_openai.py`](../scripts/generate_api_openai.py) içindedir. Varsayılan erişim yolu `--route openrouter` olarak ayarlıdır (ön kayıt 3.2b).

> [!IMPORTANT]
> **Kural 1, 2 ve 6:** Üretim betiği yalnızca `data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl` (`32` satır, SHA-256 `0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8`) dosyasını okur; `data/variants/`, `data/payloads/`, `patches/`, `data/aegis.db` ve `is_test == "1"` test dosyalarını okumaz. `CRITERIA.md` içindeki ön kayıtlı ölçütler, `M >= 3` ölçüm eşiği ve `Y1` hipotezi (Bölüm 5) değiştirilmez; tüm oranlar ham `pay/payda` verilir.

---

## 1. OpenRouter erişim yolu (ön kayıt 3.2b)

1. **Anahtar (`.env`):** Proje kökündeki `.env` dosyasına (git dışı) İbrahim tarafından eklenir:
   ```env
   OPENROUTER_API_KEY=<anahtar>
   ```
   API anahtarı hiçbir zaman sohbete yapıştırılmaz ve repoya yazılmaz. (Doğrudan OpenAI API yedeği `--route openai` için `OPENAI_API_KEY=<anahtar>` kullanılır.)
2. **Sağlayıcı sabitleme ve istek sözleşmesi:** Varsayılan `--route openrouter` yolunda `https://openrouter.ai/api/v1/chat/completions` ucuna `X-OpenRouter-Metadata: enabled` başlığı ile tam olarak şu alanlar gönderilir: `model = "openai/gpt-6.2-astra"`, `reasoning = {"effort": "medium"}`, `max_tokens = 64000`, `provider = {"order": ["openai"], "allow_fallbacks": false, "require_parameters": true}`. `temperature`, `top_p`, `seed`, `n`, `max_completion_tokens`, `reasoning_effort`, `store` ve `stream` gönderilmez. Google Vertex, Azure, Amazon Bedrock ve OpenAI `fast`/`ultrafast` uç noktaları devre dışıdır. Yanıtta sunan sağlayıcı `OpenAI` değilse koşu ve probe `OpenAIError` ile durur.
3. **Varsayılan komutlar (`--mode probe` ve `--mode run`):**
   ```powershell
   .venv/Scripts/python.exe scripts/generate_api_openai.py --mode probe
   .venv/Scripts/python.exe scripts/generate_api_openai.py --mode run
   ```
   (Doğrudan OpenAI ucuna geçmek gerekirse her iki komuta `--route openai` eklenir; aynı çıktı dosyasında farklı `--route` kayıtları karıştırılamaz.)
4. **Başarı tarifi:**
   - **Probe (`data/results/model4/probe_w12-gpt.json`):** Çıkış kodu `0`, `served_provider='OpenAI'`, `api_model` dolu, `finish_reason` (`stop` beklenir), `usage` (`prompt_tokens`, `completion_tokens`, varsa `reasoning_tokens`) ve `cost` kaydedilmiş olmalıdır. `system_fingerprint` OpenRouter'dan dönmezse `null` yazılır; bu durma nedeni değildir.
   - **Tam koşu (`data/outputs/outputs_w12-gpt-taint-v2-r1.jsonl`):** Çıkış kodu `0`, özet satırında `yazilan=32/32, eksik=0` ve toplam `cost=<...>`. Kayıtta `route: "openrouter"`, `provider: "openrouter-openai"`, `served_provider: "OpenAI"`, `cost`, `max_tokens: 64000` ve `max_completion_tokens: 64000` yer alır; düşünme metni (`reasoning`, `reasoning_details`) kaydedilmez.
5. **Parça parça koşu ve bakiye notu:** OpenRouter hesabında bakiye azalması/harcama limiti veya ağ kesintisi olursa o ana kadar HTTP 200 dönen her kayıt anında diske (`flush` + `fsync`) yazılmış olarak korunur. Bakiye eklendikten sonra dosya silinmeden **aynı komutla** devam edilir; betik tamamlanmış `(vuln_id, 0)` kayıtlarını atlar ve yalnız eksikleri ister. Gerçekçi maliyet tahmini ~`8–20` USD, tavan (`32 × 64000` çıktı) ~`82` USD, girdi ~`1.5` USD'dir.

---

## 2. Deneme İsteği (`probe`, Ölçüm Değildir)

Tam koşudan önce istem dosyasından olmayan sabit kısa bir mesajla API yapılandırması denetlenir (varsayılan `--route openrouter`; doğrudan OpenAI için `--route openai` eklenir):

```powershell
.venv/Scripts/python.exe scripts/generate_api_openai.py --mode probe
```

Sonuç `data/results/model4/probe_w12-gpt.json` dosyasına yazılır. Başarılı çıkış kodu `0`'dır; bakılacaklar:
- `openrouter` yolunda `served_provider='OpenAI'` olmalı (`OpenAI` dışında bir sağlayıcıysa `OpenAIError` ile durur),
- `api_model` dolu olmalı (`system_fingerprint` varsa kaydedilir, yoksa `null` olur),
- `finish_reason` (`stop` beklenir), `cost` ve `usage` (`prompt_tokens`, `completion_tokens`) dolu olmalı,
- varsa `reasoning_tokens` (`usage.completion_tokens_details.reasoning_tokens`) kaydedilmiş olmalı (bu modelde düşünme metni gizlidir/kaydedilmez; `reasoning_content` denetimi yoktur).

---

## 3. Tam Üretim (`run`) ve Eksik Tamamlama

```powershell
.venv/Scripts/python.exe scripts/generate_api_openai.py --mode run
```

Her başarılı HTTP 200 yanıtı anında `data/outputs/outputs_w12-gpt-taint-v2-r1.jsonl` dosyasına yazılır (`flush` + `fsync`).

**Beklenen özet satırı (başarılı tam koşu, çıkış kodu `0`, varsayılan `openrouter` yolu):**
```text
OZET (w12-gpt-taint-v2-r1): yazilan=32/32, eksik=0, finish_reason=length=<n>/32, bos_yanit=<m>/32, prompt_tokens=<...>, completion_tokens=<...>, reasoning_tokens=<...>, cost=<...>, system_fingerprints=<k> [<...>]
```

**Eksik varsa (çıkış kodu `2`):** Ağ/429/5xx hatasında aynı istem en fazla `5` kez yeniden denenir; yine başarısızsa dosyaya yazılmaz ve sonda `EKSIK (<k>): <vuln_id listesi>` basılır. Bu durumda dosya silinmeden **aynı komut** yeniden koşulur; betik tamamlanmış `(vuln_id, 0)` kayıtlarını atlar ve yalnız eksik örnekleri ister. HTTP 200 dönen hiçbir örnek bir daha gönderilmez.

**Diğer davranış kuralları (`CRITERIA.md` Bölüm 3.2, 3.2a, 3.2b ve 3.3):**
- İstek zaman aşımı `1800` sn'dir (ön kayıt Bölüm 3.2a); `max_completion_tokens = 64000` değeri veya seçilen `--route` ile uyumsuz önceki kayıtlar devam sırasında reddedilir.
- 429 dışı 4xx hatasında (ör. yetersiz bakiye) koşu hemen durur (çıkış kodu `1`); önceden yazılmış satırlar korunur.
- `api_model` değişirse veya `openrouter` yolunda `served_provider` `OpenAI` değilse koşu hemen durur; `system_fingerprint` değişimi veya `null` olması durdurmaz, her satıra kaydedilir ve koşu sonunda özet satırında basılır.
- `finish_reason=length` olan veya boş `content` dönen yanıtlar normal kayıt olarak yazılır ve yeniden istenmez.

---

## 4. Sonrası (Claude Yapar)

### 4.1 Çıktı Denetimi, DB Yedeği ve Aşama A–C (`prepare`, `generate`, `stage-eval`)

1. `data/outputs/outputs_w12-gpt-taint-v2-r1.jsonl` denetlenir (`32/32` satır, yinelenen `(vuln_id, 0)` yok, `api_model` tek değer, `OfflineReplayGenerator` ile `strict_match=True` uyumu).
2. DB yedeği alınır:
   ```powershell
   Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_w12_gpt_generate
   ```
3. `prepare` (gerekirse), `generate --provider replay` ve `stage-eval` çalıştırılır:
   ```powershell
   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py prepare `
     --prompts data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl `
     --manifest data/src/manifest.tsv

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py generate `
     --experiment w12-gpt-taint-v2-r1 `
     --prompts data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl `
     --db data/aegis.db `
     --manifest data/src/manifest.tsv `
     --src data/src `
     --runs-dir data/results/mvp/w12-gpt-taint-v2-r1/runs `
     --provider replay `
     --replay-jsonl data/outputs/outputs_w12-gpt-taint-v2-r1.jsonl `
     --n 1 `
     --temperature 0.0 `
     --seed 0 `
     --oracle-version v2.1

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py stage-eval `
     --experiment w12-gpt-taint-v2-r1 `
     --db data/aegis.db `
     --stage-dir data/results/mvp/w12-gpt-taint-v2-r1/stage `
     --oracle-version v2.1
   ```

   **Replay ve kayıt alanı notu:** OpenAI API isteğinde `temperature`, `top_p`, `seed` ve `max_tokens` gönderilmez; ham JSONL kaydında `temperature: null`, `top_p: null`, `seed: null`, `max_completion_tokens: 64000` ve istem satırındaki bütçe olan `max_new_tokens` yazılır. `aegis/generator.py` içindeki `OfflineReplayGenerator` (`_REPLAY_KNOWN_KEYS`), K3 dışı kollarda `max_tokens` alanını aramaz (bu yüzden kayda `max_tokens` yazılması gerekmez) ve `temperature`/`seed` alanları `null` olduğunda istek nesnesindeki değeri kullanır. Yukarıdaki `--temperature 0.0 --seed 0` bayrakları yalnızca replay eşleşmesi içindir, API ayarı değildir; DB'de `temperature = 0.0` ve `seed = 0` görünse bile gerçek API kaydı ham JSONL'dir (`CRITERIA.md` Bölüm 6.7).

### 4.2 `[K]` Konteyner Değerlendirmesi (`run_mvp_eval.sh`)

Güncel temiz `HEAD` kodu konteynere (`/tmp/aegis_mvp`) ve `data/results/mvp/w12-gpt-taint-v2-r1/stage` dizini `/tmp/mvp_stage_w12-gpt-taint-v2-r1` yoluna aktarılır (`/tmp/mvp_out_w12-gpt-taint-v2-r1` boş veya yok olmalıdır):

```bash
bash scripts/run_mvp_eval.sh --stage /tmp/mvp_stage_w12-gpt-taint-v2-r1 --out /tmp/mvp_out_w12-gpt-taint-v2-r1
```

Başarı ölçütü: çıkış kodu `0`, son satır `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0` ve `/tmp/mvp_out_w12-gpt-taint-v2-r1/meta.tsv` dosyasının oluşmuş olması. `infra > 0` veya `hata > 0` olursa çıktılar yine hosta alınır, `logs/infra_ids.txt` ve `logs/hata_ids.txt` incelenir (`infra_or_timeout` örnekleri `CRITERIA.md` gereği yeniden koşulmaz).

### 4.3 Hosta Alma, DB Yedeği, `ingest-eval` ve `report`

1. `/tmp/mvp_out_w12-gpt-taint-v2-r1` hostta `data/results/mvp/w12-gpt-taint-v2-r1/out/` altına kopyalanır.
2. DB yedeği alınır:
   ```powershell
   Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_w12_gpt_ingest
   ```
3. `ingest-eval` ve `report` çalıştırılır:
   ```powershell
   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py ingest-eval `
     --experiment w12-gpt-taint-v2-r1 `
     --db data/aegis.db `
     --eval-out-dir data/results/mvp/w12-gpt-taint-v2-r1/out `
     --stage-dir data/results/mvp/w12-gpt-taint-v2-r1/stage `
     --manifest data/src/manifest.tsv `
     --src data/src `
     --accepted data/variants/accepted `
     --oracle-version v2.1

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py report `
     --experiment w12-gpt-taint-v2-r1 `
     --db data/aegis.db `
     --report-dir data/results/mvp/w12-gpt-taint-v2-r1/report `
     --accepted data/variants/accepted `
     --oracle-version v2.1
   ```
4. **Rapor sonu denetimleri (`CRITERIA.md` Bölüm 1, 4, 5 ve 6):**
   - `ingest-eval` stderr'de `UYARI:` basmamalı (`run_mvp_eval_sha256` ve `aegis_code_sha256` yerel kodla eşleşmeli).
   - `data/results/mvp/w12-gpt-taint-v2-r1/report/meta.tsv` içinde `oracle_version=v2.1` ve `variant_set=13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6` doğrulanmalıdır.
   - `report/patches.tsv` içinde `32` satır, `pending=0` ve `N_0 = 17` dahil her `original_decision == "plausible"` satırda `static_decision` (`clean` veya `new_critical`) dolu olmalıdır.
   - **Ölçüm eşiği ve durma kuralı (`CRITERIA.md` Bölüm 5):** `N_V = 15` içinde özgün karar `plausible` ve `n_accepted > 0` olan yama sayısı `M` sayılır. `M >= 3` ise K1 ölçülebilir sayılır ve `Y1` (`PGS < 1` olan yama varlığı) karara bağlanır; `M < 3` ise sonuç "kapasite yetersiz" olarak raporlanır ve `Y1` için karar yazılmaz. Sonuç ne olursa olsun bu koldan sonra K1 için başka model eklenmez (Bölüm 5.3).
