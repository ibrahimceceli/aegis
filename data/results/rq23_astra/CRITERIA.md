# RQ3 Astra Kolları (K2 — Bütçe Tahsisi Ablasyonu, GPT-6.2 Astra): Ön Kayıt

> **Durum: Donduruldu (İbrahim onayı, 2026-12-09; taslak Claude).** SHA-256 STATUS.md "Kararlar"a yazılır. Dondurma anında yeni kollar için hiçbir istek gönderilmemişti.

## 1. Bağlayıcılık, Dayanak ve Şeffaflık

- **Dayanak:** STATUS.md "Kararlar" 2026-12-05 (Astra ablasyon planı, madde 2): Süre kalırsa ajansız RQ2/RQ3 kolları, hazır istem dosyalarıyla `2`–`3` kol. Faz 1 hipotez metinleri aynen kullanılır, ölçümden önce dondurulur.
- **Ana belge:** Hafta 10 ön kaydı `data/results/rq2_rq3/CRITERIA.md` (bundan sonra "H10"; SHA-256 `528e4409c7399105f1322adeebd5005d85ab26b3d61ce660d85d6e31a3b5ab63`). Bu belge yalnız H10'dan **farklı** olan noktaları yazar. Burada anılmayan kurallar (örnek kümesi, $N_V$/$N_0$, Semgrep kapısı, boş bağlam kuralı H10 3.3, eşleşmiş kesin işaret testi, `infra_or_timeout` muhasebesi, raporlama dili) H10'daki metniyle aynen geçerlidir.
- **Kapsam:** Yalnız ajansız RQ3 hipotezleri `A1_loc` ve `A2_taint` (ikincil satır `A2_taint_naive` dahil). `A3_pareto` (A1 keşif ajanı) ve RQ5 bu belgenin dışındadır; gelecek çalışma (Kararlar 2026-12-05 madde 3).
- **Değişmezlik (Kural 2) ve raporlama (Kural 6):** H10 Bölüm 1 ile aynı. Hipotez metinleri ve karar kuralları ölçümden sonra değiştirilmez; oranlar `pay/payda` ham sayısıyla yazılır, yüzde kullanılmaz.
- **Şeffaflık notu:** Model Astra olarak, Astra tabanı (`w12-gpt-taint-v2-r1`, makul `10/32`, `durable_fix` `7/15`) ve RQ4 Astra sonucu (`R1` tutmadı, `R2` tuttu) görüldükten sonra seçildi. Kapı `G` (`≥ 10/32`) DeepSeek Faz 2 için yazılmıştı, Astra için değil; aynı eşik burada sonradan uygulanıyor. `A2_taint`'in `taint_v2` kolu (Astra Tur 1) önceden gözlenmiştir; `A2_taint` ve `A2_taint_naive` kararlarının yalnız öteki kolu yenidir (H10'daki devralım notuyla aynı durum). `A1_loc`'un iki kolu da yenidir.

## 2. Kollar ve Sabit Girdiler

Örnek kümesi H10 Bölüm 2 ile aynı ($N = 32$, $N_V = 15$, $N_0 = 17$; `variant_set` `13b4e5d2…`, oracle `v2.1`). İstem dosyaları Hafta 7–10'da Qwen için üretilmiş dosyaların aynısıdır (yeniden derlenmez).

| Kol | Deney adı | İstem dosyası | SHA-256 | Durum |
|---|---|---|---|---|
| `taint_v2` | `w12-gpt-taint-v2-r1` | `data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl` | `0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8` | Devralınır (Astra Tur 1, yeniden koşulmaz) |
| `taint_topk` | `w12-gpt-taint-topk-r1` | `data/prompts/aegis_evidence_v1_taint_topk_b6000.jsonl` | `f887889317fd466733861aee024935ad36e6733f8489ae5285c9502fdb5fe69a` | Yeni (öncelik 1) |
| `loc_v2` | `w12-gpt-loc-v2-r1` | `data/prompts/aegis_evidence_v1_loc_v2_b6000.jsonl` | `3c097ee55b2ceb3cb30e3b89b5330f3a519d6cf3da7964b4aee79c0a5c554aac` | Yeni (öncelik 2) |
| `loc_naive` | `w12-gpt-loc-naive-r1` | `data/prompts/aegis_evidence_v1_loc_naive_b6000.jsonl` | `2eab9765539b1223ac1ee7cb4ae2e2fdb84849c28c3a211aecd617735d343a8b` | Yeni (öncelik 2) |
| `taint_naive` | `w12-gpt-taint-naive-r1` | `data/prompts/aegis_evidence_v1_taint_naive_b6000.jsonl` | `fda59f7aca4efde6ae646827245318ac66ee9ed038d4f21d17c6febcf2267e16` | Yeni, isteğe bağlı (öncelik 3) |

- Devralınan `taint_v2` kolunun girdileri: `data/results/mvp/w12-gpt-taint-v2-r1/report/patches.tsv` `d23115a4bef0324464d15a23a4336a2ad0e7216cdf7615d922e2e2f31b676ba4`, `out/meta.tsv` `3d46fb181a3672deb8c2cdb941465ccb8508c6b7f39d47e4786fa0ea4f09def1`, çıktı `data/outputs/outputs_w12-gpt-taint-v2-r1.jsonl` `8455e4a9fd309d63bfdaf6095464c54f5bcd29151e73104bc6614c07c4c6f8d6`.
- Boş bağlamlı örnekler (H10 3.3): `loc_naive` `1/32` (`CVE-2023-30608`), `taint_naive` `17/32`. Paydadan çıkarılmaz; istem yalnız zafiyet üst bilgisiyle gönderilir, yedek bağlam eklenmez.

## 3. Model, Erişim ve Bütçe

- Bütün yeni kollarda Astra Tur 1 ile aynı: `openai/gpt-6.2-astra`, OpenRouter, yalnız sağlayıcı `openai` (`allow_fallbacks = false`, `require_parameters = true`), `reasoning.effort = "medium"`, `max_tokens = 64000`, zaman aşımı `1800` sn; `temperature`, `top_p`, `seed` gönderilmez (`data/results/model4/CRITERIA.md` 3.2, 3.2a, 3.2b). Sunan sağlayıcı `OpenAI` değilse ya da yanıttaki model adı değişirse koşu durur.
- İstem bütçesi istem dosyalarında sabittir (H10 3.2: `B = 6000`, istem `<= 6656` Qwen tokenı).
- Yeniden deneme: Ağ hatası, `429` ve `5xx` dışında istek tekrarlanmaz. `finish_reason = length` yanıt olduğu gibi değerlendirilir. Bir kol parça parça gönderilebilir (kredi); devam yalnız eksik örnekleri gönderir.
- Değerlendirme hattı Astra Tur 1 ile aynı: replay (`strict_match`), `stage-eval`, `[K]` `run_mvp_eval.sh`, `ingest-eval`, `report`.

## 4. Kayıtlı Hipotezler

Karar kuralları, eşleşmiş kesin işaret testi, "iki kol ayırt edilemedi" dili ve `infra_or_timeout` muhasebesi H10 Bölüm 5 ile aynıdır. Metinler H10'dan aynen alınmıştır; yalnız parantez içindeki üretim parametresi kalıbı (`T = 0.0, n = 1, seed = 0`) bu kolların protokolüyle (Bölüm 3: Astra, `reasoning.effort = "medium"`, `max_tokens = 64000`, örnekleme parametresi gönderilmez) değiştirilmiştir. Karşılaştırmanın yapısı, eşik ve payda değişmez.

### `A1_loc` — RQ3 Lokalizasyon Sabitken Bütçe Eniyilemesi vs Naif Kesme
- **Kollar:** `loc_v2` (`w12-gpt-loc-v2-r1`) vs `loc_naive` (`w12-gpt-loc-naive-r1`).
- **Metin:** `B = 6000` bütçesi, aynı `loc` tohumları ve Bölüm 3 üretim protokolü ile `oracle_version = v2.1` altında `loc_v2` kolunun dayanıklı onarım sayısı $C_{\text{loc\_v2}}$, `loc_naive` kolunun dayanıklı onarım sayısı $C_{\text{loc\_naive}}$'den büyüktür (ana karar paydası $N_V = 15$; yan satır $N = 32$).
- **Karar kuralı:** Eşleşmiş $N_V = 15$ örnekte `kazanma > kaybetme` ise **`tuttu`**, aksi halde **`tutmadı`** (eşitlikte "iki kol ayırt edilemedi").

### `A2_taint` — RQ3 Taint Kolunda Bütçe Eniyilemesi vs Seçici Tabanları
- **Kollar:** `taint_v2` (`w12-gpt-taint-v2-r1`) vs `taint_topk` (`w12-gpt-taint-topk-r1`, **birincil**). `taint_naive` (`w12-gpt-taint-naive-r1`) koşulursa `taint_v2` vs `taint_naive` **ikincil alt satır `A2_taint_naive`** olarak aynı kuralla raporlanır; ana `A2_taint` kararını değiştirmez.
- **Metin:** `B = 6000` bütçesi ve Bölüm 3 üretim protokolü ile `oracle_version = v2.1` altında `taint_v2` kolunun dayanıklı onarım sayısı $C_{\text{taint\_v2}}$, `taint_topk` kolunun dayanıklı onarım sayısı $C_{\text{taint\_topk}}$'dan büyüktür (ana karar paydası $N_V = 15$; yan satır $N = 32$).
- **Karar kuralı:** Eşleşmiş $N_V = 15$ örnekte `kazanma > kaybetme` ise **`tuttu`**, aksi halde **`tutmadı`** (eşitlikte "iki kol ayırt edilemedi").

## 5. İkincil Ölçütler

H10 Bölüm 6'nın ajansız kollara uyan kısmı aynen geçerlidir: Kol başına sınıf dağılımı, makul (`/32`, `/applied`), `durable_fix` (`/15`, `/32`), `plausible_unmeasured` (`/17`, `/32`), bireysel PGS ve Yanıltıcı Onarım Oranı (yama ve örnek düzeyi), boş bağlam sayıları (`n_empty`), boş bağlamdan üreyen makul yamalar ayrı satırda, istem/tamamlama/düşünme tokenları, `finish_reason = length` sayısı. Ek olarak kol başına OpenRouter maliyeti (`cost`, USD). Qwen kollarıyla (H10 sonuçları) yan yana tablo verilir; protokol farkı nedeniyle model karşılaştırma kararı yazılmaz.

## 6. Sıra, Takvim ve Durma

- **Sıra:** `taint_topk` → `loc_v2` → `loc_naive` → (süre ve kredi kalırsa) `taint_naive`. Her kol ayrı üretim ve ayrı `[K]`.
- **Tahmini maliyet:** Kol başına yaklaşık `2.6` USD (Astra Tur 1: `2.62` USD); boş bağlamlı örnekler daha ucuz. Üç zorunlu kol yaklaşık `8` USD, `taint_naive` ile yaklaşık `10` USD.
- **Takvim:** Bitiş 2026-12-14. Bir hipotezin karar yazılabilmesi için iki kolunun da `[K]` ve `report` aşaması bitmiş olmalıdır. Bitmeyen hipotez için karar yazılmaz ("koşu tamamlanmadı"); biten kolların sayıları betimsel verilir. `taint_naive` koşulmazsa `A2_taint_naive` raporlanmaz.

## 7. Sınırlılıklar (H10 sınırlılıklarına ek)

1. **Örnekleme gürültüsü:** `temperature` ve `seed` gönderilmez, tekrar koşusu yoktur. Kollar arası fark, bağlam seçiminin yanında örnekleme gürültüsünü de içerir.
2. **İstem bütçesi Qwen'e göre:** İstemler Qwen bağlamı (`6656`) için derlendi; Astra'nın geniş bağlamında farklı bütçeler farklı sonuç verebilir. Bütçe karşılaştırılabilirlik için bilinçli olarak sabit tutuldu.
3. **Tavan etkisi:** `taint_v2` kolunda `durable_fix` `7/15`; yüksek taban, `A2_taint` için uyumsuz çift sayısını sınırlar.
4. **Seçim yanlılığı ve veri kirlenmesi:** `data/results/model4/CRITERIA.md` Bölüm 6 geçerlidir. Şeffaflık notu Bölüm 1'dedir.
5. **Sürüm kaydı:** OpenRouter tarihli kimliği yanıtta dönmez, `system_fingerprint` gelmez; sürüm model adı ve istek tarihiyle kayıtlıdır.

## 8. Gerekli Kod Uyarlaması (hipotez dışı, dondurmadan sonra Gemini ajanı)

- `scripts/generate_api_openai.py`: `--evidence-arm {taint_topk,loc_v2,loc_naive,taint_naive}` seçeneği; istem dosyası, beklenen SHA-256, satır sayısı (`32`) ve deney adı Bölüm 2 tablosundan sabit eşlemeyle. Varsayılan (seçenek yoksa) Tur 1 davranışı aynen; K3 kipi aynen. Rota, gövde, kayıt alanları Tur 1 ile aynı.
- Kural 1: Betik varyant, `payload_expr` ya da rapor varyant sütunlarını okumaz.
- Karar hesabı ana oturumda `report/patches.tsv` üzerinden yapılır (yalnız `vuln_id`, `verdict_class`, `original_decision`, `static_decision` ve PGS sütunları; varyant içeriği okunmaz).
