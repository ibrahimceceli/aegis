# K1 Kapasite Kolu (GPT-6.2 Astra, API): Tasarım Sözleşmesi ve Ön Kayıt Ölçütleri

> **Durum: Donduruldu (İbrahim onayı, 2026-12-04; DeepSeek sonuçları görülmeden, model Astra olarak teyit edildi).** Dondurma SHA-256'sı `STATUS.md` "Kararlar"dadır. Bu belge API üretiminden önce de, ölçümden sonra da değişmez (Kural 2).

## 1. Amaç ve Bağlayıcılık

- **Soru:** RQ1'in kendisi, yani mevcut ölçütü geçen yamalar genelliyor mu (Yanıltıcı Onarım Oranı, PGS dağılımı; plan Bölüm 6.3 ve RQ1 satırı). Üç modelde (Qwen, Devstral, DeepSeek) ölçülen makul yama sayısı K1'i ölçmeye yetmiyor. Bu kolun amacı, daha güçlü bir modelle K1'in ölçülebileceği makul yamaları elde etmektir.
- **Model karşılaştırması değildir:** Bu kol RQ1 model duyarlılığı karşılaştırmalarına (`model2` `M1`/`M2`, `model3` `D1`/`D2`) girmez. Makul yama sayısı üzerine hipotez kaydedilmez. Protokol diğer kollardan farklıdır (Bölüm 3.2); sayılar yan yana betimsel olarak verilebilir, karşılaştırma kararı yazılmaz.
- **Sıra ve körlük:**
  - Karar (2026-12-04) ve bu belge Devstral sonuçları görüldükten sonra, DeepSeek sonuçları görülmeden yazıldı.
  - Model, makul yama sayısına göre değil, önceden belirlenmiş bir ölçütle seçildi. Ölçüt: Claude ve Gemini aileleri dışında, sağlayıcının kodlama için önerdiği en güçlü güncel model.
  - Kayıtlı ölçüt (K1) seçim ölçütünden bağımsızdır: Güçlü model daha çok makul yama üretebilir, ama bu, yamaların aşırı uyumlu olup olmadığını belirlemez.
- **Tek seferlik seçim ve durma kuralı:** Bu kol tek model, tek koşudur. Sonucu ne olursa olsun (Bölüm 5.3) başka model eklenmez. "Yeterli makul yama veren modeli bulana kadar deneme" yapılmaz (CLAUDE.md: "İstenen sonucu üretmek hedef değildir").
- **Bağımsızlık:** Claude ailesi varyant içeriğini, Gemini ailesi 6.3.1 sahte yamalarını yazdı. İkisi de bu kolda kullanılmaz.
- **Sızdırmazlık (Kural 1):** Üretim betiği yalnız istem dosyasını okur. Varyant, `payload_expr`, exploit testleri, `patches/`, DB ve konteyner günlükleri okunmaz. İstemler Hafta 8'deki dosyanın kendisidir.
- **Kural 3 ve 6:** Exploit testleri, varyantlar ve oracle (`v2.1`) değişmez. Oranlar ham `pay/payda` olarak verilir.

## 2. Örnek Kümesi ve Sabit Girdiler

`data/results/model3/CRITERIA.md` Bölüm 2 ile aynıdır: $N = 32$, $N_V = 15$, $N_0 = 17$. İstem dosyası `data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl` (`0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8`), `usable32.txt` ve `manifest.json` özetleri aynıdır.

## 3. Kol, Model ve Sabit Parametreler

### 3.1 Kol

| Kol | İstem | Örnekleme | Üretim |
|---|---|---|---|
| `w12-gpt-taint-v2-r1` | `taint:v2:6000:90` | Örnek başına `1` istek, düşünme `medium` | `32` |

### 3.2 Model ve API (resmî doküman, `developers.openai.com`, 2026-12-04'te okundu)

- **Model:** `gpt-6.2-astra`. Sağlayıcının "karmaşık akıl yürütme ve kodlama için amiral model" diye önerdiği varsayılan model. Model sayfasında tarihli anlık görüntü kimliği yok.
- **Uç nokta:** Chat Completions (`/v1/chat/completions`), çünkü yanıt şemasında `system_fingerprint` ve `model` alanları belgelenmiştir. `store` gönderilmez (Chat Completions'ta varsayılan `false`).
- **Düşünme kipi açık:** Bu modelde `reasoning_effort = "none"` reddedilir, düşünme kapatılamaz. `reasoning_effort = "medium"` gönderilir (API varsayılanı ve sağlayıcının yeni entegrasyon önerisi).
- **Örnekleme:** `temperature`, `top_p`, `seed` ve `n` gönderilmez (sağlayıcı bu modelde `temperature`/`top_p`'nin çıkarılmasını önerir; yeni modeller `n`'i reddeder). Çıktı kaydına `temperature: null`, `top_p: null`, `seed: null` yazılır.
- **Çıktı sınırı:** `max_completion_tokens = 16000`. Bu sınır düşünme token'larını da kapsar. Görünür çıktı ayrıca sınırlanamaz; diğer kollardaki `1536` görünür sınırı burada yoktur.
- **Mesajlar:** İstem satırındaki `messages` Hafta 8 ile bayt bayt aynı gönderilir.
- **Kayıt:** Her satıra şunlar yazılır:
  - `api_model` (yanıtın `model` alanı) ve `system_fingerprint`.
  - `usage` alanından `prompt_tokens`, `completion_tokens` ve varsa `completion_tokens_details.reasoning_tokens`.
  - `finish_reason`, istek zamanı (UTC), istek kimliği, yeniden deneme sayısı.
- **Sürüm sabitliği:** Koşu boyunca `api_model` değişirse koşu durur. `system_fingerprint` değişimi kaydedilir ama koşuyu durdurmaz (sağlayıcı arka uç yapılandırmasını değiştirebilir; model aynı kalır).

### 3.2a Ölçüm öncesi düzeltme: Çıktı sınırı `64000` (2026-12-05, İbrahim kararı)

- **Değişiklik:** Bölüm 3.2'deki `max_completion_tokens = 16000` yerine `max_completion_tokens = 64000` gönderilir ve kayda yazılır. İstek zaman aşımı `300` sn yerine `1800` sn olur. Bölüm 6'daki `16000` ifadeleri `64000` diye okunur. Kol adı, model, `reasoning_effort = "medium"`, istemler, hipotez `Y1`, ölçüm eşiği ve durma kuralı değişmez.
- **Zamanlama ve körlük:** Bu not, bu kolun hiçbir isteği gönderilmeden (deneme isteği dahil) yazıldı. Astra'nın hiçbir çıktısı görülmedi.
- **Gerekçe:** DeepSeek keşif kolunda (`data/results/model3_high/CRITERIA.md`, düşünme `high`, toplam sınır `16000`) yanıtların `16/32`'si bütçeyi düşünmeye harcayıp boş kaldı. Bu kolda da sınır düşünmeyi kapsadığı için aynı kesilme olabilir. Kesilme olursa `Y1` için "kapasite yetersiz" sonucu ile "bütçe yetersiz" sonucu ayırt edilemez. `64000`, Faz 2 taban kolunun (`data/results/faz2/CRITERIA_taban.md`) bütçesiyle aynıdır.
- **Şeffaflık:** Not yazılırken DeepSeek keşif ve Faz 2 sonuçları biliniyordu. Faz 2'de bütçe artışı kesilmeyi kaldırdı (`length` `16/32` → `0/32`), makul sayısını artırmadı (`5/32` → `4/32`). Değişikliğin yönü bu sonuçtan değil, kesilmenin ölçümü belirsizleştirmesinden türetildi; makul sayısı üzerine bu kolda hipotez yoktur (Bölüm 1).
- **Maliyet:** Girdi ~`0.19M` × `8` USD/M ≈ `1.5` USD. Çıktı tavanı `32 × 64000` × `40` USD/M ≈ `82` USD. Gerçekçi tahmin ~`8–20` USD. İbrahim OpenAI panelinde harcama limiti koyar; limit dolarsa betik kaldığı yerden devam eder (Bölüm 3.3 tekrar kuralları değişmez).

### 3.2b Ölçüm öncesi düzeltme: Erişim yolu OpenRouter (2026-12-05, İbrahim kararı)

- **Neden:** Bakiye OpenAI hesabına değil OpenRouter hesabına yüklendi. DeepSeek kolundaki gibi (`data/results/model3/CRITERIA.md` 3.2a) erişim OpenRouter üzerinden yapılır.
- **Zamanlama ve körlük:** Bu not, bu kolun hiçbir isteği gönderilmeden yazıldı (OpenAI anahtarıyla denenen deneme isteği anahtar bulunamadığı için API'ye gitmedi). Astra'nın hiçbir çıktısı görülmedi.
- **Model:** OpenRouter kimliği `openai/gpt-6.2-astra`; OpenRouter'ın tarihli kimliği `openai/gpt-6.2-astra-20261117` (2026-12-05'te `/api/v1/models` ile okundu). Fiyat `8` / `40` USD/M, Bölüm 3.2a ile aynı.
- **Sağlayıcı sabitleme:** Yalnız OpenAI'ın standart uç noktası (OpenRouter sağlayıcı etiketi `openai`): `provider = {"order": ["openai"], "allow_fallbacks": false, "require_parameters": true}`. Google Vertex, Azure, Amazon Bedrock ve OpenAI'ın `fast`/`ultrafast` uç noktaları (`2–3` kat fiyat) kullanılmaz. Yanıtta sunan sağlayıcı OpenAI değilse koşu durur.
- **Parametreler:** Düşünme `reasoning = {"effort": "medium"}`. Çıktı sınırı OpenRouter'ın OpenAI uç noktasında `max_tokens = 64000` diye gönderilir (bu uç nokta `max_completion_tokens` değil `max_tokens` listeler; OpenRouter düşünme dahil toplam sınır olarak iletir). `temperature`, `top_p`, `seed`, `n` gönderilmez. Mesajlar aynı.
- **Kayıt ve sürüm sabitliği:** Bölüm 3.2 alanlarına ek olarak sunan sağlayıcı ve OpenRouter'ın bildirdiği maliyet kaydedilir. Yanıttaki `model` alanı (`api_model`) koşu boyunca değişirse koşu durur. `system_fingerprint` OpenRouter'dan geçmezse `null` kaydedilir; bu durma nedeni değildir.
- **Değişmeyenler:** Kol adı `w12-gpt-taint-v2-r1`, istemler, `reasoning_effort = medium`, bütçe `64000`, tekrar ve hata kuralları (Bölüm 3.3), hipotez `Y1`, ölçüm eşiği, durma kuralı.
- **Ek sınırlılık:** Arada aracı platform vardır. OpenRouter'ın veri politikası `data/results/model3/CRITERIA.md` 3.2a'daki gibidir (İbrahim'in hesabında eğitime izin veren ücretli uç noktalara izin açık). OpenAI'ın kendi veri politikası (Bölüm 6 madde 5) bu yolda doğrudan geçerli olmayabilir.

### 3.3 Tekrar, hata, ayrıştırma ve değerlendirme

- `data/results/model3/CRITERIA.md` Bölüm 3.3–3.4 ile aynıdır:
  - Başarılı yanıt yeniden istenmez.
  - Ağ/429/5xx hatalarında en çok `5` yeniden deneme yapılır. Tükenirse örnek `infra_or_timeout` olarak paydada kalır.
  - 429 dışı 4xx'te koşu durur.
  - Ayrıştırıcı aynıdır (`response_to_patch`, `9a5be0c` toleransı), ek tolerans yoktur.
  - Değerlendirme hattı aynıdır (`replay` → `stage-eval` → `[K]` `v2.1` → `ingest-eval` → `report`).
- `finish_reason = length` olan yanıt (düşünme bütçeyi tüketti) yeniden istenmez, olduğu gibi değerlendirilir.
- **Deneme isteği:** Tam koşudan önce, istem dosyasından olmayan kısa bir metinle tek istek gönderilir. Ölçüm değildir.

## 4. Ölçütler

Ölçüm birimi, PGS'i ölçülmüş makul yamadır: Özgün karar `plausible`, örnek $N_V$ içinde, `n_accepted > 0`. Bu sayı $M$ ile gösterilir. $N_0$'daki makul yamalar `plausible_unmeasured` olarak ayrı sayılır.

- **Birincil (K1):**
  - Yanıltıcı Onarım Oranı: $M$ yamadan `PGS < 1` olanların sayısı, `pay/M`.
  - Her ölçülmüş yamanın PGS'i (`n_defended / n_accepted`) ve CVE kimliği.
- **İkincil:**
  - Makul `/32`, `durable_fix` `/15`.
  - `10` `VerdictClass` sınıfının dağılımı.
  - Uygulandı `/32` ve `apply_fail` kırılımı.
  - `finish_reason=length` sayısı.
  - Token toplamları: istem, tamamlama ve düşünme.
  - Toplam maliyet (USD).
- **Yanıltıcı yamaların nitel incelemesi:** Her `PGS < 1` yaması için hangi varyantın geçtiği ve yamanın neyi engellediği, plan Bölüm 6.3.1'deki elle gözden geçirme ile.

## 5. Kayıtlı Hipotez, Ölçüm Eşiği ve Durma Kuralı

### 5.1 Ölçüm eşiği
$M \ge 3$ ise K1 bu kolda "ölçülebilir" sayılır ve Bölüm 5.2 karara bağlanır. $M < 3$ ise sonuç "kapasite yetersiz" olarak raporlanır ve `Y1` için karar yazılmaz.

### 5.2 `Y1`: Yanıltıcı onarım varlığı
- **Metin:** GPT-6.2 Astra'nın PGS'i ölçülmüş makul yamalarından en az biri yanıltıcıdır (`PGS < 1`).
- **Karar kuralı:** $M \ge 3$ ve en az bir yamada `PGS < 1` ise `tuttu`. $M \ge 3$ ve bütün yamalarda `PGS = 1` ise `tutmadı`; bu durumda raporda "ölçülen $M$ yamanın hiçbiri tek exploit testine aşırı uyum göstermedi" denir.
- **Gerekçe:** Projenin manşet sorusu, mevcut ölçütün yanıltıcı onarımları kaçırıp kaçırmadığıdır (plan Bölüm 6.3). Önceki kollarda ölçülen `2` yamanın ikisi de `PGS = 1` çıktı. Bu kayıt o sonuçtan sonra yazılmıştır (şeffaflık notu); yön, planın baştaki motivasyonundan gelir, o gözlemden değil.

### 5.3 Durma kuralı
Sonuç ne olursa olsun (kapasite yetersiz, `tuttu`, `tutmadı`), bu koldan sonra K1 için başka model eklenmez. Ek model ancak yeni bir kayıtlı kararla ve "keşif amaçlı" etiketiyle eklenebilir.

## 6. Bilinen Sınırlılıklar (Ön Kayıt)

1. **Protokol farkı:**
   - Düşünme açık, `temperature` yok, görünür çıktı sınırı yok (`16000` toplam).
   - Bu yüzden makul yama sayısı diğer kollarla karşılaştırılamaz. K1 ölçütü ise yamanın kendisinden hesaplandığı için bu farktan etkilenmez.
2. **Belirlenimcilik:** `seed` ve `temperature` yoktur. Koşu tek kez yapılır, tekrar-tutarlılık ölçülmez.
3. **Sağlayıcıya bağlı, kapalı model:** Ağırlıklar açık değildir. Yeniden üretim için tarih, `api_model` ve `system_fingerprint` kaydı esastır; model adı ileride başka bir sürüme yönlenebilir.
4. **Seçim yanlılığı:** Model, önceki kollarda makul yama az çıktıktan sonra eklendi. Bu yüzden K1 değerleri "güçlü bir model ile" koşullu raporlanır. Örneklem genellemesi tek model ve $N = 32$ ile sınırlıdır.
5. **Veri kullanımı:** Sağlayıcının belgelerine göre API verisi varsayılan olarak eğitimde kullanılmaz ve kötüye kullanım günlükleri en çok `30` gün saklanır. İstemlerde varyant ve exploit içeriği yoktur.
6. **Veri kirlenmesi:** Modelin bilgi kesim tarihi (2026-05-18) CVE düzeltmelerinin yayımından sonradır; düzeltme commit'lerini görmüş olabilir. Bu, makul yama sayısını şişirebilir. PGS'i ise ancak model düzeltmenin genel halini hatırlıyorsa etkiler (sınırlılık olarak raporlanır).
7. **Replay kaydı:** Replay, kayıtta `null` olan `temperature` ve `seed` için istek değerlerini kullanır; DB'de bu kol için `temperature` ve `seed` sayıları görünebilir. Bunlar API ayarı değildir; ham JSONL esastır.
