# Üçüncü Model Kolu (DeepSeek V4.1 Flash, API): Tasarım Sözleşmesi ve Ön Kayıt Ölçütleri

> **Durum: Donduruldu (İbrahim onayı, 2026-12-04; Devstral `[K]` sonuçları görülmeden; 2026-12-04'te ölçüm öncesi erişim yolu düzeltmesi, Bölüm 3.2a).** Dondurma SHA-256'sı `STATUS.md` "Kararlar"dadır. Bu belge API üretiminden önce de, ölçümden sonra da değişmez (Kural 2).

## 1. Amaç ve Bağlayıcılık

- **Soru:** `data/results/model2/CRITERIA.md` ile aynı: AEGIS ölçümünün (makul yama, dayanıklı onarım, PGS, Yanıltıcı Onarım Oranı) yama üretici modele duyarlılığı. Bu kol üçüncü bir model noktası ekler. Qwen ve Devstral sonuçlarının yerine geçmez, onlarla toplanmaz; ayrı satırda raporlanır.
- **Sıra ve körlük:** Model ve bu belge, Devstral kolunun `[K]` sonuçları görülmeden seçildi ve yazıldı (`STATUS.md` 2026-12-04). Qwen sonuçları önceden bilinmektedir (şeffaflık notu, Bölüm 5).
- **Model seçimi:** Ölçütler bağımsızlık, protokol uyumu ve açık ağırlıktır. Bağımsızlık gerekçesi: Claude ailesi bu projede varyant içeriğini, Gemini ailesi 6.3.1 sahte yamalarını yazdı. Model, sonuç görülmeden seçildi; başka bir modelle değiştirilmez, birden çok model koşulup iyisi seçilmez.
- **Sızdırmazlık (Kural 1):** Üretim betiği yalnız istem dosyasını okur. `data/variants/`, `payload_expr`, `is_test == "1"` test dosyaları, `patches/`, `data/aegis.db` ve konteyner günlüklerini okumaz. İstemler Hafta 8'deki dosyanın kendisidir; yeniden derlenmez.
- **Kural 3:** Exploit testleri, varyantlar ve oracle değişmez (`oracle_version = v2.1`).
- **Kural 6:** Bütün oranlar ham `pay/payda` olarak verilir. Yüzde ve önyükleme kullanılmaz.

## 2. Örnek Kümesi ve Sabit Girdiler

- $N = 32$ (`data/scan/usable32.txt`), $N_V = 15$, $N_0 = 17$. `durable_fix` yalnız $N_V$ içinde oluşabilir.
- Sabit girdiler ve SHA-256 özetleri `data/results/model2/CRITERIA.md` Bölüm 2 ile aynıdır:
  - İstem dosyası `data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl` (`32` satır): `0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8`
  - `data/scan/usable32.txt`: `2e96fa6afd105bacdcbfbc64533e94239fc02d2831ae70f711a5b3a50109a56f`
  - `data/variants/accepted/manifest.json`: `63d948cd859a12ae43677aca36f5096fa048f03246f6039e82b66bb16113cc30`
  - Karşılaştırılan Qwen raporu `data/results/mvp/w8-taint-v2-t0-p2/report/summary.tsv`: `9f4d544656b0e42beaf49a688ca9d9221570d8054a1c76a4d37fb74fe28aea84`; `patches.tsv`: `7c90c0cf949c8490373f127cf70442dbc1cfb6f442f156b93a0910f8da8b6c49`

## 3. Kol, Model ve Sabit Parametreler

### 3.1 Kol

| Kol | İstem | Örnekleme | Üretim | Karşılaştırılan kollar |
|---|---|---|---|---|
| `w12-ds-taint-v2-t0` | `taint:v2:6000:90` | `T = 0.0`, örnek başına `1` istek | `32` | `w8-taint-v2-t0-p2` (Qwen, hipotez); `w12-dev-taint-v2-t0` (Devstral, betimsel) |

`t07-n4` kolu koşulmaz (İbrahim, 2026-12-04). Gerekçe: Bu API'nin düşünmesiz kipinde `top_p` `1.0`'a sabittir ve Qwen/Devstral `t07-n4` kollarındaki `0.95` ile eşleşemez.

### 3.2 Model ve API (resmî doküman, `https://api-docs.deepseek.com/`, 2026-12-04'te okundu)

- **Model kimliği:** `deepseek-flash`; doküman bunun `DeepSeek-V4.1-Flash-1017` tarafından sunulduğunu söyler. Uç nokta `https://api.deepseek.com`, OpenAI uyumlu `/chat/completions`.
- **Düşünme kipi kapalı:** Her istekte `thinking: {"type": "disabled"}` gönderilir; düşünme varsayılan olarak açıktır. Yanıtta boş olmayan `reasoning_content` varsa koşu durur (düşünme kapanmamış demektir).
- **Örnekleme:** `temperature = 0.0`, `max_tokens = 1536` (istem satırındaki `max_new_tokens`). `top_p` gönderilmez; düşünmesiz kipte `1.0`'a sabittir. `seed` ve `n` API'de belgelenmemiştir, gönderilmez. Çıktı kaydına `seed: null` yazılır.
- **Mesajlar:** İstem satırındaki `messages` (sistem ve kullanıcı iletisi) Hafta 8 ile bayt bayt aynı gönderilir. Sohbet şablonu ve token'lama sağlayıcı tarafındadır.
- **Kayıt:** Her satıra şunlar yazılır:
  - API'nin döndürdüğü `model` alanı (`api_model`) ve varsa `system_fingerprint`.
  - `usage.prompt_tokens` ve `usage.completion_tokens` (bu kolun token muhasebesi, sağlayıcı tokenizer'ında).
  - `finish_reason`, istek zamanı (UTC) ve istek kimliği (varsa).
- **Sürüm sabitliği:** Koşu boyunca `api_model` ya da `system_fingerprint` değişirse koşu durur. Kayıtlı satırlar korunur ve durum `STATUS.md`'ye yazılır; yeniden koşma kararı ayrı kayıtla verilir.

### 3.2a Düzeltme notu (2026-12-04, ölçümden önce): Erişim yolu OpenRouter

DeepSeek'in kendi ödeme sayfası İbrahim'in kartını kabul etmedi (hiçbir istek gönderilmeden, hiçbir çıktı görülmeden). Erişim yolu OpenRouter olarak değiştirildi. Hipotezler (`D1`, `D2`), karar kuralları, kol, istemler ve değerlendirme değişmez. Bölüm 3.2'nin yerine şu geçer (OpenRouter resmî dokümanı, 2026-12-04'te okundu):

- **Uç nokta:** `https://openrouter.ai/api/v1/chat/completions`. Anahtar `OPENROUTER_API_KEY` ortam değişkeninden okunur.
- **Model:** `deepseek/deepseek-v4.1-flash-1017`. OpenRouter bunu "`deepseek-flash` API adıyla DeepSeek'in sunduğu 17 Ekim 2026 anlık görüntüsü" diye tanımlar. Aynı model, ama sabit sürüm adıyla.
- **Sağlayıcı sabitleme:** `provider: {"order": ["<DeepSeek>"], "allow_fallbacks": false, "require_parameters": true}`.
  - Yalnız DeepSeek'in kendi altyapısı kullanılır; başka sağlayıcıya (nicemlenmiş olabilir) düşülmez.
  - DeepSeek'in sağlayıcı kimliği model sayfasından alınır ve deneme isteğinde doğrulanır.
  - Yanıtı başka bir sağlayıcının verdiği görülürse koşu durur.
- **Düşünme kipi kapalı:** `reasoning: {"effort": "none"}` gönderilir. Yanıtta boş olmayan düşünme metni (`reasoning`, `reasoning_content` ya da `reasoning_details`) ya da `reasoning_tokens > 0` varsa koşu durur. Model kapatmayı reddederse (4xx) koşu yapılmaz ve durum ayrı kayda bağlanır.
- **Örnekleme:** `temperature = 0.0`, `max_tokens = 1536`. `top_p`, `seed` ve `n` gönderilmez.
- **Kayıt:** Bölüm 3.2'deki alanlar, ek olarak yanıtı veren sağlayıcı ve OpenRouter'ın bildirdiği `usage.cost`.
- **Sürüm sabitliği:** Bölüm 3.2 ile aynı. `api_model` değişirse koşu durur; `system_fingerprint` değişimi de durdurur.
- **Sınırlılık eki (Bölüm 7.1):** Araya bir yönlendirici girer. Veri hem OpenRouter'dan hem DeepSeek'ten geçer. OpenRouter istem ve yanıtı varsayılan olarak günlüklemez, yalnız meta veri saklar.

### 3.3 Tekrar ve hata kuralı

- **Başarılı yanıt yeniden istenmez.** HTTP 200 ile yanıt alınmış bir istem, sonuç ne olursa olsun bir daha gönderilmez (boş yanıt, `length`, biçim hatası dahil).
- **Ağ hatasında yeniden deneme:** Yalnız ağ ya da sağlayıcı hatalarında (zaman aşımı, bağlantı hatası, HTTP 429 ve 5xx) aynı istem en çok `5` kez yeniden denenir; denemeler arasında üstel bekleme uygulanır. Hepsi başarısız olursa o örnek çıktı dosyasına yazılmaz. Koşu sonunda eksik örnek varsa raporlanır ve bu örnekler `infra_or_timeout` olarak paydada kalır. İkinci bir "eksikleri tamamla" turu ancak yalnız eksik örnekler için ve aynı parametrelerle yapılır.
- **Diğer hatalar:** HTTP 4xx (429 dışı) yeniden denenmez, koşu durur. Bu bir yapılandırma hatası sayılır.

### 3.4 Ayrıştırma ve değerlendirme

- **Ayrıştırma:** Model2 ile aynı. `aegis/generator.py::response_to_patch`, güncel `9a5be0c` toleransı. Ek tolerans ve ikinci ayar turu yok.
- **Değerlendirme:** `generate --provider replay` → `stage-eval` → `[K]` `run_mvp_eval.sh` (`v2.1`) → `ingest-eval` → `report`.
- `infra_or_timeout` yeniden koşulmaz ve paydada kalır.

## 4. Deneme İsteği (Ölçüm Değildir)

Tam koşudan önce tek bir istekle API yapılandırması denetlenir: Anahtar, model kimliği, düşünmenin kapalı olduğu (`reasoning_content` boş), `finish_reason` ve `usage` alanları. Deneme için istem dosyasından olmayan kısa, sabit bir metin kullanılır. Yanıt yama olarak incelenmez, `[K]`'ye gönderilmez.

## 5. Kayıtlı Hipotezler ve Karar Kuralları

Ortak kurallar `data/results/model2/CRITERIA.md` Bölüm 5 ile aynıdır: Eşleşmiş kesin işaret testi; $p$ karara girmez. `kazanma = kaybetme` ise `tutmadı` yazılır ve "iki model ayırt edilemedi" denir. `infra_or_timeout` onarılamamış sayılır.

**Şeffaflık notu:** Qwen tarafı (`w8-taint-v2-t0-p2`: `1/32` makul, `1/15` `durable_fix`, `CVE-2021-32839`) önceden gözlenmiştir. Devstral tarafı bu belge yazılırken gözlenmemiştir.

### `D1` (birincil): Makul yama
- **Karşılaştırılan kollar:** `w12-ds-taint-v2-t0` ve `w8-taint-v2-t0-p2`.
- **Metin:** Aynı `taint:v2` istemleriyle DeepSeek V4.1 Flash'ın makul yama ürettiği örnek sayısı, Qwen2.5-Coder-32B'nin makul yama ürettiği örnek sayısından büyüktür (payda $N = 32$).
- **Karar kuralı:** $N = 32$ örnekte iki sayı tutulur. `kazanma`: DeepSeek'in yaması makul (özgün karar `plausible`), Qwen'inki değil. `kaybetme`: Qwen'in yaması makul, DeepSeek'inki değil. `kazanma > kaybetme` ise `tuttu`, değilse `tutmadı`.

### `D2` (ikincil): Dayanıklı onarım
- **Karşılaştırılan kollar:** `D1` ile aynı.
- **Metin:** DeepSeek V4.1 Flash'ın `durable_fix` sayısı Qwen'inkinden büyüktür (ana payda $N_V = 15$; $N = 32$ yan satırda).
- **Karar kuralı:** $N_V = 15$ örnekte `D1` ile aynı eşleşmiş kural, `durable_fix` sınıfı üzerinden uygulanır.

### Betimsel karşılaştırmalar (hipotez yok)
- **DeepSeek ve Devstral (`w12-dev-taint-v2-t0`):** Makul ve `durable_fix` için eşleşmiş tablo, kazanma/kaybetme sayıları ve $p$. Yön hipotezi kaydedilmez, `tuttu`/`tutmadı` yazılmaz.
- **K1 ölçütleri:** Ölçülen her makul yamanın PGS'i ve Yanıltıcı Onarım Oranı (yama ve örnek düzeyi) ham sayıyla.
- **Üç modelin birleşik görünümü:** CVE başına üç modelin `VerdictClass`'ı (`32` satır). Ölçülen makul yamaların PGS dağılımı model başına ayrı verilir; modeller arası toplam yalnız "üç modelde ölçülen makul yamalar" başlıklı betimsel satırdır, hipotez kararına girmez.

## 6. Zorunlu İkincil Ölçütler (Ham `pay/payda`)

1. `10` `VerdictClass` sınıfının dağılımı; uygulandı `/32`; `apply_fail` kırılımı (`edit_parse_fail`, `edit_apply_fail`) ve ayrıştırıcı tolerans sayıları.
2. Token'lar: `usage` alanından istem ve tamamlama toplamları (sağlayıcı tokenizer'ında; diğer modellerle mutlak karşılaştırma yapılmaz). `finish_reason=length` sayısı. Toplam API maliyeti (USD, istek zamanına göre tepe/tepe dışı fiyatla) bilgi olarak verilir.
3. Ortam: `api_model`, `system_fingerprint` değerleri, koşu tarih aralığı (UTC), yeniden deneme sayısı, eksik örnek sayısı.

## 7. Bilinen Sınırlılıklar (Ön Kayıt)

1. **Sağlayıcıya bağlı model:** Ağırlıklar açık olsa da ölçülen, sağlayıcının belirtilen tarihte sunduğu modeldir. Sağlayıcının nicemleme ya da sunum ayrıntıları bilinmez; `deepseek-flash` adı ileride başka bir sürüme yönlenebilir. Yeniden üretim için tarih, `api_model` ve `system_fingerprint` kaydı esastır.
2. **Belirlenimcilik:** `T = 0` ile bile API çıktısının bit düzeyinde aynı olacağı garanti değildir ve `seed` desteklenmez. Koşu tek kez yapılır; tekrar-tutarlılık ölçülmez.
3. **Protokol farkları:**
   - Sohbet şablonu ve token'lama sağlayıcı tarafındadır.
   - `B = 6000` bütçesi Qwen tokenizer'ıyla hesaplandı.
   - Bağlam sınırı (`8192`) bu modelde bağlayıcı değildir; çıktı sınırı `1536` aynıdır.
   - Düşünme kapalıdır; modelin düşünmeli kipteki başarımı ölçülmez.
4. **İstem Qwen'e göre geliştirildi:** Model2 Bölüm 7 madde 2 ile aynı.
5. **Veri kullanımı:** Sağlayıcının API girdilerini saklama ve kullanma koşulları resmî dokümanda okunamadı. İstemlerde yalnız public CVE kaynak kodu ve advisory özetleri vardır; varyant ve exploit içeriği yoktur (Kural 1).
6. **Küçük örneklem ve veri kirlenmesi:** Model2 Bölüm 7 madde 5 ve 7 ile aynı.
