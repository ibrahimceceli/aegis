# Keşif Kolu: DeepSeek V4.1 Flash, Düşünme `high` (OpenRouter) — Tasarım Sözleşmesi

> **Durum: Donduruldu (İbrahim onayı, 2026-12-04; Astra sonucu görülmeden; `high` + `16000` seçildi, `max` + `32000` değerlendirildi).** Dondurma SHA-256'sı `STATUS.md` "Kararlar"dadır. Bu belge üretimden önce de, ölçümden sonra da değişmez (Kural 2).

## 1. Amaç, Statü ve Bağlayıcılık

- **Soru (keşif):** Aynı model (DeepSeek V4.1 Flash 1017) düşünme kipi açıkken (`high`) aynı istemlerde kaç makul ve dayanıklı yama üretir, PGS'i ölçülebilen yamalar ne gösterir?
- **Statü: Keşif amaçlıdır, hipotez yoktur.**
  - Bu kol, düşünmesiz DeepSeek kolunun (`w12-ds-taint-v2-t0`: makul `2/32`, `durable_fix` `1/15`) sonucu görüldükten sonra eklendi. Bu yüzden önceden kayıtlı bir karşılaştırma sayılmaz.
  - `tuttu` / `tutmadı` yazılmaz. Sayılar betimsel verilir.
  - Bu kol şu kararlara girmez: `model3` `D1`/`D2`, `model2` `M1`/`M2`, `model4` `Y1` ve onun $M \ge 3$ eşiği.
- **Sıra:** Bu belge GPT-6.2 Astra kolunun (`model4`) sonucu görülmeden yazıldı.
- **Tek koşu:** Bu koldan sonra başka düşünme düzeyi (`medium`, `xhigh` vb.) ya da başka model eklenmez. Sonuç ne olursa olsun olduğu gibi raporlanır.
- **Kural 1, 3, 6:** `data/results/model3/CRITERIA.md` ile aynıdır. İstem dosyası, oracle (`v2.1`), varyantlar ve exploit testleri aynıdır. Oranlar ham `pay/payda` olarak verilir.

## 2. Örnek Kümesi ve Sabit Girdiler

`data/results/model3/CRITERIA.md` Bölüm 2 ile aynıdır: $N = 32$, $N_V = 15$, $N_0 = 17$, istem dosyası SHA-256 `0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8`.

## 3. Kol ve Parametreler

| Kol | Model | Erişim | Düşünme | Üretim |
|---|---|---|---|---|
| `w12-ds-taint-v2-high` | `deepseek/deepseek-v4.1-flash-1017` | OpenRouter, yalnız DeepSeek sağlayıcısı | `high` | `32` (örnek başına `1` istek) |

- **Erişim:** `data/results/model3/CRITERIA.md` Bölüm 3.2a ile aynıdır: Uç nokta, model kimliği, `provider: {"order": ["deepseek"], "allow_fallbacks": false, "require_parameters": true}`, yanıtı veren sağlayıcı DeepSeek değilse koşu durur.
- **Düşünme:** `reasoning: {"effort": "high"}`. Yanıtın `reasoning_tokens` değeri kaydedilir. Düşünme metni kaydedilmez, yalnız token sayısı kaydedilir. `reasoning_tokens` `0` ya da yok ise koşu durmaz; sayısı raporlanır.
- **Örnekleme:** `temperature`, `top_p`, `seed` ve `n` gönderilmez. Sağlayıcının belgesine göre `temperature` yalnız düşünmesiz kipte geçerlidir; Astra koluyla da tutarlıdır. Kayda `temperature: null`, `top_p: null`, `seed: null` yazılır.
- **Çıktı sınırı:** `max_tokens = 16000`, düşünme dahil (Astra koluyla aynı). Görünür çıktı ayrıca sınırlanmaz.
- **Sürüm sabitliği, tekrar ve hata kuralları, ayrıştırma ve değerlendirme:** `data/results/model3/CRITERIA.md` Bölüm 3.2a–3.4 ile aynıdır. Ek tolerans yoktur. `finish_reason = length` yanıtları yeniden istenmez.
- **Deneme isteği:** Tam koşudan önce sabit kısa bir metinle tek istek gönderilir. Bu istek ölçüm değildir. `reasoning_tokens > 0` olması beklenir; değilse durum kaydedilir ve İbrahim'e sorulur.

## 4. Raporlanacak Değerler (betimsel, ham `pay/payda`)

1. Makul `/32`, `durable_fix` `/15` ve `/32`, `10` `VerdictClass` sınıfının dağılımı, uygulandı `/32`, `apply_fail` kırılımı, `finish_reason=length` sayısı.
2. **Düşünmesiz DeepSeek koluyla eşleşmiş tablo:** Her CVE için iki kolun özgün kararı ve sınıfı. Makul ve `durable_fix` için kazanma/kaybetme sayıları ve $p$ değeri verilir, karar yazılmaz.
3. **K1:** PGS'i ölçülen her makul yamanın PGS'i (`n_defended / n_accepted`) ve CVE kimliği. Yanıltıcı Onarım: Ölçülen yamalardan `PGS < 1` olanların sayısı, `pay/M`. Bu değerler Astra kolunun `Y1` kararına ve eşiğine eklenmez. Tezde "keşif kolu" başlığı altında ayrı satırda verilir.
4. Token toplamları: istem, tamamlama ve düşünme. Maliyet (USD).

## 5. Bilinen Sınırlılıklar

1. **Sonuç sonrası eklenme:** Kol, düşünmesiz sonucun ardından eklendi. Bu yüzden bulgular keşif niteliğindedir ve genellenmez.
2. **Protokol farkı:** Düşünme açık, `temperature` yok, `16000` toplam bütçe. Düşünmesiz kolla farkın düşünmeden mi, örnekleme ayarından mı, bütçeden mi geldiği ayrıştırılamaz.
3. **Diğer sınırlılıklar:** `data/results/model3/CRITERIA.md` Bölüm 7 ve 3.2a geçerlidir: sağlayıcıya bağlı model, belirlenimcilik yok, OpenRouter veri politikası (eğitime izin açık), küçük örneklem, veri kirlenmesi.
