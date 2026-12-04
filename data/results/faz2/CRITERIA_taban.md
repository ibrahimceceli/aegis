# Faz 2 Taban Koşusu: Düşünen Modelde Yeterli Bütçeyle Makul Yama — Ön Kayıt

> **Durum: Donduruldu (İbrahim onayı, 2026-12-04; Astra sonucu ve bu kolun hiçbir çıktısı görülmeden).** Dondurma SHA-256'sı `STATUS.md` "Kararlar"dadır. Bu belge üretimden önce de, ölçümden sonra da değişmez (Kural 2).

## 1. Amaç, Statü ve Bağlam

- **Faz 2 nedir:** Faz 1'deki keşif kolu (`w12-ds-taint-v2-high`, `data/results/model3_high/CRITERIA.md`) bir şey gösterdi. Aynı modelde (DeepSeek V4.1 Flash 1017) düşünme açıldığında makul yama `2/32`'den `5/32`'ye çıktı. Aynı kolda `16/32` yanıt `16000` token bütçesini düşünmeye harcayıp boş kaldı. Faz 2 bu keşfi yeni ve önceden kayıtlı bir koşuyla sınar. Yeterli taban oluşursa RQ ablasyonlarını düşünen modelde tekrarlar.
- **Bu belgenin kapsamı:** Yalnız taban koşusu, yani `F1`/`F2` hipotezleri ve ablasyonlara geçiş kapısı. Ablasyonların (RQ4, RQ2/RQ3) her biri kapı geçilirse ayrı bir ön kayıtla tanımlanır.
- **Doğrulama statüsü:** Hipotezler keşif sonucundan türetildi (şeffaflık notu). Sınama verisi yeni bir üretim koşusudur. Faz 1 keşif çıktıları yeniden kullanılmaz, birleştirilmez.
- **Sıra:** Bu belge Astra kolunun (`model4`) sonucu görülmeden yazıldı.
- **Tek koşu:** Taban koşusu bir kez yapılır. Sonucu beğenilmedi diye bütçe, düşünme düzeyi ya da model değiştirilerek tekrarlanmaz.
- **Kural 1, 3, 6:** `data/results/model3/CRITERIA.md` ile aynıdır. İstemler (Hafta 8 `taint:v2`, `B = 6000`), oracle (`v2.1`), varyantlar ve exploit testleri değişmez. Oranlar ham `pay/payda` olarak verilir.

## 2. Örnek Kümesi

$N = 32$, $N_V = 15$, $N_0 = 17$. İstem dosyası SHA-256 `0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8`. Bu, Faz 1 ile aynı örnek kümesidir; bağımsız bir örneklem değildir (Bölüm 6).

## 3. Kol ve Parametreler

| Kol | Model | Erişim | Düşünme | Bütçe | Üretim |
|---|---|---|---|---|---|
| `f2-ds-high-b64k` | `deepseek/deepseek-v4.1-flash-1017` | OpenRouter, yalnız DeepSeek sağlayıcısı | `high` | `max_tokens = 64000` (düşünme dahil) | `32` |

- **Erişim, sürüm sabitliği, tekrar ve hata kuralları, ayrıştırma ve değerlendirme:** `data/results/model3_high/CRITERIA.md` Bölüm 3 ile aynıdır. Tek fark bütçedir: `16000` yerine `64000`. Gerekçe: Faz 1'de yanıtla biten istemlerde düşünme `14040` token'a kadar çıktı ve `16/32` istem `16000`'de kesildi. `64000`, bunun yaklaşık `4` katı pay bırakır ve sağlayıcının sınırı (`393216`) içindedir.
- **Kayıt:** `temperature`, `top_p`, `seed` ve `n` gönderilmez. Düşünme metni kaydedilmez, `reasoning_tokens` kaydedilir. `finish_reason = length` yanıtları yeniden istenmez.
- **Deneme isteği:** Faz 1'deki gibi tek bir sabit kısa istek gönderilir (ölçüm değildir). `reasoning_tokens = 0` çıkması bu kolda tek başına durma nedeni değildir; Faz 1'de basit mesajda düşünmenin atlandığı gözlendi.

## 4. Kayıtlı Hipotezler

Ortak kurallar `data/results/model2/CRITERIA.md` Bölüm 5 ile aynıdır: Eşleşmiş kesin işaret testi; $p$ karara girmez; `kazanma = kaybetme` ise `tutmadı` yazılır ve "ayırt edilemedi" denir; `infra_or_timeout` onarılamamış sayılır.

### `F1` (birincil): Düşünme makul yamayı artırır
- **Karşılaştırılan kollar:** `f2-ds-high-b64k` ve `w12-ds-taint-v2-t0` (aynı model, düşünmesiz, Faz 1'de ön kayıtla ölçüldü).
- **Metin:** Aynı istemlerle, düşünme açık ve yeterli bütçeyle DeepSeek V4.1 Flash'ın makul yama ürettiği örnek sayısı, düşünmesiz koşudakinden büyüktür (payda $N = 32$).
- **Karar kuralı:** `kazanma`: yeni kolda makul, düşünmesiz kolda değil. `kaybetme`: tersi. `kazanma > kaybetme` ise `tuttu`.
- **Yorum sınırı:** İki kol arasında düşünmenin yanında bütçe (`1536` görünür / `64000` toplam) ve `temperature` (`0.0` / gönderilmiyor) da farklıdır. `tuttu` sonucu "düşünme kipi ve ona eşlik eden ayarlar" diye raporlanır, yalnız düşünmeye atfedilmez.

### `F2` (ikincil): Dayanıklı onarım
- **Karşılaştırılan kollar ve kural:** `F1` ile aynı, `durable_fix` üzerinden, ana payda $N_V = 15$.

### Betimsel (hipotez yok)
- Faz 1 keşif kolu (`16000`) ile tablo: Bütçe tükenmesinin (`finish_reason = length`) ve makul sayısının değişimi. Bu tablo bütçe etkisini betimler; `F1`/`F2` kararına girmez.
- K1: Ölçülen her makul yamanın PGS'i; Yanıltıcı Onarım `pay/M`. Astra `Y1` kararına eklenmez, ayrı satırda raporlanır.
- `reasoning_tokens` dağılımı, `length` sayısı, maliyet.

## 5. Ablasyonlara Geçiş Kapısı ve Takvim

- **Kapı `G`:** `f2-ds-high-b64k` kolunda makul yama sayısı en az `10/32` ise Faz 2 ablasyonlarına geçilir. Eşiğin altında kalırsa Faz 2 burada durur. Ablasyonlar tezde gelecek çalışma olarak yazılır.
  - Gerekçe: Faz 1 ablasyonlarında (Qwen, taban `1/32`) eşleşmiş karşılaştırmalar `1–3` uyumsuz çiftle "ayırt edilemedi"de kaldı. `10/32` taban, kollar arasında anlamlı sayıda uyumsuz çift oluşmasının asgari koşulu olarak seçildi.
- **Kapı tek yönlüdür:** Eşik sonuçtan sonra değiştirilmez. Kapı geçilmezse taban koşusu farklı ayarlarla tekrarlanmaz.
- **Ablasyon sırası (kapı geçilirse):** RQ4 (tipli geri bildirim), sonra RQ2/RQ3. RQ5 gelecek çalışmaya kalır. Her biri ayrı ön kayıtla, Faz 1'deki hipotez metinleri aynen kullanılarak tanımlanır.
- **Bitiş tarihi:** Ablasyonlar en geç **2026-12-14**'te kapanır. O tarihte tamamlanmamış RQ'lar gelecek çalışmaya kalır. Tez yazımına en az `1.5` hafta ayrılır.

## 6. Bilinen Sınırlılıklar

1. **Keşiften türetilmiş hipotez, aynı örnekler:** `F1` yönü Faz 1 keşfinden alındı ve aynı `32` CVE üzerinde sınanıyor. Yeni üretim koşusu bağımsız bir veri kümesi değildir, yalnız bağımsız bir örneklemedir (aynı model, yeni yanıtlar). Bu yüzden `tuttu` sonucu, keşfin "aynı örneklerde yeniden üretilebildiği" diye raporlanır.
2. **Karıştırıcılar:** Bölüm 4'teki yorum sınırı (bütçe, `temperature`).
3. **Belirlenimcilik:** `seed` ve `temperature` gönderilmez; koşu tek kez yapılır.
4. **Diğer:** `data/results/model3/CRITERIA.md` Bölüm 7 ve 3.2a geçerlidir: sağlayıcıya bağlı model, OpenRouter veri politikası (eğitime izin açık), küçük örneklem, veri kirlenmesi.
5. **Maliyet ve süre:** Girdi ~`0.19M` × `0.30` USD/M. Çıktı en çok `32 × 64000` × `1.20` USD/M ≈ `2.5` USD. İstek başına süre birkaç dakikayı bulabilir.
