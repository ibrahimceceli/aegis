# AEGIS Hafta 12: Model Duyarlılığı ve K1 Kapasite Kolu — Birleşik Rapor

> Tarih: 2026-12-05. Kapsam: RQ1 ve K1 ölçümünün yama üreten modele duyarlılığı (Devstral, DeepSeek), DeepSeek düşünme kipi (keşif ve Faz 2) ve K1 kapasite kolu (GPT-6.2 Astra). Bütün sayılar `data/results/mvp/<kol>/report/{summary,patches}.tsv` dosyalarından yeniden hesaplandı. Oranlar ham `pay/payda` olarak verilir (Kural 6). Ayrıntılı kol sonuçları: `data/results/faz2/F2_SONUC.md`, `data/results/model4/Y1_SONUC.md`.

## 1. Özet

- Aynı `32` istemle (Hafta 8, `taint:v2`, `B = 6000`) beş model koşusu yapıldı ve aynı oracle'la (`v2.1`) değerlendirildi. Makul yama sayısı modele ve kipe göre `0/32` ile `10/32` arasında değişti.
- Kayıtlı model karşılaştırmaları (Qwen'e karşı) küçük paydada kaldı: Devstral `M1`/`M2` tutmadı; DeepSeek `D1` kural gereği tuttu ama ayırt edilemez ($p = 1$), `D2` tutmadı.
- DeepSeek'te düşünme kipi ve yeterli bütçe (Faz 2) makul yamayı `2/32`'den `4/32`'ye çıkardı: `F1` ve `F2` tuttu (`2`–`0`, $p = 0.5$). Ablasyon kapısı `G` (`≥ 10/32`) geçilmedi; Faz 2 ablasyonları yapılmadı.
- K1 kapasite kolu (Astra) ilk kez K1'i ölçülebilir kıldı: $M = 7$ ölçülmüş makul yama. **`Y1` tutmadı:** Yedi yamanın hiçbiri tek exploit testine aşırı uyum göstermedi (Yanıltıcı Onarım `0/7`, varyant `20/20` savunuldu).
- Bütün kollarda PGS'i ölçülen `7` farklı CVE'nin her ölçümünde PGS `1` çıktı. Bu ölçekte ve bu varyant kümesiyle yanıltıcı onarım gözlenmedi. PGS paydaları küçüktür (`1`–`5` varyant).

## 2. Soru, Kapsam ve Sıra

- **Model duyarlılığı (RQ1/K1):** Qwen2.5-Coder-32B ile makul yama `1/32` kaldığı için K1 (PGS, Yanıltıcı Onarım Oranı) yorumlanamadı. Ölçümün modele bağlı olup olmadığını görmek için iki model eklendi: Devstral Small 2 (açık ağırlık, Kaggle) ve DeepSeek V4.1 Flash (API, düşünmesiz).
- **K1 kapasite kolu:** Üç modelde ölçülen makul yama yalnız `2` olduğu için, model karşılaştırması amacı taşımayan, tek seferlik bir kol kuruldu. Seçim ölçütü önceden yazıldı: Claude ve Gemini aileleri dışında, sağlayıcının kodlama için önerdiği en güçlü model (GPT-6.2 Astra). "Yeterli makul yama veren modeli bulana kadar deneme" reddedildi.
- **DeepSeek düşünme kipi:** Keşif kolu (`high`, `16000`) hipotezsiz koşuldu; bulgusu Faz 2'de yeni ve önceden kayıtlı bir koşuyla sınandı.
- **Sıra ve körlük:** Her ön kayıt kendi kolunun hiçbir çıktısı görülmeden donduruldu. DeepSeek ön kaydı Devstral sonuçlarından, Astra ön kaydı DeepSeek sonuçlarından önce dondu. Dördüncü model (GLM) Devstral sonuçları görülmeden reddedildi; model duyarlılığı üç modelle sınırlı kaldı.

## 3. Kollar ve Ön Kayıtlar

| Kol | Model ve erişim | Düşünme | Bütçe | Örnekleme | Ön kayıt (geçerli SHA-256) |
|---|---|---|---|---|---|
| `w8-taint-v2-t0-p2` (taban) | Qwen2.5-Coder-32B-Instruct-AWQ, Kaggle vLLM | yok | `1536` | `T = 0.0`, `n = 1` | Hafta 8–10 (`data/results/rq2_rq3/CRITERIA.md`) |
| `w12-dev-taint-v2-t0` | Devstral Small 2 24B (topluluk AWQ 4-bit), Kaggle vLLM | yok | `1536` | `T = 0.0`, `n = 1` | `model2/CRITERIA.md`, `3c61b39b…` |
| `w12-dev-taint-v2-t07-n4` | aynı | yok | `1536` | `T = 0.7`, `n = 4`, `top_p = 0.95` | aynı (betimsel) |
| `w12-ds-taint-v2-t0` | DeepSeek V4.1 Flash 1017, OpenRouter → DeepSeek | `none` | `1536` | `T = 0.0`, `n = 1` | `model3/CRITERIA.md`, `6b13df86…` |
| `w12-ds-taint-v2-high` (keşif) | aynı | `high` | `16000` (toplam) | `temperature` yok | `model3_high/CRITERIA.md`, `efa13675…` |
| `f2-ds-high-b64k` (Faz 2) | aynı | `high` | `64000` (toplam) | `temperature` yok | `faz2/CRITERIA_taban.md`, `510e0860…` |
| `w12-gpt-taint-v2-r1` (K1 kapasite) | GPT-6.2 Astra, OpenRouter → OpenAI | `medium` | `64000` (toplam) | `temperature` yok | `model4/CRITERIA.md`, `0b6f2a7a…` |

- **Ortak:** `32` CVE ($N_V = 15$ varyantlı, $N_0 = 17$ varyantsız), istem dosyası `0679dfa0…` (Hafta 8, bayt bayt aynı), ayrıştırıcı `9a5be0c` toleransı, `replay` → `stage-eval` → `[K]` `v2.1` → `ingest-eval` → `report`, `variant_set` `13b4e5d2…`.
- **Ölçüm öncesi düzeltmeler (hepsi ilgili kolun hiçbir isteği gönderilmeden):** Devstral `t07-n4` `top_p = 0.95` (Qwen kolu ile aynı); DeepSeek erişimi OpenRouter (kart reddi); Astra bütçesi `16000` → `64000` (keşif kolundaki kesilme) ve erişimi OpenRouter (bakiye). Astra bütçe notu yazılırken DeepSeek keşif ve Faz 2 sonuçları biliniyordu; not bunu kendi şeffaflık maddesinde belirtir (`model4/CRITERIA.md` 3.2a).
- **Kural 1:** Hiçbir üretim betiği varyant, `payload_expr`, exploit testi, `patches/` ya da DB okumaz.

## 4. Sonuçlar

### 4.1 Kol düzeyi (payda $N = 32$; `durable_fix` ana payda $N_V = 15$)

| Kol | Uygulandı | Makul | `durable_fix` | `length` | Maliyet (USD) |
|---|---|---|---|---|---|
| Qwen `t0` | `29/32` | `1/32` | `1/15` | `1/32` | Kaggle |
| Devstral `t0` | `21/32` | `0/32` | `0/15` | `6/32` | Kaggle |
| DeepSeek `t0` | `26/32` | `2/32` | `1/15` | `3/32` | `0.07` |
| DeepSeek keşif (`16000`) | `16/32` | `5/32` | `3/15` | `16/32` | `0.46` |
| DeepSeek Faz 2 (`64000`) | `27/32` | `4/32` | `3/15` | `0/32` | `0.29` |
| Astra (`64000`) | `32/32` | `10/32` | `7/15` | `0/32` | `2.62` |

Devstral `t07-n4` (betimsel, `128` yama): Uygulandı `87/128`, makul `2/128` yama (örnek düzeyinde `2/32`), `durable_fix` `1/128` yama (örnek düzeyinde `1/15`), `length` `17/128`. Karşılaştırılan Qwen `t07-n4-p2` kolunda makul `0/128`. Aynı CVE'nin `4` yaması bağımsız değildir; bu yüzden yama ve örnek düzeyi ayrı verilir.

### 4.2 Sınıf dağılımı (payda $N = 32$)

| Kol | `apply_fail` | `functional_regression` | `official_exploit_failed` | `durable_fix` | `plausible_unmeasured` |
|---|---|---|---|---|---|
| Qwen `t0` | `3` | `11` | `17` | `1` | `0` |
| Devstral `t0` | `11` | `9` | `12` | `0` | `0` |
| DeepSeek `t0` | `6` | `6` | `18` | `1` | `1` |
| DeepSeek keşif | `16` | `0` | `11` | `3` | `2` |
| DeepSeek Faz 2 | `5` | `2` | `21` | `3` | `1` |
| Astra | `0` | `3` | `19` | `7` | `3` |

`variant_exploit_failed`, `new_static_vulnerability`, `infra_or_timeout` ve `pending` bütün kollarda `0`. Devstral `t07-n4`'te ek olarak `import_error` `1`.

- En büyük kayıp her kolda `official_exploit_failed`: Yama uygulanıyor ve program çalışıyor, ama resmî exploit testi hâlâ başarısız (açık kapanmamış).
- `apply_fail` biçimle ilgilidir: Model SEARCH bloğunu kaynakla birebir yazamadı ya da yanıt bütçede kesildi. Keşif kolunun `16` `apply_fail`'i boş `length` yanıtlarıdır.

### 4.3 Kayıtlı hipotezler

Ortak kural: Eşleşmiş kesin işaret testi; `kazanma > kaybetme` ise `tuttu`; eşitlikte `tutmadı` ve "ayırt edilemedi"; $p$ karara girmez.

| Hipotez | Karşılaştırma | Payda | Kazanma | Kaybetme | $p$ | Karar |
|---|---|---|---|---|---|---|
| `M1` (birincil) | Devstral `t0` vs Qwen `t0`, makul | $N = 32$ | `0` | `1` (`CVE-2021-32839`) | `1` | `tutmadı` |
| `M2` (ikincil) | aynı, `durable_fix` | $N_V = 15$ | `0` | `1` (`CVE-2021-32839`) | `1` | `tutmadı` |
| `D1` (birincil) | DeepSeek `t0` vs Qwen `t0`, makul | $N = 32$ | `2` (`CVE-2024-53861`, `CVE-2024-6844`) | `1` (`CVE-2021-32839`) | `1` | `tuttu` (kural gereği; ayırt edilemez) |
| `D2` (ikincil) | aynı, `durable_fix` | $N_V = 15$ | `1` (`CVE-2024-53861`) | `1` (`CVE-2021-32839`) | `1` | `tutmadı` (ayırt edilemedi) |
| `F1` (birincil) | DeepSeek Faz 2 vs DeepSeek `t0`, makul | $N = 32$ | `2` (`CVE-2021-32839`, `CVE-2025-27516`) | `0` | `0.5` | `tuttu` |
| `F2` (ikincil) | aynı, `durable_fix` | $N_V = 15$ | `2` (aynı) | `0` | `0.5` | `tuttu` |
| Kapı `G` | Faz 2 makul `≥ 10/32` | $N = 32$ | — | — | — | geçilmedi (`4/32`) |
| `Y1` | Astra, en az bir ölçülmüş makul yamada `PGS < 1` ($M \ge 3$ koşuluyla) | $M = 7$ | — | — | — | `tutmadı` (`0/7`) |

- **`D1` yorumu:** Uyumsuz çift yalnız `3`, $p = 1$. "Tuttu" yalnız kayıtlı kuralın çıktısıdır; iki model bu paydada istatistik olarak ayırt edilemez.
- **`F1`/`F2` yorumu (ön kayıt Bölüm 4 ve 6):** Fark yalnız düşünmeye atfedilmez; iki kol arasında bütçe (`1536` görünür / `64000` toplam) ve `temperature` (`0.0` / gönderilmiyor) da farklıdır. Hipotez keşif kolundan türetildi ve aynı `32` CVE'de sınandı; sonuç "keşfin aynı örneklerde yeniden üretilebildiği" diye okunur. Uyumsuz çift `2`, kanıt zayıftır.
- **Kapı `G`:** Ön kayıt gereği Faz 2 ablasyonları (RQ4, RQ2/RQ3'ün düşünen modelde tekrarı) yapılmadı; gelecek çalışmadır. Taban koşusu farklı ayarlarla tekrarlanmadı.

### 4.4 CVE düzeyi

Kısaltmalar: `DF` `durable_fix`, `PU` `plausible_unmeasured`, `OEF` `official_exploit_failed`, `FR` `functional_regression`, `AF` `apply_fail`. Yalnız en az bir kolda makul olan CVE'ler:

| CVE | Varyant | Qwen | Devstral | DeepSeek `t0` | Keşif | Faz 2 | Astra |
|---|---|---|---|---|---|---|---|
| `CVE-2021-32839` | `2` | DF | FR | AF | DF | DF | DF |
| `CVE-2024-53861` | `4` | FR | FR | DF | DF | DF | DF |
| `CVE-2025-27516` | `1` | OEF | FR | FR | DF | DF | DF |
| `CVE-2024-4340` | `3` | OEF | OEF | AF | AF | AF | DF |
| `CVE-2024-56326` | `1` | FR | FR | FR | OEF | OEF | DF |
| `CVE-2025-43859` | `5` | FR | FR | OEF | AF | AF | DF |
| `CVE-2025-57804` | `4` | FR | FR | FR | OEF | OEF | DF |
| `CVE-2024-6844` | `0` | OEF | OEF | PU | PU | PU | PU |
| `CVE-2025-59940` | `0` | OEF | OEF | OEF | PU | OEF | PU |
| `CVE-2024-28102` | `0` | AF | AF | AF | AF | OEF | PU |

- Kalan `22` CVE hiçbir kolda makul olmadı. Bunlardan `4`'ü altı kolun hepsinde `official_exploit_failed` (`CVE-2024-6866`, `CVE-2025-24359`, `CVE-2025-46656`, `GHSA-3gf5-cxq9-w223`); diğerleri kollar arasında `official_exploit_failed`, `functional_regression` ve `apply_fail` arasında değişiyor. Tam liste `patches.tsv`'dedir.
- Diğer kolların makul bulduğu her CVE Astra'da da makul. Astra'da ek `5` CVE makul (`CVE-2024-28102`, `CVE-2024-4340`, `CVE-2024-56326`, `CVE-2025-43859`, `CVE-2025-57804`). Bu karşılaştırma betimseldir (Astra ön kaydı Bölüm 1).
- Faz 2, keşif kolunda bütçe tükenip boş kalan `16` CVE'ye yanıt aldı; bunların hiçbiri makul olmadı (`official_exploit_failed` `9`, `apply_fail` `5`, `functional_regression` `2`). Bütçe artışı kesilmeyi kaldırdı (`16/32` → `0/32`), makul sayısını artırmadı (`5/32` → `4/32`; eşleşmiş `0`–`1`, `CVE-2025-59940`).

### 4.5 K1: PGS ve Yanıltıcı Onarım

| Kol | Ölçülmüş makul yama ($M$) | PGS | Yanıltıcı Onarım |
|---|---|---|---|
| Qwen `t0` | `1` | `CVE-2021-32839` `2/2` | `0/1` |
| Devstral `t0` | `0` | — | — |
| Devstral `t07-n4` | `1` | `CVE-2024-53861` `4/4` | `0/1` |
| DeepSeek `t0` | `1` | `CVE-2024-53861` `4/4` | `0/1` |
| DeepSeek keşif | `3` | `2/2`, `4/4`, `1/1` | `0/3` |
| DeepSeek Faz 2 | `3` | `2/2`, `4/4`, `1/1` | `0/3` |
| Astra | `7` | `2/2`, `3/3`, `4/4`, `1/1`, `1/1`, `5/5`, `4/4` | `0/7` |

- Kayıtlı K1 kararı yalnız Astra kolundadır (`Y1`, $M = 7 \ge 3$): `tutmadı`.
- Diğer kollarda K1 betimseldir. Kollar birlikte `16` ölçülmüş yama verir, ama bunlar `7` farklı CVE'ye aittir ve aynı CVE'nin farklı kollardaki yamaları bağımsız değildir. Bu yüzden kollar toplanıp tek bir oran verilmez; doğru ifade "`7` farklı CVE'nin her ölçümünde PGS `1`" şeklindedir.
- `variant_exploit_failed` bütün kollarda `0`: Resmî exploit testini geçen hiçbir yama bir varyant tarafından aşılmadı. Statik taramada (Semgrep) ölçülen bütün yamalar `clean`.

## 5. Yorum

1. **Ölçüm modele duyarlı:** Makul yama sayısı aynı istem ve oracle ile `0/32`'den `10/32`'ye değişti. Düşünmesiz ve küçük bütçeli açık modellerde (Qwen, Devstral) ve düşünmesiz DeepSeek'te paydalar K1'i yorumlamaya yetmedi. Kayıtlı karşılaştırmaların hiçbiri anlamlı bir model farkı göstermedi; uyumsuz çift sayısı `1`–`3`'te kaldı.
2. **Düşünme kipi DeepSeek'te küçük bir artış verdi** (`F1`, `F2`: `2`–`0`). Bu, aynı örneklerde tek koşuda gözlenen bir yöndür; tekrar ölçülmedi. Koşudan koşuya oynama küçük değildir: Keşif ve Faz 2 kolları aynı düşünme düzeyinde makul `5/32` ve `4/32` verdi, `CVE-2025-59940` birinde makul, ötekinde `official_exploit_failed` oldu. Artış bütçeden değil, düşünmenin bütçe içinde bittiği istemlerden geldi; bütçeyi `4` katına çıkarmak sayıyı artırmadı. Kapı `G` geçilmediği için ablasyonların düşünen modelde tekrarı yapılmadı.
3. **K1'in cevabı, bu ölçekte:** Daha güçlü model (Astra) daha çok makul yama üretti ve bu yamalar varyantlara karşı da dayanıklı çıktı. Ölçülen hiçbir yamada tek exploit testine aşırı uyum gözlenmedi. Projenin baştaki motivasyonu ("mevcut ölçüt yanıltıcı onarımları kaçırıyor mu?") bu veride desteklenmedi: Mevcut ölçütü geçen yamalar, bu varyant kümesiyle (yama başına `1`–`5` varyant, `7` CVE), varyantları da geçti.
4. **Mutlak başarı düşük:** En iyi kolda bile `22/32` açık kapanmadı (`19` `official_exploit_failed`, `3` `functional_regression`). Gözlenen ana risk yanıltıcı onarım değil, açıkça başarısız yamalardır: Yama uygulanır, program çalışır, açık kalır.

## 6. Sınırlılıklar

1. **Küçük örneklem ve paydalar:** $N = 32$, $N_V = 15$; kayıtlı karşılaştırmalarda uyumsuz çift `1`–`3`. PGS paydaları `1`–`5` varyant; iki CVE'de yalnız `1` varyant. `PGS = 1`, oracle'ın bu varyantlarla yakalayabildiği aşırı uyumun yokluğudur; daha zengin bir varyant kümesi farklı sonuç verebilir.
2. **Protokol farkları:** Düşünme, bütçe (`1536` görünür / `16000` / `64000` toplam), `temperature` ve erişim yolu kollar arasında farklı. Bu yüzden Astra ve düşünen DeepSeek kolları Qwen/Devstral ile karşılaştırma kararına girmez.
3. **Seçim yanlılığı:** Astra kolu, önceki kollarda makul yama az çıktıktan sonra eklendi. K1 sonucu "güçlü bir model ile" koşullu raporlanır. Model seçimi ve durma kuralı önceden yazıldı; başka model eklenmedi.
4. **Veri kirlenmesi:** CVE'ler 2018–2025 arasındadır; düzeltmeleri modellerin, özellikle en yeni modelin (Astra, 2026-11), eğitim verisinde olabilir. Model düzeltmeyi çıkarmak yerine hatırlıyor olabilir; bu ölçülmedi.
5. **Belirlenimcilik ve tekrar:** Her kol tek koşudur. API kollarında `seed`/`temperature` gönderilmedi. Tekrar-tutarlılık ölçülmedi.
6. **Sürüm kaydı:** DeepSeek tarihli kimlikle (`-1017`) ve sabit `system_fingerprint` ile kayıtlı. Astra'da OpenRouter tarihli kimliği (`-20261117`) yanıtta döndürmedi ve `system_fingerprint` gelmedi; sürüm model adı ve tarihle (2026-12-05) kayıtlı. Model adı ileride başka bir anlık görüntüye yönlenebilir; bu yüzden `Y1` sonucu bu tarihteki sürümle sınırlıdır ve Astra kolu birebir yeniden üretilemeyebilir.
7. **Nicemleme ve oturum:** Devstral topluluk AWQ 4-bit sürümüdür; Qwen ve Devstral farklı Kaggle oturumlarında üretildi. İstem biçimi ve ayrıştırıcı toleransı Qwen çıktılarına bakılarak geliştirildi; bu, diğer modeller aleyhine biçim kaybı yaratabilir (`apply_fail` sütunu).
8. **Sıra kanıtı:** Ön kayıtların hangi sonuçlardan önce dondurulduğu STATUS.md "Kararlar" kayıtlarına (tarih ve SHA) dayanır. Bazı commit'ler birleşiktir: Devstral sonuçları ile DeepSeek ön kaydı (`ef892e7`), DeepSeek 3.2a notu ile üretimi (`5bffba6`), Astra 3.2b notu ile üretimi (`7e1b83f`) aynı commit'tedir; bu sıralar git geçmişinden ayrıca doğrulanamaz. Git ile doğrulanabilen: Astra ön kaydı (`579a094`) DeepSeek sonuçlarından (`5bffba6`) önce commit edildi; 3.2a notu (`a9cef3d`) Astra üretiminden önce commit edildi.
9. **Aracı platform:** DeepSeek ve Astra OpenRouter üzerinden koşuldu (tek sağlayıcıya sabitlenmiş, `allow_fallbacks = false`). OpenRouter hesabında eğitime izin veren ücretli uç noktalara izin açıktı.
10. **DB'deki örnekleme alanları:** `data/aegis.db` `generations` tablosunda API kollarının satırları `temperature = 0.0`, `seed = 0` gösterir. Ham çıktılarda durum şöyledir: Astra (`32/32`), DeepSeek keşif (`32/32`) ve DeepSeek Faz 2 (`32/32`) kayıtlarında `temperature`, `top_p` ve `seed` `null`'dır (gönderilmedi); DeepSeek `t0` kayıtlarında `temperature = 0.0` gönderildi, `top_p` ve `seed` `null`'dır (`32/32`). Devstral kollarında üç alan da gerçek değerdir. Fark şuradan gelir: offline replay, kayıtta `null` olan alanı istem dosyasının varsayılanıyla doldurur. Örnekleme ayarları için kaynak ham JSONL'dir (`data/outputs/`), DB değil. Sayılar ve kararlar etkilenmez (not 2026-12-17, denetim bulgusu H12B-1).

## 7. Gelecek Çalışma

- RQ4 (tipli geri bildirim) ve RQ2/RQ3 ablasyonlarının düşünen ya da daha güçlü bir modelde tekrarı (kapı `G` geçilmedi).
- RQ5'in ikinci modelle tekrarı.
- Varyant kümesinin genişletilmesi (yama başına daha çok varyant), böylece `PGS = 1` sonucunun gücü artar.
- Tekrarlı koşu (aynı kolda birden çok örnek) ve kirlenmeye dayanıklı CVE seçimi (model eğitim tarihinden sonra yayımlanan açıklar).

## 8. Yeniden Üretim

| Kol | Ham çıktı (`data/outputs/`) SHA-256 | `stage-eval` |
|---|---|---|
| Devstral `t0` | `6907a9ed3ff7b357bf97ce7324a63d89c4cd193382641e697b2e7a93b47e332a` | — |
| Devstral `t07-n4` | `e6f42c46a198de2e825f7ea12736dc6c5bcb070d7468d2b04e63f0552bf336fe` | — |
| DeepSeek `t0` | `faee7a65482c1c10ca8e310c5654a2407a0e863f74bd2d0689cca575427f9ece` | — |
| DeepSeek keşif | `7416f4e8a92ba278fda660a09799961efb6a3b142917a9ff9be8b02c43e3bc51` | `7502d930…` |
| DeepSeek Faz 2 | `8259dd3de7d3cdb36a42945e28be9316714262143951ca2d2f394b8198dc2370` | `33c50deb77dff1bc` |
| Astra | `8455e4a9fd309d63bfdaf6095464c54f5bcd29151e73104bc6614c07c4c6f8d6` | `5993148afb854c6d` |

- Ham çıktılar git dışıdır (`data/outputs/`). Değerlendirme tabloları `data/results/mvp/<kol>/` altında izlenir.
- DB yedekleri (`data/aegis.db.bak_*`, her üretim ve içe alma öncesi) git dışıdır; SHA'ları tutulmadı, adları STATUS.md'dedir.
- Koşu kılavuzları: `docs/AEGIS_model2_kosu.md` (Devstral), `docs/AEGIS_model3_kosu.md` (DeepSeek, keşif, Faz 2), `docs/AEGIS_model4_kosu.md` (Astra).
- Üretim betikleri: `kaggle/generate_week12_devstral.py`, `scripts/generate_api_deepseek.py`, `scripts/generate_api_openai.py`.
- Toplam API maliyeti `3.445` USD (DeepSeek üç kol `0.829`: `0.072`, `0.463`, `0.293`; Astra `2.617`); Kaggle kolları ücretsiz katmanda.
