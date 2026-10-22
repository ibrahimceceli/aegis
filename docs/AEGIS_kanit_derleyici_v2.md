# AEGIS — Kanıt derleyici amaç v2: çevrimdışı değerlendirme (Hafta 7, keşifsel)

Tarih: 2026-10-22. Kaynaklar: `data/results/evidence_select_v2/` (iş 7) ve
`data/results/evidence_eval_v2/` (iş 8, betik `scripts/evaluate_evidence_v2.py`). Ölçütler ve kayıtlı
hipotezler H5–H7 ölçümden önce `data/results/evidence_eval_v2/CRITERIA.md`'de (commit 8c27043, sha
`413e059d…`). Hipotez metinleri İbrahim onaylı ve ölçümden sonra değiştirilmedi. Sayılar pay/payda;
küçük paydada ham sayı. LLM kullanılmadı.

v1 raporu `docs/AEGIS_kanit_derleyici.md` ve H1–H4 sonuçları değişmedi; bu rapor onları yalnız
aktarır.

## 0. Keşifsel uyarı

v2, v1'in sonuçları görüldükten sonra tasarlandı. Bu yüzden:
- Ayrılmış bir test kümesi yok. v2'nin bu 32 örneğe aşırı uyum riski var.
- Bulgular bir sonraki tasarım için öneridir, doğrulanmış sonuç değildir.
- Tasarım yalnız düzeltme kapsamasından bağımsız tanıya dayandı: benzerlik doyması ve `loc`
  tohumlarının atlanması.
- Parametreler ölçümden önce sabitlendi: τ yüzdeliği 50/75/90 (ana 90), zorunlu tohum sınırı B/2.
  Kapsamaya göre ayarlanmadı. Duyarlılık değerlerinin hepsi aşağıda.

## 1. Özet

- **Önce tohumlar (v2b) işe yarıyor.**
  - `loc` kolunda, B = 6 000'de, satır kapsaması v1'de 151/362 iken v2b'de 324/362.
  - Bu kolda v2, v1'e karşı 21 örnekte kazanıyor, 1 örnekte kaybediyor, 10 örnekte eşit.
- **Keskin benzerlik (v2a) neredeyse hiçbir şey değiştirmiyor.**
  - Satır kapsaması v1 ile aynı ya da birkaç satır farklı; eşleşmiş farklar 0–1 örnek.
  - v2'nin kazancı tümüyle v2b bileşeninden geliyor.
- **`taint` kolunda top-k hâlâ önde.**
  - v2 149/362, top-k 227/362; eşleşmiş 3 kazanma / 19 eşit / 10 kaybetme.
  - H5 tutmadı.
  - v2, v1'den daha çok örnekte üstün (5/26/1), ama fark anlamlı değil (p ≈ 0,22).

## 2. Kapsama (B = 6 000; ana τ = 90)

| Yöntem | Kol | Satır | Aralık | Örnek (≥1) |
|---|---|---|---|---|
| v1 `final` | taint | 118/362 | 45/173 | 15/32 |
| v2a (yalnız keskin benzerlik) | taint | 122/362 | 49/173 | 15/32 |
| v2b (yalnız önce tohumlar) | taint | 145/362 | 51/173 | 18/32 |
| **v2** (ikisi birden) | taint | 149/362 | 55/173 | 18/32 |
| Embedding top-k | taint | 227/362 | 74/173 | 23/32 |
| v1 `final` | loc | 151/362 | 57/173 | 17/32 |
| v2a | loc | 147/362 | 53/173 | 17/32 |
| v2b | loc | 324/362 | 151/173 | 31/32 |
| **v2** | loc | 324/362 | 151/173 | 31/32 |
| Embedding top-k | loc | 227/362 | 74/173 | 23/32 |

Karşılaştırma için iş 6'dan: `loc` kolunda naif kesme 357/362 satır, tam dosya 264/362.
`loc` kolunda değişen satırlar tohum olarak verilir. Bu yüzden bu kolun kapsaması tanımdan gelir
ve bir tutarlılık denetimidir: v2 tohumları geri kazanıyor, ama tohumları sırayla dolduran naif
kesmenin hâlâ gerisinde.

`taint` kolunda bütçeye göre satır kapsaması (B = 2 000 / 4 000 / 6 000):
- v1: 50 / 73 / 118
- v2: 54 / 102 / 149
- top-k: 123 / 175 / 227

## 3. τ duyarlılığı (bütün değerler, B = 6 000)

| Varyant | Kol | τ = 50 | τ = 75 | τ = 90 |
|---|---|---|---|---|
| v2 satır | taint | 145/362 | 143/362 | 149/362 |
| v2 satır | loc | 324/362 | 324/362 | 324/362 |
| v2a satır | taint | 118/362 | 116/362 | 122/362 |
| v2a satır | loc | 151/362 | 151/362 | 147/362 |

v2 – top-k eşleşmiş sayımları (`taint`, kazanma/eşit/kaybetme):
- τ = 50: 2/19/11
- τ = 75: 2/18/12
- τ = 90: 3/19/10

Hiçbir τ değeri top-k'yı geçmiyor; ana değer (90) en iyisi olduğu için seçilmedi, önceden sabitti.

## 4. Kayıtlı hipotezler

Hepsi B = 6 000, ana τ = 90, 32 örnekte eşleşmiş satır kapsaması. Hipotezlerin n'i 32/32 (beklenen
paydadan sapma yok). Karar kuralı: kazanma > kaybetme; p raporlanır, karara girmez.

| | Hipotez | Kazanma / eşit / kaybetme | p (kesin, iki yönlü) | Sonuç |
|---|---|---|---|---|
| H5 | `taint` kolunda v2 `final`, embedding top-k'dan daha çok örnekte üstündür | 3 / 19 / 10 | 189/2048 ≈ 0,09 | **tutmadı** |
| H6 | `loc` kolunda v2 `final`, v1 `final`'dan daha çok örnekte üstündür | 21 / 10 / 1 | 23/2 097 152 ≈ 1,1·10⁻⁵ | tuttu |
| H7 | `taint` kolunda v2 `final`, v1 `final`'dan daha çok örnekte üstündür | 5 / 26 / 1 | 7/32 ≈ 0,22 | tuttu (karar kuralına göre; fark anlamlı değil, n_test = 6) |

v1 hipotezleri (iş 6, değişmedi): H1 tutmadı (v1 – top-k 1/20/11), H2 tuttu, H3 tuttu, H4 tuttu
(n_test = 1).

## 5. Yorum

1. **Fark "önce tohumlar"dan geliyor.** v1'in `loc` kolundaki düşüklüğünün nedeni, açgözlünün
   tohum düğümlerini bırakmasıydı. Onları zorunlu kılmak bu açığı büyük ölçüde kapatıyor
   (151 → 324/362).
2. **Keskinleştirme doymayı düzeltmiyor.** Ana benzerlik terimini 90. yüzdeliğin üstüyle
   sınırlamak seçimi neredeyse değiştirmiyor. Seçim tarafında da birim sayısı ~2 565'te kaldı
   (iş 7). Olası açıklama, test edilmedi: maliyet-duyarlı oran, kapsama değeri ne olursa olsun
   küçük birimleri öne çıkarıyor.
3. **Lokalizasyonsuz kolda sorgu benzerliğine göre sıralama daha iyi.** `taint` kolunda
   facility-location amacı, v2'de bile, düzeltme satırlarına top-k'dan daha az ulaşıyor. Taint
   tohumlarının düzeltme konumunu az kapsaması (Hafta 6: C4 5/173 aralık) bunun bir parçası.

## 6. Yorum sınırları

- Keşifsel; aşırı uyum riski (bölüm 0).
- LLM yok. Kapsama yalnız lokalizasyon ölçüsüdür, onarım yararını ölçmez (RQ2/RQ3 Hafta 8–10).
- `loc` kolu kapsaması tohum tanımından gelir.
- v2 için tamsayı programlama ve eniyilik boşluğu ölçülmedi (kapsam dışı).
- Tek embedding modeli (UniXcoder). CVE-2022-3102'de sorgu bilgisiz.

## 7. Sonraki adım için seçenekler (karar İbrahim'in)

Hiçbiri bu raporda uygulanmadı.
- Hafta 8 hattında `taint` kolu için bağlam seçimi: top-k ya da v2. Bu raporun verisi top-k'yı
  destekliyor, ama karar LLM ile onarım ölçülünce (RQ3) verilmeli.
- Maliyet-duyarlı oranın küçük birim eğilimi için ayrı bir tanı: birim başına sabit pay ya da
  birim alt sınırı. Bu da yeni sürüm ve ayrı rapor demek.
