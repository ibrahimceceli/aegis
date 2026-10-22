# AEGIS — Kanıt derleyici: çevrimdışı değerlendirme (Hafta 7)

Tarih: 2026-10-22. Kaynaklar: `data/results/evidence_candidates/`, `evidence_embeddings/`,
`evidence_select/`, `evidence_ip/`, `evidence_baselines/`, `evidence_eval/` (betik
`scripts/evaluate_evidence.py`). Ölçütler ve kayıtlı hipotezler H1–H4 ölçümden önce
`data/results/evidence_eval/CRITERIA.md`'de (commit 537dac7, sha `428e27f1…`); hipotez metinleri
İbrahim onaylı ve ölçümden sonra değiştirilmedi. Sayılar pay/payda; küçük paydada ham sayı.
LLM kullanılmadı: bu rapor bağlam seçiminin düzeltme konumunu ne kadar içerdiğini ölçer,
onarım başarısını değil.

İş 3–4 kararlarını İbrahim'in yetkisiyle Claude aldı; iş 1, 2, 5, 6 kartları İbrahim onaylı
(STATUS.md "Kararlar", 2026-10-22).

## 1. Özet

- Plan 6.5'teki seçim, yani facility-location amacı ve maliyet-duyarlı açgözlü algoritma,
  kendi amacını neredeyse optimum çözüyor. 14 küçük örnekte tamsayı programlamaya göre boşluk
  en çok %0,90, ortanca %0,12 (84/84 optimal).
- Ama bu amaç düzeltme satırlarını iyi kapsamıyor.
  - `taint` kolunda, B=6 000'de, açgözlü değişen satırların 118/362'sini kapsıyor; embedding
    top-k 227/362'sini.
  - Eşleşmiş karşılaştırmada top-k 11 örnekte üstün, açgözlü 1 örnekte, 20 eşit
    (p = 13/2048 ≈ 0,006). **H1 tutmadı**, fark ters yönde.
- `loc` kolunda değişen satırlar tohum olarak verildiği hâlde açgözlü 151/362 satır kapsıyor.
  Naif kesme 357/362 kapsıyor. 102/103 tohum düğümü bütçeye tek başına sığarken açgözlü
  bunların 40/103'ünü seçiyor.
- Ölçülen olası neden: amaçtaki benzerlik terimi doyuyor (bölüm 6). Bu, K2'nin şu anki amaç
  tanımı için olumsuz bir bulgu. Amaç bu rapor için değiştirilmedi.

## 2. Hat

| İş | Ne | Sonuç |
|---|---|---|
| 1 | Aday küme U, tohumlar, mesafe, kişiselleştirilmiş PageRank | 15 009 düğüm; `taint` tohumu 15/32 örnekte, `loc` 32/32 |
| 2 | UniXcoder embedding'leri (yerel CPU) | 15 009 düğüm, kesilen 205; iki koşu bayt bayt aynı |
| 3 | f(S) = Σ_u w(u)·max_{v∈S} max(0, cos(u,v)); cb / uc / tek düğüm | 192 koşu; `final` 190/192 cb |
| 4 | Tamsayı programlama (PuLP 2.9.0 / CBC 2.10.3), \|U\| ≤ 200 | 84/84 optimal; boşluk en çok %0,90 |
| 5 | Tabanlar: naif kesme, embedding top-k, tam dosya | 576 koşu, 164 boş seçim |
| 6 | Düzeltme satırı kapsaması, eşleşmiş işaret testi | bu rapor |

Kollar:
- `taint`: lokalizasyon görmez. Tohumu yalnız taint çıktısıdır; 17/32 örnekte tohum yok ve
  ağırlık yalnız sorgu benzerliğinden gelir.
- `loc`: değişen satırların en iç düğümleri tohumdur, yani doğrudan prompt tabanının gördüğü
  lokalizasyon. Bu koldaki yüksek kapsama tanımdan gelir ve tutarlılık denetimi olarak okunur.

## 3. Ölçüt

Değişen satırlar `codegraph_audit_v2/coverage.tsv`'deki 173 aralıktan gelir: 362 satır,
32 örnek, 42 dosya. Satırın sahibi onu içeren en derin graf düğümüdür; satır, sahibi seçildiyse
kapsanmış sayılır. Üç düzey var:
- satır,
- aralık: aralığın bütün satırları kapsanmışsa,
- örnek: en az bir aralık kapsanmışsa ya da bütün aralıklar kapsanmışsa.

Boş seçimin kapsaması 0'dır. Düzeltme aralıkları yalnız bu değerlendirmede okundu; hiçbir
seçime geri beslenmedi.

## 4. Kapsama (B = 6 000)

| Yöntem | Kol | Satır | Aralık | Örnek (≥1) | Örnek (hepsi) | Birim | Ortanca birim (token) |
|---|---|---|---|---|---|---|---|
| Açgözlü `final` | taint | 118/362 | 45/173 | 15/32 | 5/32 | 2 585 | 52 |
| Embedding top-k | taint | 227/362 | 74/173 | 23/32 | 6/32 | 2 071 | 66 |
| Naif kesme | taint | 47/362 | 23/173 | 11/32 | 4/32 | 324 | 157 |
| Tam dosya | taint | 56/362 | 23/173 | 6/32 | 4/32 | 33 | 1 436 |
| Açgözlü `final` | loc | 151/362 | 57/173 | 17/32 | 7/32 | 2 568 | 53 |
| Embedding top-k | loc | 227/362 | 74/173 | 23/32 | 6/32 | 2 071 | 66 |
| Naif kesme | loc | 357/362 | 169/173 | 31/32 | 30/32 | 960 | 102 |
| Tam dosya | loc | 264/362 | 120/173 | 23/32 | 20/32 | 29 | 3 151 |
| Referans: direct-v2 istemi | — | 362/362 | 173/173 | 32/32 | 32/32 | — | — |

Okuma notları:
- Top-k tohum kullanmadığı için iki kolda aynıdır.
- direct-v2 düzeltme konumunu görüyor ve kendi bütçesiyle çalışıyor (istem tokeni ortanca
  3 864). Kapsaması tanım gereği tamdır; yalnız referanstır.
- `cb` her satırda `final` ile aynı ya da 1 örnek farklı (`paired.tsv`).
- Optimum (14 küçük örnek) `taint` kolunda 114/211 satır ve 11/14 örnek kapsıyor; `final` aynı
  örneklerde 13/14 eşitlik, 1 kazanma.

## 5. Kayıtlı hipotezler

Hepsi `taint` kolu, B = 6 000, eşleşmiş satır kapsaması. Karar kuralları `CRITERIA.md`'de
ölçümden önce yazıldı.

| | Hipotez | Sayım | Sonuç |
|---|---|---|---|
| H1 | Açgözlü `final`, embedding top-k'dan daha çok örnekte üstündür | kazanma 1, eşit 20, kaybetme 11 (p = 13/2048 ≈ 0,006) | **tutmadı** |
| H2 | Açgözlü `final`, naif kesmeden daha çok örnekte üstündür | kazanma 13, eşit 11, kaybetme 8 (p ≈ 0,38) | tuttu (karar kuralı: kazanma > kaybetme; fark anlamlı değil) |
| H3 | Tam dosya, dört yöntem arasında en düşük örnek kapsamasını (≥1 aralık) verir | tam dosya 6/32; naif 11/32, final 15/32, top-k 23/32 | tuttu |
| H4 | 14 küçük örnekte optimum ile `final` arasındaki satır kapsaması farkı anlamlı değildir | kazanma 1, eşit 13, kaybetme 0 (n_test = 1, p = 1) | tuttu; n_test = 1 olduğu için "fark yok" kanıtı değildir, test güçsüz |

H1'in sonucu bütçeden bağımsız: `final`–top-k `taint` kolunda B = 2 000'de 1/20/11, 4 000'de
0/20/12, 6 000'de 1/20/11. `loc` kolunda da top-k önde ama fark anlamlı değil (3/21/8, p ≈ 0,23).

## 6. Tanı: neden amaç kapsamaya dönüşmüyor

Bunlar ölçülmüş gözlemler; nedensellik iddiası değildir.

1. **Benzerlik terimi doyuyor.** UniXcoder vektörleriyle, örnek içindeki düğüm çiftlerinin
   ortanca %99,6'sında kosinüs pozitif. Örnek başına ortanca kosinüs 0,19–0,42, ortancası 0,28.
   Her düğüm her düğümü bir ölçüde "kapsıyor".
2. **Maliyet oranı küçük birimleri ödüllendiriyor.** Yukarıdaki doyma, maliyet-duyarlı oranla
   birleşince küçük birimler kazanıyor. Açgözlünün ortanca birimi 52–53 token; örnek başına
   ~80 düğüm seçiyor.
3. **`loc` tohumları atlanıyor.** Tohum düğümünün ortanca `own_tokens` değeri 242, 102/103'ü
   tek başına bütçeye sığıyor. Yine de açgözlü B = 6 000'de 40/103'ünü seçiyor.
4. **Sonuç kanıtla tutarlı.** Optimum da aynı amaçla aynı şeyi yapıyor (H4: 13/14 eşit).
   Sorun algoritmada değil, amaç tanımında.

## 7. Süre

- Açgözlü (üç algoritma birlikte, 3 tekrarın ortancası): örnek ve kol başına ortanca 0,009 /
  0,016 / 0,022 s (B = 2 000 / 4 000 / 6 000), en uzun 4,8 s (CVE-2024-52303, |U| 1 785).
- Tamsayı programlama (iş 4 süreleri, 14 küçük örnek): ortanca 0,3–1,1 s, en uzun 130 s
  (CVE-2024-53861, B = 4 000). Bir bütçedeki 14 örneğin toplamı en çok 323 s.
- Süreler `timing.tsv`'de; belirlenimci değil.

## 8. Yorum sınırları

- **LLM yok.** Kapsama yalnız düzeltme konumunun bağlamda olup olmadığını ölçer. Bağlamın
  onarımı kolaylaştırıp kolaylaştırmadığı (RQ2/RQ3) Hafta 8–10'da ölçülecek.
- **Kapsama lokalizasyon ölçüsüdür.** Düzeltme satırı dışındaki yararlı bağlamı, yani
  çağıranları ve sanitizer'ları ödüllendirmez. Bu, kapsamayı yerel düğümleri seçen yöntemlerin
  lehine çevirebilir.
- **32 örnek, çok sayıda eşitlik.** `taint` kolunun 17/32 örneği tohumsuz ve yalnız sorgu
  benzerliğine dayanıyor. CVE-2022-3102'de sorgu bilgisiz (advisory yok).
- **Tek embedding modeli.** Doyma bulgusu UniXcoder'a ve "max(0, cos)" benzerliğine özgü olabilir.
- **Optimum karşılaştırması yalnız küçük örneklerde** (14/32, |U| ≤ 200).

## 9. Sonraki adım için öneriler (karar İbrahim'in)

Hiçbiri bu raporda uygulanmadı. Uygulanırsa amaç yeni bir sürüm olarak tanımlanır, sonuçlar
ayrı raporlanır ve H1–H4 metinleri değişmez.

- Benzerlik terimine eşik ya da keskinleştirme: ör. max(0, cos − τ) ya da örnek içi sıra.
- `loc` kolunda tohumları zorunlu ekleyip kalan bütçeyi seçmek.
- Kapsama talebini yalnız tohum ve yakın düğümlerle sınırlamak (talep kümesi = U yerine
  tohum komşuluğu).
- Birim maliyetine sabit bir başlık payı eklemek; bu, küçük birim ödülünü azaltır.
