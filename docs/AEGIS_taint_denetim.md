# AEGIS — Taint çıkarımı denetimi (Hafta 6 iş 6)

Tarih: 2026-10-22. Kaynaklar: `data/results/taint_match/`, `taint_paths/`, `taint_sanitizers/`,
`taint_audit/` (betik `scripts/audit_taint.py`). Katalog v1 sha `966f3976…`, graf codegraph
`6f865b32fa70…`. Sayılar pay/payda; küçük paydada ham sayı.

İş 4–6 kararlarını, İbrahim'in verdiği yetkiyle Claude aldı (STATUS.md "Kararlar",
2026-10-22). Elle örneklemin etiketlerini Claude yazdı; **İbrahim kontrolü yapılmadı**.

## 1. Huni

| Adım | Örnek |
|---|---|
| Ölçülebilir örnek | 32 |
| CWE'si katalogda (taint akışına uyan) | 18 (14 `out_of_taint`) |
| Hem kaynak hem havuz eşleşmesi var | 11 (6 havuzsuz, 1 kaynaksız) |
| En az bir yol bulundu | 6 (5 yolsuz) |
| En az bir yolda sanitizer kanıtı | 1 (weak) |

İş 3: 1330 kayıt (kaynak 1000, broad 414; havuz 145; sanitizer 185, weak 166). İş 4: 81 yol
(0 kenarlı 48), yol bulunan havuz kaydı 35/145. İş 5: yol durumu strong 0, weak_only 1, none 80;
sanitizer kayıtlarının 184/185'i hiçbir yolda değil.

Yolsuz kalan katalog örnekleri: havuzsuz CVE-2018-7753 (CWE-79), CVE-2023-47163 (776),
CVE-2024-42353 (601), CVE-2025-46656 (1284), CVE-2025-57804 (93), GHSA-3gf5-cxq9-w223 (502);
kaynaksız CVE-2025-24359 (134); havuz ve kaynak var ama yol yok CVE-2021-32839, CVE-2023-30608
(ikisi CWE-1333), CVE-2024-56201, CVE-2024-56326, CVE-2025-27516 (Jinja).

## 2. Düzeltme konumunun kapsanması

Düzeltme yalnız satır aralığı olarak, `codegraph_audit_v2/coverage.tsv` üzerinden kullanıldı;
sonuç iş 2–5'e geri beslenmedi. Değişen aralık 173, örnek 32, değişen dosya 42.

| Küme | Aralık (exact) | Örnek (≥1 aralık) | Dosya | Düğüm | Maliyet (token) |
|---|---|---|---|---|---|
| C4: yol düğümleri | 5/173 | 3/32 | 7/42 | 33 | 24 556 / 1 851 006 |
| C3h: havuz + sanitizer düğümleri | 13/173 | 8/32 | 14/42 | 209 | 64 434 / 1 851 006 |
| C3: bütün eşleşme düğümleri | 46/173 | 16/32 | 28/42 | 643 | 220 524 / 1 851 006 |

`ancestor` kapsaması her kümede `exact` ile aynı çıktı (5, 13, 46): kümeler fonksiyon/çağrı
düzeyinde, aralıkların en iç düğümü de çoğunlukla fonksiyon ya da metot.

C4'ün kapsadığı 3 örnek: CVE-2019-10800 (aralık 2/3), CVE-2024-28102 (1/2), CVE-2025-58438
(2/7). Yollu 6 örnekte C4 aralıkların 5/22'sini, C3h 5/22'sini, C3 7/22'sini kapsıyor.
`out_of_taint` örneklerinde (91 aralık) C4 ve C3h boş; C3 (yalnız kaynak düğümleri) 26/91.

## 3. Elle örneklem

Ölçütler örneklemden önce `taint_audit/CRITERIA.md`'de; tohum 20261023. 51 öğenin hepsi
etiketli ve kanıtlı (`labels.tsv`, `label_summary.tsv`).

| Katman | Sonuç |
|---|---|
| Yol, 0 kenarlı | makul 0/10, makul_degil 10/10 |
| Yol, ≥1 kenarlı | makul 5/10, makul_degil 5/10 |
| Havuz kaydı | ilgili 7/15, ilgisiz 8/15 |
| Kaynak, specific | girdi 7/8, girdi_degil 1/8 |
| Kaynak, broad | girdi 4/7, girdi_degil 3/7 |
| Sanitizer kanıtı | etkisiz 1/1 |

- 0 kenarlı 10 yolun 9'u tek bir fonksiyondan (CVE-2025-58438 `File.download`). Yedisinde kaynak
  satırı havuz satırından sonra geliyor: iş 4 0 kenarlı yolda satır sırasına bakmıyor.
- ≥1 kenarlı makul 5 yol: CVE-2025-62800'de `txn_id` → HTML yanıtı (3), CVE-2025-58438'de
  `IA_CONFIG_FILE` → `os.mkdir` ve `parse_args` → `open`. Makul olmayanlarda değer başka bir
  argümana ya da yalnız bir koşula gidiyor (ör. CVE-2023-6681'de JWE başlığı `zip` koşulunu
  belirliyor, `decompress`'in argümanı başlık değil).
- İlgisiz 8 havuzun 6'sı CWE-1333'te `?.match` / `?.split` öznitelik kalıplarına takılan sqlparse
  `Token.match` ve `str.split`; diğer ikisi argümansız `bytearray()` ve veri kopyalayan `bytes()`.
- Girdi olmayan 4 kaynak: giden isteğin kendi başlıkları (httpx `auth_flow`) ve projenin kendi
  dosyalarını okuyan `read()` (setup.py ×2, docs/conf.py).

## 4. Sınırlamalar

1. **0 kenarlı yolda sıra yok.** Aynı fonksiyondaki her kaynak-havuz çifti yol sayılıyor; satır
   sırası ve değişken bağı aranmıyor (`defuse_link` 0/48). Örneklemde 0 kenarlı yolların 10/10'u
   makul değil.
2. **Öznitelik kalıpları çok geniş.** `?.match`, `?.split`, `?.read` gibi kalıplar aynı adlı
   başka nesnelere takılıyor (havuz örnekleminde ilgisiz 8/15'in 6'sı).
3. **Havuzsuz örnekler.** Katalog CWE'li 18 örneğin 6'sında havuz eşleşmesi yok; katalog
   dondurulduğu için (karar d) eklenmedi.
4. **Sanitizer kanıtı neredeyse yok.** Konum kuralı akışa duyarsız ve yalnız yol düğümlerine
   bakıyor; sanitizer kayıtlarının 184/185'i yol dışında. "Yollar temizlenmemiş" diye okunmamalı.
5. **Takma ad tek adım, gölgeleme yok sayılıyor** (iş 3); `taint_catalog.py` docstring'i hâlâ
   "takma ad çözümü yoktur" diyor (katalog modülü dondu, anlam `taint_match.py`'de).
6. **Denetim betiği notları** (reviewer): bilinmeyen kaynak `flag`'i örneklem havuzundan sessizce
   düşer (gerçek veride yok: 586 + 414 = 1000); `paths;…` ve `evidence;rows` özet satırları oran
   değil sayıdır.

## 5. Yorum sınırları

- Elle örneklem küçük (katman başına 7–15); havuz düzeyinde oran ya da güven aralığı verilmez.
- Etiketleri tek kişi (Claude) verdi; İbrahim kontrolü yapılmadı.
- Kapsama düzeltme konumuna göre ölçüldü: düzeltmenin değiştirdiği yer zafiyetin tek açıklaması
  değil; kapsanmayan aralık "yanlış kanıt" anlamına gelmez.
- Örnekler bağımsız değil (aynı proje birden çok CVE ile: jwcrypto ×3, Jinja ×3, sqlparse ×2).
- Bu sonuçlar Hafta 7 kanıt derleyicisinin girdisidir; taint çıkarıcının tek başına bağlam
  seçimi için yeterli olup olmadığı Hafta 7'de tabanlarla (naif kesme, embedding top-k, tam
  dosya) karşılaştırılarak ölçülür.
