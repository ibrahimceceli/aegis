# AEGIS: Kod grafı denetimi (Hafta 5 iş 5)

Tarih: 2026-10-22. Kapsam: ölçülebilir 32 örneğin zafiyetli sürümünden kurulan kod grafı
(`data/graphs/`, özet `data/graphs/summary.tsv`). Bu belge grafın Hafta 6 (taint yolu) ve
Hafta 7 (bütçe kısıtlı bağlam seçimi) için ne kadar güvenilir olduğunu ölçer. Hedef bir oran
yoktu; ölçülen neyse o yazılıdır. Küçük paydalarda yüzde yerine ham sayı verilir.

Kaynaklar:
- `scripts/audit_codegraph.py`: kapsama, oranlar, örneklem ve etiket özeti. Betiğin sha256'sı
  örneklem çekilmeden önce kaydedildi (`95679a0a47da…`). İki koşunun beş çıktısı bayt bayt aynı.
- `data/results/codegraph_audit/`: `CRITERIA.md`, `coverage.tsv`, `rates.tsv`, `strata.tsv`,
  `sample.tsv`, `labels.tsv`, `label_summary.tsv`, `review.tsv`.
- Grafın kendisi: `aegis/codegraph.py` (sha256 `3a0472cfda75…`), ayrıştırıcı Python 3.12.3,
  tokenizer Qwen2.5-Coder (`c0382117ea32…`).

## 1. Graf özeti

| Ölçü | Sayı |
|---|---|
| Test dışı dosya / ayrışan / hata | 1101 / 1098 / 3 |
| Düğüm (modül, sınıf, fonksiyon, metot) | 14 925 (1098, 2493, 2566, 8768) |
| `contains` kenarı | 13 827 |
| `calls` kenarı / toplam çağrı | 14 261 / 48 601 |
| `imports` kenarı / toplam içe aktarma birimi | 8 577 / 12 885 |
| `defuse` kaydı | 108 071 |

Ayrıştırılamayan 3 dosyanın hepsi CVE-2024-42353'te ve `docs/*-example-code/` altında (Python 2
sözdizimi). Örnekler bağımsız değildir: aynı proje birden çok CVE ile gelir (jinja2, sqlparse,
jwcrypto, authlib, aiohttp, fastmcp gibi). İki GHSA örneğinin sayıları birebir aynıdır.

## 2. Hata konumunun kapsanması

Konum, düzeltmenin değiştirdiği satır aralıklarıdır (`export.jsonl`). Yalnız bu denetimde
kullanıldı; grafa yazılmadı ve modele verilmez.

- Değişen dosya 42; 42'si test dışı ve ayrışıyor.
- Değişen aralık 173; 173'ü bir düğümün içinde (kapsanmayan 0).
- Aralığı kapsayan en iç düğüm: metot 62, modül 52, fonksiyon 51, sınıf 8 (payda 173).
- En iç düğüm fonksiyon ya da metot olan 113 aralıkta düğüm maliyeti en az 23, ortanca 286,
  en çok 5 822 token. Bunların 40'ının gelen, 15'inin giden `calls` kenarı yok.
- En iç düğüm modül olan 52 aralık (23 örnek): değişiklik herhangi bir fonksiyonun dışında
  (içe aktarma, sabit, üst düzey kod). Bu aralıklarda en küçük birim bütün dosyadır: en az 13,
  ortanca 4 632, en çok 13 868 token.

Yorum: graf hata konumunu her zaman bir düğümle yakalıyor. Ama aralıkların 52/173'ünde en iç birim
modülün tamamı. Bütçe kısıtlı seçimde (Hafta 7) bu aralıklar için düğüm düzeyinde bir parça yok;
`own_tokens` ya da satır penceresi gibi bir alt birim gerekebilir.

## 3. Çözüm oranları (bütün örnekler)

Çağrılar (payda 48 601):

| Sonuç | Sayı |
|---|---|
| Kenar, kural (a) aynı modül/kapsam | 3 213 |
| Kenar, kural (b) `from` ile içe aktarılan düğüm | 4 311 |
| Kenar, kural (c) `self.m`/`cls.m` | 5 878 |
| Kenar, kural (d) `mod.f` | 859 |
| **Kenar toplam** | **14 261** |
| Çözümsüz `attr_unknown` (`obj.m()`) | 17 802 |
| Çözümsüz `builtin` | 9 424 |
| Çözümsüz `external` | 5 939 |
| Çözümsüz `name_unknown` | 994 |
| Çözümsüz `dynamic` | 95 |
| Çözümsüz `ambiguous` | 86 |
| **Çözümsüz toplam** | **34 340** |

Kenarların 143/14 261'i öz kenar (çağıran = çağrılan). Örnek başına kenar/çağrı en düşük 0,13
(CVE-2023-47163, payda 141), ortanca 0,26 (32 örneğin 16. ve 17. değerinin ortalaması), en yüksek 0,39 (örnek başına pay ve payda
`rates.tsv`'de).

İçe aktarma birimleri (payda 12 885): kenar 8 577 (`import` 66, `import_from` 8 511); çözümsüz
4 308 (`external` 3 583, `not_node` 676, `unresolved` 29, `ambiguous` 11, `star` 9). Öz kenar
25/8 577 (paket `__init__.py` içindeki `from . import sub`).

## 4. Elle örneklem

Tohum `20261022`; katman başına seçim öğe anahtarının ve tohumun sha256'sına göre (Python
sürümünden ve okunma sırasından bağımsız). Etiketleme ölçütleri (`CRITERIA.md`) örneklemden önce
yazıldı ve sonra değiştirilmedi. Etiketleri Claude kaynağı okuyarak verdi; İbrahim sabit tohumla
seçilen 10 satırı (`review.tsv`, 8 katmanın hepsinden) kontrol etti ve 10/10 katıldı.

### 4.1 Kenar doğruluğu

| Katman | Havuz | doğru | yanlış | belirsiz |
|---|---|---|---|---|
| calls (a) | 3 213 | 15/15 | 0/15 | 0/15 |
| calls (b) | 4 311 | 15/15 | 0/15 | 0/15 |
| calls (c) | 5 878 | 11/15 | 0/15 | 4/15 |
| calls (d) | 859 | 15/15 | 0/15 | 0/15 |
| imports | 8 577 | 15/15 | 0/15 | 0/15 |

75 kenarda `yanlış` çıkmadı. Dört `belirsiz`in hepsi jinja2'de `CodeGenerator` içinden yapılan
`self.write(...)` çağrısı: depoda `TrackingCodeGenerator(CodeGenerator)` (`meta.py:15`) `write`
metodunu eziyor; kural (c) çevreleyen sınıfın metoduna bağlar, alt sınıf örneğinde çağrı başka
yere gider. Bu, kural (c)'nin bilinen yaklaşıklığıdır (tip çıkarımı yok).

### 4.2 Kaçırılan kenarlar (duyarlılık göstergesi)

| Katman | Havuz | bağlanabilir | bağlanamaz | belirsiz |
|---|---|---|---|---|
| `attr_unknown` | 17 802 | 1/15 | 11/15 | 3/15 |
| `name_unknown` | 994 | 1/10 | 8/10 | 1/10 |

- `attr_unknown`: bağlanamayan 11 çağrının hepsi yerleşik tür ya da dış kütüphane metodu (list,
  dict, set, bytes, argparse, logging, lxml, cryptography, httpx). Bağlanabilen 1 çağrı yerel
  değişkenin dönüş tipinden okunabiliyor (`new_stream.locally_pushed()` →
  `H2Stream.locally_pushed`). Belirsiz 3'ü kayıt sözlüğünden gelen sınıf, protokol ve türü
  okunamayan öznitelik.
- `name_unknown`: bağlanamayan 8'in 6'sı modül düzeyi `namedtuple` ataması (düğüm değil), 1'i
  `opj = os.path.join` takma adı, 1'i `is_test=1` işaretli bir dosyadaki ad. Bağlanabilen 1'i
  aşağıdaki namespace paketi sınırından geliyor.

Bu örneklem çözümsüzlerin çoğunun gerçekten depo dışı olduğunu gösteriyor, ama paydalar küçük
(15 ve 10). Bu yüzden havuzlara oran olarak genellenmez.

### 4.3 Defuse

10/10 `doğru` (parametre, atama, demet hedefi, `for` hedefi). Bu denetim yalnız satırların
doğruluğuna baktı; akışa duyarsızlıktan gelen ulaşmayan çiftler kapsam dışında.

## 5. Bulunan sınırlamalar

1. **Namespace paketi.** Modül adı kuralı (ilk `__init__.py`'siz üst dizinden başla) `__init__.py`
   içermeyen ara dizinlerde paketi yanlış köke bağlar. CVE-2025-62800'de `src/fastmcp/contrib/`
   böyle; `contrib/mcp_mixin/` altındaki modüller `mcp_mixin.*` adını alıyor ve
   `from fastmcp.contrib.mcp_mixin import ...` çözülemiyor (örnek: `example.py:30`
   `@mcp_prompt()`). Kural ölçümden önce onaylandığı için değiştirilmedi.
2. **`is_test` sezgisi iki yönde yanılıyor.** `jwcrypto/tests-cookbook.py` bir test dosyası ama
   `is_test=0` (grafta düğüm olarak var; örneklemde `calls_b-11` ve `calls_d-04` bu dosyadan).
   `aiohttp/test_utils.py` kütüphane kodu ama `is_test=1` (grafta yok). Birincisi önemli: test
   dosyalarının grafa girmemesi, exploit testinin bağlama sızmaması için alınmış bir karardı.
   Hafta 6–7'de bağlam seçimine girmeden önce ele alınmalı.
3. **Kural (c) alt sınıf ezmesini görmez.** 4/15 `belirsiz` buradan.
4. **Modül düzeyi değişikliklerin en küçük birimi dosyadır.** Değişen aralıkların 52/173'ü.
5. **Modül düzeyi atamalar düğüm değildir** (`namedtuple`, takma adlar). Bu adlara yapılan
   çağrılar `name_unknown` olur.

## 6. Yorum sınırları

- Elle örneklem katman başına 15 (bir katmanda 10). Kesinlik için "örneklenen 75 kenarda yanlış
  yok" denebilir; havuz düzeyinde bir hata oranı tahmini ya da güven aralığı verilmez.
- Etiketleri tek kişi (Claude) verdi; İbrahim'in kontrolü 10 satırla sınırlı (10/10 uyum).
- Ayrıştırıcı Python 3.12, projeler 3.11 ile koşuldu. 3.12'nin ayrıştıramadığı 3 dosyanın üçü de
  Python 2; 3.11 ile farklı ayrışan dosya olup olmadığı sınanmadı.
- Örnekler bağımsız değil (aynı proje birden çok CVE ile); toplam sayılar proje ağırlıklıdır.

## 7. Ek: Hafta 6 iş 1 sonrası graf (2026-10-22)

Bölüm 5'teki 1. ve 2. sınırlama Hafta 6 iş 1'de giderildi (İbrahim onayı, 2026-10-22). Bölüm 1–6
Hafta 5 grafının (codegraph `3a0472cfda75…`) kaydı olarak değiştirilmedi; o graf git dışı
`data/graphs_h5/`'te saklı. Elle örneklem yeni grafta yeniden çekilmedi; `calls_b-11` ve
`calls_d-04` artık graf dışı olan `jwcrypto/tests-cookbook.py`'den geliyordu.

- **`is_test`.** Ad kuralı genişledi (`tests_*` dizin parçası, `tests-*` dosya adı) ve gerekçeli
  `IS_TEST_OVERRIDES` tablosu eklendi (`scripts/export_sources.py`). Manifestte 12 satır değişti
  (`data/results/codegraph_audit_v2/relabel.tsv`): 7 dosya 0 → 1 (`jwcrypto/tests-cookbook.py` ×3,
  `tests_website/*.py` ×3, `docs/doctests.py`), 5 dosya 1 → 0 (`src/jinja2/tests.py` ×3,
  `aiohttp/test_utils.py`, `src/fastmcp/utilities/tests.py`). Diğer sütunlar ve sıra aynı.
  Manifestteki 32 exploit test dosyasının 32'si `is_test=1`.
- **Modül adı.** Ad, `__init__.py` içeren en üstteki atadan başlıyor. Değişen ad 26/1099, hepsi
  CVE-2025-62800 (`fastmcp.contrib.*`); modül adı çakışması 5 → 3 (`openapi`, `sampling`
  çözüldü).
- **Yeni graf** (codegraph `6f865b32fa70…`; iki koşuda 32 JSON ve `summary.tsv` bayt bayt aynı):
  test dışı dosya 1099, ayrışan 1096, hata 3; düğüm 15 009 (önce 14 925); çağrı kenarı
  13 981/47 926 (önce 14 261/48 601); içe aktarma kenarı 8 650/12 978 (önce 8 577/12 885);
  defuse 107 279. Sayılar 10 örnekte değişti, 22'sinde aynı (`graph_diff.tsv`). En büyük
  farklar: jwcrypto'nun üç örneğinde −22 düğüm ve −116 çağrı kenarı; CVE-2024-52303'te +77 düğüm;
  Jinja'nın üç örneğinde +24 fonksiyon düğümü (yerleşik testler sözlükle kaydedildiği için çağrı
  kenarı +0); CVE-2025-62800'de +50 içe aktarma kenarı.
- **Kapsama ve oranlar** (`codegraph_audit_v2/coverage.tsv`, `rates.tsv`): `coverage.tsv` Hafta 5
  denetimiyle bayt bayt aynı (173/173; değişen dosyaların hiçbiri yeniden etiketlenmedi). Örnek
  başına çağrı çözüm oranı en düşük 0,13 (CVE-2023-47163, 19/141), ortanca 0,26, en yüksek 0,38
  (CVE-2025-61920, 1461/3806).
