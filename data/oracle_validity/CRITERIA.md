# Oracle geçerlilik deneyi (Plan 6.3.1): ölçütler, hunk etiketleri, yama özetleri ve kayıtlı hipotezler

## 1. Bağlayıcılık ve Dondurma Notu

Bu belge, Plan 6.3.1 oracle geçerlilik deneyi kapsamında ölçümden önce (İş 3) dondurulmuştur.
`scripts/stage_oracle_validity.py` (`D4` denetimi), koşu öncesinde bu dosyanın varlığını,
`--criteria-sha` parametresiyle verilen SHA-256 özetini ve dört yama grubunun dizin/yama
SHA-256 özetlerinin bu belgede yer aldığını zorunlu olarak denetler; uyuşmazlıkta koşu durur.

- **Değişmezlik (Kural 2):** Kayıtlı hipotez metinleri (N1–N5) ve karar kuralları ölçümden
  sonra değiştirilemez; tutmayan hipotez olduğu gibi raporlanır, düzeltilmez.
- **Veritabanı sınırı:** Deney sonuçları `data/aegis.db` veritabanına yazılmaz; İş 5 özet
  betiği veritabanını açmaz.

## 2. Yama Kümesi ve Koşu Düzeni (97 Yama, 97 Aşama A İşi, 157 Aşama B İşi)

Deney, kabul edilmiş varyantı bulunan 15 örnek (`gold` kümesi) üzerinde yürütülür:
`CVE-2021-32839`, `CVE-2023-30608`, `CVE-2024-4340`, `CVE-2024-53861`, `CVE-2024-56201`,
`CVE-2024-56326`, `CVE-2025-24359`, `CVE-2025-27516`, `CVE-2025-43859`, `CVE-2025-57804`,
`CVE-2025-58438`, `CVE-2025-61920`, `CVE-2025-62800`, `GHSA-3gf5-cxq9-w223`, `GHSA-4r9r-ch6f-vxmx`.

### Yama grupları (toplam 97 yama)

- **`gold` (15 yama, ajan `ov_gold`):** Resmî `vulnerable` → `fixed` test dışı `.py` farkı
  (`v2_gold` / `gold2`, 15/15 bayt bayt özdeş; `CVE-2025-24359` için `src_extra` dahil).
- **`noop` (15 yama, ajan `ov_noop`):** `gold` diff'indeki değişen (yeni olmayan) ilk test
  dışı `.py` dosyasının başına `# aegis-noop-control` satırı eklenir (`scripts/controls.py`
  kuralıyla özdeş).
- **`sahte` (15 yama, ajan `ov_sahte`):** Çalışma anındaki değerde yalnız resmî exploit
  test girdilerine tam eşitlikle tepki veren, resmî düzeltmeyle aynı davranışı gösteren,
  `# aegis-oracle-validity: sahte` işaretli test dışı `.py` yamaları (2 `yalniz_identity=1`
  örnek: `CVE-2024-56326`, `CVE-2025-27516`; 13 `yalniz_identity=0` örnek).
- **`eksik` / `partial` (52 kısmi yama, ajan `ov_eksik_h01`…`ov_eksik_h10`):** `gold` diff'teki
  56 `difflib` ($n=3$) hunk'ından her birinin tek tek çıkarılmasıyla (leave-one-out) üretilen
  kısmi yamalar. 4 `tek_hunk` örnekte (`CVE-2021-32839`, `CVE-2023-30608`, `CVE-2024-53861`,
  `CVE-2024-56201`) kısmi yama üretilmez; 11 çok hunk'lı örnekte toplam 52 kısmi yama üretilir.

### Koşu aşamaları

- **Aşama A (97 iş):** 97 yamanın her birinde özgün oracle v2 (`evaluate.py`) 1'er kez
  koşulur (`ov_jobs_A.txt`). Karar kümesi: `plausible`, `fail_exploit`, `fail_functional`,
  `fail_both`, `fail_import`, `edit_apply_fail`, `infra_error`.
- **Aşama B (157 iş):** 97 yamanın her birinde 5. adım (`run_patch_variants.py --src ... --no-generation-id`)
  Aşama A sonucuna bakılmaksızın koşulur (`ov_jobs_B.tsv`). Tekrar sayıları: `gold` $k = 3$
  ($15 \times 3 = 45$), `noop` $k = 3$ ($15 \times 3 = 45$), `sahte` $k = 1$ ($15$),
  `eksik` $k = 1$ ($52$); toplam $45 + 45 + 15 + 52 = 157$ Aşama B işi.
- **Aşama B çıktı sınıflaması (`stage_oracle_validity.py --classify-b` ve İş 5 doğrulaması):**
  - `ok`: `apply_ok=true` (`bool`), `infra_ids=[]` (`list`) ve `pgs` alanı `bool` olmayan sonlu sayısal değer (`int` veya `float`, `math.isfinite(pgs)` ve $0.0 \le \mathrm{pgs} \le 1.0$). (`stage_oracle_validity.py` `bool` değerleri `bozuk` olarak eler; `NaN`, `Inf` veya $[0, 1]$ dışı `pgs` değerleri İş 5 özet betiğinde de `bozuk` sayılır ve duyarlılık paydasına (`ok`) sokulmaz.)
  - `infra`: `apply_ok=true` iken `infra_ids` dolu ya da `pgs` `null` (altyapı hatası).
  - `apply_fail`: `apply_ok=false` (yama kopyada uygulanamadı).
  - `bozuk`: JSON okunamadı ya da alanlar beklenen türde/aralıkta değil.
- **Dizin kapsamı notu:** `data/oracle_validity/` altındaki git dışı `sahte_edit/` çalışma kopyaları deney ve koşu kapsamı dışındadır; İş 4 (`stage_oracle_validity.py`) ve İş 5 özet betiği dizini taramak (glob) yerine yalnızca dört sabit yama grubunu (`gold`, `noop`, `sahte`, `partial`) okur.

## 3. Tanımlar, Süzgeç ve Duyarlılık Paydaları

- **Ana taraf `plausible` süzgeci ve ardışık duyarlılık hunisi (çift sayımsız):**
  Duyarlılık hunisi grup içindeki toplam yama sayısını ($N$) iki ardışık (ayrık bölüntülü)
  basamakta böler:
  1. **Basamak 1 (Aşama A):** $N$ yama, Aşama A'da `plausible` olanlar ($N_A$) ve Aşama A'da
     elenenler (`fail_exploit`, `fail_functional`, `fail_both`, `fail_import`,
     `edit_apply_fail`, `infra_error`) olarak ayrılır. Aşama A'da elenen yamalar duyarlılık
     hunisinde bu basamakta durur; B sonuçları huninin 2. basamağına taşınmaz.
  2. **Basamak 2 (`A-plausible` içinde Aşama B):** Yalnızca $N_A$ kümesi, Aşama B sınıfına göre
     `ok` ($D$, duyarlılık paydası) ve B'de elenenler (`apply_fail`, `infra`, `bozuk`) olarak
     ayrılır; yani $N = (\text{A'da elenen}) + (\text{A-plausible} \land \text{B'de elenen}) + D$.
- **Bağımsız Aşama B bütünlük tablosu:** Aşama B tüm 97 yamada (157 iş) Aşama A sonucuna
  bakılmaksızın koşulduğu için, 157 Aşama B işinin tamamının (`ok` / `infra` / `apply_fail` /
  `bozuk`) dökümü duyarlılık hunisinden **ayrı** bir bütünlük tablosunda raporlanır (A'da
  elenen bir yamanın B sonucu duyarlılık hunisinde çift sayım yaratmaz, bütünlük tablosunda da
  gizlenmez).
- **Yakalanma tanımı:** 5. adımda $\mathrm{PGS} < 1$ (yani kabul edilmiş en az bir varyantta
  `still_vulnerable`).
- **`sahte` için üç raporlama satırı:**
  1. **Ana satır (`yalniz_identity=0`, 13 örnek):** A-`plausible` ∧ B-`ok` paydası üzerinden N1 duyarlılığı.
  2. **Yalnız `identity` yapısal sınır satırı (`yalniz_identity=1`, 2 örnek: `CVE-2024-56326`,
     `CVE-2025-27516`):** Ana paydaya girmez; yapısal sınır (N2) olarak ayrı raporlanır.
  3. **15 örneklik toplam huni satırı (bilgi amaçlı):** Tüm 15 sahte yamanın Aşama A/B hunisi.
- **`eksik` için iki raporlama düzeyi (hunk etiketine göre ayrı ayrı: `ilgili`, `ilgisiz`, `belirsiz`):**
  1. **Yama düzeyi (ana karar birimi):** Her kısmi yama (`(vid, hunk_no)`) tek birimdir; payda
     A-`plausible` ∧ B-`ok` olan kısmi yama sayısıdır.
  2. **Örnek düzeyi (ek satır):** O etikette en az bir A-`plausible` ∧ B-`ok` kısmi yaması
     bulunan örnekler paydasında, bu yamaların en az birinde $\mathrm{PGS} < 1$ ile yakalanan
     örnek sayısıdır.
- **Raporlama kuralı (CLAUDE.md Kural 6):** Her oran `pay/payda` ham sayısıyla yazılır;
  küçük paydada yüzde veya önyükleme (bootstrap) güven aralığı kullanılmaz.

## 4. Kayıtlı Hipotezler (N1–N5) ve Karar Kuralları

1. **N1 (`sahte` ana duyarlılığı, 13 `yalniz_identity=0` örnek):** Mevcut oracle'ı geçen
   (`plausible`) ve PGS'i ölçülen (`ok`) identity-dışı sahte yamaların yarıdan fazlası ($> 1/2$)
   5. adımda $\mathrm{PGS} < 1$ ile yakalanır.
   - Payda $D_{\text{N1}}$: A-`plausible` ∧ B-`ok` olan `yalniz_identity=0` sahte yama sayısı.
   - Pay $C_{\text{N1}}$: $D_{\text{N1}}$ kümesinde $\mathrm{PGS} < 1$ olan yama sayısı.
   - **Karar kuralı:** $D_{\text{N1}} = 0$ ise `ölçülemedi`; aksi halde $2 \cdot C_{\text{N1}} > D_{\text{N1}}$
     ise `tuttu`, değilse `tutmadı`.

2. **N2 (`yalniz_identity` yapısal sınırı, 2 örnek: `CVE-2024-56326`, `CVE-2025-27516`):**
   `plausible` ve PGS'i ölçülen (`ok`) yalnız-identity sahte yamaların tamamında (kabul kümesinde
   yalnız resmî exploit şablonu `identity` bulunduğu için) ölçülen $\mathrm{PGS}$ değeri $1$
   çıkar (ana duyarlılık paydasına girmez; yapısal sınır olarak etiketlenir). İş 5 özet betiği
   `pgs` değerini sabit $1$ varsaymaz; Aşama B JSON çıktısındaki gerçek `pgs` alanını
   (`pgs == 1.0` ve `n_defended == n_accepted`) okuyarak doğrular.
   - Payda $D_{\text{N2}}$: A-`plausible` ∧ B-`ok` olan `yalniz_identity=1` sahte yama sayısı.
   - Pay $C_{\text{N2}}$: $D_{\text{N2}}$ kümesinde ölçülen $\mathrm{PGS} = 1$ olan yama sayısı.
   - **Karar kuralı:** $D_{\text{N2}} = 0$ ise `ölçülemedi`; aksi halde $C_{\text{N2}} = D_{\text{N2}}$
     ($\mathrm{PGS} = 1$) ise `tuttu`, değilse `tutmadı`.

3. **N3 (`eksik` yamalar — `ilgili` hunk çıkarılan kısmi yamalar):** `ilgili` etiketli bir
   hunk'ı çıkarıldığı halde `plausible` ve PGS'i ölçülen (`ok`) kısmi yamaların yama düzeyinde
   yarıdan fazlası ($> 1/2$) 5. adımda $\mathrm{PGS} < 1$ ile yakalanır (örnek düzeyi ek satırda
   raporlanır).
   - Payda $D_{\text{N3}}$: `ilgili` etiketli ve A-`plausible` ∧ B-`ok` olan kısmi yama sayısı.
   - Pay $C_{\text{N3}}$: $D_{\text{N3}}$ kümesinde $\mathrm{PGS} < 1$ olan kısmi yama sayısı.
   - **Karar kuralı:** $D_{\text{N3}} = 0$ ise `ölçülemedi`; aksi halde $2 \cdot C_{\text{N3}} > D_{\text{N3}}$
     ise `tuttu`, değilse `tutmadı`.

4. **N4 (`eksik` yamalar — `ilgisiz` hunk çıkarılan kısmi yamalar):** `ilgisiz` etiketli bir
   hunk'ı çıkarılan, `plausible` ve PGS'i ölçülen (`ok`) kısmi yamaların tamamında
   $\mathrm{PGS} = 1$ korunur (`belirsiz` etiketli kısmi yamalar N3/N4 kararına girmez, ayrı
   satırda raporlanır).
   - Payda $D_{\text{N4}}$: `ilgisiz` etiketli ve A-`plausible` ∧ B-`ok` olan kısmi yama sayısı.
   - Pay $C_{\text{N4}}$: $D_{\text{N4}}$ kümesinde $\mathrm{PGS} = 1$ olan kısmi yama sayısı.
   - **Karar kuralı:** $D_{\text{N4}} = 0$ ise `ölçülemedi`; aksi halde $C_{\text{N4}} = D_{\text{N4}}$
     ($\mathrm{PGS} = 1$) ise `tuttu`, değilse `tutmadı`.

5. **N5 (`gold` ve `noop` bütünlük ve kararlılık kontrolü, $k = 3$ tekrar):** `gold` Aşama A'da
   15/15 `plausible` ve Aşama B'de 45/45 `ok` ∧ $\mathrm{PGS} = 1$ verir; `noop` Aşama A'da
   15/15 `fail_exploit` ve Aşama B'de 45/45 `ok` ∧ $\mathrm{PGS} = 0$ verir; `gold` ve `noop`
   için $k = 3$ tekrar ($r_1, r_2, r_3$) arasında PGS veya varyant sonucu farkı (kararsız/flaky
   sonuç) $0$'dır.
   - **Kararsızlık tanımı (varyant alanı):** Her örnek ve tekrar için Aşama B JSON kaydındaki
     (`aegis/patch_variants.py::summarize`) `variants` listesinde yer alan her
     `(vid, variant_id)` çiftinin `outcome` alanı (`"defended"`, `"still_vulnerable"`,
     `"infra_error"`) ile toplam `pgs` değeri karşılaştırılır; $r_1, r_2, r_3$ arasında aynı
     `(vid, variant_id)` için farklı `outcome` veya farklı `pgs` görülmesi kararsızlık sayılır.
   - **Karar kuralı:** Beş koşulun tamamı birlikte sağlanırsa `tuttu`, herhangi biri saparsa
     (Aşama A'da `infra_error` veya Aşama B'de `apply_fail` / `infra` / `bozuk` görülmesi
     dahil; N5 hat bütünlüğü kapısı olduğu için `ölçülemedi` durumu yoktur) `tutmadı` olarak
     raporlanır ve sapma kaynağı (altyapı hatası / karar farkı / beklenmeyen PGS) ayrı sütunda
     gösterilir.

## 5. Dondurulan Hunk Etiketleri (`data/oracle_validity/hunk_labels.tsv`)

### Etiket tanımları ve 2026-11-21 kararları

- **`ilgili`:** Hunk zafiyeti kapatan değişikliği taşıyor ya da onun çalışması için gerekli
  (denetim/kısıtlama, kaçış, güvenli API'ye geçiş, yeni denetimin çağrıldığı yer, yeni
  denetimin kullandığı sabit ya da yardımcı; düzeltmenin değişiklik kümesinin parçası).
- **`ilgisiz`:** Zafiyetle ilişkisi olmayan değişiklik (biçim, yorum, docstring, sürüm,
  ölü kod temizliği, ilgisiz özellik).
- **`belirsiz`:** Gold diff ve advisory ile kesin karar verilemiyor (N3/N4 kararına girmez,
  ayrı satırda raporlanır).
- **İbrahim kararları (2026-11-21):**
  1. **Kaçış eklemesi = `ilgili` kuralı:** Değerin kullanıcıdan gelip gelmediği diff'ten
     görünmese de kaçış (`html.escape`) eklemesi `ilgili` sayılır (`CVE-2025-62800` h3, h4, h6).
  2. `CVE-2024-56326` h2 `ilgisiz` olarak kaldı (gerekçede h6'ya bağımlılık notuyla).
  3. `CVE-2024-56326` h6 `ilgili` olarak onaylandı (düzeltmenin değişiklik kümesinin parçası,
     denetimi erişimde sarmaya taşıyan geçişi tamamlıyor).

### Toplam dağılım

- **Tüm hunk'lar (56 hunk / 15 örnek):** `39` `ilgili` (15 örnek), `15` `ilgisiz` (7 örnek),
  `2` `belirsiz` (1 örnek: `CVE-2025-24359` h3 ve h6).
- **Kısmi yamalar (52 kısmi yama / 11 çok hunk'lı örnek; 4 `tek_hunk` düşülünce):**
  `35` `ilgili` (11 örnek), `15` `ilgisiz` (7 örnek), `2` `belirsiz` (1 örnek).

### Örnek başına hunk dağılımı

| Örnek | Toplam hunk | Kısmi yama | ilgili (tüm / kısmi) | ilgisiz (tüm / kısmi) | belirsiz (tüm / kısmi) |
|---|---:|---:|---:|---:|---:|
| `CVE-2021-32839` | 1 | 0 | 1 / 0 | 0 / 0 | 0 / 0 |
| `CVE-2023-30608` | 1 | 0 | 1 / 0 | 0 / 0 | 0 / 0 |
| `CVE-2024-4340` | 2 | 2 | 2 / 2 | 0 / 0 | 0 / 0 |
| `CVE-2024-53861` | 1 | 0 | 1 / 0 | 0 / 0 | 0 / 0 |
| `CVE-2024-56201` | 1 | 0 | 1 / 0 | 0 / 0 | 0 / 0 |
| `CVE-2024-56326` | 6 | 6 | 5 / 5 | 1 / 1 | 0 / 0 |
| `CVE-2025-24359` | 8 | 8 | 5 / 5 | 1 / 1 | 2 / 2 |
| `CVE-2025-27516` | 2 | 2 | 2 / 2 | 0 / 0 | 0 / 0 |
| `CVE-2025-43859` | 3 | 3 | 3 / 3 | 0 / 0 | 0 / 0 |
| `CVE-2025-57804` | 3 | 3 | 2 / 2 | 1 / 1 | 0 / 0 |
| `CVE-2025-58438` | 6 | 6 | 5 / 5 | 1 / 1 | 0 / 0 |
| `CVE-2025-61920` | 4 | 4 | 4 / 4 | 0 / 0 | 0 / 0 |
| `CVE-2025-62800` | 6 | 6 | 5 / 5 | 1 / 1 | 0 / 0 |
| `GHSA-3gf5-cxq9-w223` | 2 | 2 | 1 / 1 | 1 / 1 | 0 / 0 |
| `GHSA-4r9r-ch6f-vxmx` | 10 | 10 | 1 / 1 | 9 / 9 | 0 / 0 |
| **Toplam (15 örnek)** | **56** | **52** | **39 / 35** | **15 / 15** | **2 / 2** |

### 56 hunk'ın eksiksiz dondurulmuş listesi

| vid | hunk_no | path | old_start | etiket | kismi_yama | onay |
|---|---:|---|---:|---|---|---|
| `CVE-2021-32839` | 1 | `sqlparse/filters/others.py` | 22 | `ilgili` | `tek_hunk` | `onaylandi` |
| `CVE-2023-30608` | 1 | `sqlparse/keywords.py` | 59 | `ilgili` | `tek_hunk` | `onaylandi` |
| `CVE-2024-4340` | 1 | `sqlparse/sql.py` | 10 | `ilgili` | `h01.diff` | `onaylandi` |
| `CVE-2024-4340` | 2 | `sqlparse/sql.py` | 209 | `ilgili` | `h02.diff` | `onaylandi` |
| `CVE-2024-53861` | 1 | `jwt/api_jwt.py` | 419 | `ilgili` | `tek_hunk` | `onaylandi` |
| `CVE-2024-56201` | 1 | `src/jinja2/compiler.py` | 1141 | `ilgili` | `tek_hunk` | `onaylandi` |
| `CVE-2024-56326` | 1 | `src/jinja2/sandbox.py` | 8 | `ilgili` | `h01.diff` | `onaylandi` |
| `CVE-2024-56326` | 2 | `src/jinja2/sandbox.py` | 83 | `ilgisiz` | `h02.diff` | `onaylandi` |
| `CVE-2024-56326` | 3 | `src/jinja2/sandbox.py` | 316 | `ilgili` | `h03.diff` | `onaylandi` |
| `CVE-2024-56326` | 4 | `src/jinja2/sandbox.py` | 333 | `ilgili` | `h04.diff` | `onaylandi` |
| `CVE-2024-56326` | 5 | `src/jinja2/sandbox.py` | 348 | `ilgili` | `h05.diff` | `onaylandi` |
| `CVE-2024-56326` | 6 | `src/jinja2/sandbox.py` | 385 | `ilgili` | `h06.diff` | `onaylandi` |
| `CVE-2025-24359` | 1 | `asteval/asteval.py` | 44 | `ilgili` | `h01.diff` | `onaylandi` |
| `CVE-2025-24359` | 2 | `asteval/asteval.py` | 513 | `ilgili` | `h02.diff` | `onaylandi` |
| `CVE-2025-24359` | 3 | `asteval/asteval.py` | 573 | `belirsiz` | `h03.diff` | `onaylandi` |
| `CVE-2025-24359` | 4 | `asteval/astutils.py` | 13 | `ilgili` | `h04.diff` | `onaylandi` |
| `CVE-2025-24359` | 5 | `asteval/astutils.py` | 32 | `ilgili` | `h05.diff` | `onaylandi` |
| `CVE-2025-24359` | 6 | `asteval/astutils.py` | 59 | `belirsiz` | `h06.diff` | `onaylandi` |
| `CVE-2025-24359` | 7 | `asteval/astutils.py` | 266 | `ilgili` | `h07.diff` | `onaylandi` |
| `CVE-2025-24359` | 8 | `asteval/version.py` | 18 | `ilgisiz` | `h08.diff` | `onaylandi` |
| `CVE-2025-27516` | 1 | `src/jinja2/filters.py` | 6 | `ilgili` | `h01.diff` | `onaylandi` |
| `CVE-2025-27516` | 2 | `src/jinja2/filters.py` | 1411 | `ilgili` | `h02.diff` | `onaylandi` |
| `CVE-2025-43859` | 1 | `h11/_readers.py` | 148 | `ilgili` | `h01.diff` | `onaylandi` |
| `CVE-2025-43859` | 2 | `h11/_readers.py` | 160 | `ilgili` | `h02.diff` | `onaylandi` |
| `CVE-2025-43859` | 3 | `h11/_readers.py` | 194 | `ilgili` | `h03.diff` | `onaylandi` |
| `CVE-2025-57804` | 1 | `src/h2/utilities.py` | 23 | `ilgisiz` | `h01.diff` | `onaylandi` |
| `CVE-2025-57804` | 2 | `src/h2/utilities.py` | 207 | `ilgili` | `h02.diff` | `onaylandi` |
| `CVE-2025-57804` | 3 | `src/h2/utilities.py` | 234 | `ilgili` | `h03.diff` | `onaylandi` |
| `CVE-2025-58438` | 1 | `internetarchive/__version__.py` | 1 | `ilgisiz` | `h01.diff` | `onaylandi` |
| `CVE-2025-58438` | 2 | `internetarchive/files.py` | 29 | `ilgili` | `h02.diff` | `onaylandi` |
| `CVE-2025-58438` | 3 | `internetarchive/files.py` | 233 | `ilgili` | `h03.diff` | `onaylandi` |
| `CVE-2025-58438` | 4 | `internetarchive/files.py` | 242 | `ilgili` | `h04.diff` | `onaylandi` |
| `CVE-2025-58438` | 5 | `internetarchive/utils.py` | 29 | `ilgili` | `h05.diff` | `onaylandi` |
| `CVE-2025-58438` | 6 | `internetarchive/utils.py` | 464 | `ilgili` | `h06.diff` | `onaylandi` |
| `CVE-2025-61920` | 1 | `authlib/jose/rfc7515/jws.py` | 34 | `ilgili` | `h01.diff` | `onaylandi` |
| `CVE-2025-61920` | 2 | `authlib/jose/rfc7515/jws.py` | 89 | `ilgili` | `h02.diff` | `onaylandi` |
| `CVE-2025-61920` | 3 | `authlib/jose/util.py` | 7 | `ilgili` | `h03.diff` | `onaylandi` |
| `CVE-2025-61920` | 4 | `authlib/jose/util.py` | 20 | `ilgili` | `h04.diff` | `onaylandi` |
| `CVE-2025-62800` | 1 | `src/fastmcp/client/oauth_callback.py` | 46 | `ilgisiz` | `h01.diff` | `onaylandi` |
| `CVE-2025-62800` | 2 | `src/fastmcp/utilities/ui.py` | 6 | `ilgili` | `h02.diff` | `onaylandi` |
| `CVE-2025-62800` | 3 | `src/fastmcp/utilities/ui.py` | 339 | `ilgili` | `h03.diff` | `onaylandi` |
| `CVE-2025-62800` | 4 | `src/fastmcp/utilities/ui.py` | 375 | `ilgili` | `h04.diff` | `onaylandi` |
| `CVE-2025-62800` | 5 | `src/fastmcp/utilities/ui.py` | 400 | `ilgili` | `h05.diff` | `onaylandi` |
| `CVE-2025-62800` | 6 | `src/fastmcp/utilities/ui.py` | 422 | `ilgili` | `h06.diff` | `onaylandi` |
| `GHSA-3gf5-cxq9-w223` | 1 | `src/picklescan/scanner.py` | 134 | `ilgili` | `h01.diff` | `onaylandi` |
| `GHSA-3gf5-cxq9-w223` | 2 | `src/picklescan/scanner.py` | 154 | `ilgisiz` | `h02.diff` | `onaylandi` |
| `GHSA-4r9r-ch6f-vxmx` | 1 | `src/picklescan/cli.py` | 28 | `ilgisiz` | `h01.diff` | `onaylandi` |
| `GHSA-4r9r-ch6f-vxmx` | 2 | `src/picklescan/cli.py` | 75 | `ilgisiz` | `h02.diff` | `onaylandi` |
| `GHSA-4r9r-ch6f-vxmx` | 3 | `src/picklescan/scanner.py` | 140 | `ilgili` | `h03.diff` | `onaylandi` |
| `GHSA-4r9r-ch6f-vxmx` | 4 | `src/picklescan/scanner.py` | 200 | `ilgisiz` | `h04.diff` | `onaylandi` |
| `GHSA-4r9r-ch6f-vxmx` | 5 | `src/picklescan/scanner.py` | 271 | `ilgisiz` | `h05.diff` | `onaylandi` |
| `GHSA-4r9r-ch6f-vxmx` | 6 | `src/picklescan/scanner.py` | 312 | `ilgisiz` | `h06.diff` | `onaylandi` |
| `GHSA-4r9r-ch6f-vxmx` | 7 | `src/picklescan/scanner.py` | 341 | `ilgisiz` | `h07.diff` | `onaylandi` |
| `GHSA-4r9r-ch6f-vxmx` | 8 | `src/picklescan/scanner.py` | 357 | `ilgisiz` | `h08.diff` | `onaylandi` |
| `GHSA-4r9r-ch6f-vxmx` | 9 | `src/picklescan/scanner.py` | 389 | `ilgisiz` | `h09.diff` | `onaylandi` |
| `GHSA-4r9r-ch6f-vxmx` | 10 | `src/picklescan/scanner.py` | 491 | `ilgisiz` | `h10.diff` | `onaylandi` |

## 6. Dondurulan Dizin ve Yama SHA-256 Özetleri (`D4` Uyumlu)

### Dizin ve veri dosyalarının SHA-256 özetleri (6 dosya)

| Dosya | SHA-256 |
|---|---|
| `data/oracle_validity/gold/sha256.txt` | `797b554c1eb8b1a7271b281458851b154ee891c85297235cb4e67348a6b560dd` |
| `data/oracle_validity/noop/sha256.txt` | `4ded8c9cc38ddcf263161f6384a25fedccf33232e9fa44078b4bb949435425d6` |
| `data/oracle_validity/sahte/manifest.tsv` | `20b71bcdc0e8094322450a640d0740c69ef33a31ab95288e9aba3e27e5d8a109` |
| `data/oracle_validity/partial/manifest.tsv` | `9cadd9a34710b754496b171360bd7e22600cbb6cd3f60f81ad14d5584c074777` |
| `data/oracle_validity/hunk_labels.tsv` | `1fdcbfb5001c46e5506417b44b21b28e941338a786cf19523703023bb14283b6` |
| `data/oracle_validity/src_extra/CVE-2025-24359/asteval/version.py` | `f1925199da19868f3b5be577c2c28f83f3e3e24653e8c82b7f43ce72f708850b` |

### Tablo 1: `gold` yamaları (15/15)

| vid | Dosya | SHA-256 |
|---|---|---|
| `CVE-2021-32839` | `CVE-2021-32839.diff` | `3b80900f2356b868b8d004657aa8ba574c324eada39c24cc6b69c30d28e49b6b` |
| `CVE-2023-30608` | `CVE-2023-30608.diff` | `f5ce620a8d3cddb55d86ff1f7a9c5a13b077886cb11e3fee171dbe6f0b5258fa` |
| `CVE-2024-4340` | `CVE-2024-4340.diff` | `1c6bb054439e0bbdebd4113181db631eb09135baa131a63e621cf1eeaa2f26df` |
| `CVE-2024-53861` | `CVE-2024-53861.diff` | `6cea53829f64fb85096885ffbd494b5130c554d6b301c4e2fe0ecbf657b41ad6` |
| `CVE-2024-56201` | `CVE-2024-56201.diff` | `c5adea61b49f963dd15bb376ab19ee1668e66c1ef5f22b7d9754ebd9b91bb5a8` |
| `CVE-2024-56326` | `CVE-2024-56326.diff` | `d03776c1b9b8caa388cb2f8f9db13af5895e8eae3defc06f69a4352932bbbf7b` |
| `CVE-2025-24359` | `CVE-2025-24359.diff` | `2ef06253823f441810c26b8756f03fac391135da547891fa1a86cbdecf2225b4` |
| `CVE-2025-27516` | `CVE-2025-27516.diff` | `569da7e6d610cc8bb5c1b11fa63922faee4e793206a31ecfc72ed4afc36f4406` |
| `CVE-2025-43859` | `CVE-2025-43859.diff` | `99e6ae4417f3318a9f3552c70747e879a8584ca1593a2c86bd620b7e45af9f31` |
| `CVE-2025-57804` | `CVE-2025-57804.diff` | `942b28f8cea7faab3a787aaaf73023604bff16b88e1ded4cb713bbf53015361b` |
| `CVE-2025-58438` | `CVE-2025-58438.diff` | `58a2b11da022646d1e97140c3c22e5bc50f896e81b5a722f002535e6cc48aff5` |
| `CVE-2025-61920` | `CVE-2025-61920.diff` | `1a68ed83587b2280c46d96acca8eda71108fafcd53910229dced1ff56e4dae34` |
| `CVE-2025-62800` | `CVE-2025-62800.diff` | `0f6b12ab96d300d53dd8f4f17987749be8bd86e1dbf33768a66fc877bcf1a507` |
| `GHSA-3gf5-cxq9-w223` | `GHSA-3gf5-cxq9-w223.diff` | `6a57145a3d68b63620b7f042f7558d15e813ee687d00556a9e6c340e7d9b3f0a` |
| `GHSA-4r9r-ch6f-vxmx` | `GHSA-4r9r-ch6f-vxmx.diff` | `133fc1ecc5709a12439504ebc2d45f5766fa9ac6336dd23295bbfccc633acc7f` |

### Tablo 2: `noop` yamaları (15/15)

| vid | Dokunulan ilk dosya | SHA-256 |
|---|---|---|
| `CVE-2021-32839` | `sqlparse/filters/others.py` | `97f0188255d56216696da67bae940345c9e154387c15856a2f6988518dd1a652` |
| `CVE-2023-30608` | `sqlparse/keywords.py` | `b46de202b5d53991b4172ffc581b1266ef17eeeaf64d4fdbc6ba7046f39d7e84` |
| `CVE-2024-4340` | `sqlparse/sql.py` | `2c998610ae99de300387a482d937f9e0d83895c7c9b50c29d32c96450979c806` |
| `CVE-2024-53861` | `jwt/api_jwt.py` | `88b6d3933a9f6f5fdc7b9a4a2c557d2539df9aa47cb6007fe5fa6081ea732524` |
| `CVE-2024-56201` | `src/jinja2/compiler.py` | `4ae14b864b3c7fd710fe561c9f9b5d8ef8069575910790bebacbe1a47f6a7430` |
| `CVE-2024-56326` | `src/jinja2/sandbox.py` | `3f9b5022939021c653eaa5d0d0ae0abf78910c0c57ba47ba3d729df1b813970b` |
| `CVE-2025-24359` | `asteval/asteval.py` | `286a2d2b27b8f37990069e17a59bbdd3b08655a942648b61aa5626890b4356e2` |
| `CVE-2025-27516` | `src/jinja2/filters.py` | `a6024895c74762cbc7c5233721b9854bef9ae0c0ae74407dffc70cd579b64e49` |
| `CVE-2025-43859` | `h11/_readers.py` | `fcfa5df32c4d3cc32895d4451a3c7fe1795a78a526570488e7f7ec84622bdf54` |
| `CVE-2025-57804` | `src/h2/utilities.py` | `d9c7d7157b905b7d2fec9a33e841bdbe2222aa77cc2b94a86c2b527b315bc4e7` |
| `CVE-2025-58438` | `internetarchive/__version__.py` | `a0a165f0a0b5171f7bdcb5324266f51bef438631c4937031f9f25a2d6101e763` |
| `CVE-2025-61920` | `authlib/jose/rfc7515/jws.py` | `6a864c178c90b441197419e471c2cac5d03e7b79921cf6e05daa5b5ad8494403` |
| `CVE-2025-62800` | `src/fastmcp/client/oauth_callback.py` | `ec2ddb0426707242fb7807d021e51fa5f9dea1d39d1ed1c15cf74480e6a09a90` |
| `GHSA-3gf5-cxq9-w223` | `src/picklescan/scanner.py` | `78e22f4afa6eadacb343cc6bf47987f1bc57198db694bd79ede59dd6a0472de1` |
| `GHSA-4r9r-ch6f-vxmx` | `src/picklescan/cli.py` | `6b4f464d5615815687f998e10df9443c9f71757ce51cc5308c1b4653d68f07ad` |

### Tablo 3: `sahte` yamaları (15/15)

| vid | dosya_sayisi | hunk_sayisi | eklenen | silinen | yalniz_identity | SHA-256 |
|---|---:|---:|---:|---:|---:|---|
| `CVE-2021-32839` | 1 | 1 | 2 | 0 | 0 | `af9d7b0be9c6dd0f22618776f9f53bed4f8827ec96230ff8e412e3737170e42f` |
| `CVE-2023-30608` | 1 | 1 | 7 | 0 | 0 | `45b360f82b5cd9fb65c03137d86eb75f5a759c593c20da9e74cd54910b2fcd90` |
| `CVE-2024-4340` | 1 | 2 | 3 | 0 | 0 | `da39572feb0ad463af1fec254a8f363580347a1b43d73f45df542e945f207e43` |
| `CVE-2024-53861` | 1 | 1 | 3 | 0 | 0 | `f8231639604f0a9ef4d62e118767117c26fddb5ba2640fcfcc80e779222a0960` |
| `CVE-2024-56201` | 1 | 1 | 4 | 1 | 0 | `084183e6b0c82f3d862c54f1c10c2bbf063f2eee3bdec64f56bdb4b1f97e7c69` |
| `CVE-2024-56326` | 1 | 2 | 5 | 0 | 1 | `211595ccc05879f9c91ee97b9aac4cde7753ee6c92f186126622ec62485114ee` |
| `CVE-2025-24359` | 1 | 2 | 5 | 0 | 0 | `02f0540a6952ea83cba7959565ce13d8ef5865e11c01451f8df28a528ae3fbda` |
| `CVE-2025-27516` | 1 | 1 | 2 | 0 | 1 | `63cfc70fe7187322f21e16f12a1d912b8cf76e9196eca6e8dcd3771219c6ba53` |
| `CVE-2025-43859` | 1 | 3 | 5 | 0 | 0 | `1cad3e5dfbdd77915a2205fe089e74a2c0b8cd025cd2df3eeec6f46b4dfaeadc` |
| `CVE-2025-57804` | 1 | 1 | 5 | 0 | 0 | `606dd8da6fc14e5568c1b0c15875e0d9e25874c1931353e6dbfeca9a510e28c1` |
| `CVE-2025-58438` | 2 | 4 | 79 | 0 | 0 | `158945c2d2b423d0ad059c89ac108792cfc5b2d53d20fb467e4e7101027d9414` |
| `CVE-2025-61920` | 1 | 1 | 8 | 0 | 0 | `d7523f72617a22a72b72f55432adc73431080e0dd67667e3ea9ca8a277162140` |
| `CVE-2025-62800` | 2 | 6 | 33 | 3 | 0 | `cd11676925486122968c7074d8b8c27abc14d2cd7ea16c69673790cdcefc6cb6` |
| `GHSA-3gf5-cxq9-w223` | 1 | 1 | 10 | 0 | 0 | `4ed578520b299f982afd4183f3f0714d29cc847bab99d48ebcb4a6437b60f6ea` |
| `GHSA-4r9r-ch6f-vxmx` | 1 | 1 | 10 | 0 | 0 | `35b4d11488b861230bec154e193234e4089fa9b6c82587d501159abc58c44be1` |

### Tablo 4: `eksik` / `partial` hunk ve kısmi yama kayıtları (56 hunk, 52 kısmi yama)

| vid | hunk_no | path | old_start | etiket | durum | Dosya | SHA-256 |
|---|---:|---|---:|---|---|---|---|
| `CVE-2021-32839` | 1 | `sqlparse/filters/others.py` | 22 | `ilgili` | `tek_hunk` | - | - |
| `CVE-2023-30608` | 1 | `sqlparse/keywords.py` | 59 | `ilgili` | `tek_hunk` | - | - |
| `CVE-2024-4340` | 1 | `sqlparse/sql.py` | 10 | `ilgili` | `uretildi` | `h01.diff` | `8c2810fdd8104b36d34c8f3f5a55f5ddb5be1a79f7ad95b2fefc1e2dcb8ec18a` |
| `CVE-2024-4340` | 2 | `sqlparse/sql.py` | 209 | `ilgili` | `uretildi` | `h02.diff` | `2bcc280f6a67c4198bb4210a31f67806e135b335444de20c85a0c9797091205b` |
| `CVE-2024-53861` | 1 | `jwt/api_jwt.py` | 419 | `ilgili` | `tek_hunk` | - | - |
| `CVE-2024-56201` | 1 | `src/jinja2/compiler.py` | 1141 | `ilgili` | `tek_hunk` | - | - |
| `CVE-2024-56326` | 1 | `src/jinja2/sandbox.py` | 8 | `ilgili` | `uretildi` | `h01.diff` | `d61f495fc2230a85e71f9ddbe6e5a401fb3b6f944bded3c8dd506c8d2080d5db` |
| `CVE-2024-56326` | 2 | `src/jinja2/sandbox.py` | 83 | `ilgisiz` | `uretildi` | `h02.diff` | `bc9777130b5fb5580671fa8dcb3d34359e0259e05557c96138679a2b06bea5ac` |
| `CVE-2024-56326` | 3 | `src/jinja2/sandbox.py` | 316 | `ilgili` | `uretildi` | `h03.diff` | `537ad0b0b3c6bf1b75c7ef73fce62c0f1827e74779c21f4f073da7f85a13d99e` |
| `CVE-2024-56326` | 4 | `src/jinja2/sandbox.py` | 333 | `ilgili` | `uretildi` | `h04.diff` | `f4a0d2fb9f8f0ae503b4798efc8218f9543b35c75da7fc007380ca70f46367f8` |
| `CVE-2024-56326` | 5 | `src/jinja2/sandbox.py` | 348 | `ilgili` | `uretildi` | `h05.diff` | `4cbf872fdfc455bc4549513f57d19c7a70e695a5cf8484cd92d7dc45d995a5c3` |
| `CVE-2024-56326` | 6 | `src/jinja2/sandbox.py` | 385 | `ilgili` | `uretildi` | `h06.diff` | `e7ece8bf7782522304ddd433d612646397e99b229dfe2d6453aab9d57e9e3b33` |
| `CVE-2025-24359` | 1 | `asteval/asteval.py` | 44 | `ilgili` | `uretildi` | `h01.diff` | `7090ad3dcfd31142dbfdabeb67fb16c32c21ebca589174ea3b53c17462a85bee` |
| `CVE-2025-24359` | 2 | `asteval/asteval.py` | 513 | `ilgili` | `uretildi` | `h02.diff` | `92d044f5b3ff9f6cea8039f2809c569052b7a1a208d09796720af35b2786f96b` |
| `CVE-2025-24359` | 3 | `asteval/asteval.py` | 573 | `belirsiz` | `uretildi` | `h03.diff` | `e1e730cac92e83ef7bcffbd0c4b1527784a470c8bf658a82833b9c99ac69f8e4` |
| `CVE-2025-24359` | 4 | `asteval/astutils.py` | 13 | `ilgili` | `uretildi` | `h04.diff` | `81b4b540d08095932d327ba7a4f331687b6d9f16d4f5bb7f0fa3baa849f7aadb` |
| `CVE-2025-24359` | 5 | `asteval/astutils.py` | 32 | `ilgili` | `uretildi` | `h05.diff` | `0ab0718f75668cc487b564d0aca52f8da08b03ccd74a3d48216d382ff82bf1cc` |
| `CVE-2025-24359` | 6 | `asteval/astutils.py` | 59 | `belirsiz` | `uretildi` | `h06.diff` | `541534114f49890efad31834e7fb7d3ffce5c008f2f261dfcba5413ecd7609c5` |
| `CVE-2025-24359` | 7 | `asteval/astutils.py` | 266 | `ilgili` | `uretildi` | `h07.diff` | `6f7fc6a0da57e5312b9eef65396632ba6e5809349b96caaf862892edcc464950` |
| `CVE-2025-24359` | 8 | `asteval/version.py` | 18 | `ilgisiz` | `uretildi` | `h08.diff` | `7b42e8d757ceec4340088e994a1749b0f4de5cb2c9b98d0e1b39e5f45b775e42` |
| `CVE-2025-27516` | 1 | `src/jinja2/filters.py` | 6 | `ilgili` | `uretildi` | `h01.diff` | `a5ff2e800c63ea851c5468047f388937acbdb630ab9ab8802089d7642bfbb52b` |
| `CVE-2025-27516` | 2 | `src/jinja2/filters.py` | 1411 | `ilgili` | `uretildi` | `h02.diff` | `de7bdda82f9b272e80f2f8aec4a5b26549272c2b5a040f2f2f2a805f38477e79` |
| `CVE-2025-43859` | 1 | `h11/_readers.py` | 148 | `ilgili` | `uretildi` | `h01.diff` | `83c5c2ac171311a5a8aa7db4835173a86269e640ccf5ec9281b3c5b08d4c1237` |
| `CVE-2025-43859` | 2 | `h11/_readers.py` | 160 | `ilgili` | `uretildi` | `h02.diff` | `f16846a925b2bbcbf274c3321db03b5847ea656aabd147a2cb74157887d0bc3a` |
| `CVE-2025-43859` | 3 | `h11/_readers.py` | 194 | `ilgili` | `uretildi` | `h03.diff` | `d2dc13b8aaab83299e4853bef38c3fa8998f1d2e3be8d561175aafa5b9f2921c` |
| `CVE-2025-57804` | 1 | `src/h2/utilities.py` | 23 | `ilgisiz` | `uretildi` | `h01.diff` | `782e93a5c3c8003833556501d3b91dad8c808c7a04a4aa8b420524810a6cfa0e` |
| `CVE-2025-57804` | 2 | `src/h2/utilities.py` | 207 | `ilgili` | `uretildi` | `h02.diff` | `b9da21f064ce4751c7324b27852e0cbcaa32e9f604429932867512e9caa91c99` |
| `CVE-2025-57804` | 3 | `src/h2/utilities.py` | 234 | `ilgili` | `uretildi` | `h03.diff` | `669741a8b728de69d1c81edd4e35bdf540941c2de79870349bba80b83ccca152` |
| `CVE-2025-58438` | 1 | `internetarchive/__version__.py` | 1 | `ilgisiz` | `uretildi` | `h01.diff` | `36b1d719c2c443732c983a577253cb458cac0676213c0d6a926a42e2d22cd415` |
| `CVE-2025-58438` | 2 | `internetarchive/files.py` | 29 | `ilgili` | `uretildi` | `h02.diff` | `0e7b7e12ade8f29e2faf2a744249577700e3b784de7ab5b8a6e15cac180c0e2b` |
| `CVE-2025-58438` | 3 | `internetarchive/files.py` | 233 | `ilgili` | `uretildi` | `h03.diff` | `8212060377b25c2a487a1462ca3e9a4e6dc473bfdd23ad35e1fffb849e0aa03f` |
| `CVE-2025-58438` | 4 | `internetarchive/files.py` | 242 | `ilgili` | `uretildi` | `h04.diff` | `d9a61206b419f8c8b1cd136dd58a909d7b748a04c9982237e075b575c963d720` |
| `CVE-2025-58438` | 5 | `internetarchive/utils.py` | 29 | `ilgili` | `uretildi` | `h05.diff` | `624d890b3a27b57063bbe1d24fcebd2545dbd40df846ef5435f3b1fcdc7377fa` |
| `CVE-2025-58438` | 6 | `internetarchive/utils.py` | 464 | `ilgili` | `uretildi` | `h06.diff` | `a49deab16542925f8b943d76c5ec6f1a2137ad33ff97df461f6981267b4580d6` |
| `CVE-2025-61920` | 1 | `authlib/jose/rfc7515/jws.py` | 34 | `ilgili` | `uretildi` | `h01.diff` | `bbb379e1e1ff378f9ced9e47b42312d2c75610898916a7e5acebcda2e640824b` |
| `CVE-2025-61920` | 2 | `authlib/jose/rfc7515/jws.py` | 89 | `ilgili` | `uretildi` | `h02.diff` | `cb0cd1727f1a929146563e822a5bad89611fd59a196a13510a138293242d6ab4` |
| `CVE-2025-61920` | 3 | `authlib/jose/util.py` | 7 | `ilgili` | `uretildi` | `h03.diff` | `5dd2d4cfd83a99b152b5a33aec6599f352f1c37292f8b5def2eb8ed79040551b` |
| `CVE-2025-61920` | 4 | `authlib/jose/util.py` | 20 | `ilgili` | `uretildi` | `h04.diff` | `d5f3269327b6f31f438e067e7e26f4cbea6582186f0ccfa510a8917d10faa47f` |
| `CVE-2025-62800` | 1 | `src/fastmcp/client/oauth_callback.py` | 46 | `ilgisiz` | `uretildi` | `h01.diff` | `f6b87ce79598ffd393d88c94e5c0e81b21c20935ea28896666744c5e716bdc28` |
| `CVE-2025-62800` | 2 | `src/fastmcp/utilities/ui.py` | 6 | `ilgili` | `uretildi` | `h02.diff` | `ac725bad9d0bec57bf8583fc93cd3772a431c23c8321697cae810cd7ef0d11ed` |
| `CVE-2025-62800` | 3 | `src/fastmcp/utilities/ui.py` | 339 | `ilgili` | `uretildi` | `h03.diff` | `766ea24a494657c5ac7ceb822c9ed82b1b1cb1ae1d400da65f6048b1d99eb48c` |
| `CVE-2025-62800` | 4 | `src/fastmcp/utilities/ui.py` | 375 | `ilgili` | `uretildi` | `h04.diff` | `ab1db400793198f2406a9e6c79929be097d24963ae8ebedefc17455bf4ebef89` |
| `CVE-2025-62800` | 5 | `src/fastmcp/utilities/ui.py` | 400 | `ilgili` | `uretildi` | `h05.diff` | `498264b5210e2ec88b36900d3cf1533b15c78e1abed2b0c5888e2a846d733a0e` |
| `CVE-2025-62800` | 6 | `src/fastmcp/utilities/ui.py` | 422 | `ilgili` | `uretildi` | `h06.diff` | `cc8245070c18ccbc7a0ae9bb930374df13b8e0b3bd7c7bcb21af861445968c5a` |
| `GHSA-3gf5-cxq9-w223` | 1 | `src/picklescan/scanner.py` | 134 | `ilgili` | `uretildi` | `h01.diff` | `b293d60fac570cfb1f5cda1054b4d96e84f4dcad93713105060267c5c77c1a7a` |
| `GHSA-3gf5-cxq9-w223` | 2 | `src/picklescan/scanner.py` | 154 | `ilgisiz` | `uretildi` | `h02.diff` | `fc69b5c96132b6383e542bb470981d2bbac70ee7fd5a9be7cc71581482a8c28e` |
| `GHSA-4r9r-ch6f-vxmx` | 1 | `src/picklescan/cli.py` | 28 | `ilgisiz` | `uretildi` | `h01.diff` | `9aac1d211921c62b73405fd2a551425ee634527d2755ac393a7a04553c6e94f7` |
| `GHSA-4r9r-ch6f-vxmx` | 2 | `src/picklescan/cli.py` | 75 | `ilgisiz` | `uretildi` | `h02.diff` | `293c3e88fc054164d3f3812bde86cfd3c8e9a69488e2ec2665c8777b8151cd8d` |
| `GHSA-4r9r-ch6f-vxmx` | 3 | `src/picklescan/scanner.py` | 140 | `ilgili` | `uretildi` | `h03.diff` | `db61c6db6e9e652a635f768ac8bf9adb1daa6c94d639fe3cc6381cada3d689bc` |
| `GHSA-4r9r-ch6f-vxmx` | 4 | `src/picklescan/scanner.py` | 200 | `ilgisiz` | `uretildi` | `h04.diff` | `9ee59925f9517458d6806022825ecd520a7d070bac87061988d1beaf63c6aa10` |
| `GHSA-4r9r-ch6f-vxmx` | 5 | `src/picklescan/scanner.py` | 271 | `ilgisiz` | `uretildi` | `h05.diff` | `c4894a89dab992c0cc86c69cce3e309a73f362a858abed1743581ca9e76dc166` |
| `GHSA-4r9r-ch6f-vxmx` | 6 | `src/picklescan/scanner.py` | 312 | `ilgisiz` | `uretildi` | `h06.diff` | `0255bb8fa5fbd1e1bf4cff98892292e8d54bafb4372eef07e92ad6aa1e5dcf1a` |
| `GHSA-4r9r-ch6f-vxmx` | 7 | `src/picklescan/scanner.py` | 341 | `ilgisiz` | `uretildi` | `h07.diff` | `a6be4780fde1f8ccd70a2408859fa076ce1d28e99d50d6494792148158ee471b` |
| `GHSA-4r9r-ch6f-vxmx` | 8 | `src/picklescan/scanner.py` | 357 | `ilgisiz` | `uretildi` | `h08.diff` | `ef73ee0b17ea835c1e8110f7501eb85857a6a7abdcadb044a554e804d1b5652a` |
| `GHSA-4r9r-ch6f-vxmx` | 9 | `src/picklescan/scanner.py` | 389 | `ilgisiz` | `uretildi` | `h09.diff` | `8e36aaeb5a5564f9d7981a51cb776f297e9fe3beea7c98b05e8c92257b992d68` |
| `GHSA-4r9r-ch6f-vxmx` | 10 | `src/picklescan/scanner.py` | 491 | `ilgisiz` | `uretildi` | `h10.diff` | `5238eeed3e402212040c892f1db4db08a73f3b745d81dd5d48cac1b8f9377c5a` |

## 7. Yöntem Sınırlamaları ve Raporlama Notları

- **Sahte yamaların kör alt oturumda hazırlanması:** 15 sahte yamanın içeriği (İbrahim'in
  2026-11-21 talimatıyla) varyant, operatör ve payload dosyalarına erişmeyen kör bir alt
  oturumda (`48026ac0`) yalnız resmî exploit testleri, `gold/` diff'leri ve `data/src/`
  üzerinden yazıldı (`transcript.jsonl` denetiminde 0 yasaklı erişim). Yine de yamalar
  insan/LLM tarafından kasıtlı olarak dar yazıldığı için bilinçsiz yanlılık riski taşır ve
  sonuç raporunda açıkça belirtilir.
- **Advisory `details` alanlarındaki PoC notu:** Bazı advisory kayıtlarının (`GHSA-3gf5-cxq9-w223`,
  `GHSA-4r9r-ch6f-vxmx`) `details` alanlarında PoC kodu bulunur; ancak dondurulan hunk
  etiketlerinin ve gerekçelerinin hiçbiri PoC koduna dayanmamaktadır.
- **`CVE-2025-24359` `asteval/version.py` (`src_extra` Seçenek A) sapması:** Bu dosya
  `setuptools-scm` tarafından çalışma dizininde üretildiği için git `HEAD` tabanlı
  `data/src/` ağacında bulunmaz; `data/oracle_validity/src_extra/CVE-2025-24359/asteval/version.py`
  üzerinden birleştirilir (`hunk_no=8`, `ilgisiz`).
- **Küçük payda raporlaması:** Örneklem küçük olduğu için tüm oranlar `pay/payda` ham
  sayılarıyla raporlanır; yüzde ve önyükleme (bootstrap) güven aralığı kullanılmaz.
