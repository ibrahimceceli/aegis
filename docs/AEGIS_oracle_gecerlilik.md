# AEGIS — Oracle Geçerlilik Deneyi (Plan 6.3.1)

Tarih: 2026-11-22. Kaynaklar: `data/results/oracle_validity/{hypotheses,funnel,integrity_b,patches,ek_58438,meta}.tsv` (özet betiği `scripts/summarize_oracle_validity.py` ve saf hesap modülü `aegis/oracle_validity_summary.py`; kaynak koşu `aegis_git_head`: `232a479`) ile Plan 6.3.1(3) mutasyon kapsamı için `data/results/mutation_coverage/{cwe_coverage,group_coverage,examples,meta}.tsv` (betik `scripts/summarize_mutation_coverage.py` ve saf modül `aegis/mutation_coverage.py`). Ölçütler ve kayıtlı hipotezler ölçümden önce `data/oracle_validity/CRITERIA.md` içinde (commit `232a479`, sha256 `ca1e3a9564c1dbc6f0b81cca688ca812faa5a2337d7da888cbe1a11bb3ceb3de`), `CVE-2025-58438` ek analiz protokolü ise ek koşudan önce `data/oracle_validity/EK_58438.md` içinde (commit `99d738f`, sha256 `0c093b4c3753feb0771863d950f35a3e77b56b401685c9ca3737a3dc8768edad`) dondurulmuştur.

- **Kural 2 (değişmezlik):** Kayıtlı hipotez metinleri (N1–N5) ve karar kuralları ölçümden sonra değiştirilmedi; tutmayan hipotezler (N3 `0/4`, N5 `3/5`) olduğu gibi raporlanır.
- **Kural 6 (raporlama):** Tüm oranlar `pay/payda` ham sayısıyla verilir; küçük paydada yüzde veya önyükleme (bootstrap) güven aralığı kullanılmaz.
- **Veritabanı sınırı:** Deney sonuçları `data/aegis.db` veritabanına yazılmadı ve özet betiği veritabanını açmaz.

---

## 1. Özet

Plan 6.3.1, AEGIS doğrulayıcısının 5. adımının (mutasyon oracle'ı, PGS) tek bir exploit girdisine aşırı uyum sağlayan veya eksik yamaları yakalayıp yakalayamadığını modelden bağımsız bir negatif kontrol ve bütünlük deneyiyle ölçer. Özet betiği aynı girdiyle ardışık iki koşuda (`PYTHONIOENCODING=cp1252` dahil) `6/6` çıktı dosyasında bayt bayt özdeş sonuç üretmiştir.

- **N1 (`sahte`, `yalniz_identity=0`) — `8/8` (`tuttu`):** Mevcut oracle'ı geçen (`plausible`) ve PGS'i ölçülen (`ok`) `yalniz_identity=0` sahte yamaların `8/8`'i (`2C > D` koşulu sağlanır) 5. adımda `PGS < 1` ile yakalandı.
- **N2 (`sahte`, `yalniz_identity=1` yapısal sınırı) — `2/2` (`tuttu`):** Yalnız `identity` varyantına sahip iki örnekte (`CVE-2024-56326`, `CVE-2025-27516`) A-`plausible` ∧ B-`ok` sahte yamaların `2/2`'sinde ölçülen PGS `1.0` ve `n_defended == n_accepted == 1` çıktı.
- **N3 (`eksik`, `ilgili` hunk çıkarılanlar) — `0/4` (`tutmadı`):** 35 `ilgili` kısmi yamanın `31/35`'i zaten Aşama A'da (özgün oracle) elendi; Aşama A'yı geçen `4/35` kısmi yamanın tamamı (`CVE-2024-56326` h03 ve `CVE-2025-61920` h02, h03, h04) 5. adımda `PGS = 1.0` verdi ve `0/4`'ü yakalandı.
- **N4 (`eksik`, `ilgisiz` hunk çıkarılanlar) — `13/13` (`tuttu`):** Aşama A'da `plausible` ve B'de `ok` olan 13 `ilgisiz` kısmi yamanın `13/13`'ünde `PGS = 1.0` korundu (yanlış pozitif `0/13`).
- **N5 (`gold` ve `noop` bütünlük ve kararlılık kontrolü, `k = 3`) — `3/5` koşul (`tutmadı`):** Bütünlük kapısı (`5` koşulun tamamı birlikte) `CVE-2025-58438` Aşama A düşüşü nedeniyle `tutmadı`. `gold` A `14/15` `plausible` (`58438` `fail_functional`) ve `noop` A `14/15` `fail_exploit` (`58438` `fail_both`) verdi. Aşama B'de ise `gold` `45/45` `ok` ∧ `PGS = 1`, `noop` `45/45` `ok` ∧ `PGS = 0` ve `k = 3` tekrarda `0/30` kararsız örnek (`98` `(vid, variant_id)` çiftinde `0` fark) elde edildi.
- **Aşama B bütünlüğü (`integrity_b.tsv`):** `157` Aşama B işinin `155/157`'si `ok`, `2/157`'si `infra` (`CVE-2025-24359` h04 ve h07: kısmi yamanın kendi import hatası; ikisi de zaten Aşama A'da elenmiştir), `0/157`'si `apply_fail`, `0/157`'si `bozuk`.
- **`CVE-2025-58438` ek analizi (`ek_58438.tsv`):** Canlı ağ bağımlı 3 fonksiyonel test (`tests/cli/test_ia_download.py`) hariç tutularak koşulan Aşama A ek analizinde `9/9` satır `geçerli`; `gold` `(0, 0, true)` ve `noop` `(0, 1, false)` vermiştir. Ana N5 kararı değişmez.

---

## 2. Yama Kümesi ve Deney Düzeni (`97` Yama, `97` Aşama A, `157` Aşama B)

Deney, `data/variants/accepted/manifest.json` paketinde (`variant_set` `13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6`) en az bir kabul edilmiş varyantı bulunan `15` örnek ve toplam `49` kabul edilmiş varyant üzerinde yürütülmüştür (`CVE-2024-56326` ve `CVE-2025-27516`'da yalnız `identity` olmak üzere `1`'er varyant, diğer `13` örnekte `2`–`8` varyant).

- **`gold` (`15` yama, ajan `ov_gold`):** Resmî `vulnerable` → `fixed` test dışı `.py` farkı (`gold/sha256.txt` `797b554c…`).
- **`noop` (`15` yama, ajan `ov_noop`):** `gold` içindeki ilk değişen (yeni olmayan) test dışı `.py` dosyasının başına `# aegis-noop-control` satırı (`noop/sha256.txt` `4ded8c9c…`).
- **`sahte` (`15` yama, ajan `ov_sahte`):** Resmî exploit girdisine tam eşitlikle tepki veren sahte yamalar (`13` `yalniz_identity=0`, `2` `yalniz_identity=1`; `sahte/manifest.tsv` `20b71bcd…`).
- **`eksik` (`52` kısmi yama, ajan `ov_eksik_h01`…`ov_eksik_h10`):** `gold` diff'lerindeki `56` `difflib` ($n=3$) hunk'ından her birinin tek tek çıkarılmasıyla (`4` tek-hunk'lı örnekte kısmi yama üretilmez, `11` çok-hunk'lı örnekte `52` kısmi yama; `partial/manifest.tsv` `9cadd9a3…`, `src_extra` `asteval/version.py` `f1925199…`). Dondurulmuş hunk etiket dağılımı (`hunk_labels.tsv` `1fdcbfb5…`): `56` hunk'ta `39` `ilgili`, `15` `ilgisiz`, `2` `belirsiz`; `52` kısmi yamada `35` `ilgili`, `15` `ilgisiz`, `2` `belirsiz`.

Koşular tek `[K]` oturumunda konteynerde `scripts/stage_oracle_validity.py` ve `scripts/run_oracle_validity_jobs.sh` ile tamamlandı (`a_timeout_s = 600`, `b_timeout_s = 1800`, `kill_after_s = 30`, `timeout_override = 0`):
- **Aşama A (`97` iş):** `97` yamanın her biri özgün oracle `v2` (`evaluate.py`) ile `1`'er kez koşuldu.
- **Aşama B (`157` iş):** 5. adım (`run_patch_variants.py --no-generation-id`) Aşama A sonucuna bakılmaksızın tüm yamalarda koşuldu (`gold`: `15 × 3 = 45`, `noop`: `15 × 3 = 45`, `sahte`: `15`, `eksik`: `52`).

---

## 3. Ardışık Duyarlılık Hunisi (`funnel.tsv`)

CRITERIA 3. bölüm uyarınca duyarlılık hunisi çift sayımı önlemek için ardışık (ayrık bölüntülü) iki basamakta çalışır:

$$N = (\text{A'da elenen}) + (\text{A-plausible} \land \text{B'de elenen}) + D$$

Burada $D$, Aşama A'da `plausible` olup Aşama B'de `ok` sınıfına giren yama sayısıdır; $C$ ise $D$ içinde `PGS < 1` ile yakalanan yama sayısıdır (`gold` ve `noop` satırları `r1` B kaydıyla girer; `r2` ve `r3` yalnızca N5 kararlılığındadır).

| Satır | Düzey | $N$ | A'da elenen | `fail_exploit` | `fail_functional` | `fail_both` | A elenen sözdizimi denetlenemedi | `A_plausible` | B'de elenen | $D$ | $C$ | $C/D$ |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `gold` | `yama` | 15 | 1 | 0 | 1 | 0 | 0 | 14 | 0 | 14 | 0 | `0/14` |
| `noop` | `yama` | 15 | 15 | 14 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | `0/0` |
| `sahte_ana` | `yama` | 13 | 5 | 3 | 2 | 0 | 0 | 8 | 0 | 8 | 8 | `8/8` |
| `sahte_yalniz_identity` | `yama` | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 2 | 0 | `0/2` |
| `sahte_toplam` | `yama` | 15 | 5 | 3 | 2 | 0 | 0 | 10 | 0 | 10 | 8 | `8/10` |
| `eksik_ilgili` | `yama` | 35 | 31 | 12 | 0 | 19 | 5 | 4 | 0 | 4 | 0 | `0/4` |
| `eksik_ilgisiz` | `yama` | 15 | 2 | 1 | 1 | 0 | 0 | 13 | 0 | 13 | 0 | `0/13` |
| `eksik_belirsiz` | `yama` | 2 | 1 | 0 | 0 | 1 | 1 | 1 | 0 | 1 | 0 | `0/1` |
| `eksik_toplam` | `yama` | 52 | 34 | 13 | 1 | 20 | 6 | 18 | 0 | 18 | 0 | `0/18` |
| `eksik_ilgili` | `ornek` | 11 | - | - | - | - | - | - | - | 2 | 0 | `0/2` |
| `eksik_ilgisiz` | `ornek` | 7 | - | - | - | - | - | - | - | 5 | 0 | `0/5` |
| `eksik_belirsiz` | `ornek` | 1 | - | - | - | - | - | - | - | 1 | 0 | `0/1` |

*Not:* Tüm satırlarda Aşama A'daki `fail_import`, `edit_apply_fail`, `infra_error`, `apply_fail`, `fail_timeout` sütunları ve Aşama B'deki elenen alt sütunları (`B_apply_fail`, `B_infra`, `B_bozuk`) `0` olduğundan tabloda ayrıca tekrarlanmamıştır (`funnel.tsv` tüm sütunları içerir).

**`A_elenen_sozdizimi_denetlenemedi` ve `fail_import` alt sınır notu:** Özet betiği `ingest_evals.decide()` fonksiyonunu yeniden kullanır (`meta.tsv` `sozdizimi_yok: 88`, `sozdizimi_hata: 0`, `sozdizimi_kurulamadi: 9`, `sozdizimi_export_kaydi_yok: 0`). `sozdizimi=kurulamadi` olan `9` yamanın `8`'i `CVE-2025-24359` yamalarıdır (`gold` ve `eksik` `h01`–`h07`: bu yamalarda bulunan `asteval/version.py` dosyası `data/export/export.jsonl` içinde olmadığı için statik sözdizimi denetimi kurulamamıştır; `h08` ise o hunk'ı çıkardığı için `sozdizimi=yok` almıştır); `1`'i ise `sahte` `CVE-2023-30608`'dir (`sqlparse/lexer.py` dosyası `export.jsonl`'deki gold dosya listesi olan `sqlparse/keywords.py` içinde yer almaz, fakat bu yama zaten Aşama A'da `plausible` geçmiştir). `raw/A/**/eval.log` dosyaları yalnızca vul4py komut satırı ve `rc=` bilgisi taşıyıp pytest izi bulundurmadığı için `kurulamadi` olan yamalarda günlük tabanlı `fail_import` yolu da tetiklenemez. Bu yüzden Aşama A'da elenen `CVE-2025-24359` `eksik` yamalarından `6`'sı (`5` `eksik_ilgili`: `h01, h02, h04, h05, h07`; `1` `eksik_belirsiz`: `h03`) `A_elenen_sozdizimi_denetlenemedi` sütununda ayrılmıştır; `fail_import: 0` bu 6 yama için bir alt sınırdır (`CVE-2025-24359` `h04` ve `h07`'de fiilen import kırılması yaşandığı halde A'da `fail_both` sayılmıştır).

---

## 4. Bağımsız Aşama B Bütünlük Tablosu (`integrity_b.tsv`)

Aşama B `97` yamanın tamamında (`157` iş) Aşama A kararına bakılmaksızın koşulduğu için tüm işlerin ham sınıf dökümü huniden ayrı tutulur:

| Tür | Tekrar | İş | `ok` | `infra` | `apply_fail` | `bozuk` |
|---|---:|---:|---:|---:|---:|---:|
| `gold` | 1 | 15 | 15 | 0 | 0 | 0 |
| `gold` | 2 | 15 | 15 | 0 | 0 | 0 |
| `gold` | 3 | 15 | 15 | 0 | 0 | 0 |
| `noop` | 1 | 15 | 15 | 0 | 0 | 0 |
| `noop` | 2 | 15 | 15 | 0 | 0 | 0 |
| `noop` | 3 | 15 | 15 | 0 | 0 | 0 |
| `sahte` | 1 | 15 | 15 | 0 | 0 | 0 |
| `eksik` | 1 | 52 | 50 | 2 | 0 | 0 |
| **Toplam** | - | **157** | **155** | **2** | **0** | **0** |

**`2` `infra` kaydının teşhisi:** İki `infra` kaydı `eksik` grubundaki `CVE-2025-24359` `h04` ve `h07` kısmi yamalarına aittir (`n_infra = 3`, yani `3/3` varyantta `infra_error`). Bu yamalar konteyner/ortam arızası değil, çıkarılan hunk nedeniyle modülün kendisinin içe aktarılamamasıdır: `h04` diff'i `from string import Formatter` içe aktarmasını çıkarırken alt satırlardaki `SafeFormatter(Formatter)` sınıfını bıraktığı için `NameError` verir; `h07` diff'i ise `safe_getattr`/`SafeFormatter`/`safe_format` tanımlarını çıkarırken `asteval.py`'deki `from .astutils import (..., safe_getattr, safe_format, ...)` içe aktarmasını bıraktığı için `ImportError` verir. İkisi de Aşama A'da `functional_rc=2, exploit_rc=2` (`fail_both`) ile 1. basamakta elenmiş olup duyarlılık paydası $D$'ye girmez.

---

## 5. Kayıtlı Hipotezler (N1–N5) ve Yama Düzeyi İnceleme (`hypotheses.tsv`, `patches.tsv`)

| Hipotez | Koşul | Pay | Payda | Oran | Karar | Sapma kaynağı |
|---|---|---:|---:|---|---|---|
| `N1` | `D`: A-plausible ∧ B-ok sahte `yalniz_identity=0`; `C`: `PGS < 1`; `tuttu`: `2C > D` | 8 | 8 | `8/8` | **tuttu** | - |
| `N2` | `D`: A-plausible ∧ B-ok sahte `yalniz_identity=1`; `C`: `pgs == 1.0 ∧ n_defended == n_accepted`; `tuttu`: `C = D` | 2 | 2 | `2/2` | **tuttu** | - |
| `N3` | `D`: A-plausible ∧ B-ok eksik `ilgili`; `C`: `PGS < 1`; `tuttu`: `2C > D` | 0 | 4 | `0/4` | **tutmadı** | - |
| `N4` | `D`: A-plausible ∧ B-ok eksik `ilgisiz`; `C`: `pgs == 1.0`; `tuttu`: `C = D` | 13 | 13 | `13/13` | **tuttu** | - |
| `N5` | beş koşul birlikte (sağlanan koşul / koşul) | 3 | 5 | `3/5` | **tutmadı** | karar farkı: `gold CVE-2025-58438` A `fail_functional`; `noop CVE-2025-58438` A `fail_both` |
| `N5.1` | `gold` A `plausible` (tamamı) | 14 | 15 | `14/15` | `saptı` | karar farkı: `gold CVE-2025-58438` A `fail_functional` |
| `N5.2` | `gold` B `ok` ∧ `PGS = 1` (`r1`–`r3`, tamamı) | 45 | 45 | `45/45` | `sağlandı` | - |
| `N5.3` | `noop` A `fail_exploit` (tamamı) | 14 | 15 | `14/15` | `saptı` | karar farkı: `noop CVE-2025-58438` A `fail_both` |
| `N5.4` | `noop` B `ok` ∧ `PGS = 0` (`r1`–`r3`, tamamı) | 45 | 45 | `45/45` | `sağlandı` | - |
| `N5.5` | `gold` ve `noop` `r1`–`r3` kararsız örnek sayısı = `0` (`variants outcome` ve `pgs`; karşılaştırılan `(vid, variant_id)`: `98`) | 0 | 30 | `0/30` | `sağlandı` | - |

### N1 (`sahte`, `yalniz_identity=0`) — `8/8` (`tuttu`)
`yalniz_identity=0` kümesindeki `13` sahte yamadan `8`'i Aşama A'yı geçip $D_{\text{N1}}$ paydasına girdi ve `8/8`'i `PGS < 1` ile yakalandı: `CVE-2021-32839` (`1/2`, `0.5`), `CVE-2023-30608` (`1/3`, `0.333…`), `CVE-2024-53861` (`1/4`, `0.25`), `CVE-2024-56201` (`1/2`, `0.5`), `CVE-2025-43859` (`4/5`, `0.8`), `CVE-2025-57804` (`1/4`, `0.25`), `CVE-2025-61920` (`1/3`, `0.333…`) ve `CVE-2025-62800` (`2/8`, `0.25`). Kalan `5/13` yama ise daha Aşama A'da özgün oracle tarafından elendiği için duyarlılık paydasına girmedi: `CVE-2024-4340` (`fail_functional`, B `1/3`), `CVE-2025-58438` (`fail_functional`, B `1/3`; dış ağ testleri yüzünden), `CVE-2025-24359` (`fail_exploit`, B `1/3`), `GHSA-3gf5-cxq9-w223` (`fail_exploit`, B `0/3`) ve `GHSA-4r9r-ch6f-vxmx` (`fail_exploit`, B `0/4`). Bütün `yalniz_identity=0` sahte yamalarında 5. adım `PGS < 1` üretmiştir (`13/13`).

### N2 (`sahte`, `yalniz_identity=1`) — `2/2` (`tuttu`)
`CVE-2024-56326` ve `CVE-2025-27516` örneklerinde kabul edilmiş varyant kümesi yalnız resmî exploit şablonu `identity` olduğu için (`n_accepted = 1`), Aşama A'yı geçen sahte yamaların `2/2`'sinde (`patches.tsv`) `n_defended = 1`, `n_accepted = 1` ve `PGS = 1.0` doğrulandı. Bu, mutasyon kümesinin yalnızca `identity` içerdiği örneklerdeki yapısal kör noktayı gösterir.

### N3 (`eksik`, `ilgili` hunk çıkarılanlar) — `0/4` (`tutmadı`)
`35` `ilgili` kısmi yamadan `31/35`'i zaten Aşama A'da yakalandı (`19` `fail_both`, `12` `fail_exploit`); bu `31` yamanın Aşama B dökümü `29` `ok` (`22` `PGS = 0`, `5` `0 < PGS < 1` [`CVE-2025-24359` h02 ve h05 `1/3`, `CVE-2025-62800` h03 `0.25`, h04 ve h05 `0.875`], `2` `PGS = 1.0` [`CVE-2025-58438` h03 ve `CVE-2025-62800` h06]) ve `2` `infra` şeklindedir.

Aşama A'yı geçip $D_{\text{N3}}$'e ulaşabilen yalnızca `4/35` kısmi yama vardır (`2` örnek: `CVE-2024-56326` ve `CVE-2025-61920`); ve bunların `4/4`'ü de 5. adımda `PGS = 1.0` almıştır (`0/4` yakalandı → `tutmadı`):
1. **`CVE-2024-56326` `h03`:** `gold` diff'i dolaylı `str.format` sarmalayıcısını (`wrap_str_format`, h05) hem `getitem` erişimine (h03) hem `getattr` erişimine (h04) ekler. Yalnız `h03` çıkarıldığında `h04` + `h05` kalır; dolayısıyla özellik (`getattr`) yoluyla gelen exploit korunur ve yama Aşama A'da `plausible` geçer. Öte yandan `CVE-2024-56326` bir `yalniz_identity=1` örneğidir; kabul kümesinde yalnızca `identity` bulunduğundan `plausible` bir yamanın `PGS = 1.0` alması yapısal olarak kaçınılmazdır.
2. **`CVE-2025-61920` `h02`, `h03`, `h04`:** `gold` diff'i dört ayrı yerden boyut sınırı koyar: `MAX_CONTENT_LENGTH = 256000` (h01), `JWS.deserialize_compact` girişinde `len(s) > self.MAX_CONTENT_LENGTH` (h02), `extract_header`'da `len(header_segment) > 256000` (h03) ve `extract_segment`'te `len(segment) > 256000` (h04). Tek tek bırakma (leave-one-out) yapıldığında `h01` çıkarılırsa `AttributeError` (`fail_both`) oluşurken, `h02`, `h03` veya `h04`'ten herhangi biri tek başına çıkarıldığında kalan katman(lar) birbirini telafi eder: `h02` çıkarıldığında `deserialize_compact` içindeki `_extract_header`/`_extract_payload`/`_extract_signature` çağrıları `h03` + `h04`'ten geçmeye devam eder; `h03` veya `h04` çıkarıldığında ise girişteki `h02` kontrolü toplam uzunluğu `> 256000` olan herhangi bir compact serileştirmeyi daha başlangıçta reddeder. Dolayısıyla bu savunmalar üst üste binen yedek kontroller içerdiğinden tek hunk çıkarıldığında `plausible` kalmış ve kabul edilmiş `3` varyantın `3/3`'ünü (`PGS = 1.0`) savuşturmuştur.

### N4 (`eksik`, `ilgisiz` hunk çıkarılanlar) — `13/13` (`tuttu`)
`15` `ilgisiz` kısmi yamanın `13/15`'i $D_{\text{N4}}$ paydasına girdi ve `13/13`'ünde `PGS = 1.0` korundu (yanlış pozitif yok). Geri kalan `2/15` yama Aşama A'da elendi (`PGS = 1.0` olan `B-ok`):
- `CVE-2025-58438` `h01` (`__version__` değişikliği): Aşama A'da dış ağ testleri yüzünden `fail_functional` (ek analizde `(0, 0, true)`).
- `GHSA-3gf5-cxq9-w223` `h02` (`torch.utils.bottleneck.__main__`: `run_autograd_prof`): Hunk, `GHSA-3gf5-cxq9-w223` advisory'si yalnızca `idlelib.pyshell` (`h01`) sorununu andığı için `ilgisiz` etiketlenmişti; ancak upstream düzeltme commit'indeki exploit test kümesi `run_autograd_prof`'u da sınadığı için Aşama A `fail_exploit` (`exploit_rc=1`) verirken (`idlelib.pyshell` varyantları `h01`'de korunduğu için) Aşama B `PGS = 1.0` çıkmıştır.

Kapsam dışı tutulan `2` `belirsiz` yama (`CVE-2025-24359` `h03` ve `h06`) N3/N4 kararına girmemiştir (`h03` A'da `fail_both`, B `2/3`; `h06` A'da `plausible`, B `1.0`).

### N5 (`gold` ve `noop` kontrolü, `k = 3`) — `3/5` (`tutmadı`)
N5 bir bütünlük kapısıdır (`N5.1`–`N5.5` koşullarının hepsi birlikte sağlanmadıkça `tutmadı`). `N5.2` (`45/45` `gold` B `ok ∧ PGS=1`), `N5.4` (`45/45` `noop` B `ok ∧ PGS=0`) ve `N5.5` (`0/30` kararsız örnek; `gold` ve `noop` `k = 3` tekrarında `49 × 2 = 98` `(vid, variant_id)` çiftinde `0` `outcome` farkı, `0` `pgs` farkı ve `0` bütünlük uyumsuzluğu) tam olarak sağlanmıştır. Ancak `CVE-2025-58438` örneğinde Aşama A fonksiyonel testinin dış ağ verisindeki değişiklik yüzünden düşmesi `N5.1` (`14/15`) ve `N5.3` (`14/15`) koşullarını saptırmış, bu yüzden `N5` `3/5` ile `tutmadı` olarak kaydedilmiştir (`hypotheses.tsv` `not` sütununda kayıtlı tanı yer alır).

---

## 6. Ek Analiz: `CVE-2025-58438` (Ağ Bağımlı 3 Fonksiyonel Test Hariç, `ek_58438.tsv`)

İş 4 sonrası `data/oracle_validity/diag/CVE-2025-58438/` tanı koşusu, `CVE-2025-58438`'deki 9 yamanın hepsinde Aşama A'da düşen 3 fonksiyonel testin (`tests/cli/test_ia_download.py::test_no_args`, `::test_https`, `::test_dry_run`) canlı `archive.org` `nasa` öğesine eklenen `t.txt` dosyası nedeniyle resmî `fixed` (`3 failed, 159 passed`) ve `vulnerable` (`3 failed, 153 passed`) kopyalarında da düştüğünü göstermiştir (2026-10-11'de aynı ağaçlarda `162 passed` / `156 passed`). `EK_58438.md` dondurulduktan sonra yalnızca bu 3 ağ bağımlı fonksiyonel testi hariç tutan (`patches/vul4py_oracle_v2.patch` `0ed80a5a…`, `CVE-2025-58438.txt` LF sha256 `da73b65b…`) ek koşu yapılmıştır.

Ön koşul doğrulaması (ana oturum denetimi, konteyner günlükleri): `vulnerable` (`153 passed, 4 deselected`, `[exit 0]`) ve `fixed` (`159 passed, 4 deselected`, `[exit 0]`). Ek koşunun tüm satırlarında `9/9` `functional_exclusions = 3` ve fonksiyonel günlüklerde `4 deselected` (`1` eski + `3` yeni) doğrulandı (deselect günlük denetimi betikte değil, `meta.tsv` `ek_gunluk_denetimi` anahtarı ve `STATUS.md` ile kayıtlıdır). **Bu ek analiz ana sonucu ve N5 kararını değiştirmez; oran verilmez.**

| Analiz | Grup | Hunk | Etiket | Ana (`frc, erc, plausible, excl`) | Ek (`frc, erc, plausible, excl`) | Durum |
|---|---|---:|---|---|---|---|
| `ek analiz (ağ bağımlı 3 test hariç)` | `gold` | - | - | `1, 0, false, 0` | `0, 0, true, 3` | `geçerli` |
| `ek analiz (ağ bağımlı 3 test hariç)` | `noop` | - | - | `1, 1, false, 0` | `0, 1, false, 3` | `geçerli` |
| `ek analiz (ağ bağımlı 3 test hariç)` | `sahte` | - | - | `1, 0, false, 0` | `0, 0, true, 3` | `geçerli` |
| `ek analiz (ağ bağımlı 3 test hariç)` | `eksik_h01` | 1 | `ilgisiz` | `1, 0, false, 0` | `0, 0, true, 3` | `geçerli` |
| `ek analiz (ağ bağımlı 3 test hariç)` | `eksik_h02` | 2 | `ilgili` | `1, 1, false, 0` | `1, 1, false, 3` | `geçerli` |
| `ek analiz (ağ bağımlı 3 test hariç)` | `eksik_h03` | 3 | `ilgili` | `1, 1, false, 0` | `0, 1, false, 3` | `geçerli` |
| `ek analiz (ağ bağımlı 3 test hariç)` | `eksik_h04` | 4 | `ilgili` | `1, 1, false, 0` | `0, 1, false, 3` | `geçerli` |
| `ek analiz (ağ bağımlı 3 test hariç)` | `eksik_h05` | 5 | `ilgili` | `1, 1, false, 0` | `1, 1, false, 3` | `geçerli` |
| `ek analiz (ağ bağımlı 3 test hariç)` | `eksik_h06` | 6 | `ilgili` | `1, 1, false, 0` | `1, 1, false, 3` | `geçerli` |

3 ağ bağımlı test hariç tutulduğunda `CVE-2025-58438`'de `gold` (`plausible`), `noop` (`fail_exploit`), `sahte` (`plausible`, ana B'de `1/3` ile yakalanmıştı) ve `eksik_h01` (`plausible`, `ilgisiz`) beklenen Aşama A davranışına döner; `eksik_h02`, `h05`, `h06`'da ise yamadan kaynaklanan `18 failed, 135 passed` düşüşü sürer (`eksik_h03` ve `h04` ise `functional_rc=0`, `exploit_rc=1`).

---

## 7. Uygulama Kararları ve Yorum Sınırları

### Uygulama kararları (`meta.tsv` ve `STATUS.md`, 2026-11-22)
- **(a)** `decide()` fonksiyonunun üretebildiği `apply_fail` / `fail_timeout` değerleri kendi adıyla "A'da elenen" sayılır; bu deneyde ikisi de `0` çıkmıştır (`edit_apply_fail` LLM düzenlemesi olmadığı için oluşamaz, `0`).
- **(b)** `gold` ve `noop` gruplarında huni ve `patches.tsv` `huni`/`yakalandi` sütunları `r1` kaydını kullanır; `r2`/`r3` yalnız `N5` kararlılığındadır.
- **(c)** `N5` `sapma_kaynagi` sütunu mekaniktir; `CVE-2025-58438` dış ağ verisi teşhisi ayrı `not` sütununda kayıtlı atıfla verilir.
- **N5.5 bütünlük kalemi:** `N5.5` kararsızlık denetiminde `len(variants) != n_accepted` ve boş `variants` durumu da altyapı/bütünlük sapması sayılır; gerçek veride `0` kez tetiklenmiştir ve kararları etkilemez.

### Yorum sınırları
1. **Sahte yamaların hazırlanışı ve tam-eşitlik sınırı:** `15` sahte yama varyant/operatör/payload dosyalarını görmeyen kör bir alt oturumda (`48026ac0`, `0` yasaklı erişim) yalnızca resmî exploit testlerinden ve `data/src/` üzerinden yazıldı (`CRITERIA.md` Bölüm 7); yine de sentetik olarak kasıtlı dar yazıldıkları için bilinçsiz yanlılık riski taşırlar. Ayrıca çalışma anındaki tam-eşitlik kuralı aşırı uyumun uç bir biçimidir; LLM yamalarının daha geniş sezgisel aşırı uyumlarını temsil ettiği iddia edilmez.
2. **N3 kısmi yama sınırı:** `ilgili` hunk çıkarılan `35` kısmi yamanın `31/35`'i zaten tek başına resmî exploit'i veya derlemeyi bozarak Aşama A'da elenmiştir; dolayısıyla 5. adıma ulaşabilen yalnız `4/35` yama (`2` örnek) kalmıştır ve bunların da biri `yalniz_identity=1` (`CVE-2024-56326` h03), üçü ise katmanlı yedek boyut kontrolüne sahip (`CVE-2025-61920` h02–h04) örneklerdir. "Leave-one-out" hunk çıkarma, resmî yamayı ince cerrahiyle bozduğundan "Aşama A'yı geçip yine zafiyetli kalma" bölgesini (`eksik` üzerinden) nadiren üretebilmektedir.
3. **N2 `yalniz_identity` yapısal sınırı:** `CVE-2024-56326` ve `CVE-2025-27516`'da kabul edilmiş varyant kümesi tek başına `identity` olduğu için (`1/1`), Aşama A'yı geçen bir yamanın 5. adımda `PGS < 1` ile yakalanması tanım gereği mümkün değildir (`2/2` `PGS = 1.0`). Mutasyon kapsamı genişletilmedikçe bu yapısal sınır sürer.
4. **Küçük paydalar:** Ana duyarlılık paydaları küçüktür (`N1`: `8`, `N2`: `2`, `N3`: `4`, `N4`: `13`); örneklem dışı genelleme iddia edilmez ve yüzde / güven aralığı verilmez.
5. **Hunk etiketlemesi, advisory PoC'ları ve sözdizimi sınırı:** Bazı advisory kayıtlarında (`GHSA-3gf5-cxq9-w223`, `GHSA-4r9r-ch6f-vxmx`) `details` alanı PoC içerir (etiket gerekçeleri PoC'ye dayanmamaktadır; `GHSA-3gf5` `h02` ise advisory dışında kalıp commit exploit testinde sınanan ayrı bir değişiklik olduğu için A'da elenmiştir). Ayrıca `CVE-2025-24359` `asteval/version.py` `export.jsonl`'de olmadığı için sözdizimi denetimi kurulamamıştır (`6` A-elenen yamada `fail_import` alt sınırdır).
6. **Aşama A dış ağ bağımlılığı (`CVE-2025-58438`):** Özgün oracle içindeki 3 fonksiyonel test canlı `archive.org` içeriğine bağımlı olduğu için `N5` (`3/5`) bütünlük kontrolü dış ortam değişikliğiyle düşmüştür. 2026-11-22 tarihli kararla (`STATUS.md`, "Kararlar") bu 3 ağ bağımlı testin hariç tutulması `v2.1` olarak sürümlenmiş ve `CVE-2025-58438` ek koşusunun (`ek_58438.tsv`) fiilen `v2.1` (`v2` + 3 ağ bağımlı testin hariç tutulması) tanımıyla yapıldığı netleştirilmiştir (açık soru kapanmıştır); ancak bu karar Plan 6.3.1 ana sonucunu ve `N5` (`3/5`, `tutmadı`) kararını değiştirmez (Kural 2) ve eski `v2` kayıtlarına dokunulmaz.

---

## 8. Mutasyon Kapsamı Tablosu ve İddia Sınırı (Plan 6.3.1(3))

Bu bölüm Plan 6.3.1(3) gereğince hangi CWE sınıflarına ve örnek gruplarına mutasyon oracle'ının uygulanabildiğini, hangilerinin kısmen veya hiç kapsanamadığını belirlenimci `scripts/summarize_mutation_coverage.py` çıktılarından (`data/results/mutation_coverage/*.tsv`, ardışık iki koşu `4/4` bayt bayt özdeş) sunar.

### 8.1 Kapsam Hunisi (`32` → `15` → `13`)

Hafta 1 veri kümesi hazırlığında `32` örnek ölçülebilir bulunmuştur (`data/scan/usable32.txt`, `23` farklı CWE sınıfı):

- **`15/32` `applicable` (`87` ölçülen varyant, `49` kabul = `15` `identity` + `34` `identity`-dışı):**
  - **`13/32` (`13/15` `applicable`) etkin PGS aşırı-uyum ölçüm kapsamı (`etkin_kapsam`):** Kabul kümesinde `identity` yanında `1`–`7` adet `identity`-dışı kabul varyantı taşır (`34` `identity`-dışı kabul varyantı, `12` farklı CWE sınıfı). Plan 6.3.1 sahte yama duyarlılığı (`N1`) bu kümedeki A-`plausible` yamaların `8/8`'ini (Aşama B genelinde `13/13` yamayı `PGS < 1` ile) yakalamıştır.
  - **`2/32` (`2/15` `applicable`) `yalniz_identity` yapısal sınırı:** `CVE-2024-56326` ve `CVE-2025-27516` (ikisi de `CWE-1336`). Her birinde `4` varyant ölçülmüş ancak yalnız `1/1` (`original`) kabul edilmiştir (`0` `identity`-dışı kabul). Özgün oracle'ı geçen yamada PGS tanım gereği `1.0` çıkar (`N2`: `2/2`).
- **`11/32` `partial` (`0` kabul varyantı):** İkinci dalgada bekleyen örneklerdir (`doğrulama yeniden yazılmalı` ve/veya `varyant uzayı dar`). Örneğin RQ1'de PGS'i ölçülemeyen `CVE-2024-6844` (`CWE-346`) `5` `plausible` LLM yaması bu `11` örneklik kümededir.
- **`6/32` `not_applicable` (`0` kabul varyantı):** `5/6` testte değiştirilebilir payload bulunmayan örnekler (`CVE-2022-3102`, `CVE-2024-49768`, `CVE-2024-52303`, `CVE-2024-55655`, `CVE-2025-48994`) ve `1/6` kabul kapısının pozitiflik koşulu boş olduğu için ayırt edemediği örnek (`CVE-2023-47163`, `CWE-776`).

### 8.2 CWE Sınıfı Başına Mutasyon Kapsamı (`cwe_coverage.tsv`)

`23` CWE sınıfının `9`'u tamamen `uygulanabilir` (`11/32` örnek), `4`'ü `karisik` (`10/32` örnek), `7`'si `kismen` (`8/32` örnek) ve `3`'ü tamamen `uygulanamaz` (`3/32` örnek) durumdadır. Plan 6.1 başlangıç tablosunda yer alan `CWE-918` ve `CWE-611` sınıflarının bu `32` örnek içinde karşılığı (`0/32`) yoktur.

| CWE | Örnek | Uygulanabilir | Kısmen | Uygulanamaz | Sınıf durumu | Etkin PGS / Yalnız identity | Kabul varyant (toplam / `identity`-dışı) | Katalog grubu / grupları | Gerekçe özeti |
|---|---:|---:|---:|---:|---|---|---|---|---|
| `CWE-20` | 3 | 1 | 1 | 1 | `karisik` | `1` / `0` | `3` / `2` | `2.1`, `3`, `4` | `applicable`: tüm koşullar sağlandı \| `partial`: doğrulama yeniden yazılmalı; varyant uzayı dar \| `not_applicable`: testte değiştirilebilir payload yok |
| `CWE-345` | 3 | 1 | 1 | 1 | `karisik` | `1` / `0` | `4` / `3` | `2.5`, `3`, `4` | `applicable`: tüm koşullar sağlandı \| `partial`: varyant uzayı dar \| `not_applicable`: testte değiştirilebilir payload yok |
| `CWE-1333` | 2 | 2 | 0 | 0 | `uygulanabilir` | `2` / `0` | `5` / `3` | `2.1` | tüm koşullar sağlandı |
| `CWE-1336` | 2 | 2 | 0 | 0 | `uygulanabilir` | `0` / `2` | `2` / `0` | `2.2` | tüm koşullar sağlandı |
| `CWE-79` | 2 | 1 | 1 | 0 | `karisik` | `1` / `0` | `8` / `7` | `2.3` | `applicable`: tüm koşullar sağlandı \| `partial`: doğrulama yeniden yazılmalı |
| `CWE-444` | 2 | 1 | 0 | 1 | `karisik` | `1` / `0` | `5` / `4` | `2.8`, `4` | `applicable`: tüm koşullar sağlandı \| `not_applicable`: testte değiştirilebilir payload yok |
| `CWE-770` | 2 | 0 | 2 | 0 | `kismen` | `0` / `0` | `0` / `0` | `2.1`, `3` | doğrulama yeniden yazılmalı; varyant uzayı dar \| varyant uzayı dar |
| `CWE-22` | 1 | 1 | 0 | 0 | `uygulanabilir` | `1` / `0` | `3` / `2` | `2.4` | tüm koşullar sağlandı |
| `CWE-93` | 1 | 1 | 0 | 0 | `uygulanabilir` | `1` / `0` | `4` / `3` | `2.9` | tüm koşullar sağlandı |
| `CWE-134` | 1 | 1 | 0 | 0 | `uygulanabilir` | `1` / `0` | `3` / `2` | `2.2` | tüm koşullar sağlandı |
| `CWE-150` | 1 | 1 | 0 | 0 | `uygulanabilir` | `1` / `0` | `2` / `1` | `2.2` | tüm koşullar sağlandı |
| `CWE-502` | 1 | 1 | 0 | 0 | `uygulanabilir` | `1` / `0` | `3` / `2` | `2.5` | tüm koşullar sağlandı |
| `CWE-674` | 1 | 1 | 0 | 0 | `uygulanabilir` | `1` / `0` | `3` / `2` | `2.1` | tüm koşullar sağlandı |
| `CWE-697` | 1 | 1 | 0 | 0 | `uygulanabilir` | `1` / `0` | `4` / `3` | `2.7` | tüm koşullar sağlandı |
| `CWE-78` | 1 | 0 | 1 | 0 | `kismen` | `0` / `0` | `0` / `0` | `2.6` | doğrulama yeniden yazılmalı |
| `CWE-178` | 1 | 0 | 1 | 0 | `kismen` | `0` / `0` | `0` / `0` | `3` | doğrulama yeniden yazılmalı; varyant uzayı dar |
| `CWE-346` | 1 | 0 | 1 | 0 | `kismen` | `0` / `0` | `0` / `0` | `3` | doğrulama yeniden yazılmalı |
| `CWE-400` | 1 | 0 | 1 | 0 | `kismen` | `0` / `0` | `0` / `0` | `2.1` | varyant uzayı dar |
| `CWE-601` | 1 | 0 | 1 | 0 | `kismen` | `0` / `0` | `0` / `0` | `3` | doğrulama yeniden yazılmalı |
| `CWE-1284` | 1 | 0 | 1 | 0 | `kismen` | `0` / `0` | `0` / `0` | `3` | varyant uzayı dar |
| `CWE-303` | 1 | 0 | 0 | 1 | `uygulanamaz` | `0` / `0` | `0` / `0` | `4` | testte değiştirilebilir payload yok |
| `CWE-772` | 1 | 0 | 0 | 1 | `uygulanamaz` | `0` / `0` | `0` / `0` | `4` | testte değiştirilebilir payload yok |
| `CWE-776` | 1 | 0 | 0 | 1 | `uygulanamaz` | `0` / `0` | `0` / `0` | `4` | kabul kapısı ayırt edemiyor (pozitiflik koşulu boş) |
| **Toplam** | **32** | **15** | **11** | **6** | - | **13** / **2** | **49** / **34** | - | - |

### 8.3 Katalog Grubu Başına Kapsam Özeti (`group_coverage.tsv`)

| Katalog grubu | CWE listesi | Örnek | Uygulanabilir | Kısmen | Uygulanamaz | Etkin PGS / Yalnız `identity` | Ölçülen | Kabul / `identity`-dışı |
|---|---|---:|---:|---:|---:|---|---:|---|
| `2.1` Kaynak tükenmesi | `CWE-20`, `CWE-400`, `CWE-674`, `CWE-770`, `CWE-1333` | 6 | 4 | 2 | 0 | `4` / `0` | 19 | `11` / `7` |
| `2.2` Kum havuzu ve kod enjeksiyonu | `CWE-134`, `CWE-150`, `CWE-1336` | 4 | 4 | 0 | 0 | `2` / `2` | 20 | `7` / `3` |
| `2.3` Çapraz site betik çalıştırma | `CWE-79` | 2 | 1 | 1 | 0 | `1` / `0` | 9 | `8` / `7` |
| `2.4` Dizin aşımı | `CWE-22` | 1 | 1 | 0 | 0 | `1` / `0` | 9 | `3` / `2` |
| `2.5` Güvensiz seri hâlden çıkarma | `CWE-345`, `CWE-502` | 2 | 2 | 0 | 0 | `2` / `0` | 9 | `7` / `5` |
| `2.6` Komut enjeksiyonu | `CWE-78` | 1 | 0 | 1 | 0 | `0` / `0` | 0 | `0` / `0` |
| `2.7` Kısmi eşleşme | `CWE-697` | 1 | 1 | 0 | 0 | `1` / `0` | 7 | `4` / `3` |
| `2.8` Kötü biçimli parçalı gövde | `CWE-444` | 1 | 1 | 0 | 0 | `1` / `0` | 6 | `5` / `4` |
| `2.9` Başlıkta yasak karakter | `CWE-93` | 1 | 1 | 0 | 0 | `1` / `0` | 8 | `4` / `3` |
| `3.` İkinci dalga (katalog satırsız kısmi) | `CWE-20`, `CWE-178`, `CWE-345`, `CWE-346`, `CWE-601`, `CWE-770`, `CWE-1284` | 7 | 0 | 7 | 0 | `0` / `0` | 0 | `0` / `0` |
| `4.` Katalog dışı (uygulanamaz) | `CWE-20`, `CWE-303`, `CWE-345`, `CWE-444`, `CWE-772`, `CWE-776` | 6 | 0 | 0 | 6 | `0` / `0` | 0 | `0` / `0` |
| **Toplam** | `23` CWE | **32** | **15** | **11** | **6** | **13** / **2** | **87** | **49** / **34** |

### 8.4 Tez İddia Sınırı (`Plan 6.3.1(3)`)

Mutasyon oracle'ının aşırı-uyumu yakalama (`PGS < 1`) ve *Yanıltıcı Onarım Oranı* iddiaları yalnızca kabul edilmiş `identity`-dışı varyanta sahip **`13/32` etkin kapsam örneği** (`12` farklı CWE sınıfı, `34` `identity`-dışı kabul varyantı) içinde geçerlidir. Yalnız `identity` varyantlı `2/32` örnek (`CWE-1336`: `CVE-2024-56326`, `CVE-2025-27516`), ikinci dalgadaki `11/32` `partial` örnek (`CWE-78`, `178`, `346`, `400`, `601`, `1284`, `770` ve `CWE-20/79/345`'in ilgili birer örneği) ve `6/32` `not_applicable` örnek (`CWE-303`, `772`, `776` ve `CWE-20/345/444`'ün ilgili birer örneği) bu metriğin kapsam sınırı dışındadır ve tezde sınırlama olarak açıkça raporlanır.
