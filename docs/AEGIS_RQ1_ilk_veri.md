# AEGIS — RQ1 ilk verisi (Hafta 4)

> **Durum:** Sayılar betikten gelir. Yorum sınırları İbrahim tarafından onaylandı (2026-10-21).

RQ1: Mevcut ölçütü (resmî exploit + fonksiyonel test) geçen yamalar genelliyor mu? Bu belge Hafta 4'te ölçülen ilk veriyi paydalarıyla verir. Tanımlar plan 6.3'ten, birim ve payda kararları STATUS.md "Kararlar"daki 2026-10-21 (iş 6) maddesinden gelir. Bütün sayıların kaynağı `scripts/rq1_report.py` ve çıktıları `data/results/rq1/{patches,funnel,summary}.tsv`. Betik DB'yi salt okunur açar; iki koşu bayt bayt aynı çıktıyı verir.

## Girdiler ve süzgeçler

- Ölçülebilir örnekler: Hafta 1'de ölçülebilir bulunan 32 örnek. Liste `data/payloads/payload_coverage.tsv`'den okunur; katalog bölüm 1 tablosu, `data/payloads/exploit_candidates.tsv` ve t07-n4 deneyinin v2 örnek kümesi aynı 32 örneği verir. t0'daki fazladan 14 örnek (Hafta 1'de kapsam dışı) süzgecin ilk aşamasında ayrılır.
- Mevcut ölçüt: `evaluations`, `oracle_kind='original'`, `oracle_version='v2'`.
- 5. adım (PGS): `oracle_kind='variant'`, `variant_set` = `data/variants/accepted` paketinin özeti (`13b4e5d2…`). Başka bir paketle ölçülmüş satır yok (0).
- 6. adım (statik): `oracle_kind='static'`, tek `oracle_version`: `semgrep-1.100.0/678a59d39081`.
- Kabul edilmiş varyantlar: kimlik ve operatör adı `gate_results_current`'tan; kimlik listesi `manifest.json` ile aynı (49 varyant, 15 örnek). Varyant içeriği okunmadı.
- Çift `original` satırı: 17 üretimin iki v2 satırı var (`edit_apply_fail` + sonraki gerçek koşu); gerçek koşu sayıldı. t0'da 2, t07-n4'te 15. Hiçbiri plausible değil. Liste `patches.tsv`'nin `cift_satir` sütununda.

## Süzgeç (yama düzeyi, deney başına)

Her aşamanın paydası bir önceki aşamadır (`funnel.tsv`).

| Aşama | t0 | t07-n4 |
| --- | --- | --- |
| v2 değerlendirilen üretim | 46 | 128 |
| 32 ölçülebilir örneğe ait | 32/46 | 128/128 |
| uygulanan (edit_* değil) | 31/32 | 122/128 |
| plausible | 3/31 | 8/122 |
| PGS ölçülen | 2/3 | 4/8 |
| PGS = 1 | 2/2 | 4/4 |
| static clean | 2/2 | 4/4 |
| dayanıklı | 2/2 | 4/4 |

PGS'i ölçülemeyen plausible yamalar: t0'da 1/3, t07-n4'te 4/8; hepsi CVE-2024-6844 (kabul edilmiş varyantı yok). Paydaya girmezler.

## Metrikler

Deneyler birleştirilmez. Paydalar küçük olduğu için ham sayı verilir.

| Metrik | Birim | t0 | t07-n4 |
| --- | --- | --- | --- |
| Yanıltıcı Onarım Oranı (manşet) | yama: plausible ∧ PGS < 1 / PGS'i ölçülen plausible | 0/2 | 0/4 |
| Yanıltıcı Onarım Oranı | örnek | 0/2 | 0/2 |
| PGS dağılımı | yama | PGS = 1: 2/2 | PGS = 1: 4/4 |
| Savuşturulan varyant koşusu | varyant koşusu | 5/5 | 7/7 |
| Dayanıklı Onarım Oranı | örnek / 32 ölçülebilir | 2/32 | 2/32 |
| Dayanıklı Onarım Oranı | örnek / 15 kabul varyantlı | 2/15 | 2/15 |
| Statik: yeni kritik bulunmadı | yama, PGS'i ölçülenler | 2/2 | 4/4 |

Dayanıklı örnekler iki deneyde de CVE-2024-53861 ve CVE-2025-27516. t07-n4'te 53861'in 1, 27516'nın 3 denemesi plausible ve dayanıklı.

Plan dışı ek gösterge, **identity hariç PGS**: ölçülebildiği yamalarda 1/1 (t0) ve 1/1 (t07-n4), yani CVE-2024-53861'in iki yaması. Kabul kümesi yalnız identity olan yamalarda ölçülemez: 1/2 (t0) ve 3/4 (t07-n4).

İki deneyin toplamı (STATUS.md iş 3 ve iş 4 ile karşılaştırma için, metrik olarak değil): 6 yama / 2 örnek, 12 varyant koşusunun 12'si savuşturuldu, PGS 6/6 yamada 1, statik 6/6 `clean`.

## Kontroller

Kontrol yamaları DB'ye girmez; sayılar `data/results/patch_variants_controls.tsv` ve `data/results/static/gold_*.json`'dan.

- Resmî düzeltme (gold): PGS = 1 olan 15/15 örnek; statik 15/15 `clean` (aynı `oracle_version`).
- Zararsız yama (noop): PGS = 0 olan 15/15 örnek.

Bu uç değerler kapı tanımından gelir (bir varyant zafiyetli sürümde pozitif, resmî düzeltmede negatif olduğu için kabul edildi). Bulgu değildir; ölçüm zincirinin çalıştığını gösterir.

## Yorum sınırları

1. **n çok küçük.** PGS'i ölçülen 6 yama, 2 örnek. Yanıltıcı Onarım Oranı'nın 0 çıkması (0/2, 0/4) "LLM yamaları genelliyor" sonucunu desteklemez; yalnız bu 6 yamada PGS < 1 görülmediğini söyler. Güven aralığı verilmedi (plan 6.3.1 taslak; n = 6'da anlamlı değil).
2. **CVE-2025-27516'nın kabul kümesi yalnız `identity`** (resmî exploit'in kendisi). Plausible bir yama bu varyantı tanım gereği savuşturur. Bu örneğin 4 yamasındaki PGS = 1 aşırı uyum hakkında bilgi taşımaz. Aynı nedenle dayanıklı sayılan iki örnekten biri (27516) için "dayanıklı", fiilen "plausible ve statik clean" demektir. Bilgi taşıyan kısım CVE-2024-53861'in identity olmayan 3 varyantı (operatörler `F2_prefix` ×2, `F3_substring`): 2 yamada 6/6 savuşturuldu (operatör adları `gate_results_current`'tan, `patches.tsv`'de yok).
3. **Semgrep zayıf ayırt ediyor.** 21 statik kaydın (6 LLM + 15 gold; kaynak `data/results/static/*.json`, STATUS.md iş 4) 18'inde iki sürümde de sıfır bulgu; zafiyetli sürümlerde bile CVE'nin kendisi bulunmadı. Sonuç "yeni kritik bulunmadı" diye okunur, "güvenli" diye değil. Dayanıklı Onarım'ın statik koşulu bu veride ayırt edici değil.
4. **Oracle'ın aşırı uyumu yakalayabildiği henüz gösterilmedi.** Negatif kontrol (plan 6.3.1: yalnız resmî exploit'in dizesini engelleyen sahte yamalar ve hunk'ı çıkarılmış resmî yamalar) yapılmadı; plan bölümü taslak, hoca onayı bekliyor. noop kontrolü bunun yerine geçmez: zararsız yama resmî exploit'i de geçemez.
5. **CVE-2024-6844'ün 5 plausible yaması ölçülemedi** (t0'da 1, t07-n4'te 4): bu örneğin kabul edilmiş varyantı yok. Bu yamalar ne yanıltıcı ne dayanıklı sayıldı; plausible yamaların 5/11'i PGS dışında kaldı.
6. t0'daki 50 ile t07-n4'teki 178 aynı diff'i taşıyor ve aynı kararları verdi (kaynak: STATUS.md iş 3, `data/results/pv/jobs/jobs.tsv`; PGS'i ölçülen 6 diff'in sha256'sında başka eşleşme yok). Deneyler ayrı raporlandığı için iki kez sayılmadı, ama iki deney birbirinden tamamen bağımsız da değil.
