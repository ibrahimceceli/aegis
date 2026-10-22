# Kanıt derleyicisinin çevrimdışı değerlendirmesi: ölçütler ve kayıtlı hipotezler (Hafta 7 iş 6)

Bu metin `scripts/evaluate_evidence.py` içindeki `CRITERIA` sabitidir. Ölçümden önce
`--criteria-only` ile yazılır ve commit edilir; ölçüm koşusu diskteki `CRITERIA.md`
bu metinle bayt bayt aynı değilse durur (`--force` olmadan çıkış 2). Hipotez metinleri
ölçümden sonra değiştirilmez; tutmayan hipotez raporlanır, düzeltilmez. LLM
kullanılmaz.

## Ana ölçüt: düzeltme satırı kapsaması
1. Değişen satırlar: `data/results/codegraph_audit_v2/coverage.tsv` aralıkları
   (yol, a, b; 1-tabanlı, iki uç dahil). Örneğin değişen satırları aralıklardaki
   (yol, satır) çiftlerinin kümesidir; çakışan satır bir kez sayılır. Düzeltme
   aralıkları yalnız bu değerlendirmede okunur, seçime geri beslenmez.
2. Satırın sahibi, aynı dosyada onu içeren en iç graf düğümüdür (iş 1 aday kümesinin
   `start`/`end`/`depth` alanları; `own_tokens` birimiyle tutarlı: çocukla paylaşılan
   satır çocuğa yazılır). Satır, sahibi seçildiyse kapsanmıştır.
3. Üç düzey: satır (kapsanan değişen satır / değişen satır), aralık (bütün satırları
   kapsanan aralık / aralık), örnek (en az bir aralık kapsandı; bütün aralıklar
   kapsandı). Boş seçimin kapsaması 0'dır ve paydada kalır.

## Değerlendirilen seçimler
- `final` ve `cb`: iş 3 (`data/results/evidence_select/`).
- `opt`: iş 4 optimumu (`data/results/evidence_ip/`), yalnız |U| <= 200 olan küçük
  örneklerde ve durumu `optimal` olan koşularda; optimal olmayan koşu `not_optimal`
  diye yazılır ve karşılaştırmaya girmez.
- `naive`, `topk`, `whole_file`: iş 5 (`data/results/evidence_baselines/`); tam
  dosyada seçilen dosyanın bütün aday düğümleri seçilmiş sayılır.
- Her yöntem iki kolda (`taint`, `loc`) ve B ∈ {2 000, 4 000, 6 000} bütçelerinde.
- Referans `direct_v2`: `data/prompts/baseline_direct_v2.jsonl` istemlerinin `context`
  alanı ([yol, başlangıç, bitiş] listesi); satır, aynı yoldaki bir aralığın içindeyse
  kapsanmıştır (düğüm sahibi kullanılmaz). Lokalizasyon görür ve bütçesi farklıdır;
  yalnız referans olarak yazılır, karşılaştırmaya ve hipotezlere girmez.
- `loc` kolunun tohumları değişen aralıkların en iç düğümleridir; bu kolun kapsaması
  tanımdan gelir ve tutarlılık denetimi olarak raporlanır (tohum kümesinin kendi
  kapsaması dahil). Bilgi taşıyan karşılaştırma `taint` kolu ve top-k'dır.

## Eşleşmiş karşılaştırma
Aynı örnek, kol ve bütçede iki yöntemin kapsanan satır sayısı karşılaştırılır
(aynı örnekte payda aynıdır): kazanma / eşitlik / kaybetme. Eşitlikler atılır; kesin
işaret testi: n = kazanma + kaybetme, X ~ Bin(n, 1/2), iki yönlü
p = min(1, 2 · P(X <= min(kazanma, kaybetme))); n = 0 ise p = 1. Çiftler (a, b):
(final, topk), (final, naive), (final, whole_file), (cb, topk), (cb, naive), (cb, whole_file), (final, cb), (opt, final), (opt, cb). `opt` içeren çiftlerde yalnız `opt`'un geçerli olduğu örnekler.

## İkincil ölçütler
- Bütçe kullanımı: kullanılan maliyet toplamı / (örnek sayısı · B).
- Seçilen birim sayısı (düğüm; tam dosyada dosya) ve ortanca birim boyu (birim
  maliyeti, token).
- İş 4 eniyilik boşluğu özeti: (OPT − f) / OPT'nin ortancası ve en büyüğü, sıfır
  boşluklu koşu sayısı (`final` ve `cb`).
- 14 küçük örnekte `opt` − `final` kapsanan satır farkının toplamı.
- Süre (ayrı `timing.tsv`, belirlenimcilik karşılaştırmasına girmez): açgözlü seçim
  (iş 3 `select_all`) koşu başına 3 tekrar, ortanca; IP çözüm süresi iş 4
  `timing.tsv`'den.
- Her oran pay/payda olarak yazılır.

## Kayıtlı hipotezler
Hepsi `taint` kolu, B=6 000, 32 örnekte eşleşmiş satır kapsaması.

**H1** açgözlü `final`, embedding top-k'dan daha çok örnekte üstündür.

**H2** açgözlü `final`, naif kesmeden daha çok örnekte üstündür (boş naif seçim kapsama 0 olarak dahil).

**H3** tam dosya tabanı dört yöntem (final, top-k, naif, tam dosya) arasında en düşük örnek düzeyi kapsamayı (≥1 aralık) verir.

**H4** 14 küçük örnekte optimum ile `final` arasındaki satır kapsaması farkı kazanma/kaybetme sayımında anlamlı değildir (iki yönlü işaret testi, α = 0,05).

## Karar kuralları
- H1, H2: "daha çok örnekte üstündür" = kazanma > kaybetme (`final`'e karşı `topk`,
  `naive`). Kesin işaret testinin p'si raporlanır, karara girmez.
- H3: `whole_file`'ın örnek düzeyi kapsaması (≥1 aralık kapsanan örnek sayısı) diğer
  üç yöntemin her birinden kesin küçükse tuttu; eşitlik varsa tutmadı.
- H4: `opt`'a karşı `final` kesin işaret testinde p >= 0,05 ise tuttu (fark anlamlı
  değil), p < 0,05 ise tutmadı. Payda `opt`'un optimal olduğu küçük örnek sayısıdır.
- Paydalar her satırda yazılır; beklenen paydadan (H1-H3 32, H4 14) sapma raporlanır.
