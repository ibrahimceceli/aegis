# Amaç v2 kanıt seçiminin çevrimdışı değerlendirmesi: ölçütler ve kayıtlı hipotezler (Hafta 7 iş 8)

Bu metin `scripts/evaluate_evidence_v2.py` içindeki `CRITERIA` sabitidir. Ölçümden önce
`--criteria-only` ile yazılır ve commit edilir; ölçüm koşusu diskteki `CRITERIA.md`
bu metinle bayt bayt aynı değilse durur (`--force` olmadan çıkış 2). Hipotez metinleri
ölçümden sonra değiştirilmez; tutmayan hipotez raporlanır, düzeltilmez. LLM
kullanılmaz.

## Keşifsel uyarısı
Amaç v2, v1 sonuçları (iş 6, `data/results/evidence_eval/`) görüldükten sonra
tasarlandı: bu değerlendirme **keşifseldir**. Ayrılmış test kümesi yoktur; v2 v1 ile
aynı 32 örnekte ölçülür ve bu 32 örneğe aşırı uyum riski raporda yazılır. Tasarım
yalnız düzeltme kapsamasından bağımsız tanıya dayanır (benzerlik doyması; `loc`
tohumlarının atlanması).

**Parametreler ölçümden önce sabittir, duyarlılık değerlerinin hepsi raporlanır.**
τ yüzdelikleri {50, 75, 90} (ana 90) ve zorunlu tohum payı B/2 iş 7'de
sabitlendi; kapsamaya göre ayarlanmaz. Bütün varyant x τ x kol x bütçe kapsamaları ve
eşleşmiş sayımları yazılır; en iyisi seçilmez, hipotezler yalnız ana ayarla (v2,
τ yüzdeliği 90) sınanır.

v1 kodu, çıktıları, raporu (`docs/AEGIS_kanit_derleyici.md`) ve H1-H4 değişmez.

## Ana ölçüt: düzeltme satırı kapsaması (iş 6 ile aynı)
1. Değişen satırlar: `data/results/codegraph_audit_v2/coverage.tsv` aralıkları
   (yol, a, b; 1-tabanlı, iki uç dahil). Örneğin değişen satırları aralıklardaki
   (yol, satır) çiftlerinin kümesidir; çakışan satır bir kez sayılır. Düzeltme
   aralıkları yalnız bu değerlendirmede okunur, seçime geri beslenmez.
2. Satırın sahibi, aynı dosyada onu içeren en iç graf düğümüdür (iş 1 aday kümesinin
   `start`/`end`/`depth` alanları; `own_tokens` birimiyle tutarlı). Satır, sahibi
   seçildiyse kapsanmıştır.
3. Üç düzey: satır (kapsanan değişen satır / değişen satır), aralık (bütün satırları
   kapsanan aralık / aralık), örnek (en az bir aralık kapsandı; bütün aralıklar
   kapsandı). Boş seçimin kapsaması 0'dır ve paydada kalır.
4. Kapsama `aegis/evidence_eval.py` ile hesaplanır (iş 6 ile aynı kod). Tutarlılık
   denetimi: v1 `final`, `topk` ve `direct_v2` kapsama sayıları iş 6
   `coverage.tsv`'sindekiyle aynı olmalıdır, değilse ölçüm durur.

## Değerlendirilen seçimler
- `v2`, `v2a` (τ yüzdeliği 50/75/90) ve `v2b` (τ kullanmaz): iş 7
  (`data/results/evidence_select_v2/`), her koşunun `final` seçimi. `v2` = keskin
  benzerlik + önce tohumlar (ana), `v2a` = yalnız keskin benzerlik, `v2b` = yalnız
  önce tohumlar.
- `v1`: iş 3 `final` (`data/results/evidence_select/`).
- `topk`: iş 5 embedding top-k (`data/results/evidence_baselines/`).
- Her yöntem iki kolda (`taint`, `loc`) ve B ∈ {2 000, 4 000, 6 000} bütçelerinde.
- Referans `direct_v2`: iş 6'daki gibi (`context` satır aralıkları); karşılaştırmaya ve
  hipotezlere girmez.
- `loc` kolunun tohumları değişen aralıkların en iç düğümleridir (lokalizasyon
  bilgisi); bu kolun kapsaması iş 6'daki gibi tutarlılık denetimi niteliğindedir ve
  öyle raporlanır. Bilgi taşıyan karşılaştırma `taint` kolu ve top-k'dır.

## Eşleşmiş karşılaştırma
Aynı örnek, kol ve bütçede iki yöntemin kapsanan satır sayısı karşılaştırılır
(aynı örnekte payda aynıdır): kazanma / eşitlik / kaybetme. Eşitlikler atılır; kesin
işaret testi: n = kazanma + kaybetme, X ~ Bin(n, 1/2), iki yönlü
p = min(1, 2 · P(X <= min(kazanma, kaybetme))); n = 0 ise p = 1. Çiftler: her iş 7
koşu anahtarı (v2@50, v2@75, v2@90, v2a@50, v2a@75, v2a@90, v2b) `v1`'e ve `topk`'ya karşı, iki kolda, üç bütçede.

## İkincil ölçütler
- Bütün yöntem x τ x kol x bütçe için satır, aralık, örnek kapsaması (pay/payda).
- Boş seçim sayısı, bütçe kullanımı (kullanılan maliyet / (örnek sayısı · B)), seçilen
  birim sayısı ve ortanca birim boyu (token).
- Süre ölçülmez (v2 için tamsayı programlama kapsam dışı).
- Her oran pay/payda olarak yazılır.

## Kayıtlı hipotezler
Hepsi B=6 000, 32 örnek, eşleşmiş satır kapsaması; v2 = ana ayar (τ yüzdeliği 90).

**H5** `taint` kolunda v2 `final`, embedding top-k'dan daha çok örnekte üstündür.

**H6** `loc` kolunda v2 `final`, v1 `final`'dan daha çok örnekte üstündür.

**H7** `taint` kolunda v2 `final`, v1 `final`'dan daha çok örnekte üstündür.

## Karar kuralları
- H5, H6, H7: "daha çok örnekte üstündür" = kazanma > kaybetme (H1 ile aynı kural;
  H5'te v2 `final`'a karşı `topk`, H6 ve H7'de v1 `final`). Kesin işaret testinin p'si
  raporlanır, karara girmez.
- Paydalar her satırda yazılır; beklenen paydadan (32) sapma raporlanır.
