# İkinci Model Kolu (Devstral Small 2): Tasarım Sözleşmesi ve Ön Kayıt Ölçütleri

> **Durum: Donduruldu (İbrahim onayı, 2026-12-03; aynı gün ölçüm öncesi `top_p` düzeltmesi, Bölüm 3.1).** Geçerli dondurma SHA-256'sı `STATUS.md` "Kararlar"dadır. Bu belge `[Kaggle]` üretiminden önce de, ölçümden sonra da değişmez (Kural 2).

## 1. Amaç ve Bağlayıcılık

- **Soru:** AEGIS ölçümünün (makul yama, dayanıklı onarım, PGS, Yanıltıcı Onarım Oranı) yama üretici modele ne kadar duyarlı olduğu. Bu kol bir duyarlılık kolu olarak yürütülür; Qwen sonuçlarının yerine geçmez, onlarla toplanmaz. Ayrı satırda raporlanır.
- **Gerekçe:** `Qwen/Qwen2.5-Coder-32B-Instruct-AWQ` ile makul yama paydası çok küçük kaldı: `w8-taint-v2-t0-p2` `1/32`, `w8-taint-v2-t07-n4-p2` `0/128`, Hafta 8 toplamı `1/480`. Bu yüzden PGS ve Yanıltıcı Onarım Oranı bu modelle yorumlanamıyor (`STATUS.md` 2026-12-03).
- **Model seçimi sonuç görülmeden yapıldı (2026-12-03).** Bölüm 3.2'deki yedek sırası yalnız yükleme ya da bellek hatasına bağlıdır. Birden çok model koşulup en iyi sonucu veren seçilmez.
- **Sızdırmazlık (Kural 1):** Üretim betiği `data/variants/`, `payload_expr`, `is_test == "1"` test dosyaları, `patches/`, `data/aegis.db` ve konteyner günlüklerini okumaz. İstemler Hafta 8'deki dosyanın kendisidir; yeniden derlenmez.
- **Kural 3:** Exploit testleri, varyantlar ve oracle değişmez (`oracle_version = v2.1`).
- **Kural 6:** Bütün oranlar ham `pay/payda` olarak verilir. Yüzde ve önyükleme kullanılmaz.

## 2. Örnek Kümesi ve Sabit Girdiler

- $N = 32$ ölçülebilir örnek (`data/scan/usable32.txt`). Kabul edilmiş varyantı olan alt küme $N_V = 15$, olmayan alt küme $N_0 = 17$. `durable_fix` yalnız $N_V$ içinde oluşabilir.
- **Sabit girdi SHA-256 özetleri (2026-12-03'te diskten hesaplandı):**
  - `data/scan/usable32.txt`: `2e96fa6afd105bacdcbfbc64533e94239fc02d2831ae70f711a5b3a50109a56f`
  - `data/variants/accepted/manifest.json`: `63d948cd859a12ae43677aca36f5096fa048f03246f6039e82b66bb16113cc30`
  - `data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl` (`32` satır): `0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8`
  - `data/results/mvp/w8-taint-v2-t0-p2/report/patches.tsv`: `7c90c0cf949c8490373f127cf70442dbc1cfb6f442f156b93a0910f8da8b6c49`
  - `data/results/mvp/w8-taint-v2-t0-p2/report/summary.tsv`: `9f4d544656b0e42beaf49a688ca9d9221570d8054a1c76a4d37fb74fe28aea84`
  - `data/results/mvp/w8-taint-v2-t0-p2/report/meta.tsv`: `8a29ca9d17e7436288a83223309a88a7e8e6d4a591d389fb4d5d753bee20f153`
  - `data/results/mvp/w8-taint-v2-t0-p2/out/meta.tsv`: `e14fb97148d15090203207a4537938de5676be024828af0ae062350ad5393b64`
  - `data/results/mvp/w8-taint-v2-t07-n4-p2/report/patches.tsv`: `08d06e7eaef13c4ade014767a4b7eb7afbdca6eb50406b67001b3b6164171104`
  - `data/results/mvp/w8-taint-v2-t07-n4-p2/report/summary.tsv`: `96cfe1346b70d9b852bf3ea2c4eee93007fda744f0440ce208dea76a910cad0e`
  - `data/results/mvp/w8-taint-v2-t07-n4-p2/report/meta.tsv`: `0de6630708f06063792fbbd97b4eb7cd6e765617c6a6f81f7894e366ea391893`
  - `data/results/mvp/w8-taint-v2-t07-n4-p2/out/meta.tsv`: `e8db74c83cde9509eb17a4d16ca32502c2dea8cb3e5a5694a94ae0c75e8b8ad1`
  - `dataset/functional_exclusions/CVE-2025-58438.txt` (vul4py köküne göre, LF içerik): `da73b65bb035ecbd8f57f39cf12723f718d854e5a22e924cb64040f141e95134`

## 3. Kollar, Model ve Sabit Parametreler

### 3.1 Kollar

| Kol | İstem | Örnekleme | Üretim | Karşılaştırılan Qwen kolu |
|---|---|---|---|---|
| `w12-dev-taint-v2-t0` | `taint:v2:6000:90` | `T = 0.0`, `n = 1` | `32` | `w8-taint-v2-t0-p2` |
| `w12-dev-taint-v2-t07-n4` | `taint:v2:6000:90` | `T = 0.7`, `n = 4` | `128` | `w8-taint-v2-t07-n4-p2` |

Ortak: `top_p = 1.0`, `seed = 0`, `max_tokens = 1536`, sistem iletisi ve kullanıcı iletisi Hafta 8 ile bayt bayt aynı, `oracle_version = v2.1`.

> **Düzeltme (2026-12-03, ölçüm öncesi; İbrahim onayı):** `w12-dev-taint-v2-t07-n4` kolu `top_p = 0.95` ile koşulur; `top_p = 1.0` yalnız `t0` kolu içindir. Gerekçe: Karşılaştırılan Qwen kolu `w8-taint-v2-t07-n4-p2` `top_p = 0.95` ile üretildi (`kaggle/generate_week8.py:258`, `TOP_P = 1.0 if TEMPERATURE == 0 else 0.95`; `docs/AEGIS_hafta8_mvp.md:271`). Qwen çıktı dosyası `top_p` alanını taşımaz (denetim (E) öncesi). Hata Adım 2 betik incelemesinde, hiçbir Devstral üretimi yapılmadan bulundu. Kayıtlı hipotezler (`M1`, `M2`; yalnız `t0`), karar kuralları ve diğer parametreler değişmedi.

**Devralınan Qwen değerleri (yeniden koşulmaz, `summary.tsv`'den):**
- `w8-taint-v2-t0-p2`: `29/32` uygulandı, `1/32` makul (`CVE-2021-32839`, PGS `1.0`, `2/2` varyant savunuldu, Semgrep `clean`), `1/15` `durable_fix`, Yanıltıcı Onarım `0/1`; `apply_fail 3`, `functional_regression 11`, `official_exploit_failed 17`; `179903` istem + `12761` tamamlama token'ı.
- `w8-taint-v2-t07-n4-p2`: `107/128` uygulandı, `0/128` makul, `0/15` `durable_fix`; `apply_fail 20`, `functional_regression 50`, `official_exploit_failed 57`, `infra_or_timeout 1`; `719612` istem + `50970` tamamlama token'ı.

### 3.2 Model ve yedek sırası

1. **Birincil:** `cyankiwi/Devstral-Small-2-24B-Instruct-2512-AWQ-4bit` (resmî model `mistralai/Devstral-Small-2-24B-Instruct-2512` için topluluk nicemlemesi; compressed-tensors W4).
2. **Yedek 1:** `btbtyler09/Devstral-Small-2-24B-Instruct-INT4-INT8-Mixed-GPTQ`.
3. **Yedek 2:** `Qwen3-Coder-30B-A3B-Instruct`'ın bir AWQ sürümü.

Bir sonraki modele yalnız şu durumlarda geçilir; hepsi yükleme denemesinde (Bölüm 4), `[K]` değerlendirmesinden önce saptanır:
- Model Kaggle `2 × T4` üzerinde yüklenemiyor ya da bellek hatası veriyor.
- Deneme istemlerinden en az birinde çıktı bozuk: Aynı satır ya da blok, yanıtın sonuna kadar art arda tekrarlanıyor.

Geçiş gerekçesi ve log satırı `STATUS.md`'ye yazılır. Yama kalitesi, uygulanma ya da `[K]` sonucu yedeğe geçiş gerekçesi olamaz.

### 3.3 Ortam ve bağlam

- Kaggle `2 × NVIDIA T4`, fp16, `tensor_parallel_size = 2`. `vllm_version`, `torch_version` ve `model_revision` her çıktı satırına yazılır.
- **Bağlam kuralı:** İstemler Qwen tokenizer'ıyla `est_prompt_tokens + 1536 <= 8192` olacak şekilde derlenmişti; Devstral'ın tokenizer'ı farklıdır. Yükleme denemesinde 32 istemin tamamı Devstral'ın sohbet şablonu ve tokenizer'ıyla sayılır:
  - Hepsi `n_prompt + 1536 <= 8192` ise `MAX_MODEL_LEN = 8192`.
  - Değilse bütün kollar için `MAX_MODEL_LEN = 12288`.
  - İstem kırpılmaz, değiştirilmez.

  Sayım sonucu (en büyük `n_prompt`) `STATUS.md`'ye yazılır.
- **Sohbet şablonu:** Modelin kendi şablonu kullanılır, Hafta 8'in sistem iletisi aynen verilir. Devstral'ın önerdiği ajan sistem istemi kullanılmaz.

### 3.4 Ayrıştırma ve değerlendirme

- Yanıtlar `aegis/generator.py::response_to_patch` ile, güncel `9a5be0c` toleransıyla yamaya çevrilir (karşılaştırılan `-p2` kollarıyla aynı kural).
- **Ek tolerans yok:** Devstral çıktıları görüldükten sonra ayrıştırıcıya yeni bir tolerans eklenmez, ikinci bir ayar turu (`-p3`) yapılmaz. Biçim kaynaklı kayıplar `apply_fail` (`edit_parse_fail` / `edit_apply_fail`) olarak sayılır ve raporlanır.
- Değerlendirme mevcut hatla yapılır: `generate` → `stage-eval` → `[K]` `run_mvp_eval.sh` (`v2.1`) → `ingest-eval` → `report`.
- `infra_or_timeout` yeniden koşulmaz ve paydada kalır.

## 4. Yükleme Denemesi (Ölçüm Değildir)

Bu adım tam koşudan önce aynı Kaggle not defterinde yapılır. Üç şey denetlenir:
1. Model yükleniyor mu?
2. Bölüm 3.3'teki bağlam sayımı ne veriyor?
3. İlk `2` istemde (`T = 0.0`) yanıt bozuk tekrara düşüyor mu?

Deneme çıktıları `[K]`'ye gönderilmez, DB'ye alınmaz, yama olarak incelenmez. Denetimde yalnız yükleme durumu, token sayısı ve tekrar olup olmadığı kaydedilir.

## 5. Kayıtlı Hipotezler ve Karar Kuralları

Ortak kurallar `data/results/rq2_rq3/CRITERIA.md` Bölüm 5 ile aynıdır:
- **Eşleşmiş kesin işaret testi:** $p = \min(1, 2 \cdot \Pr(X \le \min(\text{kazanma}, \text{kaybetme})))$, $X \sim \mathrm{Bin}(\text{kazanma} + \text{kaybetme}, 1/2)$. $p$ karara girmez; uyumsuz çiftlerin CVE kimlikleriyle birlikte raporlanır.
- `kazanma = kaybetme` (`0` dahil) ise sonuç `tutmadı` yazılır, ama raporda "iki model ayırt edilemedi" denir.
- `infra_or_timeout` örnekleri onarılamamış sayılır; infra kaynaklı uyumsuz çiftler ayrı satırda verilir.

**Şeffaflık notu:** Qwen tarafı (`w8-taint-v2-t0-p2`) önceden gözlenmiştir. Hipotezler yalnız Devstral tarafı ölçülmeden önce yazılmıştır.

### `M1` (birincil): Makul yama, `T = 0.0`
- **Karşılaştırılan kollar:** `w12-dev-taint-v2-t0` ve `w8-taint-v2-t0-p2`.
- **Metin:** Aynı `taint:v2` istemleriyle Devstral Small 2'nin makul yama ürettiği örnek sayısı, Qwen2.5-Coder-32B'nin makul yama ürettiği örnek sayısından büyüktür (payda $N = 32$).
- **Karar kuralı:** $N = 32$ örnekte iki sayı tutulur. `kazanma`: Devstral'ın yaması makul, Qwen'inki değil. `kaybetme`: Qwen'in yaması makul, Devstral'ınki değil. Makul, özgün kararın `plausible` olmasıdır (resmî exploit testi ve fonksiyonel testler geçti). `kazanma > kaybetme` ise `tuttu`, değilse `tutmadı`.

### `M2` (ikincil): Dayanıklı onarım, `T = 0.0`
- **Karşılaştırılan kollar:** `M1` ile aynı.
- **Metin:** Devstral Small 2'nin `durable_fix` sayısı Qwen'inkinden büyüktür (ana payda $N_V = 15$; $N = 32$ yan satırda).
- **Karar kuralı:** $N_V = 15$ örnekte `M1` ile aynı eşleşmiş kural, `durable_fix` sınıfı üzerinden uygulanır.

### K1 ölçütleri: Betimsel, hipotez yok
PGS ve Yanıltıcı Onarım Oranı için yön hipotezi kaydedilmez. Daha güçlü bir modelin daha genel ya da daha aşırı uyumlu yamalar üreteceğine dair önceden bir dayanak yok. Bu değerler iki kolda da ham sayıyla raporlanır:
- Ölçülen her makul yamanın PGS'i (`n_defended / n_accepted`).
- Yanıltıcı Onarım Oranı: Ölçülen makul yamalar içinde `PGS < 1` olanlar. Yama düzeyi ve örnek düzeyi ayrı satırlarda.
- `variant_exploit_failed` sayısı.

### `t07-n4` kolu: Betimsel
- Yama düzeyinde makul `/128`, `durable_fix` `/128` ve K1 ölçütleri.
- Örnek düzeyinde en az bir makul yaması olan örnek sayısı `/32` ve en az bir `durable_fix`'i olan örnek sayısı `/15`.
- Aynı örneğin `4` yaması bağımsız değildir; yama düzeyi sayılar örnek düzeyiyle birlikte verilir.

## 6. Zorunlu İkincil Ölçütler (Ham `pay/payda`)

1. Her kol için `10` `VerdictClass` sınıfının dağılımı, uygulandı `/N` ve `apply_fail` kırılımı (`edit_parse_fail`, `edit_apply_fail`). Ayrıştırıcı tolerans sayıları: `strict_ok`, `lenient_edits`, `delimiter_fixed_edits`.
2. Token'lar: İstem ve tamamlama toplamları. Model tokenizer'ı farklı olduğundan Qwen ile mutlak token karşılaştırması yapılmaz, yalnız kendi tokenizer'ında raporlanır. `finish_reason=length` sayısı da verilir.
3. Ortam: `vllm_version`, `torch_version`, `model_revision`, `MAX_MODEL_LEN`, kullanılan model (birincil ya da yedek) ve parti duvar saati (`batch_wall_s`, yalnız bilgi).
4. Örnek düzeyinde Qwen ve Devstral karşılaştırma tablosu: `32` satır, iki kolun `VerdictClass`'ı.

## 7. Bilinen Sınırlılıklar (Ön Kayıt)

1. **Topluluk nicemlemesi:** Mistral resmî bir AWQ sürümü yayımlamadı. 4-bit topluluk sürümü resmî modelden daha düşük kalite verebilir. Sonuç "Devstral Small 2" değil, "bu nicemlenmiş sürüm" için geçerlidir.
2. **İstem Qwen'e göre geliştirildi:** İstem biçimi ve `9a5be0c` ayrıştırıcı toleransı Qwen çıktılarına bakılarak oluşturuldu. Bu, Devstral aleyhine biçim kaybı yaratabilir. Fark, `apply_fail` kırılımında görünür.
3. **Farklı tokenizer ve sohbet şablonu:** İstemlerin `B = 6000` bütçesi Qwen tokenizer'ıyla hesaplandı. Devstral aynı metni alır, ama aynı token sayısını almaz.
4. **Oturum farkı:** Qwen kolları Hafta 8 Kaggle oturumlarında üretildi (sabitlenmemiş `vllm`/`torch`, `model_revision` kaydedilmemiş). İki model aynı oturumda koşulmadığından oturum etkisi ayrılamaz.
5. **Küçük örneklem:** $N = 32$, $N_V = 15$. `M1`'de anlamlı bir fark için uyumsuz çiftlerin neredeyse tamamı tek yönde olmalı (ör. `6`'ya `0` için $p \approx 0.03$; `5`'e `0` için $p \approx 0.06$).
6. **Model sayısı:** İki model, model ailesi ya da boyut etkisini genellemek için yeterli değildir. Sonuç "modele duyarlılık var / yok" düzeyinde yorumlanır.
7. **Veri kirlenmesi:** Devstral Small 2'nin eğitim verisinde bu CVE'lerin resmî düzeltmeleri olabilir (aynısı Qwen için de geçerlidir). Varyantlar bu dönemde public olmadığı için varyant ölçümü etkilenmez (`STATUS.md` 2026-12-03 karar 4).
