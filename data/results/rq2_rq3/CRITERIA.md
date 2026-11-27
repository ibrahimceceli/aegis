# Hafta 10 (Ablasyon — RQ2 ve RQ3): Tasarım Sözleşmesi ve Ön Kayıt Ölçütleri

## 1. Bağlayıcılık ve Dondurma Notu (Kural 2 ve Kural 6)

Bu belge, Hafta 10 kapsamındaki RQ3 bütçe tahsisi ablasyonu (K2) ve RQ2 doğruluk–maliyet (Pareto) ile salt-okunur keşif ajanı (`A1`) değerlendirmesi (`docs/AEGIS_Proje_Plani.md` Bölüm 6.3.2, 6.5, 8, 9 ve 11; `STATUS.md` 2026-11-27 Hafta 10 tasarım kararları) için kod hazırlığı ve ölçümden önce dondurulmuştur.

- **Değişmezlik (Kural 2):** Kayıtlı hipotez metinleri (`A1_loc`, `A2_taint`, `A3_pareto`) ve deterministik karar kuralları ölçümden sonra değiştirilmez; tutmayan hipotez olduğu gibi raporlanır, düzeltilmez.
- **Ayrı `scripts/` SHA-256 doğrulayıcı kuralı:** Koşu ve analiz öncesinde bu dosyanın SHA-256 özeti ile Bölüm 2'deki sabit girdi ve devralınan rapor özetleri ayrı bir `scripts/` doğrulayıcısı tarafından denetlenir; uyuşmazlıkta koşu durur. Üretim, ajan ve analiz modülleri (`aegis/` ve `kaggle/`) `data/variants/` altındaki hiçbir dosyayı açmaz (`manifest.json` ham bayt özetlemesi yalnız ayrı `scripts/` doğrulayıcısında ve `aegis/pipeline.py` Adım 5/rapor aşamalarında gerçekleşir).
- **Sızdırmazlık (Kural 1 ve Kural 3):** Yeni `w10-loc-naive-t0` (ve isteğe bağlı `w10-taint-naive-t0`) istem derlemesi ile `w10-agent-a1-t0` salt-okunur keşif ajanı üretim sırasında varyant dosyalarını, `payload_expr` alanlarını, `is_test == "1"` test dosyalarını, `patches/` (`fixed/`) dizinini, `data/aegis.db`'yi ve konteyner günlüklerini (`eval.log`, `run.log`, `run_log_tail`) kesinlikle okumaz.
- **Raporlama kuralı (Kural 6):** Tüm oranlar `pay/payda` ham kesri veya ham tam sayı olarak raporlanır; küçük paydada yüzde veya önyükleme kullanılmaz. Bu belgenin tamamında sıfır yüzde işareti bulunur.

---

## 2. Örnek Kümesi, Devralınan Koşular ve Sabit Girdi SHA-256 Soykütüğü

- **Örnek kümesi (`data/scan/usable32.txt`):** $N = 32$ ölçülebilir örnek.
  - **Kabul edilmiş varyantı bulunan alt küme ($N_V = 15$):** `data/variants/accepted/manifest.json` içinde kabul edilmiş varyant paketi bulunan `15` örnek (`variant_set = 13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6`). `aegis/pipeline.py::classify_verdict` sözleşmesi gereği `durable_fix` kararı yalnızca bu $N_V = 15$ kümesinde oluşabilir.
  - **Kabul edilmiş varyantı bulunmayan alt küme ($N_0 = 17$):** `17` örnekte kabul edilmiş varyant yoktur; bu kümede en üst başarılı terminal durum `plausible_unmeasured`'dır.
  - **$N_0 = 17$ zorunlu Semgrep kapısı:** `aegis/pipeline.py::classify_verdict` API'si değişmeden korunur; ancak Hafta 10 birleşik RQ2+RQ3 değerlendirmesinde ve analiz betiğinde `N_0 = 17` kümesindeki `plausible` adaylar dahil `oracle_version = v2.1` altındaki **her** `plausible` üretim için Adım 6 (`static`) kaydının varlığı (`static_decision is not None`, yani `clean`, `new_critical` veya `infra_error`) zorunludur. `static_decision is None` eksikliği sessiz `plausible_unmeasured` kabul edilmez, `PipelineError` ile durdurulur. (Tarihsel `baseline-direct-v2-t0` Ekim `v2` kaydındaki `CVE-2024-6844` sınırı Bölüm 4'te ayrıca tanımlanır.)
- **Devralınan koşular (yeniden koşulmaz; tümü `Qwen/Qwen2.5-Coder-32B-Instruct-AWQ`, `T = 0.0, top_p = 1.0, n = 1, seed = 0, B = 6000, oracle_version = v2.1`, güncel `9a5be0c` ayrıştırıcı toleransı altında):**
  - **`w8-taint-v2-t0-p2`:** `32/32` üretim, `29/32` `applied`, `1/32` `plausible` (`CVE-2021-32839`, `PGS = 1.0`, `2/2` varyant savunuldu, Semgrep `clean`), `1/15` `durable_fix` ($N_V$), `1/32` `durable_fix` ($N$), `0/17` `plausible_unmeasured`, `0/32` `infra_or_timeout`, `3/32` `apply_fail`, `11/32` `functional_regression`, `17/32` `official_exploit_failed`, `179903` istem + `12761` tamamlama = `192664` toplam token, `1/32` `finish_reason=length`.
  - **`w8-taint-topk-t0-p2`:** `32/32` üretim, `27/32` `applied`, `0/32` `plausible`, `0/15` `durable_fix` ($N_V$), `0/32` `durable_fix` ($N$), `0/17` `plausible_unmeasured`, `1/32` `infra_or_timeout` (`CVE-2021-32839`, kurulumu bozan sözdizimi hatası `infra_error`), `4/32` `apply_fail`, `8/32` `functional_regression`, `19/32` `official_exploit_failed`, `176692` istem + `12130` tamamlama = `188822` toplam token, `1/32` `finish_reason=length`.
  - **`w8-loc-v2-t0-p2`:** `32/32` üretim, `28/32` `applied`, `0/32` `plausible`, `0/15` `durable_fix` ($N_V$), `0/32` `durable_fix` ($N$), `0/17` `plausible_unmeasured`, `1/32` `infra_or_timeout` (`CVE-2024-49768`, `fail_timeout`), `3/32` `apply_fail`, `11/32` `functional_regression`, `17/32` `official_exploit_failed`, `179158` istem + `9358` tamamlama = `188516` toplam token, `0/32` `finish_reason=length`.
  - **`w9-k3-typed` (`K = 3` birleşik yörünge: ortak Tur 1 `w8-taint-v2-t0-p2` + `w9-k3-typed-t0-r2` + `w9-k3-typed-t0-r3`, `data/results/rq4/trajectory_typed.{tsv,json}`):** toplam `94` çağrı (`32 + 31 + 31`), `1/15` `durable_fix` ($N_V$), `1/32` `durable_fix` ($N$, `CVE-2021-32839` Tur 1), `0/17` `plausible_unmeasured`, `0/32` `infra_or_timeout`, `560323` istem (`179903 + 189548 + 190872`) + `30262` tamamlama (`12761 + 7987 + 9514`) = `590585` toplam token, `2/94` `finish_reason=length` (`1/32 + 0/31 + 1/31`).
  - **Tarihsel referans (`baseline-direct-v2-t0`, `oracle_version = v2`, mükemmel lokalizasyon, yeniden koşulmaz):** `usable32` alt kümesinde her örnek için en güncel `v2` özgün kararıyla `32/32` üretim (`3 + 1 + 1 + 11 + 16 = 32`): `3/32` `plausible` (`2/15` `durable_fix`: `CVE-2024-53861` `4/4` savunuldu + `clean`, `CVE-2025-27516` `1/1` savunuldu + `clean`; `1/17` `plausible` `static` ölçülmemiş: `CVE-2024-6844`), `1/32` `fail_timeout` (`CVE-2024-49768`), `1/32` `edit_apply_fail` (`CVE-2025-59940`; `CVE-2024-49768` ve `CVE-2025-24359`'un daha eski `edit_apply_fail` `eval_id=5,8` satırları sırasıyla `fail_timeout` ve `fail_exploit` ile güncellenmiştir), `11/32` `fail_both` (`CVE-2025-58438` dahil), `16/32` `fail_exploit`, `112990` istem + `7562` tamamlama = `120552` toplam token.
- **Sabit girdi SHA-256 özetleri (tam 64 hane, diskten doğrulanmış):**
  - `data/scan/usable32.txt`: `2e96fa6afd105bacdcbfbc64533e94239fc02d2831ae70f711a5b3a50109a56f`
  - `data/src/manifest.tsv`: `38edecda4a4a9d0c418cfa9797118426a0b4d25bc8e0e6e978c48a4562f19757`
  - `data/graphs/summary.tsv`: `c369dece9b7f6dfef615c72da7150fddbd620f832234f0ba54742f3b35ce05f4`
  - `data/variants/accepted/manifest.json`: `63d948cd859a12ae43677aca36f5096fa048f03246f6039e82b66bb16113cc30` (`variant_set = 13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6`)
  - `data/tokenizer/tokenizer.json`: `c0382117ea329cdf097041132f6d735924b697924d6f6fc3945713e96ce87539`
  - `data/results/evidence_baselines/selections.tsv`: `66f2b99f95456163742360393819ba7622f90dd12f05a2e905f4e1a8a281e1df`
  - `data/results/evidence_baselines/summary.tsv`: `33478d52b7994de3a4601e60ee130838c1c05412366e56052fea495fa46d5965`
  - `data/results/evidence_ip/summary.tsv`: `e1b637a37425d73b08632c68ec9246740cc06ee508d2c3e7b65874fa5ac98d82`
  - `data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl`: `0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8`
  - `data/prompts/aegis_evidence_v1_taint_topk_b6000.jsonl`: `f887889317fd466733861aee024935ad36e6733f8489ae5285c9502fdb5fe69a`
  - `data/prompts/aegis_evidence_v1_loc_v2_b6000.jsonl`: `3c097ee55b2ceb3cb30e3b89b5330f3a519d6cf3da7964b4aee79c0a5c554aac`
  - `data/results/mvp/w8-taint-v2-t0-p2/report/patches.tsv`: `7c90c0cf949c8490373f127cf70442dbc1cfb6f442f156b93a0910f8da8b6c49`
  - `data/results/mvp/w8-taint-v2-t0-p2/report/summary.tsv`: `9f4d544656b0e42beaf49a688ca9d9221570d8054a1c76a4d37fb74fe28aea84`
  - `data/results/mvp/w8-taint-v2-t0-p2/report/meta.tsv`: `8a29ca9d17e7436288a83223309a88a7e8e6d4a591d389fb4d5d753bee20f153`
  - `data/results/mvp/w8-taint-v2-t0-p2/out/meta.tsv`: `e14fb97148d15090203207a4537938de5676be024828af0ae062350ad5393b64`
  - `data/results/mvp/w8-taint-topk-t0-p2/report/patches.tsv`: `2c3714208add2329594ffda37dbf61e8ff5199a55e08bfda30970d9d0ddb9327`
  - `data/results/mvp/w8-taint-topk-t0-p2/report/summary.tsv`: `a9a2a0b8adc478cf04fdcecd929546835340713d90699c47096b1b0a76e38908`
  - `data/results/mvp/w8-taint-topk-t0-p2/report/meta.tsv`: `e992da9a9878b98cff9d8b94de8ba8b2c583627242b3e1de7d0ff6be251a8b13`
  - `data/results/mvp/w8-taint-topk-t0-p2/out/meta.tsv`: `2a6c4a78f5bbaa28a8ad1e3a0f336a92ab4f51ad37322b41685ba5ddbb9e668f`
  - `data/results/mvp/w8-loc-v2-t0-p2/report/patches.tsv`: `71d256f813e3d9e74308b6f8203e5f9800925f2af707f6be225a687d792f5aef`
  - `data/results/mvp/w8-loc-v2-t0-p2/report/summary.tsv`: `41150e9b1d7fc2f0ea66f87c7982c1e79f6d33fab54413bdfec269f40bb1942f`
  - `data/results/mvp/w8-loc-v2-t0-p2/report/meta.tsv`: `7ed7b30b4289ceff5c03494c93f3bea0381880ef9c8bc9b7c251c51dbd20b27f`
  - `data/results/mvp/w8-loc-v2-t0-p2/out/meta.tsv`: `b1f9119e4013a8e59b56c855b6887cb724c48a4b319b0f39add360ce8636a878`
  - `data/results/mvp/w9-k3-typed-t0-r2/report/patches.tsv`: `830f2917f00111b2708850e5b0438ffebab282a569f17cafb4308e5bcccf8c08`
  - `data/results/mvp/w9-k3-typed-t0-r2/report/summary.tsv`: `5bc680a0f8aa86a56c0f50feee2ded8515a5eba293e374c1ea39a780d08370f9`
  - `data/results/mvp/w9-k3-typed-t0-r2/report/meta.tsv`: `2c6c95e409fbd20b7d6d17a06fbd095adcaca0a66200f91277cf03282e2a7d4e`
  - `data/results/mvp/w9-k3-typed-t0-r2/out/meta.tsv`: `5af03f06c3a4b9fd12979cfc468e2fabd53a7b6dd9799c296cba519ac10cb5bc`
  - `data/results/mvp/w9-k3-typed-t0-r3/report/patches.tsv`: `3220f35efa2112d92088fabd0ff57b44ee63c8c3ee07c03d444ac30639d8df57`
  - `data/results/mvp/w9-k3-typed-t0-r3/report/summary.tsv`: `8fc61d26230b16fed93ed1386072b4b759303767cca975686a2a838b446552d7`
  - `data/results/mvp/w9-k3-typed-t0-r3/report/meta.tsv`: `fc046def6b8d85c3a6a70c2d658e3376c6f1a53643cdaf1384b4dbd2c2a68d36`
  - `data/results/mvp/w9-k3-typed-t0-r3/out/meta.tsv`: `81391f5ed9fe51a2461beee6214eb1e143875a93d530dfd049bfea54894ccd8e`
  - `data/results/rq4/trajectory_typed.tsv`: `3b4a904d9df9006fbb64a519817171600551647331fa3667f0b11a89cca825c8`
  - `data/results/rq4/trajectory_typed.json`: `a7c2ce1a6a7234828e1bfcce563e701643e0bdd75d82b696639268acd844d20c`
  - `dataset/functional_exclusions/CVE-2025-58438.txt` (`v2.1` fonksiyonel hariç tutma; yol vul4py deposunun köküne göredir, dosya `patches/vul4py_oracle_v2.patch` içinden uygulanır; LF satır sonlu içeriğin özeti `aegis/pipeline.py::CVE_58438_EXCLUSION_SHA256` ile aynıdır): `da73b65bb035ecbd8f57f39cf12723f718d854e5a22e924cb64040f141e95134`

---

## 3. RQ3 — Bütçe Tahsisi Ablasyonu (K2)

RQ3 iki tamamlayıcı katmanda değerlendirilir: (i) Hafta 7 çevrimdışı açgözlü–tamsayı programlama (IP) eniyilik boşluğu (`evidence_ip`) ve (ii) aynı model ve bütçede uçtan uca LLM onarım ablasyonu.

### 3.1 Çevrimdışı Açgözlü–IP Eniyilik Boşluğu (`data/results/evidence_ip/summary.tsv`, Hafta 7)

Hafta 7 İş 4'te aday küme boyutu `|U| <= 200` olan `14` küçük örnekte (`N_small = 14`, `evidence_ip/meta.tsv`), PuLP/CBC tamsayı programlama çözücüsüyle açgözlü algoritmanın (`final` ve `cb`) aynı facility-location amacı üzerindeki eniyilik boşluğu ölçülmüştür (yeniden koşulmaz):
- **`B = 6000` (ana bütçe, `taint` ve `loc` kollarının ikisinde de):**
  - `status=optimal`: `14/14` (`status=time_limit = 0/14`, `status=no_solution = 0/14`).
  - Tam optimuma ulaşan (`final_at_opt` ve `cb_at_opt`): `6/14` (`taint`), `6/14` (`loc`); sıfır olmayan iki örnek dahil (`trivial = 2/14`).
  - Göreli eniyilik boşluğu `<= 0.01` (`final_gap_le_1pct` ve `cb_gap_le_1pct`): `14/14` (`taint` ve `loc`); `<= 0.05` (`final_gap_le_5pct`): `14/14`.
  - Çevrimdışı `evidence_eval/summary.tsv` boşluk dağılımı (`B = 6000`): `taint` kolunda ortanca göreli boşluk `0.000274`, en büyük `0.003228`; `loc` kolunda ortanca `0.000625`, en büyük `0.002948` (tüm `{2000, 4000, 6000}` bütçelerinde `84/84` optimal, `algo=final` için en büyük göreli boşluk `0.008966`).
- **Bağlam kapsama referansı (Hafta 7 çevrimdışı düzeltme satırı kapsaması, `B = 6000`, `362` satır):** `taint:v2 = 149/362`, `taint:topk = 227/362`, `taint:naive = 47/362`, `loc:v2 = 324/362`, `loc:naive = 357/362`. Bu sonuçlar yalnız bağlam kapsamasıdır; uçtan uca onarım başarısı Bölüm 3.2'de ölçülür.

### 3.2 Uçtan Uca LLM Kolları ve Sabit Üretim Parametreleri

Tüm RQ3 uçtan uca kolları aynı model (`Qwen/Qwen2.5-Coder-32B-Instruct-AWQ`), aynı örnekleme (`T = 0.0, n = 1, seed = 0, top_p = 1.0`), aynı token bütçesi (`B = 6000`, `CONTEXT_LEN = 8192`, `MAX_NEW_TOKENS = 1536`, `TEMPLATE_OVERHEAD = 40`, istem tavanı `<= 6656` token), aynı güncel ayrıştırıcı toleransı (`9a5be0c`) ve aynı `oracle_version = v2.1` altında değerlendirilir:
- **Devralınan kollar (yeniden koşulmaz):**
  - `w8-taint-v2-t0-p2` (`taint_v2`, `taint:v2:6000:90`),
  - `w8-taint-topk-t0-p2` (`taint_topk`, `taint:topk:6000`),
  - `w8-loc-v2-t0-p2` (`loc_v2`, `loc:v2:6000:90`),
  - `w9-k3-typed` (K2 + K3 birleşik sistem referansı; `K = 3`).
- **Yeni Hafta 10 kolları (`vllm==0.34.0`, `torch_version` ve `model_revision` her kayda yazılır):**
  - **`w10-loc-naive-t0` (ana `naive` kolu):** `loc:naive:6000` (`data/results/evidence_baselines/selections.tsv`, `arm=loc, baseline=naive, budget=6000`). `loc_v2` ile aynı lokalizasyon tohum kümesini kullandığından, bütçe eniyilemeli `v2` seçimi ile ilk taşmada duran sıralı `naive` kesme arasındaki farkı saf biçimde yalıtır. Bu kolda `1/32` örnek (`CVE-2023-30608`) `empty=none_fit` üretir (ilk tohum düğümü `6000` token bütçesini tek başına aştığından `0` düğüm seçilir).
  - **`w10-taint-naive-t0` (isteğe bağlı ek kol, aynı `T = 0.0` Kaggle oturumunda koşulur):** `taint:naive:6000` (`arm=taint, baseline=naive, budget=6000`). Bu kolda `17/32` örnek `empty=no_seed` üretir (`15/32` dolu istem; `17` boş örneğin listesi: `CVE-2018-7753`, `CVE-2022-3102`, `CVE-2023-47163`, `CVE-2024-42353`, `CVE-2024-4340`, `CVE-2024-49768`, `CVE-2024-52303`, `CVE-2024-53861`, `CVE-2024-55655`, `CVE-2024-6844`, `CVE-2024-6866`, `CVE-2025-43859`, `CVE-2025-48994`, `CVE-2025-59420`, `CVE-2025-59940`, `CVE-2025-61920`, `GHSA-4r9r-ch6f-vxmx`).

### 3.3 Boş Bağlam (`empty`) Örnekleri İçin Tek Anlamlı, Sızdırmasız Kural

`evidence_baselines/selections.tsv` içinde `0` düğüm üreten `empty` örnekleri (`loc_naive` kolunda `1/32` `CVE-2023-30608` `empty=none_fit`; `taint_naive` kolunda `17/32` `empty=no_seed`) aşağıdaki tek sabit kuralla işlenir:
1. **İstem derleme kuralı (geri dönüşsüz ve sızdırmasız):** `scripts/build_evidence_prompts.py` altında `naive` seçici `selections.tsv` çıktısını olduğu gibi alır; `empty` örnekler için `loc`, `topk`, `whole_file`, `data/src/` veya `fixed/` üzerinden **hiçbir yedek/geri dönüş bağlamı eklenmez**. Bu örnekler JSONL'ye `context_strategy = "empty"`, `context = []` ve yalnızca `Vulnerability`, `Weakness type` (CWE) ve `Description` (advisory özeti) üst bilgisiyle (`aegis/evidence_prompt.py::compile_prompt` `fixed_user`) yazılır.
2. **Payda koruma ve uçtan uca yürütme kuralı:** Boş bağlamlı örnekler $N = 32$ (ve `CVE-2023-30608` gibi varyantlı kümede yer alıyorsa $N_V = 15$) paydasından **asla çıkarılmaz**. Tüm `32/32` istem standart `[Kaggle]` üretimine ve `aegis/pipeline.py` (`generate` → `stage-eval` → `[K]` `v2.1` → `ingest-eval` → `report`) hattına sokulur; böylece her kolda çağrı sayısı `32/32` ve istem/tamamlama token muhasebesi tam kalır. `SYSTEM_PROMPT` kaynak göstermediği için `response_to_patch` altında ayrıştırılamayan veya eşleşmeyen çıktılar `apply_fail` (`edit_parse_fail` / `edit_apply_fail`) olarak sayılır; ola ki model kendi ağırlıklarından `is_test == "0"` kaynak ağaçta geçerli bir yama üretirse standart `[K]` `v2.1` değerlendirmesinden geçer ve raporda "boş bağlamdan (`empty`) üredi" satırıyla açıkça işaretlenir. Her kolda `n_empty` (`1/32`, `17/32`) zorunlu ikincil ölçüt olarak raporlanır.

---

## 4. RQ2 — Doğruluk–Maliyet (Pareto) ve Salt-Okunur Keşif Ajanı (`A1`)

### 4.1 Model, Ortam ve Deney Adlandırması (`w10-agent-a1-t0`)

- **Deney adı:** `w10-agent-a1-t0`.
- **Model ve örnekleme:** Devralınan ve yeni RQ3 kollarıyla birebir aynı açık ağırlıklı model `Qwen/Qwen2.5-Coder-32B-Instruct-AWQ`, `temperature = 0.0`, `top_p = 1.0`, `n = 1`, `seed = 0`, `CONTEXT_LEN = 8192`, `MAX_NEW_TOKENS = 1536` (`est_prompt_tokens <= 6656`).
- **Oturum ve sürüm kaydı:** Kaggle `2 × NVIDIA T4` üzerinde tek oturumda (`vllm==0.34.0`) üretilir; `vllm_version`, `torch_version` ve HuggingFace önbellek `model_revision` alanları her örnek yörünge kaydına yazılır. Tercihen `w10-loc-naive-t0` (ve `w10-taint-naive-t0`) ile aynı Kaggle oturumunda koşulur; ayrı oturum gerekiyorsa `vllm_version`, `torch_version` ve `model_revision` eşitliği denetlenir ve oturum farkı sınırlama olarak yazılır.

### 4.2 İzin Verilen Salt-Okunur Araçlar ve Sızdırmazlık İzin Listesi

`A1` ajanı başlangıçta yalnızca ilgili örneğin `vuln_id`, `cwes`, `data/advisories/<vid>.json` özeti (`CVE-2022-3102` için `(not available)`) ve araç çağırma/yanıt biçimi yönergesini alır. Ajanın tek erişimi `data/src/manifest.tsv` içindeki `is_test == "0"` izin listesiyle kısıtlı ve disk SHA-256'sı doğrulanmış salt-okunur üç araçla sınırlıdır (`1099` test-dışı dosya; yol traversal, mutlak yol ve sembolik bağlar reddedilir):
1. `list_files(prefix: str = "")`: Yalnız `is_test == "0"` izin listesindeki göreli POSIX dosya yollarını deterministik alfabetik sırada döner (`prefix` verilirse önek süzgeci uygular).
2. `search_code(query: str, path_prefix: str = "")`: Yalnız `is_test == "0"` izin listesindeki UTF-8/çözülmüş kaynak dosyalarda belirlenimci alt-dize araması yapar (büyük-küçük harf duyarlı veya sabit bayraklı, regex taşması olmayan düz/sabit arama); eşleşmeleri `(path, line_no, line_text)` olarak dosya ve satır sırasıyla döner.
3. `read_file(path: str, start_line: int, end_line: int)`: `path`, `is_test == "0"` izin listesinde değilse açık bir `"ERROR: forbidden or unknown path"` mesajı döner (dosya varlığı veya test yolu sızdırılmaz); geçerliyse `1`-tabanlı satır aralığını satır numaralarıyla (`<line_no>: <text>`) döner.

- **Kesin yasaklar (Kural 1 ve Kural 3, AST + birim testleriyle denetlenir):** `is_test == "1"` test dosyaları (`823` satır), `data/variants/`, `payload_expr`, `patches/` (`fixed/`), `data/aegis.db`, `eval.log`/`run.log` ve her türlü canlı test çalıştırma / kabuk / dosya yazma aracı `A1` ajanına kesinlikle kapalıdır.

### 4.3 Adım Üst Sınırı, Araç Çıktı Kırpması ve Bağlam Penceresi Yönetimi

- **Adım bütçesi (`max_steps = 8`):**
  - Adımlar `t = 1..7` keşif + erken onarım adımlarıdır: Model her adımda ya **tek bir** yapılandırılmış araç çağrısı (`list_files`, `search_code` veya `read_file`) ya da doğrudan final `SEARCH/REPLACE` yaması üretir. Geçerli bir araç çağrısı yoksa ve `SEARCH/REPLACE` bloğu algılanırsa (veya `t = 8` ise) döngü sonlanır.
  - **Zorunlu son adım (`t = 8`):** İlk `7` adımda yama üretilmemişse `8.` (son) adımda araç çağrısı kapatılır ve sisteme kesin *"Artık ek araç çağrısı yapılamaz; şimdiye kadar incelediğin dosyalara dayanarak yalnızca SEARCH/REPLACE yama blokları üret."* yönergesi eklenerek final yama üretimi istenir. Dolayısıyla örnek başına en çok `7` araç çağrısı ve en çok `8` model çağrısı yapılır.
  - **Örnek başına kaydedilen sayaçlar:** `n_agent_steps` (`1..8`), `n_tool_calls` (`0..7`), araç türü sayımları (`n_list_files`, `n_search_code`, `n_read_file`), `n_invalid_tool_calls`, `n_forbidden_path_attempts`, adım bazlı `prompt_tokens`, `completion_tokens`, `finish_reason`, `context_compacted` sayısı ve final ham yanıt.
- **Araç çıktı kırpma sınırları (deterministik):**
  - `list_files`: En çok `200` dosya yolu (taşarsa ilk `200` yol + `[truncated: N more files]`).
  - `search_code`: En çok `30` eşleşme satırı, satır başına en çok `200` karakter (taşarsa `[truncated]`).
  - `read_file`: Çağrı başına en çok `120` satır ve çağrı başına toplam en çok `1800` karakter (`end_line > start_line + 119` ise `start_line..start_line+119` aralığı verilir; satır veya karakter tavanı aşılırsa sonuna `[truncated: requested lines ...]` eklenir).
- **Bağlam penceresi yönetimi (`CONTEXT_LEN = 8192`, `MAX_NEW_TOKENS = 1536`, istem tavanı `<= 6656` token):**
  - Her model çağrısından önce tam mesaj listesi `data/tokenizer/tokenizer.json` + `apply_chat_template` ile ölçülür (`n_prompt + 1536 <= 8192`).
  - Yeni araç sonucu eklendiğinde `n_prompt > 6656` olacaksa, `system` mesajı, başlangıç zafiyet sorgusu (CWE + advisory özeti) ve en son `(assistant_tool_call, tool_result)` çifti korunarak en eski ara keşif mesajlarından itibaren deterministik kısaltma/çıkarma uygulanır (`[history compacted: step k tool output omitted]`, `context_compacted += 1`).
  - Kısaltmaya rağmen son araç sonucu veya `t = 8` istemi `6656` sınırını aşıyorsa, son araç sonucu da satır sınırında `[truncated]` ile `6656` sınırına sığdırılır (veya sığmayan keşif durdurulup final yama adımına geçilir); hiçbir çağrı `8192` bağlam sınırını aşmaz ve her çağrının gerçek `prompt_tokens` değeri kayda geçer.

### 4.4 `[K]` `v2.1` Değerlendirmesi ve `baseline-direct-v2-t0` Sınırı

- **`[K]` `v2.1` değerlendirmesi:** `A1` ajanının final yanıtı `aegis/generator.py::response_to_patch` (güncel `9a5be0c` ayrıştırıcı toleransı ve `is_test == "0"` izin listesiyle) üzerinden `patch.diff`'e dönüştürülür; mevcut `aegis/pipeline.py` (`generate` → `stage-eval` → `scripts/run_mvp_eval.sh` `oracle_version = v2.1`, `CVE-2025-58438.txt` SHA-256 `da73b65b…` → `ingest-eval` → `report`) ile değerlendirilir.
- **`baseline-direct-v2-t0` (`oracle_version = v2`, mükemmel lokalizasyon) sınırı ve raporlama kuralı:**
  - `baseline-direct-v2-t0`, iki yapısal açıdan `w8-*` / `w9-*` / `w10-*` (`v2.1`) kollarından ayrılır:
    1. **Mükemmel lokalizasyon:** Model, resmî düzeltme commit'inin değiştirdiği satırları içeren kod parçalarını doğrudan alır (`aegis/prompting.py`); gerçek bir keşif/lokalizasyon maliyeti ödemez.
    2. **`v2` vs `v2.1` (`CVE-2025-58438`) farkı:** `baseline-direct-v2-t0` Ekim `oracle_version = v2` altında değerlendirilmiştir; `v2.1`'deki `CVE-2025-58438` (`3` ağ-bağımlı fonksiyonel test hariç tutması) burada uygulanmamıştır ve `CVE-2025-58438` bu koşuda `fail_both` almıştır. Ayrıca `N_0` içindeki tek makul adayı `CVE-2024-6844` için Week 4 `v2` kaydında `static` (Semgrep) değerlendirmesi yapılmamıştır (`static_decision = None`). Diğer `31/32` örnekte `v2` ve `v2.1` aynıdır.
  - **Raporlama kuralı:** `baseline-direct-v2-t0` Pareto tablosunda yalnızca **"tarihsel referans (mükemmel lokalizasyon, `v2`)"** etiketiyle ayrı bir referans satırı olarak yer alır (`usable32` içinde `2/15` `durable_fix`, `3/32` `plausible`, `112990 + 7562 = 120552` toplam token, `32` çağrı). `v2` kayıtları yeniden etiketlenmez veya yeniden koşulmaz (`relabel_oracle_versions.py` / `supersede_oracle_rows.py` çalıştırılmaz) ve `baseline-direct-v2-t0` ile `v2.1` kolları arasında `CVE-2025-58438` üzerinden doğrudan hipotez testi yapılmaz.

---

## 5. Kayıtlı Hipotezler ve Deterministik Karar Kuralları

Tüm hipotez testlerinde ortak deterministik kurallar geçerlidir:
- **Ana ve ek payda:** Dayanıklı onarım (`durable_fix`) karşılaştırmalarının ana karar paydası kabul edilmiş varyantlı $N_V = 15$ örnektir; aynı pay değerleri $N = 32$ toplam örnek paydasıyla da yan satırda zorunlu olarak raporlanır.
- **Eşleşmiş kesin işaret testi:** Her iki kolda $N_V = 15$ örnek üzerinde `kazanma` (`A` `durable_fix` ∧ `B` değil) ve `kaybetme` (`B` `durable_fix` ∧ `A` değil) sayılır ($C_A - C_B = \text{kazanma} - \text{kaybetme}$). İki yönlü kesin işaret testi olasılığı $n = \text{kazanma} + \text{kaybetme}$, $X \sim \mathrm{Bin}(n, 1/2)$ olmak üzere $p = \min(1, 2 \cdot \Pr(X \le \min(\text{kazanma}, \text{kaybetme})))$ ($n = 0$ ise $p = 1$) ile hesaplanır ve uyumsuz çiftlerin CVE kimlikleriyle birlikte raporlanır; `H5–H7` ve `R1` ile aynı biçimde $p$ değeri deterministik `tuttu`/`tutmadı` kararına girmez.
- **`kazanma = kaybetme` raporlama dili:** $\text{kazanma} = \text{kaybetme}$ (`0` dahil) durumunda karar kuralı gereği sonuç **`tutmadı`** yazılır, ancak raporda "hipotez çürütüldü" değil **"iki kol ayırt edilemedi"** ifadesi kullanılır.
- **`infra_or_timeout` muhasebesi:** `infra_or_timeout` sınıfına düşen örnekler yeniden koşulmaz ve paydadan çıkarılmaz (onarılamamış sayılır). Bir kolda `infra_or_timeout`, öteki kolda `durable_fix` olan çiftler `kazanma`/`kaybetme` içinde sayılır ve ayrıca `infra kaynaklı uyumsuz çift` satırında CVE kimlikleriyle raporlanır.

### `A1_loc` — RQ3 Lokalizasyon Sabitken Bütçe Eniyilemesi vs Naif Kesme
- **Karşılaştırılan kollar:** `loc_v2` (`w8-loc-v2-t0-p2`) vs `loc_naive` (`w10-loc-naive-t0`).
- **Metin:** `B = 6000` bütçesi, aynı `loc` tohumları ve `T = 0.0, n = 1, seed = 0, oracle_version = v2.1` altında `loc_v2` kolunun dayanıklı onarım sayısı $C_{\text{loc\_v2}}$, `loc_naive` kolunun dayanıklı onarım sayısı $C_{\text{loc\_naive}}$'den büyüktür (ana karar paydası $N_V = 15$; yan satır $N = 32$).
- **Karar kuralı:** Eşleşmiş $N_V = 15$ örnekte `kazanma` (`loc_v2` `durable_fix` ∧ `loc_naive` değil) ve `kaybetme` (`loc_naive` `durable_fix` ∧ `loc_v2` değil) sayılır.
  - $\text{kazanma} > \text{kaybetme}$ ($C_{\text{loc\_v2}} > C_{\text{loc\_naive}}$) ise **`tuttu`**,
  - aksi halde ($\text{kazanma} \le \text{kaybetme}$) **`tutmadı`** ($\text{kazanma} = \text{kaybetme}$ ise "iki kol ayırt edilemedi").

### `A2_taint` — RQ3 Taint Kolunda Bütçe Eniyilemesi vs Seçici Tabanları
- **Karşılaştırılan kollar:** `taint_v2` (`w8-taint-v2-t0-p2`) vs `taint_topk` (`w8-taint-topk-t0-p2`, **birincil karşılaştırma**); isteğe bağlı `w10-taint-naive-t0` (`taint_naive`) koşulursa `taint_v2` vs `taint_naive` **ikincil alt satır (`A2_taint_naive`)** olarak aynı eşleşmiş kuralla raporlanır (ana `A2_taint` kararını değiştirmez).
- **Metin:** `B = 6000` bütçesi ve `T = 0.0, n = 1, seed = 0, oracle_version = v2.1` altında `taint_v2` kolunun dayanıklı onarım sayısı $C_{\text{taint\_v2}}$, `taint_topk` kolunun dayanıklı onarım sayısı $C_{\text{taint\_topk}}$'dan büyüktür (ana karar paydası $N_V = 15$; yan satır $N = 32$).
- **Karar kuralı:** Eşleşmiş $N_V = 15$ örnekte `kazanma` (`taint_v2` `durable_fix` ∧ `taint_topk` değil) ve `kaybetme` (`taint_topk` `durable_fix` ∧ `taint_v2` değil) sayılır.
  - $\text{kazanma} > \text{kaybetme}$ ($C_{\text{taint\_v2}} > C_{\text{taint\_topk}}$) ise **`tuttu`**,
  - aksi halde ($\text{kazanma} \le \text{kaybetme}$) **`tutmadı`** ($\text{kazanma} = \text{kaybetme}$ ise "iki kol ayırt edilemedi").
- **Şeffaflık notu:** `w8-taint-v2-t0-p2` ve `w8-taint-topk-t0-p2` Hafta 8'den devralındığı için `A2_taint` birincil çiftinin verisi önceden gözlenmiştir; `A2_taint` sonucu Hafta 8 devralımının formel ön kayıtlı hipotez sınaması olarak işaretlenir.

### `A3_pareto` — RQ2 Doğruluk–Maliyet (Pareto) Karşılaştırması (`AEGIS` vs `A1` Keşif Ajanı)
- **Karşılaştırılan kollar:** Birincil tek-tur analiz-güdümlü eşlenik `AEGIS-1T` (`w8-taint-v2-t0-p2`: $C_{\text{AEGIS-1T}} = 1/15$, toplam token $T_{\text{AEGIS-1T}} = 192664$, çağrı $M_{\text{AEGIS-1T}} = 32$) vs `A1` salt-okunur keşif ajanı (`w10-agent-a1-t0`: $C_{\text{A1}}$, $T_{\text{A1}}$, $M_{\text{A1}}$). Ayrıca çok-turlu tam sistem referansı `AEGIS-K3` (`w9-k3-typed`: $C_{\text{AEGIS-K3}} = 1/15$, $T_{\text{AEGIS-K3}} = 590585$, $M_{\text{AEGIS-K3}} = 94$) vs `A1` ikili karşılaştırması paralel yan satırda aynı deterministik kuralla zorunlu olarak raporlanır.
- **Metin:** Aynı model (`Qwen/Qwen2.5-Coder-32B-Instruct-AWQ`, `T = 0.0, top_p = 1.0, seed = 0, oracle_version = v2.1`) altında `AEGIS-1T`, dayanıklı onarım ($N_V = 15$ ana; $N = 32$ ek) ve maliyet (tüm $N = 32$ örnek üzerinden toplam token $T$ ve toplam model çağrısı $M$) eksenlerinde `A1` salt-okunur keşif ajanını 3-eksenli Pareto anlamında baskılar: yani `AEGIS-1T` üç eksenin tamamında ($C$ büyük olan iyi; $T$ ve $M$ küçük olan iyi) en az `A1` kadar iyi ve en az birinde kesin üstündür.
- **Karar kuralı (`A3_pareto`):** Herhangi bir $X \in \{\text{AEGIS-1T}, \text{AEGIS-K3}\}$ ile $Y = \text{A1}$ çifti için:
  1. Eşleşmiş $N_V = 15$ örnekte `kazanma` ($X$ `durable_fix` ∧ `A1` değil) ve `kaybetme` (`A1` `durable_fix` ∧ $X$ değil) sayılır ($C_X - C_{\text{A1}} = \text{kazanma} - \text{kaybetme}$); eşleşmiş kesin işaret testi $p$ ve `infra` uyumsuz çiftleri raporlanır. (`kazanma = kaybetme` olduğunda doğruluk ekseni ayrıca "iki kol ayırt edilemedi" diye yazılır.)
  2. Tüm $N = 32$ örnek üzerinden toplam token ($T = \sum \text{prompt\_tokens} + \sum \text{completion\_tokens}$) ve toplam çağrı ($M$) karşılaştırılır.
  3. **Birleşik 3-eksenli Pareto kararı (tüm $(C, T, M)$ uzayı üzerinde birbirinden ayrık ve kapsayıcı 4 durum):**
     - **Durum 1 — `tuttu` ($X$ Pareto-baskın):** $C_X \ge C_{\text{A1}} \;\land\; T_X \le T_{\text{A1}} \;\land\; M_X \le M_{\text{A1}}$ **ve** $(C_X > C_{\text{A1}} \;\lor\; T_X < T_{\text{A1}} \;\lor\; M_X < M_{\text{A1}})$.
     - **Durum 2 — `tutmadı` (`A1` Pareto-baskın):** $C_{\text{A1}} \ge C_X \;\land\; T_{\text{A1}} \le T_X \;\land\; M_{\text{A1}} \le M_X$ **ve** $(C_{\text{A1}} > C_X \;\lor\; T_{\text{A1}} < T_X \;\lor\; M_{\text{A1}} < M_X)$.
     - **Durum 3 — `tutmadı` (üç eksende eşit — iki kol ayırt edilemedi):** $C_X = C_{\text{A1}} \;\land\; T_X = T_{\text{A1}} \;\land\; M_X = M_{\text{A1}}$.
     - **Durum 4 — `tutmadı` (Pareto değiş-tokuşu — karşılıklı baskınlık yok):** Durum 1–3 dışındaki tüm durumlar (yani en az bir eksende $X$ kesin üstün ve en az bir eksende `A1` kesin üstün; ör. `A1` daha yüksek $C$ üretip daha pahalıysa ya da $C_X > C_{\text{A1}}$ ve $T_X \le T_{\text{A1}}$ iken $M_X > M_{\text{A1}}$ ise).
  - Birincil hipotez kararı $X = \text{AEGIS-1T}$ üzerinden verilir; $X = \text{AEGIS-K3}$ için paralel yan satır da aynı 4 durumla raporlanır.

---

## 6. Zorunlu İkincil Ölçütler (Tamamı Ham `pay/payda` veya Tam Sayı)

1. **Birleşik Pareto ve Maliyet Tablosu (hem tüm $N = 32$ örnek üzerinden — sağkalım yanlılığını önlemek için — hem de onarılan örnek alt kümesi ayrı satırda):**
   - Kollar: `w8-taint-v2-t0-p2`, `w8-taint-topk-t0-p2`, `w8-loc-v2-t0-p2`, `w10-loc-naive-t0`, (koşulursa `w10-taint-naive-t0`), `w9-k3-typed`, `w10-agent-a1-t0`, ve tarihsel referans `baseline-direct-v2-t0` (`v2`, ayrı etiketli).
   - Kol başına sütunlar:
     - Toplam çağrı sayısı (`n_calls`: tek-tur kollarda `32`, `w9-k3-typed` `94`, `w10-agent-a1-t0` tüm adımların toplamı ve örnek başına en küçük/ortanca/en büyük dağılım),
     - İstem tokenı (`prompt_tokens`), tamamlama tokenı (`completion_tokens`), toplam token (`total_tokens`) — toplam ve `32` örnek ortalaması/ortancası,
     - `A1` ajan metrikleri (`w10-agent-a1-t0`): adım sayısı dağılımı (`n_agent_steps` `1..8`, ortanca ve toplam), araç çağrısı toplamı ve tür dağılımı (`list_files`, `search_code`, `read_file`), `context_compacted` olay sayısı, `n_invalid_tool_calls`, `n_forbidden_path_attempts`,
     - `finish_reason=length` sayısı (`pay/n_calls` ve `pay/32`, Kaggle çıktı JSONL'sinden `vuln_id` mutabakatıyla),
     - Parti duvar-saati süresi (`batch_wall_s`, yalnızca bilgilendirici).
2. **K1 / PGS ve Yanıltıcı Onarım Oranı (tamamı ham `pay/payda`):**
   - `plausible` (`pay/32` ve `pay/applied`),
   - `durable_fix` ($N_V = 15$ ve $N = 32$),
   - `plausible_unmeasured` ($N_0 = 17$ ve $N = 32$; `v2.1` kollarında her `plausible` aday için Semgrep `static_decision != None` zorunlu),
   - Ölçülen `plausible` yama ve örneklerin bireysel `PGS` değerleri (`n_defended / n_accepted`),
   - Yanıltıcı Onarım Oranı (`misleading_fix_rate`: yama düzeyi ve örnek düzeyi ayrı satırlarda; ölçülen `plausible` içinde `PGS < 1`).
3. **`VerdictClass`, Boş Bağlam ve Ayrıştırıcı Tolerans Sayıları (tamamı ham `pay/payda`):**
   - `10` `VerdictClass` sınıfının dağılımı (`apply_fail`, `import_error`, `functional_regression`, `official_exploit_failed`, `variant_exploit_failed`, `new_static_vulnerability`, `durable_fix`, `plausible_unmeasured`, `infra_or_timeout` — `timeout` + `infra` alt kırılımıyla, `pending`),
   - Boş bağlam sayıları (`n_empty`, `empty=none_fit`, `empty=no_seed`, `pay/32`; `loc_naive` `1/32`, `taint_naive` `17/32`),
   - `9a5be0c` ayrıştırıcı toleransı (`strict_ok`, `lenient_edits`, `delimiter_fixed_edits`, `runs/<exp>/tolerance.tsv`).

---

## 7. Bilinen Sınırlamalar (Ön Kayıt)

1. **`A1` ajanının canlı test ve kabuk çalıştırmaması:** Literatürdeki tam yazılım mühendisliği ajanları (`OpenHands`, `SWE-agent`, `Trae`) depoyu derleyip test/exploit çıktılarını gözlemleyebilir; buna karşın `A1` Kural 1 ve Kural 3 gereği yalnızca `is_test == "0"` kaynak dosyaları üzerinde salt-okunur keşif (`list_files`, `search_code`, `read_file`) yapar ve test/kabuk çalıştırmaz. Bu nedenle `A1`, açık ağırlıklı tek-oturum salt-okunur keşif tabanı olarak yorumlanır; canlı test çalıştıran tam ajanların üst sınırını temsil etmez.
2. **Küçük örneklem gücü ($N_V = 15$, $N = 32$):** Kabul edilmiş varyantlı küme `15` örnekten oluştuğu için tek veya iki örneklik farkların istatistiksel gücü sınırlıdır; bu nedenle tüm oranlar ham `pay/payda` ve eşleşmiş kesin işaret testi $p$ değeriyle raporlanır.
3. **Hafta 8 `-p2` / Hafta 9 vs Hafta 10 ortam farkı:** Devralınan `w8-*-t0-p2` JSONL çıktıları Hafta 8 Kaggle oturumlarında (sabitlenmemiş `vllm`/`torch` CUDA 13 yapısı ve kaydedilmemiş `model_revision`; ayrıca `taint` ve `loc` ayrı oturumlarda) üretilmiştir. Hafta 10 yeni koşuları (`w10-loc-naive-t0`, isteğe bağlı `w10-taint-naive-t0`, `w10-agent-a1-t0`) sabit `vllm==0.34.0`, `torch_version` ve `model_revision` kaydıyla üretilir. `T = 0.0` (greedy) olsa bile ayrı oturumlardaki `tensor_parallel_size=2` ve parti bileşimi farkı mutlak karşılaştırmalarda oturum etkisinin ayrılamamasına yol açar.
4. **`baseline-direct-v2-t0` mükemmel lokalizasyon ve `v2` vs `v2.1` farkı:** `baseline-direct-v2-t0`, Ekim `oracle_version = v2` altında (`CVE-2025-58438` için `3` ağ-bağımlı fonksiyonel test hariç tutması olmadan ve `CVE-2024-6844` için `static` ölçülmeden) ve doğrudan resmî düzeltme konumunu görerek koşulmuştur. Bu kol yalnızca bağlamsal referanstır; `v2` kayıtları yeniden etiketlenmez veya yeniden koşulmaz ve birincil `v2.1` hipotez testine girmez.
5. **Plan Bölüm 9'dan sapma (`N = 32`, `seed = 0`, `T = 0.0`):** Plan Bölüm 9, RQ2/RQ3 ablasyonları için `40–50` örneklik alt küme ve birden çok tohumla önyükleme güven aralığı öngörür. Bu ön kayıt ölçülebilir `32` örneğin tamamını (`data/scan/usable32.txt`) ve tek deterministik tohumu (`T = 0.0, seed = 0`) kullanır (`T = 0.0` altında tohum tekrarı aynı çıktıyı verir); küçük paydada önyükleme yerine ham `pay/payda` ve eşleşmiş kesin işaret testi kullanılır (Kural 6). Hocaya bilgi verilecektir.
