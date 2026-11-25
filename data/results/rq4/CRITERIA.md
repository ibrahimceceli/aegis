# Hafta 9 (K3 — Tipli Geri Bildirim Döngüsü ve RQ4): Tasarım Sözleşmesi ve Ön Kayıt Ölçütleri

## 1. Bağlayıcılık ve Dondurma Notu (Kural 2)

Bu belge, Hafta 9 kapsamındaki K3 tipli geri bildirim döngüsü ve RQ4 değerlendirmesi (`docs/AEGIS_Proje_Plani.md` Bölüm 6.6 ve Bölüm 8) için ölçümden önce İbrahim'in onayıyla (2026-11-25) dondurulmuştur.

- **Değişmezlik (Kural 2):** Kayıtlı hipotez metinleri (`R1`, `R2`) ve karar kuralları ölçümden sonra değiştirilmez; tutmayan hipotez olduğu gibi raporlanır, düzeltilmez.
- **Koşu öncesi doğrulama:** Bu dosyanın SHA-256 özeti ve aşağıdaki sabit girdi özetleri koşu öncesinde ayrı bir `scripts/` doğrulayıcısı tarafından denetlenir; uyuşmazlıkta koşu durur. `aegis/feedback.py`, `aegis/repair_loop.py` ve `kaggle/generate_week9.py` bu doğrulamayı yapmaz ve `data/variants/` altındaki hiçbir dosyayı (`manifest.json` dahil) açmaz (Bölüm 5.1).
- **Raporlama kuralı (Kural 6):** Tüm oranlar `pay/payda` ham sayısıyla yazılır; küçük paydada yüzde veya önyükleme kullanılmaz.

---

## 2. Örnek Kümesi, Ortak Tur 1 ve Girdi Soykütüğü

- **Örnek kümesi (`data/scan/usable32.txt`):** $N = 32$ ölçülebilir örnek.
  - **Kabul edilmiş varyantı bulunan alt küme ($N_V = 15$):** `data/variants/accepted/manifest.json` içinde kabul edilmiş varyant paketi bulunan `15` örnek. `aegis/pipeline.py::classify_verdict` sözleşmesi gereği `durable_fix` kararı yalnızca bu $N_V = 15$ kümesinde oluşabilir.
  - **Kabul edilmiş varyantı bulunmayan alt küme ($N_0 = 17$):** `17` örnekte kabul edilmiş varyant yoktur; bu kümede en üst başarılı terminal durum `plausible_unmeasured`'dır.
  - **Zorunlu Semgrep kapısı (`N_0 = 17` dahil):** `classify_verdict` API'si değişmeden korunur; ancak Hafta 9 döngü geçidinde (`aegis/repair_loop.py` ve raporlama) `N_0 = 17` kümesindeki `plausible` adaylar dahil **her** `plausible` üretim için Adım 6 (`static`) kaydının varlığı (`static_decision is not None`, yani `clean` veya `new_critical`) zorunludur. `static_decision is None` eksikliği sessiz `plausible_unmeasured` olarak erken durdurulmaz, `pending` / `PipelineError` ile durdurulur.
- **Ortak Tur 1 (`t = 1`):** Her iki kol (`typed` ve `untyped`), güncel `main` ayrıştırıcısıyla (`commit 9a5be0c`) `oracle_version = v2.1` altında değerlendirilmiş mevcut **`w8-taint-v2-t0-p2`** deneyini ortak Tur 1 olarak devralır (Tur 1 yeniden koşulmaz). Metodolojik not: `9a5be0c` post-hoc ayrıştırıcı toleransı Hafta 8'de sabitlenmiştir; her iki kol aynı `32` Tur 1 çıktısını paylaştığı için `typed` vs `untyped` karşılaştırması başlangıçta özdeştir.
- **Tur 1 başlangıç dağılımı (`w8-taint-v2-t0-p2`, `32` örnek):**
  - Terminal (erken duran): `1/32` `durable_fix` (`CVE-2021-32839`, `gen 705`, `PGS = 1.0`, `2/2` varyant savunuldu, Semgrep `clean`; $N_V = 15$ içinde `1/15`), `0/32` `plausible_unmeasured`, `0/32` `infra_or_timeout`.
  - Aktif hata (Tur 2'ye devreden `31/32` örnek): `17` `official_exploit_failed` (`fail_exploit`), `11` `functional_regression` (`fail_both`), `3` `apply_fail` (`2` `edit_apply_fail` + `1` `edit_parse_fail`), `0` `import_error`, `0` `variant_exploit_failed`, `0` `new_static_vulnerability`.
- **Sabit girdi SHA-256 özetleri (tam 64 hane):**
  - `data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl`: `0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8`
  - `data/src/manifest.tsv`: `38edecda4a4a9d0c418cfa9797118426a0b4d25bc8e0e6e978c48a4562f19757`
  - `data/graphs/summary.tsv`: `c369dece9b7f6dfef615c72da7150fddbd620f832234f0ba54742f3b35ce05f4`
  - `data/variants/accepted/manifest.json`: `63d948cd859a12ae43677aca36f5096fa048f03246f6039e82b66bb16113cc30` (`variant_set = 13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6`)
  - `data/tokenizer/tokenizer.json`: `c0382117ea329cdf097041132f6d735924b697924d6f6fc3945713e96ce87539`
  - `data/results/mvp/w8-taint-v2-t0-p2/report/patches.tsv`: `7c90c0cf949c8490373f127cf70442dbc1cfb6f442f156b93a0910f8da8b6c49`
  - `data/results/mvp/w8-taint-v2-t0-p2/out/meta.tsv`: `e14fb97148d15090203207a4537938de5676be024828af0ae062350ad5393b64`
  - `dataset/functional_exclusions/CVE-2025-58438.txt` (`v2.1` fonksiyonel hariç tutma; yol vul4py deposunun köküne göredir, dosya `patches/vul4py_oracle_v2.patch` içinden uygulanır; özet LF satır sonlu içeriğin özetidir, `aegis/pipeline.py::CVE_58438_EXCLUSION_SHA256` ile aynı): `da73b65bb035ecbd8f57f39cf12723f718d854e5a22e924cb64040f141e95134`

---

## 3. Döngü Mekanizması, Durma Koşulları ve Deney Adlandırması (`K = 3`)

- **Tur sayısı:** Toplam $K = 3$ tur ($t \in \{1, 2, 3\}$): `Tur 1` ortak başlangıç (`w8-taint-v2-t0-p2`), `Tur 2` birinci onarım turu (`31` aktif örnek), `Tur 3` ikinci ve son onarım turu (`Tur 2`'de aktif hata sınıfında kalan örnekler).
- **Model, örnekleme, bütçe ve ortam kaydı (tüm turlarda sabit):**
  - Model: `Qwen/Qwen2.5-Coder-32B-Instruct-AWQ`, `temperature = 0.0`, `top_p = 1.0`, `n = 1`, `seed = 0`, `oracle_version = v2.1`.
  - Bütçe (`aegis/evidence_prompt.py` sabitleri): `CONTEXT_LEN = 8192`, `MAX_NEW_TOKENS = 1536`, `TEMPLATE_OVERHEAD = 40`. Yani `est_prompt_tokens = sys_tokens + user_tokens + 40 <= 6656` (ham `sys_tokens + user_tokens <= 6616`).
  - Ortam sabitleme ve simetri: `typed` ve `untyped` turları aynı Kaggle oturumu/kurulumunda (`vllm==0.34.0`) üretilir; `kaggle/generate_week9.py` her satıra `top_p`, `max_tokens`, `vllm_version`, `torch_version` ve HuggingFace önbellek `model_revision` değerlerini yazar.
- **Veritabanı deney adları ve yörünge bütünlüğü:**
  - `typed` kolu: `w9-k3-typed-t0-r2` (`Tur 2`), `w9-k3-typed-t0-r3` (`Tur 3`).
  - `untyped` kolu: `w9-k3-untyped-t0-r2` (`Tur 2`), `w9-k3-untyped-t0-r3` (`Tur 3`).
  - Her tur mevcut `experiments` / `generations` / `evaluations` şemasına `attempt = 1` ile ayrı `experiment` adıyla yazılır (DB şeması değişmez). Yörünge birleştirici (`aegis/repair_loop.py`) her turda `set(round_t) == active(round_{t-1})` ve örnek başına tek `attempt == 1` kaydı zorunluluğunu denetler; uyuşmazlıkta `PipelineError` fırlatır.
- **Erken durma kuralı (terminal durumlar):** Bir örnek tur $t$'de aşağıdaki `3` `VerdictClass` durumundan birini alırsa döngü o örnek için durur ve $t + 1$ turunda yeniden üretilmez:
  1. `durable_fix` (başarılı dayanıklı terminal; varyantlı $15$ örnekte `plausible` ∧ `PGS = 1.0` ∧ Semgrep `clean`),
  2. `plausible_unmeasured` (varyantsız $17$ örnekte `plausible` ∧ Semgrep `clean` — Bölüm 2 gereği `static` zorunlu),
  3. `infra_or_timeout` (zaman aşımı veya altyapı hatası; model hatası gibi geri beslenmez ve payda içinde onarılamamış kalır).
- **Devam kuralı, `0` aktif iş ve `pending` koruması:**
  - Tur $t < 3$'te `ERROR_VERDICT_CLASSES` (`apply_fail`, `import_error`, `functional_regression`, `official_exploit_failed`, `variant_exploit_failed`, `new_static_vulnerability`) içindeki örnekler $t + 1$ turuna geçer.
  - Eğer tur $t$'de aktif örnek sayısı `0` ise `t + 1` için boş `prepare_prompts` / `generate_patches` çağrısı yapılmaz (bu çağrılar boş listede `PipelineError` fırlatır); bunun yerine `aegis/repair_loop.py` açık bir `skipped_empty_round` bildirim dosyası yazar. Yörünge birleştirici, `active(r_{t-1}) == 0` doğrulandığında eksik `r_t` deneyini kabul eder; `active(r_{t-1}) > 0` iken `r_t` yoksa `PipelineError` fırlatır.
  - **Her tur ($t \in \{1, 2, 3\}$) sonunda** ve yörünge birleştirme/raporlama öncesinde `pending` (veya `N_0 = 17` içinde eksik `static`) durumu denetlenir; varsa `PipelineError` ile durulur.

---

## 4. Karşılaştırılan İki Kol (`typed` vs `untyped`) ve Bütçe Simetrisi

Her iki kolda da $t \in \{2, 3\}$ istemi aynı 4 bloklu yapıya sahiptir (`aegis/prompting.py::SYSTEM_PROMPT` ve `--- FILE: ... ---` / `--- END ---` kaynak parça üslubuyla uyumlu çok turlu kullanıcı istemi kurucusu ile):
1. Orijinal zafiyet sorgusu (CWE kimliği ve `data/advisories/` açıklaması),
2. Önceki tur ($t - 1$) aday çıktısının deterministik özeti:
   - `generations.patch_diff` doluysa unified diff, boşsa `raw_response` alınır.
   - Kırpma kuralı: İçerikteki sızmış `--- FILE: ... ---` / `--- END ---` ayraçları temizlenir; boş string ise `<empty response>` yazılır; `<= 800` token sınırında tam satır sınırında kesilir, kesim içinde açık kalmış Markdown kod çitleri (` ``` `) kapatılır ve sonuna `[truncated]` eklenir.
3. Geri bildirim bloğu (`typed` veya `untyped`): Her iki kolda da en çok `<= 400` token ile sınırlıdır (taşarsa satır sınırında `[truncated]` ile kesilir).
4. `own_line_numbers` + `merge_line_numbers(gap=2)` + boşluk-yalnız parça kırpmasıyla (`aegis/evidence_prompt.py::compile_prompt` kuralı) derlenmiş kaynak kod parçaları (`est_prompt_tokens <= 6656`, ham `sys_tokens + user_tokens <= 6616`).

Kollar arasındaki tek kontrollü fark Blok 3 (geri bildirim) ve Blok 4 (kaynak düğüm sırası) üzerindedir:
- **`untyped` kolu (Tek-tip "hatayı geri ver" tabanı):** `VerdictClass` sınıfını, hangi adımın düştüğünü veya sınıf-özel onarım politikasını söylemeyen tek sabit geri bildirim metni verilir (*"The previous patch candidate failed validation. Review the vulnerability description and your previous attempt above, and produce a complete corrected SEARCH/REPLACE patch that fixes the vulnerability without breaking existing functionality."*). Kaynak kod bağlamı `Tur 1` (`taint:v2:6000:90`) düğüm sırasıyla aynı kalır (kanıt yenileme yapılmaz; Blok 2 + Blok 3 ek yükü nedeniyle `6656` tavanı aşılırsa `compile_prompt` kuralıyla kuyruktan düğüm düşürülerek `budget_trimmed = True` ile sığdırılır).
- **`typed` kolu (K3 — Altı sınıflı tipli geri bildirim ve yerel kanıt yenileme):** $t - 1$ turunun `VerdictClass` değerine özgü onarım politikası talimatı, sızdırmasız yerel tanı bilgisi ve Bölüm 5'teki sınıfa özgü yerel kanıt yenilemesi uygulanır.
  - **Tur 1 çekirdek koruma ve bütçe tavanı:** Tur 1'deki `31` aktif örneğin `19`'u zaten `5600` tokenın üzerinde olduğundan (`report/patches.tsv` `prompt_tokens` sütunu; `5600` yalnız gerekçe sayısıdır, kuralda eşik olarak kullanılmaz), yeni eklenen kanıt düğümlerinin Tur 1 zafiyet çekirdeğini ezmesini önlemek için (a) `Tur 1`'in ilk `2` çekirdek düğümü (en yüksek öncelikli giriş/havuz tohumları) her zaman korunur, (b) yeni eklenen tanı/yenileme düğümleri en çok `<= 1600` tokenlık yenileme dilimiyle sınırlandırılır ve (c) kalan bütçe (`6656` tavanına kadar) sırasıyla kalan `Tur 1` düğümleriyle doldurulur.
  - **Sıfır bağlam (`over_budget`) koruması:** Her iki kolda da Blok 1–3 (`fixed_total`) `6616` eşiğine dayanıp `excerpts == []` (`over_budget`) üretirse sessizce devam edilmez, `PipelineError` fırlatılır; ayrıca `budget_trimmed`, `n_tur1_nodes_dropped` ve `n_added_nodes` sayıları her örnek ve kol için kaydedilir.

---

## 5. Altı Sınıflı Politika Tablosu, Yerel Kanıt Yenileme ve Kural 1/3 Sızdırmazlık Sözleşmesi

### 5.1 Kesin Sızdırmazlık Sınırları (İhlal Edilemez)
- **Kural 1 ve Kural 3 koruması:** `aegis/feedback.py`, `aegis/repair_loop.py` ve `kaggle/generate_week9.py` modülleri şunları **asla okumaz ve sorgulamaz** (`AST` ve birim testleriyle denetlenir):
  - `data/variants/` dizini, `payload_expr`, `pv/<gen_id>.json` dosyaları, `patches/` dizini ve `is_test=1` test dosyaları,
  - Veritabanı `evaluations` tablosundaki `oracle_kind = 'variant'` satırları,
  - `report/patches.tsv` içindeki varyant sütunları (`pgs`, `pgs_x`, `n_defended`, `n_accepted`).
- **İzin verilen tek karar girdisi:** Tur $t - 1$ sonucunu bu üç modül yalnız `aegis/pipeline.py` raporunun (`report/patches.tsv` / `report/verdicts.tsv`) şu sütunlarından okur: `gen_id`, `experiment`, `vuln_id`, `attempt`, `original_decision`, `static_decision`, `verdict_class`. Okuma sütun adıyla izin listesine göre yapılır; varyant sütunları belleğe alınmaz. `verdict_class` değerini varyant satırlarını okuyarak yalnız `aegis/pipeline.py` (`run_aegis_pipeline.py report`) üretir; `durable_fix` ile `variant_exploit_failed` ayrımı bu üç modüle yalnız bu sütun üzerinden ulaşır.
- **Kaynak ve graf `is_test == "0"` izin listesi:** Tüm `data/src/` ve `data/graphs/<vid>.json` okumaları yalnızca `data/src/manifest.tsv` içindeki `is_test == "0"` yollarıyla süzülür; böylece `apply_fail` içinde model yasaklı bir test yolunu (`forbidden_paths`) hedeflemiş olsa veya `data/graphs/` içinde `is_test` sezgisinden kaçmış test dosyası bulunsa bile hiçbir test dosyası bağlama sızamaz.
- **Konteyner günlük yasağı:** `eval.log`, `run.log` ve `run_log_tail` dosyaları ham veya temizlenmiş biçimde isteme **asla bağlanmaz**; geri bildirim sinyali yalnızca yerel deterministik denetimler (`PatchResult`, `patched_syntax_error` `compile()`/`ast.parse` ile `vuln_python_versions`, Semgrep `static/<gen_id>.json` `new_findings` ve `VerdictClass`) ile üretilir.

### 5.2 Altı Hata Sınıfı İçin Politika ve Yerel Kanıt Yenileme Tablosu

- **Yama-sonrası satır eşleme kuralı (`import_error` & `new_static_vulnerability`):** `patched_syntax_error` ve `static/<gen_id>.json` (`new_findings`) çıktıları **yamalanmış** dosyadaki satır numaralarını taşır; `data/graphs/<vid>.json` düğümleri ise **özgün** kaynak satır aralıklarına (`[start, end]`) sahiptir. Bu iki sınıfta yama-sonrası satır numarası, `patch_diff` hunk satır kaydırmaları üzerinden özgün dosya satırına geri eşlenir (yeni eklenen satırlara düşüyorsa ilgili hunk'ın özgün bağlam/çevre satırlarına eşlenir) ve ardından `is_test == "0"` izin listesiyle graf düğümü bulunur.
- **Boş yenileme geri dönüş kuralı (`official_exploit_failed` & `variant_exploit_failed`):** `data/results/taint_paths/paths.tsv` veya `data/results/evidence_candidates/candidates.tsv` boşsa ya da tüm yollar `Tur 1` tarafından zaten kapsanmışsa, `data/graphs/<vid>.json` içinden `Tur 1`'de seçilmemiş en yüksek `pr_taint` skorlu `is_test == "0"` komşu düğümlere deterministik geri dönüş yapılır; kaç yeni düğüm eklendiği (`n_added_nodes`) kaydedilir.

| `VerdictClass` (`t - 1`) | Sızdırmasız Yerel Tanı Girdisi | Onarım Politikası Talimatı (`typed`) | Yerel Kanıt Yenileme (`data/src/`, `data/graphs/`, `data/results/taint_paths/`, `data/results/evidence_candidates/`) |
|---|---|---|---|
| `apply_fail` | Yerel `PatchResult.errors` satırları (`edit_parse_fail` / `edit_apply_fail` nedeni; sahnelenip `apply_fail` olduysa diff başlık özeti) | Diff/SEARCH-REPLACE biçim düzeltme talimatı: `### FILE:` yolunun tam olması (ek satır aralığı yok), `SEARCH` bloğunun kaynakla birebir eşleşmesi ve kapatma ayraçlarının tam yazılması | Hedeflenen/hata veren (`is_test == "0"` izin listesindeki) kaynak dosyanın `data/src/` bağlamı yenilenir; yasaklı/geçersiz yol hedeflendiyse geçerli `Tur 1` kaynak dosyalarının tam imzaları önceliklendirilir |
| `import_error` | `vuln_python_versions` ile yerel `compile()` / `ast.parse` hata mesajı (`syntax_error` varsa dosya+satır+hata türü; yoksa genel içe aktarma/sözdizimi uyarısı) | Hata izine odaklı düzeltme: sözdizimi/girinti/üçlü tırnak sınırlarını ve eksik/döngüsel içe aktarmaları onarma talimatı | Yamalı satır `patch_diff` hunk kaydırmasıyla özgün satıra eşlenir; sahip graf düğümü ile onun `data/graphs/<vid>.json` içindeki `imports`/`calls` (`is_test == "0"`) bağımlılıkları eklenir |
| `functional_regression` | Yalnızca sınıf adı (`functional_regression`) ve önceki yamanın değiştirdiği `is_test == "0"` sembol adları (modül-düzeyi/silmede dosya yolu) | Davranışı koruma kısıtı: önceki yamanın kırdığı mevcut API/dönüş değeri/yan etki sözleşmesini korurken zafiyeti de kapatan güvenli kontrol yazma talimatı (not: `fail_both` durumunda exploit'in de başarısız kaldığı göz önünde tutulur) | Önceki yamanın dokunduğu kaynak düğümlerin (boşsa dosya düğümlerinin) `data/graphs/<vid>.json` içindeki `is_test == "0"` 1-komşuluk düğümleri deterministik sırayla (önce `calls_in`, sonra `calls_out`, graf sırası) bağlama eklenir |
| `official_exploit_failed` | Yalnızca sınıf adı (`official_exploit_failed`) ve önceki yamanın dokunduğu `is_test == "0"` dosya/düğüm özeti (exploit testi içeriği/çıktısı yok) | Daha güçlü denetim talimatı: önceki yamanın zafiyeti kapatmadığı uyarısı; kaynak-havuz akışı boyunca doğrulama/kaçış/kısıt ekleme talimatı | `data/results/taint_paths/paths.tsv` ve `data/results/evidence_candidates/candidates.tsv` üzerinden `Tur 1` dışındaki alternatif taint yolu düğümleri (boşsa `pr_taint` sıralı kullanılmamış `is_test == "0"` düğümleri) yenileme dilimine eklenir |
| **`variant_exploit_failed`** | **Yalnızca boolean sınıf sinyali (`variant_exploit_failed`); varyant sayısı, kimliği, operatörü ve PGS değeri GİZLİDİR** | **Denklik sınıfını kapsama talimatı:** yamanın tek bir sözdizimsel kalıba aşırı uyum sağladığı; normalleştirme, kodlama/ayrıştırma tutarlılığı ve tüm girdi denklik sınıfını kapsayan yapısal doğrulama talimatı | **K1–K2 kapalı döngüsü:** `data/results/taint_paths/paths.tsv` ve `data/graphs/<vid>.json` içinden aynı havuz düğümüne (`sink_node`) ulaşan diğer kaynak/çağıran kolları ve komşu veri akışı düğümleri (boşsa `pr_taint` geri dönüşü, tümü `is_test == "0"`) eklenir |
| `new_static_vulnerability` | `static/<gen_id>.json` içinden yalnızca yeni ERROR bulgusunun `check_id`, `path` ve değişen yama satırı (`new_findings`) | Yan etki giderme talimatı: yeni eklenen kodun açtığı güvenlik/kalite kuralı ihlalini (`check_id`) güvenli alternatifle değiştirme talimatı | Bulgunun yama-sonrası satırı `patch_diff` üzerinden özgün satıra eşlenir; yamanın değiştirdiği düğüm ile bulgunun düştüğü fonksiyon ve onun `defuse`/`calls` (`is_test == "0"`) yerel bağımlılıkları yenilenir |

---

## 6. Kayıtlı Hipotezler (`R1`, `R2`) ve Karar Kuralları

### R1 — `typed` vs `untyped` Dayanıklı Onarım Karşılaştırması (Plan RQ4 Ana Hipotezi)
- **Metin:** `K = 3` tur sonunda (`t ∈ {1, 2, 3}` içinde terminal `durable_fix` durumuna ulaşan örnek sayısı) `typed` kolunun dayanıklı onarım sayısı $C_{\text{typed}}$, `untyped` kolunun dayanıklı onarım sayısı $C_{\text{untyped}}$'dan büyüktür (ana karar paydası kabul edilmiş varyantlı $N_V = 15$ örnek; aynı pay değerleri $N = 32$ toplam örnek paydasıyla da yan satırda raporlanır).
- **Karar kuralı:** Eşleşmiş $N_V = 15$ örnekte `kazanma` (`typed` `durable_fix` ∧ `untyped` değil) ve `kaybetme` (`untyped` `durable_fix` ∧ `typed` değil) sayılır ($C_{\text{typed}} - C_{\text{untyped}} = \text{kazanma} - \text{kaybetme}$).
  - $\text{kazanma} > \text{kaybetme}$ ($C_{\text{typed}} > C_{\text{untyped}}$) ise **`tuttu`**,
  - aksi halde ($\text{kazanma} \le \text{kaybetme}$) **`tutmadı`**.
- **İstatistiksel not:** Eşleşmiş kesin işaret testi ($n = \text{kazanma} + \text{kaybetme}$, $X \sim \mathrm{Bin}(n, 1/2)$, iki yönlü $p = \min(1, 2 \cdot \Pr(X \le \min(\text{kazanma}, \text{kaybetme})))$; $n = 0$ ise $p = 1$) ile `kazanma`/`kaybetme` CVE kimlikleri raporlanır, $p$ değeri karara girmez (`H5–H7` ile aynı kural). Ancak $N_V = 15$ içinde yalnız $14$ aktif örnek bulunduğu için tek uyumsuz çiftli (`kazanma = 1, kaybetme = 0`, $p = 1.0$) bir `tuttu` kararının istatistiksel olarak ayırt edilemez olduğu raporda açıkça belirtilir.
- **`tutmadı` raporlama dili:** `kazanma = kaybetme = 0` ($n = 0$) ise karar yine `tutmadı` olarak yazılır, ancak raporda "hipotez çürütüldü" değil "iki kol ayırt edilemedi" ifadesi kullanılır; `kazanma = kaybetme > 0` için de aynı ifade geçerlidir. Karar kuralının kendisi değişmez.
- **`infra_or_timeout` muhasebesi:** `infra_or_timeout` örnekleri yeniden koşulmaz ve paydadan çıkarılmaz (onarılamamış sayılır). Bir kolda `infra_or_timeout`, öteki kolda `durable_fix` olan çiftler `kazanma`/`kaybetme` içinde sayılır ve ayrıca `infra kaynaklı uyumsuz çift` satırında CVE kimlikleriyle raporlanır.

### R2 — `typed` Kolunda Tek Tura Göre Kazanım (`Tur 1` → `Tur 3`)
- **Metin:** `typed` kolunda `K = 3` tur sonunda hem (a) en az bir turda özgün oracle'ı geçen (`plausible`) örnek sayısı $P_{\text{typed}}^{(1..3)}$ ($N = 32$ paydasında; Tur 1 başlangıcı `1/32`) `1`'den büyüktür hem de (b) terminal dayanıklı onarım sayısı $C_{\text{typed}}^{(1..3)}$ ($N_V = 15$ paydasında; Tur 1 başlangıcı `1/15`) `1`'den büyüktür.
- **Karar kuralı:**
  - $P_{\text{typed}}^{(1..3)} > 1$ **ve** $C_{\text{typed}}^{(1..3)} > 1$ birlikte sağlanırsa **`tuttu`**,
  - aksi halde **`tutmadı`** (`(a)` ve `(b)` alt sonuçları ayrı satırlarda raporlanır).
  - Karar fiilen `(b)` ile belirlenir (`(b)` ⇒ `(a)`, aşağıya bakınız); `(a)` bilgi amaçlıdır ve varyantsız `17` örnekteki `plausible_unmeasured` kazanımlarını görünür kılar.
- **Kapsam:** `R2`, `typed` kolunun ek onarım turlarıyla elde ettiği toplam kazanımı ölçer; kazanımın tipli geri bildirimden mi yoksa yalnız ek deneme hakkından mı geldiğini ayırmaz. Bu ayrımı yapan karşılaştırma `R1`'dir. `R2` sonucu `R1` olmadan tipli geri bildirimin etkisi olarak yorumlanmaz; ayrıca Bölüm 8 madde 2'deki Hafta 8 → Hafta 9 ortam farkı da `R2` içinde ayrılmaz.
- **Yorum ve gerileme notu:** `durable_fix` için `plausible` zorunlu olduğundan `(b)` sağlandığında `(a)` matematiksel olarak da sağlanır. Ayrıca `any_plausible` ($P_{\text{typed}}^{(1..3)}$) ara turda `plausible` olup sonraki turda gerileyen (`functional_regression` gibi) örnekleri de içerdiğinden, yörünge-sonu `final_plausible` (`/32`, `/15`, `/17`) satırları zorunlu olarak yanında raporlanır.

---

## 7. Zorunlu İkincil Ölçütler (Tamamı Ham `pay/payda` veya Tam Sayı)

1. **Tur bazlı kümülatif başarı ve durum dağılımı (`t = 1, 2, 3`, `typed` ve `untyped` ayrı ayrı):**
   - Kümülatif `durable_fix` (`/15` ve `/32`),
   - Kümülatif `plausible_unmeasured` (`/17` varyantsız örnek kümesi ve `/32`),
   - Kümülatif `infra_or_timeout` (`/32`, `/15` ve `/17`),
   - Birleşik terminal temiz onarım (`durable_fix ∪ plausible_unmeasured`, `/32`),
   - Yörünge-sonu makul (`final_plausible`, `/32`, `/15`, `/17`) ve en-az-bir-tur makul (`any_plausible`, `/32`).
2. **K1 kesişimi:**
   - Tur `2` ve Tur `3`'te yeni `plausible` olan varyantlı örneklerin bireysel `PGS` değerleri (`n_defended / n_accepted`),
   - Yanıltıcı Onarım Oranı (iki ayrı satırda, tek birimde karıştırılmadan):
     - *Yama düzeyi:* Tur `2–3`'te (veya `1–3`'te ayrı satır) ölçülen `plausible` yamalar içinde `PGS < 1` olan yama sayısı / ölçülen `plausible` yama sayısı,
     - *Örnek düzeyi (`final` ve `any-turn` ayrı):* yörünge sonunda `final_plausible` (`N_V = 15`) içinde `PGS < 1` olan örnek sayısı / ölçülen `final_plausible` örnek sayısı,
   - `variant_exploit_failed → durable_fix` dönüşüm sayısı (K1–K2 kapalı döngü kanıtı).
3. **Maliyet ve verimlilik (sağkalım yanlılığını önlemek için hem çözülen hem tüm `32` örnek üzerinden):**
   - Terminal temiz onarım (`durable_fix` veya `plausible_unmeasured`) örneklerinde çözüme ulaşma tur sayısı dağılımı (`Tur 1`, `Tur 2`, `Tur 3`) ile ortanca ve ortalama deneme sayısı (yalnız her iki kolda birden onarılan ortak örneklerde eşleşmiş fark dahil),
   - Tüm `32` örnek paydasında kol başına toplam çağrı (`Tur 1` + `Tur 2` + `Tur 3`) ve ek onarım çağrısı (`Tur 2` + `Tur 3`),
   - Toplam istem ve tamamlama tokenları (kol, tur ve `32` örnek ortalaması bazında),
   - `finish_reason=length` (Kaggle çıktı JSONL'sinden `vuln_id` ve `attempt == 1` mutabakatıyla), `budget_trimmed`, `n_tur1_nodes_dropped` ve `n_added_nodes` (tur istem JSONL'sinden `vuln_id` mutabakatıyla) sayıları.
4. **Sınıf geçiş matrisleri:** `VerdictClass_1 → VerdictClass_2` ve `VerdictClass_2 → VerdictClass_3` (`typed` ve `untyped` için ayrı ayrı); önceki turda erken duran örnekler için açık `"terminal_stopped"` satır/sütun muhasebesiyle toplam her turda `32` örnek tutar.

---

## 8. Bilinen Sınırlamalar (Ön Kayıt)

1. **Küçük örneklem gücü ($N_V = 15$, $N = 32$):** Kabul edilmiş varyantlı küme `15` örnekten (Tur 2 aktif `14`) oluştuğu için tek örneklik farklar (`p = 1.0`) istatistiksel güç açısından sınırlıdır; tüm oranlar ham kesir ve `p` değeriyle raporlanır.
2. **Tur 1 `-p2` devralımı ve `Tur 1` vs `Tur 2–3` ortam farkı:** Ortak Tur 1 (`w8-taint-v2-t0-p2`) Hafta 8 post-hoc ayrıştırıcı toleransı (`9a5be0c`) altında ve `torch` tam sürümü / `model_revision` kaydedilmeden üretilmiştir. `R1` (`typed` vs `untyped`) aynı Tur 1 ve aynı `w9` Kaggle kurulumu içinde adil kalır; ancak `R2` (`Tur 1` → `Tur 3`) mutlak karşılaştırmasında Hafta 8 vs Hafta 9 ortam farkı sınırlılık olarak yazılır.
3. **`functional_regression` sinyal sınırı (`fail_both` birleşimi):** `data/graphs/` içinde `is_test=1` dosyaları bulunmadığından ve Kural 1/3 gereği test/günlük içeriği bağlanmadığından `functional_regression` kanıt yenilemesi kırılan test gövdesi yerine kaynak çağrı sözleşmesini dilimler. Ayrıca `VerdictClass` sözleşmesi hem `fail_functional` hem `fail_both` kararını `functional_regression` altında topladığı için (Tur 1'de `11/11` `fail_both`) model yalnızca fonksiyonel koruma ile birlikte exploit kapatma gereğini politika metninden alır.
4. **`import_error` çalışma-anı sınırı:** `eval.log` yasağı nedeniyle `compile()`/`ast.parse` temiz geçip konteyner içinde çalışma-anı `ImportError` veren nadir durumlarda eksik modül adı rapora girmez; yalnızca genel içe aktarma uyarısı verilir.
5. **Tek paket karşılaştırması:** `typed` kolu hem altı sınıflı onarım politikası metnini hem de sınıfa özgü yerel kanıt yenilemeyi birlikte uygular; bu iki bileşenin kendi içindeki katkısı Hafta 9 RQ4'te ayrıştırılmaz. Aynı biçimde `variant_exploit_failed` sınıfının politika metni ile yenileme diliminin katkısı da ayrıştırılmaz.
6. **Varyant kaynaklı sinyal (kapalı döngü, Plan 6.6):** `typed` kol, `variant_exploit_failed` sınıfına düşen örneklerde varyant ölçümünden türeyen bir sinyal alır: sınıf adı, "tek bir kalıba aşırı uyum" yönlü politika metni ve aynı havuza giden alternatif yolların eklenmesi. Varyant sayısı, kimliği, operatörü, payload'u ve PGS değeri verilmez. `untyped` kol bu sinyali almaz. `durable_fix` ve PGS aynı kabul edilmiş varyantlarla ölçüldüğü için `typed` kolun bu sınıftaki kazanımı, ölçüm kümesinden gelen bilgiyle elde edilmiş olabilir; `R1` ve `R2` bu kapalı döngü etkisini tasarım gereği içerir ve ayrı bir yeni varyant kümesiyle doğrulanmaz. Rapor, `variant_exploit_failed → durable_fix` dönüşümlerini (Bölüm 7 madde 2) bu sınırlamayla birlikte yazar. Tur 1'de bu sınıfta `0/32` örnek olduğundan etki yalnız Tur 2'de bu sınıfa düşüp Tur 3'e geçen örneklerde oluşabilir.
7. **Plan Bölüm 9'dan sapma:** Plan, RQ4 için `40–50` örneklik alt küme ve birden çok tohumla önyükleme güven aralığı öngörür. Bu ön kayıt ölçülebilir `32` örneğin tamamını (`data/scan/usable32.txt`) ve tek tohumu (`seed = 0`) kullanır. `T = 0.0` deterministik örneklemede tohum tekrarı aynı çıktıyı üreteceğinden çoklu tohum bilgi taşımaz. Küçük paydada önyükleme yerine ham `pay/payda` ve eşleşmiş kesin işaret testi kullanılır (Kural 6).
