# AEGIS — Hafta 10 Ablasyon Teknik Raporu (RQ2 ve RQ3)

Tarih: 2026-11-27 (İş 5a — ana ablasyon koşuları; İş 5b — `-p2` sonuçları Bölüm 6'ya işlendi). Kaynaklar: `data/results/rq2_rq3/CRITERIA.md`, `data/results/rq2_rq3/RQ2_RQ3_SONUC.md`, `data/results/rq2_rq3/hypotheses.tsv`, `data/results/rq2_rq3/pareto.tsv`, `data/results/rq2_rq3/k1_pgs.tsv`, `data/results/rq2_rq3/verdicts.tsv`, `data/results/rq2_rq3/summary.json`, `data/results/rq2_rq3/check_outputs_w10.json`, `data/results/rq2_rq3/check_outputs_w10_p2.json`, `data/results/mvp/{w10-loc-naive-t0,w10-taint-naive-t0,w10-agent-a1-t0,w10-agent-a1-t0-p2}/report/{summary,patches,meta,funnel}.tsv`, `data/results/evidence_ip/summary.tsv`, `data/results/evidence_baselines/summary.tsv`, `docs/AEGIS_hafta10_kosu.md` ve `STATUS.md`.

- **Kural 1 (Sızdırma yasağı):** Yeni `w10-loc-naive-t0` ve `w10-taint-naive-t0` istem derlemeleri ile `w10-agent-a1-t0` salt-okunur keşif ajanı üretim sırasında `data/variants/`, `payload_expr`, `is_test == "1"` test dosyaları (`823` satır), `patches/` (`fixed/`), `data/aegis.db` ve konteyner günlüklerini (`eval.log`, `run.log`, `run_log_tail`) okumamıştır.
- **Kural 2 (Ön kayıt değişmezliği):** `data/results/rq2_rq3/CRITERIA.md` içinde dondurulan hipotez metinleri (`A1_loc`, `A2_taint`, `A3_pareto`) ve deterministik karar kuralları ölçümden sonra değiştirilmemiştir; tutmayan hipotezler olduğu gibi raporlanır.
- **Kural 6 (Ham raporlama):** Bu rapordaki tüm oranlar `pay/payda` ham kesri veya ham tam sayı olarak yazılmıştır; belgenin tamamında yüzde işareti kullanılmamıştır.
- **Kapsam ve yürütme durumu:** Bu rapor Hafta 10 ablasyon (RQ3) ve salt-okunur keşif ajanı Pareto (RQ2) deneylerinin tasarımını, üç yeni koşunun (`w10-loc-naive-t0`, `w10-taint-naive-t0`, `w10-agent-a1-t0`) `[Kaggle]` + `[K]` (`oracle_version = v2.1`) yürütmesini, devralınan `v2.1` kollarıyla birleşik analiz sonuçlarını ve ana A1 koşusunda gözlenen protokol uyumsuzluğu bulgusunu belgeler. Post-hoc ayrıştırıcı toleransıyla ayrı Kaggle oturumunda yeniden koşulan ikincil `w10-agent-a1-t0-p2` kolunun sonuçları Bölüm 6'dadır ve ana sonuçla toplanmaz.

---

## 1. Özet ve Kapsam

Hafta 10 iki araştırma sorusunu hedefler:

- **RQ3 — Bütçe tahsisi ablasyonu (K2):** İki tamamlayıcı katmanda değerlendirilir: (i) Hafta 7 çevrimdışı küçük örnek kümesinde (`N_small = 14`) açgözlü algoritmanın tam tamsayı programlama (IP) optimumuna yakınlığı (`evidence_ip`), (ii) aynı model ve `B = 6000` bütçesinde eniyilemeli `v2` seçimi ile `topk` ve ilk taşmada duran sıralı `naive` kesme arasındaki uçtan uca onarım farkı.
- **RQ2 — Doğruluk–maliyet (Pareto) ve keşif ajanı (`A1`):** Aynı açık ağırlıklı modelle çalışan salt-okunur keşif ajanı (`w10-agent-a1-t0`) ile tek-tur analiz-güdümlü `AEGIS-1T` (`w8-taint-v2-t0-p2`) ve çok-turlu `AEGIS-K3` (`w9-k3-typed`) sistemlerinin 3-eksenli (`C`, `T`, `M`) Pareto karşılaştırması.

### 1.1 Deney Kolları ve Sabitler

- **Örnek kümesi (`data/scan/usable32.txt`):** Toplam $N = 32$ ölçülebilir örnek. Kabul edilmiş varyantı bulunan alt küme $N_V = 15$ (`variant_set = 13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6`), kabul edilmiş varyantı bulunmayan alt küme $N_0 = 17$'dir.
- **Ortak sabitler (tüm yeni ve devralınan `v2.1` kollarında):**
  - Model: `Qwen/Qwen2.5-Coder-32B-Instruct-AWQ`
  - Örnekleme: `T = 0.0`, `top_p = 1.0`, `n = 1`, `seed = 0`
  - Bütçe ve bağlam penceresi: `B = 6000`, `CONTEXT_LEN = 8192`, `MAX_NEW_TOKENS = 1536` (`TEMPLATE_OVERHEAD = 40`, istem tavanı `<= 6656` token)
  - Oracle sürümü: `oracle_version = v2.1`
- **Devralınan kollar (yeniden koşulmaz):** `w8-taint-v2-t0-p2` (`taint_v2` / `AEGIS-1T`, `taint:v2:6000:90`), `w8-taint-topk-t0-p2` (`taint_topk`, `taint:topk:6000`), `w8-loc-v2-t0-p2` (`loc_v2`, `loc:v2:6000:90`) ve `w9-k3-typed` (`AEGIS-K3`, `K = 3`).
- **Tarihsel referans (hipotez testlerine girmez):** `baseline-direct-v2-t0` (`oracle_version = v2`, mükemmel lokalizasyon; `usable32` içinde `2/15` `durable_fix`, `3/32` `plausible`).
- **Yeni Hafta 10 kolları:** `w10-loc-naive-t0` (ana `naive` kolu, `loc:naive:6000`), `w10-taint-naive-t0` (isteğe bağlı ek kol, `taint:naive:6000`) ve `w10-agent-a1-t0` (`A1` salt-okunur keşif ajanı, `max_steps = 8`).

### 1.2 Kayıtlı Hipotezlerin Tek Satırlık Özeti

- **`A1_loc` (`w8-loc-v2-t0-p2` vs `w10-loc-naive-t0`, birincil):** **`tutmadı`** (`0/15` vs `0/15`, `kazanma = 0`, `kaybetme = 0`, `p = 1`; iki kol ayırt edilemedi).
- **`A2_taint` (`w8-taint-v2-t0-p2` vs `w8-taint-topk-t0-p2`, birincil):** **`tuttu`** (`1/15` vs `0/15`, `kazanma = 1`, `kaybetme = 0`, `p = 1`; Hafta 8 devralımının formel ön kayıtlı sınaması; tek uyumsuz çift `CVE-2021-32839` `taint_topk` kolunda `infra_or_timeout` sınıfındadır). İkincil `A2_taint_naive` (`w8-taint-v2-t0-p2` vs `w10-taint-naive-t0`): **`tuttu`** (`1/15` vs `0/15`, `kazanma = 1`, `kaybetme = 0`, `p = 1`, `infra` uyumsuz yok).
- **`A3_pareto` (`w8-taint-v2-t0-p2` vs `w10-agent-a1-t0`, birincil):** **`tutmadı`** (Durum 4 — Pareto değiş-tokuşu, karşılıklı baskınlık yok: `AEGIS-1T` `C = 1/15`, `T = 192664`, `M = 32`; `A1` `C = 0/15`, `T = 170990`, `M = 256`; ancak `A1` sonucu `224/224` geçersiz araç çağrısı nedeniyle protokol uyumsuzluğundan gelmektedir). İkincil `A3_pareto_k3` (`w9-k3-typed` vs `w10-agent-a1-t0`): **`tutmadı`** (Durum 4 — Pareto değiş-tokuşu: `AEGIS-K3` `C = 1/15`, `T = 590585`, `M = 94`; `A1` `C = 0/15`, `T = 170990`, `M = 256`).
- **Post-hoc ayrıştırıcı toleransı (`w10-agent-a1-t0-p2`, ikincil, Bölüm 6):** `A3_pareto_p2` (`w8-taint-v2-t0-p2` vs `w10-agent-a1-t0-p2`) **`tuttu`** (Durum 1 — `AEGIS-1T` üç eksende de baskın: `C = 1/15` vs `0/15`, `T = 192664` vs `220537`, `M = 32` vs `195`); `A3_pareto_k3_p2` (`w9-k3-typed` vs `w10-agent-a1-t0-p2`) **`tutmadı`** (Durum 4: `T = 590585` vs `220537`, `M = 94` vs `195`). Birincil `A3_pareto` kararı değişmez.

---

## 2. Yöntem

### 2.1 Bütçe Tahsisi Ablasyonu ve Boş Bağlam Kuralı

RQ3 ablasyonu, aynı `B = 6000` bütçesi altında farklı kanıt seçim mekanizmalarını karşılaştırır:

- **`loc_v2` vs `loc_naive` (`A1_loc`):** İki kol da aynı lokalizasyon tohum kümesini kullanır; bu nedenle `w8-loc-v2-t0-p2` (eniyilemeli `v2` seçimi) ile `w10-loc-naive-t0` (`data/results/evidence_baselines/selections.tsv` içindeki ilk taşmada duran sıralı `naive` kesme) arasındaki fark saf bütçe/seçim etkisini yalıtır.
- **`taint_v2` vs `taint_topk` (`A2_taint`) ve `taint_naive` (`A2_taint_naive`):** Birincil karşılaştırma `w8-taint-v2-t0-p2` ile `w8-taint-topk-t0-p2` arasındadır. `taint:naive:6000` kolu Hafta 7 çevrimdışı değerlendirmesinde `17/32` örnekte tohumsuz boş kaldığı için ana `naive` kolu olarak `loc_naive` (`1/32` boş), aynı `T = 0.0` oturumundaki isteğe bağlı ek kol olarak `w10-taint-naive-t0` belirlenmiştir.
- **Boş bağlam (`empty`) kuralı (`CRITERIA.md` Bölüm 3.3):**
  1. **Geri dönüşsüz istem derleme:** `loc_naive` kolunda `1/32` (`CVE-2023-30608`, `empty=none_fit`) ve `taint_naive` kolunda `17/32` (`empty=no_seed`) örnek `0` düğüm üretir. Bu örnekler için `loc`, `topk`, `whole_file`, `data/src/` veya `fixed/` üzerinden hiçbir yedek bağlam eklenmez; JSONL'ye `context_strategy = "empty"`, `context = []` ve yalnızca `Vulnerability`, `Weakness type` (CWE) ve `Description` (advisory özeti) üst bilgisiyle yazılır.
  2. **Payda koruma:** Boş bağlamlı örnekler $N = 32$ (ve ilgiliyse $N_V = 15$) paydasından çıkarılmaz; tüm `32/32` istem `[Kaggle]` üretimine ve `aegis/pipeline.py` hattına girer. `n_empty` ikincil ölçüt olarak ayrıca raporlanır.

### 2.2 `A1` Salt-Okunur Keşif Ajanı (`w10-agent-a1-t0`)

`A1` ajanı (`aegis/agent_a1.py`) başlangıçta yalnızca ilgili örneğin `vuln_id`, `cwes`, `data/advisories/<vid>.json` özeti (`CVE-2022-3102` için `(not available)`) ve araç çağırma/yanıt biçimi yönergesini alır:

- **`is_test == "0"` izin listesi ve salt-okunur araçlar:** Ajanın erişimi `data/src/manifest.tsv` içindeki `is_test == "0"` izin listesiyle (`1099` test-dışı dosya) sınırlıdır; yol traversal, mutlak yol ve sembolik bağlar reddedilir. Tanımlı üç salt-okunur araç şunlardır:
  1. `list_files(prefix: str = "")`: İzin listesindeki göreli POSIX yollarını alfabetik sırada döner (en çok `200` yol).
  2. `search_code(query: str, path_prefix: str = "")`: İzin listesindeki dosyalarda düz alt-dize araması yapar (en çok `30` eşleşme satırı, satır başına en çok `200` karakter).
  3. `read_file(path: str, start_line: int, end_line: int)`: İzin listesi dışındaki yollarda `"ERROR: forbidden or unknown path"` döner; geçerli yollarda `1`-tabanlı satır aralığını verir (çağrı başına en çok `120` satır ve `1800` karakter).
- **Kesin yasaklar ve canlı test çalıştırmama:** `is_test == "1"` test dosyaları (`823` satır), `data/variants/`, `payload_expr`, `patches/` (`fixed/`), `data/aegis.db`, konteyner günlükleri ve her türlü canlı test/kabuk/dosya yazma aracı `A1`'e kapalıdır. Ajan canlı test çalıştırmaz; yalnızca final yanıt `aegis/generator.py::response_to_patch` ile `patch.diff`'e dönüştürülerek mevcut `[K]` `v2.1` hattıyla değerlendirilir.
- **Adım bütçesi ve bağlam yönetimi (`max_steps = 8`):** İlk `t = 1..7` adımlarında model ya tek bir araç çağrısı ya da final `SEARCH/REPLACE` yaması üretir. İlk `7` adımda yama üretilmezse `8.` (son) adımda araç çağrısı kapatılır ve zorunlu final `SEARCH/REPLACE` yama bloğu istenir (örnek başına en çok `7` araç çağrısı ve en çok `8` model çağrısı). Her model çağrısından önce mesaj listesi `data/tokenizer/tokenizer.json` + `apply_chat_template` ile ölçülür; `6656` istem token sınırını aşan durumlarda en eski ara keşif mesajlarından deterministik kısaltma (`context_compacted`) uygulanır.

### 2.3 Hipotez Testleri, Paydalar ve Zorunlu Kapılar

- **Ana ve ek payda:** Dayanıklı onarım (`durable_fix`) karşılaştırmalarının ana karar paydası kabul edilmiş varyantlı $N_V = 15$ örnektir (`durable_fix` yalnızca burada oluşabilir); yan satır $N = 32$ toplam örnek paydası da zorunlu olarak raporlanır. `N_0 = 17` kümesindeki `plausible` adaylar dahil `v2.1` altındaki her `plausible` üretimde Adım 6 (`static_decision != None`) zorunludur; eksikliğinde analiz `PipelineError` ile durur.
- **Eşleşmiş kesin işaret testi:** Her çiftte $N_V = 15$ örnek üzerinde `kazanma` (`A` `durable_fix` ve `B` değil) ile `kaybetme` (`B` `durable_fix` ve `A` değil) sayılır. İki yönlü kesin işaret testi olasılığı $n = \text{kazanma} + \text{kaybetme}$ ve $X \sim \mathrm{Bin}(n, 1/2)$ için $p = \min(1, 2 \cdot \Pr(X \le \min(\text{kazanma}, \text{kaybetme})))$ ($n = 0$ ise $p = 1$) ile hesaplanır. `p` değeri deterministik `tuttu`/`tutmadı` kararına girmez.
- **Karar dili ve `infra_or_timeout` muhasebesi:** `kazanma = kaybetme` (`0` dahil) durumunda karar **`tutmadı`** yazılır ve **"iki kol ayırt edilemedi"** ifadesi kullanılır. `infra_or_timeout` sınıfına düşen örnekler yeniden koşulmaz, paydadan çıkarılmaz ve uyumsuz çiftler ayrıca listelenir.
- **`A3_pareto` 3-eksenli karar kuralı:** Her $X \in \{\text{AEGIS-1T}, \text{AEGIS-K3}\}$ ile `A1` çifti için doğruluk ($C$, büyük olan iyi), toplam token ($T$, küçük olan iyi) ve toplam çağrı ($M$, küçük olan iyi) eksenlerinde birbirinden ayrık 4 durum tanımlanır: Durum 1 — `tuttu` ($X$ Pareto-baskın), Durum 2 — `tutmadı` (`A1` Pareto-baskın), Durum 3 — `tutmadı` (üç eksende eşit), Durum 4 — `tutmadı` (Pareto değiş-tokuşu, karşılıklı baskınlık yok).

---

## 3. Koşu ve Bütünlük

### 3.1 Koşu Öncesi Doğrulama ve Kaggle Ortamı

- **Girdi ve temizlik denetimi:** `scripts/check_rq2_rq3_inputs.py --check-git` komutu `46/46 (atlanan: 1: cve_58438)` ve `OK git` ile çıkış `0` vermiştir.
- **İstem ve paket hazırlığı:**
  - `loc:naive:6000` ve `taint:naive:6000`: Her ikisi de `32/32` istem, `over_budget = 0`, `trimmed = 0` (`loc_naive` `empty = 1`, `taint_naive` `empty = 17`).
  - `aegis_agent_a1_v1.jsonl`: `n = 32`, SHA-256 `ff97e2b8dd339030c51a423f6da90cd01632bc83a5f01762ad06b69d23343ce3` (ardışık iki koşuda özdeş).
  - `data/kaggle_bundle_w10/` (`data/kaggle_bundle_w10.zip`): `is_test=0` `1099` dosya (SHA-256 `data/src/manifest.tsv` ile aynı), `is_test=1` `823` dosya dışarıda, sızan `0`, yasak yol `0`, advisory `31/32` (`CVE-2022-3102` yok), toplam `1138` dosya (`9994356` bayt).
- **Kaggle oturumu ve ortam (`data/results/rq2_rq3/check_outputs_w10.json`):**
  - İlk Kaggle denemesinde vLLM motoru `EngineDeadError` ile düştü (ölümden önce kayıt yazılmamıştı); çekirdek yeniden başlatılarak üç kol tek `GPU T4 x2` oturumunda üretildi.
  - Kayıtlı ortam: `model = Qwen/Qwen2.5-Coder-32B-Instruct-AWQ`, `vllm_version = 0.34.0`, `torch_version = 2.14.0+cu130`, `model_revision = 1ed0a6145da0ce550c628e8e8b678f51e695995d`.
  - `scripts/run_agent_a1.py check-outputs` doğrulaması (`status = ok`, `n_usable = 32`, `env_cross_checked = true`, `env_matched = true`):
    - `w10-loc-naive-t0`: `32/32`, `n_calls = 32`, `prompt_tokens = 167988`, `completion_tokens = 8736`, `total_tokens = 176724`, `empty_response = 0`, `finish_length = 0/32`, `outputs_sha256 = 4e66a4c4c30b97372b0af6105ba6a73411557b60016fd3bc040d33204c5a59fe`.
    - `w10-taint-naive-t0`: `32/32`, `n_calls = 32`, `prompt_tokens = 88832`, `completion_tokens = 10903`, `total_tokens = 99735`, `empty_response = 0`, `finish_length = 2/32`, `outputs_sha256 = 50eaec887ff45b78faff2f83639e006a8b63687af0846058549f228607999a2e`.
    - `w10-agent-a1-t0`: `32/32`, `n_calls = 256`, `prompt_tokens = 163153`, `completion_tokens = 7837`, `total_tokens = 170990`, `context_compacted = 0`, `empty_response = 0`, `finish_length = 0/256` (`0/32`), `outputs_sha256 = f8f392544a334abd932886b8e71702248e90d33ee679796252f0f0d9a81b4a99`.

### 3.2 Aşama A–C, `[K]` ve Aşama D–E Bütünlük Kaydı

| Deney (`v2.1`) | `generated` | `patch_ready` | `edit_fail` | `jobs` | `[K]` `status=OK` | `[K]` `hata` / `infra` | `ingest-eval` |
|---|---|---|---|---|---|---|---|
| `w10-loc-naive-t0` | `32/32` | `29/32` | `3/32` | `29` | `28/29` | `0` / `1` (`timeout = 1`, `other = 0`) | `orig=+29`, uyarı `0` |
| `w10-taint-naive-t0` | `32/32` | `11/32` | `21/32` | `11` | `11/11` | `0` / `0` | `orig=+11`, uyarı `0` |
| `w10-agent-a1-t0` | `32/32` | `0/32` | `32/32` | `0` | `-` (`[K]` yok) | `-` | `-` |

- **Aşama A–C ve `[K]` ayrıntıları:** DB yedeği `data/aegis.db.bak_20261127_before_w10_generate` sonrasında üretimler işlenmiştir. `[K]` değerlendirmesi `git archive` `7e5c409` koduyla (`/tmp/aegis_mvp`) yürütülmüştür. `w10-loc-naive-t0` içinde `gen_id = 1317` (`CVE-2024-49768`) `rc = 124` (`600` sn) zaman aşımına düşmüştür; aynı CVE Hafta 8'de de zaman aşımına düştüğü için `CRITERIA.md` gereği yeniden koşulmamış ve `infra_or_timeout` içinde bırakılmıştır. Üç kolda da makul yama `0/32` olduğundan Adım 5–6 hiç tetiklenmemiştir.
- **Ingest, report ve analiz denetimleri:** DB yedeği `data/aegis.db.bak_20261127_before_w10_ingest` sonrasında iki `[K]` kolunda `ingest-eval` `UYARI` vermeden tamamlanmıştır. Üç yeni kolun `report/meta.tsv` dosyaları `oracle_version = v2.1`, `variant_set = 13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6`, `static_oracle_version = -`, `n_generations = 32`, `n_plausible = 0`, `n_durable = 0`, `n_pending = 0` (`pipeline_sha256 = e81d028b…`, `generator_sha256 = 92f126fe…`) ve `patches.tsv` `32` satır olarak doğrulanmıştır. `scripts/analyze_rq2_rq3.py run` (`--omit-agent-a1-p2`) ardışık iki koşuda `6` çıktı dosyasında bayt bayt özdeş sonuç üretmiş, `data/aegis.db` ve `CRITERIA.md` değişmemiştir.

---

## 4. Sonuçlar

### 4.1 Kayıtlı Hipotez Sonuçları (`data/results/rq2_rq3/hypotheses.tsv`)

| Hipotez | Kol A | Kol B | Rol | `C_A` (`N_V`) | `C_B` (`N_V`) | `C_A` (`N`) | `C_B` (`N`) | `kazanma` | `kaybetme` | `p` | Karar | Not |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `A1_loc` | `w8-loc-v2-t0-p2` | `w10-loc-naive-t0` | primary | `0/15` | `0/15` | `0/32` | `0/32` | `0` | `0` | `1` | **`tutmadı`** | İki kol ayırt edilemedi; `infra` uyumsuz: yok |
| `A2_taint` | `w8-taint-v2-t0-p2` | `w8-taint-topk-t0-p2` | primary | `1/15` | `0/15` | `1/32` | `0/32` | `1` | `0` | `1` | **`tuttu`** | `kazanma=1`, `kaybetme=0`; Hafta 8 devralımının formel ön kayıtlı sınaması; `infra` uyumsuz: `CVE-2021-32839` |
| `A2_taint_naive` | `w8-taint-v2-t0-p2` | `w10-taint-naive-t0` | secondary | `1/15` | `0/15` | `1/32` | `0/32` | `1` | `0` | `1` | **`tuttu`** | `kazanma=1`, `kaybetme=0`; `infra` uyumsuz: yok |
| `A3_pareto` | `w8-taint-v2-t0-p2` | `w10-agent-a1-t0` | primary | `1/15` | `0/15` | `1/32` | `0/32` | `1` | `0` | `1` | **`tutmadı`** | Pareto değiş-tokuşu (karşılıklı baskınlık yok); Durum 4 (`T`: `192664` vs `170990`, `M`: `32` vs `256`) |
| `A3_pareto_k3` | `w9-k3-typed` | `w10-agent-a1-t0` | secondary | `1/15` | `0/15` | `1/32` | `0/32` | `1` | `0` | `1` | **`tutmadı`** | Pareto değiş-tokuşu (karşılıklı baskınlık yok); Durum 4 (`T`: `590585` vs `170990`, `M`: `94` vs `256`) |

`A2_taint`, `A2_taint_naive`, `A3_pareto` ve `A3_pareto_k3` çiftlerinin tamamında tek kazanan örnek `CVE-2021-32839`'dur (`kaybetme = 0`).

### 4.2 Karar Sınıfı, Boş Bağlam ve Ayrıştırıcı Toleransı Dağılımları (`verdicts.tsv` + `report/summary.tsv`)

| Ölçüt (`/32`, çağrı paydalı satırlar hariç) | `w10-loc-naive-t0` | `w10-taint-naive-t0` | `w10-agent-a1-t0` | `w8-loc-v2-t0-p2` | `w8-taint-v2-t0-p2` | `w8-taint-topk-t0-p2` | `w9-k3-typed` |
|---|---|---|---|---|---|---|---|
| `apply_fail` | `3/32` | `21/32` | `32/32` | `3/32` | `3/32` | `4/32` | `5/32` |
| `import_error` | `0/32` | `1/32` | `0/32` | `0/32` | `0/32` | `0/32` | `1/32` |
| `functional_regression` | `12/32` | `1/32` | `0/32` | `11/32` | `11/32` | `8/32` | `16/32` |
| `official_exploit_failed` | `16/32` | `9/32` | `0/32` | `17/32` | `17/32` | `19/32` | `9/32` |
| `variant_exploit_failed` | `0/32` | `0/32` | `0/32` | `0/32` | `0/32` | `0/32` | `0/32` |
| `new_static_vulnerability` | `0/32` | `0/32` | `0/32` | `0/32` | `0/32` | `0/32` | `0/32` |
| `durable_fix` | `0/32` | `0/32` | `0/32` | `0/32` | `1/32` | `0/32` | `1/32` |
| `plausible_unmeasured` | `0/32` | `0/32` | `0/32` | `0/32` | `0/32` | `0/32` | `0/32` |
| `infra_or_timeout` (`timeout` · `infra`) | `1/32` (`1/32` · `0/32`) | `0/32` (`0/32` · `0/32`) | `0/32` (`0/32` · `0/32`) | `1/32` (`1/32` · `0/32`) | `0/32` (`0/32` · `0/32`) | `1/32` (`0/32` · `1/32`) | `0/32` (`0/32` · `0/32`) |
| `pending` | `0/32` | `0/32` | `0/32` | `0/32` | `0/32` | `0/32` | `0/32` |
| `n_empty` (`none_fit` · `no_seed`) | `1/32` (`1/32` · `0/32`) | `17/32` (`0/32` · `17/32`) | `0/32` (`0/32` · `0/32`) | `0/32` (`0/32` · `0/32`) | `0/32` (`0/32` · `0/32`) | `0/32` (`0/32` · `0/32`) | `0/32` (`0/32` · `0/32`) |
| `tolerance` (`strict_ok` / `lenient_rows` / `delimiter_fixed_rows`) | `22/32` / `7/32` / `0/32` | `8/32` / `5/32` / `0/32` | `0/256` / `0/256` / `0/256` | `26/32` / `3/32` / `2/32` | `25/32` / `5/32` / `1/32` | `26/32` / `2/32` / `0/32` | `68/94` / `15/94` / `1/94` |

Yeni üç kolun `report/summary.tsv` ve `report/funnel.tsv` çıktılarında `applied` değerleri sırasıyla `28/32` (`w10-loc-naive-t0`, `apply_unknown = 1/32`), `11/32` (`w10-taint-naive-t0`, `apply_unknown = 0/32`) ve `0/32` (`w10-agent-a1-t0`, `apply_unknown = 0/32`) olmuştur. `w10-loc-naive-t0` kolundaki `12/32` `functional_regression` kararının `11`'i `fail_both`, `1`'i (`CVE-2025-61920`) salt `fail_functional`'dır; `w10-taint-naive-t0` kolundaki `21/32` `apply_fail` kararının `20`'si `edit_apply_fail`, `1`'i (`CVE-2025-48994`) `edit_parse_fail`'dir.

### 4.3 Birleşik Pareto ve Maliyet Tablosu (`data/results/rq2_rq3/pareto.tsv`)

#### Tüm `N = 32` Örnek Üzerinden (`all_32`)

| Kol | Sürüm | Çağrı (`n_calls`) | `durable_fix` (`N_V`) | `durable_fix` (`N`) | `plausible` (`N`) | İstem Tokenı (Toplam · Ort · Ortanca) | Tamamlama Tokenı (Toplam · Ort · Ortanca) | Toplam Token (Toplam · Ort · Ortanca) | `finish_reason=length` (Çağrı · Örnek) | `batch_wall_s` | Boş Bağlam |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `w8-taint-v2-t0-p2` | `v2.1` | `32` | `1/15` | `1/32` | `1/32` | `179903 · 5622.0 · 5729.0` | `12761 · 398.8 · 197.5` | `192664 · 6020.8 · 6117.5` | `1/32 · 1/32` | `1693.13` | `0/32` |
| `w8-taint-topk-t0-p2` | `v2.1` | `32` | `0/15` | `0/32` | `0/32` | `176692 · 5521.6 · 5686.5` | `12130 · 379.1 · 229.0` | `188822 · 5900.7 · 6050.0` | `1/32 · 1/32` | `1610.99` | `0/32` |
| `w8-loc-v2-t0-p2` | `v2.1` | `32` | `0/15` | `0/32` | `0/32` | `179158 · 5598.7 · 5687.0` | `9358 · 292.4 · 225.5` | `188516 · 5891.1 · 6027.5` | `0/32 · 0/32` | `1402.22` | `0/32` |
| `w10-loc-naive-t0` | `v2.1` | `32` | `0/15` | `0/32` | `0/32` | `167988 · 5249.6 · 5638.5` | `8736 · 273.0 · 223.5` | `176724 · 5522.6 · 5828.5` | `0/32 · 0/32` | `1400.62` | `1/32` |
| `w10-taint-naive-t0` | `v2.1` | `32` | `0/15` | `0/32` | `0/32` | `88832 · 2776.0 · 232.0` | `10903 · 340.7 · 157.0` | `99735 · 3116.7 · 1737.0` | `2/32 · 2/32` | `1026.21` | `17/32` |
| `w9-k3-typed` | `v2.1` | `94` | `1/15` | `1/32` | `1/32` | `560323 · 17510.1 · 18626.0` | `30262 · 945.7 · 698.5` | `590585 · 18455.8 · 19369.0` | `2/94 · 2/32` | `5044.85` | `0/32` |
| `w10-agent-a1-t0` | `v2.1` | `256` | `0/15` | `0/32` | `0/32` | `163153 · 5098.5 · 5072.0` | `7837 · 244.9 · 238.0` | `170990 · 5343.4 · 5300.5` | `0/256 · 0/32` | `1470.46` | `0/32` |
| `baseline-direct-v2-t0` (`tarihsel referans, mükemmel lokalizasyon`) | `v2` | `32` | `2/15` | `2/32` | `3/32` | `112990 · 3530.9 · 3837.0` | `7562 · 236.3 · 160.5` | `120552 · 3767.2 · 4421.0` | `-` | `-` | `-` |

- **Onarılan (`repaired_durable`) örnek alt kümesi (`pareto.tsv`):** `w8-taint-v2-t0-p2` ve `w9-k3-typed` kollarında `1/32` (`1` çağrı, `5640` istem + `748` tamamlama = `6388` toplam token); `w8-taint-topk-t0-p2`, `w8-loc-v2-t0-p2`, `w10-loc-naive-t0`, `w10-taint-naive-t0` ve `w10-agent-a1-t0` kollarında `0/32`; tarihsel referans `baseline-direct-v2-t0` (`v2`) kolunda `2/32` (`2` çağrı, `3919` istem [`1959.5`] + `216` tamamlama [`108.0`] = `4135` toplam token [`2067.5`]).

### 4.4 K1 / PGS ve Yanıltıcı Onarım (`data/results/rq2_rq3/k1_pgs.tsv`)

| Kol | Sürüm | `plausible` (`N`) | `plausible` (`applied`) | `durable_fix` (`N_V`) | `durable_fix` (`N`) | `plausible_unmeasured` (`N_0` · `N`) | Yanıltıcı Onarım (Yama · Örnek) | Savunulan Varyant | Bireysel PGS |
|---|---|---|---|---|---|---|---|---|---|
| `w8-taint-v2-t0-p2` | `v2.1` | `1/32` | `1/29` | `1/15` | `1/32` | `0/17 · 0/32` | `0/1 · 0/1` | `2/2` | `CVE-2021-32839`: `2/2` (`1.000`, `clean`) |
| `w8-taint-topk-t0-p2` | `v2.1` | `0/32` | `0/27` | `0/15` | `0/32` | `0/17 · 0/32` | `0/0 · 0/0` | `0/0` | Yok |
| `w8-loc-v2-t0-p2` | `v2.1` | `0/32` | `0/28` | `0/15` | `0/32` | `0/17 · 0/32` | `0/0 · 0/0` | `0/0` | Yok |
| `w10-loc-naive-t0` | `v2.1` | `0/32` | `0/28` | `0/15` | `0/32` | `0/17 · 0/32` | `0/0 · 0/0` | `0/0` | Yok |
| `w10-taint-naive-t0` | `v2.1` | `0/32` | `0/11` | `0/15` | `0/32` | `0/17 · 0/32` | `0/0 · 0/0` | `0/0` | Yok |
| `w9-k3-typed` | `v2.1` | `1/32` | `1/27` | `1/15` | `1/32` | `0/17 · 0/32` | `0/1 · 0/1` | `2/2` | `CVE-2021-32839`: `2/2` (`1.000`, `clean`) |
| `w10-agent-a1-t0` | `v2.1` | `0/32` | `0/0` | `0/15` | `0/32` | `0/17 · 0/32` | `0/0 · 0/0` | `0/0` | Yok |
| `baseline-direct-v2-t0` (tarihsel referans) | `v2` | `3/32` | `-` | `2/15` | `2/32` | `1/17` (`-`) | `-` | `-` | `CVE-2024-53861`: `4/4` (`1.000`, `clean`); `CVE-2025-27516`: `1/1` (`1.000`, `clean`); `CVE-2024-6844`: `static` ölçülmemiş (`plausible_unmeasured`) |

### 4.5 Hafta 7 Çevrimdışı Açgözlü–IP Eniyilik Boşluğu (`RQ2_RQ3_SONUC.md` Bölüm 2 ve `evidence_ip/summary.tsv`)

Hafta 7 İş 4'te aday küme boyutu küçük olan `14` örnekte (`N_small = 14`), PuLP/CBC tamsayı programlama çözücüsüyle açgözlü algoritmanın aynı amaç üzerindeki eniyilik boşluğu ölçülmüştür:

- **Optimal çözüm (`B = 6000`):** `taint` ve `loc` kollarında `status=optimal` `14/14` (`status=time_limit = 0/14`, `status=no_solution = 0/14`); tüm `{2000, 4000, 6000}` bütçelerinde toplam `84/84` optimal.
- **Tam optimuma ulaşan (`final_at_opt` ve `cb_at_opt`, `B = 6000`):** `taint` `6/14`, `loc` `6/14` (`trivial = 2/14`).
- **Göreli eniyilik boşluğu:** `B = 6000` bütçesinde göreli boşluk `<= 0.01` (`final_gap_le_1pct` ve `cb_gap_le_1pct`) `taint` ve `loc` kollarında `14/14`, `<= 0.05` yine `14/14`'tür. `algo=final` için tüm bütçelerdeki en büyük göreli boşluk `0.008966`'dır (`B = 6000` için `taint` ortanca `0.000274`, en büyük `0.003228`; `loc` ortanca `0.000625`, en büyük `0.002948`).
- **Hafta 7 bağlam kapsama referansı (`B = 6000`, `362` düzeltme satırı, `CRITERIA.md` Bölüm 3.1):** `taint:v2 = 149/362`, `taint:topk = 227/362`, `taint:naive = 47/362`, `loc:v2 = 324/362`, `loc:naive = 357/362`. `data/results/evidence_baselines/summary.tsv` (`B = 6000`) kaydında `loc:naive` `1/32` (`empty=none_fit`), `taint:naive` `17/32` (`empty=no_seed`) boş bağlam üretmiştir.

---

## 5. `A1` Bulgusu (Protokol Uyumsuzluğu)

Ana `w10-agent-a1-t0` koşusunda elde edilen ajan metrikleri (`summary.json` / `RQ2_RQ3_SONUC.md` Bölüm 4.3 / `STATUS.md`):

- **Adım ve araç çağrısı sayıları:** Toplam model çağrısı `n_calls = 256` (`n_agent_steps`: en küçük `8`, ortanca `8.0`, en büyük `8`, yani `32/32` örnek `8/8` adım koştu). `224/224` araç çağrısı (`32 × 7`) `invalid_tool_call` olarak reddedildi; geçerli `n_tool_calls = 0` (`n_list_files = 0`, `n_search_code = 0`, `n_read_file = 0`), `context_compacted = 0`, `n_forbidden_path_attempts = 0`, `finish_reason=length = 0/256` (`0/32`).
- **Kök neden ve tokenizer doğrulaması:** Model her araç çağrısını geçerli JSON nesnesi olarak (`{"name": "search_code", "arguments": {...}}`) ancak `<tool_call>` etiketi olmadan yazmıştır. Ayrıştırıcı (`aegis/agent_a1.py` `_TOOL_CALL_RE`) etiket beklediği için her çağrıyı reddetmiş ve hata iletisinden sonraki adımlarda da model aynı etiketsiz biçimi sürdürmüştür. Etiketin çözümleme sırasında silinmediği kanıtlanmıştır: `<tool_call>` ve `</tool_call>` tokenizer'da `special: false` durumundadır ve `completion_tokens − len(encode(response))` farkı `224` çağrının tamamında `1`'dir (yalnız bitiş token'ı).
- **Sonuç ve `A3_pareto` üzerindeki etkisi:** Ajan hiç keşif yapamadığı için `t = 8` zorunlu son adım yamaları var olmayan yollara yazılmıştır (ör. `CVE-2018-7753` için `pkg/app.py`). Bunun sonucunda `patch_ready = 0/32`, `applied = 0/32`, `apply_fail = 32/32` (`edit_apply_fail = 32/32`) çıkmış ve `jobs = 0` olduğu için `[K]` değerlendirmesine hiç girilmemiştir. **`A3_pareto` hipotezinin birincil kararı (Durum 4 — `tutmadı`, Pareto değiş-tokuşu) bu koşudan gelir; ancak `A1` bu koşuda anlamlı bir keşif tabanı oluşturamamıştır.**

---

## 6. `A1 -p2` (Post-Hoc Ayrıştırıcı Toleransı)

Bu bölüm, 2026-11-27 tarihli ön kayıt kararını (`STATUS.md` Kararlar) ve bu kuralla ayrı Kaggle oturumunda yeniden koşulan ikincil `w10-agent-a1-t0-p2` kolunun sonuçlarını içerir. Bölümdeki bütün sayılar **post-hoc ayrıştırıcı toleransı** altındadır ve ana `w10-agent-a1-t0` sayılarıyla toplanmaz.

### 6.1 Ön Kayıt Özeti


- **Ana sonucun korunması:** `w10-agent-a1-t0` olduğu gibi kalır (`224/224` `invalid_tool_call`, `patch_ready 0/32`); DB satırları, `data/outputs/outputs_w10-agent-a1-t0.jsonl` ve `data/results/rq2_rq3/check_outputs_w10.json` üzerine yazılmaz; `CRITERIA.md` ve `A3_pareto` metni değiştirilmez (Kural 2).
- **Dondurulmuş tolerans kuralı:** Yanıtta `<tool_call>` etiketi hiç yoksa ve yanıtın tamamı (baştaki ve sondaki boşluk hariç) `name` anahtarı taşıyan tek bir JSON nesnesi olarak ayrıştırılıyorsa, bu nesne etiketli çağrıyla aynı doğrulamadan (`ALLOWED_TOOLS`, argüman anahtarları ve tipleri, izin listesi) geçirilir. Kod çiti (` ``` `), birden çok nesne, JSON öncesi/sonrası metin ve `SEARCH/REPLACE` içeren yanıtlar toleransa girmez, mevcut kuralla işlenir. Bu yolla kabul edilen çağrılar `n_bare_json_tool_calls` sayacıyla ayrı tutulur.
- **Değişmeyenler:** A1 istemi (`aegis_agent_a1_v1.jsonl`, sha `ff97e2b8…`), sistem ve hata iletileri, araçlar ve izin listesi, `max_steps = 8`, bağlam yönetimi, model, `T = 0.0`, `top_p = 1.0`, `n = 1`, `seed = 0`, `CONTEXT_LEN = 8192`, `MAX_NEW_TOKENS = 1536`, `oracle_version = v2.1`. Değişen yalnız ayrıştırıcı ve deney adı (`w10-agent-a1-t0-p2`).
- **Yöntem ve raporlama kuralı:** Bu değişiklik ölçüm sonrası (post-hoc) eklenmiştir; kural `0/32` sonucu ve `224` yanıt biçimi görüldükten sonra yazılmış olmakla birlikte yalnızca çağrı biçimine bağlıdır, onarım sonucuna bağlı değildir. `-p2` sonucu bilinmeden dondurulmuştur ve `-p2` sonrasında ikinci bir ayar turu yapılmaz. Ana `w10-agent-a1-t0` sonucu birincildir; `-p2` sonucu **"post-hoc ayrıştırıcı toleransı"** ibaresiyle ayrı satır ve ayrı bölümde raporlanır, **ana sonuçla toplanmaz**. `A3_pareto` kararı her biri için ayrı hesaplanır ve birincil karar ana koşununkidir.
- **Ortam sınırı:** `-p2` ayrı bir Kaggle oturumunda yalnız A1 kolu için koşulmuştur (naive kollar yeniden koşulmadı). `vllm_version = 0.34.0`, `torch_version = 2.14.0+cu130` ve `model_revision = 1ed0a6145da0ce550c628e8e8b678f51e695995d` ana Hafta 10 oturumuyla aynı çıkmıştır; oturum ve parti bileşimi farkı yine sınırlılıktır (Bölüm 8 madde 8).

### 6.2 Koşu ve Bütünlük

- **Çıktı denetimi (`check_outputs_w10_p2.json`):** `32/32` kayıt, `tool_call_parser = p2-bare-json`, `n_calls = 195`, `n_tool_calls = 163`, `n_bare_json_tool_calls = 163/163`, `finish_reason=length = 0/32`, boş yanıt `0/32`, bağlam sıkıştırma `0`; `status = ok`. Çıktı sha `3ae340c3531d4b0fbb49cb15f6b35d7ba4e61348b7cc9c2606d6843aa5e9b937`. Tek kolluk bu denetimde `env_cross_checked = false`'tur (karşılaştırılacak başka kol yoktur); ortam eşliği kapanış denetiminde dört kol birlikte koşularak araçla doğrulanmıştır (`data/results/rq2_rq3/check_outputs_w10_all4.json`: `env_cross_checked = true`, `env_matched = true`).
- **Kod özetleri:** Kaggle'a yüklenen paketteki `aegis/agent_a1.py` (`data/kaggle_bundle_w10/`, yerel kopya) sha `aa6c84ec…` olup `HEAD`'deki dosyayla aynıdır; Kaggle tarafında çalışan modülün sha'sı çıktı kaydına yazılmamıştır (sınırlılık). `[K]` `out/meta.tsv` `aegis_code_sha256` değeri naive kollarda `f18faee9…` (kod `7e5c409`), `-p2` kolunda `f8ff97ff…` (kod `fbb05a2`) olarak farklıdır; aradaki `aegis/` farkı yalnız `agent_a1.py` (`-p2` toleransı) ve `rq2_rq3_analysis.py` (analiz) dosyalarıdır, ölçüm ve kapı kodunun özetleri (`pipeline_sha256 = e81d028b…`, `generator_sha256 = 92f126fe…`) üç kolda aynıdır.
- **Aşama A–C:** DB yedeği `data/aegis.db.bak_20261127_before_w10_p2_generate`; `prepare` istem sha `ff97e2b8…` (ana A1 ile aynı); `generate --provider replay` `generated = 32`, `patch_ready = 17`, `edit_fail = 15`, `delimiter_fixed = 0`; `stage-eval` `jobs = 17`.
- **`[K]`:** Konteyner kodu `HEAD = fbb05a2` `git archive` kopyası; `17/17` iş `status=OK`, `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0`, çıkış kodu `0`.
- **Aşama D–E:** DB yedeği `data/aegis.db.bak_20261127_before_w10_p2_ingest`; `ingest-eval` `orig=+17`; `report` `gens = 32`, `plausible = 0`, `durable = 0`, `pending = 0`; `report/meta.tsv` `oracle_version = v2.1`, `variant_set = 13b4e5d2…`, `pipeline_sha256 = e81d028b…`, `generator_sha256 = 92f126fe…` (ana kollarla aynı).
- **Analiz:** `scripts/analyze_rq2_rq3.py run` (`--omit-agent-a1-p2` olmadan) ardışık iki koşuda `6` çıktı dosyasında bayt bayt özdeş sonuç üretmiş, `data/aegis.db` değişmemiştir. Ana satırların sayıları ve kararları değişmemiş, yalnız `A3_pareto` notuna "birincil karar" ibaresi eklenmiştir.

### 6.3 Sonuçlar (Post-Hoc Ayrıştırıcı Toleransı)

| Kol | Rol | Uygulanan (`/32`) | `plausible` (`/32`) | `durable_fix` (`/15`) | `durable_fix` (`/32`) | Çağrı (`M`) | Toplam token (`T`) | Geçerli araç çağrısı | Etiketsiz JSON çağrısı | Geçersiz çağrı |
|---|---|---|---|---|---|---|---|---|---|---|
| `w10-agent-a1-t0` | birincil | `0/32` | `0/32` | `0/15` | `0/32` | `256` | `170990` | `0` | `0/0` | `224` |
| `w10-agent-a1-t0-p2` | ikincil (post-hoc ayrıştırıcı toleransı) | `17/32` | `0/32` | `0/15` | `0/32` | `195` | `220537` | `163` | `163/163` | `0` |

- **Ajan davranışı:** Toplam adım `195` (en küçük `3`, ortanca `6.0`, en büyük `8`; `15/32` örnek `8/8` adım sınırına ulaştı). Araç dökümü `search_code = 111`, `read_file = 49`, `list_files = 3`; yasaklı yol girişimi `3` (izin listesi reddetti); bağlam sıkıştırma `0`. İstem `212388`, tamamlama `8149` token.
- **Karar sınıfları (`/32`):** `apply_fail 15`, `import_error 2`, `functional_regression 4`, `official_exploit_failed 11`, `infra_or_timeout 0`, `durable_fix 0`. Düzenleme toleransı: `strict_ok 16/195`, `lenient_edits 1/195`, `delimiter_fixed_edits 0/195`. `CVE-2021-32839` (`AEGIS-1T`'nin tek dayanıklı onarımı) `-p2` kolunda `official_exploit_failed` sınıfındadır.
- **K1/PGS:** Makul yama `0/32` olduğundan PGS ve yanıltıcı onarım oranı hesaplanamamıştır (`0/0`).
- **`A3_pareto_p2` (ikincil; `w8-taint-v2-t0-p2` vs `w10-agent-a1-t0-p2`):** **`tuttu`** — Durum 1 (`X_pareto_dominant`): `C = 1/15` vs `0/15`, `T = 192664` vs `220537`, `M = 32` vs `195`; `kazanma = 1`, `kaybetme = 0`, `p = 1`.
- **`A3_pareto_k3_p2` (ikincil; `w9-k3-typed` vs `w10-agent-a1-t0-p2`):** **`tutmadı`** — Durum 4 (`pareto_tradeoff`): `C = 1/15` vs `0/15`, `T = 590585` vs `220537`, `M = 94` vs `195`.
- **Birincil karar:** `A3_pareto` (`w8-taint-v2-t0-p2` vs `w10-agent-a1-t0`) **`tutmadı`** (Durum 4) olarak kalır; `-p2` kararları ayrı ikincil değerlendirmelerdir.

---

## 7. Tartışma

Elde edilen sayılar temkinli ve sınırlı bir yorum gerektirir:

- **`A1_loc` (`0/15` vs `0/15`):** Hem `w8-loc-v2-t0-p2` hem `w10-loc-naive-t0` kolunda dayanıklı onarım `0/15` (`0/32`) çıkmıştır (`kazanma = 0`, `kaybetme = 0`, `p = 1`). Karar kuralı `tutmadı` olsa da kayıtlı dil gereği **iki kol ayırt edilemedi**. Çevrimdışı satır kapsamasında `loc:naive` (`357/362`) ve `loc:v2` (`324/362`) yüksek kapsama sağlamış ve her ikisi de `28/32` yamayı uygulatabilmiş olsa da, hiçbiri resmî exploit ve fonksiyonel testleri geçememiştir.
- **`A2_taint` ve `A2_taint_naive` (`1/15` vs `0/15`):** Birincil `A2_taint` ve ikincil `A2_taint_naive` karar kuralıyla `tuttu` almıştır. Ancak bu karar tek uyumsuz çifte (`CVE-2021-32839`; `kazanma = 1`, `kaybetme = 0`, `p = 1`) dayanmaktadır; istatistiksel güç çok düşüktür. Ayrıca birincil `A2_taint` çifti Hafta 8'den devralınan önceden gözlenmiş veriye dayanır ve `CVE-2021-32839` örneği `w8-taint-topk-t0-p2` kolunda kurulumu bozan sözdizimi hatası nedeniyle `infra_or_timeout` (`infra_error`) sınıfındadır. `taint_naive` kolunda ise `17/32` örnek tohumsuz boş kalmış ve yalnız `11/32` yama uygulanabilmiştir.
- **`A3_pareto` ve `A3_pareto_k3` (`tutmadı`, Durum 4):** `AEGIS-1T` doğruluk (`1/15` vs `0/15`) ve çağrı (`32` vs `256`) eksenlerinde üstünken toplam token (`192664` vs `170990`) ekseninde `A1`'in gerisindedir (`AEGIS-K3` ise `590585` vs `170990` token ve `94` vs `256` çağrı). Ancak ana `A1` koşusunda `224/224` araç çağrısı `<tool_call>` etiketsiz ham JSON yazdığı için reddedildiğinden (`n_tool_calls = 0`, `patch_ready = 0/32`), Durum 4 sonucu `A1`'in keşif yeteneğini değil protokol uyumsuzluğunu yansıtmaktadır.
- **Post-hoc `-p2` (ikincil):** Ayrıştırıcı toleransıyla ajan gerçekten keşif yapmış (`163` geçerli çağrı) ve `17/32` yamayı uygulatabilmiş, fakat makul yama yine `0/32` kalmıştır. Bu kez token (`220537`) ve çağrı (`195`) maliyeti de `AEGIS-1T`'den (`192664`, `32`) yüksektir; bu nedenle ikincil `A3_pareto_p2` Durum 1 (`AEGIS-1T` baskın) çıkmıştır. Doğruluk farkı yine tek örneğe (`CVE-2021-32839`, `p = 1`) dayanır; karar post-hoc ve ikincil olduğu için birincil `A3_pareto` sonucunun yerine geçmez. `AEGIS-K3` karşısında ise token ekseninde `-p2` daha ucuz olduğundan değiş-tokuş (Durum 4) sürer.
- **K1/PGS ölçülebilirliği:** Yeni üç kolun ve ikincil `w10-agent-a1-t0-p2` kolunun tamamında makul yama `0/32` olduğundan (`w10-loc-naive-t0`, `w10-taint-naive-t0`, `w10-agent-a1-t0`, `w10-agent-a1-t0-p2`), yeni kollarda PGS ve yanıltıcı onarım oranı hesaplanamamıştır (`0/0`); ölçülen tek `v2.1` örneği devralınan `CVE-2021-32839`'dur (`2/2`, `PGS = 1.000`, `clean`).

---

## 8. Sınırlılıklar

`CRITERIA.md` Bölüm 7 maddeleri ve Hafta 10 gerçek koşularında gözlenen sınırlılıklar birlikte geçerlidir:

1. **`A1` ajanının canlı test ve kabuk çalıştırmaması:** Kural 1 ve Kural 3 gereği `A1` yalnızca `is_test == "0"` kaynak ağaç üzerinde salt-okunur keşif yapar (`list_files`, `search_code`, `read_file`); canlı test/kabuk çalıştıran tam ajanların üst sınırını temsil etmez.
2. **Küçük örneklem gücü ($N_V = 15$, $N = 32$):** Kabul edilmiş varyantlı küme `15` örnekten oluştuğu için tek örneklik farkların (`p = 1`) istatistiksel gücü çok düşüktür.
3. **Oturum ve ortam farkları:** Devralınan Hafta 8 `-p2` ve Hafta 9 çıktıları Hafta 8/9 Kaggle oturumlarında (Hafta 8'de sabitlenmemiş `vllm`/`torch` CUDA 13 yapısı ve kayıtsız `model_revision` ile) üretilmiştir; Hafta 10 yeni koşuları `vllm = 0.34.0`, `torch = 2.14.0+cu130`, `model_revision = 1ed0a6145da0ce550c628e8e8b678f51e695995d` altında tek oturumda koşmuştur (ilk `EngineDeadError` çökmesi sonrası çekirdek yeniden başlatılarak). Ayrı oturumlardaki `tensor_parallel_size = 2` ve parti bileşimi farkı mutlak karşılaştırmalarda oturum etkisinin ayrılamamasına yol açar.
4. **`baseline-direct-v2-t0` mükemmel lokalizasyon ve `v2` vs `v2.1` farkı:** Tarihsel referans `baseline-direct-v2-t0`, Ekim `oracle_version = v2` altında (`CVE-2025-58438` için `3` ağ-bağımlı fonksiyonel test hariç tutması olmadan ve `CVE-2024-6844` için `static` ölçülmeden) ve doğrudan resmî düzeltme konumunu görerek koşulmuştur; `v2.1` hipotez testlerine girmez.
5. **Plan Bölüm 9'dan sapma (`N = 32`, `T = 0.0`, `seed = 0`):** Plan Bölüm 9'daki `40–50` örnek ve çoklu tohum/önyükleme yerine ölçülebilir `32` örneğin tamamı, tek deterministik tohum (`T = 0.0, seed = 0`), ham `pay/payda` ve eşleşmiş kesin işaret testi kullanılmıştır (hocaya bilgi verilecektir).
6. **`CVE-2024-49768` zaman aşımı:** `w10-loc-naive-t0` kolunda `gen_id = 1317` (`CVE-2024-49768`) `rc = 124` (`600` sn) sınırına takılmıştır (aynı CVE Hafta 8'de de zaman aşımına düşmüştü); `CRITERIA.md` gereği yeniden koşulmamış ve `infra_or_timeout` olarak payda içinde tutulmuştur.
7. **`CVE-2022-3102` advisory eksikliği:** `data/advisories/` altında advisory JSON dosyası bulunmadığından bu örnekte açıklama `(not available)` olarak verilmiştir (`31/32` advisory mevcut).
8. **Ana `A1` protokol uyumsuzluğu ve `-p2` oturum ayrılığı:** Ana `A1` koşusu `224/224` araç çağrısı `<tool_call>` etiketsiz yazıldığı için `0/32` yamayla kapanmıştır; post-hoc `-p2` ayrıştırıcı toleransı ayrı bir Kaggle oturumunda sonradan koşulmuştur. Yazılım ortamı (`vllm`, `torch`, `model_revision`) aynı çıksa da oturum ayrıdır ve kural `0/32` sonucu görüldükten sonra yazılmıştır; `-p2` sonuçları bu yüzden yalnız ikincildir.
9. **`taint_naive` ve `loc_naive` boş bağlam ile kesilme sınırları:** `taint_naive` kolunda `17/32` örnek `empty=no_seed` nedeniyle bağlamsız kalmış (`11/32` yama uygulanabilmiş) ve `2/32` yanıt `finish_reason=length` ile kesilmiştir; `loc_naive` kolunda `1/32` örnek (`CVE-2023-30608`) `empty=none_fit` üretmiştir.
10. **Üretim determinizmi ölçülmedi:** "İki koşuda bayt bayt özdeş" ifadesi yalnız yerel analiz betiği içindir. vLLM `T = 0.0` üretimi parti bileşimine, `tensor_parallel_size = 2` ve CUDA yapısına bağlı olarak bayt bayt tekrarlanmayabilir; Hafta 10 Kaggle üretimleri yeniden koşulmadığı için bu ölçülmemiştir. Ham çıktı JSONL dosyaları git dışıdır; izlenebilirlik sha'lar (Bölüm 3.1, 6.2) üzerinden sağlanır.
11. **A1 `context` alanı:** A1 kayıtlarındaki `context` aralıkları `read_file` çağrısında istenen satır aralığıdır, kırpma ya da dosya sonu nedeniyle gerçekte gösterilen aralıktan geniş olabilir. Bu alan raporda yalnız boş bağlam sayımında (`n_empty`) kullanılır; bildirilen hiçbir sayı aralık genişliğine bağlı değildir.

---

## 9. Yeniden Üretim

Ayrıntılı adım adım komutlar [`docs/AEGIS_hafta10_kosu.md`](AEGIS_hafta10_kosu.md) içindedir. Kısa akış ve ilgili commit kimlikleri aşağıdadır:

```powershell
# 1. Ön denetim ve istem hazırlığı
.venv/Scripts/python.exe scripts/check_rq2_rq3_inputs.py --check-git
.venv/Scripts/python.exe scripts/build_evidence_prompts.py --configs loc:naive:6000,taint:naive:6000 --out data/results/evidence_prompts_w10 --prompts-dir data/prompts
.venv/Scripts/python.exe scripts/run_agent_a1.py build-prompts --usable32 data/scan/usable32.txt --advisories-dir data/advisories --out data/prompts/aegis_agent_a1_v1.jsonl

# 2. [Kaggle] tek oturum üretimi (kaggle/generate_week10.py) sonrası çıktı bütünlüğü
.venv/Scripts/python.exe scripts/run_agent_a1.py check-outputs --outputs-dir data/outputs --prompts-dir data/prompts --usable32 data/scan/usable32.txt --arms w10-loc-naive-t0,w10-taint-naive-t0,w10-agent-a1-t0 --out data/results/rq2_rq3/check_outputs_w10.json

# 3. Aşama A–C, [K] (bash scripts/run_mvp_eval.sh) ve Aşama D–E (her <DENEY> için --oracle-version v2.1)
#    (prepare -> generate --provider replay -> stage-eval -> [K] -> ingest-eval -> report)

# 4. A1 -p2: Kaggle (AEGIS_W10_ARMS=agent_a1_p2) sonrası çıktı denetimi, ardından Aşama A–E (docs/AEGIS_hafta10_kosu.md Bölüm 7)
.venv/Scripts/python.exe scripts/run_agent_a1.py check-outputs --outputs-dir data/outputs --prompts-dir data/prompts --usable32 data/scan/usable32.txt --arms w10-agent-a1-t0-p2 --out data/results/rq2_rq3/check_outputs_w10_p2.json

# 5. Birleşik RQ2 + RQ3 analizi (-p2 dahil; ilk ana çıktı --omit-agent-a1-p2 ile üretilmişti)
.venv/Scripts/python.exe scripts/analyze_rq2_rq3.py run --out data/results/rq2_rq3 --overwrite
```

- **İlgili commit'ler:**
  - İş 1 ön kayıt (`CRITERIA.md`): `0125ee9`
  - İş 2 kod ve istem hazırlığı: `502a38c`
  - İş 3 `[K]` konteyner `HEAD` kopyası: `7e5c409`
  - İş 3 naive kollar ve ana `A1` sonuçları: `3a978af`
  - İş 3b `A1 -p2` ayrıştırıcı toleransı hazırlığı: `6d058b8`
  - İş 4 birleşik RQ2 + RQ3 analiz çıktıları: `87506bd`
