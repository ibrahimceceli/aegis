# AEGIS — Hafta 9 (K3) Gerçek RQ4 Koşuları Çalıştırma Kılavuzu

Bu kılavuz, Hafta 9 İş 4 kapsamında `K = 3` turlu tipli geri bildirim döngüsünün (`typed` vs `untyped`) gerçek `[Kaggle]` ve `[K]` koşularını adım adım yürütmek için hazırlanmıştır. Tasarım sözleşmesi ve ön kayıt ölçütleri [`data/results/rq4/CRITERIA.md`](../data/results/rq4/CRITERIA.md), Kaggle model yükleme adımları [`kaggle/load_model_week9.md`](../kaggle/load_model_week9.md) içindedir.

> [!IMPORTANT]
> **Kural 1 (Sızdırmazlık) ve Kural 2 (Dondurulmuş Ölçüt):** Kaggle dataset'ine **yalnızca** `data/prompts/k3/` altındaki tur istem paketleri (`.prompts.jsonl` ve boş tur varsa `.skipped_empty_round.json`) yüklenir. `data/variants/`, `data/payloads/`, `patches/`, `data/aegis.db`, `eval.log`/`run.log` ve exploit test içerikleri Kaggle'a asla yüklenmez. Ölçüm kuralları (`CRITERIA.md`) ve hipotezler (`R1`, `R2`) değiştirilmez.

---

## 1. Amaç, Kapsam ve Değişmezler

Hafta 9 RQ4 koşuları, ortak Tur 1 başlangıcı üzerinden kalan aktif hatalar için iki kolda (`typed` ve `untyped`) Tur 2 ve Tur 3 onarım turlarını üretir, `[K]` konteynerinde `v2.1` oracle'ı ile değerlendirir ve iki kolun 3 turluk yörüngesini birleştirir.

- **Ortak Tur 1 (yeniden koşulmaz):** `w8-taint-v2-t0-p2` (`32` ölçülebilir örnek, `oracle_version = v2.1`, güncel `9a5be0c` ayrıştırıcısı). Tur 1 sonunda `1/32` örnek (`CVE-2021-32839`, `gen 705`) `durable_fix` ile erken durmuştur; kalan **`31/32`** aktif hata örneği Tur 2'ye devreder.
- **Deney adları (4 yeni DB deneyi):**
  - `typed` kolu: `w9-k3-typed-t0-r2` (Tur 2), `w9-k3-typed-t0-r3` (Tur 3).
  - `untyped` kolu: `w9-k3-untyped-t0-r2` (Tur 2), `w9-k3-untyped-t0-r3` (Tur 3).
- **Model ve örnekleme değişmezleri (tüm turlarda sabit):**
  - Model: `Qwen/Qwen2.5-Coder-32B-Instruct-AWQ`
  - Örnekleme: `temperature = 0.0`, `top_p = 1.0`, `n = 1`, `seed = 0`
  - Bütçe: `CONTEXT_LEN = 8192`, `MAX_NEW_TOKENS = 1536` (`est_prompt_tokens <= 6656`)
  - Oracle sürümü: `oracle_version = v2.1` (`--oracle-version v2.1` zorunlu)
  - Python derleme bayrağı: `--python-version` verilmez (Tur 1 Hafta 8 koşularıyla aynı kalması için varsayılan `None` korunur).
- **Ortam simetrisi:** Her turun iki kolu (`typed` ve `untyped`) aynı Kaggle oturumunda, aynı `vllm==0.34.0`, `torch` ve HuggingFace `model_revision` değerleriyle üretilir.

---

## 2. Ön Koşullar ve Her DB Yazımından Önce Yedek

Herhangi bir tura başlamadan önce aşağıdaki kontroller eksiksiz sağlanmalıdır:

1. **Çalışma ağacı temiz ve commit'li olmalıdır:**
   - Yerelde `git status` çalıştırılarak izlenen değişiklik ve izlenmeyen dosya bırakılmadığı doğrulanır. Özellikle `GIT_DIRTY_PATHS` (`aegis/`, `scripts/`, `kaggle/`, `patches/`, `tests/`) temiz olmalıdır: İzlenen değişiklikler `aegis/db.py::current_git_commit` içinde `experiments.git_commit` alanına `-dirty` eki yazar; `scripts/check_rq4_inputs.py --check-git` ise hem izlenen değişiklikleri hem de **izlenmeyen (untracked) dosyaları** hata sayar. Commit edilmemiş değişiklik veya izlenmeyen dosya varken Tur 2 (ve Tur 3) başlatılmaz.
   - Konteynerdeki `/tmp/aegis_mvp` kopyası ile yereldeki `HEAD` aynı olmalıdır: `scripts/run_mvp_eval.sh` çıktıda `$OUT/meta.tsv` içine `run_mvp_eval_sha256` ve `aegis_code_sha256` değerlerini yazar; `ingest-eval` bu iki özeti yerel çalışma ağacıyla katı biçimde karşılaştırır (`report/meta.tsv` içinde ise `pipeline_sha256` ve `generator_sha256` saklanır). Arada commit edilmemiş veya farklılaşmış `aegis/`/`scripts/` kodu varsa `ingest-eval` DB'ye yazmadan durur.
2. **Yerel ortam ve sabit girdiler hazır olmalıdır:**
   - `.venv/Scripts/python.exe` çalışır durumda olmalı (`tokenizers` paketi kurulu).
   - Ortak Tur 1 çıktıları yerinde olmalıdır: `data/results/mvp/w8-taint-v2-t0-p2/report/patches.tsv` ve `data/results/mvp/w8-taint-v2-t0-p2/out/static/`.
   - `data/aegis.db`, `data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl`, `data/src/manifest.tsv`, `data/graphs/`, `data/advisories/`, `data/results/taint_paths/paths.tsv`, `data/results/evidence_candidates/candidates.tsv`, `data/tokenizer/tokenizer.json` ve `data/variants/accepted/` mevcut olmalıdır.
   - **Koşu öncesi `scripts/` doğrulayıcısı (`CRITERIA` Bölüm 1) hem Tur 2'den hem Tur 3'ten önce çalıştırılmalıdır:** Bu adım geçmeden Tur 2 başlatılmaz; Tur 3'ten önce de (Tur 2 sonu commit'inin ardından) yeniden çalıştırılır (`CRITERIA.md` + `7` sabit yerel girdi + Tur 1 `report/meta.tsv` + `GIT_DIRTY_PATHS` temizliği; `--check-git` bayrağı `git status --porcelain --untracked-files=all` ile izlenmeyen dosyaları da hata sayar ve commit edilmemiş/izlenmeyen dosya varken koşu başlatılmaz; `CVE-2025-58438.txt` yerelde atlanır ve konteynerde `run_mvp_eval.sh` ile doğrulanır):
     ```powershell
     .venv/Scripts/python.exe scripts/check_rq4_inputs.py --check-git
     ```
     Beklenen çıktı (çıkış kodu `0`):
     ```text
     OK data/results/rq4/CRITERIA.md
     OK data/results/rq4/CRITERIA.md#bolum2
     OK data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl
     OK data/src/manifest.tsv
     OK data/graphs/summary.tsv
     OK data/variants/accepted/manifest.json
     OK data/tokenizer/tokenizer.json
     OK data/results/mvp/w8-taint-v2-t0-p2/report/patches.tsv
     OK data/results/mvp/w8-taint-v2-t0-p2/out/meta.tsv
     OK data/results/mvp/w8-taint-v2-t0-p2/report/meta.tsv#variant_set
     OK data/results/mvp/w8-taint-v2-t0-p2/report/meta.tsv#oracle_version
     ATLANDI cve_58438: konteynerde run_mvp_eval.sh denetler
     OK git
     OK rq4 girdileri: 12/12 (atlanan: 1: cve_58438)
     ```
     Not: `--check-git` verilmezse betik `ATLANDI git: --check-git verilmedi (calisma agaci temizligi denetlenmedi)` ve son satırda `OK rq4 girdileri: 11/11 (atlanan: 2: cve_58438, git)` yazdırır; bu nedenle gerçek koşulardan önce mutlaka `--check-git` ile çalıştırılmalıdır. Uyuşmazlıkta `HATA ...` satırları ve `HATA: <n> uyusmazlik (atlanan: 1: cve_58438)` ile çıkış `1` döner.
3. **`[K]` konteyner (`aegis-prep`) hazır olmalıdır:**
   - Konteynerde `$VUL4PY_ROOT/dataset/functional_exclusions/CVE-2025-58438.txt` dosyasının mevcut ve `da73b65bb035ecbd8f57f39cf12723f718d854e5a22e924cb64040f141e95134` SHA-256 özetine sahip olması gerekir (`run_mvp_eval.sh` bunu iş başlatmadan önce doğrular).
4. **DB yedek kuralı (ihlal edilemez):**
   - Veritabanına yazan **her** adımdan (`generate` ve `ingest-eval`) hemen önce `data/aegis.db.bak_<tarih>_<etiket>` biçiminde yedek alınır (`<tarih>` `YYYYMMDD` biçiminde):
     ```powershell
     Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_<etiket>
     ```
5. **Dosya düzeni, SHA-256 bağlama ve tur sonu commit kuralı:**
   - `data/outputs/` dizini `.gitignore` nedeniyle git dışıdır. Tur 2 çıktı dosyaları (`data/outputs/outputs_w9-k3-typed-t0-r2.jsonl` ve `data/outputs/outputs_w9-k3-untyped-t0-r2.jsonl`) Tur 3 tamamlanana kadar `data/outputs/` altında **değiştirilmeden** kalır; Tur 3 `build-round` (`--prev-outputs` ve `--prev-summary`) ile Tur 3 `check-outputs` (`--prev-summary`) bu dosyaları SHA-256 ile bağlar.
   - Çıktı SHA-256 özetlerinin ve tur paketlerinin depodaki tek kalıcı kaydı git tarafından izlenen `data/results/rq4/check_outputs_r{2,3}.json` (`check_outputs_r2.json`, `check_outputs_r3.json`) ve `data/prompts/k3/` dosyalarıdır.
   - Her tur sonunda izlenen `data/prompts/k3/`, `data/results/rq4/` ve `data/results/mvp/<DENEY>/` dosyaları commit edilir (commit'i İbrahim ister, Claude atar).

---

## 3. Tur 2 Çalıştırma Akışı (`r2`)

### 3.1 Yerelde Tur 2 İstem Paketlerini Oluşturma (`build-round`)

Veritabanına yazma yapmaz (`data/aegis.db` salt okunur açılır). Varsayılan bayraklar (`--report1 data/results/mvp/w8-taint-v2-t0-p2/report/patches.tsv`, `--db data/aegis.db`, `--tur1-prompts data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl`, `--python-version None`) korunur; Tur 2 çağrısında `--report2` ve `--prev-outputs` bayrakları verilmez (verilirse hata verir):

```powershell
.venv/Scripts/python.exe scripts/run_repair_loop.py build-round `
  --round 2 `
  --static-dir data/results/mvp/w8-taint-v2-t0-p2/out/static `
  --out-dir data/prompts/k3
```

- **Üretilen dosyalar (`data/prompts/k3/`):**
  - `w9-k3-typed-t0-r2.prompts.jsonl` ve `w9-k3-typed-t0-r2.round_meta.tsv`
  - `w9-k3-untyped-t0-r2.prompts.jsonl` ve `w9-k3-untyped-t0-r2.round_meta.tsv`
- **Beklenen çıktı satırları:**
  ```text
  OK w9-k3-typed-t0-r2: aktif 31/32, max_est=<n>, kırpılan=<k>/31 -> data/prompts/k3/w9-k3-typed-t0-r2.prompts.jsonl
  OK w9-k3-untyped-t0-r2: aktif 31/32, max_est=<n>, kırpılan=<k>/31 -> data/prompts/k3/w9-k3-untyped-t0-r2.prompts.jsonl
  ```
  İki kolda da aktif örnek sayısı `31/32` ve `max_est <= 6656` olmalıdır.

### 3.2 Kaggle Dataset'e Yüklenecek Dosyalar

Kaggle dataset'ine (varsayılan `ibrahimceceli/aegis-prompts`) **yalnızca** şu iki dosya yüklenir:

- `data/prompts/k3/w9-k3-typed-t0-r2.prompts.jsonl`
- `data/prompts/k3/w9-k3-untyped-t0-r2.prompts.jsonl`

> [!WARNING]
> Kaggle'daki `/kaggle/input` altında aynı dosya adından birden fazla kopya olmamalıdır; `kaggle/generate_week9.py` içindeki `find_file` birden fazla eşleşme bulursa `RuntimeError` verip durur. `round_meta.tsv`, `data/variants/`, `data/aegis.db` veya günlük dosyaları Kaggle'a yüklenmez.

### 3.3 `[Kaggle]` Tur 2 Üretimi (`AEGIS_K3_ROUND=2`)

Ayrıntılı kurulum ve model yükleme kodları için [`kaggle/load_model_week9.md`](../kaggle/load_model_week9.md) belgesini izleyin:

1. **Hücre sırası:**
   - **Hücre 1:** `vllm==0.34.0` kurulumu ve `torchaudio` kaldırılması.
   - **Hücre 2:** `VLLM_WORKER_MULTIPROC_METHOD="spawn"` ile `llm` nesnesinin (`MAX_MODEL_LEN = 8192`) yüklenmesi; `VLLM_VERSION`, `TORCH_VERSION` ve `MODEL_REVISION` değerlerinin doğrulanması.
   - **Hücre 3 öncesi ortam ayarı:** Tur 2 için açıkça `os.environ["AEGIS_K3_ROUND"] = "2"` ayarlanır (varsayılan `2` olsa bile açıkça ayarlanması önerilir; veri yolu farklıysa `AEGIS_KAGGLE_DATA_DIR` de verilir).
   - **Hücre 3:** [`kaggle/generate_week9.py`](../kaggle/generate_week9.py) içeriğinin tek hücre olarak çalıştırılması.
2. **İki kolun aynı oturumda üretilmesi:** `generate_week9.py` tek çalıştırmada `ARMS = ("typed", "untyped")` sırasıyla iki kolu birden üretir. Kollar arasında çekirdek yeniden başlatılmaz ve ayrı oturumlara bölünmez.
3. **Kesintiden devam (resume):**
   - Betik her `CHUNK = 16` parçadan sonra `/kaggle/working/outputs_w9-k3-<kol>-t0-r2.jsonl` dosyasına ekleme yapar.
   - Üretim sırasında hücre elle kesilir veya `EngineDeadError` oluşursa: `/kaggle/working/` altındaki mevcut `outputs_w9-k3-*.jsonl` dosyalarını silmeden **Hücre 2** ile `llm` yeniden yüklenir, `os.environ["AEGIS_K3_ROUND"] = "2"` ayarı korunur ve **Hücre 3** yeniden çalıştırılır. Betik `load_done` ile yazılmış `(vuln_id, 0)` kayıtlarını `model`, `model_revision`, `vllm_version`, `torch_version`, `temperature`, `top_p`, `seed`, `max_tokens` ve `prompt_sha256` alanlarıyla doğrulayıp kaldığı yerden sürer.
   - Kaggle oturumu tamamen sıfırlandıysa ve yeni oturumdaki `vllm_version`, `torch_version` veya `model_revision` önceki yarım dosyayla uyuşmazsa `load_done` veya yereldeki `check-outputs` hata verir; bu durumda her iki kolu da aynı temiz oturumda baştan üretin.
4. **Beklenen özet ve indirilecek dosyalar:**
   - Hücre sonunda şu biçimde özet yazdırılır:
     ```text
     TUR 2 BITTI. Indirilecek dosyalar:
       /kaggle/working/outputs_w9-k3-typed-t0-r2.jsonl
       /kaggle/working/outputs_w9-k3-untyped-t0-r2.jsonl
       w9-k3-typed-t0-r2: finish_reason=length <a1>/31, bos yanit <b1>/31
       w9-k3-untyped-t0-r2: finish_reason=length <a2>/31, bos yanit <b2>/31
     ```
   - İki dosya yerel çalışma alanında **`data/outputs/`** dizinine indirilir:
     - `data/outputs/outputs_w9-k3-typed-t0-r2.jsonl`
     - `data/outputs/outputs_w9-k3-untyped-t0-r2.jsonl`

### 3.4 Yerelde Çıktı Bütünlüğü Denetimi (`check-outputs`)

İndirilen çıktılar DB'ye işlenmeden önce denetlenir:

```powershell
.venv/Scripts/python.exe scripts/run_repair_loop.py check-outputs `
  --round 2 `
  --prompts-dir data/prompts/k3 `
  --outputs-dir data/outputs `
  --out data/results/rq4/check_outputs_r2.json
```

`--out data/results/rq4/check_outputs_r2.json` bayrağı `argparse` tanımında isteğe bağlı olsa da Tur 2 `generate --check-summary`, Tur 3 `build-round --prev-summary` ve Tur 3 `check-outputs --prev-summary` adımları bu özeti zorunlu istediği için kılavuzda **zorunlu adımdır** (hatada dosya yazmaz). `--report1` bayrağı verilmediğinde `build-round` ile aynı varsayılan yolu (`data/results/mvp/w8-taint-v2-t0-p2/report/patches.tsv`) kullanarak Tur 1 `prev_report_sha256` özetini denetler.

- **Üzerine yazma koruması (`--overwrite`):** `--out` dosyası zaten varsa (veya sembolik bağsa) komut `HATA: PipelineError: --out zaten var: data/results/rq4/check_outputs_r2.json; eski ozet korunur` ile çıkış `1` verir ve eski özeti korur. Yeniden koşmak gerekirse `--overwrite` bayrağı gerekir; ancak bu **yalnızca** o turun sonraki adımları (`generate`, `build-round`) henüz koşulmadıysa yapılır. Sonraki adımlar koşulduysa `--overwrite` kullanılmaz; durulur ve ana oturuma bildirilir.
- **Beklenen çıktı (çıkış kodu `0`):**
  ```text
  OK w9-k3-typed-t0-r2: yazilan 31/31, finish_reason=length <a1>/31, bos yanit <b1>/31
  OK w9-k3-untyped-t0-r2: yazilan 31/31, finish_reason=length <a2>/31, bos yanit <b2>/31
  OK env: env_cross_checked=True
  ```
  Tur 2'de iki kol da üretildiği için `env_cross_checked=True` başarı ölçütüdür.
- **Denetlenenler:** `vuln_id` kümesi, `sample_idx`, model/örnekleme ayarları, `max_tokens`, `prompt_sha256`, `prev_report_sha256`, kayıt alanları ve iki kolun aynı ortamda (`model_revision`, `vllm_version`, `torch_version`) üretilmiş olması. Hata durumunda `HATA: <tür>: ...` ile çıkış `1` döner.

### 3.5 Yerelde Aşama A–C (`prepare`, `generate`, `stage-eval`)

Önce DB yedeği alınır:

```powershell
Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_r2_generate
```

Ardından **her iki kol** için sırayla (`<DENEY>` = `w9-k3-typed-t0-r2`, sonra `w9-k3-untyped-t0-r2`) aşağıdaki üç komut çalıştırılır:

```powershell
.venv/Scripts/python.exe scripts/run_aegis_pipeline.py prepare `
  --prompts data/prompts/k3/<DENEY>.prompts.jsonl `
  --manifest data/src/manifest.tsv

.venv/Scripts/python.exe scripts/run_aegis_pipeline.py generate `
  --experiment <DENEY> `
  --prompts data/prompts/k3/<DENEY>.prompts.jsonl `
  --db data/aegis.db `
  --manifest data/src/manifest.tsv `
  --src data/src `
  --runs-dir data/results/mvp/<DENEY>/runs `
  --provider replay `
  --replay-jsonl data/outputs/outputs_<DENEY>.jsonl `
  --check-summary data/results/rq4/check_outputs_r2.json `
  --n 1 `
  --temperature 0.0 `
  --seed 0 `
  --oracle-version v2.1

.venv/Scripts/python.exe scripts/run_aegis_pipeline.py stage-eval `
  --experiment <DENEY> `
  --db data/aegis.db `
  --stage-dir data/results/mvp/<DENEY>/stage `
  --oracle-version v2.1
```

> [!IMPORTANT]
> - `generate` çağrısında `--check-summary data/results/rq4/check_outputs_r2.json` (`w9-k3-*` replay'de **zorunlu**), `--n 1`, `--temperature 0.0`, `--seed 0` ve `--oracle-version v2.1` bayrakları açıkça verilmelidir; `--python-version` ise Tur 1 ile aynı derleme kuralı için **verilmez**.
> - `generate` aşağıdakileri denetler ve herhangi biri hata verirse veritabanına (`data/aegis.db`) hiçbir şey yazmaz (çıkış `2`):
>   1. İstem metadata'sı (`experiment`, `round`, `feedback_arm`) == `--experiment` (`<DENEY>` yazım hatası veya kol/tur karışması artık doğrudan `generate` aşamasında yakalanır),
>   2. Replay dosyasının (`--replay-jsonl`) SHA-256 özeti == özetteki `outputs_sha256` (üretim öncesi ve sonrası TOCTOU kontrolü dahil),
>   3. İstem dosyasının (`--prompts`) SHA-256 özeti == özetteki `prompts_sha256` (ve özette `status == "ok"`, `round`, `experiment` uyumu).
> - Çıktılar `data/results/mvp/<DENEY>/runs` altına yazılır (`tolerance.tsv` dahil). `stage-eval` DB'yi salt okunur açıp `data/results/mvp/<DENEY>/stage/` paketini üretir.

### 3.6 `[K]` Konteyner Değerlendirmesi (`run_mvp_eval.sh`)

Her iki deney (`w9-k3-typed-t0-r2` ve `w9-k3-untyped-t0-r2`) için ayrı ayrı yürütülür:

1. Yereldeki temiz, commit'li güncel AEGIS `HEAD` kodu konteynere (`/tmp/aegis_mvp`) ve `data/results/mvp/<DENEY>/stage` dizini `/tmp/mvp_stage_<DENEY>` yoluna kopyalanır. `/tmp/mvp_out_<DENEY>` dizini önceden mevcut olmamalı (veya tamamen boş olmalıdır).
2. Konteyner içinde `/tmp/aegis_mvp` kök dizininden çalıştırılır:
   ```bash
   bash scripts/run_mvp_eval.sh --stage /tmp/mvp_stage_<DENEY> --out /tmp/mvp_out_<DENEY>
   ```
3. **Başarı ölçütü:** Çıkış kodu `0`, son satır:
   ```text
   ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0
   ```
   ve `/tmp/mvp_out_<DENEY>/meta.tsv` dosyasının oluşmuş olması.
   - Eğer `infra > 0` (ör. `rc=124` zaman aşımı veya altyapı hatası) veya `hata > 0` çıkarsa: Çıktılar yine hosta alınır, ancak otomatik devam edilmez; `/tmp/mvp_out_<DENEY>/logs/infra_ids.txt` ve `hata_ids.txt` incelenmek üzere durulur ve ana oturuma bildirilir (`infra_or_timeout` kayıtları `CRITERIA.md` Bölüm 3 gereği yeniden koşulmaz).

### 3.7 Hosta Alma, `ingest-eval` ve `report` (Aşama D–E)

1. `/tmp/mvp_out_<DENEY>` dizini hostta `data/results/mvp/<DENEY>/out/` altına kopyalanır (statik analiz kayıtları `data/results/mvp/<DENEY>/out/static/` yoluna gelir).
2. DB yazımı öncesi yedek alınır:
   ```powershell
   Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_r2_ingest
   ```
3. Her iki kol için sırayla (`<DENEY>` ∈ `{w9-k3-typed-t0-r2, w9-k3-untyped-t0-r2}`) `ingest-eval` ve `report` çalıştırılır:
   ```powershell
   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py ingest-eval `
     --experiment <DENEY> `
     --db data/aegis.db `
     --eval-out-dir data/results/mvp/<DENEY>/out `
     --stage-dir data/results/mvp/<DENEY>/stage `
     --manifest data/src/manifest.tsv `
     --src data/src `
     --accepted data/variants/accepted `
     --oracle-version v2.1

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py report `
     --experiment <DENEY> `
     --db data/aegis.db `
     --report-dir data/results/mvp/<DENEY>/report `
     --accepted data/variants/accepted `
     --oracle-version v2.1
   ```
4. **Tur 2 sonu doğrulaması ve commit:**
   - `ingest-eval` stderr'e `UYARI:` basmamalı (`meta.tsv` `run_mvp_eval_sha256` ve `aegis_code_sha256` yerel kodla eşleşmeli).
   - `data/results/mvp/<DENEY>/report/meta.tsv` içinde `oracle_version=v2.1` ve `variant_set` değeri Tur 1 raporundakiyle (`data/results/mvp/w8-taint-v2-t0-p2/report/meta.tsv`, `13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6`) aynı olmalıdır; farklıysa durulur ve ana oturuma bildirilir.
   - `data/results/mvp/<DENEY>/report/patches.tsv` içinde toplam `31` satır olmalı; `pending` sınıfı `0` olmalı ve `original_decision == "plausible"` olan her satırda (varyantsız `N_0 = 17` dahil) `static_decision` değeri `clean` veya `new_critical` olarak dolu olmalıdır.
   - `data/outputs/outputs_w9-k3-typed-t0-r2.jsonl` ve `data/outputs/outputs_w9-k3-untyped-t0-r2.jsonl` dosyaları Tur 3 bitene kadar `data/outputs/` altında değiştirilmeden bırakılır; izlenen `data/prompts/k3/`, `data/results/rq4/check_outputs_r2.json` ve Tur 2 `data/results/mvp/<DENEY>/` dosyaları commit edilir (commit'i İbrahim ister, Claude atar).

---

## 4. Tur 3 Çalıştırma Akışı (`r3`)

### 4.1 Yerelde Tur 3 İstem Paketlerini Oluşturma (`build-round`)

Tur 2 sonu commit'inden sonra, Tur 3 `build-round` adımına geçmeden önce koşu öncesi doğrulayıcı çalıştırılır (çıkış `0` ve son satır `OK rq4 girdileri: 12/12 (atlanan: 1: cve_58438)` olmadan Tur 3 başlatılmaz):

```powershell
.venv/Scripts/python.exe scripts/check_rq4_inputs.py --check-git
```

Ardından Tur 2 raporları, denetlenmiş Tur 2 çıktı JSONL dosyaları (`--prev-outputs`), Tur 2 özet dosyası (`--prev-summary`) ve statik dizinleri verilir (`--report1` varsayılan Tur 1 `patches.tsv` dosyasını kullanır):

```powershell
.venv/Scripts/python.exe scripts/run_repair_loop.py build-round `
  --round 3 `
  --report2 typed=data/results/mvp/w9-k3-typed-t0-r2/report/patches.tsv `
  --report2 untyped=data/results/mvp/w9-k3-untyped-t0-r2/report/patches.tsv `
  --prev-outputs typed=data/outputs/outputs_w9-k3-typed-t0-r2.jsonl `
  --prev-outputs untyped=data/outputs/outputs_w9-k3-untyped-t0-r2.jsonl `
  --prev-summary data/results/rq4/check_outputs_r2.json `
  --static-dir typed=data/results/mvp/w9-k3-typed-t0-r2/out/static `
  --static-dir untyped=data/results/mvp/w9-k3-untyped-t0-r2/out/static `
  --out-dir data/prompts/k3
```

> [!NOTE]
> `--prev-summary data/results/rq4/check_outputs_r2.json` ve aktif örneği olan her kol için `--prev-outputs` Tur 3'te zorunludur; `build-round` DB `raw_response` değerini denetlenmiş Tur 2 çıktısıyla birebir karşılaştırır, `--prev-outputs` dosyasının SHA-256 özetini `check_outputs_r2.json` içindeki `outputs_sha256` ile kendisi doğrular ve aktif kollar için stdout'a `prev_outputs_sha256=` yazar (Tur 2 `build-round` çağrısında verilmez, hata verir). Ayrıca `build-round --round 3` genel kuralı gereği, Tur 2'si boş geçen bir kol olsaydı o kol için `--report2`, `--prev-outputs` ve `--static-dir` verilmezdi. Gerçek RQ4 akışında Tur 1'de `31/32` aktif örnek bulunduğu için her iki kol da Tur 2'yi çalıştırmış olup ikisi için de bu bayraklar verilir.

- **Normal kol çıktısı:** `data/prompts/k3/w9-k3-<kol>-t0-r3.prompts.jsonl` ve `.round_meta.tsv` (aktif kollar için stdout'ta `prev_outputs_sha256=<sha256>` satırı görünür):
  ```text
  OK w9-k3-<kol>-t0-r3: aktif <m>/31, max_est=<n>, kırpılan=<k>/<m>, prev_outputs_sha256=<sha256> -> data/prompts/k3/w9-k3-<kol>-t0-r3.prompts.jsonl
  ```
- **Boş tur kolu çıktısı (Tur 2 sonunda bir kolda aktif hata kalmadıysa):** İstem paketi yerine `data/prompts/k3/w9-k3-<kol>-t0-r3.skipped_empty_round.json` yazılır (`OK w9-k3-<kol>-t0-r3: boş tur (0/31) -> ...`; boş turda `prev_outputs_sha256` basılmaz).

### 4.2 `[Kaggle]` Tur 3 Üretimi (`AEGIS_K3_ROUND=3`)

1. **Kaggle dataset'e yükleme:** Her kol için üretilen Tur 3 dosyası yüklenir:
   - Aktif kol için: `data/prompts/k3/w9-k3-<kol>-t0-r3.prompts.jsonl`
   - Boş tur kolu için: `data/prompts/k3/w9-k3-<kol>-t0-r3.skipped_empty_round.json`
   (İki kol da Tur 3'te boş çıktıysa Kaggle'da Tur 3 hücresini çalıştırmaya gerek yoktur; yine de çalıştırılırsa betik iki kolu da atlar.)
2. **Yeni Kaggle oturumu:** `kaggle/load_model_week9.md` Hücre 1 → Hücre 2 çalıştırılır, ardından **mutlaka** Tur 3 ayarı yapılır:
   ```python
   import os
   os.environ["AEGIS_K3_ROUND"] = "3"
   ```
   Sonra Hücre 3 (`kaggle/generate_week9.py`) çalıştırılır.
3. **Çıktılar:** Üretilen `outputs_w9-k3-<kol>-t0-r3.jsonl` dosyaları `data/outputs/` altına indirilir. Boş tur kolu için `generate_week9.py` `Bos tur (uretim yok): ...` yazar ve JSONL üretmez.

### 4.3 Yerelde Tur 3 Denetimi, A–E Hattı ve `[K]` Değerlendirmesi

1. **Çıktı denetimi (`check-outputs`):**
   ```powershell
   .venv/Scripts/python.exe scripts/run_repair_loop.py check-outputs `
     --round 3 `
     --prompts-dir data/prompts/k3 `
     --outputs-dir data/outputs `
     --report2 typed=data/results/mvp/w9-k3-typed-t0-r2/report/patches.tsv `
     --report2 untyped=data/results/mvp/w9-k3-untyped-t0-r2/report/patches.tsv `
     --prev-summary data/results/rq4/check_outputs_r2.json `
     --out data/results/rq4/check_outputs_r3.json
   ```
   `--report2` (Tur 2'si boş geçen kol olursa o kol için verilmez, `prev_report` `None` olur) ve `--prev-summary data/results/rq4/check_outputs_r2.json` Tur 3'te zorunludur; Tur 2 ve Tur 3 kurulum eşitliğini (`model`, `model_revision`, `vllm_version`, `torch_version`) ve `data/outputs/` altındaki Tur 2 çıktı dosyalarının SHA-256 değerlerini denetler (`--report1` Tur 3'te verilmez). `--out` dosyası zaten varsa `--overwrite` verilmedikçe komut çıkış `1` ile durur ve eski özeti korur; yeniden koşmak gerekirse `--overwrite` yalnızca Tur 3 `generate` adımı henüz koşulmadıysa kullanılır, aksi hâlde durulur ve ana oturuma bildirilir.
   - **Beklenen çıktı (çıkış kodu `0`):**
     ```text
     OK w9-k3-typed-t0-r3: yazilan <m1>/<m1>, finish_reason=length <a1>/<m1>, bos yanit <b1>/<m1>
     OK w9-k3-untyped-t0-r3: yazilan <m2>/<m2>, finish_reason=length <a2>/<m2>, bos yanit <b2>/<m2>
     OK env: env_cross_checked=True, prev_summary_env_checked=True
     ```
     Boş tur kolunda `OK w9-k3-<kol>-t0-r3: bos tur, cikti beklenmez` yazdırılır; yalnız tek kol üretildiyse `env_cross_checked=False, prev_summary_env_checked=True` beklenir (en az bir kol üretildiğinde `prev_summary_env_checked=True` başarı ölçütüdür).
2. **Aşama A–E ve `[K]` (yalnız aktif kollar için):**
   - Her DB yazımı öncesi yedek alınır (`data/aegis.db.bak_<tarih>_before_r3_generate` ve `data/aegis.db.bak_<tarih>_before_r3_ingest`).
   - Tur 2 ile birebir aynı biçimde (`<DENEY>` = `w9-k3-typed-t0-r3` ve/veya `w9-k3-untyped-t0-r3`), ancak `--check-summary data/results/rq4/check_outputs_r3.json` ile çalıştırılır (`generate` komutu istem metadata'sını `--experiment` ile, replay ve istem SHA-256 değerlerini `check_outputs_r3.json` ile denetler; hata olursa DB'ye hiçbir şey yazılmaz ve `<DENEY>` yazım hatası burada yakalanır):
     ```powershell
     .venv/Scripts/python.exe scripts/run_aegis_pipeline.py prepare `
       --prompts data/prompts/k3/<DENEY>.prompts.jsonl `
       --manifest data/src/manifest.tsv

     .venv/Scripts/python.exe scripts/run_aegis_pipeline.py generate `
       --experiment <DENEY> `
       --prompts data/prompts/k3/<DENEY>.prompts.jsonl `
       --db data/aegis.db `
       --manifest data/src/manifest.tsv `
       --src data/src `
       --runs-dir data/results/mvp/<DENEY>/runs `
       --provider replay `
       --replay-jsonl data/outputs/outputs_<DENEY>.jsonl `
       --check-summary data/results/rq4/check_outputs_r3.json `
       --n 1 `
       --temperature 0.0 `
       --seed 0 `
       --oracle-version v2.1

     .venv/Scripts/python.exe scripts/run_aegis_pipeline.py stage-eval `
       --experiment <DENEY> `
       --db data/aegis.db `
       --stage-dir data/results/mvp/<DENEY>/stage `
       --oracle-version v2.1
     ```
     Ardından `[K]` `bash scripts/run_mvp_eval.sh --stage /tmp/mvp_stage_<DENEY> --out /tmp/mvp_out_<DENEY>` → hosta `data/results/mvp/<DENEY>/out/` kopyalama → `ingest-eval --oracle-version v2.1` → `report --oracle-version v2.1` çalıştırılır.
3. **Tur 3 sonu doğrulaması ve commit:**
   - Aktif her `<DENEY>` için `ingest-eval` stderr'de `UYARI:` basmamalı; `data/results/mvp/<DENEY>/report/meta.tsv` içinde `oracle_version=v2.1` ve `variant_set` değeri Tur 1 raporundakiyle (`data/results/mvp/w8-taint-v2-t0-p2/report/meta.tsv`, `13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6`) aynı olmalıdır (farklıysa durulur ve ana oturuma bildirilir).
   - Aktif her kolun `report/patches.tsv` dosyasında `pending=0` ve tüm `plausible` satırlarda (`N_0 = 17` dahil) `static_decision` (`clean` veya `new_critical`) dolu olmalıdır.
   - Tur 3 ve Bölüm 5 `trajectory` adımları bittikten sonra izlenen `data/prompts/k3/`, `data/results/rq4/` (`check_outputs_r3.json`, `trajectory_*`) ve Tur 3 `data/results/mvp/<DENEY>/` dosyaları commit edilir (commit'i İbrahim ister, Claude atar).

> [!CAUTION]
> **Boş tur kolu (`w9-k3-<kol>-t0-r3.skipped_empty_round.json`) için NE YAPILMAZ:**
> - `outputs_w9-k3-<kol>-t0-r3.jsonl` aranmaz veya elle boş dosya oluşturulmaz.
> - `prepare`, `generate`, `stage-eval`, `[K]` `run_mvp_eval.sh`, `ingest-eval` ve `report` komutları **çalıştırılmaz** (boş istemde `PipelineError` fırlatır; veritabanında `w9-k3-<kol>-t0-r3` deneyi ve `report/patches.tsv` dosyası oluşturulmaz).
> - Bölüm 5'teki `trajectory` komutunda o kol için `--round3` bayrağı verilmez.

---

## 5. Yörünge Birleştirme (`trajectory`)

Tur 2 ve Tur 3 raporları tamamlandıktan sonra iki kol için ayrı ayrı yörünge birleştirilir (`data/results/rq4/`):

```powershell
.venv/Scripts/python.exe scripts/run_repair_loop.py trajectory `
  --arm typed `
  --round1 data/results/mvp/w8-taint-v2-t0-p2/report/patches.tsv `
  --round2 data/results/mvp/w9-k3-typed-t0-r2/report/patches.tsv `
  --round3 data/results/mvp/w9-k3-typed-t0-r3/report/patches.tsv `
  --out-dir data/results/rq4

.venv/Scripts/python.exe scripts/run_repair_loop.py trajectory `
  --arm untyped `
  --round1 data/results/mvp/w8-taint-v2-t0-p2/report/patches.tsv `
  --round2 data/results/mvp/w9-k3-untyped-t0-r2/report/patches.tsv `
  --round3 data/results/mvp/w9-k3-untyped-t0-r3/report/patches.tsv `
  --out-dir data/results/rq4
```

- **Boş Tur 3 durumunda:** Hangi kolda `w9-k3-<kol>-t0-r3.skipped_empty_round.json` oluştuysa, o kolun `trajectory` komutundan `--round3 ...` argümanı **çıkarılır** (yalnız `--round1` ve `--round2` verilir).
- **Üretilen dosyalar (`data/results/rq4/`):**
  - `trajectory_typed.tsv` ve `trajectory_typed.json`
  - `trajectory_untyped.tsv` ve `trajectory_untyped.json`
- **Beklenen çıktı:**
  ```text
  OK trajectory <arm>: n=32 final_durable_fix=<x>/32 -> data/results/rq4/trajectory_<arm>.tsv, data/results/rq4/trajectory_<arm>.json
  ```

---

## 6. Adım Bazlı Başarı Ölçütleri ve Hata Durumunda Yapılacaklar

**Genel hata kuralı:** Herhangi bir adımda beklenmeyen hata, `HATA:` satırı, SHA-256 uyuşmazlığı veya `UYARI:` görülürse **koşu durdurulur ve sessizce yeniden başlatılmaz**; tam komut çıktısı, günlük dosyası ve bağlam ana oturuma (Claude'a) bildirilir. Özellikle `[K]` konteynerindeki `infra_or_timeout` (`infra > 0`) olayları `CRITERIA.md` Bölüm 3 ve Bölüm 6 gereği **asla yeniden koşulmaz**.

| Adım | Başarı Ölçütü | Hata / Uyarı Durumunda Ne Yapılır |
|---|---|---|
| `check_rq4_inputs.py --check-git` | Çıkış `0`; `OK git` ve son satır `OK rq4 girdileri: 12/12 (atlanan: 1: cve_58438)` (Tur 2 ve Tur 3 öncesi zorunlu) | Dur (`HATA ...`, çıkış `1`). `GIT_DIRTY_PATHS` altında commit edilmemiş değişiklik veya izlenmeyen dosya varken ya da SHA uyuşmazlığında tura başlanmaz; ana oturuma bildir. |
| `build-round` | Çıkış `0`; iki kolda `OK ...` satırı; Tur 2'de `31/32`, `max_est <= 6656`; Tur 3'te `--prev-summary` ile SHA doğrulaması geçmiş ve aktif kollarda stdout'ta `prev_outputs_sha256=` satırı basılmış (boş kol için `skipped_empty_round.json`) | Dur ve `HATA:` iletisini ana oturuma bildir (`--prev-outputs`, `--prev-summary`, `static-dir`, `report`, `pending` veya `over_budget` hatası elle düzeltilmez). |
| `[Kaggle]` üretim | Çıkışta `TUR <R> BITTI`, iki kol aynı oturumda tamamlanmış, beklenen dosya ve satır sayıları yazdırılmış | Çekirdek kesilirse aynı oturumda Hücre 2 + Hücre 3 ile devam et (`AEGIS_K3_ROUND` kontrolüyle). Oturum sıfırlanıp ortam değiştiyse iki kolu temiz oturumda yeniden üret. |
| `check-outputs` | Çıkış `0`; her kol için `OK <deney>: yazilan n/n` (boş kolda `bos tur, cikti beklenmez`); `OK env:` içinde Tur 2'de `env_cross_checked=True`, Tur 3'te `prev_summary_env_checked=True`; `data/results/rq4/check_outputs_r<R>.json` yazılmış | Dur (`HATA:` yazar, çıkış `1`, eski `--out` varsa korur). `--out` zaten varken `--overwrite` yalnızca sonraki adımlar (`generate`, `build-round`) henüz koşulmadıysa verilir; aksi hâlde dur ve uyuşmazlığı (`--prev-summary`, SHA, sürüm/revizyon) ana oturuma bildir. |
| `prepare` / `generate` | Çıkış `0`; `OK prepare` ve `OK generate: exp=... generated=n skipped=0 ...` (`w9-k3-*` replay'de `--check-summary` zorunlu; metadata == `--experiment`, istem/replay SHA doğrulaması geçmiş) | Dur (`HATA:` yazar, çıkış `2`; metadata veya SHA uyuşmazlığında DB'ye hiçbir şey yazılmaz, `<DENEY>` yazım hatası burada yakalanır) ve hata iletisini ana oturuma bildir; `data/aegis.db.bak_*` yedeğini koruyarak bekle. |
| `stage-eval` | Çıkış `0`; `OK stage-eval: exp=... jobs=<k>` (`stage_meta.tsv` içinde `oracle_version_target=v2.1`) | Dur ve ana oturuma bildir. |
| `[K]` `run_mvp_eval.sh` | Çıkış `0`; `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0`; `$OUT/meta.tsv` oluşmuş | `exit 2` (ön-denetim hatası) ise dur ve ana oturuma bildir. `exit 1` (`hata > 0` veya `infra > 0`) ise çıktıları yine hosta al, `logs/hata_ids.txt` ve `logs/infra_ids.txt` ile ana oturuma bildir (`infra_or_timeout` yeniden koşulmaz). |
| `ingest-eval` | Çıkış `0`; stderr'de `UYARI:` yok; `OK ingest-eval: exp=... ov=v2.1 ...` | `PipelineError` (ör. `aegis_code_sha256` uyuşmazlığı, `58438` sha uyuşmazlığı) veya `UYARI:` görülürse dur ve ana oturuma bildir; DB yedeğine elle dokunmadan inceleme bekle. |
| `report` | Çıkış `0`; `OK report: ...`; `patches.tsv` içinde `pending=0` ve tüm `plausible` satırlarda `static_decision` dolu; `meta.tsv` içinde `oracle_version=v2.1` ve `variant_set` Tur 1 `meta.tsv` ile aynı | Dur ve ana oturuma bildir (`pending`, eksik `static` veya `oracle_version`/`variant_set` uyuşmazlığı varken bir sonraki tura geçilmez). |
| `trajectory` | Çıkış `0`; iki kolda `OK trajectory <arm>: n=32 ...`; `trajectory_<arm>.{tsv,json}` oluşmuş | Dur ve üyelik/`pending`/boş-tur hatasını ana oturuma bildir. |

---

## 7. Uçtan Uca İşlem Tablosu

Aşağıdaki tabloda `<R>` tur numarasını (`2` veya `3`), `<DENEY>` ise `w9-k3-<kol>-t0-r<R>` deney adını gösterir:

| Adım | Komut / İşlem | Girdi Dosyası / Dizini | Çıktı Dosyası / Dizini | Ortam |
|---|---|---|---|---|
| 1 | `check_rq4_inputs.py --check-git` (Tur 2 ve Tur 3 öncesi) | `CRITERIA.md`, `7` sabit girdi, Tur 1 `report/meta.tsv`, `GIT_DIRTY_PATHS` | Stdout özeti (`OK rq4 girdileri: 12/12 (atlanan: 1: cve_58438)`) | `[yerel]` |
| 2 | `run_repair_loop.py build-round --round <R>` | `w8-taint-v2-t0-p2/report/patches.tsv`, `out/static/`, `data/aegis.db` (salt okunur); Tur 3'te ayrıca r2 `patches.tsv`, `out/static/`, `data/results/rq4/check_outputs_r2.json` (`--prev-summary`) ve aktif kollarda `data/outputs/outputs_w9-k3-<kol>-t0-r2.jsonl` (`--prev-outputs`) | `data/prompts/k3/w9-k3-<kol>-t0-r<R>.{prompts.jsonl,round_meta.tsv}` veya `.skipped_empty_round.json`; Tur 3 stdout'ta `prev_outputs_sha256=` | `[yerel]` |
| 3 | Kaggle dataset yükleme | `data/prompts/k3/w9-k3-<kol>-t0-r<R>.prompts.jsonl` (boşsa `.skipped_empty_round.json`) | Kaggle dataset (`ibrahimceceli/aegis-prompts`) | `[yerel]` → `[Kaggle]` |
| 4 | `kaggle/load_model_week9.md` + `generate_week9.py` (`AEGIS_K3_ROUND=<R>`) | Kaggle dataset içindeki istem paketleri | `/kaggle/working/outputs_w9-k3-<kol>-t0-r<R>.jsonl` → `data/outputs/outputs_<DENEY>.jsonl` | `[Kaggle]` |
| 5 | `run_repair_loop.py check-outputs --round <R>` | `data/prompts/k3/`, `data/outputs/`; Tur 2'de `--report1` (`w8-taint-v2-t0-p2/report/patches.tsv`, varsayılan); Tur 3'te `--report2` (Tur 2 `patches.tsv`) ve `data/results/rq4/check_outputs_r2.json` (`--prev-summary`) | `data/results/rq4/check_outputs_r<R>.json` (`--out` zaten varsa `--overwrite` gerekir) ve stdout özeti (`OK env:`) | `[yerel]` |
| 6 | DB yedeği (`Copy-Item`) | `data/aegis.db` | `data/aegis.db.bak_<tarih>_before_r<R>_generate` | `[yerel]` |
| 7 | `run_aegis_pipeline.py prepare` | `data/prompts/k3/<DENEY>.prompts.jsonl`, `data/src/manifest.tsv` | Stdout doğrulama (`prompts`, `sha256`) | `[yerel]` |
| 8 | `run_aegis_pipeline.py generate --provider replay --check-summary data/results/rq4/check_outputs_r<R>.json` | `data/prompts/k3/<DENEY>.prompts.jsonl`, `data/outputs/outputs_<DENEY>.jsonl`, `data/results/rq4/check_outputs_r<R>.json`, `data/src/` | `data/results/mvp/<DENEY>/runs/`, `data/aegis.db` (hata olursa yazmaz) | `[yerel]` |
| 9 | `run_aegis_pipeline.py stage-eval` | `data/aegis.db` (salt okunur) | `data/results/mvp/<DENEY>/stage/{jobs.tsv,stage_meta.tsv,patches/}` | `[yerel]` |
| 10 | `bash scripts/run_mvp_eval.sh` | `/tmp/aegis_mvp` (`HEAD`), `/tmp/mvp_stage_<DENEY>` | `/tmp/mvp_out_<DENEY>/{evals,pv,static,logs,meta.tsv}` → `data/results/mvp/<DENEY>/out/` | `[K]` |
| 11 | DB yedeği (`Copy-Item`) | `data/aegis.db` | `data/aegis.db.bak_<tarih>_before_r<R>_ingest` | `[yerel]` |
| 12 | `run_aegis_pipeline.py ingest-eval` | `data/results/mvp/<DENEY>/out/`, `stage/`, `data/src/`, `data/variants/accepted/` | `data/aegis.db` | `[yerel]` |
| 13 | `run_aegis_pipeline.py report` | `data/aegis.db` (salt okunur), `data/variants/accepted/` | `data/results/mvp/<DENEY>/report/{patches,funnel,verdicts,summary,meta}.tsv` (`oracle_version=v2.1`, `variant_set` Tur 1 ile aynı) | `[yerel]` |
| 14 | `run_repair_loop.py trajectory` (Tur 3 sonunda) | Tur 1–3 `patches.tsv` (boş Tur 3 varsa `--round3` verilmez) | `data/results/rq4/trajectory_<kol>.{tsv,json}` | `[yerel]` |

> [!NOTE]
> **Tur sonu saklama ve commit:** Tur 2 çıktıları (`data/outputs/outputs_w9-k3-*-t0-r2.jsonl`) Tur 3 bitene kadar `data/outputs/` altında değiştirilmeden korunur. Her tur sonunda izlenen `data/prompts/k3/`, `data/results/rq4/check_outputs_r{2,3}.json` (ve Tur 3'te `trajectory_*`) ile `data/results/mvp/<DENEY>/` dosyaları commit edilir (commit'i İbrahim ister, Claude atar).
