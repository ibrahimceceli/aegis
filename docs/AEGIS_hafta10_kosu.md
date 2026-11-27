# AEGIS — Hafta 10 (RQ2 ve RQ3) Gerçek Koşu Kılavuzu

Bu kılavuz, Hafta 10 kapsamındaki RQ3 bütçe tahsisi ablasyonu (`w10-loc-naive-t0`, isteğe bağlı `w10-taint-naive-t0`) ile RQ2 salt-okunur keşif ajanı (`w10-agent-a1-t0`) koşularını adım adım yürütmek için hazırlanmıştır. Tasarım sözleşmesi ve ön kayıt ölçütleri [`data/results/rq2_rq3/CRITERIA.md`](../data/results/rq2_rq3/CRITERIA.md), temel Kaggle model yükleme adımları [`kaggle/load_model_week9.md`](../kaggle/load_model_week9.md) içindedir.

> [!IMPORTANT]
> **Kural 1 (Sızdırmazlık) ve Kural 2 (Dondurulmuş Ölçüt):** Kaggle dataset'ine **yalnızca** Hafta 10 istem dosyaları (`aegis_evidence_v1_loc_naive_b6000.jsonl`, isteğe bağlı `aegis_evidence_v1_taint_naive_b6000.jsonl`), `data/scan/usable32.txt`, `data/advisories/`, yalnızca `is_test == "0"` kaynak dosyalarıyla süzülmüş kaynak paketi ve `aegis/` salt-okunur ajan dosyaları yüklenir. `is_test == "1"` test dosyaları, `data/variants/`, `data/payloads/`, `patches/`, `data/aegis.db` ve `eval.log`/`run.log` Kaggle'a asla yüklenmez. Ölçüm kuralları (`CRITERIA.md`) ve hipotezler (`A1_loc`, `A2_taint`, `A3_pareto`) değiştirilmez. Rapordaki tüm oranlar ham `pay/payda` olarak yazılır.

---

## 1. Kapsam ve Değişmezler

- **Deney adları (3 yeni DB deneyi):**
  - `w10-loc-naive-t0`: Ana `naive` kolu (`loc:naive:6000`, `1/32` `empty` — `CVE-2023-30608`).
  - `w10-taint-naive-t0`: İsteğe bağlı ek `naive` kolu (`taint:naive:6000`, `17/32` `empty`).
  - `w10-agent-a1-t0`: Salt-okunur keşif ajanı (`A1`, `max_steps = 8`, en fazla `7` araç çağrısı + `8.` adımda zorunlu `SEARCH/REPLACE`, yalnızca `is_test == "0"` izin listesi).
- **Ortak sabitler (tüm yeni kollarda aynı):**
  - Model: `Qwen/Qwen2.5-Coder-32B-Instruct-AWQ`
  - Örnekleme: `temperature = 0.0`, `top_p = 1.0`, `n = 1`, `seed = 0`
  - Bütçe: `CONTEXT_LEN = 8192`, `MAX_NEW_TOKENS = 1536` (`prompt <= 6656` token)
  - vLLM: `vllm==0.34.0` (`torch_version` ve HuggingFace `model_revision` her kayda yazılır)
  - Oracle sürümü: `--oracle-version v2.1` (tüm `generate`, `stage-eval`, `ingest-eval`, `report` komutlarında zorunlu; `--python-version` verilmez)
- **Devralınan kollar (yeniden koşulmaz):** `w8-taint-v2-t0-p2`, `w8-taint-topk-t0-p2`, `w8-loc-v2-t0-p2`, `w9-k3-typed` ve tarihsel referans `baseline-direct-v2-t0` (`v2`).

---

## 2. Koşu Öncesi Doğrulama ve Yerel İstem Hazırlığı

### 2.1 Sabit Girdi ve Git Temizliği Denetimi (`check_rq2_rq3_inputs.py --check-git`)

Koşuya başlamadan önce `data/results/rq2_rq3/CRITERIA.md` özeti, Bölüm 2 sabit girdi ve devralınan rapor SHA-256 değerleri ile `GIT_DIRTY_PATHS` temizliği denetlenir:

```powershell
.venv/Scripts/python.exe scripts/check_rq2_rq3_inputs.py --check-git
```

Beklenen çıkış kodu `0` ve son satır:

```text
ATLANDI cve_58438: konteynerde run_mvp_eval.sh denetler
OK git
OK rq2_rq3 girdileri: 46/46 (atlanan: 1: cve_58438)
```

Uyuşmazlık veya kirli/izlenmeyen dosya varsa (`HATA ...`, çıkış `1`) koşu başlatılmaz; önce temizlenip commit durumu düzeltilir. (`--check-git` verilmezse betik `ATLANDI git` satırıyla `45/45` basar; gerçek koşulardan önce mutlaka `--check-git` verilmelidir.)

### 2.2 Hafta 10 Naive ve A1 İstem Paketlerini Doğrulama / Oluşturma

1. **Naive istemler (`loc:naive:6000` ve `taint:naive:6000`):**
   ```powershell
   .venv/Scripts/python.exe scripts/build_evidence_prompts.py `
     --configs loc:naive:6000,taint:naive:6000 `
     --out data/results/evidence_prompts_w10 `
     --prompts-dir data/prompts
   ```
   Beklenen özet:
   - `loc:naive:6000`: `prompts=32`, `empty=1` (`CVE-2023-30608`), `over_budget=0`, `trimmed=0`.
   - `taint:naive:6000`: `prompts=32`, `empty=17`, `over_budget=0`, `trimmed=0`.
   - Mevcut Hafta 8 dosyaları (`data/prompts/aegis_evidence_v1_{taint_v2,taint_topk,loc_v2}_b6000.jsonl` ve `data/results/evidence_prompts/`) değiştirilmez.

2. **A1 başlangıç istem paketi (yerel `prepare` ve `generate --provider replay` için):**
   ```powershell
   .venv/Scripts/python.exe scripts/run_agent_a1.py build-prompts `
     --usable32 data/scan/usable32.txt `
     --advisories-dir data/advisories `
     --out data/prompts/aegis_agent_a1_v1.jsonl
   ```

---

## 3. Kaggle Dataset Paketleme (`loc_naive` + `taint_naive` + `is_test == "0"` Kaynak Paketi)

Kaggle'a **hiçbir test dosyası (`is_test == "1"`)** gitmemelidir. Aşağıdaki PowerShell + Python adımı geçici bir hazırlık klasöründe (`data/kaggle_bundle_w10`, işlem sonrası silinebilir; git'e eklenmez) yalnızca izin verilen dosyaları toplar ve sızdırmazlık denetimini yapar:

```powershell
.venv/Scripts/python.exe -c @"
import csv, hashlib, pathlib, shutil

root = pathlib.Path('.').resolve()
bundle = root / 'data' / 'kaggle_bundle_w10'
if bundle.exists():
    shutil.rmtree(bundle)
bundle.mkdir(parents=True)

for rel in [
    'data/prompts/aegis_evidence_v1_loc_naive_b6000.jsonl',
    'data/prompts/aegis_evidence_v1_taint_naive_b6000.jsonl',
    'data/scan/usable32.txt',
]:
    shutil.copy2(root / rel, bundle / pathlib.Path(rel).name)

adv_out = bundle / 'advisories'
adv_out.mkdir()
usable = [x.strip() for x in (root / 'data/scan/usable32.txt').read_text(encoding='utf-8').splitlines() if x.strip()]
for vid in usable:
    ap = root / 'data/advisories' / f'{vid}.json'
    if ap.is_file():
        shutil.copy2(ap, adv_out / ap.name)

src_out = bundle / 'src'
src_out.mkdir()
kept_rows = []
with open(root / 'data/src/manifest.tsv', encoding='utf-8', newline='') as fh:
    rd = csv.DictReader(fh, delimiter='\t')
    cols = list(rd.fieldnames)
    for row in rd:
        if row['is_test'] != '0':
            continue
        src_file = root / 'data/src' / row['vuln_id'] / row['path']
        dst_file = src_out / row['vuln_id'] / row['path']
        dst_file.parent.mkdir(parents=True, exist_ok=True)
        raw = src_file.read_bytes()
        assert hashlib.sha256(raw).hexdigest() == row['sha256'], (row['vuln_id'], row['path'])
        dst_file.write_bytes(raw)
        kept_rows.append([row[c] for c in cols])

with open(src_out / 'manifest.tsv', 'w', encoding='utf-8', newline='\n') as fh:
    fh.write('\t'.join(cols) + '\n')
    for vals in kept_rows:
        fh.write('\t'.join(vals) + '\n')

aegis_out = bundle / 'aegis'
aegis_out.mkdir()
for mod in ('__init__.py', 'agent_a1.py', 'edits.py', 'generator.py'):
    shutil.copy2(root / 'aegis' / mod, aegis_out / mod)

print(f'OK bundle: {bundle}, is_test=0 files={len(kept_rows)}')
"@
```

Kaggle dataset'ine (ör. `ibrahimceceli/aegis-prompts` veya yeni `ibrahimceceli/aegis-week10` sürümü) **yalnızca** `data/kaggle_bundle_w10/` içeriğini yükleyin. Aynı dosya adından `/kaggle/input` altında birden fazla kopya olmamalıdır; aksi halde `kaggle/generate_week10.py` içindeki `find_input_file` `RuntimeError` vererek durur.

---

## 4. `[Kaggle]` Tek Oturum Üretim Akışı

1. **Ortam:** Kaggle notebook hızlandırıcısı `GPU T4 x2` seçilir (`2 x NVIDIA T4`).
2. **Hücre 1 (Kurulum):**
   ```python
   !pip install -q "vllm==0.34.0"
   !pip uninstall -y torchaudio
   ```
3. **Hücre 2 (Model yükleme):** `kaggle/load_model_week9.md` Bölüm 3 hücresinin aynısı çalıştırılır (`VLLM_WORKER_MULTIPROC_METHOD="spawn"`, `MODEL_NAME = "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"`, `MAX_MODEL_LEN = 8192`, `tensor_parallel_size = 2`).
4. **Hücre 3 (Ortam değişkeni ve `kaggle/generate_week10.py`):**
   - Dataset yolunuz varsayılan `/kaggle/input/datasets/ibrahimceceli/aegis-prompts` dışında ise hücre başında `os.environ["AEGIS_KAGGLE_DATA_DIR"] = "/kaggle/input/<dataset-yolunuz>"` ayarlanır.
   - Varsayılan olarak 3 kol (`loc_naive`, `taint_naive`, `agent_a1`) aynı oturumda sırayla çalışır. İsteğe bağlı `taint_naive` kolunu atlamak isterseniz `os.environ["AEGIS_W10_SKIP_TAINT_NAIVE"] = "1"` (veya `os.environ["AEGIS_W10_ARMS"] = "loc_naive,agent_a1"`) verin.
   - Ardından [`kaggle/generate_week10.py`](../kaggle/generate_week10.py) içeriğinin tamamını hücreye yapıştırıp çalıştırın.
5. **Kesintiden devam (resume):**
   - Her `CHUNK = 16` naive parçası veya her tamamlanan `agent_a1` örneği sonrası çıktı dosyasına `flush()` + `os.fsync()` ile ekleme yapılır.
   - Hücre kesilirse `/kaggle/working/outputs_w10-*.jsonl` dosyalarını silmeden **Hücre 2** ile `llm` yeniden yüklenir ve **Hücre 3** tekrar çalıştırılır. Oturum tamamen sıfırlandıysa ve `vllm_version`, `torch_version` ya da `model_revision` değiştiyse tüm seçili kolları temiz oturumda baştan üretin.
6. **İndirilecek dosyalar:** `/kaggle/working/` altından yerel **`data/outputs/`** dizinine indirin:
   - `data/outputs/outputs_w10-loc-naive-t0.jsonl`
   - `data/outputs/outputs_w10-taint-naive-t0.jsonl` (koşulduysa)
   - `data/outputs/outputs_w10-agent-a1-t0.jsonl`

---

## 5. Yerel Çıktı Bütünlüğü Denetimi (`check-outputs`)

İndirilen dosyalar DB'ye işlenmeden önce tek komutla denetlenir:

```powershell
.venv/Scripts/python.exe scripts/run_agent_a1.py check-outputs `
  --outputs-dir data/outputs `
  --prompts-dir data/prompts `
  --usable32 data/scan/usable32.txt `
  --arms w10-loc-naive-t0,w10-taint-naive-t0,w10-agent-a1-t0 `
  --out data/results/rq2_rq3/check_outputs_w10.json
```

(Yalnız `w10-loc-naive-t0,w10-agent-a1-t0` koşulduysa `--arms` değerini buna göre verin. Özet dosyası zaten varsa ve henüz `generate` koşulmadıysa `--overwrite` kullanılabilir.)

Beklenen çıkış kodu `0`:
- Her kolda `32/32` kayıt, `T=0.0`, `top_p=1.0`, `seed=0`, `max_tokens=1536`, `vllm_version=0.34.0`, boş olmayan `torch_version`/`model_revision`.
- `OK env: env_cross_checked=True, env_matched=True`.
- `w10-agent-a1-t0` için tüm yörünge sayaçları ve `t = 8` zorunlu son adım kuralları doğrulanır.

---

## 6. Yerelde Aşama A–C, `[K]` Değerlendirmesi ve Aşama D–E

### 6.1 Veritabanı Yedeği ve Aşama A–C (`prepare`, `generate`, `stage-eval`)

DB'ye yazan her adımdan hemen önce yedek alınır:

```powershell
Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_w10_generate
```

Ardından her `<DENEY>` için kendi istem dosyasıyla (`<ISTEM>`) sırayla çalıştırılır:
- `w10-loc-naive-t0` -> `data/prompts/aegis_evidence_v1_loc_naive_b6000.jsonl`
- `w10-taint-naive-t0` -> `data/prompts/aegis_evidence_v1_taint_naive_b6000.jsonl`
- `w10-agent-a1-t0` -> `data/prompts/aegis_agent_a1_v1.jsonl`

```powershell
.venv/Scripts/python.exe scripts/run_aegis_pipeline.py prepare `
  --prompts <ISTEM> `
  --manifest data/src/manifest.tsv

.venv/Scripts/python.exe scripts/run_aegis_pipeline.py generate `
  --experiment <DENEY> `
  --prompts <ISTEM> `
  --db data/aegis.db `
  --manifest data/src/manifest.tsv `
  --src data/src `
  --runs-dir data/results/mvp/<DENEY>/runs `
  --provider replay `
  --replay-jsonl data/outputs/outputs_<DENEY>.jsonl `
  --check-summary data/results/rq2_rq3/check_outputs_w10.json `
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

### 6.2 `[K]` Konteyner Değerlendirmesi (`run_mvp_eval.sh`)

Her `<DENEY>` için güncel temiz `HEAD` kodu konteynere (`/tmp/aegis_mvp`) ve `data/results/mvp/<DENEY>/stage` dizini `/tmp/mvp_stage_<DENEY>` yoluna aktarılır (`/tmp/mvp_out_<DENEY>` boş veya yok olmalıdır):

```bash
bash scripts/run_mvp_eval.sh --stage /tmp/mvp_stage_<DENEY> --out /tmp/mvp_out_<DENEY>
```

Başarı ölçütü: çıkış kodu `0`, son satır `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0` ve `/tmp/mvp_out_<DENEY>/meta.tsv` dosyasının oluşmuş olması. `infra > 0` veya `hata > 0` olursa çıktılar yine hosta alınır, `logs/infra_ids.txt` ve `logs/hata_ids.txt` incelenir (`infra_or_timeout` örnekleri `CRITERIA.md` gereği yeniden koşulmaz).

### 6.3 Hosta Alma, `ingest-eval` ve `report`

1. `/tmp/mvp_out_<DENEY>` hostta `data/results/mvp/<DENEY>/out/` altına kopyalanır.
2. DB yedeği alınır:
   ```powershell
   Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_w10_ingest
   ```
3. Her `<DENEY>` için `ingest-eval` ve `report` çalıştırılır:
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
4. **Rapor sonu denetimleri (`CRITERIA.md` Bölüm 2 ve Bölüm 3.3):**
   - `ingest-eval` stderr'de `UYARI:` basmamalı (`run_mvp_eval_sha256` ve `aegis_code_sha256` yerel kodla eşleşmeli).
   - `data/results/mvp/<DENEY>/report/meta.tsv` içinde `oracle_version=v2.1` ve `variant_set=13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6` doğrulanmalıdır.
   - `report/patches.tsv` içinde `32` satır, `pending=0` ve `N_0 = 17` dahil **her** `original_decision == "plausible"` satırda `static_decision` (`clean` veya `new_critical`) dolu olmalıdır.
   - `loc_naive` (`1/32` `empty`) ve `taint_naive` (`17/32` `empty`) örnekleri paydadan çıkarılmaz; `n_empty` ikincil ölçüt olarak raporlanır.

---

## 7. A1 `-p2` Yeniden Koşusu (`w10-agent-a1-t0-p2`, Post-Hoc Ayrıştırıcı Toleransı)

Bu bölüm, 2026-11-27 ön kaydındaki post-hoc ayrıştırıcı toleransı kuralıyla (etiketsiz tek JSON nesnesi kabulü) **yalnızca A1 kolunun** `w10-agent-a1-t0-p2` adıyla yeniden koşulması içindir. Ana `w10-agent-a1-t0` deneyinin dosyaları (`data/outputs/outputs_w10-agent-a1-t0.jsonl`, `data/results/rq2_rq3/check_outputs_w10.json`) ve veritabanı satırları korunur, üzerine yazılmaz.

### 7.1 Ön Koşullar ve Kaggle Paketinin Yeniden Üretimi

1. Önce yerel kod değişikliklerinin temiz olduğu doğrulanır:
   ```powershell
   .venv/Scripts/python.exe scripts/check_rq2_rq3_inputs.py --check-git
   ```
2. A1 başlangıç istem paketi değiştirilmez; aynı `data/prompts/aegis_agent_a1_v1.jsonl` kullanılır.
3. Bölüm 3'teki `data/kaggle_bundle_w10/` paketleme betiği yeniden çalıştırılır; böylece Kaggle paketindeki `aegis/agent_a1.py` güncellenmiş ayrıştırıcıyı (`allow_bare_json`) taşır. Ardından Kaggle dataset'indeki `aegis/` dosyaları güncellenir (`is_test == "1"` dosyaları yine pakete girmez).

### 7.2 `[Kaggle]` Yalnız A1 `-p2` Üretimi (`AEGIS_W10_ARMS=agent_a1_p2`)

1. Bölüm 4 Hücre 1 (`vllm==0.34.0`) ve Hücre 2 (`llm` yükleme) aynı şekilde çalıştırılır.
2. Hücre 3 başında yalnız A1 `-p2` modu seçilir (naive kollar ve ana A1 bu modda koşmaz):
   ```python
   import os
   os.environ["AEGIS_W10_ARMS"] = "agent_a1_p2"
   ```
   Dataset yolu varsayılan dışındaysa `os.environ["AEGIS_KAGGLE_DATA_DIR"] = "/kaggle/input/<dataset-yolunuz>"` eklenir; ardından [`kaggle/generate_week10.py`](../kaggle/generate_week10.py) çalıştırılır.
3. Çıktı `/kaggle/working/outputs_w10-agent-a1-t0-p2.jsonl` dosyasına yazılır (`n_bare_json_tool_calls` ve `tool_call_parser = "p2-bare-json"` alanlarıyla). Kesintide aynı hücre yeniden çalıştırılarak devam edilir.
4. İndirilecek tek dosya:
   - `data/outputs/outputs_w10-agent-a1-t0-p2.jsonl`

### 7.3 Yerel Çıktı Bütünlüğü Denetimi (`check-outputs`)

```powershell
.venv/Scripts/python.exe scripts/run_agent_a1.py check-outputs `
  --outputs-dir data/outputs `
  --prompts-dir data/prompts `
  --usable32 data/scan/usable32.txt `
  --arms w10-agent-a1-t0-p2 `
  --out data/results/rq2_rq3/check_outputs_w10_p2.json
```

- Tek başına denetimde `w10-agent-a1-t0-p2` kendi içinde (`32/32`, `tool_call_parser=p2-bare-json`, `0 <= n_bare_json_tool_calls <= n_tool_calls`, `vllm_version=0.34.0`) doğrulanır.
- İsteğe bağlı olarak ana kollarla birlikte (`--arms w10-loc-naive-t0,w10-taint-naive-t0,w10-agent-a1-t0,w10-agent-a1-t0-p2`) çalıştırılırsa ayrı Kaggle oturumundan kaynaklanan `model_revision`/`torch_version` farkı hata yerine açık `UYARI:` satırı olarak yazdırılır (eski `check_outputs_w10.json` dosyasının üzerine yazmayın).

### 7.4 Yerelde `prepare` / `generate` / `stage-eval`, `[K]`, `ingest-eval` ve `report`

1. DB yedeği alınır ve Aşama A–C çalıştırılır (istem dosyası ana A1 ile aynıdır; `--check-summary` yeni `-p2` özetini alır):
   ```powershell
   Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_w10_p2_generate

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py prepare `
     --prompts data/prompts/aegis_agent_a1_v1.jsonl `
     --manifest data/src/manifest.tsv

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py generate `
     --experiment w10-agent-a1-t0-p2 `
     --prompts data/prompts/aegis_agent_a1_v1.jsonl `
     --db data/aegis.db `
     --manifest data/src/manifest.tsv `
     --src data/src `
     --runs-dir data/results/mvp/w10-agent-a1-t0-p2/runs `
     --provider replay `
     --replay-jsonl data/outputs/outputs_w10-agent-a1-t0-p2.jsonl `
     --check-summary data/results/rq2_rq3/check_outputs_w10_p2.json `
     --n 1 `
     --temperature 0.0 `
     --seed 0 `
     --oracle-version v2.1

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py stage-eval `
     --experiment w10-agent-a1-t0-p2 `
     --db data/aegis.db `
     --stage-dir data/results/mvp/w10-agent-a1-t0-p2/stage `
     --oracle-version v2.1
   ```
2. `[K]` konteyner değerlendirmesi (`n_jobs > 0` ise; konteyner kodu temiz `HEAD` ile güncellenmiş olmalıdır):
   ```bash
   bash scripts/run_mvp_eval.sh --stage /tmp/mvp_stage_w10-agent-a1-t0-p2 --out /tmp/mvp_out_w10-agent-a1-t0-p2
   ```
   Başarı ölçütü: çıkış kodu `0`, `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0` ve `/tmp/mvp_out_w10-agent-a1-t0-p2/meta.tsv`.
3. Hosta alma, `ingest-eval` ve `report`:
   ```powershell
   Copy-Item data/aegis.db data/aegis.db.bak_<tarih>_before_w10_p2_ingest

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py ingest-eval `
     --experiment w10-agent-a1-t0-p2 `
     --db data/aegis.db `
     --eval-out-dir data/results/mvp/w10-agent-a1-t0-p2/out `
     --stage-dir data/results/mvp/w10-agent-a1-t0-p2/stage `
     --manifest data/src/manifest.tsv `
     --src data/src `
     --accepted data/variants/accepted `
     --oracle-version v2.1

   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py report `
     --experiment w10-agent-a1-t0-p2 `
     --db data/aegis.db `
     --report-dir data/results/mvp/w10-agent-a1-t0-p2/report `
     --accepted data/variants/accepted `
     --oracle-version v2.1
   ```
4. Analiz betiği çalıştırıldığında (`scripts/analyze_rq2_rq3.py run --out data/results/rq2_rq3 --overwrite`), `data/results/mvp/w10-agent-a1-t0-p2/report/patches.tsv` mevcutsa `-p2` kolu "post-hoc ayrıştırıcı toleransı" ibaresiyle ayrı ikincil satır ve ayrı bölümde raporlanır; birincil `A3_pareto` kararı ana `w10-agent-a1-t0` kolunun kararı olarak kalır.
