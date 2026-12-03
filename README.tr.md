# AEGIS

[English](README.md) | **Türkçe**

AEGIS (*Analysis-guided, Exploit-Grounded Iterative Security repair*), Python
projelerindeki güvenlik açıklarının büyük dil modelleriyle (LLM) onarılmasını
inceleyen bir bitirme projesidir. Veri kümesi olarak [Vul4Py](https://github.com/tabudz/vul4py)
kullanılır: her örnekte zafiyetli (`vulnerable/`) ve düzeltilmiş (`fixed/`) kaynak
ağacı, fonksiyonel testler ve zafiyeti tetikleyen exploit testi bulunur. Model
(Qwen2.5-Coder-32B, Kaggle üzerinde vLLM) SEARCH/REPLACE düzenlemeleri üretir;
düzenlemeler yamaya çevrilip konteynerde fonksiyonel + exploit testleriyle
değerlendirilir. Exploit testinin payload mutasyonlarıyla (varyant kabul kapısı)
sağlamlaştırılması projenin ikinci ayağıdır.

## Dizin yapısı

```
aegis/            Paylaşılan kütüphane: istem üretimi (prompting), SEARCH/REPLACE
                  ayrıştırma ve uygulama (edits), SQLite şeması (db), payload
                  uygunluğu (eligibility), varyant kabul kapısı (variant_gate)
scripts/          Ana hat betikleri (aşağıdaki sıra)
scripts/diag/     Tek seferlik teşhis betikleri (ana hatta gerekmez)
kaggle/           Kaggle not defterine yapıştırılan üretim hücreleri (generate*.py)
patches/          Vul4Py üzerindeki oracle değişikliklerimiz (yama dosyası)
data/             Girdi/çıktı verisi; prompts/, scan/, results/, payloads/, variants/,
                  oracle_validity/ ve özet dosyaları izlenir
                  (aegis.db, export/, outputs/, runs/, stage/, evals/, vul4py/ yerel)
docs/             Proje planı, mutasyon kataloğu, haftalık deney ve koşu notları
tests/            Birim testleri (pytest)
```

## Kurulum

### Yerel (Windows/Linux host)

Host'ta yalnızca istem üretimi, Kaggle çıktılarının işlenmesi, DB işlemleri,
özetler ve birim testleri çalışır.

```bash
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt   # Linux: .venv/bin/python
```

### Vul4Py

Vul4Py `data/vul4py/` altına klonlanır ve depoya **eklenmez** (lisansı yok).
Oracle değişikliklerimiz (`fork --clean-tests`, `functional_exclusions`,
`backport_test_fixtures`, `evaluate.py` karar alanları) `patches/vul4py_oracle_v2.patch`
olarak tutulur. Klonlama, taban commit ve yamanın uygulanması için:
[patches/README.md](patches/README.md).

### Konteyner ve `AEGIS_VUL4PY_ROOT`

Testlerin koşulduğu her şey (tarama, değerlendirme, varyant kapısı) Vul4Py'nin
`Dockerfile`'ından kurulan konteynerde çalışır. Dockerfile çalışma dizinini
`/mnt/data/ngoctanbui/vul4py/vul4py_v2` olarak sabitler (conda ortam betikleri
mutlak yol gömdüğü için içeride ve dışarıda aynı yol). Vul4Py klonu bu yola bağlanır.

Konteyner betikleri bu kökü `AEGIS_VUL4PY_ROOT` ortam değişkeninden okur;
tanımlı değilse yukarıdaki yol varsayılandır, yani konteynerde ayar gerekmez.
Başka bir yerde çalıştırmak için:

```bash
export AEGIS_VUL4PY_ROOT=/yol/vul4py
```

Bu değişkeni kullananlar: `controls.py`, `gold_control.py`, `stage_controls.sh`,
`run_eval_jobs.sh`, `fetch_evals.sh`, `probe_old_tests_on_fixed.py` ve
`scripts/diag/` altındaki konteyner betikleri. `export_workspaces.py`,
`extract_exploit_candidates.py`, `run_variant_gate.py` kökü `--workspace-root`
argümanıyla alır; `autofix_deps.py` ve `auto_skip_func.py` ise Vul4Py kökünün
`scripts/` dizininden çalıştırıldıklarını varsayar.

## Uçtan uca yeniden üretim

Her adımda **[K]** = konteynerde, **[H]** = host'ta, **[Kaggle]** = Kaggle not
defterinde. Ara dosyalar konteyner ile host arasında elle kopyalanır
(`docker cp` vb.).

### 1. Tarama ve sağlık doğrulaması [K]

```bash
python3 scripts/vul4py.py --workspace-root workspaces scan --jobs 8    # Vul4Py'nin kendi betiği
python3 scripts/autofix_deps.py --report workspaces/scan_report.tsv  # eksik test bağımlılıkları
python3 scripts/auto_skip_func.py                                    # fixed/'te de düşen gürültü testleri
python3 scripts/apply_overrides.py && python3 scripts/vul4py.py --workspace-root workspaces scan --only <id,...>
```

Son tarama raporu `data/scan/scan_report_final_v2.tsv` olarak host'a alınır;
`status=OK` satırları sonraki tüm adımlarda paydadır.
`scripts/probe_old_tests_on_fixed.py` [K], M4 `functional_exclusions` listelerinin
ölçütüdür: eski baseline testlerini gerçek düzeltmeye karşı koşar ve düzeltmenin
kendisinin geçersiz kıldığı testleri bulur.

### 2. Dışa aktarma ve istem üretimi

```bash
python3 scripts/export_workspaces.py --workspace-root workspaces --out export.jsonl  # [K] -> data/export/export.jsonl
python scripts/fetch_advisories.py         # [H] OSV duyuruları -> data/advisories/
python scripts/build_prompts.py            # [H] -> data/prompts/baseline_direct_v2.jsonl
python scripts/make_run_prompts.py         # [H] -> data/prompts/baseline_direct_v2_healthy.jsonl (pass@k)
```

### 3. Yama üretimi [Kaggle]

`data/prompts/*.jsonl` bir Kaggle Dataset olarak yüklenir; `kaggle/generate.py`
model yükleme hücresinden sonra tek hücre olarak çalıştırılır ve
`/kaggle/working/outputs_<TAG>.jsonl` dosyalarını üretir. Bunlar `data/outputs/`
altına indirilir.

### 4. Çıktıların işlenmesi [H]

```bash
python scripts/ingest_outputs.py --outputs data/outputs/outputs_<TAG>.jsonl \
    --experiment baseline-direct-v2-t0 --prompt-version direct-v2
```

SEARCH/REPLACE blokları ayrıştırılır, yamaya çevrilir (`data/runs/<deney>/<id>/patch.diff`)
ve `data/aegis.db`'ye yazılır; uygulanamayanlar `edit_*` kararı alır.

### 5. Değerlendirme

```bash
python scripts/stage_eval_jobs.py --prefix v2_    # [H] -> data/stage/<agent>/<id>/patch.diff + jobs.txt
# data/stage/ içeriği konteynerde $AEGIS_VUL4PY_ROOT/runs/ altına kopyalanır
bash scripts/run_eval_jobs.sh                     # [K] runs/jobs.txt, 4 paralel, iş başına 600 sn
bash scripts/fetch_evals.sh v2_                   # [K] -> /tmp/evals_out (host'ta data/evals/)
```

Zaman aşımı/çökmede `run_eval_jobs.sh` yedek bir `eval.json` yazar
(`apply_ok: null`, `notes: "timeout: ..."`); bunlar `fail_timeout` olarak işlenir.

Hat doğrulaması için kontrol yamaları (isteğe bağlı) [K]:
`python3 scripts/controls.py ID...` (gold2 + noop) → `bash scripts/stage_controls.sh <id_listesi> v2_`
→ `run_eval_jobs.sh`; host'ta `python scripts/summarize_controls.py --gold v2_gold --noop v2_noop`
(beklenen: gold → plausible, noop → fail_exploit).

### 6. Sonuçların DB'ye işlenmesi ve özet [H]

```bash
python scripts/ingest_evals.py --evals data/evals/v2_qwen_direct --experiment baseline-direct-v2-t0
python scripts/summarize_baseline.py --oracle-version v2     # pass@1 / pass@4, karar dağılımı
python scripts/export_results_tsv.py --oracle-version v2     # -> data/results/evaluations_v2.tsv (izlenir)
```

Bakım betikleri (DB'yi değiştirir, önce yedek alın): `relabel_oracle_versions.py`,
`supersede_oracle_rows.py`.

### 7. Varyant kabul kapısı

```bash
python3 scripts/extract_exploit_candidates.py --workspace-root workspaces \
    --ids usable32.txt --out exploit_candidates.json --tsv exploit_candidates.tsv   # [K]
python scripts/classify_payload_eligibility.py                                      # [H] payload_annotations.json -> payload_coverage.tsv
python3 scripts/run_variant_gate.py --workspace-root "$AEGIS_VUL4PY_ROOT/workspaces" \
    --out /tmp/gate_pilot_results.json --which pilot                                # [K] pilot | catalog | rest
python scripts/reclassify_gate_results.py data/payloads/gate_*_results.json         # [H] konteyner gerekmez
```

`payload_annotations.json` aday listesinden elle, gerekçeyle hazırlanır; ayrıntı
için `docs/AEGIS_Mutasyon_Katalogu.md`.

## Teşhis betikleri

`scripts/diag/` altındakiler belirli bir sorunu araştırmak için bir kez yazılmış
betiklerdir (log özetleri, fixture/overlap taramaları, takılan süreçleri öldürme,
kısmi yeniden koşu). Ana hat bunlara bağlı değildir; çoğu konteynerde çalışır ve
kullanımı dosyanın başında yazar.

## Testler

```bash
.venv/Scripts/python.exe -m pytest -q
```

Testler konteyner ya da Vul4Py gerektirmez.

## Teşekkür

Bu proje [Vul4Py](https://github.com/tabudz/vul4py) veri kümesi ve değerlendirme
altyapısı üzerine kuruludur. Vul4Py'nin kaynak kodu bu depoya kopyalanmaz;
`patches/` altındaki yama dosyası yalnız bizim oracle değişikliklerimizi içerir.
Vul4Py'yi hazırlayıp yayımlayan yazarlara teşekkür ederiz.
