# AEGIS — Hafta 8 Uçtan Uca MVP Teknik Raporu

Tarih: 2026-11-22 (güncelleme: 2026-11-25 — İş 8 gerçek koşu sonuçları, denetim düzeltmeleri A–E ve post-hoc `-p2` duyarlılık analizi). Kaynaklar: `aegis/evidence_prompt.py`, `scripts/build_evidence_prompts.py`, `aegis/generator.py`, `aegis/edits.py`, `aegis/code_digest.py`, `kaggle/generate_week8.py`, `kaggle/load_model_week8.md`, `aegis/pipeline.py`, `scripts/run_aegis_pipeline.py`, `scripts/run_mvp_eval.sh`, `data/results/evidence_prompts/{summary,meta}.tsv`, `data/prompts/aegis_evidence_v1_*.jsonl`, `data/src/manifest.tsv`, `data/results/mvp/*/report/*.tsv`, `data/results/mvp/audit_sample_20261123/*.tsv`, `data/results/mvp/p2_sensitivity/*.tsv` ve `STATUS.md`.

- **Kural 1 (sızdırma yasağı):** Kanıt-temelli istem derleyicisi (`evidence_prompt.py`, `build_evidence_prompts.py`), yama üretici katmanı (`generator.py`, `kaggle/generate_week8.py`) ve Aşama A–C (`pipeline.py`) üretim sırasında varyant, `payload_expr`, resmî exploit testi veya `fixed/` içeriği okumaz; `taint` kolu `loc` tohumlarını veya düzeltme satır aralıklarını okumaz.
- **Kural 6 (raporlama):** Rapordaki tüm oranlar ham `pay/payda` biçiminde yazılır; küçük paydada yüzde veya tahmin/yuvarlama kullanılmaz.
- **Kapsam ve yürütme durumu:** Bu rapor Hafta 8 kod birleştirmesini, gerçek veri üzerinde istem derleme çıktılarını, sentetik `dry-run` doğrulamasını, İş 8 kapsamında tamamlanan `6` ana `[Kaggle]` + `[K]` (`oracle_version = v2.1`, `480` üretim) koşusunun sonuçlarını (Bölüm 8), örneklem denetimini (`data/results/mvp/audit_sample_20261123/`), post-hoc `-p2` ayrıştırıcı toleransı duyarlılık / tekrar-tutarlılık analizini (Bölüm 9) ve denetim düzeltmelerini (`(A)–(E)`) belgeler. Tüm gerçek sonuçlar `data/aegis.db` (`generations = 1182`, `evaluations = 1376`: önceki `baseline` `222`/`410` + ana `w8-*` `480`/`483` + post-hoc `-p2` `480`/`483`, ayrı deney kümeleri birleştirilmeden) ve izlenen `data/results/mvp/` TSV tablolarında kayıtlıdır.

---

## 1. Özet ve Kapsam

Hafta 8'in amacı, Hafta 1–7 boyunca geliştirilen bileşenleri — `data/src/` kaynak ağacı, kod özellik grafı (Hafta 5), taint yolu çıkarımı (Hafta 6), kanıt seçici `v2` ve `topk` tabanı (Hafta 7), arama/değiştirme düzenleme motoru (`aegis/edits.py`), 6 adımlı doğrulayıcı (`evaluate.py`, `patch_variants.py`, `static_check.py`) ve SQLite günlüğü (`aegis/db.py`) — tek bir uçtan uca MVP boru hattında birleştirmektir.

Bu kapsamda aşağıdaki işler tamamlanmıştır:
1. **Gerçek veri üzerinde istem derleme (Hafta 8 iş 1):** `32` ölçülebilir örnek × `3` yapılandırma (`taint:v2:6000:90`, `taint:topk:6000`, `loc:v2:6000:90`) için toplam `96` istem JSONL kaydı gerçek `data/src/`, `data/graphs/`, `data/advisories/` ve `data/tokenizer/tokenizer.json` üzerinde üretildi (`0/32` boş, `0/32` bütçe taşması, `0/32` kırpılan istem; ardışık iki koşuda tüm JSONL ve TSV dosyaları bayt bayt özdeş).
2. **Yama üretici katmanı ve tam-kaynak diff çıkarımı (Hafta 8 iş 2):** Tek `PatchGenerator` protokolü altında `OfflineReplayGenerator`, `MockGenerator` ve standart kütüphane tabanlı `OpenAICompatibleGenerator` ile `data/src/manifest.tsv` içindeki tüm `1099` test-dışı (`is_test=0`) dosyayı kapsayan tam-kaynak diff çıkarıcısı kuruldu; 6 koşullu `[Kaggle]` üretim betiği (`kaggle/generate_week8.py`) hazırlandı.
3. **Uçtan uca boru hattı ve `[K]` konteyner koşucusu (Hafta 8 iş 3):** Aşama A–E (`prepare`, `generate`, `stage-eval`, `ingest-eval`, `report`), Hafta 9 (K3) tipli geri bildirim döngüsü için 6 hata sınıfı + 4 terminal/yardımcı durumlu `VerdictClass` sözleşmesi ve birleşik konteyner betiği (`scripts/run_mvp_eval.sh`) oluşturuldu.
4. **Tam hat doğrulaması ve `v2.1` paketi:** `scripts/run_aegis_pipeline.py dry-run` komutu izole geçici dizinde `10` sentetik senaryo ve `9` karar sınıfı üzerinden A → E tam döngüsünü üretim `data/aegis.db`'ye dokunmadan geçti ve ardışık iki raporda bayt bayt özdeş TSV çıktıları üretti; `CVE-2025-58438` sonrası `--oracle-version v2.1` sözleşmesi ve ön-denetimleri kilitlendi.
5. **Gerçek `[Kaggle]` + `[K]` (`v2.1`) koşuları, örneklem denetimi ve post-hoc `-p2` analizi (İş 8):** `6` ana deneyde (`480` üretim) `397/480` yama sahnelendi, `392/480` uygulandı, **`1/480`** makul ve **`1/480`** dayanıklı onarım elde edildi (`w8-taint-v2-t0`, `CVE-2021-32839`; `PGS = 1.0`, `2/2` varyant savunuldu, Semgrep temiz, yanıltıcı onarım `0/1`). Ön eleme denetiminde `18/83` hat kaynaklı ayraç sızıntısı saptandı; ön kayıtlı post-hoc `-p2` duyarlılık analizinde makul yama yine **`1/480`** (`0/18` kurtarılan makul), tekrar-tutarlılık ise **`393/397`** (her iki koşuda zaman aşımı/altyapı olmayan çiftlerde `389/389`) olarak ölçüldü. Ardından İş 8 denetim kartının `(A)–(E)` gözlemlenebilirlik ve kayıt düzeltmeleri tamamlandı.

---

## 2. Mimari ve Aşama Akışı (Aşama A–E)

Hafta 8 MVP hattı beş aşamalı belirlenimci bir veri akışı izler:

```text
Seçim TSV + Graf + data/src + Advisory
   │
   ▼  [Aşama A: scripts/build_evidence_prompts.py + aegis/pipeline.py::prepare_prompts]
data/prompts/aegis_evidence_v1_*.jsonl
   │
   ├──► [Kaggle: kaggle/generate_week8.py] ──► outputs_<TAG>.jsonl
   │                                                  │
   ▼  [Aşama B: aegis/pipeline.py::generate_patches + aegis/generator.py]
runs/<exp>/<vid>/patch.diff  +  DB (generations; ön-eleme edit_*_fail -> evaluations)
   │
   ▼  [Aşama C: aegis/pipeline.py::stage_eval]
stage/{jobs.tsv, stage_meta.tsv, patches/<agent>/<vid>/patch.diff}
   │
   ▼  [Konteyner [K]: bash scripts/run_mvp_eval.sh]
      ├─ Adım 1–4 (paralel -P 4, CVE başına flock, timeout 600s): evaluate.py -> evals/
      └─ Adım 5–6 (sıralı, yalnızca plausible=True): run_patch_variants.py -> pv/, run_static_check.py -> static/
   │
   ▼  [Aşama D: aegis/pipeline.py::ingest_eval]
DB (evaluations: original + variant + static, SHA-256 ve oracle_version doğrulamalı)
   │
   ▼  [Aşama E: aegis/pipeline.py::report (salt okunur DB)]
report/{patches.tsv, funnel.tsv, verdicts.tsv, summary.tsv, meta.tsv}
```

### 2.1 İstem Hazırlama (`aegis/evidence_prompt.py` + `scripts/build_evidence_prompts.py` + Aşama A `prepare`)
- **Saf modül (`aegis/evidence_prompt.py`):** `aegis/prompting.py` içinden yalnızca `SYSTEM_PROMPT`, `Excerpt` ve `build_user_prompt` salt okunur içe aktarılır. Sabitler: `PROMPT_VERSION = "aegis-evidence-v1"`, `CONTEXT_LEN = 8192`, `MAX_NEW_TOKENS = 1536`, `TEMPLATE_OVERHEAD = 40`, `MERGE_GAP = 2`, `MAIN_TAU_Q = 90`. Desteklenen kollar `("taint", "loc")`, seçiciler `("v2", "v2a", "v2b", "v1", "topk", "naive", "whole_file")` ve `tau_q` kabul eden seçiciler `("v2", "v2a")`'dır.
- **Kendi-satırları (own-lines) ve birleştirme:** Her seçili düğüm için `[start, end]` aralığından doğrudan çocuk düğümlerin `[cs, ce]` aralıkları çıkarılır (`own_line_numbers`); böylece büyük `module` veya `class` düğümleri seçilse bile tüm dosya gövdesi bağlama taşmaz. Seçili düğümlerin kendi satırları dosya başına birleştirilir, `s <= cur_e + 2` kuralıyla aralıklara birleştirilir (`merge_line_numbers`, `gap=2`), baş/son boşluk-yalnız satırlar kırpılır (`_excerpts_from_lines`).
- **Sıkı bütçe denetimi:** `est = count(SYSTEM_PROMPT) + count(user) + TEMPLATE_OVERHEAD` toplamı `est + MAX_NEW_TOKENS <= CONTEXT_LEN` (`6656` istem token üst sınırı) koşulunu aşarsa en son seçilen düğümden geriye doğru düğüm düşürülerek (`dropped_nodes`, `budget_trimmed = True`) yeniden derlenir.
- **CLI (`scripts/build_evidence_prompts.py`) ve Aşama A (`prepare_prompts`):** Üretici betik; tokenizer SHA-256, `data/src/manifest.tsv` ve kaynak dosya SHA-256'ları, `data/graphs/summary.tsv` ve `32` graf JSON SHA-256'ları ile seçim `meta.tsv`/`selections.tsv` özetlerini yazmadan önce doğrular; uyuşmazlıkta çıkış `2` döner ve hiçbir dosya yazmaz. `run_aegis_pipeline.py prepare` ise istem JSONL şemasını, tekil `vuln_id` kısıtını, manifest üyeliğini ve JSONL SHA-256 özetini doğrular.

### 2.2 Yama Üretimi ve Diff Çıkarımı (`aegis/generator.py` + `kaggle/generate_week8.py` + Aşama B `generate`)
- **`aegis/generator.py`:** `PatchGenerator` protokolünü (`OfflineReplayGenerator`, `MockGenerator`, `OpenAICompatibleGenerator`) ve tam-kaynak diff çıkarıcısını (`load_vuln_manifest_info`, `response_to_patch`, `patched_files_from_diff`, `patched_syntax_error`) sağlar.
- **`kaggle/generate_week8.py`:** Kaggle notebook ortamında vLLM (`Qwen/Qwen2.5-Coder-32B-Instruct-AWQ`, `MAX_MODEL_LEN = 8192`, `CHUNK = 16`) üzerinde `3` istem dosyası × `2` örnekleme ayarı = `6` ardışık koşuyu çalıştırır; parça bazlı JSONL eklemesi ve `(vuln_id, sample_idx)` + `(model, temperature, seed, top_p)` kontrolüyle kesintiden devam (`load_done_state`) sağlar. İlgili `2 × T4` kurulum ve `llm` yükleme hücresi `kaggle/load_model_week8.md` altında belgelenmiştir. Çıktı satırlarına ek olarak `top_p`, `max_tokens`, `vllm_version` ve `torch_version` alanları yazılır (İş 8 denetim (E)); bu alanlar `OfflineReplayGenerator` içinde `GeneratedCandidate.extra` sözlüğüne aktarılır ve `strict_match` davranışı değişmez.
- **Aşama B (`generate_patches`):** İstem JSONL'sini yükler, `data/src/manifest.tsv` üzerinden `is_test=0` dosyaları SHA-256 doğrulamasıyla okur, mevcut `(experiment_id, vuln_id, attempt)` kayıtlarını kontrol ederek idempotent biçimde üretimi yürütür (`patch_diff` boş ve 0 `original` kaydı olan yarım kalmış satır görürse durur). `patch_ready` kararında atomik diff dosyası (`patch.diff` veya `attempt >= 2` için `patch_a<attempt>.diff`) ve `generations` kaydı yazar; `edit_parse_fail` / `edit_apply_fail` durumunda ayrıca `evaluations` tablosuna `oracle_kind='original'`, `apply_ok=0` satırı işler. Deney oluşturulurken `experiments.git_commit` (ve kapı kaydında `gate_results.git_commit`) alanını dolduran `aegis/db.py::current_git_commit`, `-dirty` ekini yalnızca `GIT_DIRTY_PATHS = ("aegis", "scripts", "kaggle", "patches", "tests")` altındaki izlenen değişikliklerde üretir (`STATUS.md`, `docs/`, kök ortam dosyaları ve kod yollarındaki izlenmeyen yeni dosyalar `-dirty` sayılmaz; kaynak ağacı ve kabul edilmiş varyant paketleri `data/src/manifest.tsv` ve `accepted/manifest.json` SHA-256 doğrulamalarıyla, aday varyant/payload dosyaları `tests/test_variant_data.py` `SNAPSHOT_SHA256` ile, istem üretimi `prepare` ve `data/results/evidence_prompts/meta.tsv` ile kilitlenir — `data/prompts/*.jsonl` SHA-256'sı DB'de saklanmadığından `git_commit` bunların yerini tutmaz; git erişilemezse uyarı günlüğü yazılıp `None` döner).

### 2.3 Değerlendirme ve Raporlama (`aegis/pipeline.py` + `scripts/run_aegis_pipeline.py` + `scripts/run_mvp_eval.sh`)
- **Zorunlu `--oracle-version` CLI sözleşmesi (`scripts/run_aegis_pipeline.py`):** `generate`, `stage-eval`, `ingest-eval` ve `report` alt komutlarının tamamında `--oracle-version` bayrağı zorunludur (`required=True`); böylece sessiz `v2` varsayılanına düşülmesi önlenir (`aegis/db.py::DEFAULT_ORACLE_VERSION = "v2"` ise yalnızca geriye dönük API uyumluluğu için korunur).
- **Aşama C (`stage_eval`):** DB'yi salt okunur açar, `patch_diff` dolu tüm üretimler için `format_agent_name` (`mvp_<slug>_a<attempt>` veya `<prefix>_a<attempt>`) ile çakışmasız ajan adı üretir; varsa mevcut `eval_out_dir/evals/<agent>/<vid>/eval.json` dosyalarını atlayabilir (`--force-stage` yoksa); `patches/<agent>/<vid>/patch.diff`, `jobs.tsv` ve `stage_meta.tsv` (`jobs_tsv_sha256`, `n_jobs`, `oracle_version_target`) dosyalarını atomik yazar.
- **Konteyner koşucusu (`scripts/run_mvp_eval.sh`):**
  1. Ön-denetimler: boş olmayan `--out` dizinini reddeder; `stage_meta.tsv` ve `jobs.tsv` sembolik bağ kontrollerini yapar; `stage_meta.tsv` içindeki `oracle_version_target=v2.1` değerini ve `$VUL4PY_ROOT/dataset/functional_exclusions/CVE-2025-58438.txt` dosyasının (sembolik bağ olmayan düzenli dosya) SHA-256 özetini (`da73b65bb035ecbd8f57f39cf12723f718d854e5a22e924cb64040f141e95134`) işleri başlatmadan önce doğrular (uyuşmazlıkta hiçbir iş koşmadan `exit 2` ile durur); `jobs_tsv_sha256` ve satır sayısını doğrular; her iş satırında `gen_id`, `attempt`, `agent`, `cve_id`, `diff_sha256`, güvenli göreli yol, sembolik bağ ve `realpath` kök kaçış denetimi ile yama SHA-256 doğrulaması yapar. Ardından Adım 1–6 başlamadan `$OUT/meta.tsv` dosyasını (`oracle_version=v2.1`, `cve_58438_exclusion_path`, `cve_58438_exclusion_sha256`, `jobs_tsv_sha256`, `run_mvp_eval_sha256`, `aegis_code_sha256`) yazar. Son iki alan konteynerde koşan kodun özetidir (İş 8 denetim (B), 2026-11-24): `run_mvp_eval_sha256` çalışan betiğin düz SHA-256'sı; `aegis_code_sha256` ise `aegis/code_digest.py` ile hesaplanan özet (`aegis/` altındaki bütün `.py` dosyaları, alt paketler dahil, `__pycache__` hariç, artı betiğin çalıştırdığı `scripts/run_patch_variants.py` ve `scripts/run_static_check.py` ile birincinin importlib ile yüklediği `scripts/run_variant_gate.py`; sıralı `"<yol>\0<sha256>\n"` satırlarının SHA-256'sı; sembolik bağlı dosya ya da dizin ve kontrol karakterli yol reddedilir). Özet hesaplanamazsa betik iş başlatmadan `exit 2` ile durur. Kapsam dışı: `aegis/` altındaki `.py` olmayan dosyalar ve vul4py tarafı (`scripts/evaluate.py`, oracle yaması). Sınır: Özeti hesaplayan kod özetlenen ağacın içindedir; kontrol kazara sapmayı (yanlış commit, eski kopya) yakalar, kasıtlı kurcalamaya karşı koruma değildir.
  2. Adım 1–4 (`xargs -0 -n 4 -P "$JOBS_PARALLEL"`, varsayılan `4`): Her CVE için `flock "$VUL4PY_ROOT/runs/.lock_${cve_id}"` kilidi altında `timeout -k 30 "$EVAL_TIMEOUT"` (`600` sn) ile `evaluate.py` çalıştırır. `evaluate.py` tamponsuz koşar (`PYTHONUNBUFFERED=1`, `-u`). `eval.json` oluşmazsa `rc=124` için `timeout:` veya diğer çıkış kodları için `infra:` notlu yedek `eval.json` (`apply_ok=None`) yazar; `notes` yalnız bu sabit metni taşır (karar kuralı `"timeout" in notes`'a bakar). Yedek kayıt ayrıca şu alanları taşır: `elapsed_s` (kilit alındıktan sonra ölçülen gerçek süre, tam saniye; 2026-11-24 öncesi kayıtlarda sabit `EVAL_TIMEOUT`), `evaluate_rc` ve `run_log_tail` (`run.log`'un son 64 KiB'ından son 20 satır / 4000 karakter; sembolik bağ izlenmez; güvenilmez metindir, istem ya da rapora temizlenmeden bağlanmaz). Aday çalışma ağacını temizler.
  3. Adım 5–6 (sıralı, yalnızca `plausible == True`): `--skip-step5` verilmemişse ve `data/variants/accepted/<cve_id>.json` mevcutsa `scripts/run_patch_variants.py` ile 5. adım çıktısını `pv/<gen_id>.json` olarak üretir; ardından `plausible` işlerin tamamı için `scripts/run_static_check.py` ile Semgrep (`p/python` + `p/security-audit`) taramasını `static/<gen_id>.json` olarak çalıştırır. Çıkışta `ALL_DONE hata=<n> infra=<m> infra_timeout=<t> infra_other=<o>` basar (`m = t + o`; `infra_timeout`, `notes`'unda `timeout` geçen ve `decide_original`'da `fail_timeout` olan kayıtlardır; `hata > 0` veya `infra > 0` ise çıkış kodu `1`). Etkilenen işler `logs/infra_ids.txt` ve `logs/hata_ids.txt` dosyalarına `gen_id<TAB>step<TAB>kind<TAB>reason` başlığıyla yazılır (`gen_id` `-` ise satır tek bir işe bağlı değildir, ör. `xargs_rc`); iki dosya koşu başında silinir, erken çıkışta oluşmaz. Bilinen sayım farkı: Adım 1–4'te bozuk `eval.json` veren bir iş Adım 5–6 taramasında yeniden sayılır, `xargs` hatası da ayrıca bir `hata` ekler.
- **Aşama D (`ingest_eval`):** Veritabanına bağlanmadan önce `stage_meta.tsv` (`oracle_version_target` dahil) ve `jobs.tsv` SHA-256'sını doğrular; `stage_dir` verildiğinde veya `oracle_version == "v2.1"` iken `$OUT/meta.tsv` dosyasını zorunlu tutar ve `oracle_version`, `jobs_tsv_sha256` (`stage_dir` verildiğinde) ile `v2.1` için `cve_58438_exclusion_sha256` (`da73b65bb035ecbd8f57f39cf12723f718d854e5a22e924cb64040f141e95134`) değerlerini (`stage_meta.tsv` ile birlikte) çapraz doğrular. `meta.tsv` kod özetlerini (`run_mvp_eval_sha256`, `aegis_code_sha256`) taşıyorsa bunları aynı `aegis/code_digest.py` ile yerel çalışma ağacından hesaplanan değerlerle karşılaştırır; uyuşmazlık, yalnız birinin bulunması ya da geçersiz (boş dahil) değer `PipelineError` ile DB'ye yazmadan durdurur. İki anahtarı da hiç taşımayan eski `meta.tsv` (İş 8'in 6 deneyi) uyarıyla kabul edilir (`IngestResult.warnings`, CLI'da stderr'e `UYARI:`). Sonuç: Konteynere kopyalanan kod ile ingest anındaki yerel kod aynı olmalıdır; arada `aegis/` değişirse ingest durur. `oracle_version` `"v2"` ile başlıyorsa `eval.json` içinde `clean_functional == True` zorunludur. `decide_original` ile `original` kararını hesaplar (yerel tam-kaynak sözdizimi denetimi + `eval.log` `_COLLECTION_RCS = (2, 4)` içe aktarma belirteçleri + `apply_ok=None` timeout/infra ayrımı). Adım 5 için `variant_set` özetini ve kabul edilmiş varyant kimlik listesini `manifest.json` ile karşılaştırır; Adım 6 için `schema == "aegis-static-v1"`, kural özetleri (`rules_digest`), `diff_sha256` ve `sc.evaluate(...)` yeniden hesabını doğrular. Tüm yazımlar idempotenttir (özdeş kayıt atlanır, çelişkili kayıt hata verir) ve `original != 'plausible'` iken Adım 5/6 kaydı kabul edilmez.
- **Aşama E (`report`):** DB'yi `file:...?mode=ro` ile salt okunur açar; varsa `manifest.json` ile `gate_results_current` tutarlılığını kontrol eder; tek `static` `oracle_version` ve tek `variant_set` zorunluluğu uygular. `patches.tsv`, `funnel.tsv`, `verdicts.tsv`, `summary.tsv` ve `meta.tsv` dosyalarını deterministik UTF-8 LF olarak üretir.

---

## 3. Gerçek Veri İstem Derleme Sonuçları

`scripts/build_evidence_prompts.py` varsayılan yapılandırma ile (`taint:v2:6000:90,taint:topk:6000,loc:v2:6000:90`) gerçek veri üzerinde çalıştırılmıştır (`data/results/evidence_prompts/summary.tsv` ve `meta.tsv`, `data/prompts/aegis_evidence_v1_*.jsonl`).

### 3.1 Üç Yapılandırmanın Karşılaştırma Tablosu (`summary.tsv` `ALL` Satırları + JSONL Dağılımı)

Aşağıdaki değerler `data/results/evidence_prompts/summary.tsv` dosyasındaki `scope = ALL` satırlarından ve ilgili `data/prompts/aegis_evidence_v1_*.jsonl` dosyalarından birebir okunmuştur:

| Metrik | `taint:v2:6000:90` | `taint:topk:6000` | `loc:v2:6000:90` |
|---|---|---|---|
| Çıktı JSONL dosyası | `aegis_evidence_v1_taint_v2_b6000.jsonl` | `aegis_evidence_v1_taint_topk_b6000.jsonl` | `aegis_evidence_v1_loc_v2_b6000.jsonl` |
| `context_strategy` etiketi | `taint:v2:tau90:b6000` | `taint:topk:b6000` | `loc:v2:tau90:b6000` |
| `n_prompts` | `32/32` | `32/32` | `32/32` |
| `n_empty` | `0/32` | `0/32` | `0/32` |
| `n_over_budget` | `0/32` | `0/32` | `0/32` |
| `n_trimmed` | `0/32` | `0/32` | `0/32` |
| `n_selected_nodes` | `2375/2375` (`[11, 132]`, ortanca `75.5`) | `2071/2071` (`[11, 105]`, ortanca `72.0`) | `2434/2434` (`[11, 120]`, ortanca `83.0`) |
| `n_dropped_nodes` | `0/2375` | `0/2071` | `0/2434` |
| `n_excerpts` | `1825/32` (`[2, 129]`, ortanca `59.0`) | `1384/32` (`[1, 100]`, ortanca `46.5`) | `1832/32` (`[1, 117]`, ortanca `66.5`) |
| `est_prompt_tokens` toplamı / sınır | `180767/212992` | `177556/212992` | `180022/212992` |
| `est_prompt_tokens` (en düşük / ortanca / en yüksek) | `2459` / `5756.0` / `6371` | `2459` / `5713.5` / `6156` | `2459` / `5714.0` / `6298` |
| En yüksek `est_prompt_tokens + 1536` (`<= 8192`) | `7907/8192` | `7692/8192` | `7834/8192` |
| `raw_lines_kept` | `17818/17818` | `18416/18416` | `18358/18358` |
| `raw_lines_total` | `17818/240646` | `18416/240646` | `18358/240646` |

Notlar:
- `212992 = 32 × (8192 - 1536) = 32 × 6656` toplam istem token tavanıdır.
- `240646`, `32` örneğin `is_test=0` dosyalarındaki toplam kaynak satırı sayısıdır (`repo_total_lines`).
- `CVE-2022-3102` için `data/advisories/` altında advisory dosyası bulunmadığından (`n_advisory_missing = 1`, `advisory_sha256;CVE-2022-3102 = absent`), bu örnekte sorgu açıklaması `(not available)` olarak derlenir.

### 3.2 Own-Lines Çıkarımı, `gap=2` Birleştirme ve Boşluk-Yalnız Parça Temizliği
- **Karar (`STATUS.md`, Hafta 8 iş listesi + `aegis/evidence_prompt.py`):** Own-lines derlemesinde baş/son boşluk-yalnız parçaların çıkarılmasına karar verilmiştir. Seçilen düğümlerin kendi satırları çıkarılıp `gap=2` ile birleştirildiğinde, bazı düğümlerin kendi satır aralığı yalnızca boş satırlardan veya baş/son boşluk satırlarından oluşuyordu; boşluk-yalnız parça temizliği olmadan çalıştırılan ilk Hafta 8 derleme turunda (ve kapanış denetiminde `w8c-mle` yeniden doğrulamasında) bu gereksiz başlık/parça ek yükü nedeniyle `551` düğüm erken kırpılıyordu.
- **Uygulanan düzeltme (`_excerpts_from_lines`):** Birleştirilmiş `[s, e]` aralığının başındaki ve sonundaki `line.strip() == ""` satırları kırpılır ve `s > e` kalan boşluk-yalnız aralıklar parçaya çevrilmeden atlanır.
- **Düzeltme sonrası gerçek veri doğrulaması:** `3` yapılandırmanın tamamında (`32 × 3 = 96` istem) kırpma `0/32` (toplam `0/96`), düşürülen düğüm sayısı `0` (`0/2375`, `0/2071`, `0/2434`) ve oluşturulan `1825 + 1384 + 1832 = 5041` kod parçasında boşluk-yalnız parça `0/5041` (`0/96` istem) olarak ölçülmüştür.

### 3.3 `meta.tsv` SHA-256 Soykütüğü ve Tekrarlanabilirlik
`data/results/evidence_prompts/meta.tsv` girdi ve kod özetlerini kilitler; `STATUS.md` kaydına göre gerçek veri üzerinde ardışık iki koşu tüm JSONL ve TSV dosyalarında bayt bayt özdeş çıktı üretmiştir:
- **Girdi özetleri:** `tokenizer_sha256 = c0382117ea329cdf097041132f6d735924b697924d6f6fc3945713e96ce87539`, `manifest_sha256 = 38edecda4a4a9d0c418cfa9797118426a0b4d25bc8e0e6e978c48a4562f19757`, `graph_summary_sha256 = c369dece9b7f6dfef615c72da7150fddbd620f832234f0ba54742f3b35ce05f4`, `select_v2_meta_sha256 = 59198d38fe7decad857193efa46542b0a04deff0be08b88bbdb473ecc48298b4`, `select_v2_selections_sha256 = 32ab44ff4d23deab4cde6bd9e3bbd42164b245e605259d44d592c4d13d709252`, `baselines_meta_sha256 = ae67bffa17ae639ee957b5147cdc70e2e8102d380ce2a3da68be36fa8dd7645e`, `baselines_selections_sha256 = 66f2b99f95456163742360393819ba7622f90dd12f05a2e905f4e1a8a281e1df`.
- **Kod özetleri:** `evidence_prompt_sha256 = ba10d846527ab078c317f1d34de35c624fe887106fbb98412c2983ee79ce8cda`, `prompting_sha256 = 3a2f993df4890549e28c649162d3ab6b0176baef73cb853bf2f5abc2af313c65`, `codegraph_sha256 = 6f865b32fa7007ed5d80274b93652b639bf40d8371d13234819a93fd30164279`, `script_sha256 = 86e37748f9fec6d86a61bea62cb0b5ada9993231ee002c760ab02539a0509dbd` (`python_version = 3.12.3`).
- **Üretilen istem JSONL özetleri:**
  - `aegis_evidence_v1_taint_v2_b6000.jsonl`: `0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8`
  - `aegis_evidence_v1_taint_topk_b6000.jsonl`: `f887889317fd466733861aee024935ad36e6733f8489ae5285c9502fdb5fe69a`
  - `aegis_evidence_v1_loc_v2_b6000.jsonl`: `3c097ee55b2ceb3cb30e3b89b5330f3a519d6cf3da7964b4aee79c0a5c554aac`

---

## 4. Yama Üretici Katmanı ve Tam-Kaynak Diff Çıkarıcı

### 4.1 `PatchGenerator` Protokolü ve Sağlayıcı Güvenliği
`aegis/generator.py` içindeki `@runtime_checkable` `PatchGenerator` protokolü (`generate(requests: Sequence[GenerationRequest]) -> list[GeneratedCandidate]`) üç sağlayıcıyı tek arayüzde toplar:
1. **`OfflineReplayGenerator`:** `kaggle/generate*.py` çıktı JSONL dosyalarını `(vuln_id, sample_idx)` anahtarıyla yükler; yinelenen kayıtları reddeder; varsayılan `strict_match=True` kipinde `prompt_version`, `context_strategy`, `temperature` ve `seed` eşitliğini zorunlu tutar ve `req.n` sınırını aşan (`sample_idx >= req.n`) fazla örnek kayıtları varsa `GeneratorError` fırlatır.
2. **`MockGenerator`:** Birim testler ve `dry-run` akışı için eşleme veya çağrılabilir yanıt üretici üzerinden deterministik `GeneratedCandidate` döner.
3. **`OpenAICompatibleGenerator`:** Yalnızca Python standart kütüphanesi (`urllib.request`, `http.client`) ile `/v1/chat/completions` uç noktalarına bağlanır (`top_p = 1.0` eğer `temperature == 0`, aksi halde `0.95`).
   - **Gizli anahtar koruması:** API anahtarı yalnızca `os.environ.get(api_key_env)` (varsayılan `AEGIS_API_KEY`) ile okunur; `.env` dosyaları asla okunmaz. `base_url` içinde kullanıcı adı, parola, sorgu dizisi veya fragment yasaktır; yerel olmayan (`localhost`, `127.0.0.1`, `::1` dışı) adreslerde anahtar zorunludur.
   - **Maskeleme (`_redact_secrets`):** HTTP, URL ve ağ istisnalarındaki `Bearer ...`, `Authorization: ...`, JSON `"authorization"/"api_key"/"x-api-key"` alanları ve ham `api_key` metni `[REDACTED]` ile değiştirilir; hata mesajları `500` karakterle sınırlanır ve `GeneratedCandidate.extra` alanına anahtar yazılmaz.

### 4.2 Tam-Kaynak Yükleme (`load_vuln_manifest_info`) ve Diff Çıkarımı (`response_to_patch`)
- **`export.jsonl` sınırının aşılması:** Eski `export.jsonl` dosyası yalnızca `32` örnekte değişen `42` dosyayı içerdiğinden, LLM kanıt-temelli istemde gördüğü ancak `export.jsonl`'de bulunmayan bir dosyayı düzenlemek istediğinde eski yol yetersiz kalıyordu. `load_vuln_manifest_info` ve `load_vuln_sources` doğrudan `data/src/manifest.tsv` (`32` örnek, `1922` toplam satır: `1099` `is_test=0`, `823` `is_test=1`) üzerinden tüm `is_test=0` dosyalarını yükler ve `is_test=1` yollarını ayrı `test_paths` kümesi olarak döndürür.
- **Yol güvenliği ve bütünlük:** `_validate_vuln_id` ve `_validate_rel_posix_path` mutlak yolları, sürücü harflerini (`C:`), `.`/`..` path traversal parçalarını, boşluk/NUL karakterlerini ve `case_dir` dışına taşan sembolik bağları reddeder; her `is_test=0` dosyasının disk SHA-256 özeti `manifest.tsv` ile doğrulanır ve `codegraph._decode_lines` uyumlu biçimde çözülerek LF'ye normalize edilir.
- **`response_to_patch` doğrulamaları:**
  - **Kapanmamış blok reddi (`_has_incomplete_edit_block`):** `### FILE:` öncesinde sahipsiz `<<<<<<< SEARCH`, eksik `=======` veya eksik `>>>>>>> REPLACE` tespit edildiğinde `decision = "edit_parse_fail"` döner; geçerli blok yoksa da `edit_parse_fail` üretilir.
  - **Yasaklı yol ve hedef kontrolü:** `is_test=1` (`forbidden_paths`), traversal yolları ve `is_test=0` kaynak ağacında olmayan yollar `edit_apply_fail` ile reddedilir.
  - **Uygulama ve gidiş-dönüş (round-trip) kontrolü:** Önce katı (`lenient=False`), başarısız olursa girinti-toleranslı (`lenient=True`) `aegis/edits.py::apply_edits` çalıştırılır; ardından `patched_files_from_diff` ile üretilen unified diff'in özgün dosyalara geri uygulanıp aynı diff'i yeniden ürettiği doğrulanır.
  - **Sözdizimi denetimi (`patched_syntax_error`):** Değişen her `.py` dosyasında `compile(..., "exec", dont_inherit=True)` (ve daha eski `python_version` verilmişse `ast.parse(..., feature_version=...)`) çalıştırılır. Özgün dosya derlenirken yamalı dosya `SyntaxError` verirse `PatchResult.syntax_error` doldurulur; `PatchResult.decision` ise `"patch_ready"` olarak kalır ki yama Aşama D'de 2. adım (`fail_import` / `import_error`) altında doğru biçimde sınıflanabilsin.
  - **Post-hoc istem ayracı toleransı (`aegis/edits.py::parse_edits`, commit `9a5be0c`):** İş 8 ana koşularının örneklem denetiminden sonra eklendi; `### FILE:` satırı sonundaki `(lines N-M)` ekini ve `SEARCH`/`REPLACE` bloklarının yalnız başındaki ve sonundaki `--- END ---` / `--- FILE: … ---` satırlarını kenar boşluklarıyla birlikte atar (yalnız ayraç/boş satırdan oluşan blokta fail-closed kalır). Bu toleransı kullanan düzenlemeler `PatchResult.delimiter_fixed_edits` ile sayılır ve Aşama B tarafından atomik `runs/<exp>/tolerance.tsv` dosyasına işlenir; ana `w8-*` sonuçları bu değişiklik öncesindedir ve yalnızca ikincil `-p2` duyarlılık analizinde (Bölüm 9) kullanılmıştır.

---

## 5. Hafta 9 (K3) İçin 6-Sınıflı Tipli Karar Sözleşmesi (`VerdictClass`)

`aegis/pipeline.py::VerdictClass` ve `classify_verdict(...)`, Adım 1–6 değerlendirme sonuçlarını Hafta 9'daki tipli geri bildirim döngüsünün (K3) doğrudan tüketebileceği `6` hata sınıfı ile `4` terminal/yardımcı duruma indirger:

### 5.1 6 Hata Sınıfı (`ERROR_VERDICT_CLASSES`)
| Sınıf (`VerdictClass`) | Kaynak Koşul (`original_decision` / Adım 5–6) |
|---|---|
| `apply_fail` | `original_decision` ∈ `{edit_parse_fail, edit_apply_fail, apply_fail}` |
| `import_error` | `original_decision == "fail_import"` (yamalı `.py` sözdizimi hatası veya `rc ∈ {2, 4}` + içe aktarma belirteci) |
| `functional_regression` | `original_decision` ∈ `{fail_functional, fail_both}` |
| `official_exploit_failed` | `original_decision == "fail_exploit"` |
| `variant_exploit_failed` | `original_decision == "plausible"`, `has_accepted_variants=True` ve `pgs < 1.0` |
| `new_static_vulnerability` | `original_decision == "plausible"`, (`pgs == 1.0` veya kabul edilmiş varyant yok) ve `static_decision == "new_critical"` |

### 5.2 4 Terminal / Yardımcı Durum
| Durum (`VerdictClass`) | Kaynak Koşul |
|---|---|
| `durable_fix` | `original_decision == "plausible"`, `has_accepted_variants=True`, `pgs == 1.0` ve `static_decision == "clean"` |
| `plausible_unmeasured` | `original_decision == "plausible"`, `has_accepted_variants=False` ve `static_decision` ∈ `{"clean", None}` |
| `infra_or_timeout` | `original_decision` ∈ `{fail_timeout, infra_error}` veya `variant_status` ∈ `{apply_fail, infra_error}` veya `static_decision == "infra_error"` |
| `pending` | `original_decision == "pending"` veya (`original_decision == "plausible"` ve `has_accepted_variants=True` iken Adım 5 veya Adım 6 sonucu henüz eksik) |

**Ek rapor satırları (İş 8 denetim (C), 2026-11-24).** `VerdictClass`, `decide_original`, `applied` tanımı ve mevcut satırlar değişmez; aşağıdakiler `funnel.tsv` ve `summary.tsv`'nin sonuna eklenir, `verdicts.tsv` değişmez:
- `apply_unknown` (`funnel.tsv` son adım; `summary.tsv` `patch` kapsamı): `original_decision` ∈ `{fail_timeout, infra_error}` ve DB'deki original `apply_ok` değeri `NULL` olan üretimler. Payda `n_generations`. Yama uygulandıktan sonra zaman aşımı ya da altyapı hatası alan kayıtlar (`apply_ok=1`) sayılmaz. `applied` adımının payından düşen ama gerçekten uygulanamadığı bilinmeyen kayıtları görünür kılar. Huni dışı yan satırdır: paydası önceki adım değil `n_generations`, zincir okumasına (`count[i]/count[i-1]`) katılmaz. Yalnız original aşamaya bakar; Adım 5/6 altyapı hataları burada sayılmaz. `generated − applied` farkını tam ayrıştırmaz: uygulanıp (`apply_ok=1`) sonra `fail_timeout`/`infra_error` alan kayıtlar da `applied` dışındadır ve ayrı satırları yoktur.
- `infra_or_timeout.timeout` ve `infra_or_timeout.infra` (`summary.tsv` yeni `verdict_detail` kapsamı; payda `n_generations`): `infra_or_timeout` sınıfındaki kayıtlardan original kararı `fail_timeout` olanlar `timeout`, geri kalanlar (original `infra_error`, Adım 5 `apply_fail`/`infra_error`, Adım 6 static `infra_error`) `infra`. `timeout` yalnız original aşamadaki zaman aşımıdır; Adım 5/6'da zaman aşımı ayrı karar olarak tutulmadığı için oradaki bir zaman aşımı `infra`'ya düşer (`timeout` alt sınır, `infra` üst sınır). İkisinin toplamı `verdict` kapsamındaki `infra_or_timeout`'a eşittir; rapor bu eşitliği ve her `fail_timeout`'un bu sınıfa düştüğünü denetler, tutmazsa `PipelineError` verir. Satırlar konumla değil `(scope, key)` anahtarıyla okunmalıdır. Ayrı kapsam olduğu için `verdict` kapsamını toplayan okuma çift saymaz.

### 5.3 `oracle_version` İzolasyonu (`v2` vs `v2.1`) ve Ön-Eleme Satırlarının Korunması
- **Kohort izolasyonu:** `stage_eval`, `ingest_eval` ve `report` tüm `original` ve `variant` değerlendirmelerini CLI'da zorunlu tutulan `--oracle-version` (Hafta 8+ hedefi `v2.1`; `aegis/db.py::DEFAULT_ORACLE_VERSION = "v2"` geriye dönük API uyumluluğu için korunur) ile filtreler; `ingest_eval` ayrıca `stage_meta.tsv` içindeki `oracle_version_target` (ve `stage_dir` verildiğinde veya `oracle_version == "v2.1"` iken `$OUT/meta.tsv`) değerinin eşleşmesini zorunlu kılar.
- **Aşama B `edit_*_fail` satırlarının korunması:** Aşama B (`generate_patches`) sırasında oluşan `edit_parse_fail` ve `edit_apply_fail` hataları konteyner oracle'ına hiç girmeden `oracle_kind='original'` satırı olarak DB'ye yazılır. Daha sonra aynı deney `--oracle-version v2.1` ile yeniden değerlendirilip raporlandığında (`_load_report_db_data` ve `_resolve_patch_original_decision`), eğer `generations.patch_diff` boşsa ve diğer `oracle_version` altındaki tüm `original` kayıtları `_PRE_EVAL_EDIT_FAILS` (`edit_parse_fail`, `edit_apply_fail`) kümesinde tek bir tutarlı karar veriyorsa bu ön-eleme kararı `v2.1` raporunda da `apply_fail` olarak korunur (`pending` kaybı olmaz).

---

## 6. Uçtan Uca `dry-run` Doğrulaması ve Test Kapsamı

### 6.1 `scripts/run_aegis_pipeline.py dry-run`
`dry-run` alt komutu `tempfile.TemporaryDirectory` içinde sentetik `src/`, `manifest.tsv`, `prompts.jsonl`, `accepted/` ve Adım 1–6 çıktılarını kurarak üretim `data/aegis.db`'ye dokunmadan A → B → C → D → E hattını çalıştırır ve ardışık iki `report` çağrısının `5/5` TSV dosyasında bayt bayt özdeş olduğunu doğrular. Bu oturumda gözlenen doğrudan çıktı:
- Özet: `OK dry-run: prompts=10 generated=10 staged=9 plausible=4 durable=1`
- Karar dağılımı (`10` senaryo, `9` farklı `VerdictClass` sonucu; `pending` hariç tüm sınıflar kapsanır):
  - `apply_fail`: `1/10` (`CVE-DRY-0001`: kapanmamış `SEARCH` bloğu → `edit_parse_fail`, stage dışı)
  - `import_error`: `1/10` (`CVE-DRY-0002`: sözdizimi hatası → `patch_ready` olarak stage edildi, D'de `fail_import`)
  - `functional_regression`: `1/10` (`CVE-DRY-0003`: `fail_functional`)
  - `official_exploit_failed`: `1/10` (`CVE-DRY-0004`: `fail_exploit`)
  - `variant_exploit_failed`: `1/10` (`CVE-DRY-0005`: `plausible`, `pgs=0.5`)
  - `new_static_vulnerability`: `1/10` (`CVE-DRY-0006`: `plausible`, `pgs=1.0`, static `new_critical`)
  - `durable_fix`: `1/10` (`CVE-DRY-0007`: `plausible`, `pgs=1.0`, static `clean`)
  - `plausible_unmeasured`: `1/10` (`CVE-DRY-0008`: `plausible`, kabul edilmiş varyant yok)
  - `infra_or_timeout`: `2/10` (`CVE-DRY-0009` `fail_timeout` ve `CVE-DRY-0010` `apply_ok=None` crash `infra_error`)
- Huni (`funnel.tsv`): `generated 10/10` → `applied 7/10` → `plausible 4/7` → `pgs_measured 3/4` → `pgs_1 2/3` → `static_clean 1/2` → `durable_fix 1/1`. Ek adım (İş 8 denetim (C)): `apply_unknown 2/10` (`CVE-DRY-0009` ve `CVE-DRY-0010`, ikisinde de `apply_ok=None`).

### 6.2 Test Kapsamı
Hafta 8 test dosyaları doğrudan çalıştırılarak doğrulanmıştır:
- `tests/test_evidence_prompt.py`: `55` test (istem derleme, own-lines, `gap=2`, boşluk kırpma, bütçe kırpma, SHA-256 reddi, determinizm)
- `tests/test_generator.py`: `21` test (protokol sağlayıcıları, `OfflineReplayGenerator` `strict_match=True` sıcaklık/seed/fazla-örnek reddi, `.env` okumama, anahtar maskeleme, traversal/test engeli, kapanmamış blok, `compile()` denetimi, `(E)` `SamplingParams.kwargs` ve devam/sürüm geri dönüş korumaları)
- `tests/test_pipeline.py`: `73` test (A–E aşamaları, `VerdictClass`, `decide_original`, CLI `--oracle-version` zorunluluğu `required=True`, `v2` / `v2.1` kohort ve çapraz oracle `static` izolasyonu ile `v2.1` `edit_*_fail` koruması, `run_mvp_eval.sh` bash sözdizimi ve `v2.1` / `CVE-2025-58438.txt` SHA-256 + `$OUT/meta.tsv` kod özeti / gözlemlenebilirlik korumaları, `ingest_eval` `meta.tsv` doğrulamaları, `(C)` `apply_unknown`/`verdict_detail`, AST sızdırma kontrolü)
- Hafta 8 toplamı (doğrudan çalıştırıldı): `149 passed` (`55 + 21 + 73`; `tests/test_variant_data.py` `7 passed` ile birlikte hedefli koşuda `156 passed`).
- Tam test takımı: Dalga 3 kapanışında (`STATUS.md`) `.venv/Scripts/python.exe -m pytest -q` (Git Bash `PATH` ile) `1589 passed, 3 skipped` olarak doğrulanmıştır; `v2.1` sertleştirme paketi (`62` pipeline testi) sonrası `1597 passed, 3 skipped`, İş 8 denetim düzeltmeleri `(A)–(E)` tamamlandıktan sonra ise **`1645 passed, 3 skipped`** olarak doğrulanmıştır.

---

## 7. `[Kaggle]` ve `[K]` Çalıştırma Akışı ve Yeniden Üretim Talimatları

### 7.1 `[Kaggle]` Üretim Akışı
`kaggle/generate_week8.py` tek notebook hücresi olarak çalıştırılmak üzere `3` istem dosyası × `2` ayar (`t0`: `temperature=0.0, n=1, seed=0`; `t07_n4`: `temperature=0.7, n=4, seed=0`) = `6` ardışık koşu tanımlar (`32 × 1 × 3 + 32 × 4 × 3 = 480` aday yanıt):
1. `aegis_evidence_v1_taint_v2_b6000.jsonl` → `outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl`, `outputs_aegis_evidence_v1_taint_v2_b6000_t07_n4.jsonl`
2. `aegis_evidence_v1_taint_topk_b6000.jsonl` → `outputs_aegis_evidence_v1_taint_topk_b6000_t0.jsonl`, `outputs_aegis_evidence_v1_taint_topk_b6000_t07_n4.jsonl`
3. `aegis_evidence_v1_loc_v2_b6000.jsonl` → `outputs_aegis_evidence_v1_loc_v2_b6000_t0.jsonl`, `outputs_aegis_evidence_v1_loc_v2_b6000_t07_n4.jsonl`

Önkoşul: Kaggle datasetine `data/prompts/aegis_evidence_v1_*.jsonl` dosyalarının yüklenmiş olması ve `Qwen/Qwen2.5-Coder-32B-Instruct-AWQ` modelinin `MAX_MODEL_LEN = 8192` ile `llm` nesnesine yüklenmiş olması (kurulum ve model yükleme adımları için bkz. `kaggle/load_model_week8.md`). Yeni üretimlerde çıktı satırları `top_p`, `max_tokens`, `vllm_version` ve `torch_version` alanlarını da içerir; İş 8'in mevcut 6 çıktı dosyası bu eklemeden (denetim (E)) önce üretildiği için bu 4 alanı taşımaz, ancak `OfflineReplayGenerator` üzerinde `strict_match` davranışı değişmeden okunur.

> [!IMPORTANT]
> `data/prompts/aegis_evidence_v1_*.jsonl` istem dosyaları `n`, `temperature` veya `seed` alanı içermez (`load_prompt_jsonl` varsayılanları `n=1, temperature=0.0, seed=0`). Bu nedenle `generate --provider replay` çağrılırken özellikle `t07_n4` çıktılarında `--n 4 --temperature 0.7 --seed 0` bayrakları açıkça verilmelidir; aksi hâlde `OfflineReplayGenerator` (`strict_match=True`) sıcaklık/seed uyuşmazlığında veya kayıtta `sample_idx >= req.n` fazla örnek bulunduğunda sessiz veri kaybını önlemek için `GeneratorError` ile durur. Ayrıca `scripts/run_aegis_pipeline.py` içindeki `generate`, `stage-eval`, `ingest-eval` ve `report` alt komutlarında `--oracle-version` bayrağı zorunludur (`v2.1` verilir; bayrak verilmezse CLI hata kodu `2` ile durur).

Çıktılar yerel çalışma alanına indirildikten sonra DB değişikliği öncesi `data/aegis.db.bak_*` yedeği alınır ve her deney için `prepare` → `generate --provider replay` çalıştırılır:
- **`t0` koşuları (`n=1, temperature=0.0, seed=0`):**
  ```powershell
  .venv/Scripts/python.exe scripts/run_aegis_pipeline.py prepare --prompts data/prompts/<PROMPT_JSONL> --manifest data/src/manifest.tsv
  .venv/Scripts/python.exe scripts/run_aegis_pipeline.py generate `
    --experiment <EXP_T0> --prompts data/prompts/<PROMPT_JSONL> --db data/aegis.db `
    --manifest data/src/manifest.tsv --src data/src --runs-dir data/results/mvp/<EXP_T0>/runs `
    --provider replay --replay-jsonl <OUT_DIR>/outputs_<STEM>_t0.jsonl `
    --n 1 --temperature 0.0 --seed 0 --oracle-version v2.1
  ```
- **`t07_n4` koşuları (`n=4, temperature=0.7, seed=0`):**
  ```powershell
  .venv/Scripts/python.exe scripts/run_aegis_pipeline.py prepare --prompts data/prompts/<PROMPT_JSONL> --manifest data/src/manifest.tsv
  .venv/Scripts/python.exe scripts/run_aegis_pipeline.py generate `
    --experiment <EXP_T07_N4> --prompts data/prompts/<PROMPT_JSONL> --db data/aegis.db `
    --manifest data/src/manifest.tsv --src data/src --runs-dir data/results/mvp/<EXP_T07_N4>/runs `
    --provider replay --replay-jsonl <OUT_DIR>/outputs_<STEM>_t07_n4.jsonl `
    --n 4 --temperature 0.7 --seed 0 --oracle-version v2.1
  ```

### 7.2 `[K]` Konteyner Değerlendirme Akışı
Her deney (`<EXP>`, sabit hedef `oracle_version = v2.1`) için host ↔ konteyner (`aegis-prep`) sırası:
1. **`[K]` konteyner ön-kontrolü (`CVE-2025-58438.txt`):** `STATUS.md` (Plan 6.3.1 iş 4 ve 2026-11-22 Kararlar) kaydına göre `aegis-prep` konteynerinde `dataset/functional_exclusions/CVE-2025-58438.txt` düzenlemesi kalıcı olarak uygulanmış durumdadır (`oracle_version=v2.1` için korunur; `v2` geri alması uygulanmaz). `scripts/run_mvp_eval.sh` başlangıçta hem `stage_meta.tsv` içindeki `oracle_version_target != v2.1` durumunu hem de `$VUL4PY_ROOT/dataset/functional_exclusions/CVE-2025-58438.txt` dosyasının eksik, sembolik bağ, okunamaz veya `da73b65bb035ecbd8f57f39cf12723f718d854e5a22e924cb64040f141e95134` SHA-256 özetiyle uyuşmaz olduğu durumları yakalayıp hiçbir iş koşmadan `exit 2` ile durur ve ardından `$OUT/meta.tsv` yazar.
2. **Host (Aşama C):**
   ```powershell
   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py stage-eval `
     --experiment <EXP> --db data/aegis.db --stage-dir data/results/mvp/<EXP>/stage --oracle-version v2.1
   ```
3. **Konteynere kopyala ve çalıştır (`[K]`):** Güncel AEGIS `HEAD` kodu (`/tmp/aegis_mvp`) ve `data/results/mvp/<EXP>/stage` (`/tmp/mvp_stage_<EXP>`) konteynere aktarılır; konteyner içinde `/tmp/aegis_mvp` kökünden çalıştırılır:
   ```bash
   bash scripts/run_mvp_eval.sh --stage /tmp/mvp_stage_<EXP> --out /tmp/mvp_out_<EXP>
   ```
   Başarı ölçütü: son satır `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0`, çıkış kodu `0` ve `$OUT/meta.tsv` oluşmuş olması (sıfırdan büyük `hata`/`infra` varsa çıktılar yine hosta alınır ve incelenir).
4. **Hosta al ve DB'ye işle (Aşama D → E):** `/tmp/mvp_out_<EXP>` hosta `data/results/mvp/<EXP>/out/` altına kopyalanır; DB yedeği alındıktan sonra:
   ```powershell
   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py ingest-eval `
     --experiment <EXP> --db data/aegis.db --eval-out-dir data/results/mvp/<EXP>/out `
     --stage-dir data/results/mvp/<EXP>/stage --manifest data/src/manifest.tsv `
     --src data/src --accepted data/variants/accepted --oracle-version v2.1
   .venv/Scripts/python.exe scripts/run_aegis_pipeline.py report `
     --experiment <EXP> --db data/aegis.db --report-dir data/results/mvp/<EXP>/report `
     --accepted data/variants/accepted --oracle-version v2.1
   ```
   `ingest-eval` aşaması veritabanına yazmadan önce `$OUT/meta.tsv` dosyasını `stage_meta.tsv` (`oracle_version_target=v2.1` ve `jobs_tsv_sha256`) ve `da73b65bb035ecbd8f57f39cf12723f718d854e5a22e924cb64040f141e95134` (`CVE-2025-58438.txt` SHA-256) ile çapraz doğrular. `meta.tsv`'deki `run_mvp_eval_sha256` ve `aegis_code_sha256` yerel kodla uyuşmazsa ingest durur: Konteynere kopyalanan `HEAD` ile hosttaki çalışma ağacı aynı olmalıdır (arada commit edilmemiş `aegis/` değişikliği bırakmayın).

### 7.3 Karar: `oracle_version = v2.1` (`CVE-2025-58438`)
2026-11-22 tarihli İbrahim kararıyla (`STATUS.md`, "Kararlar") Hafta 8 MVP koşuları ve sonrasındaki bütün yeni değerlendirmeler için oracle sürümü **`v2.1`** olarak dondurulmuştur (hocaya bilgi verilecektir). Tanı kaydı `data/oracle_validity/diag/CVE-2025-58438/` ve `data/oracle_validity/EK_58438.md` gerekçesine göre `CVE-2025-58438` örneğinin 3 fonksiyonel testi (`tests/cli/test_ia_download.py::{test_no_args,test_https,test_dry_run}`) canlı `archive.org` `nasa` öğesindeki dış veri değişikliği (`t.txt`) nedeniyle resmî `fixed` (`3 failed, 159 passed`) ve `vulnerable` (`3 failed, 153 passed`) kopyalarında da düşmektedir. `v2.1` tanımı, `v2` üzerine yalnızca `dataset/functional_exclusions/CVE-2025-58438.txt` (`vul4py_oracle_v2.patch` diff artışı `+12` satır, dosya içeriği `6` satır, LF SHA-256 `da73b65bb035ecbd8f57f39cf12723f718d854e5a22e924cb64040f141e95134`) dosyasının eklenmesiyle bu 3 ağ bağımlı fonksiyonel testi hariç tutar (`patches/vul4py_oracle_v2.patch` SHA-256 `0ed80a5ae90cf9a01b8abf75cd7de55f79c416a9d69f945def73199c487208dc`; Plan 6.3.1'in `15` örneği içinde diğer `14` örnekte, Hafta 8'in `32` örneklik kümesinde ise diğer `31` örnekte `v2.1` ile `v2` aynıdır). Eski Ekim `v2` kayıtları değiştirilmez, yeniden etiketlenmez veya yeniden koşulmaz; MVP boru hattı `oracle_version` parametresiyle `v2` ve `v2.1` kohortlarını (aynı deneyde çapraz `static` sızıntısı olmadan) ayrı tutar.

---

## 8. Gerçek LLM ve Konteyner Değerlendirme Sonuçları (İş 8 Ana Koşuları, `v2.1`)

Bu bölümdeki `6` ana deney (`w8-taint-v2-t0`, `w8-taint-v2-t07-n4`, `w8-taint-topk-t0`, `w8-taint-topk-t07-n4`, `w8-loc-v2-t0`, `w8-loc-v2-t07-n4`) birincil Hafta 8 MVP sonuçlarını oluşturur (`480` üretim = `3 × 32 + 3 × 128`, `oracle_version = v2.1`). Diskteki `data/results/mvp/w8-*/report/*.tsv` dosyaları ve `data/aegis.db` kayıtları değişiklik yapılmadan birebir esas alınmıştır (`Kararlar 2026-11-24 (C)`).

### 8.1 Koşu Ortamı ve Girdi/Çıktı Soykütüğü
- **Kaggle üretim ortamı:** `2 × NVIDIA T4`, `Qwen/Qwen2.5-Coder-32B-Instruct-AWQ`, `vLLM 0.34.0` (`pip install vllm` CUDA 13 `torch` yapısı, `pip uninstall -y torchaudio` ile çakışma giderildi; `vllm`, `torch` tam CUDA 13 derleme sürümü ve HuggingFace `revision` sabitlenmedi/kayıtlı değil), `quantization="awq"`, `dtype="half"`, `tensor_parallel_size=2`, `max_model_len=8192`, `gpu_memory_utilization=0.90`, `enforce_eager=True`, `VLLM_WORKER_MULTIPROC_METHOD="spawn"`, `CHUNK=16`; `top_p` `T=0.0` için `1.0`, `T=0.7` için `0.95`. Bu `6` JSONL dosyası denetim `(E)` öncesinde üretildiği için satır içinde `top_p`, `max_tokens`, `vllm_version` ve `torch_version` alanlarını taşımaz. `taint` koşuları aynı Kaggle oturumunda (`taint_topk_t07_n4` bir `EngineDeadError` kesintisi sonrası devam ederek), `loc` koşuları ayrı oturumlarda üretildi; bu nedenle kollar arası karşılaştırmada oturum etkisi (sabitlenmemiş kurulum ve model indirme adımlarının ayrı oturumda yeniden çalışması dahil) ayrıştırılamaz.
- **Kaggle JSONL çıktıları (toplam `480` yanıt; eksik/fazla/tekrar `0`, boş yanıt `0/480`, `finish_reason=length` `8/480`):**
  - `taint_v2_b6000_t0`: `f9e27f39…` (`32/32`, `length`: `1/32`)
  - `taint_v2_b6000_t07_n4`: `0a5b2fad…` (`128/128`, `length`: `4/128`)
  - `taint_topk_b6000_t0`: `2a2a479b…` (`32/32`, `length`: `1/32`)
  - `taint_topk_b6000_t07_n4`: `ebefa9fa…` (`128/128`, `length`: `2/128`)
  - `loc_v2_b6000_t0`: `676b77ad…` (`32/32`, `length`: `0/32`)
  - `loc_v2_b6000_t07_n4`: `00a9e009…` (`128/128`, `length`: `0/128`)
  - `finish_reason=length` ile kesilen `8/480` üretimin `8/8`'i `edit_parse_fail` oldu (`taint` kolundaki `8` `edit_parse_fail` kaydının tamamı; `loc` kolundaki `4` `edit_parse_fail` ise `stop` ile bitti).
- **Yerel ve `[K]` soykütüğü (`oracle_version = v2.1`):**
  - `experiments.git_commit`: `w8-taint-v2-t0`, `w8-taint-v2-t07-n4` ve `w8-taint-topk-t0` deneylerinde `b27ebf7a1feb`; `w8-taint-topk-t07-n4`, `w8-loc-v2-t0` ve `w8-loc-v2-t07-n4` deneylerinde `b27ebf7a1feb-dirty` (yalnız `STATUS.md` değişikti, kod `b27ebf7` ile aynı). Bu değerler denetim `(D)` öncesindeki anlamla yazılmıştır: O zaman `-dirty` eki herhangi bir izlenen dosyadaki değişiklikte ekleniyordu; `(D)` sonrasında yalnız kod yollarına (`aegis scripts kaggle patches tests`) bakılır. Eski kayıtlar yeniden yazılmamıştır, iki dönemin `-dirty` değerleri aynı anlamda değildir.
  - Tüm `out/meta.tsv` dosyaları `oracle_version = v2.1`, `CVE-2025-58438.txt` SHA-256 `da73b65b…` (`functional_exclusions=3`) ve stage `jobs_tsv_sha256` ile doğrulandı (`99b010a8…` `28` iş, `3dc31ec3…` `105` iş, `dc8c110d…` `28` iş, `7ad7fa1b…` `112` iş, `35e42cfa…` `27` iş, `8d77f235…` `97` iş).
  - Ortak kabul paketi ve statik analiz: `variant_set = 13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6`; `static_oracle_version = semgrep-1.100.0/678a59d39081` yalnızca Adım 6'nın çalıştığı `w8-taint-v2-t0` (ve `-p2`) `report/meta.tsv` dosyasında kayıtlıdır (makul yaması `0` olan diğer `5` ana ve `5` `-p2` deneyin `meta.tsv` dosyasında `-` yazar).

### 8.2 Yama Düzeyi Ana Sonuçlar (`data/results/mvp/w8-*/report/`)
Aşağıdaki sayılar izlenen `funnel.tsv`, `verdicts.tsv` ve `summary.tsv` dosyalarından birebir alınmıştır:

| Deney (`v2.1`) | Üretim | Sahnelenen | `applied` | `plausible` | `durable_fix` | `apply_fail` (`parse+apply`) | `import_error` | `functional_regression` (`fail_both`) | `official_exploit_failed` | `infra_or_timeout` (`timeout+infra`) | Token (istem / tamamlama) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `w8-taint-v2-t0` | `32/32` | `28/32` | `28/32` | `1/32` (`1/28`) | `1/32` (`1/1`) | `4/32` (`1+3`) | `0/32` | `11/32` | `16/32` | `0/32` (`0+0`) | `179903` / `12761` |
| `w8-taint-v2-t07-n4` | `128/128` | `105/128` | `104/128` | `0/128` | `0/128` | `23/128` (`4+19`) | `0/128` | `50/128` | `54/128` | `1/128` (`1+0`) | `719612` / `50970` |
| `w8-taint-topk-t0` | `32/32` | `28/32` | `27/32` | `0/32` | `0/32` | `4/32` (`1+3`) | `0/32` | `8/32` | `19/32` | `1/32` (`0+1`) | `176692` / `12130` |
| `w8-taint-topk-t07-n4` | `128/128` | `112/128` | `111/128` | `0/128` | `0/128` | `16/128` (`2+14`) | `1/128` | `41/128` | `69/128` | `1/128` (`0+1`) | `706768` / `42706` |
| `w8-loc-v2-t0` | `32/32` | `27/32` | `27/32` | `0/32` | `0/32` | `5/32` (`0+5`) | `0/32` | `10/32` | `17/32` | `0/32` (`0+0`) | `179158` / `9358` |
| `w8-loc-v2-t07-n4` | `128/128` | `97/128` | `95/128` | `0/128` | `0/128` | `31/128` (`4+27`) | `3/128` | `37/128` | `55/128` | `2/128` (`2+0`) | `716632` / `37469` |
| **Toplam (ana)** | **`480/480`** | **`397/480`** | **`392/480`** | **`1/480`** (`1/392`) | **`1/480`** (`1/1`) | **`83/480`** (`12+71`) | **`4/480`** | **`157/480`** | **`230/480`** | **`5/480`** (`3+2`) | **`2678765` / `165394`** |

Ana deneylerde `variant_exploit_failed`, `new_static_vulnerability`, `plausible_unmeasured` ve `pending` kararları tüm deneylerde `0` (`0/480`) çıkmıştır; `functional_regression` sınıfının tamamı (`157/157`) `fail_both` kararındandır (`0/480` salt `fail_functional`). `480` toplam paydası `96` (`3 × 32`, `n=1`) + `384` (`3 × 128`, aynı istemden çekilen bağımlı `n=4` örneklem) üretimden oluşan betimsel bir havuz sayımıdır; bağımsız istatistiksel deneme sayısı olarak yorumlanmamalıdır. Satırlar arası farklar (`1/32` ile `0/32`, `taint` ve `loc` ayrı Kaggle oturumları, `t07_n4` satırları bağımlı örnekler) istatistiksel olarak yorumlanamaz.

**Önemli kayıt dipnotları:**
- **Kurulum (`pip install -e .`) sözdizimi hatası dipnotu (`Kararlar 2026-11-22`):** `w8-taint-topk-t0` a1 (`gen 385`) ve `w8-taint-topk-t07-n4` a1 (`gen 423`) yamaları (`CVE-2021-32839`) `sqlparse/__init__.py` docstring'inin ortasına kod ekleyerek sözdizimini bozmuştur (`unterminated triple-quoted string`, yerel `ast.parse` ile doğrulandı). İkisi de `apply_ok=1` sonrası `pip install -e .` adımında düştüğü ve fonksiyonel/exploit `rc` üretmediği için kayıtlı kural gereği `infra_error` (`infra_or_timeout`) içinde kalır (`apply_unknown` değildir); buna karşılık `gen 425`, `586`, `621`, `694` kayıtları (`4/480`) kurulumu kırmadığı için `fail_import` (`import_error`) olarak sınıflanmıştır.
- **Zaman aşımı kayıtları (`Kararlar 2026-11-23`):** `600` sn sınırına takılan `3/480` iş — `gen 297` (`w8-taint-v2-t07-n4`, `CVE-2024-49768` a3), `gen 618` (`w8-loc-v2-t07-n4`, `CVE-2024-49768` a4) ve `gen 619` (`w8-loc-v2-t07-n4`, `CVE-2024-52303` a1) — boş günlüklerle `rc=124` vermiş, yeniden koşulmamış ve `fail_timeout` (`apply_ok=None`) olarak payda içinde bırakılmıştır.
- **Disk rapor şeması notu (`Kararlar 2026-11-24 (C)`):** Diskteki `data/results/mvp/*/report/*.tsv` dosyaları (hem `6` ana hem `6` `-p2` deneyi) `(C)` değişikliğinden önce üretilmiş olup üzerine yazılmamıştır; `(C)` ile eklenen `apply_unknown` ve `verdict_detail` kırılımı geçici dizinde doğrulanmıştır: ana `w8-*` toplamı `apply_unknown = 3/480` (`timeout = 3/480`, `infra = 2/480`), `-p2` toplamı `apply_unknown = 5/480` (`timeout = 5/480`, `infra = 2/480`). `meta.tsv` içinde `report_schema` alanı bulunmadığından diskteki eski şemalı raporlar `pipeline_sha256` (ve ana `6` deneyde ayrıca `generator_sha256`) üzerinden ayrılır.

### 8.3 Örnek (CVE) Düzeyi Sonuçlar ve Tek Makul Yama Analizi
`n=4` örneklemeleri aynı istemden çekildiği için bağımsız değildir; bu nedenle örnek düzeyi (`32` CVE; kabul edilmiş varyantı olan alt küme `15` CVE) her koşu için **`pass@1`** (`t0`: tek deneme) ve **`pass@4`** (`t07_n4`: `4` denemede en az `1` makul/dayanıklı yama) olarak ayrı verilir:
- `w8-taint-v2-t0` (`pass@1`): makul `1/32` CVE, dayanıklı `1/32` CVE, kabul edilmiş varyantı olan örneklerde dayanıklı `1/15` CVE, yanıltıcı onarım oranı (`misleading_fix_rate`) `0/1`.
- Diğer `5` ana deney (`w8-taint-topk-t0` ve `w8-loc-v2-t0` için `pass@1`; `w8-taint-v2-t07-n4`, `w8-taint-topk-t07-n4`, `w8-loc-v2-t07-n4` için `pass@4`): makul `0/32` CVE, dayanıklı `0/32` CVE, varyantlı örneklerde `0/15` CVE (`w8-taint-v2-t07-n4` içinde `CVE-2021-32839` için üretilen `4` örnek `2` `fail_both` + `2` `fail_exploit` almıştır).
- **Tek makul yama (`gen 225`, `w8-taint-v2-t0`, `CVE-2021-32839` a1):** Adım 5'te örneğin kabul edilmiş `2/2` varyantı (`original`, `repeat_36`) `defended` (`PGS = 1.0`), Adım 6'da Semgrep `clean` (`0` yeni kritik bulgu) → `durable_fix`. K1 ölçümü için makul yama paydası `1` olduğundan PGS ve yanıltıcı onarım oranı (`0/1`) bu koşulardan genellenemez; bu durum doğrudan raporlanan temel ampirik bulgudur.

### 8.4 Örneklem Denetimi (`data/results/mvp/audit_sample_20261123/`)
Düşük makul oranının (`1/480`) boru hattından kaynaklanıp kaynaklanmadığını sınamak için salt okunur örneklem denetimi yapılmıştır:
- **Ön eleme (`83/83` kayıt, `edit_fail_reasons.tsv`):** `response_to_patch` yeniden koşusunda `83/83` özdeş karar; istemlerdeki `5041/5041` kod parçası `data/src/` ile bayt bayt aynıdır. Dağılım: `43/83` `SEARCH` metni dosyada yok (`search_not_found`), `15/83` belirsiz `SEARCH` (`ambiguous`), `13/83` dosya kaynak ağacında yok (`file_missing`), `12/83` kapanmamış blok (`7` `=======` eksik + `5` `>>>>>>> REPLACE` eksik; `8/12`'si `finish_reason=length`). **Hat kaynaklı kayıp `18/83`:** Model istem ayraçlarını yanıta kopyalamıştır (`13` kayıtta `### FILE:` sonuna `(lines a-b)` eklendiği için dosya yok sayılmış, `5` kayıtta `SEARCH` içinde `--- END ---` kalmıştır; `CVE-2024-42353` `6`, `CVE-2024-4340` `5`, `CVE-2024-52303` `4`, `CVE-2024-53861` `2`, `CVE-2025-57804` `1`). Sahnelenen `397` yanıtta ayraç sızıntısı `0/397`, kalan `65/83` ön eleme model kaynaklıdır.
- **Fonksiyonel bozulma (`10/157` örneklem, `fail_both_sample.tsv`):** `157` `fail_both` kaydının düştüğü `25/25` CVE'nin tamamında fonksiyonel testi geçen başka yamalar vardır (ortam sağlam). Konteyner günlüklerinde test-bazlı pytest hata ayrıntısı bulunmadığından `random.Random(20261123)` ile seçilen `10` yama statik olarak incelenmiş ve `10/10` bozulma model kaynaklı bulunmuştur (`9/10` yüksek güven, `1/10` orta güven `gen 658`; ör. fonksiyon yeniden adlandırma, içe aktarılmamış `timedelta`, işlevin kapatılması, SHA1'in her yerde reddedilmesi); bu `10/157` örneklemde hat kaynaklı fonksiyonel kayıp `0/10`'dur.

---

## 9. Post-hoc Ayrıştırıcı Toleransı Duyarlılık Analizi (`-p2`) ve Tekrar-Tutarlılık

> [!IMPORTANT]
> **Ön kayıt (`Kararlar 2026-11-23 (3)`):** Bu bölümdeki `-p2` sonuçları, `1/480` ana sonucu ve `83` ön eleme incelendikten sonra eklenen **post-hoc ayrıştırıcı toleransı** (`commit 9a5be0c`) ile aynı `6` Kaggle çıktısı üzerinden yürütülen ikincil bir duyarlılık analizidir. Kurallar yalnız istem biçimi ayraçlarına göre yazılmış ve `18` kurtarılan yamanın konteyner sonuçları bilinmeden dondurulmuştur (ikinci bir ayar turu yapılmaz). **Bölüm 8'deki ana sonuçlar (`w8-*`) birincildir; ana ve `-p2` satırları toplanmaz.**

### 9.1 Makul Yama Özeti (Üç Zorunlu Ham Satır) ve CVE Dağılımı
- **Ana deneyler (`w8-*`):** makul yama **`1/480`** (CVE düzeyi: `w8-taint-v2-t0` `pass@1 = 1/32`, `w8-taint-topk-t0` ve `w8-loc-v2-t0` `pass@1 = 0/32`, `3` `t07_n4` deneyi `pass@4 = 0/32`).
- **Post-hoc ayrıştırıcı toleransı (`w8-*-p2`, `git_commit = 9a5be0cac1de`):** makul yama **`1/480`** (CVE düzeyi: `w8-taint-v2-t0-p2` `pass@1 = 1/32` — aynı `CVE-2021-32839` yaması `gen 705`, `PGS = 1.0`, `2/2` varyant savunuldu, Semgrep `clean`, dayanıklı `1/480`; diğer `2` `t0` `pass@1 = 0/32` ve `3` `t07_n4` `pass@4 = 0/32`).
- **Kurtarılan `18` yamadan makul olan (`data/results/mvp/p2_sensitivity/rescued.tsv`):** **`0/18`** (`11/18` `fail_exploit`, `7/18` `fail_both`). CVE düzeyinde makul / kurtarılan:
  - `CVE-2024-42353`: `0/6` (`6` `fail_exploit`)
  - `CVE-2024-4340`: `0/5` (`5` `fail_both`)
  - `CVE-2024-52303`: `0/4` (`4` `fail_exploit`)
  - `CVE-2024-53861`: `0/2` (`2` `fail_both`)
  - `CVE-2025-57804`: `0/1` (`1` `fail_exploit`)

### 9.2 `-p2` Deney Sonuç Tablosu (`data/results/mvp/w8-*-p2/report/`)

| Deney (`-p2`, `v2.1`) | Üretim | Tolerans (`18`) | Sahnelenen (`jobs.tsv` sha) | `applied` | `plausible` | `durable_fix` | `apply_fail` (`parse+apply`) | `import_error` | `functional_regression` | `official_exploit_failed` | `infra_or_timeout` (`timeout+infra`) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `w8-taint-v2-t0-p2` | `32/32` | `1` | `29/32` (`8d6dd6dd…`) | `29/32` | `1/32` (`1/29`) | `1/32` (`1/1`) | `3/32` (`1+2`) | `0/32` | `11/32` | `17/32` | `0/32` (`0+0`) |
| `w8-taint-v2-t07-n4-p2` | `128/128` | `3` | `108/128` (`c8cd00df…`) | `107/128` | `0/128` | `0/128` | `20/128` (`4+16`) | `0/128` | `50/128` | `57/128` | `1/128` (`1+0`) |
| `w8-taint-topk-t0-p2` | `32/32` | `0` | `28/32` (`e0dbc402…`) | `27/32` | `0/32` | `0/32` | `4/32` (`1+3`) | `0/32` | `8/32` | `19/32` | `1/32` (`0+1`) |
| `w8-taint-topk-t07-n4-p2` | `128/128` | `3` | `115/128` (`76c4460d…`) | `112/128` | `0/128` | `0/128` | `13/128` (`2+11`) | `1/128` | `41/128` | `70/128` | `3/128` (`2+1`) |
| `w8-loc-v2-t0-p2` | `32/32` | `2` | `29/32` (`3dfd98c3…`) | `28/32` | `0/32` | `0/32` | `3/32` (`0+3`) | `0/32` | `11/32` | `17/32` | `1/32` (`1+0`) |
| `w8-loc-v2-t07-n4-p2` | `128/128` | `9` | `106/128` (`08edf768…`) | `105/128` | `0/128` | `0/128` | `22/128` (`4+18`) | `3/128` | `43/128` | `59/128` | `1/128` (`1+0`) |
| **Toplam (`-p2`, ikincil)** | **`480/480`** | **`18`** | **`415/480`** | **`408/480`** | **`1/480`** (`1/408`) | **`1/480`** (`1/1`) | **`65/480`** (`12+53`) | **`4/480`** | **`164/480`** | **`239/480`** | **`7/480`** (`5+2`) |

`-p2` deneylerinde de `functional_regression` toplamının tamamı (`164/164`) `fail_both` kararındandır (`0/480` salt `fail_functional`); `480` paydası yine `96` (`n=1`) + `384` (`n=4` bağımlı) üretimden oluşan betimsel havuz sayımıdır. Yorum: Ayraç sızıntısı kaybı gerçekti (`18` yama geri kazanıldı, `applied` `392/480`'den `408/480`'e çıktı), ancak kurtarılan `18` yamanın tamamı resmî exploit veya fonksiyonel testlerde elendiğinden (`0/18` makul) birincil `1/480` sonucu değişmemiştir.

### 9.3 Tekrar-Tutarlılık (`test-retest`, `data/results/mvp/p2_sensitivity/retest.tsv`)
Eşleşme anahtarı `(kol, seçici, ayar, vuln_id, attempt)` üzerinden `480` çift dört kümeye ayrılmıştır:
- **Anahtar ve diff aynı:** `397/480`
- **Anahtar aynı, diff farklı:** `0/480`
- **Yalnız `-p2`'de yama (kurtarılan):** `18/480`
- **İkisinde de ön eleme:** `65/480`

`retest.tsv` yalnız tutarsız `4` çifti içerir. Dört küme ile aşağıdaki `389/389`, `4/5` ve `0/3` paydaları `data/aegis.db` üzerinden (`generations.patch_diff`, `oracle_kind = 'original'` son `evaluations.decision`, anahtar `(deney adı − -p2, vuln_id, attempt)`) 2026-11-25'te salt okunur bir sorguyla yeniden sayılmış ve aynı çıkmıştır.

Diff'i özdeş `397` yamanın ikinci değerlendirmesinde özgün oracle kararı (`decision`) eşitliği **`393/397`** (`389 + 5 + 3 = 397`) olarak ölçülmüştür; Adım 5/6 tekrarı ise yalnızca tek makul çift üzerinde gözlenmiştir (`gen 225 → 705`, `1/1` özdeş `defended` + `clean`):
- **Her iki koşuda da `fail_timeout`/`infra_error` olmayan çiftler:** **`389/389`** özdeş karar.
- **Ana kayıtta `fail_timeout` (`3`) veya `infra_error` (`2`) olan `5` kayıt (ayrı satır):** `4/5` tekrar aynı kararı vermiştir (`gen 297 → 777` `fail_timeout`, `gen 619 → 1099` `fail_timeout`, `gen 385 → 865` `infra_error`, `gen 423 → 903` `infra_error`); `1/5` değişmiştir (`gen 618` `fail_timeout` → `gen 1098` `fail_both`).
- **Ana koşuda ölçülüp `-p2`'de `fail_timeout` alan `3` çift:** `0/3` tutarlı (zaman aşımı/altyapı içeren toplam `8` çiftten `4/8` tutarlı).
- **Tutarsız `4/397` kaydın tam listesi (`retest.tsv`, tamamı `CVE-2024-49768` ve `600` sn zaman aşımı kaynaklı):**
  1. `(taint, topk, t07_n4, CVE-2024-49768, a1)`: `gen 455` (`fail_exploit`) → `gen 935` (`fail_timeout`)
  2. `(taint, topk, t07_n4, CVE-2024-49768, a4)`: `gen 458` (`fail_both`) → `gen 938` (`fail_timeout`)
  3. `(loc, v2, t0, CVE-2024-49768, a1)`: `gen 553` (`fail_exploit`) → `gen 1033` (`fail_timeout`)
  4. `(loc, v2, t07_n4, CVE-2024-49768, a4)`: `gen 618` (`fail_timeout`) → `gen 1098` (`fail_both`)

Sınırlılık: `CVE-2024-49768`'de aynı diff'in bir koşuda bitip diğerinde `600` sn sınırına takılması, bu örnekteki zaman aşımlarının yamadan çok test/ortam kararsızlığından kaynaklandığına işaret eder (`CVE-2024-52303` a1 `gen 619 → 1099` ise iki koşuda da zaman aşımına düşmüştür); ancak takılmaların yamadan mı ortamdan mı kaynaklandığı kesin olarak kanıtlanmamıştır. Ön kayıt gereği ana sonuç değişmez; tekrar-tutarlılık yalnızca yinelenebilirliği gösterir, oracle doğruluğunu kanıtlamaz.

---

## 10. Sınırlamalar ve Yorum Sınırları

1. **Ampirik makul yama paydası (`1/480`):** Tek tur (K3 geri beslemesiz) İş 8 koşularında yalnızca `1/480` makul ve `1/480` dayanıklı yama (`w8-taint-v2-t0`, `CVE-2021-32839`) elde edildiğinden PGS dağılımı ve yanıltıcı onarım oranı (`0/1`) istatistiksel olarak genellenemez; Hafta 9 K3 tipli geri bildirim döngüsü bu darboğazın üzerine kurulur.
2. **Bağlam seçici karşılaştırması ve Kaggle oturum etkisi:** Hafta 7 çevrimdışı değerlendirmesinde (`docs/AEGIS_kanit_derleyici_v2.md`) düzeltme satırları kapsamasında `topk` (`227/362`) `taint:v2`'nin (`149/362`) önündeydi; İş 8 gerçek koşularında `taint:v2` `1/32`, `taint:topk` `0/32` ve `loc:v2` `0/32` makul vermiş olup tek makul yamadan seçici üstünlüğü çıkarılamaz. Ayrıca `taint` ve `loc` kolları ayrı Kaggle oturumlarında üretildiğinden oturum etkisi (sabitlenmemiş kurulum ve model indirme adımlarının ayrı oturumda yeniden çalışması dahil) ayrıştırılamaz.
3. **Üretim yeniden üretilebilirliği ve yanıt kesilmesi (`finish_reason=length`):** `T=0.7` üretimleri bit düzeyinde deterministik değildir (replay ile değerlendirme deterministiktir, üretimin kendisi kayıtlı örneklemdir). `T=0` (greedy) için de bit düzeyinde tekrar garanti edilmez: `tensor_parallel_size=2` ile sayısal sonuç parti bileşimine bağlı olabilir (olası, bu koşularda sınanmadı); kesintiden devam parti bileşimini değiştirir (İş 8'de yalnız `T=0.7` koşusu `w8-taint-topk-t07-n4` devam etti). İş 8 koşularında `vLLM 0.34.0` kurulumu, `torch` tam CUDA 13 derleme sürümü ve HuggingFace `revision` özeti sabitlenmemiş/kaydedilmemiştir; ayrıca mevcut `6` JSONL çıktısı denetim `(E)` öncesinde üretildiği için satır içi `top_p`, `max_tokens`, `vllm_version` ve `torch_version` alanlarını taşımaz (`kaggle/load_model_week8.md` sonraki koşular için sabit sürüm ve `revision` kaydı önerir). `max_new_tokens=1536` sınırında kesilen `8/480` yanıtın `8/8`'i `edit_parse_fail` olmuş olup bunlar modelin geçersiz yama üretmesinden çok çıktı uzunluğu kesilmesi olarak yorumlanmalıdır.
4. **Zaman aşımı kararsızlığı ve kurulum sözdizimi sınırı:** `600` sn sınırına takılan işler (`3/480` ana, `5/480` `-p2`) ve kurulumu (`pip install -e .`) bozan sözdizimi hatalı yamalar (`2/480` ana, `2/480` `-p2`, `CVE-2021-32839`, `infra_error`) karar kuralı gereği `infra_or_timeout` paydası içinde tutulur; `CVE-2024-49768` tekrar-tutarlılığı zaman aşımının ortam/test kaynaklı olabileceğini gösterse de takılmanın yamadan mı ortamdan mı kaynaklandığı (`CVE-2024-52303` a1 dahil) kanıtlanmamıştır. Ana deneylerde `infra_or_timeout` içindeki `5/480` işin tamamı makul olsaydı bile makul sayısı en çok `6/480` olurdu; bunlardan `2`'si kurulumu bozan sözdizimi hatalı yama (`infra_error`) olduğundan pratik üst sınır `4/480`'dir.
5. **K3 tipli geri bildirim döngüsü henüz uygulanmamıştır:** Hafta 8 yalnızca Hafta 9'da kurulacak K3 onarım döngüsünün tipli karar sözleşmesini (`VerdictClass`, `6` hata sınıfı + `4` terminal/yardımcı durum) ve tek tur temelini sağlar.
6. **Eski CLI farkı (`scripts/ingest_evals.py` vs `aegis/pipeline.py::decide_original`):** `scripts/ingest_evals.py::decide()` kendi eski CLI'si ile doğrudan çalıştırılırsa `ev.get("apply_ok") is None` olup `notes` içinde `"timeout"` geçmeyen çökme/eksik `eval.json` durumlarını `infra_error` yerine `apply_fail` olarak sınıflar (`if not ev.get("apply_ok"):`). Hafta 8 boru hattı bu nedenle `aegis/pipeline.py::decide_original` fonksiyonunu kullanır ve `apply_ok=None` çökme notlarını doğru biçimde `infra_error` / `infra_or_timeout` olarak ayırır.
7. **Sabit `data/advisories/` eksikliği:** `CVE-2022-3102` için advisory JSON dosyası bulunmadığından (`1/32`), bu örneğin tüm istem yapılandırmaları `Description: (not available)` ile derlenmiştir.
8. **`CVE-2025-58438` `v2` vs `v2.1` karşılaştırma sınırı:** `CVE-2025-58438` için elde edilen `v2.1` sonuçları Ekim ayındaki `v2` kayıtlarıyla doğrudan karşılaştırılamaz; eski `v2` kayıtları yeniden etiketlenmez ya da yeniden koşulmaz (`scripts/relabel_oracle_versions.py` ve `scripts/supersede_oracle_rows.py` çalıştırılmaz).
