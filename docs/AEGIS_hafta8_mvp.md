# AEGIS — Hafta 8 Uçtan Uca MVP Teknik Raporu

Tarih: 2026-11-22. Kaynaklar: `aegis/evidence_prompt.py`, `scripts/build_evidence_prompts.py`, `aegis/generator.py`, `kaggle/generate_week8.py`, `aegis/pipeline.py`, `scripts/run_aegis_pipeline.py`, `scripts/run_mvp_eval.sh`, `data/results/evidence_prompts/{summary,meta}.tsv`, `data/prompts/aegis_evidence_v1_*.jsonl`, `data/src/manifest.tsv` ve `STATUS.md`.

- **Kural 1 (sızdırma yasağı):** Kanıt-temelli istem derleyicisi (`evidence_prompt.py`, `build_evidence_prompts.py`), yama üretici katmanı (`generator.py`, `kaggle/generate_week8.py`) ve Aşama A–C (`pipeline.py`) üretim sırasında varyant, `payload_expr`, resmî exploit testi veya `fixed/` içeriği okumaz; `taint` kolu `loc` tohumlarını veya düzeltme satır aralıklarını okumaz.
- **Kural 6 (raporlama):** Rapordaki tüm oranlar ham `pay/payda` biçiminde yazılır; küçük paydada yüzde veya tahmin/yuvarlama kullanılmaz.
- **Kapsam ve yürütme durumu:** Bu rapor Hafta 8 kod birleştirmesini, gerçek veri üzerinde istem derleme çıktılarını ve sentetik `dry-run` doğrulamasını belgeler. Gerçek `[Kaggle]` LLM üretimi ve `[K]` konteyner değerlendirmesi henüz çalıştırılmamıştır; üretim `data/aegis.db` veritabanına yazılmamıştır.

---

## 1. Özet ve Kapsam

Hafta 8'in amacı, Hafta 1–7 boyunca geliştirilen bileşenleri — `data/src/` kaynak ağacı, kod özellik grafı (Hafta 5), taint yolu çıkarımı (Hafta 6), kanıt seçici `v2` ve `topk` tabanı (Hafta 7), arama/değiştirme düzenleme motoru (`aegis/edits.py`), 6 adımlı doğrulayıcı (`evaluate.py`, `patch_variants.py`, `static_check.py`) ve SQLite günlüğü (`aegis/db.py`) — tek bir uçtan uca MVP boru hattında birleştirmektir.

Bu kapsamda üç dalga hâlinde aşağıdaki işler tamamlanmıştır:
1. **Gerçek veri üzerinde istem derleme (Hafta 8 iş 1):** `32` ölçülebilir örnek × `3` yapılandırma (`taint:v2:6000:90`, `taint:topk:6000`, `loc:v2:6000:90`) için toplam `96` istem JSONL kaydı gerçek `data/src/`, `data/graphs/`, `data/advisories/` ve `data/tokenizer/tokenizer.json` üzerinde üretildi (`0/32` boş, `0/32` bütçe taşması, `0/32` kırpılan istem; ardışık iki koşuda tüm JSONL ve TSV dosyaları bayt bayt özdeş).
2. **Yama üretici katmanı ve tam-kaynak diff çıkarımı (Hafta 8 iş 2):** Tek `PatchGenerator` protokolü altında `OfflineReplayGenerator`, `MockGenerator` ve standart kütüphane tabanlı `OpenAICompatibleGenerator` ile `data/src/manifest.tsv` içindeki tüm `1099` test-dışı (`is_test=0`) dosyayı kapsayan tam-kaynak diff çıkarıcısı kuruldu; 6 koşullu `[Kaggle]` üretim betiği (`kaggle/generate_week8.py`) hazırlandı.
3. **Uçtan uca boru hattı ve `[K]` konteyner koşucusu (Hafta 8 iş 3):** Aşama A–E (`prepare`, `generate`, `stage-eval`, `ingest-eval`, `report`), Hafta 9 (K3) tipli geri bildirim döngüsü için 6 hata sınıfı + 4 terminal/yardımcı durumlu `VerdictClass` sözleşmesi ve birleşik konteyner betiği (`scripts/run_mvp_eval.sh`) oluşturuldu.
4. **Tam hat doğrulaması:** `scripts/run_aegis_pipeline.py dry-run` komutu izole geçici dizinde `10` sentetik senaryo ve `9` karar sınıfı üzerinden A → E tam döngüsünü üretim `data/aegis.db`'ye dokunmadan geçti ve ardışık iki raporda bayt bayt özdeş TSV çıktıları üretti. Gerçek `[Kaggle]` ve `[K]` LLM koşuları henüz yapılmamıştır.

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

---

## 5. Hafta 9 (K3) İçin 6-Sınıflı Tipli Karar Sözlesmesi (`VerdictClass`)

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
- `tests/test_generator.py`: `19` test (protokol sağlayıcıları, `OfflineReplayGenerator` `strict_match=True` sıcaklık/seed/fazla-örnek reddi, `.env` okumama, anahtar maskeleme, traversal/test engeli, kapanmamış blok, `compile()` denetimi)
- `tests/test_pipeline.py`: `62` test (A–E aşamaları, `VerdictClass`, `decide_original`, CLI `--oracle-version` zorunluluğu `required=True`, `v2` / `v2.1` kohort ve çapraz oracle `static` izolasyonu ile `v2.1` `edit_*_fail` koruması, `run_mvp_eval.sh` bash sözdizimi ve `v2.1` / `CVE-2025-58438.txt` SHA-256 + `$OUT/meta.tsv` güvenlik korumaları, `ingest_eval` `meta.tsv` doğrulamaları `stage_dir=None` iken `v2.1` dahil, AST sızdırma kontrolü)
- Hafta 8 toplamı (doğrudan çalıştırıldı): `136 passed` (`55 + 19 + 62`; `tests/test_variant_data.py` `7 passed` ile birlikte hedefli koşuda `143 passed`).
- Tam test takımı: Dalga 3 kapanışında (`STATUS.md`) `.venv/Scripts/python.exe -m pytest -q` (Git Bash `PATH` ile) `1589 passed, 3 skipped` olarak doğrulanmıştır; bunun üzerine `v2.1` sertleştirme paketi için eklenen `8` yeni `tests/test_pipeline.py` testi (`54` → `62`) `143 passed` hedefli koşusuyla doğrulanmış olup birleşik tam test takımı (`STATUS.md` `v2.1` kapanışı) ana oturumda çalıştırılıp kapatılacaktır.

---

## 7. Bekleyen `[Kaggle]` ve `[K]` Çalıştırma Talimatları

### 7.1 Bekleyen `[Kaggle]` Üretim Koşusu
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

### 7.2 Bekleyen `[K]` Konteyner Değerlendirme Akışı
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

## 8. Sınırlamalar ve Yorum Sınırları

1. **Gerçek LLM ve konteyner koşuları henüz yapılmamıştır:** `dry-run` doğrulaması yalnızca sentetik `10` senaryo ve sentetik Adım 1–6 çıktılarıyla hat bütünlüğünü sınar; gerçek onarım başarısı, PGS, Yanıltıcı Onarım Oranı ve Dayanıklı Onarım Oranı henüz ölçülmemiştir.
2. **`taint` kolunda `v2` vs `topk` seçimi henüz karşılaştırılmamıştır:** Hafta 7 çevrimdışı değerlendirmesinde (`docs/AEGIS_kanit_derleyici_v2.md`) düzeltme satırları kapsamasında `topk` (`227/362`) `taint:v2`'nin (`149/362`) önündedir; ancak iki bağlam seçicinin gerçek LLM onarım oranlarına etkisi (RQ3, Hafta 10) henüz ölçülmemiştir. Bu nedenle Hafta 8 istem paketi her iki `taint` seçicisini (`taint:v2:6000:90` ve `taint:topk:6000`) ve üst referans olarak `loc:v2:6000:90` kolunu birlikte hazırlar.
3. **K3 tipli geri bildirim döngüsü henüz uygulanmamıştır:** Hafta 8 yalnızca Hafta 9'da kurulacak K3 onarım döngüsünün tipli karar sözleşmesini (`VerdictClass`, `6` hata sınıfı + `4` terminal/yardımcı durum) sabitleyip doğrular.
4. **Eski CLI farkı (`scripts/ingest_evals.py` vs `aegis/pipeline.py::decide_original`):** `scripts/ingest_evals.py::decide()` kendi eski CLI'si ile doğrudan çalıştırılırsa `ev.get("apply_ok") is None` olup `notes` içinde `"timeout"` geçmeyen çökme/eksik `eval.json` durumlarını `infra_error` yerine `apply_fail` olarak sınıflar (`if not ev.get("apply_ok"):`). Hafta 8 boru hattı bu nedenle `aegis/pipeline.py::decide_original` fonksiyonunu kullanır ve `apply_ok=None` çökme notlarını doğru biçimde `infra_error` / `infra_or_timeout` olarak ayırır.
5. **Sabit `data/advisories/` eksikliği:** `CVE-2022-3102` için advisory JSON dosyası bulunmadığından (`1/32`), bu örneğin tüm istem yapılandırmaları `Description: (not available)` ile derlenmiştir.
6. **`CVE-2025-58438` `v2` vs `v2.1` karşılaştırma sınırı:** `CVE-2025-58438` için elde edilecek `v2.1` sonuçları Ekim ayındaki `v2` kayıtlarıyla doğrudan karşılaştırılamaz; eski `v2` kayıtları yeniden etiketlenmez ya da yeniden koşulmaz (`scripts/relabel_oracle_versions.py` ve `scripts/supersede_oracle_rows.py` çalıştırılmaz) ve bu sınır ilgili raporlarda dipnotla belirtilir.
