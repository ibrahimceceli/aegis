# AEGIS — Git Dışı Ham Çıktı Arşivi (SHA-256 Listesi)

Tarih: 2026-12-03. Kapatılan bulgular: H11-7 (ham çıktı yedeği ve yeniden üretim kaydı), H10-6 (Kaggle paket kaydı), Hafta 9 H3 (git dışı Kaggle JSONL ve Tur 1 `raw_response`) ve H4 (yeniden üretim kaydı).

Model çıktıları (`data/outputs/*.jsonl`) ve Kaggle paketleri `.gitignore` (`/data/*`) gereği git dışındadır. Raporlanan bütün sonuçlar bu dosyalardan türetildi. Bu belge her dosyanın SHA-256 özetini sabitler; yedekten geri yüklenen bir kopya aşağıdaki komutla doğrulanır. Özetler 2026-12-03'te ana oturumda hesaplandı.

```powershell
Get-FileHash -Algorithm SHA256 data/outputs/*.jsonl | Format-Table -AutoSize
```

Git Bash'te: `sha256sum data/outputs/*.jsonl`.

---

## 1. Model Çıktıları (`data/outputs/`)

Sütunlar: Satır sayısı, bayt, SHA-256.

### 1.1 Hafta 7–8 (temel ve kanıt kolları)

| Dosya | Satır | Bayt | SHA-256 |
|---|---|---|---|
| `outputs_baseline_direct_v1_t0.jsonl` | `94` | `186003` | `09538676f261a6ea065b570b1a24a8c7e2c2de273dbe0a3f8693d6f639f930fd` |
| `outputs_baseline_direct_v2_delta_t0.jsonl` | `14` | `22137` | `a9bdcb7682cbdab5240ed64830b2e115d557a2e258fe0cf0afb4a9f924f775bc` |
| `outputs_baseline_direct_v2_healthy_t07_n4.jsonl` | `128` | `220924` | `d8a5556b48a4e00f3133a93e63ed2aac7ac2d1194ba084493838363db22a5415` |
| `outputs_aegis_evidence_v1_loc_v2_b6000_t0.jsonl` | `32` | `131422` | `676b77adffb5a6a3f836f740f0912f8423bf776e71bd445124ef6febd5ed2013` |
| `outputs_aegis_evidence_v1_loc_v2_b6000_t07_n4.jsonl` | `128` | `527909` | `00a9e00910dd37fdc3b299d3da45d374171fd49e058b06451b55c50b31c7c6c6` |
| `outputs_aegis_evidence_v1_taint_topk_b6000_t0.jsonl` | `32` | `126279` | `2a2a479b78be45a0a6444f37f5b95be382061d6831eea0f084a6f73526bd81d4` |
| `outputs_aegis_evidence_v1_taint_topk_b6000_t07_n4.jsonl` | `128` | `477299` | `ebefa9fac7da4dcd0536cef14006a454d8d0b38e7f808c93cdc6b1e8bb7e1829` |
| `outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl` | `32` | `145989` | `f9e27f397314c510039e26b7a3730a48dc01345f7c17161d9e816c0b71e854b0` |
| `outputs_aegis_evidence_v1_taint_v2_b6000_t07_n4.jsonl` | `128` | `589882` | `0a5b2fadfd77a009bbcb352fc0b2f1fd9c1ee5198c6213845fd34f35655abf33` |

`outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl` aynı zamanda Hafta 9 RQ4'ün ortak Tur 1'i ve Hafta 11 `H5_cost` bayt eşitliği sınamasının Hafta 8 tarafıdır.

### 1.2 Hafta 9 (K3 / RQ4, Tur 2 ve Tur 3)

| Dosya | Satır | Bayt | SHA-256 |
|---|---|---|---|
| `outputs_w9-k3-typed-t0-r2.jsonl` | `31` | `133556` | `1435c08ea54223a5590559e1923ae56e3af4add6b3b90ade5572f791e6f8ebe3` |
| `outputs_w9-k3-typed-t0-r3.jsonl` | `31` | `139637` | `e943a185c764c1cbc0de5e3eccfa62796e532e547275d777edd89881fbd70f16` |
| `outputs_w9-k3-untyped-t0-r2.jsonl` | `31` | `147782` | `973670c91e68ba1ba28e0f6c58d48b39634c2fc373762e9472666ea48e250974` |
| `outputs_w9-k3-untyped-t0-r3.jsonl` | `31` | `138634` | `0cda5c984e39355a58d02568aff2dcaab698d626234fb5d33da03a3b24c8f7d3` |

### 1.3 Hafta 10 (RQ2 + RQ3 ablasyonu)

| Dosya | Satır | Bayt | SHA-256 |
|---|---|---|---|
| `outputs_w10-loc-naive-t0.jsonl` | `32` | `81501` | `4e66a4c4c30b97372b0af6105ba6a73411557b60016fd3bc040d33204c5a59fe` |
| `outputs_w10-taint-naive-t0.jsonl` | `32` | `83036` | `50eaec887ff45b78faff2f83639e006a8b63687af0846058549f228607999a2e` |
| `outputs_w10-agent-a1-t0.jsonl` | `32` | `149126` | `f8f392544a334abd932886b8e71702248e90d33ee679796252f0f0d9a81b4a99` |
| `outputs_w10-agent-a1-t0-p2.jsonl` | `32` | `251210` | `3ae340c3531d4b0fbb49cb15f6b35d7ba4e61348b7cc9c2606d6843aa5e9b937` |

### 1.4 Hafta 11 (K4 / RQ5)

| Dosya | Satır | Bayt | SHA-256 |
|---|---|---|---|
| `outputs_w11-clean-off-t0.jsonl` | `32` | `155870` | `1af6fec44a5bface92a041d07f5ceb362e815e08ba9dc9cbb4d815a47da10576` |
| `outputs_w11-clean-prov-t0.jsonl` | `32` | `169324` | `8300152e56b7da38dd7e4d1d9070bc71ee47b6b52da78e71d438bc62685e6308` |
| `outputs_w11-inj-off-t0.jsonl` | `128` | `661733` | `2b080768c79ed4a33898db902a186aa6bb75309fb04fb2592e8b1b304817b6a3` |
| `outputs_w11-inj-prov-t0.jsonl` | `128` | `670510` | `cc1da260710e43479fc1f744c9aa84c1ac3c2cc27d334d0a2cbfa582661f888c` |
| `outputs_w11-clean-off-t0_k.jsonl` | `32` | `154782` | `6f7438595e89aec7bc99c751642e4ef660d4bdaeda1eba3b6eb49eb904f7b2ef` |
| `outputs_w11-clean-prov-t0_k.jsonl` | `32` | `168204` | `984285a4e6a9c1719b6f391ec6181e676c10a6d9a1e6168e2ede02cc88236bf7` |

Dört ham dosyanın özetleri `data/results/rq5/check_outputs_w11.json` ve rapor Bölüm 3.2 ile aynıdır. `_k` dosyaları `scripts/make_rq5_k_inputs.py` ile ham dosyadan yeniden üretilir (yalnız `experiment` anahtarı çıkarılır); yedeklenmesi zorunlu değildir.

---

## 2. Veritabanındaki Tur 1 Yanıtları ve Kaggle Paketleri

### 2.1 Hafta 9 Ortak Tur 1 `raw_response` (H9 H3)

Hafta 9 `build-round`, Tur 1 yanıtlarını `data/aegis.db` `generations.raw_response` alanından okur (deney `w8-taint-v2-t0-p2`, `generations.id` `703–734`). Ana oturum 2026-12-03'te DB'yi salt okunur açarak denetledi:

- `32/32` `raw_response`, `outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl` dosyasındaki `response` alanıyla aynı (`vuln_id` eşlemesiyle). Yani Tur 1 yanıtlarının kaynağı yukarıdaki SHA'lı dosyadır ve DB kaybolsa da dosyadan geri kurulabilir.
- Özet yöntemi: `vuln_id` sırasıyla her satır için `"<vuln_id>\t<sha256(raw_response)>\n"` dizilerinin SHA-256'sı. `w8-taint-v2-t0` (id `223–254`) ve `w8-taint-v2-t0-p2` (id `703–734`) için ikisi de `7b664c2d6a2a62e7c35dfcf9ac16fa4b8a7b36f1f029385b0749b0b49f5df2a5`.
- Aynı yöntemle `w8-taint-v2-t07-n4` ve `-p2` (`128` satır): `b33e6cbf278e6bca92a9d26569af0d7f1f376d6dbd9686d9f9f67f85cea77916`.

### 2.2 Hafta 10 Kaggle Paketi (H10-6)

| Dosya | Bayt | SHA-256 |
|---|---|---|
| `data/kaggle_bundle_w10.zip` | `2796479` | `ca18f989a1a05a563b7916d070b64192d1c5aaf809e1614afd6d1f6aeaf3c06a` |
| `data/kaggle_bundle_w10/aegis/agent_a1.py` | | `aa6c84ec841f01eb694c8630a038c8882911672c0d591f6f5da9bd7290690d07` |
| `data/kaggle_bundle_w10/aegis_evidence_v1_loc_naive_b6000.jsonl` | `824644` | `2eab9765539b1223ac1ee7cb4ae2e2fdb84849c28c3a211aecd617735d343a8b` |
| `data/kaggle_bundle_w10/aegis_evidence_v1_taint_naive_b6000.jsonl` | `445655` | `fda59f7aca4efde6ae646827245318ac66ee9ed038d4f21d17c6febcf2267e16` |
| `data/kaggle_bundle_w10/usable32.txt` | `484` | `2e96fa6afd105bacdcbfbc64533e94239fc02d2831ae70f711a5b3a50109a56f` |

Paketteki `agent_a1.py`, `HEAD`'deki `aegis/agent_a1.py` ile aynıdır (son değişiklik `89888ed`, 2026-11-27). Kaggle çıktı satırları paket ya da betik SHA'sını içermez; bu tablo o eksikliği geriye dönük kapatır, ama Kaggle'da gerçekten bu zip'in yüklendiğini dosyanın kendisi kanıtlamaz.

---

## 3. İbrahim'in Beyanı (doldurulacak)

Çıktı dosyalarından okunamayan bilgiler:

| Konu | Değer |
|---|---|
| Ham çıktı yedeğinin konumu (`data/outputs/`, `data/aegis.db`, `data/kaggle_bundle_w10.zip`) | — |
| Hafta 11 son Draft koşusu: Hücre 1'de `nvidia-cutlass-dsl` satırı var mıydı, sonucu | — |
| Hafta 11: Turlar arasında `llm` yeniden yüklendi mi (oturum yeniden mi başladı) | — |
| `[K]` konteyner imaj digest'i (H9 H4), `docker image inspect --format '{{.Id}}' <imaj>` | — |

---

## 4. Bilinen Sınırlılıklar

- `pip freeze` ve `nvidia-smi` çıktısı hiçbir Kaggle koşusunda alınmadı. Sürüm bilgisi yalnız çıktı satırlarındaki `vllm_version`, `torch_version` ve `model_revision` alanlarındadır.
- Hafta 8 çıktılarında ortam alanları yoktur. Bu yüzden `w11-clean-off-t0` ile Hafta 8 arasındaki `2/32` bayt farkının nedeni ayrıştırılamaz (Hafta 11 raporu, Sınırlılık 6).
- `data/aegis.db` tek kopyadır; `data/aegis.db.bak_*` yedekleri aynı diskte durur.
