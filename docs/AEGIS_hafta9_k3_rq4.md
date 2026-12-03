# AEGIS — Hafta 9 Teknik Raporu (K3 / RQ4: Tipli Geri Bildirim Döngüsü)

Tarih: 2026-12-03 (ön kayıt 2026-11-25, Tur 2 ve Tur 3 koşuları 2026-11-27; bu rapor sonradan, Hafta 12 öncesi bulgu temizliğinde yazıldı). Kaynaklar: `data/results/rq4/CRITERIA.md` (ön kayıt), `data/results/rq4/RQ4_SONUC.md` (sonuç belgesi ve 2026-12-03 yorum notları), `data/results/rq4/trajectory_{typed,untyped}.{tsv,json}`, `data/results/rq4/check_outputs_r{2,3}.json`, `data/results/mvp/w9-k3-*/report/*`, `docs/AEGIS_hafta9_kosu.md` ve `STATUS.md`.

- **Kural 1 (Sızdırma yasağı):** `aegis/feedback.py`, `aegis/repair_loop.py` ve `kaggle/generate_week9.py` üretim sırasında `data/variants/`, `payload_expr`, `patches/`, `is_test == "1"` dosyaları, varyant değerlendirme satırları ve konteyner günlüklerini okumadı (AST ve birim testleriyle denetlendi). Önceki turun sonucu bu modüllere yalnız `report/patches.tsv` içindeki izin listesindeki sütunlardan (`verdict_class` dahil) ulaştı.
- **Kural 2 (Ön kayıt değişmezliği):** `CRITERIA.md` (SHA-256 `b34a541d…`) 2026-11-25'te ölçümden önce donduruldu ve değerlendirme anında aynıydı. Tutmayan iki hipotez olduğu gibi raporlanır.
- **Kural 6 (Ham raporlama):** Bütün oranlar `pay/payda` olarak yazıldı; belgede yüzde işareti yok.

---

## 1. Özet

Hafta 9, K3 katkısını sınar: Bir yama başarısız olduğunda modele hatanın türüne göre (altı sınıf) tipli geri bildirim ve sınıfa özgü yerel kanıt yenilemesi vermek, tek tip "yama doğrulanamadı" geri bildirimine göre daha fazla dayanıklı onarım üretir mi?

- **Tasarım:** `K = 3` turlu onarım döngüsü. Tur 1 ortaktır (Hafta 8 `w8-taint-v2-t0-p2`, yeniden koşulmadı). Tur 2 ve Tur 3, aktif hatadaki örnekler için iki kolda üretildi: `typed` (altı sınıflı politika + kanıt yenileme) ve `untyped` (sabit tek cümlelik geri bildirim, Tur 1 bağlamı).
- **R1 (`typed` > `untyped`, dayanıklı onarım, $N_V = 15$): `tutmadı`.** İki kolda da `durable_fix` `1/15`; `kazanma = 0`, `kaybetme = 0`, $n = 0$, $p = 1$. Kayıtlı dile göre hipotez çürütülmedi, **iki kol ayırt edilemedi**.
- **R2 (`typed` kolunda Tur 1 → Tur 3 kazanımı): `tutmadı`.** $P_{\text{typed}}^{(1..3)} = 1/32$, $C_{\text{typed}}^{(1..3)} = 1/15$; ikisi de Tur 1 başlangıcıyla aynı. Ek iki onarım turu hiçbir örneği `plausible` ya da `durable_fix` yapmadı.
- Tek dayanıklı onarım (CVE-2021-32839) iki kolda da Tur 1'den gelir.

---

## 2. Yöntem

### 2.1 Örnek Kümesi ve Ortak Tur 1

- $N = 32$ ölçülebilir örnek (`data/scan/usable32.txt`); kabul edilmiş varyantlı $N_V = 15$, varyantsız $N_0 = 17$ (`variant_set = 13b4e5d2…`).
- Ortak Tur 1: `w8-taint-v2-t0-p2` (`taint:v2`, bütçe `6000`, `T = 0.0`, `oracle_version = v2.1`, Hafta 8 post-hoc ayrıştırıcı toleransı). Tur 1 sonunda `1/32` örnek `durable_fix` ile durdu; `31` örnek Tur 2'ye geçti.

### 2.2 Döngü ve Durma Kuralları (CRITERIA Bölüm 3)

- Terminal durumlar: `durable_fix`, `plausible_unmeasured`, `infra_or_timeout`. Bu durumdaki örnek sonraki turda üretilmez.
- Altı hata sınıfındaki örnekler (`apply_fail`, `import_error`, `functional_regression`, `official_exploit_failed`, `variant_exploit_failed`, `new_static_vulnerability`) bir sonraki tura geçer.
- Her tur ayrı deney adıyla yazılır: `w9-k3-{typed,untyped}-t0-r{2,3}`. `aegis/repair_loop.py` yörünge birleştirmede her turun örnek kümesinin önceki turun aktif kümesine eşit olduğunu denetler.

### 2.3 İki Kol (CRITERIA Bölüm 4–5)

İki kolun istemi aynı dört bloktan oluşur: Zafiyet sorgusu, önceki adayın özeti (`<= 800` token), geri bildirim bloğu (`<= 400` token) ve kaynak parçaları (`est_prompt_tokens <= 6656`).

- **`untyped`:** Sınıfı söylemeyen sabit bir geri bildirim cümlesi; kaynak bağlamı Tur 1 düğüm sırasıyla aynı (yenileme yok, bütçe aşılırsa kuyruktan düğüm düşer).
- **`typed`:** Önceki turun `verdict_class` değerine özgü onarım politikası, sızdırmasız yerel tanı (ör. `compile()` hatası, Semgrep `check_id`) ve sınıfa özgü kanıt yenilemesi (en çok `1600` tokenlık dilim; Tur 1'in ilk `2` çekirdek düğümü korunur). `variant_exploit_failed` sınıfında modele yalnız sınıf adı verilir; varyant sayısı, kimliği, operatörü ve PGS gizlidir.

### 2.4 Hipotezler ve Karar Kuralları (CRITERIA Bölüm 6)

- **R1:** Eşleşmiş $N_V = 15$ örnekte `kazanma` (`typed` `durable_fix`, `untyped` değil) ve `kaybetme` sayılır. `kazanma > kaybetme` ise `tuttu`, aksi halde `tutmadı`. Eşleşmiş kesin işaret testi $p$ değeri raporlanır ama karara girmez. $n = 0$ ise "iki kol ayırt edilemedi" dili kullanılır.
- **R2:** `typed` kolunda (a) en az bir turda `plausible` örnek sayısı ($N$ paydası) `1`'den büyük **ve** (b) `durable_fix` sayısı ($N_V$ paydası) `1`'den büyükse `tuttu`. R2, kazanımın tipli geri bildirimden mi ek deneme hakkından mı geldiğini ayırmaz.

---

## 3. Koşu ve Bütünlük

- **Model ve ortam:** `Qwen/Qwen2.5-Coder-32B-Instruct-AWQ`, `T = 0.0`, `top_p = 1.0`, `n = 1`, `seed = 0`, `max_tokens = 1536`; `vllm 0.34.0`, `torch 2.14.0+cu130`, `model_revision 1ed0a614…`; Kaggle `GPU T4 x2`. Motor ayarları `kaggle/load_model_week9.md` Hücre 2'de (`awq`, `half`, `tensor_parallel_size=2`, `max_model_len=8192`, `gpu_memory_utilization=0.90`, `enforce_eager=True`).
- **Simetri:** Her turun iki kolu aynı Kaggle oturumunda üretildi (`check-outputs`: `env_cross_checked = True`; Tur 3'te ayrıca `prev_summary_env_checked = True`).
- **Kayıtlar:** Tur 2 commit `affe126`, Tur 3 ve yörüngeler `8df0429`. Ham çıktıların SHA-256 özetleri ve DB'deki Tur 1 yanıtlarının dosyayla `32/32` aynı olduğu `docs/AEGIS_ham_cikti_arsivi.md` Bölüm 1.2 ve 2.1'de.
- **`[K]`:** Dört deneyin dördünde `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0`; hiçbir örnek `infra_or_timeout` olmadı. `pending` ya da eksik `static` yok.
- **Koşu aksilikleri (sonucu etkilemez):** Kaggle Tur 2'nin ilk iki denemesi, önceki yüklemeden kalan vLLM işçileri ve bir `EngineDeadError` yüzünden çıktı üretmeden durdu; üretim aynı ayarlarla baştan yapıldı. Tur 3'ün ilk denemesi dataset güncellenmediği için başlamadı. Tur 2 `typed` `ingest-eval` ilk denemede yerel CRLF kaynaklı kod özeti uyuşmazlığıyla DB'ye yazmadan durdu; satır sonları düzeltildikten sonra (içerik `HEAD` ile bayt bayt aynı) yeniden koşuldu.

---

## 4. Sonuçlar

Tam tablolar `RQ4_SONUC.md` Bölüm 2–3'tedir; burada özet verilir.

### 4.1 Kayıtlı Hipotezler

| Hipotez | Ölçüt | `typed` | `untyped` | Karar |
|---|---|---|---|---|
| R1 | `durable_fix` ($N_V$) | `1/15` | `1/15` | `tutmadı` (`kazanma 0`, `kaybetme 0`, $p = 1$; iki kol ayırt edilemedi) |
| R2 (a) | En az bir turda `plausible` ($N$) | `1/32` | | Eşik `> 1` sağlanmadı |
| R2 (b) | `durable_fix` ($N_V$) | `1/15` | | Eşik `> 1` sağlanmadı; R2 `tutmadı` |

Yörünge sonu `final_plausible` iki kolda `1/32` (`1/15` varyantlı, `0/17` varyantsız); gerileme yok.

### 4.2 Tur Sonu Sınıf Dağılımı (31 aktif örnek)

| Sınıf | Tur 1 (ortak) | Tur 2 `typed` | Tur 2 `untyped` | Tur 3 `typed` | Tur 3 `untyped` |
|---|---|---|---|---|---|
| `official_exploit_failed` | 17 | 11 | 15 | 9 | 14 |
| `functional_regression` | 11 | 13 | 10 | 16 | 12 |
| `apply_fail` | 3 | 7 | 6 | 5 | 5 |
| `import_error` | 0 | 0 | 0 | 1 | 0 |
| `variant_exploit_failed` | 0 | 0 | 0 | 0 | 0 |
| `new_static_vulnerability` | 0 | 0 | 0 | 0 | 0 |

`typed` kolunda `official_exploit_failed` `17 → 11 → 9` azalırken `functional_regression` `11 → 13 → 16` arttı (`untyped`: `17 → 15 → 14` ve `11 → 10 → 12`). Bu kayma yeni bir `plausible` yamaya dönüşmedi ve bu küçük paydada sınanmadı (karar kuralına girmez).

### 4.3 K1 Kesişimi

- Tur 2–3'te yeni `plausible` olan varyantlı örnek yok; bu turlarda ölçülen `plausible` yama olmadığı için Yanıltıcı Onarım Oranı `0/0`.
- Tur 1–3 birlikte: `0/1` (tek `plausible` yama CVE-2021-32839 Tur 1, PGS `1.000`).
- `variant_exploit_failed` sınıfı hiçbir turda oluşmadı; bu yüzden K1–K3 kapalı döngüsü (varyant başarısızlığından gelen sinyal) bu koşuda hiç devreye girmedi.

### 4.4 Maliyet

| | `typed` | `untyped` |
|---|---|---|
| Toplam çağrı (Tur 1 + 2 + 3) | `94` | `94` |
| Toplam istem tokenı | `560 323` | `546 443` |
| Toplam tamamlama tokenı | `30 262` | `30 441` |
| `budget_trimmed` (Tur 2 / Tur 3) | `13/31` · `15/31` | `4/31` · `3/31` |
| `n_added_nodes` toplamı (Tur 2 / Tur 3) | `59` · `83` | `0` · `0` |
| `n_tur1_nodes_dropped` toplamı (Tur 2 / Tur 3) | `153` · `203` | `11` · `12` |

Ek iki tur kol başına `62` çağrı ve `typed` kolunda `380 420`, `untyped` kolunda `366 540` istem tokenı ekledi (Tur 2 + Tur 3); karşılığında yeni onarım çıkmadı. Satırların kaynağı `RQ4_SONUC.md` Bölüm 5 madde 3'te.

---

## 5. Tartışma

- **Ana bulgu sıfır kazanımdır, kollar arası fark değil.** Tur 2–3'te iki kolda da yeni `plausible` örnek çıkmadı. R1'in $n = 0$ olması, tipli geri bildirimin işe yaramadığını değil, bu model ve bu örnek kümesinde ek turların hiçbir kolda onarım üretmediğini gösterir.
- **Hata türü kaydı.** `typed` kolu exploit'i geçemeyen yamaları azaltırken işlevselliği bozan yamaları artırdı. Bu, "daha sıkı denetim ekle" politikasının modelin daha agresif değişiklik yapmasına yol açtığı biçiminde okunabilir; ama bu yorum sınanmadı ve küçük paydada (`31`) rastlantıdan ayrıştırılamaz.
- **Bağlam karıştırıcısı.** `typed` kolu her turda kanıtı yeniledi, `untyped` kolu yenilemedi (Bölüm 4.4). Bu yüzden R1, tip bilgisini tek başına değil, "tipli geri bildirim + kanıt yenileme" paketini sınar (CRITERIA Bölüm 8 madde 5; `RQ4_SONUC.md` Bölüm 5 madde 1).
- **K1 ile ilişki.** Plan, K3'ün varyant başarısızlığı sinyaliyle K1'i kapalı döngüye bağlamasını öngörüyordu. Tur 1'de `variant_exploit_failed` örneği olmadığı için bu yol bu koşuda sınanamadı; tez bunu "ölçülmedi" olarak yazmalıdır.

---

## 6. Sınırlılıklar

1. **Küçük payda:** $N_V = 15$ (Tur 2 aktif `14`). Tek örneklik fark bile işaret testinde ayırt edilemezdi.
2. **Tur 1 ortam farkı:** Ortak Tur 1, Hafta 8'de `torch` tam sürümü ve `model_revision` kaydedilmeden üretildi. R1 aynı Tur 1 ve aynı Hafta 9 kurulumu içinde adil kalır; R2'nin mutlak karşılaştırması bu farkı ayırmaz. Sonuç sıfır kazanım olduğu için fark yönü değiştirmez.
3. **Tek paket karşılaştırması ve bağlam karıştırıcısı:** Bölüm 5.
4. **`functional_regression` sinyali sınırlı:** Test ve günlük içeriği isteme bağlanmadığı için (Kural 1/3) bu sınıfta modele kırılan testin gövdesi değil, yalnız kaynak çağrı sözleşmesi verilir.
5. **Yeniden üretim ifadesi:** Sonuçlar SHA'lı Kaggle çıktılarının `--provider replay` ile yeniden değerlendirilmesiyle üretilir. Aynı ayarla yeniden üretimin aynı çıktıyı vereceği varsayılmaz (Hafta 11'de aynı istemle Hafta 8 çıktısına bayt eşitliği `30/32`).
6. **Tek tohum, tek sıcaklık:** Plan Bölüm 9'daki `40–50` örnek ve çoklu tohum öngörüsünden sapma (CRITERIA Bölüm 8 madde 7).
7. **Kapanış denetiminde bırakılanlar** (2026-11-27, hiçbiri raporlanan sayıyı değiştirmez): H2 (CRLF koruması; elle aşıldı), H6 (`generate_week9.py` yazımında `flush/fsync` yok; betik yeniden koşulmayacak), H7 (yinelenen yardımcılar). H3, H4 ve H5 2026-12-03'te `docs/AEGIS_ham_cikti_arsivi.md` ve `RQ4_SONUC.md` Bölüm 5 ile kapatıldı.

---

## 7. Yeniden Üretim

Ayrıntılı adımlar `docs/AEGIS_hafta9_kosu.md`'dedir. Özet:

```powershell
# 1. Girdi ve git denetimi (her turdan önce)
.venv/Scripts/python.exe scripts/check_rq4_inputs.py --check-git

# 2. Tur istem paketleri (Tur 2, sonra Tur 3; kılavuz Bölüm 3.1 ve 4.1)
.venv/Scripts/python.exe scripts/run_repair_loop.py build-round ...

# 3. [Kaggle] üretim (AEGIS_K3_ROUND=2 / 3), ardından çıktı denetimi
.venv/Scripts/python.exe scripts/run_repair_loop.py check-outputs ...

# 4. Aşama A–C, [K] (bash scripts/run_mvp_eval.sh), Aşama D–E (--oracle-version v2.1)
#    prepare -> generate --provider replay -> stage-eval -> [K] -> ingest-eval -> report

# 5. Yörünge birleştirme (iki kol)
.venv/Scripts/python.exe scripts/run_repair_loop.py trajectory ...
```

Ham çıktıların doğrulanması: `docs/AEGIS_ham_cikti_arsivi.md`.
