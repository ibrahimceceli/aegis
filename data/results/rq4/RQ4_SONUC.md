# RQ4 Sonucu: K3 Tipli Geri Bildirim Döngüsü (Hafta 9, `K = 3`)

Bu belge, `data/results/rq4/CRITERIA.md` (SHA-256 `b34a541dd175df3490683c52a6224dedefdfa2bea7c23bb8b0f3a142c8c4f2a8`, ölçümden önce 2026-11-25'te donduruldu, değerlendirme anında aynı) ön kaydına göre RQ4 değerlendirmesidir. Hipotez metinleri ve karar kuralları değiştirilmeden uygulanmıştır (Kural 2). Tüm oranlar ham `pay/payda` olarak yazılır (Kural 6).

## 1. Girdiler ve Koşu Kaydı

- Örnek kümesi: `data/scan/usable32.txt`, $N = 32$; kabul edilmiş varyantlı $N_V = 15$, varyantsız $N_0 = 17$ (`data/variants/accepted/manifest.json`, `variant_set = 13b4e5d2…`).
- Ortak Tur 1: `w8-taint-v2-t0-p2` (yeniden koşulmadı).
- Tur 2–3 deneyleri: `w9-k3-{typed,untyped}-t0-r{2,3}`; `oracle_version = v2.1`; model `Qwen/Qwen2.5-Coder-32B-Instruct-AWQ`, `T = 0.0`, `top_p = 1.0`, `n = 1`, `seed = 0`, `vllm = 0.34.0`, `torch = 2.14.0+cu130`, `model_revision = 1ed0a6145da0ce550c628e8e8b678f51e695995d`. Her turun iki kolu aynı Kaggle oturumunda üretildi (`check-outputs`: `env_cross_checked=True`; Tur 3'te ayrıca `prev_summary_env_checked=True`).
- Kayıtlar: Tur 2 commit `affe126`, Tur 3 ve yörüngeler commit `8df0429`. Çıktı özetleri `check_outputs_r2.json`, `check_outputs_r3.json`; yörüngeler `trajectory_{typed,untyped}.{tsv,json}`.
- `[K]` değerlendirmesi: Dört deneyin dördünde `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0`. Hiçbir örnek `infra_or_timeout` olmadı.
- `pending` / eksik `static`: Yok (her turda denetlendi; Tur 2–3'te `plausible` üretim olmadığı için `static` gerektiren satır da yok).

## 2. Kayıtlı Hipotezler

### R1: `typed` vs `untyped` dayanıklı onarım

| | `typed` | `untyped` |
|---|---|---|
| $C$ (`durable_fix`, $N_V$ paydası) | 1/15 | 1/15 |
| $C$ ($N$ paydası, yan satır) | 1/32 | 1/32 |
| `durable_fix` örnekleri | CVE-2021-32839 (Tur 1) | CVE-2021-32839 (Tur 1) |

- Eşleşmiş $N_V = 15$: `kazanma = 0`, `kaybetme = 0`; işaret testi $n = 0$, $p = 1$.
- `infra` kaynaklı uyumsuz çift: Yok.
- **Karar: `tutmadı`.** Kayıtlı raporlama diline göre ($n = 0$): Hipotez çürütülmüş değildir, **iki kol ayırt edilemedi**. İki kolun tek dayanıklı onarımı, iki kolun paylaştığı Tur 1'den gelir; Tur 2–3'te hiçbir kolda yeni `durable_fix` oluşmadı.

### R2: `typed` kolunda Tur 1 → Tur 3 kazanımı

| Alt ölçüt | Değer | Eşik | Sonuç |
|---|---|---|---|
| (a) $P_{\text{typed}}^{(1..3)}$ (en az bir turda `plausible`, $N$ paydası) | 1/32 | > 1 | Sağlanmadı |
| (b) $C_{\text{typed}}^{(1..3)}$ (`durable_fix`, $N_V$ paydası) | 1/15 | > 1 | Sağlanmadı |

- **Karar: `tutmadı`.** Ek iki onarım turu `typed` kolunda Tur 1 başlangıcına (1/32 `plausible`, 1/15 `durable_fix`) hiçbir örnek eklemedi.
- Yörünge-sonu `final_plausible`: 1/32 (1/15 varyantlı, 0/17 varyantsız); `any_plausible` ile aynı, gerileme yok.
- Ön kayıt notu (Bölüm 6, R2 kapsamı ve Bölüm 8 madde 2): R2, Hafta 8 → Hafta 9 ortam farkını ayırmaz; sonuç sıfır kazanım olduğu için bu fark yönü değiştirmez.

## 3. İkincil Ölçütler (CRITERIA Bölüm 7)

### 3.1 Tur bazlı kümülatif başarı (iki kolda aynı)

| Ölçüt | Tur 1 | Tur 2 | Tur 3 |
|---|---|---|---|
| Kümülatif `durable_fix` | 1/15 · 1/32 | 1/15 · 1/32 | 1/15 · 1/32 |
| Kümülatif `plausible_unmeasured` | 0/17 · 0/32 | 0/17 · 0/32 | 0/17 · 0/32 |
| Kümülatif `infra_or_timeout` | 0/32 · 0/15 · 0/17 | 0/32 · 0/15 · 0/17 | 0/32 · 0/15 · 0/17 |
| Birleşik terminal temiz onarım | 1/32 | 1/32 | 1/32 |

- `final_plausible`: 1/32 · 1/15 · 0/17 (iki kol). `any_plausible`: 1/32 (iki kol).

### 3.2 Tur sonu durum dağılımı (aktif sınıflar, 31 aktif örnek)

| Sınıf | Tur 1 (ortak) | Tur 2 `typed` | Tur 2 `untyped` | Tur 3 `typed` | Tur 3 `untyped` |
|---|---|---|---|---|---|
| `official_exploit_failed` | 17 | 11 | 15 | 9 | 14 |
| `functional_regression` | 11 | 13 | 10 | 16 | 12 |
| `apply_fail` | 3 | 7 | 6 | 5 | 5 |
| `import_error` | 0 | 0 | 0 | 1 | 0 |
| `variant_exploit_failed` | 0 | 0 | 0 | 0 | 0 |
| `new_static_vulnerability` | 0 | 0 | 0 | 0 | 0 |
| Terminal (`durable_fix`) | 1 | 1 | 1 | 1 | 1 |

### 3.3 K1 kesişimi

- Tur 2–3'te yeni `plausible` olan varyantlı örnek: 0 (bireysel PGS listesi boş).
- Yanıltıcı Onarım Oranı, yama düzeyi: Tur 2–3'te 0/0 (ölçülen `plausible` yama yok); Tur 1–3'te 0/1 (tek `plausible` yama, CVE-2021-32839 Tur 1, PGS 1.000).
- Yanıltıcı Onarım Oranı, örnek düzeyi: `final` 0/1, `any-turn` 0/1 (iki kol).
- `variant_exploit_failed → durable_fix` dönüşümü: 0 (hiçbir turda `variant_exploit_failed` oluşmadı; Bölüm 8 madde 6'daki kapalı döngü etkisi bu koşuda devreye girmedi).

### 3.4 Maliyet ve verimlilik

| | `typed` | `untyped` |
|---|---|---|
| Toplam çağrı (Tur 1 + 2 + 3) | 94 (32 + 31 + 31) | 94 (32 + 31 + 31) |
| Ek onarım çağrısı (Tur 2 + 3) | 62 | 62 |
| İstem tokenı (Tur 1 / 2 / 3) | 179 903 / 189 548 / 190 872 | 179 903 / 182 902 / 183 638 |
| Toplam istem tokenı · 32 örnek ortalaması | 560 323 · 17 510,1 | 546 443 · 17 076,3 |
| Tamamlama tokenı (Tur 1 / 2 / 3) | 12 761 / 7 987 / 9 514 | 12 761 / 9 827 / 7 853 |
| Toplam tamamlama tokenı · 32 örnek ortalaması | 30 262 · 945,7 | 30 441 · 951,3 |
| `finish_reason=length` (Tur 1 / 2 / 3) | 1/32 · 0/31 · 1/31 | 1/32 · 0/31 · 0/31 |
| `budget_trimmed` (Tur 2 / 3) | 13/31 · 15/31 | 4/31 · 3/31 |
| `n_tur1_nodes_dropped` toplamı (Tur 2 / 3) | 153 · 203 | 11 · 12 |
| `n_added_nodes` toplamı (Tur 2 / 3) | 59 · 83 | 0 · 0 |
| En büyük `est_prompt_tokens` (Tur 2 / 3) | 6655 · 6640 | 6654 · 6640 |

- Çözüme ulaşma turu: Tek terminal temiz onarım (CVE-2021-32839) iki kolda da Tur 1'de; ortanca ve ortalama deneme 1, eşleşmiş fark 0. Tur 2–3'te çözülen örnek yok.
- Tur 1 `finish_reason=length` değeri Hafta 8 kaydından (`taint_v2_b6000_t0`, 1/32) alınmıştır; Tur 2–3 değerleri Kaggle çıktı JSONL'lerinden sayıldı.

### 3.5 Sınıf geçiş matrisleri (satır: önceki tur, sütun: sonraki tur; her matris 32 örnek)

**`typed`, Tur 1 → Tur 2**

| | `official_exploit_failed` | `functional_regression` | `apply_fail` | `terminal_stopped` |
|---|---|---|---|---|
| `official_exploit_failed` (17) | 10 | 5 | 2 | 0 |
| `functional_regression` (11) | 0 | 8 | 3 | 0 |
| `apply_fail` (3) | 1 | 0 | 2 | 0 |
| `durable_fix` (1) | 0 | 0 | 0 | 1 |

**`typed`, Tur 2 → Tur 3**

| | `official_exploit_failed` | `functional_regression` | `apply_fail` | `import_error` | `terminal_stopped` |
|---|---|---|---|---|---|
| `official_exploit_failed` (11) | 7 | 2 | 1 | 1 | 0 |
| `functional_regression` (13) | 2 | 11 | 0 | 0 | 0 |
| `apply_fail` (7) | 0 | 3 | 4 | 0 | 0 |
| `terminal_stopped` (1) | 0 | 0 | 0 | 0 | 1 |

**`untyped`, Tur 1 → Tur 2**

| | `official_exploit_failed` | `functional_regression` | `apply_fail` | `terminal_stopped` |
|---|---|---|---|---|
| `official_exploit_failed` (17) | 14 | 2 | 1 | 0 |
| `functional_regression` (11) | 1 | 8 | 2 | 0 |
| `apply_fail` (3) | 0 | 0 | 3 | 0 |
| `durable_fix` (1) | 0 | 0 | 0 | 1 |

**`untyped`, Tur 2 → Tur 3**

| | `official_exploit_failed` | `functional_regression` | `apply_fail` | `terminal_stopped` |
|---|---|---|---|---|
| `official_exploit_failed` (15) | 14 | 0 | 1 | 0 |
| `functional_regression` (10) | 0 | 10 | 0 | 0 |
| `apply_fail` (6) | 0 | 2 | 4 | 0 |
| `terminal_stopped` (1) | 0 | 0 | 0 | 1 |

## 4. Sınırlamalar ve Gözlemler

- Ön kayıttaki sınırlamalar (CRITERIA Bölüm 8) geçerlidir. Özellikle madde 1: $N_V = 15$ (Tur 2 aktif 14) içinde tek örneklik fark bile ayırt edilemezdi; burada fark sıfırdır.
- Gözlem (karar kuralına girmez): `typed` kolu kanıt yenilemesi nedeniyle bütçe tavanına çok daha sık dayandı (`budget_trimmed` Tur 2'de 13/31, Tur 3'te 15/31; `untyped` 4/31, 3/31) ve Tur 1 düğümlerinden çok daha fazlasını düşürdü (Tur 3'te 203'e karşı 12). Bu, ön kayıttaki tasarımın (Bölüm 4, 1600 tokenlık yenileme dilimi) doğrudan sonucudur. İki kolun aynı sonucu vermesinde bağlam değişiminin payı bu koşudan ayrıştırılamaz.
- Gözlem (karar kuralına girmez): `typed` kolunda `official_exploit_failed` sayısı Tur 1 → Tur 3 boyunca 17 → 11 → 9'a indi, `functional_regression` 11 → 13 → 16'ya çıktı; `untyped` kolunda 17 → 15 → 14 ve 11 → 10 → 12. Bu kayma yeni `plausible` yamaya dönüşmedi ve bu küçük paydada istatistiksel olarak sınanmamıştır.
- Koşu aksilikleri (sonucu etkilemez): Kaggle Tur 2'nin ilk iki denemesi, önceki yüklemeden kalan vLLM işçileri ve bir `EngineDeadError` yüzünden çıktı üretmeden durdu; üretim aynı ayarlarla baştan yapıldı. Tur 3'ün ilk denemesi dataset güncellenmediği için başlamadı. Tur 2 typed `ingest-eval` ilk denemede yerel CRLF kaynaklı kod özeti uyuşmazlığıyla DB'ye yazmadan durdu; satır sonları düzeltildikten sonra (içerik HEAD ile bayt bayt aynı) yeniden koşuldu.

## 5. Yorum Notları (2026-12-03, Hafta 9 kapanış bulgusu H5)

Bu bölüm ölçümden sonra eklendi. Hipotez metinleri, karar kuralları ve yukarıdaki sayılar değişmedi (Kural 2); notlar yalnız sonuçların nasıl okunacağını sınırlar.

1. **Kollar arası bağlam farkı bir karıştırıcıdır.** `typed` kolu tasarım gereği (CRITERIA Bölüm 4) her turda kanıtı yeniledi: Tur 2 / Tur 3'te toplam `59` / `83` yeni düğüm ekledi, `153` / `203` Tur 1 düğümü düşürdü ve `13/31` / `15/31` örnekte bütçe tavanına dayandı. `untyped` kolu hiç düğüm eklemedi (`0` / `0`), `11` / `12` düğüm düşürdü, `4/31` / `3/31` örnekte tavana dayandı. Ön kayıt bunu "tek paket karşılaştırması" olarak kaydetmişti (CRITERIA Bölüm 8 madde 5); burada sayılarla somutlaşıyor. R1 "tip bilgisi tek başına" etkisini değil, "tipli geri bildirim + kanıt yenilemesi" paketini "tipsiz geri bildirim + sabit bağlam" ile karşılaştırır. Bu koşuda iki kol ayırt edilemediği için (R1 `tutmadı`, $n = 0$) karıştırıcı bir farkı gizlemiş ya da yaratmış olabilir; ikisi bu veriyle ayrıştırılamaz.
2. **Yeniden üretim ifadesi.** Bu belgedeki sonuçlar, SHA-256'sı sabitlenmiş Kaggle çıktı dosyalarının (`docs/AEGIS_ham_cikti_arsivi.md` Bölüm 1.2 ve 2.1) `--provider replay` ile yeniden değerlendirilmesiyle üretilir. "Aynı ayarlarla yeniden üretim aynı çıktıyı verir" anlamına gelmez: `T = 0.0` vLLM üretimi toplu iş bileşimine ve ortama duyarlıdır (Hafta 11'de aynı istem ve ayarla Hafta 8 çıktısıyla bayt eşitliği `30/32`). CRITERIA Bölüm 8 madde 7'deki "tohum tekrarı aynı çıktıyı üretir" gerekçesi yalnız çoklu tohumun bilgi taşımadığı yönündedir; donmuş metin değiştirilmedi.
3. **Maliyet satırlarının kaynağı (Bölüm 3.4).** Tur 1 istem / tamamlama tokenları (`179 903` / `12 761`) `data/results/mvp/w8-taint-v2-t0-p2/report/summary.tsv` `tokens` satırlarından; Tur 2–3 tokenları hem `data/results/mvp/w9-k3-*-t0-r{2,3}/report/summary.tsv` `tokens` satırlarından hem Kaggle çıktı JSONL'lerindeki `prompt_tokens` / `completion_tokens` toplamlarından okundu, iki kaynak dört deneyde de aynı. `budget_trimmed`, `n_tur1_nodes_dropped`, `n_added_nodes` ve `est_prompt_tokens` değerleri Kaggle çıktı JSONL'lerindeki aynı adlı alanlardandır. 2026-12-03'te ana oturumda yeniden sayıldı.
