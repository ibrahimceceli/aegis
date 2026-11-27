# RQ2 ve RQ3 Sonucu: Bütçe Tahsisi Ablasyonu ve Keşif Ajanı Pareto Analizi (Hafta 10)

Bu belge `data/results/rq2_rq3/CRITERIA.md` ön kayıt sözleşmesine göre deterministik olarak üretilmiştir. Kayıtlı hipotez metinleri ve karar kuralları değiştirilmeden uygulanmıştır (Kural 2). Tüm oranlar ham `pay/payda` olarak yazılır (Kural 6; sıfır yüzde işareti).

## 1. Girdiler, Bütünlük ve Zorunlu Kapılar

- Örnek kümesi: `data/scan/usable32.txt`, N = 32; kabul edilmiş varyantlı N_V = 15, varyantsız N_0 = 17 (`variant_set = 13b4e5d2d569…`).
- `oracle_version = v2.1` tüm yeni ve devralınan RQ2/RQ3 kollarında zorunludur; `pending = 0`, `attempt = 1` ve `N_0 = 17` dahil her `plausible` üretimde `static_decision` (`clean` / `new_critical` / `infra_error`) kapısı geçilmiştir.
- Tarihsel referans (`baseline-direct-v2-t0`, `oracle_version = v2`, mükemmel lokalizasyon): `usable32` içinde `3/32` `plausible`, `2/15` `durable_fix` (CVE-2024-53861, CVE-2025-27516), `1/17` `plausible` (`static` ölçülmemiş: CVE-2024-6844). `v2` hipotez testlerine girmez ve yeniden koşulmaz.

## 2. Çevrimdışı Açgözlü–IP Eniyilik Boşluğu (`evidence_ip`, Hafta 7)

- Küçük örnek kümesi (`N_small = 14`): `B = 6000` bütçesinde `taint` `status=optimal` `14/14`, `loc` `status=optimal` `14/14`; tüm `{2000, 4000, 6000}` bütçelerinde toplam `84/84` optimal.
- Tam optimum (`final_at_opt`, `B = 6000`): `taint` `6/14`, `loc` `6/14` (`trivial` `2/14`).
- Göreli eniyilik boşluğu `<= 0.01` (`B = 6000`): `taint` `14/14`, `loc` `14/14`; `<= 0.05`: `14/14`.
- `algo=final` en büyük göreli boşluk (tüm bütçeler): `0.008966` (`B = 6000` `taint` ortanca `0.000274`, en büyük `0.003228`; `loc` ortanca `0.000625`, en büyük `0.002948`).

## 3. Kayıtlı Hipotezler (CRITERIA Bölüm 5)

| Hipotez | Kol A | Kol B | Rol | `C_A` (`N_V`) | `C_B` (`N_V`) | `C_A` (`N`) | `C_B` (`N`) | `kazanma` | `kaybetme` | `p` | Karar | Not |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `A1_loc` | `w8-loc-v2-t0-p2` | `w10-loc-naive-t0` | primary | 0/15 | 0/15 | 0/32 | 0/32 | 0 | 0 | 1 | **tutmadı** | iki kol ayırt edilemedi; infra uyumsuz: yok |
| `A2_taint` | `w8-taint-v2-t0-p2` | `w8-taint-topk-t0-p2` | primary | 1/15 | 0/15 | 1/32 | 0/32 | 1 | 0 | 1 | **tuttu** | kazanma=1, kaybetme=0; Hafta 8 devraliminin formel on kayitli sinamasi; infra uyumsuz: CVE-2021-32839 |
| `A2_taint_naive` | `w8-taint-v2-t0-p2` | `w10-taint-naive-t0` | secondary | 1/15 | 0/15 | 1/32 | 0/32 | 1 | 0 | 1 | **tuttu** | kazanma=1, kaybetme=0; infra uyumsuz: yok |
| `A3_pareto` | `w8-taint-v2-t0-p2` | `w10-agent-a1-t0` | primary | 1/15 | 0/15 | 1/32 | 0/32 | 1 | 0 | 1 | **tutmadı** | birincil karar; Pareto degis-tokusu (karsilikli baskinlik yok); Durum 4 (pareto_tradeoff); infra uyumsuz: yok |
| `A3_pareto_k3` | `w9-k3-typed` | `w10-agent-a1-t0` | secondary | 1/15 | 0/15 | 1/32 | 0/32 | 1 | 0 | 1 | **tutmadı** | Pareto degis-tokusu (karsilikli baskinlik yok); Durum 4 (pareto_tradeoff); infra uyumsuz: yok |
| `A3_pareto_p2` | `w8-taint-v2-t0-p2` | `w10-agent-a1-t0-p2` | secondary | 1/15 | 0/15 | 1/32 | 0/32 | 1 | 0 | 1 | **tuttu** | post-hoc ayrıştırıcı toleransı (ikincil karar; birincil karar: A3_pareto); X tum eksenlerde en az A1 kadar iyi ve en az birinde kesin ustun; Durum 1 (X_pareto_dominant); infra uyumsuz: yok |
| `A3_pareto_k3_p2` | `w9-k3-typed` | `w10-agent-a1-t0-p2` | secondary | 1/15 | 0/15 | 1/32 | 0/32 | 1 | 0 | 1 | **tutmadı** | post-hoc ayrıştırıcı toleransı (ikincil karar; birincil karar: A3_pareto); Pareto degis-tokusu (karsilikli baskinlik yok); Durum 4 (pareto_tradeoff); infra uyumsuz: yok |

- Birincil `A3_pareto` kararı ana `w10-agent-a1-t0` koşusuna aittir; `A3_pareto_p2` ve `A3_pareto_k3_p2` ise `w10-agent-a1-t0-p2` (post-hoc ayrıştırıcı toleransı) için ayrı ikincil değerlendirmelerdir ve ana A1 satırıyla toplanmaz.

## 4. Birleşik Pareto ve Maliyet Tablosu (CRITERIA Bölüm 6.1)

### 4.1 Tüm `N = 32` Örnek Üzerinden

| Kol | Sürüm | Çağrı (`n_calls`) | `durable_fix` (`N_V`) | `durable_fix` (`N`) | `plausible` (`N`) | İstem Tokenı (Toplam · Ort · Ortanca) | Tamamlama Tokenı (Toplam · Ort · Ortanca) | Toplam Token (Toplam · Ort · Ortanca) | `finish_reason=length` (Çağrı · Örnek) | `batch_wall_s` | Boş Bağlam |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `w8-taint-v2-t0-p2` | `v2.1` | 32 | 1/15 | 1/32 | 1/32 | 179 903 · 5622.0 · 5729.0 | 12 761 · 398.8 · 197.5 | 192 664 · 6020.8 · 6117.5 | 1/32 · 1/32 | 1693.13 | 0/32 |
| `w8-taint-topk-t0-p2` | `v2.1` | 32 | 0/15 | 0/32 | 0/32 | 176 692 · 5521.6 · 5686.5 | 12 130 · 379.1 · 229.0 | 188 822 · 5900.7 · 6050.0 | 1/32 · 1/32 | 1610.99 | 0/32 |
| `w8-loc-v2-t0-p2` | `v2.1` | 32 | 0/15 | 0/32 | 0/32 | 179 158 · 5598.7 · 5687.0 | 9 358 · 292.4 · 225.5 | 188 516 · 5891.1 · 6027.5 | 0/32 · 0/32 | 1402.22 | 0/32 |
| `w10-loc-naive-t0` | `v2.1` | 32 | 0/15 | 0/32 | 0/32 | 167 988 · 5249.6 · 5638.5 | 8 736 · 273.0 · 223.5 | 176 724 · 5522.6 · 5828.5 | 0/32 · 0/32 | 1400.62 | 1/32 |
| `w10-taint-naive-t0` | `v2.1` | 32 | 0/15 | 0/32 | 0/32 | 88 832 · 2776.0 · 232.0 | 10 903 · 340.7 · 157.0 | 99 735 · 3116.7 · 1737.0 | 2/32 · 2/32 | 1026.21 | 17/32 |
| `w9-k3-typed` | `v2.1` | 94 | 1/15 | 1/32 | 1/32 | 560 323 · 17510.1 · 18626.0 | 30 262 · 945.7 · 698.5 | 590 585 · 18455.8 · 19369.0 | 2/94 · 2/32 | 5044.85 | 0/32 |
| `w10-agent-a1-t0` | `v2.1` | 256 | 0/15 | 0/32 | 0/32 | 163 153 · 5098.5 · 5072.0 | 7 837 · 244.9 · 238.0 | 170 990 · 5343.4 · 5300.5 | 0/256 · 0/32 | 1470.46 | 0/32 |
| `w10-agent-a1-t0-p2` | `v2.1` | 195 | 0/15 | 0/32 | 0/32 | 212 388 · 6637.1 · 5404.0 | 8 149 · 254.7 · 239.5 | 220 537 · 6891.8 · 5697.0 | 0/195 · 0/32 | 1434.34 | 0/32 |
| `baseline-direct-v2-t0` (tarihsel referans, mükemmel lokalizasyon) | `v2` | 32 | 2/15 | 2/32 | 3/32 | 112 990 · 3530.9 · 3837.0 | 7 562 · 236.3 · 160.5 | 120 552 · 3767.2 · 4421.0 | - | - | - |

### 4.2 Onarılan (`durable_fix`) Örnek Alt Kümesi

| Kol | Onarılan Örnek | Çağrı | İstem Tokenı (Toplam · Ort · Ortanca) | Tamamlama Tokenı (Toplam · Ort · Ortanca) | Toplam Token (Toplam · Ort · Ortanca) |
|---|---|---|---|---|---|
| `w8-taint-v2-t0-p2` | 1/32 | 1 | 5 640 · 5640.0 · 5640.0 | 748 · 748.0 · 748.0 | 6 388 · 6388.0 · 6388.0 |
| `w8-taint-topk-t0-p2` | 0/32 | 0 | 0 · - · - | 0 · - · - | 0 · - · - |
| `w8-loc-v2-t0-p2` | 0/32 | 0 | 0 · - · - | 0 · - · - | 0 · - · - |
| `w10-loc-naive-t0` | 0/32 | 0 | 0 · - · - | 0 · - · - | 0 · - · - |
| `w10-taint-naive-t0` | 0/32 | 0 | 0 · - · - | 0 · - · - | 0 · - · - |
| `w9-k3-typed` | 1/32 | 1 | 5 640 · 5640.0 · 5640.0 | 748 · 748.0 · 748.0 | 6 388 · 6388.0 · 6388.0 |
| `w10-agent-a1-t0` | 0/32 | 0 | 0 · - · - | 0 · - · - | 0 · - · - |
| `w10-agent-a1-t0-p2` | 0/32 | 0 | 0 · - · - | 0 · - · - | 0 · - · - |
| `baseline-direct-v2-t0` (tarihsel referans, `v2`) | 2/32 | 2 | 3 919 · 1959.5 · 1959.5 | 216 · 108.0 · 108.0 | 4 135 · 2067.5 · 2067.5 |

### 4.3 `A1` Salt-Okunur Keşif Ajanı Metrikleri (`w10-agent-a1-t0`)

- Toplam ajan adımı (`n_calls`): `256` (örnek başına en küçük `8`, ortanca `8.0`, en büyük `8`).
- Araç çağrıları toplamı: `0` (`list_files = 0`, `search_code = 0`, `read_file = 0`).
- Bağlam sıkıştırma (`context_compacted`): `0`; geçersiz araç çağrısı (`n_invalid_tool_calls`): `224`; yasaklı yol girişimi (`n_forbidden_path_attempts`): `0`.

## 5. K1 / PGS ve Yanıltıcı Onarım Oranı (CRITERIA Bölüm 6.2)

| Kol | `plausible` (`N`) | `plausible` (`applied`) | `durable_fix` (`N_V`) | `durable_fix` (`N`) | `plausible_unmeasured` (`N_0` · `N`) | Yanıltıcı Onarım (Yama) | Yanıltıcı Onarım (Örnek) | Savunulan Varyant | Bireysel PGS |
|---|---|---|---|---|---|---|---|---|---|
| `w8-taint-v2-t0-p2` | 1/32 | 1/29 | 1/15 | 1/32 | 0/17 · 0/32 | 0/1 | 0/1 | 2/2 | CVE-2021-32839: 2/2 (1.000, clean) |
| `w8-taint-topk-t0-p2` | 0/32 | 0/27 | 0/15 | 0/32 | 0/17 · 0/32 | 0/0 | 0/0 | 0/0 | yok |
| `w8-loc-v2-t0-p2` | 0/32 | 0/28 | 0/15 | 0/32 | 0/17 · 0/32 | 0/0 | 0/0 | 0/0 | yok |
| `w10-loc-naive-t0` | 0/32 | 0/28 | 0/15 | 0/32 | 0/17 · 0/32 | 0/0 | 0/0 | 0/0 | yok |
| `w10-taint-naive-t0` | 0/32 | 0/11 | 0/15 | 0/32 | 0/17 · 0/32 | 0/0 | 0/0 | 0/0 | yok |
| `w9-k3-typed` | 1/32 | 1/27 | 1/15 | 1/32 | 0/17 · 0/32 | 0/1 | 0/1 | 2/2 | CVE-2021-32839: 2/2 (1.000, clean) |
| `w10-agent-a1-t0` | 0/32 | 0/0 | 0/15 | 0/32 | 0/17 · 0/32 | 0/0 | 0/0 | 0/0 | yok |
| `w10-agent-a1-t0-p2` | 0/32 | 0/17 | 0/15 | 0/32 | 0/17 · 0/32 | 0/0 | 0/0 | 0/0 | yok |

## 6. `VerdictClass`, Boş Bağlam ve Ayrıştırıcı Tolerans Sayıları (CRITERIA Bölüm 6.3)

- Tüm `10` `VerdictClass` dağılımı, `infra_or_timeout.timeout` / `.infra` alt kırılımı, boş bağlam (`n_empty`, `empty=none_fit`, `empty=no_seed`) ve `tolerance.tsv` sayıları `verdicts.tsv` içinde raporlanmıştır.

## 7. Bilinen Sınırlamalar (CRITERIA Bölüm 7)

1. `A1` salt-okunur keşif ajanı Kural 1 ve Kural 3 gereği canlı test veya kabuk çalıştırmaz; yalnızca `is_test == "0"` kaynak ağaç üzerinde keşif yapar.
2. `N_V = 15` ve `N = 32` örneklem boyutu küçüktür; tüm oranlar ham `pay/payda` ve eşleşmiş kesin işaret testi `p` değeriyle raporlanır.
3. Devralınan Hafta 8 `-p2` / Hafta 9 çıktıları ile Hafta 10 yeni Kaggle oturumları arasında oturum/parti bileşimi farkı bulunabilir.
4. `baseline-direct-v2-t0` mükemmel lokalizasyon ve Ekim `v2` (`CVE-2025-58438` hariç tutmasız, `CVE-2024-6844` `static` ölçülmemiş) altında üretilmiş tarihsel bir referanstır; `v2.1` hipotez testlerine girmez.
5. Plan Bölüm 9'dan sapılarak ölçülebilir `32` örneğin tamamı (`usable32.txt`) ve tek deterministik tohum (`T = 0.0, seed = 0`) kullanılmıştır.

## 8. Post-Hoc Ayrıştırıcı Toleransı (`w10-agent-a1-t0-p2`)

- Bu bölüm, 2026-11-27 ön kaydındaki **post-hoc ayrıştırıcı toleransı** kuralı (`p2-bare-json`) ile ayrı Kaggle oturumunda yeniden üretilen ikincil `w10-agent-a1-t0-p2` kolunu raporlar. Ana `w10-agent-a1-t0` satırı birincildir; `w10-agent-a1-t0-p2` ikincil satır olarak ayrı tutulur ve iki kolun sayıları hiçbir tabloda toplanmaz.

| Kol | Rol | Uygulanan (`N`) | `plausible` (`N`) | `durable_fix` (`N_V`) | `durable_fix` (`N`) | Çağrı (`n_calls`) | Toplam Token | Araç Çağrısı | Çıplak JSON Çağrısı | Geçersiz Çağrı |
|---|---|---|---|---|---|---|---|---|---|---|
| `w10-agent-a1-t0` | birincil | 0/32 | 0/32 | 0/15 | 0/32 | 256 | 170 990 | 0 | 0/0 | 224 |
| `w10-agent-a1-t0-p2` | ikincil (post-hoc ayrıştırıcı toleransı) | 17/32 | 0/32 | 0/15 | 0/32 | 195 | 220 537 | 163 | 163/163 | 0 |

- `w10-agent-a1-t0-p2` araç dökümü: toplam adım `195` (en küçük `3`, ortanca `6.0`, en büyük `8`), `list_files = 3`, `search_code = 111`, `read_file = 49`, çıplak JSON çağrısı `163/163`, bağlam sıkıştırma `0`, yasaklı yol girişimi `3`.
- Birincil `A3_pareto` kararı (`w8-taint-v2-t0-p2` vs `w10-agent-a1-t0`): **tutmadı** (Durum 4 `pareto_tradeoff`; `C = 1/15` vs `0/15`, `T = 192 664` vs `170 990`, `M = 32` vs `256`).
- İkincil `A3_pareto_p2` kararı (`w8-taint-v2-t0-p2` vs `w10-agent-a1-t0-p2`, post-hoc ayrıştırıcı toleransı): **tuttu** (Durum 1 `X_pareto_dominant`; `C = 1/15` vs `0/15`, `T = 192 664` vs `220 537`, `M = 32` vs `195`).
- İkincil `A3_pareto_k3_p2` kararı (`w9-k3-typed` vs `w10-agent-a1-t0-p2`, post-hoc ayrıştırıcı toleransı): **tutmadı** (Durum 4 `pareto_tradeoff`; `C = 1/15` vs `0/15`, `T = 590 585` vs `220 537`, `M = 94` vs `195`).
