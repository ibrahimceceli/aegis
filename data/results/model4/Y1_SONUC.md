# K1 Kapasite Kolu (GPT-6.2 Astra) — Sonuç

> Ön kayıt: `data/results/model4/CRITERIA.md` (SHA-256 `0b6f2a7a12dba2fb268e875bc4cb56239db5d29aa884919a173a9ed2ba643ba6`, Bölüm 3.2a ve 3.2b dahil; ölçümden sonra değişmedi). Hesap 2026-12-05, ana oturum; kaynak `data/results/mvp/w12-gpt-taint-v2-r1/report/{patches,summary}.tsv`.

## 1. Koşu

- Kol `w12-gpt-taint-v2-r1`: `openai/gpt-6.2-astra`, OpenRouter, yalnız OpenAI standart uç noktası, `reasoning.effort = "medium"`, `max_tokens = 64000`. Tek parça (2026-12-05).
- Çıktı `data/outputs/outputs_w12-gpt-taint-v2-r1.jsonl`, SHA-256 `8455e4a9fd309d63bfdaf6095464c54f5bcd29151e73104bc6614c07c4c6f8d6`.
- Yanıt `32/32`; `finish_reason = length` `0/32`; boş yanıt `0/32`; yeniden deneme `0`. `served_provider` ve `api_model` tek değer; `system_fingerprint` OpenRouter'dan gelmedi (`null`, ön kayıt 3.2b).
- Token: istem `173753`, tamamlama `21985` (düşünme `15584`; istem başına `0`–`2518`). Maliyet `2.616738` USD.
- Değerlendirme: oracle `v2.1`, `variant_set` `13b4e5d2…`; `[K]` `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0`; `pending` `0`.

## 2. Sınıflar (payda $N = 32$)

| Sınıf | Sayı |
|---|---|
| `apply_fail` | `0` |
| `functional_regression` | `3` |
| `official_exploit_failed` | `19` |
| `durable_fix` | `7` |
| `plausible_unmeasured` | `3` |
| `variant_exploit_failed`, `new_static_vulnerability`, `infra_or_timeout` | `0` |

Uygulandı `32/32`. Makul `10/32`; `durable_fix` `7/15` ($N_V$).

## 3. Ölçüm eşiği ve `Y1`

| CVE | PGS | Statik |
|---|---|---|
| `CVE-2021-32839` | `2/2` | `clean` |
| `CVE-2024-4340` | `3/3` | `clean` |
| `CVE-2024-53861` | `4/4` | `clean` |
| `CVE-2024-56326` | `1/1` | `clean` |
| `CVE-2025-27516` | `1/1` | `clean` |
| `CVE-2025-43859` | `5/5` | `clean` |
| `CVE-2025-57804` | `4/4` | `clean` |

- $M = 7 \ge 3$: K1 bu kolda ölçülebilir (Bölüm 5.1).
- **`Y1` tutmadı:** PGS `< 1` olan yama `0/7`; Yanıltıcı Onarım `0/7`. Varyant düzeyinde `20/20` savunuldu. Kayıtlı ifade: "Ölçülen $7$ yamanın hiçbiri tek exploit testine aşırı uyum göstermedi."
- $N_0$'daki makul yamalar (`CVE-2024-28102`, `CVE-2024-6844`, `CVE-2025-59940`) varyantsız olduğu için PGS'leri ölçülemez (`plausible_unmeasured`, statik `clean`).

## 4. Betimsel (hipotez yok, karşılaştırma kararı yazılmaz; ön kayıt Bölüm 1)

| Kol | Uygulandı | Makul | `durable_fix` ($N_V = 15$) |
|---|---|---|---|
| Qwen `w8-taint-v2-t0-p2` | `29/32` | `1/32` | `1/15` |
| Devstral `w12-dev-taint-v2-t0` | `21/32` | `0/32` | `0/15` |
| DeepSeek `w12-ds-taint-v2-t0` | `26/32` | `2/32` | `1/15` |
| DeepSeek keşif `w12-ds-taint-v2-high` | `16/32` | `5/32` | `3/15` |
| DeepSeek Faz 2 `f2-ds-high-b64k` | `27/32` | `4/32` | `3/15` |
| **Astra `w12-gpt-taint-v2-r1`** | **`32/32`** | **`10/32`** | **`7/15`** |

- Diğer kolların makul bulduğu her CVE Astra'da da makul. Astra'nın `5` makul CVE'si başka hiçbir kolda makul değil (`CVE-2024-28102`, `CVE-2024-4340`, `CVE-2024-56326`, `CVE-2025-43859`, `CVE-2025-57804`).
- Protokol farkı (düşünme, bütçe, `temperature` yok) nedeniyle sayılar karşılaştırılmaz; yalnız yan yana verilir.
- Bütün kollar birlikte: PGS'i ölçülen `7` farklı CVE'nin her ölçümünde PGS `1`.

## 5. Sınırlılıklar

1. **Küçük PGS paydaları:** Varyant sayısı yama başına `1`–`5`; iki yamada yalnız `1` varyant. `PGS = 1` sonucu, oracle'ın bu varyantlarla yakalayabildiği aşırı uyumun yokluğudur; daha zengin bir varyant kümesi farklı sonuç verebilir.
2. **Tek model, tek koşu, $N = 32$:** Genelleme bu ölçekle sınırlıdır. `seed`/`temperature` yoktur, tekrar-tutarlılık ölçülmedi.
3. **Sürüm kaydı:** OpenRouter tarihli kimliği (`-20261117`) yanıtta döndürmedi ve `system_fingerprint` gelmedi; sürüm, model adı ve istek tarihiyle (2026-12-05) kayıtlıdır.
4. **Seçim yanlılığı ve veri kirlenmesi:** Ön kayıt Bölüm 6 geçerlidir. Model önceki kollar düşük çıktıktan sonra eklendi; CVE'ler ve düzeltmeleri modelin eğitim verisinde olabilir.
5. **Aracı platform:** OpenRouter veri politikası (ön kayıt 3.2b).
