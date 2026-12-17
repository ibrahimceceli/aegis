# Faz 2 Taban Koşusu — Sonuç

> Ön kayıt: `data/results/faz2/CRITERIA_taban.md` (SHA-256 `510e0860c060256396e5defb16e0df007eab53b6175c418a36e273923a981b78`, ölçümden sonra değişmedi). Hesap 2026-12-05, ana oturum; kaynak `data/results/mvp/{f2-ds-high-b64k,w12-ds-taint-v2-t0,w12-ds-taint-v2-high}/report/patches.tsv`.

## 1. Koşu

- Kol `f2-ds-high-b64k`: DeepSeek V4.1 Flash 1017, OpenRouter, yalnız DeepSeek sağlayıcısı, `reasoning.effort = "high"`, `max_tokens = 64000`. İki parça (2026-12-04), `served_provider`, `api_model`, `system_fingerprint` (`bc19ba97…`) tek değer.
- Çıktı `data/outputs/outputs_f2-ds-high-b64k.jsonl`, SHA-256 `8259dd3de7d3cdb36a42945e28be9316714262143951ca2d2f394b8198dc2370`.
- Yanıt `32/32`; `finish_reason = length` `0/32`; boş yanıt `0/32`. Düşünme token'ı en çok `60386`, toplam `479613`. Maliyet `0.292693` USD.
- Değerlendirme: oracle `v2.1`, `variant_set` `13b4e5d2…`; `[K]` `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0`; `pending` `0`.

## 2. Sınıflar (payda $N = 32$)

| Sınıf | Sayı |
|---|---|
| `apply_fail` | `5` |
| `functional_regression` | `2` |
| `official_exploit_failed` | `21` |
| `durable_fix` | `3` |
| `plausible_unmeasured` | `1` |
| `variant_exploit_failed`, `new_static_vulnerability`, `infra_or_timeout` | `0` |

Uygulandı `27/32`. Makul `4/32`: `CVE-2021-32839` PGS `2/2`, `CVE-2024-53861` PGS `4/4`, `CVE-2025-27516` PGS `1/1` (üçü statik `clean`, `durable_fix`); `CVE-2024-6844` ($N_0$, `plausible_unmeasured`, statik `clean`). `durable_fix` `3/15` ($N_V$).

## 3. Kayıtlı hipotezler (karşılaştırma `w12-ds-taint-v2-t0`, eşleşmiş kesin işaret testi; $p$ karara girmez)

| Hipotez | Payda | Kazanma | Kaybetme | $p$ (iki yönlü) | Karar |
|---|---|---|---|---|---|
| `F1` (birincil) makul | $N = 32$ | `2` (`CVE-2021-32839`, `CVE-2025-27516`) | `0` | `0.5` | `tuttu` |
| `F2` (ikincil) `durable_fix` | $N_V = 15$ | `2` (`CVE-2021-32839`, `CVE-2025-27516`) | `0` | `0.5` | `tuttu` |

Yorum sınırı (ön kayıt Bölüm 4 ve 6): Fark yalnız düşünmeye atfedilmez; bütçe (`1536` / `64000`) ve `temperature` (`0.0` / gönderilmiyor) de farklıdır. Hipotez keşiften türetildi ve aynı `32` CVE üzerinde sınandı; sonuç "keşfin aynı örneklerde yeniden üretilebildiği" diye raporlanır. Uyumsuz çift sayısı `2`; $p = 0.5$ olduğundan istatistiksel kanıt zayıftır.

## 4. Kapı `G`

Makul `4/32`, eşik `10/32`. **Kapı geçilmedi.** Ön kayıt Bölüm 5 gereği Faz 2 burada durur. RQ4 ve RQ2/RQ3'ün düşünen modelde tekrarı tezde gelecek çalışma olarak yazılır. Taban koşusu farklı ayarlarla tekrarlanmaz.

## 5. Betimsel (hipotez yok)

### 5.1 Faz 1 keşif kolu (`16000`) ile

| Kol | `length` | Uygulandı | Makul | `durable_fix` |
|---|---|---|---|---|
| `w12-ds-taint-v2-high` (`16000`) | `16/32` | `16/32` | `5/32` | `3/15` |
| `f2-ds-high-b64k` (`64000`) | `0/32` | `27/32` | `4/32` | `3/15` |

- Eşleşmiş makul: Kazanma `0`, kaybetme `1` (`CVE-2025-59940`); `durable_fix` `0`–`0`.
- Keşifte bütçe tükenip boş kalan `16` CVE bu kolda yanıt aldı, ama hiçbiri makul olmadı: `official_exploit_failed` `9`, `apply_fail` `5`, `functional_regression` `2`.
- Keşifte yanıtla biten `16` CVE: `durable_fix` `3`, `plausible_unmeasured` `1`, `official_exploit_failed` `12`.
- Yani bütçeyi artırmak kesilmeyi kaldırdı, makul sayısını artırmadı. Keşifte makul olan yamalar zaten bütçe içinde biten istemlerdeydi.

### 5.2 K1

Ölçülen makul yama $M = 3$, PGS `< 1` olan `0`; Yanıltıcı Onarım `0/3`. PGS paydaları küçük (`2`, `4`, `1` varyant). Astra `Y1` kararına eklenmez.

## 6. Sınırlılıklar

Ön kayıt Bölüm 6 geçerlidir (keşiften türetilmiş hipotez ve aynı örnekler, karıştırıcılar, belirlenimcilik yok, tek koşu, sağlayıcı ve veri politikası, küçük örneklem).

DB kaydı: `data/aegis.db` `generations` tablosunda `f2-ds-high-b64k` satırları `temperature = 0.0`, `seed = 0` gösterir; bu değerler API'ye gönderilmedi. Ham çıktıda `temperature`, `top_p` ve `seed` `null`'dır (`32/32` kayıt); offline replay, kayıtta `null` olan alanı istem dosyasının varsayılanıyla doldurur. Örnekleme ayarları için kaynak ham JSONL'dir (`data/outputs/`), DB değil. Sayılar ve kararlar etkilenmez (not 2026-12-17, denetim bulgusu H12B-1).
