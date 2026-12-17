# RQ4 Astra Kolu — Sonuç (`R1`, `R2`)

> Ön kayıt: `data/results/rq4_astra/CRITERIA.md` (SHA-256 `5bc42cf813c9e14073063b3ac5ff9f22156829c33fcb1210f74f0bc53779bbd0`; ölçümden sonra değişmedi). Hesap 2026-12-05, ana oturum; kaynak `data/results/rq4_astra/trajectory_{typed,untyped}.tsv` ve `data/results/mvp/w12-k3-*-gpt-r{2,3}/report/patches.tsv`. Takvim kuralı (ön kayıt Bölüm 6): Tur 3 2026-12-14'ten önce bitti, kararlar yazılır.

## 1. Koşu

- Ortak Tur 1 `w12-gpt-taint-v2-r1`; kollar `w12-k3-{typed,untyped}-gpt-r{2,3}`; OpenRouter `openai/gpt-6.2-astra`, yalnız `openai` sağlayıcısı, `reasoning.effort = "medium"`, `max_tokens = 64000`.
- Tur 2: Kol başına `22` istek; typed `2.220608`, untyped `2.038398` USD. Tur 3: Kol başına `19` istek; typed `1.889736`, untyped `1.824766` USD. Toplam `7.973508` USD. `finish_reason = length` `0`, boş yanıt `0`. Tur 3 üretimi OpenRouter kredi rezervasyonu (`402`) nedeniyle parçalı gönderildi; devamda yalnız eksik istemler gitti.
- Sıkı K3 replay için Astra API kayıtlarına dar istisna (STATUS.md Kararlar 2026-12-05; `aegis/generator.py`).
- `[K]`: Dört deneyin hepsi `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0`; `pending` `0`; oracle `v2.1`, `variant_set` `13b4e5d2…`.

## 2. Tur bazlı sınıflar

| Tur | Kol | Aktif | `durable_fix` | `plausible_unmeasured` | `official_exploit_failed` | `functional_regression` | `apply_fail` |
|---|---|---|---|---|---|---|---|
| 1 (ortak) | — | `32` | `7` | `3` | `19` | `3` | `0` |
| 2 | typed | `22` | `2` | `1` | `17` | `1` | `1` |
| 2 | untyped | `22` | `2` | `1` | `18` | `1` | `0` |
| 3 | typed | `19` | `0` | `1` | `16` | `2` | `0` |
| 3 | untyped | `19` | `0` | `1` | `17` | `1` | `0` |

- Tur 2'de iki kol aynı üç örneği onardı: `CVE-2023-30608` (`durable_fix`, PGS `3/3`), `CVE-2024-56201` (`durable_fix`, PGS `2/2`), `CVE-2023-6681` (`plausible_unmeasured`).
- Tur 3'te typed `CVE-2024-49768`, untyped `CVE-2024-53981` onardı (ikisi de $N_0$, `plausible_unmeasured`).
- Onarılan bütün yamalarda statik `clean`.

## 3. Yörünge sonu (payda $N = 32$)

| | typed | untyped |
|---|---|---|
| `durable_fix` (`/15`) | `9/15` | `9/15` |
| `plausible_unmeasured` (`/17`) | `5/17` | `5/17` |
| Terminal temiz onarım (`/32`) | `14/32` | `14/32` |
| `official_exploit_failed` | `16` | `17` |
| `functional_regression` | `2` | `1` |

## 4. Hipotezler

### `R1` — **tutmadı** ("iki kol ayırt edilemedi")
- $C_{\text{typed}} = 9$, $C_{\text{untyped}} = 9$ ($N_V = 15$; $N = 32$ yan satırda aynı pay `9/32`).
- Eşleşmiş: `kazanma = 0`, `kaybetme = 0`, $n = 0$, $p = 1$. İki kol aynı `9` örnekte `durable_fix`.
- Ön kayıt gereği karar `tutmadı`; dil "hipotez çürütüldü" değil, "iki kol ayırt edilemedi".

### `R2` — **tuttu**
- (a) $P_{\text{typed}}^{(1..3)} = 14 > 10$ (`14/32`; Tur 1 başlangıcı `10/32`).
- (b) $C_{\text{typed}}^{(1..3)} = 9 > 7$ (`9/15`; Tur 1 başlangıcı `7/15`).
- Kapsam (ön kayıt Bölüm 4): `R2` kazanımın tipli geri bildirimden mi, ek deneme hakkından mı geldiğini ayırmaz. untyped kolu da aynı kazanımı (`9/15`, `14/32`) elde ettiği için kazanım bu koşuda tipli geri bildirime atfedilemez.
- `final_plausible` ile `any_plausible` bu koşuda aynı (`14/32`): Hiçbir örnek makul olduktan sonra geri düşmedi (erken durma kuralı).

## 5. K1 kesişimi

- Tur 2–3'te yeni makul olan varyantlı yamalar: Her kolda `2` (`CVE-2023-30608` PGS `3/3`, `CVE-2024-56201` PGS `2/2`); Tur 3'te `0`.
- Yanıltıcı Onarım (yama düzeyi, Tur 2–3): typed `0/2`, untyped `0/2`. Yörünge sonu (`final_plausible`, $N_V$): typed `0/9`, untyped `0/9`.
- `variant_exploit_failed → durable_fix` dönüşümü: `0` (Tur 1–3 boyunca `variant_exploit_failed` hiç oluşmadı; kapalı döngü sinyali bu koşuda devreye girmedi).

## 6. Sınırlılıklar (ön kayıt Bölüm 7'ye ek gözlem)

1. Örnekleme gürültüsü: `temperature` ve `seed` gönderilmedi; tekrar koşusu yok. Eşit sonuç, kolların özdeş davrandığını kanıtlamaz; bu ölçekte farkın görünmediğini gösterir.
2. Küçük aktif payda: $N_V$ içinde Tur 2'de aktif `8` örnek; uyumsuz çift `0`.
3. Sınıf dağılımı: Aktif örneklerin çoğu `official_exploit_failed` (Tur 2'de `19/22`); sonuç ağırlıkla tek politika satırını ölçer. `variant_exploit_failed` hiç oluşmadığından kapalı döngü (Plan 6.6) bu koşuda sınanmadı.
4. Tur 3 üretimi parçalı gönderildi (kredi). İstemler ve ayarlar değişmedi; yalnız gönderim zamanı farklı.
5. DB kaydı: `data/aegis.db` `generations` tablosunda Astra satırları `temperature = 0.0`, `seed = 0` gösterir; bu değerler API'ye gönderilmedi. Ham çıktılarda `temperature`, `top_p` ve `seed` `null`'dır (Tur 2–3 dört dosya `82/82` kayıt, Tur 1 `32/32`); offline replay, kayıtta `null` olan alanı istem dosyasının varsayılanıyla doldurur. Örnekleme ayarları için kaynak ham JSONL'dir (`data/outputs/`), DB değil. Sayılar ve kararlar etkilenmez (not 2026-12-17, denetim bulgusu H12B-1).
