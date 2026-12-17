# RQ3 Astra Kolları — Sonuç

> Ön kayıt: `data/results/rq23_astra/CRITERIA.md` (SHA-256 `583c5924c8fe1e5853d3ec2710a2467a68e509c9b572287b2ce6c457d18b6859`; ölçümden sonra değişmedi). Hesap ana oturumda, `report/patches.tsv` üzerinden (`vuln_id`, `verdict_class`, `original_decision`, `static_decision`, PGS sütunları). Bu belge kollar bittikçe güncellenir; `A1_loc` 2026-12-09'da (Bölüm 2), ikincil `A2_taint_naive` 2026-12-13'te (Bölüm 3) eklendi.

## 1. `A2_taint` (2026-12-09) — **tutmadı**

### Koşu
- Yeni kol `w12-gpt-taint-topk-r1` (istem `aegis_evidence_v1_taint_topk_b6000.jsonl`, `f8878893…`); karşı kol devralınan `w12-gpt-taint-v2-r1` (Astra Tur 1).
- Probe `data/results/rq23_astra/probe_w12-gpt-taint-topk-r1.json` (`OpenAI`, `0.000384` USD). Üretim `32/32`, `finish_reason = length` `0`, boş `0`; maliyet `2.471308` USD. İlk gönderim `6/32`'de API anahtarının harcama sınırına takıldı (`402`, "can only afford 61128" token); İbrahim sınırı yükseltti, devam yalnız eksikleri gönderdi. Çıktı SHA-256 `1b2c0314248ac11348dc4ac19e522a9716be00783a23719121bc477ee5140e38`.
- Replay `32/32` `patch_ready`; stage `jobs=32` (`ac715499…`). `[K]` (ana oturum, `6380df8` arşivi) `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0`. `ingest-eval` `orig=+32 var=+21 static=+11`; `report` `gens=32 plausible=11 durable=8 pending=0`; oracle `v2.1`, `variant_set` `13b4e5d2…`.

### Sınıflar (payda $N = 32$)

| Sınıf | `taint_v2` (Tur 1) | `taint_topk` |
|---|---|---|
| `durable_fix` (`/15`) | `7` | `8` |
| `plausible_unmeasured` (`/17`) | `3` | `3` |
| `official_exploit_failed` | `19` | `20` |
| `functional_regression` | `3` | `1` |
| `apply_fail` | `0` | `0` |
| Makul (`/32`) | `10` | `11` |

### Karar
- $C_{\text{taint\_v2}} = 7/15$, $C_{\text{taint\_topk}} = 8/15$ (yan satır `7/32`, `8/32`).
- Eşleşmiş $N_V = 15$: `kazanma = 1` (`CVE-2025-57804`), `kaybetme = 2` (`CVE-2023-30608`, `CVE-2024-56201`); $n = 3$, $p = 1$. `infra` kaynaklı uyumsuz çift yok.
- `kazanma ≤ kaybetme` → **`A2_taint` tutmadı**. Yön `taint_topk` lehine (`1` örnek), $p = 1$; istatistiksel olarak ayırt edilemez.
- K1: `taint_topk` kolunda ölçülen makul yama `8`, hepsinde PGS `1` (`2/2`, `3/3`, `3/3`, `4/4`, `2/2`, `1/1`, `1/1`, `5/5`); Yanıltıcı Onarım `0/8`. Bütün makul yamalarda statik `clean`.
- Not: `kaybetme` tarafındaki iki CVE (`CVE-2023-30608`, `CVE-2024-56201`), RQ4 Astra Tur 2'de iki kolda da onarılan örneklerdir; `taint_v2` Tur 1'de bunları kaçırmış, `taint_topk` tek turda bulmuştur.

## 2. `A1_loc` (2026-12-09) — **tuttu**

### Koşu
- İki kol da yeni: `w12-gpt-loc-v2-r1` (istem `aegis_evidence_v1_loc_v2_b6000.jsonl`, `3c097ee5…`) ve `w12-gpt-loc-naive-r1` (`aegis_evidence_v1_loc_naive_b6000.jsonl`, `2eab9765…`). Probe iki kolda da `OpenAI`, `0.000384` USD.
- `loc_v2` üretimi `32/32`, `2.194322` USD; `16/32`'de hesap bakiyesi rezervasyon eşiğinin altına indi (`402`, önce "in-flight" duruşları), İbrahim kredi yükledi, devam yalnız eksikleri gönderdi. `loc_naive` üretimi `32/32`, `1.924738` USD. İki kolda `finish_reason = length` `0`; boş yanıt `loc_v2` `0`, `loc_naive` `1` (`CVE-2023-30608`, `finish_reason = stop`). Çıktı SHA-256: `loc_v2` `bcb6168b9b7a1bb424b61693d9e63bf55e5cb61b96fef328071d657d9f331352`, `loc_naive` `6e935dc8bd2384378da5c482ae77e6ebed786f6bbc0af615b7990fe176c1d10a`.
- Replay: `loc_v2` `32/32` `patch_ready`; `loc_naive` `30/32` (`edit_fail = 2`: `CVE-2019-10800`, `CVE-2023-30608`). Stage `loc_v2` `jobs=32` (`095d96c9…`), `loc_naive` `jobs=30` (`069cfb99…`). `[K]` (ana oturum, `6380df8` arşivi; `1f71645` yalnız sonuç dosyalarını ekledi) iki kolda `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0`. `report` `loc_v2` `plausible=11 durable=8`, `loc_naive` `plausible=10 durable=6`; `pending=0`, oracle `v2.1`, `variant_set` `13b4e5d2…`.

### Sınıflar (payda $N = 32$)

| Sınıf | `loc_v2` | `loc_naive` |
|---|---|---|
| `durable_fix` (`/15`) | `8` | `6` |
| `plausible_unmeasured` (`/17`) | `3` | `4` |
| `official_exploit_failed` | `18` | `18` |
| `functional_regression` | `3` | `2` |
| `apply_fail` | `0` | `2` |
| Makul (`/32`) | `11` | `10` |

### Karar
- $C_{\text{loc\_v2}} = 8/15$, $C_{\text{loc\_naive}} = 6/15$ (yan satır `8/32`, `6/32`).
- Eşleşmiş $N_V = 15$: `kazanma = 2` (`CVE-2023-30608`, `CVE-2024-4340`), `kaybetme = 0`; $n = 2$, $p = 0.5$. `infra` kaynaklı uyumsuz çift yok.
- `kazanma > kaybetme` → **`A1_loc` tuttu** (ön kayıt kuralı). İşaret testi $p = 0.5$; fark `2` örnekten ibarettir ve istatistiksel olarak anlamlı değildir.
- Kazanmalardan biri (`CVE-2023-30608`) `loc_naive` kolunda boş yanıt nedeniyle `apply_fail`'dir; ön kayda göre `apply_fail` paydada kalır ve kolun ölçülen sonucudur. Öteki (`CVE-2024-4340`) `loc_naive`'de `official_exploit_failed`'dir.
- K1: `loc_v2` ölçülen makul yama `8`, `loc_naive` `6`; hepsinde PGS `1`, statik `clean`. Yanıltıcı Onarım `loc_v2` `0/8`, `loc_naive` `0/6`.

## 3. `A2_taint_naive` (ikincil, 2026-12-13) — **tuttu (ikincil)**

> İkincil alt satır; ana `A2_taint` kararını değiştirmez (ön kayıt Bölüm `A2_taint`).

### Koşu
- Yeni kol `w12-gpt-taint-naive-r1` (istem `aegis_evidence_v1_taint_naive_b6000.jsonl`, `fda59f7a…`; `17/32` istemde bağlam boş, dondurulmuş istem dosyasının özelliği); karşı kol devralınan `w12-gpt-taint-v2-r1`.
- İlk probe API anahtarının harcama sınırına takıldı (`402`, `openrouter_key_limit`; istek gitmedi); İbrahim sınırı yükseltti, probe `OpenAI`, `0.000384` USD. Üretim `32/32`, `1.215870` USD; `22/32`'de "in-flight" duruşu, ikinci deneme tamamladı. `finish_reason = length` `0`. Çıktı SHA-256 `c8510eb1fa4b69a515590b3abe8a1554ac41b8f7a181f6d94436c844eb389ebe`.
- Boş yanıt `16/32`: `15`'i bağlamı boş istemler, `1`'i bağlamlı (`CVE-2025-58438`). Replay `14/32` `patch_ready`, `edit_fail = 18`. Stage `jobs=14` (`c766a3d6…`). `[K]` (konteynerdeki `6380df8` arşivi; `aegis/` ve `scripts/` o commit'ten beri değişmedi) `ALL_DONE hata=0 infra=0 infra_timeout=0 infra_other=0`. `ingest-eval` `orig=+14 var=+9 static=+5`; `report` `gens=32 plausible=5 durable=5 pending=0`; oracle `v2.1`, `variant_set` `13b4e5d2…`.

### Sınıflar (payda $N = 32$)

| Sınıf | `taint_v2` (Tur 1) | `taint_naive` |
|---|---|---|
| `durable_fix` (`/15`) | `7` | `5` |
| `plausible_unmeasured` (`/17`) | `3` | `0` |
| `official_exploit_failed` | `19` | `9` |
| `functional_regression` | `3` | `0` |
| `apply_fail` | `0` | `18` |
| Makul (`/32`) | `10` | `5` |

### Karar (ikincil satır)
- $C_{\text{taint\_v2}} = 7/15$, $C_{\text{taint\_naive}} = 5/15$ (yan satır `7/32`, `5/32`).
- Eşleşmiş $N_V = 15$: `kazanma = 4` (`CVE-2024-4340`, `CVE-2024-53861`, `CVE-2025-43859` — üçü `taint_naive`'de `apply_fail`; `CVE-2025-57804` — `official_exploit_failed`), `kaybetme = 2` (`CVE-2023-30608`, `CVE-2024-56201`); $n = 6$, $p = 0.6875$. `infra` kaynaklı uyumsuz çift yok.
- `kazanma > kaybetme` → **`A2_taint_naive` tuttu** (ön kayıt kuralı, ikincil satır). İşaret testi $p = 0.6875$; anlamlı değil. Kazanmaların `3`'ü `taint_naive`'in boş yanıt kaynaklı `apply_fail`'leridir; ön kayda göre paydada kalır.
- K1: `taint_naive` ölçülen makul yama `5`, hepsinde PGS `1` (`2/2`, `3/3`, `2/2`, `1/1`, `1/1`), statik `clean`; Yanıltıcı Onarım `0/5`.

## 4. Maliyet (Astra RQ3 kolları)
- `taint_topk` `2.471308`, `loc_v2` `2.194322`, `loc_naive` `1.924738`; `taint_naive` `1.215870`; toplam `7.806238` USD (probe'lar hariç, dördü toplam `0.001536` USD).

## 5. Sınırlılıklar (kapanış denetimi H12A-1, 2026-12-13; sayılar ve kararlar değişmedi)

1. Tek koşu: Her kol $n = 1$ ile bir kez koşuldu; `temperature`, `top_p` ve `seed` gönderilmedi (Astra protokolü), tekrar koşusu yok. Kararlar tek koşuda gözlenen yöndür; örnekleme gürültüsü ölçülmedi.
2. Küçük farklar: "Tuttu" kararları ön kayıt kuralının (`kazanma > kaybetme`) uygulamasıdır, anlamlılık iddiası değildir. `A1_loc` farkı `2` örnek ($p = 0.5$), `A2_taint_naive` farkı `2` örnek ($p = 0.6875$), `A2_taint` farkı `1` örnek ters yönde ($p = 1$). Tez metninde "tuttu" her zaman ham sayı ve $p$ ile birlikte yazılır.
3. Boş yanıtlar: `A1_loc` kazanmalarının `1`'i, `A2_taint_naive` kazanmalarının `3`'ü naif kolun boş yanıt kaynaklı `apply_fail`'idir. Bu satırlar bağlam seçiminin kalitesinden çok, bağlam verilmediğinde ya da zayıf olduğunda modelin yama yazmamasını ölçer.
4. Parçalı gönderim: `taint_topk` (`6/32`), `loc_v2` (`16/32` ve öncesinde "in-flight" duruşları) ve `taint_naive` (`22/32`) üretimleri bakiye ya da anahtar sınırı nedeniyle parçalı gönderildi. İstemler ve ayarlar değişmedi; devam yalnız eksikleri gönderdi. Kapanışta dört çıktı dosyasında yinelenen anahtar `0`, `evidence_arm`/`evidence_selector` tek değerli, `api_model` tek (`openai/gpt-6.2-astra`), `served_provider` tek (`OpenAI`), `system_fingerprint` `null`, `cost` eksiği `0` doğrulandı. Reddedilen (`402`) istekler ücretlendirilmedi; toplam maliyet kayıtlı `cost` alanlarının toplamıdır.
5. Model sürümü: OpenRouter takma adı `openai/gpt-6.2-astra` (tarihli kimlik `-20261117`, `data/results/model4/CRITERIA.md` 3.2b); koşu tarihleri 2026-12-09 (`taint_topk`, `loc_v2`, `loc_naive`) ve 2026-12-13 (`taint_naive`).
6. Günlük ayıklaması: `run_*.log` dosyalarında OpenRouter anahtar kimliği ve `user_id` `<REDACTED>` ile değiştirildi; yukarıdaki çıktı SHA-256 değerleri `data/outputs/` JSONL dosyalarınındır, günlüklerin değil.
7. DB kaydı: `data/aegis.db` `generations` tablosunda bu kolların satırları `temperature = 0.0`, `seed = 0` gösterir; bu değerler API'ye gönderilmedi. Ham çıktılarda `temperature`, `top_p` ve `seed` `null`'dır (dört yeni kol `128/128` kayıt, devralınan Astra Tur 1 `32/32`); offline replay, kayıtta `null` olan alanı istem dosyasının varsayılanıyla doldurur. Örnekleme ayarları için kaynak ham JSONL'dir (`data/outputs/`), DB değil. Sayılar ve kararlar etkilenmez (not 2026-12-17, denetim bulgusu H12B-1).
