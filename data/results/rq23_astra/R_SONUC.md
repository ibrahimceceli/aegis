# RQ3 Astra Kolları — Sonuç

> Ön kayıt: `data/results/rq23_astra/CRITERIA.md` (SHA-256 `583c5924c8fe1e5853d3ec2710a2467a68e509c9b572287b2ce6c457d18b6859`; ölçümden sonra değişmedi). Hesap ana oturumda, `report/patches.tsv` üzerinden (`vuln_id`, `verdict_class`, `original_decision`, `static_decision`, PGS sütunları). Bu belge kollar bittikçe güncellenir; `A1_loc` henüz koşulmadı.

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
