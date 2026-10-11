"""Baseline ozeti: sagliklilar uzerinde pass@1 / pass@4, karar dagilimi, strict-vs-lenient.

Payda: sagliklilar (scan OK) icinde ISTEMI OLAN ornekler. Uygulanamayan yamalar
(edit_apply_fail / edit_parse_fail) PAYDAYA DAHILDIR ve basarisiz sayilir.
"""
import argparse
import csv
import json
import sqlite3
from collections import Counter, defaultdict
from pathlib import Path

_ap = argparse.ArgumentParser()
_ap.add_argument(
    "--oracle-version", default="v2",
    help="v2 = temiz fonksiyonel sinyal (varsayilan; tum karar siniflari gecerli); "
         "v1 = eski kirli sinyal (yalnizca 'plausible' gecerli)",
)
VERSION = _ap.parse_args().oracle_version

ROOT = Path(__file__).resolve().parents[1]
ok = {
    r["cve_id"]
    for r in csv.DictReader(open(ROOT / "data/scan/scan_report_final_v2.tsv", encoding="utf-8"), delimiter="\t")
    if r["status"] == "OK"
}
prompted = {
    json.loads(l)["vuln_id"]
    for l in open(ROOT / "data/prompts/baseline_direct_v2.jsonl", encoding="utf-8")
    if l.strip()
}
denom_ids = sorted(ok & prompted)
conn = sqlite3.connect(ROOT / "data/aegis.db")
conn.row_factory = sqlite3.Row


def rows(exp):
    return conn.execute(
        """SELECT g.vuln_id, g.attempt, g.context_json,
                  (SELECT decision FROM evaluations ev WHERE ev.generation_id=g.id
                   AND ev.oracle_kind='original' AND ev.oracle_version=?
                   ORDER BY ev.id DESC LIMIT 1) AS decision
           FROM generations g JOIN experiments e ON e.id=g.experiment_id
           WHERE e.name=?""",
        (VERSION, exp),
    ).fetchall()


print(f"oracle surumu: {VERSION}")
print(f"payda: {len(denom_ids)} saglikli ornek (istemi olan)\n")

# --- T=0 (tek deneme) ---
r0 = {r["vuln_id"]: r for r in rows("baseline-direct-v2-t0") if r["attempt"] == 1}
dec0 = Counter((r0[v]["decision"] if v in r0 else "uretim_yok") for v in denom_ids)
n_pl0 = dec0.get("plausible", 0)
print(f"[T=0, 1 deneme]  plausible {n_pl0}/{len(denom_ids)} = {n_pl0/len(denom_ids):.1%}")
print("  dagilim:", dict(dec0))

# --- T=0.7, n=4 ---
rs = rows("baseline-direct-v2-t07-n4")
by = defaultdict(dict)
for r in rs:
    if r["vuln_id"] in denom_ids:
        by[r["vuln_id"]][r["attempt"]] = r
dec = Counter()
per_attempt = defaultdict(int)
any_pl = []
strict_pl = lenient_pl = 0
for v in denom_ids:
    got = by.get(v, {})
    pl_att = []
    for a in (1, 2, 3, 4):
        d = got[a]["decision"] if a in got else "uretim_yok"
        dec[d] += 1
        if d == "plausible":
            per_attempt[a] += 1
            pl_att.append(a)
            ctx = json.loads(got[a]["context_json"] or "{}")
            if ctx.get("strict_apply_ok"):
                strict_pl += 1
            else:
                lenient_pl += 1
    if pl_att:
        any_pl.append((v, pl_att))
tot = len(denom_ids) * 4
n_pl = sum(per_attempt.values())
print(f"\n[T=0.7, 4 deneme]  yama bazinda plausible {n_pl}/{tot} = {n_pl/tot:.1%}  (pass@1 ortalamasi)")
print("  dagilim:", dict(dec))
print("  deneme basina plausible:", dict(sorted(per_attempt.items())))
print(f"  pass@4 (en az bir deneme plausible): {len(any_pl)}/{len(denom_ids)} = {len(any_pl)/len(denom_ids):.1%}")
for v, atts in any_pl:
    print(f"    {v}: denemeler {atts}")
print(f"  plausible yamalarin uygulanma yontemi: katı={strict_pl}, yalniz toleransla={lenient_pl}")

# --- T=0 plausible olanlar, T=0.7'de de bulunuyor mu? ---
pl0 = {v for v in denom_ids if v in r0 and r0[v]["decision"] == "plausible"}
pl7 = {v for v, _ in any_pl}
print(f"\nT=0 plausible: {sorted(pl0)}")
print(f"T=0 olup pass@4'te bulunmayan: {sorted(pl0 - pl7)}")
print(f"pass@4'te yeni bulunan (T=0'da degildi): {sorted(pl7 - pl0)}")
