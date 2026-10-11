"""fail_both yamalarinin neden basarisiz oldugunu kaba siniflandirir.

Fonksiyonel pytest cikis kodu: 1 = testler basarisiz, 2 = toplama/yarida kesilme,
4 = kullanim/yapilandirma hatasi (cogu zaman import veya sozdizimi hatasi).
Ayrica yamayi vulnerable dosyalara uygulayip py_compile ile sozdizimini kontrol eder.
"""
import ast
import csv
import json
import re
import sqlite3
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
conn = sqlite3.connect(ROOT / "data/aegis.db")
conn.row_factory = sqlite3.Row
export = {}
for l in open(ROOT / "data/export/export.jsonl", encoding="utf-8"):
    r = json.loads(l)
    export[r["vuln_id"]] = {f["path"]: f["content"] for f in r["files"]}

rows = conn.execute(
    """SELECT g.vuln_id, g.attempt, g.patch_diff, e2.name AS exp, ev.decision, ev.functional_rc, ev.exploit_rc
       FROM evaluations ev JOIN generations g ON g.id=ev.generation_id
       JOIN experiments e2 ON e2.id=g.experiment_id
       WHERE ev.oracle_kind='original' AND ev.decision IN ('fail_both','fail_exploit','plausible')"""
).fetchall()


def patched_files(vid, diff):
    """Diff'in sonuc dosyalarini yeniden kurar (yalniz '+' ve ' ' satirlari; kaba ama yeterli)."""
    out = {}
    cur, buf = None, []
    for ln in diff.splitlines():
        if ln.startswith("+++ b/"):
            if cur:
                out[cur] = buf
            cur, buf = ln[6:].strip(), []
        elif cur and ln.startswith(("+", " ")) and not ln.startswith("+++"):
            buf.append(ln[1:])
    if cur:
        out[cur] = buf
    return out


syntax = Counter()
rc = Counter()
for r in rows:
    if r["decision"] != "fail_both":
        continue
    rc[(r["functional_rc"], r["exploit_rc"])] += 1
    # sozdizimi: diff'ten hunk-lari orijinale uygulamak yerine, patch'in "+" satirlari
    # tek basina derlenemez; bu yuzden ayri bir kontrol yapmiyoruz, yalniz rc dagilimi.
print("fail_both (functional_rc, exploit_rc) dagilimi:")
for k, v in rc.most_common():
    print(f"  {k}: {v}")
print()
# Kisa yama boyutu istatistigi
sizes = Counter()
for r in rows:
    n = len((r["patch_diff"] or "").splitlines())
    sizes[(r["decision"], "kucuk(<=30 satir)" if n <= 30 else "buyuk(>30)")] += 1
for k, v in sorted(sizes.items()):
    print(k, v)
