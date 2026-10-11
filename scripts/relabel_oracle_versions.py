"""Tek seferlik, idempotent etiket duzeltmesi (oracle_version).

1. data/evals/v2_*/ altinda clean_functional bayragi eksik olan eval.json (zaman asimi yedek
   JSON'u) dosyalarina clean_functional=true ekler ve DB'de ilgili satiri 'v2' yapar.
   (Bu isler v2 evaluate.py ile kosuldu; yalnizca yedek JSON bayragi yazmiyordu.)
2. 'edit_*' kararlari (edit_apply_fail, edit_parse_fail): yama oracle'a hic ulasmadi, karar
   oracle surumunden bagimsiz. Guncel surume ('v2') cekilir ki v2 filtreli sorgular bunlari icersin.

DB'yi degistirir; once data/aegis.db yedegi alinmalidir.
"""
import json
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
conn = sqlite3.connect(ROOT / "data/aegis.db")

n_json = 0
n_db_timeout = 0
for p in sorted((ROOT / "data/evals").glob("v2_*/*/eval.json")):
    ev = json.loads(p.read_text(encoding="utf-8-sig"))
    if ev.get("clean_functional"):
        continue
    ev["clean_functional"] = True
    p.write_text(json.dumps(ev, indent=2), encoding="utf-8")
    n_json += 1
    cur = conn.execute(
        "UPDATE evaluations SET oracle_version='v2' "
        "WHERE oracle_version!='v2' AND log_path LIKE ?",
        (f"%{p.parent.parent.name}%{p.parent.name}%",),
    )
    n_db_timeout += cur.rowcount

cur = conn.execute(
    "UPDATE evaluations SET oracle_version='v2' "
    "WHERE oracle_version!='v2' AND decision LIKE 'edit\\_%' ESCAPE '\\'"
)
n_edit = cur.rowcount
conn.commit()
print(f"eval.json duzeltildi: {n_json}; DB zaman asimi satiri: {n_db_timeout}; DB edit_* satiri: {n_edit}")
