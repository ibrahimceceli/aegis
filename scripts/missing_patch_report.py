"""Saglikli (OK) ornekler icin yama durumu: neden yamasiz?"""
import csv
import json
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ok = [r["cve_id"] for r in csv.DictReader(open(ROOT / "data/scan/scan_report_final_v2.tsv", encoding="utf-8"), delimiter="\t") if r["status"] == "OK"]
delta = {json.loads(l)["vuln_id"] for l in open(ROOT / "data/prompts/baseline_direct_v2_delta.jsonl", encoding="utf-8") if l.strip()}
c = sqlite3.connect(ROOT / "data/aegis.db")
c.row_factory = sqlite3.Row
print("delta (v2'de degisen, henuz cevaplanmamis) sayisi:", len(delta))
for vid in ok:
    has_patch = (ROOT / f"data/runs/baseline-direct-v2-t0/{vid}/patch.diff").exists()
    if has_patch:
        continue
    g = c.execute("select id from generations where vuln_id=? order by id desc limit 1", (vid,)).fetchone()
    dec = None
    if g:
        e = c.execute("select decision from evaluations where generation_id=? order by id desc limit 1", (g["id"],)).fetchone()
        dec = e["decision"] if e else None
    print(f"{vid:18s} delta_listesinde={vid in delta!s:5s} uretim_kaydi={'var' if g else 'YOK'} karar={dec}")
