"""Degerlendirilecek yamalari (DB'den) hazirlar.

Cikti:
  data/stage/<agent>/<vuln_id>/patch.diff   (konteynere kopyalanacak)
  data/stage/jobs.txt                       ("agent vuln_id" satirlari)

Agent adlandirma (evaluate.py --agent): 
  baseline-direct-v2-t0      -> qwen_direct        (deneme 1)
  baseline-direct-v2-t07-n4  -> t07_a1 .. t07_a4   (deneme numarasi)

Yalnizca scan durumu OK olan ornekler. Zaten degerlendirilmis (data/evals) isler atlanir.
"""
from __future__ import annotations

import argparse
import csv
import shutil
import sqlite3
from pathlib import Path

ap = argparse.ArgumentParser()
ap.add_argument("--prefix", default="", help="agent adi oneki (orn. 'v2_' -> v2_qwen_direct, v2_t07_a1)")
ARGS = ap.parse_args()
PREFIX = ARGS.prefix

ROOT = Path(__file__).resolve().parents[1]
ok = {
    r["cve_id"]
    for r in csv.DictReader(open(ROOT / "data/scan/scan_report_final_v2.tsv", encoding="utf-8"), delimiter="\t")
    if r["status"] == "OK"
}
conn = sqlite3.connect(ROOT / "data/aegis.db")
conn.row_factory = sqlite3.Row

stage = ROOT / "data" / "stage"
if stage.exists():
    shutil.rmtree(stage)
stage.mkdir(parents=True)

jobs: list[tuple[str, str]] = []
for exp, agent_fn in (
    ("baseline-direct-v2-t0", lambda a: "qwen_direct"),
    ("baseline-direct-v2-t07-n4", lambda a: f"t07_a{a}"),
):
    rows = conn.execute(
        """SELECT g.vuln_id, g.attempt, g.patch_diff FROM generations g
           JOIN experiments e ON e.id = g.experiment_id
           WHERE e.name = ? AND g.patch_diff IS NOT NULL AND g.patch_diff != ''
           ORDER BY g.vuln_id, g.attempt""",
        (exp,),
    ).fetchall()
    for r in rows:
        if r["vuln_id"] not in ok:
            continue
        agent = PREFIX + agent_fn(r["attempt"])
        if (ROOT / "data/evals" / agent / r["vuln_id"] / "eval.json").exists():
            continue  # zaten degerlendirilmis
        d = stage / agent / r["vuln_id"]
        d.mkdir(parents=True, exist_ok=True)
        (d / "patch.diff").write_text(r["patch_diff"], encoding="utf-8", newline="\n")
        jobs.append((agent, r["vuln_id"]))

(stage / "jobs.txt").write_text("".join(f"{a} {v}\n" for a, v in jobs), encoding="utf-8", newline="\n")
print(f"hazirlanan is: {len(jobs)}")
from collections import Counter
print(dict(Counter(a for a, _ in jobs)))
