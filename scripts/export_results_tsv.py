"""DB'den kucuk, diff'lenebilir sonuc ozeti uretir (git'te izlenir).

summarize_baseline.py ile AYNI kurallar:
  - Payda: scan_report_final_v2.tsv'de status=OK olan VE istemi olan ornekler.
  - Uretim basina yalnizca SON karar (ORDER BY ev.id DESC), secilen oracle
    surumunde ve oracle_kind='original'. Uygulanamayan yamalar (edit_*) dahil.
`raw_response` / `patch_diff` gibi buyuk alanlar disarida; ham veri DB'de kalir.

Kullanim:
    python scripts/export_results_tsv.py [--oracle-version v2] [--out data/results/evaluations_v2.tsv]
"""
import argparse
import csv
import json
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

ap = argparse.ArgumentParser()
ap.add_argument("--db", default=str(ROOT / "data/aegis.db"))
ap.add_argument("--oracle-version", default="v2")
ap.add_argument("--out", default=str(ROOT / "data/results/evaluations_v2.tsv"))
args = ap.parse_args()

ok = {
    r["cve_id"]
    for r in csv.DictReader(
        open(ROOT / "data/scan/scan_report_final_v2.tsv", encoding="utf-8"), delimiter="\t"
    )
    if r["status"] == "OK"
}
prompted = {
    json.loads(l)["vuln_id"]
    for l in open(ROOT / "data/prompts/baseline_direct_v2.jsonl", encoding="utf-8")
    if l.strip()
}
denom = sorted(ok & prompted)

conn = sqlite3.connect(args.db)
conn.row_factory = sqlite3.Row
marks = ",".join("?" * len(denom))
rows = conn.execute(
    f"""
    SELECT x.name AS experiment, x.git_commit AS exp_commit,
           g.vuln_id, g.attempt, g.seed, g.temperature, g.prompt_version,
           g.prompt_tokens, g.completion_tokens, g.latency_s,
           e.oracle_version, e.apply_ok, e.functional_rc, e.exploit_rc,
           e.decision, e.duration_s
    FROM generations g
    JOIN experiments x ON x.id = g.experiment_id
    JOIN evaluations e ON e.id = (
        SELECT ev.id FROM evaluations ev
        WHERE ev.generation_id = g.id AND ev.oracle_kind = 'original'
          AND ev.oracle_version = ?
        ORDER BY ev.id DESC LIMIT 1)
    WHERE g.vuln_id IN ({marks})
    ORDER BY x.name, g.vuln_id, g.attempt
    """,
    (args.oracle_version, *denom),
).fetchall()

out = Path(args.out)
out.parent.mkdir(parents=True, exist_ok=True)
cols = list(rows[0].keys()) if rows else []
with open(out, "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f, delimiter="\t", lineterminator="\n")
    w.writerow(cols)
    for r in rows:
        w.writerow(["" if v is None else v for v in tuple(r)])
print(f"payda: {len(denom)} ornek; {len(rows)} satir -> {out}")
