"""5. adim konteyner koşusu icin is listesi: LLM yamalarinin diff'leri ve jobs.tsv.

Kullanim (ana taraf, konteyner gerekmez, DB salt okunur acilir):
    python scripts/export_pv_jobs.py                 # varsayilan: sorgu
    python scripts/export_pv_jobs.py --ids 37 143    # verilen uretimler

Varsayilan kume: oracle v2 orijinal karari plausible olan ve CVE'si kabul
paketinde (data/variants/accepted/<cve>.json) bulunan uretimler. Bir uretimin
v2 orijinal satirlarinin hepsi plausible olmalidir; farkli kararli tekrar
satiri varsa uretim belirsiz sayilir ve alinmaz.

Yalniz generations, experiments ve evaluations okunur. Kabul paketinden
yalniz dosya adlari okunur, varyant icerigi okunmaz (deney butunlugu kurali 1).

Cikti: <out>/<gen_id>.diff (patch_diff'in UTF-8 baytlari, oldugu gibi) ve
<out>/jobs.tsv (gen_id, cve_id, experiment, attempt, diff_sha256).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import sqlite3
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set

ROOT = Path(__file__).resolve().parents[1]

COLUMNS = ("gen_id", "cve_id", "experiment", "attempt", "diff_sha256")

_BASE_SQL = """
SELECT g.id AS gen_id, g.vuln_id AS cve_id, x.name AS experiment,
       g.attempt AS attempt, g.patch_diff AS patch_diff
FROM generations g
JOIN experiments x ON x.id = g.experiment_id
WHERE EXISTS (
    SELECT 1 FROM evaluations e
    WHERE e.generation_id = g.id AND e.oracle_kind = 'original'
      AND e.oracle_version = 'v2' AND e.decision = 'plausible')
  AND NOT EXISTS (
    SELECT 1 FROM evaluations e
    WHERE e.generation_id = g.id AND e.oracle_kind = 'original'
      AND e.oracle_version = 'v2' AND e.decision <> 'plausible')
"""


def connect_ro(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    return conn


def accepted_cves(accepted_dir: Path) -> Set[str]:
    """Kabul paketindeki CVE'ler (yalniz dosya adlari)."""
    return {p.stem for p in accepted_dir.glob("*.json") if p.name != "manifest.json"}


def diff_sha256(patch_diff: str) -> str:
    return hashlib.sha256(patch_diff.encode("utf-8")).hexdigest()


def select_jobs(
    conn: sqlite3.Connection,
    accepted: Set[str],
    ids: Optional[Sequence[int]] = None,
) -> List[Dict[str, object]]:
    """Is listesini dondurur. ids verilirse her biri kosullari saglamali."""
    rows = {int(r["gen_id"]): r for r in conn.execute(_BASE_SQL + " ORDER BY g.id")}
    if ids is None:
        chosen = [r for r in rows.values() if r["cve_id"] in accepted]
    else:
        chosen = []
        for gid in ids:
            r = rows.get(int(gid))
            if r is None:
                raise ValueError(f"generations.id={gid}: v2 orijinal karari tek basina plausible degil")
            if r["cve_id"] not in accepted:
                raise ValueError(f"generations.id={gid}: {r['cve_id']} kabul paketinde yok")
            chosen.append(r)
    jobs = []
    for r in chosen:
        if not r["patch_diff"]:
            raise ValueError(f"generations.id={r['gen_id']}: patch_diff bos")
        jobs.append({
            "gen_id": int(r["gen_id"]), "cve_id": r["cve_id"],
            "experiment": r["experiment"], "attempt": int(r["attempt"]),
            "patch_diff": r["patch_diff"], "diff_sha256": diff_sha256(r["patch_diff"]),
        })
    return jobs


def write_jobs(jobs: Sequence[Dict[str, object]], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for j in jobs:
        (out_dir / f"{j['gen_id']}.diff").write_bytes(str(j["patch_diff"]).encode("utf-8"))
    with (out_dir / "jobs.tsv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerow(COLUMNS)
        for j in jobs:
            w.writerow([j[c] for c in COLUMNS])


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ids", type=int, nargs="+", help="generations.id listesi (varsayilan: sorgu)")
    ap.add_argument("--db", default=str(ROOT / "data" / "aegis.db"))
    ap.add_argument("--accepted", default=str(ROOT / "data" / "variants" / "accepted"))
    ap.add_argument("--out", default=str(ROOT / "data" / "results" / "pv" / "jobs"))
    args = ap.parse_args()

    conn = connect_ro(Path(args.db))
    jobs = select_jobs(conn, accepted_cves(Path(args.accepted)), args.ids)
    write_jobs(jobs, Path(args.out))
    for j in jobs:
        print(f"{j['gen_id']}\t{j['cve_id']}\t{j['experiment']}\ta{j['attempt']}\t{str(j['diff_sha256'])[:12]}")
    print(f"ozet: {len(jobs)} is -> {args.out}")


if __name__ == "__main__":
    main()
