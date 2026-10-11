"""Verilen CVE'lerin 'v2' degerlendirme satirlarini 'v2-superseded' yapar (silmez).

Neden: functional_exclusions eklendi; bu CVE'ler yeniden degerlendirilecek. Eski satirlar
(dislama oncesi) denetim izi icin saklanir, ama analiz sorgularina (oracle_version='v2') girmez.
Idempotent. Kullanim: python scripts/supersede_oracle_rows.py CVE-... CVE-...
"""
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
conn = sqlite3.connect(ROOT / "data/aegis.db")
total = 0
for vid in sys.argv[1:]:
    cur = conn.execute(
        "UPDATE evaluations SET oracle_version='v2-superseded' "
        "WHERE oracle_version='v2' AND decision NOT LIKE 'edit\\_%' ESCAPE '\\' "
        "AND generation_id IN (SELECT id FROM generations WHERE vuln_id=?)",
        (vid,),
    )
    print(f"{vid}: {cur.rowcount} satir")
    total += cur.rowcount
conn.commit()
print("toplam:", total)
