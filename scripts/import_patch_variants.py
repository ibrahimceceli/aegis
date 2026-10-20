"""run_patch_variants.py ciktilarini (5. adim JSON'u) evaluations tablosuna yazar.

Kullanim (ana taraf, konteyner gerekmez):
    python scripts/import_patch_variants.py data/results/pv/*.json

Her JSON bir uretime (generation_id) aittir. Satirlar oracle_kind='variant',
kararlar defended / still_vulnerable / infra_error; yama kopyada uygulanamadiysa
tek bir apply_fail satiri (variant_id bos). variant_set JSON'daki paket ozetidir
(konteynerde olculen kume). Ayni JSON ikinci kez aktarilirsa satir yazilmaz;
ayni uretim icin farkli sonuc varsa hata verir.

generation_id'si olmayan kayitlar (kontrol yamalari gold/noop) reddedilir.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any, Mapping, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis import db  # noqa: E402
from aegis.patch_variants import evaluation_rows, load_accepted, variant_set_digest  # noqa: E402


def import_record(
    conn: sqlite3.Connection,
    record: Mapping[str, Any],
    *,
    oracle_version: str = db.DEFAULT_ORACLE_VERSION,
    log_path: Optional[str] = None,
    accepted_dir: Optional[Path] = None,
) -> int:
    """Bir 5. adim kaydini yazar; yazilan satir sayisini dondurur (tekrar ise 0).

    accepted_dir verilir ve kaydin variant_set'i bu paketin ozetiyse, kayittaki
    varyant kimlikleri paketteki kabul edilmis kimliklerle birebir ayni olmali.
    """
    cve_id = record["cve_id"]
    gid = record.get("generation_id")
    if gid is None:
        raise ValueError(f"{cve_id}: generation_id yok (kontrol yamasi mi?)")
    variant_set = record.get("variant_set")
    if not variant_set:
        raise ValueError(f"{cve_id}: variant_set yok")
    gen = conn.execute("SELECT vuln_id FROM generations WHERE id=?", (gid,)).fetchone()
    if gen is None:
        raise ValueError(f"{cve_id}: generations.id={gid} yok")
    if gen["vuln_id"] != cve_id:
        raise ValueError(f"generations.id={gid} {gen['vuln_id']} icin, kayit {cve_id} icin")
    rows = evaluation_rows(record)
    if record["apply_ok"] and accepted_dir is not None and \
            variant_set_digest(accepted_dir) == variant_set:
        want = sorted(v["variant_id"] for v in load_accepted(accepted_dir, cve_id))
        got = sorted(r["variant_id"] for r in rows)
        if got != want:
            raise ValueError(f"{cve_id}: varyantlar {got}, kabul paketi {want}")
    return db.log_variant_evaluations(
        conn, generation_id=gid, rows=rows, variant_set=variant_set,
        oracle_version=oracle_version, log_path=log_path,
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("records", nargs="+", help="run_patch_variants.py --out JSON'lari")
    ap.add_argument("--db", default=str(ROOT / "data" / "aegis.db"))
    ap.add_argument("--oracle-version", default=db.DEFAULT_ORACLE_VERSION)
    ap.add_argument("--accepted", default=str(ROOT / "data" / "variants" / "accepted"))
    args = ap.parse_args()

    local_set = variant_set_digest(Path(args.accepted))
    conn = db.connect(args.db)
    written = skipped = 0
    for p in map(Path, args.records):
        record = json.loads(p.read_text(encoding="utf-8"))
        if record.get("variant_set") != local_set:
            print(f"[uyari] {p.name}: variant_set yerel paketten farkli, kendi ozetiyle yaziliyor")
        n = import_record(
            conn, record, oracle_version=args.oracle_version,
            log_path=str(p), accepted_dir=Path(args.accepted),
        )
        if n:
            written += n
        else:
            skipped += 1
        print(f"{record['cve_id']} gen={record['generation_id']}: "
              f"{'zaten var' if n == 0 else f'{n} satir'} pgs={record.get('pgs')}")
    print(f"ozet: {written} satir yazildi, {skipped} kayit zaten vardi")


if __name__ == "__main__":
    main()
