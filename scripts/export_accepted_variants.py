"""Geçerli kapı kararlarından kabul edilmiş varyant paketini yazar.

Kullanim:
  python scripts/export_accepted_variants.py \
      --db data/aegis.db \
      --out data/variants/accepted

Her (cve_id, variant_id) için tek geçerli koşu seçilir. CVE-2025-58438
rest-witness, CVE-2025-24359 catalog-guard kullanır. flaky tekrarları
teyittir. Pakete yalnız decision=accepted girer; negative_control girmez.
payload_expr katalog kaydından gelir, gate_results payload tutmaz.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis import db as aegis_db  # noqa: E402
from aegis.accepted_set import build_package, write_package  # noqa: E402
from aegis.variant_gate import VARIANT_SETS  # noqa: E402


def payload_index():
    index = {}
    order = []
    for variants in VARIANT_SETS.values():
        for variant in variants:
            key = (variant["cve_id"], variant["variant_id"])
            index[key] = variant
            order.append(key)
    return index, order


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(ROOT / "data" / "aegis.db"))
    ap.add_argument("--out", default=str(ROOT / "data" / "variants" / "accepted"))
    args = ap.parse_args()
    conn = aegis_db.connect(args.db)
    payloads, order = payload_index()
    package = build_package(conn, payloads, order)
    write_package(package, Path(args.out))
    examples = package["manifest"]["examples"]
    accepted = sum(item["accepted"] for item in examples)
    measured = sum(item["measured"] for item in examples)
    print(f"{len(examples)} ornek, gecerli varyant {measured}, kabul {accepted} -> {args.out}")
    for item in examples:
        print(f"  {item['cve_id']} {','.join(item['run_labels'])}: {item['accepted']}/{item['measured']}")


if __name__ == "__main__":
    main()
