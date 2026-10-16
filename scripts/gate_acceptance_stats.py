"""Geçerli kapı kararlarını örnek, operatör ve aileye göre sayar.

Kullanim:
  python scripts/gate_acceptance_stats.py --db data/aegis.db

Aynı varyantın eski koşusu sayılmaz. Çıktı katalog bölüm 10'daki tablolardır.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis import db as aegis_db  # noqa: E402
from aegis.accepted_set import current_rows  # noqa: E402
from aegis.gate_stats import markdown_tables, summarize  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(ROOT / "data" / "aegis.db"))
    ap.add_argument("--out", help="Markdown tablolarini bu dosyaya yaz")
    args = ap.parse_args()
    conn = aegis_db.connect(args.db)
    rows = [dict(row) for row in current_rows(conn)]
    text = markdown_tables(summarize(rows))
    if args.out:
        Path(args.out).write_bytes(text.encode("utf-8"))
    else:
        sys.stdout.buffer.write(text.encode("utf-8"))


if __name__ == "__main__":
    main()
