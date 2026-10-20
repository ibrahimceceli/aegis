"""run_static_check.py çıktılarını (6. adım JSON'u) evaluations tablosuna yazar.

Kullanim (ana taraf, konteyner gerekmez):
    python scripts/import_static_check.py data/results/static/37.json ...

Her JSON bir üretime aittir; tek satır yazılır: oracle_kind='static', karar
clean / new_critical / infra_error, oracle_version = semgrep-<sürüm>/<kural özeti>.
Ayni JSON ikinci kez aktarilirsa satir yazilmaz; ayni uretim ve arac surumu icin
farkli karar varsa hata verir.

Yazmadan once: generation_id var ve CVE tutuyor; diff'in sha256'si DB'deki
patch_diff ile ayni; kural setleri karardaki iki set; oracle_version surum ve kural
ozetinden yeniden hesaplaniyor; karar kayittaki iki taramadan yeniden hesaplanip
kayittakiyle ayni. generation_id'si olmayan kayitlar (gold kontrol) reddedilir.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sqlite3
import sys
from pathlib import Path
from typing import Any, Mapping, Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis import db  # noqa: E402
from aegis import static_check as sc  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "run_static_check", ROOT / "scripts" / "run_static_check.py"
)
_runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_runner)


def check_record(record: Mapping[str, Any]) -> None:
    """Kaydın kendi içinde tutarlı olduğunu doğrular; değilse ValueError."""
    label = record.get("label")
    if record.get("schema") != _runner.SCHEMA:
        raise ValueError(f"{label}: sema {record.get('schema')!r}")
    if record.get("generation_id") is None or record.get("kind") != "llm":
        raise ValueError(f"{label}: generation_id yok (gold kontrol mu?)")
    if record["decision"] not in sc.DECISIONS:
        raise ValueError(f"{label}: karar {record['decision']!r}")
    names = sorted(r["name"] for r in record["rulesets"])
    if names != sorted(sc.RULESETS):
        raise ValueError(f"{label}: kural setleri {names}")
    digest = _runner.rules_digest(record["rulesets"])
    if digest != record["rules_digest"]:
        raise ValueError(f"{label}: rules_digest tutmuyor")
    want = _runner.oracle_version(record["semgrep_version"], digest)
    if record["oracle_version"] != want:
        raise ValueError(f"{label}: oracle_version {record['oracle_version']!r} != {want!r}")
    if record["vulnerable"] is not None and record["patched"] is not None:
        again = sc.evaluate(record["vulnerable"], record["patched"])["decision"]
        if again != record["decision"]:
            raise ValueError(f"{label}: karar yeniden hesaplaninca {again}, kayitta {record['decision']}")
    elif record["decision"] != "infra_error":
        raise ValueError(f"{label}: tarama yok ama karar {record['decision']}")


def import_record(
    conn: sqlite3.Connection, record: Mapping[str, Any], *, log_path: Optional[str] = None
) -> int:
    """Bir 6. adım kaydını yazar; yazılan satır sayısını döndürür (tekrar ise 0)."""
    check_record(record)
    gid = record["generation_id"]
    gen = conn.execute(
        "SELECT vuln_id, patch_diff FROM generations WHERE id=?", (gid,)
    ).fetchone()
    if gen is None:
        raise ValueError(f"generations.id={gid} yok")
    if gen["vuln_id"] != record["cve_id"]:
        raise ValueError(f"generations.id={gid} {gen['vuln_id']} icin, kayit {record['cve_id']} icin")
    if gen["patch_diff"] is not None and record["diff_sha256"] is not None:
        db_sha = hashlib.sha256(gen["patch_diff"].encode("utf-8")).hexdigest()
        if db_sha != record["diff_sha256"]:
            raise ValueError(f"generations.id={gid}: diff sha256 DB'deki patch_diff ile farkli")
    return db.log_static_evaluation(
        conn, generation_id=gid, decision=record["decision"],
        oracle_version=record["oracle_version"], apply_ok=record["apply_ok"],
        log_path=log_path,
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("records", nargs="+", help="run_static_check.py JSON'lari")
    ap.add_argument("--db", default=str(ROOT / "data" / "aegis.db"))
    args = ap.parse_args()

    conn = db.connect(args.db)
    written = skipped = 0
    for p in map(Path, args.records):
        record = json.loads(p.read_text(encoding="utf-8"))
        n = import_record(conn, record, log_path=str(p))
        written += n
        skipped += n == 0
        print(f"{record['cve_id']} gen={record['generation_id']}: {record['decision']} "
              f"{'zaten var' if n == 0 else 'yazildi'} ({record['oracle_version']})")
    print(f"ozet: {written} satir yazildi, {skipped} kayit zaten vardi")


if __name__ == "__main__":
    main()
