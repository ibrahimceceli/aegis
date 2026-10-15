"""Mevcut kapı sonuçlarını yeni kurala göre yeniden sınıflar. KONTEYNER GEREKMEZ.

Eski koşular kararı yalnızca pytest çıkış kodundan (rc) türetiyordu; çalışmayan
payload'lar da 'accepted' sayılabiliyordu. Yeni kural, zafiyetli sürümdeki
başarısızlığın TÜRÜNÜ de denetler (aegis.variant_gate.positive_failure). Bu script,
JSON'larda zaten kayıtlı olan `vulnerable_tail` alanından başarısızlık türünü çıkarır,
yeni kararı hesaplar ve hangi 'accepted' kayıtların 'rejected_wrong_failure'a düştüğünü
bir tablo olarak gösterir. İsteğe bağlı olarak tabloyu Markdown bölümü olarak yazar.

Kullanim:
  python scripts/reclassify_gate_results.py \
      data/payloads/gate_pilot_results.json \
      data/payloads/gate_catalog_results.json \
      data/payloads/gate_rest_results.json \
      [--md out.md]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis.variant_gate import (  # noqa: E402
    CASES,
    classify_failure,
    gate_decision,
)


def recompute(record: dict) -> dict:
    """Bir kaydın yeni kararını, kayıtlı tail'lerden hesaplar. rc alanları olduğu gibi kullanılır."""
    case = CASES.get(record["cve_id"], {})
    positive = case.get("positive_failure")
    failure = classify_failure(record.get("vulnerable_tail", ""))
    new_decision = gate_decision(
        record.get("vulnerable_rc"),
        record.get("fixed_rc"),
        failure,
        positive,
    )
    return {
        "cve_id": record["cve_id"],
        "variant_id": record.get("variant_id", ""),
        "old_decision": record.get("decision", ""),
        "new_decision": new_decision,
        "failure_category": failure["category"],
        "failure_token": failure["token"] or "",
        "summary": (failure["summary"] or "").replace("|", "/")[:70],
        "changed": new_decision != record.get("decision", ""),
    }


def load(paths: list[str]) -> list[dict]:
    rows: list[dict] = []
    for path in paths:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        for record in data:
            rows.append(recompute(record))
    return rows


def markdown_table(rows: list[dict]) -> str:
    """Yalnizca kararı degisen kayitlari Markdown tablosu olarak dondurur."""
    changed = [r for r in rows if r["changed"]]
    lines = [
        "| CVE | Varyant | Eski karar | Yeni karar | Başarısızlık türü | Özet |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in sorted(changed, key=lambda x: (x["cve_id"], x["variant_id"])):
        token = f" ({r['failure_token']})" if r["failure_token"] else ""
        lines.append(
            f"| {r['cve_id']} | {r['variant_id']} | {r['old_decision']} | "
            f"{r['new_decision']} | {r['failure_category']}{token} | {r['summary']} |"
        )
    return "\n".join(lines)


def counts(rows: list[dict], key: str) -> dict:
    out: dict = {}
    for r in rows:
        out[r[key]] = out.get(r[key], 0) + 1
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("paths", nargs="+", help="Bir veya daha çok gate_*_results.json")
    ap.add_argument("--md", help="Markdown tablosunu bu dosyaya yaz")
    args = ap.parse_args()

    rows = load(args.paths)
    old = counts(rows, "old_decision")
    new = counts(rows, "new_decision")
    changed = [r for r in rows if r["changed"]]

    print(f"Toplam kayıt: {len(rows)}")
    print(f"Eski dağılım: {dict(sorted(old.items()))}")
    print(f"Yeni dağılım: {dict(sorted(new.items()))}")
    print(f"Kararı değişen: {len(changed)}")
    for r in sorted(changed, key=lambda x: (x["cve_id"], x["variant_id"])):
        print(f"  {r['cve_id']} {r['variant_id']}: {r['old_decision']} -> {r['new_decision']}"
              f"  [{r['failure_category']} {r['failure_token']}]")

    table = markdown_table(rows)
    if args.md:
        Path(args.md).write_text(table + "\n", encoding="utf-8")
        print(f"\nMarkdown tablo -> {args.md}")
    else:
        print("\n" + table)


if __name__ == "__main__":
    main()
