"""Payload notlarindan (payload_annotations.json) mutasyon kapsam tablosunu uretir.

Cikti:
  data/payloads/payload_coverage.tsv   ornek basina karar + gerekce
  ekrana                               ozet (genel, katalog satirina gore, genisletme gereksinimi)

Kullanim:  python scripts/classify_payload_eligibility.py
"""
import collections
import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from aegis import eligibility as el  # noqa: E402

ann = json.load(open(ROOT / "data/payloads/payload_annotations.json", encoding="utf-8"))
usable = [l.strip() for l in open(ROOT / "data/scan/usable32.txt", encoding="utf-8") if l.strip()]

errs = []
for a in ann:
    errs += el.validate(a)
ids = [a["cve_id"] for a in ann]
if sorted(ids) != sorted(usable):
    errs.append(
        f"kimlik uyusmazligi: eksik={sorted(set(usable) - set(ids))} fazla={sorted(set(ids) - set(usable))} "
        f"yinelenen={[k for k, v in collections.Counter(ids).items() if v > 1]}"
    )
if errs:
    print("GECERSIZ NOTLAR:")
    for e in errs:
        print(" -", e)
    sys.exit(1)

rows = []
for a in sorted(ann, key=lambda x: x["cve_id"]):
    rows.append(
        {
            "cve_id": a["cve_id"],
            "cwe": a["cwe"],
            "cwe_source": a["cwe_source"],
            "catalog_row": a["catalog_row"],
            "operator_status": a["operator_status"],
            "operator_families": a["operator_families"],
            "assertion_kind": a["assertion_kind"],
            "payload_in_test": a["payload_in_test"],
            "assertion_generalizes": a["assertion_generalizes"],
            "gate_discriminates": a["gate_discriminates"],
            "variant_space": a["variant_space"],
            "eligibility": el.classify(a),
            "needs_new_operators": int(el.needs_new_operators(a)),
            "reason": el.reason(a),
        }
    )

out = ROOT / "data/payloads/payload_coverage.tsv"
with open(out, "w", encoding="utf-8", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()), delimiter="\t", lineterminator="\n")
    w.writeheader()
    w.writerows(rows)

n = len(rows)
cnt = collections.Counter(r["eligibility"] for r in rows)
print(f"{n} ornek -> {out.relative_to(ROOT)}\n")
print("GENEL")
for k in el.ELIGIBILITY:
    print(f"  {k:15s} {cnt.get(k, 0):2d}")
print()
print("KATALOG SATIRINA GORE (plan 6.1)  uygulanabilir/kismen/uygulanamaz")
by = collections.defaultdict(collections.Counter)
for r in rows:
    by[r["catalog_row"]][r["eligibility"]] += 1
for row, c in sorted(by.items(), key=lambda kv: (kv[0] == "-", kv[0])):
    label = row if row != "-" else "(katalogda satir yok)"
    print(f"  {label:24s} {c.get('applicable', 0):2d} / {c.get('partial', 0):2d} / {c.get('not_applicable', 0):2d}   toplam {sum(c.values())}")
print()
ext = [r for r in rows if r["needs_new_operators"]]
ext_ok = collections.Counter(r["eligibility"] for r in ext)
print(f"KATALOG GENISLETME GEREKTIREN: {len(ext)} ornek  {dict(ext_ok)}")
print("  yalniz mevcut katalogla (genisletmeden) uygulanabilir:",
      sum(1 for r in rows if r["eligibility"] == "applicable" and not r["needs_new_operators"]))
print("  yalniz mevcut katalogla uygulanabilir + kismen:",
      sum(1 for r in rows if r["eligibility"] in ("applicable", "partial") and not r["needs_new_operators"]))
print()
print("CWE KAYNAGI:", dict(collections.Counter(r["cwe_source"] for r in rows)))
