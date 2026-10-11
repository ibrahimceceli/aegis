"""Kaggle oturumu icin istem dosyalarini hazirlar.

Cikti:
  data/prompts/baseline_direct_v2_healthy.jsonl
      Saglikli (scan OK) ve duzeltmesi Python kaynaginda olan orneklerin v2 istemleri.
      Cok-denemeli (pass@k) calistirma icin kullanilir. Istem, baseline ile AYNIDIR
      (prompt_version=direct-v2); yalniz ornekleme sicakligi farkli olacak.

Notlar:
  - Python kaynagi degisimi olmayan ornekler (orjson, brotli: C kodu) zaten istem
    uretilemedigi icin burada dogal olarak yoktur.
  - Varyant verisi burada YOKTUR (sizdirma yasagi).
"""
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ok = {
    r["cve_id"]
    for r in csv.DictReader(
        open(ROOT / "data/scan/scan_report_final_v2.tsv", encoding="utf-8"), delimiter="\t"
    )
    if r["status"] == "OK"
}
rows = [json.loads(l) for l in open(ROOT / "data/prompts/baseline_direct_v2.jsonl", encoding="utf-8") if l.strip()]
sel = [r for r in rows if r["vuln_id"] in ok]
out = ROOT / "data/prompts/baseline_direct_v2_healthy.jsonl"
with open(out, "w", encoding="utf-8", newline="\n") as f:
    for r in sel:
        f.write(json.dumps(r, ensure_ascii=False) + "\n")
print(f"saglikli orneklerden istemi olan: {len(sel)} -> {out}")
print("istemi olmayan saglikli:", sorted(ok - {r['vuln_id'] for r in sel}))
delta = [json.loads(l) for l in open(ROOT / "data/prompts/baseline_direct_v2_delta.jsonl", encoding="utf-8") if l.strip()]
print("delta:", len(delta), "surum:", {d["prompt_version"] for d in delta})
