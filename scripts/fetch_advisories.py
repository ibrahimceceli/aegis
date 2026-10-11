"""OSV.dev'den Vul4Py zafiyetlerinin duyurularını (özet, ayrıntı, CWE) çeker.

Çıktı: data/advisories/<vuln_id>.json  (ham OSV kaydı)
       data/advisories/summary.tsv     (vuln_id, cwe_ids, summary)

Kullanım:  python scripts/fetch_advisories.py
"""
from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IDS_FILE = ROOT / "data" / "vul4py" / "dataset" / "ok.txt"
OUT_DIR = ROOT / "data" / "advisories"
OSV_URL = "https://api.osv.dev/v1/vulns/{}"


def fetch(vuln_id: str) -> dict | None:
    req = urllib.request.Request(
        OSV_URL.format(vuln_id), headers={"User-Agent": "aegis-thesis-research"}
    )
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            time.sleep(2 * (attempt + 1))
        except Exception:
            time.sleep(2 * (attempt + 1))
    return None


def extract_cwes(rec: dict) -> list[str]:
    cwes = list((rec.get("database_specific") or {}).get("cwe_ids") or [])
    return sorted(set(cwes))


def main() -> int:
    ids = [l.strip() for l in IDS_FILE.read_text(encoding="utf-8").splitlines() if l.strip()]
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    rows, missing = [], []
    for i, vid in enumerate(ids, 1):
        path = OUT_DIR / f"{vid}.json"
        if path.exists():
            rec = json.loads(path.read_text(encoding="utf-8"))
        else:
            rec = fetch(vid)
            if rec is None:
                missing.append(vid)
                print(f"[{i}/{len(ids)}] {vid}: BULUNAMADI")
                continue
            path.write_text(json.dumps(rec, indent=2, ensure_ascii=False), encoding="utf-8")
            time.sleep(0.2)
        cwes = extract_cwes(rec)
        summary = (rec.get("summary") or "").replace("\t", " ").replace("\n", " ")
        rows.append((vid, ",".join(cwes), summary))
        print(f"[{i}/{len(ids)}] {vid}: {','.join(cwes) or '-'}")
    with open(OUT_DIR / "summary.tsv", "w", encoding="utf-8") as f:
        f.write("vuln_id\tcwe_ids\tsummary\n")
        for r in rows:
            f.write("\t".join(r) + "\n")
    print(f"\nTamam: {len(rows)}  Bulunamayan: {len(missing)} {missing}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
