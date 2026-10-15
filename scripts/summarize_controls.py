"""Kontrol deneylerinin (gold, noop) sonuclarini ozetler. DB'ye YAZMAZ.

Kullanim:
    python scripts/summarize_controls.py                      # eski v1: gold2, noop
    python scripts/summarize_controls.py --gold v2_gold --noop v2_noop   # temiz fonksiyonel sinyal

Beklenen: gold -> plausible, noop -> fail_exploit.
v2'de noop'un fail_exploit vermesi, 'regresyon yok + exploit duzelmedi' ayriminin gecerli oldugunu gosterir.
"""
import argparse
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ap = argparse.ArgumentParser()
ap.add_argument("--gold", default="gold2")
ap.add_argument("--noop", default="noop")
ARGS = ap.parse_args()

for agent, expect in ((ARGS.gold, "plausible"), (ARGS.noop, "fail_exploit")):
    c = Counter()
    odd = []
    for p in sorted((ROOT / "data/evals" / agent).glob("*/eval.json")):
        ev = json.loads(p.read_text(encoding="utf-8-sig"))
        if ev["apply_ok"] is None and "timeout" in (ev.get("notes") or ""):
            d = "fail_timeout"  # zaman asimi yedek JSON'u: apply_ok bilinmiyor
        elif not ev["apply_ok"]:
            d = "apply_fail"
        elif ev["plausible"]:
            d = "plausible"
        elif ev["functional_rc"] is None or ev["exploit_rc"] is None:
            d = "infra_error"
        else:
            f_ok = ev["functional_rc"] in (0, 999)
            e_ok = ev["exploit_rc"] == 0
            d = "fail_exploit" if (f_ok and not e_ok) else "fail_functional" if (e_ok and not f_ok) else "fail_both"
            if "timeout" in (ev.get("notes") or ""):
                d = "fail_timeout"
        c[d] += 1
        if d != expect:
            odd.append(f"{ev['vuln_id']}:{d}(f={ev['functional_rc']},e={ev['exploit_rc']})")
    print(f"[{agent}] beklenen={expect}  sonuc={dict(c)}  toplam={sum(c.values())}")
    if odd:
        print("   beklenmeyen:", ", ".join(odd))
