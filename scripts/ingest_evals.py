"""Vul4Py evaluate.py sonuclarini (eval.json) data/aegis.db'ye isler.

Kullanim:
    python scripts/ingest_evals.py --evals data/evals/qwen_direct --experiment baseline-direct-v2-t0

Kararlar: plausible | fail_exploit | fail_functional | fail_both | apply_fail
Oracle surumu: eval.json'da clean_functional=True -> 'v2' (fail_* ayrimi gecerli),
               aksi halde 'v1' (yalnizca 'plausible' karari gecerli).
Yalnizca oracle_kind='original' yazilir (varyant oracle'i sonraki haftalarda).
Ayni uretim icin ikinci kez islemez (idempotent).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis import db  # noqa: E402


def decide(ev: dict) -> str:
    # run_eval_jobs.sh'in zaman asimi/cokme yedek JSON'u: apply_ok bilinmiyor (null).
    if ev.get("apply_ok") is None and "timeout" in (ev.get("notes") or ""):
        return "fail_timeout"
    if not ev.get("apply_ok"):
        return "apply_fail"
    if ev.get("plausible"):
        return "plausible"
    if "timeout" in (ev.get("notes") or ""):
        return "fail_timeout"
    # Yama uygulandi ama bir kosu hic sonuc uretmedi (kurulum/ortam hatasi): sessizce
    # fail_exploit/fail_both sayilmaz.
    if ev.get("functional_rc") is None or ev.get("exploit_rc") is None:
        return "infra_error"
    f_ok = ev.get("functional_rc") in (0, 999)
    e_ok = ev.get("exploit_rc") == 0
    if f_ok and not e_ok:
        return "fail_exploit"
    if e_ok and not f_ok:
        return "fail_functional"
    return "fail_both"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--evals", required=True)
    ap.add_argument("--experiment", required=True)
    ap.add_argument("--db", default=str(ROOT / "data" / "aegis.db"))
    args = ap.parse_args()

    conn = db.connect(args.db)
    exp = conn.execute("SELECT id FROM experiments WHERE name=?", (args.experiment,)).fetchone()
    if not exp:
        sys.exit(f"deney yok: {args.experiment}")
    exp_id = exp["id"]

    counts: Counter[str] = Counter()
    for p in sorted(Path(args.evals).glob("*/eval.json")):
        ev = json.loads(p.read_text(encoding="utf-8-sig"))
        vid = ev["vuln_id"]
        # Agent adi "..._a<N>" ile bitiyorsa N. deneme; yoksa 1. deneme.
        m = re.search(r"_a(\d+)$", ev.get("agent", ""))
        attempt = int(m.group(1)) if m else 1
        gen = conn.execute(
            "SELECT id FROM generations WHERE experiment_id=? AND vuln_id=? AND attempt=? "
            "ORDER BY id DESC LIMIT 1",
            (exp_id, vid, attempt),
        ).fetchone()
        if not gen:
            print(f"[uyari] uretim kaydi yok: {vid}")
            continue
        # eval.json'da clean_functional=True ise v2 (temiz fonksiyonel sinyal), yoksa v1.
        version = "v2" if ev.get("clean_functional") else "v1"
        dup = conn.execute(
            "SELECT 1 FROM evaluations WHERE generation_id=? AND oracle_kind='original' "
            "AND log_path=? AND oracle_version=?",
            (gen["id"], str(p.parent / "eval.log"), version),
        ).fetchone()
        if dup:
            continue
        decision = decide(ev)
        db.log_evaluation(
            conn,
            generation_id=gen["id"],
            oracle_kind="original",
            decision=decision,
            apply_ok=ev.get("apply_ok"),
            functional_rc=ev.get("functional_rc"),
            exploit_rc=ev.get("exploit_rc"),
            duration_s=ev.get("elapsed_s"),
            log_path=str(p.parent / "eval.log"),
            oracle_version=version,
        )
        counts[decision] += 1
        print(f"{vid}: {decision}")
    print("ozet:", dict(counts))


if __name__ == "__main__":
    main()
