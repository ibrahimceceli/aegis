"""Kaggle çıktılarını (jsonl) yamaya çevirir ve SQLite'a kaydeder.

Her cevap için:
  1. SEARCH/REPLACE bloklarını ayrıştırır,
  2. özgün dosya içeriğine uygulayıp unified diff üretir (aegis/edits.py),
  3. data/runs/<deney>/<vuln_id>/patch.diff olarak yazar,
  4. generations tablosuna kaydeder; diff üretilemediyse evaluations tablosuna
     karar (edit_parse_fail / edit_apply_fail) yazar.

Kullanım:
  python scripts/ingest_outputs.py --outputs data/outputs/outputs_baseline_direct_v1_t0.jsonl \
      --experiment baseline-direct-v2-t0 --prompt-version direct-v2 \
      --skip-ids-from data/prompts/baseline_direct_v2_delta.jsonl
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aegis import db  # noqa: E402
from aegis.edits import apply_edits, parse_edits  # noqa: E402


def load_export(path: Path) -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for line in open(path, encoding="utf-8"):
        rec = json.loads(line)
        out[rec["vuln_id"]] = {f["path"]: f["content"] for f in rec["files"]}
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--outputs", type=Path, required=True)
    ap.add_argument("--experiment", required=True)
    ap.add_argument("--prompt-version", help="DB'ye yazılacak sürüm (varsayılan: dosyadakini kullan)")
    ap.add_argument("--skip-ids-from", type=Path, help="bu jsonl'daki vuln_id'ler atlanır")
    ap.add_argument("--export", type=Path, default=ROOT / "data" / "export" / "export.jsonl")
    ap.add_argument("--db", type=Path, default=ROOT / "data" / "aegis.db")
    args = ap.parse_args()

    export = load_export(args.export)
    skip: set[str] = set()
    if args.skip_ids_from:
        skip = {json.loads(l)["vuln_id"] for l in open(args.skip_ids_from, encoding="utf-8")}

    conn = db.connect(args.db)
    exp_id = db.get_or_create_experiment(conn, args.experiment)
    runs_dir = ROOT / "data" / "runs" / args.experiment
    stats: Counter = Counter()
    problems: list[str] = []

    for line in open(args.outputs, encoding="utf-8"):
        r = json.loads(line)
        vid, attempt = r["vuln_id"], r["sample_idx"] + 1
        if vid in skip:
            stats["atlandi"] += 1
            continue
        if conn.execute(
            "SELECT 1 FROM generations WHERE experiment_id=? AND vuln_id=? AND attempt=?",
            (exp_id, vid, attempt),
        ).fetchone():
            stats["zaten_kayitli"] += 1
            continue

        edits = parse_edits(r["response"])
        strict_ok, lenient_edits = False, 0
        if not edits:
            decision, diff, err = "edit_parse_fail", None, "gecerli SEARCH/REPLACE blogu yok"
        else:
            files = export.get(vid, {})
            strict = apply_edits(files, edits, lenient=False)
            res = apply_edits(files, edits, lenient=True)
            strict_ok = strict.ok
            lenient_edits = res.lenient_edits
            if res.errors or not res.diff:
                decision, diff = "edit_apply_fail", (res.diff or None)
                err = "; ".join(res.errors) or "diff bos"
            else:
                decision, diff, err = "patch_ready", res.diff, None
        if decision == "patch_ready":
            stats["patch_ready_katı" if strict_ok else "patch_ready_yalniz_toleransla"] += 1

        if r["finish_reason"] == "length":
            stats["kesilmis_cevap"] += 1
        stats[decision] += 1
        if diff:
            d = runs_dir / vid
            d.mkdir(parents=True, exist_ok=True)
            # 1. deneme: patch.diff (geriye uyumlu); sonrakiler: patch_a2.diff, patch_a3.diff, ...
            fname = "patch.diff" if attempt == 1 else f"patch_a{attempt}.diff"
            (d / fname).write_text(diff, encoding="utf-8", newline="\n")

        gid = db.log_generation(
            conn,
            experiment_id=exp_id,
            vuln_id=vid,
            attempt=attempt,
            seed=r.get("seed"),
            model=r["model"],
            provider=r["provider"],
            prompt_version=args.prompt_version or r["prompt_version"],
            context_strategy=r["context_strategy"],
            context={"excerpts": r["context"], "batch_wall_s": r.get("batch_wall_s"),
                     "batch_size": r.get("batch_size"), "finish_reason": r["finish_reason"],
                     "strict_apply_ok": strict_ok, "lenient_edits": lenient_edits},
            temperature=r["temperature"],
            prompt_tokens=r["prompt_tokens"],
            completion_tokens=r["completion_tokens"],
            latency_s=None,  # toplu çalıştığı için istek başına süre yok
            raw_response=r["response"],
            patch_diff=diff,
        )
        if decision != "patch_ready":
            db.log_evaluation(conn, generation_id=gid, oracle_kind="original",
                              decision=decision, apply_ok=False)
            problems.append(f"{vid}: {decision} ({err})")

    print("sonuc:", dict(stats))
    for p in problems:
        print("  ", p[:200])
    return 0


if __name__ == "__main__":
    sys.exit(main())
