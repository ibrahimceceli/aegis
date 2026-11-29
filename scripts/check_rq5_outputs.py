"""Hafta 11 (K4 / RQ5) Kaggle cikti JSONL paketleri dogrulama CLI'si.

Kullanim ornegi:
    python scripts/check_rq5_outputs.py --outputs-dir data/outputs --prompts-dir data/prompts
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import rq5_outputs as RO  # noqa: E402

CRITERIA_PATH = ROOT / RO.CRITERIA_REL


def _parse_arms(raw: str) -> list[str]:
    arms = [part.strip() for part in raw.split(",") if part.strip()]
    if not arms:
        raise RO.RQ5OutputError("--arms bos olamaz")
    seen: set[str] = set()
    for arm in arms:
        if arm not in RO.EXPECTED_COUNTS:
            raise RO.RQ5OutputError(
                f"desteklenmeyen RQ5 kolu: {arm!r} (gecerli: {RO.RQ5_ARMS})"
            )
        if arm in seen:
            raise RO.RQ5OutputError(f"yinelenen RQ5 kolu: {arm!r}")
        seen.add(arm)
    return arms


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--outputs-dir",
        type=Path,
        default=ROOT / "data" / "outputs",
        help="Kaggle cikti JSONL dosyalarinin bulundugu dizin",
    )
    ap.add_argument(
        "--prompts-dir",
        type=Path,
        default=ROOT / "data" / "prompts",
        help="RQ5 istem JSONL dosyalarinin bulundugu dizin",
    )
    ap.add_argument(
        "--arms",
        default=",".join(RO.RQ5_ARMS),
        help="Virgulle ayrilmis RQ5 kollari",
    )
    ap.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Istege bagli ozet JSON cikti yolu",
    )
    ap.add_argument(
        "--overwrite",
        action="store_true",
        help="Mevcut --out dosyasinin uzerine yaz",
    )
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        arms = _parse_arms(args.arms)
    except RO.RQ5OutputError as exc:
        print(f"KULLANIM HATASI: {exc}", file=sys.stderr)
        return 2

    try:
        RO.verify_criteria_sha256(CRITERIA_PATH)
        summary = RO.check_rq5_outputs(
            outputs_dir=args.outputs_dir,
            prompts_dir=args.prompts_dir,
            arms=arms,
        )
        if args.out is not None:
            RO.write_check_summary(summary, args.out, overwrite=args.overwrite)
    except (RO.RQ5OutputError, OSError, ValueError) as exc:
        print(f"HATA: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1

    for line in RO.format_check_lines(summary):
        print(line)
    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
