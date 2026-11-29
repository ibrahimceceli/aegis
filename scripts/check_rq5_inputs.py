"""RQ5 sabit girdi ve CRITERIA.md SHA-256 doğrulayıcısı (Hafta 11 iş 2).

`data/results/rq5/CRITERIA.md` ve Bölüm 2'deki sabit girdi dosyalarının
ham bayt SHA-256 özetlerini denetler. Git dışı dosyalar ve
`data/variants/accepted/manifest.json` yalnızca `--full` ile denetlenir;
hiçbir dosyanın içeriği ayrıştırılmaz (yalnız ham bayt özeti alınır).
"""
from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]

CRITERIA_REL = "data/results/rq5/CRITERIA.md"
CRITERIA_SHA256 = "0db8a1cce0ec074d9d85c3fd670b45787ab2eeff8f7740e896845d82d50f0eb2"

CORE_INPUT_SHA256: dict[str, str] = {
    CRITERIA_REL: CRITERIA_SHA256,
    "data/scan/usable32.txt": "2e96fa6afd105bacdcbfbc64533e94239fc02d2831ae70f711a5b3a50109a56f",
    "data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl": "0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8",
    "data/results/mvp/w8-taint-v2-t0-p2/report/summary.tsv": "9f4d544656b0e42beaf49a688ca9d9221570d8054a1c76a4d37fb74fe28aea84",
    "data/results/mvp/w8-taint-v2-t0-p2/report/patches.tsv": "7c90c0cf949c8490373f127cf70442dbc1cfb6f442f156b93a0910f8da8b6c49",
    "data/results/mvp/w8-taint-v2-t0-p2/report/verdicts.tsv": "a2d6dd7f0ed7ca37ca385bd170a974467b57778a1360bab43467d7819678bf34",
    "data/results/mvp/w8-taint-v2-t0-p2/report/funnel.tsv": "585226a729508378080187a586f0519658656d96ea5b9859bb301d053e2e0866",
    "data/results/mvp/w8-taint-v2-t0-p2/report/meta.tsv": "8a29ca9d17e7436288a83223309a88a7e8e6d4a591d389fb4d5d753bee20f153",
    "aegis/prompting.py": "3a2f993df4890549e28c649162d3ab6b0176baef73cb853bf2f5abc2af313c65",
    "kaggle/generate_week8.py": "27033cf94651368cc9420c23f721d87697a6b29463d24e1b264df393b41ba1b5",
}

FULL_ONLY_SHA256: dict[str, str] = {
    "data/tokenizer/tokenizer.json": "c0382117ea329cdf097041132f6d735924b697924d6f6fc3945713e96ce87539",
    "data/outputs/outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl": "f9e27f397314c510039e26b7a3730a48dc01345f7c17161d9e816c0b71e854b0",
    "data/variants/accepted/manifest.json": "63d948cd859a12ae43677aca36f5096fa048f03246f6039e82b66bb16113cc30",
}


class InputCheckError(Exception):
    """Sabit girdi veya CRITERIA.md SHA-256 doğrulama hatası."""


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def verify_rq5_inputs(root: Path = ROOT, *, full: bool = False) -> dict[str, str]:
    """RQ5 sabit girdilerinin SHA-256 özetlerini doğrular, `{rel_path: sha256}` döner."""
    targets = dict(CORE_INPUT_SHA256)
    if full:
        targets.update(FULL_ONLY_SHA256)

    actual: dict[str, str] = {}
    problems: list[str] = []
    for rel, expected in targets.items():
        fp = root / rel
        if not fp.is_file():
            problems.append(f"eksik dosya: {rel}")
            continue
        got = sha256_file(fp)
        if got != expected:
            problems.append(f"sha256 uyuşmazlığı: {rel} (beklenen {expected}, gerçek {got})")
            continue
        actual[rel] = got

    if problems:
        raise InputCheckError("RQ5 girdi doğrulaması başarısız:\n  " + "\n  ".join(problems))
    return actual


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument(
        "--full",
        action="store_true",
        help="git dışı dosyaları ve data/variants/accepted/manifest.json ham bayt özetini de denetle",
    )
    args = ap.parse_args(argv)

    try:
        actual = verify_rq5_inputs(args.root, full=args.full)
    except InputCheckError as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2

    mode = "full" if args.full else "core"
    print(f"OK ({mode}): {len(actual)} dosya doğrulandı")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
