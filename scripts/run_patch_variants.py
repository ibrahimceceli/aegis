"""Aday yamayı kopya çalışma ağacında kabul edilmiş varyantlara tutar.

Doğrulayıcının 5. adımı. Kaynak ağaç (vulnerable) değişmez.

Kullanim (konteyner):
  python3 scripts/run_patch_variants.py \
      --src /mnt/.../workspaces/CVE-2025-58438/vulnerable \
      --patch patch.diff \
      --cve CVE-2025-58438 \
      --accepted data/variants/accepted \
      --generation-id 123 \
      --out /tmp/patch_variants.json

Cikti JSON'u ana tarafta scripts/import_patch_variants.py ile evaluations
tablosuna yazilir. --generation-id kontrol yamalarinda (gold/noop) verilmez;
bu kayitlar ice aktarilamaz.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import importlib.util

from aegis.patch_variants import evaluate_patch, load_accepted, variant_set_digest  # noqa: E402
from aegis.variant_gate import CASES, foreign_imports  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "run_variant_gate", ROOT / "scripts" / "run_variant_gate.py"
)
_gate_runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_gate_runner)
pytest_rc = _gate_runner.pytest_rc


def _pytest(tree: Path, relpath: str, timeout: int):
    rc, _seconds, tail, _junit = pytest_rc(tree, relpath, timeout)
    return rc, tail


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True, help="Kopyalanacak vulnerable agac")
    ap.add_argument("--patch", required=True, help="Unified diff")
    ap.add_argument("--cve", required=True)
    ap.add_argument("--accepted", default=str(ROOT / "data" / "variants" / "accepted"))
    ap.add_argument("--out", required=True)
    ap.add_argument("--generation-id", type=int, help="generations.id (LLM yamasi icin)")
    ap.add_argument("--dst", help="Kopyanin kalacagi yer. Verilmezse gecici dizin silinir.")
    ap.add_argument("--timeout", type=int, default=90)
    args = ap.parse_args()
    case = CASES[args.cve]
    variants = load_accepted(Path(args.accepted), args.cve)
    variant_set = variant_set_digest(Path(args.accepted))
    diff = Path(args.patch).read_text(encoding="utf-8")

    guard: dict = {}

    def run(tree: Path, relpath: str):
        # Import korumasi: kopyanin paketi kopyanin disindan yukleniyorsa yamali kod
        # olculmez. Varyant kosulmaz; rc=-1 altyapi hatasidir ve PGS bos kalir.
        key = str(tree)
        if key not in guard:
            guard[key] = foreign_imports(tree)
        if guard[key]:
            return -1, "import korumasi: " + "; ".join(guard[key])
        return _pytest(tree, relpath, args.timeout)

    if args.dst:
        record = evaluate_patch(
            Path(args.src), Path(args.dst), diff, variants,
            cve_id=args.cve, relpath=case["relpath"], template=case["template"],
            pytest_fn=run,
        )
    else:
        with tempfile.TemporaryDirectory(prefix="aegis-patch-") as tmp:
            record = evaluate_patch(
                Path(args.src), Path(tmp) / "tree", diff, variants,
                cve_id=args.cve, relpath=case["relpath"], template=case["template"],
                pytest_fn=run,
            )
    record = {"generation_id": args.generation_id, "variant_set": variant_set, **record}
    text = json.dumps(record, ensure_ascii=False, indent=1) + "\n"
    Path(args.out).write_bytes(text.encode("utf-8"))
    pgs = record["pgs"]
    print(
        f"{args.cve}: apply_ok={record['apply_ok']} "
        f"savusturulan {record['n_defended']}/{record['n_accepted']} pgs={pgs} -> {args.out}"
    )


if __name__ == "__main__":
    main()
