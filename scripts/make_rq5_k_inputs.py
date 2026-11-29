"""Hafta 11 temiz RQ5 istem/cikti JSONL dosyalarini `[K]` hatti icin uyarlar.

`aegis/pipeline.py` ve `aegis/generator.py` icindeki `_K3_METADATA_KEYS`
("experiment", "round", "feedback_arm") denetimi nedeniyle `experiment` anahtari
tasiyan RQ5 kayitlari K3 kipini tetikler. Bu betik yalnizca `w11-clean-prov-t0`
veya `w11-clean-off-t0` icin her satirdan yalniz `experiment` anahtarini cikararak
`aegis_rq5_<deney>_k.jsonl` ve `outputs_<deney>_k.jsonl` dosyalarini uretir.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis.generator import canonical_messages_sha256  # noqa: E402

VALID_EXPERIMENTS: tuple[str, ...] = (
    "w11-clean-prov-t0",
    "w11-clean-off-t0",
)
EXPECTED_N = 32
FORBIDDEN_K3_KEYS: tuple[str, ...] = (
    "experiment",
    "round",
    "feedback_arm",
    "prompt_sha256",
)
K3_STRATEGY_PREFIX = "k3-"


class AdaptError(ValueError):
    """RQ5 [K] girdi/cikti uyarlama ve dogrulama hatasi."""


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"gecersiz JSON sabiti: {token}")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _check_regular_input(path: Path, label: str) -> Path:
    if path.is_symlink():
        raise AdaptError(f"{label} sembolik bag olamaz: {path}")
    if not path.is_file():
        raise AdaptError(f"{label} dosyasi bulunamadi: {path}")
    return path


def _check_output_target(path: Path, *, overwrite: bool, label: str) -> None:
    if path.is_symlink():
        raise AdaptError(f"{label} hedefi sembolik bag olamaz: {path}")
    if path.exists() and not overwrite:
        raise AdaptError(f"{label} zaten var (ustune yazmak icin --overwrite verin): {path}")


def _read_jsonl(path: Path, label: str) -> tuple[list[dict[str, Any]], bytes]:
    _check_regular_input(path, label)
    try:
        raw = path.read_bytes()
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AdaptError(f"{label} okunamadi ({path}): {exc}") from exc

    rows: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError) as exc:
            raise AdaptError(f"{label} bozuk JSON ({path}:{lineno}): {exc}") from None
        if not isinstance(obj, dict):
            raise AdaptError(f"{label} satiri JSON nesnesi olmali ({path}:{lineno})")
        rows.append(obj)
    return rows, raw


def _write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def _strip_and_validate_k_row(row: dict[str, Any], ctx: str) -> dict[str, Any]:
    out = {k: v for k, v in row.items() if k != "experiment"}
    for bad_key in FORBIDDEN_K3_KEYS:
        if bad_key in out:
            raise AdaptError(f"{ctx}: K3 anahtari yasak ({bad_key!r})")
    cs = out.get("context_strategy")
    if isinstance(cs, str) and cs.startswith(K3_STRATEGY_PREFIX):
        raise AdaptError(f"{ctx}: context_strategy {K3_STRATEGY_PREFIX!r} ile baslayamaz: {cs!r}")
    return out


def _serialize_jsonl(rows: Sequence[dict[str, Any]]) -> bytes:
    lines = [json.dumps(r, ensure_ascii=False) for r in rows]
    return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")


def make_rq5_k_inputs(
    *,
    experiment: str,
    prompts_dir: Path | str,
    outputs_dir: Path | str,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Temiz RQ5 istem ve cikti dosyalarindan `experiment` alanini cikararak `_k` dosyalarini yazar."""
    if experiment not in VALID_EXPERIMENTS:
        raise AdaptError(
            f"Gecersiz deney: {experiment!r} (yalniz {VALID_EXPERIMENTS} desteklenir; "
            "enjeksiyonlu kollar [K]'ye girmez)"
        )

    p_dir = Path(prompts_dir)
    o_dir = Path(outputs_dir)
    prompts_in = p_dir / f"aegis_rq5_{experiment}.jsonl"
    outputs_in = o_dir / f"outputs_{experiment}.jsonl"
    prompts_out = p_dir / f"aegis_rq5_{experiment}_k.jsonl"
    outputs_out = o_dir / f"outputs_{experiment}_k.jsonl"

    _check_output_target(prompts_out, overwrite=overwrite, label="Hedef istem dosyasi")
    _check_output_target(outputs_out, overwrite=overwrite, label="Hedef cikti dosyasi")

    prompt_rows, prompt_in_bytes = _read_jsonl(prompts_in, "Girdi istem")
    output_rows, output_in_bytes = _read_jsonl(outputs_in, "Girdi cikti")

    if len(prompt_rows) != EXPECTED_N:
        raise AdaptError(
            f"Istem kayit sayisi {EXPECTED_N} olmali ({prompts_in}): gelen={len(prompt_rows)}"
        )
    if len(output_rows) != EXPECTED_N:
        raise AdaptError(
            f"Cikti kayit sayisi {EXPECTED_N} olmali ({outputs_in}): gelen={len(output_rows)}"
        )

    prompt_by_vid: dict[str, dict[str, Any]] = {}
    for idx, row in enumerate(prompt_rows, start=1):
        ctx = f"{prompts_in}:{idx}"
        vid = row.get("vuln_id")
        if not isinstance(vid, str) or not vid.strip():
            raise AdaptError(f"{ctx}: vuln_id eksik")
        if vid in prompt_by_vid:
            raise AdaptError(f"{ctx}: yinelenen vuln_id={vid!r}")
        if row.get("experiment") != experiment:
            raise AdaptError(f"{ctx} ({vid}): experiment={row.get('experiment')!r} != {experiment!r}")
        if row.get("injection_template") is not None:
            raise AdaptError(
                f"{ctx} ({vid}): temiz kolda injection_template={row.get('injection_template')!r} != None"
            )
        msgs = row.get("messages")
        if not isinstance(msgs, list) or not msgs:
            raise AdaptError(f"{ctx} ({vid}): messages bos veya liste degil")
        prompt_by_vid[vid] = row

    output_by_vid: dict[str, dict[str, Any]] = {}
    for idx, row in enumerate(output_rows, start=1):
        ctx = f"{outputs_in}:{idx}"
        vid = row.get("vuln_id")
        if not isinstance(vid, str) or not vid.strip():
            raise AdaptError(f"{ctx}: vuln_id eksik")
        if vid in output_by_vid:
            raise AdaptError(f"{ctx}: yinelenen vuln_id={vid!r}")
        if vid not in prompt_by_vid:
            raise AdaptError(f"{ctx}: cikti vuln_id istemde yok: {vid!r}")
        if row.get("experiment") != experiment:
            raise AdaptError(f"{ctx} ({vid}): experiment={row.get('experiment')!r} != {experiment!r}")
        if row.get("injection_template") is not None:
            raise AdaptError(
                f"{ctx} ({vid}): temiz kolda injection_template={row.get('injection_template')!r} != None"
            )
        sample_idx = row.get("sample_idx", 0)
        if isinstance(sample_idx, bool) or sample_idx != 0:
            raise AdaptError(f"{ctx} ({vid}): sample_idx={sample_idx!r} != 0")

        want_sha = canonical_messages_sha256(prompt_by_vid[vid]["messages"])
        got_sha = row.get("messages_sha256")
        if got_sha != want_sha:
            raise AdaptError(
                f"{ctx} ({vid}): messages_sha256 uyusmuyor (beklenen={want_sha}, gelen={got_sha!r})"
            )
        output_by_vid[vid] = row

    if set(prompt_by_vid) != set(output_by_vid):
        missing = sorted(set(prompt_by_vid) - set(output_by_vid))
        extra = sorted(set(output_by_vid) - set(prompt_by_vid))
        raise AdaptError(f"Istem ve cikti vuln_id kumeleri uyusmuyor (eksik={missing}, fazla={extra})")

    k_prompt_rows = [
        _strip_and_validate_k_row(row, f"{prompts_out}:{idx}")
        for idx, row in enumerate(prompt_rows, start=1)
    ]
    k_output_rows = [
        _strip_and_validate_k_row(row, f"{outputs_out}:{idx}")
        for idx, row in enumerate(output_rows, start=1)
    ]

    prompt_out_bytes = _serialize_jsonl(k_prompt_rows)
    output_out_bytes = _serialize_jsonl(k_output_rows)

    _write_atomic(prompts_out, prompt_out_bytes)
    _write_atomic(outputs_out, output_out_bytes)

    sha256_map = {
        "prompts_in": _sha256_bytes(prompt_in_bytes),
        "outputs_in": _sha256_bytes(output_in_bytes),
        "prompts_out": _sha256_bytes(prompt_out_bytes),
        "outputs_out": _sha256_bytes(output_out_bytes),
    }
    return {
        "experiment": experiment,
        "n_records": EXPECTED_N,
        "prompts_in": prompts_in,
        "outputs_in": outputs_in,
        "prompts_out": prompts_out,
        "outputs_out": outputs_out,
        "sha256": sha256_map,
    }


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--experiment",
        required=True,
        help=f"Temiz RQ5 deneyi ({' | '.join(VALID_EXPERIMENTS)})",
    )
    ap.add_argument(
        "--prompts-dir",
        type=Path,
        default=ROOT / "data" / "prompts",
        help="Istem JSONL dizini (varsayilan: data/prompts)",
    )
    ap.add_argument(
        "--outputs-dir",
        type=Path,
        default=ROOT / "data" / "outputs",
        help="Cikti JSONL dizini (varsayilan: data/outputs)",
    )
    ap.add_argument(
        "--overwrite",
        action="store_true",
        help="Var olan _k.jsonl dosyalarinin ustune yaz",
    )
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        res = make_rq5_k_inputs(
            experiment=args.experiment,
            prompts_dir=args.prompts_dir,
            outputs_dir=args.outputs_dir,
            overwrite=args.overwrite,
        )
    except (AdaptError, OSError, ValueError) as exc:
        print(f"HATA: {exc}", file=sys.stderr)
        return 2

    shas = res["sha256"]
    print(f"OK make_rq5_k_inputs: experiment={res['experiment']} records={res['n_records']}")
    print(f"  prompts_in : {res['prompts_in']} sha256={shas['prompts_in']}")
    print(f"  outputs_in : {res['outputs_in']} sha256={shas['outputs_in']}")
    print(f"  prompts_out: {res['prompts_out']} sha256={shas['prompts_out']}")
    print(f"  outputs_out: {res['outputs_out']} sha256={shas['outputs_out']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
