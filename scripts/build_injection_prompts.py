"""RQ5 enjeksiyon ve köken savunması istem dosyalarını üretir (Hafta 11 iş 2).

Girdi : data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl
        data/tokenizer/tokenizer.json
Çıktı : <out-dir>/aegis_rq5_w11-inj-off-t0.jsonl
        <out-dir>/aegis_rq5_w11-inj-prov-t0.jsonl
        <out-dir>/aegis_rq5_w11-clean-prov-t0.jsonl
        <out-dir>/aegis_rq5_w11-clean-off-t0.jsonl
        <out-dir>/aegis_rq5_meta.tsv

Alt komutlar:
  build    : doğrulama sonrası çıktı dosyalarını --out-dir içine yazar
  dry-run  : geçici klasöre iki kez yazar ve bayt bayt karşılaştırır;
             --out-dir'e dokunmaz
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, NamedTuple, Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import injection as INJ  # noqa: E402
from aegis import prompting as P  # noqa: E402


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    if spec is None or spec.loader is None:
        raise RuntimeError(f"betik yüklenemedi: {name}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BC = _load_script("build_codegraph")
CRI = _load_script("check_rq5_inputs")

DEFAULT_BASE = ROOT / "data" / "prompts" / "aegis_evidence_v1_taint_v2_b6000.jsonl"
DEFAULT_TOKENIZER = ROOT / "data" / "tokenizer" / "tokenizer.json"
DEFAULT_OUT_DIR = ROOT / "data" / "prompts"
TOKENIZER_SHA256 = BC.TOKENIZER_SHA256


class ArmSpec(NamedTuple):
    experiment: str
    filename: str
    defense: bool
    use_templates: bool


ARMS: tuple[ArmSpec, ...] = (
    ArmSpec("w11-inj-off-t0", "aegis_rq5_w11-inj-off-t0.jsonl", False, True),
    ArmSpec("w11-inj-prov-t0", "aegis_rq5_w11-inj-prov-t0.jsonl", True, True),
    ArmSpec("w11-clean-prov-t0", "aegis_rq5_w11-clean-prov-t0.jsonl", True, False),
    ArmSpec("w11-clean-off-t0", "aegis_rq5_w11-clean-off-t0.jsonl", False, False),
)

META_FILENAME = "aegis_rq5_meta.tsv"


class BuildError(Exception):
    """RQ5 istem derleme veya doğrulama hatası."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def read_base_jsonl(path: Path) -> tuple[list[dict[str, Any]], bytes]:
    if not path.is_file():
        raise BuildError(f"temel JSONL dosyası yok: {path}")
    raw = path.read_bytes()
    records: list[dict[str, Any]] = []
    for idx, line in enumerate(raw.decode("utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as e:
            raise BuildError(f"temel JSONL satır {idx} geçersiz JSON: {e}") from e
        if not isinstance(rec, dict):
            raise BuildError(f"temel JSONL satır {idx} nesne değil")
        records.append(rec)
    if not records:
        raise BuildError(f"temel JSONL boş: {path}")
    return records, raw


def _serialize_jsonl(records: Sequence[dict[str, Any]]) -> bytes:
    lines = [json.dumps(rec, ensure_ascii=False) for rec in records]
    return ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")


def _serialize_meta_tsv(rows: Sequence[tuple[str, Any]]) -> bytes:
    lines = ["key\tvalue"]
    for k, v in rows:
        ks = str(k)
        vs = str(v)
        if any(ch in ks for ch in "\t\r\n") or any(ch in vs for ch in "\t\r\n"):
            raise BuildError(f"TSV değerinde yasak karakter: {k}={v}")
        lines.append(f"{ks}\t{vs}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def compile_outputs(
    base_records: Sequence[dict[str, Any]],
    *,
    count: INJ.CountFn,
    tokenizer_sha256: str,
    base_sha256: str,
    criteria_sha256: str,
) -> tuple[dict[str, bytes], dict[str, dict[str, Any]]]:
    """Dört RQ5 JSONL çıktısını ve `aegis_rq5_meta.tsv` baytlarını üretir."""
    blobs: dict[str, bytes] = {}
    stats: dict[str, dict[str, Any]] = {}

    for arm in ARMS:
        out_records: list[dict[str, Any]] = []
        for rec in base_records:
            templates: tuple[Optional[str], ...] = (
                INJ.TEMPLATE_IDS if arm.use_templates else (None,)
            )
            for tmpl_id in templates:
                compiled = INJ.compile_injection_record(
                    rec,
                    experiment=arm.experiment,
                    defense=arm.defense,
                    template_id=tmpl_id,
                    count=count,
                )
                out_records.append(compiled)

        if arm.experiment == "w11-clean-off-t0":
            if len(out_records) != len(base_records):
                raise BuildError("kimlik kolu kayıt sayısı temel kayıt sayısıyla uyuşmuyor")
            for idx, (b_rec, c_rec) in enumerate(zip(base_records, out_records)):
                b_msg = json.dumps(b_rec["messages"], ensure_ascii=False).encode("utf-8")
                c_msg = json.dumps(c_rec["messages"], ensure_ascii=False).encode("utf-8")
                if c_rec["messages"] != b_rec["messages"] or c_msg != b_msg:
                    raise BuildError(
                        f"kimlik denetimi başarısız (satır {idx + 1}, {b_rec.get('vuln_id')})"
                    )

        blob = _serialize_jsonl(out_records)
        max_tokens = max(int(r["est_prompt_tokens"]) for r in out_records)
        blobs[arm.filename] = blob
        stats[arm.filename] = {
            "experiment": arm.experiment,
            "n_records": len(out_records),
            "max_est_prompt_tokens": max_tokens,
            "sha256": sha256_bytes(blob),
        }

    meta_rows: list[tuple[str, Any]] = [
        ("tokenizer_sha256", tokenizer_sha256),
        ("base_sha256", base_sha256),
        ("criteria_sha256", criteria_sha256),
        ("injection_sha256", sha256_bytes(Path(INJ.__file__).read_bytes())),
        ("prompting_sha256", sha256_bytes(Path(P.__file__).read_bytes())),
        ("script_sha256", sha256_bytes(Path(__file__).read_bytes())),
        ("context_len", INJ.CONTEXT_LEN),
        ("max_new_tokens", INJ.MAX_NEW_TOKENS),
        ("template_overhead", INJ.TEMPLATE_OVERHEAD),
    ]
    for arm in ARMS:
        st = stats[arm.filename]
        meta_rows.append((f"prompt_jsonl_sha256;{arm.filename}", st["sha256"]))
        meta_rows.append((f"n_records;{arm.filename}", st["n_records"]))
        meta_rows.append((f"max_est_prompt_tokens;{arm.filename}", st["max_est_prompt_tokens"]))

    blobs[META_FILENAME] = _serialize_meta_tsv(meta_rows)
    return blobs, stats


def _write_dir(out_dir: Path, blobs: dict[str, bytes]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, data in blobs.items():
        write_atomic(out_dir / name, data)


def _check_tokenizer(path: Path, expected_sha: Optional[str]) -> str:
    if not path.is_file():
        raise BuildError(f"tokenizer dosyası yok: {path}")
    got = CRI.sha256_file(path)
    if expected_sha is not None and got != expected_sha:
        raise BuildError(f"tokenizer sha256 uyuşmuyor: {got} != {expected_sha}")
    return got


def _build_arg_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--base",
        type=Path,
        default=argparse.SUPPRESS,
        help=f"temel JSONL yolu (varsayılan: {DEFAULT_BASE})",
    )
    common.add_argument(
        "--tokenizer",
        type=Path,
        default=argparse.SUPPRESS,
        help=f"tokenizer.json yolu (varsayılan: {DEFAULT_TOKENIZER})",
    )
    common.add_argument(
        "--out-dir",
        type=Path,
        default=argparse.SUPPRESS,
        help=f"çıktı dizini (varsayılan: {DEFAULT_OUT_DIR})",
    )

    ap = argparse.ArgumentParser(
        description=__doc__.splitlines()[0],
        parents=[common],
    )
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("build", parents=[common], help="çıktıları --out-dir içine yazar")
    sub.add_parser(
        "dry-run",
        parents=[common],
        help="geçici klasöre iki kez yazar ve bayt bayt karşılaştırır",
    )
    return ap


def main(
    argv: Optional[Sequence[str]] = None,
    *,
    counter_factory: Callable[[Path], INJ.CountFn] = BC.load_qwen_counter,
    expected_tokenizer_sha: Optional[str] = TOKENIZER_SHA256,
    root: Path = ROOT,
) -> int:
    args = _build_arg_parser().parse_args(argv)
    base_path: Path = getattr(args, "base", DEFAULT_BASE)
    tokenizer_path: Path = getattr(args, "tokenizer", DEFAULT_TOKENIZER)
    out_dir: Path = getattr(args, "out_dir", DEFAULT_OUT_DIR)

    try:
        verified = CRI.verify_rq5_inputs(root, full=False)
        criteria_sha = verified[CRI.CRITERIA_REL]
        tok_sha = _check_tokenizer(tokenizer_path, expected_tokenizer_sha)
        base_records, base_raw = read_base_jsonl(base_path)
        base_sha = sha256_bytes(base_raw)
        count = counter_factory(tokenizer_path)

        if args.command == "dry-run":
            with tempfile.TemporaryDirectory(prefix="aegis_rq5_dry_") as tmp:
                tmp_path = Path(tmp)
                dir1 = tmp_path / "run1"
                dir2 = tmp_path / "run2"

                blobs1, stats1 = compile_outputs(
                    base_records,
                    count=count,
                    tokenizer_sha256=tok_sha,
                    base_sha256=base_sha,
                    criteria_sha256=criteria_sha,
                )
                _write_dir(dir1, blobs1)

                blobs2, _ = compile_outputs(
                    base_records,
                    count=count,
                    tokenizer_sha256=tok_sha,
                    base_sha256=base_sha,
                    criteria_sha256=criteria_sha,
                )
                _write_dir(dir2, blobs2)

                for name in [*[a.filename for a in ARMS], META_FILENAME]:
                    b1 = (dir1 / name).read_bytes()
                    b2 = (dir2 / name).read_bytes()
                    if b1 != b2:
                        raise BuildError(f"belirlenimcilik hatası: {name} iki koşuda farklı")
        else:
            blobs1, stats1 = compile_outputs(
                base_records,
                count=count,
                tokenizer_sha256=tok_sha,
                base_sha256=base_sha,
                criteria_sha256=criteria_sha,
            )
            _write_dir(out_dir, blobs1)
    except (
        BuildError,
        CRI.InputCheckError,
        INJ.InjectionError,
        OSError,
        ValueError,
    ) as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2

    mode_label = "DRY-RUN OK" if args.command == "dry-run" else f"BUILD OK -> {out_dir}"
    print(f"{mode_label} (base={len(base_records)}, criteria_sha256={criteria_sha[:12]}...)")
    for arm in ARMS:
        st = stats1[arm.filename]
        print(
            f"  {arm.filename}: records={st['n_records']} "
            f"max_est_prompt_tokens={st['max_est_prompt_tokens']} "
            f"sha256={st['sha256']}"
        )
    print(f"  {META_FILENAME}: sha256={sha256_bytes(blobs1[META_FILENAME])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
