"""Doğrulayıcının 5. adımı: aday yamayı kopya ağaçta kabul edilmiş varyantlara tutar.

Plan 6.3: V kabul edilmiş küme, D(p) yamanın savuşturduğu alt küme,
PGS(p) = |D(p)| / |V|. Kapı testi, zafiyet gözlenince düşer (rc=1) ve
zafiyet kapanınca geçer (rc=0). Savuşturulmuş varyant rc=0 olandır.

Kaynak ağaç kopyalanır. Yama ve geçici test dosyası yalnız kopyaya yazılır.
Resmî test dosyasına ve vulnerable/fixed ağaçlarına dokunulmaz.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from aegis.variant_gate import forget_bytecode, render_variant_test

PytestFn = Callable[[Path, str], tuple]


class PatchApplyError(RuntimeError):
    """git apply kopya ağaçta başarısız."""


def copy_worktree(src: Path, dst: Path) -> None:
    """src'yi dst'ye kopyalar. dst önceden varsa reddeder. src'ye yazmaz."""
    src = Path(src)
    dst = Path(dst)
    if dst.exists():
        raise FileExistsError(f"kopya zaten var: {dst}")
    shutil.copytree(src, dst, symlinks=True)


def apply_patch(tree: Path, diff: str) -> None:
    """Unified diff'i ağaca uygular. Başarısızsa PatchApplyError."""
    proc = subprocess.run(
        ["git", "apply", "--whitespace=nowarn", "-"],
        cwd=tree,
        input=diff.encode("utf-8"),
        capture_output=True,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise PatchApplyError(detail[-2000:] or f"git apply rc={proc.returncode}")


def outcome_of(rc: int) -> str:
    """rc=0 savuşturuldu, rc=1 hâlâ tetikleniyor, diğerleri altyapı."""
    if rc == 0:
        return "defended"
    if rc == 1:
        return "still_vulnerable"
    return "infra_error"


def load_accepted(accepted_dir: Path, cve_id: str) -> List[Dict[str, Any]]:
    path = Path(accepted_dir) / f"{cve_id}.json"
    body = json.loads(path.read_text(encoding="utf-8"))
    if body.get("cve_id") != cve_id:
        raise ValueError(f"{path.name}: cve_id {body.get('cve_id')}")
    return list(body["variants"])


def summarize(
    cve_id: str,
    variants: Sequence[Mapping[str, Any]],
    *,
    apply_ok: bool,
    apply_error: Optional[str] = None,
) -> Dict[str, Any]:
    """PGS, her varyant rc 0 veya 1 ise ve yama uygulandıysa hesaplanır."""
    defended = [row["variant_id"] for row in variants if row.get("outcome") == "defended"]
    infra = [row["variant_id"] for row in variants if row.get("outcome") == "infra_error"]
    pgs = None
    if apply_ok and variants and not infra:
        pgs = len(defended) / len(variants)
    return {
        "cve_id": cve_id,
        "apply_ok": apply_ok,
        "apply_error": apply_error,
        "n_accepted": len(variants),
        "n_defended": len(defended),
        "defended_ids": defended,
        "infra_ids": infra,
        "pgs": pgs,
        "variants": list(variants),
    }


def evaluate_patch(
    src: Path,
    dst: Path,
    diff: str,
    variants: Sequence[Mapping[str, Any]],
    *,
    cve_id: str,
    relpath: str,
    template: str,
    pytest_fn: PytestFn,
) -> Dict[str, Any]:
    """Kopyala, yamayı uygula, kabul edilmiş varyantları kopyada koş, test dosyasını sil."""
    copy_worktree(src, dst)
    try:
        apply_patch(dst, diff)
    except PatchApplyError as exc:
        return summarize(cve_id, [], apply_ok=False, apply_error=str(exc))
    gate = Path(dst) / relpath
    if gate.exists():
        raise RuntimeError(f"yazmayi reddediyorum, dosya zaten var: {gate}")
    results: List[Dict[str, Any]] = []
    try:
        for variant in variants:
            source = render_variant_test(template, variant["payload_expr"])
            gate.parent.mkdir(parents=True, exist_ok=True)
            gate.write_text(source, encoding="utf-8", newline="\n")
            forget_bytecode(dst, relpath)
            rc, tail = pytest_fn(dst, relpath)
            results.append(
                {
                    "variant_id": variant["variant_id"],
                    "operator_id": variant["operator_id"],
                    "rc": rc,
                    "outcome": outcome_of(rc),
                    "tail": tail[-2000:],
                }
            )
    finally:
        gate.unlink(missing_ok=True)
    return summarize(cve_id, results, apply_ok=True)
