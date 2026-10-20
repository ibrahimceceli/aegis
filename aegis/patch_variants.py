"""Doğrulayıcının 5. adımı: aday yamayı kopya ağaçta kabul edilmiş varyantlara tutar.

Plan 6.3: V kabul edilmiş küme, D(p) yamanın savuşturduğu alt küme,
PGS(p) = |D(p)| / |V|. Kapı testi, zafiyet gözlenince düşer (rc=1) ve
zafiyet kapanınca geçer (rc=0). Savuşturulmuş varyant rc=0 olandır.

Kaynak ağaç kopyalanır. Yama ve geçici test dosyası yalnız kopyaya yazılır.
Resmî test dosyasına ve vulnerable/fixed ağaçlarına dokunulmaz.
"""
from __future__ import annotations

import hashlib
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


def variant_set_digest(accepted_dir: Path) -> str:
    """Kabul paketinin (manifest.json ve örnek dosyaları) SHA-256 özeti.

    evaluations.variant_set değeri: ölçümün hangi kabul edilmiş kümeyle yapıldığı.
    Yalnız manifest değil bütün paket özetlenir; manifest payload_expr taşımaz,
    bir varyantın içeriği değişince özet de değişmeli. Dosyalar adla sıralanır;
    .gitattributes JSON'u LF tuttuğu için özet platformdan bağımsızdır.
    """
    accepted_dir = Path(accepted_dir)
    if not (accepted_dir / "manifest.json").is_file():
        raise FileNotFoundError(f"manifest yok: {accepted_dir / 'manifest.json'}")
    h = hashlib.sha256()
    for path in sorted(accepted_dir.glob("*.json"), key=lambda p: p.name):
        data = path.read_bytes()
        h.update(f"{path.name}\0{len(data)}\0".encode("utf-8"))
        h.update(data)
    return h.hexdigest()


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


# Yama kopyada uygulanamadı: varyant koşulmadı, tek satır yazılır (variant_id boş).
# Orijinal oracle'daki 'edit_apply_fail' farklıdır: orada LLM'in SEARCH/REPLACE
# blokları diff'e bile çevrilemedi (ingest_outputs.py) ve yama oracle'a ulaşmadı.
# 'apply_fail' ise elde bir diff olduğu hâlde git apply'ın kopyada başarısız olmasıdır.
VARIANT_APPLY_FAIL = "apply_fail"
VARIANT_DECISIONS = ("defended", "still_vulnerable", "infra_error", VARIANT_APPLY_FAIL)


def evaluation_rows(record: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """evaluate_patch() kaydını evaluations satırlarına çevirir (oracle_kind='variant').

    Yama uygulandıysa her varyant bir satırdır; karar rc'den yeniden hesaplanır ve
    kayıttaki outcome ile tutmazsa ValueError. Uygulanamadıysa tek bir apply_fail
    satırı döner, varyant satırı dönmez. Varyant rc'si exploit_rc sütununa yazılır
    (kapı testi exploit testinin yerine geçen testtir).
    """
    if not record["apply_ok"]:
        if record.get("variants"):
            raise ValueError(f"{record['cve_id']}: apply_ok=False ama varyant sonucu var")
        return [
            {"variant_id": None, "apply_ok": False, "exploit_rc": None,
             "decision": VARIANT_APPLY_FAIL}
        ]
    variants = record.get("variants") or []
    if not variants:
        raise ValueError(f"{record['cve_id']}: yama uygulandı ama varyant sonucu yok")
    rows: List[Dict[str, Any]] = []
    seen = set()
    for v in variants:
        decision = outcome_of(v["rc"])
        if v.get("outcome") != decision:
            raise ValueError(
                f"{record['cve_id']}/{v['variant_id']}: outcome {v.get('outcome')} != rc {v['rc']}"
            )
        if v["variant_id"] in seen:
            raise ValueError(f"{record['cve_id']}: {v['variant_id']} iki kez")
        seen.add(v["variant_id"])
        rows.append(
            {"variant_id": v["variant_id"], "apply_ok": True, "exploit_rc": v["rc"],
             "decision": decision}
        )
    return rows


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
