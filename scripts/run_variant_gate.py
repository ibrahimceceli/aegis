"""Pilot varyant kabul kapisini iki ornekte kosturur. KONTEYNER ICINDE calisir.

Resmi test dosyasina ve vulnerable/fixed kaynak agacina dokunmaz. Varyant,
tests/_aegis_variant_gate.py olarak yazilir, pytest o dosyayla sinirli kalir,
dosya finally ile silinir.

Kullanim (konteyner, PYTHONPATH proje kokunu gosterir):
  python3 scripts/run_variant_gate.py \
      --workspace-root /mnt/data/ngoctanbui/vul4py/vul4py_v2/workspaces \
      --out /tmp/gate_pilot_results.json
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis.variant_gate import (  # noqa: E402
    CASES,
    PILOT_VARIANTS,
    gate_decision,
    render_variant_test,
)


def pytest_rc(proj: Path, relpath: str, timeout: int) -> tuple[int, float, str]:
    """(rc, saniye, son cikti). rc=124 zaman asimi, rc=-1 python yok."""
    python = proj / ".venv" / "bin" / "python"
    if not python.is_file():
        return -1, 0.0, f"venv python yok: {python}"
    env = os.environ.copy()
    env.pop("PYTHONHOME", None)
    env["PYTHONNOUSERSITE"] = "1"
    env["VIRTUAL_ENV"] = str(proj / ".venv")
    env["PATH"] = str(proj / ".venv" / "bin") + os.pathsep + env.get("PATH", "")
    start = time.time()
    proc = subprocess.Popen(
        [str(python), "-m", "pytest", "-q", "--tb=line", relpath],
        cwd=str(proj),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        text=True,
    )
    try:
        out, _ = proc.communicate(timeout=timeout)
        rc = proc.returncode if proc.returncode is not None else -1
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, 9)
        proc.wait()
        rc, out = 124, f"[timeout {timeout}s]"
    return rc, round(time.time() - start, 3), out[-2000:]


def run_variant(workspace: Path, variant: dict, timeout: int) -> dict:
    case = CASES[variant["cve_id"]]
    source = render_variant_test(case["template"], variant["payload_expr"])
    trees = [workspace / "vulnerable", workspace / "fixed"]
    paths = [tree / case["relpath"] for tree in trees]
    for path in paths:
        if path.exists():
            raise RuntimeError(f"yazmayi reddediyorum, dosya zaten var: {path}")
    record = {
        "cve_id": variant["cve_id"],
        "variant_id": variant["variant_id"],
        "operator_id": variant["operator_id"],
        "hypothesis": variant.get("hypothesis"),
        "note": variant.get("note", ""),
    }
    try:
        for path in paths:
            path.write_text(source, encoding="utf-8", newline="\n")
        v_rc, v_s, v_out = pytest_rc(trees[0], case["relpath"], timeout)
        f_rc, f_s, f_out = pytest_rc(trees[1], case["relpath"], timeout)
    finally:
        for path in paths:
            path.unlink(missing_ok=True)
    leftover = [str(p) for p in paths if p.exists()]
    decision = gate_decision(v_rc, f_rc)
    record.update(
        {
            "vulnerable_rc": v_rc,
            "fixed_rc": f_rc,
            "vulnerable_s": v_s,
            "fixed_s": f_s,
            "decision": decision,
            "hypothesis_match": decision == variant.get("hypothesis"),
            "leftover_files": leftover,
            "vulnerable_tail": v_out,
            "fixed_tail": f_out,
        }
    )
    return record


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workspace-root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--only", help="Yalnizca bu CVE")
    args = ap.parse_args()
    root = Path(args.workspace_root)
    variants = [v for v in PILOT_VARIANTS if not args.only or v["cve_id"] == args.only]
    results = []
    for variant in variants:
        print(f"[+] {variant['cve_id']} {variant['variant_id']}", flush=True)
        rec = run_variant(root / variant["cve_id"], variant, args.timeout)
        print(f"    vuln_rc={rec['vulnerable_rc']} fixed_rc={rec['fixed_rc']} -> {rec['decision']}", flush=True)
        results.append(rec)
    out = Path(args.out)
    out.write_text(json.dumps(results, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    matched = sum(1 for r in results if r["hypothesis_match"])
    print(f"{len(results)} varyant, hipotez tutan {matched} -> {out}")


if __name__ == "__main__":
    main()
