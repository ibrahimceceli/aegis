"""Varyant kabul kapisini kosturur. KONTEYNER ICINDE calisir.

Resmi test dosyasina ve vulnerable/fixed kaynak agacina dokunmaz. Varyant,
tests/_aegis_variant_gate.py olarak yazilir, pytest o dosyayla sinirli kalir,
dosya finally ile silinir.

Kullanim (konteyner, PYTHONPATH proje kokunu gosterir):
  python3 scripts/run_variant_gate.py \
      --workspace-root /mnt/data/ngoctanbui/vul4py/vul4py_v2/workspaces \
      --out /tmp/gate_pilot_results.json \
      --which pilot

  python3 scripts/run_variant_gate.py \
      --workspace-root /mnt/data/ngoctanbui/vul4py/vul4py_v2/workspaces \
      --out /tmp/gate_catalog_results.json \
      --which catalog

  --db data/aegis.db ile her karar ayrica SQLite gate_results tablosuna yazilir
  (run_label varsayilan olarak --which). JSON yazimi her durumda surer.

  --repeat N her varyanti N kez kosar (flaky orani; plan 6.3.1). Kayitlar "repeat"
  alanini tasir; SQLite'ta run_label "<etiket>-r<i>" olur.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis import db as aegis_db  # noqa: E402
from aegis.variant_gate import (  # noqa: E402
    CASES,
    CATALOG_VARIANTS,
    PILOT_VARIANTS,
    REST_VARIANTS,
    classify_failure,
    forget_bytecode,
    gate_decision,
    isolated_pytest_env,
    render_variant_test,
)

VARIANT_SETS = {
    "pilot": PILOT_VARIANTS,
    "catalog": CATALOG_VARIANTS,
    "rest": REST_VARIANTS,
}


def junit_failure_text(junit_path: Path) -> str:
    """junitxml'deki ilk failure/error icin 'mesaj + govde' birlestir. Yoksa bos.

    classify_failure, pytest kuyruguyla ayni bicimi okudugundan message/text dogrudan verilir.
    """
    try:
        root = ET.parse(junit_path).getroot()
    except (ET.ParseError, OSError):
        return ""
    for case in root.iter("testcase"):
        for tag in ("failure", "error"):
            node = case.find(tag)
            if node is not None:
                parts = [node.get("message") or "", node.text or ""]
                return "\n".join(p for p in parts if p.strip())
    return ""


def pytest_rc(proj: Path, relpath: str, timeout: int) -> tuple[int, float, str, str]:
    """(rc, saniye, son cikti, junit_failure_metni). rc=124 zaman asimi, rc=-1 python yok."""
    python = proj / ".venv" / "bin" / "python"
    if not python.is_file():
        return -1, 0.0, f"venv python yok: {python}", ""
    env = isolated_pytest_env(proj)
    forget_bytecode(proj, relpath)
    junit = Path(tempfile.gettempdir()) / f"aegis_junit_{os.getpid()}_{int(time.time()*1000)}.xml"
    junit.unlink(missing_ok=True)
    start = time.time()
    proc = subprocess.Popen(
        [str(python), "-m", "pytest", "-q", "--tb=line", f"--junitxml={junit}", relpath],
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
    junit_text = junit_failure_text(junit) if junit.exists() else ""
    junit.unlink(missing_ok=True)
    return rc, round(time.time() - start, 3), out[-2000:], junit_text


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
        v_rc, v_s, v_out, v_junit = pytest_rc(trees[0], case["relpath"], timeout)
        f_rc, f_s, f_out, f_junit = pytest_rc(trees[1], case["relpath"], timeout)
    finally:
        for path in paths:
            path.unlink(missing_ok=True)
    leftover = [str(p) for p in paths if p.exists()]
    # Basarisizlik turunu junit mesajindan cikar; junit bossa (timeout vb.) pytest kuyruguna dus.
    vulnerable_failure = classify_failure(v_junit or v_out)
    fixed_failure = classify_failure(f_junit or f_out)
    positive_failure = case.get("positive_failure")
    decision = gate_decision(v_rc, f_rc, vulnerable_failure, positive_failure)
    record.update(
        {
            "vulnerable_rc": v_rc,
            "fixed_rc": f_rc,
            "vulnerable_s": v_s,
            "fixed_s": f_s,
            "decision": decision,
            "hypothesis_match": decision == variant.get("hypothesis"),
            "positive_failure": positive_failure,
            "vulnerable_failure": {k: vulnerable_failure[k] for k in ("category", "token", "summary")},
            "fixed_failure": {k: fixed_failure[k] for k in ("category", "token", "summary")},
            "leftover_files": leftover,
            "vulnerable_tail": v_out,
            "fixed_tail": f_out,
        }
    )
    return record


def log_record(conn, rec: dict, run_label: str, git_commit) -> None:
    """Bir runner kaydini gate_results'a yazar. Ayni etiketle yeniden kosu eskisinin yerine gecer."""
    aegis_db.log_gate_result(
        conn,
        run_label=run_label,
        cve_id=rec["cve_id"],
        variant_id=rec["variant_id"],
        operator_id=rec.get("operator_id") or "",
        decision=rec["decision"],
        hypothesis=rec.get("hypothesis"),
        vulnerable_rc=rec.get("vulnerable_rc"),
        fixed_rc=rec.get("fixed_rc"),
        vulnerable_failure=rec.get("vulnerable_failure"),
        fixed_failure=rec.get("fixed_failure"),
        vulnerable_s=rec.get("vulnerable_s"),
        fixed_s=rec.get("fixed_s"),
        error=rec.get("error"),
        source="run",
        git_commit=git_commit,
        replace=True,
    )


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workspace-root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--only", help="Yalnizca bu CVE")
    ap.add_argument("--which", choices=sorted(VARIANT_SETS), default="pilot")
    ap.add_argument("--db", help="Kararlari ayrica bu SQLite dosyasina yaz (gate_results)")
    ap.add_argument("--run-label", help="gate_results.run_label (varsayilan: --which)")
    ap.add_argument("--repeat", type=int, default=1, help="Her varyanti N kez kos")
    args = ap.parse_args()
    conn = aegis_db.connect(args.db) if args.db else None
    run_label = args.run_label or args.which
    git_commit = aegis_db.current_git_commit() if conn is not None else None
    root = Path(args.workspace_root)
    selected = VARIANT_SETS[args.which]
    variants = [v for v in selected if not args.only or v["cve_id"] == args.only]
    out = Path(args.out)
    results: list = []

    def flush() -> None:
        """Her varyanttan sonra artimli yaz: kosu yarida kesilse de sonuclar diskte kalir."""
        out.write_text(json.dumps(results, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")

    for rep, variant in ((r, v) for r in range(1, args.repeat + 1) for v in variants):
        print(f"[+] r{rep} {variant['cve_id']} {variant['variant_id']}", flush=True)
        try:
            rec = run_variant(root / variant["cve_id"], variant, args.timeout)
        except Exception as exc:  # tek varyantin hatasi kosuyu durdurmasin
            rec = {
                "cve_id": variant["cve_id"],
                "variant_id": variant["variant_id"],
                "operator_id": variant.get("operator_id"),
                "hypothesis": variant.get("hypothesis"),
                "note": variant.get("note", ""),
                "decision": "infra_error",
                "hypothesis_match": False,
                "error": f"{type(exc).__name__}: {exc}",
            }
            print(f"    HATA: {rec['error']} -> infra_error", flush=True)
        else:
            print(f"    vuln_rc={rec['vulnerable_rc']} fixed_rc={rec['fixed_rc']} -> {rec['decision']}", flush=True)
        rec["repeat"] = rep
        results.append(rec)
        flush()
        if conn is not None:
            label = run_label if args.repeat == 1 else f"{run_label}-r{rep}"
            log_record(conn, rec, label, git_commit)
    matched = sum(1 for r in results if r.get("hypothesis_match"))
    print(f"{len(results)} varyant, hipotez tutan {matched} -> {out}")


if __name__ == "__main__":
    main()
