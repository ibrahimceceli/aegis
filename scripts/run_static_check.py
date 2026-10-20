"""Doğrulayıcının 6. adımı: statik yeniden analiz (Semgrep), konteynerde.

Her yama için: yamanın değiştirdiği .py dosyaları zafiyetli ağaçtan geçici bir
dizine kopyalanır, yama yalnız kopyaya uygulanır, iki sürüm aynı Semgrep ve aynı
kural dosyalarıyla taranır. Karar aegis/static_check.py'de (clean / new_critical /
infra_error). Vul4Py ağaçlarına yazılmaz.

Kullanim (konteyner, AEGIS kopyasının kökünden):
  python3 scripts/run_static_check.py \
      --semgrep /opt/aegis-semgrep/bin/semgrep \
      --rules p/python=/opt/aegis-semgrep/rules/python.yml \
      --rules p/security-audit=/opt/aegis-semgrep/rules/security-audit.yml \
      --jobs data/results/pv/jobs/jobs.tsv --gold

Girdiler:
  --jobs   : export_pv_jobs.py'nin jobs.tsv'si; diff'ler yanındaki <gen_id>.diff.
             sha256 jobs.tsv ile tutmazsa o iş ölçülmez (infra_error).
  --gold   : data/results/patch_variants_controls.tsv'deki gold örnekleri;
             diff $AEGIS_VUL4PY_ROOT/runs/gold2/<cve>/patch.diff (controls.py).
Cikti: data/results/static/<gen_id>.json ve gold_<cve>.json. Gold kayıtlarında
generation_id yoktur; scripts/import_static_check.py onları reddeder.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis import static_check as sc  # noqa: E402
from aegis.static_check import PatchApplyError  # noqa: E402

DEFAULT_W = os.environ.get("AEGIS_VUL4PY_ROOT", "/mnt/data/ngoctanbui/vul4py/vul4py_v2")
SCHEMA = "aegis-static-v1"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


_RULE_ID = re.compile(rb"^\s*-?\s*id:\s*\S", re.MULTILINE)


def count_rules(data: bytes) -> int:
    """Kural dosyasındaki kural sayısı. 0 ise dosya boş ya da yanlış: Semgrep
    kuralsız koşup hiç bulgu vermez ve karar sessizce clean olurdu.

    Kayıt deposu dosyayı JSON (YAML'ın alt kümesi) ya da blok YAML olarak
    verebilir: JSON ise `rules` listesinin uzunluğu, değilse `id:` satırları.
    """
    try:
        rules = json.loads(data).get("rules")
    except (ValueError, AttributeError):
        return len(_RULE_ID.findall(data))
    return len(rules) if isinstance(rules, list) else 0


def rules_digest(rulesets: Sequence[Dict[str, str]]) -> str:
    """Kural setlerinin (ad, dosya sha256) ikililerinin özeti; sıradan bağımsız."""
    lines = sorted(f"{r['name']}\t{r['sha256']}\n" for r in rulesets)
    return sha256_bytes("".join(lines).encode())


def oracle_version(semgrep_version: str, digest: str) -> str:
    return f"semgrep-{semgrep_version}/{digest[:12]}"


def semgrep_version(semgrep: str) -> str:
    out = subprocess.run([semgrep, "--version"], capture_output=True, text=True,
                         timeout=120, check=True)
    return out.stdout.strip().splitlines()[-1].strip()


def run_semgrep(
    semgrep: str, rule_files: Sequence[str], tree: Path, files: Sequence[str], timeout: int
) -> Tuple[Optional[Dict[str, Any]], Optional[int], str]:
    """tree altında files'ı tarar. Döner: (JSON ya da None, dönüş kodu, stderr sonu)."""
    # Boş .semgrepignore Semgrep'in varsayılan yok sayma listesini (tests/ vb.) kapatır.
    (tree / ".semgrepignore").write_text("", encoding="utf-8")
    out = tree.parent / f"{tree.name}.semgrep.json"
    cmd = [semgrep, "scan", "--json", "--output", str(out), "--metrics=off",
           "--disable-version-check", "--no-git-ignore", "--jobs", "1",
           "--timeout", "120"]
    for r in rule_files:
        cmd += ["--config", r]
    cmd += list(files)
    env = dict(os.environ, SEMGREP_SEND_METRICS="off", SEMGREP_ENABLE_VERSION_CHECK="0")
    try:
        proc = subprocess.run(cmd, cwd=tree, capture_output=True, text=True,
                              errors="replace", timeout=timeout, env=env)
    except subprocess.TimeoutExpired as exc:
        return None, None, f"zaman asimi: {exc}"
    js = None
    if out.is_file():
        try:
            js = json.loads(out.read_text(encoding="utf-8"))
        except ValueError:
            js = None
    return js, proc.returncode, proc.stderr[-2000:]


def scan(semgrep, rule_files, tree: Path, files: Sequence[str], timeout: int) -> Dict[str, Any]:
    sources = sc.read_sources(tree, files)
    if not sources:
        result = sc.scan_version(sources, None, None)
        result["stderr_tail"] = ""
        return result
    js, rc, tail = run_semgrep(semgrep, rule_files, tree, sorted(sources), timeout)
    result = sc.scan_version(sources, js, rc)
    result["stderr_tail"] = tail
    return result


def check_one(
    *, label: str, kind: str, cve_id: str, generation_id: Optional[int], src: Path,
    diff_path: Path, expected_sha: Optional[str], tool: Dict[str, Any], semgrep: str,
    rule_files: Sequence[str], timeout: int,
) -> Dict[str, Any]:
    record: Dict[str, Any] = {
        "schema": SCHEMA, "label": label, "kind": kind, "cve_id": cve_id,
        "generation_id": generation_id, **tool,
        "diff_path": str(diff_path), "diff_sha256": None, "scanned_files": [],
        "apply_ok": None, "apply_error": None, "vulnerable": None, "patched": None,
    }

    def fail(problem: str) -> Dict[str, Any]:
        record.update(new_findings=[], new_severity_counts={}, n_new_critical=0,
                      problems=[problem], decision="infra_error")
        return record

    if not diff_path.is_file():
        return fail(f"diff yok: {diff_path}")
    raw = diff_path.read_bytes()
    record["diff_sha256"] = sha256_bytes(raw)
    if expected_sha is not None and record["diff_sha256"] != expected_sha:
        return fail(f"diff sha256 jobs.tsv ile farkli ({expected_sha[:12]})")
    if not src.is_dir():
        return fail(f"zafiyetli agac yok: {src}")
    diff = raw.decode("utf-8")
    with tempfile.TemporaryDirectory(prefix="aegis-static-") as tmp:
        try:
            files, vdir, pdir = sc.prepare_versions(src, diff, Path(tmp) / "work")
        except PatchApplyError as exc:
            record["apply_ok"] = False
            record["apply_error"] = str(exc)
            return fail("yama kopyada uygulanamadi")
        record["apply_ok"] = True
        record["scanned_files"] = files
        record["vulnerable"] = scan(semgrep, rule_files, vdir, files, timeout)
        record["patched"] = scan(semgrep, rule_files, pdir, files, timeout)
    record.update(sc.evaluate(record["vulnerable"], record["patched"]))
    return record


def load_jobs(path: Path) -> List[Dict[str, str]]:
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def gold_cves(controls_tsv: Path) -> List[str]:
    with open(controls_tsv, encoding="utf-8", newline="") as f:
        return sorted({r["cve_id"] for r in csv.DictReader(f, delimiter="\t")
                       if r["control"] == "gold"})


def parse_rules(specs: Sequence[str]) -> List[Tuple[str, Path]]:
    out = []
    for s in specs:
        name, sep, path = s.partition("=")
        if not sep:
            raise SystemExit(f"--rules AD=YOL bekleniyor: {s}")
        out.append((name, Path(path)))
    names = sorted(n for n, _ in out)
    if names != sorted(sc.RULESETS):
        raise SystemExit(f"kural setleri {names}, karar {sorted(sc.RULESETS)}")
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--semgrep", default="semgrep")
    ap.add_argument("--rules", action="append", required=True, help="AD=YOL, ör. p/python=python.yml")
    ap.add_argument("--jobs", help="LLM yamalari: jobs.tsv (yaninda <gen_id>.diff)")
    ap.add_argument("--gold", action="store_true", help="gold kontrol yamalarini da tara")
    ap.add_argument("--controls-tsv", default=str(ROOT / "data" / "results" / "patch_variants_controls.tsv"))
    ap.add_argument("--gold-dir", help="varsayilan $AEGIS_VUL4PY_ROOT/runs/gold2")
    ap.add_argument("--vul4py-root", default=DEFAULT_W)
    ap.add_argument("--out-dir", default=str(ROOT / "data" / "results" / "static"))
    ap.add_argument("--timeout", type=int, default=900, help="Semgrep kosusu basina sn")
    args = ap.parse_args()
    if not args.jobs and not args.gold:
        raise SystemExit("--jobs ya da --gold gerekli")

    rules = parse_rules(args.rules)
    rulesets = []
    for name, path in rules:
        data = path.read_bytes()
        n = count_rules(data)
        if n == 0:
            raise SystemExit(f"{name}: {path} icinde kural yok")
        rulesets.append({"name": name, "file": path.name, "sha256": sha256_bytes(data),
                         "n_rules": n})
    digest = rules_digest(rulesets)
    version = semgrep_version(args.semgrep)
    tool = {"semgrep_version": version, "rulesets": rulesets, "rules_digest": digest,
            "oracle_version": oracle_version(version, digest)}
    print(f"semgrep {version}; kurallar {digest[:12]}; "
          + ", ".join(f"{r['name']}={r['sha256'][:12]} ({r['n_rules']} kural)" for r in rulesets))

    W = Path(args.vul4py_root)
    gold_dir = Path(args.gold_dir) if args.gold_dir else W / "runs" / "gold2"
    todo = []
    if args.jobs:
        jobs_path = Path(args.jobs)
        for j in load_jobs(jobs_path):
            todo.append(dict(label=j["gen_id"], kind="llm", cve_id=j["cve_id"],
                             generation_id=int(j["gen_id"]),
                             diff_path=jobs_path.parent / f"{j['gen_id']}.diff",
                             expected_sha=j["diff_sha256"]))
    if args.gold:
        for cve in gold_cves(Path(args.controls_tsv)):
            todo.append(dict(label=f"gold_{cve}", kind="gold", cve_id=cve, generation_id=None,
                             diff_path=gold_dir / cve / "patch.diff", expected_sha=None))

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    rule_files = [str(p) for _, p in rules]
    n_infra = 0
    for job in todo:
        record = check_one(src=W / "workspaces" / job["cve_id"] / "vulnerable", tool=tool,
                           semgrep=args.semgrep, rule_files=rule_files,
                           timeout=args.timeout, **job)
        out = out_dir / f"{job['label']}.json"
        out.write_bytes((json.dumps(record, ensure_ascii=False, indent=1) + "\n").encode("utf-8"))
        n_infra += record["decision"] == "infra_error"
        v, p = record["vulnerable"] or {}, record["patched"] or {}
        print(f"{job['label']} {job['cve_id']}: {record['decision']} "
              f"dosya={len(record['scanned_files'])} "
              f"zafiyetli={v.get('severity_counts')} yamali={p.get('severity_counts')} "
              f"yeni={record['new_severity_counts']}"
              + (f" sorun={record['problems']}" if record["problems"] else ""))
    print(f"ALL_DONE is={len(todo)} infra_error={n_infra}")


if __name__ == "__main__":
    main()
