"""Konteynerde calisir. ESKI (vulnerable HEAD) baseline test dosyalarini GERCEK duzeltilmis
kaynaga (fixed/) karsi kosar. Orada basarisiz olan testler = duzeltmenin kendisi tarafindan
gecersiz kilinmis testler (gold diff artefakti degil).

Kullanim: python3 probe_old_tests_on_fixed.py ID1 ID2 ...
Cikti   : her CVE icin basarisiz test kimlikleri (stdout) ve
          /tmp/old_tests_on_fixed/<id>.txt
"""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

W = Path(os.environ.get("AEGIS_VUL4PY_ROOT", "/mnt/data/ngoctanbui/vul4py/vul4py_v2"))
WS = W / "workspaces"
VUL4PY = W / "scripts" / "vul4py.py"
OUT = Path("/tmp/old_tests_on_fixed")
OUT.mkdir(exist_ok=True)


def run(args):
    return subprocess.run(
        [sys.executable, str(VUL4PY), "--workspace-root", str(WS)] + args,
        capture_output=True, text=True,
    )


for vid in sys.argv[1:]:
    case = WS / vid
    meta = json.loads((case / "meta.json").read_text(encoding="utf-8"))
    dst = "oldtests_probe"
    shutil.rmtree(case / dst, ignore_errors=True)
    cp = run(["--cve-id", vid, "fork", "--src", "fixed", "--dst", dst])
    if cp.returncode != 0:
        print(f"=== {vid}: fork basarisiz\n{cp.stderr[-300:]}")
        continue
    replaced = []
    for rel in meta.get("baseline_test_files", []):
        show = subprocess.run(
            ["git", "-C", str(case / "vulnerable"), "show", f"HEAD:{rel}"],
            capture_output=True,
        )
        if show.returncode == 0:
            p = case / dst / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(show.stdout)
            replaced.append(rel)
    run(["--cve-id", vid, "functional", "--target", dst])
    log = case / "logs" / f"functional_{dst}.log"
    fails = []
    if log.exists():
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            m = re.match(r"^(FAILED|ERROR) (.+?)( - .*)?$", line)
            if m:
                fails.append(m.group(2))
    fails = sorted(set(fails))
    (OUT / f"{vid}.txt").write_text("\n".join(fails) + ("\n" if fails else ""), encoding="utf-8")
    print(f"=== {vid}: eski testler {len(replaced)} dosya, fixed kaynakta basarisiz: {len(fails)}")
    for f in fails:
        print("  ", f)
    shutil.rmtree(case / dst, ignore_errors=True)
