"""Konteynerde calisir. 'vulnerable' calisma agaci git HEAD'den sapmis mi?

Sapma varsa (ozellikle new_test_files'ta), aday dizinleri (vulnerable'dan kopyalandigi icin)
exploit testini iceriyor demektir.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

W = Path(os.environ.get("AEGIS_VUL4PY_ROOT", "/mnt/data/ngoctanbui/vul4py/vul4py_v2"))
ids = Path(sys.argv[1]).read_text().split()

print("cve\tdirty_files\tdirty_new_test_files\tuntracked_tests\thas_git")
for cve in ids:
    case = W / "workspaces" / cve
    vdir = case / "vulnerable"
    meta = json.loads((case / "meta.json").read_text(encoding="utf-8"))
    new = set(meta.get("new_test_files", []))
    if not (vdir / ".git").exists():
        print(f"{cve}\t?\t?\t?\tno")
        continue
    out = subprocess.run(
        ["git", "-C", str(vdir), "status", "--porcelain", "--untracked-files=normal"],
        capture_output=True, text=True,
    ).stdout.splitlines()
    mod = [l[3:] for l in out if not l.startswith("??")]
    unt = [l[3:] for l in out if l.startswith("??")]
    dirty_new = sorted(set(mod) & new)
    unt_tests = [u for u in unt if "test" in u.lower() and ".venv" not in u][:3]
    print(f"{cve}\t{len(mod)}\t{','.join(dirty_new) or '-'}\t{','.join(unt_tests) or '-'}\tyes")
