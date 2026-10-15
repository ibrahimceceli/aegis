"""Konteynerde calisir: vulnerable ile fixed arasinda hangi dosyalar farkli?"""
import os
import subprocess
import sys

W = os.environ.get("AEGIS_VUL4PY_ROOT", "/mnt/data/ngoctanbui/vul4py/vul4py_v2") + "/workspaces"
for vid in sys.argv[1:]:
    out = subprocess.run(
        ["diff", "-rq", "-x", ".git", "-x", "__pycache__", "-x", ".venv", "-x", "*.pyc",
         "-x", "*.egg-info", "-x", "backported_support", "vulnerable", "fixed"],
        cwd=f"{W}/{vid}", capture_output=True, text=True, errors="replace",
    ).stdout.splitlines()
    print(f"== {vid}: {len(out)} farkli dosya")
    for ln in out[:25]:
        print("  ", ln.replace("vulnerable/", "V/").replace("fixed/", "F/")[:150])
