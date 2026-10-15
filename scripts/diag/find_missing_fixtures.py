"""Konteynerde calisir. Duzeltme (fixed/) ile zafiyetli (vulnerable/ git HEAD) arasinda,
TEST dizinlerinde eklenen/degisen '.py olmayan' dosyalari (fixture/veri) listeler.

Bunlar exploit testinin okuyabilecegi ama overlay'in (yalnizca new_test_files) tasimadigi dosyalardir.
Cikti: TSV; 'eksik' = aday (vulnerable HEAD) icinde yok veya icerik farkli.
Kullanim: python3 find_missing_fixtures.py <id_listesi_dosyasi>
"""
import os
import re
import subprocess
import sys
from pathlib import Path

W = Path(os.environ.get("AEGIS_VUL4PY_ROOT", "/mnt/data/ngoctanbui/vul4py/vul4py_v2")) / "workspaces"
# test dizini bilesenleri
TESTDIR = re.compile(r"(^|/)(tests?|testing|test_data|testdata|fixtures?|assets|data)(/|$)", re.I)


def git(args, cwd, binary=False):
    cp = subprocess.run(["git", "-C", str(cwd)] + args, capture_output=True)
    return cp.stdout if binary else cp.stdout.decode("utf-8", "replace")


print("cve\tdurum\tdosya")
for vid in Path(sys.argv[1]).read_text().split():
    v, f = W / vid / "vulnerable", W / vid / "fixed"
    vfiles = set(git(["ls-tree", "-r", "--name-only", "HEAD"], v).splitlines())
    ffiles = [p for p in git(["ls-files"], f).splitlines() if p]
    n = 0
    for p in ffiles:
        if p.endswith(".py") or not TESTDIR.search(p) or "/__pycache__/" in p or p.endswith(".pyc"):
            continue
        fp = f / p
        if not fp.is_file():
            continue
        if p not in vfiles:
            print(f"{vid}\tEKLENMIS\t{p}")
            n += 1
        else:
            vb = git(["show", f"HEAD:{p}"], v, binary=True)
            if vb != fp.read_bytes():
                print(f"{vid}\tDEGISMIS\t{p}")
                n += 1
    if n == 0:
        print(f"{vid}\t-\t-")
