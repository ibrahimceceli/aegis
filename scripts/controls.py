"""Konteynerde calisir: kontrol yamalari uretir (hat dogrulamasi).

  gold2 : vulnerable -> fixed farkinin test-olmayan .py kismi (difflib ile, git apply uyumlu)
  noop  : degisen ilk .py dosyanin basina tek yorum satiri (davranis degismez)

Kullanim: python3 controls.py ID1 ID2 ...
Cikti  : runs/<agent>/<id>/patch.diff ve runs/jobs.txt
"""
import difflib
import os
import re
import subprocess
import sys

W = os.environ.get("AEGIS_VUL4PY_ROOT", "/mnt/data/ngoctanbui/vul4py/vul4py_v2")
TEST_RE = re.compile(r"(^|/)(tests?|testing)(/|$)|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$")
SKIP_DIRS = ("backported_support/", "backported_tests/")


def changed_py_files(ws):
    out = subprocess.run(
        ["diff", "-rq", "-x", ".git", "-x", "__pycache__", "-x", ".venv", "-x", "*.pyc",
         "-x", "*.egg-info", "-x", "backported_support", "-x", "backported_tests",
         "-x", ".pytest_cache", "vulnerable", "fixed"],
        cwd=ws, capture_output=True, text=True, errors="replace",
    ).stdout.splitlines()
    files = []
    added = []
    for ln in out:
        m = re.match(r"Files vulnerable/(\S+) and fixed/\S+ differ", ln)
        if m:
            p = m.group(1)
            if p.endswith(".py") and not TEST_RE.search(p) and not p.startswith(SKIP_DIRS):
                files.append(p)
            continue
        # Duzeltmenin ekledigi YENI dosyalar/dizinler ("Only in fixed/<dizin>: <ad>").
        # Onceden atlaniyordu: yeni kaynak modulu gerektiren duzeltmelerde gold eksik kaliyordu.
        m = re.match(r"Only in fixed(?:/(\S+))?: (.+)$", ln)
        if m:
            rel = f"{m.group(1)}/{m.group(2)}" if m.group(1) else m.group(2)
            full = os.path.join(ws, "fixed", rel)
            cand = []
            if os.path.isdir(full):
                for root, dirs, fs in os.walk(full):
                    dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git", ".venv")]
                    for fn in fs:
                        cand.append(os.path.relpath(os.path.join(root, fn), os.path.join(ws, "fixed")).replace(os.sep, "/"))
            else:
                cand.append(rel)
            for p in cand:
                if p.endswith(".py") and not TEST_RE.search(p) and not p.startswith(SKIP_DIRS):
                    added.append(p)
    return sorted(files), sorted(set(added))


def read(p):
    with open(p, encoding="utf-8", errors="replace", newline="") as f:
        return f.read()


def udiff(path, a, b):
    return "".join(difflib.unified_diff(
        a.splitlines(keepends=True), b.splitlines(keepends=True),
        fromfile=f"a/{path}", tofile=f"b/{path}", n=3))


jobs = []
for vid in sys.argv[1:]:
    ws = f"{W}/workspaces/{vid}"
    files, added = changed_py_files(ws)
    if not files and not added:
        print(vid, "degisen test-olmayan .py yok -> atlandi")
        continue
    gold = "".join(udiff(p, read(f"{ws}/vulnerable/{p}"), read(f"{ws}/fixed/{p}")) for p in files)
    # Yeni dosyalar: /dev/null'dan olusturma diff'i (git apply uyumlu)
    for p in added:
        body = read(f"{ws}/fixed/{p}")
        gold += "".join(difflib.unified_diff(
            [], body.splitlines(keepends=True), fromfile="/dev/null", tofile=f"b/{p}", n=3))
    if not files:
        print(vid, "yalnizca yeni dosya var; noop kontrolu atlandi, gold uretildi")
        first = None
    else:
        first = files[0]
    pairs = [("gold2", gold)]
    if first is not None:
        src = read(f"{ws}/vulnerable/{first}")
        pairs.append(("noop", udiff(first, src, "# aegis-noop-control\n" + src)))
    for agent, patch in pairs:
        d = f"{W}/runs/{agent}/{vid}"
        os.makedirs(d, exist_ok=True)
        with open(f"{d}/patch.diff", "w", newline="\n") as f:
            f.write(patch)
        jobs.append(f"{agent} {vid}\n")
    print(vid, "gold bytes:", len(gold), "dosya:", len(files))
with open(f"{W}/runs/jobs.txt", "w", newline="\n") as f:
    f.writelines(jobs)
print("jobs:", len(jobs))
