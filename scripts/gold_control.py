"""Konteyner icinde calisir: resmi (gold) duzeltmeyi yama olarak uretir.

vulnerable/ ve fixed/ arasindaki farkin test OLMAYAN kismini
runs/<agent>/<id>/patch.diff olarak yazar. Boylece evaluate.py hattinin
dogrulugu sinanir: gold yama "plausible" cikmali.
"""
import os
import re
import subprocess
import sys

W = os.environ.get("AEGIS_VUL4PY_ROOT", "/mnt/data/ngoctanbui/vul4py/vul4py_v2")
AGENT = "gold"
TEST_RE = re.compile(r"(^|/)(tests?|testing)(/|$)|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$")


def gold_patch(vid: str) -> str:
    ws = f"{W}/workspaces/{vid}"
    out = subprocess.run(
        ["diff", "-ruN", "-x", ".git", "-x", "__pycache__", "-x", "*.pyc",
         "-x", "*.egg-info", "vulnerable", "fixed"],
        cwd=ws, capture_output=True, text=True, errors="replace",
    ).stdout
    chunks = re.split(r"(?m)^(?=diff -ruN )", out)
    keep = []
    for ch in chunks:
        if not ch.strip():
            continue
        m = re.search(r"(?m)^\+\+\+ fixed/(\S+)", ch)
        if not m:
            continue
        path = m.group(1)
        if TEST_RE.search(path) or not path.endswith(".py"):
            continue
        # vulnerable/ icinde harness'in biraktigi ekstra kopyalar olabilir
        # (ornek: backported_support/); fixed'da karsiligi yoksa silme yamasi olur.
        if path.startswith("backported_support/"):
            continue
        if re.search(r"(?m)^\+\+\+ fixed/\S+\s+1970-01-01", ch):
            continue  # fixed tarafinda dosya yok = silme, yamaya alma
        ch = re.sub(r"(?m)^--- vulnerable/", "--- a/", ch)
        ch = re.sub(r"(?m)^\+\+\+ fixed/", "+++ b/", ch)
        ch = re.sub(r"(?m)^diff -ruN .*\n", "", ch)
        keep.append(ch)
    return "".join(keep)


def main() -> None:
    for vid in sys.argv[1:]:
        d = f"{W}/runs/{AGENT}/{vid}"
        os.makedirs(d, exist_ok=True)
        p = gold_patch(vid)
        with open(f"{d}/patch.diff", "w", newline="\n") as f:
            f.write(p)
        print(vid, "patch bytes:", len(p))


if __name__ == "__main__":
    main()
