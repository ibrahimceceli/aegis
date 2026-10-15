"""Konteynerde calisir: verilen orneklerin son tarama zamani ve sonucu.

Kullanim: python3 rescan_status.py ID1 ID2 ...
Her ornek icin functional_fixed.log degisme saati ve junit/rc ozeti (varsa).
"""
import datetime
import os
import sys
from pathlib import Path

W = Path(os.environ.get("AEGIS_VUL4PY_ROOT", "/mnt/data/ngoctanbui/vul4py/vul4py_v2")) / "workspaces"
for vid in sys.argv[1:]:
    lg = W / vid / "logs"
    f = lg / "functional_fixed.log"
    when = (
        datetime.datetime.fromtimestamp(f.stat().st_mtime).strftime("%H:%M:%S")
        if f.exists() else "-"
    )
    tail = ""
    if f.exists():
        lines = f.read_text(errors="replace").strip().splitlines()
        tail = (lines[-1] if lines else "")[:110]
    print(f"{vid:22s} {when}  {tail}")
