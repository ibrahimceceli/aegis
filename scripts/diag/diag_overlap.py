"""Konteynerde calisir. Her ornek icin baseline_test_files ile new_test_files cakisiyor mu?

Cakisma varsa: aday dizinde fonksiyonel kosu exploit testini de calistirir
(ayni dosya icinde hem eski hem yeni testler olabilir).
Cikti: TSV (stdout).
"""
import json
import os
import sys
from pathlib import Path

W = Path(os.environ.get("AEGIS_VUL4PY_ROOT", "/mnt/data/ngoctanbui/vul4py/vul4py_v2"))
ok_file = Path(sys.argv[1]) if len(sys.argv) > 1 else None
ok = set(ok_file.read_text().split()) if ok_file else None

print("cve\tn_base\tn_new\toverlap\tbase_cmd\texploit_cmd")
for meta_path in sorted((W / "workspaces").glob("*/meta.json")):
    cve = meta_path.parent.name
    if ok is not None and cve not in ok:
        continue
    m = json.loads(meta_path.read_text(encoding="utf-8"))
    base = m.get("baseline_test_files", [])
    new = m.get("new_test_files", [])
    ov = sorted(set(base) & set(new))
    print(
        f"{cve}\t{len(base)}\t{len(new)}\t{','.join(ov) or '-'}"
        f"\t{m.get('functional_test_cmd_base', '')}\t{m.get('exploit_test_cmd_base', '')}"
    )
