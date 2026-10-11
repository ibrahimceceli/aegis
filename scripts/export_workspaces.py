"""Vul4Py çalışma alanlarından istem üretimi için gereken veriyi dışa aktarır.

KONTEYNER İÇİNDE çalışır (yalnızca standart kütüphane). Her örnek için:
  - zafiyetli sürümdeki değişen kaynak dosyalar (new_code_files) ve tam içerikleri,
  - düzeltme commit'inin değiştirdiği satır aralıkları (zafiyetli sürüm tarafı).

DİKKAT: Düzeltmenin KENDİSİ (diff içeriği) dışa aktarılmaz; yalnızca hangi satır
aralıklarının değiştiği (hata konumu) aktarılır. Bu, "hata konumu verilir" baseline
kararıyla uyumludur ve yamanın kendisini sızdırmaz.

Kullanım (konteyner içinde):
  python3 scripts/export_workspaces.py --workspace-root workspaces --out export.jsonl
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def changed_ranges(fixed_dir: Path, parent: str, fix: str, path: str) -> list[list[int]]:
    cp = subprocess.run(
        ["git", "-C", str(fixed_dir), "diff", "-U0", parent, fix, "--", path],
        capture_output=True, text=True,
    )
    ranges: list[list[int]] = []
    for line in cp.stdout.splitlines():
        m = HUNK.match(line)
        if not m:
            continue
        start = int(m.group(1))
        count = int(m.group(2)) if m.group(2) is not None else 1
        if count == 0:  # saf ekleme: start satırından sonra eklenmiş
            s = max(start, 1)
            ranges.append([s, s])
        else:
            ranges.append([start, start + count - 1])
    return ranges


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workspace-root", type=Path, default=Path("workspaces"))
    ap.add_argument("--out", type=Path, default=Path("export.jsonl"))
    args = ap.parse_args()

    n = 0
    with open(args.out, "w", encoding="utf-8") as out:
        for meta_path in sorted(args.workspace_root.glob("*/meta.json")):
            case = meta_path.parent
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            parent = meta.get("vulnerable_ref") or meta["versions"]["vulnerable"]["git_ref"]
            fix = meta.get("fixed_ref") or meta["fix_commit"]
            files = []
            for rel in meta.get("new_code_files", []):
                p = case / "vulnerable" / rel
                if not p.is_file():
                    continue  # düzeltmede eklenen yeni dosya; zafiyetli sürümde yok
                content = p.read_text(encoding="utf-8", errors="replace")
                files.append({
                    "path": rel,
                    "content": content,
                    "changed_ranges": changed_ranges(case / "fixed", parent, fix, rel),
                })
            out.write(json.dumps({
                "vuln_id": case.name,
                "python_version": meta.get("python_version"),
                "files": files,
            }, ensure_ascii=False) + "\n")
            n += 1
    print(f"{n} ornek -> {args.out}")


if __name__ == "__main__":
    main()
