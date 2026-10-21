"""Vul4Py çalışma alanlarından zafiyetli sürümün tam .py kaynağını dışa aktarır.

Hafta 5 iş 1 (kod özellik grafı için kaynak ağacı). İki kipi var:

1) Dışa aktarma: KONTEYNER İÇİNDE çalışır (yalnızca standart kütüphane).
   Kapsam: --coverage TSV'sinin `cve_id` sütunu (ölçülebilir 32 örnek,
   data/payloads/payload_coverage.tsv). Her örnek için <root>/<vuln_id>/vulnerable/
   altındaki bütün .py dosyaları bayt bayt <out>/<vuln_id>/<rel> yoluna kopyalanır.

   DİKKAT: Yalnız <case>/vulnerable/ ve <case>/meta.json'un varlığına bakılır.
   <case>/fixed/ dizini ve düzeltme diff'i HİÇ okunmaz, git çağrılmaz. Varyant ve
   payload_expr okunmaz (kapsam dosyasından yalnız `cve_id` sütunu alınır).

   Atlama kuralları (ölçümden önce yazıldı, 2026-10-21):
     - Adı SKIP_DIRS içinde olan dizinler (tam ad, büyük/küçük harf duyarlı):
       sürüm denetimi (.git, .hg, .svn), önbellek (__pycache__, .mypy_cache,
       .pytest_cache, .tox, .nox, .eggs), sanal ortam ve kurulu paketler
       (.venv, venv, site-packages, dist-packages), node_modules.
     - İçinde `pyvenv.cfg` bulunan her dizin (adı ne olursa olsun sanal ortam).
     - Sembolik bağlar (dosya ya da dizin) izlenmez ve kopyalanmaz; bir bağ
       vulnerable/ dışına (örn. ../fixed) işaret edebilir.
     - Yalnız adı `.py` ile biten normal dosyalar alınır.

   İşaret kuralları (yol ve ad sezgisi; ölçümden önce yazıldı, 2026-10-21).
   Karşılaştırma POSIX göreli yolun küçük harfe çevrilmiş parçaları üzerinde:
     - is_test = 1: dizin parçalarından biri TEST_DIRS içinde (test, tests,
       testing) ya da dosya adı `test_*.py`, `*_test.py`, `conftest.py`, `tests.py`.
     - is_vendor = 1: dizin parçalarından biri VENDOR_DIRS içinde (vendor,
       _vendor, vendored, third_party, third-party, thirdparty, extern, externals).
     İşaretli dosyalar yine dışa aktarılır; grafa alınıp alınmayacakları sonraki
     işte belirlenir.

   Çıktılar:
     <out>/<vuln_id>/<rel>  kopyalanan dosyalar
     <out>/manifest.tsv     vuln_id, path (POSIX), sha256 (ham bayt), n_lines,
                            is_test, is_vendor. (vuln_id, path) sırasına göre
                            dizili, UTF-8, LF satır sonu; aynı girdiyle bayt bayt aynı.
                            n_lines = b"\\n" sayısı (+1, dosya boş değilse ve
                            \\n ile bitmiyorsa).
     <out>/missing.tsv      vuln_id, reason. Workspace'i olmayan ya da .py dosyası
                            bulunmayan örnekler. Koşu durmaz, diğer örnekler aktarılır;
                            missing.tsv her zaman yazılır (boşsa yalnız başlık) ve
                            eksik varsa çıkış kodu 2 olur. Böylece hem dosya olarak
                            kayıt kalır hem de kabuk tarafında sessizce geçilmez.
   <out>/<vuln_id> önceden varsa betik durur (eski dosyalar karışmasın; silmez).

2) Doğrulama (--verify-export): ANA TARAFTA (Windows) çalışır. Dışa aktarılan
   ağacı iki yönden sınar:
     a) data/export/export.jsonl'deki (export_workspaces.py çıktısı) her değişen
        dosyanın `content` alanı, dışa aktarılan dosyanın metniyle aynı mı.
        export_workspaces.py dosyaları Path.read_text(encoding="utf-8",
        errors="replace") ile okuduğu için (geçersiz baytlar U+FFFD olur, satır
        sonları \\n'e çevrilir) karşılaştırma aynı çözümlemeyle METİN üzerinde
        yapılır; ham sha ile yapılamaz. Yalnız manifestteki örnekler sınanır.
     b) manifest.tsv'deki her satırın sha256'sı diskteki dosyayla aynı mı ve
        ağaçta manifestte olmayan .py dosyası var mı (konteynerden kopyalarken
        bozulma ya da eksik).
     c) --coverage verilirse kapsamdaki her kimlik manifestte var mı.
   Sonuç eşleşen/toplam olarak yazılır, eşleşmeyenler listelenir; hepsi eşleşirse
   çıkış kodu 0, değilse 1.

Kullanım:
  # konteyner içinde
  python3 export_sources.py --workspace-root workspaces \\
      --coverage payload_coverage.tsv --out src
  # ana tarafta
  .venv/Scripts/python.exe scripts/export_sources.py --verify-export \\
      data/export/export.jsonl --out data/src \\
      --coverage data/payloads/payload_coverage.tsv
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".tox", ".nox", ".eggs",
    ".venv", "venv", "site-packages", "dist-packages",
    "node_modules",
})
VENV_MARKER = "pyvenv.cfg"
TEST_DIRS = frozenset({"test", "tests", "testing"})
TEST_FILES = frozenset({"conftest.py", "tests.py"})
VENDOR_DIRS = frozenset({
    "vendor", "_vendor", "vendored",
    "third_party", "third-party", "thirdparty",
    "extern", "externals",
})

MANIFEST_COLS = ["vuln_id", "path", "sha256", "n_lines", "is_test", "is_vendor"]
MISSING_COLS = ["vuln_id", "reason"]


def read_scope(coverage: Path) -> list[str]:
    """Kapsam dosyasının yalnız `cve_id` sütununu okur; sıralı, tekrarsız."""
    with open(coverage, encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f, delimiter="\t")
        if reader.fieldnames is None or "cve_id" not in reader.fieldnames:
            raise SystemExit(f"{coverage}: `cve_id` sütunu yok")
        ids = [row["cve_id"].strip() for row in reader if row["cve_id"].strip()]
    if len(ids) != len(set(ids)):
        raise SystemExit(f"{coverage}: tekrarlanan cve_id var")
    return sorted(ids)


def is_test(rel: str) -> bool:
    parts = rel.lower().split("/")
    name = parts[-1]
    if any(p in TEST_DIRS for p in parts[:-1]):
        return True
    return (name in TEST_FILES or name.startswith("test_")
            or name.endswith("_test.py"))


def is_vendor(rel: str) -> bool:
    return any(p in VENDOR_DIRS for p in rel.lower().split("/")[:-1])


def count_lines(data: bytes) -> int:
    n = data.count(b"\n")
    if data and not data.endswith(b"\n"):
        n += 1
    return n


def iter_py_files(root: Path) -> tuple[list[str], int]:
    """root altındaki .py dosyalarının POSIX göreli yolları (sıralı) ve atlanan
    dizin sayısı. Atlama kuralları modül docstring'inde."""
    rels: list[str] = []
    skipped = 0
    def _raise(err: OSError) -> None:  # okunamayan dizin sessizce atlanmasın
        raise err

    for dirpath, dirnames, filenames in os.walk(root, onerror=_raise,
                                                followlinks=False):
        d = Path(dirpath)
        keep = []
        for name in dirnames:
            sub = d / name
            if (name in SKIP_DIRS or sub.is_symlink()
                    or (sub / VENV_MARKER).is_file()):
                skipped += 1
                continue
            keep.append(name)
        dirnames[:] = sorted(keep)
        for name in filenames:
            p = d / name
            if not name.endswith(".py") or p.is_symlink() or not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            if any(c in rel for c in "\t\r\n"):
                raise SystemExit(f"{root}: TSV'ye yazılamayan yol: {rel!r}")
            rels.append(rel)
    return sorted(rels), skipped


def _write_tsv(path: Path, cols: list[str], rows: list[list[str]]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write("\t".join(cols) + "\n")
        for row in rows:
            f.write("\t".join(row) + "\n")


def export(workspace_root: Path, ids: list[str], out: Path) -> tuple[int, int]:
    """Dışa aktarır; (aktarılan örnek, eksik örnek) döndürür."""
    out.mkdir(parents=True, exist_ok=True)
    manifest: list[list[str]] = []
    missing: list[list[str]] = []
    for vid in ids:
        case = workspace_root / vid
        vuln = case / "vulnerable"
        if not case.is_dir():
            missing.append([vid, "no_case_dir"])
            continue
        if not (case / "meta.json").is_file():
            missing.append([vid, "no_meta_json"])
            continue
        if not vuln.is_dir() or vuln.is_symlink():
            missing.append([vid, "no_vulnerable_dir"])
            continue
        rels, skipped = iter_py_files(vuln)
        if not rels:
            missing.append([vid, "no_py_files"])
            continue
        dest_case = out / vid
        if dest_case.exists():
            raise SystemExit(f"{dest_case} zaten var; boş bir --out kullanın")
        for rel in rels:
            src = vuln / rel
            dest = dest_case / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest)
            data = dest.read_bytes()
            if data != src.read_bytes():
                raise SystemExit(f"kopya farklı: {vid}/{rel}")
            manifest.append([
                vid, rel, hashlib.sha256(data).hexdigest(), str(count_lines(data)),
                str(int(is_test(rel))), str(int(is_vendor(rel))),
            ])
        print(f"{vid}: {len(rels)} dosya, {skipped} dizin atlandı", file=sys.stderr)
    manifest.sort(key=lambda r: (r[0], r[1]))
    _write_tsv(out / "manifest.tsv", MANIFEST_COLS, manifest)
    _write_tsv(out / "missing.tsv", MISSING_COLS, missing)
    n_ok = len(ids) - len(missing)
    return n_ok, len(missing)


def read_manifest(path: Path) -> list[dict[str, str]]:
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def verify(export_jsonl: Path, src: Path, coverage: Path | None = None) -> dict:
    """Ana taraf doğrulaması (bkz. modül docstring'i, kip 2). coverage verilirse
    kapsamdaki her kimliğin manifestte olduğu da sınanır."""
    manifest = read_manifest(src / "manifest.tsv")
    scope = {r["vuln_id"] for r in manifest}
    not_exported = sorted(set(read_scope(coverage)) - scope) if coverage else []

    # a) export.jsonl içerikleri, export_workspaces.py ile aynı çözümleme
    content_total = 0
    content_bad: list[tuple[str, str, str]] = []
    seen: set[str] = set()
    with open(export_jsonl, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            row = json.loads(line)
            vid = row["vuln_id"]
            if vid not in scope:
                continue
            seen.add(vid)
            for fe in row["files"]:
                content_total += 1
                p = src / vid / fe["path"]
                if not p.is_file():
                    content_bad.append((vid, fe["path"], "missing_in_src"))
                elif p.read_text(encoding="utf-8", errors="replace") != fe["content"]:
                    content_bad.append((vid, fe["path"], "content_differs"))

    # b) manifest sha256 ve manifest dışı dosyalar
    sha_bad: list[tuple[str, str, str]] = []
    listed = set()
    for r in manifest:
        listed.add((r["vuln_id"], r["path"]))
        p = src / r["vuln_id"] / r["path"]
        if not p.is_file():
            sha_bad.append((r["vuln_id"], r["path"], "missing_in_src"))
        elif hashlib.sha256(p.read_bytes()).hexdigest() != r["sha256"]:
            sha_bad.append((r["vuln_id"], r["path"], "sha256_differs"))
    extra: list[tuple[str, str]] = []
    for vid in sorted(scope):
        for p in sorted((src / vid).rglob("*.py")):
            rel = p.relative_to(src / vid).as_posix()
            if (vid, rel) not in listed:
                extra.append((vid, rel))

    return {
        "content_total": content_total,
        "content_bad": content_bad,
        "sha_total": len(manifest),
        "sha_bad": sha_bad,
        "not_in_manifest": extra,
        "no_export_row": sorted(scope - seen),
        "not_exported": not_exported,
    }


def _print_verify(res: dict) -> bool:
    ct, cb = res["content_total"], res["content_bad"]
    st, sb = res["sha_total"], res["sha_bad"]
    print(f"export.jsonl icerik: eslesen {ct - len(cb)}/{ct}")
    for vid, path, why in cb:
        print(f"  {vid}\t{path}\t{why}")
    ex = res["not_in_manifest"]
    print(f"manifest sha256: eslesen {st - len(sb)}/{st}")
    for vid, path, why in sb:
        print(f"  {vid}\t{path}\t{why}")
    print(f"manifestte olmayan .py: {len(ex)}")
    for vid, path in ex:
        print(f"  {vid}\t{path}")
    if res["no_export_row"]:
        print("export.jsonl'de satiri olmayan ornek: "
              + ", ".join(res["no_export_row"]))
    if res["not_exported"]:
        print("kapsamda olup manifestte olmayan ornek: "
              + ", ".join(res["not_exported"]))
    return (not cb and not sb and not ex and not res["no_export_row"]
            and not res["not_exported"] and ct > 0)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--workspace-root", type=Path, default=Path("workspaces"))
    ap.add_argument("--coverage", type=Path, default=None,
                    help="dışa aktarmada varsayılan "
                         "data/payloads/payload_coverage.tsv; doğrulamada "
                         "verilirse kapsam da sınanır")
    ap.add_argument("--out", type=Path, default=Path("data/src"))
    ap.add_argument("--verify-export", type=Path, default=None,
                    help="ana taraf: export.jsonl ile --out ağacını karşılaştır")
    args = ap.parse_args(argv)

    if args.verify_export is not None:
        res = verify(args.verify_export, args.out, args.coverage)
        return 0 if _print_verify(res) else 1

    ids = read_scope(args.coverage
                     or Path("data/payloads/payload_coverage.tsv"))
    n_ok, n_missing = export(args.workspace_root, ids, args.out)
    print(f"{n_ok}/{len(ids)} ornek -> {args.out} (eksik {n_missing},"
          f" bkz. {args.out / 'missing.tsv'})")
    return 2 if n_missing else 0


if __name__ == "__main__":
    sys.exit(main())
