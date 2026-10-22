"""Vul4Py çalışma alanlarından zafiyetli sürümün tam .py kaynağını dışa aktarır.

Hafta 5 iş 1 (kod özellik grafı için kaynak ağacı). İki kipi var:

1) Dışa aktarma: KONTEYNER İÇİNDE çalışır (yalnızca standart kütüphane + git).
   Kapsam: --coverage TSV'sinin `cve_id` sütunu (ölçülebilir 32 örnek,
   data/payloads/payload_coverage.tsv). Her örnek için <root>/<vuln_id>/vulnerable/
   checkout'unun git HEAD ağacındaki bütün .py blob'ları bayt bayt
   <out>/<vuln_id>/<rel> yoluna yazılır.

   Neden çalışma dizini değil, HEAD (2026-10-22): Vul4Py çalışma dizinini
   değiştirir. vulnerable/backported_support/ içine düzeltilmiş sürümün
   new_code_files'ını kopyalar ve düzeltme commit'inin testlerini (new_test_files)
   vulnerable/ içindeki asıl yollarının üzerine yazar; geri alma ancak sonraki
   koşunun başında yapılır. İlk [K] koşusu (çalışma dizininden) 43 düzeltilmiş
   dosyayı dışa aktardı ve geçersiz sayıldı. HEAD ağacı bu değişikliklerin hiçbirini
   içermez: izlenmeyen dizinler (backported_*, .venv) listede yoktur, üzerine
   yazılmış dosyalar commit'teki hâliyle gelir.

   Okuma: `git ls-tree -r -z --full-tree HEAD` ile liste (index değil HEAD; index
   çalışma dizininden etkilenebilir), `git cat-file blob <oid>` ile içerik (HEAD:<yol>
   ile aynı nesne; textconv ya da smudge süzgeci uygulanmaz). Her çağrıda
   `-c safe.directory=*` (volume sahibi farklı olabilir).

   DİKKAT: <case>/fixed/ dizini ve düzeltme diff'i HİÇ okunmaz. Yalnız
   <case>/vulnerable/ deposu (HEAD ağacı) ve <case>/meta.json'dan zafiyetli sürümün
   ref'i (`vulnerable_ref` ya da versions.vulnerable.git_ref; export_workspaces.py
   ile aynı) okunur; HEAD bu ref'in commit'i değilse örnek eksik sayılır. Düzeltme
   commit'i çözümlenmez. Varyant ve payload_expr okunmaz (kapsam dosyasından yalnız
   `cve_id` sütunu alınır).

   HEAD istisnaları (HEAD_EXCEPTIONS, 2026-10-22, İbrahim onayı): ref kontrolü
   yerine HEAD'in kayıtlı bir commit olması istenir. İstisna yalnız meta.json'daki
   ref kayıtlı değere eşitse ve HEAD kayıtlı commit'se geçer; biri tutmazsa örnek
   `head_exception_mismatch` ile eksik sayılır. Tek istisna:
     - CVE-2024-53861. Doğrulanan: Vul4Py'nin
       dataset/meta_overrides/CVE-2024-53861.json'u meta.json'daki ref'i
       868cf4a'dan 1570e70'e çevirdi; apply_overrides.py yalnız meta.json'u
       değiştirir, vulnerable/ checkout'una dokunmaz. Konteynerde (2026-10-22)
       HEAD 783f324 (tag 2.10.0), 1570e70 depoda çözülemiyor, depo sığ değil.
       Hafta 1'de extract_exploit_candidates.py vulnerable/ HEAD'ini okudu ve
       exploit_candidates.json'a vulnerable_head=783f324e5d21 ≠
       vulnerable_ref=1570e708798a yazdı (32 örnekten tek). Varsayım (bu betikle
       kanıtlanmaz): istem (export.jsonl) ve oracle bu örnekte de 783f324
       ağacıyla koştu; --verify-export bu örneğin değişen dosyalarında istem
       içeriğinin bu ağaçla aynı olduğunu sınar. Override'ın niyeti (1570e70)
       ile gerçek ağacın (2.10.0) farkı bir yöntem notudur.

   Atlama kuralları (ilk sürüm 2026-10-21, HEAD ağacına uyarlama 2026-10-22):
     - Dizin parçalarından biri SKIP_DIRS içinde olan girdiler (tam ad, büyük/küçük
       harf duyarlı): sürüm denetimi (.git, .hg, .svn), önbellek (__pycache__,
       .mypy_cache, .pytest_cache, .tox, .nox, .eggs), sanal ortam ve kurulu
       paketler (.venv, venv, site-packages, dist-packages), node_modules,
       Vul4Py dizinleri (backported_support, backported_tests; HEAD'de olmamalı,
       yine de açıkça dışarıda).
     - HEAD'de `pyvenv.cfg` içeren her dizinin altı (adı ne olursa olsun sanal ortam).
     - Sembolik bağ (mod 120000) ve alt modül (mod 160000) girdileri yazılmaz.
     - Yalnız adı `.py` ile biten normal blob'lar (mod 100644/100755) alınır.
     Atlanan .py girdileri ve bütün alt modüller <out>/skipped.tsv'ye yazılır.

   İşaret kuralları (yol ve ad sezgisi; ölçümden önce yazıldı, 2026-10-21).
   Karşılaştırma POSIX göreli yolun küçük harfe çevrilmiş parçaları üzerinde:
     - is_test = 1: dizin parçalarından biri TEST_DIRS içinde (test, tests,
       testing) ya da dosya adı `test_*.py`, `*_test.py`, `conftest.py`, `tests.py`.
       Genişletme (Hafta 6 iş 1, 2026-10-22, İbrahim onayı): `tests_` ile başlayan
       dizin parçası (ör. tests_website/) ve `tests-` ile başlayan dosya adı
       (ör. tests-cookbook.py) da test sayılır. `examples/basic/test.py` gibi
       yalnız `test.py` adı test sayılmaz.
       Genel kuraldan sonra IS_TEST_OVERRIDES uygulanır: depo yolu (örnek kimliği
       yok, tam eşleşme, büyük/küçük harf duyarlı) -> (değer, gerekçe). Kütüphane
       kodu olup adı test gibi görünen dosyalar 0, genel kuralın kaçırdığı test
       koşucuları 1 yapılır. Her tablo yolunun manifestte en az bir satırı olmalı
       (--relabel bunu sınar).
     - is_vendor = 1: dizin parçalarından biri VENDOR_DIRS içinde (vendor,
       _vendor, vendored, third_party, third-party, thirdparty, extern, externals).
     İşaretli dosyalar yine dışa aktarılır; grafa alınıp alınmayacakları sonraki
     işte belirlenir.

   Çıktılar:
     <out>/<vuln_id>/<rel>  dışa aktarılan dosyalar
     <out>/manifest.tsv     vuln_id, path (POSIX), sha256 (ham bayt), n_lines,
                            is_test, is_vendor. (vuln_id, path) sırasına göre
                            dizili, UTF-8, LF satır sonu; aynı girdiyle bayt bayt aynı.
                            n_lines = b"\\n" sayısı (+1, dosya boş değilse ve
                            \\n ile bitmiyorsa).
     <out>/heads.tsv        vuln_id, head (aktarılan commit), basis
                            (vulnerable_ref ya da head_exception).
     <out>/skipped.tsv      vuln_id, path, reason (skip_dir, venv_dir, symlink,
                            submodule).
     <out>/missing.tsv      vuln_id, reason. Workspace'i olmayan, git deposu
                            olmayan, HEAD'i zafiyetli ref değil ya da .py dosyası
                            bulunmayan örnekler. Koşu durmaz, diğer örnekler aktarılır;
                            missing.tsv her zaman yazılır (boşsa yalnız başlık) ve
                            eksik varsa çıkış kodu 2 olur. Böylece hem dosya olarak
                            kayıt kalır hem de kabuk tarafında sessizce geçilmez.
   <out>/<vuln_id> önceden varsa betik durur (eski dosyalar karışmasın; silmez).
   Bir git komutu yukarıdaki durumlar dışında hata verirse betik durur.

3) Yeniden etiketleme (--relabel, Hafta 6 iş 1): ANA TARAFTA çalışır, konteyner
   ve kaynak ağacı gerekmez. <out>/manifest.tsv okunur, yalnız is_test sütunu
   is_test(path) ile yeniden hesaplanır; başka sütun, satır ve sıra değişmez,
   dosya aynı biçimde (UTF-8, LF) yerine yazılır. Değişen satırlar stdout'a TSV
   olarak (vuln_id, path, old, new) basılır. Sütunlar MANIFEST_COLS değilse,
   is_test değeri 0/1 değilse ya da IS_TEST_OVERRIDES'taki bir yolun manifestte
   hiç satırı yoksa betik durur ve dosyaya yazmaz.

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
  .venv/Scripts/python.exe scripts/export_sources.py --relabel --out data/src
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path

SKIP_DIRS = frozenset({
    ".git", ".hg", ".svn",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".tox", ".nox", ".eggs",
    ".venv", "venv", "site-packages", "dist-packages",
    "node_modules",
    "backported_support", "backported_tests",
})
VENV_MARKER = "pyvenv.cfg"
BLOB_MODES = frozenset({"100644", "100755"})
# vuln_id -> (beklenen HEAD, meta.json'daki beklenen ref); gerekçe docstring'de
HEAD_EXCEPTIONS = {
    "CVE-2024-53861": ("783f324e5d2155462515ced45718fc164dd04db2",
                       "1570e708798aeec1c2af11fe264f3c84d6f8a93c"),
}
TEST_DIRS = frozenset({"test", "tests", "testing"})
TEST_FILES = frozenset({"conftest.py", "tests.py"})
TEST_DIR_PREFIX = "tests_"
TEST_FILE_PREFIX = "tests-"
# depo yolu -> (is_test, gerekçe); genel kuraldan sonra uygulanır (2026-10-22, İbrahim onayı)
IS_TEST_OVERRIDES: dict[str, tuple[bool, str]] = {
    "src/jinja2/tests.py": (False, "Jinja'nın yerleşik test fonksiyonları; kütüphane"),
    "aiohttp/test_utils.py": (False, "aiohttp'nin test yardımcıları; kütüphane API'si"),
    "src/fastmcp/utilities/tests.py": (False, "fastmcp yardımcı modülü; kütüphane"),
    "docs/doctests.py": (True, "doctest koşucusu"),
}
VENDOR_DIRS = frozenset({
    "vendor", "_vendor", "vendored",
    "third_party", "third-party", "thirdparty",
    "extern", "externals",
})

MANIFEST_COLS = ["vuln_id", "path", "sha256", "n_lines", "is_test", "is_vendor"]
MISSING_COLS = ["vuln_id", "reason"]
HEADS_COLS = ["vuln_id", "head", "basis"]
SKIPPED_COLS = ["vuln_id", "path", "reason"]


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
    if rel in IS_TEST_OVERRIDES:
        return IS_TEST_OVERRIDES[rel][0]
    parts = rel.lower().split("/")
    name = parts[-1]
    if any(p in TEST_DIRS or p.startswith(TEST_DIR_PREFIX) for p in parts[:-1]):
        return True
    return (name in TEST_FILES or name.startswith(("test_", TEST_FILE_PREFIX))
            or name.endswith("_test.py"))


def is_vendor(rel: str) -> bool:
    return any(p in VENDOR_DIRS for p in rel.lower().split("/")[:-1])


def count_lines(data: bytes) -> int:
    n = data.count(b"\n")
    if data and not data.endswith(b"\n"):
        n += 1
    return n


class GitError(RuntimeError):
    pass


def git(repo: Path, *args: str) -> bytes:
    cp = subprocess.run(["git", "-c", "safe.directory=*", "-C", str(repo), *args],
                        capture_output=True)
    if cp.returncode != 0:
        raise GitError(f"git {' '.join(args)} ({repo}): "
                       + cp.stderr.decode("utf-8", "replace").strip())
    return cp.stdout


def read_vulnerable_ref(meta_path: Path) -> str:
    # export_workspaces.py ile aynı alan; düzeltme ref'ine bakılmaz
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    return meta.get("vulnerable_ref") or meta["versions"]["vulnerable"]["git_ref"]


def list_head_py(repo: Path) -> tuple[list[tuple[str, str]], list[list[str]]]:
    """HEAD ağacında alınacak .py blob'ları [(rel, oid)] (sıralı) ve atlananlar
    [[rel, reason]] (sıralı). Kurallar modül docstring'inde."""
    raw = git(repo, "ls-tree", "-r", "-z", "--full-tree", "HEAD")
    entries = []
    for rec in raw.split(b"\0"):
        if not rec:
            continue
        info, _, path = rec.partition(b"\t")
        mode, _typ, oid = info.decode("ascii").split(" ")
        entries.append((mode, oid, path.decode("utf-8", "surrogateescape")))
    venv_dirs = {rel.rsplit("/", 1)[0] for _, _, rel in entries
                 if "/" in rel and rel.rsplit("/", 1)[1] == VENV_MARKER}
    keep: list[tuple[str, str]] = []
    skipped: list[list[str]] = []
    for mode, oid, rel in entries:
        if mode == "160000":
            skipped.append([rel, "submodule"])
            continue
        if not rel.endswith(".py"):
            continue
        try:
            rel.encode("utf-8")
        except UnicodeEncodeError:
            raise SystemExit(f"{repo}: UTF-8 olmayan yol: {rel!r}") from None
        if any(c in rel for c in "\t\r\n"):
            raise SystemExit(f"{repo}: TSV'ye yazılamayan yol: {rel!r}")
        parts = rel.split("/")
        if any(p in SKIP_DIRS for p in parts[:-1]):
            skipped.append([rel, "skip_dir"])
        elif any("/".join(parts[:i]) in venv_dirs for i in range(1, len(parts))):
            skipped.append([rel, "venv_dir"])
        elif mode == "120000":
            skipped.append([rel, "symlink"])
        elif mode in BLOB_MODES:
            keep.append((rel, oid))
    return sorted(keep), sorted(skipped)


def _write_tsv(path: Path, cols: list[str], rows: list[list[str]]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write("\t".join(cols) + "\n")
        for row in rows:
            f.write("\t".join(row) + "\n")


def _case_status(case: Path, exceptions: dict[str, tuple[str, str]]
                 ) -> tuple[str | None, str, str]:
    """(eksiklik nedeni ya da None, HEAD commit'i, dayanak)."""
    vuln = case / "vulnerable"
    if not case.is_dir():
        return "no_case_dir", "", ""
    if not (case / "meta.json").is_file():
        return "no_meta_json", "", ""
    if not vuln.is_dir() or vuln.is_symlink():
        return "no_vulnerable_dir", "", ""
    try:
        top = git(vuln, "rev-parse", "--show-toplevel").decode().strip()
    except GitError:
        return "not_git_repo", "", ""
    if Path(top).resolve() != vuln.resolve():
        return "not_git_repo", "", ""  # vulnerable/ kendi deposu değil
    try:
        head = git(vuln, "rev-parse", "--verify", "HEAD^{commit}").decode().strip()
    except GitError:
        return "ref_unresolved", "", ""
    ref = read_vulnerable_ref(case / "meta.json")
    exc = exceptions.get(case.name)
    if exc is not None:
        # İstisna yalnız kayıtlı meta ref'i ve kayıtlı HEAD birlikte görülürse geçer
        want_head, want_ref = exc
        if ref != want_ref or head != want_head:
            return "head_exception_mismatch", head, ""
        return None, head, "head_exception"
    try:
        want = git(vuln, "rev-parse", "--verify", f"{ref}^{{commit}}").decode().strip()
    except GitError:
        return "ref_unresolved", "", ""
    if head != want:
        return "head_not_vulnerable_ref", head, ""
    return None, head, "vulnerable_ref"


def export(workspace_root: Path, ids: list[str], out: Path,
           exceptions: dict[str, tuple[str, str]] | None = None) -> tuple[int, int]:
    """Dışa aktarır; (aktarılan örnek, eksik örnek) döndürür."""
    if exceptions is None:
        exceptions = HEAD_EXCEPTIONS
    out.mkdir(parents=True, exist_ok=True)
    manifest: list[list[str]] = []
    missing: list[list[str]] = []
    heads: list[list[str]] = []
    skipped_all: list[list[str]] = []
    for vid in ids:
        case = workspace_root / vid
        vuln = case / "vulnerable"
        why, head, basis = _case_status(case, exceptions)
        if why is not None:
            missing.append([vid, why])
            continue
        files, skipped = list_head_py(vuln)
        skipped_all += [[vid, rel, r] for rel, r in skipped]
        if not files:
            missing.append([vid, "no_py_files"])
            continue
        dest_case = out / vid
        if dest_case.exists():
            raise SystemExit(f"{dest_case} zaten var; boş bir --out kullanın")
        for rel, oid in files:
            data = git(vuln, "cat-file", "blob", oid)
            dest = dest_case / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            if dest.read_bytes() != data:
                raise SystemExit(f"yazılan dosya farklı: {vid}/{rel}")
            manifest.append([
                vid, rel, hashlib.sha256(data).hexdigest(), str(count_lines(data)),
                str(int(is_test(rel))), str(int(is_vendor(rel))),
            ])
        heads.append([vid, head, basis])
        print(f"{vid}: {len(files)} dosya, {len(skipped)} girdi atlandı,"
              f" HEAD {head[:12]} ({basis})", file=sys.stderr)
    manifest.sort(key=lambda r: (r[0], r[1]))
    _write_tsv(out / "manifest.tsv", MANIFEST_COLS, manifest)
    _write_tsv(out / "heads.tsv", HEADS_COLS, heads)
    _write_tsv(out / "skipped.tsv", SKIPPED_COLS, sorted(skipped_all))
    _write_tsv(out / "missing.tsv", MISSING_COLS, missing)
    n_ok = len(ids) - len(missing)
    return n_ok, len(missing)


def read_manifest(path: Path) -> list[dict[str, str]]:
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def relabel(manifest_path: Path) -> list[list[str]]:
    """manifest.tsv'de yalnız is_test'i yeniden hesaplar ve dosyayı yerine yazar
    (bkz. modül docstring'i, kip 3). Değişen satırlar [[vuln_id, path, eski, yeni]]."""
    with open(manifest_path, encoding="utf-8", newline="") as f:
        lines = f.read().split("\n")
    if lines[-1] != "":
        raise SystemExit(f"{manifest_path}: son satır LF ile bitmiyor")
    header, body = lines[0], lines[1:-1]
    if header.split("\t") != MANIFEST_COLS:
        raise SystemExit(f"{manifest_path}: sütunlar {MANIFEST_COLS} değil: {header!r}")
    col = MANIFEST_COLS.index("is_test")
    rows = [line.split("\t") for line in body]
    for row in rows:
        if len(row) != len(MANIFEST_COLS) or row[col] not in ("0", "1"):
            raise SystemExit(f"{manifest_path}: geçersiz satır: {row!r}")
    paths = {row[1] for row in rows}
    absent = sorted(p for p in IS_TEST_OVERRIDES if p not in paths)
    if absent:
        raise SystemExit(f"{manifest_path}: IS_TEST_OVERRIDES yolu manifestte yok: "
                         + ", ".join(absent))
    changes: list[list[str]] = []
    for row in rows:
        new = str(int(is_test(row[1])))
        if new != row[col]:
            changes.append([row[0], row[1], row[col], new])
            row[col] = new
    _write_tsv(manifest_path, MANIFEST_COLS, rows)
    return changes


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
    ap.add_argument("--relabel", action="store_true",
                    help="ana taraf: --out/manifest.tsv'de yalnız is_test'i yeniden hesapla")
    args = ap.parse_args(argv)

    if args.relabel:
        if args.verify_export is not None:
            ap.error("--relabel ile --verify-export birlikte kullanılmaz")
        changes = relabel(args.out / "manifest.tsv")
        print("\t".join(["vuln_id", "path", "old", "new"]))
        for row in changes:
            print("\t".join(row))
        print(f"{len(changes)} satir degisti -> {args.out / 'manifest.tsv'}",
              file=sys.stderr)
        return 0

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
