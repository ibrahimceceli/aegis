"""noop kontrol yamaları: oracle geçerlilik deneyi, plan 6.3.1 iş 4.

Kural scripts/controls.py ile aynıdır (Kararlar 2026-11-21 iş 4 (b)): gold'un ilk değişen,
yeni olmayan dosyasının başına tek satır `# aegis-noop-control\\n` eklenir; diff
aegis/hunks.udiff ile (difflib n=3, `--- a/<yol>` / `+++ b/<yol>`) üretilir. Davranış
değişmez; oracle ve 5. adım bu yamayı zafiyetli kod gibi görmelidir.

Girdi : data/oracle_validity/gold/<vid>.diff, sha256.txt  (G1 iş 1'deki gibi)
        data/src/<vid>/                                    (zafiyetli HEAD ağacı; git dışı)
        data/oracle_validity/src_extra/<vid>/              (isteğe bağlı; iş 1'deki gibi)
Çıktı : data/oracle_validity/noop/<vid>.diff
        data/oracle_validity/noop/sha256.txt               (`sha256sum *.diff` biçimi, ad sırası)

"İlk değişen dosya": gold'daki ilk yeni olmayan dosya. Gold controls.py'nin yazdığı sırayı
taşır (önce değişen dosyalar ad sırasıyla, sonra yeni dosyalar); bu, controls.py'deki
`files[0]` ile aynıdır. Kaynak aegis/hunks.read ile okunur (controls.py'deki `read`).

Girdi denetimleri (tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
  G1. Gold dizini sha256.txt ile tutarlı (aegis/oracle_validity.load_gold).
  G2. Çıktı dizininde yalnız sha256.txt ve gold kümesindeki örneklerin <vid>.diff'leri var;
      başka bir şey (gold'da olmayan örneğin diff'i dahil) varsa silinmez, betik durur.
  G3. Örnek sayısı --expect ile aynı (varsayılan 15).
  G4. --src-extra kökü iş 1'deki kuralla (make_partial_patches.check_extra_dir).
Ortam hatası (çıkış kodu 3) iş 1'deki gibi: git PATH'te yok; okuma, kopyalama ya da git
çağrısında OSError (iletide örnek kimliği); git apply --check zaman aşımı. Yazmadan önceki
hatada çıktı dizinine dokunulmaz; yazma sırasındaki OSError'da çıktı dizini yarım olabilir.
Beklenmeyen istisna da çıkış 3'tür (iz stderr'de kalır).
Örnek denetimleri (tutmazsa o örnek durur: yama yazılmaz, sha256.txt'de satırı olmaz,
stderr'e neden; betik sonunda çıkış kodu 1):
  N1. Gold UTF-8, aegis/hunks.parse_diff'ten geçiyor, yalnız test dışı .py'ye dokunuyor.
  N2. Gold'da yeni olmayan en az bir dosya var (controls.py bu durumda noop üretmez).
  N3. O dosya data/src/<vid> ya da src_extra/<vid> içinde var (iş 1'in gölgeleme kuralı).
  N4. noop yeniden ayrıştırılıyor; uygulanmış içerik `işaret + kaynak`; zafiyetli dosyanın
      geçici kopyasında `git apply --check` geçiyor.

UTF-8, LF; zaman damgası ve makine yolu yok; iki koşu bayt bayt aynı. sha'lar iş 3'te
CRITERIA.md'de dondurulur. Konteynerdeki runs/noop/<vid>/patch.diff ile karşılaştırma
scripts/stage_oracle_validity.py'de yalnız yazdırılır.

DB, varyant, payload_expr, exploit testi ve advisory okunmaz.

Kullanım:
    python scripts/make_noop_patches.py
    python scripts/make_noop_patches.py --gold data/oracle_validity/gold --src data/src \\
        --src-extra data/oracle_validity/src_extra --out data/oracle_validity/noop
"""
from __future__ import annotations

import argparse
import importlib.util
import shutil
import subprocess
import sys
import tempfile
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import hunks as H  # noqa: E402
from aegis.oracle_validity import (  # noqa: E402
    EXPECTED_CASES, CaseError, EnvError, InputError, git_apply_check, load_gold, sha256)

# iş 1'in src_extra kuralları (G4, N3) aynen kullanılır; betik paket değil, dosyadan yüklenir.
_MP = sys.modules.get("make_partial_patches")
if _MP is None:
    _spec = importlib.util.spec_from_file_location("make_partial_patches",
                                                   ROOT / "scripts" / "make_partial_patches.py")
    if _spec is None or _spec.loader is None:
        raise ImportError("scripts/make_partial_patches.py yüklenemedi")
    _MP = importlib.util.module_from_spec(_spec)
    sys.modules[_spec.name] = _MP              # dataclass, modülü sys.modules'ta arar
    _spec.loader.exec_module(_MP)
check_extra_dir = _MP.check_extra_dir
collect_extra_files = _MP._collect_extra_files

NOOP_LINE = "# aegis-noop-control\n"  # scripts/controls.py ile aynı (testte AST ile sınanır)
SHA_NAME = "sha256.txt"


@dataclass
class CaseResult:
    vid: str
    patch: Optional[bytes] = None
    path: str = ""
    error: Optional[str] = None


def noop_diff(path: str, source: str) -> str:
    """controls.py'deki noop: udiff(first, src, "# aegis-noop-control\\n" + src)."""
    return H.udiff(path, source, NOOP_LINE + source)


def build_case(vid: str, gold: bytes, src_dir: Path, extra_dir: Optional[Path] = None) -> CaseResult:
    """Bir örneğin noop yamasını üretir ve N1-N4'ü denetler."""
    try:
        try:
            text = gold.decode("utf-8")
        except UnicodeDecodeError as e:
            raise CaseError(f"gold UTF-8 değil: {e}") from e
        try:
            files = H.parse_diff(text)
        except H.HunkError as e:
            raise CaseError(f"gold ayrıştırılamadı: {e}") from e
        if not files:
            raise CaseError("gold boş")
        for f in files:
            problem = H.path_problem(f.path)
            if problem:
                raise CaseError(f"gold izin verilmeyen dosyaya dokunuyor ({problem}): {f.path}")
        changed = [f for f in files if not f.is_new]
        if not changed:
            raise CaseError("gold'da değişen (yeni olmayan) dosya yok; controls.py noop üretmez")
        first = changed[0].path
        if not src_dir.is_dir():
            raise CaseError(f"zafiyetli ağaç yok: data/src/{vid}")
        extra_files = collect_extra_files(vid, src_dir, extra_dir)
        p = src_dir / first
        if p.is_file() and not p.is_symlink():
            src_file = p
        elif first in extra_files:
            src_file = extra_files[first]
        else:
            raise CaseError(f"değişen dosya zafiyetli ağaçta yok: {first}")
        source = H.read(src_file)
        diff_text = noop_diff(first, source)
        if not diff_text:
            raise CaseError(f"noop boş: {first}")
        try:
            parsed = H.parse_diff(diff_text)
            applied = H.apply_files(parsed, {first: source})
        except H.HunkError as e:
            raise CaseError(f"noop ayrıştırılamadı ya da uygulanamadı: {e}") from e
        if len(parsed) != 1 or parsed[0].path != first or applied != {first: NOOP_LINE + source}:
            raise CaseError(f"noop uygulanmış içeriği beklenen değil: {first}")
        data = diff_text.encode("utf-8")
        with tempfile.TemporaryDirectory(prefix="aegis_noop_") as tmp:
            tree = Path(tmp) / "tree"
            dst = tree / first
            dst.parent.mkdir(parents=True)
            shutil.copyfile(src_file, dst)
            scratch = Path(tmp) / "patches"
            scratch.mkdir()
            git_apply_check(tree, data, scratch, f"{vid}.diff")
        return CaseResult(vid, data, first)
    except CaseError as e:
        return CaseResult(vid, error=str(e))


def check_out_dir(out_dir: Path, vids: Sequence[str]) -> list[Path]:
    """G2: çıktı dizininde yalnız sha256.txt ve gold kümesindeki <vid>.diff'ler var mı.

    Silinecekleri döner; başka bir şey (gold'da olmayan örneğin diff'i dahil) varsa durur.
    """
    allowed = {SHA_NAME} | {f"{v}.diff" for v in vids}
    if not out_dir.exists() and not out_dir.is_symlink():
        return []
    if out_dir.is_symlink() or not out_dir.is_dir():
        raise InputError(f"çıktı yolu dizin değil: {out_dir}")
    found: list[Path] = []
    for p in sorted(out_dir.iterdir()):
        if p.is_file() and not p.is_symlink() and p.name in allowed:
            found.append(p)
        else:
            raise InputError(f"çıktı dizininde beklenmeyen girdi: {p}")
    return found


def sha_bytes(results: Sequence[CaseResult]) -> bytes:
    lines = [f"{sha256(r.patch)}  {r.vid}.diff\n" for r in sorted(results, key=lambda r: r.vid)
             if r.patch is not None]
    return "".join(lines).encode("utf-8")


def write_outputs(out_dir: Path, stale: Sequence[Path], results: Sequence[CaseResult]) -> None:
    for p in stale:
        p.unlink()
    out_dir.mkdir(parents=True, exist_ok=True)
    for r in results:
        if r.patch is not None:
            (out_dir / f"{r.vid}.diff").write_bytes(r.patch)
    (out_dir / SHA_NAME).write_bytes(sha_bytes(results))


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        return _main(argv)
    except Exception:                              # beklenmeyen: ortam sayılır, iz görünür kalır
        traceback.print_exc()
        print("HATA (ortam): beklenmeyen istisna; çıktı dizini yarım olabilir", file=sys.stderr)
        return 3


def _main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--gold", type=Path, default=ROOT / "data" / "oracle_validity" / "gold")
    ap.add_argument("--src", type=Path, default=ROOT / "data" / "src")
    ap.add_argument("--src-extra", type=Path, default=ROOT / "data" / "oracle_validity" / "src_extra")
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "oracle_validity" / "noop")
    ap.add_argument("--expect", type=int, default=EXPECTED_CASES,
                    help=f"beklenen örnek sayısı (varsayılan {EXPECTED_CASES})")
    args = ap.parse_args(argv)
    try:
        try:
            golds = load_gold(args.gold)
        except UnicodeDecodeError as e:
            raise InputError(f"sha256.txt UTF-8 değil: {e}") from e
        if len(golds) != args.expect:
            raise InputError(f"örnek sayısı {len(golds)} != beklenen {args.expect}")
        check_extra_dir(args.src_extra, [v for v, _ in golds])
        stale = check_out_dir(args.out, [v for v, _ in golds])
        if shutil.which("git") is None:
            raise EnvError("git PATH'te yok")
        results = []
        for vid, data in golds:
            try:
                results.append(build_case(vid, data, args.src / vid, args.src_extra / vid))
            except (OSError, subprocess.SubprocessError) as e:
                raise EnvError(f"{vid}: {type(e).__name__}: {e}") from e
    except InputError as e:
        print(f"HATA (girdi): {e}", file=sys.stderr)
        return 2
    except OSError as e:                           # load_gold / check_*_dir
        print(f"HATA (ortam): girdi okunamadı: {type(e).__name__}: {e}; çıktı yazılmadı",
              file=sys.stderr)
        return 3
    except EnvError as e:
        print(f"HATA (ortam): {e}; çıktı yazılmadı", file=sys.stderr)
        return 3
    try:
        write_outputs(args.out, stale, results)
    except OSError as e:
        print(f"HATA (ortam): çıktı yazılırken {type(e).__name__}: {e}; çıktı dizini yarım "
              f"olabilir, silip yeniden koşun", file=sys.stderr)
        return 3
    stopped = [r for r in results if r.error is not None]
    for r in stopped:
        print(f"HATA ({r.vid}): {r.error}", file=sys.stderr)
    print(f"örnek: {len(results)}; uretildi: {len(results) - len(stopped)}; duran: {len(stopped)}")
    return 1 if stopped else 0


if __name__ == "__main__":
    raise SystemExit(main())
