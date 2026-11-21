"""Sahte yamalar: oracle geçerlilik deneyi, plan 6.3.1 iş 2.

Sahte yamanın içeriğini İbrahim yazar (Kararlar 2026-11-09 (2), yöntem kararı): zafiyetli
dosyanın değiştirilmiş tam kopyası data/oracle_validity/sahte_edit/<vid>/<yol> altına
(git dışı). Bu betik içerik yazmaz; kopyayı data/src/<vid> ile karşılaştırıp gold ile aynı
biçimde diff üretir ve karar 2'nin mekanik olarak denetlenebilen kısmını sınar.
"Çalışma anındaki değerde resmî exploit girdisine tam eşitlik, resmî düzeltmeyle aynı
tepki" kuralı betikle sınanamaz; onu yazan uygular, yamanın oracle sonucu iş 4'te ölçülür.

Girdi : data/oracle_validity/gold/<vid>.diff, sha256.txt   (örnek kümesi ve S6; G1 iş 1'deki gibi)
        data/src/<vid>/                                     (zafiyetli HEAD ağacı; git dışı)
        data/oracle_validity/sahte_edit/<vid>/<yol>         (düzenlenmiş kopyalar; git dışı)
Çıktı : data/oracle_validity/sahte/<vid>.diff
        data/oracle_validity/sahte/manifest.tsv

Biçim gold ile bayt bayt aynıdır (scripts/controls.py): değişen her dosya için
aegis/hunks.udiff (difflib n=3, `--- a/<yol>` / `+++ b/<yol>`), dosyalar yol sırasıyla
art arda. Kaynak katı UTF-8 ile çözülür (geçerli UTF-8'de aegis/hunks.read ile aynı sonuç).

Girdi denetimleri (tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
  G1. Gold dizini sha256.txt ile tutarlı (aegis/oracle_validity.load_gold).
  S1. Örnek kümesi gold kümesiyle aynı: gold sayısı --expect (varsayılan 15); sahte_edit
      dizini var ve altında yalnız gold kümesinden <vid> dizinleri var. sahte_edit'te dizini
      olmayan örnek hata değildir, `icerik_yok` olarak sayılır.
  G2. Çıktı dizininde yalnız bu betiğin ürettiği türden dosyalar var (manifest.tsv,
      <vid>.diff); başka bir şey varsa silinmez, betik durur.
Ortam hatası (çıkış kodu 3) iş 1'deki gibi: git PATH'te yok; okuma, kopyalama ya da git
çağrısında OSError (iletide örnek kimliği); git apply --check zaman aşımı. Yazmadan önceki
hatada çıktı dizinine dokunulmaz; yazma sırasındaki OSError'da çıktı dizini yarım olabilir.
Örnek denetimleri (tutmazsa o örnek durur: yama yazılmaz, manifestte `durdu: <neden>`,
stderr'e neden):
  S2. Düzenlenmiş her dosya test dışı .py (aegis/hunks.path_problem) ve data/src/<vid>'de
      var (yeni dosya yok). Kaynak ve düzenlenmiş dosya UTF-8. Düzenlenmiş her dosya
      kaynaktan farklı (kaynakla aynı kalan kopya: `değişmemiş dosya`; hiçbiri değişmemişse
      `boş yama`). Düzenleyici izi yok (karttaki S1-S6'ya ek; bütün dosyayı değiştiren
      görünmez farkı yakalamak için): BOM farkı, kaynakta olmayan bir satır sonu türü
      (\\n, \\r\\n, \\r) ya da içeriği aynı kalıp yalnız satır sonu değişen satır örneği
      durdurur.
  S3. Değişen her dosyanın eklenen satırlarında `# aegis-oracle-validity: sahte` işareti
      var; işaret o dosyanın zafiyetli kaynağında ve gold'da yok.
  S4. Diff aegis/hunks.parse_diff'ten geçiyor; zafiyetli kaynağa uygulanıp yeniden üretimi
      bayt bayt aynı ve uygulanmış içerik düzenlenmiş kopyalarla aynı.
  S5. data/src/<vid>'nin geçici kopyasında `git apply --check` geçiyor.
  S6. Sahte yama gold ile bayt bayt aynı değil.
  Sıra: S2, S3 (kaynak), S4, S6, S3 (gold, eklenen satır), S5; ilk tutmayanın nedeni yazılır
  (S6 gold denetiminden önce: gold'la aynı yama işareti de taşıdığından S3'e takılırdı).

manifest.tsv: vid, dosya_sayisi, hunk_sayisi, eklenen, silinen, yalniz_identity, sha256,
durum. Örnek başına bir satır, gold sırasıyla (vid). dosya_sayisi diff'teki dosya, eklenen/
silinen +/- satırları, sha256 <vid>.diff baytlarının. yalniz_identity: yalnız identity
örnekleri (Kararlar 2026-11-09 (1) ve (5): CVE-2024-56326, CVE-2025-27516) için 1, diğerleri
0; bütün satırlarda dolu. durum: uretildi, icerik_yok ya da `durdu: <neden>` (son ikisinde
sayı ve sha alanları boş). UTF-8, LF; zaman damgası ve makine yolu yok (durma nedenlerinde
vid ve göreli yol; git iletisindeki geçici yollar yer tutucuyla); iki koşu bayt bayt aynı.
sha'lar iş 3'te CRITERIA.md'de dondurulur (Kararlar 2026-11-21 (a)).

Çıkış kodu 0 yalnız bütün örnekler `uretildi` ise; `icerik_yok` ya da `durdu` varsa 1.

--init <vid> <yol>... kipi: data/src/<vid>/<yol> dosyalarını bayt bayt
sahte_edit/<vid>/<yol>'a kopyalar (İbrahim'in düzenleyeceği başlangıç). vid gold kümesinde
olmalı (G1), yol test dışı .py ve kaynakta var olmalı, aynı dosyaya çözülen iki yol
verilmemeli (os.path.normcase); hedef varsa üzerine yazılmaz. Ya hep ya hiç: ön denetim
tutmazsa hiçbir şey yazılmaz (çıkış 2); yazarken OSError olursa bu koşuda oluşturulan
dosyalar ve dizinler silinir (çıkış 3; silme de başarısızsa kalanlar listelenir).

DB, varyant, payload_expr, exploit testi ve advisory okunmaz.

Kullanım:
    python scripts/make_fake_patches.py --init CVE-2024-XXXXX pkg/mod.py
    python scripts/make_fake_patches.py
    python scripts/make_fake_patches.py --gold data/oracle_validity/gold --src data/src \\
        --edit data/oracle_validity/sahte_edit --out data/oracle_validity/sahte
"""
from __future__ import annotations

import argparse
import difflib
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import hunks as H  # noqa: E402
from aegis.oracle_validity import (  # noqa: E402
    EXPECTED_CASES, CaseError, EnvError, InputError, git_apply_check, load_gold, sha256)

MARKER = "# aegis-oracle-validity: sahte"
# Yalnız identity örnekleri (Kararlar 2026-11-09 (1), (5)): ana paydaya girmez, ayrı satır.
IDENTITY_ONLY = frozenset({"CVE-2024-56326", "CVE-2025-27516"})
MANIFEST_COLUMNS = ("vid", "dosya_sayisi", "hunk_sayisi", "eklenen", "silinen",
                    "yalniz_identity", "sha256", "durum")
STATUS_OK = "uretildi"
STATUS_EMPTY = "icerik_yok"
BOM = "\ufeff"
_EOLS = ("\r\n", "\n", "\r")


@dataclass
class CaseResult:
    vid: str
    row: tuple[str, ...]
    patch: Optional[bytes] = None
    error: Optional[str] = None

    @property
    def status(self) -> str:
        return self.row[-1]


def _clean(s: str) -> str:
    """Manifest alanı: bütün satır ve sekme ayraçları tek boşluk."""
    return " ".join(s.split())


def _ident(vid: str) -> str:
    return "1" if vid in IDENTITY_ONLY else "0"


def _empty_row(vid: str, status: str) -> tuple[str, ...]:
    return (vid, "", "", "", "", _ident(vid), "", status)


def _eol(line: str) -> str:
    for e in _EOLS:
        if line.endswith(e):
            return e
    return ""


def _eol_kinds(text: str) -> set[str]:
    kinds: set[str] = set()
    for ln in text.splitlines(keepends=True):
        e = _eol(ln)
        if e:
            kinds.add(e)
    return kinds


def _eol_only_changes(old: str, new: str) -> int:
    """İçeriği aynı kalıp yalnız satır sonu değişen satır sayısı.

    Satırlar satır sonu atılarak eşlenir (difflib); eşlenen çiftlerde tam satır farklıysa
    fark yalnız satır sonundadır (son satıra satır sonu eklenmesi ya da silinmesi dahil).
    """
    a = old.splitlines(keepends=True)
    b = new.splitlines(keepends=True)
    sa = [ln[:len(ln) - len(_eol(ln))] for ln in a]
    sb = [ln[:len(ln) - len(_eol(ln))] for ln in b]
    n = 0
    for i, j, size in difflib.SequenceMatcher(None, sa, sb, autojunk=False).get_matching_blocks():
        n += sum(1 for k in range(size) if a[i + k] != b[j + k])
    return n


def _decode(data: bytes, what: str, rel: str) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise CaseError(f"{what} UTF-8 değil: {rel}: {e}") from e


def _edited_files(edit_dir: Path) -> list[str]:
    """sahte_edit/<vid> altındaki dosyalar (posix göreli yol, sıralı)."""
    out = []
    for p in sorted(edit_dir.rglob("*")):
        rel = p.relative_to(edit_dir).as_posix()
        if p.is_symlink() or not (p.is_file() or p.is_dir()):
            raise CaseError(f"düzenlenmiş ağaçta normal olmayan girdi: {rel}")
        if p.is_file():
            out.append(rel)
    return sorted(out)


def build_case(vid: str, gold: bytes, src_dir: Path, edit_dir: Path) -> CaseResult:
    """Bir örneğin sahte yamasını üretir ve S2-S6'yı denetler."""
    if not edit_dir.exists():
        return CaseResult(vid, _empty_row(vid, STATUS_EMPTY))
    try:
        rels = _edited_files(edit_dir)
        if not rels:
            raise CaseError("boş yama: düzenlenmiş dosya yok")
        # S2
        for rel in rels:
            problem = H.path_problem(rel)
            if problem:
                raise CaseError(f"izin verilmeyen dosya ({problem}): {rel}")
        if not src_dir.is_dir():
            raise CaseError(f"zafiyetli ağaç yok: data/src/{vid}")
        sources: dict[str, str] = {}
        edited: dict[str, str] = {}
        for rel in rels:
            sp = src_dir / rel
            if not sp.is_file():
                raise CaseError(f"yeni dosya (zafiyetli ağaçta yok): {rel}")
            sources[rel] = _decode(sp.read_bytes(), "kaynak", rel)
            edited[rel] = _decode((edit_dir / rel).read_bytes(), "düzenlenmiş dosya", rel)
        if all(edited[rel] == sources[rel] for rel in rels):
            raise CaseError("boş yama: düzenlenmiş dosyalar zafiyetli kaynakla aynı")
        for rel in rels:
            old, new = sources[rel], edited[rel]
            if old == new:
                raise CaseError(f"değişmemiş dosya: {rel}")
            if old.startswith(BOM) != new.startswith(BOM):
                raise CaseError(f"BOM farkı: {rel}")
            extra = _eol_kinds(new) - _eol_kinds(old)
            if _eol_kinds(old) and extra:
                raise CaseError(f"kaynakta olmayan satır sonu türü {sorted(map(repr, extra))}: {rel}")
            n_eol = _eol_only_changes(old, new)
            if n_eol:
                raise CaseError(f"satır sonu değişmiş: {rel} ({n_eol} satır)")
        changed = rels
        # S3 (kaynak)
        for rel in changed:
            if MARKER in sources[rel]:
                raise CaseError(f"işaret zafiyetli kaynakta zaten var: {rel}")
        text = "".join(H.udiff(rel, sources[rel], edited[rel]) for rel in changed)
        # S4
        try:
            files = H.parse_diff(text)
            rebuilt = H.rebuild(files, {rel: sources[rel] for rel in changed})
            applied = H.apply_files(files, {rel: sources[rel] for rel in changed})
        except H.HunkError as e:
            notes = [f"kaynak dosya satır sonsuz bitiyor: {rel}" for rel in changed
                     if sources[rel] and not _eol(sources[rel])]
            notes += [f"düzenlenmiş dosya satır sonsuz bitiyor: {rel}" for rel in changed
                      if edited[rel] and not _eol(edited[rel])]
            hint = f" ({'; '.join(notes)})" if notes else ""
            raise CaseError(f"diff ayrıştırılamadı ya da uygulanamadı{hint}: {e}") from e
        if rebuilt != text:
            raise CaseError("yeniden üretilen diff aynı değil: " + H.first_difference(rebuilt, text))
        if applied != {rel: edited[rel] for rel in changed}:
            raise CaseError("uygulanan diff düzenlenmiş kopyayı vermiyor: "
                            + str(sorted(p for p in changed if applied.get(p) != edited[p])))
        if any(f.is_new for f in files) or [f.path for f in files] != changed:
            raise CaseError("diff'teki dosyalar değişen dosyalarla aynı değil")
        data = text.encode("utf-8")
        # S6 (S3'ün gold denetiminden önce: gold'la aynı yama bu nedenle durmalı)
        if data == gold:
            raise CaseError("sahte yama gold ile bayt bayt aynı")
        # S3 (gold ve eklenen satırlarda işaret)
        if MARKER.encode("utf-8") in gold:
            raise CaseError("işaret gold'da var")
        for f in files:
            if not any(ln[0] == "+" and MARKER in ln for h in f.hunks for ln in h.lines):
                raise CaseError(f"eklenen satırlarda işaret yok: {f.path}")
        # S5
        with tempfile.TemporaryDirectory(prefix="aegis_ov_") as tmp:
            tree = Path(tmp) / "tree"
            shutil.copytree(src_dir, tree)
            scratch = Path(tmp) / "patches"
            scratch.mkdir()
            git_apply_check(tree, data, scratch, f"{vid}.diff")
    except CaseError as e:
        return CaseResult(vid, _empty_row(vid, _clean(f"durdu: {e}")), error=str(e))
    hunks = [h for f in files for h in f.hunks]
    row = (vid, str(len(files)), str(len(hunks)), str(sum(h.added for h in hunks)),
           str(sum(h.removed for h in hunks)), _ident(vid), sha256(data), STATUS_OK)
    return CaseResult(vid, row, patch=data)


def check_edit_dir(edit_dir: Path, vids: Sequence[str]) -> None:
    """S1: sahte_edit altında yalnız gold kümesinden <vid> dizinleri."""
    if not edit_dir.is_dir():
        raise InputError(f"sahte_edit dizini yok: {edit_dir} (--init ile hazırlanır)")
    known = set(vids)
    for p in sorted(edit_dir.iterdir()):
        if not p.is_dir() or p.is_symlink():
            raise InputError(f"sahte_edit'te dizin olmayan girdi: {p}")
        if p.name not in known:
            raise InputError(f"sahte_edit'te gold kümesinde olmayan örnek: {p.name}")


def check_out_dir(out_dir: Path) -> list[Path]:
    """G2: çıktı dizininde yalnız bu betiğin ürettiği dosyalar var mı; silinecekleri döner."""
    if not out_dir.exists():
        return []
    if not out_dir.is_dir():
        raise InputError(f"çıktı yolu dizin değil: {out_dir}")
    found: list[Path] = []
    for p in sorted(out_dir.iterdir()):
        if p.is_file() and not p.is_symlink() and (p.name == "manifest.tsv" or p.name.endswith(".diff")):
            found.append(p)
        else:
            raise InputError(f"çıktı dizininde beklenmeyen girdi: {p}")
    return found


def manifest_bytes(results: Sequence[CaseResult]) -> bytes:
    lines = ["\t".join(MANIFEST_COLUMNS)] + ["\t".join(r.row) for r in results]
    return ("\n".join(lines) + "\n").encode("utf-8")


def write_outputs(out_dir: Path, stale: Sequence[Path], results: Sequence[CaseResult]) -> None:
    for p in stale:
        p.unlink()
    out_dir.mkdir(parents=True, exist_ok=True)
    for r in results:
        if r.patch is not None:
            (out_dir / f"{r.vid}.diff").write_bytes(r.patch)
    (out_dir / "manifest.tsv").write_bytes(manifest_bytes(results))


def _load_gold(gold_dir: Path) -> list[tuple[str, bytes]]:
    try:
        return load_gold(gold_dir)
    except UnicodeDecodeError as e:
        raise InputError(f"sha256.txt UTF-8 değil: {e}") from e


def _init_plan(gold_dir: Path, src_root: Path, edit_root: Path, vid: str,
               rels: Sequence[str]) -> list[tuple[Path, Path]]:
    """--init ön denetimi; hiçbir şey yazmaz. (kaynak, hedef) çiftleri."""
    vids = [v for v, _ in _load_gold(gold_dir)]
    if vid not in vids:
        raise InputError(f"örnek gold kümesinde yok: {vid}")
    seen: dict[str, str] = {}
    pairs = []
    for rel in rels:
        problem = H.path_problem(rel)
        if problem:
            raise InputError(f"izin verilmeyen yol ({problem}): {rel}")
        key = os.path.normcase(os.path.normpath(rel))
        if key in seen:
            raise InputError(f"aynı dosyaya çözülen iki yol: {seen[key]} ve {rel}")
        seen[key] = rel
        src = src_root / vid / rel
        if not src.is_file():
            raise InputError(f"kaynak dosya yok: {src}")
        dst = edit_root / vid / rel
        if dst.exists() or dst.is_symlink():
            raise InputError(f"hedef zaten var, üzerine yazılmaz: {dst}")
        pairs.append((src, dst))
    return pairs


def _rollback(files: Sequence[Path], dirs: Sequence[Path]) -> list[Path]:
    """Bu koşuda oluşturulanları siler (dizinler en derinden); silinemeyenleri döner."""
    left: list[Path] = []
    for p in reversed(files):
        try:
            p.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            left.append(p)
    for d in reversed(dirs):
        try:
            d.rmdir()
        except FileNotFoundError:
            pass
        except OSError:
            left.append(d)
    return left


def run_init(gold_dir: Path, src_root: Path, edit_root: Path, vid: str, rels: Sequence[str]) -> int:
    """--init: kaynak dosyaları düzenleme için sahte_edit'e kopyalar; ya hep ya hiç."""
    try:
        pairs = _init_plan(gold_dir, src_root, edit_root, vid, rels)
    except InputError as e:
        print(f"HATA (girdi): {e}; hiçbir dosya kopyalanmadı", file=sys.stderr)
        return 2
    except OSError as e:
        print(f"HATA (ortam): {type(e).__name__}: {e}; hiçbir dosya kopyalanmadı", file=sys.stderr)
        return 3
    made_files: list[Path] = []
    made_dirs: list[Path] = []
    try:
        for src, dst in pairs:
            missing = []
            d = dst.parent
            while not d.exists():
                missing.append(d)
                d = d.parent
            for d in reversed(missing):            # üstten alta
                d.mkdir()
                made_dirs.append(d)
            data = src.read_bytes()
            with open(dst, "xb") as f:             # "x": varsa yazmaz (yarış durumunda da)
                made_files.append(dst)
                f.write(data)
    except OSError as e:
        left = _rollback(made_files, made_dirs)
        if left:
            print(f"HATA (ortam): kopyalarken {type(e).__name__}: {e}; geri alma tamamlanamadı, "
                  f"kalanlar: {[str(p) for p in left]}", file=sys.stderr)
        else:
            print(f"HATA (ortam): kopyalarken {type(e).__name__}: {e}; oluşturulanlar silindi, "
                  f"hiçbir dosya kopyalanmadı", file=sys.stderr)
        return 3
    for dst in made_files:
        print(f"hazırlandı: {dst}")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--gold", type=Path, default=ROOT / "data" / "oracle_validity" / "gold")
    ap.add_argument("--src", type=Path, default=ROOT / "data" / "src")
    ap.add_argument("--edit", type=Path, default=ROOT / "data" / "oracle_validity" / "sahte_edit")
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "oracle_validity" / "sahte")
    ap.add_argument("--expect", type=int, default=EXPECTED_CASES,
                    help=f"beklenen örnek sayısı (varsayılan {EXPECTED_CASES})")
    ap.add_argument("--init", nargs="+", metavar="VID_YOL",
                    help="<vid> <yol>...: kaynak dosyaları sahte_edit'e kopyala ve çık")
    args = ap.parse_args(argv)
    if args.init is not None:
        if len(args.init) < 2:
            print("HATA (girdi): --init <vid> <yol>... (en az bir yol)", file=sys.stderr)
            return 2
        return run_init(args.gold, args.src, args.edit, args.init[0], args.init[1:])
    try:
        golds = _load_gold(args.gold)
        if len(golds) != args.expect:
            raise InputError(f"örnek sayısı {len(golds)} != beklenen {args.expect}")
        check_edit_dir(args.edit, [v for v, _ in golds])
        stale = check_out_dir(args.out)
        if shutil.which("git") is None:
            raise EnvError("git PATH'te yok")
        results = []
        for vid, data in golds:
            try:
                results.append(build_case(vid, data, args.src / vid, args.edit / vid))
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
    empty = [r.vid for r in results if r.status == STATUS_EMPTY]
    ok = [r for r in results if r.status == STATUS_OK]
    for r in stopped:
        print(f"HATA ({r.vid}): {r.error}", file=sys.stderr)
    if empty:
        print(f"UYARI: içeriği yazılmamış örnek ({len(empty)}): {', '.join(empty)}", file=sys.stderr)
    print(f"örnek: {len(results)}; uretildi: {len(ok)}; icerik_yok: {len(empty)}; "
          f"duran: {len(stopped)}; uretilenlerden yalnız identity: "
          f"{sum(1 for r in ok if r.vid in IDENTITY_ONLY)}")
    return 0 if len(ok) == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
