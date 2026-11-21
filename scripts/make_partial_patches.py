"""Hunk çıkarılmış (eksik) yamalar: oracle geçerlilik deneyi, plan 6.3.1 iş 1.

Girdi : data/oracle_validity/gold/<vid>.diff  (konteynerdeki runs/v2_gold/<vid>/patch.diff;
                                               scripts/controls.py üretti)
        data/oracle_validity/gold/sha256.txt   (`sha256sum *.diff` çıktısı)
        data/src/<vid>/                        (zafiyetli HEAD ağacının .py'leri; git dışı)
Çıktı : data/oracle_validity/partial/<vid>/h<NN>.diff   (NN: çıkarılan hunk, 2 hane)
        data/oracle_validity/partial/manifest.tsv

Örnek listesi gold dizinindeki *.diff dosyalarından gelir (ad sırası). Hunk tanımı ve
yeniden üretim aegis/hunks.py'dedir: difflib n=3 hunk'ı; "k. hunk hariç" yama, kalan
hunk'lar zafiyetli içeriğe uygulanıp controls.py biçiminde yeniden üretilerek kurulur;
yeni dosya tek hunk'tır.

Girdi denetimleri (tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
  G1. sha256.txt'deki ad kümesi gold dizinindeki *.diff kümesiyle aynı; her diff'in
      sha256'sı kayıtlı değer. Yinelenen ya da biçimsiz satır hatadır.
  G2. Çıktı dizininde yalnız bu betiğin ürettiği türden dosyalar var (manifest.tsv,
      <vid>/h<NN>.diff); başka bir şey varsa silinmez, betik durur.
  G3. Örnek sayısı --expect ile aynı (varsayılan 15, plan 6.3.1).
Ortam hatası (çıkış kodu 3): git PATH'te yok; girdi okuma, kopyalama ya da git çağrısında
OSError (iletide örnek kimliği); git apply --check zaman aşımı. Örnek durması (çıkış 1)
değildir: sonuç örneğe değil ortama bağlıdır. Çıkış 2'de ve yazmadan önceki çıkış 3'te
çıktı dizinine dokunulmaz; orada bir şey varsa önceki bir koşunundur. Yazma sırasında
OSError da çıkış 3'tür; o zaman çıktı dizini yarım olabilir (ileti bunu söyler), silinip
yeniden koşulur. git apply --check'in sıfırdan farklı her çıkışı (128 dahil) örnek
durmasıdır; nedeni manifestte ve stderr'de görünür.
Örnek denetimleri (tutmazsa o örnek durur: yama yazılmaz, manifestte `durdu: <neden>`
satırı, stderr'e neden; betik sonunda çıkış kodu 1):
  E1. Gold UTF-8 ve aegis/hunks.parse_diff biçiminde (difflib çıktısı, sayımlar tutarlı).
  E2. Gold yalnız test dışı .py'ye dokunuyor (controls.py TEST_RE ve SKIP_DIRS kuralı).
  E3. Değişen her dosya data/src/<vid>'de var, her yeni dosya yok.
  E4. Bütün hunk'lar zafiyetli içeriğe uygulanıp yeniden üretilen diff gold ile bayt
      bayt aynı.
  E5. Her kısmi yama yeniden ayrıştırılıyor; data/src/<vid>'nin geçici kopyasında
      `git apply --check` geçiyor.
  E6. Kısmi yama + çıkarılan hunk = gold, dosya içeriği düzeyinde.
Tek hunk'lı örnekte kısmi yama üretilmez; manifestte `durum` = tek_hunk.

manifest.tsv: vid, hunk_no, path, old_start, old_len, new_start, new_len, eklenen,
silinen, yeni_dosya, sha256, durum. Satır başına çıkarılan bir hunk; konum alanları
gold'daki hunk başlığından (difflib yazımı), eklenen/silinen o hunk'ın +/- satırları,
yeni_dosya 1/0, sha256 kısmi yamanın (h<NN>.diff) baytlarının. durum: uretildi,
tek_hunk ya da `durdu: <neden>` (duran örnekte tek satır, diğer alanlar boş).
Sıra vid, hunk_no. UTF-8, LF; zaman damgası ve makine yolu yok; iki koşu bayt bayt aynı.

DB, varyant, payload_expr, exploit testi ve advisory okunmaz.

Kullanım:
    python scripts/make_partial_patches.py
    python scripts/make_partial_patches.py --gold data/oracle_validity/gold \\
        --src data/src --out data/oracle_validity/partial
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import hunks as H  # noqa: E402

MANIFEST_COLUMNS = ("vid", "hunk_no", "path", "old_start", "old_len", "new_start", "new_len",
                    "eklenen", "silinen", "yeni_dosya", "sha256", "durum")
SHA_LINE_RE = re.compile(r"([0-9a-f]{64}) [ *](\S+)\n\Z")
PATCH_NAME_RE = re.compile(r"h\d{2}\.diff\Z")
# git apply --check: kullanıcı yapılandırması sonucu değiştirmesin (satır sonu dönüşümü,
# boşluk uyarısının hataya çevrilmesi); depo ortam değişkenleri dışarıda kalsın ve
# GIT_CEILING_DIRECTORIES geçici dizine kurulsun: üst dizinlerde bir depo varsa git onu
# bulup yolları onun köküne göre çözmesin (depo dışı kip, yollar kopyanın köküne göre).
GIT_APPLY = ("git", "-c", "core.autocrlf=false", "-c", "core.safecrlf=false",
             "apply", "--check", "--whitespace=nowarn")
GIT_ENV_DROP = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_PREFIX",
                "GIT_COMMON_DIR", "GIT_DISCOVERY_ACROSS_FILESYSTEM")
GIT_TIMEOUT_S = 120
EXPECTED_CASES = 15  # plan 6.3.1: 15 örnek (Kararlar 2026-11-09)


class InputError(Exception):
    """Girdi bütünlüğü bozuk: çıkış kodu 2, çıktı yok."""


class EnvError(Exception):
    """Ortam hatası (git yok, OSError, zaman aşımı): çıkış kodu 3, çıktı yok."""


class CaseError(Exception):
    """Tek örnek durdu: o örneğin yaması yazılmaz, manifestte neden."""


@dataclass
class CaseResult:
    vid: str
    rows: list[tuple[str, ...]] = field(default_factory=list)
    patches: dict[str, bytes] = field(default_factory=dict)  # h<NN>.diff -> bayt
    error: Optional[str] = None
    n_hunks: int = 0


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_gold(gold_dir: Path) -> list[tuple[str, bytes]]:
    """G1: gold diff'leri okur, sha256.txt ile karşılaştırır. Sıra: vid."""
    if not gold_dir.is_dir():
        raise InputError(f"gold dizini yok: {gold_dir}")
    sha_file = gold_dir / "sha256.txt"
    if not sha_file.is_file():
        raise InputError(f"sha256.txt yok: {sha_file}")
    recorded: dict[str, str] = {}
    with open(sha_file, encoding="utf-8", newline="") as f:
        for i, line in enumerate(f, 1):
            m = SHA_LINE_RE.match(line)
            if not m:
                raise InputError(f"sha256.txt satır {i} biçimsiz: {line!r}")
            name = m.group(2)
            if name in recorded:
                raise InputError(f"sha256.txt satır {i}: {name} iki kez")
            recorded[name] = m.group(1)
    diffs = sorted(p.name for p in gold_dir.iterdir() if p.is_file() and p.name.endswith(".diff"))
    if not diffs:
        raise InputError(f"gold dizininde .diff yok: {gold_dir}")
    if set(diffs) != set(recorded):
        missing = sorted(set(recorded) - set(diffs))
        extra = sorted(set(diffs) - set(recorded))
        raise InputError(f"sha256.txt ile dizin farklı: dosyası olmayan {missing}, kaydı olmayan {extra}")
    out = []
    for name in diffs:
        data = (gold_dir / name).read_bytes()
        got = sha256(data)
        if got != recorded[name]:
            raise InputError(f"{name}: sha256 {got} != kayıtlı {recorded[name]}")
        out.append((name[:-len(".diff")], data))
    return out


def check_out_dir(out_dir: Path) -> list[Path]:
    """G2: çıktı dizininde yalnız bu betiğin ürettiği dosyalar var mı; silinecekleri döner."""
    if not out_dir.exists():
        return []
    if not out_dir.is_dir():
        raise InputError(f"çıktı yolu dizin değil: {out_dir}")
    found: list[Path] = []
    for p in sorted(out_dir.iterdir()):
        if p.is_file() and p.name == "manifest.tsv":
            found.append(p)
        elif p.is_dir():
            for q in sorted(p.iterdir()):
                if q.is_file() and PATCH_NAME_RE.match(q.name):
                    found.append(q)
                else:
                    raise InputError(f"çıktı dizininde beklenmeyen girdi: {q}")
        else:
            raise InputError(f"çıktı dizininde beklenmeyen girdi: {p}")
    return found


def git_apply_check(tree: Path, patch: bytes, scratch: Path, name: str) -> None:
    """E5: geçici kopyada `git apply --check`; başarısızsa CaseError (stderr ile)."""
    pfile = scratch / name
    pfile.write_bytes(patch)
    env = {k: v for k, v in os.environ.items() if k not in GIT_ENV_DROP}
    env["GIT_CEILING_DIRECTORIES"] = str(tree.parent)
    proc = subprocess.run([*GIT_APPLY, str(pfile)], cwd=tree, env=env, timeout=GIT_TIMEOUT_S,
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip().replace("\n", " | ")
        raise CaseError(f"{name}: git apply --check başarısız (çıkış {proc.returncode}): {msg}")


def build_case(vid: str, gold: bytes, src_dir: Path) -> CaseResult:
    """Bir örneğin bütün kısmi yamalarını üretir ve E1-E6'yı denetler."""
    res = CaseResult(vid)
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
        if not src_dir.is_dir():
            raise CaseError(f"zafiyetli ağaç yok: {src_dir}")
        sources: dict[str, str] = {}
        for f in files:
            p = src_dir / f.path
            if f.is_new:
                if p.exists():
                    raise CaseError(f"yeni dosya zafiyetli ağaçta zaten var: {f.path}")
            else:
                if not p.is_file():
                    raise CaseError(f"değişen dosya zafiyetli ağaçta yok: {f.path}")
                sources[f.path] = H.read(p)
        try:
            rebuilt = H.rebuild(files, sources)
            expected = H.apply_files(files, sources)
        except H.HunkError as e:
            raise CaseError(f"gold zafiyetli ağaca uygulanamadı: {e}") from e
        if rebuilt.encode("utf-8") != gold:
            raise CaseError("yeniden üretilen diff gold ile aynı değil: "
                            + H.first_difference(rebuilt, text))
        refs = H.hunk_refs(files)
        res.n_hunks = len(refs)
        if len(refs) > 99:
            raise CaseError(f"hunk sayısı h<NN> adına sığmıyor: {len(refs)}")
        if len(refs) == 1:
            res.rows.append(_row(vid, refs[0], "", "tek_hunk"))
            return res
        with tempfile.TemporaryDirectory(prefix="aegis_ov_") as tmp:
            tree = Path(tmp) / "tree"
            shutil.copytree(src_dir, tree)
            scratch = Path(tmp) / "patches"
            scratch.mkdir()
            for r in refs:
                name = f"h{r.no:02d}.diff"
                try:
                    partial_text = H.rebuild(files, sources, exclude=r.no)
                    if not partial_text:
                        raise CaseError(f"{name}: kısmi yama boş")
                    partial = H.parse_diff(partial_text)
                    tree_after = H.add_hunk_back(partial, r, sources)
                except H.HunkError as e:
                    raise CaseError(f"{name}: {e}") from e
                if tree_after != expected:
                    diff_paths = sorted(p for p in set(tree_after) | set(expected)
                                        if tree_after.get(p) != expected.get(p))
                    raise CaseError(f"{name}: kısmi + çıkarılan hunk gold değil: {diff_paths}")
                data = partial_text.encode("utf-8")
                git_apply_check(tree, data, scratch, name)
                res.patches[name] = data
                res.rows.append(_row(vid, r, sha256(data), "uretildi"))
    except CaseError as e:
        res.rows = [(vid,) + ("",) * (len(MANIFEST_COLUMNS) - 2) + (_clean(f"durdu: {e}"),)]
        res.patches = {}
        res.error = str(e)
    return res


def _clean(s: str) -> str:
    return s.replace("\t", " ").replace("\r", " ").replace("\n", " ")


def _row(vid: str, r: H.HunkRef, sha: str, status: str) -> tuple[str, ...]:
    h = r.hunk
    return (vid, str(r.no), r.path, str(h.old_start), str(h.old_len), str(h.new_start),
            str(h.new_len), str(h.added), str(h.removed), "1" if r.is_new else "0", sha, status)


def manifest_bytes(results: Sequence[CaseResult]) -> bytes:
    lines = ["\t".join(MANIFEST_COLUMNS)]
    for res in results:
        lines.extend("\t".join(row) for row in res.rows)
    return ("\n".join(lines) + "\n").encode("utf-8")


def write_outputs(out_dir: Path, stale: Sequence[Path], results: Sequence[CaseResult]) -> None:
    for p in stale:
        p.unlink()
    if out_dir.exists():
        for d in sorted(out_dir.iterdir()):
            if d.is_dir() and not any(d.iterdir()):
                d.rmdir()
    out_dir.mkdir(parents=True, exist_ok=True)
    for res in results:
        if not res.patches:
            continue
        d = out_dir / res.vid
        d.mkdir(exist_ok=True)
        for name in sorted(res.patches):
            (d / name).write_bytes(res.patches[name])
    (out_dir / "manifest.tsv").write_bytes(manifest_bytes(results))


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--gold", type=Path, default=ROOT / "data" / "oracle_validity" / "gold")
    ap.add_argument("--src", type=Path, default=ROOT / "data" / "src")
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "oracle_validity" / "partial")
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
        stale = check_out_dir(args.out)
        if shutil.which("git") is None:
            raise EnvError("git PATH'te yok")
        results = []
        for vid, data in golds:
            try:
                results.append(build_case(vid, data, args.src / vid))
            except (OSError, subprocess.SubprocessError) as e:
                raise EnvError(f"{vid}: {type(e).__name__}: {e}") from e
    except InputError as e:
        print(f"HATA (girdi): {e}", file=sys.stderr)
        return 2
    except OSError as e:                           # load_gold / check_out_dir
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
    ok = [r for r in results if r.error is None]
    n_single = sum(1 for r in ok if r.n_hunks == 1)
    n_patches = sum(len(r.patches) for r in ok)
    print(f"örnek: {len(results)}; duran: {len(stopped)}; tek hunk'lı: {n_single}; "
          f"çok hunk'lı: {len(ok) - n_single}; hunk toplamı (duranlar hariç): "
          f"{sum(r.n_hunks for r in ok)}; kısmi yama: {n_patches}")
    return 1 if stopped else 0


if __name__ == "__main__":
    raise SystemExit(main())
