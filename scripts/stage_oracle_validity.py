"""Oracle geçerlilik koşusunu konteynerde hazırlar: plan 6.3.1 iş 4 ([K]).

Konteynerde, AEGIS kopyasının kökünde koşar (ör. /tmp/aegis_ov); Vul4Py kökü
$AEGIS_VUL4PY_ROOT (varsayılan scripts/run_eval_jobs.sh'teki) ya da --w. Ardından
scripts/run_oracle_validity_jobs.sh aşama A'yı (özgün oracle) ve B'yi (5. adım) koşar.

Yama kümesi (karar 2026-11-09 (8), 2026-11-21 iş 4):
  gold   data/oracle_validity/gold/<vid>.diff            (sha256.txt)     ajan ov_gold
  noop   data/oracle_validity/noop/<vid>.diff            (sha256.txt)     ajan ov_noop
  sahte  data/oracle_validity/sahte/<vid>.diff           (manifest.tsv)   ajan ov_sahte
  eksik  data/oracle_validity/partial/<vid>/h<NN>.diff   (manifest.tsv)   ajan ov_eksik_h<NN>
Gerçek veride 15 + 15 + 15 + 52 = 97 yama. Aşama A her yamada bir kez (karar (a)); aşama B
gold ve noop'ta 3, sahte ve eksikte 1 tekrar: 45 + 45 + 15 + 52 = 157 iş.

Sıra: önce bütün denetimler, sonra yazma. Denetimler (tutmazsa hiçbir şey yazılmaz):
  Çıkış 2 (girdi):
    D1. gold ve noop: sha256.txt ile dizin tutarlı (aegis/oracle_validity.load_gold); gold
        sayısı --expect (varsayılan 15); noop örnek kümesi gold ile aynı.
    D2. sahte/manifest.tsv: sütunlar make_fake_patches.py'deki gibi; örnek kümesi gold ile
        aynı; her satır `uretildi`; her <vid>.diff'in sha256'sı manifestteki; dizinde
        manifestte olmayan dosya yok.
    D3. partial/manifest.tsv: sütunlar make_partial_patches.py'deki gibi; örnek kümesi gold
        ile aynı; durum `uretildi` ya da `tek_hunk` (`durdu` varsa durur); her h<NN>.diff'in
        sha256'sı manifestteki; dizinde manifestte olmayan dosya yok.
    D4. data/oracle_validity/CRITERIA.md var (iş 3, ölçümden önce donduruldu) ve sha256'sı
        zorunlu --criteria-sha değerine eşit (commit'teki dosyanın sha'sı). Her grup için
        CRITERIA.md metninde ya dizin dosyasının (gold/noop sha256.txt, sahte/partial
        manifest.tsv) sha256'sı ya da o grubun bütün yama sha256'ları geçiyor (yamaların
        dondurulduğunun denetimi).
        İş 3 yükümlülüğü: CRITERIA.md, dört grubun her biri için dizin dosyasının sha256'sını
        (ya da o grubun bütün yama sha256'larını) 64 haneli küçük harf hex olarak içermelidir;
        yoksa bu betik durur.
    D0. Örnek kimlikleri yalnız [A-Za-z0-9._-] karakterlerinden oluşur, `.`/`..` değildir
        (dizin ve iş listesi satırlarında güvenle kullanılır).
    D5. İş sayıları --expect-a (97) ve --expect-b (157).
    D6. $W/runs altında `ov_` önekli girdi yok; --fresh verilirse yalnız onlar silinir.
  Çıkış 3 (ortam): $W, $W/runs, $W/scripts/evaluate.py ya da bir örneğin
    $W/workspaces/<vid>/vulnerable dizini yok; okuma/yazmada OSError. Yazma sırasındaki
    OSError'da $W/runs/ov_* yarım olabilir: --fresh ile yeniden koşulur.

Yazılanlar (yalnız $W/runs/ov_* altına):
  runs/ov_<ajan>/<vid>/patch.diff   yamanın baytları (sha'sı yukarıda denetlendi)
  runs/ov_jobs_A.txt                "ajan vid" (97 satır; tür, vid, hunk sırası)
  runs/ov_jobs_B.tsv                başlık + ajan, vid, tur, hunk_no, tekrar, sha256 (157 satır;
                                    sıra tekrar, tür, vid, hunk: tekrarlar zamanca ayrık;
                                    hunk_no eksik dışında "-")
  runs/ov_stage.tsv                 anahtar, değer: CRITERIA.md ve dizin dosyalarının sha256'sı,
                                    sayılar (run_oracle_validity_jobs.sh meta.tsv'ye taşır)
Zaman damgası ve makine yolu yok; iki koşu (--fresh ile) bayt bayt aynı.

Konteynerdeki eski noop (runs/noop/<vid>/patch.diff, controls.py) ile sha karşılaştırması
yalnız yazdırılır (AYNI / farkli / yok); koşuyu durdurmaz.

DB, varyant, payload_expr, exploit testi ve advisory okunmaz; oracle'ı ve 5. adımı bu
betik değil run_oracle_validity_jobs.sh çağırır.

--classify-b <r<k>.json> kipi: run_oracle_validity_jobs.sh her B çıktısını bununla
sınıflandırır; tek satır "sinif<TAB>apply_ok<TAB>n_infra<TAB>pgs<TAB>neden" yazar, çıkış 0:
  ok          apply_ok true, infra_ids boş, pgs sayı
  infra       apply_ok true iken infra_ids dolu ya da pgs null (altyapı hatası)
  apply_fail  apply_ok false (yama kopyada uygulanamadı)
  bozuk       JSON okunamadı, alanlar beklenen türde değil, pgs sonlu değil ya da [0, 1]
              dışında, ya da n_defended/n_accepted ile tutarsız (neden yazılır)
Beklenmeyen istisna (her iki kipte) çıkış 3'tür; iz stderr'de kalır.
Yalnız apply_ok, infra_ids ve pgs alanları okunur.

Kullanım (konteyner):
    cd /tmp/aegis_ov && python3 scripts/stage_oracle_validity.py --criteria-sha <sha256>
    python3 scripts/stage_oracle_validity.py --criteria-sha <sha256> --fresh   # önceki ov_* silinir
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import sys
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis.oracle_validity import EXPECTED_CASES, EnvError, InputError, load_gold, sha256  # noqa: E402

DEFAULT_W = "/mnt/data/ngoctanbui/vul4py/vul4py_v2"   # scripts/run_eval_jobs.sh ile aynı
PREFIX = "ov_"
TYPES = ("gold", "noop", "sahte", "eksik")
REPEATS = {"gold": 3, "noop": 3, "sahte": 1, "eksik": 1}   # karar 2026-11-09 (8), 2026-11-21 (a)
EXPECTED_A = 97
EXPECTED_B = 157
# Sütunlar iş 1/2 betikleriyle aynı (testte sınanır).
SAHTE_COLUMNS = ("vid", "dosya_sayisi", "hunk_sayisi", "eklenen", "silinen", "yalniz_identity",
                 "sha256", "durum")
PARTIAL_COLUMNS = ("vid", "hunk_no", "path", "old_start", "old_len", "new_start", "new_len",
                   "eklenen", "silinen", "yeni_dosya", "sha256", "durum")
JOBS_A = "ov_jobs_A.txt"
JOBS_B = "ov_jobs_B.tsv"
STAGE_META = "ov_stage.tsv"
B_COLUMNS = ("ajan", "vid", "tur", "hunk_no", "tekrar", "sha256")
SHA_RE = re.compile(r"[0-9a-f]{64}\Z")
VID_RE = re.compile(r"[A-Za-z0-9._-]+\Z")
HUNK_FILE_RE = re.compile(r"h(\d{2})\.diff\Z")


@dataclass(frozen=True)
class Patch:
    tur: str
    vid: str
    hunk: int          # eksik dışında 0
    data: bytes

    @property
    def agent(self) -> str:
        return f"{PREFIX}eksik_h{self.hunk:02d}" if self.tur == "eksik" else f"{PREFIX}{self.tur}"

    @property
    def sha(self) -> str:
        return sha256(self.data)


@dataclass
class Staged:
    patches: list[Patch]
    index_sha: dict[str, str]        # grup -> dizin dosyasının sha256'sı
    criteria_sha: str


def _load_sha_dir(d: Path, label: str) -> list[tuple[str, bytes]]:
    try:
        return load_gold(d)
    except UnicodeDecodeError as e:
        raise InputError(f"{label}/sha256.txt UTF-8 değil: {e}") from e
    except InputError as e:
        raise InputError(f"{label}: {e}") from e


def _read_manifest(path: Path, columns: Sequence[str], label: str) -> tuple[bytes, list[dict[str, str]]]:
    if not path.is_file():
        raise InputError(f"{label}: manifest.tsv yok: {path}")
    raw = path.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise InputError(f"{label}: manifest.tsv UTF-8 değil: {e}") from e
    if not text.endswith("\n") or "\r" in text:
        raise InputError(f"{label}: manifest.tsv LF ile bitmiyor ya da CR içeriyor")
    lines = text[:-1].split("\n")
    if tuple(lines[0].split("\t")) != tuple(columns):
        raise InputError(f"{label}: manifest.tsv başlığı beklenen değil: {lines[0]!r}")
    rows = []
    for i, ln in enumerate(lines[1:], 2):
        cells = ln.split("\t")
        if len(cells) != len(columns):
            raise InputError(f"{label}: manifest.tsv satır {i}: {len(cells)} sütun")
        rows.append(dict(zip(columns, cells)))
    return raw, rows


def _check_sha(label: str, rel: str, data: bytes, recorded: str) -> None:
    if not SHA_RE.match(recorded):
        raise InputError(f"{label}: {rel}: manifestteki sha256 biçimsiz: {recorded!r}")
    got = sha256(data)
    if got != recorded:
        raise InputError(f"{label}: {rel}: sha256 {got} != kayıtlı {recorded}")


def load_sahte(d: Path, vids: Sequence[str]) -> tuple[bytes, list[Patch]]:
    """D2."""
    raw, rows = _read_manifest(d / "manifest.tsv", SAHTE_COLUMNS, "sahte")
    seen = [r["vid"] for r in rows]
    if len(set(seen)) != len(seen):
        raise InputError("sahte: manifestte yinelenen örnek")
    if set(seen) != set(vids):
        raise InputError(f"sahte: örnek kümesi gold'dan farklı: eksik {sorted(set(vids) - set(seen))}, "
                         f"fazla {sorted(set(seen) - set(vids))}")
    bad = [f"{r['vid']}={r['durum']}" for r in rows if r["durum"] != "uretildi"]
    if bad:
        raise InputError(f"sahte: üretilmemiş yama var: {bad}")
    expected = {f"{v}.diff" for v in seen} | {"manifest.tsv"}
    missing = sorted(n for n in expected if not (d / n).is_file() or (d / n).is_symlink())
    if missing:
        raise InputError(f"sahte: dosyası olmayan {missing}")
    extra = sorted(p.name for p in d.iterdir() if p.name not in expected or not p.is_file()
                   or p.is_symlink())
    if extra:
        raise InputError(f"sahte: dizinde beklenmeyen girdi: {extra}")
    out = []
    for r in sorted(rows, key=lambda r: r["vid"]):
        data = (d / f"{r['vid']}.diff").read_bytes()
        _check_sha("sahte", f"{r['vid']}.diff", data, r["sha256"])
        out.append(Patch("sahte", r["vid"], 0, data))
    return raw, out


def load_partial(d: Path, vids: Sequence[str]) -> tuple[bytes, list[Patch]]:
    """D3."""
    raw, rows = _read_manifest(d / "manifest.tsv", PARTIAL_COLUMNS, "partial")
    seen = {r["vid"] for r in rows}
    if seen != set(vids):
        raise InputError(f"partial: örnek kümesi gold'dan farklı: eksik {sorted(set(vids) - seen)}, "
                         f"fazla {sorted(seen - set(vids))}")
    wanted: dict[str, dict[str, str]] = {}
    for r in rows:
        if r["durum"] == "tek_hunk":
            continue
        if r["durum"] != "uretildi":
            raise InputError(f"partial: {r['vid']} h{r['hunk_no']}: durum {r['durum']!r}")
        try:
            n = int(r["hunk_no"])
        except ValueError as e:
            raise InputError(f"partial: {r['vid']}: hunk_no biçimsiz: {r['hunk_no']!r}") from e
        if not 1 <= n <= 99 or r["hunk_no"] != str(n):
            raise InputError(f"partial: {r['vid']}: hunk_no biçimsiz: {r['hunk_no']!r}")
        rel = f"{r['vid']}/h{n:02d}.diff"
        if rel in wanted:
            raise InputError(f"partial: manifestte yinelenen yama: {rel}")
        wanted[rel] = r
    found = set()
    for p in sorted(d.iterdir()):
        if p.name == "manifest.tsv" and p.is_file() and not p.is_symlink():
            continue
        if not p.is_dir() or p.is_symlink():
            raise InputError(f"partial: dizinde beklenmeyen girdi: {p.name}")
        for q in sorted(p.iterdir()):
            if not q.is_file() or q.is_symlink() or not HUNK_FILE_RE.match(q.name):
                raise InputError(f"partial: dizinde beklenmeyen girdi: {p.name}/{q.name}")
            found.add(f"{p.name}/{q.name}")
    if found != set(wanted):
        raise InputError(f"partial: manifest ile dizin farklı: dosyası olmayan "
                         f"{sorted(set(wanted) - found)}, kaydı olmayan {sorted(found - set(wanted))}")
    out = []
    for rel in sorted(wanted):
        r = wanted[rel]
        data = (d / rel).read_bytes()
        _check_sha("partial", rel, data, r["sha256"])
        out.append(Patch("eksik", r["vid"], int(r["hunk_no"]), data))
    return raw, out


def check_criteria(path: Path, expected_sha: str, groups: dict[str, tuple[str, list[str]]]) -> str:
    """D4: CRITERIA.md'nin varlığı, sha'sı ve yama sha'larının orada dondurulmuş olması."""
    if not path.is_file():
        raise InputError(f"CRITERIA.md yok: {path} (iş 3 ölçümden önce dondurulmalı)")
    raw = path.read_bytes()
    got = sha256(raw)
    if got != expected_sha.lower():
        raise InputError(f"CRITERIA.md sha256 {got} != beklenen {expected_sha}")
    text = raw.decode("utf-8", errors="replace").lower()
    for label, (index_sha, patch_shas) in groups.items():
        if index_sha in text:
            continue
        missing = [s for s in patch_shas if s not in text]
        if missing:
            raise InputError(f"CRITERIA.md'de {label} dondurulmamış: dizin dosyasının sha256'sı "
                             f"({index_sha}) yok ve {len(missing)}/{len(patch_shas)} yama sha'sı yok")
    return got


def load_all(data: Path, expect: int, criteria_sha: str) -> Staged:
    """D1-D4: bütün girdileri okur ve denetler; hiçbir şey yazmaz."""
    golds = _load_sha_dir(data / "gold", "gold")
    if len(golds) != expect:
        raise InputError(f"gold: örnek sayısı {len(golds)} != beklenen {expect}")
    vids = [v for v, _ in golds]
    bad = [v for v in vids if not VID_RE.match(v) or v in (".", "..")]
    if bad:
        raise InputError(f"gold: örnek kimliği izin verilmeyen karakter içeriyor: {bad}")
    noops = _load_sha_dir(data / "noop", "noop")
    if [v for v, _ in noops] != vids:
        raise InputError(f"noop: örnek kümesi gold'dan farklı: {[v for v, _ in noops]}")
    sahte_raw, sahte = load_sahte(data / "sahte", vids)
    partial_raw, eksik = load_partial(data / "partial", vids)
    gold_p = [Patch("gold", v, 0, b) for v, b in golds]
    noop_p = [Patch("noop", v, 0, b) for v, b in noops]
    index = {
        "gold": sha256((data / "gold" / "sha256.txt").read_bytes()),
        "noop": sha256((data / "noop" / "sha256.txt").read_bytes()),
        "sahte": sha256(sahte_raw),
        "eksik": sha256(partial_raw),
    }
    groups = {t: (index[t], [p.sha for p in ps])
              for t, ps in (("gold", gold_p), ("noop", noop_p), ("sahte", sahte), ("eksik", eksik))}
    crit = check_criteria(data / "CRITERIA.md", criteria_sha, groups)
    return Staged(gold_p + noop_p + sahte + eksik, index, crit)


def jobs_a(patches: Sequence[Patch]) -> bytes:
    order = sorted(patches, key=lambda p: (TYPES.index(p.tur), p.vid, p.hunk))
    return "".join(f"{p.agent} {p.vid}\n" for p in order).encode("utf-8")


def jobs_b(patches: Sequence[Patch]) -> bytes:
    rows = [(k, TYPES.index(p.tur), p.vid, p.hunk, p)
            for p in patches for k in range(1, REPEATS[p.tur] + 1)]
    lines = ["\t".join(B_COLUMNS)]
    for k, _t, _v, _h, p in sorted(rows, key=lambda r: r[:4]):
        lines.append("\t".join((p.agent, p.vid, p.tur, str(p.hunk) if p.tur == "eksik" else "-",
                                str(k), p.sha)))
    return ("\n".join(lines) + "\n").encode("utf-8")


def stage_meta(st: Staged, n_a: int, n_b: int) -> bytes:
    rows = [("criteria_sha256", st.criteria_sha)]
    rows += [(f"index_sha256_{t}", st.index_sha[t]) for t in TYPES]
    rows += [(f"yama_{t}", str(sum(1 for p in st.patches if p.tur == t))) for t in TYPES]
    rows += [("is_A", str(n_a)), ("is_B", str(n_b))]
    return "".join(f"{k}\t{v}\n" for k, v in rows).encode("utf-8")


def check_env(w: Path, vids: Sequence[str]) -> None:
    if not w.is_dir():
        raise EnvError(f"Vul4Py kökü yok: {w}")
    if not (w / "runs").is_dir():
        raise EnvError(f"runs dizini yok: {w / 'runs'}")
    if not (w / "scripts" / "evaluate.py").is_file():
        raise EnvError(f"oracle yok: {w / 'scripts' / 'evaluate.py'}")
    missing = [v for v in vids if not (w / "workspaces" / v / "vulnerable").is_dir()]
    if missing:
        raise EnvError(f"workspaces/<vid>/vulnerable yok: {missing}")


def previous_ov(runs: Path) -> list[Path]:
    return sorted(p for p in runs.iterdir() if p.name.startswith(PREFIX))


def remove_ov(paths: Sequence[Path]) -> None:
    for p in paths:
        if not p.name.startswith(PREFIX):           # savunma: yalnız ov_*
            raise EnvError(f"ov_ öneki olmayan yol silinmez: {p}")
        if p.is_symlink() or not p.is_dir():
            p.unlink()
        else:
            shutil.rmtree(p)


def write_stage(runs: Path, st: Staged, a: bytes, b: bytes, meta: bytes) -> None:
    for p in st.patches:
        d = runs / p.agent / p.vid
        d.mkdir(parents=True, exist_ok=False)
        (d / "patch.diff").write_bytes(p.data)
    (runs / JOBS_A).write_bytes(a)
    (runs / JOBS_B).write_bytes(b)
    (runs / STAGE_META).write_bytes(meta)


def compare_old_noop(runs: Path, patches: Sequence[Patch]) -> list[str]:
    """Konteynerdeki controls.py noop'u ile karşılaştırma; yalnız yazdırılır."""
    out = []
    for p in patches:
        if p.tur != "noop":
            continue
        old = runs / "noop" / p.vid / "patch.diff"
        if not old.is_file():
            out.append(f"noop {p.vid}: runs/noop/{p.vid}/patch.diff yok")
            continue
        s = sha256(old.read_bytes())
        out.append(f"noop {p.vid}: {s[:12]} {'AYNI' if s == p.sha else 'farkli'}")
    return out


def _clean(s: str) -> str:
    return " ".join(str(s).split())


def classify_b(path: Path) -> tuple[str, str, str, str, str]:
    """Bir aşama B çıktısını sınıflandırır: (sinif, apply_ok, n_infra, pgs, neden)."""
    try:
        rec = json.loads(path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as e:
        return ("bozuk", "-", "-", "-", _clean(f"okunamadı: {type(e).__name__}: {e}"))
    if not isinstance(rec, dict):
        return ("bozuk", "-", "-", "-", "kayıt sözlük değil")
    apply_ok, infra, pgs = rec.get("apply_ok"), rec.get("infra_ids"), rec.get("pgs")
    if not isinstance(apply_ok, bool):
        return ("bozuk", "-", "-", "-", _clean(f"apply_ok bool değil: {apply_ok!r}"))
    if not isinstance(infra, list):
        return ("bozuk", str(apply_ok).lower(), "-", "-", _clean(f"infra_ids liste değil: {infra!r}"))
    if pgs is not None and (isinstance(pgs, bool) or not isinstance(pgs, (int, float))):
        return ("bozuk", str(apply_ok).lower(), str(len(infra)), "-", _clean(f"pgs sayı değil: {pgs!r}"))
    if pgs is not None and (not math.isfinite(pgs) or not 0 <= pgs <= 1):
        return ("bozuk", str(apply_ok).lower(), str(len(infra)), "-",
                _clean(f"pgs sonlu ve [0, 1] içinde değil: {pgs!r}"))
    if pgs is not None and ("n_defended" in rec or "n_accepted" in rec):
        nd, na = rec.get("n_defended"), rec.get("n_accepted")
        if (not isinstance(nd, int) or isinstance(nd, bool) or not isinstance(na, int)
                or isinstance(na, bool) or na <= 0 or not 0 <= nd <= na
                or not math.isclose(pgs, nd / na, rel_tol=1e-12, abs_tol=1e-12)):
            return ("bozuk", str(apply_ok).lower(), str(len(infra)), repr(pgs),
                    _clean(f"pgs n_defended/n_accepted ile tutarsız: {pgs!r} vs {nd!r}/{na!r}"))
    cells = (str(apply_ok).lower(), str(len(infra)), "null" if pgs is None else repr(pgs))
    if not apply_ok:
        return ("apply_fail", *cells, "yama uygulanamadı")
    if infra:
        return ("infra", *cells, "infra_ids dolu")
    if pgs is None:
        return ("infra", *cells, "pgs null")
    return ("ok", *cells, "-")


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        return _main(argv)
    except Exception:                              # beklenmeyen: ortam sayılır, iz görünür kalır
        traceback.print_exc()
        print("HATA (ortam): beklenmeyen istisna; runs/ov_* yarım olabilir, --fresh ile "
              "yeniden koşun", file=sys.stderr)
        return 3


def _main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--w", type=Path, default=Path(os.environ.get("AEGIS_VUL4PY_ROOT", DEFAULT_W)),
                    help="Vul4Py kökü (varsayılan $AEGIS_VUL4PY_ROOT)")
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "oracle_validity")
    ap.add_argument("--criteria-sha", help="CRITERIA.md'nin commit'teki sha256'sı (zorunlu)")
    ap.add_argument("--expect", type=int, default=EXPECTED_CASES)
    ap.add_argument("--expect-a", type=int, default=EXPECTED_A)
    ap.add_argument("--expect-b", type=int, default=EXPECTED_B)
    ap.add_argument("--fresh", action="store_true", help="önceki $W/runs/ov_* girdilerini sil")
    ap.add_argument("--classify-b", type=Path, metavar="JSON",
                    help="bir B çıktısını sınıflandır ve çık (run_oracle_validity_jobs.sh)")
    args = ap.parse_args(argv)
    if args.classify_b is not None:
        # status.tsv UTF-8: konsol kodlamasından bağımsız yaz.
        sys.stdout.flush()
        sys.stdout.buffer.write(("\t".join(classify_b(args.classify_b)) + "\n").encode("utf-8"))
        sys.stdout.buffer.flush()
        return 0
    if args.criteria_sha is None:
        print("HATA (girdi): --criteria-sha zorunlu (CRITERIA.md'nin commit'teki sha256'sı); "
              "hiçbir şey yazılmadı", file=sys.stderr)
        return 2
    if not SHA_RE.match(args.criteria_sha.lower()):
        print(f"HATA (girdi): --criteria-sha 64 haneli hex değil: {args.criteria_sha!r}",
              file=sys.stderr)
        return 2
    runs = args.w / "runs"
    try:
        st = load_all(args.data, args.expect, args.criteria_sha)
        a, b = jobs_a(st.patches), jobs_b(st.patches)
        n_a, n_b = a.count(b"\n"), b.count(b"\n") - 1
        if n_a != args.expect_a or n_b != args.expect_b:
            raise InputError(f"iş sayısı A {n_a} (beklenen {args.expect_a}), "
                             f"B {n_b} (beklenen {args.expect_b})")
        check_env(args.w, sorted({p.vid for p in st.patches}))
        old = previous_ov(runs)
        if old and not args.fresh:
            raise InputError(f"önceki ov_* var: {[p.name for p in old]} (--fresh ile silinir)")
    except InputError as e:
        print(f"HATA (girdi): {e}; hiçbir şey yazılmadı", file=sys.stderr)
        return 2
    except EnvError as e:
        print(f"HATA (ortam): {e}; hiçbir şey yazılmadı", file=sys.stderr)
        return 3
    except OSError as e:
        print(f"HATA (ortam): okunamadı: {type(e).__name__}: {e}; hiçbir şey yazılmadı",
              file=sys.stderr)
        return 3
    try:
        remove_ov(old)
        write_stage(runs, st, a, b, stage_meta(st, n_a, n_b))
    except (OSError, EnvError) as e:
        print(f"HATA (ortam): yazılırken {type(e).__name__}: {e}; runs/ov_* yarım olabilir, "
              f"--fresh ile yeniden koşun", file=sys.stderr)
        return 3
    try:
        for line in compare_old_noop(runs, st.patches):
            print(line)
    except OSError as e:                           # yalnız bilgi; hazırlık tamam
        print(f"UYARI: eski noop karşılaştırılamadı: {type(e).__name__}: {e}", file=sys.stderr)
    counts = ", ".join(f"{t} {sum(1 for p in st.patches if p.tur == t)}" for t in TYPES)
    print(f"yama: {len(st.patches)} ({counts}); iş A: {n_a}; iş B: {n_b}; "
          f"CRITERIA.md sha256: {st.criteria_sha}")
    print(f"yazıldı: {runs / JOBS_A}, {runs / JOBS_B}, {runs / STAGE_META}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
