"""İş 4 yolları üzerinde iş 3 sanitizer kayıtlarından kanıt toplar (Hafta 6 iş 5).

Girdi : data/results/taint_match/matches.tsv (match_taint.py)
        data/results/taint_paths/paths.tsv, summary.tsv, meta.tsv (find_taint_paths.py)
Çıktı : data/results/taint_sanitizers/evidence.tsv, path_status.tsv, summary.tsv,
        meta.tsv (varsayılan; --out ile değişir)

Konum kuralı, durumlar ve off_path tanımı aegis/taint_sanitizers.py belgesindedir.
Graf, DB, kaynak kodu, katalog, varyant, payload_expr, resmî düzeltme, exploit
testi ve advisory okunmaz.

Denetimler (hepsi toplamadan önce; biri tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
  1. matches.tsv başlığı taint_match.RECORD_COLUMNS; paths.tsv başlığı
     taint_paths.PATH_COLUMNS.
  2. iş 4 meta.tsv'deki matches_sha256 gerçek matches.tsv'nin sha256'sı.
  3. iş 4 summary.tsv'de her örneğin tek status ve tek cwe satırı var; matches.tsv
     ve paths.tsv'deki her örnek bu kümede ve cwe'leri özetle aynı.
  4. Yol satırları kendi içinde tutarlı (hops, nodes, dirs, uç düğümler), yalnız
     searched örneklerde; out_of_taint örnekte sanitizer kaydı yok; sanitizer
     flag'i strong/weak (taint_sanitizers.PathMismatch da çıkış 2).

path_no   : paths.tsv'de başlıktan sonraki 1-tabanlı satır sırası.
evidence.tsv   : başlık + EVIDENCE_COLUMNS; path_no, sonra kayıt (path, line, col,
                 pattern_index, ...) sırasıyla.
path_status.tsv: başlık + PATH_STATUS_COLUMNS; path_no sırasıyla, her yol bir satır.
summary.tsv    : scope, key, numerator, denominator; örnekler vuln_id sırasıyla, sonra
                 ALL; anahtarlar taint_sanitizers.summary_rows belgesinde.
meta.tsv       : key, value (girdi ve kod sha256'ları, sayılar).
Hepsi UTF-8, LF, sekmeyle ayrılmış; zaman damgası ve makine yolu yok; iki koşu
bayt bayt aynıdır. Yazım dosya başına geçici dosya + os.replace ile.

Kullanım:
    python scripts/collect_sanitizers.py
    python scripts/collect_sanitizers.py --matches data/results/taint_match --paths data/results/taint_paths --out data/results/taint_sanitizers
"""
from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path
from typing import Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import taint_match as TM  # noqa: E402
from aegis import taint_paths as TP  # noqa: E402
from aegis import taint_sanitizers as TS  # noqa: E402

_spec = importlib.util.spec_from_file_location("find_taint_paths", ROOT / "scripts" / "find_taint_paths.py")
FP = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(FP)
MT = FP.MT

InputError = FP.InputError
sha256_bytes = FP.sha256_bytes
write_atomic = FP.write_atomic
read_tsv = FP.read_tsv
table_tsv = FP.table_tsv


def read_paths_meta(path: Path) -> dict[str, str]:
    header, rows = read_tsv(path)
    if header != ["key", "value"]:
        raise InputError(f"iş 4 meta başlığı beklenmiyor: {header}")
    meta = {r["key"]: r["value"] for r in rows}
    if not meta.get("matches_sha256"):
        raise InputError("iş 4 meta'sında matches_sha256 yok")
    return meta


def read_paths_statuses(path: Path) -> dict[str, tuple[str, str]]:
    """vuln_id -> (iş 4 status, cwe); iş 4 summary.tsv'nin pay=1 satırlarından."""
    header, rows = read_tsv(path)
    if header != ["scope", "key", "numerator", "denominator"]:
        raise InputError(f"iş 4 summary başlığı beklenmiyor: {header}")
    got: dict[str, dict[str, list[str]]] = {}
    for r in rows:
        if r["scope"] == "ALL":
            continue
        d = got.setdefault(r["scope"], {"status": [], "cwe": []})
        for k in d:
            if r["key"].startswith(f"{k}=") and r["numerator"] == "1":
                d[k].append(r["key"].split("=", 1)[1])
    out = {}
    for vid, d in sorted(got.items()):
        if len(d["status"]) != 1 or len(d["cwe"]) != 1:
            raise InputError(f"iş 4 özetinde tek status/cwe yok: {vid}")
        out[vid] = (d["status"][0], d["cwe"][0])
    if not out:
        raise InputError("iş 4 özetinde örnek yok")
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--matches", type=Path, default=ROOT / "data" / "results" / "taint_match")
    ap.add_argument("--paths", type=Path, default=ROOT / "data" / "results" / "taint_paths")
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "results" / "taint_sanitizers")
    args = ap.parse_args(argv)

    try:
        mpath = args.matches / "matches.tsv"
        ppath = args.paths / "paths.tsv"
        mheader, mrows = read_tsv(mpath)
        if tuple(mheader) != TM.RECORD_COLUMNS:
            raise InputError(f"matches.tsv başlığı beklenmiyor: {mheader}")
        pheader, prows = read_tsv(ppath)
        if tuple(pheader) != TP.PATH_COLUMNS:
            raise InputError(f"paths.tsv başlığı beklenmiyor: {pheader}")
        pmeta = read_paths_meta(args.paths / "meta.tsv")
        msha = sha256_bytes(mpath.read_bytes())
        if pmeta["matches_sha256"] != msha:
            raise InputError(f"iş 4 meta'sındaki matches sha256'sı gerçek matches.tsv'ninkinden "
                             f"farklı: {pmeta['matches_sha256']} != {msha}")
        statuses = read_paths_statuses(args.paths / "summary.tsv")
        recs: dict[str, list[TS.SanRecord]] = {v: [] for v in statuses}
        for r in mrows:
            vid = r["vuln_id"]
            if vid not in statuses:
                raise InputError(f"matches.tsv'de bilinmeyen örnek: {vid}")
            if r["cwe"] != statuses[vid][1]:
                raise InputError(f"kaydın cwe'si özetle farklı: {vid} {r['cwe']}")
            if r["role"] == "sanitizer":
                recs[vid].append(TS.SanRecord.from_row(r))
        paths: dict[str, list[TS.PathRow]] = {v: [] for v in statuses}
        for i, r in enumerate(prows, start=1):
            vid = r["vuln_id"]
            if vid not in statuses:
                raise InputError(f"paths.tsv'de bilinmeyen örnek: {vid}")
            if r["cwe"] != statuses[vid][1]:
                raise InputError(f"yolun cwe'si özetle farklı: {vid} {r['cwe']}")
            paths[vid].append(TS.PathRow.from_row(i, r))
        sstat: dict[str, str] = {}
        for vid, (st, _) in statuses.items():
            sstat[vid] = TS.sample_status(st, len(paths[vid]))
            if st == "out_of_taint" and recs[vid]:
                raise TS.PathMismatch(f"{vid}: out_of_taint örnekte sanitizer kaydı var")
    except (InputError, TS.PathMismatch) as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2

    erows: list[list[str]] = []
    psrows: list[list[str]] = []
    srows: list[tuple] = []
    counts = {s: 0 for s in TS.SAMPLE_STATUSES}
    n_off = n_san = 0
    for vid, (_, cwe) in statuses.items():
        ev, st_rows, off = TS.collect(paths[vid], recs[vid])
        counts[sstat[vid]] += 1
        n_off += len(off)
        n_san += len(recs[vid])
        erows.extend(e.row() for e in ev)
        psrows.extend(st_rows)
        srows.extend(TS.summary_rows(vid, cwe, sstat[vid], paths[vid], st_rows, ev,
                                     recs[vid], off))
    erows.sort(key=lambda r: int(r[0]))  # örnekler arası path_no sırası (sort kararlı)
    psrows.sort(key=lambda r: int(r[0]))
    srows.extend(TS.total_rows(srows))

    meta = {
        "matches_sha256": msha,
        "paths_sha256": sha256_bytes(ppath.read_bytes()),
        "paths_summary_sha256": sha256_bytes((args.paths / "summary.tsv").read_bytes()),
        "paths_meta_sha256": sha256_bytes((args.paths / "meta.tsv").read_bytes()),
        "paths_matches_sha256": pmeta["matches_sha256"],
        "taint_sanitizers_sha256": sha256_bytes(Path(TS.__file__).read_bytes()),
        "script_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "n_samples": len(statuses),
        "n_paths": len(psrows),
        "n_evidence": len(erows),
        "n_sanitizer_records": n_san,
        "n_off_path": n_off,
    }

    args.out.mkdir(parents=True, exist_ok=True)
    write_atomic(args.out / "evidence.tsv", table_tsv(TS.EVIDENCE_COLUMNS, erows))
    write_atomic(args.out / "path_status.tsv", table_tsv(TS.PATH_STATUS_COLUMNS, psrows))
    write_atomic(args.out / "summary.tsv", MT.summary_tsv(srows))
    write_atomic(args.out / "meta.tsv", MT.meta_tsv(meta))

    pst = {s: sum(r[5] == s for r in psrows) for s in TS.PATH_STATUSES}
    print(f"{len(statuses)} örnek, {len(psrows)} yol, {len(erows)} kanıt, "
          f"{n_off}/{n_san} off_path -> {args.out}")
    print("  yollar: " + "  ".join(f"{k}={v}" for k, v in pst.items()))
    print("  örnekler: " + "  ".join(f"{k}={v}" for k, v in counts.items()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
