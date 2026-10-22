"""İş 3 eşleşmelerinden çağrı grafı üzerinde taint yolları arar (Hafta 6 iş 4).

Girdi : data/results/taint_match/matches.tsv, summary.tsv, meta.tsv (match_taint.py)
        data/graphs/summary.tsv ve data/graphs/<vuln_id>.json (build_codegraph.py)
Çıktı : data/results/taint_paths/paths.tsv, nodes.tsv, summary.tsv, meta.tsv (izlenir)

Arama kuralları aegis/taint_paths.py belgesindedir. DB, kaynak kodu, katalog
dosyası, varyant, payload_expr, resmî düzeltme, exploit testi ve advisory
okunmaz. Sanitizer kayıtları yalnız sayılır (out_of_taint denetimi).

Denetimler (hepsi aramadan önce; biri tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
  1. matches.tsv başlığı taint_match.RECORD_COLUMNS; iş 3 meta'sının
     catalog_sha256'sı dondurulmuş katalog (match_taint.CATALOG_SHA256).
  2. graphs/summary.tsv'nin sha256'sı iş 3 meta'sındaki graph_summary_sha256.
  3. summary.tsv'deki her örneğin <vuln_id>.json dosyası var ve baytlarının sha256'sı
     summary'nin json_sha256'sı; JSON'un meta.codegraph_sha256'sı iş 3 meta'sındaki
     codegraph_sha256.
  4. Örnek kümeleri (graf summary, iş 3 summary) aynı; matches.tsv'deki her örnek
     bu kümede; her örneğin iş 3 özetinde tek taint_scope ve tek cwe satırı var,
     kayıtların cwe'si bununla aynı.
Kayıtlar grafla ya da özetle tutmazsa (taint_paths.MatchMismatch) de çıkış kodu 2.

paths.tsv : başlık + PATH_COLUMNS; vuln_id, havuz kaydı (path, line, col,
            pattern_index), sonra havuz içi sıra (hops, kaynak node_id, line, col,
            pattern_index). nodes ` > ` ile, dirs virgülle (0 kenarda boş).
nodes.tsv : başlık + NODE_COLUMNS; vuln_id, node_id sırasıyla; yalnız searched örnekler.
summary.tsv: scope, key, numerator, denominator; örnekler vuln_id sırasıyla, sonra
            ALL; anahtarlar taint_paths.summary_rows belgesinde. ALL = aynı
            anahtarlı satırların toplamı (status ve cwe paydası örnek sayısı).
meta.tsv  : key, value (girdi ve kod sha256'ları, parametreler, sayılar).
Hepsi UTF-8, LF, sekmeyle ayrılmış; zaman damgası ve makine yolu yok; iki koşu
bayt bayt aynıdır. Yazım dosya başına geçici dosya + os.replace ile.

Kullanım:
    python scripts/find_taint_paths.py
    python scripts/find_taint_paths.py --matches data/results/taint_match --graphs data/graphs --out data/results/taint_paths
"""
from __future__ import annotations

import argparse
import csv
import importlib.util
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import taint_match as TM  # noqa: E402
from aegis import taint_paths as TP  # noqa: E402

_spec = importlib.util.spec_from_file_location("match_taint", ROOT / "scripts" / "match_taint.py")
MT = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(MT)

InputError = MT.InputError
sha256_bytes = MT.sha256_bytes
write_atomic = MT.write_atomic
read_graph_summary = MT.read_graph_summary


def read_tsv(path: Path) -> tuple[list[str], list[dict]]:
    """Tırnaksız TSV (iş 3 çıktıları alanları olduğu gibi yazar)."""
    if not path.is_file():
        raise InputError(f"dosya yok: {path}")
    with open(path, encoding="utf-8", newline="") as f:
        rd = csv.reader(f, delimiter="\t", quoting=csv.QUOTE_NONE)
        header = next(rd, None)
        if header is None:
            raise InputError(f"boş dosya: {path}")
        rows = []
        for vals in rd:
            if len(vals) != len(header):
                raise InputError(f"sütun sayısı farklı: {path.name}: {vals[:3]}")
            rows.append(dict(zip(header, vals)))
    return header, rows


def read_match_meta(path: Path) -> dict[str, str]:
    header, rows = read_tsv(path)
    if header != ["key", "value"]:
        raise InputError(f"iş 3 meta başlığı beklenmiyor: {header}")
    meta = {r["key"]: r["value"] for r in rows}
    for k in ("catalog_sha256", "codegraph_sha256", "graph_summary_sha256"):
        if not meta.get(k):
            raise InputError(f"iş 3 meta'sında {k} yok")
    return meta


def read_match_scopes(path: Path) -> dict[str, tuple[str, str]]:
    """vuln_id -> (taint_scope, cwe); iş 3 summary.tsv'nin 1/1 satırlarından."""
    header, rows = read_tsv(path)
    if header != ["scope", "key", "numerator", "denominator"]:
        raise InputError(f"iş 3 summary başlığı beklenmiyor: {header}")
    got: dict[str, dict[str, list[str]]] = {}
    for r in rows:
        if r["scope"] == "ALL":
            continue
        d = got.setdefault(r["scope"], {"taint_scope": [], "cwe": []})
        for k in d:
            if r["key"].startswith(f"{k}=") and r["numerator"] == "1":
                d[k].append(r["key"].split("=", 1)[1])
    out = {}
    for vid, d in sorted(got.items()):
        if len(d["taint_scope"]) != 1 or len(d["cwe"]) != 1:
            raise InputError(f"iş 3 özetinde tek taint_scope/cwe yok: {vid}")
        out[vid] = (d["taint_scope"][0], d["cwe"][0])
    return out


def load_graphs(graphs: Path, summary: dict[str, dict], codegraph_sha: str) -> dict[str, dict]:
    problems: list[str] = []
    out: dict[str, dict] = {}
    for vid, row in summary.items():
        gp = graphs / f"{vid}.json"
        if not gp.is_file():
            problems.append(f"graf yok: {gp.name}")
            continue
        blob = gp.read_bytes()
        if sha256_bytes(blob) != row["json_sha256"]:
            problems.append(f"graf sha256 farklı: {gp.name}")
            continue
        d = json.loads(blob.decode("utf-8"))
        if d.get("meta", {}).get("codegraph_sha256") != codegraph_sha:
            problems.append(f"graf iş 3'ünkünden başka codegraph ile kurulmuş: {gp.name}")
        out[vid] = d
    if problems:
        raise InputError(f"{len(problems)} graf denetimi tutmadı:\n  " + "\n  ".join(problems))
    return out


def table_tsv(columns: Sequence[str], rows: Sequence[Sequence]) -> bytes:
    lines = ["\t".join(columns)]
    for r in rows:
        vals = [str(v) for v in r]
        assert len(vals) == len(columns) and not any(
            ch in v for v in vals for ch in "\t\r\n"), vals
        lines.append("\t".join(vals))
    return ("\n".join(lines) + "\n").encode("utf-8")


def main(argv: Optional[Sequence[str]] = None,
         expected_catalog_sha: str = MT.CATALOG_SHA256) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--matches", type=Path, default=ROOT / "data" / "results" / "taint_match")
    ap.add_argument("--graphs", type=Path, default=ROOT / "data" / "graphs")
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "results" / "taint_paths")
    args = ap.parse_args(argv)

    try:
        mpath = args.matches / "matches.tsv"
        header, mrows = read_tsv(mpath)
        if tuple(header) != TM.RECORD_COLUMNS:
            raise InputError(f"matches.tsv başlığı beklenmiyor: {header}")
        mmeta = read_match_meta(args.matches / "meta.tsv")
        if mmeta["catalog_sha256"] != expected_catalog_sha:
            raise InputError(f"iş 3 katalog sha256'sı farklı: {mmeta['catalog_sha256']} "
                             f"!= {expected_catalog_sha}")
        scopes = read_match_scopes(args.matches / "summary.tsv")
        gsum_path = args.graphs / "summary.tsv"
        summary = read_graph_summary(args.graphs)
        gsum_sha = sha256_bytes(gsum_path.read_bytes())
        if gsum_sha != mmeta["graph_summary_sha256"]:
            raise InputError(f"graf summary sha256'sı iş 3'ünkünden farklı: {gsum_sha}")
        if set(summary) != set(scopes) or not summary:
            raise InputError(f"örnek kümeleri farklı: graf summary={len(summary)}, "
                             f"iş 3 summary={len(scopes)}")
        by_vid: dict[str, list[dict]] = {v: [] for v in summary}
        for r in mrows:
            if r["vuln_id"] not in by_vid:
                raise InputError(f"matches.tsv'de bilinmeyen örnek: {r['vuln_id']}")
            if r["cwe"] != scopes[r["vuln_id"]][1]:
                raise InputError(f"kaydın cwe'si özetle farklı: {r['vuln_id']} {r['cwe']}")
            by_vid[r["vuln_id"]].append(r)
        graphs = load_graphs(args.graphs, summary, mmeta["codegraph_sha256"])
    except InputError as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2

    prows: list[list[str]] = []
    nrows: list[list] = []
    srows: list[tuple] = []
    statuses: dict[str, int] = {s: 0 for s in TP.STATUSES}
    try:
        for vid in summary:
            scope, cwe = scopes[vid]
            sinks, sources, n_san = TP.split_records(by_vid[vid])
            try:
                status = TP.sample_status(scope, sinks, sources, n_san)
                paths, extra = [], {"sinks_specific_uncapped": 0}
                if status == "searched":
                    paths, extra = TP.find_paths(graphs[vid], sinks, sources)
                cands, cost = TP.candidate_nodes(graphs[vid], paths)
            except TP.MatchMismatch as e:
                raise TP.MatchMismatch(f"{vid}: {e}") from e
            statuses[status] += 1
            prows.extend(p.row(vid, cwe) for p in paths)
            nrows.extend([vid] + [c[k] for k in TP.NODE_COLUMNS[1:]] for c in cands)
            srows.extend(TP.summary_rows(vid, cwe, status, graphs[vid], sinks, paths, extra,
                                         len(cands), cost))
    except TP.MatchMismatch as e:
        print(f"HATA: kayıtlar grafla tutmuyor: {e}", file=sys.stderr)
        return 2
    srows.extend(TP.total_rows(srows))

    meta = {
        "matches_sha256": sha256_bytes(mpath.read_bytes()),
        "match_summary_sha256": sha256_bytes((args.matches / "summary.tsv").read_bytes()),
        "match_meta_sha256": sha256_bytes((args.matches / "meta.tsv").read_bytes()),
        "catalog_sha256": mmeta["catalog_sha256"],
        "codegraph_sha256": mmeta["codegraph_sha256"],
        "graph_summary_sha256": gsum_sha,
        "taint_paths_sha256": sha256_bytes(Path(TP.__file__).read_bytes()),
        "script_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "max_hops": TP.MAX_HOPS,
        "max_sources_per_sink": TP.MAX_SOURCES_PER_SINK,
        "shape": TP.SHAPE,
        "edge_kind": "calls",
        "n_samples": len(summary),
        "n_paths": len(prows),
        "n_candidate_nodes": len(nrows),
    }

    args.out.mkdir(parents=True, exist_ok=True)
    write_atomic(args.out / "paths.tsv", table_tsv(TP.PATH_COLUMNS, prows))
    write_atomic(args.out / "nodes.tsv", table_tsv(TP.NODE_COLUMNS, nrows))
    write_atomic(args.out / "summary.tsv", MT.summary_tsv(srows))
    write_atomic(args.out / "meta.tsv", MT.meta_tsv(meta))

    print(f"{len(summary)} örnek, {len(prows)} yol, {len(nrows)} aday düğüm -> {args.out}")
    print("  " + "  ".join(f"{k}={v}" for k, v in statuses.items()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
