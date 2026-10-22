"""Kanıt derleyicinin aday kümesini, tohumlarını ve özelliklerini yazar (Hafta 7 iş 1).

Girdi : data/graphs/summary.tsv ve data/graphs/<vuln_id>.json (build_codegraph.py)
        data/results/taint_match/matches.tsv, summary.tsv, meta.tsv (match_taint.py;
            summary.tsv'den yalnız örneğin taint_scope= ve cwe= satırı)
        data/results/taint_paths/paths.tsv, nodes.tsv, meta.tsv (find_taint_paths.py)
        data/results/taint_sanitizers/meta.tsv (collect_sanitizers.py; yalnız paths.tsv'nin
            sha256 kaydı için)
        data/results/codegraph_audit_v2/coverage.tsv (yalnız loc kolu; vuln_id, status,
            node_id sütunları)
Çıktı : data/results/evidence_candidates/ altında candidates.tsv, seeds_taint.tsv,
        seeds_loc.tsv, summary.tsv, meta.tsv

Aday küme, tohum ve özellik kuralları aegis/evidence_candidates.py belgesindedir.
DB, kaynak kodu, katalog dosyası, varyant, payload_expr, exploit testi ve advisory
okunmaz. Düzeltme yalnız coverage.tsv'nin en iç düğümleri olarak ve yalnız loc kolunda
kullanılır: taint tohumları, mesafeler ve pr_taint coverage.tsv'yi almaz.

Denetimler (hepsi hesaptan önce; biri tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
  1. matches.tsv başlığı taint_match.RECORD_COLUMNS, paths.tsv başlığı
     taint_paths.PATH_COLUMNS, nodes.tsv başlığı taint_paths.NODE_COLUMNS.
  2. iş 3 meta'sının catalog_sha256'sı dondurulmuş katalog (match_taint.CATALOG_SHA256);
     iş 3 ve iş 4 meta'larının graph_summary_sha256'sı gerçek graphs/summary.tsv'ninki.
  3. iş 4 meta'sının matches_sha256, match_summary_sha256, match_meta_sha256'sı iş 3
     dosyalarının gerçek sha256'ları; iş 4 meta'sının catalog ve codegraph sha256'sı
     iş 3'ünküyle aynı.
  4. iş 5 meta'sının matches_sha256, paths_sha256, paths_summary_sha256 ve
     paths_meta_sha256'sı gerçek dosyalarınki (paths.tsv'nin tek sha256 kaydı budur).
  5. summary.tsv'deki her örneğin <vuln_id>.json'u var, sha256'sı json_sha256 ve
     meta.codegraph_sha256'sı iş 3 meta'sınınki.
  6. coverage.tsv'nin sha256'sı COVERAGE_SHA256 (Hafta 6 iş 1'de dondurulan v2).
  7. Örnek kümeleri (graf summary, iş 3 summary) aynı; matches, paths, nodes ve
     coverage.tsv'deki her örnek bu kümede; nodes.tsv'nin düğüm kümesi her örnekte
     paths.tsv yollarının düğüm birleşimi; bütün tohum ve kayıt düğümleri grafta.
Tutarsız kayıt (evidence_candidates.SeedMismatch) de çıkış kodu 2.

candidates.tsv : başlık + CANDIDATE_COLUMNS; (vuln_id, node_id) sırasıyla, U'nun her
                 düğümü. pr_* repr(float) ile; tohumsuz kolda boş.
seeds_taint.tsv: başlık + TAINT_SEED_COLUMNS; (vuln_id, node_id) sırasıyla.
seeds_loc.tsv  : başlık + LOC_SEED_COLUMNS; (vuln_id, node_id) sırasıyla.
summary.tsv    : scope, key, numerator, denominator; örnekler vuln_id sırasıyla, sonra
                 ALL (anahtar başına toplam); anahtarlar evidence_candidates.summary_rows
                 belgesinde. ALL'da seeds;arm=<a>;none = tohumsuz örnek / örnek.
meta.tsv       : key, value (girdi ve kod sha256'ları, sabitler, sayılar).
Hepsi UTF-8, LF, sekmeyle ayrılmış; zaman damgası ve makine yolu yok; iki koşu bayt
bayt aynıdır. Yazım dosya başına geçici dosya + os.replace ile.

Kullanım:
    python scripts/build_evidence_candidates.py
    python scripts/build_evidence_candidates.py --graphs data/graphs --out data/results/evidence_candidates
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

from aegis import evidence_candidates as EC  # noqa: E402
from aegis import taint_match as TM  # noqa: E402
from aegis import taint_paths as TP  # noqa: E402

_spec = importlib.util.spec_from_file_location("find_taint_paths", ROOT / "scripts" / "find_taint_paths.py")
FP = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(FP)
MT = FP.MT

InputError = FP.InputError
sha256_bytes = FP.sha256_bytes
write_atomic = FP.write_atomic
read_tsv = FP.read_tsv
table_tsv = FP.table_tsv

COVERAGE_SHA256 = "ca2130c6a29f3c88ab43dbc73e632902cf84ba67b1f7e6e960ac0c8b4ce0b391"
COVERAGE_REQUIRED = ("vuln_id", "status", "node_id")
MAX_DIST = 4
DAMPING = 0.85
MAX_ITER = 200
TOL = 1e-12


def read_meta(path: Path, required: Sequence[str], label: str) -> dict[str, str]:
    header, rows = read_tsv(path)
    if header != ["key", "value"]:
        raise InputError(f"{label} meta başlığı beklenmiyor: {header}")
    meta = {r["key"]: r["value"] for r in rows}
    for k in required:
        if not meta.get(k):
            raise InputError(f"{label} meta'sında {k} yok")
    return meta


def expect_sha(label: str, recorded: str, actual: str) -> None:
    if recorded != actual:
        raise InputError(f"{label} sha256'sı farklı: kayıtlı {recorded} != gerçek {actual}")


def group(rows: Sequence[dict], samples: dict, label: str) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {v: [] for v in samples}
    for r in rows:
        if r["vuln_id"] not in out:
            raise InputError(f"{label}'de bilinmeyen örnek: {r['vuln_id']}")
        out[r["vuln_id"]].append(r)
    return out


def main(argv: Optional[Sequence[str]] = None,
         expected_catalog_sha: str = MT.CATALOG_SHA256,
         expected_coverage_sha: str = COVERAGE_SHA256) -> int:
    res = ROOT / "data" / "results"
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--graphs", type=Path, default=ROOT / "data" / "graphs")
    ap.add_argument("--matches", type=Path, default=res / "taint_match")
    ap.add_argument("--paths", type=Path, default=res / "taint_paths")
    ap.add_argument("--sanitizers", type=Path, default=res / "taint_sanitizers")
    ap.add_argument("--coverage", type=Path, default=res / "codegraph_audit_v2" / "coverage.tsv")
    ap.add_argument("--out", type=Path, default=res / "evidence_candidates")
    args = ap.parse_args(argv)

    m, p = args.matches, args.paths
    try:
        try:
            files = {
                "matches": m / "matches.tsv", "match_summary": m / "summary.tsv",
                "match_meta": m / "meta.tsv", "paths": p / "paths.tsv",
                "paths_summary": p / "summary.tsv", "paths_meta": p / "meta.tsv",
                "nodes": p / "nodes.tsv", "sanitizers_meta": args.sanitizers / "meta.tsv",
                "graph_summary": args.graphs / "summary.tsv", "coverage": args.coverage,
            }
            for f in files.values():
                if not f.is_file():
                    raise InputError(f"dosya yok: {f}")
            sha = {k: sha256_bytes(f.read_bytes()) for k, f in files.items()}

            mheader, mrows = read_tsv(files["matches"])
            if tuple(mheader) != TM.RECORD_COLUMNS:
                raise InputError(f"matches.tsv başlığı beklenmiyor: {mheader}")
            pheader, prows = read_tsv(files["paths"])
            if tuple(pheader) != TP.PATH_COLUMNS:
                raise InputError(f"paths.tsv başlığı beklenmiyor: {pheader}")
            nheader, nrows = read_tsv(files["nodes"])
            if tuple(nheader) != TP.NODE_COLUMNS:
                raise InputError(f"nodes.tsv başlığı beklenmiyor: {nheader}")
            cheader, crows = read_tsv(files["coverage"])
            missing = [c for c in COVERAGE_REQUIRED if c not in cheader]
            if missing:
                raise InputError(f"coverage.tsv'de sütun yok: {', '.join(missing)}")

            mmeta = read_meta(files["match_meta"], ("catalog_sha256", "codegraph_sha256",
                                                    "graph_summary_sha256"), "iş 3")
            pmeta = read_meta(files["paths_meta"], ("matches_sha256", "match_summary_sha256",
                                                    "match_meta_sha256", "catalog_sha256",
                                                    "codegraph_sha256", "graph_summary_sha256"),
                              "iş 4")
            smeta = read_meta(files["sanitizers_meta"], ("matches_sha256", "paths_sha256",
                                                         "paths_summary_sha256",
                                                         "paths_meta_sha256"), "iş 5")
            expect_sha("iş 3 katalog", mmeta["catalog_sha256"], expected_catalog_sha)
            expect_sha("iş 4 katalog", pmeta["catalog_sha256"], expected_catalog_sha)
            expect_sha("iş 4 codegraph", pmeta["codegraph_sha256"], mmeta["codegraph_sha256"])
            for label, meta in (("iş 3", mmeta), ("iş 4", pmeta)):
                expect_sha(f"{label} graf summary", meta["graph_summary_sha256"],
                           sha["graph_summary"])
            for key, f in (("matches_sha256", "matches"), ("match_summary_sha256", "match_summary"),
                           ("match_meta_sha256", "match_meta")):
                expect_sha(f"iş 4 meta {key}", pmeta[key], sha[f])
            for key, f in (("matches_sha256", "matches"), ("paths_sha256", "paths"),
                           ("paths_summary_sha256", "paths_summary"),
                           ("paths_meta_sha256", "paths_meta")):
                expect_sha(f"iş 5 meta {key}", smeta[key], sha[f])
            expect_sha("coverage.tsv", expected_coverage_sha, sha["coverage"])

            scopes = FP.read_match_scopes(files["match_summary"])
            summary = FP.read_graph_summary(args.graphs)
            if set(summary) != set(scopes) or not summary:
                raise InputError(f"örnek kümeleri farklı: graf summary={len(summary)}, "
                                 f"iş 3 summary={len(scopes)}")
            recs = group(mrows, summary, "matches.tsv")
            paths = group(prows, summary, "paths.tsv")
            pnodes = group(nrows, summary, "nodes.tsv")
            cov = group(crows, summary, "coverage.tsv")
            for vid in summary:
                want = {nid for r in paths[vid] for nid in r["nodes"].split(EC.NODE_SEP)}
                got = {r["node_id"] for r in pnodes[vid]}
                if want != got:
                    raise InputError(f"{vid}: nodes.tsv düğümleri paths.tsv yollarıyla tutmuyor")
            graphs = FP.load_graphs(args.graphs, summary, mmeta["codegraph_sha256"])
        except (KeyError, TypeError, ValueError) as e:
            if isinstance(e, EC.SeedMismatch):
                raise
            raise InputError(f"girdi alanı eksik ya da yanlış türde: {e!r}") from e
    except (InputError, EC.SeedMismatch) as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2

    cand_rows: list[list] = []
    taint_rows: list[list] = []
    loc_rows: list[list] = []
    srows: list[tuple] = []
    try:
        for vid in summary:
            g = graphs[vid]
            try:
                # taint kolu: coverage.tsv'yi almaz
                feats = EC.structural(g, recs[vid], MAX_DIST)
                adj = EC.adjacency(g, ("calls", "contains"))
                seeds = {"taint": EC.taint_seeds(g, recs[vid], paths[vid]),
                         "loc": EC.loc_seeds(g, cov[vid])}
                reasons = {"taint": EC.taint_reason(scopes[vid][0], seeds["taint"]),
                           "loc": EC.loc_reason(cov[vid], seeds["loc"])}
            except EC.SeedMismatch as e:
                raise EC.SeedMismatch(f"{vid}: {e}") from e
            pr, pr_info = {}, {}
            for arm in EC.ARMS:
                if seeds[arm]:
                    vals, it, conv = EC.personalized_pagerank(adj, seeds[arm], DAMPING,
                                                              MAX_ITER, TOL)
                    pr[arm] = {k: EC.fmt_float(v) for k, v in vals.items()}
                    pr_info[arm] = (it, conv)
                else:
                    pr[arm] = {}
            for nid, f in feats.items():
                row = dict(f, vuln_id=vid, pr_taint=pr["taint"].get(nid, ""),
                           pr_loc=pr["loc"].get(nid, ""))
                cand_rows.append([row[c] for c in EC.CANDIDATE_COLUMNS])
            for nid, fl in seeds["taint"].items():
                n = feats[nid]
                taint_rows.append([vid, nid, n["kind"], n["own_tokens"], n["tokens"]]
                                  + [fl[k] for k in EC.TAINT_FLAGS])
            for nid, k in seeds["loc"].items():
                n = feats[nid]
                loc_rows.append([vid, nid, n["kind"], n["own_tokens"], n["tokens"], k])
            n_ranges = (sum(r["status"] == "covered" for r in cov[vid]), len(cov[vid]))
            srows.extend(EC.summary_rows(vid, g, seeds, reasons, pr_info, n_ranges, feats,
                                         MAX_ITER))
    except EC.SeedMismatch as e:
        print(f"HATA: tohum kayıtları grafla tutmuyor: {e}", file=sys.stderr)
        return 2
    srows.extend(EC.total_rows(srows))

    none = {a: sum(r[2] for r in srows if r[0] != "ALL" and r[1] == f"seeds;arm={a};none")
            for a in EC.ARMS}
    meta = {f"{k}_sha256": v for k, v in sha.items()}
    meta.update({
        "catalog_sha256": mmeta["catalog_sha256"],
        "codegraph_sha256": mmeta["codegraph_sha256"],
        "evidence_candidates_sha256": sha256_bytes(Path(EC.__file__).read_bytes()),
        "script_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "cost": "own_tokens",
        "max_dist": MAX_DIST,
        "dist_edges": "calls",
        "pagerank_edges": "calls,contains",
        "pagerank_damping": DAMPING,
        "pagerank_max_iter": MAX_ITER,
        "pagerank_tol": TOL,
        "n_samples": len(summary),
        "n_candidates": len(cand_rows),
        "n_seeds_taint": len(taint_rows),
        "n_seeds_loc": len(loc_rows),
        "n_seedless_taint": none["taint"],
        "n_seedless_loc": none["loc"],
    })

    args.out.mkdir(parents=True, exist_ok=True)
    write_atomic(args.out / "candidates.tsv", table_tsv(EC.CANDIDATE_COLUMNS, cand_rows))
    write_atomic(args.out / "seeds_taint.tsv", table_tsv(EC.TAINT_SEED_COLUMNS, taint_rows))
    write_atomic(args.out / "seeds_loc.tsv", table_tsv(EC.LOC_SEED_COLUMNS, loc_rows))
    write_atomic(args.out / "summary.tsv", MT.summary_tsv(srows))
    write_atomic(args.out / "meta.tsv", MT.meta_tsv(meta))

    print(f"{len(summary)} örnek, {len(cand_rows)} aday düğüm -> {args.out}")
    print(f"  taint tohumu {len(taint_rows)} düğüm, tohumsuz {none['taint']}/{len(summary)}")
    print(f"  loc tohumu {len(loc_rows)} düğüm, tohumsuz {none['loc']}/{len(summary)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
