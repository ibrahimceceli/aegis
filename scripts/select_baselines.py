"""Kanıt seçiminin karşılaştırma tabanları: naif kesme, embedding top-k, tam dosya (Hafta 7 iş 5).

Girdi : iş 3'ün girdileri, iş 3 betiğinin load_inputs'u ile aynı biçimde ve aynı
        denetimlerle (scripts/select_evidence.py, denetim 1-6):
          data/results/evidence_candidates/ candidates.tsv, meta.tsv
          data/results/evidence_embeddings/ similarity.tsv, meta.tsv
          data/embeddings/unixcoder-base/<vuln_id>.npy, query.npy (git dışı)
          data/tokenizer/tokenizer.json (git dışı)
        data/results/evidence_candidates/ seeds_taint.tsv, seeds_loc.tsv (iş 1)
        data/results/taint_paths/paths.tsv (iş 4 yolları; naif kesmenin taint tohum sırası)
        data/results/taint_sanitizers/meta.tsv (yalnız paths.tsv'nin sha256 kaydı için)
        data/graphs/summary.tsv ve data/graphs/<vuln_id>.json (git dışı; naif kesmenin
            calls + contains komşulukları)
Çıktı : data/results/evidence_baselines/ selections.tsv, runs.tsv, summary.tsv, meta.tsv

Taban kuralları aegis/evidence_baselines.py belgesindedir; amaç ve maliyet
aegis/evidence_select.py'dendir (iş 3 Instance'ı). 3 taban x 32 örnek x 2 kol x 3 bütçe.
DB, kaynak kodu, varyant, payload_expr, exploit testi, advisory ve düzeltme aralıkları
(coverage.tsv) okunmaz. taint kolu seeds_loc.tsv'yi ve pr_loc'u almaz: taint satırları
yalnız seeds_taint.tsv, paths.tsv, graf ve iş 3 taint Instance'ından gelir.

Ek denetimler (hesaptan önce; tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
  7. İş 1 meta'sının graph_summary_sha256, paths_sha256 ve sanitizers_meta_sha256'sı
     gerçek dosyalarınki; taint_sanitizers meta'sının paths_sha256'sı gerçek paths.tsv'ninki.
  8. seeds_taint.tsv / seeds_loc.tsv başlığı evidence_candidates.TAINT_SEED_COLUMNS /
     LOC_SEED_COLUMNS; satır sayısı iş 1 meta'sının n_seeds_*; her tohum aday kümede ve
     kind, own_tokens, tokens'ı candidates.tsv'dekiyle aynı; yinelenen tohum yok;
     tohumsuz örnek sayısı n_seedless_*; bir örnekte kolun tohumu yoksa pr_<kol> sütunu
     boş, varsa dolu.
  9. paths.tsv başlığı taint_paths.PATH_COLUMNS; her yol örneğin aday kümesinde, yol
     düğümleri örneğin taint tohumları.
 10. Graf summary'sinin örnek kümesi aday kümeninkiyle aynı; her <vuln_id>.json'un
     sha256'sı summary'deki, meta.codegraph_sha256'sı iş 1 meta'sınınki
     (find_taint_paths.load_graphs); grafın düğüm kümesi örneğin aday kümesi.
 11. Her dosyada tek modül düğümü (tam dosya maliyeti için).
Taban ve seçim modüllerinin tutarsızlık hataları (BaselineError, SelectError) da çıkış
kodu 2.

selections.tsv: vuln_id, arm, budget, baseline, step (birimin 1-tabanlı sırası), unit
                (node_id ya da dosya yolu), unit_cost (bütçeden düşülen), node_id,
                node_cost (iş 3 maliyeti), shared (1: iki kolda aynı seçim, topk).
                whole_file'da birimin her aday düğümü ayrı satır (node_id sırası).
runs.tsv      : koşu başına bir satır: shared, n_nodes (|U|), n_order (sıradaki birim),
                n_units, n_sel (seçilen düğüm), stopped (naive: sığmayan düğümde durdu),
                empty_reason ('' / no_seed / none_fit), cost (taban kuralıyla), cost_nodes
                (iş 3 maliyetiyle, bilgi), f, f_U, f_ratio = f / f_U.
summary.tsv   : scope, key, numerator, denominator; örnekler vuln_id sırasıyla, sonra ALL:
                  empty;base=<t>;arm=<a>;B=<b>             boş seçim / 1
                  empty=<r>;base=<t>;arm=<a>;B=<b>         boşluk nedeni r / 1
                  stopped;base=naive;arm=<a>;B=<b>         sığmayan düğümde durdu / 1
                  cost;base=<t>;arm=<a>;B=<b>              kullanılan maliyet / B
                  nodes;base=<t>;arm=<a>;B=<b>             seçilen düğüm / |U|
                  units;base=<t>;arm=<a>;B=<b>             seçilen birim / sıradaki birim
meta.tsv      : key, value (girdi ve kod sha256'ları, sabitler, sayılar).
Sıra: vuln_id, kol (taint, loc), bütçe, taban (naive, topk, whole_file), adım. Kayan
noktalar repr(float). UTF-8, LF; zaman damgası ve makine yolu yok; iki koşu bayt bayt
aynı olmalıdır. Yazım dosya başına geçici dosya + os.replace.

Kullanım:
    python scripts/select_baselines.py
    python scripts/select_baselines.py --candidates data/results/evidence_candidates \\
        --embeddings data/results/evidence_embeddings --emb data/embeddings/unixcoder-base \\
        --tokenizer data/tokenizer/tokenizer.json --graphs data/graphs \\
        --paths data/results/taint_paths --sanitizers data/results/taint_sanitizers \\
        --out data/results/evidence_baselines
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import platform
import sys
from pathlib import Path
from typing import Callable, Optional, Sequence

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import evidence_baselines as EB  # noqa: E402
from aegis import evidence_candidates as EC  # noqa: E402
from aegis import evidence_embed as EE  # noqa: E402
from aegis import evidence_select as ES  # noqa: E402
from aegis import prompting as P  # noqa: E402
from aegis import taint_paths as TP  # noqa: E402


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SE = _load("select_evidence")
FP = SE.FP
MT = SE.MT
BC = SE.BC
InputError = SE.InputError
sha256_bytes = SE.sha256_bytes
write_atomic = SE.write_atomic
read_tsv = SE.read_tsv
table_tsv = SE.table_tsv
read_meta = SE.read_meta
expect = SE.expect

SELECTION_COLUMNS = ("vuln_id", "arm", "budget", "baseline", "step", "unit", "unit_cost",
                     "node_id", "node_cost", "shared")
RUN_COLUMNS = ("vuln_id", "arm", "budget", "baseline", "shared", "n_nodes", "n_order",
               "n_units", "n_sel", "stopped", "empty_reason", "cost", "cost_nodes", "f",
               "f_U", "f_ratio")
RESULT_FILES = ("selections.tsv", "runs.tsv", "summary.tsv", "meta.tsv")
SEED_FILES = {"taint": ("seeds_taint.tsv", EC.TAINT_SEED_COLUMNS),
              "loc": ("seeds_loc.tsv", EC.LOC_SEED_COLUMNS)}
CODE_SHAS = (("evidence_baselines_sha256", EB.__file__), ("evidence_select_sha256", ES.__file__),
             ("evidence_candidates_sha256", EC.__file__), ("prompting_sha256", P.__file__),
             ("select_script_sha256", SE.__file__))


def read_seeds(path: Path, columns: Sequence[str], by_vid: dict, arm: str, cmeta: dict
               ) -> dict[str, list[str]]:
    """Denetim 8 (bir kol). vuln_id -> tohum node_id'leri (dosya sırası)."""
    header, rows = read_tsv(path)
    if tuple(header) != tuple(columns):
        raise InputError(f"{path.name} başlığı beklenmiyor: {header}")
    expect(f"iş 1 n_seeds_{arm}", cmeta[f"n_seeds_{arm}"], len(rows))
    cand = {(vid, r["node_id"]): r for vid, rs in by_vid.items() for r in rs}
    out: dict[str, list[str]] = {vid: [] for vid in by_vid}
    for r in rows:
        c = cand.get((r["vuln_id"], r["node_id"]))
        if c is None:
            raise InputError(f"{path.name}: tohum aday kümede yok: {r['vuln_id']} {r['node_id']}")
        for k in ("kind", "own_tokens", "tokens"):
            if c[k] != r[k]:
                raise InputError(f"{path.name}: {r['node_id']} {k} {r[k]} != candidates {c[k]}")
        if r["node_id"] in out[r["vuln_id"]]:
            raise InputError(f"{path.name}: yinelenen tohum {r['vuln_id']} {r['node_id']}")
        out[r["vuln_id"]].append(r["node_id"])
    pr = ES.ARM_PR[arm]
    for vid, rs in by_vid.items():
        empty = {r[pr] == "" for r in rs}
        if empty != {not out[vid]}:
            raise InputError(f"{vid}: {arm} tohumu ({len(out[vid])}) ile {pr} sütunu tutmuyor")
    expect(f"iş 1 n_seedless_{arm}", cmeta[f"n_seedless_{arm}"],
           sum(not v for v in out.values()))
    return out


def load_extra(args, by_vid: dict, sha: dict) -> tuple:
    """Denetim 7-10. (iş 1 meta'sı, tohumlar, yollar, graflar, ek sha'lar)."""
    c = args.candidates
    files = {"seeds_taint": c / SEED_FILES["taint"][0], "seeds_loc": c / SEED_FILES["loc"][0],
             "paths": args.paths / "paths.tsv", "sanitizers_meta": args.sanitizers / "meta.tsv",
             "graph_summary": args.graphs / "summary.tsv"}
    for f in files.values():
        if not f.is_file():
            raise InputError(f"dosya yok: {f}")
    xsha = {k: sha256_bytes(f.read_bytes()) for k, f in files.items()}
    cmeta_p = c / "meta.tsv"
    expect("iş 1 meta.tsv sha256", sha["candidates_meta"], sha256_bytes(cmeta_p.read_bytes()))
    cmeta = read_meta(cmeta_p, ("graph_summary_sha256", "codegraph_sha256", "paths_sha256",
                                "sanitizers_meta_sha256", "n_seeds_taint", "n_seeds_loc",
                                "n_seedless_taint", "n_seedless_loc"), "iş 1")
    for key in ("graph_summary", "paths", "sanitizers_meta"):
        expect(f"iş 1 {key}_sha256", cmeta[f"{key}_sha256"], xsha[key])
    smeta = read_meta(files["sanitizers_meta"], ("paths_sha256",), "taint_sanitizers")
    expect("taint_sanitizers paths_sha256", smeta["paths_sha256"], xsha["paths"])

    seeds = {arm: read_seeds(files[f"seeds_{arm}"], SEED_FILES[arm][1], by_vid, arm, cmeta)
             for arm in ES.ARMS}

    pheader, prows = read_tsv(files["paths"])
    if tuple(pheader) != TP.PATH_COLUMNS:
        raise InputError(f"paths.tsv başlığı beklenmiyor: {pheader}")
    paths: dict[str, list[dict]] = {vid: [] for vid in by_vid}
    for r in prows:
        if r["vuln_id"] not in paths:
            raise InputError(f"paths.tsv'de bilinmeyen örnek: {r['vuln_id']}")
        paths[r["vuln_id"]].append(r)
    for vid, rs in paths.items():
        tset = set(seeds["taint"][vid])
        for r in rs:
            for nid in r["nodes"].split(EB.NODE_SEP):
                if nid not in tset:
                    raise InputError(f"{vid}: yol düğümü taint tohumu değil: {nid}")

    summary = FP.read_graph_summary(args.graphs)
    if set(summary) != set(by_vid):
        raise InputError(f"örnek kümeleri farklı: graf summary={len(summary)}, "
                         f"aday küme={len(by_vid)}")
    graphs = FP.load_graphs(args.graphs, summary, cmeta["codegraph_sha256"])
    for vid, g in graphs.items():
        if {n["id"] for n in g["nodes"]} != {r["node_id"] for r in by_vid[vid]}:
            raise InputError(f"{vid}: graf düğümleri aday kümeyle aynı değil")
    return cmeta, seeds, paths, graphs, xsha


def _emit(vid: str, inst: ES.Instance, sel: EB.BaselineSelection, f_u: float,
          srows: list, rrows: list, summ: list) -> None:
    f, cost_nodes = EB.evaluate(inst, sel)
    cost = dict(zip(inst.node_ids, (int(x) for x in inst.cost)))
    for k, u in enumerate(sel.units, 1):
        for nid in u.nodes:
            srows.append([vid, inst.arm, sel.budget, sel.baseline, k, u.name, u.cost, nid,
                          cost[nid], sel.shared])
    n_sel = len(sel.nodes)
    rrows.append([vid, inst.arm, sel.budget, sel.baseline, sel.shared, inst.n, sel.n_order,
                  len(sel.units), n_sel, int(sel.stopped), sel.empty_reason, sel.cost,
                  cost_nodes, ES.fmt(f), ES.fmt(f_u), ES.fmt(f / f_u) if f_u > 0 else ""])
    tag = f"base={sel.baseline};arm={inst.arm};B={sel.budget}"
    summ.append((vid, f"empty;{tag}", int(not sel.units), 1))
    summ += [(vid, f"empty={r};{tag}", int(sel.empty_reason == r), 1) for r in EB.EMPTY_REASONS]
    if sel.baseline == "naive":
        summ.append((vid, f"stopped;{tag}", int(sel.stopped), 1))
    summ += [(vid, f"cost;{tag}", sel.cost, sel.budget),
             (vid, f"nodes;{tag}", n_sel, inst.n),
             (vid, f"units;{tag}", len(sel.units), sel.n_order)]


def run_sample(vid: str, rows: list[dict], emb: np.ndarray, count: ES.CountFn,
               seeds: dict[str, list[str]], path_rows: list[dict], graph: dict) -> tuple:
    """seeds: kol -> örneğin tohumları; path_rows yalnız taint kolunda kullanılır."""
    srows, rrows, summ = [], [], []
    adj = EC.adjacency(graph, EB.BFS_EDGES)
    files = EB.file_index(rows)
    path_of = {r["node_id"]: r["path"] for r in rows}
    seed_order = {"taint": EB.taint_seed_order(seeds["taint"], path_rows),
                  "loc": EB.loc_seed_order(seeds["loc"])}
    sim_query = {r["node_id"]: float(r["sim_query"]) for r in rows}
    sim = None
    topk_ref: dict[int, list[str]] = {}  # ilk kolun topk seçimi; ikinci kol aynı olmalı
    for arm in ES.ARMS:
        inst = ES.build_instance(vid, arm, rows, emb, count, sim)
        sim = inst.sim
        f_u = inst.f_all()
        orders = {"naive": EB.naive_order(adj, seed_order[arm]),
                  "topk": EB.topk_order(inst.node_ids, [sim_query[n] for n in inst.node_ids]),
                  "whole_file": EB.file_order(seeds[arm], path_of)}
        for b in ES.BUDGETS:
            sels = {"naive": EB.naive(inst, orders["naive"], b),
                    "topk": EB.topk(inst, orders["topk"], b),
                    "whole_file": EB.whole_file(inst, orders["whole_file"], files, b, count)}
            if topk_ref.setdefault(b, sels["topk"].nodes) != sels["topk"].nodes:
                raise EB.BaselineError(f"{vid}: topk seçimi iki kolda farklı (B={b})")
            for name in EB.BASELINES:
                _emit(vid, inst, sels[name], f_u, srows, rrows, summ)
    return srows, rrows, summ


def main(argv: Optional[Sequence[str]] = None,
         counter_factory: Callable[[Path], ES.CountFn] = BC.load_qwen_counter,
         expected_tokenizer_sha: str = BC.TOKENIZER_SHA256) -> int:
    data = ROOT / "data"
    res_dir = data / "results"
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--candidates", type=Path, default=res_dir / "evidence_candidates")
    ap.add_argument("--embeddings", type=Path, default=res_dir / "evidence_embeddings")
    ap.add_argument("--emb", type=Path, default=data / "embeddings" / "unixcoder-base")
    ap.add_argument("--tokenizer", type=Path, default=data / "tokenizer" / "tokenizer.json")
    ap.add_argument("--graphs", type=Path, default=data / "graphs")
    ap.add_argument("--paths", type=Path, default=res_dir / "taint_paths")
    ap.add_argument("--sanitizers", type=Path, default=res_dir / "taint_sanitizers")
    ap.add_argument("--out", type=Path, default=res_dir / "evidence_baselines")
    args = ap.parse_args(argv)

    try:
        try:
            vids, by_vid, vectors, sha, tok_sha = SE.load_inputs(args, expected_tokenizer_sha)
            cmeta, seeds, paths, graphs, xsha = load_extra(args, by_vid, sha)
            for vid in vids:
                EB.file_index(by_vid[vid])  # denetim 11
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as e:
            if isinstance(e, (EB.BaselineError, ES.SelectError, EC.SeedMismatch)):
                raise
            raise InputError(f"girdi alanı eksik ya da yanlış türde: {e!r}") from e
        count = counter_factory(args.tokenizer)
        srows, rrows, summ = [], [], []
        for vid in vids:
            print(f"  {vid}: {len(by_vid[vid])} düğüm", file=sys.stderr, flush=True)
            s_, r_, m_ = run_sample(vid, by_vid[vid], vectors[vid], count,
                                    {arm: seeds[arm][vid] for arm in ES.ARMS},
                                    paths[vid], graphs[vid])
            srows += s_
            rrows += r_
            summ += m_
    except (InputError, ES.SelectError, EB.BaselineError, EC.SeedMismatch) as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2
    summ += EE.total_rows(summ)

    meta = {k if ";" in k else f"{k}_sha256": v for k, v in sha.items()}
    meta.update({f"{k}_sha256": v for k, v in xsha.items()})
    meta.update({
        "tokenizer_sha256": tok_sha,
        "codegraph_sha256": cmeta["codegraph_sha256"],
        **{k: sha256_bytes(Path(p).read_bytes()) for k, p in CODE_SHAS},
        "script_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "python_version": platform.python_version(),
        "numpy_version": np.__version__,
        "baselines": ",".join(EB.BASELINES),
        "shared": ",".join(b for b in EB.BASELINES if EB.SHARED[b]),
        "arms": ",".join(ES.ARMS),
        "budgets": ",".join(map(str, ES.BUDGETS)),
        "bfs_edges": ",".join(EB.BFS_EDGES),
        "cost": "own_tokens+prompting._header_cost",
        "cost;whole_file": "module.tokens+prompting._header_cost(path,1,module.end)",
        "order;naive;taint": "paths.tsv_rows_source_to_sink,rest_seeds_node_id,bfs_layers_node_id",
        "order;naive;loc": "seeds_node_id,bfs_layers_node_id",
        "order;topk": "sim_query_desc,node_id",
        "order;whole_file": "seed_count_desc,path",
        "fit;naive": "stop_at_first_overflow",
        "fit;topk": "skip",
        "fit;whole_file": "skip",
        "n_samples": len(vids),
        "n_nodes": sum(len(by_vid[v]) for v in vids),
        "n_runs": len(rrows),
    })

    args.out.mkdir(parents=True, exist_ok=True)
    write_atomic(args.out / "selections.tsv", table_tsv(SELECTION_COLUMNS, srows))
    write_atomic(args.out / "runs.tsv", table_tsv(RUN_COLUMNS, rrows))
    write_atomic(args.out / "summary.tsv", MT.summary_tsv(summ))
    write_atomic(args.out / "meta.tsv", MT.meta_tsv(meta))
    n_empty = sum(r[10] != "" for r in rrows)
    print(f"{len(vids)} örnek, {len(rrows)} koşu (boş seçim {n_empty}) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
