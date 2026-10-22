"""Hafta 7 iş 5: karşılaştırma tabanları (naif kesme, embedding top-k, tam dosya)."""
import hashlib
import importlib.util
import json
from pathlib import Path

import numpy as np
import pytest

from aegis import evidence_baselines as EB
from aegis import evidence_candidates as EC
from aegis import evidence_embed as EE
from aegis import evidence_select as ES
from aegis import prompting as P
from aegis import taint_paths as TP

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("select_baselines",
                                               ROOT / "scripts" / "select_baselines.py")
SB = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(SB)

CG = "c" * 64


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def words(s: str) -> int:
    return len(s.split())


def inst_of(costs, sims=None, ids=None, arm="loc", w=None):
    n = len(costs)
    ids = ids or [f"n{i:02d}" for i in range(n)]
    cost = np.array(costs, dtype=np.int64)
    sim = np.eye(n) if sims is None else np.asarray(sims, dtype=np.float64)
    w = np.ones(n) if w is None else np.asarray(w, dtype=np.float64)
    return ES.Instance("V", arm, ids, w, sim, cost, cost.copy(), np.zeros(n, np.int64),
                       {}, ES.FALLBACK_NONE)


# ------------------------------------------------------------------ naif kesme
def test_naive_stops_at_first_overflow_without_skipping():
    inst = inst_of([5, 10, 2])
    sel = EB.naive(inst, ["n00", "n01", "n02"], 12)
    assert sel.nodes == ["n00"] and sel.stopped and sel.cost == 5
    assert sel.empty_reason == ""  # n02 sığardı ama atlanmaz
    sel = EB.naive(inst, ["n00", "n02", "n01"], 12)
    assert sel.nodes == ["n00", "n02"] and sel.stopped
    sel = EB.naive(inst, ["n00", "n02", "n01"], 17)
    assert sel.nodes == ["n00", "n02", "n01"] and not sel.stopped  # sıra bitti


def test_naive_empty_reasons():
    inst = inst_of([5, 10])
    sel = EB.naive(inst, [], 100)
    assert sel.nodes == [] and sel.empty_reason == EB.EMPTY_NO_SEED and not sel.stopped
    sel = EB.naive(inst, ["n01", "n00"], 7)  # ilk düğüm sığmıyor: ikinciye bakılmaz
    assert sel.nodes == [] and sel.empty_reason == EB.EMPTY_NONE_FIT and sel.stopped


def adj_of(edges, nodes):
    g = {"nodes": [{"id": n, "parent": None} for n in nodes], "edges": [],
         "ref_edges": [{"src": s, "dst": d, "kind": k} for s, d, k in edges]}
    return EC.adjacency(g, EB.BFS_EDGES)


def test_naive_order_bfs_layers_node_id_within_layer():
    nodes = ["a", "b", "c", "d", "e", "z", "lone"]
    adj = adj_of([("s2", "z", "calls"), ("s1", "c", "calls"), ("b", "s1", "contains"),
                  ("c", "e", "calls"), ("z", "d", "calls"), ("a", "imp", "imports")],
                 nodes + ["s1", "s2", "imp"])
    order = EB.naive_order(adj, ["s2", "s1"])
    # tohumlar verilen sırada; katman 1: b, c, z; katman 2: d, e; imports kenarı yok
    assert order == ["s2", "s1", "b", "c", "z", "d", "e"]
    assert EB.naive_order(adj, []) == []
    with pytest.raises(EB.BaselineError):
        EB.naive_order(adj, ["yok"])
    with pytest.raises(EB.BaselineError):
        EB.naive_order(adj, ["s1", "s1"])


def prow(nodes, hops=None):
    pn = nodes.split(" > ")
    return {"nodes": nodes, "hops": str(len(pn) - 1 if hops is None else hops),
            "source_node": pn[0], "sink_node": pn[-1]}


def test_taint_seed_order_paths_then_rest():
    seeds = ["q", "a", "s", "m", "k"]
    paths = [prow("s > m > k"), prow("a > m"), prow("q")]
    assert EB.taint_seed_order(seeds, paths) == ["s", "m", "k", "a", "q"]
    assert EB.taint_seed_order(seeds, []) == ["a", "k", "m", "q", "s"]
    with pytest.raises(EB.BaselineError, match="tohumu değil"):
        EB.taint_seed_order(["s"], [prow("s > x")])
    with pytest.raises(EB.BaselineError, match="tutarsız"):
        EB.taint_seed_order(["s", "x"], [prow("s > x", hops=3)])
    assert EB.loc_seed_order(["b", "a", "b"]) == ["a", "b"]


# ------------------------------------------------------------------ top-k
def test_topk_order_desc_and_tie_break():
    assert EB.topk_order(["b", "a", "c", "d"], [0.5, 0.5, 0.9, -0.1]) == ["c", "a", "b", "d"]


def test_topk_skips_non_fitting():
    inst = inst_of([5, 10, 2, 4])
    sel = EB.topk(inst, ["n00", "n01", "n02", "n03"], 12)
    assert sel.nodes == ["n00", "n02", "n03"] and sel.cost == 11 and not sel.stopped
    sel = EB.topk(inst, ["n00", "n01"], 4)
    assert sel.nodes == [] and sel.empty_reason == EB.EMPTY_NONE_FIT


# ------------------------------------------------------------------ tam dosya
def crow(nid, kind, path, s, e, own, tokens):
    return {"node_id": nid, "kind": kind, "path": path, "start": str(s), "end": str(e),
            "own_tokens": str(own), "tokens": str(tokens)}


def test_file_cost_single_header_and_file_index():
    rows = [crow("a.py", "module", "a.py", 1, 40, 30, 400),
            crow("a.py::f", "function", "a.py", 2, 10, 100, 100),
            crow("a.py::g", "function", "a.py", 11, 40, 270, 270)]
    files = EB.file_index(rows)
    assert list(files) == ["a.py"] and files["a.py"][1] == ["a.py", "a.py::f", "a.py::g"]
    c = EB.file_cost(files["a.py"][0], words)
    assert c == 400 + P._header_cost("a.py", 1, 40, words)
    assert c == 400 + words("--- FILE: a.py (lines 1-40) ---\n--- END ---\n\n")
    with pytest.raises(EB.BaselineError, match="modül düğümü olmayan"):
        EB.file_index(rows[1:])
    with pytest.raises(EB.BaselineError, match="birden çok"):
        EB.file_index(rows + [crow("a.py#2", "module", "a.py", 1, 2, 1, 1)])


def test_file_order_seed_count_then_path():
    path_of = {"a1": "a.py", "b1": "b.py", "b2": "b.py", "c1": "c.py", "d1": "0.py"}
    assert EB.file_order(["a1", "b1", "b2", "c1", "d1"], path_of) == \
        ["b.py", "0.py", "a.py", "c.py"]
    assert EB.file_order([], path_of) == []
    with pytest.raises(EB.BaselineError):
        EB.file_order(["yok"], path_of)


def test_whole_file_skips_and_charges_file_cost():
    rows = [crow("a.py", "module", "a.py", 1, 40, 30, 400),
            crow("a.py::f", "function", "a.py", 2, 10, 370, 370),
            crow("b.py", "module", "b.py", 1, 9, 90, 90),
            crow("c.py", "module", "c.py", 1, 5, 50, 50)]
    files = EB.file_index(rows)
    ids = [r["node_id"] for r in rows]
    inst = inst_of([int(r["own_tokens"]) + 9 for r in rows], ids=ids)
    fa, fb, fc = (EB.file_cost(files[p][0], words) for p in ("a.py", "b.py", "c.py"))
    sel = EB.whole_file(inst, ["a.py", "b.py", "c.py"], files, fb + fc + 1, words)
    assert [u.name for u in sel.units] == ["b.py", "c.py"]  # a.py sığmaz, atlanır
    assert sel.cost == fb + fc and sel.nodes == ["b.py", "c.py"]
    sel = EB.whole_file(inst, ["a.py", "b.py"], files, fa, words)
    assert [u.name for u in sel.units] == ["a.py"] and sel.nodes == ["a.py", "a.py::f"]
    f, cost_nodes = EB.evaluate(inst, sel)
    # tek başlık: taban maliyeti düğüm başına başlıklı iş 3 maliyetinden farklı
    assert sel.cost == fa and cost_nodes == inst.cost_of(["a.py", "a.py::f"]) != fa
    assert f == pytest.approx(inst.f(["a.py", "a.py::f"]))
    sel = EB.whole_file(inst, ["a.py"], files, fa - 1, words)
    assert sel.units == [] and sel.empty_reason == EB.EMPTY_NONE_FIT
    sel = EB.whole_file(inst, [], files, 10**6, words)
    assert sel.units == [] and sel.empty_reason == EB.EMPTY_NO_SEED


@pytest.mark.parametrize("seed", range(5))
def test_budget_never_exceeded_random(seed):
    rng = np.random.default_rng(seed)
    n = 12
    inst = inst_of(rng.integers(1, 30, n).tolist())
    order = [inst.node_ids[i] for i in rng.permutation(n)]
    for b in (0, 5, 20, 60, 400):
        for sel in (EB.naive(inst, order, b), EB.topk(inst, order, b)):
            assert sel.cost <= b and sel.cost == inst.cost_of(sel.nodes)
            EB.evaluate(inst, sel)
        nv = EB.naive(inst, order, b)
        assert nv.nodes == order[:len(nv.nodes)]  # önek
        assert nv.stopped == (len(nv.nodes) < n)


# ------------------------------------------------------------------ betik dünyası
def node(nid, kind, path, s, e, own, tokens, parent):
    return {"id": nid, "kind": kind, "path": path, "start": s, "end": e,
            "own_tokens": own, "tokens": tokens, "parent": parent}


def default_graphs():
    return {
        "V1": ([node("a.py", "module", "a.py", 1, 40, 300, 3000, None),
                node("a.py::f", "function", "a.py", 2, 10, 800, 800, "a.py"),
                node("a.py::g", "function", "a.py", 11, 20, 900, 900, "a.py"),
                node("a.py::h", "function", "a.py", 21, 40, 1000, 1000, "a.py"),
                node("b.py", "module", "b.py", 1, 10, 300, 1500, None),
                node("b.py::k", "function", "b.py", 2, 10, 1200, 1200, "b.py"),
                node("c.py", "module", "c.py", 1, 5, 500, 500, None)],
               [("a.py::f", "a.py::g"), ("a.py::h", "b.py::k")]),
        "V2": ([node("m.py", "module", "m.py", 1, 30, 100, 2500, None),
                node("m.py::x", "function", "m.py", 2, 10, 1200, 1200, "m.py"),
                node("m.py::y", "function", "m.py", 11, 30, 1200, 1200, "m.py")], []),
    }


DEFAULT_SEEDS = {"taint": {"V1": ["a.py::g", "a.py::h", "b.py::k"], "V2": []},
                 "loc": {"V1": ["a.py::f"], "V2": ["m.py::y"]}}
DEFAULT_PATHS = [("V1", "a.py::h > b.py::k")]


def tsv(cols, rows):
    return SB.table_tsv(cols, [[r[c] for c in cols] for r in rows])


def write_world(base: Path, graphs=None, seeds=None, paths=None, pr_loc_shift=0.0,
                drop_module=False) -> dict:
    rng = np.random.default_rng(7)
    graphs = graphs or default_graphs()
    seeds = seeds or DEFAULT_SEEDS
    paths = DEFAULT_PATHS if paths is None else paths
    cand, embres, emb, gdir = base / "cand", base / "embres", base / "emb", base / "graphs"
    pdir, sdir = base / "paths", base / "san"
    for d in (cand, embres, emb, gdir, pdir, sdir):
        d.mkdir(parents=True)
    vids = sorted(graphs)
    qvecs = rng.standard_normal((len(vids), 4)).astype(np.float32).tolist()
    npy = {"query.npy": EE.npy_bytes(qvecs, 4)}
    crows, srows, gsum = [], [], []
    for qi, vid in enumerate(vids):
        nodes, calls = graphs[vid]
        nodes = sorted(nodes, key=lambda n: n["id"])
        g = {"meta": {"codegraph_sha256": CG}, "nodes": nodes,
             "edges": [{"src": n["parent"], "dst": n["id"], "kind": "contains"}
                       for n in nodes if n["parent"] is not None],
             "ref_edges": [{"src": s, "dst": d, "kind": "calls", "line": 1, "rule": "a"}
                           for s, d in calls]}
        blob = json.dumps(g, sort_keys=True).encode("utf-8")
        (gdir / f"{vid}.json").write_bytes(blob)
        gsum.append({"vuln_id": vid, "json_sha256": sha(blob)})
        vecs = rng.standard_normal((len(nodes), 4)).astype(np.float32)
        for i, n in enumerate(nodes):
            kind = n["kind"]
            if drop_module and kind == "module":
                kind = "class"
            crows.append({
                "vuln_id": vid, "node_id": n["id"], "kind": kind, "path": n["path"],
                "start": n["start"], "end": n["end"], "own_tokens": n["own_tokens"],
                "tokens": n["tokens"], "depth": 0 if n["parent"] is None else 1,
                "n_children": 0, "calls_in": 0, "calls_out": 0, "dist_source": "",
                "dist_source_specific": "", "dist_sink": "1" if i % 2 else "",
                "pr_taint": repr(float(rng.random())) if seeds["taint"][vid] else "",
                "pr_loc": repr(float(rng.random()) + pr_loc_shift) if seeds["loc"][vid] else ""})
            srows.append([vid, n["id"], repr(EE.cosine(vecs[i].tolist(), qvecs[qi])), 0, 5])
        npy[f"{vid}.npy"] = EE.npy_bytes(vecs.tolist(), 4)
    ctsv = tsv(EC.CANDIDATE_COLUMNS, crows)
    (cand / "candidates.tsv").write_bytes(ctsv)
    by = {(r["vuln_id"], r["node_id"]): r for r in crows}
    trows = [dict({c: 0 for c in EC.TAINT_FLAGS}, vuln_id=v, node_id=nid,
                  kind=by[v, nid]["kind"], own_tokens=by[v, nid]["own_tokens"],
                  tokens=by[v, nid]["tokens"])
             for v in vids for nid in sorted(seeds["taint"][v])]
    lrows = [dict(vuln_id=v, node_id=nid, kind=by[v, nid]["kind"],
                  own_tokens=by[v, nid]["own_tokens"], tokens=by[v, nid]["tokens"], n_ranges=1)
             for v in vids for nid in sorted(seeds["loc"][v])]
    (cand / "seeds_taint.tsv").write_bytes(tsv(EC.TAINT_SEED_COLUMNS, trows))
    (cand / "seeds_loc.tsv").write_bytes(tsv(EC.LOC_SEED_COLUMNS, lrows))
    prows = []
    for vid, nodes in paths:
        pn = nodes.split(" > ")
        prows.append({c: "" for c in TP.PATH_COLUMNS} | {
            "vuln_id": vid, "cwe": "CWE-78", "sink_node": pn[-1], "source_node": pn[0],
            "source_flag": "specific", "hops": len(pn) - 1, "nodes": nodes,
            "sink_line": 1, "source_line": 1})
    ptsv = tsv(TP.PATH_COLUMNS, prows)
    (pdir / "paths.tsv").write_bytes(ptsv)
    smeta = SB.MT.meta_tsv({"matches_sha256": "m" * 64, "paths_sha256": sha(ptsv)})
    (sdir / "meta.tsv").write_bytes(smeta)
    gtsv = tsv(("vuln_id", "json_sha256"), gsum)
    (gdir / "summary.tsv").write_bytes(gtsv)
    cmeta = SB.MT.meta_tsv({
        "graph_summary_sha256": sha(gtsv), "paths_sha256": sha(ptsv),
        "sanitizers_meta_sha256": sha(smeta), "codegraph_sha256": CG,
        "n_samples": len(vids), "n_candidates": len(crows),
        "n_seeds_taint": len(trows), "n_seeds_loc": len(lrows),
        "n_seedless_taint": sum(not seeds["taint"][v] for v in vids),
        "n_seedless_loc": sum(not seeds["loc"][v] for v in vids)})
    (cand / "meta.tsv").write_bytes(cmeta)
    (embres / "similarity.tsv").write_bytes(SB.table_tsv(SB.SE.EMB.SIM_COLUMNS, srows))
    for k, v in npy.items():
        (emb / k).write_bytes(v)
    emeta = {"candidates_sha256": sha(ctsv), "candidates_meta_sha256": sha(cmeta),
             "n_samples": len(vids), "n_nodes": len(crows), "dim": 4, "query_rows": "vuln_id"}
    emeta.update({f"npy_sha256;{k}": sha(v) for k, v in sorted(npy.items())})
    (embres / "meta.tsv").write_bytes(SB.MT.meta_tsv(emeta))
    tok = base / "tokenizer.json"
    tok.write_bytes(b'{"fake": true}')
    return {"cand": cand, "embres": embres, "emb": emb, "tok": tok, "graphs": gdir,
            "paths": pdir, "san": sdir, "tok_sha": sha(tok.read_bytes())}


def run(w, out, tok_sha=None):
    argv = ["--candidates", str(w["cand"]), "--embeddings", str(w["embres"]),
            "--emb", str(w["emb"]), "--tokenizer", str(w["tok"]), "--graphs", str(w["graphs"]),
            "--paths", str(w["paths"]), "--sanitizers", str(w["san"]), "--out", str(out)]
    return SB.main(argv, counter_factory=lambda p: words,
                   expected_tokenizer_sha=tok_sha or w["tok_sha"])


def rows_of(p: Path):
    return SB.read_tsv(p)[1]


def runs_by(out: Path):
    return {(r["vuln_id"], r["arm"], r["budget"], r["baseline"]): r
            for r in rows_of(out / "runs.tsv")}


def sel_by(out: Path):
    d: dict = {}
    for r in rows_of(out / "selections.tsv"):
        d.setdefault((r["vuln_id"], r["arm"], r["budget"], r["baseline"]), []).append(r)
    return d


def test_script_end_to_end_deterministic(tmp_path):
    w = write_world(tmp_path)
    assert run(w, tmp_path / "o1") == 0
    assert run(w, tmp_path / "o2") == 0
    for f in SB.RESULT_FILES:
        assert (tmp_path / "o1" / f).read_bytes() == (tmp_path / "o2" / f).read_bytes()
    runs = runs_by(tmp_path / "o1")
    sels = sel_by(tmp_path / "o1")
    assert len(runs) == 2 * len(ES.ARMS) * len(ES.BUDGETS) * len(EB.BASELINES)
    for k, r in runs.items():
        assert int(r["cost"]) <= int(r["budget"])
        mine = sels.get(k, [])
        assert len(mine) == int(r["n_sel"])
        assert len({m["step"] for m in mine}) == int(r["n_units"])
        units = {m["step"]: int(m["unit_cost"]) for m in mine}
        assert sum(units.values()) == int(r["cost"])
        assert sum(int(m["node_cost"]) for m in mine) == int(r["cost_nodes"])
        assert (r["empty_reason"] == "") == (int(r["n_sel"]) > 0)
        assert r["shared"] == str(int(r["baseline"] == "topk"))
        if r["f_U"]:
            assert 0.0 <= float(r["f_ratio"]) <= 1.0 + 1e-12

    # naif kesme, taint V1: sıra h, k, g, a.py, a.py::f, b.py (yol, kalan tohum, BFS)
    def nodes(k):
        return [m["node_id"] for m in sels.get(k, [])]
    assert nodes(("V1", "taint", "2000", "naive")) == ["a.py::h"]  # g sığardı, atlanmaz
    assert runs[("V1", "taint", "2000", "naive")]["stopped"] == "1"
    assert nodes(("V1", "taint", "4000", "naive")) == ["a.py::h", "b.py::k", "a.py::g", "a.py"]
    assert nodes(("V1", "taint", "6000", "naive")) == \
        ["a.py::h", "b.py::k", "a.py::g", "a.py", "a.py::f", "b.py"]
    r6 = runs[("V1", "taint", "6000", "naive")]
    assert r6["stopped"] == "0" and r6["n_order"] == "6"  # c.py erişilemez
    # tam dosya, taint V1: a.py (2 tohum), b.py (1 tohum)
    assert [m["unit"] for m in sels[("V1", "taint", "2000", "whole_file")]] == ["b.py"] * 2
    assert {m["unit"] for m in sels[("V1", "taint", "4000", "whole_file")]} == {"a.py"}
    assert runs[("V1", "taint", "6000", "whole_file")]["n_units"] == "2"
    fa = 3000 + words("--- FILE: a.py (lines 1-40) ---\n--- END ---\n\n")
    assert runs[("V1", "taint", "4000", "whole_file")]["cost"] == str(fa)
    # tohumsuz taint: naif ve tam dosya boş, no_seed; top-k dolu
    for b in ES.BUDGETS:
        for base in ("naive", "whole_file"):
            assert runs[("V2", "taint", str(b), base)]["empty_reason"] == "no_seed"
        assert runs[("V2", "taint", str(b), "topk")]["empty_reason"] == ""
    # loc V2 tam dosya: m.py 2 500 + başlık, B = 2 000'e sığmaz
    assert runs[("V2", "loc", "2000", "whole_file")]["empty_reason"] == "none_fit"
    assert runs[("V2", "loc", "4000", "whole_file")]["n_sel"] == "3"
    # top-k iki kolda aynı seçim, f kolun w'siyle
    for v in ("V1", "V2"):
        for b in ES.BUDGETS:
            t, lo = (sels.get((v, a, str(b), "topk"), []) for a in ES.ARMS)
            assert [m["node_id"] for m in t] == [m["node_id"] for m in lo] != []
    summ = {(r["scope"], r["key"]): (r["numerator"], r["denominator"])
            for r in rows_of(tmp_path / "o1" / "summary.tsv")}
    assert summ[("ALL", "empty;base=naive;arm=taint;B=2000")] == ("1", "2")
    assert summ[("ALL", "empty=no_seed;base=whole_file;arm=taint;B=6000")] == ("1", "2")
    assert summ[("ALL", "empty=none_fit;base=whole_file;arm=loc;B=2000")][1] == "2"
    assert summ[("ALL", "cost;base=topk;arm=loc;B=4000")][1] == "8000"
    assert summ[("ALL", "nodes;base=naive;arm=loc;B=2000")][1] == "10"
    assert summ[("V1", "stopped;base=naive;arm=taint;B=2000")] == ("1", "1")
    meta = dict((r["key"], r["value"]) for r in rows_of(tmp_path / "o1" / "meta.tsv"))
    assert meta["n_runs"] == "36" and meta["shared"] == "topk"
    for k in ("paths_sha256", "seeds_taint_sha256", "seeds_loc_sha256",
              "sanitizers_meta_sha256", "evidence_baselines_sha256", "script_sha256"):
        assert len(meta[k]) == 64


def test_f_and_cost_match_iteration3_instance(tmp_path):
    w = write_world(tmp_path)
    assert run(w, tmp_path / "o") == 0
    vids, by_vid, vectors, _, _ = SB.SE.load_inputs(type("A", (), {
        "candidates": w["cand"], "embeddings": w["embres"], "emb": w["emb"],
        "tokenizer": w["tok"]})(), w["tok_sha"])
    runs = runs_by(tmp_path / "o")
    sels = sel_by(tmp_path / "o")
    for vid in vids:
        for arm in ES.ARMS:
            inst = ES.build_instance(vid, arm, by_vid[vid], vectors[vid], words)
            for b in ES.BUDGETS:
                for base in EB.BASELINES:
                    k = (vid, arm, str(b), base)
                    nodes = [m["node_id"] for m in sels.get(k, [])]
                    assert runs[k]["f"] == ES.fmt(inst.f(nodes))
                    assert runs[k]["cost_nodes"] == str(inst.cost_of(nodes))
                    assert runs[k]["f_U"] == ES.fmt(inst.f_all())


def test_taint_outputs_unchanged_when_loc_inputs_change(tmp_path):
    w1 = write_world(tmp_path / "a")
    seeds = {"taint": DEFAULT_SEEDS["taint"], "loc": {"V1": ["a.py::g", "c.py"], "V2": ["m.py::x"]}}
    w2 = write_world(tmp_path / "b", seeds=seeds, pr_loc_shift=0.25)
    assert run(w1, tmp_path / "o1") == 0
    assert run(w2, tmp_path / "o2") == 0
    for f in ("selections.tsv", "runs.tsv"):
        a = [r for r in rows_of(tmp_path / "o1" / f) if r["arm"] == "taint"]
        b = [r for r in rows_of(tmp_path / "o2" / f) if r["arm"] == "taint"]
        assert a == b and a
        assert [r for r in rows_of(tmp_path / "o1" / f) if r["arm"] == "loc"] != \
            [r for r in rows_of(tmp_path / "o2" / f) if r["arm"] == "loc"]
    sa = [r for r in rows_of(tmp_path / "o1" / "summary.tsv") if "arm=taint" in r["key"]]
    sb = [r for r in rows_of(tmp_path / "o2" / "summary.tsv") if "arm=taint" in r["key"]]
    assert sa == sb


def _edit(p: Path, old: bytes, new: bytes):
    b = p.read_bytes()
    assert old in b
    p.write_bytes(b.replace(old, new, 1))


@pytest.mark.parametrize("breakage", [
    "paths_content", "sanitizers_meta", "san_paths_sha", "seeds_header", "seeds_count",
    "seed_kind", "seed_unknown", "graph_json", "graph_summary", "tokenizer", "cand_sha",
    "path_node_not_seed", "no_module", "graph_nodes", "seedless_with_pr"])
def test_input_checks_exit_2_and_write_nothing(tmp_path, breakage, capsys):
    tok_sha = None
    expected_msg = "HATA"
    if breakage == "path_node_not_seed":
        w = write_world(tmp_path, paths=[("V1", "a.py::f > a.py::g")])
    elif breakage == "no_module":
        w = write_world(tmp_path, drop_module=True)
    elif breakage == "graph_nodes":
        g = default_graphs()
        w = write_world(tmp_path, graphs=g)
        # grafa aday kümede olmayan düğüm ekle, summary sha'sını tutarlı güncelle
        gp = w["graphs"] / "V2.json"
        d = json.loads(gp.read_bytes())
        d["nodes"].append(node("m.py::z", "function", "m.py", 31, 32, 1, 1, "m.py"))
        blob = json.dumps(d, sort_keys=True).encode("utf-8")
        old = sha(gp.read_bytes()).encode()
        gp.write_bytes(blob)
        _edit(w["graphs"] / "summary.tsv", old, sha(blob).encode())
        # iş 1 meta'sı ve iş 2 meta'sındaki sha zinciri
        gs = sha((w["graphs"] / "summary.tsv").read_bytes())
        cm = w["cand"] / "meta.tsv"
        h, rows = SB.read_tsv(cm)
        old_cm = sha(cm.read_bytes()).encode()
        cm.write_bytes(SB.MT.meta_tsv({r["key"]: (gs if r["key"] == "graph_summary_sha256"
                                                  else r["value"]) for r in rows}))
        _edit(w["embres"] / "meta.tsv", old_cm, sha(cm.read_bytes()).encode())
    elif breakage == "seedless_with_pr":
        seeds = {"taint": {"V1": ["a.py::g", "a.py::h", "b.py::k"], "V2": []},
                 "loc": DEFAULT_SEEDS["loc"]}
        w = write_world(tmp_path, seeds=seeds)
        # V2'nin pr_taint'i doluymuş gibi: tohumsuz ama sütun dolu (sha zinciri güncel)
        cp = w["cand"] / "candidates.tsv"
        h, rows = SB.read_tsv(cp)
        for r in rows:
            if r["vuln_id"] == "V2":
                r["pr_taint"] = "0.5"
        old_c = sha(cp.read_bytes()).encode()
        cp.write_bytes(SB.table_tsv(h, [[r[c] for c in h] for r in rows]))
        _edit(w["embres"] / "meta.tsv", old_c, sha(cp.read_bytes()).encode())
    else:
        w = write_world(tmp_path)
    if breakage == "paths_content":
        _edit(w["paths"] / "paths.tsv", b"CWE-78", b"CWE-79")
    elif breakage == "sanitizers_meta":
        _edit(w["san"] / "meta.tsv", b"m" * 64, b"n" * 64)
    elif breakage == "san_paths_sha":
        sp = w["san"] / "meta.tsv"
        h, rows = SB.read_tsv(sp)
        p_sha = [r["value"] for r in rows if r["key"] == "paths_sha256"][0]
        old_s = sha(sp.read_bytes()).encode()
        _edit(sp, p_sha.encode(), b"0" * 64)
        # iş 1 meta'sı sanitizers meta'nın yeni sha'sını taşısın (yalnız denetim 7b tutmasın)
        cm = w["cand"] / "meta.tsv"
        old_cm = sha(cm.read_bytes()).encode()
        _edit(cm, old_s, sha(sp.read_bytes()).encode())
        _edit(w["embres"] / "meta.tsv", old_cm, sha(cm.read_bytes()).encode())
        expected_msg = "taint_sanitizers paths_sha256"
    elif breakage == "seeds_header":
        _edit(w["cand"] / "seeds_loc.tsv", b"n_ranges", b"ranges")
    elif breakage == "seeds_count":
        p = w["cand"] / "seeds_loc.tsv"
        p.write_bytes(b"\n".join(p.read_bytes().split(b"\n")[:-2]) + b"\n")
    elif breakage == "seed_kind":
        _edit(w["cand"] / "seeds_taint.tsv", b"\tfunction\t", b"\tmethod\t")
    elif breakage == "seed_unknown":
        _edit(w["cand"] / "seeds_loc.tsv", b"m.py::y", b"m.py::q")
    elif breakage == "graph_json":
        _edit(w["graphs"] / "V1.json", b"a.py::f", b"a.py::F")
    elif breakage == "graph_summary":
        _edit(w["graphs"] / "summary.tsv", b"V2", b"V3")
    elif breakage == "tokenizer":
        tok_sha = "0" * 64
    elif breakage == "cand_sha":
        _edit(w["cand"] / "candidates.tsv", b"\tfunction\t", b"\tmethod\t")
    out = tmp_path / "out"
    assert run(w, out, tok_sha=tok_sha) == 2
    err = capsys.readouterr().err
    assert "HATA" in err and expected_msg in err
    assert not out.exists()


def test_script_does_not_read_forbidden_inputs():
    src = (ROOT / "scripts" / "select_baselines.py").read_text(encoding="utf-8").split('"""', 2)[2]
    mod = (ROOT / "aegis" / "evidence_baselines.py").read_text(encoding="utf-8").split('"""', 2)[2]
    for bad in ("coverage", "payload_expr", "open(", "read_bytes", "pr_loc", "seeds_loc"):
        assert bad not in mod
    for bad in ("coverage.tsv", "payload_expr", "data/variants", "advisor"):
        assert bad not in src
