"""Taint yol araması: aegis/taint_paths.py ve scripts/find_taint_paths.py (sentetik dünya)."""
import csv
import hashlib
import importlib.util
import itertools
import json
import random
from pathlib import Path

import pytest

from aegis import taint_match as TM
from aegis import taint_paths as TP

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("find_taint_paths", ROOT / "scripts" / "find_taint_paths.py")
fp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fp)

CODEGRAPH_SHA = "c" * 64
CATALOG_SHA = fp.MT.CATALOG_SHA256


# ------------------------------------------------------------------ yardımcılar
def node(nid, parent=None, tokens=10, kind=None):
    path = nid.split("::")[0]
    if kind is None:
        kind = "module" if "::" not in nid else "function"
    return {"id": nid, "kind": kind, "path": path, "qualname": nid.split("::")[-1],
            "name": nid.split(".")[-1], "parent": parent, "start": 1, "end": 100,
            "tokens": tokens, "own_tokens": tokens}


def graph(fns, calls=(), imports=(), defuse=(), module="m.py", module_tokens=1000, parents=None):
    """fns: fonksiyon adları (m.py::<ad>); calls/imports: (src, dst) ad çiftleri."""
    parents = parents or {}
    nid = lambda n: n if n == module else f"{module}::{n}"
    nodes = [node(module, tokens=module_tokens, kind="module")]
    for f in fns:
        p = parents.get(f)
        nodes.append(node(nid(f), parent=nid(p) if p else module))
    edges = [{"src": n["parent"], "dst": n["id"], "kind": "contains"} for n in nodes if n["parent"]]
    ref = [{"src": nid(a), "dst": nid(b), "kind": "calls", "line": i + 1, "rule": "a"}
           for i, (a, b) in enumerate(calls)]
    ref += [{"src": nid(a), "dst": nid(b), "kind": "imports", "line": 1, "rule": "import"}
            for a, b in imports]
    du = [{"node": nid(n), "var": "v", "def_line": d, "use_line": u} for n, d, u in defuse]
    return {"nodes": nodes, "edges": edges, "ref_edges": ref, "defuse": du}


def pt(role, fn, line=1, col=0, pattern="p", idx=0, flag=None, resolved="0", module="m.py"):
    if flag is None:
        flag = "specific" if role == "source" else ""
    nid = fn if fn == module else f"{module}::{fn}"
    return TP.Point(role, nid, module, line, col, pattern, idx, flag, resolved)


def short(nid):
    return nid.split("::")[-1]


def search(g, sinks, sources, **kw):
    paths, _ = TP.find_paths(g, sinks, sources, **kw)
    return paths


def dirs_of(g, sink_fn, source_fn, **kw):
    ps = search(g, [pt("sink", sink_fn)], [pt("source", source_fn)], **kw)
    assert len(ps) <= 1
    return ps[0].dirs if ps else None


# ------------------------------------------------------------------ biçim up*down*
def test_down_then_up_rejected():
    # S -> H <- T: S'den T'ye tek yol down,up
    g = graph(["S", "H", "T"], calls=[("S", "H"), ("T", "H")])
    assert dirs_of(g, "T", "S") is None
    assert dirs_of(g, "H", "S") == ("down",)


def test_only_up_and_only_down_accepted():
    g = graph(["L", "M", "N"], calls=[("N", "M"), ("M", "L")])
    assert dirs_of(g, "N", "L") == ("up", "up")
    assert dirs_of(g, "L", "N") == ("down", "down")


def test_up_then_down_accepted():
    g = graph(["S", "C", "K"], calls=[("C", "S"), ("C", "K")])
    p = search(g, [pt("sink", "K")], [pt("source", "S")])[0]
    assert p.dirs == ("up", "down") and [short(n) for n in p.nodes] == ["S", "C", "K"]
    assert p.defuse_link == "-"


def test_state_space_keeps_up_phase_separate():
    # X down ile 1 adımda, up ile 2 adımda ulaşılır; Z'ye yalnız X'ten up ile gidilir.
    # Düğüm başına tek ziyaret olsaydı (X, down) (X, up)'ı engeller ve yol bulunmazdı.
    g = graph(["S", "W", "X", "Z"], calls=[("S", "X"), ("W", "S"), ("X", "W"), ("Z", "X")])
    p = search(g, [pt("sink", "Z")], [pt("source", "S")])[0]
    assert p.dirs == ("up", "up", "up")
    assert [short(n) for n in p.nodes] == ["S", "W", "X", "Z"]


# ------------------------------------------------------------------ sınırlar
def test_max_four_hops():
    chain = [f"C{i}" for i in range(6)]
    g = graph(chain, calls=list(zip(chain, chain[1:])))
    assert dirs_of(g, "C4", "C0") == ("down",) * 4
    assert dirs_of(g, "C5", "C0") is None
    assert dirs_of(g, "C5", "C1") == ("down",) * 4
    assert dirs_of(g, "C3", "C0", max_hops=2) is None


def test_three_sources_per_sink_and_tie_order():
    # Hepsi K'ye 1 kenar: A, B, C, D çağıranlar (up). K içinde ayrıca 0 kenarlı kaynak.
    g = graph(["A", "B", "C", "D", "K"],
              calls=[("K", "A"), ("K", "B"), ("K", "C"), ("K", "D")])
    sources = [pt("source", "D", line=1), pt("source", "B", line=5, idx=10),
               pt("source", "B", line=5, idx=9), pt("source", "A", line=7, col=3),
               pt("source", "A", line=7, col=1), pt("source", "K", line=50)]
    ps = search(g, [pt("sink", "K", line=60)], sources)
    got = [(p.hops, short(p.source.node_id), p.source.line, p.source.col, p.source.pattern_index)
           for p in ps]
    assert got == [(0, "K", 50, 0, 0), (1, "A", 7, 1, 0), (1, "A", 7, 3, 0)]
    ps = search(g, [pt("sink", "K", line=60)], sources[:3])
    # pattern_index sayısal: 9 < 10
    assert [(short(p.source.node_id), p.source.pattern_index) for p in ps] == [
        ("B", 9), ("B", 10), ("D", 0)]


def test_bfs_first_found_path_by_node_id():
    # S'den K'ye iki 2 kenarlı yol: S->A->K ve S->B->K; A önce gezilir.
    g = graph(["S", "B", "A", "K"], calls=[("S", "B"), ("S", "A"), ("A", "K"), ("B", "K")])
    p = search(g, [pt("sink", "K")], [pt("source", "S")])[0]
    assert [short(n) for n in p.nodes] == ["S", "A", "K"]


def test_zero_hop_and_defuse_link():
    g = graph(["F", "G"], calls=[("F", "G")], defuse=[("F", 3, 8), ("G", 3, 9)])
    src = [pt("source", "F", line=3)]
    ps = search(g, [pt("sink", "F", line=8), pt("sink", "F", line=9), pt("sink", "G", line=9)], src)
    assert [(p.hops, p.dirs, p.nodes == (p.source.node_id,), p.defuse_link) for p in ps] == [
        (0, (), True, "1"), (0, (), True, "0"), (1, ("down",), False, "-")]
    row = ps[0].row("V", "CWE-78")
    assert row[PATH_IDX["dirs"]] == "" and row[PATH_IDX["hops"]] == "0"


def test_contains_and_imports_not_edges():
    g = graph(["K", "K.m", "I1", "I2"], imports=[("I1", "I2")], parents={"K.m": "K"})
    assert dirs_of(g, "K.m", "K") is None
    assert dirs_of(g, "K", "K.m") is None
    assert dirs_of(g, "I2", "I1") is None
    assert dirs_of(g, "m.py", "I1") is None


def test_duplicate_call_lines_are_one_edge():
    g = graph(["A", "B"], calls=[("A", "B"), ("A", "B"), ("A", "A")])
    nodes, up, down = TP.graph_index(g)
    assert down == {"m.py::A": ("m.py::A", "m.py::B")}
    assert up == {"m.py::B": ("m.py::A",), "m.py::A": ("m.py::A",)}


def test_unknown_node_in_edge_or_record():
    g = graph(["A"])
    g["ref_edges"].append({"src": "m.py::A", "dst": "m.py::yok", "kind": "calls", "line": 1, "rule": "a"})
    with pytest.raises(TP.MatchMismatch, match="dst'i düğüm değil"):
        TP.graph_index(g)
    with pytest.raises(TP.MatchMismatch, match="grafta yok"):
        TP.find_paths(graph(["A"]), [pt("sink", "Y")], [pt("source", "A")])


# ------------------------------------------------------------------ rastgele graflar
def _brute_min_hops(src, dst, up, down, max_hops):
    if src == dst:
        return 0
    for h in range(1, max_hops + 1):
        for k in range(h + 1):  # k up, sonra h-k down
            frontier = {src}
            for step in range(h):
                adj = up if step < k else down
                frontier = {m for n in frontier for m in adj.get(n, ())}
            if dst in frontier:
                return h
    return None


def assert_path_valid(p, up, down):
    assert len(p.nodes) == p.hops + 1 and p.hops <= TP.MAX_HOPS
    assert p.nodes[0] == p.source.node_id and p.nodes[-1] == p.sink.node_id
    seen_down = False
    for a, b, d in zip(p.nodes, p.nodes[1:], p.dirs):
        assert b in (down if d == "down" else up).get(a, ()), (a, b, d)
        assert not (seen_down and d == "up")
        seen_down = seen_down or d == "down"


@pytest.mark.parametrize("seed", range(30))
def test_random_graphs_shortest_and_valid(seed):
    rnd = random.Random(seed)
    fns = [f"N{i}" for i in range(8)]
    calls = [(rnd.choice(fns), rnd.choice(fns)) for _ in range(rnd.randint(3, 14))]
    g = graph(fns, calls=calls)
    _, up, down = TP.graph_index(g)
    for a, b in itertools.product(fns, fns):
        ps = search(g, [pt("sink", b)], [pt("source", a)])
        want = _brute_min_hops(f"m.py::{a}", f"m.py::{b}", up, down, TP.MAX_HOPS)
        assert (ps[0].hops if ps else None) == want, (a, b, calls)
        for p in ps:
            assert_path_valid(p, up, down)
            assert len(set(p.nodes)) == len(p.nodes)


# ------------------------------------------------------------------ aday düğümler ve maliyet
def test_candidate_cost_excludes_descendants():
    g = graph(["K", "K.m", "K.n", "F", "G"], calls=[("K.m", "F"), ("G", "K")],
              parents={"K.m": "K", "K.n": "K"})
    toks = {"m.py::K": 30, "m.py::K.m": 12, "m.py::F": 7, "m.py::G": 5}
    for n in g["nodes"]:
        n["tokens"] = toks.get(n["id"], n["tokens"])
    ps = search(g, [pt("sink", "F"), pt("sink", "K")],
                [pt("source", "K.m"), pt("source", "G")])
    rows, cost = TP.candidate_nodes(g, ps)
    got = {short(r["node_id"]): (r["on_paths"], r["is_source"], r["is_sink"], r["counted"]) for r in rows}
    # yollar: K.m -> F ve G -> K (down); K.m ile K yalnız contains ile bağlı, yol değil
    assert {short(p.source.node_id) + ">" + short(p.sink.node_id) for p in ps} == {"K.m>F", "G>K"}
    assert got == {"F": (1, 0, 1, 1), "G": (1, 1, 0, 1), "K": (1, 0, 1, 1), "K.m": (1, 1, 0, 0)}
    assert cost == 30 + 7 + 5  # K.m, atası K kümede olduğu için sayılmaz
    assert [r["node_id"] for r in rows] == sorted(r["node_id"] for r in rows)


def test_candidate_module_ancestor():
    g = graph(["F"], calls=[], module_tokens=300)
    ps = search(g, [pt("sink", "m.py")], [pt("source", "m.py"), pt("source", "F")])
    assert len(ps) == 1  # F'den modüle çağrı kenarı yok
    rows, cost = TP.candidate_nodes(g, ps + search(g, [pt("sink", "F")], [pt("source", "F")]))
    assert {(short(r["node_id"]), r["counted"]) for r in rows} == {("m.py", 1), ("F", 0)}
    assert cost == 300


# ------------------------------------------------------------------ uçtan uca dünya
PATH_IDX = {c: i for i, c in enumerate(TP.PATH_COLUMNS)}


def rec(vid, cwe, role, fn, line, col=0, pattern="p", idx=0, flag=None, resolved="0", module="m.py"):
    if flag is None:
        flag = {"source": "specific", "sink": "", "sanitizer": "weak"}[role]
    nid = fn if fn == module else f"{module}::{fn}"
    form = "call" if resolved != "-" else "access"
    return {"vuln_id": vid, "cwe": cwe, "role": role, "node_id": nid, "path": module,
            "line": line, "col": col, "form": form, "text": pattern, "text_kind": "raw",
            "resolved": resolved, "pattern": pattern, "match": "exact", "flag": flag,
            "pattern_index": idx}


# CVE-A: in_taint, arama; CVE-B: kaynak var havuz yok; CVE-C: havuz var kaynak yok;
# CVE-D: out_of_taint (yalnız kaynak); CVE-E: in_taint, arandı ama yol yok.
GRAPHS = {
    "CVE-A": graph(["S", "C", "K", "K.m", "H", "T"],
                   calls=[("C", "S"), ("C", "K.m"), ("C", "K.m"), ("S", "H"), ("T", "H")],
                   defuse=[("S", 4, 6)], parents={"K.m": "K"}),
    "CVE-B": graph(["F"]),
    "CVE-C": graph(["F"]),
    "CVE-D": graph(["F"]),
    "CVE-E": graph(["F", "G"]),
}
SCOPES = {"CVE-A": ("in_taint", "CWE-78"), "CVE-B": ("in_taint", "CWE-78"),
          "CVE-C": ("in_taint", "CWE-79"), "CVE-D": ("out_of_taint", "CWE-20"),
          "CVE-E": ("in_taint", "CWE-78")}
RECORDS = [
    rec("CVE-A", "CWE-78", "source", "S", 4, flag="specific"),
    rec("CVE-A", "CWE-78", "source", "S", 5, col=2, pattern="?.read", flag="broad", resolved="1"),
    rec("CVE-A", "CWE-78", "source", "H", 20, flag="broad", resolved="-"),
    rec("CVE-A", "CWE-78", "sink", "S", 6, pattern="os.system"),
    rec("CVE-A", "CWE-78", "sink", "K.m", 30, pattern="?.execute", resolved="1"),
    rec("CVE-A", "CWE-78", "sink", "T", 40, pattern="subprocess.run"),
    rec("CVE-A", "CWE-78", "sanitizer", "C", 10, pattern="shlex.quote"),
    rec("CVE-B", "CWE-78", "source", "F", 2),
    rec("CVE-C", "CWE-79", "sink", "F", 2),
    rec("CVE-D", "CWE-20", "source", "F", 2),
    rec("CVE-E", "CWE-78", "source", "F", 2),
    rec("CVE-E", "CWE-78", "sink", "G", 3),
]


def _tsv(path, cols, rows):
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, delimiter="\t", lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def _match_summary(scopes):
    rows = []
    for vid, (scope, cwe) in sorted(scopes.items()):
        rows += [{"scope": vid, "key": f"cwe={cwe}", "numerator": 1, "denominator": 1},
                 {"scope": vid, "key": "scanned;files", "numerator": 1, "denominator": 1},
                 {"scope": vid, "key": f"taint_scope={scope}", "numerator": 1, "denominator": 1}]
    rows.append({"scope": "ALL", "key": "taint_scope=in_taint", "numerator": 1, "denominator": 5})
    return rows


def write_world(tmp_path, graphs=GRAPHS, records=RECORDS, scopes=SCOPES):
    m, g, out = tmp_path / "match", tmp_path / "graphs", tmp_path / "out"
    m.mkdir()
    g.mkdir()
    srows = []
    for vid, gd in sorted(graphs.items()):
        d = dict(gd, meta={"codegraph_sha256": CODEGRAPH_SHA, "schema_version": 1})
        blob = (json.dumps(d, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
        (g / f"{vid}.json").write_bytes(blob)
        srows.append({"vuln_id": vid, "json_sha256": hashlib.sha256(blob).hexdigest(), "n_nodes": 1})
    _tsv(g / "summary.tsv", ["vuln_id", "json_sha256", "n_nodes"], srows)
    recs_sorted = sorted(records, key=lambda r: (r["vuln_id"], r["path"], r["line"], r["col"],
                                                 TM.ROLES.index(r["role"]), r["pattern_index"]))
    _tsv(m / "matches.tsv", TM.RECORD_COLUMNS, recs_sorted)
    _tsv(m / "summary.tsv", ["scope", "key", "numerator", "denominator"], _match_summary(scopes))
    gsum = hashlib.sha256((g / "summary.tsv").read_bytes()).hexdigest()
    _tsv(m / "meta.tsv", ["key", "value"], [
        {"key": "catalog_sha256", "value": CATALOG_SHA},
        {"key": "codegraph_sha256", "value": CODEGRAPH_SHA},
        {"key": "graph_summary_sha256", "value": gsum}])
    return {"matches": m, "graphs": g, "out": out}


def run(w, out=None, cat_sha=CATALOG_SHA):
    return fp.main(["--matches", str(w["matches"]), "--graphs", str(w["graphs"]),
                    "--out", str(out or w["out"])], expected_catalog_sha=cat_sha)


def read_tsv(path):
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


@pytest.fixture
def world(tmp_path):
    w = write_world(tmp_path)
    assert run(w) == 0
    w["paths"] = read_tsv(w["out"] / "paths.tsv")
    w["nodes"] = read_tsv(w["out"] / "nodes.tsv")
    w["summary"] = {(r["scope"], r["key"]): (int(r["numerator"]), int(r["denominator"]))
                    for r in read_tsv(w["out"] / "summary.tsv")}
    return w


def test_world_paths(world):
    got = [(r["sink_node"].split("::")[1], r["sink_line"], r["source_node"].split("::")[1],
            r["source_line"], r["source_flag"], r["source_resolved"], r["sink_resolved"],
            r["hops"], r["dirs"], r["defuse_link"]) for r in world["paths"]]
    assert got == [
        # havuz S:6 — 0 kenarlı iki kaynak, sonra H'den (S -> H çağrısı, up)
        ("S", "6", "S", "4", "specific", "0", "0", "0", "", "1"),
        ("S", "6", "S", "5", "broad", "1", "0", "0", "", "0"),
        ("S", "6", "H", "20", "broad", "-", "0", "1", "up", "-"),
        # havuz K.m:30 — S -up-> C -down-> K.m (iki çağrı satırı tek kenar)
        ("K.m", "30", "S", "4", "specific", "0", "1", "2", "up,down", "-"),
        ("K.m", "30", "S", "5", "broad", "1", "1", "2", "up,down", "-"),
        ("K.m", "30", "H", "20", "broad", "-", "1", "3", "up,up,down", "-"),
        # havuz T:40: S'den tek yol S -down-> H -up-> T (reddedilir); H -up-> T (T, H'yi çağırır)
        ("T", "40", "H", "20", "broad", "-", "0", "1", "up", "-"),
    ]
    assert all(r["vuln_id"] == "CVE-A" and r["cwe"] == "CWE-78" for r in world["paths"])
    assert world["paths"][3]["nodes"] == "m.py::S > m.py::C > m.py::K.m"


def test_world_paths_follow_call_edges(world):
    _, up, down = TP.graph_index(GRAPHS["CVE-A"])
    assert world["paths"]
    for r in world["paths"]:
        nodes = r["nodes"].split(TP.NODE_SEP)
        dirs = r["dirs"].split(",") if r["dirs"] else []
        assert len(nodes) == int(r["hops"]) + 1 == len(dirs) + 1
        assert nodes[0] == r["source_node"] and nodes[-1] == r["sink_node"]
        for a, b, d in zip(nodes, nodes[1:], dirs):
            assert b in (down if d == "down" else up)[a]


def test_world_nodes_and_cost(world):
    got = {(r["node_id"].split("::")[-1], r["on_paths"], r["is_source"], r["is_sink"], r["counted"])
           for r in world["nodes"]}
    assert got == {("S", "6", "1", "1", "1"), ("H", "3", "1", "0", "1"), ("C", "3", "0", "0", "1"),
                   ("K.m", "3", "0", "1", "1"), ("T", "1", "0", "1", "1")}
    s = world["summary"]
    assert s[("CVE-A", "candidates;nodes")] == (5, 7)
    assert s[("CVE-A", "candidates;tokens")] == (50, 1000)


def test_world_statuses(world):
    s = world["summary"]
    want = {"CVE-A": "searched", "CVE-B": "no_sink", "CVE-C": "no_source",
            "CVE-D": "out_of_taint", "CVE-E": "searched"}
    for vid, st in want.items():
        for x in TP.STATUSES:
            assert s[(vid, f"status={x}")] == (int(x == st), 1)
    assert s[("ALL", "status=searched")] == (2, 5)
    assert s[("ALL", "status=no_source")] == (1, 5)
    # yol yalnız searched'te; no_sink/out_of_taint'te yol anahtarı yok, no_source'ta pay 0
    assert not any(k[0] in ("CVE-B", "CVE-D") and k[1].startswith(("paths", "sinks", "candidates"))
                   for k in s)
    assert s[("CVE-C", "sinks;with_path;sources=all")] == (0, 1)
    assert s[("CVE-E", "sinks;with_path;sources=all")] == (0, 1)  # arandı, yol yok
    assert s[("CVE-E", "candidates;nodes")] == (0, 3)
    assert not any(r["vuln_id"] != "CVE-A" for r in world["nodes"])


def test_world_summary_counts(world):
    s = world["summary"]
    assert s[("CVE-A", "sinks;with_path;sources=all")] == (3, 3)
    assert s[("CVE-A", "sinks;with_path;sources=specific")] == (2, 3)
    assert s[("CVE-A", "sinks;with_path;sources=specific;uncapped")] == (2, 3)
    assert s[("CVE-A", "paths;sources=all")] == (7, 3)
    assert s[("CVE-A", "paths;sources=specific")] == (2, 3)
    assert [s[("CVE-A", f"paths;sources=all;hops={h}")] for h in range(5)] == [
        (2, 7), (2, 7), (2, 7), (1, 7), (0, 7)]
    assert s[("CVE-A", "paths;sources=all;defuse_link=1")] == (1, 2)
    assert s[("ALL", "sinks;with_path;sources=all")] == (3, 5)
    assert s[("ALL", "cwe=CWE-78")] == (3, 5)
    meta = dict((r["key"], r["value"]) for r in read_tsv(world["out"] / "meta.tsv"))
    assert (meta["max_hops"], meta["max_sources_per_sink"], meta["shape"]) == ("4", "3", "up*down*")
    assert meta["n_paths"] == "7" and meta["codegraph_sha256"] == CODEGRAPH_SHA
    assert meta["matches_sha256"] == hashlib.sha256(
        (world["matches"] / "matches.tsv").read_bytes()).hexdigest()


def test_uncapped_specific_counts_sources_cut_by_cap(tmp_path):
    # Üç broad kaynak 0 kenarlı, specific kaynak 1 kenarlı: kesmede düşer, uncapped sayar.
    g = {"CVE-A": graph(["S", "K"], calls=[("S", "K")])}
    recs = [rec("CVE-A", "CWE-78", "source", "K", i, flag="broad") for i in (1, 2, 3)]
    recs += [rec("CVE-A", "CWE-78", "source", "S", 9), rec("CVE-A", "CWE-78", "sink", "K", 5)]
    w = write_world(tmp_path, graphs=g, records=recs, scopes={"CVE-A": SCOPES["CVE-A"]})
    assert run(w) == 0
    s = {(r["scope"], r["key"]): (int(r["numerator"]), int(r["denominator"]))
         for r in read_tsv(w["out"] / "summary.tsv")}
    assert s[("CVE-A", "sinks;with_path;sources=specific")] == (0, 1)
    assert s[("CVE-A", "sinks;with_path;sources=specific;uncapped")] == (1, 1)
    assert len(read_tsv(w["out"] / "paths.tsv")) == 3


def test_two_runs_byte_identical(world, tmp_path):
    out2 = tmp_path / "out2"
    assert run(world, out=out2) == 0
    for name in ("paths.tsv", "nodes.tsv", "summary.tsv", "meta.tsv"):
        a, b = (world["out"] / name).read_bytes(), (out2 / name).read_bytes()
        assert a == b and b"\r" not in a and a.endswith(b"\n")
    assert list(world["paths"][0]) == list(TP.PATH_COLUMNS)
    assert list(world["nodes"][0]) == list(TP.NODE_COLUMNS)
    keys = [k for k in read_tsv(world["out"] / "summary.tsv")]
    assert keys[-1]["scope"] == "ALL"


# ------------------------------------------------------------------ denetimler
def _no_output(w):
    return not any((w["out"] / n).exists() for n in ("paths.tsv", "nodes.tsv", "summary.tsv", "meta.tsv"))


def test_stops_on_graph_sha_mismatch(tmp_path):
    w = write_world(tmp_path)
    gp = w["graphs"] / "CVE-A.json"
    gp.write_bytes(gp.read_bytes().replace(b'"line":1', b'"line":2', 1))
    assert run(w) == 2 and _no_output(w)


def test_stops_on_codegraph_sha_mismatch(tmp_path, capsys):
    w = write_world(tmp_path)
    meta = (w["matches"] / "meta.tsv").read_text(encoding="utf-8")
    (w["matches"] / "meta.tsv").write_text(meta.replace(CODEGRAPH_SHA, "d" * 64),
                                           encoding="utf-8", newline="\n")
    assert run(w) == 2 and _no_output(w)
    assert "başka codegraph" in capsys.readouterr().err


def test_stops_on_graph_summary_sha_mismatch(tmp_path):
    w = write_world(tmp_path)
    s = (w["graphs"] / "summary.tsv").read_text(encoding="utf-8")
    (w["graphs"] / "summary.tsv").write_text(s.replace("\t1\n", "\t2\n", 1),
                                             encoding="utf-8", newline="\n")
    assert run(w) == 2 and _no_output(w)


def test_stops_on_catalog_sha_mismatch(tmp_path):
    w = write_world(tmp_path)
    assert run(w, cat_sha="0" * 64) == 2 and _no_output(w)


def test_stops_on_sample_set_mismatch(tmp_path):
    w = write_world(tmp_path, scopes={k: v for k, v in SCOPES.items() if k != "CVE-E"})
    assert run(w) == 2 and _no_output(w)


def test_stops_on_record_node_not_in_graph(tmp_path, capsys):
    recs = RECORDS + [rec("CVE-A", "CWE-78", "sink", "yok", 99)]
    w = write_world(tmp_path, records=recs)
    assert run(w) == 2 and _no_output(w)
    assert "CVE-A: kaydın düğümü grafta yok" in capsys.readouterr().err


def test_stops_on_sink_in_out_of_taint(tmp_path):
    recs = RECORDS + [rec("CVE-D", "CWE-20", "sink", "F", 3)]
    w = write_world(tmp_path, records=recs)
    assert run(w) == 2 and _no_output(w)


def test_stops_on_cwe_mismatch(tmp_path):
    recs = RECORDS + [rec("CVE-B", "CWE-79", "source", "F", 3)]
    w = write_world(tmp_path, records=recs)
    assert run(w) == 2 and _no_output(w)
