"""Aday küme, tohumlar ve yapısal özellikler: aegis/evidence_candidates.py ve
scripts/build_evidence_candidates.py (sentetik graf JSON'ları ve taint çıktıları)."""
import csv
import hashlib
import importlib.util
import json
import math
from pathlib import Path

import pytest

from aegis import evidence_candidates as EC

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "build_evidence_candidates", ROOT / "scripts" / "build_evidence_candidates.py")
bec = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bec)

A, B, C = "CVE-A", "CVE-B", "CVE-C"
CG = "c" * 64
CAT = bec.MT.CATALOG_SHA256
MA, F, G, H, MB, K = ("pkg/a.py", "pkg/a.py::f", "pkg/a.py::g", "pkg/a.py::h", "pkg/b.py",
                      "pkg/b.py::k")
MATCH_COLS = bec.TM.RECORD_COLUMNS
PATH_COLS = bec.TP.PATH_COLUMNS
NODE_COLS = bec.TP.NODE_COLUMNS
COV_COLS = ("vuln_id", "path", "a", "b", "file_status", "status", "node_id", "node_kind",
            "tokens", "own_tokens", "calls_in", "calls_out")
OUTPUTS = ("candidates.tsv", "seeds_taint.tsv", "seeds_loc.tsv", "summary.tsv", "meta.tsv")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def tsv_bytes(cols, rows) -> bytes:
    lines = ["\t".join(cols)] + ["\t".join(str(r.get(c, "")) for c in cols) for r in rows]
    return ("\n".join(lines) + "\n").encode("utf-8")


def node(nid, kind, path, start, end, tokens, own, parent):
    return {"id": nid, "kind": kind, "path": path, "qualname": "", "name": "",
            "parent": parent, "start": start, "end": end, "signature": None,
            "tokens": tokens, "own_tokens": own}


def graph(nodes, calls):
    return {"meta": {"codegraph_sha256": CG}, "nodes": nodes,
            "edges": [{"src": n["parent"], "dst": n["id"], "kind": "contains"}
                      for n in nodes if n["parent"] is not None],
            "ref_edges": [{"src": s, "dst": d, "kind": "calls", "line": 1, "rule": "a"}
                          for s, d in calls]}


def graphs():
    return {
        A: graph([node(MA, "module", MA, 1, 40, 400, 30, None),
                  node(F, "function", MA, 2, 10, 100, 100, MA),
                  node(G, "function", MA, 11, 20, 120, 120, MA),
                  node(H, "function", MA, 21, 40, 150, 150, MA),
                  node(MB, "module", MB, 1, 10, 90, 10, None),
                  node(K, "function", MB, 2, 10, 80, 80, MB)],
              [(F, G), (G, H), (H, K), (F, F), (F, G)]),
        B: graph([node("m.py", "module", "m.py", 1, 20, 300, 220, None),
                  node("m.py::h", "function", "m.py", 2, 10, 80, 80, "m.py")], []),
        C: graph([node("c.py", "module", "c.py", 1, 5, 50, 50, None)], []),
    }


def rec(vid, role, nid, line, pattern, flag, cwe="CWE-78"):
    return {"vuln_id": vid, "cwe": cwe, "role": role, "node_id": nid, "path": "p",
            "line": line, "col": 1, "form": "call", "text": pattern, "text_kind": "raw",
            "resolved": 0, "pattern": pattern, "match": "suffix", "flag": flag,
            "pattern_index": 1}


def matches():
    return [rec(A, "source", F, 3, "sys.argv", "specific"),
            rec(A, "source", F, 4, "?.read", "broad"),
            rec(A, "source", H, 22, "?.read", "broad"),
            rec(A, "sink", H, 25, "os.system", ""),
            rec(A, "sink", H, 26, "?.match", ""),
            rec(A, "sanitizer", K, 3, "?.replace", "weak"),
            rec(B, "source", "m.py::h", 3, "?.read", "broad"),
            rec(C, "source", "c.py", 2, "sys.argv", "specific", cwe="CWE-345")]


def path(sink, src, flag, hops, nodes):
    return {"vuln_id": A, "cwe": "CWE-78", "sink_node": sink, "sink_line": 25,
            "sink_col": 1, "sink_pattern": "os.system", "source_node": src,
            "source_line": 3, "source_col": 1, "source_pattern": "sys.argv",
            "source_flag": flag, "source_resolved": 0, "sink_resolved": 0, "hops": hops,
            "nodes": " > ".join(nodes), "dirs": ",".join(["down"] * hops),
            "defuse_link": 0 if hops == 0 else "-"}


def paths():
    return [path(H, F, "specific", 2, [F, G, H]),
            path(H, F, "broad", 2, [F, G, H]),
            path(H, H, "broad", 0, [H])]


def path_nodes():
    return [{"vuln_id": A, "node_id": n, "kind": "function", "tokens": 1, "on_paths": 1,
             "is_source": 0, "is_sink": 0, "counted": 1} for n in (F, G, H)]


def coverage():
    rows = [(A, MA, 12, 12, "covered", G), (A, MA, 13, 14, "covered", G),
            (A, MB, 1, 1, "covered", MB), (B, "m.py", 30, 30, "uncovered", "")]
    return [{"vuln_id": v, "path": p, "a": a, "b": b, "file_status": "parsed", "status": s,
             "node_id": n} for v, p, a, b, s, n in rows]


def match_summary():
    rows = []
    for vid, scope, cwe in ((A, "in_taint", "CWE-78"), (B, "in_taint", "CWE-78"),
                            (C, "out_of_taint", "CWE-345")):
        rows.append({"scope": vid, "key": f"cwe={cwe}", "numerator": 1, "denominator": 1})
        for s in ("in_taint", "out_of_taint"):
            rows.append({"scope": vid, "key": f"taint_scope={s}",
                         "numerator": int(s == scope), "denominator": 1})
    return rows


def meta_bytes(d) -> bytes:
    return ("key\tvalue\n" + "".join(f"{k}\t{v}\n" for k, v in d.items())).encode("utf-8")


def write_world(base: Path, cov_rows=None) -> dict:
    res = base / "results"
    gdir = base / "graphs"
    for d in ("taint_match", "taint_paths", "taint_sanitizers", "codegraph_audit_v2"):
        (res / d).mkdir(parents=True)
    gdir.mkdir()
    srows = []
    for vid, g in graphs().items():
        blob = json.dumps(g, sort_keys=True).encode("utf-8")
        (gdir / f"{vid}.json").write_bytes(blob)
        srows.append({"vuln_id": vid, "json_sha256": sha(blob), "n_nodes": len(g["nodes"])})
    gsum = tsv_bytes(("vuln_id", "json_sha256", "n_nodes"), srows)
    (gdir / "summary.tsv").write_bytes(gsum)

    mdir, pdir, sdir = res / "taint_match", res / "taint_paths", res / "taint_sanitizers"
    (mdir / "matches.tsv").write_bytes(tsv_bytes(MATCH_COLS, matches()))
    (mdir / "summary.tsv").write_bytes(
        tsv_bytes(("scope", "key", "numerator", "denominator"), match_summary()))
    (mdir / "meta.tsv").write_bytes(meta_bytes({
        "catalog_sha256": CAT, "codegraph_sha256": CG, "graph_summary_sha256": sha(gsum)}))
    (pdir / "paths.tsv").write_bytes(tsv_bytes(PATH_COLS, paths()))
    (pdir / "nodes.tsv").write_bytes(tsv_bytes(NODE_COLS, path_nodes()))
    (pdir / "summary.tsv").write_bytes(b"scope\tkey\tnumerator\tdenominator\n")
    fsha = lambda p: sha(p.read_bytes())  # noqa: E731
    (pdir / "meta.tsv").write_bytes(meta_bytes({
        "matches_sha256": fsha(mdir / "matches.tsv"),
        "match_summary_sha256": fsha(mdir / "summary.tsv"),
        "match_meta_sha256": fsha(mdir / "meta.tsv"),
        "catalog_sha256": CAT, "codegraph_sha256": CG, "graph_summary_sha256": sha(gsum)}))
    (sdir / "meta.tsv").write_bytes(meta_bytes({
        "matches_sha256": fsha(mdir / "matches.tsv"),
        "paths_sha256": fsha(pdir / "paths.tsv"),
        "paths_summary_sha256": fsha(pdir / "summary.tsv"),
        "paths_meta_sha256": fsha(pdir / "meta.tsv")}))
    cpath = res / "codegraph_audit_v2" / "coverage.tsv"
    cpath.write_bytes(tsv_bytes(COV_COLS, coverage() if cov_rows is None else cov_rows))
    return {"res": res, "graphs": gdir, "coverage": cpath, "cov_sha": fsha(cpath)}


def run(w, out, **kw):
    r = w["res"]
    argv = ["--graphs", str(w["graphs"]), "--matches", str(r / "taint_match"),
            "--paths", str(r / "taint_paths"), "--sanitizers", str(r / "taint_sanitizers"),
            "--coverage", str(w["coverage"]), "--out", str(out)]
    kw.setdefault("expected_coverage_sha", w["cov_sha"])
    return bec.main(argv, **kw)


def read(path):
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


@pytest.fixture()
def world(tmp_path):
    w = write_world(tmp_path / "in")
    assert run(w, tmp_path / "out") == 0
    w["out"] = tmp_path / "out"
    return w


def summ(w):
    return {(r["scope"], r["key"]): (int(r["numerator"]), int(r["denominator"]))
            for r in read(w["out"] / "summary.tsv")}


# ------------------------------------------------------------------ birim
def test_bfs_distance_undirected_capped():
    adj = EC.adjacency(graphs()[A], ("calls",))
    assert adj[F] == (G,)  # kendine çağrı ve yinelenen kenar atılır
    assert adj[G] == (F, H)
    d = EC.bfs_distances(adj, [K], 4)
    assert d == {K: 0, H: 1, G: 2, F: 3}
    assert EC.bfs_distances(adj, [K], 2) == {K: 0, H: 1, G: 2}
    assert EC.bfs_distances(adj, [], 4) == {}


def test_pagerank_two_nodes_closed_form():
    adj = {"a": ("b",), "b": ("a",)}
    p, it, conv = EC.personalized_pagerank(adj, ["a"], 0.85, 10_000, 1e-15)
    assert conv and it < 10_000
    assert p["a"] == pytest.approx(1 / 1.85, abs=1e-12)
    assert p["b"] == pytest.approx(0.85 / 1.85, abs=1e-12)


def test_pagerank_path_closed_form_and_first_step():
    d = 0.85
    adj = {"a": ("b",), "b": ("a", "c"), "c": ("b",)}
    # pc = d pb / 2, pb = d (pa + pc), pa = d pb / 2 + (1 - d)
    pb = d * (1 - d) / (1 - d * d)
    pa, pc = d * pb / 2 + 1 - d, d * pb / 2
    p, _, conv = EC.personalized_pagerank(adj, ["a"], d, 10_000, 1e-15)
    assert conv
    for k, v in (("a", pa), ("b", pb), ("c", pc)):
        assert p[k] == pytest.approx(v, abs=1e-12)
    # tek yineleme elle: p0 = (1, 0, 0) -> a: 1 - d, b: d, c: 0
    p1, it, conv = EC.personalized_pagerank(adj, ["a"], d, 1, 1e-15)
    assert (it, conv) == (1, False)
    assert p1 == pytest.approx({"a": 1 - d, "b": d, "c": 0.0}, abs=1e-15)


def test_pagerank_dangling_returns_to_seeds_and_sums_to_one():
    adj = {"a": ("b",), "b": ("a",), "z": ()}
    p, _, _ = EC.personalized_pagerank(adj, ["a", "z"], 0.85, 100, 1e-12)
    assert math.isclose(sum(p.values()), 1.0, abs_tol=1e-12)
    with pytest.raises(ValueError):
        EC.personalized_pagerank(adj, [], 0.85, 100, 1e-12)


def test_taint_seed_flags():
    s = EC.taint_seeds(graphs()[A], matches()[:6], paths())
    assert sorted(s) == [F, G, H, K]
    assert s[F]["path_rows"] == 2 and s[F]["path_rows_specific"] == 1
    assert s[F]["path_source"] == 2 and s[F]["path_sink"] == 0
    assert s[F]["source_records"] == 2 and s[F]["source_specific"] == 1
    assert s[G]["path_rows"] == 2 and s[G]["path_source"] == s[G]["path_sink"] == 0
    # 0 kenarlı yol tam yol sayılmaz, yalnız same_node
    assert s[H]["path_rows"] == 2 and s[H]["path_sink"] == 2
    assert s[H]["same_node"] == 1 and s[H]["same_node_specific"] == 0
    assert s[H]["sink_records"] == 2 and s[H]["sink_attr"] == 1
    assert s[K]["sanitizer_records"] == 1 and s[K]["sanitizer_attr"] == 1
    assert s[K]["path_rows"] == 0 and s[K]["source_records"] == 0


def test_zero_hop_only_is_not_path_row():
    s = EC.taint_seeds(graphs()[A], [], paths()[2:])
    assert list(s) == [H] and s[H]["path_rows"] == 0 and s[H]["same_node"] == 1


def test_seed_mismatch():
    with pytest.raises(EC.SeedMismatch):
        EC.taint_seeds(graphs()[A], [rec(A, "sink", "yok", 1, "x", "")], [])
    with pytest.raises(EC.SeedMismatch):
        EC.taint_reason("out_of_taint", {H: {}})
    with pytest.raises(EC.SeedMismatch):
        EC.loc_seeds(graphs()[A], [{"status": "covered", "node_id": "yok"}])


def test_reasons():
    assert EC.taint_reason("in_taint", {}) == "no_sink_or_sanitizer"
    assert EC.taint_reason("out_of_taint", {}) == "out_of_taint"
    assert EC.taint_reason("in_taint", {H: {}}) == ""
    assert EC.loc_reason([], {}) == "no_changed_range"
    assert EC.loc_reason([{"status": "uncovered"}], {}) == "no_covered_range"


# ------------------------------------------------------------------ betik
def test_candidates_cover_graph_with_cost(world):
    rows = read(world["out"] / "candidates.tsv")
    assert [(r["vuln_id"], r["node_id"]) for r in rows] == sorted(
        (v, n["id"]) for v, g in graphs().items() for n in g["nodes"])
    by = {(r["vuln_id"], r["node_id"]): r for r in rows}
    assert (by[(A, MA)]["own_tokens"], by[(A, MA)]["tokens"]) == ("30", "400")
    assert by[(A, F)]["depth"] == "1" and by[(A, MA)]["n_children"] == "3"
    assert (by[(A, G)]["calls_in"], by[(A, G)]["calls_out"]) == ("1", "1")
    assert by[(A, F)]["calls_out"] == "1"  # kendine çağrı ve yineleme sayılmaz
    assert [by[(A, n)]["dist_sink"] for n in (F, G, H, K, MA)] == ["2", "1", "0", "1", ""]
    assert [by[(A, n)]["dist_source_specific"] for n in (F, G, H, K)] == ["0", "1", "2", "3"]
    assert by[(A, K)]["dist_source"] == "1"
    s = summ(world)
    assert s[(A, "U;nodes")] == (6, 6)
    assert s[(A, "U;own_tokens")] == (490, 490)
    assert s[("ALL", "U;nodes")] == (9, 9)
    assert s[(B, "U;own_tokens")] == (300, 300)


def test_pagerank_sums_to_one_and_blank_when_seedless(world):
    rows = read(world["out"] / "candidates.tsv")
    for vid in (A,):
        for arm in ("taint", "loc"):
            vals = [float(r[f"pr_{arm}"]) for r in rows if r["vuln_id"] == vid]
            assert math.isclose(sum(vals), 1.0, abs_tol=1e-9)
    assert all(r["pr_taint"] == "" for r in rows if r["vuln_id"] in (B, C))
    assert all(r["pr_loc"] == "" for r in rows if r["vuln_id"] in (B, C))
    s = summ(world)
    assert s[(B, "seeds;arm=taint;reason=no_sink_or_sanitizer")] == (1, 1)
    assert s[(C, "seeds;arm=taint;reason=out_of_taint")] == (1, 1)
    assert s[(B, "seeds;arm=loc;reason=no_covered_range")] == (1, 1)
    assert s[(C, "seeds;arm=loc;reason=no_changed_range")] == (1, 1)
    assert s[("ALL", "seeds;arm=taint;none")] == (2, 3)
    assert s[("ALL", "seeds;arm=loc;none")] == (2, 3)
    assert s[(A, "pagerank;arm=taint;iterations")][1] == bec.MAX_ITER
    assert (B, "pagerank;arm=taint;iterations") not in s


def test_seed_files(world):
    t = read(world["out"] / "seeds_taint.tsv")
    assert [(r["vuln_id"], r["node_id"]) for r in t] == [(A, F), (A, G), (A, H), (A, K)]
    assert tuple(t[0]) == EC.TAINT_SEED_COLUMNS
    loc = read(world["out"] / "seeds_loc.tsv")
    assert [(r["node_id"], r["n_ranges"], r["own_tokens"]) for r in loc] == [
        (G, "2", "120"), (MB, "1", "10")]
    s = summ(world)
    assert s[(A, "seeds;arm=taint;nodes")] == (4, 6)
    assert s[(A, "seeds;arm=taint;own_tokens")] == (450, 490)
    assert s[(A, "seeds;arm=taint;flag=same_node")] == (1, 4)
    assert s[(A, "seeds;arm=loc;ranges_covered")] == (3, 3)
    assert s[(B, "seeds;arm=loc;ranges_covered")] == (0, 1)


def test_two_runs_byte_identical(world, tmp_path):
    assert run(world, tmp_path / "out2") == 0
    for name in OUTPUTS:
        assert (world["out"] / name).read_bytes() == (tmp_path / "out2" / name).read_bytes()


def test_taint_arm_ignores_coverage(world, tmp_path):
    cov = [dict(r) for r in coverage()]
    cov[0]["node_id"] = K
    cov.append({"vuln_id": C, "path": "c.py", "a": 1, "b": 1, "file_status": "parsed",
                "status": "covered", "node_id": "c.py"})
    w2 = write_world(tmp_path / "in2", cov_rows=cov)
    assert run(w2, tmp_path / "out2") == 0
    o1, o2 = world["out"], tmp_path / "out2"
    assert (o1 / "seeds_taint.tsv").read_bytes() == (o2 / "seeds_taint.tsv").read_bytes()
    assert (o1 / "seeds_loc.tsv").read_bytes() != (o2 / "seeds_loc.tsv").read_bytes()
    keep = [c for c in EC.CANDIDATE_COLUMNS if c not in EC.LOC_COLUMNS]
    c1 = [[r[c] for c in keep] for r in read(o1 / "candidates.tsv")]
    c2 = [[r[c] for c in keep] for r in read(o2 / "candidates.tsv")]
    assert c1 == c2
    s1 = {k: v for k, v in summ(world).items() if "arm=loc" not in k[1]}
    s2 = {k: v for k, v in summ({"out": o2}).items() if "arm=loc" not in k[1]}
    assert s1 == s2


def _corrupt(w, case):
    r = w["res"]
    if case == "graph_json":
        p = w["graphs"] / f"{A}.json"
        p.write_bytes(p.read_bytes() + b" ")
    elif case == "graph_summary":
        p = w["graphs"] / "summary.tsv"
        p.write_bytes(p.read_bytes() + b"\n")
    elif case == "matches":
        p = r / "taint_match" / "matches.tsv"
        p.write_bytes(p.read_bytes().replace(b"os.system", b"os.popen"))
    elif case == "paths":
        p = r / "taint_paths" / "paths.tsv"
        p.write_bytes(p.read_bytes().replace(b"\t25\t", b"\t24\t", 1))
    elif case == "paths_meta":
        p = r / "taint_paths" / "meta.tsv"
        p.write_bytes(p.read_bytes() + b"x\ty\n")
    elif case == "nodes":
        p = r / "taint_paths" / "nodes.tsv"
        p.write_bytes(b"\n".join(p.read_bytes().split(b"\n")[:-2]) + b"\n")
    elif case == "coverage":
        w["coverage"].write_bytes(w["coverage"].read_bytes().replace(b"\t13\t", b"\t15\t"))
    return w


@pytest.mark.parametrize("case", ["graph_json", "graph_summary", "matches", "paths",
                                  "paths_meta", "nodes", "coverage", "catalog"])
def test_sha_mismatch_exits_2(tmp_path, case, capsys):
    w = _corrupt(write_world(tmp_path / "in"), case)
    kw = {"expected_catalog_sha": "0" * 64} if case == "catalog" else {}
    assert run(w, tmp_path / "out", **kw) == 2
    assert "HATA" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_unknown_node_exits_2(tmp_path, capsys):
    # matches.tsv değişince iş 4/5 meta'ları da güncellenmiş olsun: dünya yeniden yazılır
    w = write_world(tmp_path / "in")
    p = w["res"] / "taint_match" / "matches.tsv"
    p.write_bytes(p.read_bytes().replace(b"pkg/b.py::k", b"pkg/b.py::zz"))
    for meta, keys in (("taint_paths", ("matches_sha256",)),
                       ("taint_sanitizers", ("matches_sha256",))):
        mp = w["res"] / meta / "meta.tsv"
        rows = dict(line.split("\t") for line in mp.read_text().splitlines()[1:])
        for k in keys:
            rows[k] = sha(p.read_bytes())
        mp.write_bytes(meta_bytes(rows))
    sm = w["res"] / "taint_sanitizers" / "meta.tsv"
    rows = dict(line.split("\t") for line in sm.read_text().splitlines()[1:])
    rows["paths_meta_sha256"] = sha((w["res"] / "taint_paths" / "meta.tsv").read_bytes())
    sm.write_bytes(meta_bytes(rows))
    assert run(w, tmp_path / "out") == 2
    assert "grafta yok" in capsys.readouterr().err


def test_does_not_read_forbidden_inputs():
    for p in (ROOT / "aegis" / "evidence_candidates.py",
              ROOT / "scripts" / "build_evidence_candidates.py"):
        code = p.read_text(encoding="utf-8").split('"""', 2)[2]  # belge yasakları sayar
        for bad in ("payload_expr", "data/variants", "advisor", "aegis.db", "sqlite",
                    "export.jsonl", "manifest"):
            assert bad not in code, (p.name, bad)
    # taint kolu coverage almaz: fonksiyon imzaları
    import inspect
    for fn in (EC.taint_seeds, EC.structural, EC.taint_reason):
        assert "coverage" not in " ".join(inspect.signature(fn).parameters)
