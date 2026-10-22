"""Taint denetimi: audit_taint.py (sentetik taint çıktıları, graf JSON'ları, coverage.tsv, data/src)."""
import csv
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("audit_taint", ROOT / "scripts" / "audit_taint.py")
at = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(at)

A, B, C = "CVE-A", "CVE-B", "CVE-C"
MA, K, KM, INNER, F = ("pkg/a.py", "pkg/a.py::K", "pkg/a.py::K.m", "pkg/a.py::K.m.inner",
                       "pkg/a.py::f")
MB, G = "pkg/b.py", "pkg/b.py::g"
FILES = {(A, "pkg/a.py"): 40, (A, "pkg/b.py"): 10, (B, "m.py"): 20, (C, "c.py"): 5}

MATCH_COLS = ("vuln_id", "cwe", "role", "node_id", "path", "line", "col", "form", "text",
              "text_kind", "resolved", "pattern", "match", "flag", "pattern_index")
PATH_COLS = ("vuln_id", "cwe", "sink_node", "sink_line", "sink_col", "sink_pattern",
             "source_node", "source_line", "source_col", "source_pattern", "source_flag",
             "source_resolved", "sink_resolved", "hops", "nodes", "dirs", "defuse_link")
NODE_COLS = ("vuln_id", "node_id", "kind", "tokens", "on_paths", "is_source", "is_sink",
             "counted")
EVID_COLS = ("path_no", "vuln_id", "cwe", "node_id", "position", "line", "col", "text",
             "pattern", "strength", "resolved")
COV_COLS = ("vuln_id", "path", "a", "b", "file_status", "status", "node_id", "node_kind",
            "tokens", "own_tokens", "calls_in", "calls_out")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def tsv_bytes(cols, rows) -> bytes:
    lines = ["\t".join(cols)] + ["\t".join(str(r.get(c, "")) for c in cols) for r in rows]
    return ("\n".join(lines) + "\n").encode("utf-8")


def node(nid, kind, path, start, end, tokens, parent):
    return {"id": nid, "kind": kind, "path": path, "parent": parent, "start": start,
            "end": end, "tokens": tokens}


def graphs():
    return {
        A: {"nodes": [node(MA, "module", MA, 1, 40, 400, None),
                      node(K, "class", MA, 3, 20, 200, MA),
                      node(KM, "method", MA, 4, 10, 70, K),
                      node(INNER, "function", MA, 6, 8, 20, KM),
                      node(F, "function", MA, 22, 40, 150, MA),
                      node(MB, "module", MB, 1, 10, 100, None),
                      node(G, "function", MB, 1, 5, 60, MB)]},
        B: {"nodes": [node("m.py", "module", "m.py", 1, 20, 300, None),
                      node("m.py::h", "function", "m.py", 2, 10, 80, "m.py")]},
        C: {"nodes": [node("c.py", "module", "c.py", 1, 5, 50, None)]},
    }


def rec(vid, role, nid, path, line, col, pattern, flag, cwe="CWE-78"):
    return {"vuln_id": vid, "cwe": cwe, "role": role, "node_id": nid, "path": path,
            "line": line, "col": col, "form": "call", "text": pattern, "text_kind": "raw",
            "resolved": 0, "pattern": pattern, "match": "suffix", "flag": flag,
            "pattern_index": 1}


def matches():
    m = [rec(A, "sink", KM, MA, 4 + i % 7, i, "os.system", "") for i in range(20)]
    m += [rec(A, "source", F, MA, 22 + i, 1, "sys.argv", "specific") for i in range(5)]
    m += [rec(A, "source", F, MA, 25 + i % 10, i, "?.read", "broad") for i in range(12)]
    m += [rec(A, "sanitizer", G, MB, 3, 1, "shlex.quote", "weak")]
    m += [rec(B, "sink", "m.py::h", "m.py", 5, 1, "os.system", "")]
    return m


def path(sink_line, src_node, src_line, hops, nodes, col=1):
    return {"vuln_id": A, "cwe": "CWE-78", "sink_node": KM, "sink_line": sink_line,
            "sink_col": col, "sink_pattern": "os.system", "source_node": src_node,
            "source_line": src_line, "source_col": col, "source_pattern": "sys.argv",
            "source_flag": "specific", "source_resolved": 0, "sink_resolved": 0,
            "hops": hops, "nodes": nodes, "dirs": "" if hops == 0 else "down",
            "defuse_link": 0 if hops == 0 else "-"}


def paths():
    p = [path(4 + i, KM, 4, 0, KM) for i in range(3)]
    p += [path(4 + i % 7, F, 22 + i % 5, 1, f"{F} > {KM}", col=i) for i in range(12)]
    return p


def path_nodes():
    return [{"vuln_id": A, "node_id": n, "kind": "x", "tokens": 1, "on_paths": 1,
             "is_source": 0, "is_sink": 0, "counted": 1} for n in (K, KM, F)]


def evidence():
    out = []
    for pr, line in ((1, 6), (5, 7)):
        out.append({"path_no": pr, "vuln_id": A, "cwe": "CWE-78", "node_id": KM,
                    "position": "sink", "line": line, "col": 3, "text": "len",
                    "pattern": "len", "strength": "weak", "resolved": 0})
    return out


def coverage():
    rows = [(A, MA, 6, 7, INNER), (A, MA, 4, 4, KM), (A, MA, 12, 12, K), (A, MA, 1, 1, MA),
            (A, MB, 3, 3, G), (B, "m.py", 3, 3, "m.py::h"), (C, "c.py", 2, 2, "c.py")]
    return [{"vuln_id": v, "path": p, "a": a, "b": b, "file_status": "parsed",
             "status": "covered", "node_id": n, "node_kind": "x", "tokens": 1,
             "own_tokens": 1, "calls_in": 0, "calls_out": 0} for v, p, a, b, n in rows]


def status_summary():
    rows = []
    for vid, st, cwe in ((A, "with_path", "CWE-78"), (B, "no_source", "CWE-78"),
                         (C, "out_of_taint", "CWE-345")):
        rows.append({"scope": vid, "key": f"cwe={cwe}", "numerator": 1, "denominator": 1})
        for s in at.STATUSES:
            rows.append({"scope": vid, "key": f"status={s}", "numerator": int(s == st),
                         "denominator": 1})
    rows.append({"scope": "ALL", "key": "status=with_path", "numerator": 1, "denominator": 3})
    return rows


def src_text(n):
    return "".join(f"x{i} = {i}\n" for i in range(1, n + 1)).encode("utf-8")


def write_world(base: Path, reverse: bool = False) -> dict:
    rv = (lambda xs: list(reversed(xs))) if reverse else list
    res = base / "results"
    for d in ("taint_match", "taint_paths", "taint_sanitizers", "codegraph_audit_v2"):
        (res / d).mkdir(parents=True)
    mb = tsv_bytes(MATCH_COLS, rv(matches()))
    (res / "taint_match" / "matches.tsv").write_bytes(mb)
    p_rows = rv(paths())
    pb = tsv_bytes(PATH_COLS, p_rows)
    (res / "taint_paths" / "paths.tsv").write_bytes(pb)
    (res / "taint_paths" / "nodes.tsv").write_bytes(tsv_bytes(NODE_COLS, rv(path_nodes())))
    meta = ("key", "value")
    (res / "taint_paths" / "meta.tsv").write_bytes(
        tsv_bytes(meta, [{"key": "matches_sha256", "value": sha(mb)}]))
    ev = evidence()
    if reverse:  # path_no aynı yollara işaret etsin
        n = len(p_rows)
        ev = [{**e, "path_no": n + 1 - e["path_no"]} for e in reversed(ev)]
    (res / "taint_sanitizers" / "evidence.tsv").write_bytes(tsv_bytes(EVID_COLS, ev))
    (res / "taint_sanitizers" / "summary.tsv").write_bytes(
        tsv_bytes(("scope", "key", "numerator", "denominator"), status_summary()))
    (res / "taint_sanitizers" / "meta.tsv").write_bytes(
        tsv_bytes(meta, [{"key": "matches_sha256", "value": sha(mb)},
                         {"key": "paths_sha256", "value": sha(pb)}]))
    (res / "codegraph_audit_v2" / "coverage.tsv").write_bytes(tsv_bytes(COV_COLS, coverage()))

    src = base / "src"
    man, digest = [], {}
    for (vid, p), n in sorted(FILES.items()):
        fp = src / vid / p
        fp.parent.mkdir(parents=True, exist_ok=True)
        b = src_text(n)
        fp.write_bytes(b)
        man.append({"vuln_id": vid, "path": p, "sha256": sha(b), "is_test": 0})
        digest.setdefault(vid, []).append((p, sha(b)))
    (src / "manifest.tsv").write_bytes(tsv_bytes(("vuln_id", "path", "sha256", "is_test"), man))

    gdir = base / "graphs"
    gdir.mkdir()
    summ = []
    for vid, g in graphs().items():
        b = json.dumps(g, sort_keys=True).encode("utf-8")
        (gdir / f"{vid}.json").write_bytes(b)
        text = "".join(f"{p}\t{h}\n" for p, h in sorted(digest[vid]))
        summ.append({"vuln_id": vid, "json_sha256": sha(b),
                     "manifest_digest": sha(text.encode("utf-8"))})
    (gdir / "summary.tsv").write_bytes(
        tsv_bytes(("vuln_id", "json_sha256", "manifest_digest"), summ))
    return {"base": base, "res": res, "src": src, "graphs": gdir, "out": base / "out"}


def argv(w, *extra, out=None):
    r = w["res"]
    return ["--match", str(r / "taint_match"), "--paths", str(r / "taint_paths"),
            "--sanitizers", str(r / "taint_sanitizers"),
            "--coverage", str(r / "codegraph_audit_v2" / "coverage.tsv"),
            "--graphs", str(w["graphs"]), "--src", str(w["src"]),
            "--out", str(out or w["out"]), *extra]


def read(path):
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


@pytest.fixture
def world(tmp_path):
    w = write_world(tmp_path / "w")
    assert at.main(argv(w)) == 0
    return w


def rate(rows, scope, s, metric):
    r = [x for x in rows if (x["scope"], x["set"], x["metric"]) == (scope, s, metric)]
    assert len(r) == 1
    return int(r[0]["numerator"]), int(r[0]["denominator"])


def test_coverage_exact_ancestor_file(world):
    rows = read(world["out"] / "coverage.tsv")
    assert [(r["vuln_id"], r["a"], r["node_id"]) for r in rows] == [
        (r["vuln_id"], str(r["a"]), r["node_id"]) for r in coverage()]
    by = {(r["vuln_id"], r["a"]): r for r in rows}

    def v(key, s):
        r = by[key]
        return (int(r[f"{s}_exact"]), int(r[f"{s}_ancestor"]), int(r[f"{s}_file"]))
    # iç fonksiyon: kümede değil, atası K.m kümede
    assert v((A, "6"), "C4") == (0, 1, 1)
    assert v((A, "6"), "C3") == (0, 1, 1)
    assert v((A, "6"), "C3h") == (0, 1, 1)
    assert v((A, "4"), "C3") == (1, 1, 1)
    # K yalnız C4'te; C3'te K.m olsa da K'nın atası değil (çocuğu)
    assert v((A, "12"), "C4") == (1, 1, 1)
    assert v((A, "12"), "C3") == (0, 0, 1)
    # modül düğümü: hiçbir kümede değil, dosyada kümeden düğüm var
    assert v((A, "1"), "C4") == (0, 0, 1)
    # pkg/b.py: C4'te düğüm yok, C3/C3h'de sanitizer düğümü g
    assert v((A, "3"), "C4") == (0, 0, 0)
    assert v((A, "3"), "C3h") == (1, 1, 1)
    assert v((B, "3"), "C4") == (0, 0, 0)
    assert v((B, "3"), "C3") == (1, 1, 1)
    assert v((C, "2"), "C3") == (0, 0, 0)
    assert [by[(A, "6")]["status"], by[(B, "3")]["status"], by[(C, "2")]["status"]] == [
        "with_path", "no_source", "out_of_taint"]


def test_rates_sample_file_cost(world):
    rows = read(world["out"] / "rates.tsv")
    assert [r["scope"] for r in rows][::len(at.SETS) * len(at.METRICS)] == [
        A, B, C, "status=out_of_taint", "status=no_sink", "status=no_source",
        "status=no_path", "status=with_path", "ALL"]
    assert rate(rows, A, "C4", "ranges_exact") == (2, 5)
    assert rate(rows, A, "C4", "ranges_ancestor") == (3, 5)
    assert rate(rows, A, "C4", "ranges_file") == (4, 5)
    assert rate(rows, A, "C4", "files") == (1, 2)
    assert rate(rows, A, "C3", "files") == (2, 2)
    # ata çıkarma: C4 = {K, K.m, f}; K.m'nin atası K kümede -> 200 + 150
    assert rate(rows, A, "C4", "cost_tokens") == (350, 500)
    # C3 = {K.m, f, g}: hiçbirinin atası kümede değil
    assert rate(rows, A, "C3", "cost_tokens") == (70 + 150 + 60, 500)
    assert rate(rows, A, "C3h", "cost_tokens") == (70 + 60, 500)
    assert rate(rows, A, "C4", "nodes") == (3, 7)
    assert rate(rows, B, "C4", "samples_nonempty") == (0, 1)
    assert rate(rows, B, "C4", "samples_ancestor") == (0, 1)
    assert rate(rows, B, "C3", "samples_exact") == (1, 1)
    assert rate(rows, "status=no_source", "C3", "samples_exact") == (1, 1)
    assert rate(rows, "status=no_path", "C3", "samples_exact") == (0, 0)
    assert rate(rows, "ALL", "C3", "samples_exact") == (2, 3)
    assert rate(rows, "ALL", "C3", "ranges_exact") == (3, 7)
    assert rate(rows, "ALL", "C4", "cost_tokens") == (350, 500 + 300 + 50)
    assert rate(rows, "ALL", "C3", "samples_nonempty") == (2, 3)
    assert "rate" not in "".join(rows[0].keys())


def test_cost_unit_ancestor_removal():
    nodes = {n["id"]: n for n in graphs()[A]["nodes"]}
    assert at.cost(nodes, {MA, K, KM, INNER}) == 400
    assert at.cost(nodes, {KM, INNER, G}) == 70 + 60
    assert at.cost(nodes, set()) == 0


def test_strata_sizes_and_short(world):
    st = {r["stratum"]: r for r in read(world["out"] / "strata.tsv")}
    assert [r for r in st] == [s for s, _, _ in at.STRATA]
    want = {"path_hop0": (3, "10", 3, "yes"), "path_hopN": (12, "10", 10, "no"),
            "sink": (21, "15", 15, "no"), "source_specific": (5, "8", 5, "yes"),
            "source_broad": (12, "7", 7, "no"), "sanitizer_evidence": (2, "all", 2, "no")}
    for s, (pop, req, taken, short) in want.items():
        r = st[s]
        assert (int(r["population"]), r["requested"], int(r["taken"]), r["short"]) == (
            pop, req, taken, short), s
    sample = read(world["out"] / "sample.tsv")
    assert len(sample) == 3 + 10 + 15 + 5 + 7 + 2
    assert sample[0]["sample_id"] == "path_hop0-01"


def test_sample_fields_and_excerpts(world):
    rows = {r["sample_id"]: r for r in read(world["out"] / "sample.tsv")}
    p = rows["path_hopN-01"]
    assert p["vuln_id"] == A and p["cwe"] == "CWE-78" and p["status"] == "with_path"
    assert p["hops"] == "1" and p["nodes"] == f"{F} > {KM}"
    src_line = int(p["source_line"])
    assert p["source_excerpt"].split(at.EXCERPT_SEP) == [
        f"{i}{'>' if i == src_line else ':'} x{i} = {i}" for i in range(src_line - 2, src_line + 3)]
    assert f"{p['sink_line']}> x{p['sink_line']}" in p["sink_excerpt"]
    assert 1 <= int(p["path_no"]) <= 15
    s = rows["sink-01"]
    assert s["node_id"] and s["pattern"] == "os.system" and s["path"]
    assert s["source_node"] == "" and s["excerpt"]
    e = rows["sanitizer_evidence-01"]
    assert e["flag"] == "weak" and e["position"] == "sink" and e["path"] == MA
    assert e["path_no"] in ("1", "5") and e["sink_node"] == KM
    # dosya başında alıntı kırpılır
    b = [r for r in rows.values() if r["stratum"] == "sink" and r["vuln_id"] == B]
    if b:
        assert b[0]["excerpt"].startswith("3: ")
    assert all(r["label"] == "" and r["evidence"] == "" for r in rows.values())


def test_seed_invariant_to_input_order(tmp_path, world):
    w2 = write_world(tmp_path / "rev", reverse=True)
    assert at.main(argv(w2)) == 0
    drop = lambda rows: [{k: v for k, v in r.items() if k != "path_no"} for r in rows]
    assert drop(read(world["out"] / "sample.tsv")) == drop(read(w2["out"] / "sample.tsv"))
    a = {r["sample_id"]: r for r in read(world["out"] / "sample.tsv")}
    b = {r["sample_id"]: r for r in read(w2["out"] / "sample.tsv")}
    # path_no her iki koşuda aynı yolu gösterir
    for sid in a:
        if a[sid]["path_no"]:
            assert int(a[sid]["path_no"]) + int(b[sid]["path_no"]) == 16
    for name in ("coverage.tsv", "rates.tsv", "strata.tsv", "CRITERIA.md"):
        assert (world["out"] / name).read_bytes() == (w2["out"] / name).read_bytes()


def test_seed_changes_selection(world, monkeypatch, tmp_path):
    monkeypatch.setattr(at, "SEED", at.SEED + 1)
    assert at.main(argv(world, out=tmp_path / "o2")) == 0
    ids = lambda p: [(r["vuln_id"], r["line"], r["source_line"], r["sink_line"])
                     for r in read(p / "sample.tsv") if r["stratum"] == "sink"]
    assert ids(world["out"]) != ids(tmp_path / "o2")


def test_selection_matches_independent_score(world):
    rows = [r for r in read(world["out"] / "sample.tsv") if r["stratum"] == "source_broad"]
    pool = []
    occ = {}
    for m in sorted(matches(), key=lambda r: (r["vuln_id"], r["node_id"], r["line"], r["col"])):
        if m["role"] != "source" or m["flag"] != "broad":
            continue
        k = [m["vuln_id"], "source", m["node_id"], m["path"], m["line"], m["col"],
             m["pattern"], m["text"]]
        tk = json.dumps(k)
        k2 = k + [occ.get(tk, 0)]
        occ[tk] = occ.get(tk, 0) + 1
        msg = f"{at.SEED}|source_broad|" + json.dumps(k2, ensure_ascii=False, separators=(",", ":"))
        pool.append((sha(msg.encode("utf-8")), k2))
    want = [(str(k[4]), k[5]) for _, k in sorted(pool)[:7]]
    got = [(r["line"], r["text"]) for r in rows]
    assert [w[0] for w in want] == [g[0] for g in got]


def test_two_runs_byte_identical(tmp_path, world):
    out2 = tmp_path / "o2"
    assert at.main(argv(world, out=out2)) == 0
    for name in ("CRITERIA.md", "coverage.tsv", "rates.tsv", "strata.tsv", "sample.tsv"):
        b = (world["out"] / name).read_bytes()
        assert b == (out2 / name).read_bytes()
        assert b"\r" not in b
    assert at.main(argv(world)) == 0  # aynı içerik: --force gerekmez


def test_criteria_lists_labels_seed_strata(world):
    t = (world["out"] / "CRITERIA.md").read_text(encoding="utf-8")
    assert f"SEED = {at.SEED}" in t and "sanitizer_evidence hepsi" in t and "sink 15" in t
    for labs in at.LABELS.values():
        for lab in labs:
            assert f"`{lab}`" in t
    assert "{" not in t


@pytest.mark.parametrize("name", ["CRITERIA.md", "sample.tsv"])
def test_existing_different_needs_force(world, name, capsys):
    p = world["out"] / name
    p.write_bytes(p.read_bytes() + b"x")
    before = (world["out"] / "coverage.tsv").stat().st_mtime_ns
    assert at.main(argv(world)) == 2
    assert "--force" in capsys.readouterr().err
    assert p.read_bytes().endswith(b"x")
    assert (world["out"] / "coverage.tsv").stat().st_mtime_ns == before
    assert at.main(argv(world, "--force")) == 0
    assert not p.read_bytes().endswith(b"x")


def _corrupt(w, case):
    r = w["res"]
    if case == "paths_meta":
        (r / "taint_paths" / "meta.tsv").write_bytes(
            tsv_bytes(("key", "value"), [{"key": "matches_sha256", "value": "0" * 64}]))
    elif case == "san_paths":
        p = r / "taint_paths" / "paths.tsv"
        rows = paths()[:-1]
        p.write_bytes(tsv_bytes(PATH_COLS, rows))
    elif case == "san_matches":
        p = r / "taint_match" / "matches.tsv"
        p.write_bytes(tsv_bytes(MATCH_COLS, matches()[:-1]))
    elif case == "graph_sha":
        p = w["graphs"] / f"{A}.json"
        p.write_bytes(p.read_bytes() + b" ")
    elif case == "cov_node":
        rows = coverage()
        rows[0]["node_id"] = "pkg/a.py::yok"
        (r / "codegraph_audit_v2" / "coverage.tsv").write_bytes(tsv_bytes(COV_COLS, rows))
    elif case == "cov_vuln":
        rows = coverage() + [{**coverage()[0], "vuln_id": "CVE-Z"}]
        (r / "codegraph_audit_v2" / "coverage.tsv").write_bytes(tsv_bytes(COV_COLS, rows))
    elif case == "set_node":
        rows = path_nodes() + [{**path_nodes()[0], "node_id": "pkg/a.py::yok"}]
        (r / "taint_paths" / "nodes.tsv").write_bytes(tsv_bytes(NODE_COLS, rows))
    elif case == "two_status":
        rows = status_summary()
        rows[2]["numerator"] = 1
        (r / "taint_sanitizers" / "summary.tsv").write_bytes(
            tsv_bytes(("scope", "key", "numerator", "denominator"), rows))
    elif case == "evidence_path":
        ev = evidence()
        ev[0]["path_no"] = 99
        (r / "taint_sanitizers" / "evidence.tsv").write_bytes(tsv_bytes(EVID_COLS, ev))
    elif case == "src_sha":
        p = w["src"] / A / "pkg/a.py"
        p.write_bytes(p.read_bytes() + b"# degisti\n")
    elif case == "graph_missing":
        (w["graphs"] / f"{C}.json").unlink()


@pytest.mark.parametrize("case", ["paths_meta", "san_paths", "san_matches", "graph_sha",
                                  "cov_node", "cov_vuln", "set_node", "two_status",
                                  "evidence_path", "src_sha", "graph_missing"])
def test_input_checks_stop(tmp_path, case, capsys):
    w = write_world(tmp_path / "w")
    _corrupt(w, case)
    assert at.main(argv(w)) == 2
    assert "HATA" in capsys.readouterr().err
    assert not w["out"].exists()


def test_no_excerpt_does_not_read_src(tmp_path):
    w = write_world(tmp_path / "w")
    _corrupt(w, "src_sha")
    (w["src"] / "manifest.tsv").unlink()
    assert at.main(argv(w, "--no-excerpt")) == 0
    rows = read(w["out"] / "sample.tsv")
    assert all(r["excerpt"] == r["source_excerpt"] == r["sink_excerpt"] == "" for r in rows)


def fill_labels(w, path, edit=None):
    rows = read(w["out"] / "sample.tsv")
    first = {"path": "makul", "sink": "ilgili", "source": "girdi", "sanitizer": "etkisiz"}
    grp = {s: g for s, _, g in at.STRATA}
    out = [{"sample_id": r["sample_id"], "stratum": r["stratum"],
            "label": first[grp[r["stratum"]]], "evidence": "pkg/a.py:5 okundu"} for r in rows]
    if edit:
        out = edit(out)
    path.write_bytes(tsv_bytes(("sample_id", "stratum", "label", "evidence"), out))
    return path


def test_summarize_labels_ok(world, tmp_path):
    def edit(rows):
        rows[0]["label"] = "belirsiz"
        return rows
    lp = fill_labels(world, tmp_path / "labels.tsv", edit)
    assert at.main(argv(world, "--summarize-labels", str(lp))) == 0
    s = read(world["out"] / "label_summary.tsv")
    got = {(r["stratum"], r["label"]): (int(r["numerator"]), int(r["denominator"])) for r in s}
    assert got[("path_hop0", "belirsiz")] == (1, 3)
    assert got[("path_hop0", "makul")] == (2, 3)
    assert got[("path_hop0", "makul_degil")] == (0, 3)
    assert got[("sanitizer_evidence", "etkisiz")] == (2, 2)
    assert len(s) == sum(len(at.LABELS[g]) for _, _, g in at.STRATA)


@pytest.mark.parametrize("case", ["dup", "missing", "extra", "bad_label", "wrong_group",
                                  "empty_evidence", "stratum"])
def test_summarize_labels_rejects(world, tmp_path, case, capsys):
    def edit(rows):
        if case == "dup":
            rows.append(dict(rows[0]))
        elif case == "missing":
            rows.pop()
        elif case == "extra":
            rows.append({**rows[0], "sample_id": "sink-99"})
        elif case == "bad_label":
            rows[0]["label"] = "dogru"
        elif case == "wrong_group":
            rows[0]["label"] = "ilgili"  # path_hop0 katmanında havuz etiketi
        elif case == "empty_evidence":
            rows[-1]["evidence"] = " "
        elif case == "stratum":
            rows[0]["stratum"] = "sink"
        return rows
    lp = fill_labels(world, tmp_path / "labels.tsv", edit)
    assert at.main(argv(world, "--summarize-labels", str(lp))) == 2
    assert "labels.tsv geçersiz" in capsys.readouterr().err
    assert not (world["out"] / "label_summary.tsv").exists()


def test_does_not_read_forbidden_inputs():
    text = (ROOT / "scripts" / "audit_taint.py").read_text(encoding="utf-8")
    code = text.split('"""', 2)[2]
    head, rest = code.split('CRITERIA = """', 1)
    code = head + rest.split('"""', 1)[1]  # ölçüt metni yasakları sayar, okumaz
    for bad in ("export.jsonl", "aegis.db", "payload_expr", "data/variants", "advisor"):
        assert bad not in code
