"""Graf denetimi: audit_codegraph.py (sentetik graf JSON'ları, summary.tsv, export.jsonl, data/src)."""
import csv
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from aegis import codegraph as G

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("audit_codegraph", ROOT / "scripts" / "audit_codegraph.py")
ac = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ac)
_spec_b = importlib.util.spec_from_file_location("build_codegraph", ROOT / "scripts" / "build_codegraph.py")
bc = importlib.util.module_from_spec(_spec_b)
_spec_b.loader.exec_module(bc)

MARKER = "GIZLI_DUZELTME_ICERIGI_7f3a"
SRC_A = "".join(f"x{i} = {i}  # satir {i}\n" for i in range(1, 41)).encode("utf-8")
SRC_B = b"def g(v):\n    w = v\n    return w\n"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def node(nid, kind, path, start, end, tokens=10, own=5, sig=None):
    qual = nid.split("::", 1)[1] if "::" in nid else ""
    return {"id": nid, "kind": kind, "path": path, "qualname": qual,
            "name": qual.rsplit(".", 1)[-1] if qual else Path(path).stem,
            "parent": None, "start": start, "end": end, "signature": sig,
            "tokens": tokens, "own_tokens": own}


def counts(g):
    def block(kind, rules, reasons, unres):
        by_rule = {r: 0 for r in rules}
        for e in g["ref_edges"]:
            if e["kind"] == kind:
                by_rule[e["rule"]] += 1
        why = {r: 0 for r in reasons}
        for u in unres:
            why[u["reason"]] += 1
        n = sum(by_rule.values())
        return {"total": n + len(unres), "edges": n, "by_rule": by_rule,
                "unresolved": len(unres), "by_reason": why}
    return {"calls": block("calls", G.CALL_RULES, G.CALL_REASONS, g["unresolved_calls"]),
            "imports": block("imports", G.IMPORT_RULES, G.IMPORT_REASONS, g["unresolved_imports"]),
            "external_modules": {}, "defuse": len(g["defuse"]), "module_collisions": 0}


def graph(nodes, ref_edges=(), uc=(), ui=(), du=(), errors=()):
    g = {"parser_version": [3, 12, 3], "nodes": list(nodes), "edges": [],
         "errors": list(errors), "modules": {}, "module_collisions": {},
         "ref_edges": list(ref_edges), "unresolved_calls": list(uc),
         "unresolved_imports": list(ui), "defuse": list(du)}
    g["counts"] = counts(g)
    g["meta"] = {"schema_version": 1}
    return g


def edge(src, dst, line, rule, kind="calls"):
    return {"src": src, "dst": dst, "kind": kind, "line": line, "rule": rule}


def graph_a():
    """CVE-A: calls_a 20 (yeterli), calls_b 3 (yetersiz), calls_c 16, calls_d 0, imports 2,
    attr_unknown 18, name_unknown 4, defuse 12; aynı anahtarlı iki kenar."""
    m, k, km, kn, f = ("pkg/a.py", "pkg/a.py::K", "pkg/a.py::K.m", "pkg/a.py::K.n",
                       "pkg/a.py::f")
    nodes = [node(m, "module", "pkg/a.py", 1, 40, 400, 50),
             node(k, "class", "pkg/a.py", 3, 20, 200, 20, "class K"),
             node(km, "method", "pkg/a.py", 4, 10, 70, 70, "def m(self)"),
             node(kn, "method", "pkg/a.py", 11, 20, 90, 90, "def n(self)"),
             node(f, "function", "pkg/a.py", 22, 40, 150, 150, "def f(a)")]
    re_ = [edge(km, f, 4 + i % 6, "a") for i in range(20)]
    re_ += [edge(kn, f, 12, "b"), edge(kn, f, 12, "b"), edge(kn, km, 13, "b")]
    re_ += [edge(km, kn, 5 + i % 5, "c") for i in range(16)]
    re_ += [edge(m, m, 1, "import_from", "imports"), edge(m, m, 2, "import", "imports")]
    uc = [{"src": f, "line": 23 + i % 10, "reason": "attr_unknown", "callee": f"o.m{i}"}
          for i in range(18)]
    uc += [{"src": kn, "line": 14, "reason": "name_unknown", "callee": f"cb{i}"} for i in range(4)]
    uc += [{"src": f, "line": 30, "reason": "builtin", "callee": "len"}]
    ui = [{"src": m, "line": 1, "reason": "external", "name": "os"}]
    du = [{"node": f, "var": f"v{i}", "def_line": 22 + i, "use_line": 23 + i} for i in range(12)]
    return graph(nodes, re_, uc, ui, du)


def graph_b():
    m, g_ = "mod/b.py", "mod/b.py::g"
    nodes = [node(m, "module", "mod/b.py", 1, 3, 30, 5),
             node(g_, "function", "mod/b.py", 1, 3, 25, 25, "def g(v)")]
    return graph(nodes, [edge(g_, g_, 3, "a")], [],
                 [{"src": m, "line": 1, "reason": "not_node", "name": "z"}],
                 [{"node": g_, "var": "w", "def_line": 2, "use_line": 3}],
                 errors=[{"path": "mod/bad.py", "error_type": "SyntaxError",
                          "message": "x", "lineno": 1}])


def dump(g) -> bytes:
    return (json.dumps(g, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            + "\n").encode("utf-8")


def write_world(base: Path, reverse: bool = False) -> dict:
    graphs, src, out = base / "graphs", base / "src", base / "out"
    graphs.mkdir(parents=True)
    blobs = {"CVE-A": dump(graph_a()), "CVE-B": dump(graph_b())}
    for vid, b in blobs.items():
        (graphs / f"{vid}.json").write_bytes(b)
    files = {("CVE-A", "pkg/a.py"): SRC_A, ("CVE-B", "mod/b.py"): SRC_B}
    mrows, man = [], {}
    for (vid, p), b in files.items():
        fp = src / vid / p
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(b)
        mrows.append(f"{vid}\t{p}\t{sha(b)}\t0")
        man.setdefault(vid, []).append({"path": p, "sha256": sha(b)})
    mrows.append(f"CVE-A\ttests/test_a.py\t{'0' * 64}\t1")  # test dosyası: özete girmez
    if reverse:
        mrows.reverse()
    (src / "manifest.tsv").write_bytes(
        ("vuln_id\tpath\tsha256\tis_test\n" + "\n".join(mrows) + "\n").encode("utf-8"))
    rows = [f"{vid}\t{sha(b)}\t1\t{bc.manifest_digest(man[vid])}"
            for vid, b in sorted(blobs.items())]
    if reverse:
        rows.reverse()
    (graphs / "summary.tsv").write_bytes(
        ("vuln_id\tjson_sha256\tn_files\tmanifest_digest\n" + "\n".join(rows) + "\n")
        .encode("utf-8"))
    export = [
        {"vuln_id": "CVE-A", "python_version": "3.11",
         "files": [{"path": "pkg/a.py", "content": MARKER, "changed_ranges": [[5, 6], [12, 12], [41, 41]]},
                   {"path": "tests/test_a.py", "content": MARKER, "changed_ranges": [[1, 2]]}]},
        {"vuln_id": "CVE-B", "python_version": "3.11",
         "files": [{"path": "mod/b.py", "content": MARKER, "changed_ranges": [[2, 2]]},
                   {"path": "mod/bad.py", "content": MARKER, "changed_ranges": [[1, 1]]}]},
        {"vuln_id": "CVE-Z", "python_version": "3.11",
         "files": [{"path": "z.py", "content": MARKER, "changed_ranges": [[1, 1]]}]},
    ]
    if reverse:
        export.reverse()
    (base / "export.jsonl").write_bytes(
        "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in export).encode("utf-8"))
    return {"graphs": graphs, "src": src, "out": out, "export": base / "export.jsonl"}


def argv(w, *extra, out=None):
    return ["--graphs", str(w["graphs"]), "--src", str(w["src"]), "--export", str(w["export"]),
            "--out", str(out or w["out"]), *extra]


def read(path):
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


@pytest.fixture
def world(tmp_path):
    w = write_world(tmp_path / "w")
    assert ac.main(argv(w)) == 0
    return w


# ---------- kapsama ----------

def test_coverage_innermost_tie_and_uncovered():
    g = graph([node("p.py", "module", "p.py", 1, 30),
               node("p.py::A", "class", "p.py", 2, 20),
               node("p.py::A.z", "method", "p.py", 5, 9),
               node("p.py::A.y", "method", "p.py", 5, 9),
               node("p.py::A.k", "method", "p.py", 10, 20)],
              [edge("p.py::A.k", "p.py::A.y", 11, "c"), edge("p.py::A.k", "p.py::A.y", 12, "c"),
               edge("p.py::A.y", "p.py::A.k", 6, "c")])
    export = {"V": [("p.py", [(6, 7), (9, 10), (31, 31), (1, 30)]),
                    ("q.py", [(1, 1)])]}
    rows = ac.coverage_rows({"V": g}, export)
    got = [(r["path"], r["a"], r["b"], r["status"], r["node_id"], r["file_status"]) for r in rows]
    assert got == [
        ("p.py", 1, 30, "covered", "p.py", "parsed"),
        ("p.py", 6, 7, "covered", "p.py::A.y", "parsed"),   # eşit aralık: küçük id
        ("p.py", 9, 10, "covered", "p.py::A", "parsed"),    # iki metodu aşıyor: sınıf
        ("p.py", 31, 31, "uncovered", "", "parsed"),
        ("q.py", 1, 1, "uncovered", "", "not_in_graph"),
    ]
    y = rows[1]
    assert (y["calls_in"], y["calls_out"], y["node_kind"], y["tokens"]) == (2, 1, "method", 10)


def test_coverage_file_status_parse_error(world):
    rows = read(world["out"] / "coverage.tsv")
    assert tuple(rows[0]) == ac.COVERAGE_COLUMNS
    st = {(r["vuln_id"], r["path"], r["a"]): (r["file_status"], r["status"], r["node_id"])
          for r in rows}
    assert st[("CVE-B", "mod/bad.py", "1")] == ("parse_error", "uncovered", "")
    assert st[("CVE-A", "tests/test_a.py", "1")] == ("not_in_graph", "uncovered", "")
    assert st[("CVE-A", "pkg/a.py", "12")] == ("parsed", "covered", "pkg/a.py::K.n")
    assert st[("CVE-A", "pkg/a.py", "41")] == ("parsed", "uncovered", "")
    assert st[("CVE-B", "mod/b.py", "2")] == ("parsed", "covered", "mod/b.py")  # eşit aralık: küçük id
    assert not any(r["vuln_id"] == "CVE-Z" for r in rows)  # summary.tsv dışı
    assert len(rows) == 6


# ---------- oranlar ----------

def test_rates_numerator_denominator_consistent(world):
    rows = read(world["out"] / "rates.tsv")
    assert tuple(rows[0]) == ac.RATES_COLUMNS
    assert "rate" not in rows[0]
    by = {(r["scope"], r["kind"], r["category"], r["key"]): (int(r["numerator"]), int(r["denominator"]))
          for r in rows}
    for scope in ("CVE-A", "CVE-B", "ALL"):
        for kind, rules, reasons in (("calls", G.CALL_RULES, G.CALL_REASONS),
                                     ("imports", G.IMPORT_RULES, G.IMPORT_REASONS)):
            e_all, den = by[(scope, kind, "edge", "all")]
            u_all, den2 = by[(scope, kind, "unresolved", "all")]
            assert den == den2 == e_all + u_all
            assert sum(by[(scope, kind, "edge", r)][0] for r in rules) == e_all
            assert sum(by[(scope, kind, "unresolved", r)][0] for r in reasons) == u_all
            assert all(by[(scope, kind, "edge", r)][1] == den for r in rules)
            assert by[(scope, kind, "self_edge", "all")][1] == e_all
    for key in by:
        if key[0] == "ALL":
            assert by[key][0] == by[("CVE-A",) + key[1:]][0] + by[("CVE-B",) + key[1:]][0]
    assert by[("CVE-A", "calls", "edge", "a")] == (20, 20 + 3 + 16 + 23)
    assert by[("CVE-A", "calls", "edge", "d")] == (0, 62)
    assert by[("CVE-B", "calls", "self_edge", "all")] == (1, 1)
    assert by[("CVE-A", "imports", "self_edge", "all")] == (2, 2)
    assert [r["scope"] for r in rows][-1] == "ALL"


# ---------- örneklem ----------

def test_strata_sizes_and_short(world):
    st = {r["stratum"]: r for r in read(world["out"] / "strata.tsv")}
    want = {"calls_a": (21, 15, 15, "no"), "calls_b": (3, 15, 3, "yes"),
            "calls_c": (16, 15, 15, "no"), "calls_d": (0, 15, 0, "yes"),
            "imports": (2, 15, 2, "yes"), "unres_attr_unknown": (18, 15, 15, "no"),
            "unres_name_unknown": (4, 10, 4, "yes"), "defuse": (13, 10, 10, "no")}
    assert list(st) == [s for s, _, _ in ac.STRATA]
    for s, (pop, req, took, short) in want.items():
        r = st[s]
        assert (int(r["population"]), int(r["requested"]), int(r["taken"]), r["short"]) == \
            (pop, req, took, short), s
    rows = read(world["out"] / "sample.tsv")
    assert tuple(rows[0]) == ac.SAMPLE_COLUMNS
    c = {}
    for r in rows:
        c[r["stratum"]] = c.get(r["stratum"], 0) + 1
    assert c == {s: v[2] for s, v in want.items() if v[2]}
    assert len({r["sample_id"] for r in rows}) == len(rows) == 64
    assert all(r["label"] == "" and r["evidence"] == "" for r in rows)
    assert sum(n for _, n, _ in ac.STRATA) == 110


def test_duplicate_edges_are_separate_items():
    items = ac.stratum_items({"CVE-A": graph_a()})
    keys = [k for k, _ in items["calls_b"]]
    assert keys[0][:-1] == keys[1][:-1] and (keys[0][-1], keys[1][-1]) == (0, 1)
    assert len({json.dumps(k) for k in keys}) == 3


def test_sample_rows_fields_and_excerpts(world):
    rows = {r["sample_id"]: r for r in read(world["out"] / "sample.tsv")}
    b = [r for r in rows.values() if r["stratum"] == "calls_b"]
    for r in b:
        assert r["kind"] == "calls" and r["rule_or_reason"] == "b"
        ln = int(r["line"])
        assert r["site"] == f"pkg/a.py:{ln}"
        assert r["site_text"] == f"x{ln} = {ln}  # satir {ln}"
        assert r["target_text"] in ("def f(a)", "def m(self)")
        assert r["target"] in ("pkg/a.py:22", "pkg/a.py:4")
    d = [r for r in rows.values() if r["stratum"] == "defuse"]
    for r in d:
        assert r["target"] == f"pkg/a.py:{r['use_line']}" or r["vuln_id"] == "CVE-B"
        assert r["name"] and r["def_line"] and r["use_line"] and r["line"] == ""
    u = [r for r in rows.values() if r["stratum"] == "unres_name_unknown"]
    assert all(r["name"].startswith("cb") and r["target"] == "" and r["dst"] == "" for r in u)
    imp = [r for r in rows.values() if r["stratum"] == "imports"]
    assert {r["target_text"] for r in imp} == {""}  # modül hedefinin imzası yok
    ids = [r for r in rows]
    assert ids == sorted(ids, key=lambda s: ([x for x, _, _ in ac.STRATA].index(s.rsplit("-", 1)[0]),
                                            int(s.rsplit("-", 1)[1])))


def test_excerpt_cleaning():
    assert ac.clean_excerpt("\t a\tb\x0c\u2028c  ") == "a b  c"
    long = "y" * 500
    out = ac.clean_excerpt(long)
    assert len(out) == ac.EXCERPT_MAX and out.endswith("…")
    assert ac.decode_lines(b"\xef\xbb\xbfa\r\nb\rc\x0cd\n") == ["a", "b", "c\x0cd", ""]


def test_seed_invariant_to_read_order(tmp_path, world):
    w2 = write_world(tmp_path / "r", reverse=True)
    assert ac.main(argv(w2)) == 0
    for name in ("sample.tsv", "strata.tsv", "coverage.tsv", "rates.tsv", "CRITERIA.md"):
        assert (w2["out"] / name).read_bytes() == (world["out"] / name).read_bytes(), name


def test_seed_changes_selection(world, monkeypatch):
    items = ac.stratum_items({"CVE-A": graph_a()})
    _, p1 = ac.draw(items)
    monkeypatch.setattr(ac, "SEED", ac.SEED + 1)
    _, p2 = ac.draw(items)
    assert [r for _, r in p1] != [r for _, r in p2]


def test_two_runs_byte_identical(tmp_path, world):
    out2 = tmp_path / "out2"
    assert ac.main(argv(world, out=out2)) == 0
    names = sorted(p.name for p in world["out"].iterdir())
    assert names == ["CRITERIA.md", "coverage.tsv", "rates.tsv", "sample.tsv", "strata.tsv"]
    assert sorted(p.name for p in out2.iterdir()) == names
    for n in names:
        b = (world["out"] / n).read_bytes()
        assert b == (out2 / n).read_bytes(), n
        assert b"\r" not in b
        b.decode("utf-8")
    assert ac.main(argv(world)) == 0  # aynı dizine yeniden: aynı içerik, --force gerekmez


def test_criteria_written_and_lists_labels(world):
    t = (world["out"] / "CRITERIA.md").read_text(encoding="utf-8")
    assert str(ac.SEED) in t and "değiştirilemez" in t
    for labs in ac.LABELS.values():
        for lab in labs:
            assert f"`{lab}`" in t


def test_content_never_in_outputs(tmp_path, world):
    ac.main(argv(world, "--pick-review", "8"))
    for p in world["out"].iterdir():
        assert MARKER not in p.read_text(encoding="utf-8"), p.name


def test_no_excerpt_does_not_read_src(tmp_path):
    w = write_world(tmp_path / "w")
    (w["src"] / "manifest.tsv").unlink()
    assert ac.main(argv(w)) == 2
    assert ac.main(argv(w, "--no-excerpt")) == 0
    rows = read(w["out"] / "sample.tsv")
    assert all(r["site_text"] == "" for r in rows)


# ---------- girdi denetimi ----------

def test_sha_mismatch_stops(tmp_path, capsys):
    w = write_world(tmp_path / "w")
    p = w["graphs"] / "CVE-B.json"
    p.write_bytes(p.read_bytes().replace(b'"w"', b'"q"'))
    assert ac.main(argv(w)) == 2
    assert "sha256 farklı: CVE-B.json" in capsys.readouterr().err
    assert not w["out"].exists()


def test_stale_json_and_missing_export_stop(tmp_path):
    w = write_world(tmp_path / "w")
    (w["graphs"] / "CVE-X.json").write_bytes(b"{}\n")
    assert ac.main(argv(w)) == 2
    (w["graphs"] / "CVE-X.json").unlink()
    lines = w["export"].read_text(encoding="utf-8").splitlines(keepends=True)
    w["export"].write_text("".join(l for l in lines if '"CVE-B"' not in l), encoding="utf-8")
    assert ac.main(argv(w)) == 2
    assert not w["out"].exists()


def test_bad_range_and_src_sha_stop(tmp_path):
    w = write_world(tmp_path / "w")
    t = w["export"].read_text(encoding="utf-8").replace("[[2, 2]]", "[[3, 2]]")
    w["export"].write_text(t, encoding="utf-8")
    assert ac.main(argv(w)) == 2
    w = write_world(tmp_path / "w2")
    (w["src"] / "CVE-A" / "pkg" / "a.py").write_bytes(SRC_A + b"# ek\n")
    assert ac.main(argv(w)) == 2
    assert not w["out"].exists()


def test_inconsistent_counts_stop(tmp_path):
    w = write_world(tmp_path / "w")
    g = graph_b()
    g["counts"]["calls"]["edges"] = 5
    b = dump(g)
    (w["graphs"] / "CVE-B.json").write_bytes(b)
    s = (w["graphs"] / "summary.tsv").read_text(encoding="utf-8")
    old = [l.split("\t")[1] for l in s.splitlines() if l.startswith("CVE-B")][0]
    (w["graphs"] / "summary.tsv").write_text(s.replace(old, sha(b)), encoding="utf-8")
    assert ac.main(argv(w)) == 2


def test_existing_different_sample_needs_force(world, capsys):
    p = world["out"] / "sample.tsv"
    p.write_bytes(p.read_bytes() + b"x\n")
    assert ac.main(argv(world)) == 2
    assert "--force" in capsys.readouterr().err
    assert ac.main(argv(world, "--force")) == 0
    assert not p.read_bytes().endswith(b"x\n")


# ---------- --pick-review ----------

def test_pick_review_one_per_stratum(world):
    assert ac.main(argv(world, "--pick-review", "10")) == 0
    rows = read(world["out"] / "review.tsv")
    first = (world["out"] / "review.tsv").read_bytes()
    strata = {r["stratum"] for r in read(world["out"] / "sample.tsv")}
    assert len(rows) == 10 and len({r["sample_id"] for r in rows}) == 10
    assert {r["stratum"] for r in rows} == strata  # 7 boş olmayan katmanın hepsi
    sample = {r["sample_id"]: r["stratum"] for r in read(world["out"] / "sample.tsv")}
    assert all(sample[r["sample_id"]] == r["stratum"] for r in rows)
    assert ac.main(argv(world, "--pick-review", "10")) == 0
    assert (world["out"] / "review.tsv").read_bytes() == first


def test_pick_review_too_few(world):
    assert ac.main(argv(world, "--pick-review", "6")) == 2  # 7 katman
    assert ac.main(argv(world, "--pick-review", "7")) == 0
    assert ac.main(argv(world, "--pick-review", "1000")) == 2


# ---------- --summarize-labels ----------

def fill_labels(world, path, edit=None):
    rows = read(world["out"] / "sample.tsv")
    group = {s: g for s, _, g in ac.STRATA}
    for i, r in enumerate(rows):
        labs = ac.LABELS[group[r["stratum"]]]
        r["label"] = labs[i % len(labs)]
        r["evidence"] = "pkg/a.py:1 not"
    if edit:
        rows = edit(rows)
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(ac.SAMPLE_COLUMNS), delimiter="\t",
                           lineterminator="\n", quoting=csv.QUOTE_NONE, escapechar="\\")
        w.writeheader()
        w.writerows(rows)
    return rows


def test_summarize_labels_ok(world, tmp_path):
    lp = tmp_path / "labels.tsv"
    rows = fill_labels(world, lp)
    assert ac.main(argv(world, "--summarize-labels", str(lp))) == 0
    out = read(world["out"] / "label_summary.tsv")
    assert tuple(out[0]) == ac.LABEL_SUMMARY_COLUMNS
    for s in {r["stratum"] for r in rows}:
        sub = [o for o in out if o["stratum"] == s]
        n = sum(r["stratum"] == s for r in rows)
        assert all(int(o["denominator"]) == n for o in sub)
        assert sum(int(o["numerator"]) for o in sub) == n
        grp = {x: g for x, _, g in ac.STRATA}[s]
        assert [o["label"] for o in sub] == list(ac.LABELS[grp])
    assert not any(o["stratum"] == "calls_d" for o in out)


@pytest.mark.parametrize("case", ["missing", "extra", "dup", "bad_label", "wrong_group",
                                  "no_evidence", "stratum_mismatch", "empty_label"])
def test_summarize_labels_rejects(world, tmp_path, case):
    def edit(rows):
        if case == "missing":
            return rows[1:]
        if case == "extra":
            return rows + [dict(rows[0], sample_id="calls_a-99")]
        if case == "dup":
            return rows + [dict(rows[0])]
        r = next(x for x in rows if x["stratum"] == "defuse")
        if case == "bad_label":
            r["label"] = "dogru"
        elif case == "wrong_group":
            r["label"] = "belirsiz"  # defuse'da izinli değil
        elif case == "no_evidence":
            r["label"], r["evidence"] = "yanlış", ""
        elif case == "stratum_mismatch":
            r["stratum"] = "calls_a"
        elif case == "empty_label":
            r["label"] = ""
        return rows
    lp = tmp_path / "labels.tsv"
    fill_labels(world, lp, edit)
    assert ac.main(argv(world, "--summarize-labels", str(lp))) == 2
    assert not (world["out"] / "label_summary.tsv").exists()


# ---------- gerçek build_graph çıktısıyla şema uyumu ----------

def test_real_codegraph_schema(tmp_path):
    files = [("pkg/__init__.py", b""),
             ("pkg/a.py", b"from pkg.b import helper\nimport pkg.b\n\ndef loc():\n    return 1\n\n"
                          b"class K:\n    def m(self, cb):\n        x = loc()\n        y = helper(x)\n"
                          b"        z = pkg.b.helper(y)\n        cb()\n        obj = open('f')\n"
                          b"        obj.read()\n        return self.m(cb)\n"),
             ("pkg/b.py", b"def helper(v):\n    w = v + 1\n    return w\n")]
    g = G.build_graph(files, lambda s: len(s.split())).to_dict()
    g["meta"] = {"schema_version": 1}
    base = tmp_path / "w"
    (base / "graphs").mkdir(parents=True)
    b = dump(g)
    (base / "graphs" / "CVE-R.json").write_bytes(b)
    dig = bc.manifest_digest([{"path": p, "sha256": sha(c)} for p, c in files])
    (base / "graphs" / "summary.tsv").write_text(
        f"vuln_id\tjson_sha256\tmanifest_digest\nCVE-R\t{sha(b)}\t{dig}\n", encoding="utf-8")
    (base / "export.jsonl").write_text(json.dumps(
        {"vuln_id": "CVE-R", "files": [{"path": "pkg/a.py", "content": MARKER,
                                        "changed_ranges": [[10, 10]]}]}) + "\n", encoding="utf-8")
    src = base / "src"
    man = ["vuln_id\tpath\tsha256\tis_test"]
    for p, c in files:
        (src / "CVE-R" / p).parent.mkdir(parents=True, exist_ok=True)
        (src / "CVE-R" / p).write_bytes(c)
        man.append(f"CVE-R\t{p}\t{sha(c)}\t0")
    (src / "manifest.tsv").write_text("\n".join(man) + "\n", encoding="utf-8")
    w = {"graphs": base / "graphs", "src": src, "export": base / "export.jsonl", "out": base / "out"}
    assert ac.main(argv(w)) == 0
    st = {r["stratum"]: int(r["population"]) for r in read(w["out"] / "strata.tsv")}
    assert st["calls_a"] >= 1 and st["calls_b"] >= 1 and st["calls_c"] >= 1 and st["calls_d"] >= 1
    assert st["imports"] >= 1 and st["unres_attr_unknown"] >= 1 and st["defuse"] >= 1
    cov = read(w["out"] / "coverage.tsv")
    assert [(r["node_id"], r["status"]) for r in cov] == [("pkg/a.py::K.m", "covered")]
    sample = read(w["out"] / "sample.tsv")
    b_row = next(r for r in sample if r["stratum"] == "calls_b")
    assert b_row["site_text"] == "y = helper(x)" and b_row["target_text"] == "def helper(v)"


# ---------- örneklem yöntemi ve ek girdi denetimleri ----------

def rewrite_graph(w, vid, g):
    b = dump(g)
    (w["graphs"] / f"{vid}.json").write_bytes(b)
    s = (w["graphs"] / "summary.tsv").read_text(encoding="utf-8")
    old = [l.split("\t")[1] for l in s.splitlines() if l.startswith(vid)][0]
    (w["graphs"] / "summary.tsv").write_text(s.replace(old, sha(b)), encoding="utf-8")


def test_selection_matches_independent_score():
    """Seçilenler, bağımsız hesaplanan sha256 puanı en küçük n öğedir."""
    items = ac.stratum_items({"CVE-A": graph_a(), "CVE-B": graph_b()})
    _, picked = ac.draw(items)
    for s, n, _ in ac.STRATA:
        def sc(k):
            m = f"{ac.SEED}|{s}|" + json.dumps(k, ensure_ascii=False, separators=(",", ":"))
            return hashlib.sha256(m.encode("utf-8")).hexdigest()
        want = [rec for _, rec in sorted(items[s], key=lambda t: (sc(t[0]), t[0]))[:n]]
        got = [(sid, rec) for sid, rec in picked if rec["stratum"] == s]
        assert [{k: v for k, v in r.items() if k != "stratum"} for _, r in got] == want, s
        assert [sid for sid, _ in got] == [f"{s}-{i:02d}" for i in range(1, len(want) + 1)]


def test_duplicate_edges_get_distinct_scores():
    items = ac.stratum_items({"CVE-A": graph_a()})
    k0, k1 = items["calls_b"][0][0], items["calls_b"][1][0]
    assert ac.score("calls_b", k0) != ac.score("calls_b", k1)


def test_frozen_selection_regression():
    """Tohum ve yöntem sabit kaldıkça bu sentetik girdide seçim değişmez."""
    _, picked = ac.draw(ac.stratum_items({"CVE-A": graph_a(), "CVE-B": graph_b()}))
    blob = json.dumps(picked, sort_keys=True, ensure_ascii=False).encode("utf-8")
    assert hashlib.sha256(blob).hexdigest() == FROZEN_PICK_SHA256


@pytest.mark.parametrize("case", ["rule", "reason"])
def test_unknown_rule_or_reason_stops(tmp_path, case):
    w = write_world(tmp_path / "w")
    g = graph_b()
    if case == "rule":
        g["ref_edges"][0]["rule"] = "z"
    else:
        g["unresolved_calls"].append({"src": "mod/b.py", "line": 1, "reason": "weird",
                                      "callee": "q"})
    rewrite_graph(w, "CVE-B", g)
    assert ac.main(argv(w)) == 2
    assert not w["out"].exists()


def test_missing_graph_field_stops(tmp_path):
    w = write_world(tmp_path / "w")
    g = graph_b()
    del g["defuse"][0]["use_line"]
    rewrite_graph(w, "CVE-B", g)
    assert ac.main(argv(w)) == 2


def test_existing_different_criteria_needs_force(world):
    p = world["out"] / "CRITERIA.md"
    p.write_bytes(p.read_bytes() + b"ek\n")
    assert ac.main(argv(world)) == 2
    assert ac.main(argv(world, "--force")) == 0
    assert p.read_bytes() == ac.criteria_text().encode("utf-8")


def test_manifest_digest_mismatch_stops(tmp_path, capsys):
    w = write_world(tmp_path / "w")
    s = (w["graphs"] / "summary.tsv").read_text(encoding="utf-8").splitlines()
    s[1] = s[1].rsplit("\t", 1)[0] + "\t" + "f" * 64
    (w["graphs"] / "summary.tsv").write_text("\n".join(s) + "\n", encoding="utf-8")
    assert ac.main(argv(w)) == 2
    assert "manifest_digest farklı" in capsys.readouterr().err
    assert not w["out"].exists()
    assert ac.main(argv(w, "--no-excerpt")) == 0  # alıntısız koşu data/src'ye bakmaz


@pytest.mark.parametrize("bad", [
    "{bozuk\n",
    '{"vuln_id": "CVE-A"}\n',
    '{"vuln_id": "CVE-A", "files": [{"path": "a.py"}]}\n',
    '{"vuln_id": "CVE-A", "files": [{"path": "a.py", "changed_ranges": [5]}]}\n',
])
def test_bad_export_line_stops(tmp_path, bad):
    w = write_world(tmp_path / "w")
    lines = w["export"].read_text(encoding="utf-8").splitlines(keepends=True)
    w["export"].write_text("".join(l for l in lines if '"CVE-A"' not in l) + bad,
                           encoding="utf-8")
    assert ac.main(argv(w)) == 2
    assert not w["out"].exists()


FROZEN_PICK_SHA256 = "cf73504af1f0c7f22348df0e5bf83c1255f194455aa2b89a0dd188e8ba7f4aa5"
