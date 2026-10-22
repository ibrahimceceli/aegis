"""Taint eşleştirmesi: aegis/taint_match.py ve scripts/match_taint.py (sentetik dünya)."""
import ast
import csv
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from aegis import codegraph as G
from aegis import taint_match as TM

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("match_taint", ROOT / "scripts" / "match_taint.py")
mt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mt)
BC = mt.BC


def P(pattern, match, form, **extra):
    return {"pattern": pattern, "match": match, "form": form, "why": "test", **extra}


CATALOG = {
    "version": "1",
    "common_sources": [
        P("request.args", "suffix", "access", specificity="specific"),
        P("sys.argv", "suffix", "access", specificity="specific"),
        P("input", "exact", "call", specificity="specific"),
        P("?.read", "attr", "call", specificity="broad"),
    ],
    "cwes": {
        "CWE-78": {
            "name": "OS Command Injection", "why": "test",
            "sinks": [
                P("subprocess.run", "suffix", "call"),
                P("os.system", "suffix", "call"),
                P("?.execute", "attr", "call"),
                P("xml.etree.ElementTree.fromstring", "suffix", "call"),
            ],
            "sanitizers": [P("shlex.quote", "suffix", "call", strength="strong")],
        },
    },
    "out_of_taint": {"CWE-20": "test"},
}

APP = b'''import subprocess as sp
import os
import xml.etree.ElementTree as ET
from subprocess import run
from shlex import quote
from flask import request
from . import util
from .util import execute


class H:
    def go(self):
        x = request.args.get("q")
        y = request.args
        sp.run(quote(x))
        run(y)
        os.system(x)
        ET.fromstring(x)
        execute(x)
        self.conn.execute(x)
        util.helper(x)
        return sys.argv
'''
CLI = b'''from sys import argv
from .util import run


def main():
    a = argv
    run(a)
    return open(a[1]).read()
'''

# (vuln_id, path, içerik, is_test); içerik None ise dosya diske yazılmaz.
SAMPLES = [
    ("CVE-A", "pkg/__init__.py", b"from .util import helper\n", 0),
    ("CVE-A", "pkg/util.py", b"def execute(cmd):\n    return cmd\n\n\ndef helper(v):\n    return v\n", 0),
    ("CVE-A", "pkg/app.py", APP, 0),
    ("CVE-A", "pkg/cli.py", CLI, 0),
    ("CVE-B", "m.py", b"import os\n\n\ndef f():\n    data = input()\n    os.system(data)\n", 0),
    ("CVE-B", "bad.py", b"def broken(:\n    pass\n", 0),
    # Test dosyası: diskte yok, sha256 uydurma; okunursa koşu durur.
    ("CVE-B", "tests/test_m.py", None, 1),
]
CWE = {"CVE-A": "CWE-78", "CVE-B": "CWE-20"}


def write_world(tmp_path: Path) -> dict:
    src, graphs, out = tmp_path / "src", tmp_path / "graphs", tmp_path / "out"
    src.mkdir()
    graphs.mkdir()
    rows = []
    for vid, path, body, is_test in SAMPLES:
        if body is not None:
            fp = src / vid / path
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(body)
        sha = hashlib.sha256(body).hexdigest() if body is not None else "0" * 64
        rows.append({"vuln_id": vid, "path": path, "sha256": sha, "n_lines": "1",
                     "is_test": str(is_test), "is_vendor": "0"})
    cols = ["vuln_id", "path", "sha256", "n_lines", "is_test", "is_vendor"]
    with open(src / "manifest.tsv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, delimiter="\t", lineterminator="\n")
        w.writeheader()
        w.writerows(rows)

    by_vid = BC.read_manifest(src)
    srows = []
    for vid, mrows in by_vid.items():
        files = [(r["path"], (src / vid / r["path"]).read_bytes()) for r in mrows]
        g = G.build_graph(files, len)
        meta = {"schema_version": 1,
                "codegraph_sha256": hashlib.sha256(Path(G.__file__).read_bytes()).hexdigest(),
                "parser_version": ".".join(map(str, G.PARSER_VERSION)),
                "tokenizer_sha256": "t" * 64, "manifest_digest": BC.manifest_digest(mrows)}
        blob = BC.graph_json(g, meta)
        (graphs / f"{vid}.json").write_bytes(blob)
        srows.append(BC.summary_row(vid, len(mrows), g, blob, meta))
    (graphs / "summary.tsv").write_bytes(BC.summary_tsv(srows))

    cov = tmp_path / "coverage.tsv"
    cov.write_text("cve_id\tcwe\textra\n" + "".join(f"{v}\t{c}\tx\n" for v, c in CWE.items()),
                   encoding="utf-8", newline="\n")
    cat = tmp_path / "catalog.json"
    cat.write_text(json.dumps(CATALOG, indent=1), encoding="utf-8", newline="\n")
    return {"src": src, "graphs": graphs, "out": out, "coverage": cov, "catalog": cat,
            "cat_sha": hashlib.sha256(cat.read_bytes()).hexdigest()}


def run(w: dict, out: Path | None = None, cat_sha: str | None = None) -> int:
    return mt.main(["--src", str(w["src"]), "--graphs", str(w["graphs"]),
                    "--coverage", str(w["coverage"]), "--catalog", str(w["catalog"]),
                    "--out", str(out or w["out"])],
                   expected_catalog_sha=cat_sha or w["cat_sha"])


def read_tsv(path: Path) -> list[dict]:
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))


@pytest.fixture
def world(tmp_path):
    w = write_world(tmp_path)
    assert run(w) == 0
    w["matches"] = read_tsv(w["out"] / "matches.tsv")
    w["summary"] = read_tsv(w["out"] / "summary.tsv")
    return w


def recs(w, **kw):
    return [r for r in w["matches"] if all(r[k] == v for k, v in kw.items())]


def one(w, **kw):
    got = recs(w, **kw)
    assert len(got) == 1, (kw, got)
    return got[0]


# ------------------------------------------------------------------ birimler
def test_alias_table_rules():
    tree = ast.parse(
        "import subprocess as sp\nimport os\nimport xml.etree.ElementTree as ET\n"
        "from subprocess import run\nfrom . import util\nfrom .x import helper\n"
        "from a import *\nimport os.path\n"
        "def f():\n    from json import loads\n"
        "from p import dup\nfrom q import dup\n")
    t = TM.alias_table(tree)
    assert t == {"ET": "xml.etree.ElementTree", "loads": "json.loads", "run": "subprocess.run",
                 "sp": "subprocess"}
    assert TM.canonical("sp.run", t) == "subprocess.run"
    assert TM.canonical("run", t) == "subprocess.run"
    assert TM.canonical("ET.fromstring", t) == "xml.etree.ElementTree.fromstring"
    assert TM.canonical("os.system", t) is None  # import os: değişmez
    assert TM.canonical("util.helper", t) is None  # göreli
    assert TM.canonical("dup", t) is None  # belirsiz
    assert TM.canonical("?.run", t) is None


def test_access_exprs_outermost_and_call_base():
    tree = ast.parse("x = request.args.get('q')\ny = self.request.args\n"
                     "a.b = 1\nf(z).w\nos.system(c)\ng(h)\n")
    got = [(e.lineno, G._callee_text(e)) for e in TM.access_exprs(tree)]
    assert got == [(1, "request.args"), (2, "self.request.args"), (3, "a"),
                   (4, "?.w"), (4, "z"), (5, "os"), (5, "c"), (6, "h")]


# ------------------------------------------------------------------ eşleşme türleri
def test_match_kinds_exact_suffix_attr(world):
    r = one(world, vuln_id="CVE-B", role="source", pattern="input")
    assert (r["match"], r["text"], r["form"], r["resolved"]) == ("exact", "input", "call", "0")
    r = one(world, role="source", pattern="request.args", line="14")
    assert (r["match"], r["text"], r["form"]) == ("suffix", "request.args", "access")
    r = one(world, role="source", pattern="?.read")
    assert (r["match"], r["text"], r["path"], r["flag"]) == ("attr", "?.read", "pkg/cli.py", "broad")


def test_resolved_and_unresolved_calls(world):
    res = one(world, role="sink", pattern="?.execute", resolved="1")
    assert (res["text"], res["text_kind"], res["line"]) == ("?.execute", "node", "19")
    assert res["node_id"] == "pkg/app.py::H.go"
    un = one(world, role="sink", pattern="?.execute", resolved="0")
    assert (un["text"], un["text_kind"], un["line"]) == ("self.conn.execute", "raw", "20")
    assert all(r["resolved"] in ("0", "1") for r in recs(world, form="call"))
    assert all(r["resolved"] == "-" for r in recs(world, form="access"))


def test_access_includes_call_base(world):
    # request.args.get(...) -> access request.args (satır 13) ve y = request.args (satır 14)
    lines = sorted(r["line"] for r in recs(world, pattern="request.args"))
    assert lines == ["13", "14"]
    r = one(world, pattern="request.args", line="13")
    assert (r["col"], r["text_kind"], r["node_id"]) == ("12", "raw", "pkg/app.py::H.go")
    assert one(world, pattern="sys.argv", path="pkg/app.py")["text"] == "sys.argv"


def test_alias_canonical_records(world):
    r = one(world, pattern="subprocess.run", line="15")
    assert (r["text"], r["text_kind"]) == ("subprocess.run", "canonical")
    r = one(world, pattern="subprocess.run", line="16")
    assert (r["text"], r["text_kind"]) == ("subprocess.run", "canonical")
    r = one(world, pattern="xml.etree.ElementTree.fromstring")
    assert (r["text"], r["text_kind"]) == ("xml.etree.ElementTree.fromstring", "canonical")
    r = one(world, pattern="shlex.quote")
    assert (r["role"], r["flag"], r["text"]) == ("sanitizer", "strong", "shlex.quote")
    r = one(world, pattern="sys.argv", path="pkg/cli.py", line="6")
    assert (r["text"], r["text_kind"]) == ("sys.argv", "canonical")
    # raw ve canonical aynı kalıba eşleşir: tek kayıt, raw (request -> flask.request)
    assert {r["text_kind"] for r in recs(world, pattern="request.args")} == {"raw"}
    # os.system: import os değişmez; tek raw kayıt
    r = one(world, vuln_id="CVE-A", pattern="os.system")
    assert (r["text"], r["text_kind"]) == ("os.system", "raw")


def test_relative_import_not_canonical(world):
    # cli.py: from .util import run; run(a) subprocess.run'a eşleşmez
    assert recs(world, path="pkg/cli.py", role="sink") == []
    assert not any(r["text"].startswith(("util.", "pkg.")) for r in world["matches"])


def test_out_of_taint_has_no_sink_or_sanitizer(world):
    b = recs(world, vuln_id="CVE-B")
    assert b and {r["role"] for r in b} == {"source"}
    keys = {r["key"] for r in world["summary"] if r["scope"] == "CVE-B"}
    assert "taint_scope=out_of_taint" in keys
    assert not any("role=sink" in k or "role=sanitizer" in k for k in keys)
    a = {r["key"] for r in world["summary"] if r["scope"] == "CVE-A"}
    assert "taint_scope=in_taint" in a and "sites;role=sink;form=call" in a


def test_every_record_line_in_node_span(world):
    spans = {}
    for vid in CWE:
        g = json.loads((world["graphs"] / f"{vid}.json").read_text(encoding="utf-8"))
        spans.update({n["id"]: (n["start"], n["end"], n["path"]) for n in g["nodes"]})
    assert world["matches"]
    for r in world["matches"]:
        s, e, p = spans[r["node_id"]]
        assert p == r["path"] and s <= int(r["line"]) <= e, r


def test_summary_counts_and_denominators(world):
    s = {(r["scope"], r["key"]): (int(r["numerator"]), int(r["denominator"]))
         for r in world["summary"]}
    assert s[("CVE-B", "scanned;files")] == (1, 2)  # bad.py ayrışmaz; test dosyası yok
    n_call = s[("CVE-B", "scanned;form=call;resolved=0")][1]
    assert n_call == 2 and s[("CVE-B", "scanned;form=call;resolved=1")] == (0, 2)
    assert s[("ALL", "taint_scope=in_taint")] == (1, 2)
    assert s[("ALL", "taint_scope=out_of_taint")] == (1, 2)
    k = "records;role=sink;form=call;flag=;text_kind=node;resolved=1"
    assert s[("CVE-A", k)][0] == 1 and s[("ALL", k)] == s[("CVE-A", k)]
    assert s[("CVE-A", "sites;role=sink;form=call")][0] == len(recs(world, vuln_id="CVE-A", role="sink"))
    assert [r["scope"] for r in world["summary"]][-1] == "ALL"
    meta = dict(r.values() for r in read_tsv(world["out"] / "meta.tsv"))
    assert meta["catalog_sha256"] == world["cat_sha"] and meta["n_records"] == str(len(world["matches"]))


def test_two_runs_byte_identical(world, tmp_path):
    out2 = tmp_path / "out2"
    assert run(world, out=out2) == 0
    for name in ("matches.tsv", "summary.tsv", "meta.tsv"):
        a, b = (world["out"] / name).read_bytes(), (out2 / name).read_bytes()
        assert a == b and b"\r" not in a and a.endswith(b"\n")
    rows = world["matches"]
    keys = [(r["vuln_id"], r["path"], int(r["line"]), int(r["col"]),
             TM.ROLES.index(r["role"]), int(r["pattern_index"])) for r in rows]
    assert keys == sorted(keys)
    assert list(rows[0]) == list(TM.RECORD_COLUMNS)


# ------------------------------------------------------------------ denetimler
def _no_output(w):
    return not (w["out"] / "matches.tsv").exists() and not (w["out"] / "summary.tsv").exists()


def test_stops_on_catalog_sha_mismatch(tmp_path):
    w = write_world(tmp_path)
    assert run(w, cat_sha="0" * 64) == 2 and _no_output(w)


def test_stops_on_catalog_content_change(tmp_path):
    w = write_world(tmp_path)
    w["catalog"].write_text(w["catalog"].read_text(encoding="utf-8") + " ", encoding="utf-8")
    assert run(w) == 2 and _no_output(w)


def test_stops_on_graph_sha_mismatch(tmp_path):
    w = write_world(tmp_path)
    gp = w["graphs"] / "CVE-A.json"
    gp.write_bytes(gp.read_bytes().replace(b'"line":19', b'"line":18', 1))
    assert run(w) == 2 and _no_output(w)


def test_stops_on_source_sha_mismatch(tmp_path):
    w = write_world(tmp_path)
    (w["src"] / "CVE-A" / "pkg" / "app.py").write_bytes(APP + b"# x\n")
    assert run(w) == 2 and _no_output(w)


MM_FILES = [("m.py", b"def k():\n    return 1\n\n\ndef f():\n    return g(1) + k()\n")]


def _mm_graph():
    g = G.build_graph(MM_FILES, len).to_dict()
    assert len(g["unresolved_calls"]) == 1
    assert [e["dst"] for e in g["ref_edges"] if e["kind"] == "calls"] == ["m.py::k"]
    return g


def _calls_edge(g):
    return next(e for e in g["ref_edges"] if e["kind"] == "calls")


def test_mismatch_baseline_ok():
    sites, counts = TM.sample_sites(_mm_graph(), MM_FILES)
    assert counts["call"] == 2 and counts["call_resolved"] == 1


def test_mismatch_call_count():
    g = _mm_graph()
    g["unresolved_calls"] = []
    with pytest.raises(TM.GraphMismatch, match="2 çağrı, graf 0 çözümsüz"):
        TM.sample_sites(g, MM_FILES)


def test_mismatch_callee_not_in_source():
    g = _mm_graph()
    g["unresolved_calls"][0]["callee"] = "h"
    with pytest.raises(TM.GraphMismatch, match="'h' kaynakta yok"):
        TM.sample_sites(g, MM_FILES)


def test_mismatch_module_target_call():
    g = _mm_graph()
    _calls_edge(g)["dst"] = "m.py"
    with pytest.raises(TM.GraphMismatch, match="çağrı hedefi modül"):
        TM.sample_sites(g, MM_FILES)


def test_mismatch_graph_file_not_given():
    with pytest.raises(TM.GraphMismatch, match="verilmeyen dosya"):
        TM.sample_sites(_mm_graph(), [])


def test_mismatch_graph_file_does_not_parse():
    with pytest.raises(TM.GraphMismatch, match="ayrışmıyor"):
        TM.sample_sites(_mm_graph(), [("m.py", b"def broken(:\n")])


def test_mismatch_line_outside_node_span():
    g = _mm_graph()
    for n in g["nodes"]:
        if n["id"] == "m.py::f":
            n["end"] = n["start"]  # satır 6'daki çağrılar f'in aralığı dışında kalır
    with pytest.raises(TM.GraphMismatch, match="düğüm aralığı dışında"):
        TM.sample_sites(g, MM_FILES)


@pytest.mark.parametrize("where,key", [("unres", "src"), ("edge", "src"), ("edge", "dst")])
def test_mismatch_unknown_node_id(where, key):
    g = _mm_graph()
    rec = g["unresolved_calls"][0] if where == "unres" else _calls_edge(g)
    rec[key] = "m.py::yok"
    with pytest.raises(TM.GraphMismatch, match=f"{key}'i düğüm değil"):
        TM.sample_sites(g, MM_FILES)


def test_mismatch_missing_graph_field():
    g = _mm_graph()
    del g["ref_edges"]
    with pytest.raises(TM.GraphMismatch, match="alan yok"):
        TM.sample_sites(g, MM_FILES)


def test_script_reports_sample_on_mismatch(tmp_path, capsys):
    w = write_world(tmp_path)
    gp = w["graphs"] / "CVE-A.json"
    d = json.loads(gp.read_bytes())
    d["unresolved_calls"][0]["src"] = "pkg/app.py::yok"
    blob = json.dumps(d, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
    gp.write_bytes(blob)
    s = (w["graphs"] / "summary.tsv").read_text(encoding="utf-8")
    old = next(r["json_sha256"] for r in read_tsv(w["graphs"] / "summary.tsv") if r["vuln_id"] == "CVE-A")
    (w["graphs"] / "summary.tsv").write_text(
        s.replace(old, hashlib.sha256(blob).hexdigest()), encoding="utf-8", newline="\n")
    assert run(w) == 2 and _no_output(w)
    assert "CVE-A: unresolved_calls kaydının src'i düğüm değil" in capsys.readouterr().err


def test_innermost_node_for_access_and_decorator():
    files = [("m.py", b"@deco.x\ndef f(a=sys.argv):\n    return a\n\nclass C:\n    v = sys.argv\n")]
    g = G.build_graph(files, len).to_dict()
    sites, counts = TM.sample_sites(g, files)
    acc = {(s.line, s.texts[0][0]): s.node_id for s in sites if s.form == "access"}
    assert acc[(1, "deco.x")] == "m.py::f"
    assert acc[(2, "sys.argv")] == "m.py::f"
    assert acc[(6, "sys.argv")] == "m.py::C"
    assert counts["call"] == 0 and counts["access"] == len(acc) == 4


def test_all_denominators_sum_over_applicable_samples(world):
    s = {(r["scope"], r["key"]): (int(r["numerator"]), int(r["denominator"]))
         for r in world["summary"]}
    n_call = {v: s[(v, "scanned;form=call;resolved=0")][1] for v in CWE}
    zero = "records;role=source;form=call;flag=broad;text_kind=canonical;resolved=0"
    assert s[("CVE-B", zero)] == (0, n_call["CVE-B"])  # sıfır birleşim de yazılır
    assert s[("ALL", zero)][1] == sum(n_call.values())
    sink = "records;role=sink;form=call;flag=;text_kind=raw;resolved=0"
    assert s[("ALL", sink)][1] == n_call["CVE-A"]  # yalnız in_taint örnek
