"""Sanitizer kanıtı: aegis/taint_sanitizers.py ve scripts/collect_sanitizers.py (sentetik girdiler)."""
import csv
import hashlib
import importlib.util
from pathlib import Path

import pytest

from aegis import taint_match as TM
from aegis import taint_paths as TP
from aegis import taint_sanitizers as TS

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("collect_sanitizers", ROOT / "scripts" / "collect_sanitizers.py")
cs = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cs)


# ------------------------------------------------------------------ yardımcılar
def nid(fn, module="m.py"):
    return fn if fn == module else f"{module}::{fn}"


def prow(fns, source_line, sink_line, path_no=1, vid="CVE-A", cwe="CWE-78", flag="specific"):
    return TS.PathRow(path_no, vid, cwe, tuple(nid(f) for f in fns), source_line, sink_line, flag)


def san(fn, line, col=0, strength="weak", pattern="p", idx=0, resolved="0", vid="CVE-A", cwe="CWE-78"):
    return TS.SanRecord(vid, cwe, nid(fn), "m.py", line, col, pattern, pattern, idx, strength, resolved)


# ------------------------------------------------------------------ konum kuralı
def test_source_node_excludes_earlier_lines():
    p = prow(["S", "M", "H"], source_line=10, sink_line=50)
    assert TS.position_of(p, san("S", 9)) is None
    assert TS.position_of(p, san("S", 10)) == "source"
    assert TS.position_of(p, san("S", 99)) == "source"


def test_sink_node_excludes_later_lines():
    p = prow(["S", "M", "H"], source_line=10, sink_line=50)
    assert TS.position_of(p, san("H", 51)) is None
    assert TS.position_of(p, san("H", 50)) == "sink"
    assert TS.position_of(p, san("H", 1)) == "sink"


def test_intermediate_any_line():
    p = prow(["S", "M", "H"], source_line=10, sink_line=50)
    for line in (1, 10, 50, 1000):
        assert TS.position_of(p, san("M", line)) == "intermediate"


def test_off_node_not_evidence():
    p = prow(["S", "H"], source_line=10, sink_line=50)
    assert TS.position_of(p, san("X", 20)) is None


def test_zero_hop_interval():
    p = prow(["F"], source_line=10, sink_line=20)
    assert TS.position_of(p, san("F", 9)) is None
    assert TS.position_of(p, san("F", 10)) == "same"
    assert TS.position_of(p, san("F", 15)) == "same"
    assert TS.position_of(p, san("F", 20)) == "same"
    assert TS.position_of(p, san("F", 21)) is None


def test_zero_hop_reversed_interval_empty():
    p = prow(["F"], source_line=20, sink_line=10)
    for line in (5, 10, 15, 20, 25):
        assert TS.position_of(p, san("F", line)) is None


def test_one_hop_source_and_sink_rules():
    p = prow(["S", "H"], source_line=10, sink_line=5)
    assert TS.position_of(p, san("S", 10)) == "source"
    assert TS.position_of(p, san("S", 4)) is None
    assert TS.position_of(p, san("H", 5)) == "sink"
    assert TS.position_of(p, san("H", 6)) is None


def test_repeated_node_union_first_accepting_occurrence():
    # S kaynak (i=0) ve ara düğüm (i=2): ara geçiş her satırı kabul eder
    p = prow(["S", "M", "S", "H"], source_line=10, sink_line=50)
    assert TS.position_of(p, san("S", 3)) == "intermediate"
    assert TS.position_of(p, san("S", 12)) == "source"
    # havuz düğümü kaynakta da geçiyor: iki geçişin birleşimi her satırı kapsar
    q = prow(["H", "M", "H"], source_line=30, sink_line=20)
    assert TS.position_of(q, san("H", 25)) is None
    assert TS.position_of(q, san("H", 35)) == "source"
    assert TS.position_of(q, san("H", 15)) == "sink"


def test_pathrow_from_row_checks_consistency():
    r = {"vuln_id": "V", "cwe": "C", "sink_node": "m.py::H", "source_node": "m.py::S",
         "source_line": "1", "sink_line": "2", "source_flag": "specific", "hops": "1",
         "nodes": "m.py::S > m.py::H", "dirs": "down"}
    assert TS.PathRow.from_row(7, r).nodes == ("m.py::S", "m.py::H")
    with pytest.raises(TS.PathMismatch):
        TS.PathRow.from_row(7, dict(r, hops="2"))
    with pytest.raises(TS.PathMismatch):
        TS.PathRow.from_row(7, dict(r, sink_node="m.py::X"))
    z = TS.PathRow.from_row(1, dict(r, sink_node="m.py::S", nodes="m.py::S", dirs="", hops="0"))
    assert z.hops == 0


# ------------------------------------------------------------------ durumlar
def test_path_status_classification():
    assert TS.path_status(1, 0) == "strong"
    assert TS.path_status(1, 3) == "strong"
    assert TS.path_status(0, 2) == "weak_only"
    assert TS.path_status(0, 0) == "none"


def test_collect_status_counts_and_off_path():
    p1 = prow(["S", "H"], 10, 50, path_no=1)
    p2 = prow(["S", "M", "H"], 10, 50, path_no=2)
    p3 = prow(["T", "H"], 10, 50, path_no=3)
    recs = [san("S", 12, strength="weak"), san("M", 1, strength="strong"),
            san("S", 2, strength="strong"), san("Z", 5, strength="weak")]
    ev, rows, off = TS.collect([p3, p1, p2], recs)
    assert [(r[0], r[5], r[6], r[7]) for r in rows] == [
        ("1", "weak_only", "0", "1"), ("2", "strong", "1", "1"), ("3", "none", "0", "0")]
    assert [(e.path.path_no, e.rec.node_id, e.position) for e in ev] == [
        (1, "m.py::S", "source"), (2, "m.py::M", "intermediate"), (2, "m.py::S", "source")]
    assert sorted((r.node_id, r.line) for r in off) == [("m.py::S", 2), ("m.py::Z", 5)]


def test_sample_status():
    assert TS.sample_status("searched", 3) == "with_path"
    assert TS.sample_status("searched", 0) == "no_path"
    for s in ("out_of_taint", "no_sink", "no_source"):
        assert TS.sample_status(s, 0) == s
    with pytest.raises(TS.PathMismatch):
        TS.sample_status("no_sink", 1)


def test_sanrecord_rejects_bad_flag():
    r = {"vuln_id": "V", "cwe": "C", "role": "sanitizer", "node_id": "m.py::F", "path": "m.py",
         "line": "1", "col": "0", "text": "t", "pattern": "p", "pattern_index": "0",
         "flag": "specific", "resolved": "0"}
    with pytest.raises(TS.PathMismatch):
        TS.SanRecord.from_row(r)
    assert TS.SanRecord.from_row(dict(r, flag="strong", resolved="1")).resolved == "1"


# ------------------------------------------------------------------ betik (sentetik dünya)
def mrec(vid, cwe, role, fn, line, col=0, pattern="p", idx=0, flag=None, resolved="0"):
    if flag is None:
        flag = {"source": "specific", "sink": "", "sanitizer": "weak"}[role]
    return {"vuln_id": vid, "cwe": cwe, "role": role, "node_id": nid(fn), "path": "m.py",
            "line": line, "col": col, "form": "call", "text": pattern, "text_kind": "raw",
            "resolved": resolved, "pattern": pattern, "match": "exact", "flag": flag,
            "pattern_index": idx}


def path_line(vid, cwe, fns, source_line, sink_line, flag="specific"):
    nodes = [nid(f) for f in fns]
    return {"vuln_id": vid, "cwe": cwe, "sink_node": nodes[-1], "sink_line": sink_line,
            "sink_col": 0, "sink_pattern": "k", "source_node": nodes[0],
            "source_line": source_line, "source_col": 0, "source_pattern": "s",
            "source_flag": flag, "source_resolved": "0", "sink_resolved": "0",
            "hops": len(nodes) - 1, "nodes": TP.NODE_SEP.join(nodes),
            "dirs": ",".join(["down"] * (len(nodes) - 1)),
            "defuse_link": "-" if len(nodes) > 1 else "0"}


# CVE-A: searched, iki yol; CVE-B: searched, yol yok; CVE-C: no_sink; CVE-D: out_of_taint
STATUSES = {"CVE-A": ("searched", "CWE-78"), "CVE-B": ("searched", "CWE-79"),
            "CVE-C": ("no_sink", "CWE-22"), "CVE-D": ("out_of_taint", "CWE-20")}
RECORDS = [
    mrec("CVE-A", "CWE-78", "source", "S", 10),
    mrec("CVE-A", "CWE-78", "sink", "H", 50),
    mrec("CVE-A", "CWE-78", "sink", "F", 30),
    mrec("CVE-A", "CWE-78", "sanitizer", "S", 5, pattern="shlex.quote", flag="strong"),  # kaynaktan önce
    mrec("CVE-A", "CWE-78", "sanitizer", "M", 99, pattern="len", flag="weak"),
    mrec("CVE-A", "CWE-78", "sanitizer", "F", 25, pattern="?.escape", flag="strong", resolved="1"),
    mrec("CVE-A", "CWE-78", "sanitizer", "H", 60, pattern="len", flag="weak"),  # havuzdan sonra
    mrec("CVE-B", "CWE-79", "source", "S", 1),
    mrec("CVE-B", "CWE-79", "sink", "H", 2),
    mrec("CVE-B", "CWE-79", "sanitizer", "S", 1, pattern="len"),
    mrec("CVE-C", "CWE-22", "source", "S", 1),
    mrec("CVE-C", "CWE-22", "sanitizer", "S", 3, pattern="os.path.abspath", flag="strong"),
    mrec("CVE-D", "CWE-20", "source", "S", 1),
]
PATHS = [
    path_line("CVE-A", "CWE-78", ["S", "M", "H"], 10, 50),
    path_line("CVE-A", "CWE-78", ["F"], 20, 30, flag="broad"),
]


def _tsv(path, cols, rows):
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols, delimiter="\t", lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def _paths_summary(statuses):
    rows = []
    for vid, (st, cwe) in sorted(statuses.items()):
        rows.append({"scope": vid, "key": f"cwe={cwe}", "numerator": 1, "denominator": 1})
        for s in TP.STATUSES:
            rows.append({"scope": vid, "key": f"status={s}", "numerator": int(s == st), "denominator": 1})
    rows.append({"scope": "ALL", "key": "status=searched", "numerator": 1, "denominator": 4})
    return rows


def write_world(tmp_path, records=RECORDS, paths=PATHS, statuses=STATUSES, matches_sha=None):
    m, p, out = tmp_path / "match", tmp_path / "paths", tmp_path / "out"
    m.mkdir()
    p.mkdir()
    _tsv(m / "matches.tsv", TM.RECORD_COLUMNS, records)
    _tsv(p / "paths.tsv", TP.PATH_COLUMNS, paths)
    _tsv(p / "summary.tsv", ["scope", "key", "numerator", "denominator"], _paths_summary(statuses))
    sha = matches_sha or hashlib.sha256((m / "matches.tsv").read_bytes()).hexdigest()
    _tsv(p / "meta.tsv", ["key", "value"], [{"key": "matches_sha256", "value": sha}])
    return {"matches": m, "paths": p, "out": out}


def run(w, out=None):
    return cs.main(["--matches", str(w["matches"]), "--paths", str(w["paths"]),
                    "--out", str(out or w["out"])])


def read_tsv(path):
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


@pytest.fixture
def world(tmp_path):
    w = write_world(tmp_path)
    assert run(w) == 0
    w["evidence"] = read_tsv(w["out"] / "evidence.tsv")
    w["status"] = read_tsv(w["out"] / "path_status.tsv")
    w["summary"] = {(r["scope"], r["key"]): (int(r["numerator"]), int(r["denominator"]))
                    for r in read_tsv(w["out"] / "summary.tsv")}
    return w


def test_world_evidence(world):
    got = [(e["path_no"], e["node_id"], e["position"], e["line"], e["strength"], e["resolved"])
           for e in world["evidence"]]
    assert got == [("1", "m.py::M", "intermediate", "99", "weak", "0"),
                   ("2", "m.py::F", "same", "25", "strong", "1")]
    assert list(world["evidence"][0]) == list(TS.EVIDENCE_COLUMNS)


def test_world_path_status(world):
    got = [(r["path_no"], r["status"], r["n_strong"], r["n_weak"], r["source_flag"])
           for r in world["status"]]
    assert got == [("1", "weak_only", "0", "1", "specific"), ("2", "strong", "1", "0", "broad")]


def test_world_summary(world):
    s = world["summary"]
    assert s[("CVE-A", "status=with_path")] == (1, 1)
    assert s[("CVE-B", "status=no_path")] == (1, 1)
    assert s[("CVE-C", "status=no_sink")] == (1, 1)
    assert s[("CVE-D", "status=out_of_taint")] == (1, 1)
    assert ("CVE-D", "sanitizers;off_path") not in s
    assert ("CVE-C", "paths;sources=all;status=none") not in s
    assert s[("CVE-A", "paths;sources=all;status=strong")] == (1, 2)
    assert s[("CVE-A", "paths;sources=specific;status=weak_only")] == (1, 1)
    assert s[("CVE-A", "paths;sources=specific;status=strong")] == (0, 1)
    assert s[("CVE-A", "evidence;rows")] == (2, 2)
    # off_path: CVE-A'da S@5 ve H@60, CVE-B'de S@1 (yol yok), CVE-C'de S@3
    assert s[("CVE-A", "sanitizers;off_path")] == (2, 4)
    assert s[("CVE-B", "sanitizers;off_path")] == (1, 1)
    assert s[("CVE-C", "sanitizers;off_path;strength=strong")] == (1, 1)
    assert s[("ALL", "sanitizers;off_path")] == (4, 6)
    assert s[("ALL", "status=with_path")] == (1, 4)
    assert s[("ALL", "paths;sources=all;status=none")] == (0, 2)


def test_two_runs_byte_identical(world, tmp_path):
    out2 = tmp_path / "out2"
    assert run(world, out=out2) == 0
    for name in ("evidence.tsv", "path_status.tsv", "summary.tsv", "meta.tsv"):
        a, b = (world["out"] / name).read_bytes(), (out2 / name).read_bytes()
        assert a == b and b"\r" not in a and a.endswith(b"\n")
    meta = {r["key"]: r["value"] for r in read_tsv(world["out"] / "meta.tsv")}
    assert meta["paths_sha256"] == hashlib.sha256((world["paths"] / "paths.tsv").read_bytes()).hexdigest()
    assert meta["matches_sha256"] == meta["paths_matches_sha256"]
    assert meta["n_off_path"] == "4" and meta["n_evidence"] == "2"


# ------------------------------------------------------------------ denetimler
def _no_output(w):
    return not any((w["out"] / n).exists()
                   for n in ("evidence.tsv", "path_status.tsv", "summary.tsv", "meta.tsv"))


def test_stops_on_matches_sha_mismatch(tmp_path, capsys):
    w = write_world(tmp_path, matches_sha="d" * 64)
    assert run(w) == 2 and _no_output(w)
    assert "matches sha256" in capsys.readouterr().err


def test_stops_on_path_in_non_searched_sample(tmp_path):
    w = write_world(tmp_path, paths=PATHS + [path_line("CVE-C", "CWE-22", ["S"], 1, 2)])
    assert run(w) == 2 and _no_output(w)


def test_stops_on_inconsistent_path_row(tmp_path):
    bad = dict(PATHS[0], hops=1)
    w = write_world(tmp_path, paths=[bad, PATHS[1]])
    assert run(w) == 2 and _no_output(w)


def test_stops_on_sanitizer_in_out_of_taint(tmp_path):
    recs = RECORDS + [mrec("CVE-D", "CWE-20", "sanitizer", "S", 2)]
    w = write_world(tmp_path, records=recs)
    assert run(w) == 2 and _no_output(w)


def test_stops_on_cwe_mismatch(tmp_path):
    recs = RECORDS + [mrec("CVE-A", "CWE-79", "sanitizer", "S", 20)]
    w = write_world(tmp_path, records=recs)
    assert run(w) == 2 and _no_output(w)
