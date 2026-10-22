"""Taint katalogu: şema, CWE kapsamı, örnekten bağımsızlık ve eşleme."""
import copy
import csv
import json
import re
from pathlib import Path

import pytest

from aegis.taint_catalog import (
    CatalogError,
    catalog_sha256,
    load_catalog,
    match,
    node_callee,
    validate,
)

ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "data" / "taint" / "catalog.json"
COVERAGE = ROOT / "data" / "payloads" / "payload_coverage.tsv"
CANDIDATES = ROOT / "data" / "payloads" / "exploit_candidates.json"


def _coverage_cwes():
    # yalnız cwe sütunu okunur
    with open(COVERAGE, encoding="utf-8", newline="") as f:
        return {row["cwe"] for row in csv.DictReader(f, delimiter="\t")}


def _repo_names():
    # yalnız repo_url alanı okunur
    def walk(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if k == "repo_url":
                    yield v
                else:
                    yield from walk(v)
        elif isinstance(o, list):
            for x in o:
                yield from walk(x)

    data = json.loads(CANDIDATES.read_text(encoding="utf-8"))
    return {url.rstrip("/").rsplit("/", 1)[1].lower() for url in walk(data)}


def _banned_names():
    """Depo adından türetilen paket adları; genel ad dönüşümleri, örneğe özel liste yok."""
    out = set()
    for name in _repo_names():
        forms = {name}
        forms.add(re.sub(r"^python-", "", name))
        forms.add(re.sub(r"-python$", "", name))
        if name.startswith("py") and len(name) > 4:
            forms.add(name[2:])
        out |= forms | {f.replace("-", "_") for f in forms}
    return out


def _texts(doc):
    """Katalogdaki tüm kalıp metinleri ve gerekçeler."""
    pats, whys = [], []

    def add(items):
        for p in items:
            pats.append(p["pattern"])
            whys.append(p["why"])

    add(doc["common_sources"])
    for entry in doc["cwes"].values():
        add(entry["sinks"])
        add(entry["sanitizers"])
        whys += [entry["name"], entry["why"]]
    whys += list(doc["out_of_taint"].values())
    return pats, whys


@pytest.fixture(scope="module")
def doc():
    return load_catalog(CATALOG)


def test_coverage_has_23_cwes():
    assert len(_coverage_cwes()) == 23


def test_every_cwe_on_exactly_one_side(doc):
    expected = _coverage_cwes()
    in_taint, out = set(doc["cwes"]), set(doc["out_of_taint"])
    assert in_taint & out == set()
    assert in_taint | out == expected
    load_catalog(CATALOG, expected_cwes=expected)


def test_version(doc):
    assert doc["version"] == "1"


def test_no_sample_ids_or_paths():
    raw = CATALOG.read_text(encoding="utf-8")
    assert "CVE-" not in raw.upper()
    assert "GHSA-" not in raw.upper()


def test_patterns_have_no_paths(doc):
    pats, _ = _texts(doc)
    assert [p for p in pats if "/" in p or "\\" in p] == []


def test_banned_names_derived():
    names = _banned_names()
    assert len(_repo_names()) == 23
    # türetme kuralının en az genel dönüşümleri yaptığını gör
    assert {"jwt", "multipart", "flask_cors", "sigstore"} <= names


def test_no_project_package_names(doc):
    names = _banned_names()
    pats, whys = _texts(doc)
    hits = []
    for text in pats + whys:
        low = text.lower()
        for n in names:
            if re.search(rf"(?<![a-z0-9]){re.escape(n)}[0-9]*(?![a-z0-9])", low):
                hits.append((n, text))
    assert hits == []


def test_sha256_is_file_bytes():
    import hashlib
    assert catalog_sha256(CATALOG) == hashlib.sha256(CATALOG.read_bytes()).hexdigest()


# ---- şema hataları ----

def _good():
    return {
        "version": "1",
        "common_sources": [{"pattern": "input", "match": "exact", "form": "call", "why": "girdi"}],
        "cwes": {"CWE-78": {"name": "x", "why": "akis", "sinks": [
            {"pattern": "os.system", "match": "suffix", "form": "call", "why": "kabuk"}],
            "sanitizers": []}},
        "out_of_taint": {"CWE-20": "denetim eksikligi"},
    }


def test_good_minimal_passes():
    validate(_good())


@pytest.mark.parametrize("mutate", [
    lambda d: d.pop("version"),
    lambda d: d.__setitem__("version", "2"),
    lambda d: d.__setitem__("extra", 1),
    lambda d: d["common_sources"][0].__setitem__("note", "x"),
    lambda d: d["common_sources"][0].pop("why"),
    lambda d: d["common_sources"][0].__setitem__("why", "  "),
    lambda d: d["common_sources"][0].__setitem__("why", "a\nb"),
    lambda d: d["common_sources"][0].__setitem__("match", "regex"),
    lambda d: d["common_sources"][0].__setitem__("form", "value"),
    lambda d: d["common_sources"][0].__setitem__("pattern", "?.input"),
    lambda d: d["common_sources"].__setitem__(0, {"pattern": "read", "match": "attr",
                                                  "form": "call", "why": "x"}),
    lambda d: d["common_sources"].__setitem__(0, {"pattern": "input", "match": "suffix",
                                                  "form": "call", "why": "x"}),
    lambda d: d["common_sources"].append(dict(d["common_sources"][0])),
    lambda d: d.__setitem__("common_sources", []),
    lambda d: d["cwes"]["CWE-78"].__setitem__("sinks", []),
    lambda d: d["cwes"]["CWE-78"].__setitem__("why", ""),
    lambda d: d["cwes"]["CWE-78"].pop("sanitizers"),
    lambda d: d["cwes"]["CWE-78"].__setitem__("cwe_id", "78"),
    lambda d: d["out_of_taint"].__setitem__("CWE-20", ""),
    lambda d: d["out_of_taint"].__setitem__("CWE-78", "iki tarafta"),
    lambda d: d["out_of_taint"].__setitem__("cwe-1", "x"),
])
def test_schema_errors(mutate):
    d = _good()
    mutate(d)
    with pytest.raises(CatalogError):
        validate(d)


def test_expected_cwes_missing_and_extra():
    with pytest.raises(CatalogError):
        validate(_good(), expected_cwes={"CWE-78"})
    with pytest.raises(CatalogError):
        validate(_good(), expected_cwes={"CWE-78", "CWE-20", "CWE-22"})
    validate(_good(), expected_cwes={"CWE-78", "CWE-20"})


def test_load_stops_on_schema_error(tmp_path):
    d = _good()
    d["cwes"]["CWE-78"]["sinks"][0]["why"] = ""
    p = tmp_path / "c.json"
    p.write_text(json.dumps(d), encoding="utf-8")
    with pytest.raises(CatalogError):
        load_catalog(p)


def test_load_rejects_duplicate_keys(tmp_path):
    p = tmp_path / "c.json"
    p.write_text('{"version": "1", "version": "1"}', encoding="utf-8")
    with pytest.raises(CatalogError):
        load_catalog(p)


# ---- eşleme ----

def _p(pattern, kind, form="call"):
    return {"pattern": pattern, "match": kind, "form": form, "why": "x"}


@pytest.mark.parametrize("text,pattern,kind,expected", [
    ("open", "open", "exact", True),
    ("x.open", "open", "exact", False),
    ("pickle.loads", "pickle.loads", "exact", True),
    ("pickle.loads", "pickle.loads", "suffix", True),
    ("a.pickle.loads", "pickle.loads", "suffix", True),
    ("xpickle.loads", "pickle.loads", "suffix", False),
    ("sp.run", "subprocess.run", "suffix", False),
    ("run", "subprocess.run", "suffix", False),
    ("self.request.args.get", "request.args.get", "suffix", True),
    ("?.request.args", "request.args", "suffix", True),
    ("f.read", "?.read", "attr", True),
    ("?.read", "?.read", "attr", True),
    ("a.b.read", "?.read", "attr", True),
    ("read", "?.read", "attr", False),
    ("f.readline", "?.read", "attr", False),
    ("<Subscript>", "?.read", "attr", False),
])
def test_match_kinds(text, pattern, kind, expected):
    assert bool(match(text, [_p(pattern, kind)])) is expected


def test_match_order_and_form_filter():
    pats = [_p("?.read", "attr"), _p("sys.stdin.read", "suffix"), _p("sys.stdin", "suffix", "access")]
    assert match("sys.stdin.read", pats) == pats[:2]
    assert match("sys.stdin.read", list(reversed(pats))) == [pats[1], pats[0]]
    assert match("sys.stdin", pats, form="access") == [pats[2]]
    assert match("sys.stdin", pats, form="call") == []


def test_node_callee():
    assert node_callee("pkg/mod.py") is None
    assert node_callee("pkg/mod.py::Env.from_string") == "?.Env.from_string"
    assert node_callee("pkg/mod.py::f.<locals>.g#2") == "?.f.<locals>.g"
    assert match(node_callee("pkg/mod.py::Env.from_string"), [_p("?.from_string", "attr")])


def test_match_deterministic_on_catalog(doc):
    pats = [p for e in doc["cwes"].values() for p in e["sinks"]]
    texts = ["os.system", "pickle.loads", "f.read", "ET.fromstring", "x.format", "Template"]
    first = [[id(p) for p in match(t, pats)] for t in texts]
    again = [[id(p) for p in match(t, copy.copy(pats))] for t in texts]
    assert first == again
    assert all(first)
