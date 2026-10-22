"""Graf kurulumu ve saklanması: build_codegraph.py (sentetik manifest, sahte sayaç ve tokenizer)."""
import csv
import hashlib
import importlib.util
import json
import urllib.request
from pathlib import Path

import pytest

from aegis import codegraph as G

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("build_codegraph", ROOT / "scripts" / "build_codegraph.py")
bc = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bc)

TOK_BYTES = b'{"sahte": "tokenizer"}\n'
TOK_SHA = hashlib.sha256(TOK_BYTES).hexdigest()

# (vuln_id, path, içerik, is_test); içerik None ise dosya diske yazılmaz.
SAMPLES = [
    ("CVE-B", "m.py", b"import os\n\ndef f(x):\n    y = x\n    return os.path.join(y)\n", 0),
    ("CVE-B", "bad.py", b"def broken(:\n    pass\n", 0),
    ("CVE-A", "pkg/__init__.py", b"from .a import run\n", 0),
    ("CVE-A", "pkg/a.py",
     b"from pkg.b import helper\n\nclass K:\n    def m(self):\n        return self.n()\n\n"
     b"    def n(self):\n        return helper(1)\n\ndef run():\n    k = K()\n    return k.m()\n", 0),
    ("CVE-A", "pkg/b.py", b"def helper(v):\n    w = v + 1\n    return w\n", 0),
    # Test dosyası: diskte yok, sha256 uydurma; okunursa koşu durur.
    ("CVE-A", "tests/test_a.py", None, 1),
    ("CVE-B", "tests/test_m.py", b"def test_x():\n    assert True\n", 1),
]


def word_count(s: str) -> int:
    return len(s.split())


def make_world(tmp_path: Path) -> dict:
    src = tmp_path / "src"
    rows = []
    for vid, p, body, is_test in SAMPLES:
        sha = hashlib.sha256(body).hexdigest() if body is not None else "0" * 64
        if body is not None:
            fp = src / vid / p
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(body)
        rows.append({"vuln_id": vid, "path": p, "sha256": sha,
                     "n_lines": 0 if body is None else body.count(b"\n"),
                     "is_test": is_test, "is_vendor": 0})
    write_manifest(src, rows)
    tok = tmp_path / "tok" / "tokenizer.json"
    tok.parent.mkdir()
    tok.write_bytes(TOK_BYTES)
    return {"src": src, "out": tmp_path / "graphs", "tok": tok, "rows": rows}


def write_manifest(src: Path, rows: list[dict]) -> None:
    src.mkdir(parents=True, exist_ok=True)
    with open(src / "manifest.tsv", "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), delimiter="\t", lineterminator="\n")
        w.writeheader()
        w.writerows(rows)


def run(w: dict, *extra, out: Path | None = None, sha: str = TOK_SHA, factory=None) -> int:
    argv = ["--src", str(w["src"]), "--out", str(out or w["out"]), "--tokenizer", str(w["tok"]), *extra]
    return bc.main(argv, counter_factory=factory or (lambda path: word_count),
                   expected_tokenizer_sha=sha)


def snapshot(d: Path) -> dict:
    return {p.name: p.read_bytes() for p in sorted(d.iterdir())} if d.exists() else {}


def read_summary(out: Path) -> list[dict]:
    with open(out / "summary.tsv", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))


@pytest.fixture
def world(tmp_path):
    return make_world(tmp_path)


def test_full_run_writes_graphs_and_summary(world):
    assert run(world) == 0
    assert sorted(snapshot(world["out"])) == ["CVE-A.json", "CVE-B.json", "summary.tsv"]


def test_test_files_excluded(world):
    assert run(world) == 0
    for vid in ("CVE-A", "CVE-B"):
        d = json.loads((world["out"] / f"{vid}.json").read_text(encoding="utf-8"))
        paths = {n["path"] for n in d["nodes"]} | {e["path"] for e in d["errors"]}
        assert not any(p.startswith("tests/") for p in paths)
    s = {r["vuln_id"]: r for r in read_summary(world["out"])}
    assert s["CVE-A"]["n_files"] == "3" and s["CVE-B"]["n_files"] == "2"


def test_graph_equals_build_graph(world):
    assert run(world) == 0
    files = [("pkg/__init__.py", SAMPLES[2][2]), ("pkg/a.py", SAMPLES[3][2]), ("pkg/b.py", SAMPLES[4][2])]
    d = json.loads((world["out"] / "CVE-A.json").read_text(encoding="utf-8"))
    d.pop("meta")
    assert d == json.loads(json.dumps(G.build_graph(files, word_count).to_dict()))


def test_meta_fields(world):
    assert run(world) == 0
    d = json.loads((world["out"] / "CVE-A.json").read_text(encoding="utf-8"))
    rows = [r for r in world["rows"] if r["vuln_id"] == "CVE-A" and r["is_test"] == 0]
    text = "".join(f"{r['path']}\t{r['sha256']}\n" for r in sorted(rows, key=lambda r: r["path"]))
    assert d["meta"] == {
        "schema_version": 1,
        "codegraph_sha256": hashlib.sha256((ROOT / "aegis" / "codegraph.py").read_bytes()).hexdigest(),
        "parser_version": ".".join(map(str, G.PARSER_VERSION)),
        "tokenizer_sha256": TOK_SHA,
        "manifest_digest": hashlib.sha256(text.encode("utf-8")).hexdigest(),
    }
    assert d["parser_version"] == list(G.PARSER_VERSION)


def test_manifest_digest_order_independent():
    a = [{"path": "b.py", "sha256": "2"}, {"path": "a.py", "sha256": "1"}]
    expect = hashlib.sha256(b"a.py\t1\nb.py\t2\n").hexdigest()
    assert bc.manifest_digest(a) == bc.manifest_digest(list(reversed(a))) == expect


def test_summary_consistent_with_to_dict(world):
    assert run(world) == 0
    out = world["out"]
    raw = (out / "summary.tsv").read_bytes()
    assert b"\r" not in raw and raw.endswith(b"\n") and not raw.endswith(b"\n\n")
    assert raw.split(b"\n")[0].decode().split("\t") == list(bc.SUMMARY_COLUMNS)
    rows = read_summary(out)
    assert [r["vuln_id"] for r in rows] == ["CVE-A", "CVE-B"]
    for r in rows:
        blob = (out / f"{r['vuln_id']}.json").read_bytes()
        d = json.loads(blob)
        c = d["counts"]
        kinds = [n["kind"] for n in d["nodes"]]
        assert r["json_sha256"] == hashlib.sha256(blob).hexdigest()
        assert int(r["n_errors"]) == len(d["errors"])
        assert int(r["n_parsed"]) == int(r["n_files"]) - len(d["errors"])
        assert int(r["n_nodes"]) == len(d["nodes"])
        for k in bc.NODE_KINDS:
            assert int(r[f"n_{k}"]) == kinds.count(k)
        assert int(r["n_contains"]) == sum(e["kind"] == "contains" for e in d["edges"])
        assert int(r["n_calls_edges"]) == sum(e["kind"] == "calls" for e in d["ref_edges"]) == c["calls"]["edges"]
        assert int(r["n_imports_edges"]) == sum(e["kind"] == "imports" for e in d["ref_edges"]) == c["imports"]["edges"]
        assert int(r["n_unresolved_calls"]) == len(d["unresolved_calls"])
        assert int(r["n_unresolved_imports"]) == len(d["unresolved_imports"])
        assert int(r["n_defuse"]) == len(d["defuse"])
        for k, v in d["meta"].items():
            assert r[k] == str(v)
    b = {r["vuln_id"]: r for r in rows}["CVE-B"]
    assert (b["n_errors"], b["n_parsed"]) == ("1", "1")
    a = {r["vuln_id"]: r for r in rows}["CVE-A"]
    assert int(a["n_calls_edges"]) >= 2 and int(a["n_imports_edges"]) >= 1


def test_json_format(world):
    assert run(world) == 0
    blob = (world["out"] / "CVE-A.json").read_bytes()
    d = json.loads(blob)
    expect = json.dumps(d, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n"
    assert blob == expect.encode("utf-8")
    assert b"helper(1)" not in blob  # kaynak metin JSON'a girmez


def test_two_runs_byte_identical(world, tmp_path):
    assert run(world) == 0
    first = snapshot(world["out"])
    assert run(world, out=tmp_path / "g2") == 0
    assert snapshot(tmp_path / "g2") == first
    assert run(world) == 0  # var olan dizinin üzerine
    assert snapshot(world["out"]) == first


def test_sha_mismatch_stops_without_output(world):
    (world["src"] / "CVE-B" / "m.py").write_bytes(b"def f():\n    pass\n")
    assert run(world) == 2
    assert not world["out"].exists()


def test_sha_mismatch_leaves_previous_output_untouched(world):
    assert run(world) == 0
    before = snapshot(world["out"])
    (world["src"] / "CVE-A" / "pkg" / "b.py").write_bytes(b"x = 1\n")
    assert run(world) == 2
    assert snapshot(world["out"]) == before


def test_missing_file_stops(world, capsys):
    (world["src"] / "CVE-A" / "pkg" / "a.py").unlink()
    assert run(world) == 2
    assert not world["out"].exists()
    assert "eksik: CVE-A/pkg/a.py" in capsys.readouterr().err


def test_tokenizer_sha_mismatch_stops(world):
    called = []
    assert run(world, sha="0" * 64, factory=lambda p: called.append(p) or word_count) == 2
    assert not called and not world["out"].exists()


def test_tokenizer_missing_stops_without_download(world, monkeypatch):
    def no_download(*a, **k):
        raise AssertionError("indirme denendi")
    monkeypatch.setattr(urllib.request, "urlretrieve", no_download)
    world["tok"].unlink()
    assert run(world) == 2
    assert not world["tok"].exists() and not world["out"].exists()


def test_stale_json_stops(world):
    assert run(world) == 0
    (world["out"] / "CVE-OLD.json").write_text("{}\n", encoding="utf-8")
    before = snapshot(world["out"])
    assert run(world) == 2
    assert snapshot(world["out"]) == before


def test_bad_manifest_path_stops(world):
    rows = world["rows"] + [{"vuln_id": "CVE-A", "path": "../x.py", "sha256": "0" * 64,
                             "n_lines": 1, "is_test": 0, "is_vendor": 0}]
    write_manifest(world["src"], rows)
    assert run(world) == 2
    assert not world["out"].exists()


def test_duplicate_manifest_row_stops(world):
    write_manifest(world["src"], world["rows"] + [world["rows"][0]])
    assert run(world) == 2


def test_only_writes_json_without_summary(world):
    assert run(world, "--only", "CVE-B") == 0
    assert sorted(snapshot(world["out"])) == ["CVE-B.json"]
    assert run(world, "--only", "CVE-NOPE") == 2


def test_only_checks_whole_manifest_and_keeps_summary(world):
    assert run(world) == 0
    before = snapshot(world["out"])
    (world["src"] / "CVE-A" / "pkg" / "b.py").write_bytes(b"x = 1\n")
    assert run(world, "--only", "CVE-B") == 2  # CVE-A'daki fark --only CVE-B'yi de durdurur
    assert snapshot(world["out"]) == before
    (world["src"] / "CVE-A" / "pkg" / "b.py").write_bytes(SAMPLES[4][2])
    assert run(world, "--only", "CVE-B") == 0
    assert snapshot(world["out"]) == before  # summary.tsv dokunulmadan kalır


def test_invalid_is_test_stops(world):
    rows = [dict(r) for r in world["rows"]]
    rows[0]["is_test"] = "evet"
    write_manifest(world["src"], rows)
    assert run(world) == 2
    assert not world["out"].exists()


def test_only_json_equals_full_run(world, tmp_path):
    assert run(world) == 0
    assert run(world, "--only", "CVE-A", out=tmp_path / "g2") == 0
    assert (tmp_path / "g2" / "CVE-A.json").read_bytes() == (world["out"] / "CVE-A.json").read_bytes()
