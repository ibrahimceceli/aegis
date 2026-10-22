"""Düğüm ve sorgu embedding'leri: aegis/evidence_embed.py ve scripts/embed_candidates.py
(sahte tokenizer ve sahte model; torch, transformers ve numpy gerekmez)."""
import hashlib
import importlib.util
import json
import math
from pathlib import Path

import pytest

from aegis import codegraph as G
from aegis import evidence_candidates as EC
from aegis import evidence_embed as EE
from aegis import prompting as P

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "embed_candidates", ROOT / "scripts" / "embed_candidates.py")
emb = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(emb)
BC = emb.BC

A, B = "CVE-A", "CVE-B"
SRC_A = (b"import os\n"
         b"\n"
         b"\n"
         b"class C:\n"
         b"    x = 1\n"
         b"\n"
         b"    def m(self, a):\n"
         b"        return a\n"
         b"\n"
         b"\n"
         b"def f(y):\n"
         b"    def g():\n"
         b"        return y\n"
         b"    return g\n")
SRC_B = b"def h():\n    return 1\n"
SOURCES = {A: {"pkg/a.py": SRC_A, "pkg/b.py": SRC_B}, B: {"m.py": SRC_B}}
EXPLOIT = "tests/test_exploit.py"  # is_test=1, diskte yok: açılırsa koşu düşer
OUT_RESULTS = ("similarity.tsv", "summary.tsv", "meta.tsv")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def words(s: str) -> int:
    return len(s.split())


class FakeTok:
    @staticmethod
    def encode(text):
        return [3 + sum(w.encode("utf-8")) % 50 for w in text.split()]

    @staticmethod
    def wrap(ids):
        return [0, 6, 2] + list(ids) + [2]  # UniXcoder <encoder-only> kalıbı


class FakeEncoder:
    def __init__(self):
        self.calls = []

    def __call__(self, batch):
        assert len({len(s) for s in batch}) == 1  # dolgu yok
        self.calls.append([len(s) for s in batch])
        return [[float(len(s)), float(sum(s) % 17 + 1), float(sum(x * x for x in s) % 13) + 0.5,
                 float(s[1] if len(s) > 2 else 1)] for s in batch]


def fake_loader(calls=None):
    def load(model_dir):
        if calls is not None:
            calls.append(model_dir)
        return FakeTok(), FakeEncoder(), {"torch_version": "fake"}
    return load


def advisory(vid):
    if vid == A:
        return {"database_specific": {"cwe_ids": ["CWE-79", "CWE-20"]},
                "summary": "XSS in x\n\nSecond paragraph.\nLast line."}  # çok satırlı
    return None  # B: advisory dosyası yok


def write_world(base: Path) -> dict:
    src, gdir, cand = base / "src", base / "graphs", base / "results" / "evidence_candidates"
    adv, mdir = base / "data" / "advisories", base / "model"
    for d in (src, gdir, cand, adv, mdir):
        d.mkdir(parents=True)
    mrows = []
    for vid, files in SOURCES.items():
        for p, b in files.items():
            (src / vid / p).parent.mkdir(parents=True, exist_ok=True)
            (src / vid / p).write_bytes(b)
            mrows.append(f"{vid}\t{p}\t{sha(b)}\t{b.count(b'\n')}\t0\t0")
        mrows.append(f"{vid}\t{EXPLOIT}\t{'e' * 64}\t3\t1\t0")
    (src / "manifest.tsv").write_text(
        "vuln_id\tpath\tsha256\tn_lines\tis_test\tis_vendor\n" + "\n".join(mrows) + "\n",
        encoding="utf-8", newline="\n")
    cg = sha(Path(G.__file__).read_bytes())
    by_vid = BC.read_manifest(src)
    srows, crows = [], []
    for vid, files in SOURCES.items():
        graph = G.build_graph(sorted(files.items()), words)
        meta = {"schema_version": 1, "codegraph_sha256": cg, "parser_version": "x",
                "tokenizer_sha256": "t", "manifest_digest": BC.manifest_digest(by_vid[vid])}
        blob = BC.graph_json(graph, meta)
        (gdir / f"{vid}.json").write_bytes(blob)
        srows.append(BC.summary_row(vid, len(files), graph, blob, meta))
        for n in graph.nodes:
            crows.append([vid, n.id] + [""] * (len(EC.CANDIDATE_COLUMNS) - 2))
        rec = advisory(vid)
        if rec is not None:
            (adv / f"{vid}.json").write_text(json.dumps(rec), encoding="utf-8")
    (gdir / "summary.tsv").write_bytes(BC.summary_tsv(srows))
    (cand / "candidates.tsv").write_bytes(emb.table_tsv(EC.CANDIDATE_COLUMNS, crows))
    (cand / "summary.tsv").write_bytes(b"scope\tkey\tnumerator\tdenominator\n")
    (cand / "meta.tsv").write_bytes(emb.MT.meta_tsv({
        "graph_summary_sha256": sha((gdir / "summary.tsv").read_bytes()),
        "codegraph_sha256": cg, "n_samples": len(SOURCES), "n_candidates": len(crows)}))
    prompts = base / "prompts.jsonl"
    with open(prompts, "w", encoding="utf-8", newline="\n") as f:
        for vid in SOURCES:
            rec = advisory(vid) or {}
            cwes = sorted((rec.get("database_specific") or {}).get("cwe_ids") or [])
            user = P.build_user_prompt(vid, cwes, rec.get("summary", ""), [])
            f.write(json.dumps({"vuln_id": vid, "messages": [
                {"role": "system", "content": P.SYSTEM_PROMPT},
                {"role": "user", "content": user}]}) + "\n")
    (mdir / "config.json").write_text('{"max_position_embeddings": 1026}', encoding="utf-8")
    (mdir / "vocab.json").write_text('{"a": 1}', encoding="utf-8")
    return {"base": base, "src": src, "graphs": gdir, "cand": cand, "prompts": prompts,
            "model": mdir, "adv": adv, "msha": emb.model_files(mdir), "n_nodes": len(crows)}


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(emb.BP, "ROOT", tmp_path)  # advisory_info data/advisories'i buradan okur
    return write_world(tmp_path)


def run(w, out, embdir, loader=None, msha=None, revision="r" * 40, extra=()):
    argv = ["--candidates", str(w["cand"]), "--graphs", str(w["graphs"]), "--src", str(w["src"]),
            "--prompts", str(w["prompts"]), "--model", str(w["model"]), "--emb", str(embdir),
            "--out", str(out), *extra]
    return emb.main(argv, expected_model_sha=w["msha"] if msha is None else msha,
                    model_revision=revision, loader=loader or fake_loader())


def read_rows(p: Path):
    lines = p.read_text(encoding="utf-8").splitlines()
    head = lines[0].split("\t")
    return [dict(zip(head, ln.split("\t"))) for ln in lines[1:]]


# ---- metin kurma ----

def test_own_text_removes_children_and_matches_codegraph():
    nodes, own = EE.own_texts("pkg/a.py", SRC_A)
    assert own["pkg/a.py::C"] == "class C:\n    x = 1\n"
    assert own["pkg/a.py::C.m"] == "    def m(self, a):\n        return a"
    assert own["pkg/a.py::f"] == "def f(y):\n    return g"
    assert own["pkg/a.py"] == "import os\n\n\n\n"
    # own_tokens aynı metinden sayılır
    by_id = {n.id: n for n in G.file_nodes("pkg/a.py", SRC_A, words)[0]}
    for nid, text in own.items():
        assert by_id[nid].own_tokens == words(text)
    assert [n.id for n in nodes] == list(by_id)


def test_node_text_header():
    assert EE.node_text("method", "pkg/a.py", "C.m", "def m(self, a)", "body") == \
        "# pkg/a.py::C.m\n# def m(self, a)\nbody"
    assert EE.node_text("module", "pkg/a.py", "", None, "import os") == "# pkg/a.py\nimport os"


def test_unparsable_file_has_no_texts():
    assert EE.own_texts("bad.py", b"def (:\n") == ([], {})


# ---- sorgu metni ----

def test_query_text_is_prompt_lines():
    for cwes, summ in ((["CWE-79", "CWE-20"], "XSS in x"), ([], "")):
        user = P.build_user_prompt("CVE-X", cwes, summ, [])
        assert EE.query_text("CVE-X", cwes, summ) == "\n".join(user.split("\n")[1:3])
    assert EE.query_text("CVE-X", [], "") == "Weakness type: unknown\nDescription: (not available)"
    assert EE.query_text("CVE-X", ["CWE-1"], "s") == "Weakness type: CWE-1\nDescription: s"


def test_query_text_keeps_multiline_description():
    summ = "First line.\n\nSecond paragraph.\nVulnerable code is here."
    q = EE.query_text("CVE-X", ["CWE-79"], summ)
    assert q == f"Weakness type: CWE-79\nDescription: {summ}"
    user = P.build_user_prompt("CVE-X", ["CWE-79"], summ, [P.Excerpt("a.py", 1, 2, "x = 1")])
    assert EE.prompt_has_query(user, "CVE-X", q)
    assert not EE.prompt_has_query(user, "CVE-X", q.split("\n\n")[0])  # kesik sorgu tutmaz
    assert not EE.prompt_has_query(user, "CVE-Y", q)


def test_script_query_uses_build_prompts_advisory_info(world):
    long = {"details": "word " * 400}
    (world["adv"] / f"{B}.json").write_text(json.dumps(long), encoding="utf-8")
    cwes, summ = emb.BP.advisory_info(B)
    assert cwes == [] and len(summ) == 800  # details'in ilk 800 karakteri
    assert EE.query_text(B, cwes, summ).endswith(summ)


# ---- kesme, gruplama, normalizasyon ----

def test_truncation_counts():
    ids, n, cut = EE.encode_one(FakeTok(), "a b c d e f g", 8)  # içerik sınırı 8 - 4
    assert n == 7 and cut == 3 and len(ids) == 8 and ids[:3] == [0, 6, 2] and ids[-1] == 2
    assert ids[3:-1] == FakeTok.encode("a b c d")  # baştan tutulur
    ids, n, cut = EE.encode_one(FakeTok(), "a b c d", 8)
    assert (n, cut, len(ids)) == (4, 0, 8)
    with pytest.raises(EE.EmbedError):
        EE.encode_one(FakeTok(), "a", 4)


def test_length_groups_no_padding_and_deterministic():
    g = EE.length_groups([3, 1, 3, 3, 1, 2], 2)
    assert g == [[1, 4], [5], [0, 2], [3]]
    assert sorted(i for grp in g for i in grp) == list(range(6))


def test_batching_does_not_change_vectors():
    texts = ["a b c", "d", "e f g", "h i j", "k", "l m", "x " * 30]
    one = EE.embed_texts(texts, FakeTok(), FakeEncoder(), 12, 1)
    many = EE.embed_texts(texts, FakeTok(), FakeEncoder(), 12, 8)
    assert one == many
    assert one[-1][1] == 30 and one[-1][2] == 22  # kesilen: 30 içerik, 12 - 4 = 8 tutuldu


def test_l2_normalize():
    v = EE.l2_normalize([3.0, 4.0])
    assert v == [EE.f32(0.6), EE.f32(0.8)]
    w = EE.l2_normalize([1e-3, 2.0, -7.5, 0.25])
    assert abs(math.sqrt(sum(x * x for x in w)) - 1.0) < 1e-6
    assert all(x == EE.f32(x) for x in w)
    assert abs(EE.cosine(w, w) - 1.0) < 1e-12
    with pytest.raises(EE.EmbedError):
        EE.l2_normalize([0.0, 0.0])


def test_npy_roundtrip_and_numpy_compat():
    rows = [EE.l2_normalize([1.0, 2.0, 3.0]), EE.l2_normalize([-1.0, 0.5, 0.0])]
    blob = EE.npy_bytes(rows, 3)
    assert (len(blob) - 4 * 6) % 64 == 0
    assert EE.read_npy(blob) == ((2, 3), rows)
    np = pytest.importorskip("numpy")
    import io
    arr = np.load(io.BytesIO(blob))
    assert arr.dtype == np.float32 and arr.shape == (2, 3) and arr.tolist() == rows
    buf = io.BytesIO()
    np.save(buf, arr)
    assert buf.getvalue() == blob


# ---- betik ----

def test_script_runs_and_is_byte_identical(world, tmp_path):
    o1, e1, o2, e2 = (tmp_path / x for x in ("o1", "e1", "o2", "e2"))
    assert run(world, o1, e1) == 0
    assert run(world, o2, e2) == 0
    for f in OUT_RESULTS:
        assert (o1 / f).read_bytes() == (o2 / f).read_bytes()
    assert sorted(p.name for p in e1.iterdir()) == [f"{A}.npy", f"{B}.npy", "query.npy"]
    for p in e1.iterdir():
        assert p.read_bytes() == (e2 / p.name).read_bytes()

    sim = read_rows(o1 / "similarity.tsv")
    cand = read_rows(world["cand"] / "candidates.tsv")
    assert [(r["vuln_id"], r["node_id"]) for r in sim] == [(r["vuln_id"], r["node_id"]) for r in cand]
    (n, d), vecs = EE.read_npy((e1 / f"{A}.npy").read_bytes())
    assert n == sum(r["vuln_id"] == A for r in sim) and d == 4
    _, q = EE.read_npy((e1 / "query.npy").read_bytes())
    assert len(q) == 2
    for r, v in zip([r for r in sim if r["vuln_id"] == A], vecs):
        assert float(r["sim_query"]) == EE.cosine(v, q[0])
    meta = dict(ln.split("\t") for ln in (o1 / "meta.tsv").read_text(encoding="utf-8").splitlines()[1:])
    assert meta["n_nodes"] == str(world["n_nodes"]) and meta["model_revision"] == "r" * 40
    assert meta["n_advisories_absent"] == "1"
    assert meta[f"npy_sha256;{A}.npy"] == sha((e1 / f"{A}.npy").read_bytes())
    assert meta["model_file_sha256;config.json"] == world["msha"]["config.json"]
    assert str(tmp_path) not in (o1 / "meta.tsv").read_text(encoding="utf-8")

    # --compare: aynı çıktılar 0
    cmp = ["--compare", str(o1), "--compare-emb", str(e1)]
    assert run(world, o2, e2, extra=cmp) == 0


def test_summary_counts_truncation(world, tmp_path, monkeypatch):
    monkeypatch.setattr(emb, "MAX_TOKENS", 8)  # 8 - 4 özel = 4 içerik tokenı
    assert run(world, tmp_path / "o", tmp_path / "e") == 0
    sim = read_rows(tmp_path / "o" / "similarity.tsv")
    rows = {(r["scope"], r["key"]): (int(r["numerator"]), int(r["denominator"]))
            for r in read_rows(tmp_path / "o" / "summary.tsv")}
    a = [r for r in sim if r["vuln_id"] == A]
    want_tr = sum(int(r["n_tokens"]) > 4 for r in a)
    want_cut = sum(max(0, int(r["n_tokens"]) - 4) for r in a)
    assert rows[(A, "nodes;truncated")] == (want_tr, len(a)) and want_tr > 0
    assert rows[(A, "tokens;cut")] == (want_cut, sum(int(r["n_tokens"]) for r in a))
    assert all(r["truncated"] == str(int(int(r["n_tokens"]) > 4)) for r in sim)
    assert rows[("ALL", "nodes;truncated")][1] == len(sim)
    assert rows[("ALL", "query;truncated")] == (2, 2)


def test_compare_reports_difference(world, tmp_path, capsys):
    o1, e1 = tmp_path / "o1", tmp_path / "e1"
    assert run(world, o1, e1) == 0
    o2, e2 = tmp_path / "o2", tmp_path / "e2"
    assert run(world, o2, e2) == 0
    p = e2 / f"{A}.npy"
    (n, d), rows = EE.read_npy(p.read_bytes())
    rows[0][0] = EE.f32(rows[0][0] + 0.1)
    p.write_bytes(EE.npy_bytes(rows, d))
    capsys.readouterr()
    assert run(world, o2, e2, extra=["--compare", str(o1), "--compare-emb", str(e1)]) == 1
    out = capsys.readouterr().out
    assert f"{A}.npy" in out and "DIŞINDA" in out and "sıralama aynı: 2/2" in out


def _no_outputs(tmp_path):
    return not (tmp_path / "o").exists() and not (tmp_path / "e").exists()


def test_source_sha_mismatch_exits_2(world, tmp_path, capsys):
    (world["src"] / A / "pkg/a.py").write_bytes(SRC_A + b"# x\n")
    assert run(world, tmp_path / "o", tmp_path / "e") == 2
    assert "manifestle uyuşmuyor" in capsys.readouterr().err and _no_outputs(tmp_path)


def test_model_sha_mismatch_exits_2(world, tmp_path, capsys):
    (world["model"] / "vocab.json").write_text('{"b": 2}', encoding="utf-8")
    calls = []
    assert run(world, tmp_path / "o", tmp_path / "e", loader=fake_loader(calls)) == 2
    assert "sha256'sı farklı: vocab.json" in capsys.readouterr().err
    assert calls == [] and _no_outputs(tmp_path)


def test_extra_model_file_exits_2(world, tmp_path, capsys):
    (world["model"] / "tokenizer.json").write_text("{}", encoding="utf-8")
    assert run(world, tmp_path / "o", tmp_path / "e") == 2
    assert "dosya kümesi farklı" in capsys.readouterr().err and _no_outputs(tmp_path)


def test_missing_model_does_not_load(world, tmp_path, capsys):
    calls = []
    for p in world["model"].iterdir():
        p.unlink()
    world["model"].rmdir()
    assert run(world, tmp_path / "o", tmp_path / "e", loader=fake_loader(calls)) == 2
    assert "model yok" in capsys.readouterr().err and calls == [] and _no_outputs(tmp_path)


def test_unpinned_model_exits_2(world, tmp_path, capsys):
    assert run(world, tmp_path / "o", tmp_path / "e", revision="") == 2
    assert "sabitlenmemiş" in capsys.readouterr().err
    assert run(world, tmp_path / "o", tmp_path / "e", msha={}) == 2
    assert _no_outputs(tmp_path)


def test_candidates_meta_mismatch_exits_2(world, tmp_path, capsys):
    m = world["cand"] / "meta.tsv"
    m.write_text(m.read_text(encoding="utf-8").replace("n_candidates\t", "n_candidates\t9"),
                 encoding="utf-8")
    assert run(world, tmp_path / "o", tmp_path / "e") == 2
    assert "n_candidates" in capsys.readouterr().err and _no_outputs(tmp_path)


def test_graph_summary_sha_mismatch_exits_2(world, tmp_path, capsys):
    m = world["cand"] / "meta.tsv"
    txt = m.read_text(encoding="utf-8").replace("graph_summary_sha256\t", "graph_summary_sha256\t0")
    m.write_text(txt, encoding="utf-8")
    assert run(world, tmp_path / "o", tmp_path / "e") == 2
    assert "graf summary" in capsys.readouterr().err and _no_outputs(tmp_path)


def test_advisory_changed_exits_2(world, tmp_path, capsys):
    (world["adv"] / f"{A}.json").write_text(json.dumps({"summary": "other"}), encoding="utf-8")
    assert run(world, tmp_path / "o", tmp_path / "e") == 2
    assert "sorgu metni istemdekiyle aynı değil" in capsys.readouterr().err
    assert _no_outputs(tmp_path)


def test_stale_npy_exits_2(world, tmp_path, capsys):
    (tmp_path / "e").mkdir()
    (tmp_path / "e" / "CVE-OLD.npy").write_bytes(b"x")
    assert run(world, tmp_path / "o", tmp_path / "e") == 2
    assert "CVE-OLD.npy" in capsys.readouterr().err and not (tmp_path / "o").exists()


def test_does_not_read_forbidden_inputs(world, tmp_path):
    for p in (ROOT / "aegis" / "evidence_embed.py", ROOT / "scripts" / "embed_candidates.py"):
        code = p.read_text(encoding="utf-8").split('"""', 2)[2]  # belge yasakları sayar
        for bad in ("payload_expr", "data/variants", "variant", "exploit", "aegis.db",
                    "sqlite", "export.jsonl", "patches"):
            assert bad not in code, (p.name, bad)
    # manifestteki is_test=1 exploit dosyası diskte yok; koşu onu açmadan geçer
    assert not (world["src"] / A / EXPLOIT).exists()
    assert run(world, tmp_path / "o", tmp_path / "e") == 0
