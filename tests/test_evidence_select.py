"""Hafta 7 iş 3: amaç fonksiyonu ve maliyet-duyarlı açgözlü seçim."""
import hashlib
import importlib.util
import itertools
import math
from pathlib import Path

import numpy as np
import pytest

from aegis import evidence_candidates as EC
from aegis import evidence_embed as EE
from aegis import evidence_select as ES

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("select_evidence",
                                               ROOT / "scripts" / "select_evidence.py")
SE = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(SE)

BOUND = (1 - 1 / math.e) / 2


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def words(s: str) -> int:
    return len(s.split())


def random_instance(rng, n, arm="loc", cost_hi=6, dim=4):
    w = rng.random(n)
    emb = rng.standard_normal((n, dim))
    sim = ES.similarity_matrix(emb)
    cost = rng.integers(1, cost_hi + 1, n).astype(np.int64)
    ids = [f"n{i:02d}" for i in range(n)]
    return ES.Instance("V", arm, ids, w, sim, cost, cost.copy(), np.zeros(n, np.int64),
                       {}, ES.FALLBACK_NONE)


# ------------------------------------------------------------------ sıra yüzdeliği, w
def test_rank_percentile_ties_and_edges():
    assert ES.rank_percentile([5.0]).tolist() == [1.0]
    assert ES.rank_percentile([]).tolist() == []
    assert ES.rank_percentile([3.0, 1.0, 2.0]).tolist() == [1.0, 0.0, 0.5]
    # eşitlere ortalama sıra: 1, (2+3)/2, (2+3)/2, 4 -> 0, 0.5, 0.5, 1
    assert ES.rank_percentile([1.0, 2.0, 2.0, 9.0]).tolist() == [0.0, 0.5, 0.5, 1.0]
    assert ES.rank_percentile([7.0, 7.0]).tolist() == [0.5, 0.5]


def row(nid, sim, pr_t="", pr_l="0.5", ds="", dss="", own=10, path="a.py", s=1, e=2):
    return {"node_id": nid, "path": path, "start": str(s), "end": str(e),
            "own_tokens": str(own), "sim_query": str(sim), "pr_taint": pr_t,
            "pr_loc": pr_l, "dist_sink": ds, "dist_source_specific": dss}


def test_weights_taint_components():
    rows = [row("a", 0.1, pr_t="0.2", ds="0", dss=""),
            row("b", 0.3, pr_t="0.1", ds="1", dss="3"),
            row("c", 0.2, pr_t="0.7", ds="", dss="0")]
    w, comps, fb = ES.weights("taint", rows)
    assert fb == ES.FALLBACK_NONE
    assert comps["c_pr"].tolist() == [0.5, 0.0, 1.0]
    assert comps["c_prox_sink"].tolist() == [1.0, 0.5, 0.0]
    assert comps["c_prox_source"].tolist() == [0.0, 0.25, 1.0]
    assert comps["c_sim"].tolist() == [0.0, 1.0, 0.5]
    assert w.tolist() == pytest.approx([1.5 / 4, 1.75 / 4, 2.5 / 4])


def test_weights_loc_and_sim_only_fallback():
    rows = [row("a", 0.1, pr_l="0.9"), row("b", 0.3, pr_l="0.1")]
    w, comps, fb = ES.weights("loc", rows)
    assert fb == ES.FALLBACK_NONE and w.tolist() == [0.5, 0.5]
    w, comps, fb = ES.weights("taint", rows)  # pr_taint hepsi boş: tohumsuz
    assert fb == ES.FALLBACK_SIM and set(comps) == {"c_sim"}
    assert w.tolist() == [0.0, 1.0]


def test_partially_empty_pagerank_is_error():
    rows = [row("a", 0.1, pr_t="0.5"), row("b", 0.3, pr_t="")]
    with pytest.raises(ES.SelectError):
        ES.weights("taint", rows)


def test_taint_arm_never_sees_pr_loc():
    rows = [row("a", 0.1, pr_t="0.2", pr_l="0.9"), row("b", 0.3, pr_t="0.1", pr_l="0.0")]
    assert all("pr_loc" not in r for r in ES.project_rows("taint", rows))
    emb = np.array([[1.0, 0.0], [0.6, 0.8]], dtype=np.float32)
    a = ES.build_instance("V", "taint", rows, emb, words)
    for r in rows:
        r["pr_loc"] = "0.123"
    b = ES.build_instance("V", "taint", rows, emb, words)
    assert np.array_equal(a.w, b.w)


# ------------------------------------------------------------------ benzerlik, maliyet, f
def test_similarity_clipped_symmetric_diag_one():
    emb = np.array([[1, 0], [-1, 0], [1, 1]], dtype=np.float32)
    s = ES.similarity_matrix(emb)
    assert s[0, 1] == 0.0  # negatif kosinüs 0
    assert s[0, 2] == pytest.approx(1 / math.sqrt(2))
    assert np.array_equal(s, s.T) and np.all(np.diag(s) == 1.0)
    with pytest.raises(ES.SelectError):
        ES.similarity_matrix(np.zeros((2, 3)))


def test_cost_adds_header_cost():
    rows = [row("a", 0.1, own=7, path="p/x.py", s=3, e=9)]
    own, head = ES.costs(rows, words)
    expected = words("--- FILE: p/x.py (lines 3-9) ---\n--- END ---\n\n")
    assert own.tolist() == [7] and head.tolist() == [expected]
    inst = ES.build_instance("V", "loc", rows, np.ones((1, 2), np.float32), words)
    assert inst.cost.tolist() == [7 + expected]


def test_f_empty_zero_and_f_all_is_sum_w():
    inst = random_instance(np.random.default_rng(0), 6)
    assert inst.f([]) == 0.0
    assert inst.f_all() == pytest.approx(inst.w.sum())
    assert inst.f(inst.node_ids[:2]) == inst.f([0, 1])


@pytest.mark.parametrize("seed", range(5))
def test_f_monotone_and_submodular(seed):
    rng = np.random.default_rng(seed)
    inst = random_instance(rng, 7)
    subsets = [s for k in range(7) for s in itertools.combinations(range(7), k)]
    for _ in range(200):
        a = list(subsets[rng.integers(len(subsets))])
        extra = [x for x in range(7) if x not in a]
        b = a + [x for x in extra if rng.random() < 0.5]  # A ⊆ B
        rest = [x for x in range(7) if x not in b]
        assert inst.f(b) >= inst.f(a) - 1e-12
        for v in rest:
            assert inst.f(a + [v]) - inst.f(a) >= inst.f(b + [v]) - inst.f(b) - 1e-12


def test_gains_match_f_differences():
    inst = random_instance(np.random.default_rng(3), 6)
    s = [1, 4]
    g = inst.gains(inst.cover(s))
    for v in range(6):
        assert g[v] == pytest.approx(inst.f(s + [v]) - inst.f(s), abs=1e-12)


# ------------------------------------------------------------------ seçim
def test_budget_never_exceeded_and_bound_vs_brute_force():
    worst, worst_cb, where = 1.0, 1.0, None
    for seed in range(60):
        rng = np.random.default_rng(100 + seed)
        n = int(rng.integers(2, 9))
        inst = random_instance(rng, n)
        budget = int(rng.integers(1, 15))
        res, final = ES.select_all(inst, budget)
        for a, sel in res.items():
            assert sel.cost <= budget
            assert sel.cost == inst.cost_of(sel.nodes)
            assert len(set(sel.nodes)) == len(sel.nodes)
            assert sel.f == pytest.approx(inst.f(sel.nodes), abs=1e-12)
        assert final in ES.ALGOS
        assert res[final].f == max(r.f for r in res.values())
        assert res["uc"].f >= res["single"].f  # uc'nin ilk adımı single'ın düğümü
        opt, _ = ES.brute_force(inst, budget)
        if opt > 0:
            ratio = res[final].f / opt
            worst_cb = min(worst_cb, res["cb"].f / opt)
            if ratio < worst:
                worst, where = ratio, (seed, n, budget)
    assert worst >= BOUND - 1e-12, \
        f"en kötü final/OPT {worst!r} (seed, n, B) = {where}; sınır {BOUND!r}"
    print(f"en kötü final/OPT {worst!r} {where}; en kötü cb/OPT {worst_cb!r}")


def test_cb_alone_bad_final_reaches_opt():
    # a: çok ucuz, küçük kazanç (Δ/c = 2); b: bütçeyi tek başına dolduran, büyük kazanç
    # (Δ/c = 1). cb a'yı alır, b artık sığmaz: f = 2. OPT = {b} = 10.
    w = np.array([2.0, 10.0])
    cost = np.array([1, 10], dtype=np.int64)
    inst = ES.Instance("V", "loc", ["a", "b"], w, np.eye(2), cost, cost, cost * 0, {},
                       ES.FALLBACK_NONE)
    res, final = ES.select_all(inst, 10)
    opt, opt_s = ES.brute_force(inst, 10)
    assert opt == 10.0 and opt_s == (1,)
    assert res["cb"].nodes == [0] and res["cb"].f == 2.0
    assert res["cb"].f / opt < BOUND  # cb tek başına garantinin altında
    assert res["single"].nodes == [1] and res["single"].f == opt
    # uc'nin ilk adımı single'ın düğümüdür, uc.f >= single.f; eşitlikte sıra uc'yi seçer
    assert res["uc"].f == opt and final == "uc" and res[final].f == opt


def test_infeasible_nodes_and_empty_selection():
    inst = random_instance(np.random.default_rng(1), 4)
    inst.cost[:] = 10
    res, final = ES.select_all(inst, 9)
    assert all(not r.steps for r in res.values()) and final == "cb"
    assert ES.n_feasible(inst, 9) == 0 and ES.n_feasible(inst, 10) == 4


def test_tie_break_by_node_id():
    # dik vektörler, eşit w ve maliyet: her adımda Δ eşit, küçük node_id seçilir
    emb = np.eye(3, dtype=np.float32)
    rows = [row(n, 0.5, pr_l="0.5", own=1) for n in ("c", "a", "b")]
    inst = ES.build_instance("V", "loc", rows, emb, lambda s: 1)
    assert inst.node_ids == ["a", "b", "c"]
    for mode in ("cb", "uc"):
        sel = ES.greedy(inst, 4, mode)  # her düğüm 2 token: iki düğüm sığar
        assert [inst.node_ids[v] for v in sel.nodes] == ["a", "b"]
    assert [inst.node_ids[v] for v in ES.best_single(inst, 4).nodes] == ["a"]


def test_final_tie_order_and_cb_vs_uc():
    # tek düğüm büyük kazançlı ama pahalı (Δ/c 0.8 < 1): uc onu, cb ucuzları seçer
    w = np.array([4.0, 1.0, 1.0])
    sim = np.eye(3)
    cost = np.array([5, 1, 1], dtype=np.int64)
    inst = ES.Instance("V", "loc", ["a", "b", "c"], w, sim, cost, cost, cost * 0, {},
                       ES.FALLBACK_NONE)
    res, final = ES.select_all(inst, 5)
    assert res["cb"].nodes == [1, 2] and res["cb"].f == 2.0
    assert res["uc"].nodes == [0] and res["single"].nodes == [0]
    assert final == "uc"  # uc ve single eşit: uc önce
    res, final = ES.select_all(inst, 7)
    assert res["cb"].f == res["uc"].f == 6.0 and final == "cb"  # eşitlikte cb


def test_shared_similarity_matrix_equals_fresh():
    rng = np.random.default_rng(5)
    rows = [row(f"n{i}", float(rng.random()), pr_t=repr(float(rng.random())),
                pr_l=repr(float(rng.random()))) for i in (3, 1, 2, 0)]
    emb = rng.standard_normal((4, 6)).astype(np.float32)
    t = ES.build_instance("V", "taint", rows, emb, words)
    loc = ES.build_instance("V", "loc", rows, emb, words, t.sim)
    fresh = ES.build_instance("V", "loc", rows, emb, words)
    assert np.array_equal(loc.sim, fresh.sim) and loc.node_ids == fresh.node_ids
    with pytest.raises(ES.SelectError):
        ES.build_instance("V", "loc", rows, emb, words, np.eye(3))


def test_steps_record_gain_and_f():
    inst = random_instance(np.random.default_rng(7), 6)
    sel = ES.greedy(inst, 12, "cb")
    tot = 0.0
    for st in sel.steps:
        tot += st.gain
        assert st.f == pytest.approx(tot, abs=1e-12)


# ------------------------------------------------------------------ betik
def write_world(base: Path, samples=None, seedless=("V2",)) -> dict:
    rng = np.random.default_rng(42)
    samples = samples or {"V1": 5, "V2": 3}
    cand = base / "cand"
    embres = base / "embres"
    emb = base / "emb"
    for d in (cand, embres, emb):
        d.mkdir(parents=True)
    crows, srows, npy = [], [], {}
    qvecs = rng.standard_normal((len(samples), 4)).astype(np.float32).tolist()
    npy["query.npy"] = EE.npy_bytes(qvecs, 4)
    for qi, vid in enumerate(sorted(samples)):
        n = samples[vid]
        vecs = rng.standard_normal((n, 4)).astype(np.float32)
        for i in range(n):
            nid = f"m{vid}.py::f{i}"
            pr_t = "" if vid in seedless else repr(float(rng.random()))
            vals = {"vuln_id": vid, "node_id": nid, "kind": "function", "path": f"m{vid}.py",
                    "start": str(i * 10 + 1), "end": str(i * 10 + 5),
                    "own_tokens": str(int(rng.integers(100, 2500))), "tokens": "0",
                    "depth": "1", "n_children": "0", "calls_in": "0", "calls_out": "0",
                    "dist_source": "", "dist_source_specific": "" if i % 2 else "1",
                    "dist_sink": "" if i % 3 else "0", "pr_taint": pr_t,
                    "pr_loc": repr(float(rng.random()))}
            crows.append([vals[c] for c in EC.CANDIDATE_COLUMNS])
            srows.append([vid, nid, repr(EE.cosine(vecs[i].tolist(), qvecs[qi])), 0, 5])
        npy[f"{vid}.npy"] = EE.npy_bytes(vecs.tolist(), 4)
    ctsv = SE.table_tsv(EC.CANDIDATE_COLUMNS, crows)
    (cand / "candidates.tsv").write_bytes(ctsv)
    cmeta = SE.MT.meta_tsv({"n_samples": len(samples), "n_candidates": len(crows)})
    (cand / "meta.tsv").write_bytes(cmeta)
    (embres / "similarity.tsv").write_bytes(SE.table_tsv(SE.EMB.SIM_COLUMNS, srows))
    for k, v in npy.items():
        (emb / k).write_bytes(v)
    emeta = {"candidates_sha256": sha(ctsv), "candidates_meta_sha256": sha(cmeta),
             "n_samples": len(samples), "n_nodes": len(crows), "dim": 4,
             "query_rows": "vuln_id"}
    emeta.update({f"npy_sha256;{k}": sha(v) for k, v in sorted(npy.items())})
    (embres / "meta.tsv").write_bytes(SE.MT.meta_tsv(emeta))
    tok = base / "tokenizer.json"
    tok.write_bytes(b'{"fake": true}')
    return {"cand": cand, "embres": embres, "emb": emb, "tok": tok, "tok_sha": sha(tok.read_bytes())}


def run(w, out, tok_sha=None):
    argv = ["--candidates", str(w["cand"]), "--embeddings", str(w["embres"]),
            "--emb", str(w["emb"]), "--tokenizer", str(w["tok"]), "--out", str(out)]
    return SE.main(argv, counter_factory=lambda p: words,
                   expected_tokenizer_sha=tok_sha or w["tok_sha"])


def rows_of(p: Path):
    return SE.read_tsv(p)[1]


def test_script_end_to_end_deterministic(tmp_path):
    w = write_world(tmp_path)
    assert run(w, tmp_path / "o1") == 0
    assert run(w, tmp_path / "o2") == 0
    for f in SE.RESULT_FILES:
        assert (tmp_path / "o1" / f).read_bytes() == (tmp_path / "o2" / f).read_bytes()
    runs = rows_of(tmp_path / "o1" / "runs.tsv")
    assert len(runs) == 2 * len(ES.ARMS) * len(ES.BUDGETS)
    for r in runs:
        assert int(r["cost_final"]) <= int(r["budget"])
        assert r["fallback"] == ("sim_only" if (r["vuln_id"], r["arm"]) == ("V2", "taint")
                                 else "none")
        assert float(r["f_final"]) <= float(r["f_U"]) + 1e-12
    sels = rows_of(tmp_path / "o1" / "selections.tsv")
    for r in runs:
        fin = [s for s in sels if (s["vuln_id"], s["arm"], s["budget"], s["algo"]) ==
               (r["vuln_id"], r["arm"], r["budget"], r["final"])]
        assert len(fin) == int(r["n_final"]) and all(s["final"] == "1" for s in fin)
        assert sum(int(s["cost"]) for s in fin) == int(r["cost_final"])
    wts = rows_of(tmp_path / "o1" / "weights.tsv")
    assert len(wts) == 8 * 2
    v2t = [x for x in wts if x["vuln_id"] == "V2" and x["arm"] == "taint"]
    assert all(x["c_pr"] == "" and x["c_sim"] != "" for x in v2t)
    summ = rows_of(tmp_path / "o1" / "summary.tsv")
    all_fb = [s for s in summ if s["scope"] == "ALL" and s["key"] == "fallback=sim_only;arm=taint"]
    assert all_fb[0]["numerator"] == "1" and all_fb[0]["denominator"] == "2"
    meta = dict((r["key"], r["value"]) for r in rows_of(tmp_path / "o1" / "meta.tsv"))
    assert meta["n_runs"] == "12" and meta["npy_sha256;V1.npy"]


def test_taint_outputs_unchanged_when_pr_loc_changes(tmp_path):
    w = write_world(tmp_path / "a")
    assert run(w, tmp_path / "o1") == 0
    # pr_loc'u değiştir, iş 2 meta'sının sha kayıtlarını güncelle
    p = w["cand"] / "candidates.tsv"
    h, rows = SE.read_tsv(p)
    rows = [[*(r[c] if c != "pr_loc" else repr(0.5 + i * 1e-3) for c in h)]
            for i, r in enumerate(rows)]
    blob = SE.table_tsv(h, rows)
    p.write_bytes(blob)
    mh, mrows = SE.read_tsv(w["embres"] / "meta.tsv")
    meta = {r["key"]: r["value"] for r in mrows}
    meta["candidates_sha256"] = sha(blob)
    (w["embres"] / "meta.tsv").write_bytes(SE.MT.meta_tsv(meta))
    assert run(w, tmp_path / "o2") == 0

    def taint(name, key="arm"):
        return [r for r in rows_of(tmp_path / name) if r[key] == "taint"]
    for f in ("weights.tsv", "selections.tsv", "runs.tsv"):
        assert taint(f"o1/{f}") == taint(f"o2/{f}")
    loc1 = [r for r in rows_of(tmp_path / "o1/weights.tsv") if r["arm"] == "loc"]
    loc2 = [r for r in rows_of(tmp_path / "o2/weights.tsv") if r["arm"] == "loc"]
    assert loc1 != loc2


@pytest.mark.parametrize("breakage", ["tokenizer", "cand_sha", "npy_sha", "npy_missing",
                                      "sim_order", "n_candidates", "header", "sim_value",
                                      "query_sha", "query_rows"])
def test_input_checks_exit_2_and_write_nothing(tmp_path, breakage, capsys):
    w = write_world(tmp_path)
    tok_sha = None
    if breakage == "tokenizer":
        tok_sha = "0" * 64
    elif breakage == "cand_sha":
        p = w["cand"] / "candidates.tsv"
        p.write_bytes(p.read_bytes().replace(b"\tfunction\t", b"\tmethod\t", 1))
    elif breakage == "npy_sha":
        p = w["emb"] / "V1.npy"
        b = bytearray(p.read_bytes())
        b[-1] ^= 1
        p.write_bytes(bytes(b))
    elif breakage == "npy_missing":
        (w["emb"] / "V2.npy").unlink()
    elif breakage == "sim_order":
        p = w["embres"] / "similarity.tsv"
        lines = p.read_bytes().split(b"\n")
        lines[1], lines[2] = lines[2], lines[1]
        p.write_bytes(b"\n".join(lines))
    elif breakage == "n_candidates":
        (w["cand"] / "meta.tsv").write_bytes(SE.MT.meta_tsv({"n_samples": 2,
                                                             "n_candidates": 99}))
    elif breakage == "header":
        p = w["embres"] / "similarity.tsv"
        p.write_bytes(p.read_bytes().replace(b"sim_query", b"simq", 1))
    elif breakage == "sim_value":
        p = w["embres"] / "similarity.tsv"
        lines = p.read_text(encoding="utf-8").split("\n")
        f = lines[2].split("\t")
        f[2] = repr(float(f[2]) + 1e-5)
        lines[2] = "\t".join(f)
        p.write_bytes("\n".join(lines).encode("utf-8"))
    elif breakage == "query_sha":
        p = w["emb"] / "query.npy"
        b = bytearray(p.read_bytes())
        b[-1] ^= 1
        p.write_bytes(bytes(b))
    elif breakage == "query_rows":
        p = w["embres"] / "meta.tsv"
        p.write_bytes(p.read_bytes().replace(b"query_rows\tvuln_id", b"query_rows\tother"))
    out = tmp_path / "out"
    assert run(w, out, tok_sha) == 2
    assert "HATA" in capsys.readouterr().err
    assert not out.exists()


def test_script_does_not_read_forbidden_inputs():
    # modül belgeleri dışında (kod gövdesi) yasaklı girdi adı geçmez
    src = (ROOT / "scripts" / "select_evidence.py").read_text(encoding="utf-8").split('"""', 2)[2]
    mod = (ROOT / "aegis" / "evidence_select.py").read_text(encoding="utf-8").split('"""', 2)[2]
    for bad in ("seeds_loc", "coverage.tsv", "payload_expr", "open(", "read_bytes"):
        assert bad not in mod
    for bad in ("seeds_loc.tsv", "coverage.tsv", "payload_expr", "data/variants"):
        assert bad not in src
