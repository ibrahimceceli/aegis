"""Hafta 7 iş 7: amaç v2 (keskin benzerlik, önce tohumlar, ablasyon)."""
import hashlib
import importlib.util
import itertools
from pathlib import Path

import numpy as np
import pytest

from aegis import evidence_candidates as EC
from aegis import evidence_embed as EE
from aegis import evidence_select as ES
from aegis import evidence_select_v2 as V2

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("select_evidence_v2",
                                               ROOT / "scripts" / "select_evidence_v2.py")
S2 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(S2)
SE = S2.SE


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def words(s: str) -> int:
    return len(s.split())


def random_instance(rng, n, cost_hi=6, dim=4, t=None):
    """(Instance, ham kosinüs). t verilirse benzerlik sim′_t."""
    w = rng.random(n)
    emb = rng.standard_normal((n, dim))
    cos = V2.raw_cosine(emb)
    sim = ES.similarity_matrix(emb) if t is None else V2.sharp_similarity(cos, t)
    cost = rng.integers(1, cost_hi + 1, n).astype(np.int64)
    ids = [f"n{i:02d}" for i in range(n)]
    inst = ES.Instance("V", "loc", ids, w, sim, cost, cost.copy(), np.zeros(n, np.int64),
                       {}, ES.FALLBACK_NONE)
    return inst, cos


def same_selection(a: ES.Selection, b: ES.Selection) -> bool:
    return (a.nodes == b.nodes and a.f == b.f and a.cost == b.cost
            and [s.gain for s in a.steps] == [s.gain for s in b.steps])


# ------------------------------------------------------------------ (a) τ ve sim′
def test_raw_cosine_clipped_equals_v1_similarity():
    rng = np.random.default_rng(0)
    for n in (1, 2, 7):
        emb = rng.standard_normal((n, 5)).astype(np.float32)
        cos = V2.raw_cosine(emb)
        assert np.array_equal(cos, cos.T)
        assert np.array_equal(V2.v1_similarity(cos), ES.similarity_matrix(emb))
    with pytest.raises(ES.SelectError):
        V2.raw_cosine(np.zeros((2, 3)))


def test_tau_percentile_linear_definition():
    cos = np.eye(4)
    vals = [0.1, -0.2, 0.4, 0.0, 0.3, 0.9]  # üst üçgen satır sırası
    for (i, j), v in zip(itertools.combinations(range(4), 2), vals):
        cos[i, j] = cos[j, i] = v
    assert V2.pair_cosines(cos).tolist() == vals
    s = sorted(vals)  # -0.2, 0, 0.1, 0.3, 0.4, 0.9; m = 6
    for q in (0, 50, 75, 90, 100):
        h = (len(s) - 1) * q / 100
        lo = int(np.floor(h))
        hi = min(lo + 1, len(s) - 1)
        assert V2.tau(cos, q) == pytest.approx(s[lo] + (h - lo) * (s[hi] - s[lo]), abs=1e-15)
    assert V2.tau(cos, 50) == pytest.approx(0.2)
    assert V2.tau(np.eye(1), 90) == 0.0  # çift yok


def test_tau_at_least_one_is_error():
    cos = np.ones((3, 3))
    with pytest.raises(ES.SelectError):
        V2.tau(cos, 90)
    with pytest.raises(ES.SelectError):
        V2.sharp_similarity(cos, 1.0)


def test_sharp_similarity_values():
    cos = np.array([[1.0, 0.5, 0.2], [0.5, 1.0, 0.8], [0.2, 0.8, 1.0]])
    s = V2.sharp_similarity(cos, 0.4)
    assert s[0, 1] == pytest.approx(0.1 / 0.6) and s[0, 2] == 0.0
    assert s[1, 2] == pytest.approx(0.4 / 0.6)
    assert np.all(np.diag(s) == 1.0) and np.array_equal(s, s.T)
    assert s.min() >= 0.0 and s.max() <= 1.0


@pytest.mark.parametrize("seed", range(6))
def test_tau_zero_v2a_equals_v1(seed):
    rng = np.random.default_rng(seed)
    n = int(rng.integers(2, 9))
    inst1, cos = random_instance(rng, n)
    sharp = V2.with_similarity(inst1, V2.sharp_similarity(cos, 0.0))
    assert np.array_equal(sharp.sim, inst1.sim)
    for b in (3, 8, 20):
        r1, f1 = ES.select_all(inst1, b)
        r2, f2 = ES.select_all(sharp, b)
        assert f1 == f2 and all(same_selection(r1[a], r2[a]) for a in ES.ALGOS)


@pytest.mark.parametrize("seed", range(4))
def test_f_monotone_and_submodular_with_sharp_similarity(seed):
    rng = np.random.default_rng(seed)
    inst1, cos = random_instance(rng, 7)
    inst = V2.with_similarity(inst1, V2.sharp_similarity(cos, V2.tau(cos, 75)))
    subsets = [s for k in range(7) for s in itertools.combinations(range(7), k)]
    for _ in range(200):
        a = list(subsets[rng.integers(len(subsets))])
        b = a + [x for x in range(7) if x not in a and rng.random() < 0.5]
        for v in [x for x in range(7) if x not in b]:
            assert inst.f(b) >= inst.f(a) - 1e-12
            assert inst.f(a + [v]) - inst.f(a) >= inst.f(b + [v]) - inst.f(b) - 1e-12
    assert inst.f_all() == pytest.approx(inst.w.sum())


# ------------------------------------------------------------------ (b) önce tohumlar
def eye_instance(w, cost, ids=None):
    n = len(w)
    cost = np.array(cost, dtype=np.int64)
    ids = ids or [f"s{i}" for i in range(n)]
    return ES.Instance("V", "loc", ids, np.array(w, dtype=np.float64), np.eye(n), cost,
                       cost.copy(), cost * 0, {}, ES.FALLBACK_NONE)


def test_forced_seed_order_cap_and_skip():
    # w: s0 0.9, s1 0.5, s2 0.9, s3 0.2; tohumlar s0..s3; B = 10, sınır 5
    inst = eye_instance([0.9, 0.5, 0.9, 0.2, 0.1], [2, 2, 4, 1, 1])
    seeds = ["s3", "s1", "s2", "s0"]
    assert V2.seed_order(inst, seeds) == [0, 2, 1, 3]  # w azalan, eşitlikte node_id
    fo = V2.forced_seeds(inst, seeds, 10)
    # s0 (2) alınır, s2 (4) sığmaz atlanır, s1 (2) alınır, s3 (1) alınır: 5 <= 5
    assert fo.cap == 5 and fo.nodes == [0, 1, 3] and fo.skipped == [2] and fo.cost == 5
    assert fo.n_seeds == 4
    with pytest.raises(ES.SelectError):
        V2.forced_seeds(inst, ["yok"], 10)
    with pytest.raises(ES.SelectError):
        V2.forced_seeds(inst, ["s0", "s0"], 10)


def test_seeded_selection_includes_forced_and_respects_budget():
    inst = eye_instance([0.1, 5.0, 4.0, 0.2], [3, 4, 4, 1])
    fo = V2.forced_seeds(inst, ["s0", "s3"], 8)  # w azalan: s3 (1), s0 (3); 4 <= 4
    assert fo.nodes == [3, 0] and fo.cost == 4
    res, final = V2.select_seeded(inst, fo)
    for a, sel in res.items():
        assert sel.nodes[:2] == [3, 0] and sel.cost <= 8
        assert sel.cost == inst.cost_of(sel.nodes)
        assert sel.f == pytest.approx(inst.f(sel.nodes), abs=1e-12)
    # kalan 4: s1 (5.0) ya da s2 (4.0) sığar, ikisi birden sığmaz
    assert res["uc"].nodes == [3, 0, 1] and res["single"].nodes == [3, 0, 1]
    assert res["cb"].nodes == [3, 0, 1]
    assert final == "cb"


def test_seeded_single_without_gain_is_forced_set():
    inst = eye_instance([1.0, 1.0], [2, 9])
    fo = V2.forced_seeds(inst, ["s0"], 10)
    sel = V2.seeded_single(inst, fo)  # s1 kalan 8'e sığmaz
    assert sel.nodes == [0] and sel.cost == 2 and sel.f == 1.0


@pytest.mark.parametrize("seed", range(40))
def test_random_budget_never_exceeded_and_forced_cap(seed):
    rng = np.random.default_rng(1000 + seed)
    n = int(rng.integers(1, 9))
    t = None if seed % 2 else 0.3
    inst, _ = random_instance(rng, n, t=t)
    seeds = [inst.node_ids[i] for i in range(n) if rng.random() < 0.5]
    b = int(rng.integers(1, 16))
    fo = V2.forced_seeds(inst, seeds, b)
    assert 2 * fo.cost <= b and fo.cost == inst.cost_of(fo.nodes)
    assert set(fo.nodes) | set(fo.skipped) == set(inst.index(seeds))
    for i in fo.skipped:  # atlanan tohum, sırası geldiğinde sığmıyordu
        before = [v for v in fo.nodes if V2.seed_order(inst, seeds).index(v)
                  < V2.seed_order(inst, seeds).index(i)]
        assert inst.cost_of(before) + int(inst.cost[i]) > b // 2
    res, final = V2.select_seeded(inst, fo)
    for a, sel in res.items():
        assert sel.cost <= b and sel.cost == inst.cost_of(sel.nodes)
        assert sel.nodes[:len(fo.nodes)] == fo.nodes
        assert len(set(sel.nodes)) == len(sel.nodes)
        assert sel.f == pytest.approx(inst.f(sel.nodes), abs=1e-12)
    assert res[final].f == max(r.f for r in res.values())


@pytest.mark.parametrize("seed", range(10))
def test_empty_forced_equals_v1_select_all(seed):
    rng = np.random.default_rng(200 + seed)
    inst, _ = random_instance(rng, int(rng.integers(1, 9)))
    for b in (2, 7, 15):
        r1, f1 = ES.select_all(inst, b)
        r2, f2 = V2.select_seeded(inst, V2.forced_seeds(inst, [], b))
        assert f1 == f2 and all(same_selection(r1[a], r2[a]) for a in ES.ALGOS)


def test_run_all_keys_and_seedless_v2_equals_v2a():
    rng = np.random.default_rng(9)
    inst1, cos = random_instance(rng, 6)
    runs = V2.run_all(inst1, cos, [])
    keys = [(r.forced.budget, r.variant, r.tau_q) for r in runs]
    assert keys == [(b, v, q) for b in ES.BUDGETS for v, q in V2.RUN_KEYS]
    by = {(r.forced.budget, r.variant, r.tau_q): r for r in runs}
    for b in ES.BUDGETS:
        for q in V2.TAU_QS:
            x, y = by[b, "v2", q], by[b, "v2a", q]
            assert x.final == y.final and x.tau == y.tau == V2.tau(cos, q)
            assert all(same_selection(x.res[a], y.res[a]) for a in ES.ALGOS)
        v1, fin1 = ES.select_all(inst1, b)
        z = by[b, "v2b", None]
        assert z.tau is None and z.final == fin1
        assert all(same_selection(z.res[a], v1[a]) for a in ES.ALGOS)


def test_variant_instances_rejects_mismatched_cosine():
    rng = np.random.default_rng(4)
    inst1, cos = random_instance(rng, 4)
    with pytest.raises(ES.SelectError):
        V2.variant_instances(inst1, cos * 0.5)


# ------------------------------------------------------------------ betik
DEFAULT_SEEDS = {"taint": {"V1": ["mV1.py::f1", "mV1.py::f3"], "V2": []},
                 "loc": {"V1": ["mV1.py::f0"], "V2": ["mV2.py::f2"]}}


def tsv(cols, rows):
    return SE.table_tsv(cols, [[r[c] for c in cols] for r in rows])


def write_world(base: Path, seeds=None, pr_loc_shift=0.0) -> dict:
    rng = np.random.default_rng(42)
    seeds = seeds or DEFAULT_SEEDS
    samples = {"V1": 5, "V2": 3}
    cand, embres, emb = base / "cand", base / "embres", base / "emb"
    for d in (cand, embres, emb):
        d.mkdir(parents=True)
    crows, srows = [], []
    qvecs = rng.standard_normal((len(samples), 4)).astype(np.float32).tolist()
    npy = {"query.npy": EE.npy_bytes(qvecs, 4)}
    for qi, vid in enumerate(sorted(samples)):
        n = samples[vid]
        vecs = rng.standard_normal((n, 4)).astype(np.float32)
        for i in range(n):
            nid = f"m{vid}.py::f{i}"
            crows.append({
                "vuln_id": vid, "node_id": nid, "kind": "function", "path": f"m{vid}.py",
                "start": str(i * 10 + 1), "end": str(i * 10 + 5),
                "own_tokens": str(int(rng.integers(100, 2500))), "tokens": "0", "depth": "1",
                "n_children": "0", "calls_in": "0", "calls_out": "0", "dist_source": "",
                "dist_source_specific": "" if i % 2 else "1", "dist_sink": "" if i % 3 else "0",
                "pr_taint": repr(float(rng.random())) if seeds["taint"][vid] else "",
                "pr_loc": repr(float(rng.random()) + pr_loc_shift) if seeds["loc"][vid] else ""})
            srows.append([vid, nid, repr(EE.cosine(vecs[i].tolist(), qvecs[qi])), 0, 5])
        npy[f"{vid}.npy"] = EE.npy_bytes(vecs.tolist(), 4)
    ctsv = tsv(EC.CANDIDATE_COLUMNS, crows)
    (cand / "candidates.tsv").write_bytes(ctsv)
    by = {(r["vuln_id"], r["node_id"]): r for r in crows}
    vids = sorted(samples)
    trows = [dict({c: 0 for c in EC.TAINT_FLAGS}, vuln_id=v, node_id=nid,
                  kind=by[v, nid]["kind"], own_tokens=by[v, nid]["own_tokens"],
                  tokens=by[v, nid]["tokens"])
             for v in vids for nid in sorted(seeds["taint"][v])]
    lrows = [dict(vuln_id=v, node_id=nid, kind=by[v, nid]["kind"],
                  own_tokens=by[v, nid]["own_tokens"], tokens=by[v, nid]["tokens"], n_ranges=1)
             for v in vids for nid in sorted(seeds["loc"][v])]
    (cand / "seeds_taint.tsv").write_bytes(tsv(EC.TAINT_SEED_COLUMNS, trows))
    (cand / "seeds_loc.tsv").write_bytes(tsv(EC.LOC_SEED_COLUMNS, lrows))
    cmeta = SE.MT.meta_tsv({
        "n_samples": len(vids), "n_candidates": len(crows),
        "n_seeds_taint": len(trows), "n_seeds_loc": len(lrows),
        "n_seedless_taint": sum(not seeds["taint"][v] for v in vids),
        "n_seedless_loc": sum(not seeds["loc"][v] for v in vids)})
    (cand / "meta.tsv").write_bytes(cmeta)
    (embres / "similarity.tsv").write_bytes(SE.table_tsv(SE.EMB.SIM_COLUMNS, srows))
    for k, v in npy.items():
        (emb / k).write_bytes(v)
    emeta = {"candidates_sha256": sha(ctsv), "candidates_meta_sha256": sha(cmeta),
             "n_samples": len(vids), "n_nodes": len(crows), "dim": 4, "query_rows": "vuln_id"}
    emeta.update({f"npy_sha256;{k}": sha(v) for k, v in sorted(npy.items())})
    (embres / "meta.tsv").write_bytes(SE.MT.meta_tsv(emeta))
    tok = base / "tokenizer.json"
    tok.write_bytes(b'{"fake": true}')
    return {"cand": cand, "embres": embres, "emb": emb, "tok": tok,
            "tok_sha": sha(tok.read_bytes())}


def argv_of(w, out):
    return ["--candidates", str(w["cand"]), "--embeddings", str(w["embres"]),
            "--emb", str(w["emb"]), "--tokenizer", str(w["tok"]), "--out", str(out)]


def run(w, out, tok_sha=None):
    return S2.main(argv_of(w, out), counter_factory=lambda p: words,
                   expected_tokenizer_sha=tok_sha or w["tok_sha"])


def rows_of(p: Path):
    return SE.read_tsv(p)[1]


def test_script_end_to_end_deterministic(tmp_path):
    w = write_world(tmp_path)
    assert run(w, tmp_path / "o1") == 0
    assert run(w, tmp_path / "o2") == 0
    for f in S2.RESULT_FILES:
        assert (tmp_path / "o1" / f).read_bytes() == (tmp_path / "o2" / f).read_bytes()
    runs = rows_of(tmp_path / "o1" / "runs.tsv")
    assert len(runs) == 2 * len(ES.ARMS) * len(ES.BUDGETS) * len(V2.RUN_KEYS)
    assert {(r["variant"], r["tau_q"]) for r in runs} == \
        {(v, "" if q is None else str(q)) for v, q in V2.RUN_KEYS}
    sels = rows_of(tmp_path / "o1" / "selections.tsv")
    for r in runs:
        b = int(r["budget"])
        assert int(r["cost_final"]) <= b and 2 * int(r["cost_forced"]) <= b
        assert int(r["forced_cap"]) == b // 2
        n_seeds = len(DEFAULT_SEEDS[r["arm"]][r["vuln_id"]])
        assert int(r["n_seeds"]) == n_seeds
        assert int(r["n_forced"]) + int(r["n_skipped"]) == (0 if r["variant"] == "v2a"
                                                            else n_seeds)
        assert (r["tau"] == "") == (r["variant"] == "v2b")
        fin = [s for s in sels if (s["vuln_id"], s["arm"], s["budget"], s["variant"],
                                   s["tau_q"], s["algo"]) ==
               (r["vuln_id"], r["arm"], r["budget"], r["variant"], r["tau_q"], r["final"])]
        assert len(fin) == int(r["n_final"]) and all(s["final"] == "1" for s in fin)
        assert sum(int(s["cost"]) for s in fin) == int(r["cost_final"])
        assert sum(s["forced"] == "1" for s in fin) == int(r["n_forced"])
        assert all(s["forced"] == "1" for s in fin[:int(r["n_forced"])])
        seeds = [s for s in fin if s["seed"] == "1"]
        assert len(seeds) == int(r["n_seeds_final"])
        assert sum(int(s["cost"]) for s in seeds) == int(r["cost_seeds_final"])
        assert int(r["n_seeds_final"]) >= int(r["n_forced"])
    # tohumsuz örnek kolunda (V2 taint) v2 = v2a
    by = {(r["vuln_id"], r["arm"], r["budget"], r["variant"], r["tau_q"]): r for r in runs}
    drop = ("variant", "n_skipped", "forced_cap")
    for b in ES.BUDGETS:
        for q in V2.TAU_QS:
            x, y = by["V2", "taint", str(b), "v2", str(q)], by["V2", "taint", str(b), "v2a", str(q)]
            assert {k: v for k, v in x.items() if k not in drop} == \
                {k: v for k, v in y.items() if k not in drop}
    meta = dict((r["key"], r["value"]) for r in rows_of(tmp_path / "o1" / "meta.tsv"))
    assert meta["n_runs"] == str(len(runs)) and meta["main_tau_q"] == "90"
    assert meta["seeds_loc_sha256"] == sha((w["cand"] / "seeds_loc.tsv").read_bytes())
    t90 = float(meta["tau;V1;q90"])
    assert all(float(r["tau"]) == t90 for r in runs
               if r["vuln_id"] == "V1" and r["tau_q"] == "90")


def test_v2b_final_matches_v1_script_when_forced_empty(tmp_path):
    # tohumsuz kolda v2b = v1: v1 betiğinin selections satırları aynı düğümleri verir
    w = write_world(tmp_path)
    assert run(w, tmp_path / "v2") == 0
    assert SE.main(argv_of(w, tmp_path / "v1"), counter_factory=lambda p: words,
                   expected_tokenizer_sha=w["tok_sha"]) == 0
    v1 = [(r["budget"], r["algo"], r["node_id"], r["f"])
          for r in rows_of(tmp_path / "v1" / "selections.tsv")
          if (r["vuln_id"], r["arm"]) == ("V2", "taint")]
    v2b = [(r["budget"], r["algo"], r["node_id"], r["f"])
           for r in rows_of(tmp_path / "v2" / "selections.tsv")
           if (r["vuln_id"], r["arm"], r["variant"]) == ("V2", "taint", "v2b")]
    assert v1 == v2b and v1


def test_taint_outputs_unchanged_when_loc_inputs_change(tmp_path):
    w1 = write_world(tmp_path / "a")
    alt = {"taint": DEFAULT_SEEDS["taint"],
           "loc": {"V1": ["mV1.py::f2", "mV1.py::f4"], "V2": ["mV2.py::f0"]}}
    w2 = write_world(tmp_path / "b", seeds=alt, pr_loc_shift=0.25)
    assert run(w1, tmp_path / "o1") == 0
    assert run(w2, tmp_path / "o2") == 0
    for f in ("selections.tsv", "runs.tsv"):
        t1 = [r for r in rows_of(tmp_path / "o1" / f) if r["arm"] == "taint"]
        t2 = [r for r in rows_of(tmp_path / "o2" / f) if r["arm"] == "taint"]
        assert t1 == t2 and t1
        l1 = [r for r in rows_of(tmp_path / "o1" / f) if r["arm"] == "loc"]
        l2 = [r for r in rows_of(tmp_path / "o2" / f) if r["arm"] == "loc"]
        assert l1 != l2


def _rewrite_meta(w, key, value):
    p = w["cand"] / "meta.tsv"
    meta = {r["key"]: r["value"] for r in rows_of(p)}
    meta[key] = value
    blob = SE.MT.meta_tsv(meta)
    p.write_bytes(blob)
    e = w["embres"] / "meta.tsv"
    emeta = {r["key"]: r["value"] for r in rows_of(e)}
    emeta["candidates_meta_sha256"] = sha(blob)
    e.write_bytes(SE.MT.meta_tsv(emeta))


@pytest.mark.parametrize("breakage", ["tokenizer", "cand_sha", "npy_sha", "seeds_missing",
                                      "seed_not_candidate", "seed_count", "seedless_count",
                                      "seed_header", "meta_sha"])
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
    elif breakage == "seeds_missing":
        (w["cand"] / "seeds_loc.tsv").unlink()
    elif breakage == "seed_not_candidate":
        p = w["cand"] / "seeds_taint.tsv"
        p.write_bytes(p.read_bytes().replace(b"mV1.py::f3", b"mV1.py::f9"))
    elif breakage == "seed_count":
        _rewrite_meta(w, "n_seeds_loc", "5")
    elif breakage == "seedless_count":
        _rewrite_meta(w, "n_seedless_taint", "0")
    elif breakage == "seed_header":
        p = w["cand"] / "seeds_loc.tsv"
        p.write_bytes(p.read_bytes().replace(b"n_ranges", b"ranges", 1))
    elif breakage == "meta_sha":
        p = w["cand"] / "meta.tsv"
        p.write_bytes(p.read_bytes() + b"x\ty\n")
    out = tmp_path / "out"
    assert run(w, out, tok_sha) == 2
    assert "HATA" in capsys.readouterr().err
    assert not out.exists()


def test_does_not_read_forbidden_inputs_and_v1_untouched():
    src = (ROOT / "scripts" / "select_evidence_v2.py").read_text(encoding="utf-8").split('"""', 2)[2]
    mod = (ROOT / "aegis" / "evidence_select_v2.py").read_text(encoding="utf-8").split('"""', 2)[2]
    for bad in ("seeds_loc", "pr_loc", "coverage.tsv", "payload_expr", "open(", "read_bytes"):
        assert bad not in mod
    # betik loc kolu için seeds_loc'u okur (SB.SEED_FILES); taint bağımsızlığı
    # test_taint_outputs_unchanged_when_loc_inputs_change'de davranışla sınanır
    for bad in ("coverage.tsv", "payload_expr", "data/variants", "seeds_loc.tsv", "pr_loc"):
        assert bad not in src
    # varsayılan çıktı dizini v1'inkinden ayrı
    assert 'default=res_dir / "evidence_select_v2"' in src
    assert '"evidence_select")' not in src
