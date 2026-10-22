"""Hafta 7 iş 4: tamsayı programlama ve eniyilik boşluğu."""
import importlib.util
from pathlib import Path

import numpy as np
import pulp
import pytest

from aegis import evidence_ip as IP
from aegis import evidence_select as ES

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


IPS = _load("solve_evidence_ip", ROOT / "scripts" / "solve_evidence_ip.py")
TS = _load("_test_evidence_select", ROOT / "tests" / "test_evidence_select.py")
SE = IPS.SE
words = TS.words


def random_instance(rng, n, cost_hi=6, zero_frac=0.0):
    inst = TS.random_instance(rng, n, cost_hi=cost_hi)
    if zero_frac:
        mask = rng.random((n, n)) < zero_frac
        mask = np.triu(mask, 1)
        mask = mask | mask.T
        inst.sim[mask] = 0.0
    return inst


# ------------------------------------------------------------------ durum sınıflaması
def test_classify_codes():
    assert IP.classify(1, 1) == IP.ST_OPTIMAL
    assert IP.classify(1, 2) == IP.ST_TIME_LIMIT
    assert IP.classify(0, 0) == IP.ST_NO_SOLUTION
    for bad in ((-1, -1), (-2, -2), (-3, 0), (0, 1), (1, 0)):
        with pytest.raises(IP.IPError):
            IP.classify(*bad)


@pytest.mark.parametrize("line,expected", [
    ("Optimal - objective value 3.25", IP.ST_OPTIMAL),
    ("Stopped on time - objective value 3.25", IP.ST_TIME_LIMIT),
    ("Stopped on time", IP.ST_NO_SOLUTION),
])
def test_pulp_cbc_solution_header_mapping(tmp_path, line, expected):
    # pulp 2.9'un CBC çözüm dosyası okuyucusu: süre sınırında eldeki çözüm varsa
    # LpStatus 1 ("Optimal") döner, ayrım yalnız sol_status'ta
    p = tmp_path / "x.sol"
    p.write_text(line + "\n", encoding="utf-8")
    status, sol_status = pulp.PULP_CBC_CMD().get_status(str(p))
    assert IP.classify(status, sol_status) == expected


def test_default_solver_serial_with_time_limit():
    # "-threads 1" gömülü Windows CBC 2.10.3'te dallanmada kilitleniyor; seri varsayılan
    s = IP.default_solver()
    assert isinstance(s, pulp.PULP_CBC_CMD) and s.timeLimit == IP.TIME_LIMIT == 300
    assert s.optionsDict.get("threads") is None and not s.optionsDict.get("warmStart")
    assert all("threads" not in o for o in s.getOptions())


# ------------------------------------------------------------------ model
def test_model_variables_only_for_positive_sim_and_affordable():
    rng = np.random.default_rng(5)
    inst = random_instance(rng, 6, zero_frac=0.4)
    inst.cost[2] = 1000  # sığmaz
    m = IP.build_model(inst, 10)
    assert m.feasible == [v for v in range(6) if v != 2]
    assert set(m.x) == set(m.feasible)
    exp = [(u, v) for u in range(6) for v in m.feasible if inst.sim[u, v] > 0]
    assert m.pairs == exp and set(m.y) == set(exp)
    assert all(v != 2 for _, v in m.pairs)
    assert any(inst.sim[u, v] == 0 for u in range(6) for v in m.feasible)  # sıfırlar elendi
    names = [v.name for v in m.prob.variables()]
    m2 = IP.build_model(inst, 10)
    assert names == [v.name for v in m2.prob.variables()]
    assert list(m.prob.constraints) == list(m2.prob.constraints)
    assert "budget" in m.prob.constraints and f"l_0_{m.feasible[0]}" in m.prob.constraints


# ------------------------------------------------------------------ gerçek CBC
@pytest.mark.parametrize("seed", range(6))
def test_cbc_matches_brute_force(seed):
    rng = np.random.default_rng(100 + seed)
    n = 7 + seed % 3
    inst = random_instance(rng, n, zero_frac=0.3 if seed % 2 else 0.0)
    total = int(inst.cost.sum())
    for b in (3, total // 2, total - 1):
        r = IP.solve(inst, b)
        opt, _ = ES.brute_force(inst, b)
        assert r.status == IP.ST_OPTIMAL and not r.trivial
        assert r.f == pytest.approx(opt, abs=1e-6)
        assert abs(r.f - r.objective) <= IP.OBJ_TOL
        assert r.cost <= b and r.cost == inst.cost_of(r.nodes)
        res, final = ES.select_all(inst, b)
        assert r.f >= res[final].f - IP.OPT_TOL and r.f >= res["cb"].f - IP.OPT_TOL
        assert r.nodes == sorted(r.nodes)


def test_trivial_budget_reaches_f_all():
    inst = random_instance(np.random.default_rng(9), 6)
    r = IP.solve(inst, int(inst.cost.sum()))
    assert r.trivial and r.status == IP.ST_OPTIMAL
    assert r.f == pytest.approx(inst.f_all(), abs=1e-9)
    r = IP.solve(inst, int(inst.cost.sum()) - 1)
    assert not r.trivial


def test_nothing_affordable_gives_empty_optimum():
    inst = random_instance(np.random.default_rng(2), 4)
    r = IP.solve(inst, 0)
    assert r.status == IP.ST_OPTIMAL and r.nodes == [] and r.f == 0.0 and r.n_x == 0


# ------------------------------------------------------------------ sahte çözücü
class FakeSolver(pulp.LpSolver):
    """Verilen kümeyi x olarak, en iyi karşılayanı y olarak yazar; durumu dayatır."""

    def __init__(self, chosen, status, sol_status, y_bonus=False):
        # chosen=None: modeldeki (sığan) en küçük indisli x
        super().__init__(msg=False)
        self.chosen, self.st, self.sst, self.y_bonus = chosen, status, sol_status, y_bonus

    def actualSolve(self, lp, **kw):
        if self.st == 0:
            lp.assignStatus(self.st, self.sst)
            return self.st
        by_name = {v.name: v for v in lp.variables()}
        if self.chosen is None:
            self.chosen = {min(int(n[2:]) for n in by_name if n.startswith("x_"))}
        self.chosen = set(self.chosen)
        best: dict[int, tuple[float, str]] = {}
        for name, var in by_name.items():
            if name.startswith("x_"):
                var.varValue = 1.0 if int(name[2:]) in self.chosen else 0.0
            elif name.startswith("y_"):
                var.varValue = 0.0
                u, v = map(int, name[2:].split("_"))
                if v in self.chosen:
                    coef = lp.objective[var]
                    if u not in best or coef > best[u][0]:
                        best[u] = (coef, name)
        for _, name in best.values():
            by_name[name].varValue = 1.0
        if self.y_bonus:  # seçilmemiş düğüme y = 1: amaç f'ten büyük olur
            for name, var in by_name.items():
                if name.startswith("y_") and int(name.split("_")[2]) not in self.chosen:
                    var.varValue = 1.0
                    break
        lp.assignStatus(self.st, self.sst)
        return self.st


def test_fake_time_limit_result_is_flagged_and_read():
    inst = random_instance(np.random.default_rng(4), 6)
    r = IP.solve(inst, 10**6, lambda: FakeSolver([1, 3], 1, 2))
    assert r.status == IP.ST_TIME_LIMIT and (r.lp_status, r.sol_status) == (1, 2)
    assert r.nodes == [1, 3] and r.f == pytest.approx(inst.f([1, 3]))
    assert abs(r.objective - r.f) <= IP.OBJ_TOL


def test_fake_no_solution():
    inst = random_instance(np.random.default_rng(4), 5)
    r = IP.solve(inst, 10, lambda: FakeSolver([], 0, 0))
    assert r.status == IP.ST_NO_SOLUTION and r.nodes == [] and r.f is None
    assert r.objective is None


def test_fake_inconsistent_objective_and_over_budget_raise():
    inst = random_instance(np.random.default_rng(4), 6)
    with pytest.raises(IP.IPError, match="tutmuyor"):
        IP.solve(inst, 10**6, lambda: FakeSolver([0], 1, 1, y_bonus=True))
    b = int(inst.cost[0] + inst.cost[1]) - 1
    with pytest.raises(IP.IPError, match="bütçe"):
        IP.solve(inst, b, lambda: FakeSolver([0, 1], 1, 1))
    with pytest.raises(IP.IPError, match="durum"):
        IP.solve(inst, 10**6, lambda: FakeSolver([0], -1, -1))


def test_gap():
    assert IP.gap(10.0, 9.0) == pytest.approx(0.1)
    assert IP.gap(0.0, 0.0) is None


# ------------------------------------------------------------------ betik
def make_world(base: Path, samples=None):
    w = TS.write_world(base, samples=samples)
    w["sel"] = base / "sel"
    assert SE.main(["--candidates", str(w["cand"]), "--embeddings", str(w["embres"]),
                    "--emb", str(w["emb"]), "--tokenizer", str(w["tok"]),
                    "--out", str(w["sel"])],
                   counter_factory=lambda p: words, expected_tokenizer_sha=w["tok_sha"]) == 0
    return w


def run(w, out, solver_factory=IP.default_solver, tok_sha=None):
    argv = ["--candidates", str(w["cand"]), "--embeddings", str(w["embres"]),
            "--emb", str(w["emb"]), "--tokenizer", str(w["tok"]), "--select", str(w["sel"]),
            "--out", str(out)]
    return IPS.main(argv, counter_factory=lambda p: words,
                    expected_tokenizer_sha=tok_sha or w["tok_sha"],
                    solver_factory=solver_factory)


def rows_of(p: Path):
    return IPS.read_tsv(p)[1]


def summ_of(p: Path):
    return {(r["scope"], r["key"]): (r["numerator"], r["denominator"]) for r in rows_of(p)}


def test_script_end_to_end_deterministic(tmp_path):
    w = make_world(tmp_path)
    assert run(w, tmp_path / "o1") == 0
    assert run(w, tmp_path / "o2") == 0
    for f in IPS.RESULT_FILES:
        assert (tmp_path / "o1" / f).read_bytes() == (tmp_path / "o2" / f).read_bytes()
    assert IPS.main(["--out", str(tmp_path / "o1"), "--compare", str(tmp_path / "o2")]) == 0
    runs = rows_of(tmp_path / "o1" / "runs.tsv")
    sel_runs = {(r["vuln_id"], r["arm"], r["budget"]): r
                for r in rows_of(w["sel"] / "runs.tsv")}
    sels = rows_of(tmp_path / "o1" / "selections.tsv")
    assert len(runs) == 2 * len(ES.ARMS) * len(ES.BUDGETS)
    for r in runs:
        k = (r["vuln_id"], r["arm"], r["budget"])
        assert r["status"] == "optimal" and r["f_bf"] != ""
        assert float(r["f_ip"]) == pytest.approx(float(r["f_bf"]), abs=1e-6)
        assert float(r["f_ip"]) >= float(sel_runs[k]["f_final"]) - 1e-9
        assert r["f_final"] == sel_runs[k]["f_final"]
        assert float(r["gap_final"]) >= -1e-12 and r["inc_ratio_final"] == ""
        assert int(r["cost_ip"]) <= int(r["budget"])
        mine = [s for s in sels if (s["vuln_id"], s["arm"], s["budget"]) == k]
        assert len(mine) == int(r["n_ip"])
        assert sum(int(s["cost"]) for s in mine) == int(r["cost_ip"])
        assert sum(int(s["in_final"]) for s in mine) == int(r["n_common"])
        tot = sum(int(x["cost"]) for x in rows_of(w["sel"] / "weights.tsv")
                  if (x["vuln_id"], x["arm"]) == k[:2])
        assert r["trivial"] == str(int(tot <= int(r["budget"])))
    summ = summ_of(tmp_path / "o1" / "summary.tsv")
    for arm in ES.ARMS:
        for b in ES.BUDGETS:
            assert summ[("ALL", f"status=optimal;arm={arm};B={b}")] == ("2", "2")
            assert summ[("ALL", f"final_at_opt;arm={arm};B={b}")][1] == "2"
    meta = dict((r["key"], r["value"]) for r in rows_of(tmp_path / "o1" / "meta.tsv"))
    assert meta["n_runs"] == "12" and meta["n_small"] == "2" and meta["pulp_version"] == "2.9.0"
    assert meta["select_runs_sha256"] and meta["evidence_ip_sha256"]
    timing = rows_of(tmp_path / "o1" / "timing.tsv")
    assert len(timing) == 12


def test_script_only_small_samples(tmp_path, monkeypatch):
    w = make_world(tmp_path)  # V1: 5 düğüm, V2: 3 düğüm
    monkeypatch.setattr(IP, "SMALL_MAX", 4)
    assert run(w, tmp_path / "o") == 0
    runs = rows_of(tmp_path / "o" / "runs.tsv")
    assert {r["vuln_id"] for r in runs} == {"V2"} and len(runs) == 6
    meta = dict((r["key"], r["value"]) for r in rows_of(tmp_path / "o" / "meta.tsv"))
    assert meta["small_samples"] == "V2" and meta["n_samples"] == "2"


def test_script_time_limit_counted_not_as_gap(tmp_path):
    w = make_world(tmp_path)
    assert run(w, tmp_path / "o", solver_factory=lambda: FakeSolver(None, 1, 2)) == 0
    runs = rows_of(tmp_path / "o" / "runs.tsv")
    for r in runs:
        assert r["status"] == "time_limit" and r["gap_final"] == "" and r["gap_cb"] == ""
        assert float(r["inc_ratio_final"]) == pytest.approx(float(r["f_final"]) /
                                                            float(r["f_ip"]))
    summ = summ_of(tmp_path / "o" / "summary.tsv")
    assert summ[("ALL", "status=time_limit;arm=loc;B=2000")] == ("2", "2")
    assert summ[("ALL", "final_at_opt;arm=loc;B=2000")] == ("0", "0")


def test_script_no_solution(tmp_path):
    w = make_world(tmp_path)
    assert run(w, tmp_path / "o", solver_factory=lambda: FakeSolver([], 0, 0)) == 0
    runs = rows_of(tmp_path / "o" / "runs.tsv")
    assert all(r["status"] == "no_solution" and r["f_ip"] == "" and r["n_ip"] == "0"
               for r in runs)
    assert rows_of(tmp_path / "o" / "selections.tsv") == []


def test_script_suboptimal_optimal_claim_exits_2(tmp_path, capsys):
    # "optimal" diye dönen ama açgözlüden kötü çözüm: OPT >= f_final denetimi
    w = make_world(tmp_path)
    assert run(w, tmp_path / "o", solver_factory=lambda: FakeSolver(None, 1, 1)) == 2
    err = capsys.readouterr().err
    assert "HATA" in err and "OPT" in err
    assert not (tmp_path / "o").exists()


def _edit_tsv(p: Path, key_col: str, key_val: str, col: str, val: str):
    h, rows = IPS.read_tsv(p)
    for r in rows:
        if r[key_col] == key_val:
            r[col] = val
            break
    p.write_bytes(IPS.table_tsv(h, [[r[c] for c in h] for r in rows]))


@pytest.mark.parametrize("breakage", ["select_code_sha", "select_input_sha", "runs_value",
                                      "runs_missing", "runs_count", "runs_header",
                                      "cand_sha", "tokenizer"])
def test_input_checks_exit_2_and_write_nothing(tmp_path, breakage, capsys):
    w = make_world(tmp_path)
    tok_sha = None
    meta_p, runs_p = w["sel"] / "meta.tsv", w["sel"] / "runs.tsv"
    if breakage == "select_code_sha":
        _edit_tsv(meta_p, "key", "evidence_select_sha256", "value", "0" * 64)
    elif breakage == "select_input_sha":
        _edit_tsv(meta_p, "key", "similarity_sha256", "value", "0" * 64)
    elif breakage == "runs_value":
        h, rows = IPS.read_tsv(runs_p)
        rows[0]["f_final"] = repr(float(rows[0]["f_final"]) + 1e-12)
        runs_p.write_bytes(IPS.table_tsv(h, [[r[c] for c in h] for r in rows]))
    elif breakage == "runs_missing":
        runs_p.unlink()
    elif breakage == "runs_count":
        h, rows = IPS.read_tsv(runs_p)
        runs_p.write_bytes(IPS.table_tsv(h, [[r[c] for c in h] for r in rows[:-1]]))
    elif breakage == "runs_header":
        runs_p.write_bytes(runs_p.read_bytes().replace(b"f_final", b"ffinal", 1))
    elif breakage == "cand_sha":
        p = w["cand"] / "candidates.tsv"
        p.write_bytes(p.read_bytes().replace(b"\tfunction\t", b"\tmethod\t", 1))
    elif breakage == "tokenizer":
        tok_sha = "0" * 64
    out = tmp_path / "out"
    assert run(w, out, tok_sha=tok_sha) == 2
    assert "HATA" in capsys.readouterr().err
    assert not out.exists()


def test_compare_reports_objective_difference(tmp_path, capsys):
    w = make_world(tmp_path)
    assert run(w, tmp_path / "o1") == 0
    assert run(w, tmp_path / "o2") == 0
    p = tmp_path / "o2" / "runs.tsv"
    h, rows = IPS.read_tsv(p)
    rows[0]["f_ip"] = repr(float(rows[0]["f_ip"]) + 1e-3)
    p.write_bytes(IPS.table_tsv(h, [[r[c] for c in h] for r in rows]))
    assert IPS.main(["--out", str(tmp_path / "o1"), "--compare", str(tmp_path / "o2")]) == 1
    # eşit amaçlı farklı seçim hata değil, sayılır
    rows[0]["f_ip"] = repr(float(rows[0]["f_ip"]) - 1e-3)
    p.write_bytes(IPS.table_tsv(h, [[r[c] for c in h] for r in rows]))
    sp = tmp_path / "o2" / "selections.tsv"
    sh, srows = IPS.read_tsv(sp)
    srows[0]["node_id"] = "başka"
    sp.write_bytes(IPS.table_tsv(sh, [[r[c] for c in sh] for r in srows]))
    capsys.readouterr()
    assert IPS.main(["--out", str(tmp_path / "o1"), "--compare", str(tmp_path / "o2")]) == 0
    assert "eşit amaçlı seçim farkı 1" in capsys.readouterr().out


def test_script_does_not_read_forbidden_inputs():
    src = (ROOT / "scripts" / "solve_evidence_ip.py").read_text(encoding="utf-8").split('"""', 2)[2]
    mod = (ROOT / "aegis" / "evidence_ip.py").read_text(encoding="utf-8").split('"""', 2)[2]
    for bad in ("seeds_loc", "coverage.tsv", "payload_expr", "open(", "read_bytes"):
        assert bad not in mod
    for bad in ("seeds_loc.tsv", "coverage.tsv", "payload_expr", "data/variants", "warmStart"):
        assert bad not in src
