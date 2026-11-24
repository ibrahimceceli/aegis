"""Hafta 7 iş 6: çevrimdışı değerlendirme (düzeltme satırı kapsaması, kesin işaret testi)."""
import hashlib
import importlib.util
import json
from fractions import Fraction
from math import comb
from pathlib import Path

import pytest

from aegis import evidence_eval as EV
from aegis import evidence_select as ES

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


EVS = _load("evaluate_evidence", ROOT / "scripts" / "evaluate_evidence.py")
TB = _load("test_evidence_baselines_world", ROOT / "tests" / "test_evidence_baselines.py")
SE, IPS, SB = EVS.SE, EVS.IPS, EVS.SB


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def crow(nid, path, s, e, depth):
    return {"node_id": nid, "path": path, "start": str(s), "end": str(e), "depth": str(depth)}


def cov_row(path, a, b, node_id, status="covered"):
    return {"path": path, "a": str(a), "b": str(b), "status": status, "node_id": node_id}


# a.py: modül 1-40; sınıf C 5-30 (dekoratörlü m 8-12, n 13-30, n'nin içinde g 20-25)
NESTED = [crow("a.py", "a.py", 1, 40, 0), crow("a.py::C", "a.py", 5, 30, 1),
          crow("a.py::C.m", "a.py", 8, 12, 2), crow("a.py::C.n", "a.py", 13, 30, 2),
          crow("a.py::C.n.<locals>.g", "a.py", 20, 25, 3), crow("b.py", "b.py", 1, 3, 0)]


# ------------------------------------------------------------------ satır sahibi
@pytest.mark.parametrize("line,owner", [
    (1, "a.py"), (4, "a.py"), (5, "a.py::C"), (7, "a.py::C"), (8, "a.py::C.m"),
    (12, "a.py::C.m"), (13, "a.py::C.n"), (19, "a.py::C.n"), (20, "a.py::C.n.<locals>.g"),
    (25, "a.py::C.n.<locals>.g"), (26, "a.py::C.n"), (30, "a.py::C.n"), (31, "a.py")])
def test_owner_is_innermost_node(line, owner):
    assert EV.owner_of(EV.spans_of(NESTED), "a.py", line).node_id == owner


def test_owner_errors():
    spans = EV.spans_of(NESTED)
    with pytest.raises(EV.EvalError, match="içeren düğüm yok"):
        EV.owner_of(spans, "a.py", 41)
    with pytest.raises(EV.EvalError, match="içeren düğüm yok"):
        EV.owner_of(spans, "z.py", 1)
    twin = NESTED + [crow("a.py::C.m2", "a.py", 10, 14, 2)]  # aynı derinlikte çakışma
    with pytest.raises(EV.EvalError, match="belirsiz"):
        EV.owner_of(EV.spans_of(twin), "a.py", 11)
    skew = [crow("a.py", "a.py", 1, 40, 0), crow("a.py::C", "a.py", 5, 30, 1),
            crow("a.py::X", "a.py", 25, 35, 2)]  # zincir dışı
    with pytest.raises(EV.EvalError, match="iç içe değil"):
        EV.owner_of(EV.spans_of(skew), "a.py", 28)


def test_build_target_dedupes_lines_and_checks_range_node():
    rows = [cov_row("a.py", 18, 22, "a.py::C.n"), cov_row("a.py", 21, 21, "a.py::C.n.<locals>.g"),
            cov_row("b.py", 2, 2, "b.py")]
    t = EV.build_target("V", NESTED, rows)
    assert len(t.ranges) == 3
    assert t.lines == [("a.py", x) for x in range(18, 23)] + [("b.py", 2)]
    assert t.owner[("a.py", 19)] == "a.py::C.n" and t.owner[("a.py", 20)] == "a.py::C.n.<locals>.g"
    # aralığın düğümü aralığı içermiyor
    with pytest.raises(EV.EvalError, match="içermiyor"):
        EV.build_target("V", NESTED, [cov_row("a.py", 7, 9, "a.py::C.m")])
    # sahip aralığın düğümünün dışında (aralık düğümü modül, sahip daha iç: geçerli)
    assert EV.build_target("V", NESTED, [cov_row("a.py", 7, 9, "a.py::C")]).owner[
        ("a.py", 9)] == "a.py::C.m"
    with pytest.raises(EV.EvalError, match="covered değil"):
        EV.build_target("V", NESTED, [cov_row("a.py", 7, 9, "a.py::C", status="unparsed")])
    with pytest.raises(EV.EvalError, match="geçersiz aralık"):
        EV.build_target("V", NESTED, [cov_row("a.py", 9, 7, "a.py::C")])
    with pytest.raises(EV.EvalError, match="değişen aralık yok"):
        EV.build_target("V", NESTED, [])


# ------------------------------------------------------------------ kapsama
def target3():
    # aralık 1: a.py 4-5 (sahipler a.py, a.py::C); aralık 2: a.py 9 (C.m); aralık 3: b.py 2
    return EV.build_target("V", NESTED, [cov_row("a.py", 4, 5, "a.py"),
                                         cov_row("a.py", 9, 9, "a.py::C.m"),
                                         cov_row("b.py", 2, 2, "b.py")])


def test_node_coverage_three_levels():
    t = target3()
    c = EV.node_coverage(t, ["a.py::C", "a.py::C.m"])
    assert (c.lines_covered, c.lines_total, c.ranges_covered, c.ranges_total) == (2, 4, 1, 3)
    assert (c.sample_any, c.sample_all) == (1, 0)
    # ata seçmek iç düğümün satırını kapsamaz (sahip en iç düğüm)
    c = EV.node_coverage(t, ["a.py"])
    assert (c.lines_covered, c.ranges_covered, c.sample_any) == (1, 0, 0)
    c = EV.node_coverage(t, ["a.py", "a.py::C", "a.py::C.m", "b.py"])
    assert (c.lines_covered, c.ranges_covered, c.sample_any, c.sample_all) == (4, 3, 1, 1)


def test_empty_selection_coverage_is_zero():
    c = EV.node_coverage(target3(), [])
    assert (c.lines_covered, c.lines_total, c.ranges_covered, c.sample_any, c.sample_all) == \
        (0, 4, 0, 0, 0)


def test_span_coverage_by_line_ranges():
    t = target3()
    c = EV.span_coverage(t, [("a.py", 5, 9), ("c.py", 1, 100)])
    assert (c.lines_covered, c.ranges_covered, c.sample_any, c.sample_all) == (2, 1, 1, 0)
    c = EV.span_coverage(t, [("a.py", 1, 40), ("b.py", 2, 2)])
    assert (c.lines_covered, c.ranges_covered, c.sample_all) == (4, 3, 1)
    assert EV.span_coverage(t, []).lines_covered == 0


# ------------------------------------------------------------------ işaret testi
@pytest.mark.parametrize("w,l,p", [
    (0, 0, Fraction(1)), (1, 0, Fraction(1)), (3, 0, Fraction(1, 4)), (5, 0, Fraction(1, 16)),
    (1, 4, Fraction(3, 8)),      # n=5: 2*(1+5)/32
    (6, 1, Fraction(1, 8)),      # n=7: 2*(1+7)/128
    (2, 2, Fraction(1)),         # 2*(1+4+6)/16 > 1
    (9, 1, Fraction(11, 512)),   # n=10: 2*(1+10)/1024
    (8, 2, Fraction(7, 64)),     # n=10: 2*(1+10+45)/1024
])
def test_sign_test_matches_hand_calculation(w, l, p):
    assert EV.sign_test(w, l) == p
    assert EV.sign_test(l, w) == p


def test_sign_test_against_binomial_sum():
    for n in range(0, 15):
        for w in range(n + 1):
            k = min(w, n - w)
            want = min(Fraction(1), Fraction(2 * sum(comb(n, i) for i in range(k + 1)), 2 ** n))
            assert EV.sign_test(w, n - w) == (want if n else 1)
    with pytest.raises(EV.EvalError):
        EV.sign_test(-1, 2)


def test_paired_drops_ties_from_sign_test():
    def c(x):
        return EV.Coverage(x, 10, 0, 1)
    a = {"v1": c(5), "v2": c(3), "v3": c(4), "v4": c(4), "v5": c(9), "only_a": c(10)}
    b = {"v1": c(2), "v2": c(3), "v3": c(4), "v4": c(6), "v5": c(1), "only_b": c(0)}
    p = EV.paired(a, b)
    assert (p.n, p.wins, p.ties, p.losses, p.n_test) == (5, 2, 2, 1, 3)
    assert p.p == EV.sign_test(2, 1) == Fraction(1)
    more_ties = dict(a, v6=c(1), v7=c(7))
    p2 = EV.paired(more_ties, dict(b, v6=c(1), v7=c(7)))
    assert (p2.ties, p2.p) == (4, p.p)
    with pytest.raises(EV.EvalError, match="satır sayısı"):
        EV.paired({"v": EV.Coverage(1, 3, 0, 1)}, {"v": EV.Coverage(1, 4, 0, 1)})


def test_verdicts_and_median():
    P = EV.Paired
    assert EV.verdict_more_wins(P(5, 3, 0, 2, Fraction(1))) == EV.VERDICT_YES
    assert EV.verdict_more_wins(P(5, 2, 1, 2, Fraction(1))) == EV.VERDICT_NO
    assert EV.verdict_strict_lowest({"final": 3, "topk": 2, "whole_file": 1}, "whole_file") == \
        EV.VERDICT_YES
    assert EV.verdict_strict_lowest({"final": 3, "topk": 1, "whole_file": 1}, "whole_file") == \
        EV.VERDICT_NO
    alpha = Fraction(5, 100)
    assert EV.verdict_not_significant(P(9, 1, 8, 0, Fraction(1)), alpha) == EV.VERDICT_YES
    assert EV.verdict_not_significant(P(9, 9, 0, 0, Fraction(1, 256)), alpha) == EV.VERDICT_NO
    assert EV.verdict_not_significant(P(1, 0, 0, 0, alpha), alpha) == EV.VERDICT_YES
    assert EV.median([3, 1, 2]) == 2.0 and EV.median([4, 1, 2, 3]) == 2.5
    assert EV.median([]) is None


# ------------------------------------------------------------------ betik: dünya
LOC_SEEDS = {"V1": ["a.py", "a.py::f"], "V2": ["m.py::y"]}
COVERAGE_HEADER = ("vuln_id", "path", "a", "b", "file_status", "status", "node_id",
                   "node_kind", "tokens", "own_tokens", "calls_in", "calls_out")
# V1: a.py 1-3 (sahipler a.py, a.py::f), a.py 9-10 (a.py::f); V2: m.py 12, m.py 15-16
RANGES = [("V1", "a.py", 1, 3, "a.py"), ("V1", "a.py", 9, 10, "a.py::f"),
          ("V2", "m.py", 12, 12, "m.py::y"), ("V2", "m.py", 15, 16, "m.py::y")]
DIRECT = {"V1": [["a.py", 2, 10]], "V2": [["m.py", 11, 30]], "V9": [["z.py", 1, 2]]}


def _rewrite_meta(p: Path, updates: dict) -> tuple[bytes, bytes]:
    old = p.read_bytes()
    _, rows = SB.read_tsv(p)
    meta = {r["key"]: r["value"] for r in rows}
    meta.update(updates)
    p.write_bytes(SB.MT.meta_tsv(meta))
    return old, p.read_bytes()


def make_world(base: Path, ranges=RANGES, direct=DIRECT) -> dict:
    seeds = {"taint": TB.DEFAULT_SEEDS["taint"], "loc": LOC_SEEDS}
    w = TB.write_world(base, seeds=seeds)
    cov = SB.table_tsv(COVERAGE_HEADER, [[v, p, a, b, "parsed", (st or ["covered"])[0], n,
                                          "function", 1, 1, 0, 0] for v, p, a, b, n, *st in ranges])
    w["coverage"] = base / "coverage.tsv"
    w["coverage"].write_bytes(cov)
    # iş 1 meta'sı coverage sha'sını taşısın; iş 2 meta'sındaki zincir güncellensin
    old, new = _rewrite_meta(w["cand"] / "meta.tsv", {"coverage_sha256": sha(cov)})
    TB._edit(w["embres"] / "meta.tsv", sha(old).encode(), sha(new).encode())
    lines = [json.dumps({"vuln_id": v, "prompt_version": "direct-v2",
                         "context_strategy": "whole_files", "context": ctx,
                         "est_prompt_tokens": 100 * (i + 1), "max_new_tokens": 1,
                         "messages": []}) for i, (v, ctx) in enumerate(direct.items())]
    w["prompts"] = base / "prompts.jsonl"
    w["prompts"].write_bytes(("\n".join(lines) + "\n").encode("utf-8"))  # LF, platformdan bağımsız
    common = ["--candidates", str(w["cand"]), "--embeddings", str(w["embres"]),
              "--emb", str(w["emb"]), "--tokenizer", str(w["tok"])]
    w["select"], w["ip"], w["baselines"] = base / "sel", base / "ip", base / "base"
    kw = dict(counter_factory=lambda p: TB.words, expected_tokenizer_sha=w["tok_sha"])
    assert SE.main(common + ["--out", str(w["select"])], **kw) == 0
    assert IPS.main(common + ["--select", str(w["select"]), "--out", str(w["ip"])], **kw) == 0
    assert SB.main(common + ["--graphs", str(w["graphs"]), "--paths", str(w["paths"]),
                             "--sanitizers", str(w["san"]), "--out", str(w["baselines"])],
                   **kw) == 0
    w["common"] = common
    return w


def evaluate(w, out, *extra, cov_sha=None, prompts_sha=None, tok_sha=None):
    argv = w["common"] + [
        "--graphs", str(w["graphs"]), "--paths", str(w["paths"]), "--sanitizers", str(w["san"]),
        "--select", str(w["select"]), "--ip", str(w["ip"]), "--baselines", str(w["baselines"]),
        "--coverage", str(w["coverage"]), "--prompts", str(w["prompts"]), "--out", str(out),
        *extra]
    return EVS.main(argv, counter_factory=lambda p: TB.words,
                    expected_tokenizer_sha=tok_sha or w["tok_sha"],
                    expected_coverage_sha=cov_sha or sha(w["coverage"].read_bytes()),
                    expected_prompts_sha=prompts_sha or sha(w["prompts"].read_bytes()))


def rows_of(p: Path):
    return SB.read_tsv(p)[1]


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    base = tmp_path_factory.mktemp("w")
    w = make_world(base)
    o1, o2 = base / "o1", base / "o2"
    for o in (o1, o2):
        assert evaluate(w, o, "--criteria-only") == 0
        assert evaluate(w, o) == 0
    w["o1"], w["o2"] = o1, o2
    return w


# ------------------------------------------------------------------ betik: CRITERIA.md
def test_criteria_contains_registered_hypotheses_verbatim():
    text = EVS.criteria_text()
    # Onaylı metin Kararlar'da; kapanmış kararlar 2026-11-24'te STATUS_arsiv.md'ye taşındı.
    status = "\n".join(
        (ROOT / name).read_text(encoding="utf-8") for name in ("STATUS.md", "STATUS_arsiv.md")
    )
    for h, t in EVS.HYPOTHESES:
        assert f"**{h}** {t}" in text
        assert f"**{h}** {t}" in status
    assert "hepsi `taint` kolu, B=6 000, 32 örnekte eşleşmiş satır kapsaması" in status
    assert "Hepsi `taint` kolu, B=6 000, 32 örnekte eşleşmiş satır kapsaması." in text


def test_criteria_only_writes_only_criteria_and_guards(tmp_path, capsys):
    out = tmp_path / "out"
    assert EVS.main(["--criteria-only", "--out", str(out),
                     "--candidates", str(tmp_path / "yok")]) == 0  # girdi okunmaz
    assert sorted(p.name for p in out.iterdir()) == ["CRITERIA.md"]
    assert (out / "CRITERIA.md").read_bytes() == EVS.criteria_text().encode("utf-8")
    assert EVS.main(["--criteria-only", "--out", str(out)]) == 0  # aynı içerik: sorun yok
    (out / "CRITERIA.md").write_bytes(b"baska\n")
    assert EVS.main(["--criteria-only", "--out", str(out)]) == 2
    assert "farklı" in capsys.readouterr().err
    assert (out / "CRITERIA.md").read_bytes() == b"baska\n"
    assert EVS.main(["--criteria-only", "--out", str(out), "--force"]) == 0
    assert (out / "CRITERIA.md").read_bytes() == EVS.criteria_text().encode("utf-8")


def test_measurement_stops_when_criteria_missing_or_different(world, tmp_path, capsys):
    out = tmp_path / "out"
    assert evaluate(world, out) == 2  # CRITERIA.md yok
    assert "yok" in capsys.readouterr().err and not out.exists()
    out.mkdir()
    (out / "CRITERIA.md").write_bytes(EVS.criteria_text().encode("utf-8") + b"ek\n")
    assert evaluate(world, out) == 2
    assert "farklı" in capsys.readouterr().err
    assert sorted(p.name for p in out.iterdir()) == ["CRITERIA.md"]
    assert evaluate(world, out, "--force") == 0
    assert (out / "CRITERIA.md").read_bytes() == EVS.criteria_text().encode("utf-8")
    assert sorted(p.name for p in out.iterdir()) == sorted(EVS.ALL_FILES)


# ------------------------------------------------------------------ betik: ölçüm
def test_outputs_deterministic_except_timing(world):
    for f in EVS.RESULT_FILES:
        assert (world["o1"] / f).read_bytes() == (world["o2"] / f).read_bytes(), f
    assert sorted(p.name for p in world["o1"].iterdir()) == sorted(EVS.ALL_FILES)
    meta = {r["key"]: r["value"] for r in rows_of(world["o1"] / "meta.tsv")}
    assert meta["criteria_sha256"] == sha(EVS.criteria_text().encode("utf-8"))
    assert meta["n_ranges"] == "4" and meta["n_lines"] == "8" and meta["n_small"] == "2"
    for k in ("coverage_sha256", "prompts_sha256", "select_selections_sha256",
              "ip_runs_sha256", "baselines_selections_sha256", "evidence_eval_sha256"):
        assert len(meta[k]) == 64
    assert meta["timing_reps"] == "3" and len(meta["ip_timing_sha256"]) == 64


def cov_by(out: Path):
    return {(r["vuln_id"], r["arm"], r["budget"], r["method"]): r
            for r in rows_of(out / "coverage.tsv")}


def test_coverage_rows_match_selections(world):
    cov = cov_by(world["o1"])
    # 2 örnek x 2 kol x 3 bütçe x 6 yöntem (iki örnek de küçük) + 2 referans
    assert len(cov) == 2 * 2 * 3 * 6 + 2
    cand = rows_of(world["cand"] / "candidates.tsv")
    tg = {v: EV.build_target(v, [r for r in cand if r["vuln_id"] == v],
                             [cov_row(p, a, b, n) for x, p, a, b, n in RANGES if x == v])
          for v in ("V1", "V2")}
    sel = {}
    for r in rows_of(world["select"] / "selections.tsv"):
        if r["final"] == "1":
            sel.setdefault((r["vuln_id"], r["arm"], r["budget"]), []).append(r["node_id"])
    for (v, arm, b), nodes in sel.items():
        c = EV.node_coverage(tg[v], nodes)
        row = cov[(v, arm, b, "final")]
        assert (int(row["lines_covered"]), int(row["ranges_covered"])) == \
            (c.lines_covered, c.ranges_covered)
        assert row["lines_total"] == ("5" if v == "V1" else "3")
    # tam dosya taint V1 B=4 000: a.py'nin bütün düğümleri (Hafta 7 iş 5 testine göre)
    r = cov[("V1", "taint", "4000", "whole_file")]
    assert (r["lines_covered"], r["ranges_covered"], r["sample_all"], r["n_units"]) == \
        ("5", "2", "1", "1")
    # boş seçim: taint V2 naif (no_seed) kapsama 0, paydada
    r = cov[("V2", "taint", "6000", "naive")]
    assert (r["note"], r["lines_covered"], r["lines_total"], r["sample_any"]) == \
        ("empty", "0", "3", "0")
    # referans: V1 a.py 2-10 -> satır 2,3,9,10 (1 dışarıda); aralık 2 tam
    r = cov[("V1", "ref", "", "direct_v2")]
    assert (r["lines_covered"], r["ranges_covered"], r["cost"], r["n_units"]) == \
        ("4", "1", "100", "1")
    assert cov[("V2", "ref", "", "direct_v2")]["sample_all"] == "1"


def test_paired_and_hypotheses_consistent(world):
    cov = cov_by(world["o1"])
    paired = {(r["a"], r["b"], r["arm"], r["budget"]): r for r in rows_of(world["o1"] / "paired.tsv")}
    assert len(paired) == len(EVS.PAIRS) * 2 * 3
    for (a, b, arm, bud), r in paired.items():
        w = t = lo = 0
        for v in ("V1", "V2"):
            ca, cb = cov.get((v, arm, bud, a)), cov.get((v, arm, bud, b))
            if ca is None or cb is None or "not_optimal" in (ca["note"], cb["note"]):
                continue
            o = EV.outcome(int(ca["lines_covered"]), int(cb["lines_covered"]))
            w, t, lo = w + (o == EV.WIN), t + (o == EV.TIE), lo + (o == EV.LOSS)
        assert (int(r["wins"]), int(r["ties"]), int(r["losses"])) == (w, t, lo)
        assert int(r["n"]) == w + t + lo and int(r["n_test"]) == w + lo
        assert Fraction(r["p_exact"]) == EV.sign_test(w, lo)
        assert float(r["p"]) == float(EV.sign_test(w, lo))
    hyp = rows_of(world["o1"] / "hypotheses.tsv")
    verdicts = {r["hypothesis"]: r["value"] for r in hyp if r["quantity"] == "verdict"}
    assert set(verdicts) == {"H1", "H2", "H3", "H4"}
    assert set(verdicts.values()) <= {EV.VERDICT_YES, EV.VERDICT_NO}
    assert all(r["arm"] == "taint" and r["budget"] == "6000" for r in hyp)
    h1 = {r["quantity"]: r for r in hyp if r["hypothesis"] == "H1"}
    pr = paired[("final", "topk", "taint", "6000")]
    assert (h1["wins"]["numerator"], h1["losses"]["numerator"], h1["wins"]["denominator"]) == \
        (pr["wins"], pr["losses"], pr["n"])
    assert verdicts["H1"] == (EV.VERDICT_YES if int(pr["wins"]) > int(pr["losses"])
                              else EV.VERDICT_NO)
    h3 = {r["quantity"]: int(r["numerator"]) for r in hyp
          if r["hypothesis"] == "H3" and r["quantity"] != "verdict"}
    assert h3 == {f"sample_any;m={m}": sum(int(cov[(v, "taint", "6000", m)]["sample_any"])
                                           for v in ("V1", "V2")) for m in EVS.H3_METHODS}
    h4 = {r["quantity"]: r for r in hyp if r["hypothesis"] == "H4"}
    assert (h4["alpha"]["numerator"], h4["alpha"]["denominator"]) == ("1", "20")


def test_summary_counts_are_numerator_over_denominator(world):
    summ = {(r["scope"], r["key"]): r for r in rows_of(world["o1"] / "summary.tsv")}
    cov = cov_by(world["o1"])
    for (scope, key), r in summ.items():
        if "_median;" in key or "_max;" in key:  # istatistik: değer ve değer sayısı
            assert r["numerator"] == "" and (r["value"] == "") == (r["denominator"] == "0")
        else:
            assert r["value"] == "" and 0 <= int(r["denominator"])
    r = summ[("ALL", "lines;m=naive;arm=taint;B=6000")]
    assert (r["numerator"], r["denominator"]) == (
        str(sum(int(cov[(v, "taint", "6000", "naive")]["lines_covered"]) for v in ("V1", "V2"))),
        "8")
    assert summ[("ALL", "empty;m=naive;arm=taint;B=2000")]["denominator"] == "2"
    assert summ[("ALL", "cost;m=topk;arm=loc;B=4000")]["denominator"] == "8000"
    assert summ[("ALL", "nodes;m=final;arm=loc;B=2000")]["denominator"] == "10"
    # loc tohum kümesi: V1 {a.py, a.py::f} 5/5, V2 {m.py::y} 3/3
    assert (summ[("ALL", "loc_seed_lines")]["numerator"],
            summ[("ALL", "loc_seed_lines")]["denominator"]) == ("8", "8")
    # satır 2-3'ün sahibi a.py::f, aralığın düğümü a.py: 6/8
    assert summ[("ALL", "owner_is_range_node")]["numerator"] == "6"
    assert summ[("ALL", "optimal;algo=final;arm=taint;B=6000")]["denominator"] == "2"
    assert summ[("ALL", "gap_median;algo=final;arm=taint;B=6000")]["value"] != ""
    assert ("small", "opt_minus_final_lines;arm=taint;B=6000") in summ
    assert summ[("ALL", "units;m=direct_v2;arm=ref")]["numerator"] == "2"


def test_timing_has_greedy_and_ip(world):
    rows = rows_of(world["o1"] / "timing.tsv")
    per = [r for r in rows if r["scope"] in ("V1", "V2")]
    assert {(r["method"], r["n"]) for r in per} == {("greedy", "3"), ("ip", "1")}
    assert len([r for r in per if r["method"] == "greedy"]) == 2 * 2 * 3
    assert {r["scope"] for r in rows} >= {"median;ALL", "sum;ALL", "median;small"}


def test_timing_uses_median_of_reps(tmp_path):
    w = make_world(tmp_path)
    ticks = iter(range(10 ** 6))
    # her çağrıda 1 artan saat: her ölçüm 1 birim; ortanca 1
    out = tmp_path / "o"
    assert evaluate(w, out, "--criteria-only") == 0
    argv = w["common"] + [
        "--graphs", str(w["graphs"]), "--paths", str(w["paths"]), "--sanitizers", str(w["san"]),
        "--select", str(w["select"]), "--ip", str(w["ip"]), "--baselines", str(w["baselines"]),
        "--coverage", str(w["coverage"]), "--prompts", str(w["prompts"]), "--out", str(out)]
    assert EVS.main(argv, counter_factory=lambda p: TB.words, expected_tokenizer_sha=w["tok_sha"],
                    expected_coverage_sha=sha(w["coverage"].read_bytes()),
                    expected_prompts_sha=sha(w["prompts"].read_bytes()),
                    clock=lambda: float(next(ticks))) == 0
    g = [r for r in rows_of(out / "timing.tsv") if r["method"] == "greedy" and r["scope"] == "V1"]
    assert {r["solve_s"] for r in g} == {"1.000000"} and {r["build_s"] for r in g} == {"1.000000"}


# ------------------------------------------------------------------ betik: girdi denetimleri
def _edit_tsv(p: Path, fn):
    h, rows = SB.read_tsv(p)
    rows = fn(rows)
    p.write_bytes(SB.table_tsv(h, [[r[c] for c in h] for r in rows]))


@pytest.mark.parametrize("breakage,msg", [
    ("coverage_sha", "coverage.tsv sha256"),
    ("cand_meta_coverage", "iş 1 coverage_sha256"),
    ("prompts_sha", "istem dosyası sha256"),
    ("prompts_missing_sample", "istem dosyasında örnek yok"),
    ("prompts_version", "prompt_version"),
    ("range_node_not_seed", "seeds_loc"),
    ("range_outside_node", "içermiyor"),
    ("range_not_covered", "covered değil"),
    ("select_selection", "selections.tsv'den farklı"),
    ("select_runs", "select_runs_sha256"),
    ("ip_meta", "iş 4"),
    ("ip_selection", "iş 4"),
    ("ip_code", "iş 4 script_sha256"),
    ("baseline_selection", "iş 5"),
    ("baseline_meta", "iş 5"),
    ("tokenizer", "tokenizer"),
])
def test_input_checks_exit_2_and_write_nothing(tmp_path, breakage, msg, capsys):
    ranges, direct = RANGES, DIRECT
    if breakage == "range_node_not_seed":
        ranges = RANGES[:1] + [("V1", "a.py", 9, 9, "a.py::f"), ("V1", "a.py", 12, 12, "a.py::g")] \
            + RANGES[2:]
    elif breakage == "range_outside_node":
        ranges = [("V1", "a.py", 9, 12, "a.py::f")] + RANGES[:1] + RANGES[2:]
    elif breakage == "range_not_covered":
        ranges = [RANGES[0] + ("unparsed",)] + RANGES[1:]
    elif breakage == "prompts_missing_sample":
        direct = {"V1": DIRECT["V1"]}
    w = make_world(tmp_path, ranges=ranges, direct=direct)
    cov_sha = prompts_sha = tok_sha = None
    if breakage == "coverage_sha":
        cov_sha = "0" * 64
    elif breakage == "cand_meta_coverage":
        cov = w["coverage"]
        cov.write_bytes(cov.read_bytes().replace(b"\t12\t12\t", b"\t13\t13\t"))
    elif breakage == "prompts_sha":
        prompts_sha = "0" * 64
    elif breakage == "prompts_version":
        w["prompts"].write_bytes(w["prompts"].read_bytes().replace(b"direct-v2", b"direct-v3", 1))
    elif breakage == "select_selection":
        def swap(rows):
            fin = [r for r in rows if r["vuln_id"] == "V1" and r["arm"] == "taint"
                   and r["budget"] == "6000" and r["algo"] == "cb"]
            fin[0]["node_id"], fin[1]["node_id"] = fin[1]["node_id"], fin[0]["node_id"]
            return rows
        _edit_tsv(w["select"] / "selections.tsv", swap)
    elif breakage == "select_runs":
        TB._edit(w["select"] / "runs.tsv", b"\tcb\t", b"\tuc\t")
    elif breakage == "ip_meta":
        TB._edit(w["ip"] / "meta.tsv", b"small_max\t200", b"small_max\t201")
    elif breakage == "ip_selection":
        _edit_tsv(w["ip"] / "selections.tsv", lambda rows: rows[1:])
    elif breakage == "ip_code":
        _rewrite_meta(w["ip"] / "meta.tsv", {"script_sha256": "0" * 64})
    elif breakage == "baseline_selection":
        _edit_tsv(w["baselines"] / "selections.tsv", lambda rows: rows[:-1])
    elif breakage == "baseline_meta":
        _rewrite_meta(w["baselines"] / "meta.tsv", {"paths_sha256": "0" * 64})
    elif breakage == "tokenizer":
        tok_sha = "0" * 64
    out = tmp_path / "out"
    assert evaluate(w, out, "--criteria-only") == 0
    assert evaluate(w, out, cov_sha=cov_sha, prompts_sha=prompts_sha, tok_sha=tok_sha) == 2
    err = capsys.readouterr().err
    assert "HATA" in err and msg in err, err
    assert sorted(p.name for p in out.iterdir()) == ["CRITERIA.md"]


def test_prompts_sha_ignores_crlf(tmp_path):
    """İstem dosyası CRLF ile durunca da LF sha'sı kabul edilir; çıktılar aynı."""
    w = make_world(tmp_path)
    lf_sha = sha(w["prompts"].read_bytes())
    out_lf, out_crlf = tmp_path / "lf", tmp_path / "crlf"
    for out in (out_lf, out_crlf):
        assert evaluate(w, out, "--criteria-only") == 0
    assert evaluate(w, out_lf, prompts_sha=lf_sha) == 0
    w["prompts"].write_bytes(w["prompts"].read_bytes().replace(b"\n", b"\r\n"))
    assert evaluate(w, out_crlf, prompts_sha=lf_sha) == 0
    for f in sorted(p.name for p in out_lf.iterdir()):
        if f != "timing.tsv":
            assert (out_lf / f).read_bytes() == (out_crlf / f).read_bytes(), f


def test_selection_scripts_do_not_read_corrections():
    """Düzeltme aralıkları yalnız değerlendirmede: iş 3-5 betikleri coverage.tsv okumaz."""
    for name in ("select_evidence.py", "solve_evidence_ip.py", "select_baselines.py"):
        body = (ROOT / "scripts" / name).read_text(encoding="utf-8").split('"""', 2)[2]
        assert "coverage" not in body, name
    src = (ROOT / "scripts" / "evaluate_evidence.py").read_text(encoding="utf-8").split('"""', 2)[2]
    mod = (ROOT / "aegis" / "evidence_eval.py").read_text(encoding="utf-8").split('"""', 2)[2]
    for bad in ("payload_expr", "data/variants", "advisor", "exploit"):
        assert bad not in src and bad not in mod
    for bad in ("open(", "read_bytes", "read_text"):
        assert bad not in mod
