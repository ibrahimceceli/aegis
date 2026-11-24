"""Hafta 7 iş 8: amaç v2 seçimlerinin çevrimdışı değerlendirmesi (iş 6 ölçütüyle)."""
import hashlib
import importlib.util
from fractions import Fraction
from pathlib import Path

import pytest

from aegis import evidence_eval as EV
from aegis import evidence_select_v2 as V2

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


EV2 = _load("evaluate_evidence_v2", ROOT / "scripts" / "evaluate_evidence_v2.py")
EVT = _load("test_evidence_eval_world", ROOT / "tests" / "test_evidence_eval.py")
TB, SB, EVS, V2S = EVT.TB, EVT.SB, EV2.EVS, EV2.V2S
VIDS = ("V1", "V2")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def rows_of(p: Path):
    return SB.read_tsv(p)[1]


def make_world(base: Path, **kw) -> dict:
    """iş 6 test dünyası + iş 7 seçimleri + iş 6 değerlendirmesi (v1_eval)."""
    w = EVT.make_world(base, **kw)
    w["select_v2"] = base / "sel_v2"
    assert V2S.main(w["common"] + ["--out", str(w["select_v2"])],
                    counter_factory=lambda p: TB.words,
                    expected_tokenizer_sha=w["tok_sha"]) == 0
    w["v1_eval"] = base / "eval_v1"
    assert EVT.evaluate(w, w["v1_eval"], "--criteria-only") == 0
    assert EVT.evaluate(w, w["v1_eval"]) == 0
    return w


def evaluate(w, out, *extra, cov_sha=None, prompts_sha=None, tok_sha=None):
    argv = w["common"] + [
        "--graphs", str(w["graphs"]), "--paths", str(w["paths"]), "--sanitizers", str(w["san"]),
        "--select", str(w["select"]), "--select-v2", str(w["select_v2"]),
        "--baselines", str(w["baselines"]), "--coverage", str(w["coverage"]),
        "--prompts", str(w["prompts"]), "--v1-eval", str(w["v1_eval"]), "--out", str(out),
        *extra]
    return EV2.main(argv, expected_tokenizer_sha=tok_sha or w["tok_sha"],
                    expected_coverage_sha=cov_sha or sha(w["coverage"].read_bytes()),
                    expected_prompts_sha=prompts_sha or sha(w["prompts"].read_bytes()))


def snapshot(*dirs):
    return {p: p.read_bytes() for d in dirs for p in sorted(d.rglob("*")) if p.is_file()}


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    base = tmp_path_factory.mktemp("w")
    w = make_world(base)
    before = snapshot(w["select"], w["select_v2"], w["baselines"], w["v1_eval"])
    o1, o2 = base / "o1", base / "o2"
    for o in (o1, o2):
        assert evaluate(w, o, "--criteria-only") == 0
        assert evaluate(w, o) == 0
    w["o1"], w["o2"] = o1, o2
    w["before"] = before
    return w


# ------------------------------------------------------------------ CRITERIA.md
def test_criteria_contains_registered_hypotheses_verbatim():
    text = EV2.criteria_text()
    # Onaylı metin Kararlar'da; kapanmış kararlar 2026-11-24'te STATUS_arsiv.md'ye taşındı.
    status = "\n".join(
        (ROOT / name).read_text(encoding="utf-8") for name in ("STATUS.md", "STATUS_arsiv.md")
    )
    assert [h for h, _ in EV2.HYPOTHESES] == ["H5", "H6", "H7"]
    for h, t in EV2.HYPOTHESES:
        assert f"**{h}** {t}" in text
        assert f"**{h}** {t}" in status
    assert "karar kuralı H1 ile aynı: kazanma > kaybetme, p raporlanır karara girmez" in status
    assert "kazanma > kaybetme (H1 ile aynı kural" in text
    assert "raporlanır, karara girmez" in text
    assert "Hepsi B=6 000, 32 örnek, eşleşmiş satır kapsaması; v2 = ana ayar " \
           "(τ yüzdeliği 90)." in text


def test_criteria_has_exploratory_and_fixed_parameter_notes():
    text = EV2.criteria_text()
    assert "## Keşifsel uyarısı" in text and "**keşifseldir**" in text
    assert "aşırı uyum riski" in text
    assert "**Parametreler ölçümden önce sabittir, duyarlılık değerlerinin hepsi " \
           "raporlanır.**" in text
    assert "en iyisi seçilmez" in text
    assert "τ yüzdelikleri {50, 75, 90} (ana 90)" in text and "B/2" in text
    assert "H1-H4 değişmez" in text
    assert "{" not in text.replace("{50, 75, 90}", "").replace("{2 000, 4 000, 6 000}", "")
    assert text.endswith("\n") and "\r" not in text


def test_hypothesis_specs_match_card():
    assert EV2.MAIN == ("v2", "90") and V2.MAIN_TAU_Q == 90 and EV2.H_BUDGET == 6000
    assert EV2.H_SPECS == (("H5", "taint", "topk"), ("H6", "loc", "v1"), ("H7", "taint", "v1"))
    assert EV2.RUN_KEYS == (("v2", "50"), ("v2", "75"), ("v2", "90"), ("v2a", "50"),
                            ("v2a", "75"), ("v2a", "90"), ("v2b", ""))


def test_criteria_only_writes_only_criteria_and_guards(tmp_path, capsys):
    out = tmp_path / "out"
    assert EV2.main(["--criteria-only", "--out", str(out),
                     "--candidates", str(tmp_path / "yok")]) == 0  # girdi okunmaz
    assert sorted(p.name for p in out.iterdir()) == ["CRITERIA.md"]
    assert (out / "CRITERIA.md").read_bytes() == EV2.criteria_text().encode("utf-8")
    assert EV2.main(["--criteria-only", "--out", str(out)]) == 0  # aynı içerik: sorun yok
    (out / "CRITERIA.md").write_bytes(b"baska\n")
    assert EV2.main(["--criteria-only", "--out", str(out)]) == 2
    assert "farklı" in capsys.readouterr().err
    assert (out / "CRITERIA.md").read_bytes() == b"baska\n"
    assert EV2.main(["--criteria-only", "--out", str(out), "--force"]) == 0
    assert (out / "CRITERIA.md").read_bytes() == EV2.criteria_text().encode("utf-8")


def test_measurement_stops_when_criteria_missing_or_different(world, tmp_path, capsys):
    out = tmp_path / "out"
    assert evaluate(world, out) == 2  # CRITERIA.md yok
    assert "yok" in capsys.readouterr().err and not out.exists()
    out.mkdir()
    (out / "CRITERIA.md").write_bytes(EV2.criteria_text().encode("utf-8") + b"ek\n")
    assert evaluate(world, out) == 2
    assert "farklı" in capsys.readouterr().err
    assert sorted(p.name for p in out.iterdir()) == ["CRITERIA.md"]
    # v1 değerlendirmesinin CRITERIA.md'si v2'ninki yerine geçmez
    (out / "CRITERIA.md").write_bytes(EVS.criteria_text().encode("utf-8"))
    assert evaluate(world, out) == 2
    assert evaluate(world, out, "--force") == 0
    assert (out / "CRITERIA.md").read_bytes() == EV2.criteria_text().encode("utf-8")
    assert sorted(p.name for p in out.iterdir()) == sorted(EV2.RESULT_FILES)


# ------------------------------------------------------------------ ölçüm
def test_outputs_deterministic_and_no_timing(world):
    for f in EV2.RESULT_FILES:
        assert (world["o1"] / f).read_bytes() == (world["o2"] / f).read_bytes(), f
    assert sorted(p.name for p in world["o1"].iterdir()) == sorted(EV2.RESULT_FILES)
    assert "timing.tsv" not in EV2.RESULT_FILES
    meta = {r["key"]: r["value"] for r in rows_of(world["o1"] / "meta.tsv")}
    assert meta["criteria_sha256"] == sha(EV2.criteria_text().encode("utf-8"))
    assert meta["n_ranges"] == "4" and meta["n_lines"] == "8" and meta["n_samples"] == "2"
    assert meta["n_v2_runs"] == str(2 * 2 * 3 * 7) and meta["exploratory"] == "1"
    for k in ("coverage_sha256", "prompts_sha256", "select_selections_sha256",
              "select_v2_selections_sha256", "select_v2_meta_sha256",
              "baselines_selections_sha256", "v1_eval_coverage_sha256",
              "evidence_eval_sha256", "evidence_select_v2_sha256", "script_sha256"):
        assert len(meta[k]) == 64, k
    assert meta["v1_eval_coverage_sha256"] == sha((world["v1_eval"] / "coverage.tsv").read_bytes())
    assert meta["hypotheses"] == "H5:taint:v2:90>topk,H6:loc:v2:90>v1,H7:taint:v2:90>v1"


def test_inputs_and_v1_outputs_untouched(world):
    assert snapshot(world["select"], world["select_v2"], world["baselines"],
                    world["v1_eval"]) == world["before"]


def cov_by(out: Path):
    return {(r["vuln_id"], r["arm"], r["budget"], r["method"], r["tau_q"]): r
            for r in rows_of(out / "coverage.tsv")}


def targets(w):
    cand = rows_of(w["cand"] / "candidates.tsv")
    return {v: EV.build_target(v, [r for r in cand if r["vuln_id"] == v],
                               [EVT.cov_row(p, a, b, n) for x, p, a, b, n in EVT.RANGES
                                if x == v])
            for v in VIDS}


def test_v2_coverage_matches_final_selections(world):
    cov = cov_by(world["o1"])
    assert len(cov) == 2 * 2 * 3 * len(EV2.METHODS) + 2
    tg = targets(world)
    runs = {(r["vuln_id"], r["arm"], r["budget"], r["variant"], r["tau_q"]): r
            for r in rows_of(world["select_v2"] / "runs.tsv")}
    sel = {}
    for r in rows_of(world["select_v2"] / "selections.tsv"):
        k = (r["vuln_id"], r["arm"], r["budget"], r["variant"], r["tau_q"])
        if r["algo"] == runs[k]["final"]:
            sel.setdefault(k, []).append(r)
    for k, run in runs.items():
        rs = sel.get(k, [])
        c = EV.node_coverage(tg[k[0]], [r["node_id"] for r in rs])
        row = cov[k]
        assert (int(row["lines_covered"]), int(row["lines_total"]),
                int(row["ranges_covered"]), int(row["sample_any"]), int(row["sample_all"])) == \
            (c.lines_covered, c.lines_total, c.ranges_covered, c.sample_any, c.sample_all)
        assert int(row["cost"]) == int(run["cost_final"]) == sum(int(r["cost"]) for r in rs)
        assert int(row["n_units"]) == int(run["n_final"])
        assert row["note"] == ("" if rs else "empty")
    # v2b τ kullanmaz: tau_q boş; v2/v2a üç τ
    assert {k[4] for k in cov if k[3] == "v2b"} == {""}
    assert {k[4] for k in cov if k[3] in ("v2", "v2a")} == {"50", "75", "90"}


def test_v1_topk_and_reference_equal_v1_eval(world):
    """Ölçüt iş 6 ile aynı: v1 final, topk ve direct_v2 kapsamaları iş 6 coverage.tsv'siyle aynı."""
    mine = cov_by(world["o1"])
    old = {(r["vuln_id"], r["arm"], r["budget"], r["method"]): r
           for r in rows_of(world["v1_eval"] / "coverage.tsv")}
    n = 0
    for (v, arm, b, m, q), r in mine.items():
        m6 = {"v1": "final", "topk": "topk", "direct_v2": "direct_v2"}.get(m)
        if m6 is None:
            continue
        assert q == ""
        o = old[(v, arm, b, m6)]
        for f in ("lines_covered", "lines_total", "ranges_covered", "ranges_total",
                  "sample_any", "sample_all", "cost", "n_units"):
            assert r[f] == o[f], (v, arm, b, m, f)
        n += 1
    assert n == 2 * 2 * 3 * 2 + 2


def test_loc_forced_seeds_reach_selection(world):
    """v2 (önce tohumlar) loc kolunda tohumlar zorunlu: V1 loc tohumlarının satırları kapsanır."""
    cov = cov_by(world["o1"])
    # V1 loc tohumları {a.py, a.py::f} bütün değişen satırların sahipleri (iş 6 testi: 5/5);
    # B=2 000'de B/2 = 1 000'e yalnız a.py (309) sığar, a.py::f (809) atlanır
    for b in ("4000", "6000"):
        for q in ("50", "75", "90"):
            assert cov[("V1", "loc", b, "v2", q)]["lines_covered"] == "5"
        assert cov[("V1", "loc", b, "v2b", "")]["lines_covered"] == "5"


def test_paired_and_hypotheses_consistent(world):
    cov = cov_by(world["o1"])
    paired = {(r["a"], r["tau_q"], r["b"], r["arm"], r["budget"]): r
              for r in rows_of(world["o1"] / "paired.tsv")}
    assert len(paired) == len(EV2.RUN_KEYS) * 2 * 2 * 3
    for (a, q, b, arm, bud), r in paired.items():
        w = t = lo = 0
        for v in VIDS:
            o = EV.outcome(int(cov[(v, arm, bud, a, q)]["lines_covered"]),
                           int(cov[(v, arm, bud, b, "")]["lines_covered"]))
            w, t, lo = w + (o == EV.WIN), t + (o == EV.TIE), lo + (o == EV.LOSS)
        assert (int(r["wins"]), int(r["ties"]), int(r["losses"])) == (w, t, lo)
        assert int(r["n"]) == w + t + lo == 2 and int(r["n_test"]) == w + lo
        assert Fraction(r["p_exact"]) == EV.sign_test(w, lo)
        assert float(r["p"]) == float(EV.sign_test(w, lo))
    hyp = rows_of(world["o1"] / "hypotheses.tsv")
    assert {r["hypothesis"] for r in hyp} == {"H5", "H6", "H7"}
    assert all(r["budget"] == "6000" and r["a"] == "v2" and r["tau_q"] == "90" for r in hyp)
    for h, arm, ref in EV2.H_SPECS:
        q = {r["quantity"]: r for r in hyp if r["hypothesis"] == h}
        assert {r["arm"] for r in q.values()} == {arm} and {r["b"] for r in q.values()} == {ref}
        pr = paired[("v2", "90", ref, arm, "6000")]
        assert (q["wins"]["numerator"], q["ties"]["numerator"], q["losses"]["numerator"]) == \
            (pr["wins"], pr["ties"], pr["losses"])
        assert (q["n"]["numerator"], q["n"]["denominator"]) == ("2", "2")
        assert Fraction(int(q["p"]["numerator"]), int(q["p"]["denominator"])) == \
            Fraction(pr["p_exact"])
        want = EV.VERDICT_YES if int(pr["wins"]) > int(pr["losses"]) else EV.VERDICT_NO
        assert q["verdict"]["value"] == want


def test_verdict_rule_wins_over_losses_p_not_used():
    P = EV.Paired
    pres = {("v2", "90", ref, arm, 6000): p for (_, arm, ref), p in zip(EV2.H_SPECS, [
        P(32, 3, 27, 2, Fraction(1)),           # kazanma > kaybetme, p = 1: tuttu
        P(32, 0, 20, 12, Fraction(1, 2048)),    # anlamlı ama ters: tutmadı
        P(32, 5, 22, 5, Fraction(1)),           # eşit: tutmadı
    ])}
    rows = EV2.hypothesis_table(pres, 32)
    verdicts = {r[0]: r[-1] for r in rows if r[6] == "verdict"}
    assert verdicts == {"H5": EV.VERDICT_YES, "H6": EV.VERDICT_NO, "H7": EV.VERDICT_NO}
    n = {r[0]: (r[7], r[8]) for r in rows if r[6] == "n"}
    assert n == {"H5": (32, 32), "H6": (32, 32), "H7": (32, 32)}


def test_summary_counts_are_numerator_over_denominator(world):
    summ = {r["key"]: r for r in rows_of(world["o1"] / "summary.tsv")}
    cov = cov_by(world["o1"])
    assert {r["scope"] for r in rows_of(world["o1"] / "summary.tsv")} == {"ALL"}
    for key, r in summ.items():
        if key.startswith("unit_size_median;"):
            assert r["numerator"] == "" and (r["value"] == "") == (r["denominator"] == "0")
        elif key.startswith("units;"):  # seçilen birim / örnek sayısı (oran değil)
            assert r["value"] == "" and int(r["numerator"]) >= 0
        else:
            assert r["value"] == "" and 0 <= int(r["numerator"]) <= int(r["denominator"])
    for m, q in EV2.METHODS:
        for arm in ("taint", "loc"):
            for b in ("2000", "4000", "6000"):
                tag = f"m={m};tau={q};arm={arm};B={b}"
                assert (summ[f"lines;{tag}"]["numerator"], summ[f"lines;{tag}"]["denominator"]) \
                    == (str(sum(int(cov[(v, arm, b, m, q)]["lines_covered"]) for v in VIDS)), "8")
                assert summ[f"sample_any;{tag}"]["denominator"] == "2"
                assert summ[f"cost;{tag}"]["denominator"] == str(2 * int(b))
                assert summ[f"nodes;{tag}"]["denominator"] == "10"
    assert summ["lines;m=direct_v2;arm=ref"]["denominator"] == "8"


# ------------------------------------------------------------------ girdi denetimleri
def _edit_tsv(p: Path, fn):
    h, rows = SB.read_tsv(p)
    rows = fn(rows)
    p.write_bytes(SB.table_tsv(h, [[r[c] for c in h] for r in rows]))


def _rewrite_meta(p: Path, updates: dict):
    EVT._rewrite_meta(p, updates)


def _v2_final_rows(rows, vid="V1", arm="taint", budget="6000", variant="v2", tau_q="90"):
    return [r for r in rows if (r["vuln_id"], r["arm"], r["budget"], r["variant"],
                                r["tau_q"]) == (vid, arm, budget, variant, tau_q)
            and r["final"] == "1"]


@pytest.fixture(scope="module")
def pristine(tmp_path_factory):
    """Bozulmamış dünya; her bozma testi bunun kopyasını alır (dünya kurmak pahalı)."""
    base = tmp_path_factory.mktemp("p")
    return base, make_world(base / "w")


def _copy_world(pristine, dst: Path) -> dict:
    import shutil
    base, w = pristine
    shutil.copytree(base / "w", dst / "w")
    return {k: (dst / "w" / v.relative_to(base / "w")) if isinstance(v, Path)
            and v.is_relative_to(base / "w") else v for k, v in w.items()} | {
        "common": [str(dst / "w" / Path(a).relative_to(base / "w"))
                   if Path(a).is_absolute() and Path(a).is_relative_to(base / "w") else a
                   for a in w["common"]]}


@pytest.mark.parametrize("breakage,msg", [
    ("v2_meta_input", "iş 7 candidates_sha256"),
    ("v2_meta_seeds", "iş 7 seeds_loc_sha256"),
    ("v2_meta_code", "iş 7 script_sha256"),
    ("v2_run_keys", "iş 7 run_keys"),
    ("v2_missing_run", "iş 7 n_runs"),
    ("v2_selection_dropped", "iş 7"),
    ("v2_final_flag", "final sütunu"),
    ("v2_unknown_node", "aday kümede olmayan"),
    ("v2_missing_file", "dosya yok"),
    ("v1_eval_meta", "iş 6 coverage_sha256"),
    ("v1_eval_coverage", "iş 6 coverage.tsv kapsaması farklı"),
    ("v1_eval_missing", "dosya yok"),
    ("baseline_meta", "iş 5"),
    ("select_runs", "select_runs_sha256"),
    ("coverage_sha", "coverage.tsv sha256"),
    ("prompts_sha", "istem dosyası sha256"),
    ("tokenizer", "tokenizer"),
])
def test_input_checks_exit_2_and_write_nothing(pristine, tmp_path, breakage, msg, capsys):
    w = _copy_world(pristine, tmp_path)
    s2 = w["select_v2"]
    cov_sha = prompts_sha = tok_sha = None
    if breakage == "v2_meta_input":
        _rewrite_meta(s2 / "meta.tsv", {"candidates_sha256": "0" * 64})
    elif breakage == "v2_meta_seeds":
        _rewrite_meta(s2 / "meta.tsv", {"seeds_loc_sha256": "0" * 64})
    elif breakage == "v2_meta_code":
        _rewrite_meta(s2 / "meta.tsv", {"script_sha256": "0" * 64})
    elif breakage == "v2_run_keys":
        _rewrite_meta(s2 / "meta.tsv", {"run_keys": "v2:90"})
    elif breakage == "v2_missing_run":
        _edit_tsv(s2 / "runs.tsv", lambda rows: rows[1:])
    elif breakage == "v2_selection_dropped":
        def drop(rows):
            last = _v2_final_rows(rows)[-1]
            return [r for r in rows if r is not last]
        _edit_tsv(s2 / "selections.tsv", drop)
    elif breakage == "v2_final_flag":
        def flip(rows):
            _v2_final_rows(rows)[0]["final"] = "0"
            return rows
        _edit_tsv(s2 / "selections.tsv", flip)
    elif breakage == "v2_unknown_node":
        def rename(rows):
            _v2_final_rows(rows)[0]["node_id"] = "yok.py::x"
            return rows
        _edit_tsv(s2 / "selections.tsv", rename)
    elif breakage == "v2_missing_file":
        (s2 / "selections.tsv").unlink()
    elif breakage == "v1_eval_meta":
        _rewrite_meta(w["v1_eval"] / "meta.tsv", {"coverage_sha256": "0" * 64})
    elif breakage == "v1_eval_coverage":
        def bump(rows):
            r = next(r for r in rows if r["method"] == "topk" and r["arm"] == "taint")
            r["lines_covered"] = str(int(r["lines_covered"]) + 1)
            return rows
        _edit_tsv(w["v1_eval"] / "coverage.tsv", bump)
    elif breakage == "v1_eval_missing":
        (w["v1_eval"] / "coverage.tsv").unlink()
    elif breakage == "baseline_meta":
        _rewrite_meta(w["baselines"] / "meta.tsv", {"paths_sha256": "0" * 64})
    elif breakage == "select_runs":
        TB._edit(w["select"] / "runs.tsv", b"\tcb\t", b"\tuc\t")
    elif breakage == "coverage_sha":
        cov_sha = "0" * 64
    elif breakage == "prompts_sha":
        prompts_sha = "0" * 64
    elif breakage == "tokenizer":
        tok_sha = "0" * 64
    out = tmp_path / "out"
    assert evaluate(w, out, "--criteria-only") == 0
    assert evaluate(w, out, cov_sha=cov_sha, prompts_sha=prompts_sha, tok_sha=tok_sha) == 2
    err = capsys.readouterr().err
    assert "HATA" in err and msg in err, err
    assert sorted(p.name for p in out.iterdir()) == ["CRITERIA.md"]


def test_copied_world_is_valid(pristine, tmp_path):
    w = _copy_world(pristine, tmp_path)
    out = tmp_path / "out"
    assert evaluate(w, out, "--criteria-only") == 0
    assert evaluate(w, out) == 0


def test_prompts_sha_ignores_crlf(pristine, tmp_path):
    """İstem dosyası CRLF ile durunca da LF sha'sı kabul edilir; çıktılar aynı."""
    w = _copy_world(pristine, tmp_path)
    lf_sha = sha(w["prompts"].read_bytes())
    assert b"\r\n" not in w["prompts"].read_bytes()  # LF bayt olarak yazıldı
    out_lf, out_crlf = tmp_path / "lf", tmp_path / "crlf"
    for out in (out_lf, out_crlf):
        assert evaluate(w, out, "--criteria-only") == 0
    assert evaluate(w, out_lf, prompts_sha=lf_sha) == 0
    w["prompts"].write_bytes(w["prompts"].read_bytes().replace(b"\n", b"\r\n"))
    assert evaluate(w, out_crlf, prompts_sha=lf_sha) == 0
    for f in EV2.RESULT_FILES:
        assert (out_lf / f).read_bytes() == (out_crlf / f).read_bytes(), f


def test_script_reads_no_forbidden_inputs():
    src = (ROOT / "scripts" / "evaluate_evidence_v2.py").read_text(encoding="utf-8")
    body = src.split('"""', 2)[2]
    for bad in ("payload_expr", "data/variants", "advisor", "exploit", "timing.tsv",
                "perf_counter"):
        assert bad not in body, bad
    # v1 betikleri ve modülü içe aktarılır, kopyalanmaz
    assert "def node_coverage" not in body and "def sign_test" not in body
    assert "def read_coverage" not in body and "def read_direct" not in body
