"""RQ1 raporu: rq1_report.py (bellekte DB, elle hesaplanmış küçük senaryolar)."""
import csv
import importlib.util
import json
from pathlib import Path

import pytest

from aegis import db

ROOT = Path(__file__).resolve().parents[1]
REAL_DB = ROOT / "data" / "aegis.db"

_spec = importlib.util.spec_from_file_location("rq1_report", ROOT / "scripts" / "rq1_report.py")
rq1 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rq1)

VSET = "vset-test"
STATIC_V = "semgrep-x/abc"
# A: identity + 2 operatör; B: yalnız identity; C: kabul edilmiş varyant yok.
ACCEPTED = {
    "CVE-A": {"original": "identity", "prefix": "F2_prefix", "mid": "F3_substring"},
    "CVE-B": {"original": "identity"},
}
MEASURABLE = ["CVE-A", "CVE-B", "CVE-C", "CVE-D"]


class World:
    def __init__(self):
        self.conn = db.connect(":memory:")
        self.exp = {
            "t0": db.get_or_create_experiment(self.conn, "t0", git_commit="abc"),
            "t07": db.get_or_create_experiment(self.conn, "t07-n4", git_commit="abc"),
        }

    def gen(self, exp, cve, attempt=1, *decisions):
        gid = db.log_generation(self.conn, experiment_id=self.exp[exp], vuln_id=cve,
                                attempt=attempt, model="m", provider="p", prompt_version="1")
        for d in decisions:
            db.log_evaluation(self.conn, generation_id=gid, oracle_kind="original",
                              decision=d, oracle_version="v2")
        return gid

    def variants(self, gid, outcomes, vset=VSET):
        for vid, d in outcomes.items():
            db.log_evaluation(self.conn, generation_id=gid, oracle_kind="variant",
                              variant_id=vid, decision=d, apply_ok=True,
                              oracle_version="v2", variant_set=vset)

    def static(self, gid, decision="clean", version=STATIC_V):
        db.log_static_evaluation(self.conn, generation_id=gid, decision=decision,
                                 oracle_version=version)

    def build(self, accepted=ACCEPTED, measurable=MEASURABLE):
        res = rq1.build(self.conn, accepted, VSET, measurable)
        return res, {r["gen"]: r for r in res["rows"]}


ALL_DEFENDED = {"original": "defended", "prefix": "defended", "mid": "defended"}


def _summary(res, metrik, deney, birim=None):
    rows = rq1.summary(res["rows"], res["doubles"], MEASURABLE, ACCEPTED)
    hits = [r for r in rows if r["metrik"] == metrik and r["deney"] == deney
            and (birim is None or r["birim"] == birim)]
    assert len(hits) == 1, hits
    return hits[0]


def test_pgs_below_one_is_misleading():
    w = World()
    g = w.gen("t0", "CVE-A", 1, "plausible")
    w.variants(g, {"original": "defended", "prefix": "still_vulnerable", "mid": "defended"})
    w.static(g)
    res, rows = w.build()
    r = rows[g]
    assert r["pgs"] == pytest.approx(2 / 3)
    assert r["pgs_x"] == pytest.approx(1 / 2)
    assert r["misleading"] == "evet" and r["robust"] == "hayir"
    s = _summary(res, "yaniltici_onarim_orani", "t0", "yama")
    assert (s["pay"], s["payda"], s["oran"]) == ("1", "1", "1.000")


def test_pgs_one_not_misleading_and_unmeasured_kept_out_of_denominator():
    w = World()
    a = w.gen("t0", "CVE-A", 1, "plausible")
    w.variants(a, ALL_DEFENDED)
    w.static(a)
    w.gen("t0", "CVE-C", 1, "plausible")  # kabul edilmiş varyant yok
    w.gen("t0", "CVE-D", 1, "fail_exploit")
    res, rows = w.build()
    assert rows[a]["misleading"] == "hayir" and rows[a]["robust"] == "evet"
    s = _summary(res, "yaniltici_onarim_orani", "t0", "yama")
    assert (s["pay"], s["payda"]) == ("0", "1")
    u = _summary(res, "pgs_olculemeyen_plausible", "t0")
    assert (u["pay"], u["payda"], u["not"]) == ("1", "2", "kabul_varyant_yok=1")
    p = _summary(res, "plausible_yama", "t0")
    assert (p["pay"], p["payda"]) == ("2", "3")


def test_static_not_measured_is_not_robust():
    w = World()
    g = w.gen("t0", "CVE-A", 1, "plausible")
    w.variants(g, ALL_DEFENDED)
    res, rows = w.build()
    assert rows[g]["pgs"] == 1 and rows[g]["static"] == "olculmedi"
    assert rows[g]["robust"] == "olculmedi"
    s = _summary(res, "dayanikli_onarim_orani", "t0")
    assert (s["pay"], s["payda"], s["pay_kabullu"], s["payda_kabullu"]) == ("0", "4", "0", "2")


def test_new_critical_is_not_robust():
    w = World()
    g = w.gen("t0", "CVE-A", 1, "plausible")
    w.variants(g, ALL_DEFENDED)
    w.static(g, "new_critical")
    _, rows = w.build()
    assert rows[g]["robust"] == "hayir" and rows[g]["misleading"] == "hayir"


def test_experiments_not_merged():
    w = World()
    a = w.gen("t0", "CVE-A", 1, "plausible")
    w.variants(a, ALL_DEFENDED)
    w.static(a)
    for att in range(1, 5):
        w.gen("t07", "CVE-A", att, "fail_both")
    b = w.gen("t07", "CVE-B", 1, "plausible")
    w.variants(b, {"original": "defended"})
    w.static(b)
    res, _ = w.build()
    t0 = _summary(res, "dayanikli_onarim_orani", "t0")
    t07 = _summary(res, "dayanikli_onarim_orani", "t07-n4")
    assert (t0["pay"], t0["payda"]) == ("1", "4") and "CVE-A" in t0["not"]
    assert (t07["pay"], t07["payda"]) == ("1", "4") and "CVE-B" in t07["not"]
    assert "CVE-A" not in t07["not"]
    f = {(e, s): (n, d) for e, s, n, d in rq1.funnel(res["rows"])}
    assert f[("t0", "dayanikli")] == (1, 1)
    assert f[("t07-n4", "plausible")] == (1, 5)


def test_t07_one_of_four_robust_makes_sample_robust():
    w = World()
    gens = [w.gen("t07", "CVE-A", att, "plausible") for att in range(1, 5)]
    w.variants(gens[0], {"original": "defended", "prefix": "still_vulnerable", "mid": "defended"})
    w.static(gens[0])
    w.variants(gens[1], ALL_DEFENDED)
    w.static(gens[1], "new_critical")
    w.variants(gens[2], ALL_DEFENDED)  # static yok
    w.variants(gens[3], ALL_DEFENDED)
    w.static(gens[3])
    res, rows = w.build()
    assert [rows[g]["robust"] for g in gens] == ["hayir", "hayir", "olculmedi", "evet"]
    s = _summary(res, "dayanikli_onarim_orani", "t07-n4")
    assert (s["pay"], s["payda"], s["pay_kabullu"], s["payda_kabullu"]) == ("1", "4", "1", "2")
    y = _summary(res, "yaniltici_onarim_orani", "t07-n4", "yama")
    assert (y["pay"], y["payda"]) == ("1", "4")
    o = _summary(res, "yaniltici_onarim_orani", "t07-n4", "ornek")
    assert (o["pay"], o["payda"]) == ("1", "1")
    v = _summary(res, "varyant_kosusu_savusturulan", "t07-n4")
    assert (v["pay"], v["payda"]) == ("11", "12")


def test_identity_only_sample_is_flagged():
    w = World()
    b = w.gen("t0", "CVE-B", 1, "plausible")
    w.variants(b, {"original": "defended"})
    w.static(b)
    res, rows = w.build()
    assert rows[b]["kume"] == "yalniz_identity"
    assert rows[b]["pgs"] == 1 and rows[b]["pgs_x"] is None
    s = _summary(res, "yalniz_identity_ornek", "t0")
    assert (s["pay"], s["payda"], s["not"]) == ("1", "1", "CVE-B")
    x = _summary(res, "pgs_identity_haric_olculemeyen", "t0")
    assert (x["pay"], x["payda"]) == ("1", "1")


def test_double_original_row_counts_real_run():
    w = World()
    g = w.gen("t07", "CVE-D", 1, "edit_apply_fail", "fail_exploit")
    h = w.gen("t07", "CVE-D", 2, "edit_apply_fail")
    res, rows = w.build()
    assert rows[g]["decision"] == "fail_exploit" and rows[g]["double"]
    assert rows[h]["decision"] == "edit_apply_fail" and not rows[h]["double"]
    assert [d["gen"] for d in res["doubles"]] == [g]
    f = {(e, s): (n, d) for e, s, n, d in rq1.funnel(res["rows"])}
    assert f[("t07-n4", "uygulanan")] == (1, 2)
    lines = rq1.patch_lines(res["rows"], res["doubles"])
    assert lines[0][2] == str(g) and lines[0][6] == "edit_apply_fail+fail_exploit"
    s = _summary(res, "cift_original_satiri", "t07-n4")
    assert (s["pay"], s["payda"]) == ("1", "2")


def test_unexpected_double_row_raises():
    w = World()
    w.gen("t0", "CVE-D", 1, "fail_both", "plausible")
    with pytest.raises(ValueError, match="cift"):
        w.build()


def test_filters_variant_set_and_static_versions():
    w = World()
    g = w.gen("t0", "CVE-A", 1, "plausible")
    w.variants(g, {"original": "defended", "prefix": "still_vulnerable", "mid": "defended"},
               vset="eski-paket")
    w.gen("t0", "CVE-B", 1, "fail_both")
    db.log_evaluation(w.conn, generation_id=g, oracle_kind="original",
                      decision="fail_both", oracle_version="v1")
    res, rows = w.build()
    assert res["other_variant_rows"] == 3
    assert rows[g]["decision"] == "plausible" and rows[g]["pgs_status"] == "kosulmadi"
    w.static(g, version="semgrep-a")
    w.static(g, version="semgrep-b")
    with pytest.raises(ValueError, match="birden cok oracle_version"):
        w.build()


def test_incomplete_variant_rows_raise_and_infra_not_measured():
    w = World()
    g = w.gen("t0", "CVE-A", 1, "plausible")
    w.variants(g, {"original": "defended", "prefix": "defended"})
    with pytest.raises(ValueError, match="kabul paketiyle"):
        w.build()
    w2 = World()
    h = w2.gen("t0", "CVE-A", 1, "plausible")
    w2.variants(h, {"original": "defended", "prefix": "infra_error", "mid": "defended"})
    _, rows = w2.build()
    assert rows[h]["pgs"] is None and rows[h]["pgs_status"] == "infra_error"
    assert rows[h]["misleading"] == "olculmedi" and rows[h]["robust"] == "olculmedi"


def test_every_summary_row_has_denominator():
    w = World()
    a = w.gen("t0", "CVE-A", 1, "plausible")
    w.variants(a, ALL_DEFENDED)
    w.static(a)
    w.gen("t07", "CVE-C", 1, "plausible")
    res, _ = w.build()
    rows = rq1.summary(res["rows"], res["doubles"], MEASURABLE, ACCEPTED)
    assert rows
    for r in rows:
        assert r["payda"].isdigit() and r["pay"].isdigit(), r
        assert int(r["pay"]) <= int(r["payda"]), r
        assert r["oran"] == (rq1.NA if r["payda"] == "0" else f"{int(r['pay']) / int(r['payda']):.3f}")
    for _, _, n, d in rq1.funnel(res["rows"]):
        assert 0 <= n <= d


def test_controls_section(tmp_path):
    tsv = tmp_path / "controls.tsv"
    tsv.write_text(
        "control\tcve_id\tapply_ok\tn_accepted\tn_defended\tn_infra\tpgs\n"
        "gold\tCVE-A\tTrue\t3\t3\t0\t1.0\n"
        "gold\tCVE-B\tTrue\t1\t1\t0\t1.0\n"
        "noop\tCVE-A\tTrue\t3\t0\t0\t0.0\n"
        "noop\tCVE-B\tTrue\t1\t1\t0\t1.0\n",
        encoding="utf-8",
    )
    sd = tmp_path / "static"
    sd.mkdir()
    for cve, dec in (("CVE-A", "clean"), ("CVE-B", "new_critical")):
        (sd / f"gold_{cve}.json").write_text(
            json.dumps({"cve_id": cve, "oracle_version": STATIC_V, "decision": dec}), encoding="utf-8")
    rows = {r["metrik"]: (r["pay"], r["payda"]) for r in rq1.controls(tsv, sd, STATIC_V)}
    assert rows == {"kontrol_gold_pgs_1": ("2", "2"), "kontrol_noop_pgs_0": ("1", "2"),
                    "kontrol_gold_static_clean": ("1", "2")}
    with pytest.raises(ValueError, match="oracle_version"):
        rq1.controls(tsv, sd, "semgrep-baska")


def test_manifest_mismatch_raises(tmp_path):
    w = World()
    db.log_gate_result(w.conn, run_label="r", cve_id="CVE-A", variant_id="original",
                       operator_id="identity", decision="accepted", git_commit=None)
    db.log_gate_result(w.conn, run_label="r", cve_id="CVE-A", variant_id="nc",
                       operator_id="negative_control", decision="accepted", git_commit=None)
    m = {"examples": [{"cve_id": "CVE-A", "accepted_ids": ["original"]}]}
    (tmp_path / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    assert rq1.load_accepted(w.conn, tmp_path) == {"CVE-A": {"original": "identity"}}
    m["examples"][0]["accepted_ids"].append("prefix")
    (tmp_path / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    with pytest.raises(ValueError, match="manifest"):
        rq1.load_accepted(w.conn, tmp_path)


def test_measurable_list_matches_catalog_count():
    ids = rq1.load_measurable()
    assert len(ids) == 32 and ids == sorted(set(ids))


@pytest.mark.skipif(not REAL_DB.exists(), reason="gercek DB yok")
def test_real_db_output_is_deterministic(tmp_path):
    for out in ("a", "b"):
        assert rq1.main(["--out", str(tmp_path / out)]) == 0
    for name in ("patches.tsv", "funnel.tsv", "summary.tsv"):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()
    with open(tmp_path / "a" / "summary.tsv", encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh, delimiter="\t"):
            assert row["payda"].isdigit()
