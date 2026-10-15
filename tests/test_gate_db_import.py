"""Kapı sonuçlarının SQLite'a yazılması: JSON içe aktarımı ve runner kaydı."""
import importlib.util
import json
from pathlib import Path

from aegis import db

ROOT = Path(__file__).resolve().parents[1]
PAYLOADS = ROOT / "data" / "payloads"


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_run_label_from_file_name():
    rc = _load("reclassify_gate_results")
    assert rc.run_label_for("data/payloads/gate_rest_results.json") == "rest"
    assert rc.run_label_for("x/other.json") == "other"
    assert rc.record_label("pilot-flaky", {"repeat": 3}, True) == "pilot-flaky-r3"
    assert rc.record_label("rest", {"repeat": 1}, False) == "rest"


def test_import_matches_reclassification_and_is_idempotent(tmp_path):
    rc = _load("reclassify_gate_results")
    conn = db.connect(tmp_path / "g.db")
    paths = sorted(str(p) for p in PAYLOADS.glob("gate_*_results.json"))
    assert paths
    expected = {}
    for path in paths:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        repeated = any((r.get("repeat") or 1) > 1 for r in data)
        for record in data:
            row = rc.recompute(record)
            label = rc.record_label(rc.run_label_for(path), record, repeated)
            expected[(label, record["cve_id"], record["variant_id"])] = (
                row["new_decision"], record.get("decision"),
            )
    for _ in range(2):  # ikinci aktarim satir sayisini degistirmemeli
        for path in paths:
            rc.import_to_db(conn, path)
    rows = conn.execute(
        "SELECT run_label, cve_id, variant_id, decision, recorded_decision, source, git_commit FROM gate_results"
    ).fetchall()
    assert len(rows) == len(expected)
    for r in rows:
        assert (r["decision"], r["recorded_decision"]) == expected[(r["run_label"], r["cve_id"], r["variant_id"])]
        assert r["source"].startswith("import:data/payloads/gate_") and r["git_commit"] is None


def test_runner_record_logged_and_rerun_replaces(tmp_path):
    runner = _load("run_variant_gate")
    conn = db.connect(tmp_path / "r.db")
    rec = {
        "cve_id": "CVE-1", "variant_id": "original", "operator_id": "identity",
        "hypothesis": "accepted", "decision": "accepted",
        "vulnerable_rc": 1, "fixed_rc": 0, "vulnerable_s": 0.2, "fixed_s": 0.1,
        "vulnerable_failure": {"category": "assertion", "token": None, "summary": "assert False"},
        "fixed_failure": {"category": "none", "token": None, "summary": ""},
    }
    runner.log_record(conn, rec, "pilot", "abc123")
    crashed = {"cve_id": "CVE-1", "variant_id": "original", "operator_id": "identity",
               "hypothesis": "accepted", "decision": "infra_error", "error": "RuntimeError: x"}
    runner.log_record(conn, crashed, "pilot", "abc123")
    rows = conn.execute("SELECT decision, error, hypothesis_match, git_commit FROM gate_results").fetchall()
    assert [tuple(r) for r in rows] == [("infra_error", "RuntimeError: x", 0, "abc123")]
