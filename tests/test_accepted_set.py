"""Geçerli koşu kuralı: yerine geçen etiket kazanır, flaky teyit kalır."""
import json

import pytest

from aegis import db
from aegis.accepted_set import (
    SUPERSEDING_RUN,
    CanonicalRunError,
    build_package,
    canonical_label,
    current_rows,
    write_package,
)


def _put(conn, run_label, cve, variant, operator, decision):
    db.log_gate_result(
        conn,
        run_label=run_label,
        cve_id=cve,
        variant_id=variant,
        operator_id=operator,
        decision=decision,
        source="test",
        git_commit=None,
    )


def test_superseding_run_replaces_the_old_measurement():
    labels = {"rest", "rest-witness"}
    assert canonical_label("CVE-2025-58438", labels) == "rest-witness"
    assert SUPERSEDING_RUN["CVE-2025-24359"] == "catalog-guard"


def test_flaky_repeat_does_not_become_canonical():
    assert canonical_label("CVE-2023-30608", {"pilot", "pilot-flaky-r5"}) == "pilot"
    assert canonical_label("CVE-2021-32839", {f"catalog-flaky-r{i}" for i in range(1, 6)} | {"catalog"}) == "catalog"


def test_two_ordinary_runs_need_an_explicit_rule():
    with pytest.raises(CanonicalRunError):
        canonical_label("CVE-2024-4340", {"catalog", "rest"})


def test_missing_superseding_run_is_an_error():
    with pytest.raises(CanonicalRunError):
        canonical_label("CVE-2025-58438", {"rest"})


def test_view_matches_python_and_package_drops_negative_control(tmp_path):
    conn = db.connect(tmp_path / "t.db")
    _put(conn, "rest", "CVE-2025-58438", "absolute", "F2_absolute", "accepted")
    _put(conn, "rest", "CVE-2025-58438", "backslash", "F2_separator", "rejected_not_relevant")
    _put(conn, "rest-witness", "CVE-2025-58438", "absolute", "F2_absolute", "accepted")
    _put(conn, "rest-witness", "CVE-2025-58438", "backslash", "F2_separator", "rejected_not_positive")
    _put(conn, "pilot", "CVE-2023-30608", "original", "identity", "accepted")
    _put(conn, "pilot-flaky-r1", "CVE-2023-30608", "original", "identity", "accepted")
    _put(conn, "pilot", "CVE-2023-30608", "benign_literal", "negative_control", "accepted")

    view = {
        (r["cve_id"], r["variant_id"], r["run_label"], r["decision"])
        for r in conn.execute("SELECT * FROM gate_results_current")
    }
    chosen = {
        (r["cve_id"], r["variant_id"], r["run_label"], r["decision"])
        for r in current_rows(conn)
    }
    assert view == chosen
    assert ("CVE-2025-58438", "backslash", "rest-witness", "rejected_not_positive") in view
    assert ("CVE-2023-30608", "original", "pilot", "accepted") in view

    payloads = {
        ("CVE-2025-58438", "absolute"): {"operator_id": "F2_absolute", "payload_expr": '"/tmp/out"'},
        ("CVE-2025-58438", "backslash"): {"operator_id": "F2_separator", "payload_expr": '"..\\\\x"'},
        ("CVE-2023-30608", "original"): {"operator_id": "identity", "payload_expr": '"a"'},
        ("CVE-2023-30608", "benign_literal"): {"operator_id": "negative_control", "payload_expr": '"b"'},
    }
    order = list(payloads)
    package = build_package(conn, payloads, order)
    out = tmp_path / "accepted"
    write_package(package, out)
    path_file = json.loads((out / "CVE-2025-58438.json").read_text(encoding="utf-8"))
    assert path_file["run_labels"] == ["rest-witness"]
    assert [v["variant_id"] for v in path_file["variants"]] == ["absolute"]
    assert path_file["variants"][0]["payload_expr"] == '"/tmp/out"'
    pilot_file = json.loads((out / "CVE-2023-30608.json").read_text(encoding="utf-8"))
    assert [v["variant_id"] for v in pilot_file["variants"]] == ["original"]
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
    by_id = {item["cve_id"]: item for item in manifest["examples"]}
    assert by_id["CVE-2025-58438"]["measured"] == 2
    assert by_id["CVE-2025-58438"]["accepted"] == 1
    assert manifest["excluded_negative_controls"] == [
        {"cve_id": "CVE-2023-30608", "variant_id": "benign_literal"}
    ]
