import ast

import pytest

from aegis.variant_gate import (
    CASES,
    PILOT_VARIANTS,
    gate_decision,
    render_variant_test,
)


def test_gate_accepts_only_fail_then_pass():
    assert gate_decision(1, 0) == "accepted"


@pytest.mark.parametrize(
    ("vuln", "fixed", "decision"),
    [
        (0, 0, "rejected_not_positive"),
        (0, 1, "rejected_not_positive"),
        (1, 1, "rejected_not_relevant"),
        (None, 0, "infra_error"),
        (1, None, "infra_error"),
        (124, 0, "infra_error"),
        (2, 0, "infra_error"),
        (-1, 0, "infra_error"),
    ],
)
def test_gate_rejections(vuln, fixed, decision):
    assert gate_decision(vuln, fixed) == decision


def test_every_pilot_variant_renders_and_parses():
    assert {v["cve_id"] for v in PILOT_VARIANTS} == set(CASES)
    for variant in PILOT_VARIANTS:
        source = render_variant_test(CASES[variant["cve_id"]]["template"], variant["payload_expr"])
        ast.parse(source)
        assert "PAYLOAD = __PAYLOAD_EXPR__" not in source
        assert variant["hypothesis"] in {
            "accepted",
            "rejected_not_positive",
            "rejected_not_relevant",
        }


def test_sqlparse_payload_shapes():
    by_id = {v["variant_id"]: v["payload_expr"] for v in PILOT_VARIANTS if v["cve_id"] == "CVE-2023-30608"}
    original = eval(by_id["original"])
    assert original == "'" + ("\\" * 36) + "X"
    assert eval(by_id["repeat_48"]) == "'" + ("\\" * 48) + "X"
    assert eval(by_id["double_quote"]) == '"' + ("\\" * 36) + "X"
    assert eval(by_id["benign_literal"]) == "'hello'"


def test_bad_payload_expr_is_refused_before_any_file_write():
    with pytest.raises(ValueError):
        render_variant_test(CASES["CVE-2023-30608"]["template"], "???")
