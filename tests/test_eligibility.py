import json
from pathlib import Path

import pytest

from aegis import eligibility as el

ROOT = Path(__file__).resolve().parents[1]
ANN = json.load(open(ROOT / "data/payloads/payload_annotations.json", encoding="utf-8"))


def _a(**kw):
    base = dict(
        cve_id="X", payload_in_test="yes", operator_status="covered", operator_families="F1",
        catalog_row="CWE-79", gate_discriminates="yes", assertion_generalizes="yes", variant_space="rich",
    )
    base.update(kw)
    return base


def test_rule_applicable():
    assert el.classify(_a()) == "applicable"
    assert el.classify(_a(assertion_generalizes="derivable")) == "applicable"


@pytest.mark.parametrize(
    "kw",
    [
        dict(payload_in_test="no"),
        dict(operator_status="none", operator_families="-", catalog_row="-"),
        dict(gate_discriminates="no"),
    ],
)
def test_rule_not_applicable(kw):
    assert el.classify(_a(**kw)) == "not_applicable"


@pytest.mark.parametrize(
    "kw",
    [dict(assertion_generalizes="needs_rewrite"), dict(assertion_generalizes="no"), dict(variant_space="narrow")],
)
def test_rule_partial(kw):
    assert el.classify(_a(**kw)) == "partial"


def test_not_applicable_wins_over_everything():
    # gate ayirt etmiyorsa diger yargilar ne olursa olsun uygulanamaz
    assert el.classify(_a(gate_discriminates="no", assertion_generalizes="yes", variant_space="rich")) == "not_applicable"


def test_needs_new_operators_only_for_extend():
    assert el.needs_new_operators(_a(operator_status="extend", catalog_row="-"))
    assert not el.needs_new_operators(_a())


def test_validate_catches_inconsistency():
    assert el.validate(_a()) == []
    assert el.validate(_a(operator_status="covered", catalog_row="-"))
    assert el.validate(_a(operator_status="extend", catalog_row="CWE-79"))
    assert el.validate(_a(operator_families="F9"))
    assert el.validate(_a(operator_status="none", operator_families="F1", catalog_row="-"))
    assert el.validate(_a(gate_discriminates="maybe"))


def test_annotations_are_valid_and_cover_usable32():
    usable = [l.strip() for l in open(ROOT / "data/scan/usable32.txt", encoding="utf-8") if l.strip()]
    assert sorted(a["cve_id"] for a in ANN) == sorted(usable)
    errs = [e for a in ANN for e in el.validate(a)]
    assert errs == []


def test_every_annotation_has_a_decision():
    for a in ANN:
        assert el.classify(a) in el.ELIGIBILITY
