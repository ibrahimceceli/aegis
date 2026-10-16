"""Saf operatörler: tek dönüşüm, kimlik cümlesinden."""
import pytest

from aegis.operators import (
    F1_url_encode,
    F2_absolute,
    F2_separator,
    F4_depth,
    F4_repeat_count,
    OPERATORS,
    SOURCE_OPERATORS,
)
from aegis.operators.schedule import SCHEDULE
from aegis.variant_gate import VARIANT_SETS


def test_absolute_path_keeps_the_filename():
    assert F2_absolute("../nasa_meta.xml") == "/tmp/aegis_outside/nasa_meta.xml"
    assert F2_absolute("..\\nasa_meta.xml") == "/tmp/aegis_outside/nasa_meta.xml"


def test_separator_and_depth_and_encoding_do_not_touch_the_filename():
    assert F2_separator("../nasa_meta.xml") == "..\\nasa_meta.xml"
    assert F4_depth("../nasa_meta.xml", levels=2) == "../../nasa_meta.xml"
    assert F1_url_encode("../nasa_meta.xml") == "%2e%2e%2fnasa_meta.xml"
    assert F1_url_encode("../nasa_meta.xml", rounds=2) == "%252e%252e%252fnasa_meta.xml"


def test_repeat_count_rewrites_only_the_multiplier():
    expr = "\"'\" + (\"\\\\\" * 36) + \"X\""
    assert F4_repeat_count(expr, 48) == "\"'\" + (\"\\\\\" * 48) + \"X\""


def test_schedule_uses_one_catalog_operator_per_variant():
    used = set()
    for cve, rows in SCHEDULE.items():
        for variant_id, (operator, _args, style) in rows.items():
            assert operator in OPERATORS
            assert (operator in SOURCE_OPERATORS) is (style is None and operator != "identity")
            used.add(operator)
            assert ";" not in operator and "," not in operator
            assert variant_id
            assert cve
    recorded = {
        variant["operator_id"]
        for variants in VARIANT_SETS.values()
        for variant in variants
    }
    assert used == recorded
    with pytest.raises(ValueError):
        F2_absolute("nasa_meta.xml")
