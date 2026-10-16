"""data/variants/ yukleyicisi: semadan sapmalar yakalanir, veri refaktor oncesiyle ayni."""
import hashlib
import json
import shutil

import pytest

from aegis.operators import reproduce_variant_sets
from aegis.variant_gate import CASES, DATA_DIR, VARIANT_SETS, VariantDataError, load_variant_data

# Veri/motor ayrimindan ONCE (variant_gate.py icindeki dict'ler) alinan parmak izi.
# Bir varyanti, sablonu ya da imzayi bilerek degistirdiginde burayi da guncelle.
SNAPSHOT_SHA256 = "f4d2cf17daa98b888f597d4c00132f8731aaa0b60a2e5ac300eaa1770d91f4e8"


def _fingerprint(cases, sets):
    canon = {
        "cases": {c: {"relpath": v["relpath"], "template": v["template"], "positive_failure": v["positive_failure"]}
                  for c, v in sorted(cases.items())},
        "sets": {name: [{k: v.get(k) for k in ("cve_id", "variant_id", "operator_id", "payload_expr",
                                               "hypothesis", "note")} for v in variants]
                 for name, variants in sorted(sets.items())},
    }
    return hashlib.sha256(json.dumps(canon, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def test_loaded_data_matches_pre_refactor_snapshot():
    assert _fingerprint(CASES, VARIANT_SETS) == SNAPSHOT_SHA256
    assert sum(len(v) for v in VARIANT_SETS.values()) == 87
    assert len(CASES) == 15


def test_operator_library_matches_recorded_variants():
    """Operatörler kimlik cümlesinden üretir. Parmak izi elle yazılmış 87 ile aynıdır."""
    produced = reproduce_variant_sets(VARIANT_SETS)
    mismatches = [
        f"{recorded['cve_id']}/{recorded['variant_id']}"
        for name in VARIANT_SETS
        for recorded, made in zip(VARIANT_SETS[name], produced[name])
        if recorded["payload_expr"] != made["payload_expr"]
    ]
    assert mismatches == []
    assert _fingerprint(CASES, produced) == SNAPSHOT_SHA256


@pytest.fixture
def data_copy(tmp_path):
    dst = tmp_path / "variants"
    shutil.copytree(DATA_DIR, dst)
    return dst


def _edit_case(root, cve, fn):
    path = root / "cases" / f"{cve}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    fn(data)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_copy_loads_cleanly(data_copy):
    cases, sets = load_variant_data(data_copy)
    assert _fingerprint(cases, sets) == SNAPSHOT_SHA256


def test_rejects_too_many_variants(data_copy):
    def grow(d):
        base = next(v for v in d["variants"] if v["operator_id"] == "identity")
        for i in range(9):
            d["variants"].append({**base, "variant_id": f"extra_{i}"})
    _edit_case(data_copy, "CVE-2023-30608", grow)
    with pytest.raises(VariantDataError, match="ust sinir"):
        load_variant_data(data_copy)


def test_rejects_compound_operator_and_bad_hypothesis(data_copy):
    def bad(d):
        d["variants"][1]["operator_id"] = "F4_repeat_count;F2_quote_delimiter"
        d["variants"][2]["hypothesis"] = "infra_error"
    _edit_case(data_copy, "CVE-2023-30608", bad)
    with pytest.raises(VariantDataError) as exc:
        load_variant_data(data_copy)
    assert "tek operator" in str(exc.value) and "gecersiz hipotez" in str(exc.value)


def test_rejects_variant_missing_from_sets(data_copy):
    order = json.loads((data_copy / "sets.json").read_text(encoding="utf-8"))
    order["pilot"].pop()
    (data_copy / "sets.json").write_text(json.dumps(order), encoding="utf-8")
    with pytest.raises(VariantDataError, match="sets.json'da yok"):
        load_variant_data(data_copy)


def test_rejects_template_without_single_marker(data_copy):
    path = data_copy / "templates" / "jwt_template.py.tmpl"
    path.write_text(path.read_text(encoding="utf-8").replace("__PAYLOAD_EXPR__", "1"), encoding="utf-8")
    with pytest.raises(VariantDataError, match="tam bir kez"):
        load_variant_data(data_copy)
