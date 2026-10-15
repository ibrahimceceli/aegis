import ast
from pathlib import Path

import pytest

from aegis.variant_gate import (
    CASES,
    CATALOG_VARIANTS,
    DECISIONS,
    PILOT_VARIANTS,
    REST_VARIANTS,
    classify_failure,
    forget_bytecode,
    gate_decision,
    is_genuine_positive,
    isolated_pytest_env,
    render_variant_test,
)


def failed_tail(summary: str, extra: str = "") -> str:
    """pytest -q --tb=line ciktisinin son satirini taklit eder."""
    head = f"{extra}\n" if extra else ""
    return head + f"FAILED tests/_aegis_variant_gate.py::test_aegis_variant - {summary}\n"

OUT_OF_SCOPE = {
    "CVE-2018-7753",
    "CVE-2019-10800",
    "CVE-2022-3102",
    "CVE-2023-47163",
    "CVE-2023-6681",
    "CVE-2024-28102",
    "CVE-2024-42353",
    "CVE-2024-49768",
    "CVE-2024-52303",
    "CVE-2024-53981",
    "CVE-2024-55655",
    "CVE-2024-6844",
    "CVE-2024-6866",
    "CVE-2025-46656",
    "CVE-2025-48994",
    "CVE-2025-59420",
    "CVE-2025-59940",
}


def test_forget_bytecode_removes_only_the_gate_cache(tmp_path):
    tests = tmp_path / "tests"
    cache = tests / "__pycache__"
    cache.mkdir(parents=True)
    (tests / "_aegis_variant_gate.py").write_text("PAYLOAD = 1\n", encoding="utf-8")
    stale = cache / "_aegis_variant_gate.cpython-311.pyc"
    other = cache / "test_official.cpython-311.pyc"
    stale.write_bytes(b"stale")
    other.write_bytes(b"keep")
    forget_bytecode(tmp_path, "tests/_aegis_variant_gate.py")
    assert not stale.exists()
    assert other.exists()


def test_pytest_env_does_not_write_bytecode(monkeypatch):
    monkeypatch.setenv("PYTHONHOME", "/tmp/old")
    env = isolated_pytest_env(Path("proj"))
    assert env["PYTHONDONTWRITEBYTECODE"] == "1"
    assert "PYTHONHOME" not in env
    assert env["PATH"].startswith(str(Path("proj") / ".venv" / "bin"))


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
    assert {v["cve_id"] for v in PILOT_VARIANTS} <= set(CASES)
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


# --- basarisizlik turu siniflamasi -------------------------------------------------

@pytest.mark.parametrize(
    ("tail", "category", "token"),
    [
        (failed_tail("TimeoutError"), "timeout", "TimeoutError"),
        (failed_tail("assert 2.05 < 1.5"), "assertion", None),
        (failed_tail("assert False"), "assertion", None),
        (failed_tail("Failed: DID NOT RAISE SecurityError"), "did_not_raise", "SecurityError"),
        (failed_tail("Failed: DID NOT RAISE InvalidIssuerError"), "did_not_raise", "InvalidIssuerError"),
        (failed_tail("RecursionError: maximum recursion depth exceeded"), "exception", "RecursionError"),
        (failed_tail("NameError: name 'x' is not defined"), "exception", "NameError"),
        (failed_tail("KeyError: 'importlib'"), "exception", "KeyError"),
        (failed_tail("AttributeError: type object 'object' has no attribute '__subclasses__()'"), "exception", "AttributeError"),
        (failed_tail("IndexError: list index out of range"), "exception", "IndexError"),
        (failed_tail("authlib.jose.errors.DecodeError: Invalid header string"), "exception", "authlib.jose.errors.DecodeError"),
        (failed_tail("requests.exceptions.ConnectionError: boom"), "exception", "requests.exceptions.ConnectionError"),
        ("", "none", None),
    ],
)
def test_classify_failure(tail, category, token):
    result = classify_failure(tail)
    assert result["category"] == category
    assert result["token"] == token


def test_classify_falls_back_without_failed_line():
    result = classify_failure("E   RecursionError: boom\nsome noise")
    assert result["category"] == "exception"
    assert result["token"] == "RecursionError"


def test_assertion_error_name_counts_as_assertion():
    assert classify_failure(failed_tail("AssertionError: assert '<x>' in '...'"))["category"] == "assertion"


# --- pozitiflik yargisi -------------------------------------------------------------

def test_timing_accepts_timeout_and_assertion():
    spec = CASES["CVE-2023-30608"]["positive_failure"]
    assert is_genuine_positive(classify_failure(failed_tail("TimeoutError")), spec)
    assert is_genuine_positive(classify_failure(failed_tail("assert 2.0 < 1.5")), spec)
    assert not is_genuine_positive(classify_failure(failed_tail("KeyError: 'x'")), spec)


def test_raises_spec_rejects_foreign_exception():
    spec = CASES["CVE-2025-27516"]["positive_failure"]
    assert is_genuine_positive(classify_failure(failed_tail("Failed: DID NOT RAISE SecurityError")), spec)
    # importlib_key / alt_chain: kum havuzuna ulasmadan tali istisnayla kirilir
    assert not is_genuine_positive(classify_failure(failed_tail("KeyError: 'importlib'")), spec)
    assert not is_genuine_positive(
        classify_failure(failed_tail("AttributeError: type object 'object' has no attribute '__subclasses__()'")),
        spec,
    )


def test_recursion_spec_accepts_only_recursion_error():
    spec = CASES["CVE-2024-4340"]["positive_failure"]
    assert is_genuine_positive(classify_failure(failed_tail("RecursionError: maximum recursion depth exceeded")), spec)
    assert not is_genuine_positive(classify_failure(failed_tail("Failed: DID NOT RAISE SQLParseError")), spec)


def test_asteval_guard_rejects_dunder_probe_and_index_error():
    spec = CASES["CVE-2025-24359"]["positive_failure"]
    good = failed_tail("assert 'no safe attribute' in \"type object 'type' has no attribute 's'\"")
    bad_dunder = failed_tail(
        "assert 'no safe attribute' in \"'wrapper_descriptor' object has no attribute '__globals__'\"",
        extra="E   assert 'no safe attribute' in \"...has no attribute '__globals__'\"",
    )
    bad_index = failed_tail("IndexError: list index out of range")
    assert is_genuine_positive(classify_failure(good), spec)
    assert not is_genuine_positive(classify_failure(bad_dunder), spec)
    assert not is_genuine_positive(classify_failure(bad_index), spec)
    # Madde 13: koruma hic tetiklenmedi -> sablonun acik assert'i, gercek pozitif.
    silent = failed_tail("AssertionError: guard did not fire: no error recorded")
    assert is_genuine_positive(classify_failure(silent), spec)


def test_path_spec_needs_write_witness_not_mock_error():
    """Madde 14: mock baglanti hatasi artik pozitif sayilmaz; disari yazma assert'i sayilir."""
    spec = CASES["CVE-2025-58438"]["positive_failure"]
    witness = failed_tail("AssertionError: wrote outside target directory: ['/tmp/x/nasa_meta.xml']")
    mock_error = failed_tail("requests.exceptions.ConnectionError: Connection refused by Responses")
    assert is_genuine_positive(classify_failure(witness), spec)
    assert not is_genuine_positive(classify_failure(mock_error), spec)


def test_none_spec_is_backward_compatible():
    # beklenti verilmeyince her dusus pozitif sayilir (eski rc-only davranis)
    assert is_genuine_positive(classify_failure(failed_tail("KeyError: 'x'")), None)


# --- genisletilmis gate_decision ----------------------------------------------------

def test_gate_rejects_wrong_failure_type():
    spec = CASES["CVE-2025-27516"]["positive_failure"]
    wrong = classify_failure(failed_tail("KeyError: 'importlib'"))
    assert gate_decision(1, 0, wrong, spec) == "rejected_wrong_failure"


def test_wrong_failure_takes_precedence_over_not_relevant():
    spec = CASES["CVE-2025-27516"]["positive_failure"]
    wrong = classify_failure(failed_tail("KeyError: 'importlib'"))
    assert gate_decision(1, 1, wrong, spec) == "rejected_wrong_failure"


def test_gate_accepts_genuine_positive_with_spec():
    spec = CASES["CVE-2025-27516"]["positive_failure"]
    good = classify_failure(failed_tail("Failed: DID NOT RAISE SecurityError"))
    assert gate_decision(1, 0, good, spec) == "accepted"
    assert gate_decision(1, 1, good, spec) == "rejected_not_relevant"


def test_rc_only_gate_decision_unchanged():
    # failure/spec verilmeyince kararlar eskisiyle ayni
    assert gate_decision(1, 0) == "accepted"
    assert gate_decision(0, 0) == "rejected_not_positive"
    assert gate_decision(1, 1) == "rejected_not_relevant"


def test_rejected_wrong_failure_in_decisions():
    assert "rejected_wrong_failure" in DECISIONS


def test_every_case_declares_positive_failure():
    for cve, case in CASES.items():
        spec = case.get("positive_failure")
        assert spec and spec.get("accept"), cve
        for entry in spec["accept"]:
            assert entry["category"] in {"timeout", "assertion", "did_not_raise", "exception"}


def test_catalog_queue_renders_and_stays_in_scope():
    queued = PILOT_VARIANTS + CATALOG_VARIANTS + REST_VARIANTS
    covered = {v["cve_id"] for v in queued}
    assert covered == set(CASES)
    assert not {v["cve_id"] for v in CATALOG_VARIANTS + REST_VARIANTS} & OUT_OF_SCOPE
    per_cve = {}
    for variant in CATALOG_VARIANTS + REST_VARIANTS:
        source = render_variant_test(CASES[variant["cve_id"]]["template"], variant["payload_expr"])
        ast.parse(source)
        assert "PAYLOAD = __PAYLOAD_EXPR__" not in source
        assert variant["hypothesis"] in {
            "accepted",
            "rejected_not_positive",
            "rejected_not_relevant",
        }
        if variant["operator_id"] != "negative_control":
            per_cve[variant["cve_id"]] = per_cve.get(variant["cve_id"], 0) + 1
    assert all(n <= 8 for n in per_cve.values())


def test_catalog_payload_shapes():
    by_key = {(v["cve_id"], v["variant_id"]): v["payload_expr"] for v in CATALOG_VARIANTS}
    assert eval(by_key[("CVE-2021-32839", "original")]) == "select x /* x" + ("\r\n" * 22) + " */ from t"
    assert eval(by_key[("CVE-2021-32839", "repeat_36")]).count("\r\n") == 36
    assert eval(by_key[("CVE-2024-4340", "depth_80")]) == "[" * 80 + "]" * 80
    assert eval(by_key[("CVE-2024-56201", "attr_name")]) == "{x.y}"
    assert eval(by_key[("CVE-2024-56201", "index_name")]) == "{0}"
    header, payload, signature = eval(by_key[("CVE-2025-61920", "original")])
    assert header.count("aa") == 256000 * 3
    assert payload.startswith("eyJhbGciOiJIUzI1NiJ9.")
    assert signature.endswith("a" * 100)
    short = eval(by_key[("CVE-2025-61920", "length_300000")])
    assert len(short[2].rsplit(".", 1)[-1]) == 300000
