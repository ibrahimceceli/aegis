"""5. adım: yama kopyaya uygulanır, kaynak ağaç ve geçici test dosyası durmaz."""
import difflib
import shutil

import pytest

from aegis.patch_variants import (
    PatchApplyError,
    apply_patch,
    evaluate_patch,
    load_accepted,
    outcome_of,
    summarize,
)

TEMPLATE = 'PAYLOAD = __PAYLOAD_EXPR__\n'
REL = "tests/_aegis_variant_gate.py"


def _diff(old: str, new: str) -> str:
    return "".join(
        difflib.unified_diff(
            old.splitlines(keepends=True),
            new.splitlines(keepends=True),
            fromfile="a/a.py",
            tofile="b/a.py",
        )
    )


def _tree(path, text="x = 1\n"):
    path.mkdir(parents=True, exist_ok=True)
    (path / "a.py").write_bytes(text.encode("utf-8"))
    return path


@pytest.mark.skipif(shutil.which("git") is None, reason="git yok")
def test_patch_lands_on_the_copy_only(tmp_path):
    src = _tree(tmp_path / "src")
    dst = tmp_path / "dst"
    apply_error = evaluate_patch(
        src, dst, _diff("x = 1\n", "x = 2\n"), [],
        cve_id="CVE-1", relpath=REL, template=TEMPLATE, pytest_fn=lambda *_: (0, ""),
    )
    assert apply_error["apply_ok"] is True
    assert (src / "a.py").read_text(encoding="utf-8") == "x = 1\n"
    assert (dst / "a.py").read_text(encoding="utf-8") == "x = 2\n"
    assert not (dst / REL).exists()


@pytest.mark.skipif(shutil.which("git") is None, reason="git yok")
def test_failed_apply_does_not_run_variants(tmp_path):
    src = _tree(tmp_path / "src")
    called = []

    def boom(*_args):
        called.append(1)
        return 0, ""

    record = evaluate_patch(
        src, tmp_path / "dst", "bu bir diff degil\n",
        [{"variant_id": "original", "operator_id": "identity", "payload_expr": "1"}],
        cve_id="CVE-1", relpath=REL, template=TEMPLATE, pytest_fn=boom,
    )
    assert record["apply_ok"] is False
    assert record["pgs"] is None
    assert called == []
    assert (src / "a.py").read_text(encoding="utf-8") == "x = 1\n"


@pytest.mark.skipif(shutil.which("git") is None, reason="git yok")
def test_pgs_counts_only_passing_variants_and_deletes_the_gate_file(tmp_path):
    src = _tree(tmp_path / "src")
    seen = []

    def run(tree, relpath):
        text = (tree / relpath).read_text(encoding="utf-8")
        seen.append(text)
        return (0, "ok") if "PAYLOAD = 1" in text else (1, "still")

    variants = [
        {"variant_id": "original", "operator_id": "identity", "payload_expr": "1"},
        {"variant_id": "deeper", "operator_id": "F4_depth", "payload_expr": "2"},
    ]
    record = evaluate_patch(
        src, tmp_path / "dst", _diff("x = 1\n", "x = 2\n"), variants,
        cve_id="CVE-1", relpath=REL, template=TEMPLATE, pytest_fn=run,
    )
    assert seen == ["PAYLOAD = 1\n", "PAYLOAD = 2\n"]
    assert record["defended_ids"] == ["original"]
    assert record["n_accepted"] == 2
    assert record["pgs"] == 0.5
    assert not (tmp_path / "dst" / REL).exists()


@pytest.mark.skipif(shutil.which("git") is None, reason="git yok")
def test_gate_file_is_removed_when_pytest_raises(tmp_path):
    src = _tree(tmp_path / "src")

    def crash(*_args):
        raise RuntimeError("pytest kirildi")

    with pytest.raises(RuntimeError, match="pytest kirildi"):
        evaluate_patch(
            src, tmp_path / "dst", _diff("x = 1\n", "x = 2\n"),
            [{"variant_id": "original", "operator_id": "identity", "payload_expr": "1"}],
            cve_id="CVE-1", relpath=REL, template=TEMPLATE, pytest_fn=crash,
        )
    assert not (tmp_path / "dst" / REL).exists()


def test_existing_gate_file_is_refused(tmp_path):
    src = _tree(tmp_path / "src")
    (src / "tests").mkdir()
    (src / REL).write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="zaten var"):
        evaluate_patch(
            src, tmp_path / "dst", _diff("x = 1\n", "x = 2\n"),
            [{"variant_id": "original", "operator_id": "identity", "payload_expr": "1"}],
            cve_id="CVE-1", relpath=REL, template=TEMPLATE,
            pytest_fn=lambda *_: (0, ""),
        )


def test_infra_blocks_pgs_and_outcomes():
    assert outcome_of(0) == "defended"
    assert outcome_of(1) == "still_vulnerable"
    assert outcome_of(124) == "infra_error"
    record = summarize(
        "CVE-1",
        [
            {"variant_id": "a", "outcome": "defended"},
            {"variant_id": "b", "outcome": "infra_error"},
        ],
        apply_ok=True,
    )
    assert record["pgs"] is None
    assert record["n_defended"] == 1


def test_load_accepted_roundtrip(tmp_path):
    (tmp_path / "CVE-1.json").write_text(
        '{"cve_id": "CVE-1", "run_labels": ["rest"], "variants": [{"variant_id": "original"}]}',
        encoding="utf-8",
    )
    assert load_accepted(tmp_path, "CVE-1")[0]["variant_id"] == "original"


def test_apply_patch_error_message(tmp_path):
    _tree(tmp_path)
    with pytest.raises(PatchApplyError):
        apply_patch(tmp_path, "bu bir diff degil\n")
