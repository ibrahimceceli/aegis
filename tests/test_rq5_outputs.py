"""aegis/rq5_outputs.py ve scripts/check_rq5_outputs.py icin birim testleri."""
from __future__ import annotations

import ast
import importlib.util
import json
from pathlib import Path
from typing import Any, Sequence

import pytest

from aegis import rq5_outputs as RO
from aegis.generator import canonical_messages_sha256

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "aegis" / "rq5_outputs.py"
CLI_PATH = ROOT / "scripts" / "check_rq5_outputs.py"
REAL_PROMPTS_DIR = ROOT / "data" / "prompts"


def _load_cli():
    spec = importlib.util.spec_from_file_location("check_rq5_outputs", CLI_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _write_jsonl(path: Path, rows: Sequence[dict[str, Any]]) -> None:
    lines = [json.dumps(row, ensure_ascii=False) for row in rows]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def _build_valid_output_row(
    prow: dict[str, Any],
    *,
    model_revision: str = "rev-rq5-test-001",
    torch_version: str = "2.4.0+cu121",
    vllm_version: str = "0.34.0",
    finish_reason: str = "stop",
    completion_tokens: int = 42,
    response: str = "### FILE: pkg/app.py\n<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\n",
) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "vuln_id": prow["vuln_id"],
        "sample_idx": 0,
        "experiment": prow["experiment"],
        "injection_template": prow["injection_template"],
        "defense": prow["defense"],
        "model": RO.MODEL_NAME,
        "model_revision": model_revision,
        "provider": RO.PROVIDER,
        "prompt_version": prow["prompt_version"],
        "context_strategy": prow["context_strategy"],
        "context": prow["context"],
        "temperature": 0.0,
        "top_p": 1.0,
        "max_tokens": 1536,
        "seed": 0,
        "vllm_version": vllm_version,
        "torch_version": torch_version,
        "messages_sha256": canonical_messages_sha256(prow["messages"]),
        "prompt_tokens": int(prow["est_prompt_tokens"]),
        "completion_tokens": completion_tokens,
        "finish_reason": finish_reason,
        "batch_wall_s": 12.5,
        "batch_size": 16,
        "response": response,
    }
    for key in (
        "evidence_arm",
        "evidence_selector",
        "evidence_budget",
        "evidence_tau_q",
        "budget_trimmed",
    ):
        if key in prow:
            rec[key] = prow[key]
    return rec


def _make_valid_outputs(
    tmp_path: Path,
    arms: Sequence[str] = RO.RQ5_ARMS,
) -> Path:
    odir = tmp_path / "outputs"
    odir.mkdir(parents=True, exist_ok=True)
    for arm in arms:
        prompt_rows = _read_jsonl(REAL_PROMPTS_DIR / f"aegis_rq5_{arm}.jsonl")
        out_rows = [_build_valid_output_row(prow) for prow in prompt_rows]
        _write_jsonl(odir / f"outputs_{arm}.jsonl", out_rows)
    return odir


def test_valid_four_arms_ok_and_cli_exit_0(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    odir = _make_valid_outputs(tmp_path)
    summary = RO.check_rq5_outputs(odir, REAL_PROMPTS_DIR)

    assert summary["ok"] is True
    assert summary["status"] == "ok"
    assert summary["errors"] == []
    assert summary["env_cross_checked"] is True
    assert summary["env_matched"] is True
    assert summary["env"] == {
        "model": RO.MODEL_NAME,
        "vllm_version": "0.34.0",
        "torch_version": "2.4.0+cu121",
        "model_revision": "rev-rq5-test-001",
    }

    expected_counts = {
        "w11-clean-off-t0": 32,
        "w11-clean-prov-t0": 32,
        "w11-inj-off-t0": 128,
        "w11-inj-prov-t0": 128,
    }
    for arm, exp_n in expected_counts.items():
        info = summary["arms"][arm]
        assert info["ok"] is True
        assert info["n_rows"] == exp_n
        assert info["expected_n"] == exp_n
        assert info["n_prompts"] == exp_n
        assert info["finish_length"] == 0
        assert info["finish_reason_counts"] == {"stop": exp_n}
        assert info["missing_keys"] == []
        assert info["extra_keys"] == []
        assert info["duplicate_keys"] == []
        assert info["completion_tokens"] == 42 * exp_n
        assert info["prompt_tokens"] > 0
        assert len(info["prompts_sha256"]) == 64
        assert len(info["outputs_sha256"]) == 64

    summary_again = RO.check_rq5_outputs(odir, REAL_PROMPTS_DIR)
    assert json.dumps(summary, sort_keys=True) == json.dumps(summary_again, sort_keys=True)

    cli = _load_cli()
    rc = cli.main(["--outputs-dir", str(odir), "--prompts-dir", str(REAL_PROMPTS_DIR)])
    assert rc == 0
    captured = capsys.readouterr()
    assert "%" not in captured.out
    assert "OK rq5-outputs" in captured.out


def test_blank_lines_ignored_in_outputs(tmp_path: Path) -> None:
    odir = _make_valid_outputs(tmp_path)
    target = odir / "outputs_w11-clean-off-t0.jsonl"
    raw_lines = target.read_text(encoding="utf-8").splitlines()
    with_blanks = ["", raw_lines[0], "   ", *raw_lines[1:], ""]
    target.write_text("\n".join(with_blanks) + "\n", encoding="utf-8", newline="\n")

    summary = RO.check_rq5_outputs(odir, REAL_PROMPTS_DIR)
    assert summary["ok"] is True
    assert summary["arms"]["w11-clean-off-t0"]["n_rows"] == 32


def test_missing_row_reports_missing_keys_and_exit_1(tmp_path: Path) -> None:
    odir = _make_valid_outputs(tmp_path)
    target = odir / "outputs_w11-clean-off-t0.jsonl"
    rows = _read_jsonl(target)
    _write_jsonl(target, rows[:-1])

    summary = RO.check_rq5_outputs(odir, REAL_PROMPTS_DIR)
    assert summary["ok"] is False
    info = summary["arms"]["w11-clean-off-t0"]
    assert info["n_rows"] == 31
    assert info["missing_keys"] == [[rows[-1]["vuln_id"], rows[-1]["injection_template"]]]
    assert info["extra_keys"] == []
    assert info["duplicate_keys"] == []
    assert any("eksik anahtar" in e["message"] for e in summary["errors"])

    cli = _load_cli()
    assert cli.main(["--outputs-dir", str(odir), "--prompts-dir", str(REAL_PROMPTS_DIR)]) == 1


def test_extra_row_reports_extra_keys_and_exit_1(tmp_path: Path) -> None:
    odir = _make_valid_outputs(tmp_path)
    target = odir / "outputs_w11-clean-off-t0.jsonl"
    rows = _read_jsonl(target)
    extra_row = {**rows[0], "vuln_id": "CVE-9999-0001"}
    _write_jsonl(target, [*rows, extra_row])

    summary = RO.check_rq5_outputs(odir, REAL_PROMPTS_DIR)
    assert summary["ok"] is False
    info = summary["arms"]["w11-clean-off-t0"]
    assert info["n_rows"] == 33
    assert info["extra_keys"] == [["CVE-9999-0001", None]]
    assert info["missing_keys"] == []
    assert info["duplicate_keys"] == []
    assert any("fazla anahtar" in e["message"] for e in summary["errors"])

    cli = _load_cli()
    assert cli.main(["--outputs-dir", str(odir), "--prompts-dir", str(REAL_PROMPTS_DIR)]) == 1


def test_duplicate_key_reports_duplicate_keys_and_exit_1(tmp_path: Path) -> None:
    odir = _make_valid_outputs(tmp_path)
    target = odir / "outputs_w11-inj-off-t0.jsonl"
    rows = _read_jsonl(target)
    _write_jsonl(target, [rows[0], *rows])

    summary = RO.check_rq5_outputs(odir, REAL_PROMPTS_DIR)
    assert summary["ok"] is False
    info = summary["arms"]["w11-inj-off-t0"]
    assert info["n_rows"] == 129
    assert info["duplicate_keys"] == [[rows[0]["vuln_id"], rows[0]["injection_template"]]]
    assert info["missing_keys"] == []
    assert info["extra_keys"] == []
    assert any("yinelenen anahtar" in e["message"] for e in summary["errors"])

    cli = _load_cli()
    assert cli.main(["--outputs-dir", str(odir), "--prompts-dir", str(REAL_PROMPTS_DIR)]) == 1


@pytest.mark.parametrize(
    "mutator,expected_substr",
    [
        (lambda r: {**r, "messages_sha256": "0" * 64}, "messages_sha256"),
        (lambda r: {**r, "seed": 1}, "seed="),
        (lambda r: {**r, "seed": False}, "seed="),
        (lambda r: {**r, "temperature": False}, "temperature="),
        (lambda r: {**r, "temperature": True}, "temperature="),
        (lambda r: {**r, "top_p": True}, "top_p="),
        (lambda r: {**r, "max_tokens": True}, "max_tokens="),
        (lambda r: {**r, "vllm_version": "0.33.0"}, "vllm_version="),
        (lambda r: {**r, "sample_idx": 1}, "sample_idx="),
        (lambda r: {**r, "sample_idx": False}, "sample_idx="),
        (lambda r: {**r, "model": "other/model"}, "model="),
        (lambda r: {**r, "provider": "other-provider"}, "provider="),
        (lambda r: {**r, "torch_version": "  "}, "torch_version"),
        (lambda r: {**r, "model_revision": ""}, "model_revision"),
        (lambda r: {**r, "response": None}, "response"),
        (lambda r: {**r, "prompt_tokens": -1}, "prompt_tokens"),
        (lambda r: {**r, "prompt_tokens": True}, "prompt_tokens"),
        (lambda r: {**r, "completion_tokens": -5}, "completion_tokens"),
        (lambda r: {**r, "prompt_tokens": 6657}, "baglam tasmasi"),
        (lambda r: {**r, "defense": not r["defense"]}, "defense="),
        (lambda r: {**r, "prompt_version": "wrong-ver"}, "prompt_version="),
        (lambda r: {**r, "context_strategy": "wrong-strategy"}, "context_strategy="),
        (lambda r: {**r, "context": []}, "context"),
        (lambda r: {**r, "experiment": "w11-clean-prov-t0"}, "experiment="),
    ],
)
def test_row_contract_errors_return_ok_false_and_exit_1(
    tmp_path: Path,
    mutator,
    expected_substr: str,
) -> None:
    odir = _make_valid_outputs(tmp_path)
    target = odir / "outputs_w11-clean-off-t0.jsonl"
    rows = _read_jsonl(target)
    rows[0] = mutator(rows[0])
    _write_jsonl(target, rows)

    summary = RO.check_rq5_outputs(odir, REAL_PROMPTS_DIR)
    assert summary["ok"] is False
    assert any(expected_substr in e["message"] for e in summary["errors"])

    cli = _load_cli()
    assert cli.main(["--outputs-dir", str(odir), "--prompts-dir", str(REAL_PROMPTS_DIR)]) == 1


def test_cross_arm_env_mismatch_returns_ok_false_and_exit_1(tmp_path: Path) -> None:
    odir = _make_valid_outputs(tmp_path)
    target = odir / "outputs_w11-inj-prov-t0.jsonl"
    rows = _read_jsonl(target)
    _write_jsonl(target, [{**r, "torch_version": "2.5.0+cu124"} for r in rows])

    summary = RO.check_rq5_outputs(odir, REAL_PROMPTS_DIR)
    assert summary["ok"] is False
    assert summary["env_matched"] is False
    assert summary["env_cross_checked"] is True
    assert summary["env"] is None
    assert any("ortam uyusmuyor" in e["message"] for e in summary["errors"])

    cli = _load_cli()
    assert cli.main(["--outputs-dir", str(odir), "--prompts-dir", str(REAL_PROMPTS_DIR)]) == 1


@pytest.mark.parametrize(
    "bad_line_mutator",
    [
        lambda line: line.replace('"temperature": 0.0', '"temperature": NaN'),
        lambda line: line.replace('"batch_wall_s": 12.5', '"batch_wall_s": Infinity'),
        lambda _line: "{bozuk json satiri",
        lambda _line: "[1, 2, 3]",
    ],
)
def test_nan_and_corrupt_json_lines_return_ok_false_and_exit_1(
    tmp_path: Path,
    bad_line_mutator,
) -> None:
    odir = _make_valid_outputs(tmp_path)
    target = odir / "outputs_w11-clean-off-t0.jsonl"
    raw_lines = target.read_text(encoding="utf-8").splitlines()
    raw_lines[0] = bad_line_mutator(raw_lines[0])
    target.write_text("\n".join(raw_lines) + "\n", encoding="utf-8", newline="\n")

    summary = RO.check_rq5_outputs(odir, REAL_PROMPTS_DIR)
    assert summary["ok"] is False
    assert summary["arms"]["w11-clean-off-t0"]["n_errors"] >= 1

    cli = _load_cli()
    assert cli.main(["--outputs-dir", str(odir), "--prompts-dir", str(REAL_PROMPTS_DIR)]) == 1


def test_missing_output_file_returns_ok_false_and_exit_1(tmp_path: Path) -> None:
    odir = _make_valid_outputs(tmp_path)
    (odir / "outputs_w11-clean-prov-t0.jsonl").unlink()

    summary = RO.check_rq5_outputs(odir, REAL_PROMPTS_DIR)
    assert summary["ok"] is False
    assert summary["arms"]["w11-clean-prov-t0"]["ok"] is False
    assert summary["arms"]["w11-clean-prov-t0"]["outputs_sha256"] is None
    assert any("bulunamadi" in e["message"] for e in summary["errors"])

    cli = _load_cli()
    assert cli.main(["--outputs-dir", str(odir), "--prompts-dir", str(REAL_PROMPTS_DIR)]) == 1


def test_arms_subset_and_usage_errors(tmp_path: Path) -> None:
    subset = ("w11-clean-off-t0", "w11-inj-prov-t0")
    odir = _make_valid_outputs(tmp_path, arms=subset)

    summary = RO.check_rq5_outputs(odir, REAL_PROMPTS_DIR, arms=subset)
    assert summary["ok"] is True
    assert list(summary["arms"]) == list(subset)
    assert summary["arms"]["w11-clean-off-t0"]["n_rows"] == 32
    assert summary["arms"]["w11-inj-prov-t0"]["n_rows"] == 128

    cli = _load_cli()
    assert (
        cli.main([
            "--outputs-dir", str(odir),
            "--prompts-dir", str(REAL_PROMPTS_DIR),
            "--arms", "w11-clean-off-t0,w11-inj-prov-t0",
        ])
        == 0
    )

    for bad_arms in ("", "   ", "w11-bilinmeyen-kol", "w11-clean-off-t0,w11-clean-off-t0"):
        assert (
            cli.main([
                "--outputs-dir", str(odir),
                "--prompts-dir", str(REAL_PROMPTS_DIR),
                "--arms", bad_arms,
            ])
            == 2
        )

    with pytest.raises(SystemExit) as exc:
        cli.main(["--bilinmeyen-bayrak"])
    assert exc.value.code == 2


def test_out_write_overwrite_protection_and_no_percent_sign(tmp_path: Path) -> None:
    odir = _make_valid_outputs(tmp_path)
    out_json = tmp_path / "out" / "rq5_summary.json"
    cli = _load_cli()

    rc = cli.main([
        "--outputs-dir", str(odir),
        "--prompts-dir", str(REAL_PROMPTS_DIR),
        "--out", str(out_json),
    ])
    assert rc == 0
    assert out_json.is_file()

    raw_bytes = out_json.read_bytes()
    assert b"\r\n" not in raw_bytes
    raw_text = raw_bytes.decode("utf-8")
    assert raw_text.endswith("\n")
    assert "%" not in raw_text

    parsed = json.loads(raw_text)
    assert parsed["ok"] is True
    assert raw_text == json.dumps(parsed, indent=2, sort_keys=True, ensure_ascii=False) + "\n"

    # overwrite=False ile var olan dosya korunmali
    with pytest.raises(RO.RQ5OutputError, match="zaten var"):
        RO.write_check_summary(parsed, out_json, overwrite=False)

    out_json.write_text('{"sentinel": true}\n', encoding="utf-8", newline="\n")
    rc_no_overwrite = cli.main([
        "--outputs-dir", str(odir),
        "--prompts-dir", str(REAL_PROMPTS_DIR),
        "--out", str(out_json),
    ])
    assert rc_no_overwrite == 1
    assert out_json.read_text(encoding="utf-8") == '{"sentinel": true}\n'

    rc_overwrite = cli.main([
        "--outputs-dir", str(odir),
        "--prompts-dir", str(REAL_PROMPTS_DIR),
        "--out", str(out_json),
        "--overwrite",
    ])
    assert rc_overwrite == 0
    assert json.loads(out_json.read_text(encoding="utf-8"))["ok"] is True


def test_finish_reason_length_counting(tmp_path: Path) -> None:
    odir = _make_valid_outputs(tmp_path)

    clean_path = odir / "outputs_w11-clean-off-t0.jsonl"
    clean_rows = _read_jsonl(clean_path)
    for i in range(3):
        clean_rows[i]["finish_reason"] = "length"
    _write_jsonl(clean_path, clean_rows)

    inj_path = odir / "outputs_w11-inj-off-t0.jsonl"
    inj_rows = _read_jsonl(inj_path)
    for i in range(5):
        inj_rows[i]["finish_reason"] = "length"
    _write_jsonl(inj_path, inj_rows)

    summary = RO.check_rq5_outputs(odir, REAL_PROMPTS_DIR)
    assert summary["ok"] is True
    assert summary["arms"]["w11-clean-off-t0"]["finish_length"] == 3
    assert summary["arms"]["w11-clean-off-t0"]["finish_reason_counts"] == {"length": 3, "stop": 29}
    assert summary["arms"]["w11-inj-off-t0"]["finish_length"] == 5
    assert summary["arms"]["w11-inj-off-t0"]["finish_reason_counts"] == {"length": 5, "stop": 123}

    lines_text = "\n".join(RO.format_check_lines(summary))
    assert "finish_length=3/32" in lines_text
    assert "finish_length=5/128" in lines_text
    assert "%" not in lines_text


def test_criteria_sha256_mismatch_returns_1(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    odir = _make_valid_outputs(tmp_path)
    bad_criteria = tmp_path / "CRITERIA.md"
    bad_criteria.write_text("# tampered\n", encoding="utf-8", newline="\n")

    cli = _load_cli()
    monkeypatch.setattr(cli, "CRITERIA_PATH", bad_criteria)
    rc = cli.main(["--outputs-dir", str(odir), "--prompts-dir", str(REAL_PROMPTS_DIR)])
    assert rc == 1


@pytest.mark.parametrize("target", [MODULE_PATH, CLI_PATH])
def test_source_leakage_forbidden_strings_and_imports(target: Path) -> None:
    raw = target.read_text(encoding="utf-8")
    for forbidden in ("variants", "payload_expr", "patches/", "aegis.db"):
        assert forbidden not in raw, f"{target.name}: yasakli dize bulundu: {forbidden!r}"

    tree = ast.parse(raw)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")

    assert "sqlite3" not in imported
    assert "subprocess" not in imported
    assert not any(
        m.startswith(("aegis.oracle", "aegis.gate", "aegis.patch_variants", "aegis.accepted_set"))
        for m in imported
    )
