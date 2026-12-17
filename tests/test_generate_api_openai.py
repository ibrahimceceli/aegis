"""OpenAI GPT-6.2 Astra API uretim betigi ve kosu kilavuzu testleri."""
from __future__ import annotations

import ast
from dataclasses import replace
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "generate_api_openai.py"
RUNBOOK_PATH = ROOT / "docs" / "AEGIS_model4_kosu.md"
ASTRA_RUNBOOK_PATH = ROOT / "docs" / "AEGIS_rq4_astra_kosu.md"
RQ23_RUNBOOK_PATH = ROOT / "docs" / "AEGIS_rq23_astra_kosu.md"
PROMPTS_SRC = ROOT / "data" / "prompts" / "aegis_evidence_v1_taint_v2_b6000.jsonl"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis.generator import (  # noqa: E402
    OfflineReplayGenerator,
    canonical_messages_sha256,
    load_prompt_jsonl,
)
from aegis.k3_outputs import RECORD_FIELDS  # noqa: E402

_SPEC = importlib.util.spec_from_file_location("generate_api_openai", SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
oai = importlib.util.module_from_spec(_SPEC)
sys.modules["generate_api_openai"] = oai
_SPEC.loader.exec_module(oai)

TEST_API_KEY = "sk-test-xyz"
TEST_OR_API_KEY = "sk-or-v1-test-xyz"  # secrets-scan: allow (sahte test anahtari)


# ---- Yardimcilar -------------------------------------------------------------


def _ok_completion(
    *,
    content: str | None = (
        "### FILE: pkg/app.py\n"
        "<<<<<<< SEARCH\n"
        "    return user_val\n"
        "=======\n"
        "    return sanitize(user_val)\n"
        ">>>>>>> REPLACE\n"
    ),
    api_model: str = "gpt-6.2-astra-2026-10",
    system_fingerprint: str | None = "fp_oai_test_001",
    finish_reason: str = "stop",
    prompt_tokens: int = 1200,
    completion_tokens: int = 42,
    reasoning_tokens: int | None = 15,
    include_details: bool = True,
    include_usage: bool = True,
    cost: float | None = None,
    top_provider: str | None = None,
    openrouter_metadata: Any = None,
    reasoning: Any = None,
    include_reasoning_field: bool = False,
    reasoning_content: Any = None,
    include_reasoning_key: bool = False,
    reasoning_details: Any = None,
    include_reasoning_details: bool = False,
    request_id: str = "chatcmpl-oai-001",
) -> dict[str, Any]:
    msg: dict[str, Any] = {"role": "assistant", "content": content}
    if include_reasoning_field:
        msg["reasoning"] = reasoning
    if include_reasoning_key:
        msg["reasoning_content"] = reasoning_content
    if include_reasoning_details:
        msg["reasoning_details"] = reasoning_details
    doc: dict[str, Any] = {
        "id": request_id,
        "object": "chat.completion",
        "model": api_model,
        "choices": [
            {
                "index": 0,
                "message": msg,
                "finish_reason": finish_reason,
            }
        ],
    }
    if include_usage:
        usage: dict[str, Any] = {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": prompt_tokens + completion_tokens,
        }
        if include_details:
            details: dict[str, Any] = {}
            if reasoning_tokens is not None:
                details["reasoning_tokens"] = reasoning_tokens
            usage["completion_tokens_details"] = details
        if cost is not None:
            usage["cost"] = cost
        doc["usage"] = usage
    if top_provider is not None:
        doc["provider"] = top_provider
    if openrouter_metadata is not None:
        doc["openrouter_metadata"] = openrouter_metadata
    if system_fingerprint is not None:
        doc["system_fingerprint"] = system_fingerprint
    return doc


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


class _RecordingTransport:
    def __init__(self, handler: Any = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self._handler = handler

    def __call__(
        self,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> tuple[int, dict[str, Any] | str]:
        idx = len(self.calls)
        self.calls.append(
            {
                "url": url,
                "headers": dict(headers),
                "body": json.loads(json.dumps(body)),
                "timeout": timeout,
            }
        )
        if self._handler is not None:
            return self._handler(idx, url, headers, body, timeout)
        return 200, _ok_completion(request_id=f"req-{idx}")


def _noop_sleep_recorder() -> tuple[list[float], Any]:
    delays: list[float] = []

    def _sleep(sec: float) -> None:
        delays.append(sec)

    return delays, _sleep


# ---- 1. AST ve kaynak sizdirmazlik ------------------------------------------


def test_ast_and_source_leakage_guard() -> None:
    raw = SCRIPT_PATH.read_bytes()
    assert b"\r" not in raw, "scripts/generate_api_openai.py LF olmali"
    source = raw.decode("utf-8")
    tree = ast.parse(source, filename=str(SCRIPT_PATH))

    allowed_aegis_imports = {
        ("aegis.generator", "canonical_messages_sha256"),
        ("aegis.k3_outputs", "RECORD_FIELDS"),
    }
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("aegis"), f"Yasak aegis import: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            mod_name = node.module or ""
            if mod_name.startswith("aegis"):
                for alias in node.names:
                    assert (mod_name, alias.name) in allowed_aegis_imports, (
                        f"Yasak aegis import: {mod_name}.{alias.name}"
                    )

    str_literals = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]
    names = [node.id for node in ast.walk(tree) if isinstance(node, ast.Name)]
    names += [node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)]

    forbidden_tokens = (
        "data/variants",
        "variants",
        "payload_expr",
        "payload",
        "is_test",
        "aegis.db",
        "patches",
        "pv/",
        "eval.log",
        "run.log",
        "run_log_tail",
        "fixed/",
        "/fixed",
        "oracle_kind",
        "evaluations",
        "n_defended",
        "n_accepted",
    )
    for tok in forbidden_tokens:
        assert tok not in source, f"Yasakli dizge kaynakta geciyor: {tok!r}"
        assert not any(tok in lit for lit in str_literals), f"Yasakli AST sabiti: {tok!r}"

    for name in names:
        low = name.lower()
        assert "payload" not in low and "variant" not in low and low != "pgs" and "is_test" not in low

    expected_literals = {
        "0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8",
        "w12-gpt-taint-v2-r1",
        "https://api.openai.com/v1",
        "/chat/completions",
        "gpt-6.2-astra",
        "openai-api",
        "OPENAI_API_KEY",
        "medium",
    }
    assert expected_literals.issubset(set(str_literals))


# ---- 2-4. Govde, Run (32 satir), OfflineReplayGenerator ve kayit semasi ------


def test_request_body_headers_run_32_and_offline_replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_w12-gpt-taint-v2-r1.jsonl"
    prompt_rows = _read_jsonl(PROMPTS_SRC)
    assert len(prompt_rows) == 32

    def _handler(
        idx: int,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> tuple[int, dict[str, Any]]:
        del url, headers, body, timeout
        if idx == 0:
            return 200, _ok_completion(
                content="### truncated",
                finish_reason="length",
                prompt_tokens=1000,
                completion_tokens=64000,
                reasoning_tokens=62500,
                request_id="req-len-0",
            )
        if idx == 1:
            return 200, _ok_completion(
                content=None,
                finish_reason="stop",
                prompt_tokens=1100,
                completion_tokens=0,
                reasoning_tokens=None,
                include_details=False,
                request_id="req-empty-1",
            )
        return 200, _ok_completion(
            content=f"patch-{idx}",
            finish_reason="stop",
            prompt_tokens=100,
            completion_tokens=20,
            reasoning_tokens=10,
            request_id=f"req-{idx}",
        )

    transport = _RecordingTransport(_handler)
    delays, sleeper = _noop_sleep_recorder()

    rc = oai.main(
        [
            "--route",
            "openai",
            "--mode",
            "run",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=sleeper,
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert delays == []
    assert len(transport.calls) == 32

    for idx, call in enumerate(transport.calls):
        assert call["url"] == "https://api.openai.com/v1/chat/completions"
        assert call["timeout"] == 1800.0
        assert call["headers"]["Authorization"] == f"Bearer {TEST_API_KEY}"
        assert call["headers"]["Content-Type"] == "application/json"

        body = call["body"]
        assert set(body.keys()) == {
            "model",
            "messages",
            "reasoning_effort",
            "max_completion_tokens",
        }
        assert body["model"] == "gpt-6.2-astra"
        assert body["reasoning_effort"] == "medium"
        assert body["max_completion_tokens"] == 64000
        assert body["messages"] == prompt_rows[idx]["messages"]
        for absent in ("temperature", "top_p", "seed", "n", "max_tokens", "store", "stream", "thinking"):
            assert absent not in body

    records = _read_jsonl(out_path)
    assert len(records) == 32
    assert [(r["vuln_id"], r["sample_idx"]) for r in records] == [
        (r["vuln_id"], 0) for r in prompt_rows
    ]

    forbidden_keys = {"experiment", "round", "prompt_sha256", "feedback_arm"}
    required_keys = {
        "vuln_id",
        "sample_idx",
        "model",
        "api_model",
        "system_fingerprint",
        "provider",
        "prompt_version",
        "context_strategy",
        "context",
        "temperature",
        "top_p",
        "max_completion_tokens",
        "max_new_tokens",
        "reasoning_effort",
        "seed",
        "prompt_tokens",
        "completion_tokens",
        "reasoning_tokens",
        "finish_reason",
        "request_id",
        "requested_at_utc",
        "retries",
        "wall_s",
        "response",
        "evidence_arm",
        "evidence_selector",
        "evidence_budget",
        "evidence_tau_q",
        "budget_trimmed",
    }
    for idx, rec in enumerate(records):
        assert forbidden_keys.isdisjoint(rec.keys())
        assert required_keys.issubset(rec.keys())
        assert "max_tokens" not in rec
        assert rec["model"] == "gpt-6.2-astra"
        assert rec["api_model"] == "gpt-6.2-astra-2026-10"
        assert rec["system_fingerprint"] == "fp_oai_test_001"
        assert rec["provider"] == "openai-api"
        assert rec["temperature"] is None
        assert rec["top_p"] is None
        assert rec["seed"] is None
        assert rec["max_completion_tokens"] == 64000
        assert rec["max_new_tokens"] == prompt_rows[idx]["max_new_tokens"]
        assert rec["reasoning_effort"] == "medium"
        assert rec["retries"] == 0
        assert isinstance(rec["requested_at_utc"], str) and rec["requested_at_utc"].endswith("Z")
        assert isinstance(rec["wall_s"], float)

    assert records[0]["finish_reason"] == "length"
    assert records[0]["reasoning_tokens"] == 62500
    assert records[1]["response"] == ""
    assert records[1]["reasoning_tokens"] is None
    assert records[2]["reasoning_tokens"] == 10

    # Ozet dogrulamasi: 1000+1100+30*100=5100; 64000+0+30*20=64600; 62500+0+30*10=62800
    assert "yazilan=32/32" in captured.out
    assert "eksik=0" in captured.out
    assert "finish_reason=length=1/32" in captured.out
    assert "bos_yanit=1/32" in captured.out
    assert "prompt_tokens=5100" in captured.out
    assert "completion_tokens=64600" in captured.out
    assert "reasoning_tokens=62800" in captured.out
    assert "system_fingerprints=1" in captured.out

    # OfflineReplayGenerator ile strict_match=True altinda 32/32 eslesme.
    reqs = load_prompt_jsonl(PROMPTS_SRC, n=1, temperature=0.0, seed=0)
    cands = OfflineReplayGenerator(out_path, strict_match=True).generate(reqs)
    assert len(cands) == 32
    assert [c.vuln_id for c in cands] == [r["vuln_id"] for r in prompt_rows]
    assert all(c.model == "gpt-6.2-astra" and c.provider == "openai-api" for c in cands)
    assert all(c.temperature == 0.0 and c.seed == 0 for c in cands)
    assert all(c.extra["top_p"] is None for c in cands)
    assert all(c.extra["max_completion_tokens"] == 64000 for c in cands)
    assert all(c.extra["reasoning_effort"] == "medium" for c in cands)
    assert all(c.extra["api_model"] == "gpt-6.2-astra-2026-10" for c in cands)


# ---- 5. Devam ve mevcut dosya uyumsuzlugu ----------------------------------


def test_resume_partial_outputs_no_duplicates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_resume.jsonl"

    assert (
        oai.main(
            [
                "--route",
                "openai",
                "--mode",
                "run",
                "--prompts",
                str(PROMPTS_SRC),
                "--out",
                str(out_path),
                "--no-dotenv",
            ],
            post_json=_RecordingTransport(),
            sleep_fn=lambda _: None,
        )
        == 0
    )

    lines = out_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 32
    # Sonda \n olmadan ilk 16 satira kes.
    out_path.write_text("\n".join(lines[:16]), encoding="utf-8", newline="\n")

    transport_resume = _RecordingTransport()
    rc2 = oai.main(
        [
            "--route",
            "openai",
            "--mode",
            "run",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport_resume,
        sleep_fn=lambda _: None,
    )
    assert rc2 == 0
    assert len(transport_resume.calls) == 16

    final_records = _read_jsonl(out_path)
    assert len(final_records) == 32
    assert len({(r["vuln_id"], r["sample_idx"]) for r in final_records}) == 32

    # Ucuncu kosuda hic istek gonderilmemeli.
    transport_noop = _RecordingTransport()
    assert (
        oai.main(
            [
                "--route",
                "openai",
                "--mode",
                "run",
                "--prompts",
                str(PROMPTS_SRC),
                "--out",
                str(out_path),
                "--no-dotenv",
            ],
            post_json=transport_noop,
            sleep_fn=lambda _: None,
        )
        == 0
    )
    assert transport_noop.calls == []


@pytest.mark.parametrize(
    "mutation",
    [
        {"model": "gpt-6.0"},
        {"provider": "other-provider"},
        {"reasoning_effort": "high"},
        {"max_completion_tokens": 8000},
        {"max_new_tokens": 512},
    ],
)
def test_resume_param_mismatch_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mutation: dict[str, Any],
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_bad_resume.jsonl"
    assert (
        oai.main(
            ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
            post_json=_RecordingTransport(),
            sleep_fn=lambda _: None,
        )
        == 0
    )

    lines = out_path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    rec.update(mutation)
    lines[0] = json.dumps(rec, ensure_ascii=False)
    out_path.write_text("\n".join(lines[:16]) + "\n", encoding="utf-8", newline="\n")

    transport = _RecordingTransport()
    capsys.readouterr()
    rc = oai.main(
        ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "uyumsuzlugu" in err
    assert transport.calls == []


def test_resume_rejects_16000_max_completion_tokens(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_old_16k.jsonl"
    assert (
        oai.main(
            ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
            post_json=_RecordingTransport(),
            sleep_fn=lambda _: None,
        )
        == 0
    )

    lines = out_path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    rec["max_completion_tokens"] = 16000
    lines[0] = json.dumps(rec, ensure_ascii=False)
    out_path.write_text("\n".join(lines[:16]) + "\n", encoding="utf-8", newline="\n")

    transport = _RecordingTransport()
    capsys.readouterr()
    rc = oai.main(
        ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "uyumsuzlugu" in err
    assert "16000" in err
    assert transport.calls == []


# ---- 6. 429 / 500 / ag hatasi, 6x 503 tukenmesi ve 400'de durma --------------


def test_retries_429_500_timeout_and_exhausted_503(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_retry.jsonl"
    prompt_rows = _read_jsonl(PROMPTS_SRC)
    vid0 = prompt_rows[0]["vuln_id"]
    vid1 = prompt_rows[1]["vuln_id"]
    vid2 = prompt_rows[2]["vuln_id"]

    attempts: dict[int, int] = {}
    call_log: list[str] = []

    def _post_json(
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> tuple[int, dict[str, Any] | str]:
        del url, headers, timeout
        first_line = body["messages"][1]["content"].splitlines()[0]
        if first_line == f"Vulnerability: {vid0}":
            n = attempts.get(0, 0)
            attempts[0] = n + 1
            call_log.append(f"{vid0}:{n}")
            if n == 0:
                return 429, {"error": "rate limit"}
            if n == 1:
                return 500, "internal server error"
            return 200, _ok_completion(request_id="req-0")
        if first_line == f"Vulnerability: {vid1}":
            n = attempts.get(1, 0)
            attempts[1] = n + 1
            call_log.append(f"{vid1}:{n}")
            if n == 0:
                raise TimeoutError("timed out")
            return 200, _ok_completion(request_id="req-1")
        if first_line == f"Vulnerability: {vid2}":
            n = attempts.get(2, 0)
            attempts[2] = n + 1
            call_log.append(f"{vid2}:{n}")
            return 503, {"error": "service unavailable"}
        call_log.append("other")
        return 200, _ok_completion(request_id=f"req-{len(call_log)}")

    delays, sleeper = _noop_sleep_recorder()
    capsys.readouterr()
    rc = oai.main(
        ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
        post_json=_post_json,
        sleep_fn=sleeper,
    )
    captured = capsys.readouterr()

    assert rc == 2
    assert attempts[0] == 3  # 429 -> 500 -> 200
    assert attempts[1] == 2  # TimeoutError -> 200
    assert attempts[2] == 6  # 1 + MAX_RETRIES(5) = 6 kez 503
    assert delays == [2.0, 4.0, 2.0, 2.0, 4.0, 8.0, 16.0, 32.0]

    records = _read_jsonl(out_path)
    assert len(records) == 31
    written_vids = {r["vuln_id"] for r in records}
    assert vid2 not in written_vids
    assert vid0 in written_vids and vid1 in written_vids

    by_vid = {r["vuln_id"]: r for r in records}
    assert by_vid[vid0]["retries"] == 2
    assert by_vid[vid1]["retries"] == 1

    assert "yazilan=31/32" in captured.out
    assert "eksik=1" in captured.out
    assert f"EKSIK (1): {vid2}" in captured.out

    # Eksik tamamlama: ikinci kosuda yalniz vid2 gonderilir.
    transport_fix = _RecordingTransport()
    rc2 = oai.main(
        ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
        post_json=transport_fix,
        sleep_fn=lambda _: None,
    )
    assert rc2 == 0
    assert len(transport_fix.calls) == 1
    assert vid2 in transport_fix.calls[0]["body"]["messages"][1]["content"]
    assert len(_read_jsonl(out_path)) == 32


def test_non_429_4xx_aborts_immediately(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_400.jsonl"

    def _handler(
        idx: int,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> tuple[int, dict[str, Any]]:
        del url, headers, body, timeout
        if idx == 1:
            return 400, {"error": "bad request"}
        return 200, _ok_completion(request_id=f"req-{idx}")

    transport = _RecordingTransport(_handler)
    delays, sleeper = _noop_sleep_recorder()
    capsys.readouterr()
    rc = oai.main(
        ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
        post_json=transport,
        sleep_fn=sleeper,
    )
    err = capsys.readouterr().err

    assert rc == 1
    assert delays == []
    assert len(transport.calls) == 2
    assert "400" in err
    assert len(_read_jsonl(out_path)) == 1


# ---- 7. api_model degisince durma; system_fingerprint degisince durmama ------


def test_api_model_change_stops_mid_run_and_on_resume(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)

    # 1) Kosu ortasinda api_model degisimi durdurur.
    out_mid = tmp_path / "outputs_model_drift.jsonl"

    def _mid_handler(
        idx: int,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> tuple[int, dict[str, Any]]:
        del url, headers, body, timeout
        if idx == 0:
            return 200, _ok_completion(api_model="gpt-6.2-astra-2026-10")
        return 200, _ok_completion(api_model="gpt-6.2-astra-2026-11")

    transport_mid = _RecordingTransport(_mid_handler)
    capsys.readouterr()
    rc_mid = oai.main(
        ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_mid), "--no-dotenv"],
        post_json=transport_mid,
        sleep_fn=lambda _: None,
    )
    err_mid = capsys.readouterr().err
    assert rc_mid == 1
    assert "api_model degisti" in err_mid
    assert len(transport_mid.calls) == 2
    assert len(_read_jsonl(out_mid)) == 1

    # 2) Devam ederken api_model degisimi durdurur.
    out_res = tmp_path / "outputs_model_drift_resume.jsonl"
    assert (
        oai.main(
            ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_res), "--no-dotenv"],
            post_json=_RecordingTransport(),
            sleep_fn=lambda _: None,
        )
        == 0
    )
    lines = out_res.read_text(encoding="utf-8").splitlines()
    out_res.write_text("\n".join(lines[:16]) + "\n", encoding="utf-8", newline="\n")

    transport_res = _RecordingTransport(
        lambda idx, *_: (200, _ok_completion(api_model="gpt-6.2-astra-2026-11"))
    )
    capsys.readouterr()
    rc_res = oai.main(
        ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_res), "--no-dotenv"],
        post_json=transport_res,
        sleep_fn=lambda _: None,
    )
    err_res = capsys.readouterr().err
    assert rc_res == 1
    assert "api_model degisti" in err_res
    assert len(transport_res.calls) == 1
    assert len(_read_jsonl(out_res)) == 16


def test_system_fingerprint_change_continues_and_summarizes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_fp_drift.jsonl"

    def _fp_for_idx(idx: int) -> str:
        if idx < 10:
            return "fp_alpha"
        if idx < 22:
            return "fp_beta"
        if idx < 28:
            return "fp_alpha"
        return "fp_gamma"

    transport = _RecordingTransport(
        lambda idx, *_: (200, _ok_completion(system_fingerprint=_fp_for_idx(idx)))
    )
    capsys.readouterr()
    rc = oai.main(
        ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert len(transport.calls) == 32

    records = _read_jsonl(out_path)
    assert len(records) == 32
    assert records[0]["system_fingerprint"] == "fp_alpha"
    assert records[15]["system_fingerprint"] == "fp_beta"
    assert records[30]["system_fingerprint"] == "fp_gamma"

    assert "system_fingerprints=3" in out
    assert "fp_alpha" in out and "fp_beta" in out and "fp_gamma" in out

    # Devam ederken farkli system_fingerprint de durmamali ve ozette tumu listelenmeli.
    lines = out_path.read_text(encoding="utf-8").splitlines()
    out_path.write_text("\n".join(lines[:16]) + "\n", encoding="utf-8", newline="\n")
    transport_res = _RecordingTransport(
        lambda idx, *_: (200, _ok_completion(system_fingerprint="fp_delta"))
    )
    capsys.readouterr()
    rc2 = oai.main(
        ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
        post_json=transport_res,
        sleep_fn=lambda _: None,
    )
    out2 = capsys.readouterr().out
    assert rc2 == 0
    assert len(transport_res.calls) == 16
    assert "system_fingerprints=3" in out2
    assert "fp_alpha" in out2 and "fp_beta" in out2 and "fp_delta" in out2


# ---- 8. reasoning_tokens kaydi (var / yok) -----------------------------------


def test_reasoning_tokens_recorded_when_present_and_null_when_absent(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_reasoning_tokens.jsonl"

    def _handler(
        idx: int,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> tuple[int, dict[str, Any]]:
        del url, headers, body, timeout
        if idx == 0:
            return 200, _ok_completion(reasoning_tokens=321, include_details=True)
        if idx == 1:
            return 200, _ok_completion(reasoning_tokens=None, include_details=True)
        if idx == 2:
            return 200, _ok_completion(include_details=False)
        if idx == 3:
            return 200, _ok_completion(include_usage=False)
        return 200, _ok_completion(reasoning_tokens=10, include_details=True)

    capsys.readouterr()
    rc = oai.main(
        ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
        post_json=_RecordingTransport(_handler),
        sleep_fn=lambda _: None,
    )
    out = capsys.readouterr().out
    assert rc == 0

    records = _read_jsonl(out_path)
    assert records[0]["reasoning_tokens"] == 321
    assert records[1]["reasoning_tokens"] is None
    assert records[2]["reasoning_tokens"] is None
    assert records[3]["reasoning_tokens"] is None
    assert records[4]["reasoning_tokens"] == 10
    # 321 + 0 + 0 + 0 + 28*10 = 601
    assert "reasoning_tokens=601" in out


# ---- 9. finish_reason=length yazilir ve yeniden istenmez ---------------------


def test_finish_reason_length_written_and_not_retried(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_length.jsonl"

    def _handler(
        idx: int,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> tuple[int, dict[str, Any]]:
        del url, headers, body, timeout
        if idx == 0:
            return 200, _ok_completion(
                content="",
                finish_reason="length",
                completion_tokens=64000,
                reasoning_tokens=64000,
            )
        if idx == 5:
            return 200, _ok_completion(
                content="### partial diff",
                finish_reason="length",
                completion_tokens=64000,
                reasoning_tokens=63000,
            )
        return 200, _ok_completion(finish_reason="stop")

    transport = _RecordingTransport(_handler)
    delays, sleeper = _noop_sleep_recorder()
    capsys.readouterr()
    rc = oai.main(
        ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
        post_json=transport,
        sleep_fn=sleeper,
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert delays == []
    assert len(transport.calls) == 32

    records = _read_jsonl(out_path)
    assert len(records) == 32
    assert records[0]["finish_reason"] == "length"
    assert records[0]["response"] == ""
    assert records[0]["retries"] == 0
    assert records[5]["finish_reason"] == "length"
    assert records[5]["response"] == "### partial diff"
    assert records[5]["retries"] == 0
    assert "finish_reason=length=2/32" in out
    assert "bos_yanit=1/32" in out


# ---- 10. Eksik API anahtari, dotenv ve anahtar redaksiyonu -------------------


def test_missing_api_key_without_dotenv_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    transport = _RecordingTransport()
    capsys.readouterr()
    rc = oai.main(
        [
            "--route",
            "openai",
            "--mode",
            "probe",
            "--prompts",
            str(PROMPTS_SRC),
            "--probe-out",
            str(tmp_path / "probe.json"),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "OPENAI_API_KEY" in err
    assert transport.calls == []

    rc2 = oai.main(
        [
            "--route",
            "openai",
            "--mode",
            "probe",
            "--prompts",
            str(PROMPTS_SRC),
            "--probe-out",
            str(tmp_path / "probe2.json"),
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
        dotenv_path=tmp_path / "missing.env",
    )
    assert rc2 == 1
    assert transport.calls == []


def test_dotenv_loading_when_env_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    loaded_paths: list[Path] = []

    def _fake_load_dotenv(*, dotenv_path: Path, override: bool = False) -> bool:
        assert override is False
        loaded_paths.append(dotenv_path)
        monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
        return True

    monkeypatch.setattr(oai, "_dotenv_load", _fake_load_dotenv)
    fake_env = tmp_path / "fake_env_file"
    fake_env.write_text("OPENAI_API_KEY=dummy\n", encoding="utf-8")

    transport = _RecordingTransport()
    rc = oai.main(
        [
            "--route",
            "openai",
            "--mode",
            "probe",
            "--prompts",
            str(PROMPTS_SRC),
            "--probe-out",
            str(tmp_path / "probe.json"),
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
        dotenv_path=fake_env,
    )
    assert rc == 0
    assert loaded_paths == [fake_env]
    assert len(transport.calls) == 1
    assert transport.calls[0]["headers"]["Authorization"] == f"Bearer {TEST_API_KEY}"


def test_secret_never_leaks_in_outputs_or_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_redact.jsonl"
    probe_path = tmp_path / "probe_redact.json"

    # 1) 400 hata govdesinde anahtar gecerse redakte edilmeli.
    capsys.readouterr()
    rc_400 = oai.main(
        ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
        post_json=lambda *_: (
            400,
            {"error": f"Bad header Authorization: Bearer {TEST_API_KEY} and key {TEST_API_KEY}"},
        ),
        sleep_fn=lambda _: None,
    )
    cap_400 = capsys.readouterr()
    assert rc_400 == 1
    assert TEST_API_KEY not in cap_400.out
    assert TEST_API_KEY not in cap_400.err
    assert "[REDACTED]" in cap_400.err

    # 2) 503 tukenme uyarisinda anahtar gecerse redakte edilmeli.
    def _503_handler(
        idx: int,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> tuple[int, dict[str, Any] | str]:
        del url, headers, body, timeout
        if idx < 6:
            return 503, f"upstream failure for token {TEST_API_KEY}"
        return 200, _ok_completion(request_id=f"req-{idx}")

    capsys.readouterr()
    rc_503 = oai.main(
        ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
        post_json=_RecordingTransport(_503_handler),
        sleep_fn=lambda _: None,
    )
    cap_503 = capsys.readouterr()
    assert rc_503 == 2
    assert TEST_API_KEY not in cap_503.out
    assert TEST_API_KEY not in cap_503.err
    assert "[REDACTED]" in cap_503.err
    assert TEST_API_KEY not in out_path.read_text(encoding="utf-8")

    # 3) Probe ciktisinda da anahtar olmamali.
    capsys.readouterr()
    rc_probe = oai.main(
        [
            "--route",
            "openai",
            "--mode",
            "probe",
            "--prompts",
            str(PROMPTS_SRC),
            "--probe-out",
            str(probe_path),
            "--no-dotenv",
        ],
        post_json=_RecordingTransport(
            lambda *_: (200, _ok_completion(content=f"OK {TEST_API_KEY}"))
        ),
        sleep_fn=lambda _: None,
    )
    cap_probe = capsys.readouterr()
    assert rc_probe == 0
    assert TEST_API_KEY not in cap_probe.out
    assert TEST_API_KEY not in cap_probe.err
    assert TEST_API_KEY not in probe_path.read_text(encoding="utf-8")


# ---- 11. Probe kipi ve SHA hatasi --------------------------------------------


def test_probe_mode_fixed_message_and_prompt_sha_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    probe_path = tmp_path / "probe_w12-gpt.json"
    long_content = "OK " + ("x" * 250)

    transport = _RecordingTransport(
        lambda *_: (
            200,
            _ok_completion(
                content=long_content,
                api_model="gpt-6.2-astra-2026-10",
                system_fingerprint="fp_probe_1",
                finish_reason="stop",
                prompt_tokens=18,
                completion_tokens=15,
                reasoning_tokens=11,
            ),
        )
    )
    capsys.readouterr()
    rc = oai.main(
        [
            "--route",
            "openai",
            "--mode",
            "probe",
            "--prompts",
            str(PROMPTS_SRC),
            "--probe-out",
            str(probe_path),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    cap = capsys.readouterr()
    assert rc == 0
    assert len(transport.calls) == 1

    assert transport.calls[0]["timeout"] == 1800.0
    sent_body = transport.calls[0]["body"]
    assert set(sent_body.keys()) == {
        "model",
        "messages",
        "reasoning_effort",
        "max_completion_tokens",
    }
    assert sent_body["messages"] == oai.PROBE_MESSAGES
    assert "CVE-" not in json.dumps(sent_body)
    assert sent_body["model"] == "gpt-6.2-astra"
    assert sent_body["reasoning_effort"] == "medium"
    assert sent_body["max_completion_tokens"] == 64000
    for absent in ("temperature", "top_p", "seed", "n", "max_tokens", "store", "stream", "thinking"):
        assert absent not in sent_body

    doc = json.loads(probe_path.read_text(encoding="utf-8"))
    assert doc["mode"] == "probe"
    assert doc["tag"] == "w12-gpt-taint-v2-r1"
    assert doc["model"] == "gpt-6.2-astra"
    assert doc["provider"] == "openai-api"
    assert doc["reasoning_effort"] == "medium"
    assert doc["max_completion_tokens"] == 64000
    assert doc["api_model"] == "gpt-6.2-astra-2026-10"
    assert doc["system_fingerprint"] == "fp_probe_1"
    assert doc["finish_reason"] == "stop"
    assert doc["reasoning_tokens"] == 11
    assert doc["usage"]["prompt_tokens"] == 18
    assert doc["usage"]["completion_tokens"] == 15
    assert doc["usage"]["completion_tokens_details"]["reasoning_tokens"] == 11
    assert len(doc["response_preview"]) == 200
    assert doc["n_prompts"] == 32
    assert doc["prompts_sha256"] == oai.EXPECTED_PROMPTS_SHA256

    assert "api_model=gpt-6.2-astra-2026-10" in cap.out
    assert "system_fingerprint='fp_probe_1'" in cap.out
    assert "finish_reason='stop'" in cap.out
    assert "reasoning_tokens=11" in cap.out

    # Bozuk istem SHA-256 -> probe ve run icin 0 HTTP cagrisi ile hata.
    bad_prompts = tmp_path / "bad_prompts.jsonl"
    bad_prompts.write_text(PROMPTS_SRC.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    transport_sha = _RecordingTransport()
    for mode in ("probe", "run"):
        capsys.readouterr()
        rc_sha = oai.main(
            [
                "--route",
                "openai",
                "--mode",
                mode,
                "--prompts",
                str(bad_prompts),
                "--out",
                str(tmp_path / "out_sha.jsonl"),
                "--probe-out",
                str(tmp_path / "probe_sha.json"),
                "--no-dotenv",
            ],
            post_json=transport_sha,
            sleep_fn=lambda _: None,
        )
        assert rc_sha == 1
        assert "SHA-256" in capsys.readouterr().err
    assert transport_sha.calls == []


# ---- 12. Kosu kilavuzu dogrulamasi ------------------------------------------


def test_runbook_model4_zero_percent_and_commands() -> None:
    text = RUNBOOK_PATH.read_text(encoding="utf-8")
    assert text.strip()
    assert "%" not in text, "docs/AEGIS_model4_kosu.md icinde '%' karakteri yasak"
    for required in (
        "OPENAI_API_KEY",
        "scripts/generate_api_openai.py --mode probe",
        "scripts/generate_api_openai.py --mode run",
        "probe_w12-gpt.json",
        "outputs_w12-gpt-taint-v2-r1.jsonl",
        "w12-gpt-taint-v2-r1",
        "gpt-6.2-astra",
        "reasoning_effort",
        "max_completion_tokens",
        "run_aegis_pipeline.py generate",
        "--provider replay",
        "--temperature 0.0",
        "--n 1",
        "--seed 0",
        "run_aegis_pipeline.py stage-eval",
        "run_mvp_eval.sh",
        "run_aegis_pipeline.py ingest-eval",
        "run_aegis_pipeline.py report",
        "--oracle-version v2.1",
        "before_w12_gpt_ingest",
        "CRITERIA.md",
    ):
        assert required in text, f"Kilavuzda eksik bolum/komut: {required}"


# ---- 13. OpenRouter erisim yolu (on kayit 3.2b) -----------------------------


def test_openrouter_request_body_exact_fields_url_and_headers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    monkeypatch.setattr(oai, "ROOT", tmp_path)

    default_body = oai.build_request_body(oai.PROBE_MESSAGES)
    explicit_body = oai.build_request_body(oai.PROBE_MESSAGES, route="openrouter")
    expected_body = {
        "model": "openai/gpt-6.2-astra",
        "messages": oai.PROBE_MESSAGES,
        "reasoning": {"effort": "medium"},
        "max_tokens": 64000,
        "provider": {
            "order": ["openai"],
            "allow_fallbacks": False,
            "require_parameters": True,
        },
    }
    assert default_body == explicit_body == expected_body
    for absent in (
        "temperature",
        "top_p",
        "seed",
        "n",
        "max_completion_tokens",
        "reasoning_effort",
        "store",
        "stream",
        "thinking",
    ):
        assert absent not in default_body

    transport = _RecordingTransport(
        lambda *_: (
            200,
            _ok_completion(
                content="OK",
                api_model="openai/gpt-6.2-astra-20261117",
                system_fingerprint=None,
                finish_reason="stop",
                prompt_tokens=18,
                completion_tokens=15,
                reasoning_tokens=11,
                cost=0.00125,
                top_provider="OpenAI",
            ),
        )
    )
    capsys.readouterr()
    rc = oai.main(
        ["--mode", "probe", "--prompts", str(PROMPTS_SRC), "--no-dotenv"],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    cap = capsys.readouterr()
    assert rc == 0
    assert len(transport.calls) == 1

    call = transport.calls[0]
    assert call["url"] == "https://openrouter.ai/api/v1/chat/completions"
    assert call["timeout"] == 1800.0
    assert call["headers"]["Authorization"] == f"Bearer {TEST_OR_API_KEY}"
    assert call["headers"]["X-OpenRouter-Metadata"] == "enabled"
    assert call["headers"]["Content-Type"] == "application/json"
    assert call["headers"]["Accept"] == "application/json"
    assert call["body"] == expected_body

    probe_path = tmp_path / "data" / "results" / "model4" / "probe_w12-gpt.json"
    assert probe_path.is_file()
    doc = json.loads(probe_path.read_text(encoding="utf-8"))
    assert doc["mode"] == "probe"
    assert doc["route"] == "openrouter"
    assert doc["model"] == "openai/gpt-6.2-astra"
    assert doc["provider"] == "openrouter-openai"
    assert doc["served_provider"] == "OpenAI"
    assert doc["cost"] == pytest.approx(0.00125)
    assert doc["max_tokens"] == 64000
    assert doc["max_completion_tokens"] == 64000
    assert doc["reasoning_effort"] == "medium"
    assert doc["api_model"] == "openai/gpt-6.2-astra-20261117"
    assert doc["system_fingerprint"] is None
    assert "served_provider='OpenAI'" in cap.out
    assert "cost=0.00125" in cap.out


def test_openrouter_run_32_and_offline_replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    out_path = tmp_path / "outputs_w12-gpt-or.jsonl"
    prompt_rows = _read_jsonl(PROMPTS_SRC)
    assert len(prompt_rows) == 32

    def _handler(
        idx: int,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> tuple[int, dict[str, Any]]:
        del url, headers, body, timeout
        extra_meta = (
            {"endpoints": [{"provider": "OpenAI", "selected": True}]}
            if idx % 2 == 1
            else None
        )
        return 200, _ok_completion(
            content=f"patch-{idx}",
            api_model="openai/gpt-6.2-astra-20261117",
            system_fingerprint="fp_or_001",
            finish_reason="stop",
            prompt_tokens=100,
            completion_tokens=30,
            reasoning_tokens=15 + idx,
            cost=0.005,
            top_provider=None if extra_meta is not None else "OpenAI",
            openrouter_metadata=extra_meta,
            reasoning=f"hidden-r-{idx}",
            include_reasoning_field=True,
            reasoning_content=f"hidden-rc-{idx}",
            include_reasoning_key=True,
            reasoning_details=[{"type": "reasoning.text", "text": f"hidden-rd-{idx}"}],
            include_reasoning_details=True,
            request_id=f"or-req-{idx}",
        )

    transport = _RecordingTransport(_handler)
    delays, sleeper = _noop_sleep_recorder()
    capsys.readouterr()
    rc = oai.main(
        [
            "--mode",
            "run",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=sleeper,
    )
    captured = capsys.readouterr()
    assert rc == 0
    assert delays == []
    assert len(transport.calls) == 32

    raw_text = out_path.read_text(encoding="utf-8")
    for hidden_tok in ("hidden-r-", "hidden-rc-", "hidden-rd-"):
        assert hidden_tok not in raw_text

    records = _read_jsonl(out_path)
    assert len(records) == 32
    for idx, rec in enumerate(records):
        assert rec["vuln_id"] == prompt_rows[idx]["vuln_id"]
        assert rec["route"] == "openrouter"
        assert rec["model"] == "openai/gpt-6.2-astra"
        assert rec["api_model"] == "openai/gpt-6.2-astra-20261117"
        assert rec["provider"] == "openrouter-openai"
        assert rec["served_provider"] == "OpenAI"
        assert rec["cost"] == pytest.approx(0.005)
        assert rec["max_tokens"] == 64000
        assert rec["max_completion_tokens"] == 64000
        assert rec["reasoning_effort"] == "medium"
        assert rec["temperature"] is None
        assert rec["top_p"] is None
        assert rec["seed"] is None
        assert rec["reasoning_tokens"] == 15 + idx
        assert rec["response"] == f"patch-{idx}"
        for forbidden_key in ("reasoning", "reasoning_content", "reasoning_details"):
            assert forbidden_key not in rec

    assert "yazilan=32/32" in captured.out
    assert "cost=0.160000" in captured.out

    reqs = load_prompt_jsonl(PROMPTS_SRC, n=1, temperature=0.0, seed=0)
    cands = OfflineReplayGenerator(out_path, strict_match=True).generate(reqs)
    assert len(cands) == 32
    assert [c.vuln_id for c in cands] == [r["vuln_id"] for r in prompt_rows]
    assert all(
        c.model == "openai/gpt-6.2-astra" and c.provider == "openrouter-openai"
        for c in cands
    )
    assert all(c.temperature == 0.0 and c.seed == 0 for c in cands)
    assert all(c.extra["route"] == "openrouter" for c in cands)
    assert all(c.extra["served_provider"] == "OpenAI" for c in cands)
    assert all(c.extra["max_tokens"] == 64000 for c in cands)
    assert all(c.extra["max_completion_tokens"] == 64000 for c in cands)


@pytest.mark.parametrize("bad_provider", ["Azure", "Google", "Azure OpenAI"])
def test_openrouter_served_provider_mismatch_stops_run_and_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad_provider: str,
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)

    # 1) Kosu: ilk satir OpenAI (yazilir), ikinci satir uyumsuz saglayici -> durur, yazilmaz.
    out_path = tmp_path / f"outputs_bad_prov_{bad_provider.replace(' ', '_')}.jsonl"

    def _run_handler(
        idx: int,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> tuple[int, dict[str, Any]]:
        del url, headers, body, timeout
        if idx == 0:
            return 200, _ok_completion(
                api_model="openai/gpt-6.2-astra-20261117",
                top_provider="OpenAI",
            )
        return 200, _ok_completion(
            api_model="openai/gpt-6.2-astra-20261117",
            openrouter_metadata={"selected_endpoint": {"provider": bad_provider}},
        )

    transport_run = _RecordingTransport(_run_handler)
    capsys.readouterr()
    rc_run = oai.main(
        ["--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
        post_json=transport_run,
        sleep_fn=lambda _: None,
    )
    err_run = capsys.readouterr().err
    assert rc_run == 1
    assert "uyumsuz" in err_run
    assert bad_provider in err_run
    assert len(transport_run.calls) == 2
    assert len(_read_jsonl(out_path)) == 1

    # Dogrudan run_production cagrisi da OpenAIError firlatmali ve yazmamali.
    out_direct = tmp_path / f"outputs_direct_{bad_provider.replace(' ', '_')}.jsonl"
    with pytest.raises(oai.OpenAIError, match=bad_provider):
        oai.run_production(
            prompts_path=PROMPTS_SRC,
            out_path=out_direct,
            api_key=TEST_OR_API_KEY,
            post_json=lambda *_: (
                200,
                _ok_completion(
                    api_model="openai/gpt-6.2-astra-20261117",
                    top_provider=bad_provider,
                ),
            ),
            sleep_fn=lambda _: None,
        )
    assert not out_direct.exists()

    # 2) Probe: uyumsuz saglayicida OpenAIError / cikis kodu 1, probe dosyasi yazilmaz.
    probe_path = tmp_path / f"probe_bad_{bad_provider.replace(' ', '_')}.json"
    capsys.readouterr()
    rc_probe = oai.main(
        [
            "--mode",
            "probe",
            "--prompts",
            str(PROMPTS_SRC),
            "--probe-out",
            str(probe_path),
            "--no-dotenv",
        ],
        post_json=_RecordingTransport(
            lambda *_: (
                200,
                _ok_completion(
                    api_model="openai/gpt-6.2-astra-20261117",
                    top_provider=bad_provider,
                ),
            )
        ),
        sleep_fn=lambda _: None,
    )
    err_probe = capsys.readouterr().err
    assert rc_probe == 1
    assert "uyumsuz" in err_probe
    assert bad_provider in err_probe
    assert not probe_path.exists()

    with pytest.raises(oai.OpenAIError, match=bad_provider):
        oai.run_probe(
            prompts_path=PROMPTS_SRC,
            probe_out=probe_path,
            api_key=TEST_OR_API_KEY,
            post_json=lambda *_: (
                200,
                _ok_completion(
                    api_model="openai/gpt-6.2-astra-20261117",
                    top_provider=bad_provider,
                ),
            ),
            sleep_fn=lambda _: None,
        )


def test_openrouter_missing_system_fingerprint_is_null_without_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    out_path = tmp_path / "outputs_no_fp.jsonl"

    def _handler(
        idx: int,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> tuple[int, dict[str, Any]]:
        del url, headers, body, timeout
        fp = "fp_or_some" if idx == 1 else None
        return 200, _ok_completion(
            api_model="openai/gpt-6.2-astra-20261117",
            system_fingerprint=fp,
            top_provider="OpenAI",
            request_id=f"nofp-{idx}",
        )

    rc = oai.main(
        ["--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
        post_json=_RecordingTransport(_handler),
        sleep_fn=lambda _: None,
    )
    assert rc == 0

    records = _read_jsonl(out_path)
    assert len(records) == 32
    assert records[0]["system_fingerprint"] is None
    assert records[1]["system_fingerprint"] == "fp_or_some"
    assert records[2]["system_fingerprint"] is None


def test_resume_route_mixing_fails_without_sending_requests(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)

    # 1) openai route kayitlari ustune openrouter ile devam reddedilmeli.
    out_oai_first = tmp_path / "outputs_mix_oai_or.jsonl"
    assert (
        oai.main(
            [
                "--route",
                "openai",
                "--mode",
                "run",
                "--prompts",
                str(PROMPTS_SRC),
                "--out",
                str(out_oai_first),
                "--no-dotenv",
            ],
            post_json=_RecordingTransport(),
            sleep_fn=lambda _: None,
        )
        == 0
    )
    lines = out_oai_first.read_text(encoding="utf-8").splitlines()
    out_oai_first.write_text("\n".join(lines[:16]) + "\n", encoding="utf-8", newline="\n")

    transport_or = _RecordingTransport()
    capsys.readouterr()
    rc_mix1 = oai.main(
        [
            "--route",
            "openrouter",
            "--mode",
            "run",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_oai_first),
            "--no-dotenv",
        ],
        post_json=transport_or,
        sleep_fn=lambda _: None,
    )
    err1 = capsys.readouterr().err
    assert rc_mix1 == 1
    assert "uyumsuzlugu" in err1
    assert transport_or.calls == []

    # 2) openrouter route kayitlari ustune openai ile devam reddedilmeli.
    out_or_first = tmp_path / "outputs_mix_or_oai.jsonl"
    assert (
        oai.main(
            [
                "--route",
                "openrouter",
                "--mode",
                "run",
                "--prompts",
                str(PROMPTS_SRC),
                "--out",
                str(out_or_first),
                "--no-dotenv",
            ],
            post_json=_RecordingTransport(
                lambda idx, *_: (
                    200,
                    _ok_completion(
                        api_model="openai/gpt-6.2-astra-20261117",
                        top_provider="OpenAI",
                        request_id=f"or-{idx}",
                    ),
                )
            ),
            sleep_fn=lambda _: None,
        )
        == 0
    )
    lines2 = out_or_first.read_text(encoding="utf-8").splitlines()
    out_or_first.write_text("\n".join(lines2[:16]) + "\n", encoding="utf-8", newline="\n")

    transport_oai = _RecordingTransport()
    capsys.readouterr()
    rc_mix2 = oai.main(
        [
            "--route",
            "openai",
            "--mode",
            "run",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_or_first),
            "--no-dotenv",
        ],
        post_json=transport_oai,
        sleep_fn=lambda _: None,
    )
    err2 = capsys.readouterr().err
    assert rc_mix2 == 1
    assert "uyumsuzlugu" in err2
    assert transport_oai.calls == []


def test_openrouter_cost_recorded_and_summed_in_summary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    out_path = tmp_path / "outputs_cost.jsonl"

    def _handler(
        idx: int,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> tuple[int, dict[str, Any]]:
        del url, headers, body, timeout
        cost_val: float | None = 0.0025
        if idx == 0:
            cost_val = 0.125
        elif idx == 1:
            cost_val = None
        return 200, _ok_completion(
            api_model="openai/gpt-6.2-astra-20261117",
            top_provider="OpenAI",
            cost=cost_val,
            request_id=f"cost-{idx}",
        )

    capsys.readouterr()
    rc = oai.main(
        ["--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
        post_json=_RecordingTransport(_handler),
        sleep_fn=lambda _: None,
    )
    out = capsys.readouterr().out
    assert rc == 0

    records = _read_jsonl(out_path)
    assert records[0]["cost"] == pytest.approx(0.125)
    assert records[1]["cost"] is None
    assert records[2]["cost"] == pytest.approx(0.0025)
    # 0.125 + 0 + 30 * 0.0025 = 0.200000
    assert "cost=0.200000" in out


def test_default_route_openrouter_and_missing_openrouter_key_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert oai.build_arg_parser().parse_args([]).route == "openrouter"

    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    transport = _RecordingTransport()

    for extra_args in (
        ["--mode", "probe", "--probe-out", str(tmp_path / "probe_missing.json")],
        ["--mode", "run", "--out", str(tmp_path / "out_missing.jsonl")],
    ):
        capsys.readouterr()
        rc = oai.main(
            [*extra_args, "--prompts", str(PROMPTS_SRC), "--no-dotenv"],
            post_json=transport,
            sleep_fn=lambda _: None,
        )
        err = capsys.readouterr().err
        assert rc == 1
        assert "OPENROUTER_API_KEY" in err
    assert transport.calls == []


def test_openrouter_secret_never_leaks_in_outputs_or_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_or_redact.jsonl"
    probe_path = tmp_path / "probe_or_redact.json"

    capsys.readouterr()
    rc_400 = oai.main(
        ["--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
        post_json=lambda *_: (
            400,
            {
                "error": (
                    f"Bad Authorization: Bearer {TEST_OR_API_KEY} "
                    f"key={TEST_OR_API_KEY} alt={TEST_API_KEY}"
                )
            },
        ),
        sleep_fn=lambda _: None,
    )
    cap_400 = capsys.readouterr()
    assert rc_400 == 1
    assert TEST_OR_API_KEY not in cap_400.out
    assert TEST_OR_API_KEY not in cap_400.err
    assert TEST_API_KEY not in cap_400.err
    assert "[REDACTED]" in cap_400.err

    def _503_handler(
        idx: int,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> tuple[int, dict[str, Any] | str]:
        del url, headers, body, timeout
        if idx < 6:
            return 503, f"upstream error for {TEST_OR_API_KEY}"
        return 200, _ok_completion(
            api_model="openai/gpt-6.2-astra-20261117",
            top_provider="OpenAI",
            request_id=f"ok-{idx}",
        )

    capsys.readouterr()
    rc_503 = oai.main(
        ["--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"],
        post_json=_RecordingTransport(_503_handler),
        sleep_fn=lambda _: None,
    )
    cap_503 = capsys.readouterr()
    assert rc_503 == 2
    assert TEST_OR_API_KEY not in cap_503.out
    assert TEST_OR_API_KEY not in cap_503.err
    assert "[REDACTED]" in cap_503.err
    assert TEST_OR_API_KEY not in out_path.read_text(encoding="utf-8")

    capsys.readouterr()
    rc_probe = oai.main(
        [
            "--mode",
            "probe",
            "--prompts",
            str(PROMPTS_SRC),
            "--probe-out",
            str(probe_path),
            "--no-dotenv",
        ],
        post_json=_RecordingTransport(
            lambda *_: (
                200,
                _ok_completion(
                    content=f"OK {TEST_OR_API_KEY}",
                    api_model="openai/gpt-6.2-astra-20261117",
                    top_provider="OpenAI",
                ),
            )
        ),
        sleep_fn=lambda _: None,
    )
    cap_probe = capsys.readouterr()
    assert rc_probe == 0
    assert TEST_OR_API_KEY not in cap_probe.out
    assert TEST_OR_API_KEY not in cap_probe.err
    assert TEST_OR_API_KEY not in probe_path.read_text(encoding="utf-8")


def test_runbook_model4_openrouter_section() -> None:
    text = RUNBOOK_PATH.read_text(encoding="utf-8")
    assert "%" not in text
    for required in (
        "OpenRouter erişim yolu (ön kayıt 3.2b)",
        "OPENROUTER_API_KEY",
        "served_provider='OpenAI'",
        "api_model",
        "openai/gpt-6.2-astra",
        "--route openai",
    ):
        assert required in text, f"Kilavuzda eksik OpenRouter bolumu/bilgisi: {required}"


# ---- 14. RQ4 Astra tur kipi (--k3-round / --k3-arm) -------------------------


def _make_k3_prompt_rows(
    *,
    arm: str = "typed",
    repair_round: int = 2,
    count: int = 3,
) -> list[dict[str, Any]]:
    exp = f"w12-k3-{arm}-gpt-r{repair_round}"
    prev_exp = "w12-gpt-taint-v2-r1" if repair_round == 2 else f"w12-k3-{arm}-gpt-r{repair_round - 1}"
    rows: list[dict[str, Any]] = []
    for idx in range(count):
        vid = f"CVE-2024-000{idx + 1}"
        rows.append(
            {
                "vuln_id": vid,
                "prompt_version": "aegis-feedback-v1",
                "context_strategy": f"k3-{arm}:taint:v2:tau90:b6000",
                "context": [[f"pkg/mod_{idx}.py", 1, 20 + idx]],
                "temperature": 0.0,
                "n": 1,
                "seed": 0,
                "max_new_tokens": 1536,
                "messages": [
                    {"role": "system", "content": "You are a security repair assistant."},
                    {"role": "user", "content": f"Fix {vid} in pkg/mod_{idx}.py (round {repair_round})"},
                ],
                "feedback_arm": arm,
                "round": repair_round,
                "experiment": exp,
                "prev_experiment": prev_exp,
                "prev_gen_id": 100 + idx,
                "prev_verdict_class": "official_exploit_failed",
                "est_prompt_tokens": 1200 + idx * 50,
                "budget_trimmed": idx == 1,
                "n_tur1_nodes_dropped": idx,
                "n_added_nodes": 1 if arm == "typed" else 0,
                "prev_report_sha256": "a" * 64,
                "refresh_fallback": False,
                "prev_truncated": False,
                "feedback_truncated": idx == 2,
            }
        )
    return rows


def _write_k3_prompts(path: Path, rows: list[dict[str, Any]]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
    path.write_text(content, encoding="utf-8", newline="\n")
    return path


def test_k3_request_body_matches_openrouter_and_excludes_sampling_fields(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    rows = _make_k3_prompt_rows(arm="typed", repair_round=2, count=2)
    prompts_path = _write_k3_prompts(tmp_path / "k3.prompts.jsonl", rows)
    out_path = tmp_path / "k3.out.jsonl"

    transport = _RecordingTransport(
        lambda idx, *_: (
            200,
            _ok_completion(
                api_model="openai/gpt-6.2-astra-20261117",
                top_provider="OpenAI",
                request_id=f"k3-req-{idx}",
            ),
        )
    )
    rc = oai.main(
        [
            "--mode",
            "run",
            "--k3-round",
            "2",
            "--k3-arm",
            "typed",
            "--prompts",
            str(prompts_path),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    assert rc == 0
    assert len(transport.calls) == 2

    for idx, call in enumerate(transport.calls):
        expected_body = oai.build_request_body(rows[idx]["messages"], route="openrouter")
        assert call["body"] == expected_body
        assert set(call["body"].keys()) == {"model", "messages", "reasoning", "max_tokens", "provider"}
        for absent in (
            "temperature",
            "top_p",
            "seed",
            "n",
            "max_new_tokens",
            "max_completion_tokens",
            "reasoning_effort",
        ):
            assert absent not in call["body"]


def test_k3_run_3_rows_exact_contract_and_summary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    rows = _make_k3_prompt_rows(arm="typed", repair_round=2, count=3)
    prompts_path = _write_k3_prompts(tmp_path / "w12-k3-typed-gpt-r2.prompts.jsonl", rows)
    out_path = tmp_path / "outputs_w12-k3-typed-gpt-r2.jsonl"

    def _handler(
        idx: int,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> tuple[int, dict[str, Any]]:
        del url, headers, body, timeout
        if idx == 0:
            return 200, _ok_completion(
                content="### trunc",
                api_model="openai/gpt-6.2-astra-20261117",
                system_fingerprint=None,
                finish_reason="length",
                prompt_tokens=100,
                completion_tokens=64000,
                reasoning_tokens=None,
                include_details=False,
                cost=None,
                top_provider="OpenAI",
                reasoning="hidden-r",
                include_reasoning_field=True,
                reasoning_content="hidden-rc",
                include_reasoning_key=True,
                reasoning_details=[{"text": "hidden-rd"}],
                include_reasoning_details=True,
                request_id="k3-0",
            )
        return 200, _ok_completion(
            content=f"patch-{idx}",
            api_model="openai/gpt-6.2-astra-20261117",
            system_fingerprint="fp_k3_1",
            finish_reason="stop",
            prompt_tokens=200,
            completion_tokens=50,
            reasoning_tokens=30,
            cost=0.0125,
            top_provider="OpenAI",
            request_id=f"k3-{idx}",
        )

    capsys.readouterr()
    rc = oai.main(
        [
            "--mode",
            "run",
            "--k3-round",
            "2",
            "--k3-arm",
            "typed",
            "--prompts",
            str(prompts_path),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=_RecordingTransport(_handler),
        sleep_fn=lambda _: None,
    )
    out = capsys.readouterr().out
    assert rc == 0

    raw_text = out_path.read_text(encoding="utf-8")
    for hidden in ("hidden-r", "hidden-rc", "hidden-rd"):
        assert hidden not in raw_text

    records = _read_jsonl(out_path)
    assert len(records) == 3

    expected_base_keys = {
        "vuln_id",
        "sample_idx",
        "model",
        "api_model",
        "system_fingerprint",
        "provider",
        "prompt_version",
        "context_strategy",
        "context",
        "prompt_sha256",
        "temperature",
        "top_p",
        "seed",
        "max_tokens",
        "max_completion_tokens",
        "reasoning_effort",
        "prompt_tokens",
        "completion_tokens",
        "reasoning_tokens",
        "finish_reason",
        "request_id",
        "requested_at_utc",
        "retries",
        "wall_s",
        "route",
        "served_provider",
        "cost",
        "response",
    }
    expected_contract_keys = expected_base_keys | set(RECORD_FIELDS)
    assert len(expected_contract_keys) == 42

    for prompt_row, rec in zip(rows, records):
        assert set(rec.keys()) == expected_contract_keys
        assert rec["vuln_id"] == prompt_row["vuln_id"]
        assert rec["sample_idx"] == 0
        assert rec["model"] == "openai/gpt-6.2-astra"
        assert rec["provider"] == "openrouter-openai"
        assert rec["route"] == "openrouter"
        assert rec["temperature"] is None
        assert rec["top_p"] is None
        assert rec["seed"] is None
        assert rec["max_tokens"] == 64000
        assert rec["max_completion_tokens"] == 64000
        assert rec["reasoning_effort"] == "medium"
        assert rec["prompt_version"] == prompt_row["prompt_version"]
        assert rec["context_strategy"] == prompt_row["context_strategy"]
        assert rec["context"] == prompt_row["context"]
        assert rec["prompt_sha256"] == canonical_messages_sha256(prompt_row["messages"])
        for field in RECORD_FIELDS:
            assert rec[field] == prompt_row[field]
        for forbidden_extra in ("max_new_tokens", "evidence_arm", "reasoning", "reasoning_content", "reasoning_details"):
            assert forbidden_extra not in rec

    assert records[0]["system_fingerprint"] is None
    assert records[0]["reasoning_tokens"] is None
    assert records[0]["cost"] is None
    assert records[1]["system_fingerprint"] == "fp_k3_1"
    assert records[1]["reasoning_tokens"] == 30
    assert records[1]["cost"] == pytest.approx(0.0125)

    assert "OZET (w12-k3-typed-gpt-r2):" in out
    assert "yazilan=3/3" in out
    assert "eksik=0" in out
    assert "finish_reason=length=1/3" in out
    assert "prompt_tokens=500" in out
    assert "completion_tokens=64100" in out
    assert "reasoning_tokens=60" in out
    assert "cost=0.025000" in out


@pytest.mark.parametrize(
    "mutation",
    [
        {"experiment": "w12-k3-untyped-gpt-r2"},
        {"round": 3},
        {"round": True},
        {"feedback_arm": "untyped"},
        {"vuln_id": "CVE-2024-0001"},
        {"messages": [{"role": "user", "content": "hi", "extra": "bad"}]},
        {"_drop": "prev_report_sha256"},
    ],
)
def test_k3_prompt_validation_rejects_mismatches_without_requests(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mutation: dict[str, Any],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    rows = _make_k3_prompt_rows(arm="typed", repair_round=2, count=3)
    if "_drop" in mutation:
        rows[1].pop(mutation["_drop"])
    else:
        rows[1].update(mutation)
    prompts_path = _write_k3_prompts(tmp_path / "bad_k3.prompts.jsonl", rows)
    out_path = tmp_path / "out_bad_k3.jsonl"

    transport = _RecordingTransport()
    capsys.readouterr()
    rc = oai.main(
        [
            "--mode",
            "run",
            "--k3-round",
            "2",
            "--k3-arm",
            "typed",
            "--prompts",
            str(prompts_path),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "HATA:" in err
    assert transport.calls == []
    assert not out_path.exists()


def test_k3_empty_prompts_file_fails_without_requests(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    empty_prompts = tmp_path / "empty.prompts.jsonl"
    empty_prompts.write_text("", encoding="utf-8", newline="\n")
    out_path = tmp_path / "out_empty.jsonl"

    transport = _RecordingTransport()
    capsys.readouterr()
    rc = oai.main(
        [
            "--mode",
            "run",
            "--k3-round",
            "2",
            "--k3-arm",
            "typed",
            "--prompts",
            str(empty_prompts),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "bos tur: skipped_empty_round dosyasini kullan" in err
    assert transport.calls == []
    assert not out_path.exists()


def test_k3_resume_partial_and_rejects_mismatch_or_corrupt_tail(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    rows = _make_k3_prompt_rows(arm="typed", repair_round=2, count=3)
    prompts_path = _write_k3_prompts(tmp_path / "resume_k3.prompts.jsonl", rows)
    out_path = tmp_path / "outputs_resume_k3.jsonl"

    assert (
        oai.main(
            [
                "--mode",
                "run",
                "--k3-round",
                "2",
                "--k3-arm",
                "typed",
                "--prompts",
                str(prompts_path),
                "--out",
                str(out_path),
                "--no-dotenv",
            ],
            post_json=_RecordingTransport(
                lambda idx, *_: (
                    200,
                    _ok_completion(
                        api_model="openai/gpt-6.2-astra-20261117",
                        top_provider="OpenAI",
                        request_id=f"r-{idx}",
                    ),
                )
            ),
            sleep_fn=lambda _: None,
        )
        == 0
    )
    all_lines = out_path.read_text(encoding="utf-8").splitlines()
    assert len(all_lines) == 3

    # 1) 1 satir mevcut (sonda \n olmadan) -> yalniz 2 istek gonderilir.
    out_path.write_text(all_lines[0], encoding="utf-8", newline="\n")
    transport_resume = _RecordingTransport(
        lambda idx, *_: (
            200,
            _ok_completion(
                api_model="openai/gpt-6.2-astra-20261117",
                top_provider="OpenAI",
                request_id=f"res-{idx}",
            ),
        )
    )
    rc_res = oai.main(
        [
            "--mode",
            "run",
            "--k3-round",
            "2",
            "--k3-arm",
            "typed",
            "--prompts",
            str(prompts_path),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport_resume,
        sleep_fn=lambda _: None,
    )
    assert rc_res == 0
    assert len(transport_resume.calls) == 2
    resumed_records = _read_jsonl(out_path)
    assert len(resumed_records) == 3
    assert [r["vuln_id"] for r in resumed_records] == [r["vuln_id"] for r in rows]

    # 2) Mevcut satirda feedback_arm / experiment / round / prompt_sha256 / route uyusmazligi -> hata, istek yok.
    for bad_mut in (
        {"feedback_arm": "untyped"},
        {"experiment": "w12-k3-untyped-gpt-r2"},
        {"round": 3},
        {"prompt_sha256": "0" * 64},
        {"route": "openai"},
    ):
        rec0 = json.loads(all_lines[0])
        rec0.update(bad_mut)
        out_path.write_text(json.dumps(rec0, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        transport_bad = _RecordingTransport()
        capsys.readouterr()
        rc_bad = oai.main(
            [
                "--mode",
                "run",
                "--k3-round",
                "2",
                "--k3-arm",
                "typed",
                "--prompts",
                str(prompts_path),
                "--out",
                str(out_path),
                "--no-dotenv",
            ],
            post_json=transport_bad,
            sleep_fn=lambda _: None,
        )
        err_bad = capsys.readouterr().err
        assert rc_bad == 1
        assert "uyumsuzlugu" in err_bad
        assert transport_bad.calls == []

    # 3) Yarim (bozuk) son satir -> hata, sessiz atlama yok.
    out_path.write_text(all_lines[0] + '\n{"vuln_id": "CVE-2024-0002", "sampl', encoding="utf-8", newline="\n")
    transport_corrupt = _RecordingTransport()
    capsys.readouterr()
    rc_corrupt = oai.main(
        [
            "--mode",
            "run",
            "--k3-round",
            "2",
            "--k3-arm",
            "typed",
            "--prompts",
            str(prompts_path),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport_corrupt,
        sleep_fn=lambda _: None,
    )
    err_corrupt = capsys.readouterr().err
    assert rc_corrupt == 1
    assert "bozuk JSON satiri" in err_corrupt
    assert transport_corrupt.calls == []


@pytest.mark.parametrize(
    "argv",
    [
        ["--mode", "run", "--k3-round", "2"],
        ["--k3-round", "2"],
        ["--mode", "run", "--k3-arm", "typed"],
        ["--mode", "probe", "--k3-round", "2", "--k3-arm", "typed"],
        ["--mode", "run", "--route", "openai", "--k3-round", "2", "--k3-arm", "typed"],
    ],
)
def test_k3_cli_argument_errors(
    monkeypatch: pytest.MonkeyPatch,
    argv: list[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    transport = _RecordingTransport()
    with pytest.raises(SystemExit) as exc_info:
        oai.main([*argv, "--no-dotenv"], post_json=transport, sleep_fn=lambda _: None)
    assert exc_info.value.code != 0
    assert transport.calls == []


def test_k3_served_provider_azure_stops_without_writing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    rows = _make_k3_prompt_rows(arm="untyped", repair_round=2, count=3)
    prompts_path = _write_k3_prompts(tmp_path / "azure_k3.prompts.jsonl", rows)
    out_path = tmp_path / "out_azure_k3.jsonl"

    transport = _RecordingTransport(
        lambda *_: (
            200,
            _ok_completion(
                api_model="openai/gpt-6.2-astra-20261117",
                top_provider="Azure",
            ),
        )
    )
    capsys.readouterr()
    rc = oai.main(
        [
            "--mode",
            "run",
            "--k3-round",
            "2",
            "--k3-arm",
            "untyped",
            "--prompts",
            str(prompts_path),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "Azure" in err
    assert "uyumsuz" in err
    assert len(transport.calls) == 1
    assert not out_path.exists()


def test_k3_default_paths_derived_from_experiment(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    monkeypatch.setattr(oai, "ROOT", tmp_path)

    rows = _make_k3_prompt_rows(arm="untyped", repair_round=3, count=3)
    expected_prompts = tmp_path / "data" / "prompts" / "k3_astra" / "w12-k3-untyped-gpt-r3.prompts.jsonl"
    expected_out = tmp_path / "data" / "outputs" / "outputs_w12-k3-untyped-gpt-r3.jsonl"
    _write_k3_prompts(expected_prompts, rows)

    transport = _RecordingTransport(
        lambda idx, *_: (
            200,
            _ok_completion(
                api_model="openai/gpt-6.2-astra-20261117",
                top_provider="OpenAI",
                request_id=f"def-{idx}",
            ),
        )
    )
    rc = oai.main(
        ["--mode", "run", "--k3-round", "3", "--k3-arm", "untyped", "--no-dotenv"],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    assert rc == 0
    assert len(transport.calls) == 3
    assert expected_out.is_file()
    records = _read_jsonl(expected_out)
    assert len(records) == 3
    assert all(r["experiment"] == "w12-k3-untyped-gpt-r3" for r in records)


def test_runbook_rq4_astra_commands_and_no_percent() -> None:
    text = ASTRA_RUNBOOK_PATH.read_text(encoding="utf-8")
    assert text.strip()
    assert "%" not in text, "docs/AEGIS_rq4_astra_kosu.md icinde '%' karakteri yasak"
    for required in (
        "data/results/rq4_astra/CRITERIA.md",
        "5bc42cf8",
        "scripts/check_rq4_inputs.py --profile astra --check-git",
        "scripts/run_repair_loop.py build-round",
        "--profile astra",
        "data/prompts/k3_astra",
        "scripts/generate_api_openai.py --mode run --k3-round 2 --k3-arm typed",
        "scripts/generate_api_openai.py --mode run --k3-round 2 --k3-arm untyped",
        "scripts/run_repair_loop.py check-outputs",
        "data/results/rq4_astra/check_r2.json",
        "run_aegis_pipeline.py generate",
        "--provider replay",
        "--check-summary",
        "run_aegis_pipeline.py stage-eval",
        "run_mvp_eval.sh",
        "run_aegis_pipeline.py ingest-eval",
        "run_aegis_pipeline.py report",
        "--oracle-version v2.1",
        "w12-k3-typed-gpt-r2",
        "w12-k3-untyped-gpt-r2",
        "w12-k3-typed-gpt-r3",
        "w12-k3-untyped-gpt-r3",
        "trajectory",
    ):
        assert required in text, f"Kilavuzda eksik bolum/komut: {required}"


# ---- 15. RQ2/RQ3 Astra kollari (--evidence-arm) ----------------------------


def _make_evidence_prompt_rows(
    *,
    count: int = 32,
    empty_indices: set[int] | None = None,
    include_evidence_fields: bool = True,
    evidence_arm: str = "loc",
    evidence_selector: str = "naive",
    evidence_budget: int = 6000,
    evidence_tau_q: int | None = None,
) -> list[dict[str, Any]]:
    empty_set = empty_indices or set()
    rows: list[dict[str, Any]] = []
    for idx in range(count):
        vid = f"CVE-2024-{1000 + idx}"
        is_empty = idx in empty_set
        strategy = "empty" if is_empty else f"{evidence_arm}:{evidence_selector}:b{evidence_budget}"
        context: list[Any] = [] if is_empty else [[f"pkg/mod_{idx}.py", 1, 20 + idx]]
        row: dict[str, Any] = {
            "vuln_id": vid,
            "prompt_version": "aegis-evidence-v1",
            "context_strategy": strategy,
            "context": context,
            "est_prompt_tokens": 250 if is_empty else 1500 + idx * 10,
            "max_new_tokens": 1536,
            "messages": [
                {"role": "system", "content": "You are a security engineer."},
                {
                    "role": "user",
                    "content": (
                        f"Vulnerability: {vid}\nWeakness type: CWE-79\n"
                        + ("Description: empty ctx" if is_empty else f"Code in pkg/mod_{idx}.py")
                    ),
                },
            ],
        }
        if include_evidence_fields:
            row["evidence_arm"] = evidence_arm
            row["evidence_selector"] = evidence_selector
            row["evidence_budget"] = evidence_budget
            row["evidence_tau_q"] = evidence_tau_q
            row["budget_trimmed"] = False
        rows.append(row)
    return rows


def _write_jsonl_and_sha(path: Path, rows: list[dict[str, Any]]) -> tuple[Path, str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)
    raw = content.encode("utf-8")
    path.write_bytes(raw)
    return path, hashlib.sha256(raw).hexdigest()


def _patch_evidence_arm_sha(
    monkeypatch: pytest.MonkeyPatch,
    arm: str,
    sha256_hex: str,
) -> None:
    spec = oai.EVIDENCE_ARMS[arm]
    monkeypatch.setitem(oai.EVIDENCE_ARMS, arm, replace(spec, expected_sha256=sha256_hex))


def test_evidence_arm_mapping_and_default_paths_match_preregistration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected = {
        "taint_topk": (
            "w12-gpt-taint-topk-r1",
            Path("data/prompts/aegis_evidence_v1_taint_topk_b6000.jsonl"),
            "f887889317fd466733861aee024935ad36e6733f8489ae5285c9502fdb5fe69a",
        ),
        "loc_v2": (
            "w12-gpt-loc-v2-r1",
            Path("data/prompts/aegis_evidence_v1_loc_v2_b6000.jsonl"),
            "3c097ee55b2ceb3cb30e3b89b5330f3a519d6cf3da7964b4aee79c0a5c554aac",
        ),
        "loc_naive": (
            "w12-gpt-loc-naive-r1",
            Path("data/prompts/aegis_evidence_v1_loc_naive_b6000.jsonl"),
            "2eab9765539b1223ac1ee7cb4ae2e2fdb84849c28c3a211aecd617735d343a8b",
        ),
        "taint_naive": (
            "w12-gpt-taint-naive-r1",
            Path("data/prompts/aegis_evidence_v1_taint_naive_b6000.jsonl"),
            "fda59f7aca4efde6ae646827245318ac66ee9ed038d4f21d17c6febcf2267e16",
        ),
    }
    assert set(oai.EVIDENCE_ARMS.keys()) == set(expected.keys())
    for arm, (exp_name, exp_prompt, exp_sha) in expected.items():
        spec = oai.EVIDENCE_ARMS[arm]
        assert spec.arm == arm
        assert spec.experiment == exp_name
        assert spec.prompts_file == exp_prompt
        assert spec.expected_sha256 == exp_sha

        got_exp, got_prompts, got_out, got_probe = oai.default_evidence_paths(arm)
        assert got_exp == exp_name
        assert got_prompts == exp_prompt
        assert got_out == Path(f"data/outputs/outputs_{exp_name}.jsonl")
        assert got_probe == Path(f"data/results/rq23_astra/probe_{exp_name}.json")

    # Varsayilan CLI cikti ve probe yollari --out / --probe-out olmadan uretilir.
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    monkeypatch.setattr(oai, "ROOT", tmp_path)
    rows = _make_evidence_prompt_rows(count=32, evidence_arm="loc", evidence_selector="v2")
    spec_loc_v2 = oai.EVIDENCE_ARMS["loc_v2"]
    _, synth_sha = _write_jsonl_and_sha(tmp_path / spec_loc_v2.prompts_file, rows)
    _patch_evidence_arm_sha(monkeypatch, "loc_v2", synth_sha)

    transport_probe = _RecordingTransport(
        lambda *_: (
            200,
            _ok_completion(
                content="OK",
                api_model="openai/gpt-6.2-astra-20261117",
                top_provider="OpenAI",
                cost=0.001,
            ),
        )
    )
    assert (
        oai.main(
            ["--mode", "probe", "--evidence-arm", "loc_v2", "--no-dotenv"],
            post_json=transport_probe,
            sleep_fn=lambda _: None,
        )
        == 0
    )
    default_probe_path = tmp_path / "data" / "results" / "rq23_astra" / "probe_w12-gpt-loc-v2-r1.json"
    assert default_probe_path.is_file()

    transport_run = _RecordingTransport(
        lambda idx, *_: (
            200,
            _ok_completion(
                api_model="openai/gpt-6.2-astra-20261117",
                top_provider="OpenAI",
                cost=0.01,
                request_id=f"ev-{idx}",
            ),
        )
    )
    assert (
        oai.main(
            ["--mode", "run", "--evidence-arm", "loc_v2", "--no-dotenv"],
            post_json=transport_run,
            sleep_fn=lambda _: None,
        )
        == 0
    )
    default_out_path = tmp_path / "data" / "outputs" / "outputs_w12-gpt-loc-v2-r1.jsonl"
    assert default_out_path.is_file()
    assert len(_read_jsonl(default_out_path)) == 32


@pytest.mark.parametrize("include_evidence_fields", [True, False])
def test_evidence_arm_synthetic_32_records_match_tur1_schema_and_replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    include_evidence_fields: bool,
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)

    # Tur 1 OpenRouter referans kayitlari (ayni alan kumesi karsilastirmasi icin).
    tur1_rows = _make_evidence_prompt_rows(
        count=32,
        include_evidence_fields=include_evidence_fields,
        evidence_arm="taint",
        evidence_selector="v2",
        evidence_tau_q=90,
    )
    tur1_prompts, tur1_sha = _write_jsonl_and_sha(tmp_path / "tur1_synth.jsonl", tur1_rows)
    monkeypatch.setattr(oai, "EXPECTED_PROMPTS_SHA256", tur1_sha)
    tur1_out = tmp_path / "tur1_out.jsonl"
    assert (
        oai.main(
            ["--mode", "run", "--prompts", str(tur1_prompts), "--out", str(tur1_out), "--no-dotenv"],
            post_json=_RecordingTransport(
                lambda idx, *_: (
                    200,
                    _ok_completion(
                        api_model="openai/gpt-6.2-astra-20261117",
                        top_provider="OpenAI",
                        cost=0.002,
                        request_id=f"t1-{idx}",
                    ),
                )
            ),
            sleep_fn=lambda _: None,
        )
        == 0
    )
    tur1_records = _read_jsonl(tur1_out)
    assert len(tur1_records) == 32

    # --evidence-arm sentetik 32 satirlik kosu.
    ev_rows = _make_evidence_prompt_rows(
        count=32,
        include_evidence_fields=include_evidence_fields,
        evidence_arm="taint",
        evidence_selector="topk",
        evidence_tau_q=None,
    )
    ev_prompts, ev_sha = _write_jsonl_and_sha(tmp_path / "ev_topk_synth.jsonl", ev_rows)
    _patch_evidence_arm_sha(monkeypatch, "taint_topk", ev_sha)
    ev_out = tmp_path / "outputs_w12-gpt-taint-topk-r1.jsonl"

    transport = _RecordingTransport(
        lambda idx, *_: (
            200,
            _ok_completion(
                content=f"patch-topk-{idx}",
                api_model="openai/gpt-6.2-astra-20261117",
                top_provider="OpenAI",
                cost=0.005,
                request_id=f"topk-{idx}",
            ),
        )
    )
    capsys.readouterr()
    rc = oai.main(
        [
            "--mode",
            "run",
            "--evidence-arm",
            "taint_topk",
            "--prompts",
            str(ev_prompts),
            "--out",
            str(ev_out),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    out = capsys.readouterr().out
    assert rc == 0
    assert len(transport.calls) == 32

    ev_records = _read_jsonl(ev_out)
    assert len(ev_records) == 32
    assert set(ev_records[0].keys()) == set(tur1_records[0].keys())
    if not include_evidence_fields:
        for absent in oai.EVIDENCE_FIELDS:
            assert absent not in ev_records[0]
    for rec in ev_records:
        assert set(rec.keys()) == set(tur1_records[0].keys())
        assert rec["route"] == "openrouter"
        assert rec["model"] == "openai/gpt-6.2-astra"
        assert rec["provider"] == "openrouter-openai"
        assert rec["served_provider"] == "OpenAI"
        for forbidden in ("experiment", "round", "prompt_sha256", "feedback_arm"):
            assert forbidden not in rec

    assert "OZET (w12-gpt-taint-topk-r1):" in out
    assert "yazilan=32/32" in out
    assert "eksik=0" in out
    assert "cost=0.160000" in out

    reqs = load_prompt_jsonl(ev_prompts, n=1, temperature=0.0, seed=0)
    cands = OfflineReplayGenerator(ev_out, strict_match=True).generate(reqs)
    assert len(cands) == 32
    assert [c.vuln_id for c in cands] == [r["vuln_id"] for r in ev_rows]
    assert all(c.model == "openai/gpt-6.2-astra" and c.provider == "openrouter-openai" for c in cands)


def test_evidence_arm_sha_mismatch_and_31_rows_fail_without_requests(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)

    # 1) --prompts verilse bile eslemedeki SHA denetlenir -> SHA uyusmazliginda istek yok.
    rows32 = _make_evidence_prompt_rows(count=32)
    bad_sha_prompts, _ = _write_jsonl_and_sha(tmp_path / "wrong_sha.jsonl", rows32)
    transport_sha = _RecordingTransport()
    for mode in ("probe", "run"):
        out_p = tmp_path / f"out_sha_{mode}.jsonl"
        probe_p = tmp_path / f"probe_sha_{mode}.json"
        capsys.readouterr()
        rc = oai.main(
            [
                "--mode",
                mode,
                "--evidence-arm",
                "taint_topk",
                "--prompts",
                str(bad_sha_prompts),
                "--out",
                str(out_p),
                "--probe-out",
                str(probe_p),
                "--no-dotenv",
            ],
            post_json=transport_sha,
            sleep_fn=lambda _: None,
        )
        err = capsys.readouterr().err
        assert rc == 1
        assert "SHA-256" in err
        assert not out_p.exists()
        assert not probe_p.exists()
    assert transport_sha.calls == []

    # 2) SHA eslesse bile 31 satir -> istek yok, hata.
    rows31 = _make_evidence_prompt_rows(count=31)
    prompts31, sha31 = _write_jsonl_and_sha(tmp_path / "rows31.jsonl", rows31)
    _patch_evidence_arm_sha(monkeypatch, "loc_naive", sha31)
    transport_31 = _RecordingTransport()
    for mode in ("probe", "run"):
        out_p = tmp_path / f"out_31_{mode}.jsonl"
        probe_p = tmp_path / f"probe_31_{mode}.json"
        capsys.readouterr()
        rc = oai.main(
            [
                "--mode",
                mode,
                "--evidence-arm",
                "loc_naive",
                "--prompts",
                str(prompts31),
                "--out",
                str(out_p),
                "--probe-out",
                str(probe_p),
                "--no-dotenv",
            ],
            post_json=transport_31,
            sleep_fn=lambda _: None,
        )
        err = capsys.readouterr().err
        assert rc == 1
        assert "satir sayisi" in err
        assert not out_p.exists()
        assert not probe_p.exists()
    assert transport_31.calls == []


@pytest.mark.parametrize(
    "argv",
    [
        ["--mode", "run", "--evidence-arm", "taint_topk", "--k3-round", "2"],
        ["--mode", "run", "--evidence-arm", "taint_topk", "--k3-round", "2", "--k3-arm", "typed"],
        ["--mode", "probe", "--evidence-arm", "loc_v2", "--k3-arm", "untyped"],
        ["--mode", "run", "--evidence-arm", "loc_naive", "--route", "openai"],
        ["--mode", "probe", "--evidence-arm", "taint_naive", "--route", "openai"],
    ],
)
def test_evidence_arm_cli_argument_errors(
    monkeypatch: pytest.MonkeyPatch,
    argv: list[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    transport = _RecordingTransport()
    with pytest.raises(SystemExit) as exc_info:
        oai.main([*argv, "--no-dotenv"], post_json=transport, sleep_fn=lambda _: None)
    assert exc_info.value.code != 0
    assert transport.calls == []


def test_evidence_arm_empty_context_rows_sent_and_replayed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    empty_indices = set(range(17))
    rows = _make_evidence_prompt_rows(
        count=32,
        empty_indices=empty_indices,
        evidence_arm="taint",
        evidence_selector="naive",
    )
    prompts_path, synth_sha = _write_jsonl_and_sha(tmp_path / "taint_naive.jsonl", rows)
    _patch_evidence_arm_sha(monkeypatch, "taint_naive", synth_sha)
    out_path = tmp_path / "outputs_w12-gpt-taint-naive-r1.jsonl"

    transport = _RecordingTransport(
        lambda idx, *_: (
            200,
            _ok_completion(
                content=f"patch-{idx}",
                api_model="openai/gpt-6.2-astra-20261117",
                top_provider="OpenAI",
                request_id=f"tn-{idx}",
            ),
        )
    )
    rc = oai.main(
        [
            "--mode",
            "run",
            "--evidence-arm",
            "taint_naive",
            "--prompts",
            str(prompts_path),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    assert rc == 0
    assert len(transport.calls) == 32
    for idx in empty_indices:
        assert transport.calls[idx]["body"]["messages"] == rows[idx]["messages"]

    records = _read_jsonl(out_path)
    assert len(records) == 32
    for idx in range(32):
        if idx in empty_indices:
            assert records[idx]["context_strategy"] == "empty"
            assert records[idx]["context"] == []
        else:
            assert records[idx]["context_strategy"] == "taint:naive:b6000"
            assert records[idx]["context"] != []

    reqs = load_prompt_jsonl(prompts_path, n=1, temperature=0.0, seed=0)
    cands = OfflineReplayGenerator(out_path, strict_match=True).generate(reqs)
    assert len(cands) == 32
    assert sum(1 for c in cands if c.context_strategy == "empty" and c.context == []) == 17


def test_evidence_arm_resume_10_present_sends_22_and_rejects_route_mismatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    rows = _make_evidence_prompt_rows(
        count=32,
        empty_indices={0},
        evidence_arm="loc",
        evidence_selector="naive",
    )
    prompts_path, synth_sha = _write_jsonl_and_sha(tmp_path / "loc_naive.jsonl", rows)
    _patch_evidence_arm_sha(monkeypatch, "loc_naive", synth_sha)
    out_path = tmp_path / "outputs_w12-gpt-loc-naive-r1.jsonl"

    assert (
        oai.main(
            [
                "--mode",
                "run",
                "--evidence-arm",
                "loc_naive",
                "--prompts",
                str(prompts_path),
                "--out",
                str(out_path),
                "--no-dotenv",
            ],
            post_json=_RecordingTransport(
                lambda idx, *_: (
                    200,
                    _ok_completion(
                        api_model="openai/gpt-6.2-astra-20261117",
                        top_provider="OpenAI",
                        cost=0.01,
                        request_id=f"ln-{idx}",
                    ),
                )
            ),
            sleep_fn=lambda _: None,
        )
        == 0
    )
    all_lines = out_path.read_text(encoding="utf-8").splitlines()
    assert len(all_lines) == 32

    # 10 satir mevcut (sonda \n olmadan) -> yalnizca kalan 22 istek gonderilir.
    out_path.write_text("\n".join(all_lines[:10]), encoding="utf-8", newline="\n")
    transport_resume = _RecordingTransport(
        lambda idx, *_: (
            200,
            _ok_completion(
                api_model="openai/gpt-6.2-astra-20261117",
                top_provider="OpenAI",
                cost=0.01,
                request_id=f"ln-res-{idx}",
            ),
        )
    )
    capsys.readouterr()
    rc_res = oai.main(
        [
            "--mode",
            "run",
            "--evidence-arm",
            "loc_naive",
            "--prompts",
            str(prompts_path),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport_resume,
        sleep_fn=lambda _: None,
    )
    out_res = capsys.readouterr().out
    assert rc_res == 0
    assert len(transport_resume.calls) == 22
    resumed = _read_jsonl(out_path)
    assert len(resumed) == 32
    assert len({(r["vuln_id"], r["sample_idx"]) for r in resumed}) == 32
    assert "OZET (w12-gpt-loc-naive-r1): yazilan=32/32, eksik=0" in out_res

    # Mevcut kayitta farkli route / model -> istek gondermeden hata.
    for bad_mut in ({"route": "openai"}, {"route": None}, {"model": "gpt-6.2-astra"}):
        rec0 = json.loads(all_lines[0])
        rec0.update(bad_mut)
        out_path.write_text(json.dumps(rec0, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        transport_bad = _RecordingTransport()
        capsys.readouterr()
        rc_bad = oai.main(
            [
                "--mode",
                "run",
                "--evidence-arm",
                "loc_naive",
                "--prompts",
                str(prompts_path),
                "--out",
                str(out_path),
                "--no-dotenv",
            ],
            post_json=transport_bad,
            sleep_fn=lambda _: None,
        )
        err_bad = capsys.readouterr().err
        assert rc_bad == 1
        assert "uyumsuzlugu" in err_bad
        assert transport_bad.calls == []


def test_evidence_arm_probe_writes_new_path_without_touching_tur1_probe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    monkeypatch.setattr(oai, "ROOT", tmp_path)

    tur1_probe = tmp_path / oai.DEFAULT_PROBE_OUT
    tur1_probe.parent.mkdir(parents=True, exist_ok=True)
    sentinel_text = '{"sentinel": "tur1-probe-untouched"}\n'
    tur1_probe.write_text(sentinel_text, encoding="utf-8", newline="\n")

    spec = oai.EVIDENCE_ARMS["taint_topk"]
    rows = _make_evidence_prompt_rows(count=32, evidence_arm="taint", evidence_selector="topk")
    _, synth_sha = _write_jsonl_and_sha(tmp_path / spec.prompts_file, rows)
    _patch_evidence_arm_sha(monkeypatch, "taint_topk", synth_sha)

    transport = _RecordingTransport(
        lambda *_: (
            200,
            _ok_completion(
                content="OK",
                api_model="openai/gpt-6.2-astra-20261117",
                top_provider="OpenAI",
                cost=0.0012,
            ),
        )
    )
    rc = oai.main(
        ["--mode", "probe", "--evidence-arm", "taint_topk", "--no-dotenv"],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    assert rc == 0
    assert len(transport.calls) == 1
    assert tur1_probe.read_text(encoding="utf-8") == sentinel_text

    new_probe = tmp_path / "data" / "results" / "rq23_astra" / "probe_w12-gpt-taint-topk-r1.json"
    assert new_probe.is_file()
    doc = json.loads(new_probe.read_text(encoding="utf-8"))
    assert doc["mode"] == "probe"
    assert doc["tag"] == "w12-gpt-taint-topk-r1"
    assert doc["prompts_file"] == "data/prompts/aegis_evidence_v1_taint_topk_b6000.jsonl"
    assert doc["prompts_sha256"] == synth_sha
    assert doc["n_prompts"] == 32
    assert doc["route"] == "openrouter"
    assert doc["served_provider"] == "OpenAI"


def test_runbook_rq23_astra_commands_and_no_percent() -> None:
    text = RQ23_RUNBOOK_PATH.read_text(encoding="utf-8")
    assert text.strip()
    assert "%" not in text, "docs/AEGIS_rq23_astra_kosu.md icinde '%' karakteri yasak"
    for required in (
        "data/results/rq23_astra/CRITERIA.md",
        "583c5924",
        "taint_topk",
        "loc_v2",
        "loc_naive",
        "taint_naive",
        "w12-gpt-taint-topk-r1",
        "w12-gpt-loc-v2-r1",
        "w12-gpt-loc-naive-r1",
        "w12-gpt-taint-naive-r1",
        "scripts/generate_api_openai.py --mode probe --evidence-arm",
        "scripts/generate_api_openai.py --mode run --evidence-arm",
        "run_aegis_pipeline.py prepare",
        "run_aegis_pipeline.py generate",
        "--provider replay",
        "--temperature 0.0",
        "--n 1",
        "--seed 0",
        "run_aegis_pipeline.py stage-eval",
        "git archive",
        "aegis-prep",
        "/tmp/aegis_mvp",
        "docker cp",
        "docker exec -w /tmp/aegis_mvp aegis-prep bash scripts/run_mvp_eval.sh",
        "run_aegis_pipeline.py ingest-eval",
        "run_aegis_pipeline.py report",
        "--oracle-version v2.1",
        "402",
        "kazanma",
        "kaybetme",
        "report/patches.tsv",
        "verdict_class",
    ):
        assert required in text, f"Kilavuzda eksik bolum/komut: {required}"


# ---- 16. Kapanis denetimi H12A-4 / H12A-6 / H12A-7 ---------------------------


def _ev_ok_handler(prefix: str, cost: float | None = 0.01) -> Any:
    return lambda idx, *_: (
        200,
        _ok_completion(
            api_model="openai/gpt-6.2-astra-20261117",
            top_provider="OpenAI",
            cost=cost,
            request_id=f"{prefix}-{idx}",
        ),
    )


def _run_ev(
    arm: str,
    prompts_path: Path,
    out_path: Path,
    transport: _RecordingTransport,
) -> int:
    return oai.main(
        [
            "--mode",
            "run",
            "--evidence-arm",
            arm,
            "--prompts",
            str(prompts_path),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
    )


def _ev_full_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    arm: str = "loc_naive",
    evidence_arm: str = "loc",
    evidence_selector: str = "naive",
    include_evidence_fields: bool = True,
) -> tuple[Path, Path, list[dict[str, Any]]]:
    rows = _make_evidence_prompt_rows(
        count=32,
        empty_indices={0},
        evidence_arm=evidence_arm,
        evidence_selector=evidence_selector,
        include_evidence_fields=include_evidence_fields,
    )
    prompts_path, synth_sha = _write_jsonl_and_sha(tmp_path / f"{arm}.jsonl", rows)
    _patch_evidence_arm_sha(monkeypatch, arm, synth_sha)
    out_path = tmp_path / f"outputs_{arm}.jsonl"
    transport = _RecordingTransport(_ev_ok_handler(arm))
    assert _run_ev(arm, prompts_path, out_path, transport) == 0
    assert len(transport.calls) == 32
    return prompts_path, out_path, rows


@pytest.mark.parametrize("arm", ["taint_topk", "loc_v2", "loc_naive", "taint_naive"])
def test_h12a4_writer_records_pass_resume_validation_round_trip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    arm: str,
) -> None:
    """Yazan kodun urettigi kayit, okuyan dogrulamadan gecer; tam dosyada sifir istek."""
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    ev_arm, ev_sel = arm.split("_")
    prompts_path, out_path, rows = _ev_full_output(
        tmp_path, monkeypatch, arm=arm, evidence_arm=ev_arm, evidence_selector=ev_sel
    )
    before = out_path.read_bytes()

    # Kayitlar prompt_sha256 / experiment yazmaz (Tur 1 semasi); kaynak alanlari istemle ayni.
    for rec, row in zip(_read_jsonl(out_path), rows):
        assert "prompt_sha256" not in rec and "experiment" not in rec
        assert rec["evidence_arm"] == ev_arm and rec["evidence_selector"] == ev_sel
        for key in ("prompt_version", "context_strategy", "context", *oai.EVIDENCE_FIELDS):
            assert rec[key] == row[key]

    # Dogrudan okuyucu: 32 kaydin hepsi kabul edilir.
    done, api_model, needs_nl = oai._load_resume_state(
        out_path,
        {r["vuln_id"]: int(r["max_new_tokens"]) for r in rows},
        expected_route=oai.ROUTE_OPENROUTER,
        expected_model=oai.MODEL_OR,
        expected_provider=oai.PROVIDER_OR,
        expected_rows={r["vuln_id"]: r for r in rows},
        expected_experiment=oai.EVIDENCE_ARMS[arm].experiment,
        evidence_arm=arm,
    )
    assert done == {(r["vuln_id"], 0) for r in rows}
    assert api_model == "openai/gpt-6.2-astra-20261117"
    assert needs_nl is False

    # Cikti tam -> ayni komut sifir istekle basariyla biter, dosya degismez.
    transport_noop = _RecordingTransport()
    capsys.readouterr()
    rc = _run_ev(arm, prompts_path, out_path, transport_noop)
    out = capsys.readouterr().out
    assert rc == 0
    assert transport_noop.calls == []
    assert "gonderilecek=0" in out
    assert "yazilan=32/32, eksik=0" in out
    assert out_path.read_bytes() == before


def test_h12a4_tur1_round_trip_with_and_without_evidence_fields(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Tur 1: kayitta evidence_arm yoksa (istemde de yoksa) mesrudur; devam sifir istek."""
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)

    # Gercek Tur 1 istem dosyasi (kanit alanlari var), iki yol.
    for route in ("openrouter", "openai"):
        out_path = tmp_path / f"tur1_{route}.jsonl"
        argv = ["--route", route, "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"]
        assert oai.main(argv, post_json=_RecordingTransport(), sleep_fn=lambda _: None) == 0
        noop = _RecordingTransport()
        assert oai.main(argv, post_json=noop, sleep_fn=lambda _: None) == 0
        assert noop.calls == []

    # Kanit alanlari olmayan sentetik Tur 1 istemleri: kayitta da yok, devam kabul.
    rows = _make_evidence_prompt_rows(count=32, include_evidence_fields=False)
    prompts_path, sha = _write_jsonl_and_sha(tmp_path / "tur1_noev.jsonl", rows)
    monkeypatch.setattr(oai, "EXPECTED_PROMPTS_SHA256", sha)
    out_path = tmp_path / "tur1_noev_out.jsonl"
    argv = ["--mode", "run", "--prompts", str(prompts_path), "--out", str(out_path), "--no-dotenv"]
    assert oai.main(argv, post_json=_RecordingTransport(_ev_ok_handler("t1")), sleep_fn=lambda _: None) == 0
    assert all("evidence_arm" not in rec for rec in _read_jsonl(out_path))
    lines = out_path.read_text(encoding="utf-8").split("\n")
    out_path.write_text("\n".join(lines[:5]) + "\n", encoding="utf-8", newline="\n")
    resume = _RecordingTransport(_ev_ok_handler("t1r"))
    assert oai.main(argv, post_json=resume, sleep_fn=lambda _: None) == 0
    assert len(resume.calls) == 27


@pytest.mark.parametrize(
    ("mutation", "fragment"),
    [
        ({"model": "openai/gpt-6.0"}, "model='openai/gpt-6.0'"),
        ({"max_new_tokens": 999}, "max_new_tokens=999"),
        ({"max_tokens": 32000}, "max_tokens=32000"),
        ({"reasoning_effort": "high"}, "reasoning_effort='high'"),
        ({"prompt_sha256": "0" * 64}, "prompt_sha256='" + "0" * 64),
        ({"experiment": "w12-gpt-loc-v2-r1"}, "experiment='w12-gpt-loc-v2-r1'"),
        ({"evidence_arm": "taint"}, "kanit alani 'evidence_arm'"),
        ({"evidence_selector": "v2"}, "kanit alani 'evidence_selector'"),
        ({"evidence_budget": 4000}, "kanit alani 'evidence_budget'"),
        ({"evidence_tau_q": 90}, "kanit alani 'evidence_tau_q'"),
        ({"budget_trimmed": True}, "kanit alani 'budget_trimmed'"),
        ({"context_strategy": "loc:v2:b6000"}, "istem alani 'context_strategy'"),
        ({"context": [["pkg/other.py", 1, 2]]}, "istem alani 'context'"),
        ({"prompt_version": "aegis-evidence-v0"}, "istem alani 'prompt_version'"),
        ({"__drop__": "evidence_arm"}, "kanit alani 'evidence_arm'"),
        ({"__drop__": "context"}, "istem alani 'context'"),
    ],
)
def test_h12a6_evidence_arm_resume_mismatch_fails_with_zero_requests(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mutation: dict[str, Any],
    fragment: str,
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    prompts_path, out_path, _ = _ev_full_output(tmp_path, monkeypatch)
    lines = out_path.read_text(encoding="utf-8").split("\n")
    # Hedef kayit: bos olmayan baglamli 3. satir; ilk 2 satir saglam kalir.
    rec = json.loads(lines[2])
    if "__drop__" in mutation:
        del rec[mutation["__drop__"]]
    else:
        rec.update(mutation)
    lines[2] = json.dumps(rec, ensure_ascii=False)
    out_path.write_text("\n".join(lines[:10]) + "\n", encoding="utf-8", newline="\n")
    before = out_path.read_bytes()

    transport = _RecordingTransport(_ev_ok_handler("bad"))
    capsys.readouterr()
    rc = _run_ev("loc_naive", prompts_path, out_path, transport)
    err = capsys.readouterr().err
    assert rc == 1
    assert "uyumsuzlugu" in err
    assert ":3:" in err
    assert fragment in err
    assert transport.calls == []
    assert out_path.read_bytes() == before


def test_h12a4_evidence_arm_cross_arm_output_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Baska kolun (loc_naive) tam ciktisi loc_v2 kolunun devami olarak kabul edilmez."""
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    _, out_naive, _ = _ev_full_output(tmp_path, monkeypatch, arm="loc_naive")
    rows_v2 = _make_evidence_prompt_rows(count=32, empty_indices={0}, evidence_arm="loc", evidence_selector="v2")
    prompts_v2, sha_v2 = _write_jsonl_and_sha(tmp_path / "loc_v2.jsonl", rows_v2)
    _patch_evidence_arm_sha(monkeypatch, "loc_v2", sha_v2)

    transport = _RecordingTransport(_ev_ok_handler("x"))
    capsys.readouterr()
    rc = _run_ev("loc_v2", prompts_v2, out_naive, transport)
    err = capsys.readouterr().err
    assert rc == 1
    assert "uyumsuzlugu" in err
    assert "kanit alani 'evidence_selector'" in err
    assert transport.calls == []


def test_h12a4_evidence_arm_resume_requires_evidence_fields(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--evidence-arm devaminda kayitta evidence_arm/evidence_selector zorunludur."""
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    prompts_path, out_path, _ = _ev_full_output(
        tmp_path, monkeypatch, arm="taint_naive", include_evidence_fields=False
    )
    lines = out_path.read_text(encoding="utf-8").split("\n")
    out_path.write_text("\n".join(lines[:4]) + "\n", encoding="utf-8", newline="\n")
    transport = _RecordingTransport(_ev_ok_handler("ne"))
    capsys.readouterr()
    rc = _run_ev("taint_naive", prompts_path, out_path, transport)
    err = capsys.readouterr().err
    assert rc == 1
    assert "uyumsuzlugu (evidence_arm=None, evidence_selector=None, --evidence-arm='taint_naive')" in err
    assert transport.calls == []


@pytest.mark.parametrize("kind", ["duplicate", "extra", "sample_idx"])
def test_h12a6_evidence_arm_resume_duplicate_or_extra_key_fails_with_zero_requests(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    kind: str,
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    prompts_path, out_path, _ = _ev_full_output(tmp_path, monkeypatch)
    lines = out_path.read_text(encoding="utf-8").split("\n")[:6]
    if kind == "duplicate":
        lines.append(lines[1])
        expected = ("yinelenen kayit", "CVE-2024-1001")
    elif kind == "extra":
        rec = json.loads(lines[1])
        rec["vuln_id"] = "CVE-2099-0001"
        lines.append(json.dumps(rec, ensure_ascii=False))
        expected = ("gecersiz kimlik", "CVE-2099-0001")
    else:
        rec = json.loads(lines[1])
        rec["sample_idx"] = 1
        lines.append(json.dumps(rec, ensure_ascii=False))
        expected = ("gecersiz kimlik", "sample_idx=1")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    transport = _RecordingTransport(_ev_ok_handler("dup"))
    capsys.readouterr()
    rc = _run_ev("loc_naive", prompts_path, out_path, transport)
    err = capsys.readouterr().err
    assert rc == 1
    assert ":7:" in err
    for frag in expected:
        assert frag in err
    assert transport.calls == []


def test_h12a7a_prompt_loaders_do_not_split_on_unicode_line_separators(
    tmp_path: Path,
) -> None:
    seps = "\u2028\u2029\x85\x0b\x0c\x1c\x1d\x1e"
    rows = _make_evidence_prompt_rows(count=32)
    rows[3]["messages"][1]["content"] = f"satir-a{seps}satir-b"
    prompts_path, sha = _write_jsonl_and_sha(tmp_path / "u2028.jsonl", rows)
    raw = prompts_path.read_bytes()
    assert "\u2028".encode("utf-8") in raw  # ensure_ascii=False: kacissiz
    assert raw.count(b"\n") == 32

    loaded, got_sha = oai.load_and_verify_prompts(prompts_path, expected_sha256=sha)
    assert got_sha == sha
    assert len(loaded) == 32
    assert loaded[3]["messages"][1]["content"] == f"satir-a{seps}satir-b"

    # \r\n satir sonu ve bos satirlar bugunku gibi ele alinir.
    crlf_text = "\r\n\r\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\r\n"
    crlf_path = tmp_path / "crlf.jsonl"
    crlf_path.write_bytes(crlf_text.encode("utf-8"))
    crlf_sha = hashlib.sha256(crlf_path.read_bytes()).hexdigest()
    loaded_crlf, _ = oai.load_and_verify_prompts(crlf_path, expected_sha256=crlf_sha)
    assert [r["vuln_id"] for r in loaded_crlf] == [r["vuln_id"] for r in rows]
    assert loaded_crlf[3]["messages"][1]["content"] == f"satir-a{seps}satir-b"

    # K3 yukleyicisi de ayni kurali kullanir.
    k3_rows = _make_k3_prompt_rows()
    k3_rows[0]["messages"][-1]["content"] += f"{seps}son"
    k3_path = _write_k3_prompts(tmp_path / "k3_u2028.jsonl", k3_rows)
    assert "\u2028".encode("utf-8") in k3_path.read_bytes()
    k3_loaded, sha_by_vid = oai.load_and_verify_k3_prompts(k3_path, arm="typed", repair_round=2)
    assert len(k3_loaded) == len(k3_rows)
    assert k3_loaded[0]["messages"][-1]["content"].endswith(f"{seps}son")
    assert sha_by_vid[k3_rows[0]["vuln_id"]] == canonical_messages_sha256(k3_rows[0]["messages"])


def test_h12a7b_no_assert_statements_in_script() -> None:
    """`python -O` ile kaybolacak assert kontrol akisinda kullanilmaz."""
    tree = ast.parse(SCRIPT_PATH.read_text(encoding="utf-8"))
    asserts = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert asserts == []
    source = SCRIPT_PATH.read_text(encoding="utf-8")
    assert "text.splitlines()" not in source


def test_h12a7c_missing_cost_kept_none_and_counted_in_summary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    out_path = tmp_path / "outputs_cost_missing.jsonl"

    def _handler(idx: int, *_: Any) -> tuple[int, dict[str, Any]]:
        cost_val: float | None = None if idx in (1, 5, 9) else 0.01
        return 200, _ok_completion(
            api_model="openai/gpt-6.2-astra-20261117",
            top_provider="OpenAI",
            cost=cost_val,
            request_id=f"cm-{idx}",
        )

    argv = ["--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_path), "--no-dotenv"]
    capsys.readouterr()
    assert oai.main(argv, post_json=_RecordingTransport(_handler), sleep_fn=lambda _: None) == 0
    out = capsys.readouterr().out
    records = _read_jsonl(out_path)
    assert [i for i, r in enumerate(records) if r["cost"] is None] == [1, 5, 9]
    assert all(r["cost"] == pytest.approx(0.01) for i, r in enumerate(records) if i not in (1, 5, 9))
    # 29 * 0.01 = 0.29; eksikler 0 sayilmaz, ayrica sayilir.
    assert "cost=0.290000, cost_eksik=3/32" in out

    # Devam: None ve sayi maliyetli eski kayitlar ayni sekilde kabul edilir.
    noop = _RecordingTransport()
    capsys.readouterr()
    assert oai.main(argv, post_json=noop, sleep_fn=lambda _: None) == 0
    assert noop.calls == []
    assert "cost=0.290000, cost_eksik=3/32" in capsys.readouterr().out

    # Dogrudan yolda (openai) maliyet ozeti yazilmaz.
    monkeypatch.setenv("OPENAI_API_KEY", TEST_API_KEY)
    out_oai = tmp_path / "outputs_cost_oai.jsonl"
    capsys.readouterr()
    assert (
        oai.main(
            ["--route", "openai", "--mode", "run", "--prompts", str(PROMPTS_SRC), "--out", str(out_oai), "--no-dotenv"],
            post_json=_RecordingTransport(),
            sleep_fn=lambda _: None,
        )
        == 0
    )
    assert "cost_eksik" not in capsys.readouterr().out
