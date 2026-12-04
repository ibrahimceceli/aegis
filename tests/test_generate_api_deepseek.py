"""DeepSeek V4.1 Flash API uretim betigi ve kosu kilavuzu testleri."""
from __future__ import annotations

import ast
import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = ROOT / "scripts" / "generate_api_deepseek.py"
RUNBOOK_PATH = ROOT / "docs" / "AEGIS_model3_kosu.md"
PROMPTS_SRC = ROOT / "data" / "prompts" / "aegis_evidence_v1_taint_v2_b6000.jsonl"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis.generator import OfflineReplayGenerator, load_prompt_jsonl  # noqa: E402

_SPEC = importlib.util.spec_from_file_location("generate_api_deepseek", SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
ds = importlib.util.module_from_spec(_SPEC)
sys.modules["generate_api_deepseek"] = ds
_SPEC.loader.exec_module(ds)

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
    api_model: str = "DeepSeek-V4.1-Flash-1017",
    system_fingerprint: str | None = "fp_ds_test_001",
    finish_reason: str = "stop",
    reasoning_content: Any = "",
    include_reasoning_key: bool = True,
    reasoning: Any = None,
    include_reasoning_field: bool = False,
    reasoning_details: Any = None,
    include_reasoning_details: bool = False,
    reasoning_tokens: int | None = None,
    cost: float | None = None,
    top_provider: str | None = None,
    openrouter_metadata: Any = None,
    prompt_tokens: int = 1200,
    completion_tokens: int = 42,
    request_id: str = "chatcmpl-test-001",
) -> dict[str, Any]:
    msg: dict[str, Any] = {"role": "assistant", "content": content}
    if include_reasoning_key:
        msg["reasoning_content"] = reasoning_content
    if include_reasoning_field:
        msg["reasoning"] = reasoning
    if include_reasoning_details:
        msg["reasoning_details"] = reasoning_details
    usage: dict[str, Any] = {
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens,
    }
    if reasoning_tokens is not None:
        usage["completion_tokens_details"] = {"reasoning_tokens": reasoning_tokens}
    if cost is not None:
        usage["cost"] = cost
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
        "usage": usage,
    }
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
    assert b"\r" not in raw, "scripts/generate_api_deepseek.py LF olmali"
    source = raw.decode("utf-8")
    tree = ast.parse(source, filename=str(SCRIPT_PATH))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("aegis"), f"Yasak aegis import: {alias.name}"
        elif isinstance(node, ast.ImportFrom):
            mod_name = node.module or ""
            assert not mod_name.startswith("aegis"), f"Yasak aegis import: {mod_name}"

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

    for k3_key in ("experiment", "round", "prompt_sha256"):
        assert k3_key not in str_literals, f"K3 anahtari betikte bulunmamali: {k3_key!r}"

    expected_literals = {
        "0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8",
        "w12-ds-taint-v2-t0",
        "https://api.deepseek.com",
        "/chat/completions",
        "deepseek-flash",
        "deepseek-api",
        "https://openrouter.ai/api/v1/chat/completions",
        "deepseek/deepseek-v4.1-flash-1017",
        "openrouter-deepseek",
    }
    assert expected_literals.issubset(set(str_literals))


# ---- 2-4. Govde, Run (32 satir), OfflineReplayGenerator ve kayit semasi ------


def test_request_body_headers_run_32_and_offline_replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_w12-ds-taint-v2-t0.jsonl"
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
                completion_tokens=1536,
                request_id="req-len-0",
            )
        if idx == 1:
            return 200, _ok_completion(
                content=None,
                finish_reason="stop",
                prompt_tokens=1100,
                completion_tokens=0,
                request_id="req-empty-1",
            )
        return 200, _ok_completion(
            content=f"patch-{idx}",
            finish_reason="stop",
            prompt_tokens=100,
            completion_tokens=20,
            request_id=f"req-{idx}",
        )

    transport = _RecordingTransport(_handler)
    delays, sleeper = _noop_sleep_recorder()

    rc = ds.main(
        [
            "--route",
            "deepseek",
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
        assert call["url"] == "https://api.deepseek.com/chat/completions"
        assert call["timeout"] == 300.0
        assert call["headers"]["Authorization"] == f"Bearer {TEST_API_KEY}"
        assert call["headers"]["Content-Type"] == "application/json"

        body = call["body"]
        assert set(body.keys()) == {
            "model",
            "messages",
            "temperature",
            "max_tokens",
            "thinking",
            "stream",
        }
        assert body["model"] == "deepseek-flash"
        assert body["temperature"] == 0.0
        assert body["max_tokens"] == prompt_rows[idx]["max_new_tokens"]
        assert body["thinking"] == {"type": "disabled"}
        assert body["stream"] is False
        assert body["messages"] == prompt_rows[idx]["messages"]
        for absent in ("top_p", "seed", "n"):
            assert absent not in body

    records = _read_jsonl(out_path)
    assert len(records) == 32
    assert [(r["vuln_id"], r["sample_idx"]) for r in records] == [
        (r["vuln_id"], 0) for r in prompt_rows
    ]

    forbidden_keys = {"experiment", "round", "prompt_sha256"}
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
        "max_tokens",
        "seed",
        "prompt_tokens",
        "completion_tokens",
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
    for rec in records:
        assert forbidden_keys.isdisjoint(rec.keys())
        assert required_keys.issubset(rec.keys())
        assert rec["model"] == "deepseek-flash"
        assert rec["api_model"] == "DeepSeek-V4.1-Flash-1017"
        assert rec["system_fingerprint"] == "fp_ds_test_001"
        assert rec["provider"] == "deepseek-api"
        assert rec["temperature"] == 0.0
        assert rec["top_p"] is None
        assert rec["seed"] is None
        assert rec["retries"] == 0
        assert isinstance(rec["requested_at_utc"], str) and rec["requested_at_utc"].endswith("Z")
        assert isinstance(rec["wall_s"], float)

    assert records[0]["finish_reason"] == "length"
    assert records[1]["response"] == ""

    # Ozet dogrulamasi: 1000 + 1100 + 30*100 = 5100; 1536 + 0 + 30*20 = 2136
    assert "yazilan=32/32" in captured.out
    assert "eksik=0" in captured.out
    assert "finish_reason=length=1/32" in captured.out
    assert "bos_yanit=1/32" in captured.out
    assert "prompt_tokens=5100" in captured.out
    assert "completion_tokens=2136" in captured.out

    # OfflineReplayGenerator ile strict_match=True altinda 32/32 eslesme.
    reqs = load_prompt_jsonl(PROMPTS_SRC, n=1, temperature=0.0, seed=0)
    cands = OfflineReplayGenerator(out_path, strict_match=True).generate(reqs)
    assert len(cands) == 32
    assert [c.vuln_id for c in cands] == [r["vuln_id"] for r in prompt_rows]
    assert all(c.model == "deepseek-flash" and c.provider == "deepseek-api" for c in cands)
    assert all(c.temperature == 0.0 and c.seed == 0 for c in cands)
    assert all(c.extra["top_p"] is None for c in cands)
    assert all(c.extra["api_model"] == "DeepSeek-V4.1-Flash-1017" for c in cands)


# ---- 5. Devam ve mevcut dosya uyumsuzlugu ----------------------------------


def test_resume_partial_outputs_no_duplicates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_resume.jsonl"

    assert (
        ds.main(
            [
                "--route",
                "deepseek",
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
    rc2 = ds.main(
        [
            "--route",
            "deepseek",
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
        ds.main(
            [
                "--route",
                "deepseek",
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
        {"model": "deepseek-chat"},
        {"provider": "other-provider"},
        {"temperature": 0.7},
        {"max_tokens": 512},
    ],
)
def test_resume_param_mismatch_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    mutation: dict[str, Any],
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_bad_resume.jsonl"
    assert (
        ds.main(
            [
                "--route",
                "deepseek",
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
    rec = json.loads(lines[0])
    rec.update(mutation)
    lines[0] = json.dumps(rec, ensure_ascii=False)
    out_path.write_text("\n".join(lines[:16]) + "\n", encoding="utf-8", newline="\n")

    transport = _RecordingTransport()
    capsys.readouterr()
    rc = ds.main(
        [
            "--route",
            "deepseek",
            "--mode",
            "run",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "uyumsuzlugu" in err
    assert transport.calls == []


# ---- 6. 429 / 500 / ag hatasi ve 6x 503 tukenmesi ---------------------------


def test_retries_429_500_timeout_and_exhausted_503(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", TEST_API_KEY)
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
    rc = ds.main(
        [
            "--route",
            "deepseek",
            "--mode",
            "run",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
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
    rc2 = ds.main(
        [
            "--route",
            "deepseek",
            "--mode",
            "run",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport_fix,
        sleep_fn=lambda _: None,
    )
    assert rc2 == 0
    assert len(transport_fix.calls) == 1
    assert vid2 in transport_fix.calls[0]["body"]["messages"][1]["content"]
    assert len(_read_jsonl(out_path)) == 32


# ---- 7. 429 disi 4xx hemen durur --------------------------------------------


def test_non_429_4xx_aborts_immediately(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", TEST_API_KEY)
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
    rc = ds.main(
        [
            "--route",
            "deepseek",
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
    err = capsys.readouterr().err

    assert rc == 1
    assert delays == []
    assert len(transport.calls) == 2
    assert "400" in err
    assert len(_read_jsonl(out_path)) == 1


# ---- 8. reasoning_content denetimi -------------------------------------------


def test_reasoning_content_non_empty_aborts_and_empty_or_absent_passes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_reasoning.jsonl"

    def _handler(
        idx: int,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> tuple[int, dict[str, Any]]:
        del url, headers, body, timeout
        if idx == 0:
            return 200, _ok_completion(reasoning_content="", include_reasoning_key=True)
        if idx == 1:
            return 200, _ok_completion(reasoning_content=None, include_reasoning_key=True)
        if idx == 2:
            return 200, _ok_completion(include_reasoning_key=False)
        if idx == 3:
            return 200, _ok_completion(
                reasoning_content="Let me think step by step...",
                include_reasoning_key=True,
            )
        return 200, _ok_completion()

    transport = _RecordingTransport(_handler)
    capsys.readouterr()
    rc = ds.main(
        [
            "--route",
            "deepseek",
            "--mode",
            "run",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    err = capsys.readouterr().err

    assert rc == 1
    assert len(transport.calls) == 4
    assert "reasoning_content" in err
    assert len(_read_jsonl(out_path)) == 3


# ---- 9. api_model veya system_fingerprint degisimi ---------------------------


@pytest.mark.parametrize(
    ("first_fp", "second_model", "second_fp", "expected_msg"),
    [
        ("fp_1", "DeepSeek-V4.1-Flash-1018", "fp_1", "api_model degisti"),
        ("fp_1", "DeepSeek-V4.1-Flash-1017", "fp_2", "system_fingerprint degisti"),
        (None, "DeepSeek-V4.1-Flash-1017", "fp_2", "system_fingerprint degisti"),
    ],
)
def test_api_model_or_fingerprint_change_stops_mid_run(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    first_fp: str | None,
    second_model: str,
    second_fp: str | None,
    expected_msg: str,
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_drift.jsonl"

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
                api_model="DeepSeek-V4.1-Flash-1017",
                system_fingerprint=first_fp,
            )
        return 200, _ok_completion(api_model=second_model, system_fingerprint=second_fp)

    transport = _RecordingTransport(_handler)
    capsys.readouterr()
    rc = ds.main(
        [
            "--route",
            "deepseek",
            "--mode",
            "run",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    err = capsys.readouterr().err

    assert rc == 1
    assert expected_msg in err
    assert len(transport.calls) == 2
    assert len(_read_jsonl(out_path)) == 1


def test_api_model_or_fingerprint_change_stops_on_resume(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_drift_resume.jsonl"
    assert (
        ds.main(
            [
                "--route",
                "deepseek",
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
    out_path.write_text("\n".join(lines[:16]) + "\n", encoding="utf-8", newline="\n")

    transport = _RecordingTransport(
        lambda idx, *_: (200, _ok_completion(system_fingerprint="fp_CHANGED"))
    )
    capsys.readouterr()
    rc = ds.main(
        [
            "--route",
            "deepseek",
            "--mode",
            "run",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "system_fingerprint degisti" in err
    assert len(transport.calls) == 1
    assert len(_read_jsonl(out_path)) == 16


# ---- 10. Eksik API anahtari ve dotenv devre disi -----------------------------


def test_missing_api_key_without_dotenv_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    transport = _RecordingTransport()
    capsys.readouterr()
    rc = ds.main(
        [
            "--route",
            "deepseek",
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
    assert "DEEPSEEK_API_KEY" in err
    assert transport.calls == []

    # Olmayan .env dosyasiyla da hata vermeli.
    rc2 = ds.main(
        [
            "--route",
            "deepseek",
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
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    loaded_paths: list[Path] = []

    def _fake_load_dotenv(*, dotenv_path: Path, override: bool = False) -> bool:
        assert override is False
        loaded_paths.append(dotenv_path)
        monkeypatch.setenv("DEEPSEEK_API_KEY", TEST_API_KEY)
        return True

    monkeypatch.setattr(ds, "_dotenv_load", _fake_load_dotenv)
    fake_env = tmp_path / "fake_env_file"
    fake_env.write_text("DEEPSEEK_API_KEY=dummy\n", encoding="utf-8")

    transport = _RecordingTransport()
    rc = ds.main(
        [
            "--route",
            "deepseek",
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


# ---- 11. Anahtar redaksiyonu ve sizdirmazlik ---------------------------------


def test_secret_never_leaks_in_outputs_or_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", TEST_API_KEY)
    out_path = tmp_path / "outputs_redact.jsonl"
    probe_path = tmp_path / "probe_redact.json"

    # 1) 400 hata govdesinde anahtar gecerse redakte edilmeli.
    capsys.readouterr()
    rc_400 = ds.main(
        [
            "--route",
            "deepseek",
            "--mode",
            "run",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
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
    rc_503 = ds.main(
        [
            "--route",
            "deepseek",
            "--mode",
            "run",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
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
    rc_probe = ds.main(
        [
            "--route",
            "deepseek",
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


# ---- 12. Probe kipi ve SHA hatasi --------------------------------------------


def test_probe_mode_fixed_message_and_prompt_sha_check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", TEST_API_KEY)
    probe_path = tmp_path / "probe_w12-ds.json"
    long_content = "OK " + ("x" * 250)

    transport = _RecordingTransport(
        lambda *_: (
            200,
            _ok_completion(
                content=long_content,
                api_model="DeepSeek-V4.1-Flash-1017",
                system_fingerprint="fp_probe_1",
                finish_reason="stop",
                reasoning_content="",
                prompt_tokens=18,
                completion_tokens=4,
            ),
        )
    )
    capsys.readouterr()
    rc = ds.main(
        [
            "--route",
            "deepseek",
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

    sent_body = transport.calls[0]["body"]
    assert sent_body["messages"] == ds.PROBE_MESSAGES
    assert "CVE-" not in json.dumps(sent_body)
    assert sent_body["thinking"] == {"type": "disabled"}
    assert sent_body["temperature"] == 0.0
    assert sent_body["stream"] is False
    for absent in ("top_p", "seed", "n"):
        assert absent not in sent_body

    doc = json.loads(probe_path.read_text(encoding="utf-8"))
    assert doc["mode"] == "probe"
    assert doc["route"] == "deepseek"
    assert doc["api_model"] == "DeepSeek-V4.1-Flash-1017"
    assert doc["system_fingerprint"] == "fp_probe_1"
    assert doc["finish_reason"] == "stop"
    assert doc["usage"] == {"prompt_tokens": 18, "completion_tokens": 4, "total_tokens": 22}
    assert doc["reasoning_content_empty"] is True
    assert len(doc["response_preview"]) == 200
    assert doc["n_prompts"] == 32
    assert doc["prompts_sha256"] == ds.EXPECTED_PROMPTS_SHA256

    assert "api_model=DeepSeek-V4.1-Flash-1017" in cap.out
    assert "system_fingerprint='fp_probe_1'" in cap.out
    assert "finish_reason='stop'" in cap.out
    assert "reasoning_content_bos=True" in cap.out

    # Probe'da reasoning_content bos degilse rc == 1 donmeli.
    transport_bad_rc = _RecordingTransport(
        lambda *_: (200, _ok_completion(reasoning_content="hidden chain"))
    )
    rc_bad = ds.main(
        [
            "--route",
            "deepseek",
            "--mode",
            "probe",
            "--prompts",
            str(PROMPTS_SRC),
            "--probe-out",
            str(tmp_path / "probe_bad_rc.json"),
            "--no-dotenv",
        ],
        post_json=transport_bad_rc,
        sleep_fn=lambda _: None,
    )
    assert rc_bad == 1

    # Bozuk istem SHA-256 -> probe ve run icin 0 HTTP cagrisi ile hata.
    bad_prompts = tmp_path / "bad_prompts.jsonl"
    bad_prompts.write_text(PROMPTS_SRC.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    transport_sha = _RecordingTransport()
    for mode in ("probe", "run"):
        capsys.readouterr()
        rc_sha = ds.main(
            [
                "--route",
                "deepseek",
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


# ---- 13. OpenRouter yolu testleri --------------------------------------------


def test_default_route_is_openrouter_and_probe_fields(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    probe_path = tmp_path / "probe_w12-ds.json"

    ap = ds.build_arg_parser()
    parsed_args = ap.parse_args([])
    assert parsed_args.route == "openrouter"
    assert parsed_args.or_provider == "deepseek"

    transport = _RecordingTransport(
        lambda *_: (
            200,
            _ok_completion(
                content="OK",
                api_model="deepseek/deepseek-v4.1-flash-1017",
                system_fingerprint="fp_or_probe_1",
                finish_reason="stop",
                reasoning="",
                include_reasoning_field=True,
                reasoning_content="",
                include_reasoning_key=True,
                reasoning_details=[],
                include_reasoning_details=True,
                reasoning_tokens=0,
                cost=0.00012,
                top_provider="DeepSeek",
                prompt_tokens=20,
                completion_tokens=2,
            ),
        )
    )
    capsys.readouterr()
    rc = ds.main(
        [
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

    call = transport.calls[0]
    assert call["url"] == "https://openrouter.ai/api/v1/chat/completions"
    assert call["headers"]["Authorization"] == f"Bearer {TEST_OR_API_KEY}"
    assert call["headers"]["Content-Type"] == "application/json"
    assert call["headers"]["Accept"] == "application/json"
    assert call["headers"]["X-OpenRouter-Metadata"] == "enabled"

    body = call["body"]
    assert set(body.keys()) == {
        "model",
        "messages",
        "temperature",
        "max_tokens",
        "reasoning",
        "provider",
        "stream",
    }
    assert body["model"] == "deepseek/deepseek-v4.1-flash-1017"
    assert body["messages"] == ds.PROBE_MESSAGES
    assert body["temperature"] == 0.0
    assert body["max_tokens"] == ds.PROBE_MAX_TOKENS
    assert body["reasoning"] == {"effort": "none"}
    assert body["provider"] == {
        "order": ["deepseek"],
        "allow_fallbacks": False,
        "require_parameters": True,
    }
    assert body["stream"] is False
    for absent in ("top_p", "seed", "n", "thinking"):
        assert absent not in body

    doc = json.loads(probe_path.read_text(encoding="utf-8"))
    assert doc["route"] == "openrouter"
    assert doc["served_provider"] == "DeepSeek"
    assert doc["reasoning_tokens"] == 0
    assert doc["reasoning_empty"] is True
    assert doc["reasoning_field_empty"] is True
    assert doc["reasoning_content_empty"] is True
    assert doc["reasoning_details_empty"] is True
    assert doc["cost"] == pytest.approx(0.00012)
    assert doc["api_model"] == "deepseek/deepseek-v4.1-flash-1017"
    assert doc["system_fingerprint"] == "fp_or_probe_1"
    assert doc["finish_reason"] == "stop"

    assert "route=openrouter" in cap.out
    assert "served_provider='DeepSeek'" in cap.out
    assert "reasoning_tokens=0" in cap.out
    assert "cost=0.00012" in cap.out
    assert "dusunme_bos=True" in cap.out
    assert "api_model=deepseek/deepseek-v4.1-flash-1017" in cap.out
    assert "system_fingerprint='fp_or_probe_1'" in cap.out
    assert "finish_reason='stop'" in cap.out

    # Probe'da dusunme alani doluysa cikis kodu 1 olmali.
    transport_think = _RecordingTransport(
        lambda *_: (
            200,
            _ok_completion(
                reasoning_details=[{"type": "reasoning.text", "text": "chain"}],
                include_reasoning_details=True,
                reasoning_tokens=12,
                top_provider="DeepSeek",
            ),
        )
    )
    rc_think = ds.main(
        [
            "--mode",
            "probe",
            "--prompts",
            str(PROMPTS_SRC),
            "--probe-out",
            str(tmp_path / "probe_think.json"),
            "--no-dotenv",
        ],
        post_json=transport_think,
        sleep_fn=lambda _: None,
    )
    assert rc_think == 1
    bad_doc = json.loads((tmp_path / "probe_think.json").read_text(encoding="utf-8"))
    assert bad_doc["reasoning_empty"] is False
    assert bad_doc["reasoning_details_empty"] is False
    assert bad_doc["reasoning_tokens"] == 12


def test_openrouter_run_32_and_offline_replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    out_path = tmp_path / "outputs_or_w12-ds.jsonl"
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
        return 200, _ok_completion(
            content=f"patch-{idx}",
            api_model="deepseek/deepseek-v4.1-flash-1017",
            system_fingerprint="fp_or_001",
            finish_reason="stop",
            reasoning="",
            include_reasoning_field=True,
            reasoning_content="",
            include_reasoning_key=True,
            reasoning_details=[],
            include_reasoning_details=True,
            reasoning_tokens=0,
            cost=0.001,
            top_provider="DeepSeek",
            prompt_tokens=100,
            completion_tokens=20,
            request_id=f"or-req-{idx}",
        )

    transport = _RecordingTransport(_handler)
    delays, sleeper = _noop_sleep_recorder()
    capsys.readouterr()
    rc = ds.main(
        [
            "--route",
            "openrouter",
            "--or-provider",
            "deepseek",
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
        assert call["url"] == "https://openrouter.ai/api/v1/chat/completions"
        assert call["headers"]["Authorization"] == f"Bearer {TEST_OR_API_KEY}"
        assert call["headers"]["Content-Type"] == "application/json"
        assert call["headers"]["Accept"] == "application/json"
        assert call["headers"]["X-OpenRouter-Metadata"] == "enabled"

        body = call["body"]
        assert set(body.keys()) == {
            "model",
            "messages",
            "temperature",
            "max_tokens",
            "reasoning",
            "provider",
            "stream",
        }
        assert body["model"] == "deepseek/deepseek-v4.1-flash-1017"
        assert body["temperature"] == 0.0
        assert body["max_tokens"] == prompt_rows[idx]["max_new_tokens"]
        assert body["reasoning"] == {"effort": "none"}
        assert body["provider"] == {
            "order": ["deepseek"],
            "allow_fallbacks": False,
            "require_parameters": True,
        }
        assert body["stream"] is False
        assert body["messages"] == prompt_rows[idx]["messages"]
        for absent in ("top_p", "seed", "n", "thinking"):
            assert absent not in body

    records = _read_jsonl(out_path)
    assert len(records) == 32
    for rec in records:
        assert rec["model"] == "deepseek/deepseek-v4.1-flash-1017"
        assert rec["provider"] == "openrouter-deepseek"
        assert rec["served_provider"] == "DeepSeek"
        assert rec["reasoning_tokens"] == 0
        assert rec["cost"] == pytest.approx(0.001)
        assert rec["seed"] is None
        assert rec["top_p"] is None

    assert "yazilan=32/32" in captured.out
    assert "reasoning_tokens=0" in captured.out
    assert "cost=0.032000" in captured.out

    # OfflineReplayGenerator ile strict_match=True altinda 32/32 eslesme.
    reqs = load_prompt_jsonl(PROMPTS_SRC, n=1, temperature=0.0, seed=0)
    cands = OfflineReplayGenerator(out_path, strict_match=True).generate(reqs)
    assert len(cands) == 32
    assert [c.vuln_id for c in cands] == [r["vuln_id"] for r in prompt_rows]
    assert all(
        c.model == "deepseek/deepseek-v4.1-flash-1017" and c.provider == "openrouter-deepseek"
        for c in cands
    )
    assert all(c.temperature == 0.0 and c.seed == 0 for c in cands)
    assert all(c.extra["served_provider"] == "DeepSeek" for c in cands)


@pytest.mark.parametrize(
    ("bad_kwargs", "expected_substr"),
    [
        ({"reasoning": "step by step", "include_reasoning_field": True}, "message.reasoning"),
        ({"reasoning_content": "step by step", "include_reasoning_key": True}, "reasoning_content"),
        (
            {"reasoning_details": [{"type": "reasoning.text", "text": "x"}], "include_reasoning_details": True},
            "reasoning_details",
        ),
        ({"reasoning_tokens": 5}, "reasoning_tokens"),
    ],
)
def test_openrouter_thinking_checks_abort_and_empty_passes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    bad_kwargs: dict[str, Any],
    expected_substr: str,
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    out_path = tmp_path / "outputs_or_think.jsonl"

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
                api_model="deepseek/deepseek-v4.1-flash-1017",
                top_provider="DeepSeek",
                reasoning="",
                include_reasoning_field=True,
                reasoning_content=None,
                include_reasoning_key=True,
                reasoning_details=[],
                include_reasoning_details=True,
                reasoning_tokens=0,
            )
        if idx == 1:
            return 200, _ok_completion(
                api_model="deepseek/deepseek-v4.1-flash-1017",
                top_provider="DeepSeek",
                include_reasoning_field=False,
                include_reasoning_key=False,
                include_reasoning_details=False,
                reasoning_tokens=None,
            )
        return 200, _ok_completion(
            api_model="deepseek/deepseek-v4.1-flash-1017",
            top_provider="DeepSeek",
            **bad_kwargs,
        )

    transport = _RecordingTransport(_handler)
    capsys.readouterr()
    rc = ds.main(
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
        sleep_fn=lambda _: None,
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert expected_substr in err
    assert len(transport.calls) == 3
    assert len(_read_jsonl(out_path)) == 2


def test_openrouter_served_provider_metadata_mismatch_and_missing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)

    # 1) Ust duzey provider yok, openrouter_metadata selected icinde DeepSeek var -> gecer;
    #    sonra 2. satirda hic yok -> served_provider null + uyari + devam;
    #    3. satirda Together -> durur ve 3. satir yazilmaz.
    out_path = tmp_path / "outputs_provider_check.jsonl"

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
                api_model="deepseek/deepseek-v4.1-flash-1017",
                openrouter_metadata={
                    "endpoints": [
                        {"provider": "Together", "selected": False},
                        {"provider": "DeepSeek", "selected": True},
                    ]
                },
            )
        if idx == 1:
            return 200, _ok_completion(
                api_model="deepseek/deepseek-v4.1-flash-1017",
                top_provider=None,
                openrouter_metadata={"endpoints": [{"provider": "DeepSeek", "selected": False}]},
            )
        return 200, _ok_completion(
            api_model="deepseek/deepseek-v4.1-flash-1017",
            top_provider="Together",
        )

    transport = _RecordingTransport(_handler)
    capsys.readouterr()
    rc = ds.main(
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
        sleep_fn=lambda _: None,
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "uyumsuz" in err
    assert "Together" in err
    assert "served_provider yanitta bulunamadi" in err
    assert len(transport.calls) == 3

    records = _read_jsonl(out_path)
    assert len(records) == 2
    assert records[0]["served_provider"] == "DeepSeek"
    assert records[1]["served_provider"] is None

    # 2) --or-provider farkli verilirse istekte order ve eslesme buna gore calisir.
    out_custom = tmp_path / "outputs_custom_provider.jsonl"
    transport_custom = _RecordingTransport(
        lambda idx, *_: (
            200,
            _ok_completion(
                api_model="deepseek/deepseek-v4.1-flash-1017",
                openrouter_metadata={"selected_endpoint": {"provider": "DeepSeek-Direct"}},
                request_id=f"c-{idx}",
            ),
        )
    )
    rc_custom = ds.main(
        [
            "--or-provider",
            "deepseek-direct",
            "--mode",
            "run",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_custom),
            "--no-dotenv",
        ],
        post_json=transport_custom,
        sleep_fn=lambda _: None,
    )
    assert rc_custom == 0
    assert transport_custom.calls[0]["body"]["provider"]["order"] == ["deepseek-direct"]
    assert _read_jsonl(out_custom)[0]["served_provider"] == "DeepSeek-Direct"


def test_openrouter_resume_rejects_deepseek_route_records(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", TEST_API_KEY)
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    out_path = tmp_path / "outputs_cross_route.jsonl"

    assert (
        ds.main(
            [
                "--route",
                "deepseek",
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
    out_path.write_text("\n".join(lines[:16]) + "\n", encoding="utf-8", newline="\n")

    transport = _RecordingTransport()
    capsys.readouterr()
    rc = ds.main(
        [
            "--route",
            "openrouter",
            "--mode",
            "run",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "uyumsuzlugu" in err
    assert transport.calls == []


def test_openrouter_missing_key_and_secret_redaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    monkeypatch.setenv("DEEPSEEK_API_KEY", TEST_API_KEY)
    transport = _RecordingTransport()
    capsys.readouterr()
    rc_missing = ds.main(
        [
            "--mode",
            "probe",
            "--prompts",
            str(PROMPTS_SRC),
            "--probe-out",
            str(tmp_path / "probe_missing.json"),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    err_missing = capsys.readouterr().err
    assert rc_missing == 1
    assert "OPENROUTER_API_KEY" in err_missing
    assert transport.calls == []

    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    out_path = tmp_path / "outputs_or_redact.jsonl"
    probe_path = tmp_path / "probe_or_redact.json"

    capsys.readouterr()
    rc_400 = ds.main(
        [
            "--mode",
            "run",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=lambda *_: (
            400,
            {"error": f"Bad Authorization: Bearer {TEST_OR_API_KEY} key={TEST_OR_API_KEY}"},
        ),
        sleep_fn=lambda _: None,
    )
    cap_400 = capsys.readouterr()
    assert rc_400 == 1
    assert TEST_OR_API_KEY not in cap_400.out
    assert TEST_OR_API_KEY not in cap_400.err
    assert "[REDACTED]" in cap_400.err

    capsys.readouterr()
    rc_probe = ds.main(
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
                    api_model="deepseek/deepseek-v4.1-flash-1017",
                    top_provider="DeepSeek",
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


# ---- 14. Kosu kilavuzu dogrulamasi ------------------------------------------


def test_runbook_model3_zero_percent_and_commands() -> None:
    text = RUNBOOK_PATH.read_text(encoding="utf-8")
    assert text.strip()
    assert "%" not in text, "docs/AEGIS_model3_kosu.md icinde '%' karakteri yasak"
    for required in (
        "OPENROUTER_API_KEY",
        "openrouter.ai/deepseek/deepseek-v4.1-flash-1017",
        "--or-provider",
        "served_provider",
        "reasoning_tokens",
        "yüzde 5,5",
        "--route deepseek",
        "DEEPSEEK_API_KEY",
        "scripts/generate_api_deepseek.py --mode probe",
        "scripts/generate_api_deepseek.py --mode run",
        "probe_w12-ds.json",
        "outputs_w12-ds-taint-v2-t0.jsonl",
        "w12-ds-taint-v2-t0",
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
        "before_w12_ds_ingest",
    ):
        assert required in text, f"Kilavuzda eksik bolum/komut: {required}"


# ---- 15. Kesif kolu (high) testleri ------------------------------------------


def test_reasoning_effort_default_none_and_high_request_body() -> None:
    ap = ds.build_arg_parser()
    assert ap.parse_args([]).reasoning_effort == "none"
    assert ap.parse_args(["--reasoning-effort", "high"]).reasoning_effort == "high"

    none_default = ds.build_request_body(ds.PROBE_MESSAGES, 1536)
    none_explicit = ds.build_request_body(
        ds.PROBE_MESSAGES, 1536, route="openrouter", reasoning_effort="none"
    )
    assert none_default == none_explicit == {
        "model": "deepseek/deepseek-v4.1-flash-1017",
        "messages": ds.PROBE_MESSAGES,
        "temperature": 0.0,
        "max_tokens": 1536,
        "reasoning": {"effort": "none"},
        "provider": {
            "order": ["deepseek"],
            "allow_fallbacks": False,
            "require_parameters": True,
        },
        "stream": False,
    }

    high_body = ds.build_request_body(
        ds.PROBE_MESSAGES, 1536, route="openrouter", reasoning_effort="high"
    )
    assert set(high_body.keys()) == {
        "model",
        "messages",
        "max_tokens",
        "reasoning",
        "provider",
        "stream",
    }
    assert high_body["model"] == ds.MODEL_OR
    assert high_body["messages"] == ds.PROBE_MESSAGES
    assert high_body["max_tokens"] == 16000
    assert high_body["reasoning"] == {"effort": "high"}
    assert high_body["provider"] == {
        "order": ["deepseek"],
        "allow_fallbacks": False,
        "require_parameters": True,
    }
    assert high_body["stream"] is False
    for absent in ("temperature", "top_p", "seed", "n", "thinking"):
        assert absent not in high_body


def test_high_probe_body_default_path_and_exit_codes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    monkeypatch.setattr(ds, "ROOT", tmp_path)

    transport_ok = _RecordingTransport(
        lambda *_: (
            200,
            _ok_completion(
                content="OK",
                api_model="deepseek/deepseek-v4.1-flash-1017",
                system_fingerprint="fp_or_high_1",
                finish_reason="stop",
                reasoning="thinking text",
                include_reasoning_field=True,
                reasoning_content="thinking content",
                include_reasoning_key=True,
                reasoning_details=[{"type": "reasoning.text", "text": "step"}],
                include_reasoning_details=True,
                reasoning_tokens=32,
                cost=0.00045,
                top_provider="DeepSeek",
                prompt_tokens=20,
                completion_tokens=36,
            ),
        )
    )
    capsys.readouterr()
    rc_ok = ds.main(
        [
            "--mode",
            "probe",
            "--reasoning-effort",
            "high",
            "--prompts",
            str(PROMPTS_SRC),
            "--no-dotenv",
        ],
        post_json=transport_ok,
        sleep_fn=lambda _: None,
    )
    cap_ok = capsys.readouterr()
    assert rc_ok == 0
    assert len(transport_ok.calls) == 1

    sent_body = transport_ok.calls[0]["body"]
    assert set(sent_body.keys()) == {
        "model",
        "messages",
        "max_tokens",
        "reasoning",
        "provider",
        "stream",
    }
    assert sent_body["max_tokens"] == 16000
    assert sent_body["reasoning"] == {"effort": "high"}
    for absent in ("temperature", "top_p", "seed", "n", "thinking"):
        assert absent not in sent_body

    default_probe = tmp_path / "data" / "results" / "model3_high" / "probe_w12-ds-high.json"
    assert default_probe.is_file()
    doc = json.loads(default_probe.read_text(encoding="utf-8"))
    assert doc["tag"] == "w12-ds-taint-v2-high"
    assert doc["reasoning_effort"] == "high"
    assert doc["max_tokens"] == 16000
    assert doc["reasoning_tokens"] == 32
    assert doc["served_provider"] == "DeepSeek"
    assert doc["finish_reason"] == "stop"
    assert "PROBE yazildi ->" in cap_ok.out

    # reasoning_tokens 0 veya None iken cikis kodu 3 ve uyari.
    for rt_val in (0, None):
        probe_zero = tmp_path / f"probe_rt_{rt_val}.json"
        capsys.readouterr()
        rc_zero = ds.main(
            [
                "--mode",
                "probe",
                "--reasoning-effort",
                "high",
                "--prompts",
                str(PROMPTS_SRC),
                "--probe-out",
                str(probe_zero),
                "--no-dotenv",
            ],
            post_json=_RecordingTransport(
                lambda *_, val=rt_val: (
                    200,
                    _ok_completion(
                        content="OK",
                        api_model="deepseek/deepseek-v4.1-flash-1017",
                        top_provider="DeepSeek",
                        reasoning_tokens=val,
                    ),
                )
            ),
            sleep_fn=lambda _: None,
        )
        err_zero = capsys.readouterr().err
        assert rc_zero == 3
        assert "UYARI" in err_zero
        assert "reasoning_tokens" in err_zero
        assert json.loads(probe_zero.read_text(encoding="utf-8"))["reasoning_tokens"] == rt_val

    # served_provider uyusmazsa cikis kodu 1.
    rc_bad_prov = ds.main(
        [
            "--mode",
            "probe",
            "--reasoning-effort",
            "high",
            "--prompts",
            str(PROMPTS_SRC),
            "--probe-out",
            str(tmp_path / "probe_bad_prov.json"),
            "--no-dotenv",
        ],
        post_json=_RecordingTransport(
            lambda *_: (
                200,
                _ok_completion(
                    content="OK",
                    api_model="deepseek/deepseek-v4.1-flash-1017",
                    top_provider="Together",
                    reasoning_tokens=20,
                ),
            )
        ),
        sleep_fn=lambda _: None,
    )
    assert rc_bad_prov == 1


def test_high_run_32_separate_path_tag_no_thinking_text_and_offline_replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    monkeypatch.setattr(ds, "ROOT", tmp_path)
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
        return 200, _ok_completion(
            content=f"patch-only-{idx}",
            api_model="deepseek/deepseek-v4.1-flash-1017",
            system_fingerprint="fp_high_001",
            finish_reason="stop",
            reasoning=f"hidden-r-{idx}",
            include_reasoning_field=True,
            reasoning_content=f"hidden-rc-{idx}",
            include_reasoning_key=True,
            reasoning_details=[{"type": "reasoning.text", "text": f"hidden-rd-{idx}"}],
            include_reasoning_details=True,
            reasoning_tokens=120 + idx,
            cost=0.002,
            top_provider="DeepSeek",
            prompt_tokens=100,
            completion_tokens=140,
            request_id=f"high-req-{idx}",
        )

    transport = _RecordingTransport(_handler)
    delays, sleeper = _noop_sleep_recorder()
    capsys.readouterr()
    rc = ds.main(
        [
            "--mode",
            "run",
            "--reasoning-effort",
            "high",
            "--prompts",
            str(PROMPTS_SRC),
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
        body = call["body"]
        assert set(body.keys()) == {
            "model",
            "messages",
            "max_tokens",
            "reasoning",
            "provider",
            "stream",
        }
        assert body["model"] == "deepseek/deepseek-v4.1-flash-1017"
        assert body["max_tokens"] == 16000
        assert body["reasoning"] == {"effort": "high"}
        assert body["provider"] == {
            "order": ["deepseek"],
            "allow_fallbacks": False,
            "require_parameters": True,
        }
        assert body["stream"] is False
        assert body["messages"] == prompt_rows[idx]["messages"]
        for absent in ("temperature", "top_p", "seed", "n", "thinking"):
            assert absent not in body

    expected_out = tmp_path / "data" / "outputs" / "outputs_w12-ds-taint-v2-high.jsonl"
    assert expected_out.is_file()
    assert not (tmp_path / "data" / "outputs" / "outputs_w12-ds-taint-v2-t0.jsonl").exists()

    raw_text = expected_out.read_text(encoding="utf-8")
    for hidden_tok in ("hidden-r-", "hidden-rc-", "hidden-rd-"):
        assert hidden_tok not in raw_text

    records = _read_jsonl(expected_out)
    assert len(records) == 32
    for idx, rec in enumerate(records):
        assert rec["vuln_id"] == prompt_rows[idx]["vuln_id"]
        assert rec["temperature"] is None
        assert rec["top_p"] is None
        assert rec["seed"] is None
        assert rec["max_tokens"] == 16000
        assert rec["max_new_tokens"] == prompt_rows[idx]["max_new_tokens"]
        assert rec["reasoning_effort"] == "high"
        assert rec["reasoning_tokens"] == 120 + idx
        assert rec["served_provider"] == "DeepSeek"
        assert rec["cost"] == pytest.approx(0.002)
        assert rec["response"] == f"patch-only-{idx}"
        for forbidden_rec_key in ("reasoning", "reasoning_content", "reasoning_details"):
            assert forbidden_rec_key not in rec

    assert "BASLA (w12-ds-taint-v2-high," in captured.out
    assert "OZET (w12-ds-taint-v2-high): yazilan=32/32" in captured.out
    assert "reasoning_tokens_sifir=0/32" in captured.out

    reqs = load_prompt_jsonl(PROMPTS_SRC, n=1, temperature=0.0, seed=0)
    cands = OfflineReplayGenerator(expected_out, strict_match=True).generate(reqs)
    assert len(cands) == 32
    assert [c.vuln_id for c in cands] == [r["vuln_id"] for r in prompt_rows]
    assert all(c.temperature == 0.0 and c.seed == 0 for c in cands)
    assert all(
        c.extra["reasoning_effort"] == "high"
        and c.extra["max_tokens"] == 16000
        and c.extra["served_provider"] == "DeepSeek"
        for c in cands
    )


def test_high_run_zero_or_missing_reasoning_tokens_warns_and_continues(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    out_path = tmp_path / "outputs_high_zero_rt.jsonl"

    def _handler(
        idx: int,
        url: str,
        headers: dict[str, str],
        body: dict[str, Any],
        timeout: float,
    ) -> tuple[int, dict[str, Any]]:
        del url, headers, body, timeout
        rt: int | None = 50
        if idx == 0:
            rt = 0
        elif idx == 1:
            rt = None
        return 200, _ok_completion(
            content=f"patch-{idx}",
            api_model="deepseek/deepseek-v4.1-flash-1017",
            top_provider="DeepSeek",
            reasoning_tokens=rt,
            request_id=f"rt-{idx}",
        )

    transport = _RecordingTransport(_handler)
    capsys.readouterr()
    rc = ds.main(
        [
            "--mode",
            "run",
            "--reasoning-effort",
            "high",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_path),
            "--no-dotenv",
        ],
        post_json=transport,
        sleep_fn=lambda _: None,
    )
    cap = capsys.readouterr()
    assert rc == 0
    assert len(transport.calls) == 32
    assert "UYARI" in cap.err
    assert "reasoning_tokens_sifir=2/32" in cap.out
    assert "reasoning_tokens=1500" in cap.out

    records = _read_jsonl(out_path)
    assert len(records) == 32
    assert records[0]["reasoning_tokens"] == 0
    assert records[1]["reasoning_tokens"] is None


def test_deepseek_route_rejects_reasoning_effort_high(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", TEST_API_KEY)
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)

    with pytest.raises(ds.DeepSeekError):
        ds.build_request_body(
            ds.PROBE_MESSAGES, 16000, route="deepseek", reasoning_effort="high"
        )

    for mode in ("probe", "run"):
        transport = _RecordingTransport()
        capsys.readouterr()
        rc = ds.main(
            [
                "--route",
                "deepseek",
                "--reasoning-effort",
                "high",
                "--mode",
                mode,
                "--prompts",
                str(PROMPTS_SRC),
                "--out",
                str(tmp_path / "out.jsonl"),
                "--probe-out",
                str(tmp_path / "probe.json"),
                "--no-dotenv",
            ],
            post_json=transport,
            sleep_fn=lambda _: None,
        )
        err = capsys.readouterr().err
        assert rc == 1
        assert "openrouter" in err
        assert transport.calls == []


def test_resume_rejects_mixing_none_and_high_and_allows_high_resume(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)

    # 1) none kayitlari high kipinde reddedilmeli.
    out_none = tmp_path / "outputs_none.jsonl"
    assert (
        ds.main(
            [
                "--mode",
                "run",
                "--reasoning-effort",
                "none",
                "--prompts",
                str(PROMPTS_SRC),
                "--out",
                str(out_none),
                "--no-dotenv",
            ],
            post_json=_RecordingTransport(
                lambda idx, *_: (
                    200,
                    _ok_completion(
                        api_model="deepseek/deepseek-v4.1-flash-1017",
                        top_provider="DeepSeek",
                        reasoning_tokens=0,
                        request_id=f"n-{idx}",
                    ),
                )
            ),
            sleep_fn=lambda _: None,
        )
        == 0
    )
    none_lines = out_none.read_text(encoding="utf-8").splitlines()
    out_none.write_text("\n".join(none_lines[:16]) + "\n", encoding="utf-8", newline="\n")

    transport_block = _RecordingTransport()
    capsys.readouterr()
    rc_mix_1 = ds.main(
        [
            "--mode",
            "run",
            "--reasoning-effort",
            "high",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_none),
            "--no-dotenv",
        ],
        post_json=transport_block,
        sleep_fn=lambda _: None,
    )
    assert rc_mix_1 == 1
    assert "uyumsuzlugu" in capsys.readouterr().err
    assert transport_block.calls == []

    # 2) high kayitlari none kipinde reddedilmeli ve high kipinde devam edebilmeli.
    out_high = tmp_path / "outputs_high.jsonl"
    high_transport = _RecordingTransport(
        lambda idx, *_: (
            200,
            _ok_completion(
                api_model="deepseek/deepseek-v4.1-flash-1017",
                top_provider="DeepSeek",
                reasoning="chain",
                include_reasoning_field=True,
                reasoning_tokens=40,
                request_id=f"h-{idx}",
            ),
        )
    )
    assert (
        ds.main(
            [
                "--mode",
                "run",
                "--reasoning-effort",
                "high",
                "--prompts",
                str(PROMPTS_SRC),
                "--out",
                str(out_high),
                "--no-dotenv",
            ],
            post_json=high_transport,
            sleep_fn=lambda _: None,
        )
        == 0
    )
    high_lines = out_high.read_text(encoding="utf-8").splitlines()
    out_high.write_text("\n".join(high_lines[:16]) + "\n", encoding="utf-8", newline="\n")

    capsys.readouterr()
    rc_mix_2 = ds.main(
        [
            "--mode",
            "run",
            "--reasoning-effort",
            "none",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_high),
            "--no-dotenv",
        ],
        post_json=transport_block,
        sleep_fn=lambda _: None,
    )
    assert rc_mix_2 == 1
    assert "uyumsuzlugu" in capsys.readouterr().err
    assert transport_block.calls == []

    # Parametre mutasyonlari (max_tokens, reasoning_effort, model, provider) reddedilmeli.
    for mut in (
        {"max_tokens": 1536},
        {"reasoning_effort": "none"},
        {"model": "deepseek-chat"},
        {"provider": "other-provider"},
    ):
        bad_path = tmp_path / "outputs_high_mut.jsonl"
        mut_lines = list(high_lines[:16])
        rec0 = json.loads(mut_lines[0])
        rec0.update(mut)
        mut_lines[0] = json.dumps(rec0, ensure_ascii=False)
        bad_path.write_text("\n".join(mut_lines) + "\n", encoding="utf-8", newline="\n")
        capsys.readouterr()
        rc_mut = ds.main(
            [
                "--mode",
                "run",
                "--reasoning-effort",
                "high",
                "--prompts",
                str(PROMPTS_SRC),
                "--out",
                str(bad_path),
                "--no-dotenv",
            ],
            post_json=transport_block,
            sleep_fn=lambda _: None,
        )
        assert rc_mut == 1
        assert "uyumsuzlugu" in capsys.readouterr().err
        assert transport_block.calls == []

    # Gecerli high devami yalniz kalan 16 ornegi gondermeli.
    resume_transport = _RecordingTransport(
        lambda idx, *_: (
            200,
            _ok_completion(
                api_model="deepseek/deepseek-v4.1-flash-1017",
                top_provider="DeepSeek",
                reasoning="chain",
                include_reasoning_field=True,
                reasoning_tokens=45,
                request_id=f"hr-{idx}",
            ),
        )
    )
    rc_resume = ds.main(
        [
            "--mode",
            "run",
            "--reasoning-effort",
            "high",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_high),
            "--no-dotenv",
        ],
        post_json=resume_transport,
        sleep_fn=lambda _: None,
    )
    assert rc_resume == 0
    assert len(resume_transport.calls) == 16
    final_high = _read_jsonl(out_high)
    assert len(final_high) == 32
    assert len({(r["vuln_id"], r["sample_idx"]) for r in final_high}) == 32


def test_runbook_model3_high_section() -> None:
    text = RUNBOOK_PATH.read_text(encoding="utf-8")
    assert "%" not in text, "docs/AEGIS_model3_kosu.md icinde '%' karakteri yasak"
    for required in (
        "Keşif Kolu (`high`)",
        "data/results/model3_high/CRITERIA.md",
        "--reasoning-effort high",
        "probe_w12-ds-high.json",
        "outputs_w12-ds-taint-v2-high.jsonl",
        "w12-ds-taint-v2-high",
        "yazilan=32/32",
        "before_w12_ds_high_generate",
        "before_w12_ds_high_ingest",
    ):
        assert required in text, f"Kilavuz high bolumunde eksik oge: {required}"


# ---- 16. Faz 2 taban kolu (high, butce 64000) testleri -----------------------


def test_high_budget_64k_request_body_and_defaults_unchanged() -> None:
    ap = ds.build_arg_parser()
    defaults = ap.parse_args([])
    assert defaults.mode == "probe"
    assert defaults.route == "openrouter"
    assert defaults.or_provider == "deepseek"
    assert defaults.reasoning_effort == "none"
    assert defaults.high_budget == 16000

    high_default = ap.parse_args(["--reasoning-effort", "high"])
    assert high_default.high_budget == 16000

    high_64k = ap.parse_args(["--reasoning-effort", "high", "--high-budget", "64000"])
    assert high_64k.high_budget == 64000

    # Varsayilan (none) ve high+16000 govdeleri birebir korunmali.
    assert ds.build_request_body(ds.PROBE_MESSAGES, 1536) == {
        "model": "deepseek/deepseek-v4.1-flash-1017",
        "messages": ds.PROBE_MESSAGES,
        "temperature": 0.0,
        "max_tokens": 1536,
        "reasoning": {"effort": "none"},
        "provider": {
            "order": ["deepseek"],
            "allow_fallbacks": False,
            "require_parameters": True,
        },
        "stream": False,
    }
    assert ds.build_request_body(
        ds.PROBE_MESSAGES, 1536, route="openrouter", reasoning_effort="high"
    ) == {
        "model": "deepseek/deepseek-v4.1-flash-1017",
        "messages": ds.PROBE_MESSAGES,
        "max_tokens": 16000,
        "reasoning": {"effort": "high"},
        "provider": {
            "order": ["deepseek"],
            "allow_fallbacks": False,
            "require_parameters": True,
        },
        "stream": False,
    }

    body_64k = ds.build_request_body(
        ds.PROBE_MESSAGES,
        1536,
        route="openrouter",
        reasoning_effort="high",
        high_budget=64000,
    )
    assert set(body_64k.keys()) == {
        "model",
        "messages",
        "max_tokens",
        "reasoning",
        "provider",
        "stream",
    }
    assert body_64k["model"] == ds.MODEL_OR
    assert body_64k["messages"] == ds.PROBE_MESSAGES
    assert body_64k["max_tokens"] == 64000
    assert body_64k["reasoning"] == {"effort": "high"}
    assert body_64k["provider"] == {
        "order": ["deepseek"],
        "allow_fallbacks": False,
        "require_parameters": True,
    }
    assert body_64k["stream"] is False
    for absent in ("temperature", "top_p", "seed", "n", "thinking"):
        assert absent not in body_64k


def test_high_budget_64k_probe_paths_timeout_and_zero_reasoning_tokens(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    monkeypatch.setenv("DEEPSEEK_API_KEY", TEST_API_KEY)
    monkeypatch.setattr(ds, "ROOT", tmp_path)

    # 1) high + 64000 probe: timeout=1800, varsayilan yol/etiket, reasoning_tokens>0 -> rc=0
    transport_ok = _RecordingTransport(
        lambda *_: (
            200,
            _ok_completion(
                content="OK",
                api_model="deepseek/deepseek-v4.1-flash-1017",
                system_fingerprint="fp_or_f2_1",
                finish_reason="stop",
                reasoning="chain",
                include_reasoning_field=True,
                reasoning_tokens=48,
                cost=0.0005,
                top_provider="DeepSeek",
            ),
        )
    )
    capsys.readouterr()
    rc_ok = ds.main(
        [
            "--mode",
            "probe",
            "--reasoning-effort",
            "high",
            "--high-budget",
            "64000",
            "--prompts",
            str(PROMPTS_SRC),
            "--no-dotenv",
        ],
        post_json=transport_ok,
        sleep_fn=lambda _: None,
    )
    cap_ok = capsys.readouterr()
    assert rc_ok == 0
    assert len(transport_ok.calls) == 1
    assert transport_ok.calls[0]["timeout"] == 1800.0
    assert transport_ok.calls[0]["body"]["max_tokens"] == 64000
    assert transport_ok.calls[0]["body"]["reasoning"] == {"effort": "high"}
    for absent in ("temperature", "top_p", "seed", "n", "thinking"):
        assert absent not in transport_ok.calls[0]["body"]

    default_probe = tmp_path / "data" / "results" / "faz2" / "probe_f2-ds-high-b64k.json"
    assert default_probe.is_file()
    doc = json.loads(default_probe.read_text(encoding="utf-8"))
    assert doc["tag"] == "f2-ds-high-b64k"
    assert doc["reasoning_effort"] == "high"
    assert doc["max_tokens"] == 64000
    assert doc["reasoning_tokens"] == 48
    assert doc["served_provider"] == "DeepSeek"
    assert "PROBE yazildi ->" in cap_ok.out

    # 2) high + 64000 probe'da reasoning_tokens 0 veya None -> uyari ve cikis 0
    for rt_val in (0, None):
        probe_zero = tmp_path / f"probe_64k_rt_{rt_val}.json"
        t_zero = _RecordingTransport(
            lambda *_, val=rt_val: (
                200,
                _ok_completion(
                    content="OK",
                    api_model="deepseek/deepseek-v4.1-flash-1017",
                    top_provider="DeepSeek",
                    reasoning_tokens=val,
                ),
            )
        )
        capsys.readouterr()
        rc_zero = ds.main(
            [
                "--mode",
                "probe",
                "--reasoning-effort",
                "high",
                "--high-budget",
                "64000",
                "--prompts",
                str(PROMPTS_SRC),
                "--probe-out",
                str(probe_zero),
                "--no-dotenv",
            ],
            post_json=t_zero,
            sleep_fn=lambda _: None,
        )
        err_zero = capsys.readouterr().err
        assert rc_zero == 0
        assert t_zero.calls[0]["timeout"] == 1800.0
        assert "UYARI" in err_zero
        assert "reasoning_tokens" in err_zero
        assert json.loads(probe_zero.read_text(encoding="utf-8"))["reasoning_tokens"] == rt_val

    # 3) Diger yollar (none/openrouter, none/deepseek, high+16000/openrouter) timeout=300
    other_cases = [
        (["--mode", "probe", "--prompts", str(PROMPTS_SRC), "--probe-out", str(tmp_path / "p_or_none.json"), "--no-dotenv"], 0, "openrouter"),
        (["--route", "deepseek", "--mode", "probe", "--prompts", str(PROMPTS_SRC), "--probe-out", str(tmp_path / "p_ds_none.json"), "--no-dotenv"], 0, "deepseek"),
        (["--mode", "probe", "--reasoning-effort", "high", "--prompts", str(PROMPTS_SRC), "--probe-out", str(tmp_path / "p_or_16k.json"), "--no-dotenv"], 0, "openrouter"),
    ]
    for argv, exp_rc, route_name in other_cases:
        rt_expected = 20 if "--reasoning-effort" in argv else None
        t_other = _RecordingTransport(
            lambda *_, rname=route_name, rt_val=rt_expected: (
                200,
                _ok_completion(
                    content="OK",
                    api_model=(
                        "deepseek/deepseek-v4.1-flash-1017"
                        if rname == "openrouter"
                        else "DeepSeek-V4.1-Flash-1017"
                    ),
                    top_provider="DeepSeek" if rname == "openrouter" else None,
                    reasoning_tokens=rt_val,
                ),
            )
        )
        assert ds.main(argv, post_json=t_other, sleep_fn=lambda _: None) == exp_rc
        assert len(t_other.calls) == 1
        assert t_other.calls[0]["timeout"] == 300.0


def test_high_budget_64k_run_32_paths_timeout_and_offline_replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)
    monkeypatch.setattr(ds, "ROOT", tmp_path)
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
        return 200, _ok_completion(
            content=f"patch-64k-{idx}",
            api_model="deepseek/deepseek-v4.1-flash-1017",
            system_fingerprint="fp_f2_001",
            finish_reason="stop",
            reasoning=f"hidden-r-{idx}",
            include_reasoning_field=True,
            reasoning_content=f"hidden-rc-{idx}",
            include_reasoning_key=True,
            reasoning_details=[{"type": "reasoning.text", "text": f"hidden-rd-{idx}"}],
            include_reasoning_details=True,
            reasoning_tokens=200 + idx,
            cost=0.01,
            top_provider="DeepSeek",
            prompt_tokens=100,
            completion_tokens=220,
            request_id=f"f2-req-{idx}",
        )

    transport = _RecordingTransport(_handler)
    delays, sleeper = _noop_sleep_recorder()
    capsys.readouterr()
    rc = ds.main(
        [
            "--mode",
            "run",
            "--reasoning-effort",
            "high",
            "--high-budget",
            "64000",
            "--prompts",
            str(PROMPTS_SRC),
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
        assert call["timeout"] == 1800.0
        body = call["body"]
        assert set(body.keys()) == {
            "model",
            "messages",
            "max_tokens",
            "reasoning",
            "provider",
            "stream",
        }
        assert body["model"] == "deepseek/deepseek-v4.1-flash-1017"
        assert body["max_tokens"] == 64000
        assert body["reasoning"] == {"effort": "high"}
        assert body["messages"] == prompt_rows[idx]["messages"]
        for absent in ("temperature", "top_p", "seed", "n", "thinking"):
            assert absent not in body

    expected_out = tmp_path / "data" / "outputs" / "outputs_f2-ds-high-b64k.jsonl"
    assert expected_out.is_file()
    assert not (tmp_path / "data" / "outputs" / "outputs_w12-ds-taint-v2-high.jsonl").exists()
    assert not (tmp_path / "data" / "outputs" / "outputs_w12-ds-taint-v2-t0.jsonl").exists()

    raw_text = expected_out.read_text(encoding="utf-8")
    for hidden_tok in ("hidden-r-", "hidden-rc-", "hidden-rd-"):
        assert hidden_tok not in raw_text

    records = _read_jsonl(expected_out)
    assert len(records) == 32
    for idx, rec in enumerate(records):
        assert rec["vuln_id"] == prompt_rows[idx]["vuln_id"]
        assert rec["temperature"] is None
        assert rec["top_p"] is None
        assert rec["seed"] is None
        assert rec["max_tokens"] == 64000
        assert rec["max_new_tokens"] == prompt_rows[idx]["max_new_tokens"]
        assert rec["reasoning_effort"] == "high"
        assert rec["reasoning_tokens"] == 200 + idx
        assert rec["served_provider"] == "DeepSeek"
        assert rec["response"] == f"patch-64k-{idx}"
        for forbidden_rec_key in ("reasoning", "reasoning_content", "reasoning_details"):
            assert forbidden_rec_key not in rec

    assert "BASLA (f2-ds-high-b64k," in captured.out
    assert "OZET (f2-ds-high-b64k): yazilan=32/32" in captured.out

    reqs = load_prompt_jsonl(PROMPTS_SRC, n=1, temperature=0.0, seed=0)
    cands = OfflineReplayGenerator(expected_out, strict_match=True).generate(reqs)
    assert len(cands) == 32
    assert [c.vuln_id for c in cands] == [r["vuln_id"] for r in prompt_rows]
    assert all(c.temperature == 0.0 and c.seed == 0 for c in cands)
    assert all(
        c.extra["reasoning_effort"] == "high"
        and c.extra["max_tokens"] == 64000
        and c.extra["served_provider"] == "DeepSeek"
        for c in cands
    )


def test_none_reasoning_effort_rejects_high_budget_64k(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("DEEPSEEK_API_KEY", TEST_API_KEY)
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)

    for route_name in ("openrouter", "deepseek"):
        with pytest.raises(ds.DeepSeekError):
            ds.build_request_body(
                ds.PROBE_MESSAGES,
                1536,
                route=route_name,
                reasoning_effort="none",
                high_budget=64000,
            )

    for route_name in ("openrouter", "deepseek"):
        for mode in ("probe", "run"):
            transport = _RecordingTransport()
            capsys.readouterr()
            rc = ds.main(
                [
                    "--route",
                    route_name,
                    "--reasoning-effort",
                    "none",
                    "--high-budget",
                    "64000",
                    "--mode",
                    mode,
                    "--prompts",
                    str(PROMPTS_SRC),
                    "--out",
                    str(tmp_path / "out.jsonl"),
                    "--probe-out",
                    str(tmp_path / "probe.json"),
                    "--no-dotenv",
                ],
                post_json=transport,
                sleep_fn=lambda _: None,
            )
            err = capsys.readouterr().err
            assert rc == 1
            assert "high" in err
            assert transport.calls == []


def test_resume_rejects_mixing_16k_and_64k_and_allows_64k_resume(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("OPENROUTER_API_KEY", TEST_OR_API_KEY)

    def _make_transport(prefix: str) -> _RecordingTransport:
        return _RecordingTransport(
            lambda idx, *_: (
                200,
                _ok_completion(
                    api_model="deepseek/deepseek-v4.1-flash-1017",
                    top_provider="DeepSeek",
                    reasoning="chain",
                    include_reasoning_field=True,
                    reasoning_tokens=40,
                    request_id=f"{prefix}-{idx}",
                ),
            )
        )

    # 1) 16000 kayitlari 64000 kipinde reddedilmeli.
    out_16k = tmp_path / "outputs_16k.jsonl"
    assert (
        ds.main(
            [
                "--mode",
                "run",
                "--reasoning-effort",
                "high",
                "--high-budget",
                "16000",
                "--prompts",
                str(PROMPTS_SRC),
                "--out",
                str(out_16k),
                "--no-dotenv",
            ],
            post_json=_make_transport("16k"),
            sleep_fn=lambda _: None,
        )
        == 0
    )
    lines_16k = out_16k.read_text(encoding="utf-8").splitlines()
    out_16k.write_text("\n".join(lines_16k[:16]) + "\n", encoding="utf-8", newline="\n")

    transport_block = _RecordingTransport()
    capsys.readouterr()
    rc_16_to_64 = ds.main(
        [
            "--mode",
            "run",
            "--reasoning-effort",
            "high",
            "--high-budget",
            "64000",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_16k),
            "--no-dotenv",
        ],
        post_json=transport_block,
        sleep_fn=lambda _: None,
    )
    assert rc_16_to_64 == 1
    assert "uyumsuzlugu" in capsys.readouterr().err
    assert transport_block.calls == []

    # 2) 64000 kayitlari 16000 (varsayilan dahil) veya none ile devamda reddedilmeli.
    out_64k = tmp_path / "outputs_64k.jsonl"
    assert (
        ds.main(
            [
                "--mode",
                "run",
                "--reasoning-effort",
                "high",
                "--high-budget",
                "64000",
                "--prompts",
                str(PROMPTS_SRC),
                "--out",
                str(out_64k),
                "--no-dotenv",
            ],
            post_json=_make_transport("64k"),
            sleep_fn=lambda _: None,
        )
        == 0
    )
    lines_64k = out_64k.read_text(encoding="utf-8").splitlines()
    out_64k.write_text("\n".join(lines_64k[:16]) + "\n", encoding="utf-8", newline="\n")

    for bad_args in (
        ["--reasoning-effort", "high"],
        ["--reasoning-effort", "high", "--high-budget", "16000"],
        ["--reasoning-effort", "none"],
    ):
        capsys.readouterr()
        rc_mix = ds.main(
            [
                "--mode",
                "run",
                *bad_args,
                "--prompts",
                str(PROMPTS_SRC),
                "--out",
                str(out_64k),
                "--no-dotenv",
            ],
            post_json=transport_block,
            sleep_fn=lambda _: None,
        )
        assert rc_mix == 1
        assert "uyumsuzlugu" in capsys.readouterr().err
        assert transport_block.calls == []

    # 3) Gecerli 64000 devami yalniz kalan 16 ornegi timeout=1800 ile gondermeli.
    resume_64k = _make_transport("64k-res")
    rc_resume = ds.main(
        [
            "--mode",
            "run",
            "--reasoning-effort",
            "high",
            "--high-budget",
            "64000",
            "--prompts",
            str(PROMPTS_SRC),
            "--out",
            str(out_64k),
            "--no-dotenv",
        ],
        post_json=resume_64k,
        sleep_fn=lambda _: None,
    )
    assert rc_resume == 0
    assert len(resume_64k.calls) == 16
    assert all(c["timeout"] == 1800.0 for c in resume_64k.calls)
    assert all(c["body"]["max_tokens"] == 64000 for c in resume_64k.calls)
    final_64k = _read_jsonl(out_64k)
    assert len(final_64k) == 32
    assert len({(r["vuln_id"], r["sample_idx"]) for r in final_64k}) == 32


def test_runbook_model3_faz2_taban_section() -> None:
    text = RUNBOOK_PATH.read_text(encoding="utf-8")
    assert "%" not in text, "docs/AEGIS_model3_kosu.md icinde '%' karakteri yasak"
    for required in (
        "Faz 2 Taban Kolu",
        "data/results/faz2/CRITERIA_taban.md",
        "--reasoning-effort high --high-budget 64000",
        "probe_f2-ds-high-b64k.json",
        "outputs_f2-ds-high-b64k.jsonl",
        "f2-ds-high-b64k",
        "10/32",
        "--n 1",
        "--temperature 0.0",
        "--seed 0",
        "before_f2_ds_b64k_generate",
        "before_f2_ds_b64k_ingest",
    ):
        assert required in text, f"Kilavuz Faz 2 bolumunde eksik oge: {required}"
