"""Hafta 8 yama uretici katmani, OpenAI-uyumlu istemci, tam-kaynak diff cikarici
ve Kaggle Hafta 8 betigi testleri (tamami `tmp_path` sentetik verisiyle)."""
from __future__ import annotations

import ast
import hashlib
import http.client
import importlib.metadata
import io
import json
import os
import re
import runpy
import sys
import types
import urllib.error
from pathlib import Path

import pytest

from aegis.generator import (
    GeneratedCandidate,
    GenerationRequest,
    GeneratorError,
    MockGenerator,
    OfflineReplayGenerator,
    OpenAICompatibleGenerator,
    PatchGenerator,
    PatchResult,
    load_prompt_jsonl,
    load_vuln_manifest_info,
    load_vuln_sources,
    patched_files_from_diff,
    patched_syntax_error,
    response_to_patch,
)

ROOT = Path(__file__).resolve().parents[1]


def _make_request(
    vuln_id: str = "CVE-2026-0001",
    *,
    temperature: float = 0.0,
    n: int = 1,
    seed: int = 0,
    prompt_version: str = "aegis-evidence-v1",
    context_strategy: str = "taint:v2:b6000",
) -> GenerationRequest:
    return GenerationRequest(
        vuln_id=vuln_id,
        prompt_version=prompt_version,
        context_strategy=context_strategy,
        context=[["pkg/mod.py", 1, 10]],
        messages=[
            {"role": "system", "content": "system"},
            {"role": "user", "content": "fix bug"},
        ],
        temperature=temperature,
        n=n,
        seed=seed,
        max_new_tokens=1536,
        est_prompt_tokens=120,
    )


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---- load_prompt_jsonl -----------------------------------------------------

def test_load_prompt_jsonl_valid_overrides_and_metadata(tmp_path: Path) -> None:
    p = tmp_path / "prompts.jsonl"
    row = {
        "vuln_id": "CVE-2026-0001",
        "prompt_version": "aegis-evidence-v1",
        "context_strategy": "taint:v2:b6000",
        "context": [["pkg/app.py", 1, 20]],
        "est_prompt_tokens": 350,
        "max_new_tokens": 1536,
        "messages": [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "usr"},
        ],
        "evidence_arm": "taint",
        "evidence_selector": "v2",
        "evidence_budget": 6000,
    }
    p.write_text(json.dumps(row) + "\n", encoding="utf-8")
    reqs = load_prompt_jsonl(p)
    assert len(reqs) == 1
    r = reqs[0]
    assert r.vuln_id == "CVE-2026-0001"
    assert r.n == 1 and r.temperature == 0.0 and r.seed == 0
    assert r.est_prompt_tokens == 350
    assert r.metadata["evidence_arm"] == "taint"

    reqs_ov = load_prompt_jsonl(p, n=4, temperature=0.7, seed=11)
    assert reqs_ov[0].n == 4
    assert reqs_ov[0].temperature == 0.7
    assert reqs_ov[0].seed == 11


def test_load_prompt_jsonl_rejects_corrupt_missing_and_bool_traps(tmp_path: Path) -> None:
    bad_json = tmp_path / "bad.jsonl"
    bad_json.write_text("{broken\n", encoding="utf-8")
    with pytest.raises(GeneratorError):
        load_prompt_jsonl(bad_json)

    missing = tmp_path / "missing_msg.jsonl"
    missing.write_text(
        json.dumps({"vuln_id": "V1", "prompt_version": "v1", "context_strategy": "s", "context": []}) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(GeneratorError):
        load_prompt_jsonl(missing)

    base = {
        "vuln_id": "V1",
        "prompt_version": "v1",
        "context_strategy": "s",
        "context": [],
        "messages": [{"role": "user", "content": "hi"}],
    }
    for bad_field, bad_val in [("temperature", True), ("n", True), ("seed", False)]:
        p = tmp_path / f"bool_{bad_field}.jsonl"
        row = dict(base)
        row[bad_field] = bad_val
        p.write_text(json.dumps(row) + "\n", encoding="utf-8")
        with pytest.raises(GeneratorError):
            load_prompt_jsonl(p)

    valid_p = tmp_path / "ok.jsonl"
    valid_p.write_text(json.dumps(base) + "\n", encoding="utf-8")
    with pytest.raises(GeneratorError):
        load_prompt_jsonl(valid_p, n=True)  # type: ignore[arg-type]
    with pytest.raises(GeneratorError):
        load_prompt_jsonl(valid_p, temperature=True)  # type: ignore[arg-type]


# ---- OfflineReplayGenerator ------------------------------------------------

def test_offline_replay_success_and_multi_sample(tmp_path: Path) -> None:
    out_jsonl = tmp_path / "outputs.jsonl"
    records = [
        {
            "vuln_id": "V1",
            "sample_idx": 1,
            "model": "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ",
            "provider": "kaggle-vllm",
            "prompt_version": "aegis-evidence-v1",
            "context_strategy": "taint:v2:b6000",
            "context": [["a.py", 1, 5]],
            "temperature": 0.7,
            "seed": 0,
            "prompt_tokens": 100,
            "completion_tokens": 25,
            "finish_reason": "stop",
            "batch_wall_s": 4.2,
            "batch_size": 2,
            "evidence_arm": "taint",
            "response": "resp-1",
        },
        {
            "vuln_id": "V1",
            "sample_idx": 0,
            "model": "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ",
            "provider": "kaggle-vllm",
            "prompt_version": "aegis-evidence-v1",
            "context_strategy": "taint:v2:b6000",
            "context": [["a.py", 1, 5]],
            "temperature": 0.7,
            "seed": 0,
            "prompt_tokens": 100,
            "completion_tokens": 20,
            "finish_reason": "stop",
            "batch_wall_s": 4.2,
            "batch_size": 2,
            "evidence_arm": "taint",
            "response": "resp-0",
        },
    ]
    out_jsonl.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")

    gen = OfflineReplayGenerator(out_jsonl)
    assert isinstance(gen, PatchGenerator)
    req = _make_request("V1", temperature=0.7, n=2)
    cands = gen.generate([req])
    assert [c.sample_idx for c in cands] == [0, 1]
    assert [c.response for c in cands] == ["resp-0", "resp-1"]
    assert cands[0].extra["batch_wall_s"] == 4.2
    assert cands[0].extra["evidence_arm"] == "taint"


def test_offline_replay_strict_match_bool_traps_and_errors(tmp_path: Path) -> None:
    corrupt = tmp_path / "corrupt.jsonl"
    corrupt.write_text('{"vuln_id": "V1", "response": "ok"}\n{not json\n', encoding="utf-8")
    with pytest.raises(GeneratorError):
        OfflineReplayGenerator(corrupt)

    missing_resp = tmp_path / "no_resp.jsonl"
    missing_resp.write_text('{"vuln_id": "V1", "sample_idx": 0}\n', encoding="utf-8")
    with pytest.raises(GeneratorError):
        OfflineReplayGenerator(missing_resp)

    bool_rec = tmp_path / "bool_rec.jsonl"
    bool_rec.write_text(
        json.dumps({"vuln_id": "V1", "sample_idx": 0, "seed": True, "response": "r"}) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(GeneratorError):
        OfflineReplayGenerator(bool_rec).generate([_make_request("V1")])

    mismatch = tmp_path / "mismatch.jsonl"
    mismatch.write_text(
        json.dumps({
            "vuln_id": "V1",
            "sample_idx": 0,
            "prompt_version": "other-pv",
            "context_strategy": "taint:v2:b6000",
            "response": "r0",
        }) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(GeneratorError, match="prompt_version"):
        OfflineReplayGenerator(mismatch).generate([_make_request("V1")])
    # strict_match=False durumunda gecer
    assert OfflineReplayGenerator(mismatch, strict_match=False).generate([_make_request("V1")])[0].response == "r0"

    valid = tmp_path / "valid.jsonl"
    valid.write_text('{"vuln_id": "V1", "sample_idx": 0, "response": "r0"}\n', encoding="utf-8")
    with pytest.raises(GeneratorError):
        OfflineReplayGenerator(valid).generate([_make_request("V1", n=2)])

    gen_allow = OfflineReplayGenerator(valid, allow_missing=True)
    got = gen_allow.generate([_make_request("V1", n=2)])
    assert len(got) == 1 and got[0].response == "r0"


def test_offline_replay_strict_match_temperature_seed_and_extra_samples(tmp_path: Path) -> None:
    # 1) temperature uyusmazligi: strict_match=True reddeder, strict_match=False gecer
    temp_jsonl = tmp_path / "temp_mismatch.jsonl"
    temp_jsonl.write_text(
        json.dumps({
            "vuln_id": "V1",
            "sample_idx": 0,
            "prompt_version": "aegis-evidence-v1",
            "context_strategy": "taint:v2:b6000",
            "temperature": 0.7,
            "seed": 0,
            "response": "r0",
        }) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(GeneratorError, match="temperature"):
        OfflineReplayGenerator(temp_jsonl).generate([_make_request("V1", temperature=0.0, seed=0)])
    ok_temp = OfflineReplayGenerator(temp_jsonl, strict_match=False).generate(
        [_make_request("V1", temperature=0.0, seed=0)]
    )
    assert len(ok_temp) == 1 and ok_temp[0].temperature == 0.7

    # 2) seed uyusmazligi: strict_match=True reddeder, strict_match=False gecer
    seed_jsonl = tmp_path / "seed_mismatch.jsonl"
    seed_jsonl.write_text(
        json.dumps({
            "vuln_id": "V1",
            "sample_idx": 0,
            "prompt_version": "aegis-evidence-v1",
            "context_strategy": "taint:v2:b6000",
            "temperature": 0.0,
            "seed": 42,
            "response": "r0",
        }) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(GeneratorError, match="seed"):
        OfflineReplayGenerator(seed_jsonl).generate([_make_request("V1", temperature=0.0, seed=0)])
    ok_seed = OfflineReplayGenerator(seed_jsonl, strict_match=False).generate(
        [_make_request("V1", temperature=0.0, seed=0)]
    )
    assert len(ok_seed) == 1 and ok_seed[0].seed == 42

    # 3) sample_idx >= req.n fazla ornekler (ornegin t07_n4 cikti dosyasinda --n 1 ile replay)
    n4_jsonl = tmp_path / "t07_n4.jsonl"
    n4_rows = [
        {
            "vuln_id": "V1",
            "sample_idx": idx,
            "prompt_version": "aegis-evidence-v1",
            "context_strategy": "taint:v2:b6000",
            "temperature": 0.7,
            "seed": 0,
            "response": f"resp-{idx}",
        }
        for idx in range(4)
    ]
    n4_jsonl.write_text("\n".join(json.dumps(r) for r in n4_rows) + "\n", encoding="utf-8")

    with pytest.raises(GeneratorError, match="fazla ornek"):
        OfflineReplayGenerator(n4_jsonl).generate([_make_request("V1", temperature=0.7, n=1, seed=0)])
    with pytest.raises(GeneratorError, match="fazla ornek"):
        OfflineReplayGenerator(n4_jsonl, allow_missing=True).generate(
            [_make_request("V1", temperature=0.7, n=2, seed=0)]
        )
    ok_n1 = OfflineReplayGenerator(n4_jsonl, strict_match=False).generate(
        [_make_request("V1", temperature=0.7, n=1, seed=0)]
    )
    assert [c.sample_idx for c in ok_n1] == [0]
    assert [c.response for c in ok_n1] == ["resp-0"]


# ---- MockGenerator ---------------------------------------------------------

def test_mock_generator_deterministic_and_n_samples() -> None:
    mapping = {
        ("V1", 0): "edit-a",
        ("V1", 1): "edit-b",
        ("V2", 0): "edit-c",
    }
    gen = MockGenerator(mapping)
    assert isinstance(gen, PatchGenerator)
    reqs = [_make_request("V1", temperature=0.7, n=2), _make_request("V2", n=1)]
    run1 = gen.generate(reqs)
    run2 = gen.generate(reqs)
    assert run1 == run2
    assert [(c.vuln_id, c.sample_idx, c.response) for c in run1] == [
        ("V1", 0, "edit-a"),
        ("V1", 1, "edit-b"),
        ("V2", 0, "edit-c"),
    ]
    assert all(c.provider == "mock" and c.model == "mock-coder" for c in run1)

    gen_fn = MockGenerator(lambda req, idx: f"{req.vuln_id}:{idx}", model="fn-mock")
    fn_out = gen_fn.generate([_make_request("V9", n=2)])
    assert [c.response for c in fn_out] == ["V9:0", "V9:1"]

    with pytest.raises(GeneratorError):
        gen.generate([_make_request("MISSING", n=1)])


# ---- OpenAICompatibleGenerator ---------------------------------------------

class _FakeHTTPResponse:
    def __init__(self, payload: dict) -> None:
        self._raw = json.dumps(payload).encode("utf-8")
        self.closed = False

    def read(self) -> bytes:
        return self._raw

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args) -> None:
        self.close()


def test_openai_compatible_success_top_p_and_n_gt_1_tokens(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_AEGIS_KEY", "sk-secret-token-xyz")
    captured: list[dict] = []

    def fake_opener(http_req, timeout=None):
        captured.append({
            "url": http_req.full_url,
            "headers": dict(http_req.header_items()),
            "body": json.loads(http_req.data.decode("utf-8")),
            "timeout": timeout,
        })
        return _FakeHTTPResponse({
            "id": "chatcmpl-123",
            "model": "qwen-served",
            "usage": {"prompt_tokens": 55, "completion_tokens": 30},
            "choices": [
                {"index": 1, "message": {"role": "assistant", "content": "second"}, "finish_reason": "stop"},
                {"index": 0, "message": {"role": "assistant", "content": "first"}, "finish_reason": "length"},
            ],
        })

    gen = OpenAICompatibleGenerator(
        "https://api.example.invalid/v1",
        model="qwen-32b",
        api_key_env="TEST_AEGIS_KEY",
        timeout_s=45.0,
        opener=fake_opener,
    )
    cands = gen.generate([_make_request("V1", temperature=0.7, n=2, seed=42)])
    assert len(captured) == 1
    assert captured[0]["url"] == "https://api.example.invalid/v1/chat/completions"
    assert captured[0]["headers"]["Authorization"] == "Bearer sk-secret-token-xyz"
    assert captured[0]["body"]["n"] == 2
    assert captured[0]["body"]["top_p"] == 0.95
    assert captured[0]["timeout"] == 45.0

    assert [c.sample_idx for c in cands] == [0, 1]
    assert [c.response for c in cands] == ["first", "second"]
    assert [c.finish_reason for c in cands] == ["length", "stop"]
    assert cands[0].prompt_tokens == 55
    # n > 1 iken toplam completion_tokens her adaya kopyalanmaz, extra'da saklanir.
    assert cands[0].completion_tokens is None
    assert cands[1].completion_tokens is None
    assert cands[0].extra["total_completion_tokens"] == 30
    assert "sk-secret-token-xyz" not in json.dumps(cands[0].extra)

    # n == 1 ve T == 0.0 durumunda top_p=1.0 ve completion_tokens dolu
    def single_opener(http_req):
        captured.append({"body": json.loads(http_req.data.decode("utf-8")), "url": http_req.full_url})
        return _FakeHTTPResponse({
            "usage": {"prompt_tokens": 10, "completion_tokens": 7},
            "choices": [{"index": 0, "message": {"content": "only"}, "finish_reason": "stop"}],
        })

    gen_single = OpenAICompatibleGenerator(
        "http://localhost:8000/v1/chat/completions",
        model="local",
        opener=single_opener,
    )
    single_out = gen_single.generate([_make_request("V2", temperature=0.0, n=1)])
    assert captured[-1]["url"] == "http://localhost:8000/v1/chat/completions"
    assert captured[-1]["body"]["top_p"] == 1.0
    assert single_out[0].completion_tokens == 7


def test_openai_compatible_errors_http_exception_and_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    secret = "sk-very-secret-999"
    monkeypatch.setenv("TEST_AEGIS_KEY", secret)

    def fail_opener(http_req, timeout=None):
        body = io.BytesIO(
            f'{{"authorization": "Bearer {secret}", "msg": "bad {secret}"}}'.encode("utf-8")
        )
        raise urllib.error.HTTPError(
            http_req.full_url, 401, f"Unauthorized Bearer {secret}", {}, body
        )

    gen = OpenAICompatibleGenerator(
        "https://api.example.invalid/v1",
        model="m",
        api_key_env="TEST_AEGIS_KEY",
        opener=fail_opener,
    )
    with pytest.raises(GeneratorError) as exc_info:
        gen.generate([_make_request("V1")])
    msg = str(exc_info.value)
    assert "401" in msg
    assert secret not in msg
    assert "[REDACTED]" in msg

    def http_exc_opener(http_req, timeout=None):
        raise http.client.RemoteDisconnected(f"closed Bearer {secret}")

    gen_http = OpenAICompatibleGenerator(
        "https://api.example.invalid/v1",
        model="m",
        api_key_env="TEST_AEGIS_KEY",
        opener=http_exc_opener,
    )
    with pytest.raises(GeneratorError) as exc2:
        gen_http.generate([_make_request("V1")])
    assert secret not in str(exc2.value)

    def url_fail(http_req, timeout=None):
        raise urllib.error.URLError(f"connection failed Bearer {secret}")

    gen_url = OpenAICompatibleGenerator(
        "https://api.example.invalid/v1",
        model="m",
        api_key_env="TEST_AEGIS_KEY",
        opener=url_fail,
    )
    with pytest.raises(GeneratorError) as exc3:
        gen_url.generate([_make_request("V1")])
    assert secret not in str(exc3.value)


def test_openai_compatible_validation_and_partial_index_rejection() -> None:
    with pytest.raises(GeneratorError):
        OpenAICompatibleGenerator("ftp://bad.host/v1", model="m")
    with pytest.raises(GeneratorError):
        OpenAICompatibleGenerator("https://user:pass@api.example.invalid/v1", model="m")
    with pytest.raises(GeneratorError):
        OpenAICompatibleGenerator("https://api.example.invalid/v1?api_key=123", model="m")
    with pytest.raises(GeneratorError):
        OpenAICompatibleGenerator("http://localhost:8000/v1", model="   ")

    def partial_idx(http_req, timeout=None):
        return _FakeHTTPResponse({
            "choices": [
                {"index": 0, "message": {"content": "a"}},
                {"message": {"content": "b"}},
            ]
        })

    gen = OpenAICompatibleGenerator("http://localhost:8000/v1", model="m", opener=partial_idx)
    with pytest.raises(GeneratorError, match="index"):
        gen.generate([_make_request("V1", n=2)])


def test_openai_compatible_never_reads_dotenv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dotenv = tmp_path / ".env"
    dotenv.write_text("AEGIS_API_KEY=placeholder\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("AEGIS_API_KEY", raising=False)

    called = False

    def spy_opener(http_req, timeout=None):
        nonlocal called
        called = True
        return _FakeHTTPResponse({"choices": [{"index": 0, "message": {"content": "x"}}]})

    gen = OpenAICompatibleGenerator(
        "https://api.example.invalid/v1",
        model="m",
        api_key_env="AEGIS_API_KEY",
        opener=spy_opener,
    )
    with pytest.raises(GeneratorError):
        gen.generate([_make_request("V1")])
    assert not called

    local_headers: list[dict] = []

    def local_opener(http_req, timeout=None):
        local_headers.append(dict(http_req.header_items()))
        return _FakeHTTPResponse({"choices": [{"index": 0, "message": {"content": "ok"}}]})

    local_gen = OpenAICompatibleGenerator(
        "http://127.0.0.1:8000/v1",
        model="local",
        api_key_env="AEGIS_API_KEY",
        opener=local_opener,
    )
    res = local_gen.generate([_make_request("V1")])
    assert res[0].response == "ok"
    assert "Authorization" not in local_headers[0]


# ---- load_vuln_sources & load_vuln_manifest_info ---------------------------

def _write_manifest(path: Path, rows: list[tuple[str, str, str, int, str, str]]) -> None:
    lines = ["vuln_id\tpath\tsha256\tn_lines\tis_test\tis_vendor"]
    for vid, rel, sha, n_lines, is_test, is_vendor in rows:
        lines.append(f"{vid}\t{rel}\t{sha}\t{n_lines}\t{is_test}\t{is_vendor}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_load_vuln_sources_verifies_sha_normalizes_crlf_and_excludes_tests(tmp_path: Path) -> None:
    src_root = tmp_path / "src"
    case_dir = src_root / "V1" / "pkg"
    case_dir.mkdir(parents=True)
    test_dir = src_root / "V1" / "tests"
    test_dir.mkdir(parents=True)

    app_bytes = b"def f():\r\n    return 1\r\n"
    (case_dir / "app.py").write_bytes(app_bytes)
    test_bytes = b"def test_f():\n    assert True\n"
    (test_dir / "test_app.py").write_bytes(test_bytes)

    manifest = tmp_path / "manifest.tsv"
    _write_manifest(manifest, [
        ("V1", "pkg/app.py", _sha256_bytes(app_bytes), 2, "0", "0"),
        ("V1", "tests/test_app.py", _sha256_bytes(test_bytes), 2, "1", "0"),
    ])

    sources, test_paths = load_vuln_manifest_info("V1", manifest, src_root)
    assert sources == {"pkg/app.py": "def f():\n    return 1\n"}
    assert test_paths == {"tests/test_app.py"}
    assert load_vuln_sources("V1", manifest, src_root) == sources


def test_load_vuln_sources_rejects_sha_traversal_vuln_id_and_bad_tsv(tmp_path: Path) -> None:
    src_root = tmp_path / "src"
    (src_root / "V1" / "pkg").mkdir(parents=True)
    (src_root / "V1" / "pkg" / "app.py").write_bytes(b"x = 1\n")

    bad_sha_manifest = tmp_path / "bad_sha.tsv"
    _write_manifest(bad_sha_manifest, [
        ("V1", "pkg/app.py", "0" * 64, 1, "0", "0"),
    ])
    with pytest.raises(GeneratorError, match="SHA-256"):
        load_vuln_sources("V1", bad_sha_manifest, src_root)

    trav_manifest = tmp_path / "trav.tsv"
    _write_manifest(trav_manifest, [
        ("V1", "../escape.py", _sha256_bytes(b"x = 1\n"), 1, "0", "0"),
    ])
    with pytest.raises(GeneratorError):
        load_vuln_sources("V1", trav_manifest, src_root)

    for bad_vid in ("../V1", "V1/sub", "V1\\sub", "..", ""):
        with pytest.raises(GeneratorError):
            load_vuln_sources(bad_vid, bad_sha_manifest, src_root)

    bad_tsv = tmp_path / "bad_cols.tsv"
    bad_tsv.write_text(
        "vuln_id\tpath\tsha256\tn_lines\tis_test\tis_vendor\n"
        "V1\tpkg/app.py\tabc\t1\t0\t0\textra_col\n",
        encoding="utf-8",
    )
    with pytest.raises(GeneratorError, match="bozuk"):
        load_vuln_sources("V1", bad_tsv, src_root)


# ---- response_to_patch & public diff helpers -------------------------------

def test_response_to_patch_strict_lenient_and_multi_file() -> None:
    files = {
        "pkg/mod.py": (
            "class Box:\n"
            "    def run(self, x):\n"
            "        if x:\n"
            "            return x\n"
            "        return None\n"
        ),
        "pkg/cfg.txt": "mode=unsafe",  # son satir sonu yok
    }
    strict_resp = (
        "### FILE: pkg/mod.py\n"
        "<<<<<<< SEARCH\n"
        "        if x:\n"
        "            return x\n"
        "=======\n"
        "        if x and x > 0:\n"
        "            return x\n"
        ">>>>>>> REPLACE\n"
        "### FILE: pkg/cfg.txt\n"
        "<<<<<<< SEARCH\n"
        "mode=unsafe\n"
        "=======\n"
        "mode=safe\n"
        ">>>>>>> REPLACE\n"
    )
    res_strict = response_to_patch(strict_resp, files)
    assert isinstance(res_strict, PatchResult)
    assert res_strict.decision == "patch_ready"
    assert res_strict.strict_ok is True
    assert res_strict.lenient_edits == 0
    assert res_strict.edited_files == ["pkg/mod.py", "pkg/cfg.txt"]
    assert res_strict.syntax_error is None
    assert "No newline at end of file" in (res_strict.diff or "")
    rebuilt = patched_files_from_diff(files, res_strict.diff or "")
    assert rebuilt is not None and rebuilt["pkg/cfg.txt"] == "mode=safe"

    lenient_resp = (
        "### FILE: pkg/mod.py\n"
        "<<<<<<< SEARCH\n"
        "if x:\n"
        "    return x\n"
        "=======\n"
        "if x is not None:\n"
        "    return x\n"
        ">>>>>>> REPLACE\n"
    )
    res_lenient = response_to_patch(lenient_resp, files)
    assert res_lenient.decision == "patch_ready"
    assert res_lenient.strict_ok is False
    assert res_lenient.lenient_edits == 1
    assert res_lenient.edited_files == ["pkg/mod.py"]


def test_response_to_patch_counts_delimiter_fixed_edits() -> None:
    files = {"pkg/mod.py": "def f(x):\n    return x\n", "pkg/b.py": "y = 1\n"}
    clean = (
        "### FILE: pkg/b.py\n<<<<<<< SEARCH\ny = 1\n=======\ny = 2\n>>>>>>> REPLACE\n"
    )
    leaky = (
        "### FILE: pkg/mod.py (lines 1-2)\n"
        "<<<<<<< SEARCH\n"
        "    return x\n"
        "--- END ---\n"
        "=======\n"
        "    return x + 1\n"
        ">>>>>>> REPLACE\n"
    )
    res = response_to_patch(leaky + clean, files)
    assert res.decision == "patch_ready"
    assert res.delimiter_fixed_edits == 1
    assert "--- END ---" not in (res.diff or "")
    assert res.edited_files == ["pkg/mod.py", "pkg/b.py"]
    assert response_to_patch(clean, files).delimiter_fixed_edits == 0
    # Basarisiz yolda da sayilir: tolerans uygulandi ama SEARCH yine bulunamadi.
    failing = leaky.replace("    return x\n--- END ---", "    return nope\n--- END ---")
    res_fail = response_to_patch(failing, files)
    assert res_fail.decision == "edit_apply_fail"
    assert res_fail.delimiter_fixed_edits == 1


def test_response_to_patch_parse_fail_unclosed_blocks_and_partial_apply_fail() -> None:
    files = {"pkg/mod.py": "def f():\n    a = 1\n    return a\n"}

    assert response_to_patch("No edit blocks here.", files).decision == "edit_parse_fail"

    # Kapanmamis SEARCH blogu (ilk blok gecerli olsa bile kismi uygulama yapilmaz!)
    unclosed_after_valid = (
        "### FILE: pkg/mod.py\n"
        "<<<<<<< SEARCH\n"
        "    a = 1\n"
        "=======\n"
        "    a = 2\n"
        ">>>>>>> REPLACE\n"
        "### FILE: pkg/mod.py\n"
        "<<<<<<< SEARCH\n"
        "    return a\n"
        "=======\n"
        "    return a + 1\n"
    )
    res_unclosed = response_to_patch(unclosed_after_valid, files)
    assert res_unclosed.decision == "edit_parse_fail"
    assert res_unclosed.diff is None

    orphan = "<<<<<<< SEARCH\n    a = 1\n=======\n    a = 2\n>>>>>>> REPLACE\n"
    assert response_to_patch(orphan, files).decision == "edit_parse_fail"

    # Coklu blokta biri basarisiz -> all-or-nothing edit_apply_fail
    partial_fail = (
        "### FILE: pkg/mod.py\n"
        "<<<<<<< SEARCH\n"
        "    a = 1\n"
        "=======\n"
        "    a = 2\n"
        ">>>>>>> REPLACE\n"
        "<<<<<<< SEARCH\n"
        "    return NON_EXISTENT\n"
        "=======\n"
        "    return 0\n"
        ">>>>>>> REPLACE\n"
    )
    res_partial = response_to_patch(partial_fail, files)
    assert res_partial.decision == "edit_apply_fail"
    assert res_partial.diff is None and res_partial.errors


def test_response_to_patch_blocks_forbidden_and_path_traversal() -> None:
    files = {"pkg/mod.py": "x = 1\n"}
    for bad_path in ("tests/test_mod.py", "tests\\test_mod.py", "../secret.py", "pkg/../mod.py", "/etc/passwd"):
        resp = (
            f"### FILE: {bad_path}\n"
            "<<<<<<< SEARCH\n"
            "x = 1\n"
            "=======\n"
            "x = 2\n"
            ">>>>>>> REPLACE\n"
        )
        res = response_to_patch(resp, files, forbidden_paths={"tests/test_mod.py"})
        assert res.decision == "edit_apply_fail"
        assert res.diff is None
        assert res.errors


def test_response_to_patch_syntax_error_only_blames_patch() -> None:
    files = {"pkg/mod.py": "def f(x):\n    return x\n"}
    broken_resp = (
        "### FILE: pkg/mod.py\n"
        "<<<<<<< SEARCH\n"
        "    return x\n"
        "=======\n"
        "return x\n"
        ">>>>>>> REPLACE\n"
    )
    res_broken = response_to_patch(broken_resp, files, python_version="3.11")
    assert res_broken.decision == "patch_ready"
    assert res_broken.diff is not None
    assert res_broken.syntax_error is not None
    assert "IndentationError" in res_broken.syntax_error

    # .py disi dosya sozdizimi denetimine girmez
    assert patched_syntax_error({"a.txt": ""}, {"a.txt": "def ("}, "3.11") is None

    # Ozgun dosya zaten derlenmiyorsa yama sorumlu tutulmaz
    py2_files = {"pkg/legacy.py": "print 'old'\n"}
    py2_resp = (
        "### FILE: pkg/legacy.py\n"
        "<<<<<<< SEARCH\n"
        "print 'old'\n"
        "=======\n"
        "print 'new'\n"
        ">>>>>>> REPLACE\n"
    )
    res_py2 = response_to_patch(py2_resp, py2_files, python_version="3.11")
    assert res_py2.decision == "patch_ready"
    assert res_py2.syntax_error is None


# ---- kaggle/generate_week8.py AST ve sahte vLLM testleri -------------------

def test_kaggle_generate_week8_ast_and_leakage_guard() -> None:
    script = ROOT / "kaggle" / "generate_week8.py"
    source = script.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(script))

    str_literals = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]
    names = [node.id for node in ast.walk(tree) if isinstance(node, ast.Name)]

    forbidden_tokens = ("variants", "payload_expr", ".env", "/fixed", "fixed/")
    for lit in str_literals:
        for tok in forbidden_tokens:
            assert tok not in lit, f"Yasakli metin {tok!r} AST sabitinde geciyor: {lit!r}"
    for name in names:
        assert "payload" not in name.lower() and "variant" not in name.lower()

    expected_prompts = {
        "aegis_evidence_v1_taint_v2_b6000.jsonl",
        "aegis_evidence_v1_taint_topk_b6000.jsonl",
        "aegis_evidence_v1_loc_v2_b6000.jsonl",
    }
    expected_tags = {
        "aegis_evidence_v1_taint_v2_b6000_t0",
        "aegis_evidence_v1_taint_v2_b6000_t07_n4",
        "aegis_evidence_v1_taint_topk_b6000_t0",
        "aegis_evidence_v1_taint_topk_b6000_t07_n4",
        "aegis_evidence_v1_loc_v2_b6000_t0",
        "aegis_evidence_v1_loc_v2_b6000_t07_n4",
    }
    assert expected_prompts.issubset(set(str_literals))
    assert expected_tags.issubset(set(str_literals))
    for field in (
        "evidence_arm",
        "evidence_selector",
        "evidence_budget",
        "evidence_tau_q",
        "budget_trimmed",
        "top_p",
        "max_tokens",
        "vllm_version",
        "torch_version",
    ):
        assert field in str_literals

    model_doc = ROOT / "kaggle" / "load_model_week8.md"
    assert model_doc.is_file()
    doc_text = model_doc.read_text(encoding="utf-8")
    assert doc_text.strip()
    assert "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ" in doc_text
    assert "MAX_MODEL_LEN = 8192" in doc_text
    for tok in ("data/variants", "payload_expr", "/fixed", "fixed/"):
        assert tok not in doc_text
    assert not re.search(r"(?<![A-Za-z0-9_])\.env(?![A-Za-z0-9_])", doc_text)


def _install_fake_vllm(
    monkeypatch: pytest.MonkeyPatch,
    *,
    vllm_version: str | None = "0.34.0-test",
    torch_version: str | None = "2.6.0+cu130-test",
) -> None:
    fake_vllm = types.ModuleType("vllm")

    class _SamplingParams:
        def __init__(self, **kwargs) -> None:
            self.kwargs = kwargs

    fake_vllm.SamplingParams = _SamplingParams  # type: ignore[attr-defined]
    if vllm_version is not None:
        fake_vllm.__version__ = vllm_version  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "vllm", fake_vllm)

    if torch_version is None:
        monkeypatch.setitem(sys.modules, "torch", None)
    else:
        fake_torch = types.ModuleType("torch")
        fake_torch.__version__ = torch_version  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "torch", fake_torch)


class _FakeTokenizer:
    def apply_chat_template(self, messages, tokenize=False, add_generation_prompt=True):
        return "|".join(m["content"] for m in messages)

    def encode(self, text: str) -> list[int]:
        return list(range(len(text.split())))


class _FakeOutputItem:
    def __init__(self, text: str) -> None:
        self.text = text
        self.token_ids = [1, 2, 3]
        self.finish_reason = "stop"


class _FakeLLM:
    def __init__(self, *, bad_batch_len: bool = False) -> None:
        self.calls: list[tuple[list[str], list]] = []
        self.bad_batch_len = bad_batch_len

    def get_tokenizer(self) -> _FakeTokenizer:
        return _FakeTokenizer()

    def generate(self, prompts, params):
        self.calls.append((list(prompts), list(params)))
        outs = []
        for p, sp in zip(prompts, params):
            n = sp.kwargs["n"]
            outs.append(types.SimpleNamespace(
                outputs=[_FakeOutputItem(f"patch:{k}:{p}") for k in range(n)]
            ))
        if self.bad_batch_len:
            return outs[:-1]
        return outs


def test_kaggle_generate_week8_fake_vllm_end_to_end_and_resume(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _install_fake_vllm(monkeypatch)
    data_dir = tmp_path / "prompts"
    out_dir = tmp_path / "out"
    data_dir.mkdir()
    out_dir.mkdir()

    prompt_files = [
        ("aegis_evidence_v1_taint_v2_b6000.jsonl", "taint", "v2", 90),
        ("aegis_evidence_v1_taint_topk_b6000.jsonl", "taint", "topk", None),
        ("aegis_evidence_v1_loc_v2_b6000.jsonl", "loc", "v2", 90),
    ]
    for fname, arm, sel, tau_q in prompt_files:
        row = {
            "vuln_id": "V1",
            "prompt_version": "aegis-evidence-v1",
            "context_strategy": f"{arm}:{sel}:b6000",
            "context": [["pkg/a.py", 1, 5]],
            "est_prompt_tokens": 50,
            "max_new_tokens": 1536,
            "messages": [{"role": "system", "content": "sys"}, {"role": "user", "content": f"fix {arm}"}],
            "evidence_arm": arm,
            "evidence_selector": sel,
            "evidence_budget": 6000,
            "evidence_tau_q": tau_q,
            "budget_trimmed": False,
        }
        (data_dir / fname).write_text(json.dumps(row) + "\n", encoding="utf-8")

    # Kesintiden devam testi: ilk kosuda t07_n4 icin sample_idx=0 zaten yazilmis (ve sonu \n eksik)
    partial_out = out_dir / "outputs_aegis_evidence_v1_taint_v2_b6000_t07_n4.jsonl"
    partial_out.write_text(
        json.dumps({
            "vuln_id": "V1",
            "sample_idx": 0,
            "model": "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ",
            "provider": "kaggle-vllm",
            "prompt_version": "aegis-evidence-v1",
            "context_strategy": "taint:v2:b6000",
            "context": [["pkg/a.py", 1, 5]],
            "temperature": 0.7,
            "seed": 0,
            "response": "pre-existing-0",
        }),
        encoding="utf-8",
    )

    monkeypatch.setenv("AEGIS_KAGGLE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("AEGIS_KAGGLE_OUT_DIR", str(out_dir))

    fake_llm = _FakeLLM()
    capsys.readouterr()
    runpy.run_path(str(ROOT / "kaggle" / "generate_week8.py"), init_globals={"llm": fake_llm})
    resume_stdout = capsys.readouterr().out
    assert "surum farki" not in resume_stdout

    # SamplingParams argumanlari (temperature, top_p, max_tokens, n, seed) dogrulanir.
    assert len(fake_llm.calls) == 6
    first_call_sp = fake_llm.calls[0][1][0].kwargs
    assert first_call_sp == {
        "temperature": 0.0,
        "top_p": 1.0,
        "max_tokens": 1536,
        "n": 1,
        "seed": 0,
    }
    second_call_sp = fake_llm.calls[1][1][0].kwargs
    assert second_call_sp == {
        "temperature": 0.7,
        "top_p": 0.95,
        "max_tokens": 1536,
        "n": 4,
        "seed": 0,
    }

    # Cikti dosyasi gecerli JSONL olmali ve sample_idx 0..3 tam olmali (0 yinelenmemeli!)
    reqs = load_prompt_jsonl(data_dir / "aegis_evidence_v1_taint_v2_b6000.jsonl", n=4, temperature=0.7, seed=0)
    cands = OfflineReplayGenerator(partial_out).generate(reqs)
    assert [c.sample_idx for c in cands] == [0, 1, 2, 3]
    assert cands[0].response == "pre-existing-0"
    assert "top_p" not in cands[0].extra
    assert cands[1].extra["top_p"] == 0.95
    assert cands[1].extra["max_tokens"] == 1536
    assert cands[1].extra["vllm_version"] == "0.34.0-test"
    assert cands[1].extra["torch_version"] == "2.6.0+cu130-test"

    t0_out = out_dir / "outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl"
    t0_reqs = load_prompt_jsonl(data_dir / "aegis_evidence_v1_taint_v2_b6000.jsonl", n=1, temperature=0.0, seed=0)
    t0_cands = OfflineReplayGenerator(t0_out).generate(t0_reqs)
    assert t0_cands[0].extra["evidence_tau_q"] == 90
    assert t0_cands[0].extra["budget_trimmed"] is False
    assert t0_cands[0].extra["top_p"] == 1.0
    assert t0_cands[0].extra["max_tokens"] == 1536
    assert t0_cands[0].extra["vllm_version"] == "0.34.0-test"
    assert t0_cands[0].extra["torch_version"] == "2.6.0+cu130-test"

    # Uyumsuz temperature ile devam reddedilir
    partial_out.write_text(
        json.dumps({"vuln_id": "V1", "sample_idx": 0, "model": "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ",
                    "temperature": 0.0, "seed": 0, "response": "wrong"}) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="devam uyumsuzlugu"):
        runpy.run_path(str(ROOT / "kaggle" / "generate_week8.py"), init_globals={"llm": _FakeLLM()})


def test_kaggle_generate_week8_error_branches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _install_fake_vllm(monkeypatch)
    data_dir = tmp_path / "prompts"
    out_dir = tmp_path / "out"
    data_dir.mkdir()
    out_dir.mkdir()

    for fname in (
        "aegis_evidence_v1_taint_v2_b6000.jsonl",
        "aegis_evidence_v1_taint_topk_b6000.jsonl",
        "aegis_evidence_v1_loc_v2_b6000.jsonl",
    ):
        row = {
            "vuln_id": "V1",
            "prompt_version": "aegis-evidence-v1",
            "context_strategy": "taint:v2:b6000",
            "context": [],
            "max_new_tokens": 1536,
            "messages": [{"role": "user", "content": "ok"}],
        }
        (data_dir / fname).write_text(json.dumps(row) + "\n", encoding="utf-8")

    monkeypatch.setenv("AEGIS_KAGGLE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("AEGIS_KAGGLE_OUT_DIR", str(out_dir))

    # 1) Bozuk JSON devam satirinda acik ValueError
    first_out = out_dir / "outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl"
    first_out.write_text("{yarim_kalmis\n", encoding="utf-8")
    with pytest.raises(ValueError, match="bozuk JSON"):
        runpy.run_path(str(ROOT / "kaggle" / "generate_week8.py"), init_globals={"llm": _FakeLLM()})
    first_out.unlink()

    # 2) len(outs) != len(chunk) durumunda RuntimeError
    with pytest.raises(RuntimeError, match="cikti sayisi uyusmuyor"):
        runpy.run_path(
            str(ROOT / "kaggle" / "generate_week8.py"),
            init_globals={"llm": _FakeLLM(bad_batch_len=True)},
        )

    # 3) MAX_MODEL_LEN asiminda sessiz atlama yerine ValueError
    overflow_row = {
        "vuln_id": "V_OVER",
        "prompt_version": "aegis-evidence-v1",
        "context_strategy": "taint:v2:b6000",
        "context": [],
        "max_new_tokens": 8200,
        "messages": [{"role": "user", "content": "too big"}],
    }
    (data_dir / "aegis_evidence_v1_taint_v2_b6000.jsonl").write_text(
        json.dumps(overflow_row) + "\n", encoding="utf-8"
    )
    with pytest.raises(ValueError, match="Baglam asimi"):
        runpy.run_path(str(ROOT / "kaggle" / "generate_week8.py"), init_globals={"llm": _FakeLLM()})


def test_kaggle_generate_week8_version_fallback_and_top_p_resume_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _install_fake_vllm(monkeypatch)
    data_dir = tmp_path / "prompts"
    out_dir = tmp_path / "out"
    data_dir.mkdir()
    out_dir.mkdir()

    for fname in (
        "aegis_evidence_v1_taint_v2_b6000.jsonl",
        "aegis_evidence_v1_taint_topk_b6000.jsonl",
        "aegis_evidence_v1_loc_v2_b6000.jsonl",
    ):
        row = {
            "vuln_id": "V1",
            "prompt_version": "aegis-evidence-v1",
            "context_strategy": "taint:v2:b6000",
            "context": [["pkg/a.py", 1, 5]],
            "max_new_tokens": 1536,
            "messages": [{"role": "user", "content": "ok"}],
        }
        (data_dir / fname).write_text(json.dumps(row) + "\n", encoding="utf-8")

    monkeypatch.setenv("AEGIS_KAGGLE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("AEGIS_KAGGLE_OUT_DIR", str(out_dir))

    t0_out = out_dir / "outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl"

    # 1) top_p null / NaN / uyumsuzlugu / bool tuzagi ve sample_idx bool / max_tokens uyumsuzlugu reddedilir
    bad_records = [
        {"top_p": 0.5},
        {"top_p": True},
        {"top_p": None},
        {"max_tokens": 512},
        {"sample_idx": True},
    ]
    for overrides in bad_records:
        rec_row = {
            "vuln_id": "V1",
            "sample_idx": 0,
            "model": "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ",
            "temperature": 0.0,
            "seed": 0,
            "top_p": 1.0,
            "max_tokens": 1536,
            "response": "bad",
        }
        rec_row.update(overrides)
        t0_out.write_text(json.dumps(rec_row) + "\n", encoding="utf-8")
        with pytest.raises(ValueError, match="devam"):
            runpy.run_path(str(ROOT / "kaggle" / "generate_week8.py"), init_globals={"llm": _FakeLLM()})
    # NaN top_p da reddedilir
    t0_out.write_text(
        '{"vuln_id": "V1", "sample_idx": 0, "model": "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ", '
        '"temperature": 0.0, "seed": 0, "top_p": NaN, "response": "bad"}\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="devam uyumsuzlugu"):
        runpy.run_path(str(ROOT / "kaggle" / "generate_week8.py"), init_globals={"llm": _FakeLLM()})
    t0_out.unlink()

    # 2) Surum farki (vllm null dahil + yalniz torch farki) ile devam her farkli cift icin bir uyari basar
    n4_out = out_dir / "outputs_aegis_evidence_v1_taint_v2_b6000_t07_n4.jsonl"
    n4_out.write_text(
        "\n".join([
            json.dumps({
                "vuln_id": "V1",
                "sample_idx": 0,
                "model": "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ",
                "temperature": 0.7,
                "seed": 0,
                "top_p": 0.95,
                "vllm_version": None,
                "torch_version": "2.6.0+cu130-test",
                "response": "old-0",
            }),
            json.dumps({
                "vuln_id": "V1",
                "sample_idx": 1,
                "model": "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ",
                "temperature": 0.7,
                "seed": 0,
                "top_p": 0.95,
                "vllm_version": "0.34.0-test",
                "torch_version": "2.5.0",
                "response": "old-1",
            }),
            json.dumps({
                "vuln_id": "V1",
                "sample_idx": 2,
                "model": "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ",
                "temperature": 0.7,
                "seed": 0,
                "top_p": 0.95,
                "vllm_version": "0.34.0-test",
                "torch_version": "2.5.0",
                "response": "old-2",
            }),
        ]) + "\n",
        encoding="utf-8",
    )
    capsys.readouterr()
    runpy.run_path(str(ROOT / "kaggle" / "generate_week8.py"), init_globals={"llm": _FakeLLM()})
    out_stdout = capsys.readouterr().out
    assert out_stdout.count("surum farki") == 2
    n4_lines = [json.loads(line) for line in n4_out.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(n4_lines) == 4
    assert n4_lines[0]["vllm_version"] is None
    assert n4_lines[3]["vllm_version"] == "0.34.0-test"

    # 3) importlib.metadata.version fallback + tekli eksik paket (ImportError) + ikili eksik paket
    for p in out_dir.glob("*.jsonl"):
        p.unlink()
    _install_fake_vllm(monkeypatch, vllm_version=None, torch_version=None)
    monkeypatch.delitem(sys.modules, "torch", raising=False)
    real_import_module = __import__("importlib").import_module

    def fake_meta_version(name: str) -> str:
        if name == "vllm":
            return "0.34.0-meta"
        raise importlib.metadata.PackageNotFoundError(name)

    def fake_import_module(name: str, package: str | None = None):
        if name == "torch":
            raise ImportError("no torch")
        return real_import_module(name, package)

    monkeypatch.setattr(importlib.metadata, "version", fake_meta_version)
    monkeypatch.setattr("importlib.import_module", fake_import_module)
    capsys.readouterr()
    runpy.run_path(str(ROOT / "kaggle" / "generate_week8.py"), init_globals={"llm": _FakeLLM()})
    single_missing_out = capsys.readouterr().out
    assert "UYARI: surum okunamadi" in single_missing_out
    rec = json.loads(t0_out.read_text(encoding="utf-8").splitlines()[0])
    assert rec["vllm_version"] == "0.34.0-meta"
    assert rec["torch_version"] is None
    assert rec["top_p"] == 1.0
    assert rec["max_tokens"] == 1536


# ---- OfflineReplayGenerator Hafta 9 K3 siki eslesme testleri ---------------

def _w9_kaggle_prompt_sha256():
    """`kaggle/generate_week9.py::prompt_sha256` fonksiyonunu AST'den yukler."""
    k9 = ROOT / "kaggle" / "generate_week9.py"
    tree = ast.parse(k9.read_text(encoding="utf-8"), filename=str(k9))
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "prompt_sha256")
    ns: dict[str, object] = {"json": json, "hashlib": hashlib}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), str(k9), "exec"), ns)
    return ns["prompt_sha256"]


def _make_k3_prompt_row(
    vuln_id: str = "CVE-2026-0001",
    *,
    arm: str = "typed",
    round_num: int = 2,
    user_content: str = "fix bug",
    temperature: float = 0.0,
    seed: int = 0,
    max_new_tokens: int = 1536,
    prompt_version: str = "aegis-feedback-v1",
    context_strategy: str | None = None,
) -> dict[str, object]:
    exp = f"w9-k3-{arm}-t0-r{round_num}"
    return {
        "vuln_id": vuln_id,
        "prompt_version": prompt_version,
        "context_strategy": context_strategy or f"k3-{arm}:taint:v2:tau90:b6000",
        "context": [["pkg/mod.py", 1, 10]],
        "est_prompt_tokens": 120,
        "max_new_tokens": max_new_tokens,
        "temperature": temperature,
        "n": 1,
        "seed": seed,
        "messages": [
            {"role": "system", "content": "system"},
            {"role": "user", "content": user_content},
        ],
        "feedback_arm": arm,
        "round": round_num,
        "experiment": exp,
        "prev_experiment": "w8-taint-v2-t0-p2" if round_num == 2 else f"w9-k3-{arm}-t0-r2",
        "prev_gen_id": 101,
        "prev_verdict_class": "official_exploit_failed",
        "budget_trimmed": False,
        "n_tur1_nodes_dropped": 0,
        "n_added_nodes": 1,
        "prev_report_sha256": "a" * 64,
        "refresh_fallback": False,
        "prev_truncated": False,
        "feedback_truncated": False,
    }


def _make_k3_output_record(
    prompt_row: dict[str, object],
    *,
    response: str = "patch-resp",
    sha_fn=None,
) -> dict[str, object]:
    calc_sha = sha_fn or _w9_kaggle_prompt_sha256()
    return {
        "vuln_id": prompt_row["vuln_id"],
        "sample_idx": 0,
        "model": "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ",
        "model_revision": "rev-0123456789abcdef",
        "provider": "kaggle-vllm",
        "prompt_version": prompt_row["prompt_version"],
        "context_strategy": prompt_row["context_strategy"],
        "context": prompt_row["context"],
        "prompt_sha256": calc_sha(prompt_row),
        "temperature": prompt_row["temperature"],
        "top_p": 1.0,
        "max_tokens": prompt_row["max_new_tokens"],
        "seed": prompt_row["seed"],
        "vllm_version": "0.34.0",
        "torch_version": "2.4.0",
        "prompt_tokens": 132,
        "completion_tokens": 12,
        "finish_reason": "stop",
        "batch_wall_s": 1.5,
        "batch_size": 1,
        "response": response,
        "feedback_arm": prompt_row["feedback_arm"],
        "round": prompt_row["round"],
        "experiment": prompt_row["experiment"],
        "prev_experiment": prompt_row["prev_experiment"],
        "prev_gen_id": prompt_row["prev_gen_id"],
        "prev_verdict_class": prompt_row["prev_verdict_class"],
        "est_prompt_tokens": prompt_row["est_prompt_tokens"],
        "budget_trimmed": prompt_row["budget_trimmed"],
        "n_tur1_nodes_dropped": prompt_row["n_tur1_nodes_dropped"],
        "n_added_nodes": prompt_row["n_added_nodes"],
        "prev_report_sha256": prompt_row["prev_report_sha256"],
        "refresh_fallback": prompt_row["refresh_fallback"],
        "prev_truncated": prompt_row["prev_truncated"],
        "feedback_truncated": prompt_row["feedback_truncated"],
    }


def test_offline_replay_k3_happy_path_and_extra_preserved(tmp_path: Path) -> None:
    prompt_row = _make_k3_prompt_row("CVE-2026-0001", arm="typed", round_num=2)
    prompts_path = tmp_path / "k3.prompts.jsonl"
    prompts_path.write_text(json.dumps(prompt_row) + "\n", encoding="utf-8")
    reqs = load_prompt_jsonl(prompts_path)
    assert reqs[0].metadata["experiment"] == "w9-k3-typed-t0-r2"
    assert reqs[0].metadata["round"] == 2
    assert reqs[0].metadata["feedback_arm"] == "typed"

    out_rec = _make_k3_output_record(prompt_row, response="resp-k3")
    out_path = tmp_path / "k3_outputs.jsonl"
    out_path.write_text(json.dumps(out_rec, ensure_ascii=False) + "\n", encoding="utf-8")

    cands = OfflineReplayGenerator(out_path, strict_match=True).generate(reqs)
    assert len(cands) == 1
    cand = cands[0]
    assert cand.vuln_id == "CVE-2026-0001"
    assert cand.sample_idx == 0
    assert cand.model == "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"
    assert cand.provider == "kaggle-vllm"
    assert cand.prompt_version == "aegis-feedback-v1"
    assert cand.context_strategy == "k3-typed:taint:v2:tau90:b6000"
    assert cand.temperature == 0.0
    assert cand.seed == 0
    assert cand.response == "resp-k3"
    assert cand.extra["prompt_sha256"] == out_rec["prompt_sha256"]
    assert cand.extra["experiment"] == "w9-k3-typed-t0-r2"
    assert cand.extra["round"] == 2
    assert cand.extra["feedback_arm"] == "typed"
    assert cand.extra["top_p"] == 1.0
    assert cand.extra["max_tokens"] == 1536


def test_offline_replay_k3_rejects_round2_file_for_round3_prompt(tmp_path: Path) -> None:
    r2_prompt = _make_k3_prompt_row("CVE-2026-0001", arm="typed", round_num=2, user_content="round 2 body")
    r3_prompt = _make_k3_prompt_row("CVE-2026-0001", arm="typed", round_num=3, user_content="round 3 body")
    r3_prompts_path = tmp_path / "r3.prompts.jsonl"
    r3_prompts_path.write_text(json.dumps(r3_prompt) + "\n", encoding="utf-8")
    r3_reqs = load_prompt_jsonl(r3_prompts_path)

    r2_out_rec = _make_k3_output_record(r2_prompt, response="stale-r2")
    r2_out_path = tmp_path / "r2_outputs.jsonl"
    r2_out_path.write_text(json.dumps(r2_out_rec) + "\n", encoding="utf-8")

    with pytest.raises(GeneratorError) as exc_info:
        OfflineReplayGenerator(r2_out_path, strict_match=True).generate(r3_reqs)
    msg = str(exc_info.value)
    assert "('CVE-2026-0001', 0)" in msg
    assert "prompt_sha256" in msg

    # prompt_sha256 r3 ile esit olsa bile experiment/round farki yine yakalanir.
    sha_fn = _w9_kaggle_prompt_sha256()
    spoof_exp = dict(r2_out_rec, prompt_sha256=sha_fn(r3_prompt))
    spoof_path = tmp_path / "r2_spoof_exp.jsonl"
    spoof_path.write_text(json.dumps(spoof_exp) + "\n", encoding="utf-8")
    with pytest.raises(GeneratorError, match="experiment"):
        OfflineReplayGenerator(spoof_path, strict_match=True).generate(r3_reqs)

    spoof_round = dict(spoof_exp, experiment=r3_prompt["experiment"])
    spoof_round_path = tmp_path / "r2_spoof_round.jsonl"
    spoof_round_path.write_text(json.dumps(spoof_round) + "\n", encoding="utf-8")
    with pytest.raises(GeneratorError, match="round"):
        OfflineReplayGenerator(spoof_round_path, strict_match=True).generate(r3_reqs)


def test_offline_replay_k3_rejects_field_mismatches_and_bool_traps(tmp_path: Path) -> None:
    sha_fn = _w9_kaggle_prompt_sha256()

    def run_bad(prompt_row: dict[str, object], overrides: dict[str, object], field: str) -> None:
        prompts_path = tmp_path / "p.jsonl"
        prompts_path.write_text(json.dumps(prompt_row) + "\n", encoding="utf-8")
        reqs = load_prompt_jsonl(prompts_path)
        rec = _make_k3_output_record(prompt_row, sha_fn=sha_fn)
        rec.update(overrides)
        out_path = tmp_path / "o.jsonl"
        out_path.write_text(json.dumps(rec) + "\n", encoding="utf-8")
        with pytest.raises(GeneratorError) as exc_info:
            OfflineReplayGenerator(out_path, strict_match=True).generate(reqs)
        msg = str(exc_info.value)
        assert f"('{prompt_row['vuln_id']}', 0)" in msg
        assert field in msg
        assert "istek=" in msg and "kayit=" in msg

    base = _make_k3_prompt_row("CVE-2026-0001")
    run_bad(base, {"prompt_sha256": "0" * 64}, "prompt_sha256")
    run_bad(base, {"experiment": "w9-k3-untyped-t0-r2"}, "experiment")
    run_bad(base, {"round": 3}, "round")
    run_bad(base, {"feedback_arm": "untyped"}, "feedback_arm")
    run_bad(base, {"top_p": 0.95}, "top_p")
    run_bad(base, {"top_p": True}, "top_p")
    run_bad(base, {"max_tokens": 512}, "max_tokens")

    # Python'da True == 1 tuzagi: round=1 iken True, max_new_tokens=1 iken max_tokens=True reddedilir.
    round1_prompt = _make_k3_prompt_row("CVE-2026-0002", round_num=1)
    run_bad(round1_prompt, {"round": True}, "round")

    mt1_prompt = _make_k3_prompt_row("CVE-2026-0003", max_new_tokens=1)
    run_bad(mt1_prompt, {"max_tokens": True}, "max_tokens")

    # top_p NaN / Infinity da reddedilir.
    prompts_path = tmp_path / "p_nan.jsonl"
    prompts_path.write_text(json.dumps(base) + "\n", encoding="utf-8")
    reqs = load_prompt_jsonl(prompts_path)
    for bad_top_p in (float("nan"), float("inf")):
        rec = _make_k3_output_record(base, sha_fn=sha_fn)
        rec["top_p"] = bad_top_p
        out_path = tmp_path / "o_nan.jsonl"
        out_path.write_text(json.dumps(rec, allow_nan=True) + "\n", encoding="utf-8")
        with pytest.raises(GeneratorError) as exc_info:
            OfflineReplayGenerator(out_path, strict_match=True).generate(reqs)
        msg = str(exc_info.value)
        assert "('CVE-2026-0001', 0)" in msg and "top_p" in msg


@pytest.mark.parametrize(
    "field",
    ["temperature", "seed", "prompt_version", "context_strategy", "top_p", "max_tokens"],
)
@pytest.mark.parametrize("mode", ["missing", "null"])
def test_offline_replay_k3_rejects_missing_and_null_required_fields(
    tmp_path: Path, field: str, mode: str
) -> None:
    prompt_row = _make_k3_prompt_row("CVE-2026-0001")
    prompts_path = tmp_path / "p.jsonl"
    prompts_path.write_text(json.dumps(prompt_row) + "\n", encoding="utf-8")
    reqs = load_prompt_jsonl(prompts_path)

    rec = _make_k3_output_record(prompt_row)
    if mode == "missing":
        rec.pop(field)
    else:
        rec[field] = None
    out_path = tmp_path / "o.jsonl"
    out_path.write_text(json.dumps(rec) + "\n", encoding="utf-8")

    with pytest.raises(GeneratorError) as exc_info:
        OfflineReplayGenerator(out_path, strict_match=True).generate(reqs)
    msg = str(exc_info.value)
    assert "('CVE-2026-0001', 0)" in msg
    assert field in msg
    assert "istek=" in msg and "kayit=" in msg


@pytest.mark.parametrize("field", ["experiment", "round", "feedback_arm"])
def test_offline_replay_k3_rejects_metadata_missing_in_prompt_or_record(
    tmp_path: Path, field: str
) -> None:
    prompt_row = _make_k3_prompt_row("CVE-2026-0001")
    rec_full = _make_k3_output_record(prompt_row)

    # 1) Kayitta var ama istem metadata'sinda yok -> "istem paketinde X yok"
    prompt_without = {k: v for k, v in prompt_row.items() if k != field}
    p_no_meta = tmp_path / "p_no_meta.jsonl"
    p_no_meta.write_text(json.dumps(prompt_without) + "\n", encoding="utf-8")
    reqs_no_meta = load_prompt_jsonl(p_no_meta)
    out_full = tmp_path / "o_full.jsonl"
    out_full.write_text(json.dumps(rec_full) + "\n", encoding="utf-8")
    with pytest.raises(GeneratorError, match=f"istem paketinde {field} yok") as exc_info:
        OfflineReplayGenerator(out_full, strict_match=True).generate(reqs_no_meta)
    assert "('CVE-2026-0001', 0)" in str(exc_info.value)

    # 2) Istem metadata'sinda var ama K3 kaydinda yok -> reddedilir
    p_full = tmp_path / "p_full.jsonl"
    p_full.write_text(json.dumps(prompt_row) + "\n", encoding="utf-8")
    reqs_full = load_prompt_jsonl(p_full)
    rec_without = {k: v for k, v in rec_full.items() if k != field}
    out_no_field = tmp_path / "o_no_field.jsonl"
    out_no_field.write_text(json.dumps(rec_without) + "\n", encoding="utf-8")
    with pytest.raises(GeneratorError) as exc_info2:
        OfflineReplayGenerator(out_no_field, strict_match=True).generate(reqs_full)
    msg2 = str(exc_info2.value)
    assert "('CVE-2026-0001', 0)" in msg2 and field in msg2


def test_offline_replay_k3_extra_message_key_normalization_fails_safe(tmp_path: Path) -> None:
    # Ham istem satirinda fazladan mesaj anahtari varsa Kaggle ham satiri karmalar,
    # load_prompt_jsonl ise {"role", "content"} olarak normalize eder; bu durumda
    # K3 denetimi yanlis pozitif uretmek yerine guvenli tarafta hata vermelidir.
    prompt_row = _make_k3_prompt_row("CVE-2026-0001")
    prompt_row["messages"] = [
        {"role": "system", "content": "system"},
        {"role": "user", "content": "fix bug", "name": "extra-key"},
    ]
    prompts_path = tmp_path / "p_extra_msg_key.jsonl"
    prompts_path.write_text(json.dumps(prompt_row) + "\n", encoding="utf-8")
    reqs = load_prompt_jsonl(prompts_path)

    out_rec = _make_k3_output_record(prompt_row)
    out_path = tmp_path / "o_extra_msg_key.jsonl"
    out_path.write_text(json.dumps(out_rec) + "\n", encoding="utf-8")

    with pytest.raises(GeneratorError, match="prompt_sha256"):
        OfflineReplayGenerator(out_path, strict_match=True).generate(reqs)


def test_offline_replay_week8_backward_compat_without_prompt_sha256(tmp_path: Path) -> None:
    # Hafta 8 kaydi: prompt_sha256 yok, temperature/seed/top_p/max_tokens da yok -> eskisi gibi gecer.
    w8_path = tmp_path / "w8.jsonl"
    w8_path.write_text(
        json.dumps({"vuln_id": "V1", "sample_idx": 0, "response": "w8-ok"}) + "\n",
        encoding="utf-8",
    )
    cands = OfflineReplayGenerator(w8_path, strict_match=True).generate([_make_request("V1")])
    assert len(cands) == 1
    assert cands[0].response == "w8-ok"
    assert cands[0].temperature == 0.0
    assert cands[0].seed == 0


def test_offline_replay_k3_rejects_strict_match_false(tmp_path: Path) -> None:
    # Y2: K3 cifti tespit edildiginde strict_match=False da reddedilir.
    prompt_row = _make_k3_prompt_row("CVE-2026-0001", arm="typed", round_num=3)
    prompts_path = tmp_path / "p.jsonl"
    prompts_path.write_text(json.dumps(prompt_row) + "\n", encoding="utf-8")
    reqs = load_prompt_jsonl(prompts_path)

    good_rec = _make_k3_output_record(prompt_row, response="k3-strict-only")
    out_good = tmp_path / "o_good.jsonl"
    out_good.write_text(json.dumps(good_rec) + "\n", encoding="utf-8")
    with pytest.raises(GeneratorError, match="K3 replay strict_match=False ile yapilamaz"):
        OfflineReplayGenerator(out_good, strict_match=False).generate(reqs)

    bad_rec = _make_k3_output_record(prompt_row, response="mismatch-blocked")
    bad_rec.update({
        "prompt_sha256": "0" * 64,
        "experiment": "w9-k3-untyped-t0-r2",
        "round": 2,
        "feedback_arm": "untyped",
        "prompt_version": "other-pv",
        "context_strategy": "other-cs",
        "temperature": 0.7,
        "seed": 42,
        "top_p": 0.95,
        "max_tokens": 512,
    })
    out_bad = tmp_path / "o_bad.jsonl"
    out_bad.write_text(json.dumps(bad_rec) + "\n", encoding="utf-8")
    with pytest.raises(GeneratorError, match="K3 replay strict_match=False ile yapilamaz"):
        OfflineReplayGenerator(out_bad, strict_match=False).generate(reqs)

    # Tur 1 istemi + K3 kayit izi (ornegin yalniz k3- stratejisi) ile de strict_match=False reddedilir.
    tur1_req = _make_request("CVE-2026-0001")
    k3_trace_rec = {
        "vuln_id": "CVE-2026-0001",
        "sample_idx": 0,
        "context_strategy": "k3-typed:taint:v2:tau90:b6000",
        "response": "k3-leak",
    }
    out_trace = tmp_path / "o_trace.jsonl"
    out_trace.write_text(json.dumps(k3_trace_rec) + "\n", encoding="utf-8")
    with pytest.raises(GeneratorError, match="K3 replay strict_match=False ile yapilamaz"):
        OfflineReplayGenerator(out_trace, strict_match=False).generate([tur1_req])

    # Hafta 8 ciftinde strict_match=False davranisi eskisi gibi gecer.
    w8_rec = {
        "vuln_id": "CVE-2026-0001",
        "sample_idx": 0,
        "prompt_version": "other-pv",
        "context_strategy": "taint:v2:b6000",
        "temperature": 0.7,
        "seed": 42,
        "response": "w8-ok",
    }
    out_w8 = tmp_path / "o_w8.jsonl"
    out_w8.write_text(json.dumps(w8_rec) + "\n", encoding="utf-8")
    cands = OfflineReplayGenerator(out_w8, strict_match=False).generate([tur1_req])
    assert len(cands) == 1
    assert cands[0].response == "w8-ok"
    assert cands[0].temperature == 0.7
    assert cands[0].seed == 42


def test_offline_replay_k3_prompt_sha256_matches_kaggle_week9(tmp_path: Path) -> None:
    from aegis.generator import canonical_messages_sha256

    kaggle_sha = _w9_kaggle_prompt_sha256()
    prompt_row = _make_k3_prompt_row(
        "CVE-2026-0001",
        user_content="Turkce: şğüöçıİ — satir1\nsatir2",
    )
    # Anahtar sirasi farkli olsa da kanonik JSON karmasi esit olmali.
    prompt_row["messages"] = [
        {"content": "system", "role": "system"},
        {"content": "Turkce: şğüöçıİ — satir1\nsatir2", "role": "user"},
    ]
    prompts_path = tmp_path / "p_unicode.jsonl"
    prompts_path.write_text(json.dumps(prompt_row, ensure_ascii=False) + "\n", encoding="utf-8")
    reqs = load_prompt_jsonl(prompts_path)

    assert canonical_messages_sha256(reqs[0].messages) == kaggle_sha(prompt_row)

    out_rec = _make_k3_output_record(prompt_row, sha_fn=kaggle_sha)
    out_path = tmp_path / "o_unicode.jsonl"
    out_path.write_text(json.dumps(out_rec, ensure_ascii=False) + "\n", encoding="utf-8")
    cands = OfflineReplayGenerator(out_path, strict_match=True).generate(reqs)
    assert len(cands) == 1


def test_offline_replay_k3_raises_on_later_invalid_record(tmp_path: Path) -> None:
    """Ilk iki K3 kaydi gecerli, ucuncu kayit bozuk oldugunda generate() liste donmeden GeneratorError yukseltir."""
    p1 = _make_k3_prompt_row("CVE-2026-0001", user_content="first")
    p2 = _make_k3_prompt_row("CVE-2026-0002", user_content="second")
    p3 = _make_k3_prompt_row("CVE-2026-0003", user_content="third")
    prompts_path = tmp_path / "three.prompts.jsonl"
    prompts_path.write_text(
        "\n".join(json.dumps(p) for p in (p1, p2, p3)) + "\n",
        encoding="utf-8",
    )
    reqs = load_prompt_jsonl(prompts_path)

    o1 = _make_k3_output_record(p1, response="ok-1")
    o2 = _make_k3_output_record(p2, response="ok-2")
    o3 = _make_k3_output_record(p3, response="bad-3")
    o3["prompt_sha256"] = "f" * 64
    out_path = tmp_path / "three.outputs.jsonl"
    out_path.write_text(
        "\n".join(json.dumps(o) for o in (o1, o2, o3)) + "\n",
        encoding="utf-8",
    )

    cands = None
    with pytest.raises(GeneratorError) as exc_info:
        cands = OfflineReplayGenerator(out_path, strict_match=True).generate(reqs)
    assert cands is None
    assert "('CVE-2026-0003', 0)" in str(exc_info.value)


def _assert_k3_bad_record(
    tmp_path: Path,
    prompt_row: dict[str, object],
    rec: dict[str, object],
    field: str,
    *,
    expect_istek_kayit: bool = True,
) -> str:
    prompts_path = tmp_path / "p_bad.jsonl"
    prompts_path.write_text(json.dumps(prompt_row) + "\n", encoding="utf-8")
    reqs = load_prompt_jsonl(prompts_path)
    out_path = tmp_path / "o_bad.jsonl"
    out_path.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    with pytest.raises(GeneratorError) as exc_info:
        OfflineReplayGenerator(out_path, strict_match=True).generate(reqs)
    msg = str(exc_info.value)
    assert f"('{prompt_row['vuln_id']}', 0)" in msg
    assert field in msg
    if expect_istek_kayit:
        assert "istek=" in msg and "kayit=" in msg
    return msg


@pytest.mark.parametrize(
    ("overrides", "field"),
    [
        ({"prompt_version": "other-pv"}, "prompt_version"),
        ({"context_strategy": "k3-typed:other"}, "context_strategy"),
        ({"seed": 42}, "seed"),
        ({"seed": False}, "seed"),
        ({"temperature": False}, "temperature"),
        ({"temperature": "0.0"}, "temperature"),
        ({"prompt_version": "   \t "}, "prompt_version"),
        ({"context_strategy": "  \n "}, "context_strategy"),
    ],
)
def test_offline_replay_k3_rejects_wrong_non_null_values_and_type_traps(
    tmp_path: Path, overrides: dict[str, object], field: str
) -> None:
    prompt_row = _make_k3_prompt_row("CVE-2026-0001", temperature=0.0, seed=0)
    rec = _make_k3_output_record(prompt_row)
    rec.update(overrides)
    _assert_k3_bad_record(tmp_path, prompt_row, rec, field)


def test_offline_replay_k3_g1_mode_detection_and_metadata_rules(tmp_path: Path) -> None:
    base = _make_k3_prompt_row("CVE-2026-0001")

    # 1) K3 istegi + prompt_sha256'si silinmis kayit -> hata
    rec_no_sha = _make_k3_output_record(base)
    rec_no_sha.pop("prompt_sha256")
    msg_no_sha = _assert_k3_bad_record(tmp_path, base, rec_no_sha, "prompt_sha256")
    assert "K3 istemi icin kayitta prompt_sha256 yok" in msg_no_sha

    # 2) K3 istegi + Hafta 8 bicimli kayit -> hata
    w8_rec: dict[str, object] = {
        "vuln_id": "CVE-2026-0001",
        "sample_idx": 0,
        "response": "w8-patch",
    }
    msg_w8 = _assert_k3_bad_record(tmp_path, base, w8_rec, "prompt_sha256")
    assert "K3 istemi icin kayitta prompt_sha256 yok" in msg_w8

    # 3) Yalniz tek bir K3 metadata anahtari (experiment / round / feedback_arm) varsa da K3 kipi acilir
    for single_key in ("experiment", "round", "feedback_arm"):
        p_single = {k: v for k, v in base.items() if k not in ("experiment", "round", "feedback_arm")}
        p_single[single_key] = base[single_key]
        msg_single = _assert_k3_bad_record(tmp_path, p_single, rec_no_sha, "prompt_sha256")
        assert "K3 istemi icin kayitta prompt_sha256 yok" in msg_single

    # 4) experiment/round/feedback_arm iki tarafta da yok ama kayitta prompt_sha256 var -> hata
    p_none_meta = {k: v for k, v in base.items() if k not in ("experiment", "round", "feedback_arm")}
    rec_none_meta = _make_k3_output_record(base)
    for k in ("experiment", "round", "feedback_arm"):
        rec_none_meta.pop(k)
    _assert_k3_bad_record(tmp_path, p_none_meta, rec_none_meta, "experiment")

    for missing_both in ("experiment", "round", "feedback_arm"):
        p_miss = {k: v for k, v in base.items() if k != missing_both}
        rec_miss = _make_k3_output_record(base)
        rec_miss.pop(missing_both)
        _assert_k3_bad_record(tmp_path, p_miss, rec_miss, missing_both)

    # 5) experiment null / bosluk ve round str ("2") hem kayitta hem istekte reddedilir
    rec_exp_null = _make_k3_output_record(base)
    rec_exp_null["experiment"] = None
    _assert_k3_bad_record(tmp_path, base, rec_exp_null, "experiment")

    rec_exp_blank = _make_k3_output_record(base)
    rec_exp_blank["experiment"] = "   "
    _assert_k3_bad_record(tmp_path, base, rec_exp_blank, "experiment")

    p_exp_null = dict(base, experiment=None)
    _assert_k3_bad_record(tmp_path, p_exp_null, _make_k3_output_record(base), "experiment")

    rec_round_str = _make_k3_output_record(base)
    rec_round_str["round"] = "2"
    _assert_k3_bad_record(tmp_path, base, rec_round_str, "round")

    p_round_str = dict(base, round="2")
    _assert_k3_bad_record(tmp_path, p_round_str, _make_k3_output_record(base), "round")


def test_offline_replay_k3_g2_context_model_and_provider(tmp_path: Path) -> None:
    base = _make_k3_prompt_row("CVE-2026-0001")

    # 1) context farkli / eksik / null / bool tuzagi -> hata
    rec_diff_ctx = _make_k3_output_record(base)
    rec_diff_ctx["context"] = [["pkg/other.py", 1, 10]]
    _assert_k3_bad_record(tmp_path, base, rec_diff_ctx, "context")

    rec_bool_ctx = _make_k3_output_record(base)
    rec_bool_ctx["context"] = [["pkg/mod.py", True, 10]]
    _assert_k3_bad_record(tmp_path, base, rec_bool_ctx, "context")

    rec_no_ctx = _make_k3_output_record(base)
    rec_no_ctx.pop("context")
    _assert_k3_bad_record(tmp_path, base, rec_no_ctx, "context")

    rec_null_ctx = _make_k3_output_record(base)
    rec_null_ctx["context"] = None
    _assert_k3_bad_record(tmp_path, base, rec_null_ctx, "context")

    # 2) Python tarafinda ic tuple'li req.context, JSON ic listeleriyle eslesir
    tuple_req = GenerationRequest(
        vuln_id="CVE-2026-0001",
        prompt_version=str(base["prompt_version"]),
        context_strategy=str(base["context_strategy"]),
        context=[("pkg/mod.py", 1, 10)],
        messages=list(base["messages"]),  # type: ignore[arg-type]
        temperature=0.0,
        n=1,
        seed=0,
        max_new_tokens=1536,
        metadata={
            "experiment": base["experiment"],
            "round": base["round"],
            "feedback_arm": base["feedback_arm"],
        },
    )
    tuple_out = tmp_path / "o_tuple.jsonl"
    tuple_out.write_text(json.dumps(_make_k3_output_record(base)) + "\n", encoding="utf-8")
    tuple_cands = OfflineReplayGenerator(tuple_out, strict_match=True).generate([tuple_req])
    assert len(tuple_cands) == 1
    assert tuple_cands[0].context == [["pkg/mod.py", 1, 10]]

    # 3) model ve provider eksik / null / bos / bosluk -> hata
    for field in ("model", "provider"):
        rec_missing = _make_k3_output_record(base)
        rec_missing.pop(field)
        _assert_k3_bad_record(tmp_path, base, rec_missing, field, expect_istek_kayit=False)

        for bad_str in ("", "   ", None):
            rec_bad = _make_k3_output_record(base)
            rec_bad[field] = bad_str
            _assert_k3_bad_record(tmp_path, base, rec_bad, field, expect_istek_kayit=False)

    # 4) Mutlu yolda adayin model ve provider alani kayittaki degerle ayni
    prompts_path = tmp_path / "p_ok.jsonl"
    prompts_path.write_text(json.dumps(base) + "\n", encoding="utf-8")
    reqs = load_prompt_jsonl(prompts_path)
    custom_rec = _make_k3_output_record(base)
    custom_rec["model"] = "custom/qwen-coder-32b"
    custom_rec["provider"] = "custom-vllm"
    custom_out = tmp_path / "o_ok.jsonl"
    custom_out.write_text(json.dumps(custom_rec) + "\n", encoding="utf-8")
    cands = OfflineReplayGenerator(custom_out, strict_match=True).generate(reqs)
    assert cands[0].model == "custom/qwen-coder-32b"
    assert cands[0].provider == "custom-vllm"

    # 5) Hafta 8 dalinda "unknown"/"offline-replay" geri donusu korunur
    w8_out = tmp_path / "w8_fallback.jsonl"
    w8_out.write_text(
        json.dumps({"vuln_id": "V1", "sample_idx": 0, "response": "w8-ok"}) + "\n",
        encoding="utf-8",
    )
    w8_cands = OfflineReplayGenerator(w8_out, strict_match=True).generate([_make_request("V1")])
    assert w8_cands[0].model == "unknown"
    assert w8_cands[0].provider == "offline-replay"


def test_is_finite_real_and_public_sha256_api() -> None:
    import aegis.generator as gen_mod
    from aegis.generator import canonical_messages_sha256, is_finite_real

    assert not hasattr(gen_mod, "_canonical_messages_sha256")
    assert not hasattr(gen_mod, "_is_finite_real")

    assert is_finite_real(0) is True
    assert is_finite_real(0.0) is True
    assert is_finite_real(-3.5) is True
    assert is_finite_real(True) is False
    assert is_finite_real(False) is False
    assert is_finite_real(float("nan")) is False
    assert is_finite_real(float("inf")) is False
    assert is_finite_real(float("-inf")) is False
    assert is_finite_real(10**400) is False
    assert is_finite_real("0.0") is False
    assert is_finite_real(None) is False

    msgs = [{"role": "user", "content": "hi"}]
    assert canonical_messages_sha256(msgs) == hashlib.sha256(
        json.dumps(msgs, ensure_ascii=False, sort_keys=True).encode("utf-8")
    ).hexdigest()


def test_offline_replay_k3_y2_record_triggers_reject_tur1_mismatch(tmp_path: Path) -> None:
    """Y2: Tur 1 isteklerine dusen K3 kayit izleri gevsek Hafta 8 dalina gecemez."""
    from aegis.generator import canonical_messages_sha256

    tur1_req = _make_request("CVE-2026-0001")
    tur1_sha = canonical_messages_sha256(tur1_req.messages)

    # 1) Tur 1 bicimli istek (K3 metadata yok) + prompt_sha256'si silinmis K3 kaydi -> hata
    k3_prompt = _make_k3_prompt_row("CVE-2026-0001", arm="typed", round_num=2)
    k3_no_sha = _make_k3_output_record(k3_prompt)
    k3_no_sha.pop("prompt_sha256")
    out_no_sha = tmp_path / "k3_no_sha.jsonl"
    out_no_sha.write_text(json.dumps(k3_no_sha) + "\n", encoding="utf-8")
    with pytest.raises(GeneratorError) as exc_no_sha:
        OfflineReplayGenerator(out_no_sha, strict_match=True).generate([tur1_req])
    msg_no_sha = str(exc_no_sha.value)
    assert "prompt_sha256" in msg_no_sha
    assert "eksik" in msg_no_sha
    assert "K3 istemi icin kayitta prompt_sha256 yok" in msg_no_sha
    assert "uyusmazligi" not in msg_no_sha

    # 2) Tur 1 istek + yalniz `experiment` tasiyan kayit -> K3 kipine girer ve hata
    exp_only = {"vuln_id": "CVE-2026-0001", "sample_idx": 0, "experiment": "w9-k3-typed-t0-r2", "response": "r"}
    out_exp = tmp_path / "exp_only.jsonl"
    out_exp.write_text(json.dumps(exp_only) + "\n", encoding="utf-8")
    with pytest.raises(GeneratorError) as exc_exp:
        OfflineReplayGenerator(out_exp, strict_match=True).generate([tur1_req])
    assert "eksik" in str(exc_exp.value) and "prompt_sha256" in str(exc_exp.value)

    # Tur 1 mesaj karmasi eslesse bile `experiment` istekte eksik oldugu icin yine yakalanir
    exp_with_sha = dict(exp_only, prompt_sha256=tur1_sha)
    out_exp_sha = tmp_path / "exp_with_sha.jsonl"
    out_exp_sha.write_text(json.dumps(exp_with_sha) + "\n", encoding="utf-8")
    with pytest.raises(GeneratorError) as exc_exp_sha:
        OfflineReplayGenerator(out_exp_sha, strict_match=True).generate([tur1_req])
    msg_exp_sha = str(exc_exp_sha.value)
    assert "experiment" in msg_exp_sha
    assert "eksik" in msg_exp_sha
    assert "istem paketinde experiment yok" in msg_exp_sha
    assert "uyusmazligi" not in msg_exp_sha

    # 3) Tur 1 istek + yalniz `round` veya `feedback_arm` tasiyan kayit -> K3 kipine girer ve hata
    for single_rec_key, single_val in (("round", 2), ("feedback_arm", "typed")):
        single_rec = {"vuln_id": "CVE-2026-0001", "sample_idx": 0, single_rec_key: single_val, "response": "r"}
        out_single = tmp_path / f"only_{single_rec_key}.jsonl"
        out_single.write_text(json.dumps(single_rec) + "\n", encoding="utf-8")
        with pytest.raises(GeneratorError, match="K3 istemi icin kayitta prompt_sha256 yok"):
            OfflineReplayGenerator(out_single, strict_match=True).generate([tur1_req])

    # 4) Yalniz context_strategy "k3-typed:..." tasiyan kayit -> K3 kipine girer ve hata
    cs_only = {
        "vuln_id": "CVE-2026-0001",
        "sample_idx": 0,
        "context_strategy": "k3-typed:taint:v2:tau90:b6000",
        "response": "r",
    }
    out_cs = tmp_path / "cs_only.jsonl"
    out_cs.write_text(json.dumps(cs_only) + "\n", encoding="utf-8")
    with pytest.raises(GeneratorError) as exc_cs:
        OfflineReplayGenerator(out_cs, strict_match=True).generate([tur1_req])
    assert "K3 istemi icin kayitta prompt_sha256 yok" in str(exc_cs.value)
    assert "eksik" in str(exc_cs.value)

    # 5) Istekte K3 metadata yok ama context_strategy "k3-..." -> K3 kipine girer ve Hafta 8 kaydini reddeder
    k3_cs_req = _make_request("CVE-2026-0001", context_strategy="k3-untyped:taint:v2:tau90:b6000")
    w8_rec = {"vuln_id": "CVE-2026-0001", "sample_idx": 0, "response": "w8"}
    out_w8 = tmp_path / "w8_for_k3_cs.jsonl"
    out_w8.write_text(json.dumps(w8_rec) + "\n", encoding="utf-8")
    with pytest.raises(GeneratorError, match="K3 istemi icin kayitta prompt_sha256 yok"):
        OfflineReplayGenerator(out_w8, strict_match=True).generate([k3_cs_req])


def test_offline_replay_k3_error_message_classification(tmp_path: Path) -> None:
    """Eksik -> 'eksik', gecersiz tip/bosluk -> 'gecersiz', farkli deger -> 'uyusmazligi'."""
    base = _make_k3_prompt_row("CVE-2026-0001", temperature=0.0, seed=0)

    # Eksik alanlar "eksik" icermeli ve "uyusmazligi" icermemeli
    for missing_field in (
        "prompt_sha256",
        "experiment",
        "round",
        "feedback_arm",
        "model",
        "provider",
        "context",
        "prompt_version",
        "context_strategy",
        "temperature",
        "seed",
        "top_p",
        "max_tokens",
    ):
        rec = _make_k3_output_record(base)
        rec.pop(missing_field)
        msg = _assert_k3_bad_record(
            tmp_path,
            base,
            rec,
            missing_field,
            expect_istek_kayit=missing_field not in ("model", "provider"),
        )
        assert "eksik" in msg, f"{missing_field} eksik iletisi 'eksik' icermiyor: {msg!r}"
        assert "uyusmazligi" not in msg, f"{missing_field} eksik iletisi 'uyusmazligi' icermemeli: {msg!r}"

    # Gecersiz tip veya bos string "gecersiz" icermeli ve "uyusmazligi" icermemeli
    invalid_cases = [
        ("prompt_sha256", None, True),
        ("prompt_sha256", 123, True),
        ("experiment", "   ", True),
        ("round", "2", True),
        ("round", True, True),
        ("feedback_arm", None, True),
        ("model", 123, False),
        ("provider", "   ", False),
        ("context", "not-a-list", True),
        ("prompt_version", None, True),
        ("context_strategy", "  ", True),
        ("temperature", False, True),
        ("seed", False, True),
        ("top_p", True, True),
        ("max_tokens", True, True),
    ]
    for field, bad_val, has_istek_kayit in invalid_cases:
        rec = _make_k3_output_record(base)
        rec[field] = bad_val
        msg = _assert_k3_bad_record(
            tmp_path, base, rec, field, expect_istek_kayit=has_istek_kayit
        )
        assert "gecersiz" in msg, f"{field}={bad_val!r} gecersiz iletisi 'gecersiz' icermiyor: {msg!r}"
        assert "uyusmazligi" not in msg, f"{field}={bad_val!r} 'uyusmazligi' icermemeli: {msg!r}"

    # Deger farkliliginda "uyusmazligi" korunur
    mismatch_cases = [
        ("prompt_sha256", "0" * 64),
        ("experiment", "w9-k3-untyped-t0-r2"),
        ("round", 3),
        ("feedback_arm", "untyped"),
        ("context", [["pkg/other.py", 1, 10]]),
        ("prompt_version", "other-pv"),
        ("context_strategy", "k3-typed:other"),
        ("temperature", 0.7),
        ("seed", 42),
        ("top_p", 0.95),
        ("max_tokens", 512),
    ]
    for field, diff_val in mismatch_cases:
        rec = _make_k3_output_record(base)
        rec[field] = diff_val
        msg = _assert_k3_bad_record(tmp_path, base, rec, field)
        assert "uyusmazligi" in msg, f"{field} deger farkinda 'uyusmazligi' icermeli: {msg!r}"


def _make_k3_api_output_record(
    prompt_row: dict[str, object],
    *,
    response: str = "astra-patch",
) -> dict[str, object]:
    rec = _make_k3_output_record(prompt_row, response=response)
    rec.update({
        "model": "openai/gpt-6.2-astra",
        "provider": "openrouter-openai",
        "route": "openrouter",
        "temperature": None,
        "top_p": None,
        "seed": None,
        "max_tokens": 64000,
        "max_completion_tokens": 64000,
        "reasoning_effort": "medium",
    })
    return rec


def test_offline_replay_k3_astra_api_happy_path(tmp_path: Path) -> None:
    """2026-12-05 dar istisnasi: gecerli Astra API K3 kaydi kabul edilir ve istekteki temperature/seed korunur."""
    prompt_row = _make_k3_prompt_row(
        "CVE-2026-0001",
        arm="typed",
        round_num=2,
        temperature=0.0,
        seed=0,
        max_new_tokens=1536,
    )
    # H12A-2: dar istisna yalniz `w12-k3-` onekli deneyde gecerli.
    prompt_row["experiment"] = "w12-k3-typed-gpt-r2"
    prompts_path = tmp_path / "astra_k3.prompts.jsonl"
    prompts_path.write_text(json.dumps(prompt_row) + "\n", encoding="utf-8")
    reqs = load_prompt_jsonl(prompts_path)

    out_rec = _make_k3_api_output_record(prompt_row, response="resp-astra-k3")
    out_path = tmp_path / "astra_k3_outputs.jsonl"
    out_path.write_text(json.dumps(out_rec, ensure_ascii=False) + "\n", encoding="utf-8")

    cands = OfflineReplayGenerator(out_path, strict_match=True).generate(reqs)
    assert len(cands) == 1
    cand = cands[0]
    assert cand.provider == "openrouter-openai"
    assert cand.model == "openai/gpt-6.2-astra"
    assert cand.temperature == 0.0
    assert cand.seed == 0
    assert cand.response == "resp-astra-k3"
    assert cand.extra["route"] == "openrouter"
    assert cand.extra["top_p"] is None
    assert cand.extra["max_tokens"] == 64000
    assert cand.extra["max_completion_tokens"] == 64000
    assert cand.extra["reasoning_effort"] == "medium"


@pytest.mark.parametrize(
    ("action", "field", "value"),
    [
        ("set", "temperature", 0.7),
        ("set", "temperature", 0.0),
        ("set", "temperature", False),
        ("pop", "temperature", None),
        ("set", "seed", 0),
        ("set", "seed", False),
        ("pop", "seed", None),
        ("set", "top_p", 1.0),
        ("pop", "top_p", None),
        ("set", "max_tokens", 1536),
        ("set", "max_tokens", True),
        ("set", "max_tokens", 64000.0),
        ("pop", "max_tokens", None),
        ("set", "max_completion_tokens", 1536),
        ("set", "max_completion_tokens", True),
        ("pop", "max_completion_tokens", None),
        ("set", "reasoning_effort", "high"),
        ("set", "reasoning_effort", None),
        ("pop", "reasoning_effort", None),
    ],
)
def test_offline_replay_k3_astra_api_rejects_bad_sampling_tokens_and_reasoning(
    tmp_path: Path,
    action: str,
    field: str,
    value: object,
) -> None:
    prompt_row = _make_k3_prompt_row(
        "CVE-2026-0001",
        temperature=0.0,
        seed=0,
        max_new_tokens=1536,
    )
    rec = _make_k3_api_output_record(prompt_row)
    if action == "pop":
        rec.pop(field)
    else:
        rec[field] = value
    _assert_k3_bad_record(tmp_path, prompt_row, rec, field)


def test_offline_replay_k3_api_exception_requires_both_provider_and_route_exact_str(
    tmp_path: Path,
) -> None:
    prompt_row = _make_k3_prompt_row("CVE-2026-0001", temperature=0.0, seed=0, max_new_tokens=1536)

    # 1) provider="openrouter-openai" ama route yok -> mevcut kural (ornekleme None -> hata)
    rec_no_route = _make_k3_api_output_record(prompt_row)
    rec_no_route.pop("route")
    _assert_k3_bad_record(tmp_path, prompt_row, rec_no_route, "temperature")

    # 2) provider="openrouter-openai" ama route None / baska deger / int -> mevcut kural
    for bad_route in (None, "direct", 123):
        rec_bad_route = _make_k3_api_output_record(prompt_row)
        rec_bad_route["route"] = bad_route
        _assert_k3_bad_record(tmp_path, prompt_row, rec_bad_route, "temperature")

    # 3) provider="kaggle-vllm", route="openrouter" -> mevcut kural (None -> hata)
    rec_kaggle_with_route = _make_k3_api_output_record(prompt_row)
    rec_kaggle_with_route["provider"] = "kaggle-vllm"
    _assert_k3_bad_record(tmp_path, prompt_row, rec_kaggle_with_route, "temperature")

    # 4) Str alt sinifinda bile yalniz tam str API kolu sayilir
    from aegis.generator import _is_k3_api_row

    class _StrSub(str):
        pass

    assert _is_k3_api_row({"provider": "openrouter-openai", "route": "openrouter"}) is True
    assert _is_k3_api_row({"provider": _StrSub("openrouter-openai"), "route": "openrouter"}) is False
    assert _is_k3_api_row({"provider": "openrouter-openai", "route": _StrSub("openrouter")}) is False


def test_offline_replay_k3_kaggle_regression_and_api_core_matches_still_strict(
    tmp_path: Path,
) -> None:
    prompt_row = _make_k3_prompt_row("CVE-2026-0001", arm="typed", round_num=2)
    prompts_path = tmp_path / "k3_reg.prompts.jsonl"
    prompts_path.write_text(json.dumps(prompt_row) + "\n", encoding="utf-8")
    reqs = load_prompt_jsonl(prompts_path)

    # Kaggle K3 kaydi mevcut kuralla gecmeyi surdurur
    kaggle_rec = _make_k3_output_record(prompt_row, response="kaggle-ok")
    kaggle_out = tmp_path / "kaggle_reg.jsonl"
    kaggle_out.write_text(json.dumps(kaggle_rec) + "\n", encoding="utf-8")
    kaggle_cands = OfflineReplayGenerator(kaggle_out, strict_match=True).generate(reqs)
    assert len(kaggle_cands) == 1
    assert kaggle_cands[0].provider == "kaggle-vllm"
    assert kaggle_cands[0].response == "kaggle-ok"

    # API kolunda prompt_sha256 ve metadata/eslesme denetimleri gevsetilmez
    for field, bad_val in (
        ("prompt_sha256", "0" * 64),
        ("feedback_arm", "untyped"),
        ("experiment", "w12-k3-untyped-gpt-r2"),
        ("round", 3),
        ("prompt_version", "other-pv"),
        ("context_strategy", "k3-typed:other"),
        ("context", [["pkg/other.py", 1, 10]]),
    ):
        api_rec = _make_k3_api_output_record(prompt_row)
        api_rec[field] = bad_val
        _assert_k3_bad_record(tmp_path, prompt_row, api_rec, field)


# --- H12A-2: Astra API K3 dar istisnasi deney adina (`w12-k3-` oneki) baglidir ---

_ASTRA_K3_EXPERIMENT = "w12-k3-typed-gpt-r2"


def _make_astra_k3_prompt_row(**kwargs: object) -> dict[str, object]:
    row = _make_k3_prompt_row("CVE-2026-0001", temperature=0.0, seed=0, max_new_tokens=1536, **kwargs)
    row["experiment"] = _ASTRA_K3_EXPERIMENT
    return row


def test_offline_replay_k3_astra_api_accepted_with_w12_k3_experiment(tmp_path: Path) -> None:
    prompt_row = _make_astra_k3_prompt_row()
    prompts_path = tmp_path / "astra_w12.prompts.jsonl"
    prompts_path.write_text(json.dumps(prompt_row) + "\n", encoding="utf-8")
    reqs = load_prompt_jsonl(prompts_path)
    assert reqs[0].metadata["experiment"] == _ASTRA_K3_EXPERIMENT

    out_rec = _make_k3_api_output_record(prompt_row, response="resp-w12")
    assert out_rec["experiment"] == _ASTRA_K3_EXPERIMENT
    out_path = tmp_path / "astra_w12.jsonl"
    out_path.write_text(json.dumps(out_rec) + "\n", encoding="utf-8")

    cands = OfflineReplayGenerator(out_path, strict_match=True).generate(reqs)
    assert len(cands) == 1
    assert cands[0].provider == "openrouter-openai"
    assert cands[0].response == "resp-w12"
    # K3 kipinde aday metadatasi eskisi gibi istekten doldurulur (davranis degismedi).
    assert cands[0].temperature == 0.0
    assert cands[0].seed == 0


@pytest.mark.parametrize(
    "experiment",
    [
        "w9-k3-typed-t0-r2",
        "w12-gpt-taint-v2-r1",
        "x-w12-k3-typed-gpt-r2",
        "W12-K3-typed-gpt-r2",
        "w12-k3",
    ],
)
def test_offline_replay_k3_astra_api_rejected_outside_w12_k3_experiment(
    tmp_path: Path,
    experiment: str,
) -> None:
    prompt_row = _make_astra_k3_prompt_row()
    prompt_row["experiment"] = experiment
    rec = _make_k3_api_output_record(prompt_row)
    assert rec["experiment"] == experiment
    msg = _assert_k3_bad_record(tmp_path, prompt_row, rec, "experiment")
    assert "Offline replay experiment gecersiz" in msg
    assert "'w12-k3-' onekli deneyde kabul edilir" in msg
    assert f"kayit={experiment!r}" in msg
    # Sessizce H9 dalina dusmedi: H9 dalinin temperature iletisi yok.
    assert "temperature" not in msg


@pytest.mark.parametrize("experiment", ["w9-k3-typed-t0-r2", _ASTRA_K3_EXPERIMENT])
def test_offline_replay_k3_kaggle_row_with_astra_values_rejected(
    tmp_path: Path,
    experiment: str,
) -> None:
    """H9 (`kaggle-vllm`) K3 kaydina Astra degerleri verilince H9 kurali reddeder; onek de acmaz."""
    prompt_row = _make_astra_k3_prompt_row()
    prompt_row["experiment"] = experiment
    rec = _make_k3_api_output_record(prompt_row)
    rec["provider"] = "kaggle-vllm"
    rec.pop("route")
    msg = _assert_k3_bad_record(tmp_path, prompt_row, rec, "temperature")
    assert "Offline replay temperature gecersiz" in msg
    assert "istek=0.0, kayit=None" in msg

    # temperature duzeltilse bile seed None ve 64000 tavanlari H9 kuraliyla reddedilir.
    rec_seed = dict(rec, temperature=0.0)
    msg_seed = _assert_k3_bad_record(tmp_path, prompt_row, rec_seed, "seed")
    assert "Offline replay seed gecersiz" in msg_seed
    rec_tok = dict(rec, temperature=0.0, seed=0, top_p=1.0)
    msg_tok = _assert_k3_bad_record(tmp_path, prompt_row, rec_tok, "max_tokens")
    assert "Offline replay max_tokens uyusmazligi" in msg_tok
    assert "istek=1536, kayit=64000" in msg_tok


# --- H12A-5: K3 disi (Tur 1) replay ---

_POP = object()

def _make_tur1_api_record(provider: str, **overrides: object) -> dict[str, object]:
    req = _make_request()
    rec: dict[str, object] = {
        "vuln_id": req.vuln_id,
        "sample_idx": 0,
        "model": "openai/gpt-6.2-astra",
        "provider": provider,
        "prompt_version": req.prompt_version,
        "context_strategy": req.context_strategy,
        "context": req.context,
        "temperature": None,
        "top_p": None,
        "seed": None,
        "max_completion_tokens": 64000,
        "max_tokens": 64000,
        "reasoning_effort": "medium",
        "response": "tur1-resp",
    }
    if provider == "openrouter-openai":
        rec["route"] = "openrouter"
    rec.update(overrides)
    return rec


def _replay_one(tmp_path: Path, rec: dict[str, object], *, strict_match: bool = True) -> GeneratedCandidate:
    path = tmp_path / "tur1.jsonl"
    path.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    cands = OfflineReplayGenerator(path, strict_match=strict_match).generate([_make_request()])
    assert len(cands) == 1
    return cands[0]


def _replay_err(tmp_path: Path, rec: dict[str, object]) -> str:
    path = tmp_path / "tur1_bad.jsonl"
    path.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    with pytest.raises(GeneratorError) as exc_info:
        OfflineReplayGenerator(path, strict_match=True).generate([_make_request()])
    return str(exc_info.value)


def test_offline_replay_tur1_astra_null_sampling_accepted(tmp_path: Path) -> None:
    # OpenRouter rotasi (provider + route) ve dogrudan OpenAI rotasi (route alani yok).
    direct = _make_tur1_api_record("openai-api")
    assert "route" not in direct
    for rec in (_make_tur1_api_record("openrouter-openai"), direct):
        cand = _replay_one(tmp_path, rec)
        assert cand.provider == rec["provider"]
        assert cand.response == "tur1-resp"
        # Aday metadatasi eskisi gibi istekten doldurulur (API betik testleri buna dayanir).
        assert cand.temperature == 0.0
        assert cand.seed == 0


@pytest.mark.parametrize("provider", ["openrouter-deepseek", "deepseek-api"])
def test_offline_replay_tur1_deepseek_record_forms_accepted(tmp_path: Path, provider: str) -> None:
    # `generate_api_deepseek.py` t0 kolu: temperature=0.0, seed=None, reasoning_effort yok.
    t0 = _make_tur1_api_record(provider, temperature=0.0)
    t0.pop("reasoning_effort")
    cand_t0 = _replay_one(tmp_path, t0)
    assert cand_t0.temperature == 0.0
    assert cand_t0.seed == 0

    # high kolu: temperature=None, seed=None, reasoning_effort="high".
    high = _make_tur1_api_record(provider, reasoning_effort="high")
    cand_high = _replay_one(tmp_path, high)
    assert cand_high.temperature == 0.0
    assert cand_high.seed == 0


@pytest.mark.parametrize(
    ("provider", "overrides", "field"),
    [
        ("kaggle-vllm", {"temperature": 0.0, "seed": None}, "seed"),
        ("kaggle-vllm", {"temperature": None, "seed": 0}, "temperature"),
        ("openrouter-openai", {"route": _POP}, "temperature"),
        ("openrouter-openai", {"route": None}, "temperature"),
        ("openrouter-openai", {"route": "openai"}, "temperature"),
        ("openai-api", {"reasoning_effort": _POP}, "temperature"),
        ("openai-api", {"reasoning_effort": "high", "temperature": 0.0}, "seed"),
        ("deepseek-api", {"reasoning_effort": "medium", "seed": 0}, "temperature"),
        ("deepseek-api", {"reasoning_effort": _POP, "seed": 0}, "temperature"),
        ("openrouter-deepseek", {"reasoning_effort": "medium", "seed": 0}, "temperature"),
        ("openrouter-deepseek", {"reasoning_effort": None, "seed": 0}, "temperature"),
        ("kaggle-vllm", {"route": "openrouter", "temperature": None, "seed": 0}, "temperature"),
    ],
)
def test_offline_replay_tur1_null_sampling_rejected_outside_api_arms(
    tmp_path: Path,
    provider: str,
    overrides: dict[str, object],
    field: str,
) -> None:
    rec = _make_tur1_api_record(provider)
    for k, v in overrides.items():
        if v is _POP:
            rec.pop(k)
        else:
            rec[k] = v
    msg = _replay_err(tmp_path, rec)
    assert f"Offline replay {field} gecersiz" in msg
    assert "kayitta None yalniz" in msg
    assert "('CVE-2026-0001', 0)" in msg
    assert "istek=" in msg and "kayit=None" in msg


def test_offline_replay_tur1_null_sampling_non_strict_keeps_old_fill(tmp_path: Path) -> None:
    # strict_match=False eski davranisi korur: None kabul edilir ve istekten doldurulur.
    rec = _make_tur1_api_record("kaggle-vllm")
    cand = _replay_one(tmp_path, rec, strict_match=False)
    assert cand.temperature == 0.0
    assert cand.seed == 0


def test_offline_replay_tur1_astra_non_null_sampling_still_compared(tmp_path: Path) -> None:
    msg = _replay_err(tmp_path, _make_tur1_api_record("openrouter-openai", temperature=0.7))
    assert "Offline replay temperature uyusmazligi" in msg
    msg_seed = _replay_err(tmp_path, _make_tur1_api_record("openrouter-openai", seed=3))
    assert "Offline replay seed uyusmazligi" in msg_seed


def test_offline_replay_tur1_record_with_prompt_sha256_is_checked(tmp_path: Path) -> None:
    """Tur 1 istegine `prompt_sha256` tasiyan kayit K3 kipine yonlenir ve karma siki denetlenir."""
    from aegis.generator import canonical_messages_sha256

    req = _make_request()
    want_sha = canonical_messages_sha256(req.messages)

    # Uyusmazlik -> karma hatasi (ilk denetim).
    bad = _make_tur1_api_record("openrouter-openai", prompt_sha256="0" * 64)
    msg_bad = _replay_err(tmp_path, bad)
    assert "Offline replay prompt_sha256 uyusmazligi" in msg_bad
    assert f"istek={want_sha!r}" in msg_bad

    # Esit karma da tek basina yetmez: K3 metadatasi olmayan istek/kayit reddedilir
    # (mevcut G1 kurali, bkz. test_offline_replay_k3_g1_mode_detection_and_metadata_rules).
    good = _make_tur1_api_record("openrouter-openai", prompt_sha256=want_sha)
    msg_good = _replay_err(tmp_path, good)
    assert "prompt_sha256" not in msg_good
    assert "experiment eksik" in msg_good

    # Karmasiz gercek Tur 1 Astra kaydi kabul edilir.
    assert _replay_one(tmp_path, _make_tur1_api_record("openrouter-openai")).response == "tur1-resp"


