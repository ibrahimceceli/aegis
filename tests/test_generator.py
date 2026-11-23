"""Hafta 8 yama uretici katmani, OpenAI-uyumlu istemci, tam-kaynak diff cikarici
ve Kaggle Hafta 8 betigi testleri (tamami `tmp_path` sentetik verisiyle)."""
from __future__ import annotations

import ast
import hashlib
import http.client
import io
import json
import os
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
    for field in ("evidence_arm", "evidence_selector", "evidence_budget", "evidence_tau_q", "budget_trimmed"):
        assert field in str_literals


def _install_fake_vllm(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_vllm = types.ModuleType("vllm")

    class _SamplingParams:
        def __init__(self, **kwargs) -> None:
            self.kwargs = kwargs

    fake_vllm.SamplingParams = _SamplingParams  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "vllm", fake_vllm)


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
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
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
    runpy.run_path(str(ROOT / "kaggle" / "generate_week8.py"), init_globals={"llm": fake_llm})

    # Cikti dosyasi gecerli JSONL olmali ve sample_idx 0..3 tam olmali (0 yinelenmemeli!)
    reqs = load_prompt_jsonl(data_dir / "aegis_evidence_v1_taint_v2_b6000.jsonl", n=4, temperature=0.7, seed=0)
    cands = OfflineReplayGenerator(partial_out).generate(reqs)
    assert [c.sample_idx for c in cands] == [0, 1, 2, 3]
    assert cands[0].response == "pre-existing-0"

    t0_out = out_dir / "outputs_aegis_evidence_v1_taint_v2_b6000_t0.jsonl"
    t0_reqs = load_prompt_jsonl(data_dir / "aegis_evidence_v1_taint_v2_b6000.jsonl", n=1, temperature=0.0, seed=0)
    t0_cands = OfflineReplayGenerator(t0_out).generate(t0_reqs)
    assert t0_cands[0].extra["evidence_tau_q"] == 90
    assert t0_cands[0].extra["budget_trimmed"] is False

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
