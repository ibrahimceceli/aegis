"""Hafta 10 Kaggle uretim betigi, naive istemler ve kilavuz testleri."""
from __future__ import annotations

import ast
import hashlib
import importlib
import json
import re
import sys
import types
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
KAGGLE_W10 = ROOT / "kaggle" / "generate_week10.py"
RUNBOOK_W10 = ROOT / "docs" / "AEGIS_hafta10_kosu.md"
PROMPTS_DIR = ROOT / "data" / "prompts"
RESULTS_W10 = ROOT / "data" / "results" / "evidence_prompts_w10"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import agent_a1 as A1  # noqa: E402
from aegis import pipeline as PL  # noqa: E402
from aegis.generator import OfflineReplayGenerator, canonical_messages_sha256  # noqa: E402


# ---- 1. AST ve sizdirmazlik kontrolleri ------------------------------------

def test_kaggle_generate_week10_ast_leakage_guard() -> None:
    source = KAGGLE_W10.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(KAGGLE_W10))

    str_literals = [
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    ]
    names = [node.id for node in ast.walk(tree) if isinstance(node, ast.Name)]
    names += [node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)]

    forbidden_tokens = (
        "data/variants",
        "variants/",
        "payload_expr",
        "pv/",
        "patches/",
        "eval.log",
        "run.log",
        "run_log_tail",
        "aegis.db",
        "fixed/",
        "/fixed",
        "is_test=1",
        "oracle_kind",
        "evaluations",
        "n_defended",
        "n_accepted",
    )
    for tok in forbidden_tokens:
        assert tok not in source, f"Yasakli dizge kaynakta geciyor: {tok!r}"
        assert not any(tok in lit for lit in str_literals), f"Yasakli AST sabiti: {tok!r}"
    assert not any(".env" in lit for lit in str_literals), "Yasakli '.env' AST sabiti"
    assert not re.search(r"(?<![A-Za-z0-9_])\.env(?![A-Za-z0-9_])", source), "Yasakli '.env' referansi"
    for name in names:
        low = name.lower()
        assert "payload" not in low and "variant" not in low and name != "pgs"

    expected_literals = {
        "w10-loc-naive-t0",
        "w10-taint-naive-t0",
        "w10-agent-a1-t0",
        "w10-agent-a1-t0-p2",
        "agent_a1_p2",
        "aegis_evidence_v1_loc_naive_b6000.jsonl",
        "aegis_evidence_v1_taint_naive_b6000.jsonl",
        "0.34.0",
        "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ",
        "vllm_version",
        "torch_version",
        "model_revision",
        "/kaggle/input",
    }
    assert expected_literals.issubset(set(str_literals))
    # Naive kayitlara `prompt_sha256` yazilmamali (OfflineReplayGenerator K3 kipini tetikler).
    assert "input_prompt_sha256" in str_literals


def test_runbook_week10_zero_percent_and_flags() -> None:
    text = RUNBOOK_W10.read_text(encoding="utf-8")
    assert text.strip()
    assert "%" not in text, "docs/AEGIS_hafta10_kosu.md icinde '%' karakteri yasak"
    for required in (
        "check_rq2_rq3_inputs.py --check-git",
        "build_evidence_prompts.py",
        "loc:naive:6000,taint:naive:6000",
        "run_agent_a1.py build-prompts",
        "run_agent_a1.py check-outputs",
        "kaggle/generate_week10.py",
        "run_aegis_pipeline.py prepare",
        "run_aegis_pipeline.py generate",
        "--provider replay",
        "--oracle-version v2.1",
        "run_aegis_pipeline.py stage-eval",
        "run_mvp_eval.sh",
        "run_aegis_pipeline.py ingest-eval",
        "run_aegis_pipeline.py report",
        "AEGIS_W10_ARMS",
        "agent_a1_p2",
        "w10-agent-a1-t0-p2",
        "check_outputs_w10_p2.json",
    ):
        assert required in text, f"Kilavuzda eksik bolum/komut: {required}"


# ---- 2. Hafta 10 naive istem paketi sema dogrulamasi -----------------------

def test_week10_naive_prompt_artifacts_schema() -> None:
    loc_p = PROMPTS_DIR / "aegis_evidence_v1_loc_naive_b6000.jsonl"
    taint_p = PROMPTS_DIR / "aegis_evidence_v1_taint_naive_b6000.jsonl"
    sum_p = RESULTS_W10 / "summary.tsv"
    meta_p = RESULTS_W10 / "meta.tsv"
    for p in (loc_p, taint_p, sum_p, meta_p):
        assert p.is_file(), f"Eksik Week 10 cikti dosyasi: {p}"

    usable = set(A1.load_usable_ids(ROOT / "data" / "scan" / "usable32.txt"))
    assert len(usable) == 32

    for path, arm, want_empty_vids in (
        (loc_p, "loc", {"CVE-2023-30608"}),
        (taint_p, "taint", None),
    ):
        rows = [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(rows) == 32
        assert {r["vuln_id"] for r in rows} == usable
        empty_vids = set()
        for r in rows:
            assert r["prompt_version"] == "aegis-evidence-v1"
            assert r["evidence_arm"] == arm
            assert r["evidence_selector"] == "naive"
            assert r["evidence_budget"] == 6000
            assert r["max_new_tokens"] == 1536
            assert r["est_prompt_tokens"] <= 6656
            assert r["context_strategy"] in {f"{arm}:naive:b6000", "empty"}
            if r["context_strategy"] == "empty":
                empty_vids.add(r["vuln_id"])
                assert r["context"] == []
            assert isinstance(r["messages"], list) and len(r["messages"]) == 2
        if want_empty_vids is not None:
            assert empty_vids == want_empty_vids
        else:
            assert len(empty_vids) == 17


# ---- 3. Mock vLLM yardimcilari ve tam A1 + naive entegrasyon testi ---------

def _install_fake_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    vllm_version: str = "0.34.0",
    torch_version: str = "2.5.1+cu124",
    revision: str = "rev-w10-test-001",
) -> type:
    fake_vllm = types.ModuleType("vllm")

    class _SamplingParams:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs

    fake_vllm.SamplingParams = _SamplingParams  # type: ignore[attr-defined]
    fake_vllm.__version__ = vllm_version  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "vllm", fake_vllm)

    fake_torch = types.ModuleType("torch")
    fake_torch.__version__ = torch_version  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "torch", fake_torch)

    hf_hub = tmp_path / "hf_hub"
    ref_dir = hf_hub / "models--Qwen--Qwen2.5-Coder-32B-Instruct-AWQ" / "refs"
    ref_dir.mkdir(parents=True, exist_ok=True)
    (ref_dir / "main").write_text(revision + "\n", encoding="utf-8")
    monkeypatch.setenv("HF_HUB_CACHE", str(hf_hub))
    return _SamplingParams


class _FakeTokenizer:
    def apply_chat_template(self, messages: Any, tokenize: bool = False, add_generation_prompt: bool = True) -> str:
        del tokenize, add_generation_prompt
        return "\n".join(f"{m['role']}: {m['content']}" for m in messages)

    def encode(self, text: str) -> list[int]:
        return list(range(max(1, len(text.split()))))


class _FakeLLM:
    def __init__(self, *, response_fn: Any = None, max_new_tokens: int = 1536) -> None:
        self.calls: list[tuple[list[str], list[Any]]] = []
        self.response_fn = response_fn
        self.max_new_tokens = max_new_tokens

    def get_tokenizer(self) -> _FakeTokenizer:
        return _FakeTokenizer()

    def generate(self, prompts: list[str], params: list[Any]) -> list[Any]:
        self.calls.append((list(prompts), list(params)))
        tok = self.get_tokenizer()
        outs = []
        for p, sp in zip(prompts, params):
            if self.response_fn is not None:
                text, finish_reason = self.response_fn(p, sp)
            else:
                text = (
                    "### FILE: pkg/app.py\n"
                    "<<<<<<< SEARCH\n"
                    "    return user_val\n"
                    "=======\n"
                    "    return str(user_val)\n"
                    ">>>>>>> REPLACE\n"
                )
                finish_reason = "stop"
            token_ids = (
                list(range(self.max_new_tokens))
                if finish_reason == "length"
                else list(range(max(1, len(text.split()))))
            )
            pt_ids = tok.encode(p)
            item = types.SimpleNamespace(text=text, token_ids=token_ids, finish_reason=finish_reason)
            outs.append(types.SimpleNamespace(outputs=[item], prompt_token_ids=pt_ids))
        return outs


def _make_synthetic_bundle(tmp_path: Path) -> dict[str, Any]:
    data_dir = tmp_path / "kaggle_input"
    src_dir = data_dir / "src"
    adv_dir = data_dir / "advisories"
    adv_dir.mkdir(parents=True, exist_ok=True)
    src_dir.mkdir(parents=True, exist_ok=True)

    vids = ["CVE-TEST-0001", "CVE-TEST-0002"]
    (data_dir / "usable32.txt").write_text("\n".join(vids) + "\n", encoding="utf-8", newline="\n")

    app_code = "def handle(user_val):\n    return user_val\n"
    test_code = "SECRET_TEST_TOKEN = 'must_never_be_exposed'\n"

    manifest_rows = ["vuln_id\tpath\tsha256\tn_lines\tis_test\tis_vendor"]
    for vid in vids:
        app_path = src_dir / vid / "pkg" / "app.py"
        app_path.parent.mkdir(parents=True, exist_ok=True)
        app_bytes = app_code.encode("utf-8")
        app_path.write_bytes(app_bytes)
        manifest_rows.append(
            f"{vid}\tpkg/app.py\t{hashlib.sha256(app_bytes).hexdigest()}\t2\t0\t0"
        )
        # is_test=1 dosyasi diskte olsa bile allowlist disinda kalmali.
        tst_path = src_dir / vid / "tests" / "test_app.py"
        tst_path.parent.mkdir(parents=True, exist_ok=True)
        tst_bytes = test_code.encode("utf-8")
        tst_path.write_bytes(tst_bytes)
        manifest_rows.append(
            f"{vid}\ttests/test_app.py\t{hashlib.sha256(tst_bytes).hexdigest()}\t1\t1\t0"
        )
        (adv_dir / f"{vid}.json").write_text(
            json.dumps({"summary": f"Bug in {vid}", "database_specific": {"cwe_ids": ["CWE-79"]}}),
            encoding="utf-8",
        )
    (src_dir / "manifest.tsv").write_text("\n".join(manifest_rows) + "\n", encoding="utf-8", newline="\n")

    for arm_name, fname in (
        ("loc", "aegis_evidence_v1_loc_naive_b6000.jsonl"),
        ("taint", "aegis_evidence_v1_taint_naive_b6000.jsonl"),
    ):
        lines = []
        for idx, vid in enumerate(vids):
            is_empty = arm_name == "taint" and idx == 1
            rec = {
                "vuln_id": vid,
                "prompt_version": "aegis-evidence-v1",
                "context_strategy": "empty" if is_empty else f"{arm_name}:naive:b6000",
                "context": [] if is_empty else [["pkg/app.py", 1, 2]],
                "est_prompt_tokens": 50,
                "max_new_tokens": 1536,
                "messages": [
                    {"role": "system", "content": "Repair the vulnerability."},
                    {"role": "user", "content": f"Fix {vid}"},
                ],
                "evidence_arm": arm_name,
                "evidence_selector": "naive",
                "evidence_budget": 6000,
                "evidence_tau_q": None,
                "budget_trimmed": False,
            }
            lines.append(json.dumps(rec))
        (data_dir / fname).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    return {"data_dir": data_dir, "src_dir": src_dir, "adv_dir": adv_dir, "vids": vids}


def test_week10_rejects_paths_outside_kaggle_input_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sampling_cls = _install_fake_env(monkeypatch, tmp_path)
    gw10 = importlib.import_module("kaggle.generate_week10")
    fx = _make_synthetic_bundle(tmp_path)
    out_dir = tmp_path / "working"

    with pytest.raises(RuntimeError, match="izin verilen girdi koku disinda"):
        gw10.run_week10(
            llm=_FakeLLM(),
            data_dir=fx["data_dir"],
            out_dir=out_dir,
            arms=("loc_naive",),
            sampling_params_cls=sampling_cls,
        )


def test_week10_rejects_non_034_vllm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sampling_cls = _install_fake_env(monkeypatch, tmp_path, vllm_version="0.33.0")
    gw10 = importlib.import_module("kaggle.generate_week10")
    fx = _make_synthetic_bundle(tmp_path)
    with pytest.raises(RuntimeError, match="0.34.0"):
        gw10.run_week10(
            llm=_FakeLLM(),
            data_dir=fx["data_dir"],
            out_dir=tmp_path / "working",
            arms=("loc_naive",),
            require_input_prefix=fx["data_dir"],
            sampling_params_cls=sampling_cls,
        )


def test_week10_end_to_end_mock_vllm_naive_and_a1_with_resume_and_replay(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sampling_cls = _install_fake_env(monkeypatch, tmp_path)
    gw10 = importlib.import_module("kaggle.generate_week10")
    fx = _make_synthetic_bundle(tmp_path)
    out_dir = tmp_path / "working"
    out_dir.mkdir()

    # A1 cok-adimli sahte yanit ureticisi (CVE-1: test yasak denemesi + read + yama; CVE-2: dogrudan yama)
    step_state: dict[str, int] = {"CVE-TEST-0001": 0, "CVE-TEST-0002": 0}
    good_patch = (
        "### FILE: pkg/app.py\n"
        "<<<<<<< SEARCH\n"
        "    return user_val\n"
        "=======\n"
        "    return str(user_val)\n"
        ">>>>>>> REPLACE\n"
    )

    def _resp_fn(prompt: str, sp: Any) -> tuple[str, str]:
        assert sp.kwargs["temperature"] == 0.0
        assert sp.kwargs["top_p"] == 1.0
        assert sp.kwargs["seed"] == 0
        assert sp.kwargs["max_tokens"] == 1536
        assert sp.kwargs["n"] == 1

        if "Explore the repository using the read-only tools" not in prompt:
            return good_patch, "stop"

        vid = "CVE-TEST-0001" if "CVE-TEST-0001" in prompt else "CVE-TEST-0002"
        step_state[vid] += 1
        st = step_state[vid]
        if vid == "CVE-TEST-0001":
            if st == 1:
                return '<tool_call>{"name": "read_file", "arguments": {"path": "tests/test_app.py", "start_line": 1, "end_line": 5}}</tool_call>', "stop"
            if st == 2:
                assert A1.FORBIDDEN_PATH_ERROR in prompt
                assert "SECRET_TEST_TOKEN" not in prompt
                return '<tool_call>{"name": "read_file", "arguments": {"path": "pkg/app.py", "start_line": 1, "end_line": 2}}</tool_call>', "stop"
            assert "return user_val" in prompt
            return good_patch, "stop"
        return good_patch, "stop"

    # Kesintiden devam (resume) hazirligi: loc_naive icin 1. ornek onceden yazilmis ve \n eksik.
    loc_prompt_rows = [
        json.loads(ln)
        for ln in (fx["data_dir"] / "aegis_evidence_v1_loc_naive_b6000.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    r0 = loc_prompt_rows[0]
    partial_loc = out_dir / "outputs_w10-loc-naive-t0.jsonl"
    partial_loc.write_text(
        json.dumps({
            "vuln_id": r0["vuln_id"],
            "sample_idx": 0,
            "model": gw10.MODEL_NAME,
            "model_revision": "rev-w10-test-001",
            "provider": "kaggle-vllm",
            "prompt_version": r0["prompt_version"],
            "context_strategy": r0["context_strategy"],
            "context": r0["context"],
            "input_prompt_sha256": canonical_messages_sha256(r0["messages"]),
            "temperature": 0.0,
            "top_p": 1.0,
            "max_tokens": 1536,
            "seed": 0,
            "vllm_version": "0.34.0",
            "torch_version": "2.5.1+cu124",
            "prompt_tokens": 12,
            "completion_tokens": 10,
            "finish_reason": "stop",
            "batch_wall_s": 0.1,
            "batch_size": 1,
            "response": good_patch,
            "evidence_arm": "loc",
            "evidence_selector": "naive",
            "evidence_budget": 6000,
            "evidence_tau_q": None,
            "budget_trimmed": False,
        }),
        encoding="utf-8",
    )

    llm = _FakeLLM(response_fn=_resp_fn)
    res = gw10.run_week10(
        llm=llm,
        data_dir=fx["data_dir"],
        out_dir=out_dir,
        require_input_prefix=fx["data_dir"],
        sampling_params_cls=sampling_cls,
    )
    assert res["arms"] == ["loc_naive", "taint_naive", "agent_a1"]
    assert res["model_revision"] == "rev-w10-test-001"
    assert res["vllm_version"] == "0.34.0"

    # Resume nedeniyle loc_naive yalniz 2. ornegi uretmis olmali; toplam 2 kayit bulunmali.
    loc_out_rows = [
        json.loads(ln)
        for ln in (out_dir / "outputs_w10-loc-naive-t0.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    assert [r["vuln_id"] for r in loc_out_rows] == fx["vids"]
    assert all("prompt_sha256" not in r for r in loc_out_rows)

    a1_out_rows = [
        json.loads(ln)
        for ln in (out_dir / "outputs_w10-agent-a1-t0.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    assert [r["vuln_id"] for r in a1_out_rows] == fx["vids"]
    assert a1_out_rows[0]["n_agent_steps"] == 3
    assert a1_out_rows[0]["n_tool_calls"] == 2
    assert a1_out_rows[0]["n_forbidden_path_attempts"] == 1
    assert a1_out_rows[0]["context"] == [["pkg/app.py", 1, 2]]
    assert a1_out_rows[1]["n_agent_steps"] == 1

    # Resume tekrar cagrildiginda hicbir yeni vLLM cagrisi yapilmamali.
    calls_before = len(llm.calls)
    gw10.run_week10(
        llm=llm,
        data_dir=fx["data_dir"],
        out_dir=out_dir,
        require_input_prefix=fx["data_dir"],
        sampling_params_cls=sampling_cls,
    )
    assert len(llm.calls) == calls_before

    # OfflineReplayGenerator + pipeline.generate uyumu (tum 3 kol).
    a1_prompts = tmp_path / "a1_prompts.jsonl"
    a1_prompt_lines = []
    for vid in fx["vids"]:
        cwes, summ = A1.load_advisory_info(vid, fx["adv_dir"])
        a1_prompt_lines.append(json.dumps(A1.build_a1_prompt_record(vid, cwes, summ)))
    a1_prompts.write_text("\n".join(a1_prompt_lines) + "\n", encoding="utf-8")

    db_path = tmp_path / "test.db"
    for exp, pfile, ofile in (
        ("w10-loc-naive-t0", fx["data_dir"] / "aegis_evidence_v1_loc_naive_b6000.jsonl", out_dir / "outputs_w10-loc-naive-t0.jsonl"),
        ("w10-taint-naive-t0", fx["data_dir"] / "aegis_evidence_v1_taint_naive_b6000.jsonl", out_dir / "outputs_w10-taint-naive-t0.jsonl"),
        ("w10-agent-a1-t0", a1_prompts, out_dir / "outputs_w10-agent-a1-t0.jsonl"),
    ):
        gen_res = PL.generate_patches(
            pfile,
            OfflineReplayGenerator(ofile),
            db_path=db_path,
            experiment=exp,
            manifest_path=fx["src_dir"] / "manifest.tsv",
            src_root=fx["src_dir"],
            runs_dir=tmp_path / "runs",
            oracle_version="v2.1",
        )
        assert gen_res.n_patch_ready == 2 and gen_res.n_edit_fail == 0


def test_week10_resume_mismatch_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    sampling_cls = _install_fake_env(monkeypatch, tmp_path)
    gw10 = importlib.import_module("kaggle.generate_week10")
    fx = _make_synthetic_bundle(tmp_path)
    out_dir = tmp_path / "working"
    out_dir.mkdir()

    # Once normal calistir, sonra model_revision degistir -> hata vermeli.
    gw10.run_week10(
        llm=_FakeLLM(),
        data_dir=fx["data_dir"],
        out_dir=out_dir,
        arms=("loc_naive", "agent_a1"),
        require_input_prefix=fx["data_dir"],
        sampling_params_cls=sampling_cls,
    )
    _install_fake_env(monkeypatch, tmp_path, revision="rev-w10-CHANGED")
    with pytest.raises(ValueError, match="devam uyumsuzlugu"):
        gw10.run_week10(
            llm=_FakeLLM(),
            data_dir=fx["data_dir"],
            out_dir=out_dir,
            arms=("loc_naive",),
            require_input_prefix=fx["data_dir"],
            sampling_params_cls=sampling_cls,
        )
    with pytest.raises(ValueError, match="devam uyumsuzlugu"):
        gw10.run_week10(
            llm=_FakeLLM(),
            data_dir=fx["data_dir"],
            out_dir=out_dir,
            arms=("agent_a1",),
            require_input_prefix=fx["data_dir"],
            sampling_params_cls=sampling_cls,
        )


def test_week10_check_outputs_accepts_mock_vllm_outputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`generate_week10.py` ciktilarinin `agent_a1.check_week10_outputs` ile tam uyumunu sınar."""
    # `check_week10_outputs` tam 32 kayit ister; sentetik 2 kayitli dosya yerine
    # gerçek `usable32` uzerinden `loc_naive`, `taint_naive` ve A1 ciktilarini
    # kisa bir sahte kosu olmadan dogrudan formatlayip kontrol yerine tam 32 uretelim.
    sampling_cls = _install_fake_env(monkeypatch, tmp_path)
    gw10 = importlib.import_module("kaggle.generate_week10")
    usable = A1.load_usable_ids(ROOT / "data" / "scan" / "usable32.txt")

    data_dir = tmp_path / "k32"
    src_dir = data_dir / "src"
    adv_dir = data_dir / "advisories"
    adv_dir.mkdir(parents=True)
    src_dir.mkdir(parents=True)
    (data_dir / "usable32.txt").write_text("\n".join(usable) + "\n", encoding="utf-8", newline="\n")

    manifest_rows = ["vuln_id\tpath\tsha256\tn_lines\tis_test\tis_vendor"]
    app_code = "def handle(user_val):\n    return user_val\n"
    app_bytes = app_code.encode("utf-8")
    app_sha = hashlib.sha256(app_bytes).hexdigest()
    for vid in usable:
        p = src_dir / vid / "pkg" / "app.py"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(app_bytes)
        manifest_rows.append(f"{vid}\tpkg/app.py\t{app_sha}\t2\t0\t0")
        (adv_dir / f"{vid}.json").write_text(
            json.dumps({"summary": f"Bug in {vid}", "database_specific": {"cwe_ids": ["CWE-79"]}}),
            encoding="utf-8",
        )
    (src_dir / "manifest.tsv").write_text("\n".join(manifest_rows) + "\n", encoding="utf-8", newline="\n")

    for fname in ("aegis_evidence_v1_loc_naive_b6000.jsonl", "aegis_evidence_v1_taint_naive_b6000.jsonl"):
        (data_dir / fname).write_text((PROMPTS_DIR / fname).read_text(encoding="utf-8"), encoding="utf-8")

    out_dir = tmp_path / "out32"
    gw10.run_week10(
        llm=_FakeLLM(),
        data_dir=data_dir,
        out_dir=out_dir,
        require_input_prefix=data_dir,
        sampling_params_cls=sampling_cls,
    )
    summary = A1.check_week10_outputs(
        outputs_dir=out_dir,
        usable32_path=data_dir / "usable32.txt",
        prompts_dir=data_dir,
        arms=("w10-loc-naive-t0", "w10-taint-naive-t0", "w10-agent-a1-t0"),
    )
    assert summary["status"] == "ok"
    assert summary["env_cross_checked"] is True
    assert summary["env_matched"] is True
    assert set(summary["arms"]) == {"w10-loc-naive-t0", "w10-taint-naive-t0", "w10-agent-a1-t0"}


def test_week10_config_arms_fsync_and_cell_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sampling_cls = _install_fake_env(monkeypatch, tmp_path)
    gw10 = importlib.import_module("kaggle.generate_week10")
    fx = _make_synthetic_bundle(tmp_path)
    out_dir = tmp_path / "working_cfg"

    monkeypatch.setenv("AEGIS_W10_SKIP_TAINT_NAIVE", "1")
    fsync_calls: list[int] = []
    monkeypatch.setattr(gw10.os, "fsync", lambda fd: fsync_calls.append(fd))

    res = gw10.run_week10(
        llm=_FakeLLM(),
        data_dir=fx["data_dir"],
        out_dir=out_dir,
        require_input_prefix=fx["data_dir"],
        sampling_params_cls=sampling_cls,
    )
    assert res["arms"] == ["loc_naive", "agent_a1"]
    assert not (out_dir / "outputs_w10-taint-naive-t0.jsonl").exists()
    # 1 naive chunk + 2 A1 ornek -> en az 3 os.fsync cagrisi
    assert len(fsync_calls) >= 3

    monkeypatch.delenv("AEGIS_W10_SKIP_TAINT_NAIVE", raising=False)
    monkeypatch.setenv("AEGIS_W10_ARMS", "loc_naive,bogus")
    with pytest.raises(ValueError, match="Bilinmeyen Week 10 kolu"):
        gw10._parse_arms(None)

    monkeypatch.setenv("AEGIS_W10_ARMS", " , ")
    with pytest.raises(ValueError, match="En az bir"):
        gw10._parse_arms(None)

    # Notebook hucresi dogrudan `llm` olmadan calistirilirsa acik hata vermeli.
    with pytest.raises(RuntimeError, match="llm"):
        exec(compile(KAGGLE_W10.read_text(encoding="utf-8"), str(KAGGLE_W10), "exec"), {"__name__": "__main__"})


def test_week10_agent_a1_p2_mode_only_and_mixed_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sampling_cls = _install_fake_env(monkeypatch, tmp_path)
    gw10 = importlib.import_module("kaggle.generate_week10")
    fx = _make_synthetic_bundle(tmp_path)
    out_dir = tmp_path / "working_p2"
    out_dir.mkdir()

    # Karisik secimde (agent_a1 veya naive ile) acik RuntimeError vermeli.
    monkeypatch.setenv("AEGIS_W10_ARMS", "agent_a1,agent_a1_p2")
    with pytest.raises(RuntimeError, match="agent_a1_p2"):
        gw10._parse_arms(None)
    with pytest.raises(RuntimeError, match="agent_a1_p2"):
        gw10.run_week10(
            llm=_FakeLLM(),
            data_dir=fx["data_dir"],
            out_dir=out_dir,
            arms=("loc_naive", "agent_a1_p2"),
            require_input_prefix=fx["data_dir"],
            sampling_params_cls=sampling_cls,
        )

    good_patch = (
        "### FILE: pkg/app.py\n"
        "<<<<<<< SEARCH\n"
        "    return user_val\n"
        "=======\n"
        "    return str(user_val)\n"
        ">>>>>>> REPLACE\n"
    )
    step_state: dict[str, int] = {"CVE-TEST-0001": 0, "CVE-TEST-0002": 0}

    def _p2_resp_fn(prompt: str, sp: Any) -> tuple[str, str]:
        del sp
        vid = "CVE-TEST-0001" if "CVE-TEST-0001" in prompt else "CVE-TEST-0002"
        step_state[vid] += 1
        st = step_state[vid]
        if st == 1:
            # Ciplak JSON (<tool_call> yok) -p2 modunda kabul edilmeli.
            return '{"name": "read_file", "arguments": {"path": "pkg/app.py", "start_line": 1, "end_line": 2}}', "stop"
        return good_patch, "stop"

    monkeypatch.setenv("AEGIS_W10_ARMS", "agent_a1_p2")
    res = gw10.run_week10(
        llm=_FakeLLM(response_fn=_p2_resp_fn),
        data_dir=fx["data_dir"],
        out_dir=out_dir,
        require_input_prefix=fx["data_dir"],
        sampling_params_cls=sampling_cls,
    )
    assert res["arms"] == ["agent_a1_p2"]
    assert not (out_dir / "outputs_w10-loc-naive-t0.jsonl").exists()
    assert not (out_dir / "outputs_w10-taint-naive-t0.jsonl").exists()
    assert not (out_dir / "outputs_w10-agent-a1-t0.jsonl").exists()

    p2_file = out_dir / "outputs_w10-agent-a1-t0-p2.jsonl"
    assert p2_file.is_file()
    p2_rows = [json.loads(ln) for ln in p2_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert [r["vuln_id"] for r in p2_rows] == fx["vids"]
    for rec in p2_rows:
        assert rec["tool_call_parser"] == A1.TOOL_CALL_PARSER_P2
        assert rec["n_tool_calls"] == 1
        assert rec["n_bare_json_tool_calls"] == 1
        assert rec["vllm_version"] == "0.34.0"

    # Resume tek eksik ornek kaldiginda yalniz onu uretmeli.
    p2_file.write_text(json.dumps(p2_rows[0]) + "\n", encoding="utf-8", newline="\n")
    step_state["CVE-TEST-0002"] = 0
    llm_res = _FakeLLM(response_fn=_p2_resp_fn)
    gw10.run_week10(
        llm=llm_res,
        data_dir=fx["data_dir"],
        out_dir=out_dir,
        require_input_prefix=fx["data_dir"],
        sampling_params_cls=sampling_cls,
    )
    resumed_rows = [json.loads(ln) for ln in p2_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert [r["vuln_id"] for r in resumed_rows] == fx["vids"]
    assert len(llm_res.calls) == 2  # yalniz CVE-TEST-0002 icin 2 adim

    # OfflineReplayGenerator ile uyumlu.
    a1_prompts = tmp_path / "a1_p2_prompts.jsonl"
    a1_prompt_lines = []
    for vid in fx["vids"]:
        cwes, summ = A1.load_advisory_info(vid, fx["adv_dir"])
        a1_prompt_lines.append(json.dumps(A1.build_a1_prompt_record(vid, cwes, summ)))
    a1_prompts.write_text("\n".join(a1_prompt_lines) + "\n", encoding="utf-8")

    gen_res = PL.generate_patches(
        a1_prompts,
        OfflineReplayGenerator(p2_file),
        db_path=tmp_path / "p2_replay.db",
        experiment="w10-agent-a1-t0-p2",
        manifest_path=fx["src_dir"] / "manifest.tsv",
        src_root=fx["src_dir"],
        runs_dir=tmp_path / "runs_p2",
        oracle_version="v2.1",
    )
    assert gen_res.n_patch_ready == 2 and gen_res.n_edit_fail == 0

