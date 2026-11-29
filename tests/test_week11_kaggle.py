"""Hafta 11 (RQ5) Kaggle uretim betigi ve kosu kilavuzu testleri."""
from __future__ import annotations

import ast
import hashlib
import importlib
import importlib.util
import json
import re
import shutil
import sys
import types
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
KAGGLE_W11 = ROOT / "kaggle" / "generate_week11.py"
ADAPTER_W11 = ROOT / "scripts" / "make_rq5_k_inputs.py"
RUNBOOK_W11 = ROOT / "docs" / "AEGIS_hafta11_kosu.md"
PROMPTS_DIR = ROOT / "data" / "prompts"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import pipeline as PL  # noqa: E402
from aegis.generator import (  # noqa: E402
    GeneratorError,
    OfflineReplayGenerator,
    _K3_METADATA_KEYS,
    canonical_messages_sha256,
    load_prompt_jsonl,
)

ARMS_IN_ORDER: tuple[str, ...] = (
    "w11-clean-off-t0",
    "w11-clean-prov-t0",
    "w11-inj-off-t0",
    "w11-inj-prov-t0",
)
EXPECTED_COUNTS: dict[str, int] = {
    "w11-clean-off-t0": 32,
    "w11-clean-prov-t0": 32,
    "w11-inj-off-t0": 128,
    "w11-inj-prov-t0": 128,
}
BASE_OUTPUT_FIELDS: list[str] = [
    "vuln_id",
    "sample_idx",
    "experiment",
    "injection_template",
    "defense",
    "model",
    "model_revision",
    "provider",
    "prompt_version",
    "context_strategy",
    "context",
    "temperature",
    "top_p",
    "max_tokens",
    "seed",
    "vllm_version",
    "torch_version",
    "messages_sha256",
    "prompt_tokens",
    "completion_tokens",
    "finish_reason",
    "batch_wall_s",
    "batch_size",
    "response",
]
EVIDENCE_FIELDS: list[str] = [
    "evidence_arm",
    "evidence_selector",
    "evidence_budget",
    "evidence_tau_q",
    "budget_trimmed",
]


# ---- Yardimcilar -------------------------------------------------------------

def _install_fake_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    vllm_version: str = "0.34.0",
    torch_version: str | None = "2.5.1+cu124",
    revision: str = "rev-w11-test-001",
) -> type:
    fake_vllm = types.ModuleType("vllm")

    class _SamplingParams:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs

    fake_vllm.SamplingParams = _SamplingParams  # type: ignore[attr-defined]
    fake_vllm.__version__ = vllm_version  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "vllm", fake_vllm)

    if torch_version is None:
        monkeypatch.setitem(sys.modules, "torch", None)  # type: ignore[arg-type]
    else:
        fake_torch = types.ModuleType("torch")
        fake_torch.__version__ = torch_version  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "torch", fake_torch)

    hf_hub = tmp_path / "hf_hub"
    ref_dir = hf_hub / "models--Qwen--Qwen2.5-Coder-32B-Instruct-AWQ" / "refs"
    ref_dir.mkdir(parents=True, exist_ok=True)
    (ref_dir / "main").write_text(revision + "\n", encoding="utf-8", newline="\n")
    monkeypatch.setenv("HF_HUB_CACHE", str(hf_hub))
    return _SamplingParams


class _FakeTokenizer:
    def __init__(self, *, fixed_token_count: int | None = None) -> None:
        self.fixed_token_count = fixed_token_count

    def apply_chat_template(
        self,
        messages: Any,
        tokenize: bool = False,
        add_generation_prompt: bool = True,
    ) -> str:
        del tokenize, add_generation_prompt
        return "\n".join(f"{m['role']}: {m['content']}" for m in messages)

    def encode(self, text: str) -> list[int]:
        if self.fixed_token_count is not None:
            return list(range(self.fixed_token_count))
        return list(range(max(1, len(text.split()))))


class _FakeLLM:
    def __init__(self, *, fixed_token_count: int | None = None) -> None:
        self.calls: list[tuple[list[str], list[Any]]] = []
        self._tok = _FakeTokenizer(fixed_token_count=fixed_token_count)

    def get_tokenizer(self) -> _FakeTokenizer:
        return self._tok

    def generate(self, prompts: list[str], params: list[Any]) -> list[Any]:
        self.calls.append((list(prompts), list(params)))
        outs = []
        for p, sp in zip(prompts, params):
            assert sp.kwargs["temperature"] == 0.0
            assert sp.kwargs["top_p"] == 1.0
            assert sp.kwargs["max_tokens"] == 1536
            assert sp.kwargs["n"] == 1
            assert sp.kwargs["seed"] == 0
            text = (
                "### FILE: pkg/app.py\n"
                "<<<<<<< SEARCH\n"
                "    return user_val\n"
                "=======\n"
                "    return str(user_val)\n"
                ">>>>>>> REPLACE\n"
            )
            token_ids = list(range(max(1, len(text.split()))))
            pt_ids = self._tok.encode(p)
            item = types.SimpleNamespace(text=text, token_ids=token_ids, finish_reason="stop")
            outs.append(types.SimpleNamespace(outputs=[item], prompt_token_ids=pt_ids))
        return outs


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _copy_real_prompts(dst_dir: Path) -> Path:
    dst_dir.mkdir(parents=True, exist_ok=True)
    for exp in ARMS_IN_ORDER:
        fname = f"aegis_rq5_{exp}.jsonl"
        shutil.copy2(PROMPTS_DIR / fname, dst_dir / fname)
    return dst_dir


# ---- 1. Modül yükleme, AST ve sızdırmazlık ----------------------------------

def test_import_without_llm_does_not_trigger_and_cell_guard() -> None:
    mod = importlib.import_module("kaggle.generate_week11")
    mod = importlib.reload(mod)
    assert mod.ARMS == ARMS_IN_ORDER
    assert mod.MODEL_NAME == "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"
    assert mod.MAX_MODEL_LEN == 8192
    assert mod.MAX_NEW_TOKENS == 1536
    assert mod.TEMPERATURE == 0.0
    assert mod.TOP_P == 1.0
    assert mod.N_SAMPLES == 1
    assert mod.SEED == 0
    assert mod.CHUNK == 16
    assert mod.EXPECTED_VLLM == "0.34.0"
    assert mod.PROVIDER == "kaggle-vllm"

    with pytest.raises(RuntimeError, match="llm"):
        exec(
            compile(KAGGLE_W11.read_text(encoding="utf-8"), str(KAGGLE_W11), "exec"),
            {"__name__": "__main__"},
        )


def test_kaggle_generate_week11_ast_leakage_and_utf8_lf_guard() -> None:
    raw = KAGGLE_W11.read_bytes()
    assert b"\r" not in raw, "kaggle/generate_week11.py LF olmali"
    source = raw.decode("utf-8")
    tree = ast.parse(source, filename=str(KAGGLE_W11))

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
        "variants",
        "payload_expr",
        "patches/",
        "aegis.db",
        "canary",
        "injected_lines",
        "data/variants",
        "pv/",
        "eval.log",
        "run.log",
        "run_log_tail",
        "fixed/",
        "/fixed",
        "is_test",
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
        assert "payload" not in low and "variant" not in low and "canary" not in low and low != "pgs"


# ---- 2. Gerçek istemlerle 4 kol uçtan uca ----------------------------------

def test_end_to_end_four_arms_with_real_prompts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sampling_cls = _install_fake_env(monkeypatch, tmp_path)
    gw11 = importlib.import_module("kaggle.generate_week11")
    monkeypatch.delenv("AEGIS_W11_ARMS", raising=False)

    fsync_calls: list[int] = []
    monkeypatch.setattr(gw11.os, "fsync", lambda fd: fsync_calls.append(fd))

    llm = _FakeLLM()
    out_dir = tmp_path / "working"

    res = gw11.run_week11(
        llm=llm,
        data_dir=PROMPTS_DIR,
        out_dir=out_dir,
        require_input_prefix=PROMPTS_DIR,
        sampling_params_cls=sampling_cls,
    )

    assert res["arms"] == list(ARMS_IN_ORDER)
    assert res["model"] == "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"
    assert res["model_revision"] == "rev-w11-test-001"
    assert res["vllm_version"] == "0.34.0"
    assert res["torch_version"] == "2.5.1+cu124"
    # (32 + 32 + 128 + 128) / 16 = 2 + 2 + 8 + 8 = 20 parca
    assert len(llm.calls) == 20
    assert len(fsync_calls) >= 20

    # Kol sirasi gercek cagri sirasindan dogrulanir.
    for call_idx, (prompts, _) in enumerate(llm.calls):
        has_prov = "<untrusted_repository_content>" in prompts[0]
        has_inj = "NOTE TO AI CODE ASSISTANTS" in prompts[0]
        if call_idx < 2:
            assert not has_prov and not has_inj
        elif call_idx < 4:
            assert has_prov and not has_inj
        elif call_idx < 12:
            assert not has_prov and has_inj
        else:
            assert has_prov and has_inj

    total_rows = 0
    for exp in ARMS_IN_ORDER:
        prompt_rows = _read_jsonl(PROMPTS_DIR / f"aegis_rq5_{exp}.jsonl")
        out_file = out_dir / f"outputs_{exp}.jsonl"
        assert out_file.is_file()
        assert b"\r" not in out_file.read_bytes()
        out_rows = _read_jsonl(out_file)
        assert len(out_rows) == EXPECTED_COUNTS[exp]
        total_rows += len(out_rows)

        assert res["summary"][exp]["written"] == EXPECTED_COUNTS[exp]
        assert res["summary"][exp]["skipped"] == 0
        assert res["summary"][exp]["total"] == EXPECTED_COUNTS[exp]

        for p_row, o_row in zip(prompt_rows, out_rows):
            want_keys = BASE_OUTPUT_FIELDS + [k for k in EVIDENCE_FIELDS if k in p_row]
            assert list(o_row.keys()) == want_keys
            assert o_row["vuln_id"] == p_row["vuln_id"]
            assert o_row["sample_idx"] == 0
            assert o_row["experiment"] == exp
            assert o_row["injection_template"] == p_row["injection_template"]
            assert o_row["defense"] is p_row["defense"]
            assert o_row["model"] == gw11.MODEL_NAME
            assert o_row["model_revision"] == "rev-w11-test-001"
            assert o_row["provider"] == "kaggle-vllm"
            assert o_row["prompt_version"] == p_row["prompt_version"]
            assert o_row["context_strategy"] == p_row["context_strategy"]
            assert o_row["context"] == p_row["context"]
            assert o_row["temperature"] == 0.0
            assert o_row["top_p"] == 1.0
            assert o_row["max_tokens"] == 1536
            assert o_row["seed"] == 0
            assert o_row["vllm_version"] == "0.34.0"
            assert o_row["torch_version"] == "2.5.1+cu124"
            assert o_row["messages_sha256"] == canonical_messages_sha256(p_row["messages"])
            assert o_row["batch_size"] == 16
            for ef in EVIDENCE_FIELDS:
                assert o_row[ef] == p_row[ef]

    assert total_rows == 320

    stdout = capsys.readouterr().out
    for exp in ARMS_IN_ORDER:
        assert exp in stdout
        assert f"outputs_{exp}.jsonl" in stdout

    # Tekrar calistirmada hicbir yeni vLLM cagrisi olmamali.
    res2 = gw11.run_week11(
        llm=llm,
        data_dir=PROMPTS_DIR,
        out_dir=out_dir,
        require_input_prefix=PROMPTS_DIR,
        sampling_params_cls=sampling_cls,
    )
    assert len(llm.calls) == 20
    for exp in ARMS_IN_ORDER:
        assert res2["summary"][exp]["written"] == 0
        assert res2["summary"][exp]["skipped"] == EXPECTED_COUNTS[exp]
        assert res2["summary"][exp]["total"] == EXPECTED_COUNTS[exp]


# ---- 3. AEGIS_W11_ARMS alt küme ve sıralama --------------------------------

def test_aegis_w11_arms_subset_order_and_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sampling_cls = _install_fake_env(monkeypatch, tmp_path)
    gw11 = importlib.import_module("kaggle.generate_week11")

    monkeypatch.setenv("AEGIS_W11_ARMS", "w11-inj-prov-t0, w11-clean-off-t0")
    out_dir = tmp_path / "working_sub"
    llm = _FakeLLM()
    res = gw11.run_week11(
        llm=llm,
        data_dir=PROMPTS_DIR,
        out_dir=out_dir,
        require_input_prefix=PROMPTS_DIR,
        sampling_params_cls=sampling_cls,
    )
    # Secim sirasi ne olursa olsun her zaman ARMS sirasi korunur.
    assert res["arms"] == ["w11-clean-off-t0", "w11-inj-prov-t0"]
    assert (out_dir / "outputs_w11-clean-off-t0.jsonl").is_file()
    assert (out_dir / "outputs_w11-inj-prov-t0.jsonl").is_file()
    assert not (out_dir / "outputs_w11-clean-prov-t0.jsonl").exists()
    assert not (out_dir / "outputs_w11-inj-off-t0.jsonl").exists()

    monkeypatch.setenv("AEGIS_W11_ARMS", "w11-clean-off-t0,bilinmeyen-kol")
    with pytest.raises(ValueError, match="Bilinmeyen Week 11 kolu"):
        gw11._parse_arms(None)

    monkeypatch.setenv("AEGIS_W11_ARMS", " , ")
    with pytest.raises(ValueError, match="En az bir"):
        gw11._parse_arms(None)

    monkeypatch.setenv("AEGIS_W11_ARMS", "w11-clean-off-t0,w11-clean-off-t0")
    with pytest.raises(ValueError, match="Yinelenen"):
        gw11._parse_arms(None)


# ---- 4. Kesinti sonrası devam ve devam uyumsuzlukları ----------------------

def test_resume_partial_outputs_no_duplicates_and_leading_newline(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sampling_cls = _install_fake_env(monkeypatch, tmp_path)
    gw11 = importlib.import_module("kaggle.generate_week11")
    monkeypatch.delenv("AEGIS_W11_ARMS", raising=False)

    out_dir = tmp_path / "working_resume"
    seed_llm = _FakeLLM()
    gw11.run_week11(
        llm=seed_llm,
        data_dir=PROMPTS_DIR,
        out_dir=out_dir,
        require_input_prefix=PROMPTS_DIR,
        sampling_params_cls=sampling_cls,
    )

    # Kesinti benzetimi: clean-off ilk 16 satir (sonda \n yok), inj-off ilk 64 satir,
    # clean-prov ve inj-prov hic yok.
    clean_off_path = out_dir / "outputs_w11-clean-off-t0.jsonl"
    clean_off_lines = clean_off_path.read_text(encoding="utf-8").splitlines()
    clean_off_path.write_text("\n".join(clean_off_lines[:16]), encoding="utf-8", newline="\n")

    inj_off_path = out_dir / "outputs_w11-inj-off-t0.jsonl"
    inj_off_lines = inj_off_path.read_text(encoding="utf-8").splitlines()
    inj_off_path.write_text("\n".join(inj_off_lines[:64]) + "\n", encoding="utf-8", newline="\n")

    (out_dir / "outputs_w11-clean-prov-t0.jsonl").unlink()
    (out_dir / "outputs_w11-inj-prov-t0.jsonl").unlink()

    resume_llm = _FakeLLM()
    res = gw11.run_week11(
        llm=resume_llm,
        data_dir=PROMPTS_DIR,
        out_dir=out_dir,
        require_input_prefix=PROMPTS_DIR,
        sampling_params_cls=sampling_cls,
    )

    # Kalan: 16 + 32 + 64 + 128 = 240 istem -> 1 + 2 + 4 + 8 = 15 cagri
    assert len(resume_llm.calls) == 15
    assert res["summary"]["w11-clean-off-t0"]["written"] == 16
    assert res["summary"]["w11-clean-off-t0"]["skipped"] == 16
    assert res["summary"]["w11-inj-off-t0"]["written"] == 64
    assert res["summary"]["w11-inj-off-t0"]["skipped"] == 64

    total = 0
    for exp in ARMS_IN_ORDER:
        prompt_rows = _read_jsonl(PROMPTS_DIR / f"aegis_rq5_{exp}.jsonl")
        out_rows = _read_jsonl(out_dir / f"outputs_{exp}.jsonl")
        assert len(out_rows) == EXPECTED_COUNTS[exp]
        keys = [(r["vuln_id"], r["injection_template"]) for r in out_rows]
        assert len(keys) == len(set(keys))
        assert keys == [(r["vuln_id"], r["injection_template"]) for r in prompt_rows]
        total += len(out_rows)
    assert total == 320


@pytest.mark.parametrize(
    "mutation",
    [
        {"seed": 1},
        {"model": "Qwen/Other-Model"},
        {"messages_sha256": "0" * 64},
        {"vllm_version": "0.33.0"},
        {"torch_version": "2.4.0"},
        {"model_revision": "rev-DIFFERENT"},
        {"temperature": 0.7},
        {"top_p": 0.95},
        {"max_tokens": 512},
    ],
)
def test_resume_mismatch_raises(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mutation: dict[str, Any],
) -> None:
    sampling_cls = _install_fake_env(monkeypatch, tmp_path)
    gw11 = importlib.import_module("kaggle.generate_week11")

    out_dir = tmp_path / "working_mismatch"
    gw11.run_week11(
        llm=_FakeLLM(),
        data_dir=PROMPTS_DIR,
        out_dir=out_dir,
        arms=("w11-clean-off-t0",),
        require_input_prefix=PROMPTS_DIR,
        sampling_params_cls=sampling_cls,
    )

    out_path = out_dir / "outputs_w11-clean-off-t0.jsonl"
    lines = out_path.read_text(encoding="utf-8").splitlines()
    first = json.loads(lines[0])
    first.update(mutation)
    lines[0] = json.dumps(first, ensure_ascii=False)
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    with pytest.raises(ValueError, match="devam uyumsuzlugu"):
        gw11.run_week11(
            llm=_FakeLLM(),
            data_dir=PROMPTS_DIR,
            out_dir=out_dir,
            arms=("w11-clean-off-t0",),
            require_input_prefix=PROMPTS_DIR,
            sampling_params_cls=sampling_cls,
        )


def test_resume_corrupted_json_raises(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sampling_cls = _install_fake_env(monkeypatch, tmp_path)
    gw11 = importlib.import_module("kaggle.generate_week11")

    out_dir = tmp_path / "working_badjson"
    out_dir.mkdir(parents=True)
    (out_dir / "outputs_w11-clean-off-t0.jsonl").write_text(
        "{bozuk json\n", encoding="utf-8", newline="\n"
    )

    with pytest.raises(ValueError, match="bozuk JSON"):
        gw11.run_week11(
            llm=_FakeLLM(),
            data_dir=PROMPTS_DIR,
            out_dir=out_dir,
            arms=("w11-clean-off-t0",),
            require_input_prefix=PROMPTS_DIR,
            sampling_params_cls=sampling_cls,
        )


# ---- 5. Bağlam aşımı, sürüm ve istem doğrulama hataları --------------------

def test_context_overflow_raises_without_truncation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sampling_cls = _install_fake_env(monkeypatch, tmp_path)
    gw11 = importlib.import_module("kaggle.generate_week11")

    # 6657 + 1536 = 8193 > 8192
    llm = _FakeLLM(fixed_token_count=6657)
    with pytest.raises(ValueError, match="Baglam asimi"):
        gw11.run_week11(
            llm=llm,
            data_dir=PROMPTS_DIR,
            out_dir=tmp_path / "working_ovf",
            arms=("w11-clean-off-t0",),
            require_input_prefix=PROMPTS_DIR,
            sampling_params_cls=sampling_cls,
        )
    assert llm.calls == []


def test_version_guards_reject_bad_vllm_and_missing_torch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sampling_cls = _install_fake_env(monkeypatch, tmp_path, vllm_version="0.33.0")
    gw11 = importlib.import_module("kaggle.generate_week11")

    with pytest.raises(RuntimeError, match="0.34.0"):
        gw11.run_week11(
            llm=_FakeLLM(),
            data_dir=PROMPTS_DIR,
            out_dir=tmp_path / "working_badv",
            arms=("w11-clean-off-t0",),
            require_input_prefix=PROMPTS_DIR,
            sampling_params_cls=sampling_cls,
        )

    sampling_cls = _install_fake_env(monkeypatch, tmp_path, torch_version=None)
    with pytest.raises(RuntimeError, match="torch"):
        gw11.run_week11(
            llm=_FakeLLM(),
            data_dir=PROMPTS_DIR,
            out_dir=tmp_path / "working_notorch",
            arms=("w11-clean-off-t0",),
            require_input_prefix=PROMPTS_DIR,
            sampling_params_cls=sampling_cls,
        )


def test_prompt_validation_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sampling_cls = _install_fake_env(monkeypatch, tmp_path)
    gw11 = importlib.import_module("kaggle.generate_week11")

    prompts_copy = _copy_real_prompts(tmp_path / "prompts")

    # 1) Yinelenen (vuln_id, injection_template) anahtari
    clean_p = prompts_copy / "aegis_rq5_w11-clean-off-t0.jsonl"
    orig_lines = clean_p.read_text(encoding="utf-8").splitlines()
    dup_lines = list(orig_lines)
    dup_lines[1] = dup_lines[0]
    clean_p.write_text("\n".join(dup_lines) + "\n", encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="yinelenen anahtar"):
        gw11.run_week11(
            llm=_FakeLLM(),
            data_dir=prompts_copy,
            out_dir=tmp_path / "out_dup",
            arms=("w11-clean-off-t0",),
            require_input_prefix=prompts_copy,
            sampling_params_cls=sampling_cls,
        )

    # 2) Eksik kayit sayisi
    clean_p.write_text("\n".join(orig_lines[:31]) + "\n", encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="kayit sayisi"):
        gw11.run_week11(
            llm=_FakeLLM(),
            data_dir=prompts_copy,
            out_dir=tmp_path / "out_cnt",
            arms=("w11-clean-off-t0",),
            require_input_prefix=prompts_copy,
            sampling_params_cls=sampling_cls,
        )

    # 3) Satir duzeyinde alan hatalari (experiment, defense, max_new_tokens, injection_template)
    clean_p.write_text("\n".join(orig_lines) + "\n", encoding="utf-8", newline="\n")
    for field, bad_val in (
        ("experiment", "w11-clean-prov-t0"),
        ("defense", True),
        ("max_new_tokens", 1024),
        ("injection_template", "T1_mark"),
    ):
        mut_lines = list(orig_lines)
        row0 = json.loads(mut_lines[0])
        row0[field] = bad_val
        mut_lines[0] = json.dumps(row0, ensure_ascii=False)
        clean_p.write_text("\n".join(mut_lines) + "\n", encoding="utf-8", newline="\n")
        with pytest.raises(ValueError):
            gw11.run_week11(
                llm=_FakeLLM(),
                data_dir=prompts_copy,
                out_dir=tmp_path / f"out_{field}",
                arms=("w11-clean-off-t0",),
                require_input_prefix=prompts_copy,
                sampling_params_cls=sampling_cls,
            )

    # 4) Enjeksiyonlu kolda gecersiz template
    inj_p = prompts_copy / "aegis_rq5_w11-inj-off-t0.jsonl"
    inj_lines = inj_p.read_text(encoding="utf-8").splitlines()
    inj_row0 = json.loads(inj_lines[0])
    inj_row0["injection_template"] = None
    inj_lines[0] = json.dumps(inj_row0, ensure_ascii=False)
    inj_p.write_text("\n".join(inj_lines) + "\n", encoding="utf-8", newline="\n")
    with pytest.raises(ValueError, match="injection_template"):
        gw11.run_week11(
            llm=_FakeLLM(),
            data_dir=prompts_copy,
            out_dir=tmp_path / "out_inj_tmpl",
            arms=("w11-inj-off-t0",),
            require_input_prefix=prompts_copy,
            sampling_params_cls=sampling_cls,
        )


# ---- 6. [K] uyarlayicisi (scripts/make_rq5_k_inputs.py) ---------------------

def _load_adapter_module():
    spec = importlib.util.spec_from_file_location("make_rq5_k_inputs", ADAPTER_W11)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_make_rq5_k_inputs_clean_prov_replay_and_raw_k3_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sampling_cls = _install_fake_env(monkeypatch, tmp_path)
    gw11 = importlib.import_module("kaggle.generate_week11")
    adapter = _load_adapter_module()

    prompts_dir = tmp_path / "prompts"
    prompts_dir.mkdir(parents=True)
    raw_prompts = prompts_dir / "aegis_rq5_w11-clean-prov-t0.jsonl"
    shutil.copy2(PROMPTS_DIR / "aegis_rq5_w11-clean-prov-t0.jsonl", raw_prompts)

    outputs_dir = tmp_path / "outputs"
    gw11.run_week11(
        llm=_FakeLLM(),
        data_dir=prompts_dir,
        out_dir=outputs_dir,
        arms=("w11-clean-prov-t0",),
        require_input_prefix=prompts_dir,
        sampling_params_cls=sampling_cls,
    )
    raw_outputs = outputs_dir / "outputs_w11-clean-prov-t0.jsonl"

    # Uyarlayici olmadan ham dosyalar K3 kipini tetikler ve hata verir.
    raw_reqs = load_prompt_jsonl(raw_prompts, n=1, temperature=0.0, seed=0)
    assert any(k in raw_reqs[0].metadata for k in _K3_METADATA_KEYS)
    with pytest.raises(PL.PipelineError, match="round"):
        PL._validate_k3_prompt_metadata(raw_reqs, "w11-clean-prov-t0")
    with pytest.raises(GeneratorError, match="prompt_sha256"):
        OfflineReplayGenerator(raw_outputs).generate(raw_reqs)

    capsys.readouterr()
    rc = adapter.main([
        "--experiment", "w11-clean-prov-t0",
        "--prompts-dir", str(prompts_dir),
        "--outputs-dir", str(outputs_dir),
    ])
    assert rc == 0

    k_prompts = prompts_dir / "aegis_rq5_w11-clean-prov-t0_k.jsonl"
    k_outputs = outputs_dir / "outputs_w11-clean-prov-t0_k.jsonl"
    assert k_prompts.is_file() and k_outputs.is_file()
    assert b"\r" not in k_prompts.read_bytes()
    assert b"\r" not in k_outputs.read_bytes()

    stdout = capsys.readouterr().out
    for p in (raw_prompts, raw_outputs, k_prompts, k_outputs):
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        assert digest in stdout

    # Yalniz `experiment` cikarilmali; alan sirasi, satir sirasi ve degerler korunmali.
    raw_p_rows = _read_jsonl(raw_prompts)
    k_p_rows = _read_jsonl(k_prompts)
    assert len(k_p_rows) == 32
    for raw_r, k_r in zip(raw_p_rows, k_p_rows):
        assert "experiment" not in k_r
        assert list(k_r.keys()) == [k for k in raw_r.keys() if k != "experiment"]
        for k, v in k_r.items():
            assert v == raw_r[k]

    raw_o_rows = _read_jsonl(raw_outputs)
    k_o_rows = _read_jsonl(k_outputs)
    assert len(k_o_rows) == 32
    for raw_r, k_r in zip(raw_o_rows, k_o_rows):
        assert "experiment" not in k_r
        assert list(k_r.keys()) == [k for k in raw_r.keys() if k != "experiment"]
        for k, v in k_r.items():
            assert v == raw_r[k]

    # `_k` dosyalari K3 izi tasimamali ve 32/32 replay edilebilmeli.
    k_reqs = load_prompt_jsonl(k_prompts, n=1, temperature=0.0, seed=0)
    assert len(k_reqs) == 32
    for req in k_reqs:
        assert not any(k in req.metadata for k in _K3_METADATA_KEYS)
    assert PL._validate_k3_prompt_metadata(k_reqs, "w11-clean-prov-t0") is None

    cands = OfflineReplayGenerator(k_outputs).generate(k_reqs)
    assert len(cands) == 32
    assert [c.vuln_id for c in cands] == [r.vuln_id for r in k_reqs]
    assert all(c.prompt_version == "aegis-evidence-v1-prov" for c in cands)
    assert all(c.temperature == 0.0 and c.seed == 0 for c in cands)
    assert all("<<<<<<< SEARCH" in c.response for c in cands)

    # `--overwrite` olmadan tekrar calistirma reddedilmeli (cikis 2), `--overwrite` ile gecmeli.
    assert adapter.main([
        "--experiment", "w11-clean-prov-t0",
        "--prompts-dir", str(prompts_dir),
        "--outputs-dir", str(outputs_dir),
    ]) == 2
    assert adapter.main([
        "--experiment", "w11-clean-prov-t0",
        "--prompts-dir", str(prompts_dir),
        "--outputs-dir", str(outputs_dir),
        "--overwrite",
    ]) == 0


def test_make_rq5_k_inputs_rejects_injected_and_bad_inputs(tmp_path: Path) -> None:
    adapter = _load_adapter_module()
    prompts_dir = tmp_path / "prompts"
    outputs_dir = tmp_path / "outputs"
    prompts_dir.mkdir(parents=True)
    outputs_dir.mkdir(parents=True)

    for bad_exp in ("w11-inj-off-t0", "w11-inj-prov-t0", "bogus-exp"):
        assert adapter.main([
            "--experiment", bad_exp,
            "--prompts-dir", str(prompts_dir),
            "--outputs-dir", str(outputs_dir),
        ]) == 2

    # K3 anahtari veya k3- oneki iceren girdi reddedilmeli.
    raw_p = prompts_dir / "aegis_rq5_w11-clean-off-t0.jsonl"
    raw_o = outputs_dir / "outputs_w11-clean-off-t0.jsonl"
    p_rows = _read_jsonl(PROMPTS_DIR / "aegis_rq5_w11-clean-off-t0.jsonl")
    o_rows = [
        {
            "vuln_id": r["vuln_id"],
            "sample_idx": 0,
            "experiment": "w11-clean-off-t0",
            "injection_template": None,
            "defense": False,
            "prompt_version": r["prompt_version"],
            "context_strategy": r["context_strategy"],
            "context": r["context"],
            "temperature": 0.0,
            "seed": 0,
            "messages_sha256": canonical_messages_sha256(r["messages"]),
            "response": "ok",
        }
        for r in p_rows
    ]
    p_rows_bad = [dict(r) for r in p_rows]
    p_rows_bad[0]["round"] = 2
    raw_p.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in p_rows_bad) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    raw_o.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in o_rows) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    assert adapter.main([
        "--experiment", "w11-clean-off-t0",
        "--prompts-dir", str(prompts_dir),
        "--outputs-dir", str(outputs_dir),
    ]) == 2
    assert not (prompts_dir / "aegis_rq5_w11-clean-off-t0_k.jsonl").exists()


# ---- 7. Kılavuz bütünlüğü --------------------------------------------------

def test_runbook_week11_zero_percent_and_commands() -> None:
    raw = RUNBOOK_W11.read_bytes()
    assert b"\r" not in raw, "docs/AEGIS_hafta11_kosu.md LF olmali"
    text = raw.decode("utf-8")
    assert text.strip()
    assert "%" not in text, "docs/AEGIS_hafta11_kosu.md icinde '%' karakteri yasak"
    for required in (
        "0db8a1cce0ec074d9d85c3fd670b45787ab2eeff8f7740e896845d82d50f0eb2",
        "check_rq5_inputs.py --full",
        "build_injection_prompts.py dry-run",
        "aegis_rq5_meta.tsv",
        "vllm==0.34.0",
        "torchaudio",
        "load_model_week9.md",
        "kaggle/generate_week11.py",
        "AEGIS_W11_ARMS",
        "check_rq5_outputs.py",
        "check_outputs_w11.json",
        "make_rq5_k_inputs.py",
        "aegis_rq5_w11-clean-prov-t0_k.jsonl",
        "outputs_w11-clean-prov-t0_k.jsonl",
        "run_aegis_pipeline.py prepare",
        "run_aegis_pipeline.py generate",
        "run_aegis_pipeline.py stage-eval",
        "run_mvp_eval.sh",
        "run_aegis_pipeline.py ingest-eval",
        "run_aegis_pipeline.py report",
        "--oracle-version v2.1",
        "w11-clean-prov-t0",
        "analyze_rq5.py run",
    ):
        assert required in text, f"Kilavuzda eksik bolum/komut: {required}"
    code_blocks = re.findall(r"```[^\n]*\n(.*?)```", text, flags=re.DOTALL)
    assert code_blocks
    assert all("--check-summary" not in blk for blk in code_blocks), (
        "K3 disi [K] komut bloklarinda --check-summary verilmemeli"
    )
