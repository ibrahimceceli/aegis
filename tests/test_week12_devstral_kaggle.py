"""Hafta 12 ikinci model kolu (Devstral Small 2) Kaggle betigi ve kılavuz testleri."""
from __future__ import annotations

import ast
import importlib
import json
import re
import runpy
import shutil
import sys
import types
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
KAGGLE_W12 = ROOT / "kaggle" / "generate_week12_devstral.py"
RUNBOOK_W12 = ROOT / "docs" / "AEGIS_model2_kosu.md"
PROMPTS_SRC = ROOT / "data" / "prompts" / "aegis_evidence_v1_taint_v2_b6000.jsonl"

PRIMARY_MODEL = "cyankiwi/Devstral-Small-2-24B-Instruct-2512-AWQ-4bit"
BACKUP_MODEL = "btbtyler09/Devstral-Small-2-24B-Instruct-INT4-INT8-Mixed-GPTQ"

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis.generator import OfflineReplayGenerator, load_prompt_jsonl  # noqa: E402


# ---- Yardimcilar -------------------------------------------------------------

def _install_fake_env(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    model_name: str = PRIMARY_MODEL,
    vllm_version: str = "0.34.0",
    torch_version: str | None = "2.5.1+cu130",
    revision: str = "rev-w12-test-001",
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
    folder = "models--" + model_name.replace("/", "--")
    ref_dir = hf_hub / folder / "refs"
    ref_dir.mkdir(parents=True, exist_ok=True)
    (ref_dir / "main").write_text(revision + "\n", encoding="utf-8", newline="\n")
    monkeypatch.setenv("HF_HUB_CACHE", str(hf_hub))
    return _SamplingParams


def _prepare_dirs(tmp_path: Path) -> tuple[Path, Path]:
    data_dir = tmp_path / "kaggle_input"
    out_dir = tmp_path / "kaggle_working"
    data_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(PROMPTS_SRC, data_dir / PROMPTS_SRC.name)
    return data_dir, out_dir


class _FakeTokenizer:
    def __init__(
        self,
        *,
        fixed_token_count: int | None = None,
        per_prompt_tokens: list[int] | None = None,
        has_chat_template: bool = True,
        bos_token_id: Any = 1,
        template_bos_count: int = 1,
        return_dict: bool = False,
        has_decode: bool = True,
        decode_error: bool = False,
        has_encode: bool = True,
    ) -> None:
        self.fixed_token_count = fixed_token_count
        self.per_prompt_tokens = list(per_prompt_tokens) if per_prompt_tokens is not None else None
        self._call_idx = 0
        self.bos_token_id = bos_token_id
        self.template_bos_count = template_bos_count
        self.return_dict = return_dict
        self.decode_error = decode_error
        self.encode_calls: list[tuple[str, bool]] = []
        self.chat_template_calls: list[tuple[Any, bool, bool]] = []
        if has_chat_template:
            self.apply_chat_template = self._apply_chat_template
        if has_decode:
            self.decode = self._decode
        if has_encode:
            self.encode = self._encode

    def _apply_chat_template(
        self,
        messages: Any,
        tokenize: bool = False,
        add_generation_prompt: bool = True,
    ) -> list[int] | dict[str, list[int]]:
        self.chat_template_calls.append((messages, tokenize, add_generation_prompt))
        assert tokenize is True, "apply_chat_template tokenize=True ile cagrilmali"
        assert add_generation_prompt is True, "apply_chat_template add_generation_prompt=True ile cagrilmali"

        if self.per_prompt_tokens is not None:
            idx = min(self._call_idx, len(self.per_prompt_tokens) - 1)
            self._call_idx += 1
            target_len = self.per_prompt_tokens[idx]
        elif self.fixed_token_count is not None:
            target_len = self.fixed_token_count
        else:
            body = "\n".join(f"{m['role']}: {m['content']}" for m in messages)
            target_len = max(8, len(body.split()))

        bos_count = self.template_bos_count
        bos_id = (
            self.bos_token_id
            if (not isinstance(self.bos_token_id, bool) and isinstance(self.bos_token_id, int))
            else 1
        )
        body_len = max(0, target_len - bos_count)
        start_body = bos_id + 100
        token_ids = ([bos_id] * bos_count) + [start_body + i for i in range(body_len)]
        if self.return_dict:
            return {"input_ids": token_ids, "attention_mask": [1] * len(token_ids)}
        return token_ids

    def _decode(self, token_ids: list[int]) -> str:
        if self.decode_error:
            raise RuntimeError("decode basarisiz")
        return " ".join(str(tid) for tid in token_ids)

    def _encode(self, text: str, add_special_tokens: bool = True) -> list[int]:
        self.encode_calls.append((text, add_special_tokens))
        raise AssertionError("tok.encode uretimde ve sayimda cagrilmamali")


class _FakeLLM:
    def __init__(
        self,
        *,
        tok: _FakeTokenizer | None = None,
        response_fn: Any = None,
        bad_batch_len: bool = False,
        bad_sample_len: bool = False,
        bad_prompt_token_len: bool = False,
    ) -> None:
        self.calls: list[tuple[list[dict[str, list[int]]], list[Any]]] = []
        self._tok = tok or _FakeTokenizer()
        self.response_fn = response_fn
        self.bad_batch_len = bad_batch_len
        self.bad_sample_len = bad_sample_len
        self.bad_prompt_token_len = bad_prompt_token_len

    def get_tokenizer(self) -> _FakeTokenizer:
        return self._tok

    def generate(self, prompts: list[Any], params: list[Any]) -> list[Any]:
        self.calls.append((list(prompts), list(params)))
        outs = []
        for idx, (p, sp) in enumerate(zip(prompts, params)):
            if not isinstance(p, dict) or "prompt_token_ids" not in p:
                raise TypeError(f"TokensPrompt dict bekleniyor, gelen: {type(p).__name__}")
            pt_ids = list(p["prompt_token_ids"])
            if self.bad_prompt_token_len:
                pt_ids = pt_ids + [999999]
            n = int(sp.kwargs["n"])
            items = []
            for k in range(n):
                if self.response_fn is not None:
                    text, finish_reason = self.response_fn(idx, k, p, sp)
                else:
                    text = (
                        "### FILE: pkg/app.py\n"
                        "<<<<<<< SEARCH\n"
                        "    return user_val\n"
                        "=======\n"
                        f"    return sanitize(user_val, {k})\n"
                        ">>>>>>> REPLACE\n"
                    )
                    finish_reason = "stop"
                token_ids = (
                    list(range(int(sp.kwargs["max_tokens"])))
                    if finish_reason == "length"
                    else list(range(max(1, len(text.split()))))
                )
                items.append(
                    types.SimpleNamespace(text=text, token_ids=token_ids, finish_reason=finish_reason)
                )
            if self.bad_sample_len:
                items = items[:-1]
            outs.append(
                types.SimpleNamespace(
                    outputs=items,
                    prompt_token_ids=pt_ids,
                )
            )
        if self.bad_batch_len:
            return outs[:-1]
        return outs


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


# ---- 1. AST sizdirmazlik ve hucre koruyucusu --------------------------------

def test_kaggle_generate_week12_ast_leakage_and_cell_guard() -> None:
    raw = KAGGLE_W12.read_bytes()
    assert b"\r" not in raw, "kaggle/generate_week12_devstral.py LF olmali"
    source = raw.decode("utf-8")
    tree = ast.parse(source, filename=str(KAGGLE_W12))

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
        "aegis.db",
        "patches",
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
        assert "payload" not in low and "variant" not in low and low != "pgs"

    # OfflineReplayGenerator'da K3 kipini tetikleyen anahtarlar betikte olmamali.
    for k3_key in ("experiment", "round", "prompt_sha256"):
        assert k3_key not in str_literals, f"K3 anahtari betikte bulunmamali: {k3_key!r}"

    expected_literals = {
        PRIMARY_MODEL,
        BACKUP_MODEL,
        "aegis_evidence_v1_taint_v2_b6000.jsonl",
        "0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8",
        "w12-dev-taint-v2-t0",
        "w12-dev-taint-v2-t07-n4",
        "0.34.0",
        "model_revision",
        "max_model_len",
        "vllm_version",
        "torch_version",
    }
    assert expected_literals.issubset(set(str_literals))

    with pytest.raises(RuntimeError, match="llm"):
        exec(compile(source, str(KAGGLE_W12), "exec"), {"__name__": "__main__"})

    assert "tokenize=False" not in source
    assert not any(
        isinstance(node, ast.Attribute) and node.attr == "encode"
        for node in ast.walk(tree)
    ), "tok.encode yolu koddan kaldirilmis olmali"


# ---- 2. detect_trailing_repetition birim testleri ---------------------------

def test_detect_trailing_repetition() -> None:
    mod = importlib.import_module("kaggle.generate_week12_devstral")

    clean = "### FILE: app.py\n<<<<<<< SEARCH\nx = 1\n=======\nx = 2\n>>>>>>> REPLACE\n"
    res_clean = mod.detect_trailing_repetition(clean)
    assert res_clean["repetitive"] is False

    # Sonda tek satir 5+ tekrar (bos satirlar yoksayilir).
    single_5 = "header\n" + "\n".join(["repeat_line", ""] * 5)
    res_s5 = mod.detect_trailing_repetition(single_5)
    assert res_s5 == {"period": 1, "repeats": 5, "repetitive": True}

    # Sonda 3 satirlik blok 5+ tekrar.
    block3 = "prefix\n" + ("line_a\nline_b\nline_c\n" * 6)
    res_b3 = mod.detect_trailing_repetition(block3)
    assert res_b3 == {"period": 3, "repeats": 6, "repetitive": True}

    # Ortada tekrar (sonda degil) -> False.
    middle = ("mid_loop\n" * 7) + "final_line_1\nfinal_line_2\n"
    res_mid = mod.detect_trailing_repetition(middle)
    assert res_mid["repetitive"] is False

    # 4 tekrar -> False (esik en az 5).
    four_times = "intro\n" + ("a\nb\n" * 4)
    res_4 = mod.detect_trailing_repetition(four_times)
    assert res_4["repetitive"] is False
    assert res_4["repeats"] == 4

    # Bos metin -> False.
    assert mod.detect_trailing_repetition("   \n\n  ") == {
        "period": 0,
        "repeats": 0,
        "repetitive": False,
    }


def test_render_prompt_token_ids_and_leading_bos() -> None:
    mod = importlib.import_module("kaggle.generate_week12_devstral")

    tok = _FakeTokenizer(bos_token_id=1, template_bos_count=1)
    token_ids = mod.render_prompt_token_ids(
        tok,
        [{"role": "user", "content": "fix security bug"}],
    )
    assert isinstance(token_ids, list) and all(type(tid) is int for tid in token_ids)
    assert tok.encode_calls == []
    assert len(tok.chat_template_calls) == 1
    assert tok.chat_template_calls[0][1:] == (True, True)
    assert mod.count_leading_bos(token_ids, 1) == 1
    assert mod.count_leading_bos([1, 1, 5, 1], 1) == 2
    assert mod.count_leading_bos([0, 0, 5], 0) == 2
    assert mod.count_leading_bos([1, 1, 5], None) == 0

    # apply_chat_template {"input_ids": [...]} dondururse de calismali.
    tok_dict = _FakeTokenizer(bos_token_id=1, template_bos_count=1, return_dict=True)
    dict_ids = mod.render_prompt_token_ids(
        tok_dict,
        [{"role": "user", "content": "fix security bug"}],
    )
    assert dict_ids == token_ids
    assert tok_dict.encode_calls == []

    # Gecersiz donus tipleri RuntimeError firlatmali.
    for bad_ret in ("<s>user: fix", {"attention_mask": [1, 1]}, [True, 1], ["1", "2"], 42):
        bad_tok = types.SimpleNamespace(
            bos_token_id=1,
            apply_chat_template=lambda msgs, tokenize=False, add_generation_prompt=True, r=bad_ret: r,
        )
        with pytest.raises(RuntimeError):
            mod.render_prompt_token_ids(bad_tok, [{"role": "user", "content": "x"}])


# ---- 3. `run` kipi uctan uca ve OfflineReplayGenerator uyumu ---------------

def test_week12_run_end_to_end_and_offline_replay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _install_fake_env(monkeypatch, tmp_path)
    data_dir, out_dir = _prepare_dirs(tmp_path)

    monkeypatch.setenv("AEGIS_KAGGLE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("AEGIS_KAGGLE_OUT_DIR", str(out_dir))
    monkeypatch.setenv("AEGIS_W12_MODE", "run")
    monkeypatch.delenv("AEGIS_W12_MODEL", raising=False)
    monkeypatch.delenv("AEGIS_W12_MAX_MODEL_LEN", raising=False)

    def _resp_fn(idx: int, k: int, prompt: str, sp: Any) -> tuple[str, str]:
        del prompt, sp
        if idx == 0 and k == 0:
            return "### truncated", "length"
        if idx == 1 and k == 0:
            return "   ", "stop"
        return f"patch-text-{idx}-{k}", "stop"

    llm = _FakeLLM(response_fn=_resp_fn)
    capsys.readouterr()
    runpy.run_path(str(KAGGLE_W12), init_globals={"llm": llm})
    stdout = capsys.readouterr().out

    # 32 istem / CHUNK 16 = 2 cagri per kol -> toplam 4 cagri.
    assert len(llm.calls) == 4
    assert all(
        isinstance(item, dict) and set(item.keys()) == {"prompt_token_ids"}
        for call_prompts, _ in llm.calls
        for item in call_prompts
    )
    assert llm.get_tokenizer().encode_calls == []
    assert len(llm.get_tokenizer().chat_template_calls) == 64
    assert all(
        tokenize is True and add_gen is True
        for _, tokenize, add_gen in llm.get_tokenizer().chat_template_calls
    )
    t0_sp = llm.calls[0][1][0].kwargs
    assert t0_sp == {"temperature": 0.0, "top_p": 1.0, "max_tokens": 1536, "n": 1, "seed": 0}
    t07_sp = llm.calls[2][1][0].kwargs
    assert t07_sp == {"temperature": 0.7, "top_p": 0.95, "max_tokens": 1536, "n": 4, "seed": 0}

    assert not (out_dir / "probe_w12-dev.json").exists()
    t0_path = out_dir / "outputs_w12-dev-taint-v2-t0.jsonl"
    t07_path = out_dir / "outputs_w12-dev-taint-v2-t07-n4.jsonl"
    assert t0_path.is_file() and t07_path.is_file()

    t0_rows = _read_jsonl(t0_path)
    t07_rows = _read_jsonl(t07_path)
    assert len(t0_rows) == 32
    assert len(t07_rows) == 128

    prompt_rows = _read_jsonl(PROMPTS_SRC)
    expected_vids = [r["vuln_id"] for r in prompt_rows]

    assert [(r["vuln_id"], r["sample_idx"]) for r in t0_rows] == [(v, 0) for v in expected_vids]
    assert len({(r["vuln_id"], r["sample_idx"]) for r in t07_rows}) == 128
    assert [(r["vuln_id"], r["sample_idx"]) for r in t07_rows] == [
        (v, k) for v in expected_vids for k in range(4)
    ]

    forbidden_keys = {"experiment", "round", "prompt_sha256"}
    required_extra = {
        "model_revision",
        "max_model_len",
        "vllm_version",
        "torch_version",
        "evidence_arm",
        "evidence_selector",
        "evidence_budget",
        "evidence_tau_q",
        "budget_trimmed",
    }
    t0_expected_pt = [
        len(item["prompt_token_ids"])
        for call_prompts, _ in llm.calls[:2]
        for item in call_prompts
    ]
    assert [r["prompt_tokens"] for r in t0_rows] == t0_expected_pt

    for r in t0_rows:
        assert r["model"] == PRIMARY_MODEL
        assert r["model_revision"] == "rev-w12-test-001"
        assert r["provider"] == "kaggle-vllm"
        assert r["temperature"] == 0.0
        assert r["top_p"] == 1.0
        assert r["seed"] == 0
        assert r["max_tokens"] == 1536
        assert r["max_model_len"] == 8192
        assert r["vllm_version"] == "0.34.0"
        assert r["torch_version"] == "2.5.1+cu130"
        assert forbidden_keys.isdisjoint(r.keys())
        assert required_extra.issubset(r.keys())

    for r in t07_rows:
        assert r["model"] == PRIMARY_MODEL
        assert r["model_revision"] == "rev-w12-test-001"
        assert r["provider"] == "kaggle-vllm"
        assert r["temperature"] == 0.7
        assert r["top_p"] == 0.95
        assert r["seed"] == 0
        assert r["max_tokens"] == 1536
        assert r["max_model_len"] == 8192
        assert forbidden_keys.isdisjoint(r.keys())
        assert required_extra.issubset(r.keys())

    assert "w12-dev-taint-v2-t0" in stdout and "32" in stdout
    assert "w12-dev-taint-v2-t07-n4" in stdout and "128" in stdout
    assert "finish_reason=length" in stdout
    assert "bos yanit" in stdout or "bos_yanit" in stdout
    assert str(t0_path) in stdout and str(t07_path) in stdout

    # OfflineReplayGenerator ile strict_match=True altinda 32/32 ve 128/128 okunabilmeli.
    reqs_t0 = load_prompt_jsonl(PROMPTS_SRC, n=1, temperature=0.0, seed=0)
    cands_t0 = OfflineReplayGenerator(t0_path, strict_match=True).generate(reqs_t0)
    assert len(cands_t0) == 32
    assert all(c.model == PRIMARY_MODEL and c.extra["model_revision"] == "rev-w12-test-001" for c in cands_t0)
    assert all(c.extra["top_p"] == 1.0 and c.extra["max_model_len"] == 8192 for c in cands_t0)

    reqs_t07 = load_prompt_jsonl(PROMPTS_SRC, n=4, temperature=0.7, seed=0)
    cands_t07 = OfflineReplayGenerator(t07_path, strict_match=True).generate(reqs_t07)
    assert len(cands_t07) == 128
    assert all(c.extra["top_p"] == 0.95 for c in cands_t07)


def test_week12_backup_model_allowed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_env(monkeypatch, tmp_path, model_name=BACKUP_MODEL, revision="rev-backup-002")
    data_dir, out_dir = _prepare_dirs(tmp_path)

    monkeypatch.setenv("AEGIS_KAGGLE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("AEGIS_KAGGLE_OUT_DIR", str(out_dir))
    monkeypatch.setenv("AEGIS_W12_MODE", "run")
    monkeypatch.setenv("AEGIS_W12_MODEL", BACKUP_MODEL)
    monkeypatch.setenv("AEGIS_W12_MAX_MODEL_LEN", "12288")

    runpy.run_path(str(KAGGLE_W12), init_globals={"llm": _FakeLLM()})
    t0_rows = _read_jsonl(out_dir / "outputs_w12-dev-taint-v2-t0.jsonl")
    assert len(t0_rows) == 32
    assert all(r["model"] == BACKUP_MODEL and r["max_model_len"] == 12288 for r in t0_rows)


# ---- 4. Kesintiden devam ve uyumsuzluk reddi -------------------------------

def test_week12_resume_partial_outputs_no_duplicates(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_env(monkeypatch, tmp_path)
    data_dir, out_dir = _prepare_dirs(tmp_path)

    monkeypatch.setenv("AEGIS_KAGGLE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("AEGIS_KAGGLE_OUT_DIR", str(out_dir))
    monkeypatch.setenv("AEGIS_W12_MODE", "run")

    runpy.run_path(str(KAGGLE_W12), init_globals={"llm": _FakeLLM()})

    t0_path = out_dir / "outputs_w12-dev-taint-v2-t0.jsonl"
    t07_path = out_dir / "outputs_w12-dev-taint-v2-t07-n4.jsonl"

    # Yari kesilme benzetimi: t0 ilk 16 satir (sonda \n yok), t07 ilk 65 satir (sample_idx=0 dahil).
    t0_lines = t0_path.read_text(encoding="utf-8").splitlines()
    t0_path.write_text("\n".join(t0_lines[:16]), encoding="utf-8", newline="\n")

    t07_lines = t07_path.read_text(encoding="utf-8").splitlines()
    t07_path.write_text("\n".join(t07_lines[:65]), encoding="utf-8", newline="\n")

    llm_resume = _FakeLLM()
    runpy.run_path(str(KAGGLE_W12), init_globals={"llm": llm_resume})

    # t0: kalan 16 istem (1 cagri); t07: kalan 16 istem (1 cagri).
    assert len(llm_resume.calls) == 2

    t0_final = _read_jsonl(t0_path)
    t07_final = _read_jsonl(t07_path)
    assert len(t0_final) == 32
    assert len(t07_final) == 128
    assert len({(r["vuln_id"], r["sample_idx"]) for r in t0_final}) == 32
    assert len({(r["vuln_id"], r["sample_idx"]) for r in t07_final}) == 128

    # Ucuncu kosuda hic yeni cagri yapilmamali.
    llm_noop = _FakeLLM()
    runpy.run_path(str(KAGGLE_W12), init_globals={"llm": llm_noop})
    assert llm_noop.calls == []


@pytest.mark.parametrize(
    "mutation",
    [
        {"model": BACKUP_MODEL},
        {"model_revision": "rev-CHANGED"},
        {"top_p": 0.95},
        {"max_model_len": 12288},
        {"temperature": 0.7},
        {"seed": 1},
        {"max_tokens": 512},
        {"vllm_version": "0.33.0"},
        {"torch_version": "2.4.0"},
        {"__pop__": "model_revision"},
        {"__pop__": "max_model_len"},
        {"__pop__": "top_p"},
    ],
)
def test_week12_resume_mismatch_and_missing_fields_raise(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mutation: dict[str, Any],
) -> None:
    _install_fake_env(monkeypatch, tmp_path)
    data_dir, out_dir = _prepare_dirs(tmp_path)

    monkeypatch.setenv("AEGIS_KAGGLE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("AEGIS_KAGGLE_OUT_DIR", str(out_dir))
    monkeypatch.setenv("AEGIS_W12_MODE", "run")

    runpy.run_path(str(KAGGLE_W12), init_globals={"llm": _FakeLLM()})

    t0_path = out_dir / "outputs_w12-dev-taint-v2-t0.jsonl"
    lines = t0_path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    if "__pop__" in mutation:
        rec.pop(mutation["__pop__"], None)
    else:
        rec.update(mutation)
    lines[0] = json.dumps(rec, ensure_ascii=False)
    t0_path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    with pytest.raises(ValueError, match="devam uyumsuzlugu"):
        runpy.run_path(str(KAGGLE_W12), init_globals={"llm": _FakeLLM()})


# ---- 5. Hata dallari -------------------------------------------------------

def test_week12_error_branches(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _install_fake_env(monkeypatch, tmp_path)
    data_dir, out_dir = _prepare_dirs(tmp_path)

    monkeypatch.setenv("AEGIS_KAGGLE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("AEGIS_KAGGLE_OUT_DIR", str(out_dir))

    # 1) Baglam asimi -> ValueError (llm.generate hic cagrilmamali).
    monkeypatch.setenv("AEGIS_W12_MODE", "run")
    overflow_llm = _FakeLLM(tok=_FakeTokenizer(fixed_token_count=6657))
    with pytest.raises(ValueError, match="Baglam asimi"):
        runpy.run_path(str(KAGGLE_W12), init_globals={"llm": overflow_llm})
    assert overflow_llm.calls == []

    # 2) Izin listesinde olmayan model -> ValueError.
    monkeypatch.setenv("AEGIS_W12_MODEL", "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ")
    with pytest.raises(ValueError, match="AEGIS_W12_MODEL"):
        runpy.run_path(str(KAGGLE_W12), init_globals={"llm": _FakeLLM()})
    monkeypatch.delenv("AEGIS_W12_MODEL", raising=False)

    # 3) Gecersiz MAX_MODEL_LEN -> ValueError.
    for bad_mml in ("4096", "16384", "not-an-int"):
        monkeypatch.setenv("AEGIS_W12_MAX_MODEL_LEN", bad_mml)
        with pytest.raises(ValueError, match="AEGIS_W12_MAX_MODEL_LEN"):
            runpy.run_path(str(KAGGLE_W12), init_globals={"llm": _FakeLLM()})
    monkeypatch.delenv("AEGIS_W12_MAX_MODEL_LEN", raising=False)

    # 4) Gecersiz MODE -> ValueError.
    monkeypatch.setenv("AEGIS_W12_MODE", "eval")
    with pytest.raises(ValueError, match="AEGIS_W12_MODE"):
        runpy.run_path(str(KAGGLE_W12), init_globals={"llm": _FakeLLM()})
    monkeypatch.setenv("AEGIS_W12_MODE", "run")

    # 5) apply_chat_template eksik tokenizer -> RuntimeError.
    no_tmpl_llm = _FakeLLM(tok=_FakeTokenizer(has_chat_template=False))
    with pytest.raises(RuntimeError, match="tokenizer_mode=auto ile yukleyin"):
        runpy.run_path(str(KAGGLE_W12), init_globals={"llm": no_tmpl_llm})

    # 6) vLLM cikti sayisi ve ornek sayisi uyusmazligi -> RuntimeError.
    with pytest.raises(RuntimeError, match="cikti sayisi uyusmuyor"):
        runpy.run_path(str(KAGGLE_W12), init_globals={"llm": _FakeLLM(bad_batch_len=True)})
    with pytest.raises(RuntimeError, match="ornek sayisi uyusmuyor"):
        runpy.run_path(str(KAGGLE_W12), init_globals={"llm": _FakeLLM(bad_sample_len=True)})

    # 7) Istem SHA-256 uyusmazligi -> RuntimeError.
    prompt_copy = data_dir / PROMPTS_SRC.name
    prompt_copy.write_text(prompt_copy.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="SHA-256"):
        runpy.run_path(str(KAGGLE_W12), init_globals={"llm": _FakeLLM()})

    # 8) vllm != 0.34.0 ve eksik torch -> RuntimeError.
    shutil.copy2(PROMPTS_SRC, prompt_copy)
    _install_fake_env(monkeypatch, tmp_path, vllm_version="0.33.0")
    with pytest.raises(RuntimeError, match="0.34.0"):
        runpy.run_path(str(KAGGLE_W12), init_globals={"llm": _FakeLLM()})

    _install_fake_env(monkeypatch, tmp_path, torch_version=None)
    with pytest.raises(RuntimeError, match="torch"):
        runpy.run_path(str(KAGGLE_W12), init_globals={"llm": _FakeLLM()})


# ---- 6. `probe` kipi ve baglam kurali dallari -------------------------------

def test_week12_probe_three_context_branches_and_repetition(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _install_fake_env(monkeypatch, tmp_path)
    data_dir, out_dir = _prepare_dirs(tmp_path)

    monkeypatch.setenv("AEGIS_KAGGLE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("AEGIS_KAGGLE_OUT_DIR", str(out_dir))
    monkeypatch.delenv("AEGIS_W12_MODE", raising=False)  # varsayilan probe
    monkeypatch.delenv("AEGIS_W12_MAX_MODEL_LEN", raising=False)

    # Dal 1: hepsi <= 8192 -> oneri 8192, yalniz ilk 2 istem uretilir, tekrar=yok.
    counts_8192 = [4000] * 31 + [6656]  # 6656 + 1536 = 8192
    llm1 = _FakeLLM(tok=_FakeTokenizer(per_prompt_tokens=counts_8192))
    capsys.readouterr()
    runpy.run_path(str(KAGGLE_W12), init_globals={"llm": llm1})
    out1 = capsys.readouterr().out

    assert len(llm1.calls) == 1
    assert len(llm1.calls[0][0]) == 2
    assert llm1.calls[0][1][0].kwargs == {
        "temperature": 0.0,
        "top_p": 1.0,
        "max_tokens": 1536,
        "n": 1,
        "seed": 0,
    }
    assert "ONERI: AEGIS_W12_MAX_MODEL_LEN=8192" in out1
    assert "BOS: bastaki_bos_en_az=1 en_cok=1 (bos_token_id=1)" in out1
    assert "PROBE: yukleme=ok, oneri=8192, tekrar=yok" in out1
    assert "UYARI" not in out1
    assert list(out_dir.glob("outputs_*.jsonl")) == []
    assert all(
        isinstance(item, dict) and set(item.keys()) == {"prompt_token_ids"}
        for item in llm1.calls[0][0]
    )
    assert llm1.get_tokenizer().encode_calls == []
    assert len(llm1.get_tokenizer().chat_template_calls) == 32
    assert all(
        tokenize is True and add_gen is True
        for _, tokenize, add_gen in llm1.get_tokenizer().chat_template_calls
    )

    probe_json = json.loads((out_dir / "probe_w12-dev.json").read_text(encoding="utf-8"))
    assert probe_json["recommended_max_model_len"] == 8192
    assert probe_json["n_prompts"] == 32
    assert probe_json["tokenizer_type"] == f"{_FakeTokenizer.__module__}.{_FakeTokenizer.__name__}"
    assert probe_json["bos_token_id"] == 1
    assert isinstance(probe_json["first_prompt_head_ids"], list)
    assert len(probe_json["first_prompt_head_ids"]) == 8
    assert probe_json["first_prompt_head_ids"][0] == 1
    assert isinstance(probe_json["first_prompt_head_decoded"], str)
    assert probe_json["token_stats"]["leading_bos_min"] == 1
    assert probe_json["token_stats"]["leading_bos_max"] == 1
    assert len(probe_json["samples"]) == 2
    assert all(not s["skipped"] and s["repetition"]["repetitive"] is False for s in probe_json["samples"])

    # Dal 2a: > 8192 ve <= 12288 (ilk 2 istem de sigmiyor) -> oneri 12288 + UYARI + atlama.
    counts_12288 = [7000] * 31 + [10752]  # 10752 + 1536 = 12288
    llm2 = _FakeLLM(tok=_FakeTokenizer(per_prompt_tokens=counts_12288))
    capsys.readouterr()
    runpy.run_path(str(KAGGLE_W12), init_globals={"llm": llm2})
    out2 = capsys.readouterr().out
    assert llm2.calls == []
    assert "ONERI: AEGIS_W12_MAX_MODEL_LEN=12288" in out2
    assert "UYARI" in out2
    assert "PROBE: yukleme=ok, oneri=12288, tekrar=yok" in out2
    probe_json2 = json.loads((out_dir / "probe_w12-dev.json").read_text(encoding="utf-8"))
    assert all(s["skipped"] is True for s in probe_json2["samples"])

    # Dal 2b: MAX_MODEL_LEN=12288 ile yuklendiginde UYARI yok, 2 istem uretilir ve tekrar=var yakalanir.
    monkeypatch.setenv("AEGIS_W12_MAX_MODEL_LEN", "12288")

    def _rep_fn(idx: int, k: int, p: str, sp: Any) -> tuple[str, str]:
        del k, p, sp
        if idx == 1:
            return "prefix\n" + ("loop_a\nloop_b\n" * 6), "length"
        return "ok_line", "stop"

    llm2b = _FakeLLM(tok=_FakeTokenizer(per_prompt_tokens=counts_12288), response_fn=_rep_fn)
    capsys.readouterr()
    runpy.run_path(str(KAGGLE_W12), init_globals={"llm": llm2b})
    out2b = capsys.readouterr().out
    assert len(llm2b.calls) == 1 and len(llm2b.calls[0][0]) == 2
    assert "UYARI" not in out2b
    assert "PROBE: yukleme=ok, oneri=12288, tekrar=var" in out2b
    probe_json2b = json.loads((out_dir / "probe_w12-dev.json").read_text(encoding="utf-8"))
    assert probe_json2b["samples"][1]["repetition"] == {"period": 2, "repeats": 6, "repetitive": True}

    # Dal 3: > 12288 -> RuntimeError.
    counts_over = [5000] * 31 + [10753]  # 10753 + 1536 = 12289 > 12288
    llm3 = _FakeLLM(tok=_FakeTokenizer(per_prompt_tokens=counts_over))
    with pytest.raises(RuntimeError, match="12288"):
        runpy.run_path(str(KAGGLE_W12), init_globals={"llm": llm3})


def test_week12_tokens_prompt_bos_and_mismatch_guards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _install_fake_env(monkeypatch, tmp_path)
    data_dir, out_dir = _prepare_dirs(tmp_path)

    monkeypatch.setenv("AEGIS_KAGGLE_DATA_DIR", str(data_dir))
    monkeypatch.setenv("AEGIS_KAGGLE_OUT_DIR", str(out_dir))
    monkeypatch.delenv("AEGIS_W12_MAX_MODEL_LEN", raising=False)

    # (a), (b) ve (g): Tek BOS'lu (1) sablon + encode cagrilmaz + TokensPrompt dict; probe ve run gecer.
    monkeypatch.setenv("AEGIS_W12_MODE", "probe")
    tok_single_probe = _FakeTokenizer(bos_token_id=1, template_bos_count=1, has_encode=False)
    llm_single_probe = _FakeLLM(tok=tok_single_probe)
    capsys.readouterr()
    runpy.run_path(str(KAGGLE_W12), init_globals={"llm": llm_single_probe})
    probe_out = capsys.readouterr().out
    assert "BOS: bastaki_bos_en_az=1 en_cok=1 (bos_token_id=1)" in probe_out
    probe_doc = json.loads((out_dir / "probe_w12-dev.json").read_text(encoding="utf-8"))
    assert probe_doc["tokenizer_type"] == f"{_FakeTokenizer.__module__}.{_FakeTokenizer.__name__}"
    assert probe_doc["bos_token_id"] == 1
    assert isinstance(probe_doc["first_prompt_head_ids"], list)
    assert len(probe_doc["first_prompt_head_ids"]) == 8
    assert probe_doc["first_prompt_head_ids"][0] == 1
    assert isinstance(probe_doc["first_prompt_head_decoded"], str)
    assert probe_doc["token_stats"]["leading_bos_min"] == 1
    assert probe_doc["token_stats"]["leading_bos_max"] == 1
    assert tok_single_probe.encode_calls == []
    assert len(tok_single_probe.chat_template_calls) == 32
    assert all(
        tokenize is True and add_gen is True
        for _, tokenize, add_gen in tok_single_probe.chat_template_calls
    )
    assert all(
        isinstance(item, dict) and set(item.keys()) == {"prompt_token_ids"}
        for call_prompts, _ in llm_single_probe.calls
        for item in call_prompts
    )

    monkeypatch.setenv("AEGIS_W12_MODE", "run")
    tok_single_run = _FakeTokenizer(bos_token_id=1, template_bos_count=1, has_encode=False)
    llm_single_run = _FakeLLM(tok=tok_single_run)
    runpy.run_path(str(KAGGLE_W12), init_globals={"llm": llm_single_run})
    assert tok_single_run.encode_calls == []
    assert len(tok_single_run.chat_template_calls) == 64
    assert all(
        tokenize is True and add_gen is True
        for _, tokenize, add_gen in tok_single_run.chat_template_calls
    )
    assert all(
        isinstance(item, dict) and set(item.keys()) == {"prompt_token_ids"}
        for call_prompts, _ in llm_single_run.calls
        for item in call_prompts
    )

    # (f): apply_chat_template {"input_ids": [...]} dondururse de probe/run calismali; decode yoksa/hataliysa None.
    for case_name, kw in (
        ("dict_no_decode", {"return_dict": True, "has_decode": False}),
        ("dict_decode_err", {"return_dict": True, "decode_error": True}),
    ):
        monkeypatch.setenv("AEGIS_W12_MODE", "probe")
        out_sub = out_dir / case_name
        out_sub.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv("AEGIS_KAGGLE_OUT_DIR", str(out_sub))
        tok_dict = _FakeTokenizer(bos_token_id=1, template_bos_count=1, **kw)
        runpy.run_path(str(KAGGLE_W12), init_globals={"llm": _FakeLLM(tok=tok_dict)})
        doc = json.loads((out_sub / "probe_w12-dev.json").read_text(encoding="utf-8"))
        assert doc["first_prompt_head_decoded"] is None
        assert len(doc["first_prompt_head_ids"]) == 8
        assert doc["token_stats"]["leading_bos_min"] == 1
        assert doc["token_stats"]["leading_bos_max"] == 1

    # (c) ve (d): BOS'suz (0) ve cift BOS (2) hem probe hem run kipinde RuntimeError firlatmali.
    for bos_count in (0, 2):
        for mode in ("probe", "run"):
            monkeypatch.setenv("AEGIS_W12_MODE", mode)
            out_sub = out_dir / f"bad_bos_{bos_count}_{mode}"
            out_sub.mkdir(parents=True, exist_ok=True)
            monkeypatch.setenv("AEGIS_KAGGLE_OUT_DIR", str(out_sub))
            bad_bos_llm = _FakeLLM(tok=_FakeTokenizer(bos_token_id=1, template_bos_count=bos_count))
            capsys.readouterr()
            with pytest.raises(RuntimeError, match="BOS"):
                runpy.run_path(str(KAGGLE_W12), init_globals={"llm": bad_bos_llm})
            assert bad_bos_llm.calls == []
            if mode == "probe":
                assert (
                    f"BOS: bastaki_bos_en_az={bos_count} en_cok={bos_count} (bos_token_id=1)"
                    in capsys.readouterr().out
                )

    # (e): bos_token_id = None (veya bool) hem probe hem run kipinde RuntimeError firlatmali.
    for bad_bos_id in (None, True):
        for mode in ("probe", "run"):
            monkeypatch.setenv("AEGIS_W12_MODE", mode)
            out_sub = out_dir / f"none_bos_{bad_bos_id}_{mode}"
            out_sub.mkdir(parents=True, exist_ok=True)
            monkeypatch.setenv("AEGIS_KAGGLE_OUT_DIR", str(out_sub))
            none_bos_llm = _FakeLLM(tok=_FakeTokenizer(bos_token_id=bad_bos_id, template_bos_count=1))
            with pytest.raises(RuntimeError, match="bos_token_id"):
                runpy.run_path(str(KAGGLE_W12), init_globals={"llm": none_bos_llm})
            assert none_bos_llm.calls == []

    # (d): vLLM'in dondurdugu prompt_token_ids uzunlugu sayimla uyusmazsa RuntimeError.
    for mode in ("probe", "run"):
        monkeypatch.setenv("AEGIS_W12_MODE", mode)
        out_sub = out_dir / f"mismatch_{mode}"
        out_sub.mkdir(parents=True, exist_ok=True)
        monkeypatch.setenv("AEGIS_KAGGLE_OUT_DIR", str(out_sub))
        mismatch_llm = _FakeLLM(bad_prompt_token_len=True)
        with pytest.raises(RuntimeError, match="prompt_token_ids"):
            runpy.run_path(str(KAGGLE_W12), init_globals={"llm": mismatch_llm})


# ---- 7. Kosu kilavuzu dogrulamasi ------------------------------------------

def test_runbook_model2_zero_percent_and_commands() -> None:
    text = RUNBOOK_W12.read_text(encoding="utf-8")
    assert text.strip()
    assert "%" not in text, "docs/AEGIS_model2_kosu.md icinde '%' karakteri yasak"
    for required in (
        "aegis_evidence_v1_taint_v2_b6000.jsonl",
        "0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8",
        "vllm==0.34.0",
        "torchaudio",
        "VLLM_WORKER_MULTIPROC_METHOD",
        PRIMARY_MODEL,
        BACKUP_MODEL,
        "AEGIS_W12_MODE",
        "AEGIS_W12_MAX_MODEL_LEN",
        "AEGIS_W12_MODEL",
        "BOS: bastaki_bos_en_az=1 en_cok=1 (bos_token_id=1)",
        "tokenize=False",
        "probe_w12-dev.json",
        "outputs_w12-dev-taint-v2-t0.jsonl",
        "outputs_w12-dev-taint-v2-t07-n4.jsonl",
        "w12-dev-taint-v2-t0",
        "w12-dev-taint-v2-t07-n4",
        "run_aegis_pipeline.py prepare",
        "run_aegis_pipeline.py generate",
        "run_aegis_pipeline.py stage-eval",
        "run_mvp_eval.sh",
        "run_aegis_pipeline.py ingest-eval",
        "run_aegis_pipeline.py report",
        "--oracle-version v2.1",
        "before_w12_dev_ingest",
    ):
        assert required in text, f"Kilavuzda eksik bolum/komut: {required}"
