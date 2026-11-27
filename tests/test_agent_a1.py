"""aegis/agent_a1.py ve scripts/run_agent_a1.py icin kapsamli birim testleri."""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
from typing import Any

import pytest

from aegis import agent_a1 as A1
from aegis import pipeline as PL
from aegis.generator import OfflineReplayGenerator, canonical_messages_sha256

ROOT = Path(__file__).resolve().parents[1]
AGENT_PATH = ROOT / "aegis" / "agent_a1.py"
CLI_PATH = ROOT / "scripts" / "run_agent_a1.py"


def _load_cli():
    spec = importlib.util.spec_from_file_location("run_agent_a1", CLI_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _word_count(s: str) -> int:
    return len(s.split())


def _msg_word_counter(overhead: int = 10) -> A1.MessageCountFn:
    return A1.wrap_text_counter(_word_count, template_overhead=overhead)


def _write_case_repo(
    root: Path,
    vuln_id: str,
    files: dict[str, tuple[str, str]],
) -> tuple[Path, Path]:
    """`files`: {rel_path: (content, is_test)}."""
    src_root = root / "src"
    manifest = ["vuln_id\tpath\tsha256\tn_lines\tis_test\tis_vendor"]
    for rel, (content, is_test) in files.items():
        p = src_root / vuln_id / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        blob = content.encode("utf-8")
        p.write_bytes(blob)
        sha = hashlib.sha256(blob).hexdigest()
        manifest.append(f"{vuln_id}\t{rel}\t{sha}\t{len(content.splitlines())}\t{is_test}\t0")
    mpath = src_root / "manifest.tsv"
    mpath.write_text("\n".join(manifest) + "\n", encoding="utf-8", newline="\n")
    return mpath, src_root


# ------------------------------------------------------------------ AST sizdirmazlik

_FORBIDDEN_LITERALS = (
    "data/variants",
    "payload_expr",
    "pv/",
    "patches/",
    "eval.log",
    "run.log",
    "aegis.db",
)


@pytest.mark.parametrize("target", [AGENT_PATH, CLI_PATH])
def test_ast_zero_leakage_and_no_subprocess(target: Path):
    tree = ast.parse(target.read_text(encoding="utf-8"))
    strings = [
        n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
    ]
    names = [n.id for n in ast.walk(tree) if isinstance(n, ast.Name)]
    names += [n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)]
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")

    for bad in _FORBIDDEN_LITERALS:
        assert not any(bad in s for s in strings), f"{target.name}: yasakli sabit {bad!r}"
        assert bad not in names, f"{target.name}: yasakli ad {bad!r}"

    assert "subprocess" not in imported
    assert not any(
        m.startswith(("aegis.variants", "aegis.accepted_set", "aegis.patch_variants", "aegis.oracle", "aegis.gate", "scripts"))
        for m in imported
    )
    if target == AGENT_PATH:
        assert "sqlite3" not in imported


# ------------------------------------------------------------------ Allowlist & guvenlik

def test_allowlist_excludes_is_test_and_rejects_traversal_and_symlinks(tmp_path: Path):
    mpath, sroot = _write_case_repo(
        tmp_path,
        "CVE-TEST-1",
        {
            "pkg/app.py": ("def f():\n    return 1\n", "0"),
            "tests/test_app.py": ("SECRET_TEST = 'should_never_leak'\n", "1"),
        },
    )
    # is_test=1 dosyasi diskten hic okunmadigi icin diskten silinse bile yukleme basarili olmali
    (sroot / "CVE-TEST-1" / "tests" / "test_app.py").unlink()

    repo = A1.A1SourceRepo.from_manifest("CVE-TEST-1", mpath, sroot)
    assert repo.paths == ("pkg/app.py",)
    assert "tests/test_app.py" not in repo.files

    for bad_path in (
        "tests/test_app.py",
        "does/not/exist.py",
        "../secret.py",
        "pkg/../../etc/passwd",
        "./../tests/test_app.py",
        "pkg/./app.py",
        "/etc/passwd",
        "/pkg/app.py",
        "C:\\Windows\\win.ini",
        "pkg\\app.py",
        "pkg/app.py\x00",
        "",
        ".",
        "..",
    ):
        assert repo.read_file(bad_path, 1, 10) == A1.FORBIDDEN_PATH_ERROR

    assert repo.list_files("../") == A1.FORBIDDEN_PATH_ERROR
    assert repo.list_files("/etc") == A1.FORBIDDEN_PATH_ERROR
    assert repo.list_files("tests/") == "(no files matched)"
    assert repo.search_code("SECRET_TEST") == "(no matches)"
    assert repo.search_code("def", path_prefix="../") == A1.FORBIDDEN_PATH_ERROR


def test_symlink_rejection_in_manifest_and_source_tree(tmp_path: Path):
    mpath, sroot = _write_case_repo(
        tmp_path,
        "CVE-SYM-1",
        {"pkg/app.py": ("x = 1\n", "0")},
    )
    outside = tmp_path / "outside.py"
    outside.write_text("x = 1\n", encoding="utf-8")

    # 1) require_prefix denetimi
    with pytest.raises(A1.A1Error, match="izin verilen kok disinda"):
        A1.A1SourceRepo.from_manifest(
            "CVE-SYM-1", mpath, sroot, require_prefix=tmp_path / "kaggle_input"
        )

    # 2) Kaynak dosyasi symlink ise reddedilmeli (Windows'ta yetki yoksa atla)
    target_file = sroot / "CVE-SYM-1" / "pkg" / "app.py"
    target_file.unlink()
    try:
        os.symlink(outside, target_file)
    except OSError:
        pytest.skip("Bu ortamda symlink olusturma yetkisi yok")

    with pytest.raises(A1.A1Error, match="Sembolik bag"):
        A1.A1SourceRepo.from_manifest("CVE-SYM-1", mpath, sroot)


def test_symlink_rejection_monkeypatched(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    mpath, sroot = _write_case_repo(
        tmp_path,
        "CVE-SYM-2",
        {"pkg/app.py": ("x = 1\n", "0")},
    )
    orig_is_symlink = Path.is_symlink
    monkeypatch.setattr(
        Path,
        "is_symlink",
        lambda self: True if self.name == "app.py" else orig_is_symlink(self),
    )
    with pytest.raises(A1.A1Error, match="Sembolik bag"):
        A1.A1SourceRepo.from_manifest("CVE-SYM-2", mpath, sroot)


# ------------------------------------------------------------------ Arac kirpma limitleri

def test_tool_truncation_limits_and_determinism():
    files = {f"pkg/f_{i:03d}.py": f"val = {i}\n" for i in range(250)}
    files["pkg/long.py"] = "\n".join(f"x={i}" for i in range(1, 201)) + "\n"
    files["pkg/wide.py"] = ("x = '" + ("a" * 350) + "'\n") * 35
    files["pkg/regex_chars.py"] = "pattern = 'a.*b[0]'\n"

    repo = A1.A1SourceRepo.from_files("CVE-TRUNC-1", files)

    # list_files max 200
    lf = repo.list_files()
    lf_lines = lf.splitlines()
    assert len(lf_lines) == 201
    assert lf_lines[0] == "pkg/f_000.py"
    assert lf_lines[-1] == "[truncated: 53 more files]"

    # search_code: duz alt-dize (regex degil), max 30 eslesme, satir max 200 char
    assert repo.search_code("a.*b[0]") == "pkg/regex_chars.py:1: pattern = 'a.*b[0]'"
    sc = repo.search_code("x = '", path_prefix="pkg/wide")
    sc_lines = sc.splitlines()
    assert len(sc_lines) == 31
    assert sc_lines[-1].startswith("[truncated:")
    for match_line in sc_lines[:30]:
        _, content = match_line.split(": ", 1)
        assert len(content) <= 200
        assert content.endswith("[truncated]")

    # read_file: max 120 lines (kisa satirlarla 1800 char siniri altinda)
    rf_lines = repo.read_file("pkg/long.py", 1, 200)
    assert rf_lines.startswith("1: x=1\n")
    assert "120: x=120" in rf_lines
    assert "121: x=121" not in rf_lines
    assert "[truncated: requested lines 1-200, showing 1-120]" in rf_lines

    # read_file: max 1800 chars (wide lines)
    rf_chars = repo.read_file("pkg/wide.py", 1, 30)
    assert len(rf_chars) <= A1.MAX_READ_CHARS
    assert "[truncated: requested lines 1-30," in rf_chars

    # Tek basina 3000 char satir bile 1800 char'i asmaz
    huge_repo = A1.A1SourceRepo.from_files("CVE-HUGE", {"a.py": "z" * 3000})
    rf_huge = huge_repo.read_file("a.py", 1, 1)
    assert len(rf_huge) <= A1.MAX_READ_CHARS
    assert "[truncated: requested lines 1-1," in rf_huge


# ------------------------------------------------------------------ Parser & t=8 dongusu

def test_tool_call_parser_cases():
    call, err = A1.parse_tool_call('<tool_call>{"name": "list_files", "arguments": {"prefix": "pkg/"}}</tool_call>')
    assert err is None and call is not None
    assert call.name == "list_files" and call.arguments == {"prefix": "pkg/"}

    # Birden fazla tool_call reddedilir
    call2, err2 = A1.parse_tool_call(
        '<tool_call>{"name": "list_files", "arguments": {}}</tool_call>\n'
        '<tool_call>{"name": "list_files", "arguments": {}}</tool_call>'
    )
    assert call2 is None and err2 is not None

    # Kapanmamis etiket
    _, err3 = A1.parse_tool_call('<tool_call>{"name": "list_files"}')
    assert err3 is not None

    # Bilinmeyen arac veya bozuk arguman
    _, err4 = A1.parse_tool_call('<tool_call>{"name": "run_shell", "arguments": {}}</tool_call>')
    assert err4 is not None
    _, err5 = A1.parse_tool_call('<tool_call>{"name": "read_file", "arguments": {"path": "a.py", "start_line": true}}</tool_call>')
    assert err5 is not None


def test_parse_tool_call_p2_bare_json_acceptance_and_rejections():
    bare_sc = '{"name": "search_code", "arguments": {"query": "x", "path_prefix": ""}}'

    # Varsayilan (allow_bare_json=False): eski davranis birebir korunur.
    c_off, e_off = A1.parse_tool_call(bare_sc)
    assert c_off is None and e_off is None

    # allow_bare_json=True: bas/son boslukla tek JSON nesnesi kabul edilir ve bare_json=True isaretlenir.
    c_on, e_on = A1.parse_tool_call(f"  \n{bare_sc}\n  ", allow_bare_json=True)
    assert e_on is None and c_on is not None
    assert c_on.name == "search_code"
    assert c_on.arguments == {"query": "x", "path_prefix": ""}
    assert c_on.bare_json is True

    # Etiketli cagri allow_bare_json=True iken de ayni calisir (bare_json=False).
    c_tag, e_tag = A1.parse_tool_call(f"<tool_call>{bare_sc}</tool_call>", allow_bare_json=True)
    assert e_tag is None and c_tag is not None
    assert c_tag.name == "search_code" and c_tag.bare_json is False

    # Red vakalari: cit, iki nesne, onunde/arkasinda metin, name yok, JSON dizi, SEARCH/REPLACE ile karisik.
    reject_cases = [
        '```json\n{"name": "list_files", "arguments": {}}\n```',
        '{"name": "list_files", "arguments": {}}\n{"name": "search_code", "arguments": {"query": "x"}}',
        'Let me inspect first:\n{"name": "list_files", "arguments": {}}',
        '{"name": "list_files", "arguments": {}}\nDone.',
        '{"tool": "list_files", "arguments": {}}',
        '[{"name": "list_files", "arguments": {}}]',
        '{"name": "list_files", "arguments": {}}\n### FILE: pkg/app.py\n<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\n',
    ]
    for raw in reject_cases:
        c_bad, e_bad = A1.parse_tool_call(raw, allow_bare_json=True)
        assert c_bad is None and e_bad is None, f"Reddedilmeliydi: {raw!r}"

    # name tasiyan ama gecersiz arac/arguman iceren ciplak JSON ayni dogrulamadan gecer.
    c_inv, e_inv = A1.parse_tool_call('{"name": "run_shell", "arguments": {}}', allow_bare_json=True)
    assert c_inv is None and e_inv is not None
    c_inv2, e_inv2 = A1.parse_tool_call(
        '{"name": "read_file", "arguments": {"path": "a.py", "start_line": true}}',
        allow_bare_json=True,
    )
    assert c_inv2 is None and e_inv2 is not None


def test_run_agent_a1_p2_counters_and_main_unchanged():
    repo = A1.A1SourceRepo.from_files("CVE-P2-1", {"pkg/app.py": "def f():\n    return 1\n"})
    count_fn = _msg_word_counter(10)
    patch = "### FILE: pkg/app.py\n<<<<<<< SEARCH\n    return 1\n=======\n    return 2\n>>>>>>> REPLACE\n"

    def _make_gen(seq: list[str]):
        idx = {"t": 0}

        def gen(messages: list[dict[str, str]], max_tokens: int) -> A1.StepCompletion:
            del max_tokens
            t = idx["t"]
            idx["t"] += 1
            txt = seq[t]
            return A1.StepCompletion(
                text=txt,
                completion_tokens=len(txt.split()),
                finish_reason="stop",
                prompt_tokens=count_fn(messages),
            )

        return gen

    # Ana kol (allow_bare_json=False): yeni -p2 alanlari yazilmaz.
    main_rec = A1.run_agent_a1(
        vuln_id="CVE-P2-1",
        cwes=["CWE-79"],
        summary="test",
        repo=repo,
        generate_fn=_make_gen([
            '<tool_call>{"name": "list_files", "arguments": {}}</tool_call>',
            patch,
        ]),
        count=count_fn,
        model_revision="rev1",
        vllm_version="0.34.0",
        torch_version="2.4.0",
        measure_latency=False,
    )
    assert "n_bare_json_tool_calls" not in main_rec
    assert "tool_call_parser" not in main_rec

    # -p2 kolu (allow_bare_json=True): ciplak JSON + etiketli + gecersiz + SEARCH/REPLACE karisik reddi.
    p2_rec = A1.run_agent_a1(
        vuln_id="CVE-P2-1",
        cwes=["CWE-79"],
        summary="test",
        repo=repo,
        generate_fn=_make_gen([
            '{"name": "search_code", "arguments": {"query": "return 1", "path_prefix": ""}}',
            '<tool_call>{"name": "read_file", "arguments": {"path": "pkg/app.py", "start_line": 1, "end_line": 2}}</tool_call>',
            '{"name": "run_shell", "arguments": {}}',
            patch,
        ]),
        count=count_fn,
        model_revision="rev1",
        vllm_version="0.34.0",
        torch_version="2.4.0",
        measure_latency=False,
        allow_bare_json=True,
    )
    assert p2_rec["tool_call_parser"] == A1.TOOL_CALL_PARSER_P2
    assert p2_rec["n_tool_calls"] == 2
    assert p2_rec["n_search_code"] == 1
    assert p2_rec["n_read_file"] == 1
    assert p2_rec["n_bare_json_tool_calls"] == 1
    assert p2_rec["n_invalid_tool_calls"] == 1
    assert 0 <= p2_rec["n_bare_json_tool_calls"] <= p2_rec["n_tool_calls"]


def test_forced_step8_finalization_and_invalid_tool_recovery():
    repo = A1.A1SourceRepo.from_files("CVE-LOOP-1", {"pkg/app.py": "def f():\n    return 1\n"})
    count_fn = _msg_word_counter(10)
    patch = "### FILE: pkg/app.py\n<<<<<<< SEARCH\n    return 1\n=======\n    return 2\n>>>>>>> REPLACE\n"

    calls = {"t": 0}

    def gen(messages: list[dict[str, str]], max_tokens: int) -> A1.StepCompletion:
        calls["t"] += 1
        t = calls["t"]
        pt = count_fn(messages)
        if t == 1:
            txt = "let me think without a tool call or patch"  # invalid_tool_call
        elif t <= 7:
            txt = '<tool_call>{"name": "read_file", "arguments": {"path": "pkg/app.py", "start_line": 1, "end_line": 5}}</tool_call>'
        else:
            # t=8'de arac cagrisi uretse bile calistirilmaz ve t=8 son adim olur
            assert A1.FORCED_FINAL_INSTRUCTION in messages[-1]["content"]
            txt = patch
        return A1.StepCompletion(text=txt, completion_tokens=len(txt.split()), finish_reason="stop", prompt_tokens=pt)

    rec = A1.run_agent_a1(
        vuln_id="CVE-LOOP-1",
        cwes=["CWE-79"],
        summary="test",
        repo=repo,
        generate_fn=gen,
        count=count_fn,
        model_revision="rev1",
        vllm_version="0.34.0",
        torch_version="2.4.0",
        measure_latency=False,
    )
    assert rec["n_agent_steps"] == 8
    assert rec["n_invalid_tool_calls"] == 1
    assert rec["n_tool_calls"] == 6
    assert rec["n_read_file"] == 6
    assert rec["trajectory"][-1]["action"] == "forced_final"
    assert rec["trajectory"][-1]["tool_name"] is None
    assert rec["response"] == patch


# ------------------------------------------------------------------ Baglam sikistirma

def test_context_compaction_and_latest_tool_truncation_never_exceeds_ceiling():
    big_lines = "\n".join(f"pad_{i} = 'w_{i} ' * 15" for i in range(1, 50))
    repo = A1.A1SourceRepo.from_files("CVE-COMP-1", {"pkg/big.py": big_lines})
    count_fn = _msg_word_counter(5)
    patch = "### FILE: pkg/big.py\n<<<<<<< SEARCH\npad_1 = 'w_1 ' * 15\n=======\npad_1 = 'ok'\n>>>>>>> REPLACE\n"

    seen_prompts: list[list[dict[str, str]]] = []
    step_box = {"t": 0}

    def gen(messages: list[dict[str, str]], max_tokens: int) -> A1.StepCompletion:
        step_box["t"] += 1
        t = step_box["t"]
        seen_prompts.append(messages)
        pt = count_fn(messages)
        # Tavan: context_len(1200) - max_new_tokens(300) = 900
        assert pt <= 900
        if t <= 4:
            txt = '<tool_call>{"name": "read_file", "arguments": {"path": "pkg/big.py", "start_line": 1, "end_line": 40}}</tool_call>'
        else:
            txt = patch
        return A1.StepCompletion(text=txt, completion_tokens=len(txt.split()), finish_reason="stop", prompt_tokens=pt)

    rec = A1.run_agent_a1(
        vuln_id="CVE-COMP-1",
        cwes=["CWE-89"],
        summary="SQLi summary",
        repo=repo,
        generate_fn=gen,
        count=count_fn,
        model_revision="rev1",
        vllm_version="0.34.0",
        torch_version="2.4.0",
        context_len=1200,
        max_new_tokens=300,
        measure_latency=False,
    )
    assert rec["context_compacted"] >= 1
    last_msgs = seen_prompts[-1]
    assert last_msgs[0]["role"] == "system"
    assert "CVE-COMP-1" in last_msgs[1]["content"]
    assert "SQLi summary" in last_msgs[1]["content"]
    assert any("[history compacted: step " in m["content"] for m in last_msgs)

    # Tek bir dev arac ciktisi bile tavani asarsa en son arac ciktisi kirpilir
    huge_text = "\n".join(f"word_{i} " * 25 for i in range(1, 45))
    repo2 = A1.A1SourceRepo.from_files("CVE-COMP-2", {"pkg/huge.py": huge_text})
    session = A1.A1AgentSession(
        vuln_id="CVE-COMP-2",
        cwes=["CWE-79"],
        summary="short",
        repo=repo2,
        count=count_fn,
        context_len=700,
        max_new_tokens=200,  # ceiling = 500
    )
    msgs1, pt1 = session.prepare_messages()
    assert pt1 <= 500
    tc = '<tool_call>{"name": "read_file", "arguments": {"path": "pkg/huge.py", "start_line": 1, "end_line": 40}}</tool_call>'
    session.advance(A1.StepCompletion(text=tc, completion_tokens=10, finish_reason="stop", prompt_tokens=pt1))
    msgs2, pt2 = session.prepare_messages()
    assert pt2 <= 500
    assert "[truncated]" in msgs2[-1]["content"]


# ------------------------------------------------------------------ dry-run & pipeline replay

def test_dry_run_determinism_and_prod_db_untouched(tmp_path: Path):
    cli = _load_cli()
    prod_db = ROOT / "data" / "aegis.db"
    before = (prod_db.stat().st_mtime_ns, prod_db.stat().st_size) if prod_db.exists() else None

    res = cli.run_dry_run()
    assert res["status"] == "ok"
    assert res["n_prompts"] == 4
    assert res["n_patch_ready"] == 4
    assert res["n_jobs"] == 4
    assert res["compacted_events"] >= 1
    assert res["forbidden_attempts_caught"] == 2

    if before is not None:
        assert (prod_db.stat().st_mtime_ns, prod_db.stat().st_size) == before

    # build-prompts CLI testi
    usable = tmp_path / "usable.txt"
    usable.write_text("CVE-A\nCVE-B\n", encoding="utf-8")
    adv = tmp_path / "adv"
    adv.mkdir()
    (adv / "CVE-A.json").write_text(json.dumps({"summary": "sum A", "database_specific": {"cwe_ids": ["CWE-79"]}}), encoding="utf-8")
    out_p = tmp_path / "prompts.jsonl"
    rc = cli.main(["build-prompts", "--usable32", str(usable), "--advisories-dir", str(adv), "--out", str(out_p)])
    assert rc == 0
    prep = PL.prepare_prompts(out_p)
    assert prep.n_prompts == 2


# ------------------------------------------------------------------ check-outputs dogrulamasi

def _make_valid_week10_fixture(tmp_path: Path) -> tuple[Path, Path, Path, list[str]]:
    usable_ids = [f"CVE-2025-{1000 + i:04d}" for i in range(32)]
    usable_path = tmp_path / "usable32.txt"
    usable_path.write_text("\n".join(usable_ids) + "\n", encoding="utf-8", newline="\n")

    prompts_dir = tmp_path / "prompts"
    outputs_dir = tmp_path / "outputs"
    prompts_dir.mkdir()
    outputs_dir.mkdir()

    for arm_name, (ev_arm, ev_sel, ev_budget, fname) in A1.NAIVE_ARMS.items():
        p_lines = []
        o_lines = []
        for idx, vid in enumerate(usable_ids):
            is_empty = idx == 0
            ctx_strategy = "empty" if is_empty else f"{ev_arm}:{ev_sel}:b{ev_budget}"
            ctx = [] if is_empty else [["pkg/app.py", 1, 10]]
            msgs = [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": f"fix {vid}"},
            ]
            prow = {
                "vuln_id": vid,
                "prompt_version": "aegis-evidence-v1",
                "context_strategy": ctx_strategy,
                "context": ctx,
                "est_prompt_tokens": 100,
                "max_new_tokens": 1536,
                "messages": msgs,
                "evidence_arm": ev_arm,
                "evidence_selector": ev_sel,
                "evidence_budget": ev_budget,
                "evidence_tau_q": None,
                "selected_nodes": [] if is_empty else ["pkg/app.py::f"],
                "dropped_nodes": [],
                "budget_trimmed": False,
            }
            p_lines.append(json.dumps(prow))
            o_lines.append(json.dumps({
                "vuln_id": vid,
                "sample_idx": 0,
                "model": A1.MODEL_NAME,
                "model_revision": "rev-w10",
                "provider": "kaggle-vllm",
                "prompt_version": "aegis-evidence-v1",
                "context_strategy": ctx_strategy,
                "context": ctx,
                "prompt_sha256": canonical_messages_sha256(msgs),
                "temperature": 0.0,
                "top_p": 1.0,
                "max_tokens": 1536,
                "seed": 0,
                "vllm_version": "0.34.0",
                "torch_version": "2.4.0+cu121",
                "prompt_tokens": 105,
                "completion_tokens": 42,
                "finish_reason": "stop",
                "response": "### FILE: pkg/app.py\n<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\n",
                "evidence_arm": ev_arm,
                "evidence_selector": ev_sel,
                "evidence_budget": ev_budget,
                "evidence_tau_q": None,
                "budget_trimmed": False,
            }))
        (prompts_dir / fname).write_text("\n".join(p_lines) + "\n", encoding="utf-8", newline="\n")
        (outputs_dir / f"outputs_{arm_name}.jsonl").write_text("\n".join(o_lines) + "\n", encoding="utf-8", newline="\n")

    a1_lines = []
    for vid in usable_ids:
        a1_lines.append(json.dumps({
            "vuln_id": vid,
            "sample_idx": 0,
            "model": A1.MODEL_NAME,
            "model_revision": "rev-w10",
            "provider": "kaggle-vllm",
            "prompt_version": A1.PROMPT_VERSION,
            "context_strategy": A1.CONTEXT_STRATEGY,
            "context": [["pkg/app.py", 1, 10]],
            "temperature": 0.0,
            "top_p": 1.0,
            "max_tokens": 1536,
            "seed": 0,
            "vllm_version": "0.34.0",
            "torch_version": "2.4.0+cu121",
            "prompt_tokens": 600,
            "completion_tokens": 70,
            "finish_reason": "stop",
            "latency_s": 1.5,
            "response": "### FILE: pkg/app.py\n<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\n",
            "n_agent_steps": 2,
            "n_tool_calls": 1,
            "n_list_files": 0,
            "n_search_code": 0,
            "n_read_file": 1,
            "n_invalid_tool_calls": 0,
            "n_forbidden_path_attempts": 0,
            "context_compacted": 0,
            "step_prompt_tokens": [250, 350],
            "step_completion_tokens": [20, 50],
            "finish_reasons": ["stop", "stop"],
            "trajectory": [
                {
                    "step": 1,
                    "prompt_tokens": 250,
                    "completion_tokens": 20,
                    "finish_reason": "stop",
                    "response": "<tool_call>...</tool_call>",
                    "action": "tool_call",
                    "tool_name": "read_file",
                    "tool_args": {"path": "pkg/app.py", "start_line": 1, "end_line": 10},
                    "tool_output": "1: a",
                    "forbidden_path": False,
                },
                {
                    "step": 2,
                    "prompt_tokens": 350,
                    "completion_tokens": 50,
                    "finish_reason": "stop",
                    "response": "### FILE: pkg/app.py\n<<<<<<< SEARCH\na\n=======\nb\n>>>>>>> REPLACE\n",
                    "action": "final_patch",
                    "tool_name": None,
                    "tool_args": None,
                    "tool_output": None,
                    "forbidden_path": False,
                },
            ],
        }))
    (outputs_dir / f"outputs_{A1.EXPERIMENT_NAME}.jsonl").write_text(
        "\n".join(a1_lines) + "\n", encoding="utf-8", newline="\n"
    )
    return usable_path, prompts_dir, outputs_dir, usable_ids


def test_check_week10_outputs_happy_path_and_cli(tmp_path: Path):
    usable, pdir, odir, _ = _make_valid_week10_fixture(tmp_path)
    summary = A1.check_week10_outputs(
        odir,
        usable32_path=usable,
        prompts_dir=pdir,
        arms=A1.WEEK10_ARMS,
    )
    assert summary["status"] == "ok"
    assert summary["n_usable"] == 32
    assert summary["env_cross_checked"] is True
    assert summary["env_matched"] is True
    assert set(summary["arms"]) == set(A1.WEEK10_ARMS)
    # OfflineReplayGenerator compatibility check
    replay = OfflineReplayGenerator(odir / f"outputs_{A1.EXPERIMENT_NAME}.jsonl")
    assert len(replay._records) == 32

    cli = _load_cli()
    out_json = tmp_path / "check_w10.json"
    rc = cli.main([
        "check-outputs",
        "--outputs-dir", str(odir),
        "--prompts-dir", str(pdir),
        "--usable32", str(usable),
        "--arms", "w10-loc-naive-t0,w10-taint-naive-t0,w10-agent-a1-t0",
        "--out", str(out_json),
    ])
    assert rc == 0
    assert out_json.is_file()
    # --overwrite olmadan tekrar yazilamaz
    rc_dup = cli.main([
        "check-outputs",
        "--outputs-dir", str(odir),
        "--prompts-dir", str(pdir),
        "--usable32", str(usable),
        "--out", str(out_json),
    ])
    assert rc_dup == 1


@pytest.mark.parametrize(
    "mutator,match",
    [
        (lambda rows: rows[:-1], "eksik usable32"),
        (lambda rows: [{**rows[0], "temperature": 0.7}] + rows[1:], "temperature="),
        (lambda rows: [{**rows[0], "top_p": 0.95}] + rows[1:], "top_p="),
        (lambda rows: [{**rows[0], "seed": 1}] + rows[1:], "seed="),
        (lambda rows: [{**rows[0], "max_tokens": 512}] + rows[1:], "max_tokens="),
        (lambda rows: [{**rows[0], "vllm_version": "0.33.0"}] + rows[1:], "vllm_version="),
        (lambda rows: [{**rows[0], "torch_version": ""}] + rows[1:], "torch_version"),
        (lambda rows: [{**rows[0], "model_revision": " "}] + rows[1:], "model_revision"),
        (lambda rows: [{**rows[0], "finish_reason": "abort"}] + rows[1:], "finish_reason="),
        (
            lambda rows: [
                {
                    **rows[0],
                    "finish_reason": "length",
                    "finish_reasons": ["stop", "length"],
                    "step_completion_tokens": [20, 10],
                    "completion_tokens": 30,
                }
            ]
            + rows[1:],
            "finish_reason='length'",
        ),
        (lambda rows: [{**rows[0], "prompt_tokens": 999}] + rows[1:], "prompt_tokens="),
        (lambda rows: [{**rows[0], "n_tool_calls": 2}] + rows[1:], "n_tool_calls="),
        (lambda rows: [{**rows[0], "step_prompt_tokens": [6657, 350], "prompt_tokens": 7007}] + rows[1:], "step_prompt_tokens"),
    ],
)
def test_check_week10_outputs_a1_error_paths(tmp_path: Path, mutator, match: str):
    usable, pdir, odir, _ = _make_valid_week10_fixture(tmp_path)
    a1_path = odir / f"outputs_{A1.EXPERIMENT_NAME}.jsonl"
    rows = [json.loads(ln) for ln in a1_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    mutated = mutator(rows)
    a1_path.write_text("\n".join(json.dumps(r) for r in mutated) + "\n", encoding="utf-8", newline="\n")

    with pytest.raises(A1.A1ValidationError, match=match):
        A1.check_week10_outputs(odir, usable32_path=usable, prompts_dir=pdir)


def test_check_week10_outputs_env_mismatch_and_naive_errors(tmp_path: Path):
    usable, pdir, odir, _ = _make_valid_week10_fixture(tmp_path)
    loc_path = odir / "outputs_w10-loc-naive-t0.jsonl"
    rows = [json.loads(ln) for ln in loc_path.read_text(encoding="utf-8").splitlines() if ln.strip()]

    # Kollar arasi model_revision uyusmazligi
    diff_env = [{**r, "model_revision": "other-rev"} for r in rows]
    loc_path.write_text("\n".join(json.dumps(r) for r in diff_env) + "\n", encoding="utf-8", newline="\n")
    with pytest.raises(A1.A1ValidationError, match="Kollar arasi ortam uyusmuyor"):
        A1.check_week10_outputs(odir, usable32_path=usable, prompts_dir=pdir)

    res = A1.check_week10_outputs(odir, usable32_path=usable, prompts_dir=pdir, require_env_match=False)
    assert res["env_matched"] is False

    # prompt_sha256 uyusmazligi
    bad_sha = [{**rows[0], "prompt_sha256": "0" * 64}] + rows[1:]
    loc_path.write_text("\n".join(json.dumps(r) for r in bad_sha) + "\n", encoding="utf-8", newline="\n")
    with pytest.raises(A1.A1ValidationError, match="prompt_sha256="):
        A1.check_week10_outputs(odir, usable32_path=usable, prompts_dir=pdir, arms=("w10-loc-naive-t0",))

    # naive finish_reason='length' ama completion_tokens != 1536
    bad_len = [{**rows[0], "finish_reason": "length", "completion_tokens": 100}] + rows[1:]
    loc_path.write_text("\n".join(json.dumps(r) for r in bad_len) + "\n", encoding="utf-8", newline="\n")
    with pytest.raises(A1.A1ValidationError, match="finish_reason='length'"):
        A1.check_week10_outputs(odir, usable32_path=usable, prompts_dir=pdir, arms=("w10-loc-naive-t0",))


def test_check_week10_outputs_p2_rules_and_env_warnings(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    usable, pdir, odir, usable_ids = _make_valid_week10_fixture(tmp_path)

    # Ana kol ozeti -p2 yokken eski alanlarla kalir.
    main_sum = A1.check_week10_outputs(odir, usable32_path=usable, prompts_dir=pdir, arms=A1.WEEK10_ARMS)
    assert "warnings" not in main_sum
    assert "n_bare_json_tool_calls" not in main_sum["arms"][A1.EXPERIMENT_NAME]
    assert "tool_call_parser" not in main_sum["arms"][A1.EXPERIMENT_NAME]

    # -p2 cikti dosyasi olustur (ayri Kaggle oturumu ortamiyla).
    p2_path = odir / f"outputs_{A1.EXPERIMENT_NAME_P2}.jsonl"
    a1_rows = [
        json.loads(ln)
        for ln in (odir / f"outputs_{A1.EXPERIMENT_NAME}.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    p2_rows = [
        {
            **r,
            "model_revision": "rev-w10-p2-session",
            "torch_version": "2.5.0+cu124",
            "tool_call_parser": A1.TOOL_CALL_PARSER_P2,
            "n_bare_json_tool_calls": 1,
        }
        for r in a1_rows
    ]
    assert len(p2_rows) == len(usable_ids)
    p2_path.write_text("\n".join(json.dumps(r) for r in p2_rows) + "\n", encoding="utf-8", newline="\n")

    # 1) -p2 tek basina denetlenince gecer; env_cross_checked=False, env_matched=True.
    p2_only = A1.check_week10_outputs(
        odir, usable32_path=usable, prompts_dir=pdir, arms=(A1.EXPERIMENT_NAME_P2,)
    )
    assert p2_only["status"] == "ok"
    assert p2_only["env_cross_checked"] is False
    assert p2_only["env_matched"] is True
    assert p2_only["arms"][A1.EXPERIMENT_NAME_P2]["tool_call_parser"] == A1.TOOL_CALL_PARSER_P2
    assert p2_only["arms"][A1.EXPERIMENT_NAME_P2]["n_bare_json_tool_calls"] == 32

    # 2) -p2 ana kollarla birlikte verilince surum farki HATA vermez, acik UYARI uretir.
    combined = A1.check_week10_outputs(
        odir,
        usable32_path=usable,
        prompts_dir=pdir,
        arms=("w10-loc-naive-t0", A1.EXPERIMENT_NAME, A1.EXPERIMENT_NAME_P2),
    )
    assert combined["status"] == "ok"
    assert combined["env_cross_checked"] is True
    assert combined["env_matched"] is False
    assert len(combined["warnings"]) == 1
    assert "UYARI:" in combined["warnings"][0]
    lines = A1.format_week10_check_lines(combined)
    assert any(ln.startswith("UYARI:") and A1.EXPERIMENT_NAME_P2 in ln for ln in lines)

    cli = _load_cli()
    assert cli.main([
        "check-outputs",
        "--outputs-dir", str(odir),
        "--prompts-dir", str(pdir),
        "--usable32", str(usable),
        "--arms", f"w10-loc-naive-t0,{A1.EXPERIMENT_NAME},{A1.EXPERIMENT_NAME_P2}",
    ]) == 0
    captured = capsys.readouterr().out
    assert "UYARI:" in captured

    # 3) -p2 dogrulama hatalari
    for bad_row, match in (
        ({**p2_rows[0], "tool_call_parser": "v1"}, "tool_call_parser="),
        ({k: v for k, v in p2_rows[0].items() if k != "n_bare_json_tool_calls"}, "n_bare_json_tool_calls"),
        ({**p2_rows[0], "n_bare_json_tool_calls": 2}, "n_bare_json_tool_calls="),
        ({**p2_rows[0], "n_bare_json_tool_calls": True}, "n_bare_json_tool_calls="),
    ):
        p2_path.write_text(
            "\n".join(json.dumps(r) for r in [bad_row] + p2_rows[1:]) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        with pytest.raises(A1.A1ValidationError, match=match):
            A1.check_week10_outputs(
                odir, usable32_path=usable, prompts_dir=pdir, arms=(A1.EXPERIMENT_NAME_P2,)
            )

    # 4) Ana A1 kaydina -p2 alani sizarsa eski kol dogrulamasi reddetmeli.
    a1_path = odir / f"outputs_{A1.EXPERIMENT_NAME}.jsonl"
    a1_bad = [{**a1_rows[0], "n_bare_json_tool_calls": 0}] + a1_rows[1:]
    a1_path.write_text("\n".join(json.dumps(r) for r in a1_bad) + "\n", encoding="utf-8", newline="\n")
    with pytest.raises(A1.A1ValidationError, match="-p2 alani bulunamaz"):
        A1.check_week10_outputs(odir, usable32_path=usable, prompts_dir=pdir, arms=(A1.EXPERIMENT_NAME,))


def test_cli_dry_run_p2_mode_deterministic():
    cli = _load_cli()
    res = cli.run_dry_run(allow_bare_json=True)
    assert res["status"] == "ok"
    assert res["experiment"] == A1.EXPERIMENT_NAME_P2
    assert res["n_prompts"] == 4
    assert res["n_patch_ready"] == 4
    assert res["n_bare_json_tool_calls"] > 0
    assert cli.main(["dry-run", "--p2"]) == 0
