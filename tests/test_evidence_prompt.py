"""Hafta 8 is 1 testleri: aegis/evidence_prompt.py ve scripts/build_evidence_prompts.py.

Worktree'de git-disi dosyalar bulunmayabilecegi icin tum testler tmp_path
uzerinde sentetik veri + sahte sayac kullanir.
"""
from __future__ import annotations

import ast
import csv
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from aegis import codegraph as G
from aegis import evidence_prompt as EP
from aegis import prompting as P

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BEP = _load("build_evidence_prompts", ROOT / "scripts" / "build_evidence_prompts.py")
BC = BEP.BC


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def word_count(text: str) -> int:
    return len(text.split())


def tsv_bytes(cols, rows) -> bytes:
    lines = ["\t".join(cols)] + ["\t".join(str(r.get(c, "")) for c in cols) for r in rows]
    return ("\n".join(lines) + "\n").encode("utf-8")


def meta_bytes(items) -> bytes:
    lines = ["key\tvalue"] + [f"{k}\t{v}" for k, v in items]
    return ("\n".join(lines) + "\n").encode("utf-8")


# ------------------------------------------------------------------ birim testleri
@pytest.mark.parametrize(
    "spec_str,exp",
    [
        ("taint:v2:6000:90", EP.ConfigSpec("taint", "v2", 6000, 90)),
        ("taint:topk:6000", EP.ConfigSpec("taint", "topk", 6000, None)),
        ("loc:v2:6000:90", EP.ConfigSpec("loc", "v2", 6000, 90)),
        ("taint:v2a:4000:75", EP.ConfigSpec("taint", "v2a", 4000, 75)),
        ("loc:v2b:2000", EP.ConfigSpec("loc", "v2b", 2000, None)),
        ("taint:v1:6000", EP.ConfigSpec("taint", "v1", 6000, None)),
        ("loc:naive:2000", EP.ConfigSpec("loc", "naive", 2000, None)),
        ("taint:whole_file:6000", EP.ConfigSpec("taint", "whole_file", 6000, None)),
        ("taint:v2:6000", EP.ConfigSpec("taint", "v2", 6000, None)),
    ],
)
def test_parse_config_spec_valid(spec_str, exp):
    assert EP.parse_config_spec(spec_str) == exp


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "taint:v2",
        "taint:v2:6000:90:extra",
        "other:v2:6000:90",
        "taint:unknown:6000",
        "taint:v2:0:90",
        "taint:v2:-10:90",
        "taint:v2:abc:90",
        "taint:topk:6000:90",
        "taint:v2b:6000:90",
        "taint:v1:6000:50",
        "taint:naive:6000:90",
        "taint:whole_file:6000:90",
        "taint:v2:6000:101",
        "taint:v2:6000:",
    ],
)
def test_parse_config_spec_invalid(bad):
    with pytest.raises(EP.EvidencePromptError):
        EP.parse_config_spec(bad)


def test_own_lines_excludes_children_unless_also_selected():
    src = "\n".join([
        "import os",          # 1 (module)
        "",                   # 2 (module)
        "class Box:",         # 3 (class)
        "    x = 1",          # 4 (class)
        "    def f(self):",   # 5 (method f)
        "        return 1",   # 6 (method f)
        "    def g(self):",   # 7 (method g)
        "        def h():",   # 8 (inner func h)
        "            pass",   # 9 (inner func h)
        "        return h()", # 10 (method g)
        "    y = 2",          # 11 (class)
        "z = 3",              # 12 (module)
    ]).encode("utf-8")
    g = G.build_nodes([("pkg/mod.py", src)], word_count).to_dict()
    flines = {"pkg/mod.py": EP.decode_lines(src)}

    ex_cls = EP.build_excerpts(g["nodes"], ["pkg/mod.py::Box"], flines)
    assert [(x.path, x.start, x.end) for x in ex_cls] == [
        ("pkg/mod.py", 3, 4),
        ("pkg/mod.py", 11, 11),
    ]
    assert ex_cls[0].text == "class Box:\n    x = 1"
    assert ex_cls[1].text == "    y = 2"

    ex_mod = EP.build_excerpts(g["nodes"], ["pkg/mod.py"], flines)
    assert [(x.path, x.start, x.end) for x in ex_mod] == [
        ("pkg/mod.py", 1, 1),  # satir 2 bos oldugu icin bas/son kirpilir
        ("pkg/mod.py", 12, 12),
    ]

    ex_combo = EP.build_excerpts(
        g["nodes"],
        ["pkg/mod.py::Box", "pkg/mod.py::Box.g", "pkg/mod.py::Box.g.<locals>.h"],
        flines,
    )
    assert [(x.path, x.start, x.end) for x in ex_combo] == [
        ("pkg/mod.py", 3, 4),
        ("pkg/mod.py", 7, 11),
    ]
    assert "    def f(self):" not in "\n".join(x.text for x in ex_combo)
    assert "        def h():\n            pass" in ex_combo[1].text


def test_whitespace_only_excerpts_suppressed_and_edges_trimmed():
    src = "\n".join([
        "    ",               # 1 (module: yalniz bosluk)
        "def f1():",          # 2 (f1)
        "    return 1",       # 3 (f1)
        "",                   # 4 (module: bos satir; iki cocuk arasi)
        "   ",                # 5 (module: bosluk satir; iki cocuk arasi)
        "def f2():",          # 6 (f2)
        "    return 2",       # 7 (f2)
        "",                   # 8 (module: yalniz bosluk)
    ]).encode("utf-8")
    g = G.build_nodes([("ws.py", src)], word_count).to_dict()
    flines = {"ws.py": EP.decode_lines(src)}

    # Yalniz modul secilirse tum kendi satirlari bosluk -> hicbir parca uretilmez
    assert EP.build_excerpts(g["nodes"], ["ws.py"], flines) == []
    rec = EP.build_prompt_record(
        "CVE-WS", [], "", g["nodes"], ["ws.py"], flines,
        EP.parse_config_spec("taint:v2:6000:90"), word_count,
    )
    assert rec["context"] == []
    assert rec["context_strategy"] == "empty"
    assert rec["budget_trimmed"] is False

    # f1 ve f2 secilince (arada 2 bos satir -> gap=2 ile birlesmez; veya tek satir bosluksa korunur)
    src2 = "\n".join([
        "",                   # 1 (module)
        "def a():",           # 2 (a)
        "    return 1",       # 3 (a)
        "",                   # 4 (module - 1 bos satir, f1/f2 arasi gap=2 ile koprulenir)
        "def b():",           # 5 (b)
        "    return 2",       # 6 (b)
        "   ",                # 7 (module)
    ]).encode("utf-8")
    g2 = G.build_nodes([("ws2.py", src2)], word_count).to_dict()
    flines2 = {"ws2.py": EP.decode_lines(src2)}
    ex2 = EP.build_excerpts(g2["nodes"], ["ws2.py", "ws2.py::a", "ws2.py::b"], flines2)
    # Bas (1) ve son (7) bosluklar kirpilir, ic bos satir (4) korunur
    assert [(x.start, x.end) for x in ex2] == [(2, 6)]
    assert ex2[0].text == "def a():\n    return 1\n\ndef b():\n    return 2"


def test_merge_gap_two_and_exact_indentation_and_crlf():
    raw = (
        "def a():\r\n"       # 1
        "    x = 1\r\n"      # 2
        "\r\n"               # 3 (gap=2 ile koprulenir)
        "def b():\r\n"       # 4
        "    y = 2\r\n"      # 5
        "    # skip1\r\n"    # 6
        "    # skip2\r\n"    # 7
        "def c():\r"         # 8 (tek \r satiri)
        "    return 3\n"     # 9
    ).encode("utf-8")
    lines = EP.decode_lines(raw)
    assert lines == G._decode_lines(raw)
    assert len(lines) == 9

    nodes = [
        {"id": "m.py", "path": "m.py", "parent": None, "start": 1, "end": 9},
        {"id": "m.py::a", "path": "m.py", "parent": "m.py", "start": 1, "end": 2},
        {"id": "m.py::b", "path": "m.py", "parent": "m.py", "start": 4, "end": 5},
        {"id": "m.py::c", "path": "m.py", "parent": "m.py", "start": 8, "end": 9},
    ]
    ex = EP.build_excerpts(nodes, ["m.py::c", "m.py::a", "m.py::b"], {"m.py": lines})
    assert [(x.start, x.end) for x in ex] == [(1, 5), (8, 9)]
    assert ex[0].text == "def a():\n    x = 1\n\ndef b():\n    y = 2"
    assert ex[1].text == "def c():\n    return 3"


def test_single_line_and_pep263_encoding():
    raw = (
        b"# -*- coding: latin-1 -*-\n"
        b"msg = '\xe9'\n"
    )
    lines = EP.decode_lines(raw)
    assert lines == ["# -*- coding: latin-1 -*-", "msg = '\xe9'"]

    one_line = b"x = 1"
    g = G.build_nodes([("one.py", one_line)], word_count).to_dict()
    ex = EP.build_excerpts(g["nodes"], ["one.py"], {"one.py": EP.decode_lines(one_line)})
    assert [(x.start, x.end, x.text) for x in ex] == [(1, 1, "x = 1")]


def test_empty_module_produces_empty_excerpts():
    nodes = [{"id": "empty.py", "path": "empty.py", "parent": None, "start": 1, "end": 0}]
    rec = EP.build_prompt_record(
        vuln_id="CVE-EMPTY",
        cwes=[],
        summary="",
        graph_nodes=nodes,
        selected_node_ids=["empty.py"],
        file_lines={"empty.py": []},
        spec=EP.parse_config_spec("taint:v2:6000:90"),
        count=word_count,
    )
    assert rec["context"] == []
    assert rec["context_strategy"] == "empty"
    assert rec["budget_trimmed"] is False


def test_evidence_prompt_error_guards():
    spec = EP.parse_config_spec("taint:v2:6000:90")

    # Grafta yinelenen node_id
    dup_nodes = [
        {"id": "a.py", "path": "a.py", "parent": None, "start": 1, "end": 1},
        {"id": "a.py", "path": "a.py", "parent": None, "start": 1, "end": 1},
    ]
    with pytest.raises(EP.EvidencePromptError, match="yinelenen node_id"):
        EP.build_excerpts(dup_nodes, ["a.py"], {"a.py": ["x = 1"]})

    # Grafta olmayan dugum
    with pytest.raises(EP.EvidencePromptError, match="grafta yok"):
        EP.build_excerpts(dup_nodes[:1], ["a.py::missing"], {"a.py": ["x = 1"]})

    # Eksik kaynak dosyasi
    with pytest.raises(EP.EvidencePromptError, match="kaynak dosyası yok"):
        EP.build_excerpts(dup_nodes[:1], ["a.py"], {})

    # own_lns bos olsa bile (cocuk tarafindan tamamen ortulmus) dosya sinirini asan aralik yakalanir
    covered_nodes = [
        {"id": "a.py", "path": "a.py", "parent": None, "start": 1, "end": 10},
        {"id": "a.py::f", "path": "a.py", "parent": "a.py", "start": 1, "end": 10},
    ]
    with pytest.raises(EP.EvidencePromptError, match="dosya sınırını aşıyor"):
        EP.build_excerpts(covered_nodes, ["a.py"], {"a.py": ["def f():", "    pass"]})

    # Sabit istem (fixed_user) tek basina baglam sinirini asarsa EvidencePromptError
    with pytest.raises(EP.EvidencePromptError, match="sabit istem"):
        EP.compile_prompt(
            "CVE-OVER", ["CWE-79"], " ".join(["word"] * 50),
            dup_nodes[:1], [], {"a.py": ["x = 1"]}, spec, word_count,
            context_len=EP.MAX_NEW_TOKENS + 50,
        )


def test_budget_trimming_drops_tail_nodes_and_enforces_limit():
    body_lines = []
    for name in ("f1", "f2", "f3"):
        body_lines.append(f"def {name}():")
        body_lines.append("    return " + " + ".join(["1"] * 25))
    src = "\n".join(body_lines).encode("utf-8")
    g = G.build_nodes([("a.py", src)], word_count).to_dict()
    flines = {"a.py": EP.decode_lines(src)}
    spec = EP.parse_config_spec("taint:v2:6000:90")

    rec_two = EP.build_prompt_record(
        "CVE-TRIM", ["CWE-79"], "xss", g["nodes"],
        ["a.py::f1", "a.py::f2"], flines, spec, word_count,
    )
    tight_ctx = rec_two["est_prompt_tokens"] + EP.MAX_NEW_TOKENS + 5

    rec = EP.build_prompt_record(
        "CVE-TRIM", ["CWE-79"], "xss", g["nodes"],
        ["a.py::f1", "a.py::f2", "a.py::f3"], flines, spec, word_count,
        context_len=tight_ctx,
    )
    assert rec["budget_trimmed"] is True
    assert rec["selected_nodes"] == ["a.py::f1", "a.py::f2"]
    assert rec["dropped_nodes"] == ["a.py::f3"]
    assert rec["context_strategy"] == "taint:v2:tau90:b6000"
    assert rec["est_prompt_tokens"] + rec["max_new_tokens"] <= tight_ctx
    assert rec["context"] == [["a.py", 1, 4]]

    # Tek dugum bile sigmiyorsa over_budget
    rec_one_empty = EP.build_prompt_record(
        "CVE-TRIM", ["CWE-79"], "xss", g["nodes"],
        [], flines, spec, word_count,
    )
    over_ctx = rec_one_empty["est_prompt_tokens"] + EP.MAX_NEW_TOKENS + 2
    rec_over = EP.build_prompt_record(
        "CVE-TRIM", ["CWE-79"], "xss", g["nodes"],
        ["a.py::f1", "a.py::f2"], flines, spec, word_count,
        context_len=over_ctx,
    )
    assert rec_over["budget_trimmed"] is True
    assert rec_over["selected_nodes"] == []
    assert rec_over["dropped_nodes"] == ["a.py::f2", "a.py::f1"]
    assert rec_over["context"] == []
    assert rec_over["context_strategy"] == "over_budget"


def test_budget_trimming_uses_default_8192_ceiling():
    big = ["def huge():"] + ["    v = " + " + ".join(["x"] * 200) for _ in range(36)]
    small = ["def small():", "    return 1"]
    src = "\n".join(small + big).encode("utf-8")
    g = G.build_nodes([("big.py", src)], word_count).to_dict()
    flines = {"big.py": EP.decode_lines(src)}
    spec = EP.parse_config_spec("taint:whole_file:6000")

    rec = EP.build_prompt_record(
        "CVE-BIG", ["CWE-22"], "traversal", g["nodes"],
        ["big.py::small", "big.py::huge"], flines, spec, word_count,
    )
    assert rec["budget_trimmed"] is True
    assert rec["selected_nodes"] == ["big.py::small"]
    assert rec["dropped_nodes"] == ["big.py::huge"]
    assert rec["est_prompt_tokens"] + rec["max_new_tokens"] <= EP.CONTEXT_LEN
    assert rec["context_strategy"] == "taint:whole_file:b6000"


# ------------------------------------------------------------------ CLI ve uctan uca sentetik dunya
def _build_synthetic_world(base: Path) -> dict:
    src_dir = base / "src"
    graphs_dir = base / "graphs"
    adv_dir = base / "advisories"
    sel_v2_dir = base / "results" / "evidence_select_v2"
    sel_v1_dir = base / "results" / "evidence_select"
    base_dir = base / "results" / "evidence_baselines"
    tok_path = base / "tokenizer" / "tokenizer.json"

    for d in (src_dir, graphs_dir, adv_dir, sel_v2_dir, sel_v1_dir, base_dir, tok_path.parent):
        d.mkdir(parents=True, exist_ok=True)

    tok_bytes = b'{"synthetic_tokenizer": true}\n'
    tok_path.write_bytes(tok_bytes)
    tok_sha = sha(tok_bytes)

    files_by_vid = {
        "CVE-A": {
            "pkg/alpha.py": (
                "def sink_fn(cmd):\n"
                "    return cmd\n"
                "\n"
                "def helper():\n"
                "    return 42\n"
            ).encode("utf-8"),
            "pkg/beta.py": (
                "class Loader:\n"
                "    def load(self, data):\n"
                "        return data\n"
            ).encode("utf-8"),
        },
        "CVE-MISS": {
            "app.py": (
                "def run(x):\n"
                "    return x + 1\n"
            ).encode("utf-8"),
        },
    }
    test_files = {
        "CVE-A": {
            "tests/test_alpha.py": b"def test_ok():\n    assert True\n",
        }
    }

    manifest_rows = []
    graph_summary_rows = []

    for vid in sorted(files_by_vid):
        non_test_inputs = []
        vid_manifest_non_test = []
        for path, blob in sorted(files_by_vid[vid].items()):
            fp = src_dir / vid / path
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(blob)
            n_lines = len(EP.decode_lines(blob))
            row = {
                "vuln_id": vid, "path": path, "sha256": sha(blob),
                "n_lines": n_lines, "is_test": "0", "is_vendor": "0",
            }
            manifest_rows.append(row)
            vid_manifest_non_test.append(row)
            non_test_inputs.append((path, blob))
        for path, blob in sorted(test_files.get(vid, {}).items()):
            fp = src_dir / vid / path
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_bytes(blob)
            manifest_rows.append({
                "vuln_id": vid, "path": path, "sha256": sha(blob),
                "n_lines": len(EP.decode_lines(blob)), "is_test": "1", "is_vendor": "0",
            })

        cg = G.build_graph(non_test_inputs, word_count).to_dict()
        digest = BC.manifest_digest(vid_manifest_non_test)
        cg_sha = sha(Path(G.__file__).read_bytes())
        cg["meta"] = {
            "schema_version": 1,
            "codegraph_sha256": cg_sha,
            "parser_version": "3.12.3",
            "tokenizer_sha256": tok_sha,
            "manifest_digest": digest,
        }
        g_blob = (json.dumps(cg, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        (graphs_dir / f"{vid}.json").write_bytes(g_blob)
        graph_summary_rows.append({
            "vuln_id": vid,
            "json_sha256": sha(g_blob),
            "codegraph_sha256": cg_sha,
            "tokenizer_sha256": tok_sha,
            "manifest_digest": digest,
        })

    (src_dir / "manifest.tsv").write_bytes(
        tsv_bytes(("vuln_id", "path", "sha256", "n_lines", "is_test", "is_vendor"), manifest_rows)
    )
    gsum_bytes = tsv_bytes(
        ("vuln_id", "json_sha256", "codegraph_sha256", "tokenizer_sha256", "manifest_digest"),
        graph_summary_rows,
    )
    (graphs_dir / "summary.tsv").write_bytes(gsum_bytes)
    gsum_sha = sha(gsum_bytes)

    (adv_dir / "CVE-A.json").write_text(
        json.dumps({
            "id": "CVE-A",
            "database_specific": {"cwe_ids": ["CWE-78"]},
            "summary": "",
            "details": "Command   injection\nin   sink_fn.",
        }),
        encoding="utf-8",
    )

    v2_rows = [
        {"vuln_id": "CVE-A", "arm": "taint", "budget": "6000", "variant": "v2", "tau_q": "90",
         "algo": "cb", "step": "1", "node_id": "pkg/alpha.py::sink_fn", "cost": "10", "gain": "1.0",
         "f": "1.0", "forced": "1", "seed": "1", "final": "1"},
        {"vuln_id": "CVE-A", "arm": "taint", "budget": "6000", "variant": "v2", "tau_q": "90",
         "algo": "cb", "step": "2", "node_id": "pkg/beta.py::Loader.load", "cost": "10", "gain": "0.5",
         "f": "1.5", "forced": "0", "seed": "0", "final": "1"},
        {"vuln_id": "CVE-A", "arm": "taint", "budget": "6000", "variant": "v2", "tau_q": "90",
         "algo": "uc", "step": "1", "node_id": "pkg/alpha.py::helper", "cost": "10", "gain": "0.1",
         "f": "0.1", "forced": "0", "seed": "0", "final": "0"},
        {"vuln_id": "CVE-A", "arm": "taint", "budget": "6000", "variant": "v2", "tau_q": "50",
         "algo": "cb", "step": "1", "node_id": "pkg/alpha.py::helper", "cost": "10", "gain": "0.8",
         "f": "0.8", "forced": "0", "seed": "0", "final": "1"},
        {"vuln_id": "CVE-A", "arm": "taint", "budget": "6000", "variant": "v2a", "tau_q": "90",
         "algo": "cb", "step": "1", "node_id": "pkg/alpha.py::sink_fn", "cost": "10", "gain": "1.0",
         "f": "1.0", "forced": "0", "seed": "1", "final": "1"},
        {"vuln_id": "CVE-A", "arm": "taint", "budget": "6000", "variant": "v2b", "tau_q": "",
         "algo": "cb", "step": "1", "node_id": "pkg/beta.py::Loader", "cost": "10", "gain": "1.0",
         "f": "1.0", "forced": "0", "seed": "0", "final": "1"},
        {"vuln_id": "CVE-A", "arm": "loc", "budget": "6000", "variant": "v2", "tau_q": "90",
         "algo": "cb", "step": "1", "node_id": "pkg/beta.py::Loader.load", "cost": "10", "gain": "1.0",
         "f": "1.0", "forced": "1", "seed": "1", "final": "1"},
        {"vuln_id": "CVE-MISS", "arm": "loc", "budget": "6000", "variant": "v2", "tau_q": "90",
         "algo": "cb", "step": "1", "node_id": "app.py::run", "cost": "10", "gain": "1.0",
         "f": "1.0", "forced": "1", "seed": "1", "final": "1"},
    ]
    (sel_v2_dir / "selections.tsv").write_bytes(tsv_bytes(BEP.SELECT_V2_COLUMNS, v2_rows))
    (sel_v2_dir / "meta.tsv").write_bytes(meta_bytes([
        ("tokenizer_sha256", tok_sha),
        ("arms", "taint,loc"),
        ("budgets", "2000,4000,6000"),
        ("variants", "v2,v2a,v2b"),
        ("tau_qs", "50,75,90"),
    ]))

    v1_rows = [
        {"vuln_id": "CVE-A", "arm": "taint", "budget": "6000", "algo": "cb", "step": "1",
         "node_id": "pkg/alpha.py::sink_fn", "cost": "10", "gain": "1.0", "f": "1.0", "final": "1"},
        {"vuln_id": "CVE-A", "arm": "taint", "budget": "6000", "algo": "uc", "step": "1",
         "node_id": "pkg/alpha.py::helper", "cost": "10", "gain": "0.1", "f": "0.1", "final": "0"},
        {"vuln_id": "CVE-MISS", "arm": "taint", "budget": "6000", "algo": "cb", "step": "1",
         "node_id": "app.py::run", "cost": "10", "gain": "1.0", "f": "1.0", "final": "1"},
    ]
    (sel_v1_dir / "selections.tsv").write_bytes(tsv_bytes(BEP.SELECT_V1_COLUMNS, v1_rows))
    (sel_v1_dir / "meta.tsv").write_bytes(meta_bytes([
        ("tokenizer_sha256", tok_sha),
        ("arms", "taint,loc"),
        ("budgets", "2000,4000,6000"),
    ]))

    base_rows = [
        {"vuln_id": "CVE-A", "arm": "taint", "budget": "6000", "baseline": "topk", "step": "1",
         "unit": "pkg/beta.py::Loader.load", "unit_cost": "10", "node_id": "pkg/beta.py::Loader.load",
         "node_cost": "10", "shared": "1"},
        {"vuln_id": "CVE-MISS", "arm": "taint", "budget": "6000", "baseline": "topk", "step": "1",
         "unit": "app.py::run", "unit_cost": "10", "node_id": "app.py::run",
         "node_cost": "10", "shared": "1"},
        {"vuln_id": "CVE-A", "arm": "taint", "budget": "6000", "baseline": "naive", "step": "1",
         "unit": "pkg/alpha.py::sink_fn", "unit_cost": "10", "node_id": "pkg/alpha.py::sink_fn",
         "node_cost": "10", "shared": "0"},
        # whole_file: ayni step altinda node_id sirasi karisik verilse bile belirlenimci siralanmali
        {"vuln_id": "CVE-A", "arm": "taint", "budget": "6000", "baseline": "whole_file", "step": "1",
         "unit": "pkg/alpha.py", "unit_cost": "20", "node_id": "pkg/alpha.py::sink_fn",
         "node_cost": "8", "shared": "0"},
        {"vuln_id": "CVE-A", "arm": "taint", "budget": "6000", "baseline": "whole_file", "step": "1",
         "unit": "pkg/alpha.py", "unit_cost": "20", "node_id": "pkg/alpha.py",
         "node_cost": "5", "shared": "0"},
        {"vuln_id": "CVE-A", "arm": "taint", "budget": "6000", "baseline": "whole_file", "step": "1",
         "unit": "pkg/alpha.py", "unit_cost": "20", "node_id": "pkg/alpha.py::helper",
         "node_cost": "7", "shared": "0"},
    ]
    (base_dir / "selections.tsv").write_bytes(tsv_bytes(BEP.BASELINES_COLUMNS, base_rows))
    (base_dir / "meta.tsv").write_bytes(meta_bytes([
        ("tokenizer_sha256", tok_sha),
        ("graph_summary_sha256", gsum_sha),
        ("codegraph_sha256", sha(Path(G.__file__).read_bytes())),
        ("arms", "taint,loc"),
        ("budgets", "2000,4000,6000"),
        ("baselines", "naive,topk,whole_file"),
    ]))

    return {
        "base": base,
        "src": src_dir,
        "graphs": graphs_dir,
        "advisories": adv_dir,
        "select_v2": sel_v2_dir,
        "select_v1": sel_v1_dir,
        "baselines": base_dir,
        "tokenizer": tok_path,
        "tok_sha": tok_sha,
    }


def _rewrite_graph_summary_for_cve_a(w: dict, new_json_blob: bytes) -> bytes:
    with open(w["graphs"] / "summary.tsv", encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    for r in rows:
        if r["vuln_id"] == "CVE-A":
            r["json_sha256"] = sha(new_json_blob)
    gsum = tsv_bytes(
        ("vuln_id", "json_sha256", "codegraph_sha256", "tokenizer_sha256", "manifest_digest"),
        rows,
    )
    (w["graphs"] / "summary.tsv").write_bytes(gsum)
    return gsum


def _run_cli(w: dict, prompts_dir: Path, out_dir: Path, *extra: str, skip_tok: bool = False) -> int:
    argv = [
        "--select-v2", str(w["select_v2"]),
        "--select-v1", str(w["select_v1"]),
        "--baselines", str(w["baselines"]),
        "--graphs", str(w["graphs"]),
        "--src", str(w["src"]),
        "--advisories", str(w["advisories"]),
        "--tokenizer", str(w["tokenizer"]),
        "--prompts-dir", str(prompts_dir),
        "--out", str(out_dir),
        *extra,
    ]
    if not skip_tok:
        argv += ["--tokenizer-sha", w["tok_sha"]]
    return BEP.main(argv, counter_factory=lambda _p: word_count)


def test_cli_end_to_end_all_selectors_missing_advisory_and_determinism(tmp_path):
    w = _build_synthetic_world(tmp_path / "in")
    all_cfgs = (
        "taint:v2:6000:90,taint:v2a:6000:90,taint:v2b:6000,"
        "taint:v1:6000,taint:topk:6000,taint:naive:6000,"
        "taint:whole_file:6000,loc:v2:6000:90"
    )
    p1, o1 = tmp_path / "p1", tmp_path / "o1"
    p2, o2 = tmp_path / "p2", tmp_path / "o2"

    assert _run_cli(w, p1, o1, "--configs", all_cfgs) == 0
    assert _run_cli(w, p2, o2, "--configs", all_cfgs) == 0

    for sub1, sub2 in ((p1, p2), (o1, o2)):
        files1 = sorted(f.name for f in sub1.iterdir())
        files2 = sorted(f.name for f in sub2.iterdir())
        assert files1 == files2
        for name in files1:
            b1 = (sub1 / name).read_bytes()
            b2 = (sub2 / name).read_bytes()
            assert b1 == b2, name
            assert b"\r" not in b1

    assert (p1 / "aegis_evidence_v1_taint_v2_b6000.jsonl").is_file()
    assert (p1 / "aegis_evidence_v1_taint_topk_b6000.jsonl").is_file()
    assert (p1 / "aegis_evidence_v1_loc_v2_b6000.jsonl").is_file()

    v2_recs = [
        json.loads(ln)
        for ln in (p1 / "aegis_evidence_v1_taint_v2_b6000.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [r["vuln_id"] for r in v2_recs] == ["CVE-A", "CVE-MISS"]
    rec_a, rec_miss = v2_recs
    expected_keys = {
        "vuln_id", "prompt_version", "context_strategy", "context",
        "est_prompt_tokens", "max_new_tokens", "messages",
        "evidence_arm", "evidence_selector", "evidence_budget", "evidence_tau_q",
        "selected_nodes", "dropped_nodes", "budget_trimmed",
    }
    assert set(rec_a) == expected_keys
    assert rec_a["prompt_version"] == "aegis-evidence-v1"
    assert rec_a["context_strategy"] == "taint:v2:tau90:b6000"
    assert rec_a["max_new_tokens"] == 1536
    assert rec_a["evidence_arm"] == "taint"
    assert rec_a["evidence_selector"] == "v2"
    assert rec_a["evidence_budget"] == 6000
    assert rec_a["evidence_tau_q"] == 90
    assert rec_a["selected_nodes"] == ["pkg/alpha.py::sink_fn", "pkg/beta.py::Loader.load"]
    assert rec_a["dropped_nodes"] == []
    assert rec_a["budget_trimmed"] is False
    assert rec_a["context"] == [["pkg/alpha.py", 1, 2], ["pkg/beta.py", 2, 3]]
    assert rec_a["messages"][0] == {"role": "system", "content": P.SYSTEM_PROMPT}
    assert "CWE-78" in rec_a["messages"][1]["content"]
    assert "Command injection in sink_fn." in rec_a["messages"][1]["content"]

    assert rec_miss["context_strategy"] == "empty"
    assert rec_miss["context"] == []
    assert "Weakness type: unknown" in rec_miss["messages"][1]["content"]
    assert "Description: (not available)" in rec_miss["messages"][1]["content"]

    # whole_file: node_id alfabetik sirada secilmis olmali
    wf_recs = [
        json.loads(ln)
        for ln in (p1 / "aegis_evidence_v1_taint_whole_file_b6000.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert wf_recs[0]["selected_nodes"] == [
        "pkg/alpha.py", "pkg/alpha.py::helper", "pkg/alpha.py::sink_fn"
    ]
    assert wf_recs[0]["context"] == [["pkg/alpha.py", 1, 5]]

    with open(o1 / "summary.tsv", encoding="utf-8", newline="") as f:
        srows = list(csv.DictReader(f, delimiter="\t"))
    all_v2 = {r["key"]: (int(r["numerator"]), int(r["denominator"]))
              for r in srows if r["scope"] == "ALL" and r["config"] == "taint:v2:6000:90"}
    assert all_v2["n_prompts"] == (2, 2)
    assert all_v2["n_empty"] == (1, 2)
    assert all_v2["n_over_budget"] == (0, 2)
    assert all_v2["n_trimmed"] == (0, 2)
    assert all_v2["n_selected_nodes"] == (2, 2)

    with open(o1 / "meta.tsv", encoding="utf-8", newline="") as f:
        meta = {r["key"]: r["value"] for r in csv.DictReader(f, delimiter="\t")}
    assert meta["prompt_version"] == "aegis-evidence-v1"
    assert meta["n_advisory_missing"] == "1"
    assert meta["advisory_sha256;CVE-MISS"] == "absent"


def test_cli_trimming_summary_metrics(tmp_path, monkeypatch):
    w = _build_synthetic_world(tmp_path / "in")
    # CVE-A icin 2 dugumden sadece 1'inin sigacagi kucuk bir CONTEXT_LEN ile summary.tsv olc
    rec_one = EP.build_prompt_record(
        "CVE-A", ["CWE-78"], "Command injection in sink_fn.",
        json.loads((w["graphs"] / "CVE-A.json").read_text(encoding="utf-8"))["nodes"],
        ["pkg/alpha.py::sink_fn"],
        {
            "pkg/alpha.py": EP.decode_lines((w["src"] / "CVE-A" / "pkg/alpha.py").read_bytes()),
            "pkg/beta.py": EP.decode_lines((w["src"] / "CVE-A" / "pkg/beta.py").read_bytes()),
        },
        EP.parse_config_spec("taint:v2:6000:90"),
        word_count,
    )
    monkeypatch.setattr(EP, "CONTEXT_LEN", rec_one["est_prompt_tokens"] + EP.MAX_NEW_TOKENS + 1)

    p_dir, o_dir = tmp_path / "p", tmp_path / "o"
    assert _run_cli(w, p_dir, o_dir, "--configs", "taint:v2:6000:90", "--only", "CVE-A") == 0

    with open(o_dir / "summary.tsv", encoding="utf-8", newline="") as f:
        srows = list(csv.DictReader(f, delimiter="\t"))
    got = {r["key"]: (int(r["numerator"]), int(r["denominator"]))
           for r in srows if r["scope"] == "CVE-A"}
    assert got["n_trimmed"] == (1, 1)
    assert got["n_over_budget"] == (0, 1)
    assert got["n_selected_nodes"] == (1, 2)
    assert got["n_dropped_nodes"] == (1, 2)
    assert got["raw_lines_kept"] == (2, 4)
    assert got["raw_lines_total"] == (4, 8)


def test_cli_tau_collision_adds_suffix_and_skip_tokenizer_sha_and_only(tmp_path):
    w = _build_synthetic_world(tmp_path / "in")
    p_dir, o_dir = tmp_path / "p", tmp_path / "o"
    rc = _run_cli(
        w, p_dir, o_dir,
        "--configs", "taint:v2:6000:50,taint:v2:6000:90",
        "--only", "CVE-A",
        "--skip-tokenizer-sha",
        skip_tok=True,
    )
    assert rc == 0
    assert (p_dir / "aegis_evidence_v1_taint_v2_tau50_b6000.jsonl").is_file()
    assert (p_dir / "aegis_evidence_v1_taint_v2_tau90_b6000.jsonl").is_file()
    recs = [
        json.loads(ln)
        for ln in (p_dir / "aegis_evidence_v1_taint_v2_tau50_b6000.jsonl").read_text(encoding="utf-8").splitlines()
    ]
    assert [r["vuln_id"] for r in recs] == ["CVE-A"]
    assert recs[0]["selected_nodes"] == ["pkg/alpha.py::helper"]


@pytest.mark.parametrize(
    "case",
    [
        "tokenizer_sha",
        "manifest_file_sha",
        "corrupt_source_encoding",
        "graph_json_sha",
        "graph_manifest_digest",
        "graph_tokenizer_sha",
        "sel_v2_meta_tok_sha",
        "sel_v2_meta_missing_variants",
        "sel_v2_meta_duplicate_key",
        "sel_v2_header",
        "sel_v2_non_contiguous_steps",
        "sel_v2_multi_final_algo",
        "baselines_meta_missing_graph_summary",
        "baselines_graph_summary_sha",
        "baselines_codegraph_sha",
        "unknown_node_id",
        "test_file_node",
        "only_unknown",
    ],
)
def test_sha_and_consistency_failures_exit_2_without_outputs(tmp_path, case, capsys):
    w = _build_synthetic_world(tmp_path / "in")
    cfgs = "taint:v2:6000:90,taint:topk:6000"
    p_dir, o_dir = tmp_path / "p", tmp_path / "o"
    extra = ["--configs", cfgs]

    if case == "tokenizer_sha":
        extra += ["--tokenizer-sha", "0" * 64]
        rc = _run_cli(w, p_dir, o_dir, *extra, skip_tok=True)
    else:
        if case == "manifest_file_sha":
            fp = w["src"] / "CVE-A" / "pkg" / "alpha.py"
            fp.write_bytes(fp.read_bytes() + b"\n# tampered\n")
        elif case == "corrupt_source_encoding":
            # Manifestteki sha256 ve graf manifest_digest guncel olsa da gecersiz PEP 263 kodlama
            # decode_lines sirasinda LookupError verir -> cikis 2 donmeli.
            bad_src = b"# -*- coding: no_such_encoding_xyz -*-\nx = 1\n"
            fp = w["src"] / "CVE-A" / "pkg" / "alpha.py"
            fp.write_bytes(bad_src)
            with open(w["src"] / "manifest.tsv", encoding="utf-8", newline="") as f:
                mrows = list(csv.DictReader(f, delimiter="\t"))
            cve_a_nt = []
            for r in mrows:
                if r["vuln_id"] == "CVE-A" and r["path"] == "pkg/alpha.py":
                    r["sha256"] = sha(bad_src)
                if r["vuln_id"] == "CVE-A" and r["is_test"] == "0":
                    cve_a_nt.append(r)
            (w["src"] / "manifest.tsv").write_bytes(
                tsv_bytes(("vuln_id", "path", "sha256", "n_lines", "is_test", "is_vendor"), mrows)
            )
            gp = w["graphs"] / "CVE-A.json"
            d = json.loads(gp.read_text(encoding="utf-8"))
            d["meta"]["manifest_digest"] = BC.manifest_digest(cve_a_nt)
            blob = (json.dumps(d, sort_keys=True) + "\n").encode("utf-8")
            gp.write_bytes(blob)
            gsum = _rewrite_graph_summary_for_cve_a(w, blob)
            mp = w["baselines"] / "meta.tsv"
            lines = mp.read_text(encoding="utf-8").splitlines()
            mp.write_bytes(("\n".join(
                f"graph_summary_sha256\t{sha(gsum)}" if ln.startswith("graph_summary_sha256\t") else ln
                for ln in lines
            ) + "\n").encode("utf-8"))
        elif case == "graph_json_sha":
            gp = w["graphs"] / "CVE-A.json"
            gp.write_bytes(gp.read_bytes() + b" ")
        elif case == "graph_manifest_digest":
            gp = w["graphs"] / "CVE-A.json"
            d = json.loads(gp.read_text(encoding="utf-8"))
            d["meta"]["manifest_digest"] = "0" * 64
            blob = (json.dumps(d, sort_keys=True) + "\n").encode("utf-8")
            gp.write_bytes(blob)
            _rewrite_graph_summary_for_cve_a(w, blob)
        elif case == "graph_tokenizer_sha":
            gp = w["graphs"] / "CVE-A.json"
            d = json.loads(gp.read_text(encoding="utf-8"))
            d["meta"]["tokenizer_sha256"] = "0" * 64
            blob = (json.dumps(d, sort_keys=True) + "\n").encode("utf-8")
            gp.write_bytes(blob)
            _rewrite_graph_summary_for_cve_a(w, blob)
        elif case == "sel_v2_meta_tok_sha":
            mp = w["select_v2"] / "meta.tsv"
            mp.write_bytes(mp.read_bytes().replace(w["tok_sha"].encode("ascii"), b"0" * 64))
        elif case == "sel_v2_meta_missing_variants":
            mp = w["select_v2"] / "meta.tsv"
            kept = [ln for ln in mp.read_text(encoding="utf-8").splitlines() if not ln.startswith("variants\t")]
            mp.write_bytes(("\n".join(kept) + "\n").encode("utf-8"))
        elif case == "sel_v2_meta_duplicate_key":
            mp = w["select_v2"] / "meta.tsv"
            mp.write_bytes(mp.read_bytes() + b"arms\ttaint,loc\n")
        elif case == "sel_v2_header":
            sp = w["select_v2"] / "selections.tsv"
            sp.write_bytes(sp.read_bytes().replace(b"\tfinal\n", b"\twrong\n", 1))
        elif case == "sel_v2_non_contiguous_steps":
            sp = w["select_v2"] / "selections.tsv"
            sp.write_bytes(sp.read_bytes().replace(b"\t2\tpkg/beta.py::Loader.load\t", b"\t3\tpkg/beta.py::Loader.load\t"))
        elif case == "sel_v2_multi_final_algo":
            sp = w["select_v2"] / "selections.tsv"
            sp.write_bytes(sp.read_bytes().replace(b"\tuc\t1\tpkg/alpha.py::helper\t10\t0.1\t0.1\t0\t0\t0\n",
                                                   b"\tuc\t1\tpkg/alpha.py::helper\t10\t0.1\t0.1\t0\t0\t1\n"))
        elif case == "baselines_meta_missing_graph_summary":
            mp = w["baselines"] / "meta.tsv"
            kept = [ln for ln in mp.read_text(encoding="utf-8").splitlines() if not ln.startswith("graph_summary_sha256\t")]
            mp.write_bytes(("\n".join(kept) + "\n").encode("utf-8"))
        elif case == "baselines_graph_summary_sha":
            mp = w["baselines"] / "meta.tsv"
            lines = mp.read_text(encoding="utf-8").splitlines()
            out = [
                f"graph_summary_sha256\t{'0' * 64}" if ln.startswith("graph_summary_sha256\t") else ln
                for ln in lines
            ]
            mp.write_bytes(("\n".join(out) + "\n").encode("utf-8"))
        elif case == "baselines_codegraph_sha":
            mp = w["baselines"] / "meta.tsv"
            lines = mp.read_text(encoding="utf-8").splitlines()
            out = [
                f"codegraph_sha256\t{'0' * 64}" if ln.startswith("codegraph_sha256\t") else ln
                for ln in lines
            ]
            mp.write_bytes(("\n".join(out) + "\n").encode("utf-8"))
        elif case == "unknown_node_id":
            sp = w["select_v2"] / "selections.tsv"
            sp.write_bytes(sp.read_bytes().replace(b"pkg/alpha.py::sink_fn", b"pkg/alpha.py::missing_fn"))
        elif case == "test_file_node":
            gp = w["graphs"] / "CVE-A.json"
            d = json.loads(gp.read_text(encoding="utf-8"))
            d["nodes"].append({
                "id": "tests/test_alpha.py::test_ok",
                "kind": "function",
                "path": "tests/test_alpha.py",
                "qualname": "test_ok",
                "name": "test_ok",
                "parent": None,
                "start": 1,
                "end": 2,
                "signature": "def test_ok()",
                "tokens": 4,
                "own_tokens": 4,
            })
            blob = (json.dumps(d, sort_keys=True) + "\n").encode("utf-8")
            gp.write_bytes(blob)
            gsum = _rewrite_graph_summary_for_cve_a(w, blob)
            mp = w["baselines"] / "meta.tsv"
            lines = mp.read_text(encoding="utf-8").splitlines()
            mp.write_bytes(("\n".join(
                f"graph_summary_sha256\t{sha(gsum)}" if ln.startswith("graph_summary_sha256\t") else ln
                for ln in lines
            ) + "\n").encode("utf-8"))
            sp = w["select_v2"] / "selections.tsv"
            sp.write_bytes(sp.read_bytes().replace(
                b"pkg/alpha.py::sink_fn", b"tests/test_alpha.py::test_ok"
            ))
        elif case == "only_unknown":
            extra += ["--only", "CVE-NO-SUCH"]

        rc = _run_cli(w, p_dir, o_dir, *extra)

    assert rc == 2
    assert "HATA:" in capsys.readouterr().err
    assert not p_dir.exists()
    assert not o_dir.exists()


def test_taint_arm_independent_of_loc_data(tmp_path):
    w1 = _build_synthetic_world(tmp_path / "w1")
    w2 = _build_synthetic_world(tmp_path / "w2")

    sp2 = w2["select_v2"] / "selections.tsv"
    kept = [
        ln for ln in sp2.read_text(encoding="utf-8").splitlines()
        if "\tloc\t" not in ln
    ]
    sp2.write_bytes(("\n".join(kept) + "\n").encode("utf-8"))

    p1, o1 = tmp_path / "p1", tmp_path / "o1"
    p2, o2 = tmp_path / "p2", tmp_path / "o2"
    cfgs = "taint:v2:6000:90,taint:topk:6000"
    assert _run_cli(w1, p1, o1, "--configs", cfgs) == 0
    assert _run_cli(w2, p2, o2, "--configs", cfgs) == 0

    for fname in ("aegis_evidence_v1_taint_v2_b6000.jsonl", "aegis_evidence_v1_taint_topk_b6000.jsonl"):
        assert (p1 / fname).read_bytes() == (p2 / fname).read_bytes()
    assert (o1 / "summary.tsv").read_bytes() == (o2 / "summary.tsv").read_bytes()


def test_does_not_read_forbidden_inputs():
    forbidden = (
        "payload_expr",
        "data/variants",
        "variant_set",
        "gate_results",
        "aegis.db",
        "sqlite",
        "coverage.tsv",
        "seeds_loc",
        "pr_loc",
        "changed_ranges",
        "patches/",
        "fixed/",
        "export.jsonl",
    )
    for p in (
        ROOT / "aegis" / "evidence_prompt.py",
        ROOT / "scripts" / "build_evidence_prompts.py",
    ):
        src = p.read_text(encoding="utf-8")
        body = src.split('"""', 2)[2]
        for bad in forbidden:
            assert bad not in body, (p.name, bad)

        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.lineno <= 15:
                    continue
                for bad in forbidden:
                    assert bad not in node.value, (p.name, node.value, bad)
            elif isinstance(node, ast.Name):
                for bad in ("payload_expr", "seeds_loc", "pr_loc", "changed_ranges"):
                    assert bad not in node.id, (p.name, node.id)
