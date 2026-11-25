"""aegis/feedback.py: politika tablosu, sızdırmazlık, satır eşleme, yenileme ve bütçe."""
from __future__ import annotations

import ast
import difflib
from pathlib import Path

import pytest

from aegis import feedback as F
from aegis import pipeline
from aegis import prompting as P

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "aegis" / "feedback.py"


def count(s: str) -> int:
    return len(s.split())


# ------------------------------------------------------------------ küçük örnek
CORE = [f"line_{i} = {i}" for i in range(1, 21)]
UTIL = [f"util_{i} = {i}" for i in range(1, 11)]
TEST = [f"test_{i} = {i}" for i in range(1, 6)]

FILES = {"app/core.py": CORE, "app/util.py": UTIL}

NODES = [
    {"id": "app/core.py", "kind": "module", "path": "app/core.py", "qualname": "",
     "start": 1, "end": 20, "parent": None, "own_tokens": 10},
    {"id": "app/core.py::parse", "kind": "function", "path": "app/core.py", "qualname": "parse",
     "start": 3, "end": 8, "parent": "app/core.py", "own_tokens": 20},
    {"id": "app/core.py::render", "kind": "function", "path": "app/core.py", "qualname": "render",
     "start": 10, "end": 15, "parent": "app/core.py", "own_tokens": 20},
    {"id": "app/core.py::helper", "kind": "function", "path": "app/core.py", "qualname": "helper",
     "start": 17, "end": 20, "parent": "app/core.py", "own_tokens": 15},
    {"id": "app/util.py", "kind": "module", "path": "app/util.py", "qualname": "",
     "start": 1, "end": 10, "parent": None, "own_tokens": 5},
    {"id": "app/util.py::escape", "kind": "function", "path": "app/util.py", "qualname": "escape",
     "start": 2, "end": 6, "parent": "app/util.py", "own_tokens": 15},
    {"id": "tests/test_core.py", "kind": "module", "path": "tests/test_core.py", "qualname": "",
     "start": 1, "end": 5, "parent": None, "own_tokens": 5},
    {"id": "tests/test_core.py::test_parse", "kind": "function", "path": "tests/test_core.py",
     "qualname": "test_parse", "start": 2, "end": 4, "parent": "tests/test_core.py",
     "own_tokens": 5},
]
REF_EDGES = [
    {"src": "app/core.py::render", "dst": "app/core.py::parse", "kind": "calls"},
    {"src": "app/core.py::render", "dst": "app/util.py::escape", "kind": "calls"},
    {"src": "app/core.py::parse", "dst": "app/core.py::helper", "kind": "calls"},
    {"src": "app/core.py", "dst": "app/util.py", "kind": "imports"},
    {"src": "tests/test_core.py::test_parse", "dst": "app/core.py::parse", "kind": "calls"},
]
MANIFEST = [
    {"vuln_id": "V1", "path": "app/core.py", "is_test": "0"},
    {"vuln_id": "V1", "path": "app/util.py", "is_test": "0"},
    {"vuln_id": "V1", "path": "tests/test_core.py", "is_test": "1"},
    {"vuln_id": "V2", "path": "other.py", "is_test": "0"},
]
TUR1 = ["app/core.py::render", "app/core.py::parse"]
PATHS = [{
    "vuln_id": "V1", "sink_node": "app/util.py::escape",
    "nodes": "app/core.py::parse > app/core.py::render > app/util.py::escape",
}]
CANDS = [
    {"vuln_id": "V1", "node_id": "app/core.py::helper", "pr_taint": "0.2"},
    {"vuln_id": "V1", "node_id": "app/util.py::escape", "pr_taint": "0.5"},
    {"vuln_id": "V1", "node_id": "app/core.py", "pr_taint": ""},
    {"vuln_id": "V1", "node_id": "tests/test_core.py::test_parse", "pr_taint": "0.9"},
]


def graph() -> F.SourceGraph:
    allowed = F.allowed_source_paths(MANIFEST, "V1")
    return F.filter_graph({"nodes": NODES, "ref_edges": REF_EDGES}, allowed)


def diff_of(path: str, old: list[str], new: list[str]) -> str:
    a = [ln + "\n" for ln in old]
    b = [ln + "\n" for ln in new]
    return "".join(difflib.unified_diff(a, b, fromfile=f"a/{path}", tofile=f"b/{path}", n=3))


def compile_(arm: str, diag: F.Diagnostics, **kw):
    args = dict(
        arm=arm, vuln_id="V1", cwes=["CWE-79"], summary="XSS in render.",
        diag=diag, raw_response=None, graph=graph(), tur1_nodes=TUR1,
        file_lines=FILES, paths_rows=PATHS, candidate_rows=CANDS, count=count,
    )
    args.update(kw)
    return F.compile_repair_prompt(**args)


# ------------------------------------------------------------- sözleşme sabitleri

def test_error_classes_match_pipeline():
    assert F.ERROR_CLASSES == pipeline.ERROR_VERDICT_CLASSES
    assert set(F.POLICY) == set(F.ERROR_CLASSES)


def test_untyped_text_byte_identical_to_criteria():
    criteria = (ROOT / "data" / "results" / "rq4" / "CRITERIA.md").read_text(encoding="utf-8")
    assert F.UNTYPED_FEEDBACK in criteria
    assert F.UNTYPED_FEEDBACK == (
        "The previous patch candidate failed validation. Review the vulnerability description "
        "and your previous attempt above, and produce a complete corrected SEARCH/REPLACE patch "
        "that fixes the vulnerability without breaking existing functionality."
    )


def test_verdict_columns_allowlist():
    assert F.VERDICT_COLUMNS == (
        "gen_id", "experiment", "vuln_id", "attempt",
        "original_decision", "static_decision", "verdict_class",
    )


# ------------------------------------------------------------------ sızdırmazlık

FORBIDDEN_STRINGS = (
    "data/variants", "variants/", "payload_expr", "pv/", "oracle_kind", "pgs",
    "n_defended", "n_accepted", "eval.log", "run.log", "run_log_tail", "is_test=1",
)


def test_module_does_not_import_pipeline_or_oracle():
    tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            imported.add(mod)
            imported.update(f"{mod}.{a.name}" for a in node.names)
    bad = {m for m in imported
           if m.startswith(("aegis.pipeline", "aegis.variants", "aegis.oracle", "aegis.gate"))}
    assert not bad
    assert "aegis.pipeline" not in imported


def test_module_mentions_no_forbidden_source():
    tree = ast.parse(MODULE.read_text(encoding="utf-8"))
    strings = [n.value for n in ast.walk(tree)
               if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    names = [n.id for n in ast.walk(tree) if isinstance(n, ast.Name)]
    names += [n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)]
    for s in FORBIDDEN_STRINGS:
        assert not any(s in x for x in strings), s
        assert s not in names, s


def test_load_verdict_rows_keeps_only_allowlist(tmp_path):
    p = tmp_path / "patches.tsv"
    header = ["gen_id", "experiment", "vuln_id", "attempt", "original_decision", "pgs",
              "pgs_x", "n_defended", "n_accepted", "static_decision", "verdict_class"]
    row = ["g1", "e", "V1", "0", "patch_ready", "0.5", "0.4", "3", "6", "clean",
           "variant_exploit_failed"]
    p.write_text("\t".join(header) + "\n" + "\t".join(row) + "\n", encoding="utf-8")
    rows = F.load_verdict_rows(p)
    assert rows == [{
        "gen_id": "g1", "experiment": "e", "vuln_id": "V1", "attempt": "0",
        "original_decision": "patch_ready", "static_decision": "clean",
        "verdict_class": "variant_exploit_failed",
    }]


def test_load_verdict_rows_missing_column_raises(tmp_path):
    p = tmp_path / "patches.tsv"
    p.write_text("gen_id\tvuln_id\n1\tV1\n", encoding="utf-8")
    with pytest.raises(F.FeedbackError, match="eksik sütun"):
        F.load_verdict_rows(p)


def test_load_verdict_rows_ragged_row_raises(tmp_path):
    p = tmp_path / "patches.tsv"
    p.write_text("\t".join(F.VERDICT_COLUMNS) + "\n" + "a\tb\n", encoding="utf-8")
    with pytest.raises(F.FeedbackError, match="sütun sayısı"):
        F.load_verdict_rows(p)


def test_allowed_source_paths_and_bad_flag():
    assert F.allowed_source_paths(MANIFEST, "V1") == {"app/core.py", "app/util.py"}
    with pytest.raises(F.FeedbackError, match="is_test"):
        F.allowed_source_paths([{"vuln_id": "V1", "path": "x.py", "is_test": ""}], "V1")
    with pytest.raises(F.FeedbackError, match="örnek yok"):
        F.allowed_source_paths(MANIFEST, "V9")


def test_filter_graph_drops_test_nodes_and_edges():
    g = graph()
    assert "tests/test_core.py" not in {n["path"] for n in g.nodes}
    assert g.n_nodes_excluded == 2
    assert all("tests/" not in s and "tests/" not in d for s, d in g.calls)
    assert ("app/core.py", "app/util.py") in g.imports


def test_filter_graph_unknown_edge_kind_raises():
    with pytest.raises(F.FeedbackError, match="ref_edges"):
        F.filter_graph({"nodes": NODES, "ref_edges": [
            {"src": "app/core.py", "dst": "app/util.py", "kind": "inherits"}]},
            frozenset({"app/core.py", "app/util.py"}))


def test_test_file_lines_rejected():
    files = dict(FILES)
    files["tests/test_core.py"] = TEST
    with pytest.raises(F.FeedbackError, match="izin listesi"):
        compile_("untyped", F.Diagnostics("import_error"), file_lines=files)


def test_test_node_in_tur1_rejected():
    with pytest.raises(F.FeedbackError, match="test dışı grafta yok"):
        compile_("untyped", F.Diagnostics("import_error"),
                 tur1_nodes=["tests/test_core.py::test_parse"])


def test_foreign_rows_rejected():
    with pytest.raises(F.FeedbackError, match="başka örneğe"):
        compile_("typed", F.Diagnostics("official_exploit_failed"),
                 paths_rows=[dict(PATHS[0], vuln_id="V2")])


def test_test_nodes_never_in_prompt_even_via_fallback():
    rec = compile_("typed", F.Diagnostics("official_exploit_failed"),
                   paths_rows=[]).record
    content = rec["messages"][1]["content"]
    assert "tests/" not in content
    assert all(not n.startswith("tests/") for n in rec["selected_nodes"])


def test_diagnostics_rejects_non_error_class():
    with pytest.raises(F.FeedbackError):
        F.Diagnostics("durable_fix")


# ------------------------------------------------------------------- satır eşleme

def test_map_line_unchanged_file_and_new_file():
    d = F._parse_diff(diff_of("app/core.py", CORE, CORE[:4] + ["x = 0"] + CORE[4:]))
    assert F.map_patched_line(d, "app/util.py", 7) == 7
    new = "".join(difflib.unified_diff([], ["a\n"], fromfile="/dev/null", tofile="b/new.py", n=3))
    assert F.map_patched_line(F._parse_diff(new), "new.py", 1) is None


def test_map_line_insertion_shift_and_anchor():
    new = CORE[:4] + ["x = 0", "y = 0"] + CORE[4:]   # özgün 4. satırdan sonra 2 satır
    d = F._parse_diff(diff_of("app/core.py", CORE, new))
    assert F.map_patched_line(d, "app/core.py", 2) == 2          # hunk öncesi
    assert F.map_patched_line(d, "app/core.py", 4) == 4          # bağlam
    assert F.map_patched_line(d, "app/core.py", 5) == 4          # eklenen -> önceki özgün
    assert F.map_patched_line(d, "app/core.py", 6) == 4
    assert F.map_patched_line(d, "app/core.py", 7) == 5          # bağlam, kaydırılmış
    assert F.map_patched_line(d, "app/core.py", 22) == 20        # son hunk sonrası


def test_map_line_deletion_and_replacement():
    new = CORE[:9] + ["render_fixed = 1"] + CORE[12:]   # özgün 10-12 -> tek satır
    d = F._parse_diff(diff_of("app/core.py", CORE, new))
    assert F.map_patched_line(d, "app/core.py", 10) == 12        # son silinen özgün satır
    assert F.map_patched_line(d, "app/core.py", 11) == 13
    assert F.map_patched_line(d, "app/core.py", 18) == 20


def test_map_line_insertion_at_file_start_uses_hunk_start():
    d = F._parse_diff(diff_of("app/core.py", CORE, ["import os"] + CORE))
    assert F.map_patched_line(d, "app/core.py", 1) == 1
    assert F.map_patched_line(d, "app/core.py", 2) == 1


def test_map_line_zero_context_hunks():
    a = [ln + "\n" for ln in CORE]
    b = [ln + "\n" for ln in CORE[:5] + ["x = 0"] + CORE[5:]]
    text = "".join(difflib.unified_diff(a, b, fromfile="a/app/core.py",
                                        tofile="b/app/core.py", n=0))
    d = F._parse_diff(text)
    assert F.map_patched_line(d, "app/core.py", 6) == 5
    assert F.map_patched_line(d, "app/core.py", 7) == 6
    b2 = [ln + "\n" for ln in CORE[:5] + CORE[7:]]   # özgün 6-7 silindi
    d2 = F._parse_diff("".join(difflib.unified_diff(
        a, b2, fromfile="a/app/core.py", tofile="b/app/core.py", n=0)))
    assert F.map_patched_line(d2, "app/core.py", 5) == 5
    assert F.map_patched_line(d2, "app/core.py", 6) == 8


def test_parse_diff_accepts_no_newline_marker():
    diff = ("--- a/app/util.py\n+++ b/app/util.py\n@@ -10 +10 @@\n"
            "-util_10 = 10\n\\ No newline at end of file\n"
            "+util_10 = 11\n\\ No newline at end of file\n")
    d = F._parse_diff(diff)
    assert F.map_patched_line(d, "app/util.py", 10) == 10


def test_bad_diff_raises_feedback_error():
    with pytest.raises(F.FeedbackError, match="ayrıştırılamadı"):
        F._parse_diff("not a diff\n")


def test_touched_nodes_and_symbols():
    new = CORE[:10] + ["changed = 1"] + CORE[11:]   # özgün 11 (render içinde)
    d = F._parse_diff(diff_of("app/core.py", CORE, new))
    g = graph()
    assert F.touched_nodes(g, d) == ["app/core.py::render"]
    mod_only = CORE[:0] + ["changed = 1"] + CORE[1:]   # özgün 1: yalnız modül
    d2 = F._parse_diff(diff_of("app/core.py", CORE, mod_only))
    nodes = F.touched_nodes(g, d2)
    assert nodes == ["app/core.py"]
    assert F.touched_symbols(g, nodes) == ["app/core.py"]


def test_targeted_paths_from_response():
    resp = "### FILE: ./app/core.py\nx\n### FILE:app/util.py \n### FILE: app/core.py\n"
    assert F.targeted_paths_from_response(resp) == ("app/core.py", "app/util.py")
    assert F.targeted_paths_from_response(None) == ()


def test_static_findings_from_json():
    doc = {"new_findings": [{"check_id": "r1", "path": "app/core.py", "start_line": 4,
                             "severity": "ERROR", "code": "eval(x)"}]}
    assert F.static_findings_from_json(doc) == (F.StaticFinding("r1", "app/core.py", 4),)
    with pytest.raises(F.FeedbackError):
        F.static_findings_from_json({})


# ------------------------------------------------------------------ yenileme

def plan(diag: F.Diagnostics, **kw) -> F.RefreshPlan:
    return F.refresh_plan(diag, graph(), kw.get("tur1", TUR1),
                          kw.get("paths", PATHS), kw.get("cands", CANDS))


def test_refresh_apply_fail_targeted_file_nodes():
    p = plan(F.Diagnostics("apply_fail", targeted_paths=("app/util.py", "tests/test_core.py")))
    assert p.candidates == ("app/util.py", "app/util.py::escape")
    p2 = plan(F.Diagnostics("apply_fail", targeted_paths=("nope.py",)))
    assert p2.candidates[0] == "app/core.py"   # Tur 1 dosyaları, graf sırası


def test_refresh_import_error_syntax_line():
    new = CORE[:4] + ["def broken(:"] + CORE[4:]
    diag = F.Diagnostics("import_error", patch_diff=diff_of("app/core.py", CORE, new),
                         syntax_error="app/core.py:5: SyntaxError: invalid syntax")
    p = plan(diag)
    assert p.candidates == ("app/core.py::parse", "app/core.py::helper")


def test_refresh_import_error_without_line_uses_touched():
    new = CORE[:10] + ["changed = 1"] + CORE[11:]
    diag = F.Diagnostics("import_error", patch_diff=diff_of("app/core.py", CORE, new))
    assert plan(diag).candidates == (
        "app/core.py::render", "app/core.py::parse", "app/util.py::escape")


def test_refresh_import_error_module_imports():
    new = ["import nope"] + CORE[1:]
    diag = F.Diagnostics("import_error", patch_diff=diff_of("app/core.py", CORE, new),
                         syntax_error="app/core.py:1: ImportError: nope")
    assert plan(diag).candidates == ("app/core.py", "app/util.py")


def test_refresh_functional_regression_callers_and_callees():
    new = CORE[:4] + ["changed = 1"] + CORE[5:]   # parse içinde
    diag = F.Diagnostics("functional_regression",
                         patch_diff=diff_of("app/core.py", CORE, new))
    assert plan(diag).candidates == (
        "app/core.py::parse", "app/core.py::render", "app/core.py::helper")


def test_refresh_official_uses_chain_excluding_tur1():
    p = plan(F.Diagnostics("official_exploit_failed"))
    assert p.candidates == ("app/util.py::escape",)
    assert not p.fallback_used


def test_refresh_official_fallback_pr_taint():
    p = plan(F.Diagnostics("official_exploit_failed"), paths=[])
    assert p.fallback_used
    assert p.candidates == ("app/util.py::escape", "app/core.py::helper")


def test_refresh_counts_disallowed_chain_nodes():
    rows = [{"vuln_id": "V1", "sink_node": "app/util.py::escape",
             "nodes": "tests/test_core.py::test_parse > app/util.py::escape"}]
    p = plan(F.Diagnostics("official_exploit_failed"), paths=rows)
    assert p.n_disallowed == 1
    assert p.candidates == ("app/util.py::escape",)


def test_refresh_variant_sinks_and_callers():
    rows = PATHS + [{"vuln_id": "V1", "sink_node": "app/core.py::helper",
                     "nodes": "app/core.py::parse > app/core.py::helper"}]
    # helper sink'i Tur 1'de ya da dokunulmuş değil; escape de değil -> tüm sink'ler.
    p = plan(F.Diagnostics("variant_exploit_failed"), paths=rows)
    assert p.candidates == ("app/util.py::escape", "app/core.py::helper")
    # parse dokunulmuşsa ve sink ise yalnız onun zinciri.
    rows2 = [{"vuln_id": "V1", "sink_node": "app/core.py::parse",
              "nodes": "app/core.py::helper > app/core.py::parse"}] + PATHS
    p2 = plan(F.Diagnostics("variant_exploit_failed"), paths=rows2)
    assert p2.candidates == ("app/core.py::helper",)


def test_refresh_static_owner_and_callees():
    new = CORE[:11] + ["eval(x)"] + CORE[11:]   # render içinde eklenen satır
    diag = F.Diagnostics(
        "new_static_vulnerability", patch_diff=diff_of("app/core.py", CORE, new),
        static_findings=(F.StaticFinding("py.eval", "app/core.py", 12),
                         F.StaticFinding("py.eval", "tests/test_core.py", 2)))
    assert plan(diag).candidates == (
        "app/core.py::render", "app/core.py::parse", "app/util.py::escape")


# ------------------------------------------------------------------ istem blokları

def test_summarize_previous_prefers_diff_and_strips_separators():
    text, cut = F.summarize_previous("", "--- FILE: a.py (lines 1-2) ---\nfoo\n--- END ---\n", count)
    assert (text, cut) == ("foo", False)
    text, _ = F.summarize_previous("diff body\n", "raw", count)
    assert text == "diff body"


def test_summarize_previous_empty():
    assert F.summarize_previous(None, "", count) == (F.EMPTY_RESPONSE, False)
    assert F.summarize_previous(None, "--- END ---\n", count) == (F.EMPTY_RESPONSE, False)


def test_summarize_previous_truncates_and_closes_fence():
    body = "```python\n" + "\n".join(f"w{i} w w w w w w w w w" for i in range(200))
    text, cut = F.summarize_previous(None, body, count)
    assert cut
    assert count(text) <= F.PREV_OUTPUT_TOKEN_CAP
    lines = text.split("\n")
    assert lines[-1] == F.TRUNCATION_MARK and lines[-2] == "```"
    assert sum(1 for ln in lines if ln.startswith("```")) % 2 == 0


def test_feedback_block_typed_and_untyped():
    g = graph()
    untyped, _ = F.feedback_block("untyped", F.Diagnostics("apply_fail"), g, count)
    assert untyped == F.FEEDBACK_HEADER + "\n" + F.UNTYPED_FEEDBACK
    diag = F.Diagnostics("apply_fail", patch_errors=("gecerli SEARCH/REPLACE blogu yok",))
    typed, _ = F.feedback_block("typed", diag, g, count)
    assert "Failure class: apply_fail" in typed
    assert F.POLICY["apply_fail"] in typed
    assert "- gecerli SEARCH/REPLACE blogu yok" in typed
    with pytest.raises(F.FeedbackError):
        F.feedback_block("other", diag, g, count)


def test_feedback_block_truncates_diagnostics_not_policy():
    diag = F.Diagnostics("apply_fail", patch_errors=tuple("err " * 30 for _ in range(30)))
    text, cut = F.feedback_block("typed", diag, graph(), count)
    assert cut and count(text) <= F.FEEDBACK_TOKEN_CAP
    assert F.POLICY["apply_fail"] in text
    assert text.endswith(F.TRUNCATION_MARK)


def test_untyped_feedback_is_class_independent():
    a = compile_("untyped", F.Diagnostics("apply_fail")).record
    b = compile_("untyped", F.Diagnostics("variant_exploit_failed")).record
    assert a["messages"] == b["messages"]
    assert a["selected_nodes"] == TUR1
    assert a["refresh_nodes"] == [] and a["n_added_nodes"] == 0


def test_static_diagnostics_hide_test_findings():
    diag = F.Diagnostics("new_static_vulnerability",
                         static_findings=(F.StaticFinding("r", "tests/test_core.py", 2),))
    assert F.diagnostic_lines(diag, graph()) == ["New static findings: (none in the shown files)"]


# ------------------------------------------------------------------ derleme ve bütçe

def test_typed_prompt_structure_and_record():
    rp = compile_("typed", F.Diagnostics("official_exploit_failed"))
    rec = rp.record
    user = rec["messages"][1]["content"]
    assert rec["messages"][0] == {"role": "system", "content": P.SYSTEM_PROMPT}
    order = [user.index(s) for s in (
        "Vulnerability: V1", F.PREV_OPEN, F.FEEDBACK_HEADER,
        "Vulnerable code (the vulnerability is in or around these excerpts):")]
    assert order == sorted(order)
    assert user.endswith("Fix the vulnerability. Respond with ONLY edit blocks.")
    assert rec["selected_nodes"] == TUR1 + ["app/util.py::escape"]
    assert rec["refresh_nodes"] == ["app/util.py::escape"]
    assert rec["n_added_nodes"] == 1 and rec["n_tur1_nodes_dropped"] == 0
    assert rec["budget_trimmed"] is False
    assert rec["prompt_version"] == F.FEEDBACK_VERSION
    assert rec["est_prompt_tokens"] == (count(P.SYSTEM_PROMPT) + count(user)
                                        + F.E.TEMPLATE_OVERHEAD)
    assert "util_3 = 3" in user


def test_typed_refresh_respects_cap(monkeypatch):
    monkeypatch.setattr(F, "REFRESH_TOKEN_CAP", 10)
    rec = compile_("typed", F.Diagnostics("official_exploit_failed")).record
    assert rec["refresh_nodes"] == []
    assert rec["refresh_tokens"] == 0


def test_untyped_budget_trims_tail():
    full = compile_("untyped", F.Diagnostics("import_error")).record
    ctx = full["est_prompt_tokens"] + F.E.MAX_NEW_TOKENS - 1
    rec = compile_("untyped", F.Diagnostics("import_error"), context_len=ctx).record
    assert rec["budget_trimmed"] and rec["dropped_nodes"] == ["app/core.py::parse"]
    assert rec["est_prompt_tokens"] <= ctx - F.E.MAX_NEW_TOKENS
    assert rec["n_tur1_nodes_dropped"] == 1


def test_typed_budget_trims_rest_then_refresh_keeps_core():
    tur1 = ["app/core.py::render", "app/core.py::parse", "app/core.py::helper"]
    full = compile_("typed", F.Diagnostics("official_exploit_failed"), tur1_nodes=tur1).record
    assert full["selected_nodes"] == [
        "app/core.py::render", "app/core.py::parse", "app/util.py::escape",
        "app/core.py::helper"]
    # Bir düğüm düşecek kadar dar: Tur 1 kalanı (helper) önce düşer.
    ctx = full["est_prompt_tokens"] + F.E.MAX_NEW_TOKENS - 1
    rec = compile_("typed", F.Diagnostics("official_exploit_failed"),
                   tur1_nodes=tur1, context_len=ctx).record
    assert rec["dropped_nodes"] == ["app/core.py::helper"]
    assert rec["refresh_nodes"] == ["app/util.py::escape"]
    # Daha dar: sonra yenileme düğümü düşer, çekirdek kalır.
    rec2 = compile_("typed", F.Diagnostics("official_exploit_failed"), tur1_nodes=tur1,
                    context_len=rec["est_prompt_tokens"] + F.E.MAX_NEW_TOKENS - 1).record
    assert rec2["dropped_nodes"] == ["app/core.py::helper", "app/util.py::escape"]
    assert rec2["selected_nodes"] == tur1[:2]


def test_core_over_budget_raises():
    with pytest.raises(F.FeedbackError, match="çekirdek"):
        compile_("typed", F.Diagnostics("official_exploit_failed"),
                 context_len=F.E.MAX_NEW_TOKENS + 50)


def test_untyped_over_budget_raises():
    with pytest.raises(F.FeedbackError):
        compile_("untyped", F.Diagnostics("import_error"),
                 context_len=F.E.MAX_NEW_TOKENS + 50)


def test_default_budget_is_6656():
    assert F.E.CONTEXT_LEN - F.E.MAX_NEW_TOKENS == 6656


def test_unknown_arm_and_empty_tur1():
    with pytest.raises(F.FeedbackError, match="kol"):
        compile_("both", F.Diagnostics("import_error"))
    with pytest.raises(F.FeedbackError, match="boş"):
        compile_("untyped", F.Diagnostics("import_error"), tur1_nodes=[])


def test_deterministic():
    a = compile_("typed", F.Diagnostics("variant_exploit_failed")).record
    b = compile_("typed", F.Diagnostics("variant_exploit_failed")).record
    assert a == b


# ------------------------------------------------- denetim sonrası ek testler

def test_map_line_multi_hunk_shift():
    new = CORE[:2] + ["a = 0"] + CORE[2:15] + ["b = 0", "c = 0"] + CORE[15:]
    d = F._parse_diff(diff_of("app/core.py", CORE, new))
    assert len(d[0].hunks) == 2
    assert F.map_patched_line(d, "app/core.py", 3) == 2      # ilk ekleme
    assert F.map_patched_line(d, "app/core.py", 10) == 9     # hunk'lar arası, +1
    assert F.map_patched_line(d, "app/core.py", 17) == 15    # ikinci ekleme
    assert F.map_patched_line(d, "app/core.py", 23) == 20    # sonda, +3


def test_changed_original_lines_direct():
    new = CORE[:9] + ["render_fixed = 1"] + CORE[12:] + ["tail = 1"]
    d = F._parse_diff(diff_of("app/core.py", CORE, new))
    changed = F.changed_original_lines(d)
    assert {10, 11, 12} <= changed["app/core.py"]
    assert set(changed) == {"app/core.py"}


def test_static_findings_sorted_and_deduped():
    doc = {"new_findings": [
        {"check_id": "b", "path": "app/util.py", "start_line": 3},
        {"check_id": "a", "path": "app/core.py", "start_line": None},
        {"check_id": "b", "path": "app/util.py", "start_line": 3},
        {"check_id": "a", "path": "app/core.py", "start_line": 4},
    ]}
    assert F.static_findings_from_json(doc) == (
        F.StaticFinding("a", "app/core.py", None),
        F.StaticFinding("a", "app/core.py", 4),
        F.StaticFinding("b", "app/util.py", 3),
    )


def test_static_findings_without_line_counted_unresolved():
    diag = F.Diagnostics("new_static_vulnerability",
                         static_findings=(F.StaticFinding("r", "app/core.py", None),))
    p = plan(diag)
    assert p.n_unresolved == 1 and p.seed_source == "touched+findings"


@pytest.mark.parametrize("bad", ["nan", "inf", "abc"])
def test_pr_taint_must_be_finite(bad):
    cands = [{"vuln_id": "V1", "node_id": "app/core.py::helper", "pr_taint": bad}]
    with pytest.raises(F.FeedbackError, match="pr_taint"):
        plan(F.Diagnostics("official_exploit_failed"), paths=[], cands=cands)


def test_seed_sources_recorded():
    assert plan(F.Diagnostics("apply_fail")).seed_source == "tur1_files"
    assert plan(F.Diagnostics("apply_fail", targeted_paths=("app/util.py",))).seed_source \
        == "targeted_paths"
    assert plan(F.Diagnostics("import_error")).seed_source == "touched"
    p = plan(F.Diagnostics("import_error", syntax_error="app/core.py:99: bad"))
    assert p.seed_source == "touched" and p.n_unresolved == 1
    assert plan(F.Diagnostics("official_exploit_failed")).seed_source == "paths"
    assert plan(F.Diagnostics("official_exploit_failed"), paths=[]).seed_source \
        == "pr_taint"


def test_fallback_when_chain_fully_in_tur1():
    tur1 = ["app/core.py::parse", "app/core.py::render", "app/util.py::escape"]
    p = plan(F.Diagnostics("official_exploit_failed"), tur1=tur1)
    assert p.fallback_used and p.candidates == ("app/core.py::helper",)


def test_variant_disallowed_sink_counted():
    rows = [{"vuln_id": "V1", "sink_node": "tests/test_core.py::test_parse",
             "nodes": "tests/test_core.py::test_parse"}]
    p = plan(F.Diagnostics("variant_exploit_failed"), paths=rows)
    assert p.n_disallowed == 2      # yol düğümü + havuz
    assert p.fallback_used and p.seed_source == "all_sinks+pr_taint"


def test_typed_diagnostic_lines_every_class():
    g = graph()
    new = CORE[:10] + ["patched = 1"] + CORE[11:]
    diff = diff_of("app/core.py", CORE, new)
    assert F.diagnostic_lines(F.Diagnostics("variant_exploit_failed", patch_diff=diff), g) == []
    assert F.diagnostic_lines(F.Diagnostics("functional_regression", patch_diff=diff), g) == [
        "Code changed by the previous patch: render"]
    assert F.diagnostic_lines(F.Diagnostics("functional_regression"), g) == [
        "Code changed by the previous patch: (unknown)"]
    assert F.diagnostic_lines(F.Diagnostics("official_exploit_failed", patch_diff=diff), g) == [
        "Files changed by the previous patch: app/core.py",
        "Code changed by the previous patch: render"]
    assert F.diagnostic_lines(F.Diagnostics("official_exploit_failed"), g) == [
        "Files changed by the previous patch: (none)",
        "Code changed by the previous patch: (unknown)"]
    assert F.diagnostic_lines(F.Diagnostics("import_error", syntax_error="app/core.py:3: x"), g) \
        == ["Compile error: app/core.py:3: x"]
    assert F.diagnostic_lines(F.Diagnostics("apply_fail"), g) == ["Edit errors: (none reported)"]


def test_record_fields():
    rec = compile_("typed", F.Diagnostics("official_exploit_failed")).record
    assert rec["tur1_nodes"] == TUR1
    assert rec["context_len"] == F.E.CONTEXT_LEN
    assert rec["template_overhead"] == F.E.TEMPLATE_OVERHEAD
    assert rec["token_caps"] == {"previous": 800, "feedback": 400, "refresh": 1600,
                                 "core_keep": 2}
    assert set(rec["block_tokens"]) == {"system", "previous", "feedback", "excerpts"}
    assert rec["refresh_candidates"] == ["app/util.py::escape"]
    assert rec["refresh_seed_source"] == "paths"
    assert rec["refresh_skipped"] == []
    assert rec["dropped_rest"] == [] and rec["dropped_refresh"] == []
    un = compile_("untyped", F.Diagnostics("official_exploit_failed")).record
    assert un["refresh_seed_source"] is None and un["refresh_candidates"] == []


def test_refresh_skips_are_recorded(monkeypatch):
    monkeypatch.setattr(F, "REFRESH_TOKEN_CAP", 10)
    rec = compile_("typed", F.Diagnostics("official_exploit_failed")).record
    assert rec["refresh_skipped"] == [["app/util.py::escape", "node_over_cap"]]


def test_refresh_cumulative_cap(monkeypatch):
    tur1 = ["app/core.py::render", "app/core.py::parse"]
    cands = [{"vuln_id": "V1", "node_id": "app/util.py::escape", "pr_taint": "0.5"},
             {"vuln_id": "V1", "node_id": "app/core.py::helper", "pr_taint": "0.4"}]
    both = compile_("typed", F.Diagnostics("official_exploit_failed"), tur1_nodes=tur1,
                    paths_rows=[], candidate_rows=cands).record
    assert both["refresh_nodes"] == ["app/util.py::escape", "app/core.py::helper"]
    # Yalnız ilk adayın sığacağı sınır: ikincisi refresh_cap ile atlanır.
    first = compile_("typed", F.Diagnostics("official_exploit_failed"), tur1_nodes=tur1,
                     paths_rows=[], candidate_rows=cands[:1]).record
    monkeypatch.setattr(F, "REFRESH_TOKEN_CAP", first["refresh_tokens"])
    rec = compile_("typed", F.Diagnostics("official_exploit_failed"), tur1_nodes=tur1,
                   paths_rows=[], candidate_rows=cands).record
    assert rec["refresh_nodes"] == ["app/util.py::escape"]
    assert rec["refresh_skipped"] == [["app/core.py::helper", "refresh_cap"]]


def test_refresh_candidate_without_source_skipped():
    files = {"app/core.py": CORE}
    rec = compile_("typed", F.Diagnostics("official_exploit_failed"), file_lines=files).record
    assert rec["refresh_skipped"] == [["app/util.py::escape", "no_source"]]
    assert rec["refresh_nodes"] == []
    # Kol fark etmeksizin Tur 1 düğümünün kaynağı yoksa FeedbackError.
    with pytest.raises(F.FeedbackError):
        compile_("untyped", F.Diagnostics("import_error"),
                 tur1_nodes=["app/util.py::escape"], file_lines=files)


def test_tur1_rest_moved_to_refresh_without_duplicate():
    tur1 = ["app/core.py::render", "app/core.py::parse", "app/util.py::escape"]
    rows = [{"vuln_id": "V1", "sink_node": "app/core.py::render",
             "nodes": "app/core.py::helper > app/core.py::render"}]
    rec = compile_("typed", F.Diagnostics("variant_exploit_failed"), tur1_nodes=tur1,
                   paths_rows=rows).record
    assert len(rec["selected_nodes"]) == len(set(rec["selected_nodes"]))
    assert "app/core.py::helper" in rec["refresh_nodes"]
    assert set(rec["selected_nodes"]) >= set(tur1)


def test_budget_boundary_equal_limit_not_trimmed():
    full = compile_("untyped", F.Diagnostics("import_error")).record
    ctx = full["est_prompt_tokens"] + F.E.MAX_NEW_TOKENS
    rec = compile_("untyped", F.Diagnostics("import_error"), context_len=ctx).record
    assert rec["budget_trimmed"] is False
    assert rec["est_prompt_tokens"] == ctx - F.E.MAX_NEW_TOKENS


def test_over_budget_message_arm_neutral():
    with pytest.raises(F.FeedbackError, match="sabit bloklar"):
        compile_("untyped", F.Diagnostics("import_error"), context_len=F.E.MAX_NEW_TOKENS + 50)


def test_refresh_tokens_recomputed_after_trim():
    tur1 = ["app/core.py::render", "app/core.py::parse", "app/core.py::helper"]
    full = compile_("typed", F.Diagnostics("official_exploit_failed"), tur1_nodes=tur1).record
    r1 = compile_("typed", F.Diagnostics("official_exploit_failed"), tur1_nodes=tur1,
                  context_len=full["est_prompt_tokens"] + F.E.MAX_NEW_TOKENS - 1).record
    r2 = compile_("typed", F.Diagnostics("official_exploit_failed"), tur1_nodes=tur1,
                  context_len=r1["est_prompt_tokens"] + F.E.MAX_NEW_TOKENS - 1).record
    assert r2["dropped_rest"] == ["app/core.py::helper"]
    assert r2["dropped_refresh"] == ["app/util.py::escape"]
    assert r2["refresh_nodes"] == [] and r2["refresh_tokens"] == 0


def test_prev_strips_open_marker_and_indented_separator():
    raw = f"{F.PREV_OPEN}\n   --- END ---\nkeep\n{F.PREV_CLOSE}\n"
    text, _ = F.summarize_previous(None, raw, count)
    assert text == "keep"


def test_prev_first_line_too_long_cut_by_chars():
    raw = " ".join(f"w{i}" for i in range(2000))
    text, cut = F.summarize_previous(None, raw, count)
    assert cut and text.startswith("w0 w1") and count(text) <= F.PREV_OUTPUT_TOKEN_CAP
    assert text.endswith(F.TRUNCATION_MARK)


def test_block1_header_matches_tur1_prompt():
    tur1_user = P.build_user_prompt("V1", ["CWE-79"], "XSS in render.", [])
    head = tur1_user.split("\n\n")[0]
    rec = compile_("typed", F.Diagnostics("apply_fail")).record
    assert rec["messages"][1]["content"].startswith(head + "\n\n" + F.PREV_HEADER)


def test_blocks_1_2_identical_across_arms():
    diff = diff_of("app/core.py", CORE, CORE[:10] + ["p = 1"] + CORE[11:])
    diag = F.Diagnostics("functional_regression", patch_diff=diff)
    a = compile_("typed", diag).record["messages"][1]["content"]
    b = compile_("untyped", diag).record["messages"][1]["content"]
    assert a.split(F.FEEDBACK_HEADER)[0] == b.split(F.FEEDBACK_HEADER)[0]


def test_bad_diff_fails_both_arms():
    diag = F.Diagnostics("apply_fail", patch_diff="--- a/x\n+++ b/x\n@@ bozuk @@\n")
    for arm in F.ARMS:
        with pytest.raises(F.FeedbackError):
            compile_(arm, diag)


def test_read_tsv_filters_and_rejects_ragged(tmp_path):
    p = tmp_path / "c.tsv"
    p.write_text("vuln_id\tnode_id\nV1\ta\nV2\tb\n", encoding="utf-8")
    assert F.read_tsv(p, "V1") == [{"vuln_id": "V1", "node_id": "a"}]
    p.write_text("vuln_id\tnode_id\nV1\ta\textra\n", encoding="utf-8")
    with pytest.raises(F.FeedbackError, match="sütun"):
        F.read_tsv(p, "V1")
    p.write_text("vuln_id\tnode_id\nV1\n", encoding="utf-8")
    with pytest.raises(F.FeedbackError, match="sütun"):
        F.read_tsv(p, "V1")


def test_load_graph_and_strict_shape(tmp_path):
    import json
    p = tmp_path / "g.json"
    p.write_text(json.dumps({"nodes": NODES, "ref_edges": REF_EDGES}), encoding="utf-8")
    g = F.load_graph(p, F.allowed_source_paths(MANIFEST, "V1"))
    assert g.node_ids() == graph().node_ids()
    with pytest.raises(F.FeedbackError, match="ref_edges"):
        F.filter_graph({"nodes": NODES}, frozenset({"app/core.py"}))
    bad = [dict(NODES[0])]
    del bad[0]["own_tokens"]
    with pytest.raises(F.FeedbackError, match="eksik alan"):
        F.filter_graph({"nodes": bad, "ref_edges": []}, frozenset({"app/core.py"}))


TOKENIZER = ROOT / "data" / "tokenizer" / "tokenizer.json"


@pytest.mark.skipif(not TOKENIZER.is_file(), reason="tokenizer yok")
def test_policy_blocks_fit_with_real_tokenizer():
    from tokenizers import Tokenizer
    tok = Tokenizer.from_file(str(TOKENIZER))

    def qcount(s: str) -> int:
        return len(tok.encode(s).ids)

    for cls in F.ERROR_CLASSES:
        text, cut = F.feedback_block("typed", F.Diagnostics(cls), graph(), qcount)
        assert not cut and qcount(text) <= F.FEEDBACK_TOKEN_CAP, cls
    _, cut = F.feedback_block("untyped", F.Diagnostics("apply_fail"), graph(), qcount)
    assert not cut
