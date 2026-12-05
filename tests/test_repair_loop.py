"""aegis/repair_loop.py: aktif küme, tur denetimleri, istem paketi ve yörünge birleştirme."""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest

from aegis import db as DB
from aegis import feedback as F
from aegis import pipeline
from aegis import prompting as P
from aegis import repair_loop as R
from aegis.generator import load_prompt_jsonl, response_to_patch
from aegis.pipeline import PipelineError

ROOT = Path(__file__).resolve().parents[1]
TUR1 = R.TUR1_EXPERIMENT


def count(s: str) -> int:
    return len(s.split())


def row(vid: str, vc: str, *, gen: int = 1, exp: str = TUR1, attempt: str = "1",
        static: str = "-", orig: str = "fail_exploit") -> dict[str, str]:
    return {"gen_id": str(gen), "experiment": exp, "vuln_id": vid, "attempt": attempt,
            "original_decision": orig, "static_decision": static, "verdict_class": vc}


# ---------------------------------------------------------------- sabitler, adlar

def test_constants_match_criteria_and_pipeline():
    assert R.K == 3
    assert R.ERROR_CLASSES == pipeline.ERROR_VERDICT_CLASSES == F.ERROR_CLASSES
    assert set(R.TERMINAL_CLASSES) | set(R.ERROR_CLASSES) | {R.PENDING} == set(pipeline.ALL_VERDICT_CLASSES)
    assert (R.TEMPERATURE, R.N_SAMPLES, R.SEED) == (0.0, 1, 0)


def test_experiment_names():
    assert R.experiment_name("typed", 1) == "w8-taint-v2-t0-p2"
    assert R.experiment_name("typed", 2) == "w9-k3-typed-t0-r2"
    assert R.experiment_name("untyped", 3) == "w9-k3-untyped-t0-r3"
    assert R.experiment_name("typed", 1, profile="astra") == "w12-gpt-taint-v2-r1"
    assert R.experiment_name("typed", 2, profile="astra") == "w12-k3-typed-gpt-r2"
    assert R.experiment_name("untyped", 3, profile="astra") == "w12-k3-untyped-gpt-r3"
    assert R.prompts_filename("typed", 2, profile="astra") == "w12-k3-typed-gpt-r2.prompts.jsonl"
    with pytest.raises(PipelineError):
        R.experiment_name("typed", 4)
    with pytest.raises(PipelineError):
        R.experiment_name("both", 2)
    with pytest.raises(PipelineError):
        R.experiment_name("typed", 2, profile="unknown")


# --------------------------------------------------------------- karar denetimi

def test_active_ids_only_error_classes_sorted():
    by = R.validate_round_rows([
        row("V3", "official_exploit_failed", gen=3),
        row("V1", "durable_fix", gen=1, orig="plausible", static="clean"),
        row("V2", "apply_fail", gen=2),
        row("V4", "infra_or_timeout", gen=4),
        row("V5", "plausible_unmeasured", gen=5, orig="plausible", static="clean"),
        row("V6", "new_static_vulnerability", gen=6, orig="plausible", static="new_critical"),
    ], TUR1)
    assert R.active_ids(by) == ["V2", "V3", "V6"]


@pytest.mark.parametrize("bad, msg", [
    (row("V1", "pending"), "pending"),
    (row("V1", "weird"), "bilinmeyen"),
    (row("V1", "apply_fail", attempt="2"), "attempt"),
    (row("V1", "apply_fail", exp="other"), "deney"),
    (row("V1", "plausible_unmeasured", orig="plausible", static="-"), "static"),
    (row("V1", "plausible_unmeasured", orig="plausible", static=""), "static"),
    ({**row("V1", "apply_fail"), "gen_id": "x"}, "gen_id"),
])
def test_validate_round_rows_rejects(bad, msg):
    with pytest.raises(PipelineError, match=msg):
        R.validate_round_rows([bad], TUR1)


def test_validate_round_rows_duplicate_and_empty():
    with pytest.raises(PipelineError, match="yinelenen"):
        R.validate_round_rows([row("V1", "apply_fail", gen=1), row("V1", "apply_fail", gen=2)], TUR1)
    with pytest.raises(PipelineError, match="yok"):
        R.validate_round_rows([], TUR1)


# --------------------------------------------------------------------- yörünge

def r1_rows():
    return [
        row("V1", "durable_fix", gen=1, orig="plausible", static="clean"),
        row("V2", "apply_fail", gen=2),
        row("V3", "official_exploit_failed", gen=3),
        row("V4", "functional_regression", gen=4),
    ]


def test_merge_trajectory_three_rounds():
    r2 = [row("V2", "official_exploit_failed", gen=12, exp="w9-k3-typed-t0-r2"),
          row("V3", "plausible_unmeasured", gen=13, exp="w9-k3-typed-t0-r2", orig="plausible", static="clean"),
          row("V4", "functional_regression", gen=14, exp="w9-k3-typed-t0-r2")]
    r3 = [row("V2", "durable_fix", gen=22, exp="w9-k3-typed-t0-r3", orig="plausible", static="clean"),
          row("V4", "infra_or_timeout", gen=24, exp="w9-k3-typed-t0-r3", orig="infra_error")]
    tr = R.merge_trajectory("typed", {1: r1_rows(), 2: r2, 3: r3})
    rows = {r[0]: r for r in tr.rows}
    assert rows["V1"] == ("V1", "durable_fix", R.STOPPED, R.STOPPED, "durable_fix", "1", "1", "", "")
    assert rows["V2"][1:6] == ("apply_fail", "official_exploit_failed", "durable_fix", "durable_fix", "3")
    assert rows["V3"][1:6] == ("official_exploit_failed", "plausible_unmeasured", R.STOPPED,
                               "plausible_unmeasured", "2")
    s = tr.summary
    assert s["final_durable_fix"] == "2/4"
    assert [p["n_generated"] for p in s["per_round"]] == ["4/4", "3/4", "2/4"]
    assert [p["n_terminal_stopped"] for p in s["per_round"]] == ["0/4", "1/4", "2/4"]
    assert [p["durable_fix"] for p in s["per_round"]] == ["1/4", "1/4", "2/4"]
    for p in s["per_round"]:
        assert sum(p["state_counts"].values()) == 4
    assert s["transitions"]["r1_to_r2"] == {
        "apply_fail": {"official_exploit_failed": 1},
        "functional_regression": {"functional_regression": 1},
        "official_exploit_failed": {"plausible_unmeasured": 1},
    }
    assert s["transitions"]["r2_to_r3"] == {
        "functional_regression": {"infra_or_timeout": 1},
        "official_exploit_failed": {"durable_fix": 1},
    }
    assert s["skipped_rounds"] == []


def test_merge_trajectory_membership_mismatch():
    r2 = [row("V2", "apply_fail", gen=12, exp="w9-k3-typed-t0-r2"),
          row("V3", "apply_fail", gen=13, exp="w9-k3-typed-t0-r2")]
    with pytest.raises(PipelineError, match="üyelik"):
        R.merge_trajectory("typed", {1: r1_rows(), 2: r2, 3: None})
    r2b = r2 + [row("V4", "apply_fail", gen=14, exp="w9-k3-typed-t0-r2"),
                row("V1", "apply_fail", gen=11, exp="w9-k3-typed-t0-r2")]
    with pytest.raises(PipelineError, match="üyelik"):
        R.merge_trajectory("typed", {1: r1_rows(), 2: r2b, 3: None})


def test_merge_trajectory_missing_round_requires_zero_active():
    with pytest.raises(PipelineError, match="aktif"):
        R.merge_trajectory("untyped", {1: r1_rows(), 2: None, 3: None})
    r2 = [row(v, "durable_fix", gen=10 + i, exp="w9-k3-untyped-t0-r2", orig="plausible", static="clean")
          for i, v in enumerate(["V2", "V3", "V4"])]
    tr = R.merge_trajectory("untyped", {1: r1_rows(), 2: r2, 3: None})
    assert tr.summary["skipped_rounds"] == [3]
    assert tr.summary["final_durable_fix"] == "4/4"
    assert tr.summary["per_round"][2]["n_generated"] == "0/4"
    # Aktif örnek yokken Tur 3 satırı gelirse üyelik hatası.
    r3 = [row("V2", "durable_fix", gen=30, exp="w9-k3-untyped-t0-r3", orig="plausible", static="clean")]
    with pytest.raises(PipelineError, match="üyelik"):
        R.merge_trajectory("untyped", {1: r1_rows(), 2: r2, 3: r3})


def test_merge_trajectory_pending_and_wrong_experiment():
    r2 = [row(v, "pending", gen=10 + i, exp="w9-k3-typed-t0-r2") for i, v in enumerate(["V2", "V3", "V4"])]
    with pytest.raises(PipelineError, match="pending"):
        R.merge_trajectory("typed", {1: r1_rows(), 2: r2, 3: None})
    r2u = [row(v, "apply_fail", gen=10 + i, exp="w9-k3-untyped-t0-r2") for i, v in enumerate(["V2", "V3", "V4"])]
    with pytest.raises(PipelineError, match="deney"):
        R.merge_trajectory("typed", {1: r1_rows(), 2: r2u, 3: None})
    with pytest.raises(PipelineError):
        R.merge_trajectory("typed", {2: r2u})


def test_write_trajectory_deterministic(tmp_path):
    r2 = [row(v, "durable_fix", gen=10 + i, exp="w9-k3-typed-t0-r2", orig="plausible", static="clean")
          for i, v in enumerate(["V2", "V3", "V4"])]
    tr = R.merge_trajectory("typed", {1: r1_rows(), 2: r2, 3: None})
    a = R.write_trajectory(tr, tmp_path / "a")
    b = R.write_trajectory(tr, tmp_path / "b")
    for x, y in zip(a, b):
        assert x.read_bytes() == y.read_bytes()
    assert a[0].read_text(encoding="utf-8").splitlines()[0].split("\t") == list(R.TRAJECTORY_COLUMNS)


# ------------------------------------------------------------- build_round ortamı

CORE = [f"line_{i} = {i}" for i in range(1, 21)]
UTIL = [f"util_{i} = {i}" for i in range(1, 11)]
TEST = [f"test_{i} = {i}" for i in range(1, 6)]
SRC = {"app/core.py": CORE, "app/util.py": UTIL, "tests/test_core.py": TEST}
NODES = [
    {"id": "app/core.py", "kind": "module", "path": "app/core.py", "start": 1, "end": 20, "own_tokens": 10},
    {"id": "app/core.py::parse", "kind": "function", "path": "app/core.py", "start": 3, "end": 8, "own_tokens": 20},
    {"id": "app/core.py::render", "kind": "function", "path": "app/core.py", "start": 10, "end": 15, "own_tokens": 20},
    {"id": "app/util.py", "kind": "module", "path": "app/util.py", "start": 1, "end": 10, "own_tokens": 5},
    {"id": "app/util.py::escape", "kind": "function", "path": "app/util.py", "start": 2, "end": 6, "own_tokens": 15},
    {"id": "tests/test_core.py", "kind": "module", "path": "tests/test_core.py", "start": 1, "end": 5, "own_tokens": 5},
]
REF_EDGES = [
    {"src": "app/core.py::render", "dst": "app/core.py::parse", "kind": "calls"},
    {"src": "app/core.py::render", "dst": "app/util.py::escape", "kind": "calls"},
    {"src": "app/core.py", "dst": "app/util.py", "kind": "imports"},
]
TUR1_NODES = ["app/core.py::render", "app/core.py::parse"]
VIDS = ("V1", "V2", "V3", "V4")
APPLY_FAIL_RESP = "### FILE: app/core.py\n<<<<<<< SEARCH\nnot_in_file = 1\n=======\nx = 2\n>>>>>>> REPLACE\n"
IMPORT_ERR_RESP = "### FILE: app/core.py\n<<<<<<< SEARCH\nline_5 = 5\n=======\nline_5 = (\n>>>>>>> REPLACE\n"
GOOD_RESP = "### FILE: app/core.py\n<<<<<<< SEARCH\nline_12 = 12\n=======\nline_12 = 120\n>>>>>>> REPLACE\n"


def _text(lines):
    return "\n".join(lines) + "\n"


def make_env(tmp_path: Path, classes: dict[str, str] | None = None):
    """Dört örnekli sentetik ortam: V1 durable_fix, V2 apply_fail, V3 import_error, V4 new_static."""
    classes = classes or {"V1": "durable_fix", "V2": "apply_fail",
                          "V3": "import_error", "V4": "new_static_vulnerability"}
    src_root = tmp_path / "src"
    manifest = ["vuln_id\tpath\tsha256\tn_lines\tis_test\tis_vendor"]
    graphs = tmp_path / "graphs"
    graphs.mkdir(parents=True)
    adv = tmp_path / "advisories"
    adv.mkdir()
    paths = ["vuln_id\tsink_node\tnodes"]
    cands = ["vuln_id\tnode_id\tpr_taint"]
    tur1 = []
    for vid in VIDS:
        for rel, lines in SRC.items():
            p = src_root / vid / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(_text(lines).encode("utf-8"))
            sha = hashlib.sha256(p.read_bytes()).hexdigest()
            manifest.append(f"{vid}\t{rel}\t{sha}\t{len(lines)}\t{int(rel.startswith('tests/'))}\t0")
        (graphs / f"{vid}.json").write_text(json.dumps({"nodes": NODES, "ref_edges": REF_EDGES}), encoding="utf-8")
        cwes = ["CWE-79"] if vid != "V4" else []
        rec = {"summary": f"XSS in {vid}.", "database_specific": {"cwe_ids": cwes}}
        (adv / f"{vid}.json").write_text(json.dumps(rec), encoding="utf-8")
        paths.append(f"{vid}\tapp/util.py::escape\tapp/core.py::parse > app/core.py::render > app/util.py::escape")
        cands.append(f"{vid}\tapp/util.py::escape\t0.5")
        user = P.build_user_prompt(vid, cwes, f"XSS in {vid}.", [])
        tur1.append(json.dumps({
            "vuln_id": vid, "context_strategy": "taint:v2:tau90:b6000", "selected_nodes": TUR1_NODES,
            "messages": [{"role": "system", "content": P.SYSTEM_PROMPT}, {"role": "user", "content": user}],
        }))
    (src_root / "manifest.tsv").write_text("\n".join(manifest) + "\n", encoding="utf-8")
    (tmp_path / "paths.tsv").write_text("\n".join(paths) + "\n", encoding="utf-8")
    (tmp_path / "cands.tsv").write_text("\n".join(cands) + "\n", encoding="utf-8")
    (tmp_path / "tur1.jsonl").write_text("\n".join(tur1) + "\n", encoding="utf-8")

    files = {rel: _text(lines) for rel, lines in SRC.items() if not rel.startswith("tests/")}
    resp = {"V1": GOOD_RESP, "V2": APPLY_FAIL_RESP, "V3": IMPORT_ERR_RESP, "V4": GOOD_RESP}
    db_path = tmp_path / "aegis.db"
    conn = DB.connect(db_path)
    exp_id = DB.get_or_create_experiment(conn, TUR1)
    other_id = DB.get_or_create_experiment(conn, "other-exp")
    report = ["\t".join(F.VERDICT_COLUMNS + ("pgs",))]
    static_dir = tmp_path / "static"
    static_dir.mkdir()
    for vid in VIDS:
        res = response_to_patch(resp[vid], files)
        gid = DB.log_generation(conn, experiment_id=exp_id, vuln_id=vid, model="m", provider="p",
                                prompt_version="v", raw_response=resp[vid], patch_diff=res.diff)
        vc = classes[vid]
        orig = "plausible" if vc in ("durable_fix", "new_static_vulnerability", "plausible_unmeasured") else "fail_exploit"
        static = {"durable_fix": "clean", "new_static_vulnerability": "new_critical",
                  "plausible_unmeasured": "clean"}.get(vc, "-")
        report.append("\t".join([str(gid), TUR1, vid, "1", orig, static, vc, "-"]))
        if vc == "new_static_vulnerability":
            (static_dir / f"{gid}.json").write_text(json.dumps({"decision": "new_critical", "new_findings": [
                {"check_id": "python.lang.eval", "path": "app/core.py", "start_line": 12}]}), encoding="utf-8")
    DB.log_generation(conn, experiment_id=other_id, vuln_id="V2", model="m", provider="p", prompt_version="v")
    conn.commit()
    conn.close()
    rep = tmp_path / "patches.tsv"
    rep.write_text("\n".join(report) + "\n", encoding="utf-8")
    inputs = R.RoundInputs(
        db_path=db_path, static_dir=static_dir, tur1_prompts=tmp_path / "tur1.jsonl",
        advisories_dir=adv, manifest_path=src_root / "manifest.tsv", src_root=src_root,
        graphs_dir=graphs, paths_tsv=tmp_path / "paths.tsv", candidates_tsv=tmp_path / "cands.tsv",
    )
    return inputs, rep


def test_build_round_writes_loadable_prompts_both_arms(tmp_path):
    inputs, rep = make_env(tmp_path)
    db_sha = hashlib.sha256(inputs.db_path.read_bytes()).hexdigest()
    out = tmp_path / "out"
    results = {arm: R.build_round(arm=arm, t=2, reports={1: rep}, inputs=inputs, out_dir=out, count=count)
               for arm in R.ARMS}
    assert hashlib.sha256(inputs.db_path.read_bytes()).hexdigest() == db_sha
    for arm, res in results.items():
        assert (res.n_prev, res.n_active) == (4, 3)
        assert res.experiment == f"w9-k3-{arm}-t0-r2" and res.prev_experiment == TUR1
        reqs = load_prompt_jsonl(res.prompts_path)
        assert [r.vuln_id for r in reqs] == ["V2", "V3", "V4"]
        for req, rec in zip(reqs, res.records):
            assert req.context_strategy == f"k3-{arm}:taint:v2:tau90:b6000"
            assert (req.temperature, req.n, req.seed) == (0.0, 1, 0)
            assert rec["round"] == 2 and rec["experiment"] == res.experiment
            assert rec["prev_experiment"] == TUR1 and isinstance(rec["prev_gen_id"], int)
            assert rec["feedback_arm"] == arm
            assert rec["est_prompt_tokens"] <= 8192 - 1536
            user = rec["messages"][1]["content"]
            assert user.split("\n")[:3] == P.build_user_prompt(
                rec["vuln_id"], [] if rec["vuln_id"] == "V4" else ["CWE-79"],
                f"XSS in {rec['vuln_id']}.", []).split("\n")[:3]
        meta = res.meta_path.read_text(encoding="utf-8").splitlines()
        assert meta[0].split("\t") == list(R.ROUND_META_COLUMNS)
        assert len(meta) == 4
    typed = {r["vuln_id"]: r for r in results["typed"].records}
    untyped = {r["vuln_id"]: r for r in results["untyped"].records}
    assert typed["V2"]["prev_verdict_class"] == untyped["V2"]["prev_verdict_class"] == "apply_fail"
    assert "python.lang.eval" in typed["V4"]["messages"][1]["content"]
    assert "python.lang.eval" not in untyped["V4"]["messages"][1]["content"]
    assert F.UNTYPED_FEEDBACK in untyped["V3"]["messages"][1]["content"]


def test_build_round_deterministic(tmp_path):
    inputs, rep = make_env(tmp_path)
    a = R.build_round(arm="typed", t=2, reports={1: rep}, inputs=inputs, out_dir=tmp_path / "a", count=count)
    b = R.build_round(arm="typed", t=2, reports={1: rep}, inputs=inputs, out_dir=tmp_path / "b", count=count)
    assert a.prompts_path.read_bytes() == b.prompts_path.read_bytes()
    assert a.meta_path.read_bytes() == b.meta_path.read_bytes()


def test_build_diagnostics_per_class(tmp_path):
    inputs, rep = make_env(tmp_path)
    by = R.validate_round_rows(R.load_round_rows(rep), TUR1)
    prevs = R.load_prev_generations(inputs.db_path, by, ["V2", "V3", "V4"], TUR1)
    from aegis.generator import load_vuln_manifest_info
    srcs, tests = load_vuln_manifest_info("V2", inputs.manifest_path, inputs.src_root)
    kw = dict(sources=srcs, test_paths=tests, static_dir=inputs.static_dir)
    d2 = R.build_diagnostics("apply_fail", prevs["V2"], **kw)
    assert d2.patch_errors and d2.patch_diff is None and d2.targeted_paths == ("app/core.py",)
    d3 = R.build_diagnostics("import_error", prevs["V3"], **kw)
    assert d3.syntax_error and "app/core.py" in d3.syntax_error
    d4 = R.build_diagnostics("new_static_vulnerability", prevs["V4"], **kw)
    assert d4.static_findings == (F.StaticFinding("python.lang.eval", "app/core.py", 12),)
    with pytest.raises(PipelineError, match="statik kayıt yok"):
        R.build_diagnostics("new_static_vulnerability", prevs["V2"], **kw)
    with pytest.raises(PipelineError, match="patch_diff boş"):
        R.build_diagnostics("import_error", prevs["V2"], **kw)
    with pytest.raises(PipelineError, match="geri beslenemeyen"):
        R.build_diagnostics("durable_fix", prevs["V4"], **kw)


def test_build_round_empty_round_writes_skip_notice(tmp_path):
    cls = {v: "durable_fix" for v in VIDS}
    inputs, rep = make_env(tmp_path, cls)
    out = tmp_path / "out"
    res = R.build_round(arm="untyped", t=2, reports={1: rep}, inputs=inputs, out_dir=out, count=count)
    assert res.prompts_path is None and res.n_active == 0
    doc = json.loads(res.skipped_path.read_text(encoding="utf-8"))
    assert doc["status"] == "skipped_empty_round" and doc["n_prev"] == 4 and doc["n_active"] == 0
    assert not (out / R.prompts_filename("untyped", 2)).exists()


def test_build_round_stale_outputs_raise(tmp_path):
    inputs, rep = make_env(tmp_path)
    out = tmp_path / "out"
    (out).mkdir()
    (out / f"w9-k3-typed-t0-r2.{R.SKIPPED_FILE}").write_text("{}", encoding="utf-8")
    with pytest.raises(PipelineError, match="boş tur bildirimi"):
        R.build_round(arm="typed", t=2, reports={1: rep}, inputs=inputs, out_dir=out, count=count)
    inputs2, rep2 = make_env(tmp_path / "e2", {v: "durable_fix" for v in VIDS})
    (out / R.prompts_filename("untyped", 2)).write_text("", encoding="utf-8")
    with pytest.raises(PipelineError, match="eski istem"):
        R.build_round(arm="untyped", t=2, reports={1: rep2}, inputs=inputs2, out_dir=out, count=count)


def test_build_round_rejects_db_mismatch(tmp_path):
    inputs, rep = make_env(tmp_path)
    lines = rep.read_text(encoding="utf-8").splitlines()
    # V2 satırının gen_id'si başka deneyin kaydına çevrilir (gen_id 5 = other-exp).
    lines = [ln.replace("2\t" + TUR1 + "\tV2", "5\t" + TUR1 + "\tV2") for ln in lines]
    rep.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(PipelineError, match="uyuşmuyor"):
        R.build_round(arm="typed", t=2, reports={1: rep}, inputs=inputs, out_dir=tmp_path / "o", count=count)


def test_build_round_wrong_prev_experiment(tmp_path):
    inputs, rep = make_env(tmp_path)
    with pytest.raises(PipelineError, match="deney adı"):
        R.build_round(arm="typed", t=3, reports={1: rep, 2: rep}, inputs=inputs, out_dir=tmp_path / "o", count=count)


def test_build_round_over_budget_is_pipeline_error(tmp_path):
    inputs, rep = make_env(tmp_path)

    def huge(s: str) -> int:
        # Sabit bloklar sığar, kaynak parçaları hiçbir zaman sığmaz.
        return len(s.split()) + (10_000 if "--- FILE:" in s else 0)

    with pytest.raises(PipelineError, match="over_budget"):
        R.build_round(arm="untyped", t=2, reports={1: rep}, inputs=inputs, out_dir=tmp_path / "o", count=huge)


def test_build_round_block1_mismatch_raises(tmp_path):
    inputs, rep = make_env(tmp_path)
    (inputs.advisories_dir / "V2.json").write_text(json.dumps({"summary": "changed"}), encoding="utf-8")
    with pytest.raises(PipelineError, match="Blok 1"):
        R.build_round(arm="typed", t=2, reports={1: rep}, inputs=inputs, out_dir=tmp_path / "o", count=count)


def test_advisory_info_matches_tur1_builder(tmp_path):
    spec = importlib.util.spec_from_file_location("bep", ROOT / "scripts" / "build_evidence_prompts.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    adv = tmp_path / "adv"
    adv.mkdir()
    cases = {
        "A": {"summary": "  S  ", "database_specific": {"cwe_ids": ["CWE-2", "CWE-1", "CWE-2"]}},
        "B": {"summary": "", "details": "d " * 600},
        "C": {},
    }
    for k, v in cases.items():
        (adv / f"{k}.json").write_text(json.dumps(v), encoding="utf-8")
    for k in [*cases, "MISSING"]:
        assert R.advisory_info(adv, k) == mod.advisory_info(adv, k)[:2]


# ------------------------------------------------------------------ sızdırmazlık

LEAK_MODULES = [ROOT / "aegis" / "repair_loop.py", ROOT / "kaggle" / "generate_week9.py",
                ROOT / "scripts" / "run_repair_loop.py"]
FORBIDDEN_STRINGS = (
    "data/variants", "variants/", "payload_expr", "pv/", "oracle_kind", "pgs", "evaluations",
    "n_defended", "n_accepted", "eval.log", "run.log", "run_log_tail", "is_test=1",
)


@pytest.mark.parametrize("path", LEAK_MODULES, ids=lambda p: p.name)
def test_module_mentions_no_forbidden_source(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    strings = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    names = [n.id for n in ast.walk(tree) if isinstance(n, ast.Name)]
    names += [n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)]
    for s in FORBIDDEN_STRINGS:
        assert not any(s in x for x in strings), s
        assert s not in names, s


@pytest.mark.parametrize("path", LEAK_MODULES, ids=lambda p: p.name)
def test_module_imports_no_oracle(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
    assert not {m for m in imported if m.startswith(("aegis.variants", "aegis.oracle", "aegis.gate",
                                                     "aegis.accepted_set"))}


def test_repair_loop_sql_reads_only_generations():
    src = (ROOT / "aegis" / "repair_loop.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    sql = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)
           and ("SELECT" in n.value or "FROM" in n.value)]
    joined = " ".join(sql)
    assert "FROM generations" in joined
    assert "INSERT" not in src and "UPDATE " not in src and "DELETE" not in src


# ------------------------------------------------------------- CLI, dry-run, Kaggle


def _load_script():
    spec = importlib.util.spec_from_file_location("run_repair_loop", ROOT / "scripts" / "run_repair_loop.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_dry_run_deterministic_and_covers_empty_round():
    res = _load_script().run_dry_run()
    assert "w9-k3-untyped-t0-r3.skipped_empty_round.json" in res["files"]
    assert "w9-k3-typed-t0-r3.prompts.jsonl" in res["files"]
    assert res["skipped_rounds"] == {"typed": [], "untyped": [3]}
    assert res["final_durable_fix"] == {"typed": "3/5", "untyped": "3/5"}
    assert res["final_counts"]["typed"] == {"durable_fix": 3, "import_error": 1, "infra_or_timeout": 1}


def test_cli_parse_arm_paths_rejects():
    mod = _load_script()
    assert mod._parse_arm_paths(["typed=a", "untyped=b"]) == {"typed": Path("a"), "untyped": Path("b")}
    for bad in (["a.tsv"], ["other=a"], ["typed="], ["typed=a", "typed=b"]):
        with pytest.raises(PipelineError):
            mod._parse_arm_paths(bad)


def test_cli_trajectory_writes_files(tmp_path, capsys):
    mod = _load_script()
    r1 = tmp_path / "r1.tsv"
    tab, nl = chr(9), chr(10)
    lines = [tab.join(F.VERDICT_COLUMNS),
             tab.join(["1", TUR1, "V1", "1", "plausible", "clean", "durable_fix"]),
             tab.join(["2", TUR1, "V2", "1", "fail_exploit", "-", "apply_fail"])]
    r1.write_text(nl.join(lines) + nl, encoding="utf-8")
    # Tur 2 eksik ama aktif örnek var: hata kodu 1.
    assert mod.main(["trajectory", "--arm", "typed", "--round1", str(r1), "--out-dir", str(tmp_path)]) == 1
    r2 = tmp_path / "r2.tsv"
    exp2 = R.experiment_name("typed", 2)
    r2.write_text(nl.join([lines[0], tab.join(["3", exp2, "V2", "1", "plausible", "clean", "durable_fix"])])
                  + nl, encoding="utf-8")
    assert mod.main(["trajectory", "--arm", "typed", "--round1", str(r1), "--round2", str(r2),
                     "--out-dir", str(tmp_path)]) == 0
    assert (tmp_path / "trajectory_typed.tsv").exists() and (tmp_path / "trajectory_typed.json").exists()
    assert "final_durable_fix=2/2" in capsys.readouterr().out


KAGGLE = ROOT / "kaggle" / "generate_week9.py"


def _kaggle_assigns() -> dict[str, object]:
    tree = ast.parse(KAGGLE.read_text(encoding="utf-8"))
    out: dict[str, object] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            try:
                out[node.targets[0].id] = ast.literal_eval(node.value)
            except ValueError:
                pass
    return out


def test_kaggle_constants_match_contract():
    k = _kaggle_assigns()
    assert k["ARMS"] == R.ARMS
    assert (k["TEMPERATURE"], k["N_SAMPLES"], k["SEED"], k["TOP_P"]) == (R.TEMPERATURE, R.N_SAMPLES, R.SEED, 1.0)
    assert k["PROMPT_VERSION"] == F.FEEDBACK_VERSION
    assert k["MODEL_NAME"] == "Qwen/Qwen2.5-Coder-32B-Instruct-AWQ"
    assert k["MAX_MODEL_LEN"] == 8192 and k["EXPECTED_VLLM"] == "0.34.0"


def test_kaggle_experiment_name_and_fields_match_round_records(tmp_path):
    tree = ast.parse(KAGGLE.read_text(encoding="utf-8"))
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "experiment_name")
    ns: dict[str, object] = {}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), "k", "exec"), ns)
    for arm in R.ARMS:
        for t in R.REPAIR_ROUNDS:
            assert ns["experiment_name"](arm, t) == R.experiment_name(arm, t)
    inputs, rep = make_env(tmp_path)
    res = R.build_round(arm="typed", t=2, reports={1: rep}, inputs=inputs, out_dir=tmp_path / "o", count=count)
    fields = set(_kaggle_assigns()["RECORD_FIELDS"]) | {"vuln_id", "prompt_version", "context_strategy",
                                                        "context", "max_new_tokens", "messages", "n", "seed",
                                                        "temperature"}
    for rec in res.records:
        assert fields <= set(rec), fields - set(rec)


# ------------------------------------------------- denetim sonrası (İş 3) testleri


@pytest.mark.parametrize("gid", ["0", "-3", "1.5", " 2", "2 ", "٣", ""])
def test_validate_round_rows_rejects_bad_gen_id(gid):
    with pytest.raises(PipelineError, match="gen_id"):
        R.validate_round_rows([{**row("V1", "apply_fail"), "gen_id": gid}], TUR1)


def test_validate_round_rows_rejects_negative_control_class():
    with pytest.raises(PipelineError, match="bilinmeyen"):
        R.validate_round_rows([row("V1", "negative_control")], TUR1)


def _r2_report(path: Path, arm: str, rows: list[tuple[int, str, str]]) -> Path:
    exp = R.experiment_name(arm, 2)
    tab, nl = chr(9), chr(10)
    lines = [tab.join(F.VERDICT_COLUMNS)]
    for gid, vid, vc in rows:
        orig = "plausible" if vc in ("durable_fix", "plausible_unmeasured") else "fail_exploit"
        static = "clean" if orig == "plausible" else "-"
        lines.append(tab.join([str(gid), exp, vid, "1", orig, static, vc]))
    path.write_text(nl.join(lines) + nl, encoding="utf-8")
    return path


def test_build_round_chain_membership_and_keys(tmp_path):
    inputs, rep = make_env(tmp_path)  # active(r1) = V2, V3, V4
    out = tmp_path / "o"
    r2_bad = _r2_report(tmp_path / "r2_bad.tsv", "typed", [(10, "V2", "durable_fix")])
    with pytest.raises(PipelineError, match="üyelik"):
        R.build_round(arm="typed", t=3, reports={1: rep, 2: r2_bad}, inputs=inputs, out_dir=out, count=count)
    with pytest.raises(PipelineError, match="rapor eksik"):
        R.build_round(arm="typed", t=3, reports={1: rep, 2: None}, inputs=inputs, out_dir=out, count=count)
    with pytest.raises(PipelineError, match="raporları gerekli"):
        R.build_round(arm="typed", t=3, reports={1: rep}, inputs=inputs, out_dir=out, count=count)
    with pytest.raises(PipelineError, match="raporları gerekli"):
        R.build_round(arm="typed", t=2, reports={1: rep, 2: rep}, inputs=inputs, out_dir=out, count=count)
    assert not out.exists() or not any(out.iterdir())


def test_build_round_r3_skip_after_terminal_r2(tmp_path):
    inputs, rep = make_env(tmp_path)
    r2 = _r2_report(tmp_path / "r2.tsv", "typed",
                    [(10, "V2", "durable_fix"), (11, "V3", "plausible_unmeasured"), (12, "V4", "durable_fix")])
    res = R.build_round(arm="typed", t=3, reports={1: rep, 2: r2}, inputs=inputs, out_dir=tmp_path / "o",
                        count=count)
    doc = json.loads(res.skipped_path.read_text(encoding="utf-8"))
    assert doc == {
        "status": "skipped_empty_round", "experiment": "w9-k3-typed-t0-r3", "arm": "typed", "round": 3,
        "prev_experiment": "w9-k3-typed-t0-r2", "prev_report_sha256": hashlib.sha256(r2.read_bytes()).hexdigest(),
        "n_prev": 3, "n_active": 0,
    }


def test_build_round_r3_skip_when_r1_has_no_active(tmp_path):
    inputs, rep = make_env(tmp_path, {v: "durable_fix" for v in VIDS})
    res = R.build_round(arm="untyped", t=3, reports={1: rep, 2: None}, inputs=inputs, out_dir=tmp_path / "o",
                        count=count)
    doc = json.loads(res.skipped_path.read_text(encoding="utf-8"))
    assert doc["prev_report_sha256"] is None and doc["n_prev"] == 0 and doc["round"] == 3


def test_build_round_stale_meta_only_raises(tmp_path):
    inputs, rep = make_env(tmp_path, {v: "durable_fix" for v in VIDS})
    out = tmp_path / "o"
    out.mkdir()
    (out / f"w9-k3-typed-t0-r2.{R.ROUND_META_FILE}").write_text("", encoding="utf-8")
    with pytest.raises(PipelineError, match="eski istem"):
        R.build_round(arm="typed", t=2, reports={1: rep}, inputs=inputs, out_dir=out, count=count)


def test_build_diagnostics_apply_fail_requires_errors():
    sources = {rel: _text(lines) for rel, lines in SRC.items() if not rel.startswith("tests/")}
    kw = dict(sources=sources, test_paths=frozenset({"tests/test_core.py"}), static_dir=None)
    with pytest.raises(PipelineError, match="raw_response boş"):
        R.build_diagnostics("apply_fail", R.PrevGeneration(7, None, None), **kw)
    with pytest.raises(PipelineError, match="hata vermiyor"):
        R.build_diagnostics("apply_fail", R.PrevGeneration(7, GOOD_RESP, None), **kw)
    # import_error + temiz derleme: genel uyarı yolu (CRITERIA 5.2), hata değil.
    diff = response_to_patch(GOOD_RESP, sources).diff
    d = R.build_diagnostics("import_error", R.PrevGeneration(7, GOOD_RESP, diff), **kw)
    assert d.syntax_error is None


def test_build_round_ignores_forbidden_report_columns(tmp_path):
    inputs, rep = make_env(tmp_path)
    sentinel = "SENTINEL_LEAK_7d41"
    lines = rep.read_text(encoding="utf-8").splitlines()
    tab = chr(9)
    lines[0] = lines[0] + tab + "variant_pass_rate" + tab + "pgs_detail"
    lines[1:] = [ln + tab + sentinel + tab + sentinel for ln in lines[1:]]
    rep.write_text(chr(10).join(lines) + chr(10), encoding="utf-8")
    out = tmp_path / "o"
    for arm in R.ARMS:
        res = R.build_round(arm=arm, t=2, reports={1: rep}, inputs=inputs, out_dir=out, count=count)
        for p in (res.prompts_path, res.meta_path):
            assert sentinel not in p.read_text(encoding="utf-8")


@pytest.mark.parametrize("content, msg", [
    ('{"context_strategy": "s", "selected_nodes": ["a"], "messages": []}', "vuln_id"),
    ('{"vuln_id": "V1", "context_strategy": "s", "selected_nodes": [], "messages": []}', "selected_nodes"),
    ('{"vuln_id": "V1", "selected_nodes": ["a"], "messages": []}', "context_strategy"),
    ('{"vuln_id": "V1", "context_strategy": "s", "selected_nodes": ["a"], "messages": '
     '[{"role": "user", "content": "a"}, {"role": "user", "content": "b"}]}', "kullanıcı"),
])
def test_load_tur1_records_rejects(tmp_path, content, msg):
    p = tmp_path / "t.jsonl"
    p.write_text(content + chr(10), encoding="utf-8")
    with pytest.raises(PipelineError, match=msg):
        R.load_tur1_records(p)


def test_load_tur1_records_duplicate(tmp_path):
    rec = json.dumps({"vuln_id": "V1", "context_strategy": "s", "selected_nodes": ["a"],
                      "messages": [{"role": "user", "content": "x"}]})
    p = tmp_path / "t.jsonl"
    p.write_text(rec + chr(10) + rec + chr(10), encoding="utf-8")
    with pytest.raises(PipelineError, match="yinelenen"):
        R.load_tur1_records(p)


def _kaggle_ns(**overrides) -> dict[str, object]:
    """Kaggle hücresinin saf yardımcılarını (llm/vllm olmadan) AST'den çalıştırır."""
    import math
    import os
    tree = ast.parse(KAGGLE.read_text(encoding="utf-8"))
    names = {"experiment_name", "_num", "prompt_sha256", "validate_prompt_row", "load_done"}
    fns = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in names]
    assert {f.name for f in fns} == names
    ns: dict[str, object] = {"math": math, "os": os, "json": json, "hashlib": hashlib}
    ns.update(_kaggle_assigns())
    ns.update({"ROUND": 2, "MODEL_REVISION": "rev", "VLLM_VERSION": "0.34.0", "TORCH_VERSION": "2.x"})
    ns.update(overrides)
    exec(compile(ast.Module(body=fns, type_ignores=[]), str(KAGGLE), "exec"), ns)
    return ns


def test_kaggle_validate_and_resume_on_round_output(tmp_path):
    inputs, rep = make_env(tmp_path)
    res = R.build_round(arm="typed", t=2, reports={1: rep}, inputs=inputs, out_dir=tmp_path / "o", count=count)
    recs = [json.loads(ln) for ln in res.prompts_path.read_text(encoding="utf-8").splitlines()]
    ns = _kaggle_ns()
    for i, r in enumerate(recs, start=1):
        ns["validate_prompt_row"](r, "typed", i)
    with pytest.raises(ValueError, match="feedback_arm"):
        ns["validate_prompt_row"](recs[0], "untyped", 1)
    for key in ("context", "prev_report_sha256"):
        bad = {k: v for k, v in recs[0].items() if k != key}
        with pytest.raises(ValueError):
            ns["validate_prompt_row"](bad, "typed", 1)

    by_vid = {r["vuln_id"]: r for r in recs}
    r0 = recs[0]
    good = {"vuln_id": r0["vuln_id"], "sample_idx": 0, "model": ns["MODEL_NAME"], "model_revision": "rev",
            "seed": 0, "max_tokens": r0["max_new_tokens"], "temperature": 0.0, "top_p": 1.0,
            "vllm_version": "0.34.0", "torch_version": "2.x", "prompt_sha256": ns["prompt_sha256"](r0),
            **{k: r0[k] for k in ns["RESUME_PROMPT_FIELDS"]}}
    out = tmp_path / "out.jsonl"
    out.write_text(json.dumps(good) + chr(10), encoding="utf-8")
    done, needs_nl = ns["load_done"](str(out), by_vid)
    assert done == {(r0["vuln_id"], 0)} and needs_nl is False
    for change in ({"prompt_sha256": "0" * 64}, {"temperature": None}, {"context_strategy": "x"},
                   {"model_revision": "other"}):
        out.write_text(json.dumps({**good, **change}) + chr(10), encoding="utf-8")
        with pytest.raises(ValueError, match="devam uyumsuzlugu"):
            ns["load_done"](str(out), by_vid)


def test_cli_build_round_real_tokenizer(tmp_path, capsys):
    mod = _load_script()
    tok = mod.DEFAULTS["tokenizer"]
    if not tok.is_file():
        pytest.skip("tokenizer.json yok")
    inputs, rep = make_env(tmp_path)
    out = tmp_path / "o"
    common = ["--report1", str(rep), "--out-dir", str(out), "--db", str(inputs.db_path),
              "--tur1-prompts", str(inputs.tur1_prompts), "--advisories", str(inputs.advisories_dir),
              "--manifest", str(inputs.manifest_path), "--src", str(inputs.src_root),
              "--graphs", str(inputs.graphs_dir), "--paths-tsv", str(inputs.paths_tsv),
              "--candidates-tsv", str(inputs.candidates_tsv)]
    # Statik dizin verilmezse new_static örneği (V4) hata verir ve hiçbir kol yazılmaz.
    assert mod.main(["build-round", "--round", "2", *common]) == 1
    assert not out.exists() or not any(out.iterdir())
    assert mod.main(["build-round", "--round", "2", "--report2", f"typed={rep}", *common]) == 1
    assert mod.main(["build-round", "--round", "2", "--static-dir", str(inputs.static_dir), *common]) == 0
    for arm in R.ARMS:
        reqs = load_prompt_jsonl(out / R.prompts_filename(arm, 2))
        assert [q.vuln_id for q in reqs] == ["V2", "V3", "V4"]
    assert "aktif 3/4" in capsys.readouterr().out


# ------------------------------------------------- Tur 2 cikti <-> DB bagi (G4)


def _make_r2_env(
    tmp_path: Path,
    *,
    r2_classes_by_arm: dict[str, dict[str, str]] | None = None,
    r2_responses_by_arm: dict[str, dict[str, str]] | None = None,
):
    """Tur 1 -> Tur 2 DB kayitlari, Tur 2 patches.tsv ve Tur 2 cikti JSONL'leri kurar."""
    inputs, rep1 = make_env(tmp_path)
    r2_classes_by_arm = r2_classes_by_arm or {
        "typed": {"V2": "durable_fix", "V3": "import_error", "V4": "apply_fail"},
        "untyped": {"V2": "durable_fix", "V3": "apply_fail", "V4": "import_error"},
    }
    default_resp_for_vc = {
        "durable_fix": GOOD_RESP,
        "plausible_unmeasured": GOOD_RESP,
        "official_exploit_failed": GOOD_RESP,
        "apply_fail": APPLY_FAIL_RESP,
        "import_error": IMPORT_ERR_RESP,
        "new_static_vulnerability": GOOD_RESP,
        "infra_or_timeout": GOOD_RESP,
    }
    files = {rel: _text(lines) for rel, lines in SRC.items() if not rel.startswith("tests/")}
    conn = DB.connect(inputs.db_path)
    r2_reports: dict[str, Path] = {}
    r2_outputs: dict[str, Path] = {}
    r2_gen_ids: dict[str, dict[str, int]] = {}
    try:
        for arm in R.ARMS:
            exp2 = R.experiment_name(arm, 2)
            exp_id = DB.get_or_create_experiment(conn, exp2)
            cls_map = r2_classes_by_arm[arm]
            resp_map = (r2_responses_by_arm or {}).get(arm, {})
            report_lines = ["\t".join(F.VERDICT_COLUMNS)]
            out_lines = []
            gids: dict[str, int] = {}
            for vid in sorted(cls_map):
                vc = cls_map[vid]
                resp = resp_map.get(vid, default_resp_for_vc[vc])
                patch_res = response_to_patch(resp, files)
                gid = DB.log_generation(
                    conn, experiment_id=exp_id, vuln_id=vid, model="m", provider="p",
                    prompt_version="v", raw_response=resp, patch_diff=patch_res.diff,
                )
                gids[vid] = gid
                orig = (
                    "plausible"
                    if vc in ("durable_fix", "new_static_vulnerability", "plausible_unmeasured")
                    else ("infra_error" if vc == "infra_or_timeout" else "fail_exploit")
                )
                static = {
                    "durable_fix": "clean",
                    "new_static_vulnerability": "new_critical",
                    "plausible_unmeasured": "clean",
                }.get(vc, "-")
                report_lines.append("\t".join([str(gid), exp2, vid, "1", orig, static, vc]))
                if vc == "new_static_vulnerability":
                    (inputs.static_dir / f"{gid}.json").write_text(
                        json.dumps({"decision": "new_critical", "new_findings": [
                            {"check_id": "python.lang.eval", "path": "app/core.py", "start_line": 12}
                        ]}),
                        encoding="utf-8",
                    )
                out_lines.append(json.dumps({
                    "vuln_id": vid, "sample_idx": 0, "experiment": exp2, "round": 2, "response": resp,
                }, ensure_ascii=False))
            rep2 = tmp_path / f"r2_{arm}.tsv"
            rep2.write_text("\n".join(report_lines) + "\n", encoding="utf-8")
            out2 = tmp_path / f"outputs_{exp2}.jsonl"
            out2.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
            r2_reports[arm] = rep2
            r2_outputs[arm] = out2
            r2_gen_ids[arm] = gids
        conn.commit()
    finally:
        conn.close()
    return inputs, rep1, r2_reports, r2_outputs, r2_gen_ids


def _make_r2_summary(
    path: Path,
    r2_outputs: dict[str, Path],
    *,
    round_num: object = 2,
    status_by_arm: dict[str, object] | None = None,
    exp_by_arm: dict[str, object] | None = None,
    sha_by_arm: dict[str, object] | None = None,
) -> Path:
    arms: dict[str, dict[str, object]] = {}
    for arm in R.ARMS:
        st = (status_by_arm or {}).get(arm, "ok")
        exp = (exp_by_arm or {}).get(arm, R.experiment_name(arm, 2))
        info: dict[str, object] = {"status": st, "experiment": exp}
        if st == "ok":
            sha = (sha_by_arm or {}).get(arm)
            if sha is None:
                sha = hashlib.sha256(r2_outputs[arm].read_bytes()).hexdigest()
            info["outputs_sha256"] = sha
        arms[arm] = info
    path.write_text(json.dumps({"round": round_num, "arms": arms}, indent=2), encoding="utf-8")
    return path


def test_build_round_prev_outputs_happy_path_byte_identical_and_extra_terminal_vid(tmp_path):
    inputs, rep1, r2_reports, r2_outputs, _ = _make_r2_env(tmp_path)
    # V2 Tur 2'de terminal (durable_fix) oldugu icin Tur 3 aktif kumesinde yok; dosyada bulunmasi serbest.
    # Ayrica aktif kumede olmayan baska bir fazladan vid (V99) de gecerli satirla kabul edilir.
    extra_line = json.dumps({
        "vuln_id": "V99", "sample_idx": 0, "experiment": R.experiment_name("typed", 2),
        "round": 2, "response": GOOD_RESP,
    })
    r2_outputs["typed"].write_text(
        r2_outputs["typed"].read_text(encoding="utf-8") + extra_line + "\n",
        encoding="utf-8",
    )
    want_sha = hashlib.sha256(r2_outputs["typed"].read_bytes()).hexdigest()
    r2_summary = _make_r2_summary(tmp_path / "check_r2.json", r2_outputs)
    want_sum_sha = hashlib.sha256(r2_summary.read_bytes()).hexdigest()

    res_a = R.build_round(
        arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
        inputs=inputs, out_dir=tmp_path / "a", count=count,
        prev_outputs={"typed": r2_outputs["typed"]},
        prev_summary=r2_summary,
    )
    res_b = R.build_round(
        arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
        inputs=inputs, out_dir=tmp_path / "b", count=count,
        prev_outputs={"typed": r2_outputs["typed"]},
        prev_summary=r2_summary,
    )
    assert res_a.prev_outputs_sha256 == want_sha
    assert res_a.prev_summary_sha256 == want_sum_sha
    assert [r["vuln_id"] for r in res_a.records] == ["V3", "V4"]
    assert res_a.prompts_path.read_bytes() == res_b.prompts_path.read_bytes()
    assert res_a.meta_path.read_bytes() == res_b.meta_path.read_bytes()
    meta_header = res_a.meta_path.read_text(encoding="utf-8").splitlines()[0].split("\t")
    assert meta_header == list(R.ROUND_META_COLUMNS)


def test_build_round_prev_outputs_unicode_crlf_trailing_ws_exact_match(tmp_path):
    unicode_crlf_fail = (
        "Açıklama: ğüşıöçİ 🔒\r\n"
        "### FILE: app/core.py\r\n"
        "<<<<<<< SEARCH\r\n"
        "not_in_file = 1\r\n"
        "=======\r\n"
        "x = 2\r\n"
        ">>>>>>> REPLACE\r\n"
        "\t  \r\n\n"
    )
    unicode_crlf_ok = (
        "Açıklama: ğüşıöçÜ 🧪\r\n"
        "### FILE: app/core.py\r\n"
        "<<<<<<< SEARCH\r\n"
        "line_12 = 12\r\n"
        "=======\r\n"
        "line_12 = 120\r\n"
        ">>>>>>> REPLACE\r\n"
        "   \r\n\n  "
    )
    inputs, rep1, r2_reports, r2_outputs, r2_gids = _make_r2_env(
        tmp_path,
        r2_classes_by_arm={
            "typed": {"V2": "durable_fix", "V3": "apply_fail", "V4": "official_exploit_failed"},
            "untyped": {"V2": "durable_fix", "V3": "durable_fix", "V4": "durable_fix"},
        },
        r2_responses_by_arm={"typed": {"V3": unicode_crlf_fail, "V4": unicode_crlf_ok}},
    )
    r2_summary = _make_r2_summary(tmp_path / "check_r2.json", r2_outputs)
    res = R.build_round(
        arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
        inputs=inputs, out_dir=tmp_path / "ok", count=count,
        prev_outputs={"typed": r2_outputs["typed"]},
        prev_summary=r2_summary,
    )
    assert [r["vuln_id"] for r in res.records] == ["V3", "V4"]

    orig_lines = [json.loads(ln) for ln in r2_outputs["typed"].read_text(encoding="utf-8").splitlines()]
    variants = [
        ("V4", unicode_crlf_ok.replace("\r\n", "\n")),
        ("V4", unicode_crlf_ok.rstrip()),
        ("V3", unicode_crlf_fail.replace("İ", "I")),
    ]
    for i, (target_vid, bad_resp) in enumerate(variants):
        mutated = tmp_path / f"mut_{i}.jsonl"
        mut_lines = [
            json.dumps({**rec, "response": bad_resp} if rec["vuln_id"] == target_vid else rec, ensure_ascii=False)
            for rec in orig_lines
        ]
        mutated.write_text("\n".join(mut_lines) + "\n", encoding="utf-8")
        out_bad = tmp_path / f"bad_{i}"
        with pytest.raises(PipelineError) as exc_info:
            R.build_round(
                arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
                inputs=inputs, out_dir=out_bad, count=count,
                prev_outputs={"typed": mutated},
                prev_summary=r2_summary,
            )
        msg = str(exc_info.value)
        assert "typed" in msg and target_vid in msg and f"gen_id={r2_gids['typed'][target_vid]}" in msg
        assert not out_bad.exists()


def test_build_round_prev_outputs_response_mismatch_raises_with_arm_vid_gen_id(tmp_path):
    inputs, rep1, r2_reports, r2_outputs, r2_gids = _make_r2_env(tmp_path)
    r2_summary = _make_r2_summary(tmp_path / "check_r2.json", r2_outputs)
    recs = [json.loads(ln) for ln in r2_outputs["typed"].read_text(encoding="utf-8").splitlines()]
    for rec in recs:
        if rec["vuln_id"] == "V3":
            rec["response"] = rec["response"] + "\n# extra"
    bad_out = tmp_path / "bad_resp.jsonl"
    bad_out.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    with pytest.raises(PipelineError) as exc_info:
        R.build_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=out_dir, count=count,
            prev_outputs={"typed": bad_out},
            prev_summary=r2_summary,
        )
    msg = str(exc_info.value)
    assert f"typed V3: DB raw_response Tur 2 cikti dosyasindaki response ile ayni degil (gen_id={r2_gids['typed']['V3']})" == msg
    assert not out_dir.exists()


def test_build_round_prev_outputs_missing_active_vid_raises(tmp_path):
    inputs, rep1, r2_reports, r2_outputs, _ = _make_r2_env(tmp_path)
    r2_summary = _make_r2_summary(tmp_path / "check_r2.json", r2_outputs)
    recs = [json.loads(ln) for ln in r2_outputs["typed"].read_text(encoding="utf-8").splitlines()
            if json.loads(ln)["vuln_id"] != "V4"]
    bad_out = tmp_path / "missing_v4.jsonl"
    bad_out.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    with pytest.raises(PipelineError, match="V4"):
        R.build_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=out_dir, count=count,
            prev_outputs={"typed": bad_out},
            prev_summary=r2_summary,
        )
    assert not out_dir.exists()


def test_build_round_prev_outputs_duplicate_vid_raises(tmp_path):
    inputs, rep1, r2_reports, r2_outputs, _ = _make_r2_env(tmp_path)
    r2_summary = _make_r2_summary(tmp_path / "check_r2.json", r2_outputs)
    lines = r2_outputs["typed"].read_text(encoding="utf-8").splitlines()
    bad_out = tmp_path / "dup.jsonl"
    bad_out.write_text("\n".join([*lines, lines[-1]]) + "\n", encoding="utf-8")
    with pytest.raises(PipelineError, match="yinelenen"):
        R.build_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=tmp_path / "out", count=count,
            prev_outputs={"typed": bad_out},
            prev_summary=r2_summary,
        )


def test_build_round_prev_outputs_wrong_experiment_raises(tmp_path):
    inputs, rep1, r2_reports, r2_outputs, _ = _make_r2_env(tmp_path)
    r2_summary = _make_r2_summary(tmp_path / "check_r2.json", r2_outputs)
    recs = [json.loads(ln) for ln in r2_outputs["typed"].read_text(encoding="utf-8").splitlines()]
    recs[-1]["experiment"] = R.experiment_name("untyped", 2)
    bad_out = tmp_path / "wrong_exp.jsonl"
    bad_out.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    with pytest.raises(PipelineError, match="experiment"):
        R.build_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=tmp_path / "out", count=count,
            prev_outputs={"typed": bad_out},
            prev_summary=r2_summary,
        )


@pytest.mark.parametrize("bad_round", [1, 3, True, False, "2", None])
def test_build_round_prev_outputs_wrong_round_or_bool_raises(tmp_path, bad_round):
    inputs, rep1, r2_reports, r2_outputs, _ = _make_r2_env(tmp_path)
    r2_summary = _make_r2_summary(tmp_path / "check_r2.json", r2_outputs)
    recs = [json.loads(ln) for ln in r2_outputs["typed"].read_text(encoding="utf-8").splitlines()]
    recs[-1]["round"] = bad_round
    bad_out = tmp_path / "wrong_round.jsonl"
    bad_out.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")
    with pytest.raises(PipelineError, match="round"):
        R.build_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=tmp_path / "out", count=count,
            prev_outputs={"typed": bad_out},
            prev_summary=r2_summary,
        )


def test_build_round_prev_outputs_wrong_feedback_arm_raises(tmp_path):
    inputs, rep1, r2_reports, r2_outputs, _ = _make_r2_env(tmp_path)
    r2_summary = _make_r2_summary(tmp_path / "check_r2.json", r2_outputs)
    recs = [json.loads(ln) for ln in r2_outputs["typed"].read_text(encoding="utf-8").splitlines()]
    for bad_arm in ("untyped", None):
        bad_recs = [dict(r) for r in recs]
        bad_recs[-1]["feedback_arm"] = bad_arm
        bad_out = tmp_path / f"wrong_arm_{bad_arm}.jsonl"
        bad_out.write_text("\n".join(json.dumps(r) for r in bad_recs) + "\n", encoding="utf-8")
        with pytest.raises(PipelineError, match="feedback_arm"):
            R.build_round(
                arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
                inputs=inputs, out_dir=tmp_path / f"out_{bad_arm}", count=count,
                prev_outputs={"typed": bad_out},
                prev_summary=r2_summary,
            )


def test_build_round_prev_outputs_malformed_json_non_dict_and_bad_utf8_raises(tmp_path):
    inputs, rep1, r2_reports, r2_outputs, _ = _make_r2_env(tmp_path)
    r2_summary = _make_r2_summary(tmp_path / "check_r2.json", r2_outputs)
    first_line = r2_outputs["typed"].read_text(encoding="utf-8").splitlines()[0]

    broken = tmp_path / "broken.jsonl"
    broken.write_text(first_line + "\n{broken\n", encoding="utf-8")
    with pytest.raises(PipelineError, match=":2:"):
        R.build_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=tmp_path / "o1", count=count,
            prev_outputs={"typed": broken},
            prev_summary=r2_summary,
        )

    non_dict = tmp_path / "non_dict.jsonl"
    non_dict.write_text(first_line + "\n[1, 2]\n", encoding="utf-8")
    with pytest.raises(PipelineError, match=":2:"):
        R.build_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=tmp_path / "o2", count=count,
            prev_outputs={"typed": non_dict},
            prev_summary=r2_summary,
        )

    bad_utf8 = tmp_path / "bad_utf8.jsonl"
    bad_utf8.write_bytes((first_line + "\n").encode("utf-8") + b"\xff\xfe\n")
    with pytest.raises(PipelineError, match=":2:"):
        R.build_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=tmp_path / "o3", count=count,
            prev_outputs={"typed": bad_utf8},
            prev_summary=r2_summary,
        )

    nan_json = tmp_path / "nan.jsonl"
    nan_json.write_text(
        json.dumps({"vuln_id": "V3", "experiment": R.experiment_name("typed", 2), "round": 2})[:-1]
        + ', "response": NaN}\n',
        encoding="utf-8",
    )
    with pytest.raises(PipelineError, match=":1:"):
        R.build_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=tmp_path / "o4", count=count,
            prev_outputs={"typed": nan_json},
            prev_summary=r2_summary,
        )

    with pytest.raises(PipelineError, match="bulunamadı"):
        R.build_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=tmp_path / "o5", count=count,
            prev_outputs={"typed": tmp_path / "missing.jsonl"},
            prev_summary=r2_summary,
        )

    with pytest.raises(PipelineError, match="bilinmeyen"):
        R.build_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=tmp_path / "o6", count=count,
            prev_outputs={"other": r2_outputs["typed"]},
            prev_summary=r2_summary,
        )

    # Karisik tipli bilinmeyen anahtarlar TypeError yerine PipelineError vermeli.
    with pytest.raises(PipelineError, match="bilinmeyen"):
        R.plan_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=tmp_path / "o7", count=count,
            prev_outputs={1: r2_outputs["typed"], "other": r2_outputs["typed"]},  # type: ignore[dict-item]
            prev_summary=r2_summary,
        )


def test_plan_and_build_round_api_enforces_prev_outputs_and_empty_round_and_t2(tmp_path):
    inputs, rep1, r2_reports, r2_outputs, _ = _make_r2_env(
        tmp_path,
        r2_classes_by_arm={
            "typed": {"V2": "durable_fix", "V3": "import_error", "V4": "apply_fail"},
            "untyped": {"V2": "durable_fix", "V3": "plausible_unmeasured", "V4": "durable_fix"},
        },
    )
    r2_summary = _make_r2_summary(tmp_path / "check_r2.json", r2_outputs)

    # 1) API'de t=3 aktif kol + prev_outputs yok / None / {} / {kol: None} -> PipelineError
    for missing_po in (None, {}, {"typed": None}):
        out_missing = tmp_path / "out_missing"
        with pytest.raises(PipelineError, match=r"Tur 3 icin prev_outputs\[typed\] zorunlu"):
            R.plan_round(
                arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
                inputs=inputs, out_dir=out_missing, count=count,
                prev_outputs=missing_po, prev_summary=r2_summary,
            )
        with pytest.raises(PipelineError, match=r"Tur 3 icin prev_outputs\[typed\] zorunlu"):
            R.build_round(
                arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
                inputs=inputs, out_dir=out_missing, count=count,
                prev_outputs=missing_po, prev_summary=r2_summary,
            )
        assert not out_missing.exists()

    # 2) Bos tur kola yol verilirse sessizce yok saymak yerine PipelineError
    out_empty_bad = tmp_path / "out_empty_bad"
    with pytest.raises(PipelineError, match="untyped Tur 3 bos tur: prev_outputs verilmemeli"):
        R.build_round(
            arm="untyped", t=3, reports={1: rep1, 2: r2_reports["untyped"]},
            inputs=inputs, out_dir=out_empty_bad, count=count,
            prev_outputs={"untyped": r2_outputs["untyped"]},
            prev_summary=r2_summary,
        )
    assert not out_empty_bad.exists()

    # Bos tur kola prev_outputs verilmezse (veya None) basariyla skipped_empty_round yazar.
    res_empty = R.build_round(
        arm="untyped", t=3, reports={1: rep1, 2: r2_reports["untyped"]},
        inputs=inputs, out_dir=tmp_path / "out_empty_ok", count=count,
        prev_outputs={"untyped": None},
        prev_summary=r2_summary,
    )
    assert res_empty.prompts_path is None and res_empty.n_active == 0
    assert res_empty.prev_outputs_sha256 is None
    assert res_empty.skipped_path is not None and res_empty.skipped_path.is_file()

    # 3) t=2'de prev_outputs veya prev_summary verilirse hata
    with pytest.raises(PipelineError, match="Tur 2 için prev_outputs verilmemeli"):
        R.plan_round(
            arm="typed", t=2, reports={1: rep1}, inputs=inputs,
            out_dir=tmp_path / "o_t2_a", count=count,
            prev_outputs={"typed": r2_outputs["typed"]},
        )
    with pytest.raises(PipelineError, match="Tur 2 için prev_summary verilmemeli"):
        R.build_round(
            arm="typed", t=2, reports={1: rep1}, inputs=inputs,
            out_dir=tmp_path / "o_t2_b", count=count,
            prev_summary=r2_summary,
        )


def test_plan_and_build_round_prev_summary_validation_errors(tmp_path):
    inputs, rep1, r2_reports, r2_outputs, _ = _make_r2_env(tmp_path)

    # 1) t=3 aktif kolda prev_summary=None -> hata
    with pytest.raises(PipelineError, match="Tur 3 icin prev_summary zorunlu"):
        R.plan_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=tmp_path / "o_none", count=count,
            prev_outputs={"typed": r2_outputs["typed"]}, prev_summary=None,
        )

    # 2) Ozet SHA farkli -> hata
    bad_sha_sum = _make_r2_summary(tmp_path / "bad_sha.json", r2_outputs, sha_by_arm={"typed": "0" * 64})
    with pytest.raises(PipelineError, match="SHA-256"):
        R.build_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=tmp_path / "o_sha", count=count,
            prev_outputs={"typed": r2_outputs["typed"]}, prev_summary=bad_sha_sum,
        )

    # 3) status skipped -> hata
    bad_status_sum = _make_r2_summary(
        tmp_path / "bad_status.json", r2_outputs, status_by_arm={"typed": "skipped_empty_round"}
    )
    with pytest.raises(PipelineError, match="status"):
        R.build_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=tmp_path / "o_st", count=count,
            prev_outputs={"typed": r2_outputs["typed"]}, prev_summary=bad_status_sum,
        )

    # 4) experiment yanlis -> hata
    bad_exp_sum = _make_r2_summary(
        tmp_path / "bad_exp.json", r2_outputs, exp_by_arm={"typed": R.experiment_name("untyped", 2)}
    )
    with pytest.raises(PipelineError, match="experiment"):
        R.build_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=tmp_path / "o_exp", count=count,
            prev_outputs={"typed": r2_outputs["typed"]}, prev_summary=bad_exp_sum,
        )

    # 5) round yanlis (1, 3, True) -> hata
    for bad_r in (1, 3, True):
        bad_r_sum = _make_r2_summary(tmp_path / f"bad_r_{bad_r}.json", r2_outputs, round_num=bad_r)
        with pytest.raises(PipelineError, match="round="):
            R.build_round(
                arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
                inputs=inputs, out_dir=tmp_path / f"o_r_{bad_r}", count=count,
                prev_outputs={"typed": r2_outputs["typed"]}, prev_summary=bad_r_sum,
            )

    # 6) NaN / Infinity JSON sabiti -> PipelineError
    nan_sum = tmp_path / "nan_sum.json"
    nan_sum.write_text('{"round": 2, "extra": NaN, "arms": {}}\n', encoding="utf-8")
    with pytest.raises(PipelineError, match="bozuk özet JSON"):
        R.build_round(
            arm="typed", t=3, reports={1: rep1, 2: r2_reports["typed"]},
            inputs=inputs, out_dir=tmp_path / "o_nan", count=count,
            prev_outputs={"typed": r2_outputs["typed"]}, prev_summary=nan_sum,
        )


def test_cli_build_round_r3_prev_outputs_and_errors(tmp_path, monkeypatch, capsys):
    mod = _load_script()
    monkeypatch.setattr(mod, "tokenizer_count", lambda _p: count)

    inputs, rep1, r2_reports, r2_outputs, _ = _make_r2_env(tmp_path)
    r2_summary = _make_r2_summary(tmp_path / "check_r2.json", r2_outputs)
    out = tmp_path / "cli_out"
    common = [
        "--report1", str(rep1), "--out-dir", str(out), "--db", str(inputs.db_path),
        "--tur1-prompts", str(inputs.tur1_prompts), "--advisories", str(inputs.advisories_dir),
        "--manifest", str(inputs.manifest_path), "--src", str(inputs.src_root),
        "--graphs", str(inputs.graphs_dir), "--paths-tsv", str(inputs.paths_tsv),
        "--candidates-tsv", str(inputs.candidates_tsv),
        "--static-dir", str(inputs.static_dir),
    ]
    r3_reports = [
        "--report2", f"typed={r2_reports['typed']}",
        "--report2", f"untyped={r2_reports['untyped']}",
    ]

    # 0) --round 3 ile --prev-summary eksik -> cikis 1, hicbir dosya yazilmaz.
    assert mod.main([
        "build-round", "--round", "3", *r3_reports,
        "--prev-outputs", f"typed={r2_outputs['typed']}",
        "--prev-outputs", f"untyped={r2_outputs['untyped']}", *common,
    ]) == 1
    assert "--prev-summary zorunlu" in capsys.readouterr().err
    assert not out.exists() or not any(out.iterdir())

    # 0b) --round 2 ile --prev-summary -> cikis 1, dosya yazilmaz.
    assert mod.main([
        "build-round", "--round", "2",
        "--prev-summary", str(r2_summary), *common,
    ]) == 1
    assert "--prev-summary" in capsys.readouterr().err
    assert not out.exists() or not any(out.iterdir())

    # 1) --round 3 ile --prev-outputs eksik -> cikis 1, hicbir dosya yazilmaz.
    assert mod.main([
        "build-round", "--round", "3", *r3_reports,
        "--prev-summary", str(r2_summary), *common,
    ]) == 1
    assert "Tur 3 icin prev_outputs[typed] zorunlu" in capsys.readouterr().err
    assert not out.exists() or not any(out.iterdir())

    # 2) Yalniz bir aktif kol verilirse diger aktif kol icin de eksik sayilir -> cikis 1, atomik (dosya yazilmaz).
    assert mod.main([
        "build-round", "--round", "3", *r3_reports,
        "--prev-outputs", f"typed={r2_outputs['typed']}",
        "--prev-summary", str(r2_summary), *common,
    ]) == 1
    assert "Tur 3 icin prev_outputs[untyped] zorunlu" in capsys.readouterr().err
    assert not out.exists() or not any(out.iterdir())

    # 3) --round 2 ile --prev-outputs -> cikis 1, dosya yazilmaz.
    assert mod.main([
        "build-round", "--round", "2",
        "--prev-outputs", f"typed={r2_outputs['typed']}", *common,
    ]) == 1
    assert "--prev-outputs" in capsys.readouterr().err
    assert not out.exists() or not any(out.iterdir())

    # 4) Bilinmeyen / yinelenen kol -> cikis 1, dosya yazilmaz.
    assert mod.main([
        "build-round", "--round", "3", *r3_reports,
        "--prev-outputs", f"other={r2_outputs['typed']}",
        "--prev-summary", str(r2_summary), *common,
    ]) == 1
    assert "--prev-outputs" in capsys.readouterr().err
    assert mod.main([
        "build-round", "--round", "3", *r3_reports,
        "--prev-outputs", f"typed={r2_outputs['typed']}",
        "--prev-outputs", f"typed={r2_outputs['typed']}",
        "--prev-summary", str(r2_summary), *common,
    ]) == 1
    assert "yinelenen kol" in capsys.readouterr().err
    assert not out.exists() or not any(out.iterdir())

    # 5) Ikinci kolda response uyusmazligi -> ilk kol bellekte kurulsa bile hicbir dosya yazilmaz.
    u_recs = [json.loads(ln) for ln in r2_outputs["untyped"].read_text(encoding="utf-8").splitlines()]
    u_recs[-1]["response"] = "degisti"
    bad_u = tmp_path / "bad_untyped.jsonl"
    bad_u.write_text("\n".join(json.dumps(r) for r in u_recs) + "\n", encoding="utf-8")
    assert mod.main([
        "build-round", "--round", "3", *r3_reports,
        "--prev-outputs", f"typed={r2_outputs['typed']}",
        "--prev-outputs", f"untyped={bad_u}",
        "--prev-summary", str(r2_summary), *common,
    ]) == 1
    assert "DB raw_response Tur 2" in capsys.readouterr().err
    assert not out.exists() or not any(out.iterdir())

    # 6) Mutlu yol: iki kolda da cikti baglanir, sha256 stdout'a yazilir, round_meta degismez.
    assert mod.main([
        "build-round", "--round", "3", *r3_reports,
        "--prev-outputs", f"typed={r2_outputs['typed']}",
        "--prev-outputs", f"untyped={r2_outputs['untyped']}",
        "--prev-summary", str(r2_summary), *common,
    ]) == 0
    stdout = capsys.readouterr().out
    t_sha = hashlib.sha256(r2_outputs["typed"].read_bytes()).hexdigest()
    u_sha = hashlib.sha256(r2_outputs["untyped"].read_bytes()).hexdigest()
    assert f"prev_outputs_sha256={t_sha}" in stdout
    assert f"prev_outputs_sha256={u_sha}" in stdout
    for arm in R.ARMS:
        meta = (out / f"{R.experiment_name(arm, 3)}.{R.ROUND_META_FILE}").read_text(encoding="utf-8")
        assert meta.splitlines()[0].split("\t") == list(R.ROUND_META_COLUMNS)


def test_cli_build_round_r3_empty_arm_needs_no_prev_outputs(tmp_path, monkeypatch, capsys):
    mod = _load_script()
    monkeypatch.setattr(mod, "tokenizer_count", lambda _p: count)

    inputs, rep1, r2_reports, r2_outputs, _ = _make_r2_env(
        tmp_path,
        r2_classes_by_arm={
            "typed": {"V2": "durable_fix", "V3": "import_error", "V4": "apply_fail"},
            "untyped": {"V2": "durable_fix", "V3": "plausible_unmeasured", "V4": "durable_fix"},
        },
    )
    r2_summary = _make_r2_summary(tmp_path / "check_r2.json", r2_outputs)
    out = tmp_path / "cli_empty_arm"

    # Bos tur koluna --prev-outputs verilirse hata vermeli ve dosya yazilmamali.
    assert mod.main([
        "build-round", "--round", "3",
        "--report1", str(rep1),
        "--report2", f"typed={r2_reports['typed']}",
        "--report2", f"untyped={r2_reports['untyped']}",
        "--prev-outputs", f"typed={r2_outputs['typed']}",
        "--prev-outputs", f"untyped={r2_outputs['untyped']}",
        "--prev-summary", str(r2_summary),
        "--static-dir", str(inputs.static_dir),
        "--out-dir", str(out), "--db", str(inputs.db_path),
        "--tur1-prompts", str(inputs.tur1_prompts), "--advisories", str(inputs.advisories_dir),
        "--manifest", str(inputs.manifest_path), "--src", str(inputs.src_root),
        "--graphs", str(inputs.graphs_dir), "--paths-tsv", str(inputs.paths_tsv),
        "--candidates-tsv", str(inputs.candidates_tsv),
    ]) == 1
    assert "untyped Tur 3 bos tur: prev_outputs verilmemeli" in capsys.readouterr().err
    assert not out.exists() or not any(out.iterdir())

    assert mod.main([
        "build-round", "--round", "3",
        "--report1", str(rep1),
        "--report2", f"typed={r2_reports['typed']}",
        "--report2", f"untyped={r2_reports['untyped']}",
        "--prev-outputs", f"typed={r2_outputs['typed']}",
        "--prev-summary", str(r2_summary),
        "--static-dir", str(inputs.static_dir),
        "--out-dir", str(out), "--db", str(inputs.db_path),
        "--tur1-prompts", str(inputs.tur1_prompts), "--advisories", str(inputs.advisories_dir),
        "--manifest", str(inputs.manifest_path), "--src", str(inputs.src_root),
        "--graphs", str(inputs.graphs_dir), "--paths-tsv", str(inputs.paths_tsv),
        "--candidates-tsv", str(inputs.candidates_tsv),
    ]) == 0
    stdout = capsys.readouterr().out
    t_sha = hashlib.sha256(r2_outputs["typed"].read_bytes()).hexdigest()
    assert f"prev_outputs_sha256={t_sha}" in stdout
    assert "boş tur" in stdout
    assert (out / R.prompts_filename("typed", 3)).is_file()
    assert (out / f"{R.experiment_name('untyped', 3)}.{R.SKIPPED_FILE}").is_file()


def test_cli_check_outputs_refuses_overwrite_unless_flag_set(tmp_path, capsys):
    mod = _load_script()
    inputs, rep1 = make_env(tmp_path, {v: "durable_fix" for v in VIDS})
    prompts_dir = tmp_path / "prompts"
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir()
    for arm in R.ARMS:
        R.build_round(arm=arm, t=2, reports={1: rep1}, inputs=inputs, out_dir=prompts_dir, count=count)

    out_json = tmp_path / "check_r2.json"
    sentinel = b'{"keep": "exact-bytes"}\n'
    out_json.write_bytes(sentinel)

    # --out zaten varsa --overwrite olmadan cikis 1 ve dosya baytlari korunur.
    rc = mod.main([
        "check-outputs", "--round", "2",
        "--prompts-dir", str(prompts_dir),
        "--outputs-dir", str(outputs_dir),
        "--report1", str(rep1),
        "--out", str(out_json),
    ])
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert f"--out zaten var: {out_json}; eski ozet korunur" in captured.err
    assert out_json.read_bytes() == sentinel

    # --overwrite ile uzerine yazilir.
    rc_ow = mod.main([
        "check-outputs", "--round", "2",
        "--prompts-dir", str(prompts_dir),
        "--outputs-dir", str(outputs_dir),
        "--report1", str(rep1),
        "--out", str(out_json),
        "--overwrite",
    ])
    assert rc_ow == 0
    assert "OK env:" in capsys.readouterr().out
    doc = json.loads(out_json.read_text(encoding="utf-8"))
    assert doc["round"] == 2
    assert doc["arms"]["typed"]["status"] == "skipped_empty_round"
