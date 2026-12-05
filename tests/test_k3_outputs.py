"""aegis/k3_outputs.py ve `run_repair_loop.py check-outputs` testleri."""
from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
from pathlib import Path
from typing import Any

import pytest

from aegis import db as DB
from aegis import feedback as F
from aegis import k3_outputs as KO
from aegis import prompting as P
from aegis import repair_loop as R
from aegis.generator import canonical_messages_sha256, is_finite_real, response_to_patch
from aegis.pipeline import PipelineError

ROOT = Path(__file__).resolve().parents[1]
KAGGLE = ROOT / "kaggle" / "generate_week9.py"
TUR1 = R.TUR1_EXPERIMENT

_CORE = [f"line_{i} = {i}" for i in range(1, 21)]
_UTIL = [f"util_{i} = {i}" for i in range(1, 11)]
_SRC = {"app/core.py": _CORE, "app/util.py": _UTIL, "tests/test_core.py": ["test_1 = 1"]}
_NODES = [
    {"id": "app/core.py", "kind": "module", "path": "app/core.py", "start": 1, "end": 20, "own_tokens": 10},
    {"id": "app/core.py::parse", "kind": "function", "path": "app/core.py", "start": 3, "end": 8, "own_tokens": 20},
    {"id": "app/core.py::render", "kind": "function", "path": "app/core.py", "start": 10, "end": 15, "own_tokens": 20},
    {"id": "app/util.py", "kind": "module", "path": "app/util.py", "start": 1, "end": 10, "own_tokens": 5},
    {"id": "app/util.py::escape", "kind": "function", "path": "app/util.py", "start": 2, "end": 6, "own_tokens": 15},
]
_REF_EDGES = [
    {"src": "app/core.py::render", "dst": "app/core.py::parse", "kind": "calls"},
    {"src": "app/core.py::render", "dst": "app/util.py::escape", "kind": "calls"},
]
_TUR1_NODES = ["app/core.py::render", "app/core.py::parse"]
_VIDS = ("V1", "V2", "V3", "V4")
_APPLY_FAIL_RESP = "### FILE: app/core.py\n<<<<<<< SEARCH\nnot_in_file = 1\n=======\nx = 2\n>>>>>>> REPLACE\n"
_IMPORT_ERR_RESP = "### FILE: app/core.py\n<<<<<<< SEARCH\nline_5 = 5\n=======\nline_5 = (\n>>>>>>> REPLACE\n"
_GOOD_RESP = "### FILE: app/core.py\n<<<<<<< SEARCH\nline_12 = 12\n=======\nline_12 = 120\n>>>>>>> REPLACE\n"


def _count(s: str) -> int:
    return len(s.split())


def _text(lines: list[str]) -> str:
    return "\n".join(lines) + "\n"


def _load_script():
    spec = importlib.util.spec_from_file_location("run_repair_loop", ROOT / "scripts" / "run_repair_loop.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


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


def _kaggle_ns(**overrides) -> dict[str, object]:
    import math
    import os

    tree = ast.parse(KAGGLE.read_text(encoding="utf-8"))
    names = {"experiment_name", "prompt_sha256"}
    fns = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in names]
    assert {f.name for f in fns} == names
    ns: dict[str, object] = {"math": math, "os": os, "json": json, "hashlib": hashlib}
    ns.update(_kaggle_assigns())
    ns.update(overrides)
    exec(compile(ast.Module(body=fns, type_ignores=[]), str(KAGGLE), "exec"), ns)
    return ns


def _build_synthetic_prompts(
    tmp_path: Path,
    *,
    classes: dict[str, str] | None = None,
) -> tuple[R.RoundInputs, Path, Path]:
    classes = classes or {
        "V1": "durable_fix",
        "V2": "apply_fail",
        "V3": "import_error",
        "V4": "new_static_vulnerability",
    }
    src_root = tmp_path / "src"
    graphs = tmp_path / "graphs"
    graphs.mkdir(parents=True)
    adv = tmp_path / "advisories"
    adv.mkdir()
    manifest = ["vuln_id\tpath\tsha256\tn_lines\tis_test\tis_vendor"]
    paths = ["vuln_id\tsink_node\tnodes"]
    cands = ["vuln_id\tnode_id\tpr_taint"]
    tur1 = []
    for vid in _VIDS:
        for rel, lines in _SRC.items():
            p = src_root / vid / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(_text(lines).encode("utf-8"))
            sha = hashlib.sha256(p.read_bytes()).hexdigest()
            manifest.append(f"{vid}\t{rel}\t{sha}\t{len(lines)}\t{int(rel.startswith('tests/'))}\t0")
        (graphs / f"{vid}.json").write_text(
            json.dumps({"nodes": _NODES, "ref_edges": _REF_EDGES}), encoding="utf-8"
        )
        cwes = ["CWE-79"] if vid != "V4" else []
        summary = f"XSS in {vid} (Türkçe)."
        (adv / f"{vid}.json").write_text(
            json.dumps({"summary": summary, "database_specific": {"cwe_ids": cwes}}, ensure_ascii=False),
            encoding="utf-8",
        )
        paths.append(f"{vid}\tapp/util.py::escape\tapp/core.py::parse > app/core.py::render > app/util.py::escape")
        cands.append(f"{vid}\tapp/util.py::escape\t0.5")
        user = P.build_user_prompt(vid, cwes, summary, [])
        tur1.append(json.dumps({
            "vuln_id": vid,
            "context_strategy": "taint:v2:tau90:b6000",
            "selected_nodes": _TUR1_NODES,
            "messages": [{"role": "system", "content": P.SYSTEM_PROMPT}, {"role": "user", "content": user}],
        }, ensure_ascii=False))
    (src_root / "manifest.tsv").write_text("\n".join(manifest) + "\n", encoding="utf-8")
    (tmp_path / "paths.tsv").write_text("\n".join(paths) + "\n", encoding="utf-8")
    (tmp_path / "cands.tsv").write_text("\n".join(cands) + "\n", encoding="utf-8")
    (tmp_path / "tur1.jsonl").write_text("\n".join(tur1) + "\n", encoding="utf-8")

    files = {rel: _text(lines) for rel, lines in _SRC.items() if not rel.startswith("tests/")}
    resp_map = {"V1": _GOOD_RESP, "V2": _APPLY_FAIL_RESP, "V3": _IMPORT_ERR_RESP, "V4": _GOOD_RESP}
    db_path = tmp_path / "aegis.db"
    conn = DB.connect(db_path)
    exp_id = DB.get_or_create_experiment(conn, TUR1)
    report_lines = ["\t".join(F.VERDICT_COLUMNS)]
    static_dir = tmp_path / "static"
    static_dir.mkdir()
    for vid in _VIDS:
        res = response_to_patch(resp_map[vid], files)
        gid = DB.log_generation(
            conn,
            experiment_id=exp_id,
            vuln_id=vid,
            model="m",
            provider="p",
            prompt_version="v",
            raw_response=resp_map[vid],
            patch_diff=res.diff,
        )
        vc = classes[vid]
        orig = "plausible" if vc in ("durable_fix", "new_static_vulnerability", "plausible_unmeasured") else "fail_exploit"
        static = {"durable_fix": "clean", "new_static_vulnerability": "new_critical", "plausible_unmeasured": "clean"}.get(vc, "-")
        report_lines.append("\t".join([str(gid), TUR1, vid, "1", orig, static, vc]))
        if vc == "new_static_vulnerability":
            (static_dir / f"{gid}.json").write_text(
                json.dumps({"decision": "new_critical", "new_findings": [
                    {"check_id": "python.lang.eval", "path": "app/core.py", "start_line": 12}
                ]}),
                encoding="utf-8",
            )
    conn.commit()
    conn.close()

    rep = tmp_path / "r1.tsv"
    rep.write_text("\n".join(report_lines) + "\n", encoding="utf-8")
    inputs = R.RoundInputs(
        db_path=db_path,
        static_dir=static_dir,
        tur1_prompts=tmp_path / "tur1.jsonl",
        advisories_dir=adv,
        manifest_path=src_root / "manifest.tsv",
        src_root=src_root,
        graphs_dir=graphs,
        paths_tsv=tmp_path / "paths.tsv",
        candidates_tsv=tmp_path / "cands.tsv",
    )
    prompts_dir = tmp_path / "prompts"
    for arm in R.ARMS:
        R.build_round(arm=arm, t=2, reports={1: rep}, inputs=inputs, out_dir=prompts_dir, count=_count)
    return inputs, rep, prompts_dir


def _kaggle_record_from_prompt(
    pr: dict[str, Any],
    *,
    model_revision: str = "rev-abc123",
    vllm_version: str = KO.EXPECTED_VLLM,
    torch_version: str = "2.5.1+cu124",
    finish_reason: str = "stop",
    response: str = _GOOD_RESP,
) -> dict[str, Any]:
    rec = {
        "vuln_id": pr["vuln_id"],
        "sample_idx": 0,
        "model": KO.MODEL_NAME,
        "model_revision": model_revision,
        "provider": KO.PROVIDER,
        "prompt_version": pr["prompt_version"],
        "context_strategy": pr["context_strategy"],
        "context": pr["context"],
        "prompt_sha256": KO.prompt_sha256(pr),
        "temperature": KO.TEMPERATURE,
        "top_p": KO.TOP_P,
        "max_tokens": pr["max_new_tokens"],
        "seed": KO.SEED,
        "vllm_version": vllm_version,
        "torch_version": torch_version,
        "prompt_tokens": pr["est_prompt_tokens"],
        "completion_tokens": 12,
        "finish_reason": finish_reason,
        "batch_wall_s": 1.25,
        "batch_size": 3,
        "response": response,
    }
    for key in KO.RECORD_FIELDS:
        rec[key] = pr[key]
    return rec


def _write_outputs_from_prompts(
    prompts_dir: Path,
    outputs_dir: Path,
    t: int = 2,
    *,
    model_revision: str = "rev-abc123",
    vllm_version: str = KO.EXPECTED_VLLM,
    torch_version: str = "2.5.1+cu124",
    overrides: dict[str, dict[str, dict[str, Any]]] | None = None,
) -> dict[str, Path]:
    outputs_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    overrides = overrides or {}
    for arm in R.ARMS:
        ppath = prompts_dir / R.prompts_filename(arm, t)
        if not ppath.exists():
            continue
        arm_ov = overrides.get(arm, {})
        recs = []
        for line in ppath.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            pr = json.loads(line)
            rec = _kaggle_record_from_prompt(
                pr,
                model_revision=model_revision,
                vllm_version=vllm_version,
                torch_version=torch_version,
            )
            if pr["vuln_id"] in arm_ov:
                rec.update(arm_ov[pr["vuln_id"]])
            recs.append(rec)
        opath = outputs_dir / KO.outputs_filename(arm, t)
        opath.write_text(
            "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in recs),
            encoding="utf-8",
        )
        written[arm] = opath
    return written


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")


def _valid_skipped_doc(arm: str, t: int, *, prev_sha: str | None = "a" * 64, n_prev: int = 3) -> dict[str, Any]:
    return {
        "status": "skipped_empty_round",
        "experiment": R.experiment_name(arm, t),
        "arm": arm,
        "round": t,
        "prev_experiment": R.experiment_name(arm, t - 1),
        "prev_report_sha256": prev_sha,
        "n_prev": n_prev,
        "n_active": 0,
    }


def _r1_prev(rep: Path) -> dict[str, Path]:
    return {arm: rep for arm in R.ARMS}


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _setup_r3_prompts(
    tmp_path: Path,
    *,
    typed_classes: dict[str, str],
    untyped_classes: dict[str, str],
) -> tuple[Path, Path, Path, dict[str, Path]]:
    """Tur 2'den Tur 3 istem dizini ve Tur 2'yi temsil eden çıktı özet hazırlığı."""
    inputs, r1_rep, prompts_r2 = _build_synthetic_prompts(tmp_path)
    prompts_r3 = tmp_path / "prompts_r3"
    exp2 = {arm: R.experiment_name(arm, 2) for arm in R.ARMS}
    classes_by_arm = {"typed": typed_classes, "untyped": untyped_classes}
    files = {rel: _text(lines) for rel, lines in _SRC.items() if not rel.startswith("tests/")}
    resp_for_vc = {
        "apply_fail": _APPLY_FAIL_RESP,
        "import_error": _IMPORT_ERR_RESP,
    }
    gids_by_arm: dict[str, dict[str, int]] = {arm: {} for arm in R.ARMS}
    resp_by_arm: dict[str, dict[str, str]] = {arm: {} for arm in R.ARMS}
    conn = DB.connect(inputs.db_path)
    try:
        for arm in R.ARMS:
            exp_id = DB.get_or_create_experiment(conn, exp2[arm])
            for vid, vc in classes_by_arm[arm].items():
                resp = resp_for_vc.get(vc, _GOOD_RESP)
                resp_by_arm[arm][vid] = resp
                gids_by_arm[arm][vid] = DB.log_generation(
                    conn, experiment_id=exp_id, vuln_id=vid, model=KO.MODEL_NAME,
                    provider=KO.PROVIDER, prompt_version="aegis-feedback-v1",
                    raw_response=resp, patch_diff=response_to_patch(resp, files).diff,
                )
        conn.commit()
    finally:
        conn.close()

    def _write_r2_tsv(path: Path, exp: str, classes: dict[str, str], gids: dict[str, int]) -> None:
        rows = ["\t".join(F.VERDICT_COLUMNS)]
        for vid, vc in classes.items():
            orig = "plausible" if vc in ("durable_fix", "plausible_unmeasured") else "fail_exploit"
            static = "clean" if orig == "plausible" else "-"
            rows.append("\t".join([str(gids[vid]), exp, vid, "1", orig, static, vc]))
        path.write_text("\n".join(rows) + "\n", encoding="utf-8")

    r2_reps: dict[str, Path] = {}
    for arm in R.ARMS:
        rep_path = tmp_path / f"r2_{arm}.tsv"
        _write_r2_tsv(rep_path, exp2[arm], classes_by_arm[arm], gids_by_arm[arm])
        r2_reps[arm] = rep_path

    r2_outputs_dir = tmp_path / "_setup_r2_outputs"
    r2_overrides = {
        arm: {vid: {"response": resp} for vid, resp in resp_by_arm[arm].items()}
        for arm in R.ARMS
    }
    written_r2 = _write_outputs_from_prompts(prompts_r2, r2_outputs_dir, t=2, overrides=r2_overrides)
    r2_summary = tmp_path / "_setup_check_r2.json"
    KO.write_summary(
        KO.check_outputs(2, prompts_r2, r2_outputs_dir, prev_reports=_r1_prev(r1_rep)),
        r2_summary,
    )
    active_prev_outputs = {
        arm: written_r2[arm]
        for arm in R.ARMS
        if any(vc in R.ERROR_CLASSES for vc in classes_by_arm[arm].values()) and arm in written_r2
    }

    for arm in R.ARMS:
        R.build_round(
            arm=arm,
            t=3,
            reports={1: r1_rep, 2: r2_reps[arm]},
            inputs=inputs,
            out_dir=prompts_r3,
            count=_count,
            prev_outputs=active_prev_outputs,
            prev_summary=r2_summary,
        )
    return prompts_r2, prompts_r3, r1_rep, r2_reps


# ------------------------------------------- Kaggle sabitleri ve sha256 eşitliği

def test_constants_and_prompt_sha256_match_kaggle_week9(tmp_path):
    k = _kaggle_assigns()
    assert KO.ARMS == k["ARMS"]
    assert KO.TEMPERATURE == k["TEMPERATURE"]
    assert KO.TOP_P == k["TOP_P"]
    assert KO.SEED == k["SEED"]
    assert KO.N_SAMPLES == k["N_SAMPLES"]
    assert KO.MODEL_NAME == k["MODEL_NAME"]
    assert KO.EXPECTED_VLLM == k["EXPECTED_VLLM"]
    assert KO.RECORD_FIELDS == k["RECORD_FIELDS"]
    assert KO.RESUME_PROMPT_FIELDS == k["RESUME_PROMPT_FIELDS"]

    tree = ast.parse(KAGGLE.read_text(encoding="utf-8"))
    rec_dicts = [
        n.value for n in ast.walk(tree)
        if isinstance(n, ast.Assign)
        and len(n.targets) == 1
        and isinstance(n.targets[0], ast.Name)
        and n.targets[0].id == "rec"
        and isinstance(n.value, ast.Dict)
    ]
    assert len(rec_dicts) == 1
    kaggle_base_keys = {
        key.value for key in rec_dicts[0].keys
        if isinstance(key, ast.Constant) and isinstance(key.value, str)
    }
    assert len(kaggle_base_keys) == len(rec_dicts[0].keys)
    assert kaggle_base_keys == KO.KAGGLE_BASE_KEYS
    assert kaggle_base_keys | set(KO.RECORD_FIELDS) == KO.EXPECTED_OUTPUT_KEYS

    ns = _kaggle_ns(ROUND=2)
    _, _, prompts_dir = _build_synthetic_prompts(tmp_path)
    for arm in R.ARMS:
        assert ns["experiment_name"](arm, 2) == R.experiment_name(arm, 2)
        rows = _read_jsonl(prompts_dir / R.prompts_filename(arm, 2))
        for rec in rows:
            assert KO.prompt_sha256(rec) == canonical_messages_sha256(rec["messages"])
            assert KO.prompt_sha256(rec) == ns["prompt_sha256"](rec)
            sample = _kaggle_record_from_prompt(rec)
            assert set(sample) - set(KO.RECORD_FIELDS) == kaggle_base_keys
            assert set(sample) == KO.EXPECTED_OUTPUT_KEYS


# ------------------------------------------------------------------ mutlu yollar

def test_check_outputs_happy_path_with_build_round(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(
        prompts_dir,
        outputs_dir,
        t=2,
        overrides={
            "typed": {
                "V2": {"finish_reason": "length", "completion_tokens": 1536},
                "V3": {"response": "   \n\t "},
            },
            "untyped": {
                "V4": {"finish_reason": "length", "completion_tokens": 1536, "response": ""},
            },
        },
    )

    summary = KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))
    assert summary["round"] == 2
    assert "warnings" not in summary
    assert summary["env"] == {
        "model": KO.MODEL_NAME,
        "model_revision": "rev-abc123",
        "vllm_version": KO.EXPECTED_VLLM,
        "torch_version": "2.5.1+cu124",
    }
    assert summary["env_cross_checked"] is True

    want_r1_sha = _sha256_file(r1_rep)
    t_info = summary["arms"]["typed"]
    assert t_info["status"] == "ok"
    assert (t_info["n"], t_info["finish_length"], t_info["empty_response"]) == (3, 1, 1)
    assert t_info["finish_reason_counts"] == {"length": 1, "stop": 2}
    assert t_info["finish_length_vuln_ids"] == ["V2"]
    assert t_info["empty_response_vuln_ids"] == ["V3"]
    assert t_info["model"] == KO.MODEL_NAME
    assert t_info["model_revision"] == "rev-abc123"
    assert t_info["vllm_version"] == KO.EXPECTED_VLLM
    assert t_info["torch_version"] == "2.5.1+cu124"
    assert t_info["prev_report_sha256"] == want_r1_sha
    assert t_info["prompts_sha256"] == _sha256_file(prompts_dir / R.prompts_filename("typed", 2))
    assert t_info["outputs_sha256"] == _sha256_file(outputs_dir / KO.outputs_filename("typed", 2))

    u_info = summary["arms"]["untyped"]
    assert (u_info["n"], u_info["finish_length"], u_info["empty_response"]) == (3, 1, 1)
    assert u_info["finish_reason_counts"] == {"length": 1, "stop": 2}
    assert u_info["finish_length_vuln_ids"] == ["V4"]
    assert u_info["empty_response_vuln_ids"] == ["V4"]
    assert u_info["prev_report_sha256"] == want_r1_sha

    lines = KO.format_summary_lines(summary)
    assert lines == [
        "OK w9-k3-typed-t0-r2: yazilan 3/3, finish_reason=length 1/3, bos yanit 1/3",
        "OK w9-k3-untyped-t0-r2: yazilan 3/3, finish_reason=length 1/3, bos yanit 1/3",
        "OK env: env_cross_checked=True",
    ]


def test_check_outputs_r3_with_one_skipped_empty_arm(tmp_path):
    prompts_r2, prompts_dir, r1_rep, r2_reps = _setup_r3_prompts(
        tmp_path,
        typed_classes={"V2": "official_exploit_failed", "V3": "durable_fix", "V4": "durable_fix"},
        untyped_classes={"V2": "durable_fix", "V3": "durable_fix", "V4": "durable_fix"},
    )
    outputs_dir = tmp_path / "outputs_r3"
    _write_outputs_from_prompts(prompts_r2, outputs_dir, t=2)
    _write_outputs_from_prompts(prompts_dir, outputs_dir, t=3)
    r2_json = tmp_path / "check_r2.json"
    KO.write_summary(KO.check_outputs(2, prompts_r2, outputs_dir, prev_reports=_r1_prev(r1_rep)), r2_json)

    summary = KO.check_outputs(3, prompts_dir, outputs_dir, prev_reports=r2_reps, prev_summary=r2_json)
    assert summary["env_cross_checked"] is False
    assert summary["prev_summary_sha256"] == _sha256_file(r2_json)
    assert summary["prev_summary_env_checked"] is True
    assert summary["env"] == {
        "model": KO.MODEL_NAME,
        "model_revision": "rev-abc123",
        "vllm_version": KO.EXPECTED_VLLM,
        "torch_version": "2.5.1+cu124",
    }
    assert summary["arms"]["typed"]["status"] == "ok"
    assert summary["arms"]["typed"]["n"] == 1
    assert summary["arms"]["typed"]["finish_reason_counts"] == {"length": 0, "stop": 1}
    assert summary["arms"]["typed"]["finish_length_vuln_ids"] == []
    assert summary["arms"]["typed"]["empty_response_vuln_ids"] == []
    assert summary["arms"]["typed"]["prev_report_sha256"] == _sha256_file(r2_reps["typed"])

    u_info = summary["arms"]["untyped"]
    skipped_path = prompts_dir / f"{R.experiment_name('untyped', 3)}.{R.SKIPPED_FILE}"
    assert u_info["status"] == "skipped_empty_round"
    assert u_info["n"] == 0
    assert u_info["prev_report_sha256"] == _sha256_file(r2_reps["untyped"])
    assert u_info["skipped_sha256"] == _sha256_file(skipped_path)
    assert KO.format_summary_lines(summary) == [
        "OK w9-k3-typed-t0-r3: yazilan 1/1, finish_reason=length 0/1, bos yanit 0/1",
        "OK w9-k3-untyped-t0-r3: bos tur, cikti beklenmez",
        "OK env: env_cross_checked=False, prev_summary_env_checked=True",
    ]


def test_check_outputs_both_arms_skipped_sets_env_null(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path, classes={v: "durable_fix" for v in _VIDS})
    outputs_dir = tmp_path / "outputs_empty"
    outputs_dir.mkdir()
    summary = KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))
    assert summary["env"] is None
    assert summary["env_cross_checked"] is False
    want_sha = _sha256_file(r1_rep)
    for arm in R.ARMS:
        skipped_path = prompts_dir / f"{R.experiment_name(arm, 2)}.{R.SKIPPED_FILE}"
        assert summary["arms"][arm]["status"] == "skipped_empty_round"
        assert summary["arms"][arm]["prev_report_sha256"] == want_sha
        assert summary["arms"][arm]["skipped_sha256"] == _sha256_file(skipped_path)
    assert KO.format_summary_lines(summary) == [
        "OK w9-k3-typed-t0-r2: bos tur, cikti beklenmez",
        "OK w9-k3-untyped-t0-r2: bos tur, cikti beklenmez",
        "OK env: env_cross_checked=False",
        "OK env_note: bu turun env alani null (iki kol da bos); env karsilastirmasi yapilmadi",
    ]


def test_check_outputs_vllm_version_mismatch_raises(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2, vllm_version="0.35.0")
    with pytest.raises(PipelineError, match=r":1 \(V2\): vllm_version='0\.35\.0' != '0\.34\.0'"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


# ----------------------------------------------------------- kural 1 ve dizin/tur

def test_rule1_both_prompt_and_skipped_raises(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2)
    exp = R.experiment_name("typed", 2)
    (prompts_dir / f"{exp}.{R.SKIPPED_FILE}").write_text(
        json.dumps(_valid_skipped_doc("typed", 2)),
        encoding="utf-8",
    )
    with pytest.raises(PipelineError, match="hem istem paketi hem bos tur"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


def test_rule1_neither_prompt_nor_skipped_raises(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2)
    (prompts_dir / R.prompts_filename("untyped", 2)).unlink()
    with pytest.raises(PipelineError, match="istem paketi de bos tur bildirimi de yok"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


def test_rule1_output_exists_on_skipped_arm_raises(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path, classes={v: "durable_fix" for v in _VIDS})
    outputs_dir = tmp_path / "outputs_skip"
    outputs_dir.mkdir()
    (outputs_dir / KO.outputs_filename("typed", 2)).write_text("{}\n", encoding="utf-8")
    with pytest.raises(PipelineError, match="bos tur kolunda cikti dosyasi olmamali"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


def test_rule1_missing_output_file_raises(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    written = _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2)
    written["untyped"].unlink()
    with pytest.raises(PipelineError, match="cikti dosyasi bulunamadi"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


@pytest.mark.parametrize("bad_round", [1, 4, True])
def test_invalid_round_raises(tmp_path, bad_round):
    pdir = tmp_path / "p"
    odir = tmp_path / "o"
    pdir.mkdir()
    odir.mkdir()
    with pytest.raises(PipelineError, match="gecersiz tur"):
        KO.check_outputs(bad_round, pdir, odir, prev_reports={"typed": None, "untyped": None})


def test_missing_prompts_or_outputs_dir_raises(tmp_path):
    existing = tmp_path / "ok"
    existing.mkdir()
    missing = tmp_path / "yok"
    with pytest.raises(PipelineError, match="istem dizini bulunamadi"):
        KO.check_outputs(2, missing, existing, prev_reports={"typed": None, "untyped": None})
    with pytest.raises(PipelineError, match="cikti dizini bulunamadi"):
        KO.check_outputs(2, existing, missing, prev_reports={"typed": None, "untyped": None})


# ----------------------------------------------------------- boş tur bildirimi

@pytest.mark.parametrize("bad_doc, expected", [
    ({**_valid_skipped_doc("typed", 2), "status": "ok"}, r"gecersiz bos tur bildirimi \(w9-k3-typed-t0-r2\)"),
    ({**_valid_skipped_doc("typed", 2), "experiment": "w9-k3-untyped-t0-r2"}, r"gecersiz bos tur bildirimi"),
    ({**_valid_skipped_doc("typed", 2), "arm": "untyped"}, r"gecersiz bos tur bildirimi"),
    ({**_valid_skipped_doc("typed", 2), "round": 3}, r"gecersiz bos tur bildirimi"),
    ({**_valid_skipped_doc("typed", 2), "round": True}, r"gecersiz bos tur bildirimi"),
    ({**_valid_skipped_doc("typed", 2), "n_active": 1}, r"gecersiz bos tur bildirimi"),
    ({**_valid_skipped_doc("typed", 2), "n_active": True}, r"gecersiz bos tur bildirimi"),
    ({**_valid_skipped_doc("typed", 2), "prev_experiment": "w9-k3-typed-t0-r2"}, r"gecersiz bos tur bildirimi"),
    ({**_valid_skipped_doc("typed", 2), "n_prev": -1}, r"gecersiz bos tur bildirimi"),
    ({**_valid_skipped_doc("typed", 2), "n_prev": True}, r"gecersiz bos tur bildirimi"),
    ({**_valid_skipped_doc("typed", 2), "prev_report_sha256": "short"}, r"gecersiz bos tur bildirimi"),
    ({**_valid_skipped_doc("typed", 2), "prev_report_sha256": "A" * 64}, r"gecersiz bos tur bildirimi"),
    ({**_valid_skipped_doc("typed", 2), "extra": 1}, r"bos tur bildiriminde fazla alanlar \['extra'\]"),
    *[
        (
            {k: v for k, v in _valid_skipped_doc("typed", 2).items() if k != missing_key},
            rf"bos tur bildiriminde eksik alanlar \['{missing_key}'\]",
        )
        for missing_key in sorted(KO.SKIPPED_NOTICE_KEYS)
    ],
])
def test_skipped_notice_rejects_invalid_fields_and_keys(tmp_path, bad_doc, expected):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path, classes={v: "durable_fix" for v in _VIDS})
    outputs_dir = tmp_path / "outputs_skip"
    outputs_dir.mkdir()
    spath = prompts_dir / f"{R.experiment_name('typed', 2)}.{R.SKIPPED_FILE}"
    spath.write_text(json.dumps(bad_doc), encoding="utf-8")
    with pytest.raises(PipelineError, match=expected):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


@pytest.mark.parametrize("raw_bytes, expected", [
    (b"[1, 2]\n", r":1: bos tur bildirimi JSON nesnesi \(dict\) bekleniyor"),
    (b"{bad json\n", r":1: bozuk JSON satiri:"),
    (b"\xff\xfe\x00", r":1: bos tur bildirimi dosyasi UTF-8 olarak cozulemedi:"),
])
def test_skipped_notice_rejects_non_dict_corrupt_or_non_utf8(tmp_path, raw_bytes, expected):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path, classes={v: "durable_fix" for v in _VIDS})
    outputs_dir = tmp_path / "outputs_skip"
    outputs_dir.mkdir()
    spath = prompts_dir / f"{R.experiment_name('typed', 2)}.{R.SKIPPED_FILE}"
    spath.write_bytes(raw_bytes)
    with pytest.raises(PipelineError, match=expected):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


def test_skipped_notice_allows_null_prev_report_sha256(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path, classes={v: "durable_fix" for v in _VIDS})
    outputs_dir = tmp_path / "outputs_skip"
    outputs_dir.mkdir()
    spath = prompts_dir / f"{R.experiment_name('typed', 2)}.{R.SKIPPED_FILE}"
    spath.write_text(json.dumps(_valid_skipped_doc("typed", 2, prev_sha=None, n_prev=0)), encoding="utf-8")
    summary = KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports={"typed": None, "untyped": r1_rep})
    assert summary["arms"]["typed"]["skipped_sha256"] == _sha256_file(spath)
    assert summary["arms"]["typed"]["prev_report_sha256"] is None
    assert summary["arms"]["untyped"]["prev_report_sha256"] == _sha256_file(r1_rep)


# --------------------------------------------------------------- istem paketi

def test_prompt_package_empty_file_raises(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2)
    (prompts_dir / R.prompts_filename("typed", 2)).write_text("\n  \n", encoding="utf-8")
    with pytest.raises(PipelineError, match="bos istem paketi"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


def test_prompt_package_swapped_arms_raises(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2)
    p_t = prompts_dir / R.prompts_filename("typed", 2)
    p_u = prompts_dir / R.prompts_filename("untyped", 2)
    b_t, b_u = p_t.read_bytes(), p_u.read_bytes()
    p_t.write_bytes(b_u)
    p_u.write_bytes(b_t)
    with pytest.raises(PipelineError, match=r"istem experiment="):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


@pytest.mark.parametrize("mutator, expected", [
    (lambda rows: [{**rows[0], "vuln_id": ""}, *rows[1:]], "vuln_id gecersiz"),
    (lambda rows: [{**rows[0], "vuln_id": None}, *rows[1:]], "vuln_id gecersiz"),
    (lambda rows: [rows[0], rows[0], *rows[2:]], "yinelenen istem kaydi"),
    (lambda rows: [{**rows[0], "messages": []}, *rows[1:]], "messages gecersiz"),
    (lambda rows: [{**rows[0], "messages": [{"role": "user"}]}, *rows[1:]], "messages gecersiz"),
    (lambda rows: [{**rows[0], "max_new_tokens": True}, *rows[1:]], "max_new_tokens gecersiz"),
    (lambda rows: [{**rows[0], "max_new_tokens": 0}, *rows[1:]], "max_new_tokens gecersiz"),
    (lambda rows: [{**rows[0], "max_new_tokens": "1536"}, *rows[1:]], "max_new_tokens gecersiz"),
    (lambda rows: [{k: v for k, v in rows[0].items() if k != "prev_verdict_class"}, *rows[1:]], "istemde eksik alanlar"),
    (lambda rows: [{k: v for k, v in rows[0].items() if k != "context"}, *rows[1:]], "istemde eksik alanlar"),
    (lambda rows: [{**rows[0], "feedback_arm": "untyped"}, *rows[1:]], "istem feedback_arm="),
])
def test_prompt_package_validation_errors(tmp_path, mutator, expected):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2)
    ppath = prompts_dir / R.prompts_filename("typed", 2)
    rows = _read_jsonl(ppath)
    _write_jsonl(ppath, mutator(rows))
    with pytest.raises(PipelineError, match=expected):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


def test_non_dict_and_non_utf8_prompt_and_output_files_raise(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    written = _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2)
    ppath = prompts_dir / R.prompts_filename("typed", 2)
    opath = written["typed"]

    orig_o = opath.read_bytes()
    opath.write_text("[1, 2]\n", encoding="utf-8")
    with pytest.raises(PipelineError, match=r":1: JSON nesnesi \(dict\) bekleniyor"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))

    opath.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(PipelineError, match=r":1: cikti dosyasi UTF-8 olarak cozulemedi"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))
    opath.write_bytes(orig_o)

    orig_p = ppath.read_bytes()
    ppath.write_text('"not-a-dict"\n', encoding="utf-8")
    with pytest.raises(PipelineError, match=r":1: JSON nesnesi \(dict\) bekleniyor"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))

    ppath.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(PipelineError, match=r":1: istem dosyasi UTF-8 olarak cozulemedi"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))
    ppath.write_bytes(orig_p)


# --------------------------------------------------------- kural 2 ve satır no

def test_rule2_corrupt_json_missing_extra_duplicate_and_sample_idx(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    written = _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2)
    opath = written["typed"]
    orig_rows = _read_jsonl(opath)

    # Bozuk JSON (satır numarası iletide)
    opath.write_text(opath.read_text(encoding="utf-8") + "{bad json\n", encoding="utf-8")
    with pytest.raises(PipelineError, match=r":4: bozuk JSON"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))

    # Boş satırlara rağmen doğru satır numarası
    opath.write_text(
        json.dumps(orig_rows[0]) + "\n\n\n" + json.dumps({**orig_rows[1], "provider": "other"}) + "\n"
        + json.dumps(orig_rows[2]) + "\n",
        encoding="utf-8",
    )
    with pytest.raises(PipelineError, match=r":4 \(V3\): provider='other'"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))

    # Eksik vuln_id
    _write_jsonl(opath, orig_rows[:-1])
    with pytest.raises(PipelineError, match=r"eksik=\['V4'\]"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))

    # Fazla vuln_id
    extra_row = {**orig_rows[0], "vuln_id": "V99"}
    _write_jsonl(opath, orig_rows + [extra_row])
    with pytest.raises(PipelineError, match=r":4 \(V99\).*fazla=\['V99'\]"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))

    # Yinelenen (vuln_id, sample_idx)
    _write_jsonl(opath, orig_rows + [orig_rows[1]])
    with pytest.raises(PipelineError, match=r":4 \(V3\): yinelenen"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))

    # sample_idx != 0 (1, False, None)
    for bad_idx in (1, False, None):
        _write_jsonl(opath, [{**orig_rows[0], "sample_idx": bad_idx}, *orig_rows[1:]])
        with pytest.raises(PipelineError, match=rf":1 \(V2\): sample_idx={bad_idx!r} != 0"):
            KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


# -------------------------------------------------------------- kural 3 alanlar

@pytest.mark.parametrize("patch_fields, expected", [
    ({"model": "other-model"}, "model='other-model'"),
    ({"provider": "openai"}, "provider='openai'"),
    ({"provider": None}, "provider=None"),
    ({"temperature": None}, "temperature=None"),
    ({"temperature": False}, "temperature=False"),
    ({"temperature": 0.7}, "temperature=0.7"),
    ({"temperature": 10**400}, "temperature=1000"),
    ({"top_p": True}, "top_p=True"),
    ({"top_p": None}, "top_p=None"),
    ({"top_p": 0.95}, "top_p=0.95"),
    ({"seed": 1}, "seed=1"),
    ({"seed": False}, "seed=False"),
    ({"max_tokens": 999}, "max_tokens=999"),
    ({"max_tokens": True}, "max_tokens=True"),
    ({"prompt_tokens": 0}, "prompt_tokens=0"),
    ({"prompt_tokens": True}, "prompt_tokens=True"),
    ({"prompt_tokens": "10"}, "prompt_tokens='10'"),
    ({"completion_tokens": -1}, "completion_tokens=-1"),
    ({"completion_tokens": True}, "completion_tokens=True"),
    ({"completion_tokens": 1537}, "completion_tokens=1537"),
    ({"finish_reason": None}, "finish_reason=None"),
    ({"finish_reason": "abort"}, "finish_reason='abort'"),
    ({"finish_reason": "length", "completion_tokens": 12}, "finish_reason='length' ama completion_tokens=12 != max_tokens=1536"),
    ({"batch_size": 0}, "batch_size=0"),
    ({"batch_size": True}, "batch_size=True"),
    ({"batch_wall_s": -0.1}, "batch_wall_s=-0.1"),
    ({"batch_wall_s": True}, "batch_wall_s=True"),
    ({"batch_wall_s": 10**400}, "batch_wall_s=1000"),
    ({"response": None}, "response str olmali, gelen=NoneType"),
    ({"prompt_sha256": "0" * 64}, f"prompt_sha256={'0' * 64!r}"),
    ({"context_strategy": "k3-typed:wrong"}, "context_strategy='k3-typed:wrong'"),
    ({"context": [["other.py", 1, 2]]}, "context=[['other.py', 1, 2]]"),
    ({"context": [["app/core.py", True, 2]]}, "context=[['app/core.py', True, 2]]"),
    ({"prompt_version": "wrong-v"}, "prompt_version='wrong-v'"),
    ({"prev_gen_id": 999999}, "prev_gen_id=999999"),
    ({"prev_verdict_class": "wrong_class"}, "prev_verdict_class='wrong_class'"),
    ({"budget_trimmed": 0}, "budget_trimmed=0"),
    ({"experiment": "w9-k3-untyped-t0-r2"}, "experiment='w9-k3-untyped-t0-r2'"),
    ({"round": 3}, "round=3"),
])
def test_rule3_per_row_field_violations(tmp_path, patch_fields, expected):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(
        prompts_dir,
        outputs_dir,
        t=2,
        overrides={"typed": {"V2": patch_fields}},
    )
    with pytest.raises(PipelineError) as ei:
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))
    msg = str(ei.value)
    assert ":1 (V2):" in msg
    assert expected in msg


def _mismatch_for(val: Any) -> Any:
    if isinstance(val, bool):
        return not val
    if isinstance(val, int):
        return val + 1
    if isinstance(val, str):
        return val + "_wrong"
    if isinstance(val, list):
        return [["other.py", 1, 2]]
    if val is None:
        return "0" * 64
    return "wrong"


@pytest.mark.parametrize("field", KO._MATCH_PROMPT_FIELDS)
def test_rule3_match_prompt_fields_missing_and_mismatch(tmp_path, field):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    written = _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2)
    rows = _read_jsonl(written["typed"])
    orig_first = dict(rows[0])

    # Eksik alan
    del rows[0][field]
    _write_jsonl(written["typed"], rows)
    with pytest.raises(PipelineError, match=rf":1 \(V2\): eksik alan {field!r}"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))

    # Değer uyuşmazlığı
    rows[0] = {**orig_first, field: _mismatch_for(orig_first[field])}
    _write_jsonl(written["typed"], rows)
    with pytest.raises(PipelineError, match=rf":1 \(V2\): {field}="):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


def test_rule3_missing_finish_reason_and_extra_key_raise(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    written = _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2)
    rows = _read_jsonl(written["typed"])
    orig_first = dict(rows[0])

    del rows[0]["finish_reason"]
    _write_jsonl(written["typed"], rows)
    with pytest.raises(PipelineError, match=r":1 \(V2\): eksik alan 'finish_reason'"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))

    rows[0] = {**orig_first, "extra_col": 123}
    _write_jsonl(written["typed"], rows)
    with pytest.raises(PipelineError, match=r":1 \(V2\): fazla alanlar \['extra_col'\]"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


@pytest.mark.parametrize("raw_token, expected", [
    ("Infinity", r":1: bozuk JSON satiri: gecersiz JSON sabiti: Infinity"),
    ("-Infinity", r":1: bozuk JSON satiri: gecersiz JSON sabiti: -Infinity"),
    ("NaN", r":1: bozuk JSON satiri: gecersiz JSON sabiti: NaN"),
    ("1e400", r":1 \(V2\): temperature=inf != 0\.0"),
    (str(10**400), r":1 \(V2\): temperature=.* != 0\.0"),
])
def test_rule3_nonfinite_and_overflow_temperature_no_traceback(tmp_path, capsys, raw_token, expected):
    mod = _load_script()
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    written = _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2)
    opath = written["typed"]
    raw = opath.read_text(encoding="utf-8").replace('"temperature": 0.0', f'"temperature": {raw_token}', 1)
    opath.write_text(raw, encoding="utf-8")

    with pytest.raises(PipelineError, match=expected):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))

    out_json = tmp_path / "out.json"
    rc = mod.main([
        "check-outputs", "--round", "2",
        "--prompts-dir", str(prompts_dir),
        "--outputs-dir", str(outputs_dir),
        "--report1", str(r1_rep),
        "--out", str(out_json),
    ])
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("HATA: PipelineError:")
    assert not out_json.exists()


def test_is_finite_real_single_source_and_nan_row_validation(tmp_path):
    assert not hasattr(KO, "_is_real_number")
    assert KO.is_finite_real is is_finite_real
    assert is_finite_real(10**400) is False
    assert is_finite_real(float("inf")) is False
    assert is_finite_real(float("-inf")) is False
    assert is_finite_real(float("nan")) is False
    assert is_finite_real(True) is False
    assert is_finite_real(False) is False
    assert is_finite_real(0.0) is True
    assert is_finite_real(1) is True

    _, _, prompts_dir = _build_synthetic_prompts(tmp_path)
    pr = _read_jsonl(prompts_dir / R.prompts_filename("typed", 2))[0]
    for bad_temp, exp_re in (
        (float("nan"), r"x:1 \(V2\): temperature=nan != 0\.0"),
        (float("inf"), r"x:1 \(V2\): temperature=inf != 0\.0"),
        (10**400, r"x:1 \(V2\): temperature=.* != 0\.0"),
        (True, r"x:1 \(V2\): temperature=True != 0\.0"),
    ):
        rec = {**_kaggle_record_from_prompt(pr), "temperature": bad_temp}
        with pytest.raises(PipelineError, match=exp_re):
            KO._validate_output_row(rec, pr, "x:1", "V2", 2, R.experiment_name("typed", 2))


# --------------------------------------------------------------- kural 4 ortam

@pytest.mark.parametrize("field, bad_val", [
    ("model_revision", "rev-other"),
    ("torch_version", "2.4.0"),
])
def test_rule4_within_arm_env_mismatch_raises(tmp_path, field, bad_val):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(
        prompts_dir,
        outputs_dir,
        t=2,
        overrides={"typed": {"V3": {field: bad_val}}},
    )
    with pytest.raises(PipelineError, match=rf":2 \(V3\): kol ici {field} uyusmuyor \({bad_val!r} !="):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


@pytest.mark.parametrize("field, bad_val", [
    ("model_revision", ""),
    ("vllm_version", "   "),
    ("torch_version", None),
])
def test_rule4_empty_env_field_raises(tmp_path, field, bad_val):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(
        prompts_dir,
        outputs_dir,
        t=2,
        overrides={"typed": {"V2": {field: bad_val}}},
    )
    with pytest.raises(PipelineError, match=rf":1 \(V2\): {field} bos veya gecersiz: {bad_val!r}"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


@pytest.mark.parametrize("field, bad_val", [
    ("model_revision", "rev-other"),
    ("torch_version", "2.4.0"),
])
def test_rule4_cross_arm_env_mismatch_raises(tmp_path, field, bad_val):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(
        prompts_dir,
        outputs_dir,
        t=2,
        overrides={"untyped": {v: {field: bad_val} for v in ("V2", "V3", "V4")}},
    )
    with pytest.raises(PipelineError, match=rf":1 \(V2\): kollar arasi {field} uyusmuyor"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


# -------------------------------------------- prev_report_sha256 (B1) ve raporlar

def test_prev_report_sha256_mismatch_and_missing_report_raise(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2)

    wrong_rep = tmp_path / "wrong.tsv"
    wrong_rep.write_bytes(r1_rep.read_bytes() + b"\n")
    with pytest.raises(PipelineError, match=r"typed prev_report_sha256 uyusmuyor"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports={"typed": wrong_rep, "untyped": r1_rep})

    missing_rep = tmp_path / "yok.tsv"
    with pytest.raises(PipelineError, match=r"untyped onceki raporu dosyasi bulunamadi"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports={"typed": r1_rep, "untyped": missing_rep})


def test_prev_report_sha256_differs_across_prompt_rows_and_invalid_format(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2)
    ppath = prompts_dir / R.prompts_filename("typed", 2)
    orig_rows = _read_jsonl(ppath)

    _write_jsonl(ppath, [orig_rows[0], {**orig_rows[1], "prev_report_sha256": "b" * 64}, *orig_rows[2:]])
    with pytest.raises(PipelineError, match=r":2 \(V3\): istem satirlari arasinda prev_report_sha256 farkli"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))

    for bad_sha in ("short", "A" * 64, 123):
        _write_jsonl(ppath, [{**orig_rows[0], "prev_report_sha256": bad_sha}, *orig_rows[1:]])
        with pytest.raises(PipelineError, match=r":1 \(V2\): prev_report_sha256 gecersiz"):
            KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


def test_prev_report_sha256_none_on_prompts_allows_none_and_rejects_report(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    ppath = prompts_dir / R.prompts_filename("typed", 2)
    rows = [{**r, "prev_report_sha256": None} for r in _read_jsonl(ppath)]
    _write_jsonl(ppath, rows)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2)

    summary = KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports={"typed": None, "untyped": r1_rep})
    assert summary["arms"]["typed"]["prev_report_sha256"] is None
    assert summary["arms"]["untyped"]["prev_report_sha256"] == _sha256_file(r1_rep)

    with pytest.raises(PipelineError, match=r"prev_report_sha256=None"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))


def test_prev_report_required_when_prompt_has_sha_raises(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2)
    with pytest.raises(PipelineError, match=r"typed icin onceki rapor verilmedi"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports={"typed": None, "untyped": r1_rep})


def test_skipped_notice_prev_report_sha256_both_directions(tmp_path):
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path, classes={v: "durable_fix" for v in _VIDS})
    outputs_dir = tmp_path / "outputs_skip"
    outputs_dir.mkdir()

    # SHA var ama rapor verilmedi -> hata
    with pytest.raises(PipelineError, match=r"untyped icin onceki rapor verilmedi"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports={"typed": r1_rep, "untyped": None})

    # SHA var ama yanlış rapor -> hata
    wrong_rep = tmp_path / "wrong.tsv"
    wrong_rep.write_text("bad\n", encoding="utf-8")
    with pytest.raises(PipelineError, match=r"typed prev_report_sha256 uyusmuyor"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports={"typed": wrong_rep, "untyped": r1_rep})

    # Bildirim None diyor ama rapor verilmiş -> hata
    spath_t = prompts_dir / f"{R.experiment_name('typed', 2)}.{R.SKIPPED_FILE}"
    spath_u = prompts_dir / f"{R.experiment_name('untyped', 2)}.{R.SKIPPED_FILE}"
    spath_t.write_text(json.dumps(_valid_skipped_doc("typed", 2, prev_sha=None, n_prev=0)), encoding="utf-8")
    with pytest.raises(PipelineError, match=r"bildirim onceki raporun bos oldugunu soyluyor"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports=_r1_prev(r1_rep))

    # İki kol da None/None -> geçer
    spath_u.write_text(json.dumps(_valid_skipped_doc("untyped", 2, prev_sha=None, n_prev=0)), encoding="utf-8")
    summary = KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports={"typed": None, "untyped": None})
    assert summary["arms"]["typed"]["prev_report_sha256"] is None
    assert summary["arms"]["untyped"]["prev_report_sha256"] is None


@pytest.mark.parametrize("bad_prev_reports, expected", [
    ({"typed": None}, r"prev_reports anahtarlari tam olarak \['typed', 'untyped'\] olmali"),
    ({"typed": None, "untyped": None, "extra": None}, r"prev_reports anahtarlari tam olarak \['typed', 'untyped'\] olmali"),
    (["typed", "untyped"], r"prev_reports anahtarlari tam olarak \['typed', 'untyped'\] olmali"),
    ({"typed": "", "untyped": None}, r"typed icin gecersiz onceki rapor yolu: ''"),
    ({"typed": 123, "untyped": None}, r"typed icin gecersiz onceki rapor yolu: 123"),
])
def test_prev_reports_invalid_keys_or_values_raise(tmp_path, bad_prev_reports, expected):
    pdir = tmp_path / "p"
    odir = tmp_path / "o"
    pdir.mkdir()
    odir.mkdir()
    with pytest.raises(PipelineError, match=expected):
        KO.check_outputs(2, pdir, odir, prev_reports=bad_prev_reports)


# --------------------------------------------------------- CLI ve --prev-summary

def test_cli_check_outputs_success_and_out_json(tmp_path, capsys):
    mod = _load_script()
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(
        prompts_dir,
        outputs_dir,
        t=2,
        model_revision="rev-abc123-ğ",
        overrides={"typed": {"V2": {"finish_reason": "length", "completion_tokens": 1536}}},
    )
    out_json = tmp_path / "summary" / "check_r2.json"

    rc = mod.main([
        "check-outputs",
        "--round", "2",
        "--prompts-dir", str(prompts_dir),
        "--outputs-dir", str(outputs_dir),
        "--report1", str(r1_rep),
        "--out", str(out_json),
    ])
    assert rc == 0
    out_lines = capsys.readouterr().out.strip().splitlines()
    assert out_lines == [
        "OK w9-k3-typed-t0-r2: yazilan 3/3, finish_reason=length 1/3, bos yanit 0/3",
        "OK w9-k3-untyped-t0-r2: yazilan 3/3, finish_reason=length 0/3, bos yanit 0/3",
        "OK env: env_cross_checked=True",
    ]

    raw = out_json.read_text(encoding="utf-8")
    assert raw.endswith("\n")
    assert "rev-abc123-ğ" in raw
    data = json.loads(raw)
    assert raw == json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    assert data["round"] == 2
    assert data["env"] == {
        "model": KO.MODEL_NAME,
        "model_revision": "rev-abc123-ğ",
        "vllm_version": KO.EXPECTED_VLLM,
        "torch_version": "2.5.1+cu124",
    }
    assert data["env_cross_checked"] is True
    assert set(data["arms"]) == {"typed", "untyped"}
    want_r1_sha = _sha256_file(r1_rep)
    for arm in ("typed", "untyped"):
        info = data["arms"][arm]
        assert info["prev_report_sha256"] == want_r1_sha
        assert {
            "n", "finish_length", "finish_reason_counts", "finish_length_vuln_ids",
            "empty_response", "empty_response_vuln_ids", "model", "model_revision",
            "vllm_version", "torch_version", "prev_report_sha256", "prompts_sha256", "outputs_sha256",
        } <= set(info)


def test_cli_check_outputs_vllm_mismatch_fails_and_preserves_existing_out(tmp_path, capsys):
    mod = _load_script()
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_dir, outputs_dir, t=2, vllm_version="0.35.0")
    out_json = tmp_path / "existing.json"
    sentinel = b'{"keep": "exact-bytes"}\n'
    out_json.write_bytes(sentinel)

    rc = mod.main([
        "check-outputs",
        "--round", "2",
        "--prompts-dir", str(prompts_dir),
        "--outputs-dir", str(outputs_dir),
        "--report1", str(r1_rep),
        "--out", str(out_json),
    ])
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("HATA: PipelineError:")
    assert "vllm_version='0.35.0' != '0.34.0'" in captured.err
    assert out_json.read_bytes() == sentinel


def test_cli_check_outputs_failure_returns_1_and_does_not_write_out(tmp_path, capsys):
    mod = _load_script()
    _, r1_rep, prompts_dir = _build_synthetic_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(
        prompts_dir,
        outputs_dir,
        t=2,
        overrides={"typed": {"V2": {"top_p": True}}},
    )
    out_json = tmp_path / "should_not_exist.json"

    rc = mod.main([
        "check-outputs",
        "--round", "2",
        "--prompts-dir", str(prompts_dir),
        "--outputs-dir", str(outputs_dir),
        "--report1", str(r1_rep),
        "--out", str(out_json),
    ])
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("HATA: PipelineError:")
    assert "top_p=True != 1.0" in captured.err
    assert not out_json.exists()


def test_cli_check_outputs_report_flags_and_default_report1(tmp_path, capsys, monkeypatch):
    mod = _load_script()
    prompts_r2, prompts_r3, r1_rep, r2_reps = _setup_r3_prompts(
        tmp_path,
        typed_classes={"V2": "official_exploit_failed", "V3": "durable_fix", "V4": "durable_fix"},
        untyped_classes={"V2": "durable_fix", "V3": "durable_fix", "V4": "durable_fix"},
    )
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_r2, outputs_dir, t=2)
    _write_outputs_from_prompts(prompts_r3, outputs_dir, t=3)
    out_json = tmp_path / "out.json"
    r2_json = tmp_path / "check_r2.json"

    # --round 2 varsayılan --report1 TUR1_DIR/report/patches.tsv yolunu kullanır
    fake_tur1 = tmp_path / "tur1_dir"
    (fake_tur1 / "report").mkdir(parents=True)
    (fake_tur1 / "report" / "patches.tsv").write_bytes(r1_rep.read_bytes())
    monkeypatch.setattr(mod, "TUR1_DIR", fake_tur1)
    assert mod.main([
        "check-outputs", "--round", "2",
        "--prompts-dir", str(prompts_r2),
        "--outputs-dir", str(outputs_dir),
        "--out", str(r2_json),
    ]) == 0
    assert "OK env: env_cross_checked=True" in capsys.readouterr().out

    # --round 2 ile --report2 -> hata (exit 1, --out yazılmaz)
    assert mod.main([
        "check-outputs", "--round", "2",
        "--prompts-dir", str(prompts_r2),
        "--outputs-dir", str(outputs_dir),
        "--report2", f"typed={r2_reps['typed']}",
        "--out", str(out_json),
    ]) == 1
    assert "--report2 yalnız --round 3 ile verilir" in capsys.readouterr().err
    assert not out_json.exists()

    # --round 3 ile --prev-summary yok -> hata (exit 1, --out yazılmaz)
    assert mod.main([
        "check-outputs", "--round", "3",
        "--prompts-dir", str(prompts_r3),
        "--outputs-dir", str(outputs_dir),
        "--report2", f"typed={r2_reps['typed']}",
        "--report2", f"untyped={r2_reps['untyped']}",
        "--out", str(out_json),
    ]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert (
        "HATA: PipelineError: Tur 3 icin --prev-summary zorunlu: "
        "Tur 2 ve Tur 3 kurulum esitligi denetlenmeli"
    ) in captured.err
    assert not out_json.exists()

    # --round 3 ile --report1 (varsayılan yolla bile açıkça verilirse) -> hata (exit 1)
    assert mod.main([
        "check-outputs", "--round", "3",
        "--prompts-dir", str(prompts_r3),
        "--outputs-dir", str(outputs_dir),
        "--report1", str(fake_tur1 / "report" / "patches.tsv"),
        "--report2", f"typed={r2_reps['typed']}",
        "--report2", f"untyped={r2_reps['untyped']}",
        "--prev-summary", str(r2_json),
        "--out", str(out_json),
    ]) == 1
    assert "--report1 yalnız --round 2 ile verilir" in capsys.readouterr().err
    assert not out_json.exists()

    # --round 3 eksik --report2 (untyped Tur 2'si boş değilken verilmezse) -> prev_reports["untyped"]=None -> hata
    assert mod.main([
        "check-outputs", "--round", "3",
        "--prompts-dir", str(prompts_r3),
        "--outputs-dir", str(outputs_dir),
        "--report2", f"typed={r2_reps['typed']}",
        "--prev-summary", str(r2_json),
    ]) == 1
    assert "untyped icin onceki rapor verilmedi" in capsys.readouterr().err

    # --round 3 geçersiz --report2 biçimi -> exit 1
    assert mod.main([
        "check-outputs", "--round", "3",
        "--prompts-dir", str(prompts_r3),
        "--outputs-dir", str(outputs_dir),
        "--report2", "bozuk",
        "--prev-summary", str(r2_json),
    ]) == 1
    assert "--report2 kol=yol biçiminde olmalı" in capsys.readouterr().err

    # --round 3 bilinmeyen kol adı (--report2 foo=...) -> exit 1
    assert mod.main([
        "check-outputs", "--round", "3",
        "--prompts-dir", str(prompts_r3),
        "--outputs-dir", str(outputs_dir),
        "--report2", f"foo={r2_reps['typed']}",
        "--prev-summary", str(r2_json),
        "--out", str(out_json),
    ]) == 1
    assert "--report2 kol=yol biçiminde olmalı" in capsys.readouterr().err
    assert not out_json.exists()

    # --round 3 aynı kol için iki kez --report2 -> exit 1
    assert mod.main([
        "check-outputs", "--round", "3",
        "--prompts-dir", str(prompts_r3),
        "--outputs-dir", str(outputs_dir),
        "--report2", f"typed={r2_reps['typed']}",
        "--report2", f"typed={r2_reps['untyped']}",
        "--prev-summary", str(r2_json),
        "--out", str(out_json),
    ]) == 1
    assert "--report2 yinelenen kol: typed" in capsys.readouterr().err
    assert not out_json.exists()

    # --round 3'te boş Tur 2'si olan kolda --report2 verilmeyince prev_reports[kol]=None olur ve geçer
    (prompts_r2 / R.prompts_filename("untyped", 2)).unlink()
    (prompts_r2 / f"{R.experiment_name('untyped', 2)}.{R.SKIPPED_FILE}").write_text(
        json.dumps(_valid_skipped_doc("untyped", 2, prev_sha=_sha256_file(r1_rep), n_prev=4)),
        encoding="utf-8",
    )
    (outputs_dir / KO.outputs_filename("untyped", 2)).unlink()
    r2_skip_json = tmp_path / "check_r2_skip.json"
    KO.write_summary(KO.check_outputs(2, prompts_r2, outputs_dir, prev_reports=_r1_prev(r1_rep)), r2_skip_json)
    spath_u3 = prompts_r3 / f"{R.experiment_name('untyped', 3)}.{R.SKIPPED_FILE}"
    spath_u3.write_text(json.dumps(_valid_skipped_doc("untyped", 3, prev_sha=None, n_prev=0)), encoding="utf-8")
    assert mod.main([
        "check-outputs", "--round", "3",
        "--prompts-dir", str(prompts_r3),
        "--outputs-dir", str(outputs_dir),
        "--report2", f"typed={r2_reps['typed']}",
        "--prev-summary", str(r2_skip_json),
        "--out", str(out_json),
    ]) == 0
    cli_lines = capsys.readouterr().out.strip().splitlines()
    assert cli_lines[-1] == "OK env: env_cross_checked=False, prev_summary_env_checked=True"
    doc3 = json.loads(out_json.read_text(encoding="utf-8"))
    assert doc3["arms"]["typed"]["prev_report_sha256"] == _sha256_file(r2_reps["typed"])
    assert doc3["arms"]["untyped"]["prev_report_sha256"] is None


def test_prev_summary_matching_env_succeeds_and_records_sha256(tmp_path, capsys):
    mod = _load_script()
    prompts_r2, prompts_r3, r1_rep, r2_reps = _setup_r3_prompts(
        tmp_path,
        typed_classes={"V2": "official_exploit_failed", "V3": "durable_fix", "V4": "durable_fix"},
        untyped_classes={"V2": "durable_fix", "V3": "durable_fix", "V4": "durable_fix"},
    )
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_r2, outputs_dir, t=2)
    _write_outputs_from_prompts(prompts_r3, outputs_dir, t=3)

    r2_json = tmp_path / "check_r2.json"
    KO.write_summary(KO.check_outputs(2, prompts_r2, outputs_dir, prev_reports=_r1_prev(r1_rep)), r2_json)
    r3_json = tmp_path / "check_r3.json"

    rc = mod.main([
        "check-outputs",
        "--round", "3",
        "--prompts-dir", str(prompts_r3),
        "--outputs-dir", str(outputs_dir),
        "--report2", f"typed={r2_reps['typed']}",
        "--report2", f"untyped={r2_reps['untyped']}",
        "--prev-summary", str(r2_json),
        "--out", str(r3_json),
    ])
    assert rc == 0
    out_lines = capsys.readouterr().out.strip().splitlines()
    assert out_lines == [
        "OK w9-k3-typed-t0-r3: yazilan 1/1, finish_reason=length 0/1, bos yanit 0/1",
        "OK w9-k3-untyped-t0-r3: bos tur, cikti beklenmez",
        "OK env: env_cross_checked=False, prev_summary_env_checked=True",
    ]
    r3_doc = json.loads(r3_json.read_text(encoding="utf-8"))
    assert r3_doc["prev_summary_sha256"] == _sha256_file(r2_json)
    assert r3_doc["prev_summary_env_checked"] is True


def test_round3_requires_prev_summary_function_and_cli(tmp_path, capsys):
    mod = _load_script()
    _, prompts_r3, _, r2_reps = _setup_r3_prompts(
        tmp_path,
        typed_classes={"V2": "official_exploit_failed", "V3": "durable_fix", "V4": "durable_fix"},
        untyped_classes={"V2": "durable_fix", "V3": "durable_fix", "V4": "durable_fix"},
    )
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_r3, outputs_dir, t=3)

    expected = "Tur 3 icin --prev-summary zorunlu: Tur 2 ve Tur 3 kurulum esitligi denetlenmeli"
    with pytest.raises(PipelineError, match=expected):
        KO.check_outputs(3, prompts_r3, outputs_dir, prev_reports=r2_reps)

    out_json = tmp_path / "should_not_exist.json"
    rc = mod.main([
        "check-outputs",
        "--round", "3",
        "--prompts-dir", str(prompts_r3),
        "--outputs-dir", str(outputs_dir),
        "--report2", f"typed={r2_reps['typed']}",
        "--report2", f"untyped={r2_reps['untyped']}",
        "--out", str(out_json),
    ])
    assert rc == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.strip() == f"HATA: PipelineError: {expected}"
    assert not out_json.exists()


def test_prev_summary_rejects_missing_or_mismatched_r2_outputs_and_forged_summary(tmp_path):
    prompts_r2, prompts_r3, r1_rep, r2_reps = _setup_r3_prompts(
        tmp_path,
        typed_classes={"V2": "official_exploit_failed", "V3": "durable_fix", "V4": "durable_fix"},
        untyped_classes={"V2": "durable_fix", "V3": "durable_fix", "V4": "durable_fix"},
    )
    outputs_dir = tmp_path / "outputs"
    written_r2 = _write_outputs_from_prompts(prompts_r2, outputs_dir, t=2)
    _write_outputs_from_prompts(prompts_r3, outputs_dir, t=3)

    r2_doc = KO.check_outputs(2, prompts_r2, outputs_dir, prev_reports=_r1_prev(r1_rep))
    r2_json = tmp_path / "check_r2.json"
    KO.write_summary(r2_doc, r2_json)

    # Tur 2 çıktı dosyası SHA farklı (ortam aynı olsa bile) -> hata
    orig_u2 = written_r2["untyped"].read_bytes()
    written_r2["untyped"].write_bytes(orig_u2 + b"\n")
    with pytest.raises(PipelineError, match=r"cikti SHA-256 onceki ozetle uyusmuyor"):
        KO.check_outputs(3, prompts_r3, outputs_dir, prev_reports=r2_reps, prev_summary=r2_json)
    written_r2["untyped"].write_bytes(orig_u2)

    # Tur 2 çıktı dosyası eksik -> hata
    written_r2["untyped"].unlink()
    with pytest.raises(PipelineError, match=r"onceki tur \(w9-k3-untyped-t0-r2\) cikti dosyasi bulunamadi"):
        KO.check_outputs(3, prompts_r3, outputs_dir, prev_reports=r2_reps, prev_summary=r2_json)
    written_r2["untyped"].write_bytes(orig_u2)

    # Özet sahte biçimde Tur 2 kolunu skipped gösterirse Tur 3 prev_report_sha256 ile çelişir -> hata
    forged_skip = tmp_path / "forged_skip.json"
    bad_doc = json.loads(r2_json.read_text(encoding="utf-8"))
    bad_doc["arms"]["untyped"] = {"status": "skipped_empty_round", "experiment": R.experiment_name("untyped", 2)}
    KO.write_summary(bad_doc, forged_skip)
    with pytest.raises(PipelineError, match=r"bos oldugunu soyluyor"):
        KO.check_outputs(3, prompts_r3, outputs_dir, prev_reports=r2_reps, prev_summary=forged_skip)

    # Özet içinde 'arms' yoksa -> hata
    no_arms = tmp_path / "no_arms.json"
    KO.write_summary({"round": 2, "env": r2_doc["env"]}, no_arms)
    with pytest.raises(PipelineError, match=r"'arms' alani eksik"):
        KO.check_outputs(3, prompts_r3, outputs_dir, prev_reports=r2_reps, prev_summary=no_arms)


def test_prev_summary_succeeds_when_r2_one_arm_skipped(tmp_path):
    prompts_r2, prompts_r3, r1_rep, r2_reps = _setup_r3_prompts(
        tmp_path,
        typed_classes={"V2": "official_exploit_failed", "V3": "durable_fix", "V4": "durable_fix"},
        untyped_classes={"V2": "durable_fix", "V3": "durable_fix", "V4": "durable_fix"},
    )
    # untyped kolunu Tur 2'de boş tur yap (prompts kaldır, skipped yaz)
    (prompts_r2 / R.prompts_filename("untyped", 2)).unlink()
    (prompts_r2 / f"{R.experiment_name('untyped', 2)}.{R.SKIPPED_FILE}").write_text(
        json.dumps(_valid_skipped_doc("untyped", 2, prev_sha=_sha256_file(r1_rep), n_prev=4)),
        encoding="utf-8",
    )
    (prompts_r3 / f"{R.experiment_name('untyped', 3)}.{R.SKIPPED_FILE}").write_text(
        json.dumps(_valid_skipped_doc("untyped", 3, prev_sha=None, n_prev=0)),
        encoding="utf-8",
    )
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_r2, outputs_dir, t=2)
    _write_outputs_from_prompts(prompts_r3, outputs_dir, t=3)

    r2_json = tmp_path / "check_r2.json"
    KO.write_summary(KO.check_outputs(2, prompts_r2, outputs_dir, prev_reports=_r1_prev(r1_rep)), r2_json)

    summary = KO.check_outputs(
        3, prompts_r3, outputs_dir,
        prev_reports={"typed": r2_reps["typed"], "untyped": None},
        prev_summary=r2_json,
    )
    assert summary["prev_summary_env_checked"] is True
    assert summary["arms"]["untyped"]["prev_report_sha256"] is None


def test_prev_summary_rejects_mismatched_env_round2_and_bad_summary(tmp_path, capsys):
    mod = _load_script()
    prompts_r2, prompts_r3, r1_rep, r2_reps = _setup_r3_prompts(
        tmp_path,
        typed_classes={"V2": "official_exploit_failed", "V3": "durable_fix", "V4": "durable_fix"},
        untyped_classes={"V2": "durable_fix", "V3": "durable_fix", "V4": "durable_fix"},
    )
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_r2, outputs_dir, t=2, model_revision="rev-r2")
    _write_outputs_from_prompts(prompts_r3, outputs_dir, t=3, model_revision="rev-r3")

    r2_json = tmp_path / "check_r2.json"
    KO.write_summary(KO.check_outputs(2, prompts_r2, outputs_dir, prev_reports=_r1_prev(r1_rep)), r2_json)

    # Farklı model_revision -> hata
    with pytest.raises(PipelineError, match=r"Tur 2 ve Tur 3 ayni kurulumda uretilmeli \(model_revision: Tur 2='rev-r2', Tur 3='rev-r3'\)"):
        KO.check_outputs(3, prompts_r3, outputs_dir, prev_reports=r2_reps, prev_summary=r2_json)

    # --round 2 ile --prev-summary verilmesi -> hata (CLI exit 1)
    assert mod.main([
        "check-outputs", "--round", "2",
        "--prompts-dir", str(prompts_r2),
        "--outputs-dir", str(outputs_dir),
        "--report1", str(r1_rep),
        "--prev-summary", str(r2_json),
    ]) == 1
    assert "yalniz Tur 3 ile verilebilir" in capsys.readouterr().err

    # round != 2 olan özet dosyası -> hata
    bad_round_summary = tmp_path / "bad_r3.json"
    bad_round_summary.write_text(json.dumps({"round": 3, "env": None}), encoding="utf-8")
    with pytest.raises(PipelineError, match="round=3 != 2"):
        KO.check_outputs(3, prompts_r3, outputs_dir, prev_reports=r2_reps, prev_summary=bad_round_summary)


@pytest.mark.parametrize("field, r2_val", [
    ("model_revision", "rev-other"),
    ("vllm_version", "0.33.0"),
    ("torch_version", "2.4.0"),
])
def test_prev_summary_rejects_mismatched_env_fields(tmp_path, field, r2_val):
    prompts_r2, prompts_r3, r1_rep, r2_reps = _setup_r3_prompts(
        tmp_path,
        typed_classes={"V2": "official_exploit_failed", "V3": "durable_fix", "V4": "durable_fix"},
        untyped_classes={"V2": "durable_fix", "V3": "durable_fix", "V4": "durable_fix"},
    )
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_r2, outputs_dir, t=2)
    _write_outputs_from_prompts(prompts_r3, outputs_dir, t=3)

    r2_doc = KO.check_outputs(2, prompts_r2, outputs_dir, prev_reports=_r1_prev(r1_rep))
    r2_doc["env"][field] = r2_val
    bad_json = tmp_path / f"bad_{field}.json"
    KO.write_summary(r2_doc, bad_json)

    with pytest.raises(
        PipelineError,
        match=rf"Tur 2 ve Tur 3 ayni kurulumda uretilmeli \({field}: Tur 2={r2_val!r}, Tur 3=",
    ):
        KO.check_outputs(3, prompts_r3, outputs_dir, prev_reports=r2_reps, prev_summary=bad_json)


def test_prev_summary_rejects_torch_version_mismatch_across_rounds_outputs(tmp_path):
    prompts_r2, prompts_r3, r1_rep, r2_reps = _setup_r3_prompts(
        tmp_path,
        typed_classes={"V2": "official_exploit_failed", "V3": "durable_fix", "V4": "durable_fix"},
        untyped_classes={"V2": "durable_fix", "V3": "durable_fix", "V4": "durable_fix"},
    )
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_r2, outputs_dir, t=2, torch_version="2.4.0+cu121")
    _write_outputs_from_prompts(prompts_r3, outputs_dir, t=3, torch_version="2.5.1+cu124")

    r2_json = tmp_path / "check_r2.json"
    KO.write_summary(KO.check_outputs(2, prompts_r2, outputs_dir, prev_reports=_r1_prev(r1_rep)), r2_json)
    with pytest.raises(
        PipelineError,
        match=r"Tur 2 ve Tur 3 ayni kurulumda uretilmeli \(torch_version: Tur 2='2\.4\.0\+cu121', Tur 3='2\.5\.1\+cu124'\)",
    ):
        KO.check_outputs(3, prompts_r3, outputs_dir, prev_reports=r2_reps, prev_summary=r2_json)


def test_prev_summary_schema_and_arm_validation_branches(tmp_path):
    prompts_r2, prompts_r3, r1_rep, r2_reps = _setup_r3_prompts(
        tmp_path,
        typed_classes={"V2": "official_exploit_failed", "V3": "durable_fix", "V4": "durable_fix"},
        untyped_classes={"V2": "durable_fix", "V3": "durable_fix", "V4": "durable_fix"},
    )
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_r2, outputs_dir, t=2)
    _write_outputs_from_prompts(prompts_r3, outputs_dir, t=3)

    base_doc = KO.check_outputs(2, prompts_r2, outputs_dir, prev_reports=_r1_prev(r1_rep))
    bad_path = tmp_path / "bad_summary.json"

    def _run_bad(doc: dict[str, Any], expected: str) -> None:
        KO.write_summary(doc, bad_path)
        with pytest.raises(PipelineError, match=expected):
            KO.check_outputs(3, prompts_r3, outputs_dir, prev_reports=r2_reps, prev_summary=bad_path)

    # 1. 'env' anahtarı yok
    no_env = {k: v for k, v in base_doc.items() if k != "env"}
    _run_bad(no_env, r":1: onceki ozette 'env' alani eksik")

    # 2. 'env' yanlış anahtar kümesi / dict dışı
    for bad_env in (
        {k: v for k, v in base_doc["env"].items() if k != "torch_version"},
        {**base_doc["env"], "extra_key": "1"},
        ["not-a-dict"],
    ):
        _run_bad({**base_doc, "env": bad_env}, r":1: onceki ozet 'env' alani gecersiz:")

    # 3. 'env' değerlerinden biri boş veya str değil
    for key in KO._SUMMARY_ENV_KEYS:
        for bad_val in ("", "   ", None):
            _run_bad(
                {**base_doc, "env": {**base_doc["env"], key: bad_val}},
                rf":1: onceki ozet env\.{key} bos veya gecersiz: {bad_val!r}",
            )

    # 4. arms.<kol>.experiment uyuşmuyor
    bad_exp = json.loads(json.dumps(base_doc))
    bad_exp["arms"]["typed"]["experiment"] = R.experiment_name("typed", 3)
    _run_bad(bad_exp, r":1: onceki ozet arms\.typed\.experiment='w9-k3-typed-t0-r3' != 'w9-k3-typed-t0-r2'")

    # 5. arms.<kol> dict değil veya geçersiz kol status
    non_dict_arm = json.loads(json.dumps(base_doc))
    non_dict_arm["arms"]["untyped"] = []
    _run_bad(non_dict_arm, r":1: onceki ozet arms\.untyped JSON nesnesi \(dict\) bekleniyor")

    for bad_status in ("pending", None):
        bad_st_doc = json.loads(json.dumps(base_doc))
        bad_st_doc["arms"]["untyped"]["status"] = bad_status
        _run_bad(bad_st_doc, rf":1: onceki ozet arms\.untyped\.status gecersiz: {bad_status!r}")

    # 6. bozuk outputs_sha256 biçimi
    for bad_sha in ("short", "A" * 64, None, 123):
        bad_sha_doc = json.loads(json.dumps(base_doc))
        bad_sha_doc["arms"]["typed"]["outputs_sha256"] = bad_sha
        _run_bad(bad_sha_doc, r":1: onceki ozet arms\.typed\.outputs_sha256 gecersiz:")


def test_prev_summary_ok_status_with_null_r3_prev_report_sha_raises(tmp_path):
    prompts_r2, prompts_r3, r1_rep, r2_reps = _setup_r3_prompts(
        tmp_path,
        typed_classes={"V2": "official_exploit_failed", "V3": "durable_fix", "V4": "durable_fix"},
        untyped_classes={"V2": "durable_fix", "V3": "durable_fix", "V4": "durable_fix"},
    )
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_r2, outputs_dir, t=2)
    _write_outputs_from_prompts(prompts_r3, outputs_dir, t=3)

    r2_json = tmp_path / "check_r2.json"
    KO.write_summary(KO.check_outputs(2, prompts_r2, outputs_dir, prev_reports=_r1_prev(r1_rep)), r2_json)

    # Tur 2 özeti untyped kolunu 'ok' gösterirken Tur 3 skipped bildirimi prev_report_sha256=None derse -> hata
    spath_u3 = prompts_r3 / f"{R.experiment_name('untyped', 3)}.{R.SKIPPED_FILE}"
    spath_u3.write_text(json.dumps(_valid_skipped_doc("untyped", 3, prev_sha=None, n_prev=0)), encoding="utf-8")
    with pytest.raises(
        PipelineError,
        match=r"Tur 2 ozetinde untyped kolu uretilmis \(status='ok'\), ancak Tur 3 prev_report_sha256 null",
    ):
        KO.check_outputs(
            3, prompts_r3, outputs_dir,
            prev_reports={"typed": r2_reps["typed"], "untyped": None},
            prev_summary=r2_json,
        )


def test_prev_summary_null_env_branches_raise(tmp_path):
    prompts_r2, prompts_r3, r1_rep, r2_reps = _setup_r3_prompts(
        tmp_path,
        typed_classes={"V2": "official_exploit_failed", "V3": "durable_fix", "V4": "durable_fix"},
        untyped_classes={"V2": "durable_fix", "V3": "durable_fix", "V4": "durable_fix"},
    )
    outputs_dir = tmp_path / "outputs"
    _write_outputs_from_prompts(prompts_r2, outputs_dir, t=2)
    _write_outputs_from_prompts(prompts_r3, outputs_dir, t=3)

    r2_doc = KO.check_outputs(2, prompts_r2, outputs_dir, prev_reports=_r1_prev(r1_rep))

    # 8. env null iken üretilmiş kol var
    null_env_with_ok = {**r2_doc, "env": None}
    bad_json_1 = tmp_path / "null_env_ok.json"
    KO.write_summary(null_env_with_ok, bad_json_1)
    with pytest.raises(PipelineError, match=r":1: onceki ozette uretilmis kol var ama env null"):
        KO.check_outputs(3, prompts_r3, outputs_dir, prev_reports=r2_reps, prev_summary=bad_json_1)

    # 9. env null iken (iki kol da skipped_empty_round) Tur 3 üretildi
    pt_r3 = prompts_r3 / R.prompts_filename("typed", 3)
    _write_jsonl(pt_r3, [{**r, "prev_report_sha256": None} for r in _read_jsonl(pt_r3)])
    _write_outputs_from_prompts(prompts_r3, outputs_dir, t=3)
    spath_u3 = prompts_r3 / f"{R.experiment_name('untyped', 3)}.{R.SKIPPED_FILE}"
    spath_u3.write_text(json.dumps(_valid_skipped_doc("untyped", 3, prev_sha=None, n_prev=0)), encoding="utf-8")

    both_skipped_doc = {
        "round": 2,
        "env": None,
        "env_cross_checked": False,
        "arms": {
            arm: {
                "status": "skipped_empty_round",
                "experiment": R.experiment_name(arm, 2),
                "n": 0,
                "finish_length": 0,
                "finish_reason_counts": {"length": 0, "stop": 0},
                "finish_length_vuln_ids": [],
                "empty_response": 0,
                "empty_response_vuln_ids": [],
                "prev_report_sha256": None,
                "skipped_sha256": "a" * 64,
            }
            for arm in R.ARMS
        },
    }
    bad_json_2 = tmp_path / "null_env_r3_produced.json"
    KO.write_summary(both_skipped_doc, bad_json_2)
    with pytest.raises(PipelineError, match=r":1: Tur 2 ozetinde env null ama Tur 3 uretildi"):
        KO.check_outputs(
            3, prompts_r3, outputs_dir,
            prev_reports={"typed": None, "untyped": None},
            prev_summary=bad_json_2,
        )


def test_prev_summary_r3_both_arms_skipped_skips_env_comparison_but_checks_r2_outputs(tmp_path):
    prompts_r2, prompts_r3, r1_rep, r2_reps = _setup_r3_prompts(
        tmp_path,
        typed_classes={"V2": "durable_fix", "V3": "durable_fix", "V4": "durable_fix"},
        untyped_classes={"V2": "durable_fix", "V3": "durable_fix", "V4": "durable_fix"},
    )
    outputs_dir = tmp_path / "outputs"
    written_r2 = _write_outputs_from_prompts(prompts_r2, outputs_dir, t=2)

    r2_json = tmp_path / "check_r2.json"
    KO.write_summary(KO.check_outputs(2, prompts_r2, outputs_dir, prev_reports=_r1_prev(r1_rep)), r2_json)

    summary = KO.check_outputs(3, prompts_r3, outputs_dir, prev_reports=r2_reps, prev_summary=r2_json)
    assert summary["env"] is None
    assert summary["env_cross_checked"] is False
    assert summary["prev_summary_sha256"] == _sha256_file(r2_json)
    assert summary["prev_summary_env_checked"] is False
    assert "karsilastirmasi yapilmadi" in summary["prev_summary_note"]
    assert KO.format_summary_lines(summary) == [
        "OK w9-k3-typed-t0-r3: bos tur, cikti beklenmez",
        "OK w9-k3-untyped-t0-r3: bos tur, cikti beklenmez",
        "OK env: env_cross_checked=False, prev_summary_env_checked=False",
        "OK env_note: bu turun env alani null (iki kol da bos); env karsilastirmasi yapilmadi",
    ]

    # İki kol da boş tur olsa bile Tur 2 çıktı SHA uyuşmazlığı yine hata vermeli
    orig_t2 = written_r2["typed"].read_bytes()
    written_r2["typed"].write_bytes(orig_t2 + b"\n")
    with pytest.raises(PipelineError, match=r"cikti SHA-256 onceki ozetle uyusmuyor"):
        KO.check_outputs(3, prompts_r3, outputs_dir, prev_reports=r2_reps, prev_summary=r2_json)
    written_r2["typed"].write_bytes(orig_t2)

    written_r2["typed"].unlink()
    with pytest.raises(PipelineError, match=r"onceki tur \(w9-k3-typed-t0-r2\) cikti dosyasi bulunamadi"):
        KO.check_outputs(3, prompts_r3, outputs_dir, prev_reports=r2_reps, prev_summary=r2_json)


# ------------------------------------------------------------------ sızdırmazlık

_FORBIDDEN = (
    "data/variants", "variants/", "variant", "payload_expr", "pv/",
    "oracle_kind", "pgs", "evaluations", "n_defended", "n_accepted",
    "eval.log", "run.log", "run_log_tail", "is_test=1",
)


def test_k3_outputs_mentions_no_forbidden_source():
    path = ROOT / "aegis" / "k3_outputs.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    strings = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
    names = [n.id for n in ast.walk(tree) if isinstance(n, ast.Name)]
    names += [n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)]
    for s in _FORBIDDEN:
        assert not any(s in x for x in strings), s
        assert s not in names, s


def test_outputs_filename_profiles():
    assert KO.outputs_filename("typed", 2) == "outputs_w9-k3-typed-t0-r2.jsonl"
    assert KO.outputs_filename("untyped", 3, profile="h9") == "outputs_w9-k3-untyped-t0-r3.jsonl"
    assert KO.outputs_filename("typed", 2, profile="astra") == "outputs_w12-k3-typed-gpt-r2.jsonl"
    assert KO.outputs_filename("untyped", 3, profile="astra") == "outputs_w12-k3-untyped-gpt-r3.jsonl"
    with pytest.raises(PipelineError):
        KO.outputs_filename("typed", 2, profile="unknown")


def test_k3_outputs_imports_no_oracle_or_db():
    path = ROOT / "aegis" / "k3_outputs.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
    assert not {
        m for m in imported
        if m.startswith(("aegis.variants", "aegis.oracle", "aegis.gate", "aegis.accepted_set", "scripts", "sqlite3"))
    }
