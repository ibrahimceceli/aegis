"""K3 Astra profili (`data/results/rq4_astra/CRITERIA.md`) sözleşme ve birim testleri."""
from __future__ import annotations

import ast
import dataclasses
import hashlib
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from aegis import db as DB
from aegis import feedback as F
from aegis import k3_outputs as KO
from aegis import pipeline as P
from aegis import prompting as PR
from aegis import repair_loop as R
from aegis.generator import (
    MockGenerator,
    OfflineReplayGenerator,
    load_prompt_jsonl,
    response_to_patch,
)
from aegis.pipeline import PipelineError

ROOT = Path(__file__).resolve().parents[1]

_CORE = [f"line_{i} = {i}" for i in range(1, 21)]
_UTIL = [f"util_{i} = {i}" for i in range(1, 11)]
_SRC = {"app/core.py": _CORE, "app/util.py": _UTIL, "tests/test_core.py": ["test_1 = 1"]}
_NODES = [
    {"id": "app/core.py", "kind": "module", "path": "app/core.py", "start": 1, "end": 20, "own_tokens": 10},
    {"id": "app/core.py::parse", "kind": "function", "path": "app/core.py", "start": 3, "end": 8, "own_tokens": 20},
    {"id": "app/core.py::render", "kind": "function", "path": "app/core.py", "start": 10, "end": 15, "own_tokens": 20},
    {"id": "app/util.py", "kind": "module", "path": "app/util.py", "start": 1, "end": 10, "own_tokens": 5},
    {"id": "app/util.py::escape", "kind": "function", "path": "app/util.py", "start": 2, "end": 6, "own_tokens": 15},
    {"id": "tests/test_core.py", "kind": "module", "path": "tests/test_core.py", "start": 1, "end": 1, "own_tokens": 2},
]
_REF_EDGES = [
    {"src": "app/core.py::render", "dst": "app/core.py::parse", "kind": "calls"},
    {"src": "app/core.py::render", "dst": "app/util.py::escape", "kind": "calls"},
    {"src": "app/core.py", "dst": "app/util.py", "kind": "imports"},
]
_GOOD_RESP = "### FILE: app/core.py\n<<<<<<< SEARCH\nline_12 = 12\n=======\nline_12 = 120\n>>>>>>> REPLACE\n"
_ALT_RESP = "### FILE: app/core.py\n<<<<<<< SEARCH\nline_11 = 11\n=======\nline_11 = 110\n>>>>>>> REPLACE\n"


def _count(s: str) -> int:
    return len(s.split())


def _text(lines: list[str]) -> str:
    return "\n".join(lines) + "\n"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    return _sha256_bytes(path.read_bytes())


def _load_script(name: str):
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    had_prev = spec.name in sys.modules
    prev_mod = sys.modules.get(spec.name)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        if had_prev:
            sys.modules[spec.name] = prev_mod
        else:
            sys.modules.pop(spec.name, None)
        raise
    return mod


def _astra_32_classes() -> dict[str, str]:
    """Astra Tur 1 dağılımı: 7 durable_fix, 3 plausible_unmeasured, 19 official_exploit_failed, 3 functional_regression."""
    vids = [f"CVE-2024-{i:04d}" for i in range(1, 33)]
    classes: dict[str, str] = {}
    for idx, vid in enumerate(vids):
        if idx < 7:
            classes[vid] = "durable_fix"
        elif idx < 10:
            classes[vid] = "plausible_unmeasured"
        elif idx < 29:
            classes[vid] = "official_exploit_failed"
        else:
            classes[vid] = "functional_regression"
    return classes


def _make_dual_profile_workspace(
    tmp_path: Path,
    classes: dict[str, str] | None = None,
) -> tuple[R.RoundInputs, Path, Path]:
    classes = classes or _astra_32_classes()
    vids = sorted(classes)
    src_root = tmp_path / "src"
    graphs = tmp_path / "graphs"
    adv = tmp_path / "advisories"
    static_dir = tmp_path / "static"
    for d in (graphs, adv, static_dir):
        d.mkdir(parents=True)

    manifest = ["vuln_id\tpath\tsha256\tn_lines\tis_test\tis_vendor"]
    paths = ["vuln_id\tsink_node\tnodes"]
    cands = ["vuln_id\tnode_id\tpr_taint"]
    tur1 = []
    for vid in vids:
        for rel, lines in _SRC.items():
            p = src_root / vid / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(_text(lines).encode("utf-8"))
            manifest.append(
                f"{vid}\t{rel}\t{_sha256_file(p)}\t{len(lines)}\t{int(rel.startswith('tests/'))}\t0"
            )
        (graphs / f"{vid}.json").write_text(
            json.dumps({"nodes": _NODES, "ref_edges": _REF_EDGES}), encoding="utf-8"
        )
        cwes = ["CWE-79"]
        summary = f"XSS in {vid}."
        (adv / f"{vid}.json").write_text(
            json.dumps({"summary": summary, "database_specific": {"cwe_ids": cwes}}), encoding="utf-8"
        )
        paths.append(f"{vid}\tapp/util.py::escape\tapp/core.py::parse > app/core.py::render > app/util.py::escape")
        cands.append(f"{vid}\tapp/util.py::escape\t0.5")
        user = PR.build_user_prompt(vid, cwes, summary, [])
        tur1.append(json.dumps({
            "vuln_id": vid,
            "context_strategy": "taint:v2:tau90:b6000",
            "selected_nodes": ["app/core.py::render", "app/core.py::parse"],
            "messages": [{"role": "system", "content": PR.SYSTEM_PROMPT}, {"role": "user", "content": user}],
        }))

    (src_root / "manifest.tsv").write_text("\n".join(manifest) + "\n", encoding="utf-8")
    (tmp_path / "paths.tsv").write_text("\n".join(paths) + "\n", encoding="utf-8")
    (tmp_path / "cands.tsv").write_text("\n".join(cands) + "\n", encoding="utf-8")
    (tmp_path / "tur1.jsonl").write_text("\n".join(tur1) + "\n", encoding="utf-8")

    files = {rel: _text(lines) for rel, lines in _SRC.items() if not rel.startswith("tests/")}
    patch_res = response_to_patch(_GOOD_RESP, files)
    db_path = tmp_path / "aegis.db"
    conn = DB.connect(db_path)
    reports: dict[str, Path] = {}
    try:
        for prof_name in ("h9", "astra"):
            tur1_exp = R.PROFILES[prof_name].tur1_experiment
            exp_id = DB.get_or_create_experiment(conn, tur1_exp)
            header = "\t".join([*F.VERDICT_COLUMNS, "pgs", "pgs_x", "n_defended", "n_accepted"])
            lines = [header]
            for vid in vids:
                vc = classes[vid]
                gid = DB.log_generation(
                    conn,
                    experiment_id=exp_id,
                    vuln_id=vid,
                    model="m",
                    provider="p",
                    prompt_version="v",
                    raw_response=_GOOD_RESP,
                    patch_diff=patch_res.diff,
                )
                orig = "plausible" if vc in ("durable_fix", "plausible_unmeasured") else "fail_exploit"
                static = "clean" if orig == "plausible" else "-"
                lines.append("\t".join([
                    str(gid), tur1_exp, vid, "1", orig, static, vc,
                    "LEAK_PGS", "LEAK_PGS_X", "LEAK_DEF", "LEAK_ACC",
                ]))
            rep = tmp_path / f"r1_{prof_name}.tsv"
            rep.write_text("\n".join(lines) + "\n", encoding="utf-8")
            reports[prof_name] = rep
        conn.commit()
    finally:
        conn.close()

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
    return inputs, reports["h9"], reports["astra"]


def _astra_record_from_prompt(pr: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    rec: dict[str, Any] = {
        "vuln_id": pr["vuln_id"],
        "sample_idx": 0,
        "model": KO.ASTRA_MODEL_NAME,
        "api_model": "openai/gpt-6.2-astra-2026",
        "system_fingerprint": None,
        "provider": KO.ASTRA_PROVIDER,
        "prompt_version": pr["prompt_version"],
        "context_strategy": pr["context_strategy"],
        "context": pr["context"],
        "prompt_sha256": KO.prompt_sha256(pr),
        "temperature": None,
        "top_p": None,
        "seed": None,
        "max_tokens": KO.ASTRA_MAX_TOKENS,
        "max_completion_tokens": KO.ASTRA_MAX_COMPLETION_TOKENS,
        "reasoning_effort": KO.ASTRA_REASONING_EFFORT,
        "prompt_tokens": pr["est_prompt_tokens"],
        "completion_tokens": 250,
        "reasoning_tokens": None,
        "finish_reason": "stop",
        "request_id": f"req-{pr['vuln_id']}-r{pr['round']}",
        "requested_at_utc": "2026-12-05T12:00:00Z",
        "retries": 0,
        "wall_s": 2.5,
        "route": KO.ASTRA_ROUTE,
        "served_provider": KO.ASTRA_SERVED_PROVIDER,
        "cost": None,
        "response": _ALT_RESP,
    }
    for key in KO.RECORD_FIELDS:
        rec[key] = pr[key]
    rec.update(overrides)
    return rec


def _write_astra_outputs(
    prompts_dir: Path,
    outputs_dir: Path,
    t: int,
    *,
    overrides: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Path]:
    outputs_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    overrides = overrides or {}
    for arm in R.ARMS:
        ppath = prompts_dir / R.prompts_filename(arm, t, profile="astra")
        if not ppath.exists():
            continue
        arm_ov = overrides.get(arm, {})
        rows = []
        for ln in ppath.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            pr = json.loads(ln)
            rec = _astra_record_from_prompt(pr, **arm_ov.get(pr["vuln_id"], {}))
            rows.append(rec)
        opath = outputs_dir / KO.outputs_filename(arm, t, profile="astra")
        opath.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
        written[arm] = opath
    return written


# ------------------------------------------- 1. Adlandırma & pipeline özdeşliği


def test_profile_dataclass_and_experiment_names_match_pipeline():
    assert R.DEFAULT_PROFILE == "h9"
    assert set(R.PROFILES) == {"h9", "astra"}
    assert R.TUR1_EXPERIMENT == "w8-taint-v2-t0-p2"
    assert dataclasses.is_dataclass(R.PROFILES["astra"])
    with pytest.raises(dataclasses.FrozenInstanceError):
        R.PROFILES["astra"].tur1_experiment = "x"  # type: ignore[misc]

    expected = {
        ("h9", "typed", 1): "w8-taint-v2-t0-p2",
        ("h9", "untyped", 1): "w8-taint-v2-t0-p2",
        ("h9", "typed", 2): "w9-k3-typed-t0-r2",
        ("h9", "untyped", 2): "w9-k3-untyped-t0-r2",
        ("h9", "typed", 3): "w9-k3-typed-t0-r3",
        ("h9", "untyped", 3): "w9-k3-untyped-t0-r3",
        ("astra", "typed", 1): "w12-gpt-taint-v2-r1",
        ("astra", "untyped", 1): "w12-gpt-taint-v2-r1",
        ("astra", "typed", 2): "w12-k3-typed-gpt-r2",
        ("astra", "untyped", 2): "w12-k3-untyped-gpt-r2",
        ("astra", "typed", 3): "w12-k3-typed-gpt-r3",
        ("astra", "untyped", 3): "w12-k3-untyped-gpt-r3",
    }
    for (prof, arm, t), want in expected.items():
        assert R.experiment_name(arm, t, profile=prof) == want
        assert R.prompts_filename(arm, t, profile=prof) == f"{want}.prompts.jsonl"
        assert KO.outputs_filename(arm, t, profile=prof) == f"outputs_{want}.jsonl"

    # 4 ad x 2 profil: pipeline._k3_experiment_name ile birebir özdeşlik
    for prof in ("h9", "astra"):
        for arm in R.ARMS:
            for rnd in R.REPAIR_ROUNDS:
                exp = R.experiment_name(arm, rnd, profile=prof)
                assert P._k3_experiment_name(arm, rnd, profile=prof) == exp
                assert P._k3_experiment_name(arm, rnd, experiment=exp) == exp

    with pytest.raises(PipelineError):
        R.experiment_name("typed", 2, profile="unknown")
    with pytest.raises(PipelineError):
        KO.outputs_filename("typed", 2, profile="unknown")
    with pytest.raises(PipelineError):
        P._k3_experiment_name("typed", 2, profile="unknown")


# ------------------------------------------- 2. Astra build-round (22 aktif)


def test_astra_build_round_22_active_matches_h9_messages_and_ignores_variant_cols(tmp_path):
    inputs, h9_rep1, astra_rep1 = _make_dual_profile_workspace(tmp_path)
    out_h9 = tmp_path / "out_h9"
    out_astra = tmp_path / "out_astra"

    for arm in R.ARMS:
        res_h9 = R.build_round(arm=arm, t=2, reports={1: h9_rep1}, inputs=inputs, out_dir=out_h9, count=_count, profile="h9")
        res_astra = R.build_round(arm=arm, t=2, reports={1: astra_rep1}, inputs=inputs, out_dir=out_astra, count=_count, profile="astra")

        assert (res_astra.n_prev, res_astra.n_active) == (32, 22)
        assert res_astra.prompts_path is not None and res_astra.meta_path is not None
        assert res_astra.prompts_path.name == f"w12-k3-{arm}-gpt-r2.prompts.jsonl"
        assert res_astra.meta_path.name == f"w12-k3-{arm}-gpt-r2.round_meta.tsv"
        assert res_astra.experiment == f"w12-k3-{arm}-gpt-r2"
        assert res_astra.prev_experiment == "w12-gpt-taint-v2-r1"

        prompts_text = res_astra.prompts_path.read_text(encoding="utf-8")
        meta_text = res_astra.meta_path.read_text(encoding="utf-8")
        for sentinel in ("LEAK_PGS", "LEAK_PGS_X", "LEAK_DEF", "LEAK_ACC"):
            assert sentinel not in prompts_text
            assert sentinel not in meta_text

        assert len(res_astra.records) == len(res_h9.records) == 22
        for ra, rh in zip(res_astra.records, res_h9.records):
            assert ra["experiment"] == f"w12-k3-{arm}-gpt-r2"
            assert ra["prev_experiment"] == "w12-gpt-taint-v2-r1"
            assert ra["vuln_id"] == rh["vuln_id"]
            assert ra["messages"] == rh["messages"]
            assert ra["context"] == rh["context"]
            assert ra["context_strategy"] == rh["context_strategy"]
            assert ra["est_prompt_tokens"] == rh["est_prompt_tokens"]
            assert ra["max_new_tokens"] == rh["max_new_tokens"]
            assert ra["temperature"] == rh["temperature"]
            assert ra["seed"] == rh["seed"]
            assert ra["n"] == rh["n"]

        reqs = load_prompt_jsonl(res_astra.prompts_path)
        assert len(reqs) == 22


def test_cli_astra_default_report1_build_round_check_outputs_and_trajectory(tmp_path, monkeypatch, capsys):
    mod = _load_script("run_repair_loop")
    assert mod._default_report1("astra") == mod.ROOT / "data" / "results" / "mvp" / "w12-gpt-taint-v2-r1" / "report" / "patches.tsv"

    monkeypatch.setattr(mod, "tokenizer_count", lambda _p: _count)
    small_cls = {"CVE-1": "durable_fix", "CVE-2": "official_exploit_failed", "CVE-3": "functional_regression"}
    inputs, _, astra_rep1 = _make_dual_profile_workspace(tmp_path, small_cls)
    fake_root = tmp_path / "fake_root"
    default_r1 = fake_root / "data" / "results" / "mvp" / "w12-gpt-taint-v2-r1" / "report" / "patches.tsv"
    default_r1.parent.mkdir(parents=True)
    default_r1.write_bytes(astra_rep1.read_bytes())
    monkeypatch.setattr(mod, "ROOT", fake_root)

    prompts_dir = tmp_path / "prompts_astra"
    rc_b2 = mod.main([
        "build-round", "--profile", "astra", "--round", "2",
        "--out-dir", str(prompts_dir),
        "--db", str(inputs.db_path),
        "--tur1-prompts", str(inputs.tur1_prompts),
        "--advisories", str(inputs.advisories_dir),
        "--manifest", str(inputs.manifest_path),
        "--src", str(inputs.src_root),
        "--graphs", str(inputs.graphs_dir),
        "--paths-tsv", str(inputs.paths_tsv),
        "--candidates-tsv", str(inputs.candidates_tsv),
    ])
    assert rc_b2 == 0
    assert (prompts_dir / "w12-k3-typed-gpt-r2.prompts.jsonl").is_file()
    assert (prompts_dir / "w12-k3-untyped-gpt-r2.prompts.jsonl").is_file()

    outputs_dir = tmp_path / "outputs_astra"
    _write_astra_outputs(prompts_dir, outputs_dir, 2)
    check_r2 = tmp_path / "check_r2.json"
    rc_c2 = mod.main([
        "check-outputs", "--profile", "astra", "--round", "2",
        "--prompts-dir", str(prompts_dir),
        "--outputs-dir", str(outputs_dir),
        "--out", str(check_r2),
    ])
    assert rc_c2 == 0
    out_text = capsys.readouterr().out
    assert "OK w12-k3-typed-gpt-r2:" in out_text
    assert "OK w12-k3-untyped-gpt-r2:" in out_text

    # Tur 3: _load_prev_output_responses astra kayıtlarını okuyabilmeli ve trajectory --profile astra çalışmalı
    files = {rel: _text(lines) for rel, lines in _SRC.items() if not rel.startswith("tests/")}
    alt_diff = response_to_patch(_ALT_RESP, files).diff
    conn = DB.connect(inputs.db_path)
    r2_reps: dict[str, Path] = {}
    r3_reps: dict[str, Path] = {}
    try:
        for arm in R.ARMS:
            exp2 = R.experiment_name(arm, 2, profile="astra")
            exp2_id = DB.get_or_create_experiment(conn, exp2)
            rows2 = ["\t".join(F.VERDICT_COLUMNS)]
            for vid in ("CVE-2", "CVE-3"):
                gid2 = DB.log_generation(
                    conn, experiment_id=exp2_id, vuln_id=vid, model=KO.ASTRA_MODEL_NAME,
                    provider=KO.ASTRA_PROVIDER, prompt_version="v", raw_response=_ALT_RESP, patch_diff=alt_diff,
                )
                vc2 = "durable_fix" if vid == "CVE-2" else "official_exploit_failed"
                orig2 = "plausible" if vc2 == "durable_fix" else "fail_exploit"
                st2 = "clean" if orig2 == "plausible" else "-"
                rows2.append("\t".join([str(gid2), exp2, vid, "1", orig2, st2, vc2]))
            p2 = tmp_path / f"r2_{arm}.tsv"
            p2.write_text("\n".join(rows2) + "\n", encoding="utf-8")
            r2_reps[arm] = p2

            exp3 = R.experiment_name(arm, 3, profile="astra")
            p3 = tmp_path / f"r3_{arm}.tsv"
            p3.write_text(
                "\n".join(["\t".join(F.VERDICT_COLUMNS), "\t".join(["900", exp3, "CVE-3", "1", "plausible", "clean", "durable_fix"])]) + "\n",
                encoding="utf-8",
            )
            r3_reps[arm] = p3
        conn.commit()
    finally:
        conn.close()

    rc_b3 = mod.main([
        "build-round", "--profile", "astra", "--round", "3",
        "--report1", str(astra_rep1),
        "--report2", f"typed={r2_reps['typed']}",
        "--report2", f"untyped={r2_reps['untyped']}",
        "--prev-outputs", f"typed={outputs_dir / KO.outputs_filename('typed', 2, profile='astra')}",
        "--prev-outputs", f"untyped={outputs_dir / KO.outputs_filename('untyped', 2, profile='astra')}",
        "--prev-summary", str(check_r2),
        "--out-dir", str(prompts_dir),
        "--db", str(inputs.db_path),
        "--tur1-prompts", str(inputs.tur1_prompts),
        "--advisories", str(inputs.advisories_dir),
        "--manifest", str(inputs.manifest_path),
        "--src", str(inputs.src_root),
        "--graphs", str(inputs.graphs_dir),
        "--paths-tsv", str(inputs.paths_tsv),
        "--candidates-tsv", str(inputs.candidates_tsv),
    ])
    assert rc_b3 == 0
    assert (prompts_dir / "w12-k3-typed-gpt-r3.prompts.jsonl").is_file()

    traj_dir = tmp_path / "traj_astra"
    rc_t = mod.main([
        "trajectory", "--profile", "astra", "--arm", "typed",
        "--round1", str(astra_rep1), "--round2", str(r2_reps["typed"]), "--round3", str(r3_reps["typed"]),
        "--out-dir", str(traj_dir),
    ])
    assert rc_t == 0
    traj_doc = json.loads((traj_dir / "trajectory_typed.json").read_text(encoding="utf-8"))
    assert traj_doc["experiments"] == ["w12-gpt-taint-v2-r1", "w12-k3-typed-gpt-r2", "w12-k3-typed-gpt-r3"]
    assert traj_doc["final_durable_fix"] == "3/3"


# ------------------------------------------- 3 & 4. check_outputs astra & length


def _setup_astra_r2_prompts(tmp_path: Path) -> tuple[R.RoundInputs, Path, Path]:
    classes = {"CVE-1": "durable_fix", "CVE-2": "official_exploit_failed", "CVE-3": "functional_regression"}
    inputs, _, astra_rep1 = _make_dual_profile_workspace(tmp_path, classes)
    prompts_dir = tmp_path / "prompts"
    for arm in R.ARMS:
        R.build_round(arm=arm, t=2, reports={1: astra_rep1}, inputs=inputs, out_dir=prompts_dir, count=_count, profile="astra")
    return inputs, astra_rep1, prompts_dir


def test_check_outputs_astra_happy_path_and_nullable_fields(tmp_path):
    _, r1_rep, prompts_dir = _setup_astra_r2_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_astra_outputs(
        prompts_dir,
        outputs_dir,
        2,
        overrides={
            "typed": {
                "CVE-2": {"system_fingerprint": "fp-123", "cost": 0.0825, "reasoning_tokens": 512},
                "CVE-3": {"system_fingerprint": None, "cost": None, "reasoning_tokens": None},
            },
        },
    )

    summary = KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports={"typed": r1_rep, "untyped": r1_rep}, profile="astra")
    assert summary["round"] == 2
    assert summary["env"] == {
        "model": KO.ASTRA_MODEL_NAME,
        "api_model": "openai/gpt-6.2-astra-2026",
        "served_provider": "OpenAI",
        "route": "openrouter",
    }
    assert summary["env_cross_checked"] is True
    for arm in R.ARMS:
        info = summary["arms"][arm]
        assert info["status"] == "ok"
        assert info["experiment"] == f"w12-k3-{arm}-gpt-r2"
        assert info["model"] == KO.ASTRA_MODEL_NAME
        assert info["api_model"] == "openai/gpt-6.2-astra-2026"
        assert info["served_provider"] == "OpenAI"
        assert info["route"] == "openrouter"
        assert "model_revision" not in info
        assert "vllm_version" not in info
        assert "torch_version" not in info


@pytest.mark.parametrize("bad_patch", [
    {"served_provider": "Azure"},
    {"route": "direct"},
    {"provider": "openai"},
    {"model": "gpt-4"},
    {"api_model": ""},
    {"temperature": 0.0},
    {"top_p": 1.0},
    {"seed": 0},
    {"max_tokens": 1536},
    {"max_completion_tokens": 1536},
    {"reasoning_effort": "high"},
    {"prompt_sha256": "0" * 64},
    {"cost": -0.01},
    {"reasoning_tokens": -1},
    {"retries": -1},
    {"request_id": ""},
])
def test_check_outputs_astra_rejects_invalid_fields(tmp_path, bad_patch):
    _, r1_rep, prompts_dir = _setup_astra_r2_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_astra_outputs(prompts_dir, outputs_dir, 2, overrides={"typed": {"CVE-2": bad_patch}})
    with pytest.raises(PipelineError):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports={"typed": r1_rep, "untyped": r1_rep}, profile="astra")


def test_check_outputs_astra_rejects_extra_and_missing_keys(tmp_path):
    _, r1_rep, prompts_dir = _setup_astra_r2_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    written = _write_astra_outputs(prompts_dir, outputs_dir, 2)
    opath = written["typed"]
    orig = [json.loads(ln) for ln in opath.read_text(encoding="utf-8").splitlines() if ln.strip()]

    # Fazla alan
    opath.write_text("\n".join(json.dumps(r) for r in [{**orig[0], "extra_field": 1}, *orig[1:]]) + "\n", encoding="utf-8")
    with pytest.raises(PipelineError, match="fazla alanlar"):
        KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports={"typed": r1_rep, "untyped": r1_rep}, profile="astra")

    # Eksik alan
    for missing_key in ("max_completion_tokens", "reasoning_effort", "request_id", "cost", "system_fingerprint"):
        row_missing = {k: v for k, v in orig[0].items() if k != missing_key}
        opath.write_text("\n".join(json.dumps(r) for r in [row_missing, *orig[1:]]) + "\n", encoding="utf-8")
        with pytest.raises(PipelineError, match=f"eksik alan {missing_key!r}"):
            KO.check_outputs(2, prompts_dir, outputs_dir, prev_reports={"typed": r1_rep, "untyped": r1_rep}, profile="astra")


def test_check_outputs_astra_round3_prev_summary_env_check(tmp_path):
    inputs, r1_rep, prompts_r2 = _setup_astra_r2_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    _write_astra_outputs(prompts_r2, outputs_dir, 2)
    r2_sum = tmp_path / "check_r2.json"
    KO.write_summary(
        KO.check_outputs(2, prompts_r2, outputs_dir, prev_reports={"typed": r1_rep, "untyped": r1_rep}, profile="astra"),
        r2_sum,
    )

    # Tur 2 raporları (yalnız typed aktif, untyped boş)
    files = {rel: _text(lines) for rel, lines in _SRC.items() if not rel.startswith("tests/")}
    alt_diff = response_to_patch(_ALT_RESP, files).diff
    conn = DB.connect(inputs.db_path)
    r2_reps: dict[str, Path] = {}
    try:
        for arm in R.ARMS:
            exp2 = R.experiment_name(arm, 2, profile="astra")
            exp2_id = DB.get_or_create_experiment(conn, exp2)
            rows = ["\t".join(F.VERDICT_COLUMNS)]
            for vid in ("CVE-2", "CVE-3"):
                gid = DB.log_generation(
                    conn, experiment_id=exp2_id, vuln_id=vid, model=KO.ASTRA_MODEL_NAME,
                    provider=KO.ASTRA_PROVIDER, prompt_version="v", raw_response=_ALT_RESP, patch_diff=alt_diff,
                )
                vc = "official_exploit_failed" if (arm == "typed" and vid == "CVE-2") else "durable_fix"
                orig = "plausible" if vc == "durable_fix" else "fail_exploit"
                st = "clean" if orig == "plausible" else "-"
                rows.append("\t".join([str(gid), exp2, vid, "1", orig, st, vc]))
            rp = tmp_path / f"r2_{arm}.tsv"
            rp.write_text("\n".join(rows) + "\n", encoding="utf-8")
            r2_reps[arm] = rp
        conn.commit()
    finally:
        conn.close()

    prompts_r3 = tmp_path / "prompts_r3"
    R.build_round(
        arm="typed", t=3, reports={1: r1_rep, 2: r2_reps["typed"]}, inputs=inputs, out_dir=prompts_r3, count=_count,
        prev_outputs={"typed": outputs_dir / KO.outputs_filename("typed", 2, profile="astra")},
        prev_summary=r2_sum, profile="astra",
    )
    R.build_round(
        arm="untyped", t=3, reports={1: r1_rep, 2: r2_reps["untyped"]}, inputs=inputs, out_dir=prompts_r3, count=_count,
        prev_outputs=None, prev_summary=r2_sum, profile="astra",
    )

    # Tur 3 api_model aynıysa geçer
    _write_astra_outputs(prompts_r3, outputs_dir, 3)
    s3 = KO.check_outputs(3, prompts_r3, outputs_dir, prev_reports=r2_reps, prev_summary=r2_sum, profile="astra")
    assert s3["prev_summary_env_checked"] is True
    assert s3["env"]["api_model"] == "openai/gpt-6.2-astra-2026"

    # Tur 3 api_model değişirse hata verir
    _write_astra_outputs(prompts_r3, outputs_dir, 3, overrides={"typed": {"CVE-2": {"api_model": "openai/gpt-6.2-astra-other"}}})
    with pytest.raises(PipelineError, match="api_model"):
        KO.check_outputs(3, prompts_r3, outputs_dir, prev_reports=r2_reps, prev_summary=r2_sum, profile="astra")


def test_check_outputs_length_below_max_tokens_allowed_in_astra_rejected_in_h9(tmp_path):
    # Astra: finish_reason='length' + completion_tokens < max_tokens kabul edilir ve sayılır
    _, r1_rep, prompts_astra = _setup_astra_r2_prompts(tmp_path / "astra")
    out_astra = tmp_path / "astra" / "outputs"
    _write_astra_outputs(
        prompts_astra,
        out_astra,
        2,
        overrides={"typed": {"CVE-2": {"finish_reason": "length", "completion_tokens": 1200}}},
    )
    summary_astra = KO.check_outputs(
        2, prompts_astra, out_astra, prev_reports={"typed": r1_rep, "untyped": r1_rep}, profile="astra"
    )
    assert summary_astra["arms"]["typed"]["finish_length"] == 1
    assert summary_astra["arms"]["typed"]["finish_length_vuln_ids"] == ["CVE-2"]
    assert summary_astra["arms"]["typed"]["finish_reason_counts"] == {"length": 1, "stop": 1}  # CVE-1 Tur 1 durable_fix, aktif 2

    # H9: finish_reason='length' + completion_tokens < max_tokens reddedilir
    inputs_h9, h9_rep1, _ = _make_dual_profile_workspace(
        tmp_path / "h9",
        {"CVE-1": "durable_fix", "CVE-2": "official_exploit_failed", "CVE-3": "functional_regression"},
    )
    prompts_h9 = tmp_path / "h9" / "prompts"
    out_h9 = tmp_path / "h9" / "outputs"
    out_h9.mkdir(parents=True)
    for arm in R.ARMS:
        R.build_round(arm=arm, t=2, reports={1: h9_rep1}, inputs=inputs_h9, out_dir=prompts_h9, count=_count, profile="h9")
        rows = [json.loads(ln) for ln in (prompts_h9 / R.prompts_filename(arm, 2, profile="h9")).read_text(encoding="utf-8").splitlines()]
        recs = []
        for pr in rows:
            is_len = arm == "typed" and pr["vuln_id"] == "CVE-2"
            rec = {
                "vuln_id": pr["vuln_id"], "sample_idx": 0, "model": KO.MODEL_NAME, "model_revision": "rev",
                "provider": KO.PROVIDER, "prompt_version": pr["prompt_version"],
                "context_strategy": pr["context_strategy"], "context": pr["context"],
                "prompt_sha256": KO.prompt_sha256(pr), "temperature": 0.0, "top_p": 1.0,
                "max_tokens": pr["max_new_tokens"], "seed": 0, "vllm_version": KO.EXPECTED_VLLM,
                "torch_version": "2.5.1", "prompt_tokens": pr["est_prompt_tokens"],
                "completion_tokens": 12 if is_len else 20,
                "finish_reason": "length" if is_len else "stop",
                "batch_wall_s": 1.0, "batch_size": len(rows), "response": _ALT_RESP,
                **{k: pr[k] for k in KO.RECORD_FIELDS},
            }
            recs.append(rec)
        (out_h9 / KO.outputs_filename(arm, 2, profile="h9")).write_text(
            "".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8"
        )
    with pytest.raises(PipelineError, match="finish_reason='length' ama completion_tokens=12 != max_tokens=1536"):
        KO.check_outputs(2, prompts_h9, out_h9, prev_reports={"typed": h9_rep1, "untyped": h9_rep1}, profile="h9")


# ------------------------------------------- 5. Pipeline (w12-k3- & özet)


def test_pipeline_astra_requires_check_summary_and_rejects_profile_mismatch(tmp_path):
    inputs, r1_rep, prompts_dir = _setup_astra_r2_prompts(tmp_path)
    outputs_dir = tmp_path / "outputs"
    written = _write_astra_outputs(prompts_dir, outputs_dir, 2)
    astra_prompts = prompts_dir / R.prompts_filename("typed", 2, profile="astra")
    astra_out = written["typed"]

    # 1) w12-k3-typed-gpt-r2 replay --check-summary olmadan -> PipelineError
    db1 = tmp_path / "db1.db"
    DB.connect(db1).close()
    runs1 = tmp_path / "runs1"
    with pytest.raises(PipelineError, match="check_summary"):
        P.generate_patches(
            astra_prompts,
            OfflineReplayGenerator(astra_out, strict_match=True),
            db_path=db1,
            experiment="w12-k3-typed-gpt-r2",
            manifest_path=inputs.manifest_path,
            src_root=inputs.src_root,
            runs_dir=runs1,
            check_summary=None,
        )
    conn = DB.connect(db1)
    try:
        assert conn.execute("SELECT COUNT(*) FROM experiments").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM generations").fetchone()[0] == 0
    finally:
        conn.close()
    assert not runs1.exists()

    # 2) Yanlış profil adı uyuşmazlığı -> PipelineError
    # 2a) Astra istemi + H9 deney adı
    with pytest.raises(PipelineError, match="uyusmuyor"):
        P.generate_patches(
            astra_prompts,
            MockGenerator({("CVE-2", 0): _ALT_RESP, ("CVE-3", 0): _ALT_RESP}),
            db_path=db1,
            experiment="w9-k3-typed-t0-r2",
            manifest_path=inputs.manifest_path,
            src_root=inputs.src_root,
            runs_dir=tmp_path / "runs_mismatch_a",
        )
    # 2b) w12-k3- öneki ama yanlış kalıp (-t0- yerine -gpt- olmalı)
    bad_rows = [
        {**json.loads(ln), "experiment": "w12-k3-typed-t0-r2"}
        for ln in astra_prompts.read_text(encoding="utf-8").splitlines() if ln.strip()
    ]
    bad_prompts = tmp_path / "bad_template.prompts.jsonl"
    bad_prompts.write_text("\n".join(json.dumps(r) for r in bad_rows) + "\n", encoding="utf-8")
    with pytest.raises(PipelineError, match="deney adi uyusmazligi"):
        P.generate_patches(
            bad_prompts,
            MockGenerator({("CVE-2", 0): _ALT_RESP, ("CVE-3", 0): _ALT_RESP}),
            db_path=db1,
            experiment="w12-k3-typed-t0-r2",
            manifest_path=inputs.manifest_path,
            src_root=inputs.src_root,
            runs_dir=tmp_path / "runs_mismatch_b",
        )

    # 3) _validate_check_summary astra özetini kabul eder (ve h9 env özetini astra'da reddeder)
    sum_path = tmp_path / "check_r2_astra.json"
    summary_doc = KO.check_outputs(
        2, prompts_dir, outputs_dir, prev_reports={"typed": r1_rep, "untyped": r1_rep}, profile="astra"
    )
    KO.write_summary(summary_doc, sum_path)
    res = P.generate_patches(
        astra_prompts,
        MockGenerator({("CVE-2", 0): _ALT_RESP, ("CVE-3", 0): _ALT_RESP}),
        db_path=db1,
        experiment="w12-k3-typed-gpt-r2",
        manifest_path=inputs.manifest_path,
        src_root=inputs.src_root,
        runs_dir=tmp_path / "runs_ok",
        check_summary=sum_path,
    )
    assert res.n_generated == 2

    bad_env_sum = tmp_path / "bad_env_sum.json"
    bad_doc = json.loads(json.dumps(summary_doc))
    bad_doc["env"] = {"model": KO.MODEL_NAME, "model_revision": "r", "vllm_version": "0.34.0", "torch_version": "2"}
    KO.write_summary(bad_doc, bad_env_sum)
    with pytest.raises(PipelineError, match="astra profiliyle uyusmuyor"):
        P.generate_patches(
            astra_prompts,
            MockGenerator({("CVE-2", 0): _ALT_RESP, ("CVE-3", 0): _ALT_RESP}),
            db_path=tmp_path / "db2.db",
            experiment="w12-k3-typed-gpt-r2",
            manifest_path=inputs.manifest_path,
            src_root=inputs.src_root,
            runs_dir=tmp_path / "runs_bad_env",
            check_summary=bad_env_sum,
        )


# ------------------------------------------- 6. check_rq4_inputs --profile astra


def _render_astra_criteria(sec2_inputs: dict[str, str], *, heading: str = "## 2. Örnek Kümesi ve Ortak Tur 1") -> str:
    lines = [
        "# RQ4 Astra Kolu",
        "",
        heading,
        "",
        "- **Örnek kümesi:** H9 Bölüm 2 ile aynı: `variant_set` `13b4e5d2…`.",
        "- **Sabit girdiler:** H9 Bölüm 2 özetleri geçerlidir.",
    ]
    for rel, sha in sec2_inputs.items():
        lines.append(f"  - `{rel}`: `{sha}`")
    lines.extend(["", "## 3. Model", ""])
    return "\n".join(lines) + "\n"


def _setup_fake_astra_repo(root: Path, mod, monkeypatch) -> dict[str, str]:
    contents = {
        "data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl": b'{"vuln_id":"CVE-1"}\n',
        "data/src/manifest.tsv": b"vuln_id\tpath\nCVE-1\ta.py\n",
        "data/graphs/summary.tsv": b"vuln_id\tn_nodes\nCVE-1\t3\n",
        "data/variants/accepted/manifest.json": b'{"synthetic_test_only": true}\n',
        "data/tokenizer/tokenizer.json": b'{"synthetic_tokenizer": true}\n',
        "data/results/mvp/w12-gpt-taint-v2-r1/report/patches.tsv": b"gen_id\tverdict_class\n1\tdurable_fix\n",
        "data/results/mvp/w12-gpt-taint-v2-r1/out/meta.tsv": b"key\tvalue\noracle_version\tv2.1\n",
        "data/outputs/outputs_w12-gpt-taint-v2-r1.jsonl": b'{"vuln_id":"CVE-1","response":"ok"}\n',
    }
    expected: dict[str, str] = {}
    for rel, payload in contents.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(payload)
        expected[rel] = _sha256_bytes(payload)

    meta_p = root / mod.ASTRA_TUR1_REPORT_META_PATH
    meta_p.parent.mkdir(parents=True, exist_ok=True)
    meta_p.write_bytes(
        f"key\tvalue\noracle_version\t{mod.EXPECTED_ORACLE_VERSION}\nvariant_set\t{mod.EXPECTED_VARIANT_SET}\n".encode("utf-8")
    )

    sec2 = {k: expected[k] for k in mod.ASTRA_SECTION2_KEYS}
    criteria_bytes = _render_astra_criteria(sec2).encode("utf-8")
    criteria_p = root / mod.ASTRA_CRITERIA_PATH
    criteria_p.parent.mkdir(parents=True, exist_ok=True)
    criteria_p.write_bytes(criteria_bytes)

    monkeypatch.setattr(mod, "ASTRA_EXPECTED_INPUTS", expected)
    monkeypatch.setattr(mod, "ASTRA_CRITERIA_SHA256", _sha256_bytes(criteria_bytes))
    return expected


def test_check_rq4_inputs_astra_happy_corrupt_drift_and_git(tmp_path, monkeypatch, capsys):
    mod = _load_script("check_rq4_inputs")
    expected = _setup_fake_astra_repo(tmp_path, mod, monkeypatch)

    # 1) Mutlu yol
    rc = mod.main(["--profile", "astra", "--root", str(tmp_path)])
    lines = capsys.readouterr().out.strip().splitlines()
    assert rc == 0
    assert "OK data/results/rq4_astra/CRITERIA.md" in lines
    assert "OK data/results/rq4_astra/CRITERIA.md#bolum2" in lines
    for rel in expected:
        assert f"OK {rel}" in lines
    assert "OK data/results/mvp/w12-gpt-taint-v2-r1/report/meta.tsv#variant_set" in lines
    assert "OK data/results/mvp/w12-gpt-taint-v2-r1/report/meta.tsv#oracle_version" in lines
    assert lines[-1] == "OK rq4 girdileri: 12/12 (atlanan: 2: cve_58438, git)"

    # 2) Bir SHA bozulursa çıkış 1
    out_jsonl = tmp_path / "data/outputs/outputs_w12-gpt-taint-v2-r1.jsonl"
    orig_bytes = out_jsonl.read_bytes()
    out_jsonl.write_bytes(orig_bytes + b"\n")
    rc_bad = mod.main(["--profile", "astra", "--root", str(tmp_path)])
    lines_bad = capsys.readouterr().out.strip().splitlines()
    assert rc_bad == 1
    assert any(ln.startswith("HATA data/outputs/outputs_w12-gpt-taint-v2-r1.jsonl:") for ln in lines_bad)
    assert lines_bad[-1] == "HATA: 1 uyusmazlik (atlanan: 2: cve_58438, git)"
    out_jsonl.write_bytes(orig_bytes)

    # 3) --check-git astra'da da çalışır
    monkeypatch.setattr(
        mod.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, stdout="", stderr=""),
    )
    rc_git = mod.main(["--profile", "astra", "--root", str(tmp_path), "--check-git"])
    lines_git = capsys.readouterr().out.strip().splitlines()
    assert rc_git == 0
    assert "OK git" in lines_git
    assert lines_git[-1] == "OK rq4 girdileri: 13/13 (atlanan: 1: cve_58438)"

    # 4) CRITERIA Bölüm 2 kayması -> çıkış 1
    drifted = {k: expected[k] for k in mod.ASTRA_SECTION2_KEYS}
    drifted["data/outputs/outputs_w12-gpt-taint-v2-r1.jsonl"] = "0" * 64
    new_bytes = _render_astra_criteria(drifted).encode("utf-8")
    (tmp_path / mod.ASTRA_CRITERIA_PATH).write_bytes(new_bytes)
    monkeypatch.setattr(mod, "ASTRA_CRITERIA_SHA256", _sha256_bytes(new_bytes))
    rc_drift = mod.main(["--profile", "astra", "--root", str(tmp_path)])
    lines_drift = capsys.readouterr().out.strip().splitlines()
    assert rc_drift == 1
    assert any(ln.startswith("HATA data/results/rq4_astra/CRITERIA.md#bolum2:") for ln in lines_drift)


def test_real_repo_astra_criteria_matches_constants():
    """Gerçek depoda yalnız data/results/rq4_astra/CRITERIA.md okunur; data/outputs vb. açılmaz."""
    mod = _load_script("check_rq4_inputs")
    criteria_file = ROOT / mod.ASTRA_CRITERIA_PATH
    if not criteria_file.is_file():
        pytest.skip("data/results/rq4_astra/CRITERIA.md bulunamadı")
    raw = criteria_file.read_bytes()
    assert _sha256_bytes(raw) == mod.ASTRA_CRITERIA_SHA256
    parsed_inputs, parsed_vset = mod.parse_criteria_section2(raw.decode("utf-8"))
    assert parsed_inputs == {k: mod.ASTRA_EXPECTED_INPUTS[k] for k in mod.ASTRA_SECTION2_KEYS}
    assert parsed_vset is None
    drift_item, _ = mod._check_criteria_drift(criteria_file, profile="astra")
    assert drift_item.ok


# ------------------------------------------- 7. Kural 1 AST & sütun sızdırmazlığı


def test_rule1_astra_modules_no_variant_reads_and_load_round_rows_drops_variant_cols(tmp_path):
    # AST denetimi: repair_loop, k3_outputs, run_repair_loop varyant yolları ve sütunları okumaz
    forbidden_cols = ("payload_expr", "pgs", "pgs_x", "n_defended", "n_accepted", "eval.log", "run.log", "is_test=1")
    for path in (
        ROOT / "aegis" / "repair_loop.py",
        ROOT / "aegis" / "k3_outputs.py",
        ROOT / "scripts" / "run_repair_loop.py",
    ):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        strings = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
        names = [n.id for n in ast.walk(tree) if isinstance(n, ast.Name)]
        names += [n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)]
        for tok in (*forbidden_cols, "data/variants", "variants/", "pv/", "oracle_kind", "evaluations"):
            assert not any(tok in s for s in strings), f"{path.name}: {tok}"
            assert tok not in names, f"{path.name}: {tok}"

    # Astra Tur 1 patches.tsv benzeri satırda varyant sütunları bellekten dışlanır
    rep = tmp_path / "astra_patches.tsv"
    rep.write_text(
        "gen_id\texperiment\tvuln_id\tattempt\toriginal_decision\tpgs\tpgs_x\tn_defended\tn_accepted\tstatic_decision\tverdict_class\n"
        "101\tw12-gpt-taint-v2-r1\tCVE-1\t1\tplausible\t0.5\t0.5\t1\t2\tclean\tvariant_exploit_failed\n",
        encoding="utf-8",
    )
    rows = R.load_round_rows(rep)
    assert len(rows) == 1
    assert tuple(rows[0]) == F.VERDICT_COLUMNS
    for col in ("pgs", "pgs_x", "n_defended", "n_accepted"):
        assert col not in rows[0]
