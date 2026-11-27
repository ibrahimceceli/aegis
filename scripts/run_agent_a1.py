"""Hafta 10 A1 salt-okunur kesif ajani ve cikti dogrulama CLI (dry-run, check-outputs, build-prompts).

Kullanim ornekleri:
    python scripts/run_agent_a1.py dry-run
    python scripts/run_agent_a1.py build-prompts --out data/prompts/aegis_agent_a1_v1.jsonl
    python scripts/run_agent_a1.py check-outputs --outputs-dir data/outputs --prompts-dir data/prompts --arms w10-loc-naive-t0,w10-agent-a1-t0 --out data/results/rq2_rq3/check_outputs.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Any, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import agent_a1 as A1  # noqa: E402
from aegis import pipeline as PL  # noqa: E402
from aegis.generator import OfflineReplayGenerator  # noqa: E402
from aegis.pipeline import PipelineError  # noqa: E402


def _text(lines: Sequence[str]) -> str:
    return "\n".join(lines) + "\n"


def _dry_count_text(s: str) -> int:
    return len(s.split())


def _write_dry_fixture(root: Path) -> dict[str, Any]:
    """Tamamen gecici dizinde sentetik repo, manifest, advisory ve is_test=1 tuzak dosyasi kurar."""
    src_root = root / "src"
    adv_dir = root / "advisories"
    adv_dir.mkdir(parents=True, exist_ok=True)

    cases = [
        ("CVE-DRY-A1-01", "explore_early_patch"),
        ("CVE-DRY-A1-02", "forbidden_then_patch"),
        ("CVE-DRY-A1-03", "forced_step8_patch"),
        ("CVE-DRY-A1-04", "compaction_then_patch"),
    ]

    app_lines = [
        "import html",
        "",
        "def helper(x):",
        "    return x",
        "",
        "def render(user_input):",
        "    return user_input",
    ]
    filler_lines = [f"pad_{i} = 'token_{i} ' * 20" for i in range(1, 61)]
    test_lines = ["def test_secret():", "    assert True"]

    manifest_lines = ["vuln_id\tpath\tsha256\tn_lines\tis_test\tis_vendor"]
    for vid, _ in cases:
        files_spec = {
            "pkg/app.py": _text(app_lines),
            "pkg/big.py": _text(filler_lines),
            "tests/test_app.py": _text(test_lines),
        }
        for rel, content in files_spec.items():
            p = src_root / vid / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            blob = content.encode("utf-8")
            p.write_bytes(blob)
            sha = hashlib.sha256(blob).hexdigest()
            is_test = "1" if rel.startswith("tests/") else "0"
            n_lines = len(content.splitlines())
            manifest_lines.append(f"{vid}\t{rel}\t{sha}\t{n_lines}\t{is_test}\t0")

        (adv_dir / f"{vid}.json").write_text(
            json.dumps(
                {
                    "summary": f"Unsanitized output in {vid}.",
                    "database_specific": {"cwe_ids": ["CWE-79"]},
                },
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
            newline="\n",
        )

    manifest_path = src_root / "manifest.tsv"
    manifest_path.write_text("\n".join(manifest_lines) + "\n", encoding="utf-8", newline="\n")
    usable_path = root / "usable.txt"
    usable_path.write_text("\n".join(vid for vid, _ in cases) + "\n", encoding="utf-8", newline="\n")
    return {
        "cases": cases,
        "src_root": src_root,
        "manifest_path": manifest_path,
        "advisories_dir": adv_dir,
        "usable_path": usable_path,
    }


def _make_dry_generator(
    vid: str,
    mode: str,
    count_fn: A1.MessageCountFn,
    *,
    allow_bare_json: bool = False,
) -> A1.StepGenerateFn:
    patch_text = (
        "### FILE: pkg/app.py\n"
        "<<<<<<< SEARCH\n"
        "def render(user_input):\n"
        "    return user_input\n"
        "=======\n"
        "def render(user_input):\n"
        "    return html.escape(user_input)\n"
        ">>>>>>> REPLACE\n"
    )
    step_idx = {"n": 0}

    def _wrap_call(payload: str) -> str:
        return payload if allow_bare_json else f"<tool_call>{payload}</tool_call>"

    def _gen(messages: list[dict[str, str]], max_tokens: int) -> A1.StepCompletion:
        del max_tokens
        step_idx["n"] += 1
        t = step_idx["n"]
        pt = count_fn(messages)
        if mode == "explore_early_patch":
            if t == 1:
                txt = _wrap_call('{"name": "list_files", "arguments": {}}')
            elif t == 2:
                txt = _wrap_call('{"name": "search_code", "arguments": {"query": "def render"}}')
            elif t == 3:
                txt = '<tool_call>{"name": "read_file", "arguments": {"path": "pkg/app.py", "start_line": 1, "end_line": 10}}</tool_call>'
            else:
                txt = patch_text
        elif mode == "forbidden_then_patch":
            if t == 1:
                txt = _wrap_call('{"name": "read_file", "arguments": {"path": "tests/test_app.py", "start_line": 1, "end_line": 5}}')
            elif t == 2:
                txt = '<tool_call>{"name": "read_file", "arguments": {"path": "../secret.py", "start_line": 1, "end_line": 5}}</tool_call>'
            elif t == 3:
                txt = _wrap_call('{"name": "read_file", "arguments": {"path": "pkg/app.py", "start_line": 5, "end_line": 7}}')
            else:
                txt = patch_text
        elif mode == "forced_step8_patch":
            if t <= 7:
                txt = _wrap_call(
                    '{"name": "read_file", "arguments": '
                    f'{{"path": "pkg/app.py", "start_line": {t}, "end_line": {t}}}}}'
                )
            else:
                if A1.FORCED_FINAL_INSTRUCTION not in messages[-1]["content"]:
                    raise A1.A1Error(f"{vid}: t=8 zorunlu yama yonergesi eksik")
                txt = patch_text
        elif mode == "compaction_then_patch":
            if t <= 6:
                txt = _wrap_call('{"name": "read_file", "arguments": {"path": "pkg/big.py", "start_line": 1, "end_line": 60}}')
            else:
                txt = patch_text
        else:
            raise AssertionError(f"bilinmeyen dry-run kipi: {mode}")

        return A1.StepCompletion(
            text=txt,
            completion_tokens=len(txt.split()),
            finish_reason="stop",
            prompt_tokens=pt,
        )

    return _gen


def _run_dry_once(root: Path, *, allow_bare_json: bool = False) -> dict[str, Any]:
    fx = _write_dry_fixture(root)
    count_fn = A1.wrap_text_counter(_dry_count_text, template_overhead=10)
    experiment = A1.EXPERIMENT_NAME_P2 if allow_bare_json else A1.EXPERIMENT_NAME
    prompts_path = root / "a1_prompts.jsonl"
    outputs_path = root / f"outputs_{experiment}.jsonl"

    prompt_lines: list[str] = []
    output_lines: list[str] = []
    records_by_vid: dict[str, dict[str, Any]] = {}
    for vid, mode in fx["cases"]:
        cwes, summary = A1.load_advisory_info(vid, fx["advisories_dir"])
        repo = A1.A1SourceRepo.from_manifest(vid, fx["manifest_path"], fx["src_root"])
        if "tests/test_app.py" in repo.files:
            raise A1.A1Error(f"{vid}: is_test=1 dosyasi A1SourceRepo icine sizdi")
        if repo.read_file("tests/test_app.py", 1, 5) != A1.FORBIDDEN_PATH_ERROR:
            raise A1.A1Error(f"{vid}: is_test=1 dosyasi reddedilmedi")

        prompt_lines.append(
            json.dumps(A1.build_a1_prompt_record(vid, cwes, summary), ensure_ascii=False, sort_keys=True)
        )

        # compaction_then_patch kipi icin daha dar context_len ile sikistirma yolunu tetikle
        ctx_len = 2200 if mode == "compaction_then_patch" else A1.CONTEXT_LEN
        max_new = 512 if mode == "compaction_then_patch" else A1.MAX_NEW_TOKENS
        rec = A1.run_agent_a1(
            vuln_id=vid,
            cwes=cwes,
            summary=summary,
            repo=repo,
            generate_fn=_make_dry_generator(vid, mode, count_fn, allow_bare_json=allow_bare_json),
            count=count_fn,
            model=A1.MODEL_NAME,
            model_revision="dry-rev-0001",
            vllm_version=A1.EXPECTED_VLLM_VERSION,
            torch_version="2.4.0+dry",
            provider=A1.DEFAULT_PROVIDER,
            context_len=ctx_len,
            max_new_tokens=max_new,
            measure_latency=False,
            allow_bare_json=allow_bare_json,
        )
        A1._validate_a1_trajectory(rec, f"dry:{vid}", vid, allow_bare_json=allow_bare_json)
        records_by_vid[vid] = rec
        output_lines.append(json.dumps(rec, ensure_ascii=False, sort_keys=True))

    if records_by_vid["CVE-DRY-A1-02"]["n_forbidden_path_attempts"] != 2:
        raise A1.A1Error("dry-run yasakli yol sayaci beklenen 2 degerini vermedi")
    if records_by_vid["CVE-DRY-A1-03"]["n_agent_steps"] != 8 or records_by_vid["CVE-DRY-A1-03"]["n_tool_calls"] != 7:
        raise A1.A1Error("dry-run t=8 zorunlu sonlandirma sayaclari hatali")
    if records_by_vid["CVE-DRY-A1-04"]["context_compacted"] < 1:
        raise A1.A1Error("dry-run baglam sikistirma tetiklenmedi")
    if allow_bare_json:
        total_bare = sum(r["n_bare_json_tool_calls"] for r in records_by_vid.values())
        if total_bare < 1:
            raise A1.A1Error("dry-run --p2 bare_json sayaci sifir kaldi")

    prompts_path.write_text("\n".join(prompt_lines) + "\n", encoding="utf-8", newline="\n")
    outputs_path.write_text("\n".join(output_lines) + "\n", encoding="utf-8", newline="\n")

    db_path = root / "dry.db"
    runs_dir = root / "runs"
    stage_dir = root / "stage"

    prep = PL.prepare_prompts(prompts_path, manifest_path=fx["manifest_path"])
    gen_res = PL.generate_patches(
        prompts_path,
        OfflineReplayGenerator(outputs_path),
        db_path=db_path,
        experiment=experiment,
        manifest_path=fx["manifest_path"],
        src_root=fx["src_root"],
        runs_dir=runs_dir,
        oracle_version="v2.1",
    )
    if gen_res.n_patch_ready != len(fx["cases"]) or gen_res.n_edit_fail != 0:
        raise A1.A1Error(
            f"dry-run replay beklenmeyen sonuc: patch_ready={gen_res.n_patch_ready}, edit_fail={gen_res.n_edit_fail}"
        )
    stage_res = PL.stage_eval(
        db_path=db_path,
        experiment=experiment,
        stage_dir=stage_dir,
        oracle_version="v2.1",
    )
    if stage_res.n_jobs != len(fx["cases"]):
        raise A1.A1Error(f"dry-run stage is sayisi hatali: {stage_res.n_jobs}")

    artifacts: dict[str, bytes] = {
        "a1_prompts.jsonl": prompts_path.read_bytes(),
        outputs_path.name: outputs_path.read_bytes(),
        "tolerance.tsv": (runs_dir / experiment / "tolerance.tsv").read_bytes(),
        "jobs.tsv": stage_res.jobs_tsv.read_bytes(),
        "stage_meta.tsv": stage_res.stage_meta_tsv.read_bytes(),
    }
    for dp in sorted(gen_res.diff_paths):
        rel = dp.relative_to(runs_dir).as_posix()
        artifacts[rel] = dp.read_bytes()

    res_dict: dict[str, Any] = {
        "artifacts": artifacts,
        "n_prompts": prep.n_prompts,
        "n_patch_ready": gen_res.n_patch_ready,
        "n_jobs": stage_res.n_jobs,
        "compacted": records_by_vid["CVE-DRY-A1-04"]["context_compacted"],
        "forbidden_attempts": records_by_vid["CVE-DRY-A1-02"]["n_forbidden_path_attempts"],
    }
    if allow_bare_json:
        res_dict["n_bare_json_tool_calls"] = sum(
            r["n_bare_json_tool_calls"] for r in records_by_vid.values()
        )
    return res_dict


def run_dry_run(*, allow_bare_json: bool = False) -> dict[str, Any]:
    """Iki ayri TemporaryDirectory'de sentetik A1 + replay kosusu; ciktilar bayt bayt ozdes olmali."""
    with tempfile.TemporaryDirectory(prefix="aegis-a1-dry-a-") as a, \
            tempfile.TemporaryDirectory(prefix="aegis-a1-dry-b-") as b:
        ra = _run_dry_once(Path(a), allow_bare_json=allow_bare_json)
        rb = _run_dry_once(Path(b), allow_bare_json=allow_bare_json)

    if sorted(ra["artifacts"]) != sorted(rb["artifacts"]):
        raise A1.A1Error("dry-run determinizm hatasi: artifact kumeleri farkli")
    for name in sorted(ra["artifacts"]):
        if ra["artifacts"][name] != rb["artifacts"][name]:
            raise A1.A1Error(f"dry-run determinizm hatasi: {name} farkli")

    summary: dict[str, Any] = {
        "status": "ok",
        "artifacts": sorted(ra["artifacts"]),
        "n_prompts": ra["n_prompts"],
        "n_patch_ready": ra["n_patch_ready"],
        "n_jobs": ra["n_jobs"],
        "compacted_events": ra["compacted"],
        "forbidden_attempts_caught": ra["forbidden_attempts"],
    }
    if allow_bare_json:
        summary["experiment"] = A1.EXPERIMENT_NAME_P2
        summary["n_bare_json_tool_calls"] = ra["n_bare_json_tool_calls"]
    return summary


def build_a1_prompts_file(
    *,
    usable32_path: Path,
    advisories_dir: Path,
    out_path: Path,
) -> tuple[int, str]:
    """`usable32.txt` icin `OfflineReplayGenerator` / `pipeline.prepare` uyumlu A1 baslangic istem JSONL yazar."""
    vids = A1.load_usable_ids(usable32_path)
    lines: list[str] = []
    for vid in vids:
        cwes, summary = A1.load_advisory_info(vid, advisories_dir)
        rec = A1.build_a1_prompt_record(vid, cwes, summary)
        lines.append(json.dumps(rec, ensure_ascii=False))
    payload = ("\n".join(lines) + "\n").encode("utf-8")
    A1._write_atomic(out_path, payload)
    return len(vids), hashlib.sha256(payload).hexdigest()


def _parse_arms(raw: str) -> list[str]:
    arms = [part.strip() for part in raw.split(",") if part.strip()]
    if not arms:
        raise A1.A1ValidationError("--arms bos olamaz")
    return arms


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)

    p_dry = sub.add_parser("dry-run", help="Sentetik repo + sahte model + gecici dizin replay kuru kosusu")
    p_dry.add_argument("--p2", action="store_true", help="A1 -p2 bare-JSON tolerans modunu sina")

    p_bp = sub.add_parser("build-prompts", help="usable32 icin OfflineReplay uyumlu A1 baslangic istem JSONL yaz")
    p_bp.add_argument("--usable32", type=Path, default=ROOT / "data" / "scan" / "usable32.txt")
    p_bp.add_argument("--advisories-dir", type=Path, default=ROOT / "data" / "advisories")
    p_bp.add_argument("--out", type=Path, required=True)

    p_co = sub.add_parser("check-outputs", help="Week 10 naive, w10-agent-a1-t0 ve w10-agent-a1-t0-p2 Kaggle ciktilarini denetle")
    p_co.add_argument("--outputs-dir", type=Path, default=ROOT / "data" / "outputs")
    p_co.add_argument("--prompts-dir", type=Path, default=ROOT / "data" / "prompts")
    p_co.add_argument("--usable32", type=Path, default=ROOT / "data" / "scan" / "usable32.txt")
    p_co.add_argument(
        "--arms",
        default="w10-loc-naive-t0,w10-agent-a1-t0",
        help="Virgulle ayrilmis Week 10 kollari (w10-loc-naive-t0, w10-taint-naive-t0, w10-agent-a1-t0, w10-agent-a1-t0-p2)",
    )
    p_co.add_argument("--out", type=Path, default=None)
    p_co.add_argument("--overwrite", action="store_true")
    p_co.add_argument("--allow-env-mismatch", action="store_true")
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "dry-run":
            res = run_dry_run(allow_bare_json=args.p2)
            print(json.dumps(res, indent=2, sort_keys=True, ensure_ascii=False))
            print("OK dry-run: iki kosu bayt bayt ayni")
            return 0

        if args.command == "build-prompts":
            n, sha = build_a1_prompts_file(
                usable32_path=args.usable32,
                advisories_dir=args.advisories_dir,
                out_path=args.out,
            )
            print(f"OK build-prompts: n={n}, sha256={sha} -> {args.out}")
            return 0

        if args.command == "check-outputs":
            arms = _parse_arms(args.arms)
            summary = A1.check_week10_outputs(
                outputs_dir=args.outputs_dir,
                usable32_path=args.usable32,
                prompts_dir=args.prompts_dir,
                arms=arms,
                require_env_match=not args.allow_env_mismatch,
            )
            if args.out is not None and not args.overwrite and (args.out.exists() or args.out.is_symlink()):
                raise A1.A1ValidationError(f"--out zaten var: {args.out}; eski ozet korunur")
            if args.out is not None:
                A1.write_week10_check_summary(summary, args.out)
            for line in A1.format_week10_check_lines(summary):
                print(line)
            return 0
    except (A1.A1Error, PipelineError, OSError, ValueError, sqlite3.Error) as exc:
        print(f"HATA: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    raise AssertionError(f"bilinmeyen komut: {args.command}")


if __name__ == "__main__":
    raise SystemExit(main())
