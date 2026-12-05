"""Hafta 9 K3 onarım döngüsü CLI (build-round, trajectory, dry-run).

Sözleşme: data/results/rq4/CRITERIA.md Bölüm 3 ve 5.1. Bu betik varyant verisi, değerlendirme
tablosu ya da konteyner günlüğü okumaz; yalnız 7 karar sütununu, salt okunur DB üretimlerini,
statik kayıtları ve Tur 1 istem alanlarını kullanır (aegis/repair_loop.py).

Kullanım örnekleri:
    python scripts/run_repair_loop.py dry-run
    python scripts/run_repair_loop.py build-round --round 2 \
        --static-dir data/results/mvp/w8-taint-v2-t0-p2/out/static --out-dir data/prompts/k3
    python scripts/run_repair_loop.py build-round --round 3 \
        --report2 typed=data/results/mvp/w9-k3-typed-t0-r2/report/patches.tsv \
        --report2 untyped=data/results/mvp/w9-k3-untyped-t0-r2/report/patches.tsv \
        --prev-outputs typed=data/outputs/outputs_w9-k3-typed-t0-r2.jsonl \
        --prev-outputs untyped=data/outputs/outputs_w9-k3-untyped-t0-r2.jsonl \
        --prev-summary data/results/rq4/check_r2.json \
        --static-dir typed=data/results/mvp/w9-k3-typed-t0-r2/out/static \
        --static-dir untyped=data/results/mvp/w9-k3-untyped-t0-r2/out/static --out-dir data/prompts/k3
    python scripts/run_repair_loop.py trajectory --arm typed \
        --round1 .../patches.tsv --round2 .../patches.tsv --round3 .../patches.tsv --out-dir data/results/rq4
    python scripts/run_repair_loop.py check-outputs --round 2 \
        --prompts-dir data/prompts/k3 --outputs-dir data/outputs --out data/results/rq4/check_r2.json
    python scripts/run_repair_loop.py build-round --profile astra --round 2 \
        --static-dir data/results/mvp/w12-gpt-taint-v2-r1/out/static --out-dir data/prompts/k3_astra
    python scripts/run_repair_loop.py check-outputs --profile astra --round 2 \
        --prompts-dir data/prompts/k3_astra --outputs-dir data/outputs --out data/results/rq4_astra/check_r2.json
    python scripts/run_repair_loop.py trajectory --profile astra --arm typed \
        --round1 data/results/mvp/w12-gpt-taint-v2-r1/report/patches.tsv \
        --round2 .../patches.tsv --round3 .../patches.tsv --out-dir data/results/rq4_astra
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

from aegis import db as DB  # noqa: E402
from aegis import feedback as F  # noqa: E402
from aegis import k3_outputs as KO  # noqa: E402
from aegis import pipeline as PL  # noqa: E402
from aegis import prompting as P  # noqa: E402
from aegis import repair_loop as R  # noqa: E402
from aegis.generator import MockGenerator, response_to_patch  # noqa: E402
from aegis.pipeline import PipelineError  # noqa: E402

TUR1_DIR = ROOT / "data" / "results" / "mvp" / R.TUR1_EXPERIMENT
PROFILE_CHOICES: tuple[str, ...] = tuple(R.PROFILES)
DEFAULTS = {
    "db": ROOT / "data" / "aegis.db",
    "tur1_prompts": ROOT / "data" / "prompts" / "aegis_evidence_v1_taint_v2_b6000.jsonl",
    "advisories": ROOT / "data" / "advisories",
    "manifest": ROOT / "data" / "src" / "manifest.tsv",
    "src": ROOT / "data" / "src",
    "graphs": ROOT / "data" / "graphs",
    "paths_tsv": ROOT / "data" / "results" / "taint_paths" / "paths.tsv",
    "candidates_tsv": ROOT / "data" / "results" / "evidence_candidates" / "candidates.tsv",
    "tokenizer": ROOT / "data" / "tokenizer" / "tokenizer.json",
}


def tokenizer_count(path: Path) -> F.CountFn:
    """Qwen2.5 tokenizer.json ile token sayacı (Tur 1 paketiyle aynı sayaç)."""
    from tokenizers import Tokenizer

    if not path.is_file():
        raise PipelineError(f"tokenizer bulunamadı: {path}")
    tok = Tokenizer.from_file(str(path))
    return lambda s: len(tok.encode(s).ids)


# ------------------------------------------------------------------------ dry-run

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
_RESP = {
    "apply_fail": "### FILE: app/core.py\n<<<<<<< SEARCH\nnot_in_file = 1\n=======\nx = 2\n>>>>>>> REPLACE\n",
    "import_error": "### FILE: app/core.py\n<<<<<<< SEARCH\nline_5 = 5\n=======\nline_5 = (\n>>>>>>> REPLACE\n",
    "ok": "### FILE: app/core.py\n<<<<<<< SEARCH\nline_12 = 12\n=======\nline_12 = 120\n>>>>>>> REPLACE\n",
}
# Senaryo: her (kol, tur) için örnek -> sentetik karar sınıfı. Sınıfa uyan yanıt seçilir
# (apply_fail -> uygulanmayan blok, import_error -> sözdizimi hatası, diğerleri -> geçerli yama).
# typed üç tur boyunca sürer; untyped Tur 2'de tamamen durur, Tur 3 boş tur yolunu sınar.
_DRY_VIDS = ("DRY-1", "DRY-2", "DRY-3", "DRY-4", "DRY-5")
_DRY_SCENARIO: dict[str, dict[int, dict[str, str]]] = {
    "typed": {
        2: {"DRY-2": "durable_fix", "DRY-3": "apply_fail", "DRY-4": "import_error",
            "DRY-5": "official_exploit_failed"},
        3: {"DRY-3": "durable_fix", "DRY-4": "import_error", "DRY-5": "infra_or_timeout"},
    },
    "untyped": {
        2: {"DRY-2": "plausible_unmeasured", "DRY-3": "durable_fix", "DRY-4": "infra_or_timeout",
            "DRY-5": "durable_fix"},
    },
}
_DRY_TUR1 = {"DRY-1": "durable_fix", "DRY-2": "apply_fail", "DRY-3": "import_error",
             "DRY-4": "new_static_vulnerability", "DRY-5": "variant_exploit_failed"}
_STATIC = {"durable_fix": "clean", "new_static_vulnerability": "new_critical", "plausible_unmeasured": "clean"}
_PLAUSIBLE = {"durable_fix", "new_static_vulnerability", "plausible_unmeasured", "variant_exploit_failed"}


def _resp_for(vc: str) -> str:
    return _RESP.get(vc, _RESP["ok"])


def _text(lines: Sequence[str]) -> str:
    return "\n".join(lines) + "\n"


def _verdict_line(gid: int, exp: str, vid: str, vc: str) -> str:
    orig = "plausible" if vc in _PLAUSIBLE else ("infra_error" if vc == "infra_or_timeout" else "fail_exploit")
    return "\t".join([str(gid), exp, vid, "1", orig, _STATIC.get(vc, "-"), vc])


def _write_report(path: Path, lines: Sequence[str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(["\t".join(F.VERDICT_COLUMNS)] + list(lines)) + "\n", encoding="utf-8", newline="\n")
    return path


def _write_dry_fixture(root: Path) -> tuple[R.RoundInputs, Path]:
    """Beş örnekli sentetik Tur 1 ortamı (kaynak, grafik, advisory, Tur 1 paketi, DB, karar tablosu)."""
    src_root = root / "src"
    graphs = root / "graphs"
    adv = root / "advisories"
    static_dir = root / "static"
    for d in (graphs, adv, static_dir):
        d.mkdir(parents=True)
    manifest = ["vuln_id\tpath\tsha256\tn_lines\tis_test\tis_vendor"]
    paths = ["vuln_id\tsink_node\tnodes"]
    cands = ["vuln_id\tnode_id\tpr_taint"]
    tur1 = []
    for vid in _DRY_VIDS:
        for rel, lines in _SRC.items():
            p = src_root / vid / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(_text(lines).encode("utf-8"))
            sha = hashlib.sha256(p.read_bytes()).hexdigest()
            manifest.append(f"{vid}\t{rel}\t{sha}\t{len(lines)}\t{int(rel.startswith('tests/'))}\t0")
        (graphs / f"{vid}.json").write_text(json.dumps({"nodes": _NODES, "ref_edges": _REF_EDGES}), encoding="utf-8")
        cwes = ["CWE-79"] if vid != "DRY-4" else []
        (adv / f"{vid}.json").write_text(
            json.dumps({"summary": f"XSS in {vid}.", "database_specific": {"cwe_ids": cwes}}), encoding="utf-8")
        paths.append(f"{vid}\tapp/util.py::escape\tapp/core.py::parse > app/core.py::render > app/util.py::escape")
        cands.append(f"{vid}\tapp/util.py::escape\t0.5")
        user = P.build_user_prompt(vid, cwes, f"XSS in {vid}.", [])
        tur1.append(json.dumps({
            "vuln_id": vid, "context_strategy": "taint:v2:tau90:b6000",
            "selected_nodes": ["app/core.py::render", "app/core.py::parse"],
            "messages": [{"role": "system", "content": P.SYSTEM_PROMPT}, {"role": "user", "content": user}],
        }))
    manifest_path = src_root / "manifest.tsv"
    manifest_path.write_text("\n".join(manifest) + "\n", encoding="utf-8")
    (root / "paths.tsv").write_text("\n".join(paths) + "\n", encoding="utf-8")
    (root / "cands.tsv").write_text("\n".join(cands) + "\n", encoding="utf-8")
    (root / "tur1.jsonl").write_text("\n".join(tur1) + "\n", encoding="utf-8")

    files = {rel: _text(lines) for rel, lines in _SRC.items() if not rel.startswith("tests/")}
    db_path = root / "dry.db"
    conn = DB.connect(db_path)
    try:
        exp_id = DB.get_or_create_experiment(conn, R.TUR1_EXPERIMENT)
        lines = []
        for vid in _DRY_VIDS:
            vc = _DRY_TUR1[vid]
            resp = _resp_for(vc)
            gid = DB.log_generation(conn, experiment_id=exp_id, vuln_id=vid, model="mock", provider="mock",
                                    prompt_version="dry", raw_response=resp,
                                    patch_diff=response_to_patch(resp, files).diff)
            lines.append(_verdict_line(gid, R.TUR1_EXPERIMENT, vid, vc))
            if vc == "new_static_vulnerability":
                (static_dir / f"{gid}.json").write_text(json.dumps({"decision": "new_critical", "new_findings": [
                    {"check_id": "python.lang.eval", "path": "app/core.py", "start_line": 12}]}), encoding="utf-8")
        conn.commit()
    finally:
        conn.close()
    report = _write_report(root / "reports" / f"{R.TUR1_EXPERIMENT}.tsv", lines)
    inputs = R.RoundInputs(
        db_path=db_path, static_dir=static_dir, tur1_prompts=root / "tur1.jsonl",
        advisories_dir=adv, manifest_path=manifest_path, src_root=src_root, graphs_dir=graphs,
        paths_tsv=root / "paths.tsv", candidates_tsv=root / "cands.tsv",
    )
    return inputs, report


def _gen_ids(db_path: Path, experiment: str) -> dict[str, int]:
    conn = sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT g.vuln_id, g.id FROM generations g JOIN experiments e ON e.id = g.experiment_id "
            "WHERE e.name = ? AND g.attempt = 1", (experiment,)
        ).fetchall()
    finally:
        conn.close()
    return {vid: int(gid) for vid, gid in rows}


def _db_raw_responses(db_path: Path, experiment: str) -> dict[str, str]:
    conn = sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        rows = conn.execute(
            "SELECT g.vuln_id, g.raw_response FROM generations g JOIN experiments e ON e.id = g.experiment_id "
            "WHERE e.name = ? AND g.attempt = 1 ORDER BY g.vuln_id", (experiment,)
        ).fetchall()
    finally:
        conn.close()
    return {vid: raw for vid, raw in rows}


def _dry_count(s: str) -> int:
    return len(s.split())


def _run_dry_once(root: Path) -> dict[str, Any]:
    inputs, tur1_report = _write_dry_fixture(root)
    out = root / "out"
    dry_prev_dir = root / "dry_prev"
    dry_prev_dir.mkdir(parents=True, exist_ok=True)
    files: dict[str, bytes] = {}
    summaries: dict[str, Any] = {}
    for arm in R.ARMS:
        reports: dict[int, Path] = {1: tur1_report}
        rounds_rows: dict[int, Any] = {1: R.load_round_rows(tur1_report)}
        prev_out_path: Path | None = None
        prev_sum_path: Path | None = None
        for t in R.REPAIR_ROUNDS:
            has_active = bool(
                R.active_ids(
                    R.validate_round_rows(rounds_rows[t - 1], R.experiment_name(arm, t - 1))
                )
            )
            res = R.build_round(
                arm=arm, t=t, reports={s: reports.get(s) for s in range(1, t)}, inputs=inputs,
                out_dir=out / "prompts", count=_dry_count,
                prev_outputs={arm: prev_out_path} if (t == 3 and has_active) else None,
                prev_summary=prev_sum_path if t == 3 else None,
            )
            if res.prompts_path is None:
                files[res.skipped_path.name] = res.skipped_path.read_bytes()
                rounds_rows[t] = None
                continue
            files[res.prompts_path.name] = res.prompts_path.read_bytes()
            files[res.meta_path.name] = res.meta_path.read_bytes()
            scen = _DRY_SCENARIO[arm][t]
            active = [r["vuln_id"] for r in res.records]
            if sorted(scen) != active:
                raise PipelineError(f"dry-run senaryo/aktif küme uyuşmuyor ({res.experiment}): {active}")
            gen = MockGenerator({(vid, 0): _resp_for(scen[vid]) for vid in active})
            PL.generate_patches(
                res.prompts_path, gen, db_path=inputs.db_path, experiment=res.experiment,
                manifest_path=inputs.manifest_path, src_root=inputs.src_root,
                runs_dir=root / "runs", oracle_version="v2.1",
            )
            gids = _gen_ids(inputs.db_path, res.experiment)
            if sorted(gids) != active:
                raise PipelineError(f"dry-run üretim kümesi uyuşmuyor ({res.experiment}): {sorted(gids)}")
            if t == 2:
                # akış provası; dosya DB'den yazıldığı için bu bağ dry-run'da döngüsel,
                # gerçek bağ Kaggle çıktısıyla kurulur.
                raw_resps = _db_raw_responses(inputs.db_path, res.experiment)
                prev_out_path = dry_prev_dir / KO.outputs_filename(arm, 2)
                out_lines = [
                    json.dumps({
                        "vuln_id": vid,
                        "sample_idx": 0,
                        "experiment": res.experiment,
                        "round": 2,
                        "feedback_arm": arm,
                        "response": raw_resps[vid],
                    }, ensure_ascii=False, sort_keys=True)
                    for vid in active
                ]
                prev_out_path.write_text("\n".join(out_lines) + "\n", encoding="utf-8")
                out_sha = hashlib.sha256(prev_out_path.read_bytes()).hexdigest()
                prev_sum_path = dry_prev_dir / f"check_r2_{arm}.json"
                prev_sum_path.write_text(
                    json.dumps({
                        "round": 2,
                        "arms": {
                            arm: {
                                "status": "ok",
                                "experiment": res.experiment,
                                "outputs_sha256": out_sha,
                            }
                        },
                    }, sort_keys=True),
                    encoding="utf-8",
                )
            lines = [_verdict_line(gids[vid], res.experiment, vid, scen[vid]) for vid in active]
            reports[t] = _write_report(root / "reports" / f"{res.experiment}.tsv", lines)
            rounds_rows[t] = R.load_round_rows(reports[t])
        traj = R.merge_trajectory(arm, rounds_rows)
        tsv, js = R.write_trajectory(traj, out / "trajectory")
        files[tsv.name] = tsv.read_bytes()
        files[js.name] = js.read_bytes()
        summaries[arm] = traj.summary
    return {"files": files, "summaries": summaries}


def run_dry_run() -> dict[str, Any]:
    """İki ayrı TemporaryDirectory'de 3 tur x 2 kol kuru koşu; çıktılar bayt bayt aynı olmalı."""
    with tempfile.TemporaryDirectory(prefix="aegis-k3-dry-a-") as a, \
            tempfile.TemporaryDirectory(prefix="aegis-k3-dry-b-") as b:
        ra = _run_dry_once(Path(a))
        rb = _run_dry_once(Path(b))
    if sorted(ra["files"]) != sorted(rb["files"]):
        raise PipelineError("dry-run determinizm hatası: dosya kümeleri farklı")
    for name in sorted(ra["files"]):
        if ra["files"][name] != rb["files"][name]:
            raise PipelineError(f"dry-run determinizm hatası: {name} farklı")
    if "w9-k3-untyped-t0-r3.skipped_empty_round.json" not in ra["files"]:
        raise PipelineError("dry-run boş tur yolu sınanmadı")
    return {
        "files": sorted(ra["files"]),
        "final_counts": {arm: s["final_counts"] for arm, s in ra["summaries"].items()},
        "final_durable_fix": {arm: s["final_durable_fix"] for arm, s in ra["summaries"].items()},
        "skipped_rounds": {arm: s["skipped_rounds"] for arm, s in ra["summaries"].items()},
    }


# ---------------------------------------------------------------------------- CLI

def _parse_arm_paths(items: Sequence[str], flag: str = "--report2") -> dict[str, Path]:
    out: dict[str, Path] = {}
    for item in items:
        arm, sep, path = item.partition("=")
        if not sep or arm not in R.ARMS or not path:
            raise PipelineError(f"{flag} kol=yol biçiminde olmalı (kol: {R.ARMS}): {item!r}")
        if arm in out:
            raise PipelineError(f"{flag} yinelenen kol: {arm}")
        out[arm] = Path(path)
    return out


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)

    p_b = sub.add_parser("build-round", help="Tur 1..t-1 kararlarından Tur t istem paketlerini yaz")
    p_b.add_argument("--profile", default=R.DEFAULT_PROFILE, choices=PROFILE_CHOICES,
                     help=f"K3 deney profili (varsayılan: {R.DEFAULT_PROFILE})")
    p_b.add_argument("--round", type=int, required=True, choices=R.REPAIR_ROUNDS)
    p_b.add_argument("--report1", type=Path, default=None,
                     help=f"ortak Tur 1 karar tablosu (patches.tsv; varsayılan h9: "
                          f"{TUR1_DIR / 'report' / 'patches.tsv'}, astra: "
                          f"data/results/mvp/{R.PROFILES['astra'].tur1_experiment}/report/patches.tsv)")
    p_b.add_argument("--report2", action="append", default=[],
                     help="kol=yol (Tur 2 patches.tsv); --round 3 için, Tur 2'si boş geçen kolda verilmez")
    p_b.add_argument("--prev-outputs", action="append", default=[],
                     help="kol=yol (Tur 2 çıktı JSONL); --round 3'te Tur 3 aktif örneği olan her kol için zorunlu")
    p_b.add_argument("--prev-summary", type=Path, default=None,
                     help="Tur 3 için zorunlu Tur 2 check-outputs --out JSON özeti (outputs_sha256 bağı)")
    p_b.add_argument("--static-dir", type=str, action="append", default=[],
                     help="önceki turun statik kayıt dizini (tek yol ya da kol=yol)")
    p_b.add_argument("--out-dir", type=Path, required=True)
    for key in ("db", "tur1_prompts", "advisories", "manifest", "src", "graphs",
                "paths_tsv", "candidates_tsv", "tokenizer"):
        p_b.add_argument("--" + key.replace("_", "-"), type=Path, default=DEFAULTS[key])
    p_b.add_argument("--python-version", default=None,
                     help="Hafta 8 generate ile aynı kalmak için varsayılan: verilmez (None)")

    p_t = sub.add_parser("trajectory", help="Bir kolun tur karar tablolarını yörüngeye birleştir")
    p_t.add_argument("--profile", default=R.DEFAULT_PROFILE, choices=PROFILE_CHOICES,
                     help=f"K3 deney profili (varsayılan: {R.DEFAULT_PROFILE})")
    p_t.add_argument("--arm", required=True, choices=R.ARMS)
    p_t.add_argument("--round1", type=Path, required=True)
    p_t.add_argument("--round2", type=Path, default=None)
    p_t.add_argument("--round3", type=Path, default=None)
    p_t.add_argument("--out-dir", type=Path, required=True)

    sub.add_parser("dry-run", help="Sentetik 3 tur x 2 kol kuru koşu (iki kez, bayt karşılaştırmalı)")

    p_c = sub.add_parser("check-outputs", help="Tur 2-3 çıktılarını istem paketlerine karşı denetle")
    p_c.add_argument("--profile", default=R.DEFAULT_PROFILE, choices=PROFILE_CHOICES,
                     help=f"K3 deney profili (varsayılan: {R.DEFAULT_PROFILE})")
    p_c.add_argument("--round", type=int, required=True, choices=R.REPAIR_ROUNDS)
    p_c.add_argument("--prompts-dir", type=Path, required=True)
    p_c.add_argument("--outputs-dir", type=Path, required=True)
    p_c.add_argument("--report1", type=Path, default=None,
                     help=f"ortak Tur 1 karar tablosu (patches.tsv); yalnız --round 2 için "
                          f"(varsayılan h9: {TUR1_DIR / 'report' / 'patches.tsv'}, astra: "
                          f"data/results/mvp/{R.PROFILES['astra'].tur1_experiment}/report/patches.tsv)")
    p_c.add_argument("--report2", action="append", default=[],
                     help="kol=yol (Tur 2 patches.tsv); yalnız --round 3 için, Tur 2'si boş geçen kolda verilmez")
    p_c.add_argument("--out", type=Path, default=None)
    p_c.add_argument("--overwrite", action="store_true",
                     help="var olan --out özet dosyasının üzerine yaz")
    p_c.add_argument("--prev-summary", type=Path, default=None,
                     help="Tur 3 için zorunlu Tur 2 check-outputs --out JSON özeti (kurulum eşitliği denetimi)")
    return ap


def _static_dirs(items: Sequence[str]) -> dict[str, Path | None]:
    """Tek yol iki kola ortak; kol=yol kola özgü; verilmeyen kol `None` (gerekirse build_round hata verir)."""
    if len(items) == 1 and "=" not in items[0]:
        return {arm: Path(items[0]) for arm in R.ARMS}
    parsed = _parse_arm_paths(items, "--static-dir")
    return {arm: parsed.get(arm) for arm in R.ARMS}


def round_reports(t: int, report1: Path, report2: dict[str, Path], arm: str) -> dict[int, Path | None]:
    if t == 2:
        return {1: report1}
    return {1: report1, 2: report2.get(arm)}


def _default_report1(profile: str) -> Path:
    if profile == R.DEFAULT_PROFILE:
        return TUR1_DIR / "report" / "patches.tsv"
    prof = R.get_profile(profile)
    return ROOT / "data" / "results" / "mvp" / prof.tur1_experiment / "report" / "patches.tsv"


def cmd_build_round(args: argparse.Namespace) -> int:
    report1 = args.report1 if args.report1 is not None else _default_report1(args.profile)
    report2 = _parse_arm_paths(args.report2)
    prev_outputs = _parse_arm_paths(args.prev_outputs, "--prev-outputs")
    if args.round == 2 and report2:
        raise PipelineError("--report2 yalnız --round 3 ile verilir")
    if args.round == 2 and prev_outputs:
        # Tur 1 yanıtları sabit ve ölçüldü; Tur 2'de bağ istenmez.
        raise PipelineError("--prev-outputs yalnız --round 3 ile verilir")
    if args.round == 2 and args.prev_summary is not None:
        raise PipelineError("--prev-summary yalnız --round 3 ile verilir")
    if args.round == 3 and args.prev_summary is None:
        raise PipelineError("Tur 3 icin --prev-summary zorunlu: Tur 2 ozetindeki outputs_sha256 ile baglanmali")
    static = _static_dirs(args.static_dir)
    count = tokenizer_count(args.tokenizer)
    # Önce iki kol da diske yazılmadan kurulur; biri hata verirse hiçbir dosya yazılmaz.
    plans = []
    for arm in R.ARMS:
        inputs = R.RoundInputs(
            db_path=args.db, static_dir=static[arm], tur1_prompts=args.tur1_prompts,
            advisories_dir=args.advisories, manifest_path=args.manifest, src_root=args.src,
            graphs_dir=args.graphs, paths_tsv=args.paths_tsv, candidates_tsv=args.candidates_tsv,
            python_version=args.python_version,
        )
        plan = R.plan_round(
            arm=arm, t=args.round, reports=round_reports(args.round, report1, report2, arm),
            inputs=inputs, out_dir=args.out_dir, count=count,
            prev_outputs=prev_outputs if args.round == 3 else None,
            prev_summary=args.prev_summary if args.round == 3 else None,
            profile=args.profile,
        )
        plans.append(plan)
    for plan in plans:
        res = R.write_round(plan)
        if res.prompts_path is None:
            print(f"OK {res.experiment}: boş tur ({res.n_active}/{res.n_prev}) -> {res.skipped_path}")
        else:
            ests = [r["est_prompt_tokens"] for r in res.records]
            prev_sha_part = (
                f", prev_outputs_sha256={res.prev_outputs_sha256}"
                if res.prev_outputs_sha256 is not None else ""
            )
            print(f"OK {res.experiment}: aktif {res.n_active}/{res.n_prev}, max_est={max(ests)}, "
                  f"kırpılan={sum(bool(r['budget_trimmed']) for r in res.records)}/{res.n_active}"
                  f"{prev_sha_part} -> {res.prompts_path}")
    return 0


def cmd_trajectory(args: argparse.Namespace) -> int:
    rounds: dict[int, Any] = {1: R.load_round_rows(args.round1)}
    for t, p in ((2, args.round2), (3, args.round3)):
        rounds[t] = R.load_round_rows(p) if p is not None else None
    traj = R.merge_trajectory(args.arm, rounds, profile=args.profile)
    tsv, js = R.write_trajectory(traj, args.out_dir)
    print(f"OK trajectory {args.arm}: n={traj.n} final_durable_fix={traj.summary['final_durable_fix']} "
          f"-> {tsv}, {js}")
    return 0


def cmd_check_outputs(args: argparse.Namespace) -> int:
    if args.round == 2:
        if args.report2:
            raise PipelineError("--report2 yalnız --round 3 ile verilir")
        report1 = args.report1 if args.report1 is not None else _default_report1(args.profile)
        prev_reports: dict[str, Path | None] = {arm: report1 for arm in R.ARMS}
    else:
        if args.report1 is not None:
            raise PipelineError("--report1 yalnız --round 2 ile verilir")
        if args.prev_summary is None:
            raise PipelineError("Tur 3 icin --prev-summary zorunlu: Tur 2 ve Tur 3 kurulum esitligi denetlenmeli")
        report2 = _parse_arm_paths(args.report2)
        prev_reports = {arm: report2.get(arm) for arm in R.ARMS}
    summary = KO.check_outputs(
        args.round,
        args.prompts_dir,
        args.outputs_dir,
        prev_reports=prev_reports,
        prev_summary=args.prev_summary,
        profile=args.profile,
    )
    if args.out is not None and not args.overwrite and (args.out.exists() or args.out.is_symlink()):
        raise PipelineError(f"--out zaten var: {args.out}; eski ozet korunur")
    if args.out is not None:
        KO.write_summary(summary, args.out)
    for line in KO.format_summary_lines(summary):
        print(line)
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "dry-run":
            res = run_dry_run()
            print(json.dumps(res, indent=2, sort_keys=True, ensure_ascii=False))
            print("OK dry-run: iki koşu bayt bayt aynı")
            return 0
        if args.command == "build-round":
            return cmd_build_round(args)
        if args.command == "trajectory":
            return cmd_trajectory(args)
        if args.command == "check-outputs":
            return cmd_check_outputs(args)
    except (PipelineError, OSError, ValueError, sqlite3.Error, ImportError) as exc:
        # ValueError json.JSONDecodeError'ı da kapsar.
        print(f"HATA: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    raise AssertionError(f"bilinmeyen komut: {args.command}")


if __name__ == "__main__":
    sys.exit(main())
