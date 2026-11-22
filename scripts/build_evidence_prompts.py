"""Kanit-temelli istem dosyalarini uretir (Hafta 8 is 1).

Girdi : data/results/evidence_select_v2/ (meta.tsv, selections.tsv)
        data/results/evidence_select/    (meta.tsv, selections.tsv)
        data/results/evidence_baselines/ (meta.tsv, selections.tsv)
        data/graphs/summary.tsv ve data/graphs/<vuln_id>.json
        data/src/manifest.tsv ve data/src/<vuln_id>/<path> (yalniz is_test=0)
        data/advisories/<vuln_id>.json
        data/tokenizer/tokenizer.json
Cikti : <prompts-dir>/aegis_evidence_v1_<arm>_<selector>_b<budget>.jsonl
        <out>/summary.tsv, <out>/meta.tsv

Tum SHA-256 ve tutarlilik denetimleri yazimdan once yapilir; hata durumunda
cikis kodu 2 donulur ve hicbir cikti yazilmaz.
"""
from __future__ import annotations

import argparse
import csv
import importlib.util
import json
import platform
import sys
from pathlib import Path
from typing import Any, Callable, Mapping, NamedTuple, Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import codegraph as G  # noqa: E402
from aegis import evidence_prompt as EP  # noqa: E402
from aegis import prompting as P  # noqa: E402


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BC = _load("build_codegraph")
InputError = BC.InputError
sha256_bytes = BC.sha256_bytes
write_atomic = BC.write_atomic

DEFAULT_CONFIGS = "taint:v2:6000:90,taint:topk:6000,loc:v2:6000:90"

SELECT_V2_COLUMNS = (
    "vuln_id", "arm", "budget", "variant", "tau_q", "algo", "step",
    "node_id", "cost", "gain", "f", "forced", "seed", "final",
)
SELECT_V1_COLUMNS = (
    "vuln_id", "arm", "budget", "algo", "step", "node_id", "cost", "gain", "f", "final",
)
BASELINES_COLUMNS = (
    "vuln_id", "arm", "budget", "baseline", "step", "unit", "unit_cost",
    "node_id", "node_cost", "shared",
)

V2_META_KEYS = ("tokenizer_sha256", "arms", "budgets", "variants", "tau_qs")
V1_META_KEYS = ("tokenizer_sha256", "arms", "budgets")
BASELINES_META_KEYS = (
    "tokenizer_sha256", "graph_summary_sha256", "codegraph_sha256",
    "arms", "budgets", "baselines",
)

SUMMARY_COLUMNS = ("scope", "config", "key", "numerator", "denominator")
SUMMARY_KEYS = (
    "n_prompts",
    "n_empty",
    "n_over_budget",
    "n_trimmed",
    "n_selected_nodes",
    "n_dropped_nodes",
    "n_excerpts",
    "est_prompt_tokens",
    "raw_lines_kept",
    "raw_lines_total",
)


class _SelectionSource(NamedTuple):
    label: str
    sha_prefix: str
    columns: tuple[str, ...]
    required_meta: tuple[str, ...]
    has_algo: bool
    kind: str  # "v2" | "v1" | "baselines"


_V2_SOURCE = _SelectionSource(
    label="evidence_select_v2",
    sha_prefix="select_v2",
    columns=SELECT_V2_COLUMNS,
    required_meta=V2_META_KEYS,
    has_algo=True,
    kind="v2",
)
_V1_SOURCE = _SelectionSource(
    label="evidence_select",
    sha_prefix="select_v1",
    columns=SELECT_V1_COLUMNS,
    required_meta=V1_META_KEYS,
    has_algo=True,
    kind="v1",
)
_BASELINES_SOURCE = _SelectionSource(
    label="evidence_baselines",
    sha_prefix="baselines",
    columns=BASELINES_COLUMNS,
    required_meta=BASELINES_META_KEYS,
    has_algo=False,
    kind="baselines",
)


def read_tsv(path: Path) -> tuple[list[str], list[dict[str, str]]]:
    if not path.is_file():
        raise InputError(f"dosya yok: {path}")
    with open(path, encoding="utf-8", newline="") as f:
        rd = csv.reader(f, delimiter="\t", quoting=csv.QUOTE_NONE)
        header = next(rd, None)
        if header is None:
            raise InputError(f"bos dosya: {path}")
        rows: list[dict[str, str]] = []
        for vals in rd:
            if len(vals) != len(header):
                raise InputError(f"sutun sayisi farkli: {path.name}: {vals[:3]}")
            rows.append(dict(zip(header, vals)))
    return header, rows


def read_meta(path: Path, required: Sequence[str], label: str) -> dict[str, str]:
    header, rows = read_tsv(path)
    if header != ["key", "value"]:
        raise InputError(f"{label} meta basligi beklenmiyor: {header}")
    meta: dict[str, str] = {}
    for r in rows:
        k = r["key"]
        if k in meta:
            raise InputError(f"{label} meta'sinda yinelenen anahtar: {k}")
        meta[k] = r["value"]
    for k in required:
        if not meta.get(k):
            raise InputError(f"{label} meta'sinda {k} yok")
    return meta


def expect(label: str, recorded: Any, actual: Any) -> None:
    if str(recorded) != str(actual):
        raise InputError(f"{label} farkli: kayitli {recorded} != gercek {actual}")


def table_tsv(columns: Sequence[str], rows: Sequence[Sequence[Any]]) -> bytes:
    lines = ["\t".join(columns)]
    for r in rows:
        vals = [str(v) for v in r]
        assert len(vals) == len(columns) and not any(
            ch in v for v in vals for ch in "\t\r\n"
        ), vals
        lines.append("\t".join(vals))
    return ("\n".join(lines) + "\n").encode("utf-8")


def parse_configs(raw: str) -> list[EP.ConfigSpec]:
    items = [part.strip() for part in raw.split(",") if part.strip()]
    if not items:
        raise InputError("en az bir config belirtilmeli")
    specs: list[EP.ConfigSpec] = []
    seen: set[tuple[str, str, int, int | None]] = set()
    for item in items:
        try:
            sp = EP.parse_config_spec(item)
        except EP.EvidencePromptError as e:
            raise InputError(str(e)) from e
        if sp.selector in EP.TAU_SELECTORS and sp.tau_q is None:
            sp = EP.ConfigSpec(sp.arm, sp.selector, sp.budget, EP.MAIN_TAU_Q)
        key = (sp.arm, sp.selector, sp.budget, sp.tau_q)
        if key in seen:
            raise InputError(f"yinelenen config: {sp.canonical()}")
        seen.add(key)
        specs.append(sp)
    return specs


def output_filenames(specs: Sequence[EP.ConfigSpec]) -> dict[EP.ConfigSpec, str]:
    counts: dict[tuple[str, str, int], int] = {}
    for sp in specs:
        k = (sp.arm, sp.selector, sp.budget)
        counts[k] = counts.get(k, 0) + 1
    out: dict[EP.ConfigSpec, str] = {}
    used: set[str] = set()
    for sp in specs:
        k = (sp.arm, sp.selector, sp.budget)
        if counts[k] > 1 and sp.tau_q is not None:
            name = f"aegis_evidence_v1_{sp.arm}_{sp.selector}_tau{sp.tau_q}_b{sp.budget}.jsonl"
        else:
            name = f"aegis_evidence_v1_{sp.arm}_{sp.selector}_b{sp.budget}.jsonl"
        if name in used:
            raise InputError(f"cikti dosya adi cakismasi: {name}")
        used.add(name)
        out[sp] = name
    return out


def advisory_info(advisories_dir: Path, vuln_id: str) -> tuple[list[str], str, str]:
    """`scripts/build_prompts.py::advisory_info` ile birebir ayni mantik."""
    p = advisories_dir / f"{vuln_id}.json"
    if not p.exists():
        return [], "", "absent"
    blob = p.read_bytes()
    rec = json.loads(blob.decode("utf-8"))
    cwes = sorted(set((rec.get("database_specific") or {}).get("cwe_ids") or []))
    summary = (rec.get("summary") or "").strip()
    if not summary:
        summary = " ".join((rec.get("details") or "").split())[:800]
    return cwes, summary, sha256_bytes(blob)


def load_graphs(
    graphs_dir: Path,
    by_vid: dict[str, list[dict[str, Any]]],
    tok_sha: str,
) -> tuple[dict[str, dict[str, Any]], str]:
    sum_path = graphs_dir / "summary.tsv"
    header, srows = read_tsv(sum_path)
    for col in ("vuln_id", "json_sha256"):
        if col not in header:
            raise InputError(f"graphs/summary.tsv'de sutun yok: {col}")
    gsum_sha = sha256_bytes(sum_path.read_bytes())

    summary: dict[str, dict[str, str]] = {}
    for r in srows:
        vid = r["vuln_id"]
        if vid in summary:
            raise InputError(f"graphs/summary.tsv'de yinelenen vuln_id: {vid}")
        summary[vid] = r

    if set(summary) != set(by_vid):
        raise InputError(
            f"ornek kumeleri farkli: graf summary={len(summary)}, manifest={len(by_vid)}"
        )

    graphs: dict[str, dict[str, Any]] = {}
    problems: list[str] = []
    for vid in sorted(summary):
        row = summary[vid]
        gp = graphs_dir / f"{vid}.json"
        if not gp.is_file():
            problems.append(f"graf yok: {gp.name}")
            continue
        blob = gp.read_bytes()
        if sha256_bytes(blob) != row["json_sha256"]:
            problems.append(f"graf sha256 farkli: {gp.name}")
            continue
        try:
            d = json.loads(blob.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as e:
            problems.append(f"graf JSON okunamadi: {gp.name}: {e}")
            continue
        meta = d.get("meta") or {}
        exp_digest = BC.manifest_digest(by_vid[vid])
        if meta.get("manifest_digest") != exp_digest:
            problems.append(f"graf manifest_digest farkli: {gp.name}")
            continue
        if row.get("manifest_digest") and row["manifest_digest"] != exp_digest:
            problems.append(f"summary manifest_digest farkli: {gp.name}")
            continue
        if meta.get("tokenizer_sha256") != tok_sha:
            problems.append(f"graf tokenizer_sha256 farkli: {gp.name}")
            continue
        if row.get("tokenizer_sha256") and row["tokenizer_sha256"] != tok_sha:
            problems.append(f"summary tokenizer_sha256 farkli: {gp.name}")
            continue
        graphs[vid] = d

    if problems:
        raise InputError(f"{len(problems)} graf denetimi tutmadi:\n  " + "\n  ".join(problems))
    return graphs, gsum_sha


def _check_selection_meta(
    sel_dir: Path,
    src: _SelectionSource,
    tok_sha: str,
    gsum_sha: str,
    graphs: Mapping[str, Mapping[str, Any]],
) -> tuple[dict[str, str], str]:
    meta_path = sel_dir / "meta.tsv"
    meta = read_meta(meta_path, src.required_meta, src.label)
    expect(f"{src.label} tokenizer_sha256", meta["tokenizer_sha256"], tok_sha)
    if "graph_summary_sha256" in meta:
        expect(f"{src.label} graph_summary_sha256", meta["graph_summary_sha256"], gsum_sha)
    if "codegraph_sha256" in meta:
        cg_sha = meta["codegraph_sha256"]
        for vid, g in graphs.items():
            g_cg = (g.get("meta") or {}).get("codegraph_sha256")
            if not g_cg or g_cg != cg_sha:
                raise InputError(
                    f"{src.label} codegraph_sha256 ({cg_sha}) != {vid} grafi ({g_cg})"
                )
    return meta, sha256_bytes(meta_path.read_bytes())


def _check_meta_supports_spec(meta: Mapping[str, str], label: str, spec: EP.ConfigSpec) -> None:
    if spec.arm not in meta["arms"].split(","):
        raise InputError(f"{label} meta arms icinde {spec.arm!r} yok")
    if str(spec.budget) not in meta["budgets"].split(","):
        raise InputError(f"{label} meta budgets icinde {spec.budget} yok")
    if spec.selector in ("v2", "v2a", "v2b"):
        if spec.selector not in meta["variants"].split(","):
            raise InputError(f"{label} meta variants icinde {spec.selector!r} yok")
        if spec.selector in EP.TAU_SELECTORS and str(spec.tau_q) not in meta["tau_qs"].split(","):
            raise InputError(f"{label} meta tau_qs icinde {spec.tau_q} yok")
    if spec.selector in ("topk", "naive", "whole_file"):
        if spec.selector not in meta["baselines"].split(","):
            raise InputError(f"{label} meta baselines icinde {spec.selector!r} yok")


def _check_contiguous_steps(vid: str, label: str, steps: Sequence[int], allow_multi: bool) -> None:
    if not steps:
        return
    if allow_multi:
        uniq: list[int] = []
        for s in steps:
            if not uniq or uniq[-1] != s:
                uniq.append(s)
        if uniq != list(range(1, len(uniq) + 1)):
            raise InputError(f"{label}: {vid} adimlari 1..k sirasinda degil")
    elif list(steps) != list(range(1, len(steps) + 1)):
        raise InputError(f"{label}: {vid} adimlari 1..k sirasinda degil")


def _row_matches_spec(row: Mapping[str, str], sp: EP.ConfigSpec, kind: str) -> bool:
    if row["budget"] != str(sp.budget):
        return False
    if kind == "v2":
        want_tau = "" if sp.selector == "v2b" else str(sp.tau_q)
        return row["variant"] == sp.selector and row["tau_q"] == want_tau and row["final"] == "1"
    if kind == "v1":
        return row["final"] == "1"
    return row["baseline"] == sp.selector


def _load_selection_table(
    sel_dir: Path,
    src: _SelectionSource,
    specs: Sequence[EP.ConfigSpec],
    all_vids: set[str],
    tok_sha: str,
    gsum_sha: str,
    graphs: Mapping[str, Mapping[str, Any]],
) -> tuple[dict[EP.ConfigSpec, dict[str, list[str]]], dict[str, str]]:
    meta, meta_sha = _check_selection_meta(sel_dir, src, tok_sha, gsum_sha, graphs)
    sel_path = sel_dir / "selections.tsv"
    header, rows = read_tsv(sel_path)
    if tuple(header) != src.columns:
        raise InputError(f"{src.label} selections.tsv basligi beklenmiyor: {header}")
    sel_sha = sha256_bytes(sel_path.read_bytes())

    out: dict[EP.ConfigSpec, dict[str, list[str]]] = {}
    for sp in specs:
        _check_meta_supports_spec(meta, src.label, sp)
        by_vid_rows: dict[str, list[dict[str, str]]] = {v: [] for v in all_vids}
        algos_by_vid: dict[str, set[str]] = {}
        for r in rows:
            if r["arm"] != sp.arm:
                continue
            vid = r["vuln_id"]
            if vid not in all_vids:
                raise InputError(f"{src.label} selections.tsv'de bilinmeyen ornek: {vid}")
            if _row_matches_spec(r, sp, src.kind):
                by_vid_rows[vid].append(r)
                if src.has_algo:
                    algos_by_vid.setdefault(vid, set()).add(r["algo"])

        if src.has_algo:
            for vid, algos in algos_by_vid.items():
                if len(algos) > 1:
                    raise InputError(
                        f"{src.label}: {vid} {sp.canonical()} icin birden cok final algo: {sorted(algos)}"
                    )

        allow_multi = sp.selector == "whole_file"
        sel_nodes: dict[str, list[str]] = {}
        for vid, vrows in by_vid_rows.items():
            ordered = sorted(
                vrows,
                key=(lambda r: (int(r["step"]), r["node_id"])) if allow_multi else (lambda r: int(r["step"])),
            )
            _check_contiguous_steps(vid, src.label, [int(r["step"]) for r in ordered], allow_multi=allow_multi)
            sel_nodes[vid] = list(dict.fromkeys(r["node_id"] for r in ordered))
        out[sp] = sel_nodes

    shas = {
        f"{src.sha_prefix}_meta_sha256": meta_sha,
        f"{src.sha_prefix}_selections_sha256": sel_sha,
    }
    return out, shas


def load_selections(
    args: argparse.Namespace,
    specs: Sequence[EP.ConfigSpec],
    all_vids: set[str],
    tok_sha: str,
    gsum_sha: str,
    graphs: Mapping[str, Mapping[str, Any]],
) -> tuple[dict[EP.ConfigSpec, dict[str, list[str]]], dict[str, str]]:
    groups: list[tuple[Path, _SelectionSource, list[EP.ConfigSpec]]] = [
        (args.select_v2, _V2_SOURCE, [sp for sp in specs if sp.selector in ("v2", "v2a", "v2b")]),
        (args.select_v1, _V1_SOURCE, [sp for sp in specs if sp.selector == "v1"]),
        (args.baselines, _BASELINES_SOURCE, [sp for sp in specs if sp.selector in ("topk", "naive", "whole_file")]),
    ]
    selections: dict[EP.ConfigSpec, dict[str, list[str]]] = {}
    shas: dict[str, str] = {}
    for sel_dir, src, group_specs in groups:
        if group_specs:
            s, h = _load_selection_table(sel_dir, src, group_specs, all_vids, tok_sha, gsum_sha, graphs)
            selections.update(s)
            shas.update(h)
    return selections, shas


def validate_selected_nodes(
    targets: Sequence[str],
    specs: Sequence[EP.ConfigSpec],
    selections: Mapping[EP.ConfigSpec, Mapping[str, Sequence[str]]],
    graphs: Mapping[str, Mapping[str, Any]],
    non_test_paths: Mapping[str, set[str]],
) -> None:
    nodes_by_vid = {
        vid: {str(n["id"]): n for n in graphs[vid]["nodes"]}
        for vid in targets
    }
    for sp in specs:
        for vid in targets:
            gnodes = nodes_by_vid[vid]
            allowed_paths = non_test_paths[vid]
            for nid in selections[sp][vid]:
                node = gnodes.get(nid)
                if node is None:
                    raise InputError(f"{sp.canonical()}: {vid}: node_id grafta yok: {nid}")
                if node["path"] not in allowed_paths:
                    raise InputError(
                        f"{sp.canonical()}: {vid}: {nid} is_test=0 manifest dosyasina ait degil: {node['path']}"
                    )


def _check_tokenizer_sha(
    args: argparse.Namespace,
    expected_tokenizer_sha: Optional[str],
) -> str:
    if args.skip_tokenizer_sha:
        if not args.tokenizer.is_file():
            raise InputError(f"tokenizer yok: {args.tokenizer}")
        return sha256_bytes(args.tokenizer.read_bytes())
    exp_tok = (
        args.tokenizer_sha
        if args.tokenizer_sha is not None
        else (expected_tokenizer_sha if expected_tokenizer_sha is not None else BC.TOKENIZER_SHA256)
    )
    return BC.check_tokenizer(args.tokenizer, exp_tok)


def _compile_all_configs(
    targets: Sequence[str],
    specs: Sequence[EP.ConfigSpec],
    filenames: Mapping[EP.ConfigSpec, str],
    graphs: Mapping[str, Mapping[str, Any]],
    selections: Mapping[EP.ConfigSpec, Mapping[str, Sequence[str]]],
    file_lines: Mapping[str, Mapping[str, list[str]]],
    advisories: Mapping[str, tuple[list[str], str, str]],
    repo_total_lines: Mapping[str, int],
    count: EP.CountFn,
) -> tuple[dict[str, bytes], list[tuple[str, str, str, int, int]], dict[tuple[str, str], list[int]]]:
    prompt_blobs: dict[str, bytes] = {}
    per_sample_metrics: dict[tuple[EP.ConfigSpec, str], tuple[dict[str, tuple[int, int]]]] = {}
    prompt_budget_cap = EP.CONTEXT_LEN - EP.MAX_NEW_TOKENS

    for sp in specs:
        lines_jsonl: list[str] = []
        for vid in targets:
            cwes, summary_txt, _ = advisories[vid]
            comp = EP.compile_prompt(
                vuln_id=vid,
                cwes=cwes,
                summary=summary_txt,
                graph_nodes=graphs[vid]["nodes"],
                selected_node_ids=selections[sp][vid],
                file_lines=file_lines[vid],
                spec=sp,
                count=count,
            )
            rec = comp.record
            n_kept_nodes = len(rec["selected_nodes"])
            n_drop_nodes = len(rec["dropped_nodes"])
            n_init_nodes = n_kept_nodes + n_drop_nodes
            per_sample_metrics[(sp, vid)] = ({
                "n_prompts": (1, 1),
                "n_empty": (int(rec["context_strategy"] == "empty"), 1),
                "n_over_budget": (int(rec["context_strategy"] == "over_budget"), 1),
                "n_trimmed": (int(bool(rec["budget_trimmed"])), 1),
                "n_selected_nodes": (n_kept_nodes, n_init_nodes),
                "n_dropped_nodes": (n_drop_nodes, n_init_nodes),
                "n_excerpts": (len(comp.excerpts), 1),
                "est_prompt_tokens": (int(rec["est_prompt_tokens"]), prompt_budget_cap),
                "raw_lines_kept": (comp.raw_lines_kept, comp.raw_lines_total),
                "raw_lines_total": (comp.raw_lines_total, repo_total_lines[vid]),
            },)
            lines_jsonl.append(json.dumps(rec, ensure_ascii=False))
        prompt_blobs[filenames[sp]] = (
            "\n".join(lines_jsonl) + ("\n" if lines_jsonl else "")
        ).encode("utf-8")

    summary_rows: list[tuple[str, str, str, int, int]] = []
    agg: dict[tuple[str, str], list[int]] = {}
    for vid in targets:
        for sp in specs:
            cfg = sp.canonical()
            metrics = per_sample_metrics[(sp, vid)][0]
            for key in SUMMARY_KEYS:
                num, den = metrics[key]
                summary_rows.append((vid, cfg, key, num, den))
                t = agg.setdefault((cfg, key), [0, 0])
                t[0] += num
                t[1] += den

    for sp in specs:
        cfg = sp.canonical()
        for key in SUMMARY_KEYS:
            num, den = agg.get((cfg, key), [0, 0])
            summary_rows.append(("ALL", cfg, key, num, den))

    return prompt_blobs, summary_rows, agg


def _build_arg_parser() -> argparse.ArgumentParser:
    data = ROOT / "data"
    res = data / "results"
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--configs", default=DEFAULT_CONFIGS)
    ap.add_argument("--select-v2", type=Path, default=res / "evidence_select_v2")
    ap.add_argument("--select-v1", type=Path, default=res / "evidence_select")
    ap.add_argument("--baselines", type=Path, default=res / "evidence_baselines")
    ap.add_argument("--graphs", type=Path, default=data / "graphs")
    ap.add_argument("--src", type=Path, default=data / "src")
    ap.add_argument("--advisories", type=Path, default=data / "advisories")
    ap.add_argument("--tokenizer", type=Path, default=data / "tokenizer" / "tokenizer.json")
    ap.add_argument("--prompts-dir", type=Path, default=data / "prompts")
    ap.add_argument("--out", type=Path, default=res / "evidence_prompts")
    ap.add_argument("--only", help="virgul ayrili vuln_id listesi")
    ap.add_argument("--tokenizer-sha", default=None)
    ap.add_argument("--skip-tokenizer-sha", action="store_true")
    return ap


def main(
    argv: Optional[Sequence[str]] = None,
    counter_factory: Callable[[Path], EP.CountFn] = BC.load_qwen_counter,
    expected_tokenizer_sha: Optional[str] = None,
) -> int:
    args = _build_arg_parser().parse_args(argv)

    try:
        specs = parse_configs(args.configs)
        filenames = output_filenames(specs)
        tok_sha = _check_tokenizer_sha(args, expected_tokenizer_sha)

        by_vid = BC.read_manifest(args.src)
        if not by_vid:
            raise InputError("manifestte test disi satir yok")
        manifest_sha = sha256_bytes((args.src / "manifest.tsv").read_bytes())

        if args.only:
            targets = sorted({v.strip() for v in args.only.split(",") if v.strip()})
            if not targets:
                raise InputError("--only bos")
            unknown = [v for v in targets if v not in by_vid]
            if unknown:
                raise InputError(f"--only manifestte yok: {', '.join(unknown)}")
        else:
            targets = sorted(by_vid)

        files = BC.load_files(args.src, by_vid)
        graphs, gsum_sha = load_graphs(args.graphs, by_vid, tok_sha)
        selections, sel_shas = load_selections(args, specs, set(by_vid), tok_sha, gsum_sha, graphs)

        non_test_paths = {vid: {r["path"] for r in rows} for vid, rows in by_vid.items()}
        validate_selected_nodes(targets, specs, selections, graphs, non_test_paths)

        file_lines: dict[str, dict[str, list[str]]] = {}
        repo_total_lines: dict[str, int] = {}
        advisories: dict[str, tuple[list[str], str, str]] = {}
        for vid in targets:
            flines = {path: EP.decode_lines(blob) for path, blob in files[vid]}
            file_lines[vid] = flines
            repo_total_lines[vid] = sum(len(v) for v in flines.values())
            advisories[vid] = advisory_info(args.advisories, vid)

        count = counter_factory(args.tokenizer)
        prompt_blobs, summary_rows, agg = _compile_all_configs(
            targets, specs, filenames, graphs, selections,
            file_lines, advisories, repo_total_lines, count,
        )
    except (
        InputError,
        EP.EvidencePromptError,
        ValueError,
        KeyError,
        json.JSONDecodeError,
        LookupError,
        SyntaxError,
        UnicodeDecodeError,
        OSError,
    ) as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2

    meta_items: dict[str, object] = {
        "prompt_version": EP.PROMPT_VERSION,
        "context_len": EP.CONTEXT_LEN,
        "max_new_tokens": EP.MAX_NEW_TOKENS,
        "template_overhead": EP.TEMPLATE_OVERHEAD,
        "merge_gap": EP.MERGE_GAP,
        "configs": ",".join(sp.canonical() for sp in specs),
        "tokenizer_sha256": tok_sha,
        "manifest_sha256": manifest_sha,
        "graph_summary_sha256": gsum_sha,
        **sel_shas,
        "evidence_prompt_sha256": sha256_bytes(Path(EP.__file__).read_bytes()),
        "prompting_sha256": sha256_bytes(Path(P.__file__).read_bytes()),
        "codegraph_sha256": sha256_bytes(Path(G.__file__).read_bytes()),
        "script_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "python_version": platform.python_version(),
        "n_samples": len(targets),
        "n_configs": len(specs),
        "n_advisory_missing": sum(1 for v in targets if advisories[v][2] == "absent"),
        **{f"advisory_sha256;{v}": advisories[v][2] for v in targets},
        **{f"prompt_jsonl_sha256;{name}": sha256_bytes(blob) for name, blob in prompt_blobs.items()},
    }
    meta_bytes = table_tsv(("key", "value"), list(meta_items.items()))
    summary_bytes = table_tsv(SUMMARY_COLUMNS, summary_rows)

    args.prompts_dir.mkdir(parents=True, exist_ok=True)
    args.out.mkdir(parents=True, exist_ok=True)
    for name, blob in prompt_blobs.items():
        write_atomic(args.prompts_dir / name, blob)
    write_atomic(args.out / "summary.tsv", summary_bytes)
    write_atomic(args.out / "meta.tsv", meta_bytes)

    print(f"OK: {len(targets)} samples x {len(specs)} configs -> {args.prompts_dir}")
    for sp in specs:
        cfg = sp.canonical()
        n_p = agg[(cfg, "n_prompts")][0]
        n_e = agg[(cfg, "n_empty")][0]
        n_o = agg[(cfg, "n_over_budget")][0]
        n_t = agg[(cfg, "n_trimmed")][0]
        print(f"  {cfg}: file={filenames[sp]} prompts={n_p} empty={n_e} over_budget={n_o} trimmed={n_t}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
