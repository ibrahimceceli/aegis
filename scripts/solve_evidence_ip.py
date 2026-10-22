"""Küçük örneklerde kanıt seçiminin tamsayı programlaması ve eniyilik boşluğu (Hafta 7 iş 4).

Girdi : iş 3'ün girdileri, iş 3 betiğinin load_inputs'u ile aynı biçimde ve aynı
        denetimlerle (scripts/select_evidence.py, denetim 1-6):
          data/results/evidence_candidates/ candidates.tsv, meta.tsv
          data/results/evidence_embeddings/ similarity.tsv, meta.tsv
          data/embeddings/unixcoder-base/<vuln_id>.npy, query.npy (git dışı)
          data/tokenizer/tokenizer.json (git dışı)
        data/results/evidence_select/ meta.tsv, runs.tsv (iş 3 çıktıları)
Çıktı : data/results/evidence_ip/ runs.tsv, selections.tsv, summary.tsv, timing.tsv,
        meta.tsv

Model, çözücü ve durum sınıflaması aegis/evidence_ip.py belgesindedir. Küçük örnek
|U| <= SMALL_MAX (200); 2 kol x 3 bütçe. DB, kaynak kodu, varyant, payload_expr, exploit
testi, advisory, düzeltme aralıkları ve seeds_*.tsv okunmaz.

Ek denetimler (hesaptan önce; tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
  7. İş 3 meta'sındaki girdi sha'ları (candidates, candidates_meta, embeddings_meta,
     similarity, npy_sha256;*) ve tokenizer sha'sı load_inputs'un hesapladığıyla aynı.
  8. İş 3 meta'sındaki evidence_select_sha256, prompting_sha256, script_sha256 bu
     depodaki aegis/evidence_select.py, aegis/prompting.py, scripts/select_evidence.py
     dosyalarının sha256'sı (amaç ve maliyet aynı kodla hesaplanır).
  9. İş 3 runs.tsv başlığı select_evidence.RUN_COLUMNS, satır sayısı meta.n_runs.
Koşu sırasındaki denetimler (tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
 10. Her küçük koşuda iş 3 seçimleri yeniden hesaplanır; runs.tsv'deki n_nodes, final,
     f_final ve f_cb metin olarak aynı.
 11. Çözümün f'i MILP amacıyla <= 1e-6 aynı; maliyet <= B (evidence_ip.solve).
 12. Optimal koşuda OPT >= f_final - 1e-9 ve OPT >= f_cb - 1e-9.
 13. |U| <= BRUTE_MAX (20) örnekte kaba kuvvet optimumu (evidence_select.brute_force):
     optimal koşuda |OPT - f_bf| <= 1e-6, diğerinde f_ip <= f_bf + 1e-6.

runs.tsv      : koşu başına bir satır. status (optimal / time_limit / no_solution),
                lp_status, sol_status (pulp kodları), objective (MILP amacı), f_ip (iş 3
                f'iyle yeniden hesap; optimal ise OPT), cost_ip, n_ip, f_U, final (iş 3),
                f_final, f_cb; gap_final = (OPT - f_final) / OPT ve gap_cb yalnız optimal
                koşuda; inc_ratio_final = f_final / f_ip ve inc_ratio_cb yalnız optimal
                olmayan, çözümü olan koşuda (boşluk değil; eldeki en iyi çözüme oran);
                f_bf yalnız kaba kuvvetle denetlenen koşuda; n_common = |IP ∩ final|.
selections.tsv: vuln_id, arm, budget, node_id, cost, in_final (iş 3 final'inde mi);
                MILP çözümündeki düğümler node_id sırasıyla.
summary.tsv   : scope, key, numerator, denominator; örnekler vuln_id sırasıyla, sonra ALL:
                  status=<s>;arm=<a>;B=<b>          durum / 1
                  trivial;arm=<a>;B=<b>             sum c(v) <= B / 1
                  bf_checked;arm=<a>;B=<b>          kaba kuvvetle denetlendi / 1
                  <algo>_at_opt;arm=<a>;B=<b>       gap <= 1e-9 / optimal koşu
                  <algo>_gap_le_1pct;arm=<a>;B=<b>  gap <= 0.01 / optimal koşu
                  <algo>_gap_le_5pct;arm=<a>;B=<b>  gap <= 0.05 / optimal koşu
                (<algo> = final, cb; optimal olmayan koşuda pay ve payda 0.)
timing.tsv    : vuln_id, arm, budget, build_s, solve_s (duvar saati; belirlenimci değil,
                karşılaştırmaya girmez).
meta.tsv      : key, value (girdi ve kod sha256'ları, pulp sürümü, CBC ikili sha'sı,
                çözücü seçenekleri, sabitler, sayılar).
Sıra: vuln_id, kol (taint, loc), bütçe. Kayan noktalar repr(float). UTF-8, LF; zaman
damgası ve makine yolu yok. timing.tsv dışındaki dosyalar iki koşuda aynı olmalıdır;
eşit amaçlı farklı çözüm olursa selections.tsv ve runs.tsv'nin n_common'u farklılaşır
(--compare ile sayılır).

Kullanım:
    python scripts/solve_evidence_ip.py
    python scripts/solve_evidence_ip.py --candidates data/results/evidence_candidates \\
        --embeddings data/results/evidence_embeddings --emb data/embeddings/unixcoder-base \\
        --tokenizer data/tokenizer/tokenizer.json --select data/results/evidence_select \\
        --out data/results/evidence_ip
    python scripts/solve_evidence_ip.py --compare <önceki çıktı dizini> --out <çıktı dizini>
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import platform
import sys
from pathlib import Path
from typing import Callable, Optional, Sequence

import numpy as np
import pulp

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import evidence_embed as EE  # noqa: E402
from aegis import evidence_ip as IP  # noqa: E402
from aegis import evidence_select as ES  # noqa: E402
from aegis import prompting as P  # noqa: E402


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SE = _load("select_evidence")
MT = SE.MT
BC = SE.BC
InputError = SE.InputError
sha256_bytes = SE.sha256_bytes
write_atomic = SE.write_atomic
read_tsv = SE.read_tsv
table_tsv = SE.table_tsv
read_meta = SE.read_meta
expect = SE.expect

RUN_COLUMNS = ("vuln_id", "arm", "budget", "fallback", "n_nodes", "n_feasible", "n_x", "n_y",
               "trivial", "status", "lp_status", "sol_status", "objective", "f_ip",
               "cost_ip", "n_ip", "f_U", "final", "f_final", "f_cb", "gap_final", "gap_cb",
               "inc_ratio_final", "inc_ratio_cb", "f_bf", "n_common")
SELECTION_COLUMNS = ("vuln_id", "arm", "budget", "node_id", "cost", "in_final")
TIMING_COLUMNS = ("vuln_id", "arm", "budget", "build_s", "solve_s")
RESULT_FILES = ("runs.tsv", "selections.tsv", "summary.tsv", "meta.tsv")  # timing hariç
ALL_FILES = RESULT_FILES + ("timing.tsv",)
GAP_LEVELS = (("at_opt", IP.OPT_TOL), ("gap_le_1pct", 0.01), ("gap_le_5pct", 0.05))
BF_TOL = 1e-6
CODE_SHAS = (("evidence_select_sha256", ES.__file__), ("prompting_sha256", P.__file__),
             ("script_sha256", SE.__file__))


class RunError(ValueError):
    pass


def check_select(sel_dir: Path, sha: dict, tok_sha: str) -> tuple[dict, dict, dict]:
    """Denetim 7-9. (iş 3 meta'sı, runs satırları anahtarla, iş 3 dosya sha'ları)."""
    meta_p, runs_p = sel_dir / "meta.tsv", sel_dir / "runs.tsv"
    for f in (meta_p, runs_p):
        if not f.is_file():
            raise InputError(f"dosya yok: {f}")
    smeta = read_meta(meta_p, ("n_runs", "tokenizer_sha256") + tuple(k for k, _ in CODE_SHAS),
                      "iş 3")
    for k, v in sha.items():
        key = k if ";" in k else f"{k}_sha256"
        expect(f"iş 3 {key}", smeta.get(key), v)
    expect("iş 3 tokenizer_sha256", smeta["tokenizer_sha256"], tok_sha)
    for key, path in CODE_SHAS:
        expect(f"iş 3 {key}", smeta[key], sha256_bytes(Path(path).read_bytes()))
    header, rows = read_tsv(runs_p)
    if tuple(header) != SE.RUN_COLUMNS:
        raise InputError(f"iş 3 runs.tsv başlığı beklenmiyor: {header}")
    expect("iş 3 n_runs", smeta["n_runs"], len(rows))
    by_key = {(r["vuln_id"], r["arm"], r["budget"]): r for r in rows}
    if len(by_key) != len(rows):
        raise InputError("iş 3 runs.tsv'de yinelenen (vuln_id, arm, budget)")
    files = {"select_meta_sha256": sha256_bytes(meta_p.read_bytes()),
             "select_runs_sha256": sha256_bytes(runs_p.read_bytes())}
    return smeta, by_key, files


def run_sample(vid: str, rows: list[dict], emb: np.ndarray, count: ES.CountFn,
               sel_runs: dict, solver_factory: IP.SolverFactory) -> tuple:
    rrows, srows, trows, summ = [], [], [], []
    sim = None
    for arm in ES.ARMS:
        inst = ES.build_instance(vid, arm, rows, emb, count, sim)
        sim = inst.sim
        f_u = inst.f_all()
        for b in ES.BUDGETS:
            tag = f"{vid}/{arm}/B={b}"
            res, final = ES.select_all(inst, b)
            ref = sel_runs.get((vid, arm, str(b)))
            if ref is None:
                raise RunError(f"{tag}: iş 3 runs.tsv'de satır yok")
            mine = {"n_nodes": str(inst.n), "final": final, "f_final": ES.fmt(res[final].f),
                    "f_cb": ES.fmt(res["cb"].f)}
            for k, v in mine.items():
                if ref[k] != v:
                    raise RunError(f"{tag}: iş 3 runs.tsv {k}={ref[k]} yeniden hesap {v}")
            ip = IP.solve(inst, b, solver_factory)
            f_fin, f_cb = res[final].f, res["cb"].f
            gap_fin = gap_cb = inc_fin = inc_cb = None
            if ip.status == IP.ST_OPTIMAL:
                for name, fv in (("final", f_fin), ("cb", f_cb)):
                    if not ip.f >= fv - IP.OPT_TOL:
                        raise RunError(f"{tag}: OPT {ip.f!r} < f_{name} {fv!r}")
                gap_fin, gap_cb = IP.gap(ip.f, f_fin), IP.gap(ip.f, f_cb)
            elif ip.status == IP.ST_TIME_LIMIT and ip.f > 0:
                inc_fin, inc_cb = f_fin / ip.f, f_cb / ip.f
            f_bf = None
            if inst.n <= IP.BRUTE_MAX:
                f_bf, _ = ES.brute_force(inst, b)
                if ip.status == IP.ST_OPTIMAL and not abs(ip.f - f_bf) <= BF_TOL:
                    raise RunError(f"{tag}: OPT {ip.f!r} kaba kuvvet {f_bf!r} ile tutmuyor")
                if ip.f is not None and not ip.f <= f_bf + BF_TOL:
                    raise RunError(f"{tag}: çözüm {ip.f!r} kaba kuvvet {f_bf!r}'tan büyük")
            fin_nodes = set(res[final].nodes)
            rrows.append([vid, arm, b, inst.fallback, inst.n, ES.n_feasible(inst, b),
                          ip.n_x, ip.n_y, int(ip.trivial), ip.status, ip.lp_status,
                          ip.sol_status, ES.fmt(ip.objective), ES.fmt(ip.f), ip.cost,
                          len(ip.nodes), ES.fmt(f_u), final, ES.fmt(f_fin), ES.fmt(f_cb),
                          ES.fmt(gap_fin), ES.fmt(gap_cb), ES.fmt(inc_fin),
                          ES.fmt(inc_cb), ES.fmt(f_bf), IP.n_common(ip.nodes, fin_nodes)])
            for v in ip.nodes:
                srows.append([vid, arm, b, inst.node_ids[v], int(inst.cost[v]),
                              int(v in fin_nodes)])
            trows.append([vid, arm, b, f"{ip.build_s:.3f}", f"{ip.solve_s:.3f}"])
            key = f"arm={arm};B={b}"
            summ += [(vid, f"status={s};{key}", int(ip.status == s), 1) for s in IP.STATUSES]
            summ += [(vid, f"trivial;{key}", int(ip.trivial), 1),
                     (vid, f"bf_checked;{key}", int(f_bf is not None), 1)]
            opt = int(ip.status == IP.ST_OPTIMAL)
            for algo, g in (("final", gap_fin), ("cb", gap_cb)):
                for name, lim in GAP_LEVELS:
                    summ.append((vid, f"{algo}_{name};{key}",
                                 int(opt and g is not None and g <= lim), opt))
    return rrows, srows, trows, summ


def compare(cur: Path, prev: Path) -> int:
    """İki çıktı dizinini karşılaştırır (Kararlar (6)). 0: durum ve amaç aynı."""
    try:
        _, a = read_tsv(cur / "runs.tsv")
        _, b = read_tsv(prev / "runs.tsv")
    except InputError as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2
    ka = {(r["vuln_id"], r["arm"], r["budget"]): r for r in a}
    kb = {(r["vuln_id"], r["arm"], r["budget"]): r for r in b}
    if set(ka) != set(kb):
        print("FARK: koşu kümeleri farklı")
        return 1
    bad = 0
    sel_a = _selections(cur)
    sel_b = _selections(prev)
    n_sel_diff = 0
    for k in sorted(ka):
        ra, rb = ka[k], kb[k]
        fa, fb = ra["f_ip"], rb["f_ip"]
        same_f = (fa == fb == "") or (fa != "" and fb != "" and
                                       abs(float(fa) - float(fb)) <= IP.OBJ_TOL)
        if ra["status"] != rb["status"] or not same_f:
            bad += 1
            print(f"FARK: {k}: durum {ra['status']}/{rb['status']}, f_ip {fa}/{fb}")
        elif sel_a.get(k, []) != sel_b.get(k, []):
            n_sel_diff += 1
            print(f"seçim farkı (eşit amaç): {k}")
    same = [f for f in RESULT_FILES
            if (cur / f).read_bytes() == (prev / f).read_bytes()]
    print(f"koşu {len(ka)}; durum/amaç farkı {bad}; eşit amaçlı seçim farkı {n_sel_diff}; "
          f"bayt bayt aynı: {','.join(same) or '-'} / {','.join(RESULT_FILES)}")
    return 0 if bad == 0 else 1


def _selections(d: Path) -> dict:
    _, rows = read_tsv(d / "selections.tsv")
    out: dict = {}
    for r in rows:
        out.setdefault((r["vuln_id"], r["arm"], r["budget"]), []).append(r["node_id"])
    return out


def main(argv: Optional[Sequence[str]] = None,
         counter_factory: Callable[[Path], ES.CountFn] = BC.load_qwen_counter,
         expected_tokenizer_sha: str = BC.TOKENIZER_SHA256,
         solver_factory: IP.SolverFactory = IP.default_solver) -> int:
    data = ROOT / "data"
    res_dir = data / "results"
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--candidates", type=Path, default=res_dir / "evidence_candidates")
    ap.add_argument("--embeddings", type=Path, default=res_dir / "evidence_embeddings")
    ap.add_argument("--emb", type=Path, default=data / "embeddings" / "unixcoder-base")
    ap.add_argument("--tokenizer", type=Path, default=data / "tokenizer" / "tokenizer.json")
    ap.add_argument("--select", type=Path, default=res_dir / "evidence_select")
    ap.add_argument("--out", type=Path, default=res_dir / "evidence_ip")
    ap.add_argument("--compare", type=Path, default=None,
                    help="hesap yapmadan --out ile bu dizini karşılaştır")
    args = ap.parse_args(argv)
    if args.compare is not None:
        return compare(args.out, args.compare)

    try:
        try:
            vids, by_vid, vectors, sha, tok_sha = SE.load_inputs(args, expected_tokenizer_sha)
            smeta, sel_runs, sel_sha = check_select(args.select, sha, tok_sha)
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as e:
            raise InputError(f"girdi alanı eksik ya da yanlış türde: {e!r}") from e
        count = counter_factory(args.tokenizer)
        small = [v for v in vids if len(by_vid[v]) <= IP.SMALL_MAX]
        rrows, srows, trows, summ = [], [], [], []
        for vid in small:
            print(f"  {vid}: {len(by_vid[vid])} düğüm", file=sys.stderr, flush=True)
            r_, s_, t_, m_ = run_sample(vid, by_vid[vid], vectors[vid], count, sel_runs,
                                        solver_factory)
            rrows += r_
            srows += s_
            trows += t_
            summ += m_
    except (InputError, ES.SelectError, IP.IPError, RunError) as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2
    summ += EE.total_rows(summ)

    cbc = Path(IP.cbc_path())
    meta = {k if ";" in k else f"{k}_sha256": v for k, v in sha.items()}
    meta.update(sel_sha)
    meta.update({
        "tokenizer_sha256": tok_sha,
        "evidence_select_sha256": sha256_bytes(Path(ES.__file__).read_bytes()),
        "evidence_ip_sha256": sha256_bytes(Path(IP.__file__).read_bytes()),
        "prompting_sha256": sha256_bytes(Path(P.__file__).read_bytes()),
        "select_script_sha256": sha256_bytes(Path(SE.__file__).read_bytes()),
        "script_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "python_version": platform.python_version(),
        "numpy_version": np.__version__,
        "pulp_version": pulp.__version__,
        "cbc_sha256": sha256_bytes(cbc.read_bytes()) if cbc.is_file() else "",
        "solver": IP.solver_options(),
        "model": "facility_location_milp;y:sim>0,c(v)<=B;x:c(v)<=B",
        "small_max": IP.SMALL_MAX,
        "brute_max": IP.BRUTE_MAX,
        "obj_tol": IP.OBJ_TOL,
        "opt_tol": IP.OPT_TOL,
        "bf_tol": BF_TOL,
        "gap_levels": ",".join(f"{n}={v!r}" for n, v in GAP_LEVELS),
        "arms": ",".join(ES.ARMS),
        "budgets": ",".join(map(str, ES.BUDGETS)),
        "n_samples": len(vids),
        "n_small": len(small),
        "small_samples": ",".join(small),
        "n_runs": len(rrows),
    })

    args.out.mkdir(parents=True, exist_ok=True)
    write_atomic(args.out / "runs.tsv", table_tsv(RUN_COLUMNS, rrows))
    write_atomic(args.out / "selections.tsv", table_tsv(SELECTION_COLUMNS, srows))
    write_atomic(args.out / "summary.tsv", MT.summary_tsv(summ))
    write_atomic(args.out / "timing.tsv", table_tsv(TIMING_COLUMNS, trows))
    write_atomic(args.out / "meta.tsv", MT.meta_tsv(meta))
    n_opt = sum(r[9] == IP.ST_OPTIMAL for r in rrows)
    print(f"{len(small)}/{len(vids)} küçük örnek, {len(rrows)} koşu (optimal {n_opt}) "
          f"-> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
