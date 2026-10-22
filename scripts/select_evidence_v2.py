"""Amaç v2 ile bütçe kısıtlı kanıt seçimi: keskin benzerlik, önce tohumlar, ablasyon (Hafta 7 iş 7).

Keşifsel: v2, v1 sonuçları görüldükten sonra tasarlandı. v1 dosyaları ve çıktıları
(data/results/evidence_select/) değişmez; bu betik onlara yazmaz.

Girdi : iş 3'ün girdileri, iş 3 betiğinin load_inputs'u ile aynı denetimlerle
        (scripts/select_evidence.py, denetim 1-6):
          data/results/evidence_candidates/ candidates.tsv, meta.tsv
          data/results/evidence_embeddings/ similarity.tsv, meta.tsv
          data/embeddings/unixcoder-base/<vuln_id>.npy, query.npy (git dışı)
          data/tokenizer/tokenizer.json (git dışı)
        data/results/evidence_candidates/ seeds_taint.tsv, seeds_loc.tsv (iş 1), iş 5
          betiğinin read_seeds'i ile aynı denetimle (scripts/select_baselines.py, denetim 8)
Çıktı : data/results/evidence_select_v2/ selections.tsv, runs.tsv, summary.tsv, meta.tsv

Amaç, τ, sim′, zorunlu tohum kuralı ve ablasyon aegis/evidence_select_v2.py
belgesindedir; w, maliyet ve v1 açgözlüsü aegis/evidence_select.py'dendir.
Örnek x kol x bütçe x (v2 x 3 τ, v2a x 3 τ, v2b) = 32 x 2 x 3 x 7 = 1 344 koşu.
DB, kaynak kodu, varyant, payload_expr, exploit testi, advisory ve düzeltme aralıkları
(coverage.tsv) okunmaz. taint kolu seeds_loc.tsv'yi ve pr_loc'u almaz: taint satırları
yalnız seeds_taint.tsv ve iş 3 taint Instance'ından gelir.

Ek denetim (hesaptan önce; tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
  7. İş 1 meta.tsv'si load_inputs'un sha'sını aldığı dosyayla aynı; seeds_taint.tsv ve
     seeds_loc.tsv select_baselines.read_seeds ile (başlık, n_seeds_*, aday kümede,
     kind/own_tokens/tokens, yineleme, n_seedless_*, pr_<kol> boşluğu tohumla tutarlı).
Seçim modülünün tutarsızlık hatası (SelectError) da çıkış kodu 2.

selections.tsv: vuln_id, arm, budget, variant, tau_q, algo, step (1-tabanlı), node_id,
                cost, gain (Δ), f (adım sonrası), forced (1: zorunlu tohum), seed (1: kolun
                tohumu), final (1: bu algo koşunun final'i). Zorunlu tohumlar her
                algoritmanın ilk adımlarıdır.
runs.tsv      : koşu başına bir satır: tau_q (v2b'de boş), tau (repr; v2b'de boş),
                n_pairs, fallback, n_nodes, n_feasible (c <= B), n_seeds, forced_cap (B/2),
                n_forced (zorunlu tohum), cost_forced (zorunlu tohum maliyeti), n_skipped
                (sığmayan tohum), f_forced, f_U, final, f_final, f_ratio = f_final / f_U,
                cost_final, n_final, n_seeds_final (final'deki tohum), cost_seeds_final
                (final'deki tohumların maliyeti), her algoritmanın f/maliyet/düğüm sayısı.
summary.tsv   : scope, key, numerator, denominator; örnekler vuln_id sırasıyla, sonra ALL.
                <t> = var=<v>;tau=<q>;arm=<a>;B=<b> (v2b'de tau=):
                  final=<algo>;<t>       final bu algo / 1
                  empty;<t>              final boş / 1
                  cost;<t>               kullanılan maliyet / B
                  nodes;<t>              seçilen düğüm / |U|
                  forced;<t>             zorunlu tohum / kolun tohumu
                  cost_forced;<t>        zorunlu tohum maliyeti / B
                  seeds;<t>              final'deki tohum / kolun tohumu
meta.tsv      : key, value (girdi ve kod sha256'ları, sabitler, örnek başına τ, sayılar).
Sıra: vuln_id, kol (taint, loc), bütçe, (variant, tau_q) evidence_select_v2.RUN_KEYS
sırası, algoritma, adım. Kayan noktalar repr(float). UTF-8, LF; zaman damgası ve makine
yolu yok; iki koşu bayt bayt aynı olmalıdır. Yazım dosya başına geçici dosya + os.replace.

Kullanım:
    python scripts/select_evidence_v2.py
    python scripts/select_evidence_v2.py --candidates data/results/evidence_candidates \\
        --embeddings data/results/evidence_embeddings --emb data/embeddings/unixcoder-base \\
        --tokenizer data/tokenizer/tokenizer.json --out data/results/evidence_select_v2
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

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import evidence_candidates as EC  # noqa: E402
from aegis import evidence_embed as EE  # noqa: E402
from aegis import evidence_select as ES  # noqa: E402
from aegis import evidence_select_v2 as V2  # noqa: E402
from aegis import prompting as P  # noqa: E402


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SB = _load("select_baselines")
SE = SB.SE
MT = SE.MT
BC = SE.BC
InputError = SE.InputError
sha256_bytes = SE.sha256_bytes
write_atomic = SE.write_atomic
table_tsv = SE.table_tsv
read_meta = SE.read_meta
expect = SE.expect

SELECTION_COLUMNS = ("vuln_id", "arm", "budget", "variant", "tau_q", "algo", "step",
                     "node_id", "cost", "gain", "f", "forced", "seed", "final")
RUN_COLUMNS = ("vuln_id", "arm", "budget", "variant", "tau_q", "tau", "n_pairs", "fallback",
               "n_nodes", "n_feasible", "n_seeds", "forced_cap", "n_forced", "cost_forced",
               "n_skipped", "f_forced", "f_U", "final", "f_final", "f_ratio", "cost_final",
               "n_final", "n_seeds_final", "cost_seeds_final",
               "f_cb", "cost_cb", "n_cb", "f_uc", "cost_uc", "n_uc",
               "f_single", "cost_single", "n_single")
RESULT_FILES = ("selections.tsv", "runs.tsv", "summary.tsv", "meta.tsv")
SEED_KEYS = ("n_seeds_taint", "n_seeds_loc", "n_seedless_taint", "n_seedless_loc")
CODE_SHAS = (("evidence_select_v2_sha256", V2.__file__), ("evidence_select_sha256", ES.__file__),
             ("evidence_candidates_sha256", EC.__file__), ("prompting_sha256", P.__file__),
             ("select_script_sha256", SE.__file__), ("baselines_script_sha256", SB.__file__))


def load_seeds(args, by_vid: dict, sha: dict) -> tuple[dict, dict]:
    """Denetim 7. (kol -> vuln_id -> tohumlar, tohum dosyalarının sha'ları)."""
    c = args.candidates
    cmeta_p = c / "meta.tsv"
    expect("iş 1 meta.tsv sha256", sha["candidates_meta"], sha256_bytes(cmeta_p.read_bytes()))
    cmeta = read_meta(cmeta_p, SEED_KEYS, "iş 1")
    seeds, xsha = {}, {}
    for arm in ES.ARMS:
        name, cols = SB.SEED_FILES[arm]
        p = c / name
        if not p.is_file():
            raise InputError(f"dosya yok: {p}")
        xsha[f"seeds_{arm}"] = sha256_bytes(p.read_bytes())
        seeds[arm] = SB.read_seeds(p, cols, by_vid, arm, cmeta)
    return seeds, xsha


def run_sample(vid: str, rows: list[dict], emb: np.ndarray, count: ES.CountFn,
               seeds: dict[str, list[str]]) -> tuple:
    """seeds: kol -> örneğin tohumları; her kol yalnız kendi tohumlarını görür."""
    srows, rrows, summ, taus = [], [], [], {}
    cos = V2.raw_cosine(V2.sorted_embeddings(rows, emb))
    n_pairs = int(V2.pair_cosines(cos).size)
    sim = None
    for arm in ES.ARMS:
        inst1 = ES.build_instance(vid, arm, rows, emb, count, sim)
        sim = inst1.sim
        f_u = inst1.f_all()
        seed_set = set(seeds[arm])
        is_seed = np.array([nid in seed_set for nid in inst1.node_ids], dtype=bool)
        for run in V2.run_all(inst1, cos, seeds[arm]):
            inst, fo, res, b = run.inst, run.forced, run.res, run.forced.budget
            qs = "" if run.tau_q is None else str(run.tau_q)
            if run.tau_q is not None:
                taus[run.tau_q] = run.tau
            n_forced = len(fo.nodes)
            for algo in ES.ALGOS:
                for k, st in enumerate(res[algo].steps, 1):
                    srows.append([vid, arm, b, run.variant, qs, algo, k,
                                  inst.node_ids[st.node], int(inst.cost[st.node]),
                                  ES.fmt(st.gain), ES.fmt(st.f), int(k <= n_forced),
                                  int(is_seed[st.node]), int(algo == run.final)])
            fin = res[run.final]
            fin_seeds = [v for v in fin.nodes if is_seed[v]]
            cost_seeds = int(inst.cost[fin_seeds].sum()) if fin_seeds else 0
            f_forced = fin.steps[n_forced - 1].f if n_forced else 0.0
            nf = ES.n_feasible(inst, b)
            rrows.append([vid, arm, b, run.variant, qs,
                          "" if run.tau is None else ES.fmt(run.tau), n_pairs, inst.fallback,
                          inst.n, nf, fo.n_seeds, fo.cap, n_forced, fo.cost, len(fo.skipped),
                          ES.fmt(f_forced), ES.fmt(f_u), run.final, ES.fmt(fin.f),
                          ES.fmt(fin.f / f_u) if f_u > 0 else "", fin.cost, len(fin.steps),
                          len(fin_seeds), cost_seeds,
                          *[x for a in ES.ALGOS
                            for x in (ES.fmt(res[a].f), res[a].cost, len(res[a].steps))]])
            tag = f"var={run.variant};tau={qs};arm={arm};B={b}"
            summ += [(vid, f"final={a};{tag}", int(a == run.final), 1) for a in ES.ALGOS]
            summ += [(vid, f"empty;{tag}", int(not fin.steps), 1),
                     (vid, f"cost;{tag}", fin.cost, b),
                     (vid, f"nodes;{tag}", len(fin.steps), inst.n),
                     (vid, f"forced;{tag}", n_forced, fo.n_seeds),
                     (vid, f"cost_forced;{tag}", fo.cost, b),
                     (vid, f"seeds;{tag}", len(fin_seeds), fo.n_seeds)]
    return srows, rrows, summ, taus


def main(argv: Optional[Sequence[str]] = None,
         counter_factory: Callable[[Path], ES.CountFn] = BC.load_qwen_counter,
         expected_tokenizer_sha: str = BC.TOKENIZER_SHA256) -> int:
    data = ROOT / "data"
    res_dir = data / "results"
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--candidates", type=Path, default=res_dir / "evidence_candidates")
    ap.add_argument("--embeddings", type=Path, default=res_dir / "evidence_embeddings")
    ap.add_argument("--emb", type=Path, default=data / "embeddings" / "unixcoder-base")
    ap.add_argument("--tokenizer", type=Path, default=data / "tokenizer" / "tokenizer.json")
    ap.add_argument("--out", type=Path, default=res_dir / "evidence_select_v2")
    args = ap.parse_args(argv)

    try:
        try:
            vids, by_vid, vectors, sha, tok_sha = SE.load_inputs(args, expected_tokenizer_sha)
            seeds, xsha = load_seeds(args, by_vid, sha)
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as e:
            if isinstance(e, (ES.SelectError, InputError)):
                raise
            raise InputError(f"girdi alanı eksik ya da yanlış türde: {e!r}") from e
        count = counter_factory(args.tokenizer)
        srows, rrows, summ, taus = [], [], [], {}
        for vid in vids:
            print(f"  {vid}: {len(by_vid[vid])} düğüm", file=sys.stderr, flush=True)
            s_, r_, m_, t_ = run_sample(vid, by_vid[vid], vectors[vid], count,
                                        {arm: seeds[arm][vid] for arm in ES.ARMS})
            srows += s_
            rrows += r_
            summ += m_
            taus[vid] = t_
    except (InputError, ES.SelectError) as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2
    summ += EE.total_rows(summ)

    meta = {k if ";" in k else f"{k}_sha256": v for k, v in sha.items()}
    meta.update({f"{k}_sha256": v for k, v in xsha.items()})
    meta.update({
        "tokenizer_sha256": tok_sha,
        **{k: sha256_bytes(Path(p).read_bytes()) for k, p in CODE_SHAS},
        "script_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "python_version": platform.python_version(),
        "numpy_version": np.__version__,
        "exploratory": "1",
        "variants": ",".join(V2.VARIANTS),
        "run_keys": ",".join(f"{v}:{'' if q is None else q}" for v, q in V2.RUN_KEYS),
        "tau_qs": ",".join(map(str, V2.TAU_QS)),
        "main_tau_q": V2.MAIN_TAU_Q,
        "tau": f"numpy.percentile(raw_cos[u<v],q,method={V2.PERCENTILE_METHOD});n_pairs=0->0",
        "similarity;v2,v2a": "min(1,max(0,(cos-tau)/(1-tau))),diag1",
        "similarity;v2b": "clip01_cos_float64,diag1",
        "forced;v2,v2b": f"seeds_w_desc_node_id,sum_cost<=B//{V2.FORCED_SHARE},skip",
        "forced;v2a": "none",
        "seeds;taint": SB.SEED_FILES["taint"][0],
        "seeds;loc": SB.SEED_FILES["loc"][0],
        "arms": ",".join(ES.ARMS),
        "budgets": ",".join(map(str, ES.BUDGETS)),
        "algos": ",".join(ES.ALGOS),
        "cost": "own_tokens+prompting._header_cost",
        "tie_break": "node_id;final=cb,uc,single",
        **{f"tau;{vid};q{q}": ES.fmt(t) for vid in vids for q, t in sorted(taus[vid].items())},
        "n_samples": len(vids),
        "n_nodes": sum(len(by_vid[v]) for v in vids),
        "n_runs": len(rrows),
    })

    args.out.mkdir(parents=True, exist_ok=True)
    write_atomic(args.out / "selections.tsv", table_tsv(SELECTION_COLUMNS, srows))
    write_atomic(args.out / "runs.tsv", table_tsv(RUN_COLUMNS, rrows))
    write_atomic(args.out / "summary.tsv", MT.summary_tsv(summ))
    write_atomic(args.out / "meta.tsv", MT.meta_tsv(meta))
    print(f"{len(vids)} örnek, {len(rrows)} koşu -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
