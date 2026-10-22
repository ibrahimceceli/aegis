"""Facility-location amacıyla bütçe kısıtlı kanıt seçimi (Hafta 7 iş 3).

Girdi : data/results/evidence_candidates/ candidates.tsv, meta.tsv (build_evidence_candidates.py)
        data/results/evidence_embeddings/ similarity.tsv, meta.tsv (embed_candidates.py)
        data/embeddings/unixcoder-base/<vuln_id>.npy (git dışı; iş 2)
        data/tokenizer/tokenizer.json (Qwen2.5-Coder; istem başlık maliyeti için; indirilmez)
Çıktı : data/results/evidence_select/ weights.tsv, selections.tsv, runs.tsv, summary.tsv,
        meta.tsv

Amaç, ağırlıklar, maliyet ve algoritmalar aegis/evidence_select.py belgesindedir.
Örnek x kol x bütçe = 32 x 2 x 3 = 192 koşu. DB, kaynak kodu, varyant, payload_expr,
exploit testi, advisory, düzeltme aralıkları ve seeds_*.tsv okunmaz; taint kolu pr_loc
sütununu görmez (evidence_select.project_rows).

Denetimler (hepsi hesaptan önce; biri tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
  1. Tokenizer dosyası var, sha256'sı build_codegraph.TOKENIZER_SHA256.
  2. candidates.tsv başlığı evidence_candidates.CANDIDATE_COLUMNS; iş 1 meta'sının
     n_candidates ve n_samples'ı gerçek sayılar.
  3. İş 2 meta'sının candidates_sha256 ve candidates_meta_sha256'sı iş 1 dosyalarının
     gerçek sha256'ları; n_samples, n_nodes gerçek sayılar.
  4. similarity.tsv başlığı embed_candidates.SIM_COLUMNS; (vuln_id, node_id) dizisi
     candidates.tsv'ninkiyle satır satır aynı.
  5. query.npy ve her örneğin <vuln_id>.npy'si var, sha256'ları iş 2 meta'sındaki
     npy_sha256;<dosya>, biçimleri (örnek sayısı | örneğin düğüm sayısı, meta.dim);
     meta.query_rows = vuln_id (query.npy satırları sıralı vuln_id sırasında: iş 2
     read_graph_summary'nin sıralı sırası).
  6. Her düğümde sim_query, düğüm ve sorgu vektörlerinden evidence_embed.cosine ile
     (iş 2'nin tanımı) yeniden hesaplanır; |fark| <= SIM_TOL (1e-6).
Seçim modülünün tutarsızlık hatası (SelectError) da çıkış kodu 2.
taint kolunun pr_loc'tan bağımsızlığı satır düzeyindedir (weights/selections/runs'ın
taint satırları); meta.tsv candidates.tsv'nin tamamının sha'sını taşıdığı için pr_loc
değişince meta değişir.

weights.tsv   : vuln_id, arm, node_id, own_tokens, header_tokens, cost, c_pr, c_prox_sink,
                c_prox_source, c_sim, w, fallback (kolda kullanılmayan bileşen boş).
selections.tsv: vuln_id, arm, budget, algo (cb/uc/single), step (1-tabanlı), node_id, cost,
                gain (Δ), f (adım sonrası), final (1: bu algo koşunun final'i).
runs.tsv      : koşu başına bir satır: f_U, her algoritmanın f/maliyet/düğüm sayısı,
                final algo, f_final, f_ratio = f_final / f_U, n_feasible (c <= B).
summary.tsv   : scope, key, numerator, denominator; örnekler vuln_id sırasıyla, sonra ALL:
                  fallback=sim_only;arm=<a>        tohumsuz kol / 1
                  final=<algo>;arm=<a>;B=<b>       final bu algo / 1
                  empty;arm=<a>;B=<b>              final boş / 1
                  cost;arm=<a>;B=<b>               kullanılan maliyet / B
                  nodes;arm=<a>;B=<b>              seçilen düğüm / |U|
                  feasible;arm=<a>;B=<b>           c <= B düğüm / |U|
meta.tsv      : key, value (girdi ve kod sha256'ları, sabitler, sayılar).
Sıra: vuln_id, kol (taint, loc), bütçe, algoritma, adım. Kayan noktalar repr(float).
Hepsi UTF-8, LF; zaman damgası ve makine yolu yok; iki koşu bayt bayt aynı olmalıdır.
Yazım dosya başına geçici dosya + os.replace. Süre ölçülmez (iş 6).

Kullanım:
    python scripts/select_evidence.py
    python scripts/select_evidence.py --candidates data/results/evidence_candidates \\
        --embeddings data/results/evidence_embeddings --emb data/embeddings/unixcoder-base \\
        --tokenizer data/tokenizer/tokenizer.json --out data/results/evidence_select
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
from aegis import prompting as P  # noqa: E402


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


EMB = _load("embed_candidates")
FP = EMB.FP
MT = EMB.MT
BC = EMB.BC

InputError = EMB.InputError
sha256_bytes = EMB.sha256_bytes
write_atomic = EMB.write_atomic
read_tsv = EMB.read_tsv
table_tsv = EMB.table_tsv
read_meta = EMB.read_meta
expect = EMB.expect

WEIGHT_COLUMNS = ("vuln_id", "arm", "node_id", "own_tokens", "header_tokens", "cost",
                  *ES.COMPONENTS, "w", "fallback")
SELECTION_COLUMNS = ("vuln_id", "arm", "budget", "algo", "step", "node_id", "cost", "gain",
                     "f", "final")
RUN_COLUMNS = ("vuln_id", "arm", "budget", "fallback", "n_nodes", "n_feasible", "f_U",
               "final", "f_final", "f_ratio", "cost_final", "n_final",
               "f_cb", "cost_cb", "n_cb", "f_uc", "cost_uc", "n_uc",
               "f_single", "cost_single", "n_single")
SIM_TOL = 1e-6  # similarity.tsv'deki sim_query ile yeniden hesaplanan kosinüs farkı
RESULT_FILES = ("weights.tsv", "selections.tsv", "runs.tsv", "summary.tsv", "meta.tsv")


def load_inputs(args, expected_tokenizer_sha: str) -> tuple:
    """Denetimler 1-6. (örnekler, satırlar, vektörler, sha'lar, iş 2 meta'sı)."""
    c, e = args.candidates, args.embeddings
    files = {"candidates": c / "candidates.tsv", "candidates_meta": c / "meta.tsv",
             "embeddings_meta": e / "meta.tsv", "similarity": e / "similarity.tsv"}
    for f in files.values():
        if not f.is_file():
            raise InputError(f"dosya yok: {f}")
    tok_sha = BC.check_tokenizer(args.tokenizer, expected_tokenizer_sha)
    sha = {k: sha256_bytes(f.read_bytes()) for k, f in files.items()}

    cheader, crows = read_tsv(files["candidates"])
    if tuple(cheader) != EC.CANDIDATE_COLUMNS:
        raise InputError(f"candidates.tsv başlığı beklenmiyor: {cheader}")
    by_vid: dict[str, list[dict]] = {}
    for r in crows:
        by_vid.setdefault(r["vuln_id"], []).append(r)
    cmeta = read_meta(files["candidates_meta"], ("n_samples", "n_candidates"), "iş 1")
    expect("iş 1 n_candidates", cmeta["n_candidates"], len(crows))
    expect("iş 1 n_samples", cmeta["n_samples"], len(by_vid))

    emeta = read_meta(files["embeddings_meta"], ("candidates_sha256", "candidates_meta_sha256",
                                                 "n_samples", "n_nodes", "dim"), "iş 2")
    expect("iş 2 candidates_sha256", emeta["candidates_sha256"], sha["candidates"])
    expect("iş 2 candidates_meta_sha256", emeta["candidates_meta_sha256"],
           sha["candidates_meta"])
    expect("iş 2 n_samples", emeta["n_samples"], len(by_vid))
    expect("iş 2 n_nodes", emeta["n_nodes"], len(crows))
    dim = int(emeta["dim"])

    sheader, srows = read_tsv(files["similarity"])
    if tuple(sheader) != EMB.SIM_COLUMNS:
        raise InputError(f"similarity.tsv başlığı beklenmiyor: {sheader}")
    if [(r["vuln_id"], r["node_id"]) for r in srows] != \
            [(r["vuln_id"], r["node_id"]) for r in crows]:
        raise InputError("similarity.tsv düğüm dizisi candidates.tsv'ninkiyle aynı değil")
    for cr, sr in zip(crows, srows):
        cr["sim_query"] = sr["sim_query"]

    def load_npy(name: str, shape: tuple[int, int]) -> list[list[float]]:
        path = args.emb / name
        if not path.is_file():
            raise InputError(f"vektör dosyası yok: {path}")
        blob = path.read_bytes()
        rec = emeta.get(f"npy_sha256;{name}")
        if not rec:
            raise InputError(f"iş 2 meta'sında npy_sha256;{name} yok")
        expect(f"{name} sha256", rec, sha256_bytes(blob))
        try:
            got, vals = EE.read_npy(blob)
        except EE.EmbedError as ex:
            raise InputError(f"{name}: {ex}") from ex
        expect(f"{name} biçimi", got, shape)
        sha[f"npy_sha256;{name}"] = rec
        return vals

    vids = sorted(by_vid)
    expect("iş 2 query_rows", emeta.get("query_rows"), "vuln_id")
    queries = load_npy(EMB.QUERY_NPY, (len(vids), dim))  # satırlar sıralı vuln_id
    vectors: dict[str, np.ndarray] = {}
    for qi, vid in enumerate(vids):
        vals = load_npy(f"{vid}.npy", (len(by_vid[vid]), dim))
        for r, vec in zip(by_vid[vid], vals):
            got = EE.cosine(vec, queries[qi])  # iş 2'nin kosinüs tanımı
            if not abs(got - float(r["sim_query"])) <= SIM_TOL:
                raise InputError(f"{vid}: {r['node_id']} sim_query {r['sim_query']} "
                                 f"vektörlerden hesaplanan {got!r} ile tutmuyor")
        vectors[vid] = np.array(vals, dtype=np.float32)
    return vids, by_vid, vectors, sha, tok_sha


def run_sample(vid: str, rows: list[dict], emb: np.ndarray, count: ES.CountFn) -> tuple:
    wrows, srows, rrows, summ = [], [], [], []
    sim = None
    for arm in ES.ARMS:
        inst = ES.build_instance(vid, arm, rows, emb, count, sim)
        sim = inst.sim
        f_u = inst.f_all()
        used = ES.ARM_COMPONENTS[arm] if inst.fallback == ES.FALLBACK_NONE else ("c_sim",)
        for i, nid in enumerate(inst.node_ids):
            comps = [ES.fmt(inst.components[k][i]) if k in used else "" for k in ES.COMPONENTS]
            wrows.append([vid, arm, nid, int(inst.own_tokens[i]), int(inst.header[i]),
                          int(inst.cost[i]), *comps, ES.fmt(inst.w[i]), inst.fallback])
        summ.append((vid, f"fallback={ES.FALLBACK_SIM};arm={arm}",
                     int(inst.fallback == ES.FALLBACK_SIM), 1))
        for b in ES.BUDGETS:
            res, final = ES.select_all(inst, b)
            for algo in ES.ALGOS:
                sel = res[algo]
                for k, st in enumerate(sel.steps, 1):
                    srows.append([vid, arm, b, algo, k, inst.node_ids[st.node],
                                  int(inst.cost[st.node]), ES.fmt(st.gain), ES.fmt(st.f),
                                  int(algo == final)])
            fin = res[final]
            nf = ES.n_feasible(inst, b)
            rrows.append([vid, arm, b, inst.fallback, inst.n, nf, ES.fmt(f_u), final,
                          ES.fmt(fin.f), ES.fmt(fin.f / f_u) if f_u > 0 else "",
                          fin.cost, len(fin.steps),
                          *[x for a in ES.ALGOS
                            for x in (ES.fmt(res[a].f), res[a].cost, len(res[a].steps))]])
            tag = f"arm={arm};B={b}"
            summ += [(vid, f"final={a};{tag}", int(a == final), 1) for a in ES.ALGOS]
            summ += [(vid, f"empty;{tag}", int(not fin.steps), 1),
                     (vid, f"cost;{tag}", fin.cost, b),
                     (vid, f"nodes;{tag}", len(fin.steps), inst.n),
                     (vid, f"feasible;{tag}", nf, inst.n)]
    return wrows, srows, rrows, summ


def main(argv: Optional[Sequence[str]] = None,
         counter_factory: Callable[[Path], ES.CountFn] = BC.load_qwen_counter,
         expected_tokenizer_sha: str = BC.TOKENIZER_SHA256) -> int:
    data = ROOT / "data"
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--candidates", type=Path, default=data / "results" / "evidence_candidates")
    ap.add_argument("--embeddings", type=Path, default=data / "results" / "evidence_embeddings")
    ap.add_argument("--emb", type=Path, default=data / "embeddings" / "unixcoder-base")
    ap.add_argument("--tokenizer", type=Path, default=data / "tokenizer" / "tokenizer.json")
    ap.add_argument("--out", type=Path, default=data / "results" / "evidence_select")
    args = ap.parse_args(argv)

    try:
        try:
            vids, by_vid, vectors, sha, tok_sha = load_inputs(args, expected_tokenizer_sha)
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as e:
            raise InputError(f"girdi alanı eksik ya da yanlış türde: {e!r}") from e
        count = counter_factory(args.tokenizer)
        wrows, srows, rrows, summ = [], [], [], []
        for vid in vids:
            print(f"  {vid}: {len(by_vid[vid])} düğüm", file=sys.stderr)
            w_, s_, r_, m_ = run_sample(vid, by_vid[vid], vectors[vid], count)
            wrows += w_
            srows += s_
            rrows += r_
            summ += m_
    except (InputError, ES.SelectError) as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2
    summ += EE.total_rows(summ)

    meta = {k if ";" in k else f"{k}_sha256": v for k, v in sha.items()}
    meta.update({
        "tokenizer_sha256": tok_sha,
        "evidence_select_sha256": sha256_bytes(Path(ES.__file__).read_bytes()),
        "prompting_sha256": sha256_bytes(Path(P.__file__).read_bytes()),
        "script_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "python_version": platform.python_version(),
        "numpy_version": np.__version__,
        "arms": ",".join(ES.ARMS),
        "budgets": ",".join(map(str, ES.BUDGETS)),
        "algos": ",".join(ES.ALGOS),
        "components;taint": ",".join(ES.ARM_COMPONENTS["taint"]),
        "components;loc": ",".join(ES.ARM_COMPONENTS["loc"]),
        "fallback": f"{ES.FALLBACK_SIM}=c_sim",
        "similarity": "clip01_cos_float64,diag1",
        "cost": "own_tokens+prompting._header_cost",
        "tie_break": "node_id;final=cb,uc,single",
        "n_samples": len(vids),
        "n_nodes": sum(len(by_vid[v]) for v in vids),
        "n_runs": len(rrows),
    })

    args.out.mkdir(parents=True, exist_ok=True)
    write_atomic(args.out / "weights.tsv", table_tsv(WEIGHT_COLUMNS, wrows))
    write_atomic(args.out / "selections.tsv", table_tsv(SELECTION_COLUMNS, srows))
    write_atomic(args.out / "runs.tsv", table_tsv(RUN_COLUMNS, rrows))
    write_atomic(args.out / "summary.tsv", MT.summary_tsv(summ))
    write_atomic(args.out / "meta.tsv", MT.meta_tsv(meta))
    print(f"{len(vids)} örnek, {len(rrows)} koşu -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
