"""Kanıt derleyicinin amaç v2'si: keskin benzerlik ve önce tohumlar (Hafta 7 iş 7, keşifsel).

v1 (aegis/evidence_select.py) değişmez; Instance, ağırlıklar w, maliyet, f ve v1
açgözlüsü oradan içe aktarılır. Tasarım STATUS.md Kararlar'daki "amaç v2 kartları"
maddesindedir; parametreler (TAU_QS, MAIN_TAU_Q, FORCED_SHARE) ölçümden önce sabittir.
Bu modül dosya okumaz; tohumlar çağırandan gelir (seeds_taint.tsv / seeds_loc.tsv).

(a) KESKİN BENZERLİK. cos(u, v), v1'in similarity_matrix'iyle aynı biçimde hesaplanır
(float64, L2 normalize, satır i = (E * E[i]).sum(axis=1)) ama kırpılmaz (raw_cosine).
  τ_q = numpy.percentile(c, q, method="linear"); c örnek içi düğüm çiftlerinin (u < v,
        köşegen hariç, üst üçgen satır sırası) ham kosinüsleridir. Doğrusal yüzdelik:
        c küçükten büyüğe sıralanır (c_0..c_{m-1}), h = (m - 1) q / 100,
        τ = c_⌊h⌋ + (h - ⌊h⌋)(c_⌊h⌋+1 - c_⌊h⌋). m = 0 (tek düğüm) ise τ = 0 (yalnız
        köşegen var, τ etkisiz). τ >= 1 hatadır.
  sim′(u, v) = min(1, max(0, (cos - τ) / (1 - τ))), sim′(u, u) = 1. τ = 0'da sim′ v1'in
        benzerliğidir (testle denetlenir). sim′ köşegeni 1 ve [0, 1]'de olduğundan
        facility-location f monoton ve submodüler kalır.
(b) ÖNCE TOHUMLAR. Kolun tohumları (taint: seeds_taint, loc: seeds_loc) w azalan,
  eşitlikte node_id artan sırada gezilir; zorunlu kümenin maliyeti 2·c(F) <= B
  (B/2) kaldıkça eklenir, sığmayan atlanır (gezinti durmaz). Zorunlu tohumlar f'e ve
  maliyete dahildir. Kalan bütçe B - c(F) ile açgözlü zorunlu kümenin kapsamasından
  başlar (seeded_greedy, seeded_single); final kuralı v1 ile aynı: cb/uc/single en
  büyük f, eşitlikte cb, uc, single. single = F'e eklenen tek düğüm (Δ(v | F) en büyük,
  Δ > 0 ise; yoksa yalnız F). Tohumsuz kolda F boştur ve seçim v1 algoritmasıdır.
ABLASYON (VARIANTS). v2a = yalnız (a) (v1 algoritması sim′ ile; ES.select_all),
  v2b = yalnız (b) (v1 benzerliği max(0, cos)), v2 = (a) + (b) (ana). v2a ve v2 her
  τ_q için (50, 75, 90; ana 90), v2b τ'suz (tau_q boş).
Eşitlik ve sıra kuralları v1'inkidir: indisler node_id sırası, argmax ilk en büyüğü
(küçük node_id) alır, tembel değerlendirme yok. Step.node Instance indisidir.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Optional, Sequence

import numpy as np

from aegis import evidence_select as ES

VARIANTS = ("v2", "v2a", "v2b")
TAU_QS = (50, 75, 90)
MAIN_TAU_Q = 90
FORCED_SHARE = 2  # zorunlu tohum bütçesi B / FORCED_SHARE
PERCENTILE_METHOD = "linear"
# (variant, tau_q) koşu sırası; v2b'de tau_q None
RUN_KEYS = tuple([("v2", q) for q in TAU_QS] + [("v2a", q) for q in TAU_QS] + [("v2b", None)])

SelectError = ES.SelectError


# ------------------------------------------------------------------ (a) keskin benzerlik
def raw_cosine(emb: np.ndarray) -> np.ndarray:
    """Kırpılmamış kosinüs matrisi; v1 similarity_matrix'iyle aynı aritmetik."""
    e = np.asarray(emb, dtype=np.float64)
    if e.ndim != 2 or e.shape[0] == 0:
        raise SelectError(f"beklenmeyen vektör biçimi: {e.shape}")
    norms = np.sqrt((e * e).sum(axis=1))
    if not np.all(norms > 0):
        raise SelectError("sıfır vektör")
    e = e / norms[:, None]
    n = e.shape[0]
    cos = np.empty((n, n), dtype=np.float64)
    for i in range(n):
        cos[i] = (e * e[i]).sum(axis=1)
    if not np.array_equal(cos, cos.T):
        raise SelectError("kosinüs matrisi simetrik değil")
    return cos


def pair_cosines(cos: np.ndarray) -> np.ndarray:
    """u < v çiftlerinin kosinüsleri (üst üçgen, köşegen hariç, satır sırası)."""
    iu = np.triu_indices(cos.shape[0], k=1)
    return cos[iu]


def tau(cos: np.ndarray, q: float) -> float:
    c = pair_cosines(cos)
    if c.size == 0:
        return 0.0
    t = float(np.percentile(np.sort(c), q, method=PERCENTILE_METHOD))
    if not t < 1.0:
        raise SelectError(f"τ_{q} = {t!r} >= 1")
    return t


def sharp_similarity(cos: np.ndarray, t: float) -> np.ndarray:
    if not t < 1.0:
        raise SelectError(f"τ = {t!r} >= 1")
    sim = np.maximum(0.0, (cos - t) / (1.0 - t))
    np.minimum(sim, 1.0, out=sim)
    np.fill_diagonal(sim, 1.0)
    if not np.array_equal(sim, sim.T):
        raise SelectError("keskin benzerlik matrisi simetrik değil")
    return sim


def v1_similarity(cos: np.ndarray) -> np.ndarray:
    """v1 benzerliği ham kosinüsten: min(1, max(0, cos)), köşegen 1."""
    sim = np.clip(cos, 0.0, 1.0)
    np.fill_diagonal(sim, 1.0)
    return sim


def sorted_embeddings(rows: Sequence, emb: np.ndarray) -> np.ndarray:
    """Vektörleri build_instance'ın düğüm sırasına (node_id) dizer."""
    ids = [r["node_id"] for r in rows]
    order = sorted(range(len(ids)), key=lambda i: ids[i])
    return np.asarray(emb)[order]


def with_similarity(inst: ES.Instance, sim: np.ndarray) -> ES.Instance:
    if sim.shape != (inst.n, inst.n):
        raise SelectError(f"{inst.vuln_id}: benzerlik matrisinin biçimi {sim.shape}")
    return replace(inst, sim=sim)


# ------------------------------------------------------------------ (b) önce tohumlar
@dataclass
class Forced:
    budget: int
    cap: int                 # zorunlu küme bütçesi (B // FORCED_SHARE)
    nodes: list[int]         # eklenme sırası (w azalan, node_id)
    skipped: list[int]       # sığmayan tohumlar
    n_seeds: int
    cost: int


def seed_order(inst: ES.Instance, seeds: Sequence[str]) -> list[int]:
    """Tohum indisleri: w azalan, eşitlikte node_id artan."""
    pos = {nid: i for i, nid in enumerate(inst.node_ids)}
    idx = []
    for s in seeds:
        if s not in pos:
            raise SelectError(f"{inst.vuln_id}: tohum aday kümede yok: {s}")
        idx.append(pos[s])
    if len(set(idx)) != len(idx):
        raise SelectError(f"{inst.vuln_id}: yinelenen tohum")
    return sorted(idx, key=lambda i: (-float(inst.w[i]), inst.node_ids[i]))


def forced_seeds(inst: ES.Instance, seeds: Sequence[str], budget: int) -> Forced:
    cap = int(budget) // FORCED_SHARE
    nodes, skipped, spent = [], [], 0
    for i in seed_order(inst, seeds):
        c = int(inst.cost[i])
        if spent + c <= cap:
            nodes.append(i)
            spent += c
        else:
            skipped.append(i)
    return Forced(int(budget), cap, nodes, skipped, len(seeds), spent)


def _forced_steps(inst: ES.Instance, forced: Forced) -> tuple[list[ES.Step], np.ndarray]:
    cover = np.zeros(inst.n, dtype=np.float64)
    steps = []
    for v in forced.nodes:
        gain = float((np.maximum(inst.sim[:, v] - cover, 0.0) * inst.w).sum())
        cover = np.maximum(cover, inst.sim[:, v])
        steps.append(ES.Step(v, gain, inst.f_cover(cover)))
    return steps, cover


def seeded_greedy(inst: ES.Instance, forced: Forced, mode: str) -> ES.Selection:
    """v1 greedy'si, zorunlu kümenin kapsamasından ve kalan bütçeyle başlar."""
    if mode not in ("cb", "uc"):
        raise SelectError(f"bilinmeyen açgözlü kipi: {mode}")
    budget = forced.budget
    steps, cover = _forced_steps(inst, forced)
    sel = ES.Selection(mode, budget, list(steps))
    avail = np.ones(inst.n, dtype=bool)
    avail[forced.nodes] = False
    remaining = budget - forced.cost
    costf = inst.cost.astype(np.float64)
    while True:
        avail &= inst.cost <= remaining
        if not avail.any():
            break
        gain = inst.gains(cover)
        score = gain / costf if mode == "cb" else gain
        score = np.where(avail, score, -np.inf)
        v = int(np.argmax(score))  # ilk en büyük: küçük node_id
        if not gain[v] > 0.0:
            break
        cover = np.maximum(cover, inst.sim[:, v])
        avail[v] = False
        remaining -= int(inst.cost[v])
        sel.steps.append(ES.Step(v, float(gain[v]), inst.f_cover(cover)))
    sel.f = sel.steps[-1].f if sel.steps else 0.0
    sel.cost = budget - remaining
    return sel


def seeded_single(inst: ES.Instance, forced: Forced) -> ES.Selection:
    """Zorunlu kümeye eklenen tek düğüm (Δ(v | F) en büyük, Δ > 0 ise)."""
    budget = forced.budget
    steps, cover = _forced_steps(inst, forced)
    sel = ES.Selection("single", budget, list(steps))
    sel.f = steps[-1].f if steps else 0.0
    sel.cost = forced.cost
    avail = inst.cost <= budget - forced.cost
    avail[forced.nodes] = False
    gain = inst.gains(cover)
    score = np.where(avail, gain, -np.inf)
    v = int(np.argmax(score))
    if score[v] > 0.0:
        cover = np.maximum(cover, inst.sim[:, v])
        sel.steps.append(ES.Step(v, float(gain[v]), inst.f_cover(cover)))
        sel.f = sel.steps[-1].f
        sel.cost += int(inst.cost[v])
    return sel


def select_seeded(inst: ES.Instance, forced: Forced) -> tuple[dict[str, ES.Selection], str]:
    """(algo -> Selection, final algo); final kuralı v1 select_all ile aynı."""
    res = {"cb": seeded_greedy(inst, forced, "cb"), "uc": seeded_greedy(inst, forced, "uc"),
           "single": seeded_single(inst, forced)}
    final = "cb"
    for a in ES.ALGOS[1:]:
        if res[a].f > res[final].f:
            final = a
    return res, final


# ------------------------------------------------------------------ koşular
@dataclass
class Run:
    variant: str
    tau_q: Optional[int]
    tau: Optional[float]
    inst: ES.Instance
    forced: Forced
    res: dict
    final: str


def variant_instances(inst1: ES.Instance, cos: np.ndarray) -> dict:
    """(variant, tau_q) -> (Instance, τ). inst1 v1 Instance'ı; cos onun düğüm sırasında."""
    if not np.array_equal(v1_similarity(cos), inst1.sim):
        raise SelectError(f"{inst1.vuln_id}: ham kosinüs v1 benzerliğiyle tutmuyor")
    sharp = {}
    for q in TAU_QS:
        t = tau(cos, q)
        sharp[q] = (with_similarity(inst1, sharp_similarity(cos, t)), t)
    out = {}
    for var, q in RUN_KEYS:
        out[var, q] = (inst1, None) if q is None else sharp[q]
    return out


def run_all(inst1: ES.Instance, cos: np.ndarray, seeds: Sequence[str],
            budgets: Sequence[int] = ES.BUDGETS) -> list[Run]:
    """Bir örnek ve kol için bütün (bütçe, variant, tau_q) koşuları, RUN_KEYS sırasıyla."""
    insts = variant_instances(inst1, cos)
    runs = []
    for b in budgets:
        for var, q in RUN_KEYS:
            inst, t = insts[var, q]
            if var == "v2a":
                forced = Forced(int(b), int(b) // FORCED_SHARE, [], [], len(seeds), 0)
                res, final = ES.select_all(inst, b)
            else:
                forced = forced_seeds(inst, seeds, b)
                res, final = select_seeded(inst, forced)
            runs.append(Run(var, q, t, inst, forced, res, final))
    return runs
