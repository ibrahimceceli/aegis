"""Kanıt derleyicinin amaç fonksiyonu ve maliyet-duyarlı açgözlü seçimi (Hafta 7 iş 3).

Bir örnek ve bir kol için seçim örneği (Instance) build_instance ile tek çağrıda
kurulur: talep ağırlıkları w, benzerlik matrisi, maliyet vektörü ve f(S). İş 4
(tamsayı programlama) aynı Instance'ı kullanır. Bu modül dosya okumaz; satırlar
(candidates.tsv + similarity.tsv'nin sim_query'si), vektörler ve token sayacı
çağırandan gelir. Varyant, payload, exploit testi, advisory ve düzeltme okunmaz.

KOLLAR VE TALEP AĞIRLIĞI w(u) (Kararlar, iş 3 (1)). Bileşenlerin eşit ağırlıklı
ortalaması; ağırlıklar sabittir.
  taint : pct(pr_taint), prox_sink = 1/(1+dist_sink), prox_source =
          1/(1+dist_source_specific), pct(sim_query); mesafe boşsa yakınlık 0.
  loc   : pct(pr_loc), pct(sim_query).
pct örnek içi sıra yüzdeliğidir (rank_percentile): değerler küçükten büyüğe
sıralanır, eşitlere ortalama sıra verilir, (r-1)/(n-1); n = 1 ise 1.
Kolun PageRank sütunu örnekte boşsa (tohumsuz kol) w = pct(sim_query) ve
fallback = sim_only. PageRank sütunu kısmen boşsa hata. Kol yalnız ARM_FIELDS'taki
sütunları görür (project_rows): taint kolu pr_loc'u hiç almaz (Kararlar (8)).

BENZERLİK (2). sim(u, v) = min(1, max(0, cos(e_u, e_v))), sim(u, u) = 1. Vektörler
float64'e çevrilip L2 ile yeniden normalize edilir; satır i, (E * E[i]).sum(axis=1)
ile hesaplanır (BLAS kullanılmaz, toplama sırası sabit, matris tam simetrik). Üst
kırpma yalnız kayan nokta artığı içindir (|cos| <= 1 + eps).

AMAÇ (3). f(S) = sum_u w(u) * max_{v in S} sim(u, v), f(∅) = 0 (facility-location;
monoton, submodüler). sim(u, u) = 1 olduğundan f(U) = sum_u w(u).

MALİYET (4). c(v) = own_tokens + prompting._header_cost(path, start, end, count).
c(v) > B olan düğüm seçilemez. c(v) <= 0 hatadır.

ALGORİTMALAR (5). Hepsinde düğümler node_id sırasındadır ve eşitlikte (aynı
kayan nokta değeri) küçük node_id kazanır; tembel değerlendirme yoktur.
  cb     : her adımda kalan bütçeye sığan, seçilmemiş düğümler arasında
           Δ(v | S) / c(v) en büyük olan; en iyi Δ <= 0 ya da sığan düğüm yoksa durur.
  uc     : aynı, ölçüt Δ(v | S).
  single : c(v) <= B olan düğümler arasında f({v}) en büyük olan (f > 0 ise).
  final  : üçünün f'si en büyük olanı; eşitlikte cb, uc, single sırası.
Δ(v | S) = sum_u w(u) * max(0, sim(u, v) - cover(u)), cover(u) = max_{v in S} sim(u, v).
max(cb, single) için (1 - 1/e)/2 yaklaşıklık garantisi vardır (Khuller ve ark.;
Leskovec ve ark. CELF); final bunların en büyüğünü aldığından garanti korunur.
Her adımın Δ'sı ve adım sonrası f kaydedilir; f, cover üzerinden sum(w * cover).
Step.node ve Selection.nodes Instance içindeki indislerdir (node_id sırası); düğüm
kimliği için inst.node_ids[i] kullanılır.

taint kolunun pr_loc'tan bağımsızlığı satır düzeyindedir: taint Instance'ı ve betiğin
weights/selections/runs taint satırları pr_loc değişince aynı kalır; betiğin meta.tsv'si
candidates.tsv'nin tamamının sha'sını taşıdığı için pr_loc değişince meta değişir.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Mapping, Optional, Sequence

import numpy as np

from aegis import prompting as P

CountFn = Callable[[str], int]

ARMS = ("taint", "loc")
BUDGETS = (2000, 4000, 6000)
ALGOS = ("cb", "uc", "single")
FALLBACK_NONE = "none"
FALLBACK_SIM = "sim_only"

# Kolun gördüğü sütunlar (ortak sütunlara ek olarak)
BASE_FIELDS = ("node_id", "path", "start", "end", "own_tokens", "sim_query")
ARM_FIELDS = {
    "taint": ("pr_taint", "dist_sink", "dist_source_specific"),
    "loc": ("pr_loc",),
}
ARM_PR = {"taint": "pr_taint", "loc": "pr_loc"}
# weights.tsv'deki bileşen sütunları; kolda kullanılmayan bileşen boş
COMPONENTS = ("c_pr", "c_prox_sink", "c_prox_source", "c_sim")
ARM_COMPONENTS = {
    "taint": ("c_pr", "c_prox_sink", "c_prox_source", "c_sim"),
    "loc": ("c_pr", "c_sim"),
}


class SelectError(ValueError):
    pass


# ------------------------------------------------------------------ yardımcılar
def rank_percentile(values: Sequence[float]) -> np.ndarray:
    """Sıra yüzdeliği: eşitlere ortalama sıra (1-tabanlı), (r-1)/(n-1); n=1 -> 1."""
    vals = [float(v) for v in values]
    n = len(vals)
    if n == 0:
        return np.zeros(0, dtype=np.float64)
    if n == 1:
        return np.ones(1, dtype=np.float64)
    order = sorted(range(n), key=lambda i: vals[i])
    out = np.zeros(n, dtype=np.float64)
    i = 0
    while i < n:
        j = i
        while j + 1 < n and vals[order[j + 1]] == vals[order[i]]:
            j += 1
        r = (i + 1 + j + 1) / 2.0  # ortalama sıra
        for k in range(i, j + 1):
            out[order[k]] = (r - 1.0) / (n - 1)
        i = j + 1
    return out


def proximity(dists: Sequence[str]) -> np.ndarray:
    """1/(1+d); boş mesafe 0."""
    return np.array([0.0 if d == "" else 1.0 / (1.0 + int(d)) for d in dists], dtype=np.float64)


def project_rows(arm: str, rows: Sequence[Mapping[str, str]]) -> list[dict[str, str]]:
    """Satırları kolun görebileceği sütunlara indirger (taint kolu pr_loc'u almaz)."""
    if arm not in ARMS:
        raise SelectError(f"bilinmeyen kol: {arm}")
    keys = BASE_FIELDS + ARM_FIELDS[arm]
    try:
        return [{k: str(r[k]) for k in keys} for r in rows]
    except KeyError as e:
        raise SelectError(f"satırda sütun yok: {e}") from e


def weights(arm: str, rows: Sequence[Mapping[str, str]]
            ) -> tuple[np.ndarray, dict[str, np.ndarray], str]:
    """(w, bileşenler, fallback). rows project_rows çıktısı (ya da üst kümesi)."""
    rows = project_rows(arm, rows)
    n = len(rows)
    sim = rank_percentile([float(r["sim_query"]) for r in rows])
    pr_vals = [r[ARM_PR[arm]] for r in rows]
    n_empty = sum(v == "" for v in pr_vals)
    if n_empty == n:
        return sim.copy(), {"c_sim": sim}, FALLBACK_SIM
    if n_empty:
        raise SelectError(f"{ARM_PR[arm]} kısmen boş ({n_empty}/{n})")
    pr = rank_percentile([float(v) for v in pr_vals])
    if arm == "taint":
        comps = {"c_pr": pr,
                 "c_prox_sink": proximity([r["dist_sink"] for r in rows]),
                 "c_prox_source": proximity([r["dist_source_specific"] for r in rows]),
                 "c_sim": sim}
    else:
        comps = {"c_pr": pr, "c_sim": sim}
    names = ARM_COMPONENTS[arm]
    total = np.zeros(n, dtype=np.float64)
    for k in names:  # sabit toplama sırası
        total = total + comps[k]
    return total / len(names), comps, FALLBACK_NONE


def similarity_matrix(emb: np.ndarray) -> np.ndarray:
    e = np.asarray(emb, dtype=np.float64)
    if e.ndim != 2 or e.shape[0] == 0:
        raise SelectError(f"beklenmeyen vektör biçimi: {e.shape}")
    norms = np.sqrt((e * e).sum(axis=1))
    if not np.all(norms > 0):
        raise SelectError("sıfır vektör")
    e = e / norms[:, None]
    n = e.shape[0]
    sim = np.empty((n, n), dtype=np.float64)
    for i in range(n):
        sim[i] = (e * e[i]).sum(axis=1)
    np.clip(sim, 0.0, 1.0, out=sim)
    np.fill_diagonal(sim, 1.0)
    if not np.array_equal(sim, sim.T):
        raise SelectError("benzerlik matrisi simetrik değil")
    return sim


def costs(rows: Sequence[Mapping[str, str]], count: CountFn) -> tuple[np.ndarray, np.ndarray]:
    """(own_tokens, başlık maliyeti) tam sayı dizileri; c = toplamları."""
    own = np.array([int(r["own_tokens"]) for r in rows], dtype=np.int64)
    head = np.array([P._header_cost(r["path"], int(r["start"]), int(r["end"]), count)
                     for r in rows], dtype=np.int64)
    return own, head


# ------------------------------------------------------------------ örnek
@dataclass
class Instance:
    vuln_id: str
    arm: str
    node_ids: list[str]
    w: np.ndarray            # (n,) float64
    sim: np.ndarray          # (n, n) float64, simetrik, köşegen 1
    cost: np.ndarray         # (n,) int64, own_tokens + header
    own_tokens: np.ndarray   # (n,) int64
    header: np.ndarray       # (n,) int64
    components: dict[str, np.ndarray]
    fallback: str

    @property
    def n(self) -> int:
        return len(self.node_ids)

    def index(self, nodes: Sequence) -> list[int]:
        pos = {nid: i for i, nid in enumerate(self.node_ids)}
        return [pos[x] if isinstance(x, str) else int(x) for x in nodes]

    def cover(self, sel: Sequence) -> np.ndarray:
        idx = self.index(sel)
        if not idx:
            return np.zeros(self.n, dtype=np.float64)
        return self.sim[:, idx].max(axis=1)

    def f_cover(self, cover: np.ndarray) -> float:
        return float((self.w * cover).sum())

    def f(self, sel: Sequence) -> float:
        """f(S); S düğüm kimlikleri ya da indisleri."""
        return self.f_cover(self.cover(sel))

    def f_all(self) -> float:
        return self.f(range(self.n))

    def gains(self, cover: np.ndarray) -> np.ndarray:
        """Her v için Δ(v | S); sim simetrik olduğundan satır v = sütun v."""
        return (np.maximum(self.sim - cover[None, :], 0.0) * self.w[None, :]).sum(axis=1)

    def cost_of(self, sel: Sequence) -> int:
        return int(self.cost[self.index(sel)].sum()) if len(sel) else 0


def build_instance(vuln_id: str, arm: str, rows: Sequence[Mapping[str, str]],
                   emb: np.ndarray, count: CountFn,
                   sim: Optional[np.ndarray] = None) -> Instance:
    """rows: örneğin candidates.tsv satırları (+ sim_query), emb ile aynı sırada.

    sim: aynı satırlarla (başka kol için) kurulmuş bir Instance'ın matrisi; verilirse
    yeniden hesaplanmaz (düğüm sırası iki kolda aynıdır: node_id)."""
    rows = project_rows(arm, rows)
    emb = np.asarray(emb)
    if len(rows) == 0 or emb.shape[0] != len(rows):
        raise SelectError(f"{vuln_id}: satır ({len(rows)}) ve vektör ({emb.shape[0]}) sayısı")
    ids = [r["node_id"] for r in rows]
    if len(set(ids)) != len(ids):
        raise SelectError(f"{vuln_id}: yinelenen node_id")
    order = sorted(range(len(rows)), key=lambda i: ids[i])
    rows = [rows[i] for i in order]
    emb = emb[order]
    w, comps, fb = weights(arm, rows)
    own, head = costs(rows, count)
    cost = own + head
    if np.any(cost <= 0):
        raise SelectError(f"{vuln_id}: pozitif olmayan maliyet")
    if sim is None:
        sim = similarity_matrix(emb)
    elif sim.shape != (len(rows), len(rows)):
        raise SelectError(f"{vuln_id}: verilen benzerlik matrisinin biçimi {sim.shape}")
    return Instance(vuln_id, arm, [r["node_id"] for r in rows], w,
                    sim, cost, own, head, comps, fb)


# ------------------------------------------------------------------ seçim
@dataclass
class Step:
    node: int  # Instance indisi; kimlik inst.node_ids[node]
    gain: float
    f: float


@dataclass
class Selection:
    algo: str
    budget: int
    steps: list[Step] = field(default_factory=list)
    f: float = 0.0
    cost: int = 0

    @property
    def nodes(self) -> list[int]:
        """Instance indisleri (kimlik değil; kimlik inst.node_ids[i])."""
        return [s.node for s in self.steps]


def greedy(inst: Instance, budget: int, mode: str) -> Selection:
    if mode not in ("cb", "uc"):
        raise SelectError(f"bilinmeyen açgözlü kipi: {mode}")
    sel = Selection(mode, budget)
    cover = np.zeros(inst.n, dtype=np.float64)
    avail = np.ones(inst.n, dtype=bool)
    remaining = int(budget)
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
        sel.steps.append(Step(v, float(gain[v]), inst.f_cover(cover)))
    sel.f = sel.steps[-1].f if sel.steps else 0.0
    sel.cost = int(budget) - remaining
    return sel


def best_single(inst: Instance, budget: int) -> Selection:
    sel = Selection("single", budget)
    gain = inst.gains(np.zeros(inst.n, dtype=np.float64))
    score = np.where(inst.cost <= budget, gain, -np.inf)
    v = int(np.argmax(score))
    if score[v] > 0.0:
        cover = inst.sim[:, v].copy()
        sel.steps.append(Step(v, float(gain[v]), inst.f_cover(cover)))
        sel.f = sel.steps[0].f
        sel.cost = int(inst.cost[v])
    return sel


def select_all(inst: Instance, budget: int) -> tuple[dict[str, Selection], str]:
    """(algo -> Selection, final algo). Eşitlikte cb, uc, single sırası."""
    res = {"cb": greedy(inst, budget, "cb"), "uc": greedy(inst, budget, "uc"),
           "single": best_single(inst, budget)}
    final = "cb"
    for a in ALGOS[1:]:
        if res[a].f > res[final].f:
            final = a
    return res, final


def brute_force(inst: Instance, budget: int) -> tuple[float, tuple[int, ...]]:
    """Küçük örneklerde kaba kuvvet optimumu (testler ve iş 4 denetimi için)."""
    from itertools import combinations

    best, best_s = 0.0, ()
    for k in range(1, inst.n + 1):
        for s in combinations(range(inst.n), k):
            if int(inst.cost[list(s)].sum()) <= budget:
                v = inst.f(s)
                if v > best:
                    best, best_s = v, s
    return best, best_s


def n_feasible(inst: Instance, budget: int) -> int:
    return int((inst.cost <= budget).sum())


def fmt(x: Optional[float]) -> str:
    return "" if x is None else repr(float(x))
