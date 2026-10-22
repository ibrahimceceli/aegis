"""Kanıt derleyicinin karşılaştırma tabanları (Hafta 7 iş 5).

Üç taban, iş 3 ile aynı aday küme U, aynı maliyet c(v) = own_tokens + istem başlığı,
aynı bütçeler ve kollar (taint, loc) üzerinde belirlenimci seçim yapar. Seçimin f'i
ve maliyeti iş 3'ün Instance'ıyla (aegis/evidence_select.py) yalnız bilgi olarak
hesaplanır; tabanlar f'i en büyütmeye çalışmaz. Bu modül dosya okumaz; satırlar,
tohumlar, yollar ve komşuluk çağırandan gelir. Varyant, payload, exploit testi,
advisory ve düzeltme okunmaz; taint kolunun fonksiyonları seeds_loc ve pr_loc almaz.

NAİF KESME (naive; Kararlar iş 5 (a)). Sıra: önce tohumlar, sonra tohumlardan çok
kaynaklı BFS katmanları (calls + contains, yönsüz; evidence_candidates.adjacency ve
bfs_distances), katman içinde node_id sırası. Tohum sırası:
  taint : iş 4 paths.tsv'deki örnek satırları dosya sırasıyla, her yolda düğümler
          kaynaktan havuza; ilk geçiş sayılır. Yol düğümü olmayan tohumlar ardından
          node_id sırasıyla.
  loc   : node_id sırası.
Bu sırayla eklenir; sığmayan ilk düğümde durulur (atlama yok). Tohumlardan
erişilemeyen düğümler sıraya girmez: sıra biterse seçim orada biter (exhausted).
Tohumsuz örnekte seçim boştur, neden no_seed (benzerliğe geri düşülmez).

EMBEDDING TOP-K (topk; (b)). Sıra: sim_query azalan, eşitlikte node_id. Sığmayan
düğüm atlanır, sıra sonuna kadar gezilir (kalan bütçeye hiçbir düğüm sığmayınca
seçim değişmez). Tohum kullanmaz: iki kolda aynı seçim; iki kolun altına da yazılır,
shared = 1. f kolun kendi w'siyle hesaplandığından iki kolda farklı olabilir.

TAM DOSYA (whole_file; (c)). Birim dosyadır. Dosya maliyeti = modül düğümünün tokens'ı
+ tek istem başlığı prompting._header_cost(path, 1, end, count), end = modül
düğümünün bitiş satırı. Dosyalar:
  loc   : loc tohumu (değişen aralığın en iç düğümü) içeren dosyalar.
  taint : taint tohumu içeren dosyalar.
Sıra: dosyadaki tohum düğümü sayısı azalan, sonra yol. Sığmayan dosya atlanır.
Seçilen dosyanın düğüm kümesi = dosyadaki bütün aday düğümler; f bu kümeyle, cost
dosya maliyetlerinin toplamıyla (cost_nodes iş 3 maliyetiyle, yalnız bilgi).
Hiçbir dosya sığmazsa seçim boştur, neden none_fit (bulgu olarak raporlanır).

BOŞ SEÇİM NEDENİ: "" (boş değil), no_seed (kolda tohum yok; naive, whole_file),
none_fit (sıranın ilk birimi sığmıyor (naive) ya da hiçbir birim sığmıyor).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Mapping, Optional, Sequence

from aegis import evidence_candidates as EC
from aegis import evidence_select as ES
from aegis import prompting as P

CountFn = Callable[[str], int]

BASELINES = ("naive", "topk", "whole_file")
NODE_SEP = EC.NODE_SEP
BFS_EDGES = ("calls", "contains")
EMPTY_NONE = ""
EMPTY_NO_SEED = "no_seed"
EMPTY_NONE_FIT = "none_fit"
EMPTY_REASONS = (EMPTY_NO_SEED, EMPTY_NONE_FIT)
SHARED = {"naive": 0, "topk": 1, "whole_file": 0}


class BaselineError(ValueError):
    pass


@dataclass
class Unit:
    """Seçilen birim: naive/topk'ta düğüm, whole_file'da dosya."""
    name: str            # node_id ya da dosya yolu
    cost: int            # tabanın bütçeden düştüğü maliyet
    nodes: list[str]     # birimin aday düğümleri (node_id sırası)


@dataclass
class BaselineSelection:
    baseline: str
    arm: str
    budget: int
    units: list[Unit] = field(default_factory=list)
    n_order: int = 0       # sıradaki birim sayısı
    stopped: bool = False  # naive: sığmayan düğümde durdu
    empty_reason: str = EMPTY_NONE

    @property
    def cost(self) -> int:
        return sum(u.cost for u in self.units)

    @property
    def nodes(self) -> list[str]:
        return [n for u in self.units for n in u.nodes]

    @property
    def shared(self) -> int:
        return SHARED[self.baseline]


# ------------------------------------------------------------------ sıralar
def taint_seed_order(seeds: Sequence[str], path_rows: Sequence[Mapping[str, str]]
                     ) -> list[str]:
    """Yol düğümleri (dosya sırası, kaynaktan havuza), sonra kalan tohumlar node_id ile."""
    seed_set = set(seeds)
    order: list[str] = []
    seen: set[str] = set()
    for p in path_rows:
        pn = p["nodes"].split(NODE_SEP)
        if len(pn) != int(p["hops"]) + 1 or pn[0] != p["source_node"] \
                or pn[-1] != p["sink_node"]:
            raise BaselineError(f"yol satırı kendi içinde tutarsız: {p['nodes']}")
        for nid in pn:
            if nid not in seed_set:
                raise BaselineError(f"yol düğümü taint tohumu değil: {nid}")
            if nid not in seen:
                seen.add(nid)
                order.append(nid)
    order += sorted(seed_set - seen)
    return order


def loc_seed_order(seeds: Sequence[str]) -> list[str]:
    return sorted(set(seeds))


def naive_order(adj: Mapping[str, Sequence[str]], seed_order: Sequence[str]) -> list[str]:
    """Tohumlar verilen sırada, sonra BFS katmanları (katman içinde node_id)."""
    if len(set(seed_order)) != len(seed_order):
        raise BaselineError("tohum sırasında yinelenen düğüm")
    for s in seed_order:
        if s not in adj:
            raise BaselineError(f"tohum grafta yok: {s}")
    if not seed_order:
        return []
    dist = EC.bfs_distances(adj, seed_order, len(adj))
    rest = sorted((d, nid) for nid, d in dist.items() if d > 0)
    return list(seed_order) + [nid for _, nid in rest]


def topk_order(node_ids: Sequence[str], sim_query: Sequence[float]) -> list[str]:
    """sim_query azalan, eşitlikte node_id."""
    if len(node_ids) != len(sim_query):
        raise BaselineError("node_id ve sim_query uzunluğu farklı")
    return [nid for _, nid in sorted(zip((-float(s) for s in sim_query), node_ids))]


def file_index(rows: Sequence[Mapping[str, str]]) -> dict[str, tuple[Mapping[str, str], list[str]]]:
    """path -> (modül düğümü satırı, dosyanın aday düğümleri node_id sırasıyla)."""
    modules: dict[str, Mapping[str, str]] = {}
    nodes: dict[str, list[str]] = {}
    for r in rows:
        nodes.setdefault(r["path"], []).append(r["node_id"])
        if r["kind"] == "module":
            if r["path"] in modules:
                raise BaselineError(f"dosyada birden çok modül düğümü: {r['path']}")
            modules[r["path"]] = r
    missing = sorted(set(nodes) - set(modules))
    if missing:
        raise BaselineError(f"modül düğümü olmayan dosya: {missing[0]}")
    return {p: (modules[p], sorted(nodes[p])) for p in sorted(nodes)}


def file_cost(module: Mapping[str, str], count: CountFn) -> int:
    """Modül tokens'ı + tek istem başlığı (satır 1 - modülün bitişi)."""
    return int(module["tokens"]) + P._header_cost(module["path"], 1, int(module["end"]), count)


def file_order(seeds: Sequence[str], path_of: Mapping[str, str]) -> list[str]:
    """Tohum içeren dosyalar: tohum sayısı azalan, sonra yol."""
    n: dict[str, int] = {}
    for s in set(seeds):
        if s not in path_of:
            raise BaselineError(f"tohum aday kümede yok: {s}")
        n[path_of[s]] = n.get(path_of[s], 0) + 1
    return [p for _, p in sorted((-k, p) for p, k in n.items())]


# ------------------------------------------------------------------ seçim
def _cost_map(inst: ES.Instance) -> dict[str, int]:
    return {nid: int(c) for nid, c in zip(inst.node_ids, inst.cost)}


def naive(inst: ES.Instance, order: Sequence[str], budget: int) -> BaselineSelection:
    sel = BaselineSelection("naive", inst.arm, budget, n_order=len(order))
    if not order:
        sel.empty_reason = EMPTY_NO_SEED
        return sel
    cost = _cost_map(inst)
    used = 0
    for nid in order:
        c = cost[nid]
        if used + c > budget:
            sel.stopped = True
            break
        sel.units.append(Unit(nid, c, [nid]))
        used += c
    if not sel.units:
        sel.empty_reason = EMPTY_NONE_FIT
    return sel


def topk(inst: ES.Instance, order: Sequence[str], budget: int) -> BaselineSelection:
    sel = BaselineSelection("topk", inst.arm, budget, n_order=len(order))
    cost = _cost_map(inst)
    used = 0
    for nid in order:
        c = cost[nid]
        if used + c <= budget:
            sel.units.append(Unit(nid, c, [nid]))
            used += c
    if not sel.units:
        sel.empty_reason = EMPTY_NONE_FIT
    return sel


def whole_file(inst: ES.Instance, order: Sequence[str],
               files: Mapping[str, tuple[Mapping[str, str], list[str]]], budget: int,
               count: CountFn) -> BaselineSelection:
    sel = BaselineSelection("whole_file", inst.arm, budget, n_order=len(order))
    if not order:
        sel.empty_reason = EMPTY_NO_SEED
        return sel
    used = 0
    for path in order:
        module, nodes = files[path]
        c = file_cost(module, count)
        if used + c <= budget:
            sel.units.append(Unit(path, c, list(nodes)))
            used += c
    if not sel.units:
        sel.empty_reason = EMPTY_NONE_FIT
    return sel


def evaluate(inst: ES.Instance, sel: BaselineSelection) -> tuple[float, int]:
    """(f, iş 3 maliyeti) seçimin düğüm kümesi için."""
    nodes = sel.nodes
    if len(set(nodes)) != len(nodes):
        raise BaselineError(f"{inst.vuln_id}/{sel.baseline}: seçimde yinelenen düğüm")
    if sel.cost > sel.budget:
        raise BaselineError(f"{inst.vuln_id}/{sel.baseline}: bütçe aşıldı")
    return inst.f(nodes), inst.cost_of(nodes)


def fmt(x: Optional[float]) -> str:
    return ES.fmt(x)
