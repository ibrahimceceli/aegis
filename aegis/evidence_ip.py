"""Kanıt seçiminin tamsayı programlaması ve eniyilik boşluğu (Hafta 7 iş 4).

İş 3'ün amacı (aegis/evidence_select.py: f(S) = sum_u w(u) * max_{v in S} sim(u, v),
maliyet c(v), bütçe B) aynı Instance üzerinden tam MILP olarak kurulur (Kararlar,
iş 4 (1)); yeni amaç ya da maliyet tanımı yoktur. Bu modül dosya okumaz.

MODEL. x_v ikili (v seçildi), y_uv in [0, 1] (u, v ile karşılanıyor):
    max  sum_{(u,v)} w(u) * sim(u, v) * y_uv
    s.t. sum_v y_uv <= 1            (her u; u'nun en az bir çifti varsa)
         y_uv - x_v <= 0            (her çift)
         sum_v c(v) * x_v <= B
Çiftler yalnız sim(u, v) > 0 ve c(v) <= B olan (u, v)'lerdir; x yalnız c(v) <= B olan
v'ler için kurulur (sığmayan düğüm seçilemez). Değişken ve kısıt adları indisten
üretilir (x_<v>, y_<u>_<v>, a_<u>, l_<u>_<v>, budget) ve sırayla eklenir: model
belirlenimcidir. Isıtma (açgözlü başlangıç çözümü) verilmez (Kararlar (5)).

ÇÖZÜCÜ (0, 3). PuLP 2.9.0 ile gömülü CBC 2.10.3: PULP_CBC_CMD(msg=False, timeLimit=300).
threads verilmez: CBC'nin varsayılanı (threads 0) seri, tek iş parçacıklı dallanmadır.
Kararlar (3)'teki "threads=1" bilerek uygulanmadı: gömülü Windows CBC 2.10.3'te
"-threads 1" dallanma başlayınca kilitleniyor (2026-10-22, 125 düğümlü sentetik
örnek: 6,5 s CPU'dan sonra 13 dakika beklemede, -sec 300 de durdurmadı); aynı MPS
dosyası threads olmadan 14,5 s'de Optimal. Seçilen küme x_v > 0.5 olanlardır.

DURUM (3). pulp 2.9 CBC çözüm dosyasının ilk sözcüğüne bakar (coin_api.get_status):
  "Optimal"                                -> (LpStatus 1, sol_status 1) : optimal
  "Stopped on time - objective value X"    -> (LpStatus 1, sol_status 2) : time_limit
  "Stopped on time" (eldeki çözüm yok)     -> (LpStatus 0, sol_status 0) : no_solution
Süre sınırında eldeki çözüm varsa LpStatus da 1 ("Optimal") döner; bu yüzden durum
yalnız LpStatus'tan okunmaz, sol_status ile birlikte sınıflanır (classify). Başka bir
çift (infeasible, unbounded, undefined) bu modelde olamaz (x = 0 olurlu) ve hatadır.

DENETİM (4). Çözümün f'i iş 3'ün Instance.f'iyle yeniden hesaplanır ve MILP amaç
değeriyle |fark| <= OBJ_TOL (1e-6) olmalıdır; seçilen kümenin maliyeti B'yi aşamaz.
Bunlar tutmazsa IPError. OPT >= f_final ve kaba kuvvet denetimi betiktedir.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, Optional

import pulp

from aegis import evidence_select as ES

TIME_LIMIT = 300          # saniye, örnek başına (Kararlar (3))
OBJ_TOL = 1e-6            # çözümün yeniden hesaplanan f'i ile MILP amacı
OPT_TOL = 1e-9            # OPT >= f_final - OPT_TOL
SMALL_MAX = 200           # küçük örnek: |U| <= SMALL_MAX (Kararlar (2))
BRUTE_MAX = 20            # |U| <= BRUTE_MAX örnekte kaba kuvvet çapraz denetimi

ST_OPTIMAL = "optimal"
ST_TIME_LIMIT = "time_limit"
ST_NO_SOLUTION = "no_solution"
STATUSES = (ST_OPTIMAL, ST_TIME_LIMIT, ST_NO_SOLUTION)

SolverFactory = Callable[[], pulp.LpSolver]


class IPError(ValueError):
    pass


def default_solver() -> pulp.LpSolver:
    return pulp.PULP_CBC_CMD(msg=False, timeLimit=TIME_LIMIT)


def classify(lp_status: int, sol_status: int) -> str:
    """pulp 2.9 CBC (LpStatus, sol_status) çiftini durum adına çevirir."""
    if lp_status == pulp.LpStatusOptimal and sol_status == pulp.LpSolutionOptimal:
        return ST_OPTIMAL
    if lp_status == pulp.LpStatusOptimal and sol_status == pulp.LpSolutionIntegerFeasible:
        return ST_TIME_LIMIT
    if lp_status == pulp.LpStatusNotSolved and sol_status == pulp.LpSolutionNoSolutionFound:
        return ST_NO_SOLUTION
    raise IPError(f"beklenmeyen çözücü durumu: LpStatus={lp_status}, sol_status={sol_status}")


@dataclass
class Model:
    prob: pulp.LpProblem
    x: dict[int, pulp.LpVariable]
    y: dict[tuple[int, int], pulp.LpVariable]
    feasible: list[int]          # c(v) <= B olan düğüm indisleri
    pairs: list[tuple[int, int]]  # (u, v), u sonra v sırasıyla


def build_model(inst: ES.Instance, budget: int) -> Model:
    b = int(budget)
    feas = [v for v in range(inst.n) if int(inst.cost[v]) <= b]
    prob = pulp.LpProblem(f"evidence_{inst.arm}_{b}", pulp.LpMaximize)
    x = {v: pulp.LpVariable(f"x_{v}", cat=pulp.LpBinary) for v in feas}
    pairs: list[tuple[int, int]] = []
    y: dict[tuple[int, int], pulp.LpVariable] = {}
    obj = []
    for u in range(inst.n):
        row = inst.sim[u]
        for v in feas:
            if row[v] > 0.0:
                var = pulp.LpVariable(f"y_{u}_{v}", lowBound=0, upBound=1)
                pairs.append((u, v))
                y[(u, v)] = var
                obj.append((var, float(inst.w[u]) * float(row[v])))
    prob += pulp.LpAffineExpression(obj), "f"
    by_u: dict[int, list] = {}
    for (u, v) in pairs:
        by_u.setdefault(u, []).append(y[(u, v)])
    for u in sorted(by_u):
        prob += pulp.LpAffineExpression([(var, 1.0) for var in by_u[u]]) <= 1, f"a_{u}"
    for (u, v) in pairs:
        prob += pulp.LpAffineExpression([(y[(u, v)], 1.0), (x[v], -1.0)]) <= 0, f"l_{u}_{v}"
    prob += pulp.LpAffineExpression([(x[v], int(inst.cost[v])) for v in feas]) <= b, "budget"
    return Model(prob, x, y, feas, pairs)


@dataclass
class IPResult:
    budget: int
    status: str
    lp_status: int
    sol_status: int
    n_x: int
    n_y: int
    trivial: bool
    nodes: list[int] = field(default_factory=list)  # Instance indisleri, artan
    objective: Optional[float] = None   # MILP amaç değeri (çözüm varsa)
    f: Optional[float] = None           # iş 3'ün f'iyle yeniden hesap
    cost: int = 0
    build_s: float = 0.0   # duvar saati; belirlenimci değil, yalnız timing.tsv
    solve_s: float = 0.0


def solve(inst: ES.Instance, budget: int,
          solver_factory: SolverFactory = default_solver) -> IPResult:
    """Modeli kurar, çözer, çözümü okur ve denetler (OBJ_TOL, bütçe)."""
    t0 = time.perf_counter()
    m = build_model(inst, budget)
    t1 = time.perf_counter()
    m.prob.solve(solver_factory())
    t2 = time.perf_counter()
    status = classify(m.prob.status, m.prob.sol_status)
    res = IPResult(int(budget), status, int(m.prob.status), int(m.prob.sol_status),
                   len(m.x), len(m.y), int(inst.cost.sum()) <= int(budget),
                   build_s=t1 - t0, solve_s=t2 - t1)
    if status == ST_NO_SOLUTION:
        return res
    vals = {v: m.x[v].value() for v in m.feasible}
    if any(val is None for val in vals.values()):
        raise IPError(f"{inst.vuln_id}/{inst.arm}/B={budget}: çözümde değeri olmayan x")
    res.nodes = sorted(v for v, val in vals.items() if val > 0.5)
    res.cost = inst.cost_of(res.nodes)
    if res.cost > int(budget):
        raise IPError(f"{inst.vuln_id}/{inst.arm}/B={budget}: çözüm bütçeyi aşıyor "
                      f"({res.cost})")
    obj = pulp.value(m.prob.objective)
    res.objective = float(obj) if obj is not None else 0.0
    res.f = inst.f(res.nodes)
    if not abs(res.f - res.objective) <= OBJ_TOL:
        raise IPError(f"{inst.vuln_id}/{inst.arm}/B={budget}: çözümün f'i {res.f!r} "
                      f"MILP amacı {res.objective!r} ile tutmuyor")
    return res


def gap(opt: float, f: float) -> Optional[float]:
    """(OPT - f) / OPT; OPT <= 0 ise tanımsız."""
    return (opt - f) / opt if opt > 0 else None


def cbc_path() -> str:
    return pulp.PULP_CBC_CMD().path


def solver_options() -> str:
    return f"PULP_CBC_CMD(msg=False,timeLimit={TIME_LIMIT}),threads=default(serial),warmStart=no"


def n_common(a, b) -> int:
    return len({int(v) for v in a} & {int(v) for v in b})
