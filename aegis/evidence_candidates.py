"""Kanıt derleyicinin aday kümesi, tohumları ve yapısal özellikleri (Hafta 7 iş 1).

Her örnek için aday küme U, iki tohum kümesi (`taint`, `loc`) ve düğüm başına
yapısal özellikler üretilir. Seçim (iş 3) ve embedding (iş 2) burada yoktur.
Varyant, payload, exploit testi, advisory ve kaynak kodu okunmaz; grafa yazılmaz.
Sayısal sabitler (mesafe sınırı, PageRank sönümü, yineleme ve tolerans) çağıran
betikten parametre olarak gelir.

ADAY KÜME U. Örneğin graf JSON'undaki bütün düğümler (aegis.codegraph). Birim
maliyet own_tokens'tir (düğümün çocukları çıkarılmış kendi satırları); tokens
(düğümün bütün aralığı) ayrıca yazılır. Satırlar node_id sırasıyla.

TOHUMLAR. İki kol ayrı fonksiyonlarla kurulur; `taint` kolu düzeltme
aralıklarını hiç almaz.
  taint : iş 4 yol satırlarındaki bütün düğümler (taint_paths/paths.tsv) ve iş 3
          havuz ile sanitizer kayıtlarının düğümleri (taint_match/matches.tsv).
          Kaynak kayıtlarının düğümleri tek başına tohum değildir; tohum
          satırında sayıları işaret olarak yazılır. İşaretler (TAINT_SEED_COLUMNS):
            path_rows, path_rows_specific  düğümü içeren >= 1 kenarlı yol satırı
                                           (specific: kaynağın flag'i specific)
            path_source, path_sink         >= 1 kenarlı yol satırında kaynak / havuz ucu
            same_node, same_node_specific  0 kenarlı yol satırı (kaynak ve havuz bu
                                           düğümde); tam yol sayılmaz, path_rows'a girmez
            sink_records, sink_attr        iş 3 havuz kaydı; attr: kalıbı `?.` ile başlar
            sanitizer_records, sanitizer_attr  aynısı sanitizer kayıtları için
            source_records, source_specific    iş 3 kaynak kaydı (ayrı işaret)
          Değerler sayıdır (0 dahil).
  loc   : düzeltmenin değişen aralıklarının en iç düğümleri
          (codegraph_audit_v2/coverage.tsv, status=covered). n_ranges = düğümün en
          iç düğüm olduğu aralık sayısı.
Tohumsuz örneğin nedeni (TAINT_REASONS, LOC_REASONS) özete yazılır:
  taint : out_of_taint (iş 3 taint_scope), no_sink_or_sanitizer (in_taint ama havuz
          ve sanitizer kaydı yok; yol da olamaz)
  loc   : no_changed_range (coverage.tsv'de örneğin satırı yok), no_covered_range
          (aralıklar var, hiçbiri bir düğümle kapsanmamış)

MESAFE. Yönsüz calls grafı: her (src, dst) calls kenarı iki yönlü tek bağdır,
kendine çağrı atılır. dist_source / dist_source_specific / dist_sink = düğümden
iş 3 kaynak kayıtlarının (bütün / yalnız specific) ya da havuz kayıtlarının
düğümlerinden en yakınına adım sayısı (çok kaynaklı BFS); max_dist'ten uzak ya
da erişilemezse boş. Hedef düğümün kendisi 0.

PAGERANK. Kişiselleştirilmiş PageRank, saf Python. Graf yönsüz: calls ve
contains kenarlarının her biri iki yönlü, ağırlık 1; aynı düğüm çifti bir kez
sayılır, kendine kenar atılır. Kişiselleştirme vektörü s, tohum düğümlerinde
eşit (1/|S|), diğerlerinde 0. p_0 = s;
    p_{t+1}[v] = d * (sum_{u ~ v} p_t[u] / deg(u) + s[v] * D_t) + (1 - d) * s[v]
D_t = komşusuz düğümlerin p_t toplamı (kütlesi s'ye döner). Düğümler node_id,
komşular node_id sırasıyla gezilir (toplama sırası sabit, sonuç belirlenimci).
sum |p_{t+1} - p_t| < tol olunca ya da max_iter yinelemede durur; toplam 1'dir
(kayan nokta toleransı içinde). Tohumsuz kolda değer boştur.

YAPISAL SAYILAR. depth = parent zincirindeki ata sayısı (modül 0); n_children =
doğrudan çocuk; calls_in / calls_out = düğüme çağrı kenarı olan farklı çağıran /
düğümün çağırdığı farklı çağrılan (kendine çağrı hariç).
"""
from __future__ import annotations

from collections import deque
from typing import Any, Iterable, Mapping, Sequence

ARMS = ("taint", "loc")
NODE_SEP = " > "  # taint_paths.NODE_SEP
ATTR_PREFIX = "?."
TAINT_REASONS = ("out_of_taint", "no_sink_or_sanitizer")
LOC_REASONS = ("no_changed_range", "no_covered_range")
CANDIDATE_COLUMNS = (
    "vuln_id", "node_id", "kind", "path", "start", "end", "own_tokens", "tokens",
    "depth", "n_children", "calls_in", "calls_out", "dist_source",
    "dist_source_specific", "dist_sink", "pr_taint", "pr_loc",
)
# loc koluna bağlı sütunlar; geri kalanı düzeltme aralıklarından bağımsızdır
LOC_COLUMNS = ("pr_loc",)
TAINT_FLAGS = (
    "path_rows", "path_rows_specific", "path_source", "path_sink", "same_node",
    "same_node_specific", "sink_records", "sink_attr", "sanitizer_records",
    "sanitizer_attr", "source_records", "source_specific",
)
TAINT_SEED_COLUMNS = ("vuln_id", "node_id", "kind", "own_tokens", "tokens") + TAINT_FLAGS
LOC_SEED_COLUMNS = ("vuln_id", "node_id", "kind", "own_tokens", "tokens", "n_ranges")


class SeedMismatch(ValueError):
    """Tohum kayıtları grafla tutmuyor."""


# ------------------------------------------------------------------ graf
def node_map(graph: Mapping[str, Any]) -> dict[str, dict]:
    for key in ("nodes", "edges", "ref_edges"):
        if key not in graph:
            raise SeedMismatch(f"graf JSON'unda '{key}' alanı yok")
    nodes = {n["id"]: n for n in graph["nodes"]}
    if len(nodes) != len(graph["nodes"]):
        raise SeedMismatch("grafta yinelenen düğüm kimliği")
    for nid, n in nodes.items():
        if n["parent"] is not None and n["parent"] not in nodes:
            raise SeedMismatch(f"parent düğüm değil: {nid} -> {n['parent']}")
    return nodes


def _check_edge(nodes: Mapping[str, dict], e: Mapping[str, Any]) -> None:
    for k in ("src", "dst"):
        if e[k] not in nodes:
            raise SeedMismatch(f"{e['kind']} kenarının {k}'i düğüm değil: {e[k]}")


def adjacency(graph: Mapping[str, Any], kinds: Sequence[str]) -> dict[str, tuple]:
    """Yönsüz komşuluk (kendine kenar yok, çift bir kez); her düğüm anahtar, komşular sıralı."""
    nodes = node_map(graph)
    adj: dict[str, set] = {nid: set() for nid in nodes}
    for e in list(graph["edges"]) + list(graph["ref_edges"]):
        if e["kind"] not in kinds:
            continue
        _check_edge(nodes, e)
        if e["src"] != e["dst"]:
            adj[e["src"]].add(e["dst"])
            adj[e["dst"]].add(e["src"])
    return {nid: tuple(sorted(adj[nid])) for nid in sorted(adj)}


def bfs_distances(adj: Mapping[str, Sequence[str]], targets: Iterable[str],
                  max_dist: int) -> dict[str, int]:
    """Her düğümden en yakın hedefe adım sayısı; max_dist'ten uzak olanlar yok."""
    dist = {t: 0 for t in sorted(set(targets))}
    queue = deque(dist)
    while queue:
        u = queue.popleft()
        if dist[u] == max_dist:
            continue
        for v in adj[u]:
            if v not in dist:
                dist[v] = dist[u] + 1
                queue.append(v)
    return dist


def personalized_pagerank(adj: Mapping[str, Sequence[str]], seeds: Iterable[str],
                          damping: float, max_iter: int, tol: float
                          ) -> tuple[dict[str, float], int, bool]:
    """(değerler, yineleme sayısı, tol'a inildi mi); kural modül belgesinde."""
    order = sorted(adj)
    seeds = sorted(set(seeds))
    if not seeds:
        raise ValueError("tohum kümesi boş")
    for s in seeds:
        if s not in adj:
            raise SeedMismatch(f"tohum grafta yok: {s}")
    w = 1.0 / len(seeds)
    pers = {nid: 0.0 for nid in order}
    for s in seeds:
        pers[s] = w
    p = dict(pers)
    it, converged = 0, False
    while it < max_iter:
        it += 1
        dangling = 0.0
        share = {}
        for u in order:
            if adj[u]:
                share[u] = p[u] / len(adj[u])
            else:
                dangling += p[u]
        nxt = {}
        for v in order:
            acc = 0.0
            for u in adj[v]:
                acc += share[u]
            nxt[v] = damping * (acc + pers[v] * dangling) + (1.0 - damping) * pers[v]
        diff = 0.0
        for v in order:
            diff += abs(nxt[v] - p[v])
        p = nxt
        if diff < tol:
            converged = True
            break
    return p, it, converged


# ------------------------------------------------------------------ tohumlar
def taint_seeds(graph: Mapping[str, Any], records: Sequence[Mapping[str, str]],
                path_rows: Sequence[Mapping[str, str]]) -> dict[str, dict[str, int]]:
    """node_id -> işaret sayıları (TAINT_FLAGS); yalnız tohum düğümleri, sıralı.

    records: örneğin matches.tsv satırları; path_rows: örneğin paths.tsv satırları.
    """
    nodes = node_map(graph)
    flags: dict[str, dict[str, int]] = {}
    sources: dict[str, list[int]] = {}

    def bump(nid: str, *keys: str) -> None:
        if nid not in nodes:
            raise SeedMismatch(f"tohum grafta yok: {nid}")
        f = flags.setdefault(nid, {k: 0 for k in TAINT_FLAGS})
        for k in keys:
            f[k] += 1

    for r in records:
        role, nid, attr = r["role"], r["node_id"], r["pattern"].startswith(ATTR_PREFIX)
        if role == "sink":
            bump(nid, "sink_records", *(("sink_attr",) if attr else ()))
        elif role == "sanitizer":
            bump(nid, "sanitizer_records", *(("sanitizer_attr",) if attr else ()))
        elif role == "source":
            if nid not in nodes:
                raise SeedMismatch(f"kaynak kaydının düğümü grafta yok: {nid}")
            c = sources.setdefault(nid, [0, 0])
            c[0] += 1
            c[1] += r["flag"] == "specific"
        else:
            raise SeedMismatch(f"geçersiz rol: {role!r}")
    for p in path_rows:
        pn = p["nodes"].split(NODE_SEP)
        hops = int(p["hops"])
        if len(pn) != hops + 1 or pn[0] != p["source_node"] or pn[-1] != p["sink_node"]:
            raise SeedMismatch(f"yol satırı kendi içinde tutarsız: {p['nodes']}")
        spec = p["source_flag"] == "specific"
        if hops == 0:
            bump(pn[0], "same_node", *(("same_node_specific",) if spec else ()))
            continue
        for nid in sorted(set(pn)):
            bump(nid, "path_rows", *(("path_rows_specific",) if spec else ()))
        bump(pn[0], "path_source")
        bump(pn[-1], "path_sink")
    for nid, f in flags.items():
        f["source_records"], f["source_specific"] = sources.get(nid, (0, 0))
    return dict(sorted(flags.items()))


def loc_seeds(graph: Mapping[str, Any], coverage_rows: Sequence[Mapping[str, str]]
              ) -> dict[str, int]:
    """node_id -> en iç düğümü olduğu değişen aralık sayısı (yalnız status=covered)."""
    nodes = node_map(graph)
    out: dict[str, int] = {}
    for r in coverage_rows:
        if r["status"] != "covered":
            continue
        if r["node_id"] not in nodes:
            raise SeedMismatch(f"değişen aralığın düğümü grafta yok: {r['node_id']}")
        out[r["node_id"]] = out.get(r["node_id"], 0) + 1
    return dict(sorted(out.items()))


def taint_reason(scope: str, seeds: Mapping[str, Any]) -> str:
    """'' (tohumlu) ya da TAINT_REASONS'tan biri."""
    if scope == "out_of_taint":
        if seeds:
            raise SeedMismatch("out_of_taint örnekte taint tohumu var")
        return "out_of_taint"
    if scope != "in_taint":
        raise SeedMismatch(f"geçersiz taint_scope: {scope!r}")
    return "" if seeds else "no_sink_or_sanitizer"


def loc_reason(coverage_rows: Sequence[Mapping[str, str]], seeds: Mapping[str, Any]) -> str:
    if seeds:
        return ""
    return "no_covered_range" if coverage_rows else "no_changed_range"


# ------------------------------------------------------------------ özellikler
def structural(graph: Mapping[str, Any], records: Sequence[Mapping[str, str]],
               max_dist: int) -> dict[str, dict]:
    """node_id -> düzeltmeden bağımsız sütunlar (pr_* hariç), node_id sırasıyla."""
    nodes = node_map(graph)
    calls = adjacency(graph, ("calls",))
    callers: dict[str, set] = {}
    callees: dict[str, set] = {}
    for e in graph["ref_edges"]:
        if e["kind"] == "calls" and e["src"] != e["dst"]:
            callees.setdefault(e["src"], set()).add(e["dst"])
            callers.setdefault(e["dst"], set()).add(e["src"])
    children: dict[str, int] = {}
    for n in nodes.values():
        if n["parent"] is not None:
            children[n["parent"]] = children.get(n["parent"], 0) + 1
    by_role = {"source": set(), "source_specific": set(), "sink": set()}
    for r in records:
        if r["role"] == "source":
            by_role["source"].add(r["node_id"])
            if r["flag"] == "specific":
                by_role["source_specific"].add(r["node_id"])
        elif r["role"] == "sink":
            by_role["sink"].add(r["node_id"])
    for nid in set().union(*by_role.values()):
        if nid not in nodes:
            raise SeedMismatch(f"kaydın düğümü grafta yok: {nid}")
    dists = {k: bfs_distances(calls, v, max_dist) for k, v in by_role.items()}
    out = {}
    for nid in sorted(nodes):
        n = nodes[nid]
        depth, a = 0, n["parent"]
        while a is not None:
            depth += 1
            a = nodes[a]["parent"]
        out[nid] = {
            "node_id": nid, "kind": n["kind"], "path": n["path"], "start": n["start"],
            "end": n["end"], "own_tokens": n["own_tokens"], "tokens": n["tokens"],
            "depth": depth, "n_children": children.get(nid, 0),
            "calls_in": len(callers.get(nid, ())), "calls_out": len(callees.get(nid, ())),
            "dist_source": dists["source"].get(nid, ""),
            "dist_source_specific": dists["source_specific"].get(nid, ""),
            "dist_sink": dists["sink"].get(nid, ""),
        }
    return out


def fmt_float(x: float) -> str:
    return repr(float(x))


# ------------------------------------------------------------------ özet
def summary_rows(vuln_id: str, graph: Mapping[str, Any], seeds: Mapping[str, Mapping],
                 reasons: Mapping[str, str], pr_info: Mapping[str, tuple[int, bool]],
                 n_ranges: tuple[int, int], feats: Mapping[str, Mapping], max_iter: int
                 ) -> list[tuple[str, str, int, int]]:
    """Uzun biçim (scope, key, numerator, denominator); anahtarlar sıralı.

      U;nodes                          |U| / |U|
      U;own_tokens                     U'nun own_tokens toplamı / modül düğümlerinin tokens toplamı
      seeds;arm=<a>;nodes              |S| / |U|
      seeds;arm=<a>;own_tokens         S'nin own_tokens toplamı / U'nunki
      seeds;arm=<a>;none               tohumsuz 1 / 1
      seeds;arm=<a>;reason=<r>         neden r ise 1 / 1 (kolun her nedeni, sıfır dahil)
      seeds;arm=taint;flag=<f>         işareti > 0 olan tohum / |S|
      seeds;arm=loc;ranges_covered     kapsanan değişen aralık / değişen aralık
      pagerank;arm=<a>;iterations      yineleme / max_iter     (yalnız tohumlu kolda)
      pagerank;arm=<a>;converged       tol'a inildi 1 / 1      (yalnız tohumlu kolda)
      dist;to=<t>;reached              mesafesi yazılan düğüm / |U|
    """
    nodes = graph["nodes"]
    own = {n["id"]: n["own_tokens"] for n in nodes}
    u_own = sum(own.values())
    rows: dict[str, tuple[int, int]] = {
        "U;nodes": (len(nodes), len(nodes)),
        "U;own_tokens": (u_own, sum(n["tokens"] for n in nodes if n["kind"] == "module")),
    }
    for arm, arm_reasons in (("taint", TAINT_REASONS), ("loc", LOC_REASONS)):
        s = seeds[arm]
        rows[f"seeds;arm={arm};nodes"] = (len(s), len(nodes))
        rows[f"seeds;arm={arm};own_tokens"] = (sum(own[nid] for nid in s), u_own)
        rows[f"seeds;arm={arm};none"] = (int(not s), 1)
        for r in arm_reasons:
            rows[f"seeds;arm={arm};reason={r}"] = (int(reasons[arm] == r), 1)
        if arm in pr_info:
            it, conv = pr_info[arm]
            rows[f"pagerank;arm={arm};iterations"] = (it, max_iter)
            rows[f"pagerank;arm={arm};converged"] = (int(conv), 1)
    for f in TAINT_FLAGS:
        rows[f"seeds;arm=taint;flag={f}"] = (sum(v[f] > 0 for v in seeds["taint"].values()),
                                             len(seeds["taint"]))
    rows["seeds;arm=loc;ranges_covered"] = n_ranges
    for t in ("source", "source_specific", "sink"):
        rows[f"dist;to={t};reached"] = (sum(v[f"dist_{t}"] != "" for v in feats.values()),
                                        len(nodes))
    return [(vuln_id, k, n, d) for k, (n, d) in sorted(rows.items())]


def total_rows(rows: Iterable[tuple[str, str, int, int]], scope: str = "ALL"
               ) -> list[tuple[str, str, int, int]]:
    """Anahtar başına pay ve payda toplamı (none/reason/converged: örnek sayısı paydası)."""
    tot: dict[str, list[int]] = {}
    for _, k, n, d in rows:
        t = tot.setdefault(k, [0, 0])
        t[0] += n
        t[1] += d
    return [(scope, k, n, d) for k, (n, d) in sorted(tot.items())]
