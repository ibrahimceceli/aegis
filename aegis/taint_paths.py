"""Taint yol araması (Hafta 6 iş 4).

İş 3'ün eşleşme kayıtlarından (aegis.taint_match, matches.tsv) her havuz
kaydına, kaynak kayıtlarından çağrı grafı (aegis.codegraph JSON'u) üzerinde üst
sınırlı, belirlenimci yollar aranır; yollardaki düğümler aday kanıt kümesidir.
Hedef sayı yoktur; süzme yapılmaz. Sanitizer kayıtları kullanılmaz (iş 5).
Varyant, payload, resmî düzeltme, exploit testi ve kaynak kodu okunmaz; grafa
yazılmaz.

YOL KENARLARI. Yalnız ref_edges kind=calls. Bir (src, dst) çifti, kaç çağrı
satırı olursa olsun tek kenardır. İki yön:
  down : src -> dst (çağıran -> çağrılan; argümanla akış)
  up   : dst -> src (çağrılan -> çağıran; dönüş değeriyle akış)
contains ve imports yol kenarı değildir. Kendine çağrı (src == dst) kenardır ama
ziyaret kuralı yüzünden hiçbir en kısa yola girmez.

BİÇİM up*down*. Kaynak düğümünden başlayarak önce sıfır ya da daha çok up, sonra
sıfır ya da daha çok down; down'dan sonra up gelemez. Durum uzayı (düğüm, faz):
faz "up" iken up ve down kenarları, faz "down" iken yalnız down kenarları
izlenir; down kenarı fazı "down" yapar. BFS bir durumu ilk bulduğu yolla tutar.
Bir durumdan komşular (komşu düğüm kimliği, yön sırası up < down) sırasıyla
gezilir. En çok MAX_HOPS kenar. Hedef düğüme varan ilk durumun yolu (en kısa,
eşitlikte bu gezinme sırasında ilk bulunan) o (kaynak düğümü, havuz düğümü)
çiftinin tek yoludur. En kısa yol bir düğümü iki kez içeremez: X'e up fazında
varıp sonra yine X'e dönen bir yol, ilk X'ten doğrudan devam ederek kısalır.

HAVUZ BAŞINA KAYNAK. Her havuz kaydı için yolu olan kaynak kayıtları (hops,
kaynak node_id, line, col, pattern_index) sırasıyla dizilir; ilk
MAX_SOURCES_PER_SINK tanesi yol satırı olur. Aynı düğümdeki birden çok kaynak
kaydı aynı yolu paylaşır, ayrı satırdır.

0 KENAR. Kaynak ve havuz aynı düğümdeyse yol 0 kenarlıdır (dirs boş).
defuse_link = 1 yalnız 0 kenarlı yolda ve o düğümün defuse tablosunda def_line =
kaynak satırı ve use_line = havuz satırı olan bir kayıt varsa (değişken adı
aranmaz); aksi 0. Çok kenarlı yolda "-". Satır sırası (kaynak havuzdan sonra
gelse de) süzülmez.

İŞARETLER. Kaynağın flag'i (specific/broad) ve iki kaydın resolved değeri yol
satırına taşınır; özet hem bütün yolları hem yalnız specific kaynaklı yolları
sayar.

ADAY KANIT VE MALİYET. Bir örneğin aday düğümleri = yol satırlarındaki bütün
düğümlerin birleşimi (kaynak ve havuz düğümü dahil). counted = düğümün graf
parent zincirindeki hiçbir atası kümede değil. Maliyet = counted düğümlerin
tokens toplamı (bir düğümün tokens'i iç düğümlerini kapsadığı için ata
çıkarılmadan toplanırsa çift sayılır).

DURUM. Her örnek tek bir status taşır (sıra önemlidir):
  out_of_taint : iş 3 özetinde taint_scope=out_of_taint (o zaman havuz/sanitizer
                 kaydı olmamalıdır; varsa MatchMismatch)
  no_sink      : in_taint, havuz kaydı yok
  no_source    : in_taint, havuz var, kaynak kaydı yok
  searched     : arama yapıldı (yol bulunmamış olabilir)
Yol yalnız searched örneklerdedir.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

MAX_HOPS = 4
MAX_SOURCES_PER_SINK = 3
SHAPE = "up*down*"
NODE_SEP = " > "  # düğüm kimliklerinde `>` geçebilir (`f.<locals>.g`), boşluk geçmez
DIRS = ("up", "down")
STATUSES = ("out_of_taint", "no_sink", "no_source", "searched")
FLAGS = ("specific", "broad")
PATH_COLUMNS = (
    "vuln_id", "cwe", "sink_node", "sink_line", "sink_col", "sink_pattern",
    "source_node", "source_line", "source_col", "source_pattern", "source_flag",
    "source_resolved", "sink_resolved", "hops", "nodes", "dirs", "defuse_link",
)
NODE_COLUMNS = ("vuln_id", "node_id", "kind", "tokens", "on_paths", "is_source",
                "is_sink", "counted")
_DIR_RANK = {d: i for i, d in enumerate(DIRS)}


class MatchMismatch(ValueError):
    """Eşleşme kayıtları graf ya da iş 3 özetiyle tutmuyor."""


@dataclass(frozen=True)
class Point:
    """matches.tsv'deki bir kaynak ya da havuz kaydının yol aramasına giren alanları."""
    role: str
    node_id: str
    path: str
    line: int
    col: int
    pattern: str
    pattern_index: int
    flag: str
    resolved: str

    @classmethod
    def from_row(cls, r: Mapping[str, str]) -> "Point":
        return cls(r["role"], r["node_id"], r["path"], int(r["line"]), int(r["col"]),
                   r["pattern"], int(r["pattern_index"]), r["flag"], r["resolved"])

    def sort_key(self) -> tuple:
        return (self.path, self.line, self.col, self.pattern_index, self.node_id,
                self.pattern, self.resolved)


@dataclass(frozen=True)
class FoundPath:
    sink: Point
    source: Point
    nodes: tuple  # kaynak düğümünden havuz düğümüne
    dirs: tuple
    defuse_link: str  # "1" | "0" | "-"

    @property
    def hops(self) -> int:
        return len(self.dirs)

    def row(self, vuln_id: str, cwe: str) -> list[str]:
        s, k = self.sink, self.source
        vals = [vuln_id, cwe, s.node_id, s.line, s.col, s.pattern, k.node_id, k.line,
                k.col, k.pattern, k.flag, k.resolved, s.resolved, self.hops,
                NODE_SEP.join(self.nodes), ",".join(self.dirs), self.defuse_link]
        return [str(v) for v in vals]


# ------------------------------------------------------------------ graf
def graph_index(graph: Mapping[str, Any]) -> tuple[dict, dict, dict]:
    """(düğümler, up komşuları, down komşuları); komşular kimlik sırasıyla.

    Bilinmeyen düğüme işaret eden calls kenarı ya da parent MatchMismatch'tir.
    """
    for key in ("nodes", "ref_edges"):
        if key not in graph:
            raise MatchMismatch(f"graf JSON'unda '{key}' alanı yok")
    nodes = {n["id"]: n for n in graph["nodes"]}
    for nid, n in nodes.items():
        if NODE_SEP in nid:
            raise MatchMismatch(f"düğüm kimliğinde ayırıcı var: {nid!r}")
        if n["parent"] is not None and n["parent"] not in nodes:
            raise MatchMismatch(f"parent düğüm değil: {nid} -> {n['parent']}")
    up: dict[str, set] = {}
    down: dict[str, set] = {}
    for e in graph["ref_edges"]:
        if e["kind"] != "calls":
            continue
        for k in ("src", "dst"):
            if e[k] not in nodes:
                raise MatchMismatch(f"calls kenarının {k}'i düğüm değil: {e[k]}")
        down.setdefault(e["src"], set()).add(e["dst"])
        up.setdefault(e["dst"], set()).add(e["src"])
    return (nodes, {k: tuple(sorted(v)) for k, v in up.items()},
            {k: tuple(sorted(v)) for k, v in down.items()})


def _neighbors(node: str, phase: str, up: Mapping, down: Mapping) -> list[tuple[str, str]]:
    cand = [(m, "down") for m in down.get(node, ())]
    if phase == "up":
        cand += [(m, "up") for m in up.get(node, ())]
    return sorted(cand, key=lambda c: (c[0], _DIR_RANK[c[1]]))


def shortest_paths(source: str, up: Mapping, down: Mapping, max_hops: int = MAX_HOPS
                   ) -> dict[str, tuple[tuple, tuple]]:
    """Kaynak düğümünden up*down* biçimli, en çok max_hops kenarlı yollar.

    Dönüş: hedef düğüm -> (düğümler, yönler); her hedef için ilk varılan durumun yolu.
    """
    start = (source, "up")
    parent: dict[tuple, tuple | None] = {start: None}
    depth = {start: 0}
    first: dict[str, tuple] = {source: start}
    queue = deque([start])
    while queue:
        state = queue.popleft()
        if depth[state] == max_hops:
            continue
        node, phase = state
        for m, d in _neighbors(node, phase, up, down):
            nxt = (m, "down" if d == "down" else phase)
            if nxt in parent:
                continue
            parent[nxt] = (state, d)
            depth[nxt] = depth[state] + 1
            first.setdefault(m, nxt)
            queue.append(nxt)
    out = {}
    for target, state in first.items():
        nodes, dirs = [state[0]], []
        while parent[state] is not None:
            state, d = parent[state]
            nodes.append(state[0])
            dirs.append(d)
        out[target] = (tuple(reversed(nodes)), tuple(reversed(dirs)))
    return out


# ------------------------------------------------------------------ örnek
def sample_status(scope: str, sinks: Sequence[Point], sources: Sequence[Point],
                  n_sanitizers: int) -> str:
    if scope == "out_of_taint":
        if sinks or n_sanitizers:
            raise MatchMismatch("out_of_taint örnekte havuz/sanitizer kaydı var")
        return "out_of_taint"
    if scope != "in_taint":
        raise MatchMismatch(f"geçersiz taint_scope: {scope!r}")
    if not sinks:
        return "no_sink"
    if not sources:
        return "no_source"
    return "searched"


def split_records(rows: Iterable[Mapping[str, str]]) -> tuple[list[Point], list[Point], int]:
    """(havuzlar, kaynaklar, sanitizer sayısı); havuz ve kaynak sort_key sırasıyla."""
    sinks, sources, n_san = [], [], 0
    for r in rows:
        if r["role"] == "sink":
            sinks.append(Point.from_row(r))
        elif r["role"] == "source":
            p = Point.from_row(r)
            if p.flag not in FLAGS:
                raise MatchMismatch(f"geçersiz kaynak flag'i: {p.flag!r}")
            sources.append(p)
        elif r["role"] == "sanitizer":
            n_san += 1
        else:
            raise MatchMismatch(f"geçersiz rol: {r['role']!r}")
    return sorted(sinks, key=Point.sort_key), sorted(sources, key=Point.sort_key), n_san


def _defuse_pairs(graph: Mapping[str, Any]) -> set[tuple[str, int, int]]:
    return {(x["node"], x["def_line"], x["use_line"]) for x in graph.get("defuse", ())}


def find_paths(graph: Mapping[str, Any], sinks: Sequence[Point], sources: Sequence[Point],
               max_hops: int = MAX_HOPS, max_sources: int = MAX_SOURCES_PER_SINK
               ) -> tuple[list[FoundPath], dict]:
    """Yol satırları (havuz sort_key, sonra sıra) ve sınırsız specific erişim sayısı.

    İkinci değer {"sinks_specific_uncapped": n}: en az bir specific kaynaktan
    geçerli yolu olan havuz kaydı sayısı (MAX_SOURCES_PER_SINK kesmesinden önce).
    """
    nodes, up, down = graph_index(graph)
    for p in list(sinks) + list(sources):
        if p.node_id not in nodes:
            raise MatchMismatch(f"kaydın düğümü grafta yok: {p.node_id}")
    defuse = _defuse_pairs(graph)
    reach = {nid: shortest_paths(nid, up, down, max_hops)
             for nid in sorted({p.node_id for p in sources})}
    out: list[FoundPath] = []
    uncapped = 0
    for s in sinks:
        cands = []
        for k in sources:
            hit = reach[k.node_id].get(s.node_id)
            if hit is not None:
                cands.append((len(hit[1]), k.node_id, k.line, k.col, k.pattern_index,
                              k.pattern, k.resolved, k, hit))
        cands.sort(key=lambda c: c[:7])
        uncapped += any(c[7].flag == "specific" for c in cands)
        for *_, k, (pnodes, pdirs) in cands[:max_sources]:
            if pdirs:
                link = "-"
            else:
                link = "1" if (s.node_id, k.line, s.line) in defuse else "0"
            out.append(FoundPath(s, k, pnodes, pdirs, link))
    return out, {"sinks_specific_uncapped": uncapped}


def candidate_nodes(graph: Mapping[str, Any], paths: Sequence[FoundPath]) -> tuple[list[dict], int]:
    """Aday düğüm satırları (node_id sırasıyla) ve maliyet."""
    nodes = {n["id"]: n for n in graph["nodes"]}
    on: dict[str, int] = {}
    srcs, snks = set(), set()
    for p in paths:
        for nid in set(p.nodes):
            on[nid] = on.get(nid, 0) + 1
        srcs.add(p.nodes[0])
        snks.add(p.nodes[-1])
    rows, cost = [], 0
    for nid in sorted(on):
        a, counted = nodes[nid]["parent"], 1
        while a is not None:
            if a in on:
                counted = 0
                break
            a = nodes[a]["parent"]
        tok = nodes[nid]["tokens"]
        cost += tok * counted
        rows.append({"node_id": nid, "kind": nodes[nid]["kind"], "tokens": tok,
                     "on_paths": on[nid], "is_source": int(nid in srcs),
                     "is_sink": int(nid in snks), "counted": counted})
    return rows, cost


# ------------------------------------------------------------------ özet
def summary_rows(vuln_id: str, cwe: str, status: str, graph: Mapping[str, Any],
                 sinks: Sequence[Point], paths: Sequence[FoundPath], extra: Mapping[str, int],
                 n_candidates: int, cost: int) -> list[tuple[str, str, int, int]]:
    """Uzun biçim (scope, key, numerator, denominator); anahtarlar sıralı.

    status ve cwe her örnekte. Yol anahtarları havuz kaydı olan örneklerde
    (searched ve no_source; no_source'ta pay 0):
      sinks;with_path;sources=all|specific   yolu olan havuz kaydı / havuz kaydı
      sinks;with_path;sources=specific;uncapped
                                             kesmeden önce specific yolu olan / havuz kaydı
      paths;sources=all|specific             yol satırı / havuz kaydı
      paths;sources=all|specific;hops=<k>    k kenarlı yol / o kapsamdaki yol (k = 0..MAX_HOPS)
      paths;sources=all;defuse_link=1        defuse bağlı / 0 kenarlı yol
      candidates;nodes                       aday düğüm / graf düğümü
      candidates;tokens                      maliyet / modül düğümlerinin tokens toplamı
    """
    rows: dict[str, tuple[int, int]] = {f"cwe={cwe}": (1, 1)}
    for s in STATUSES:
        rows[f"status={s}"] = (int(s == status), 1)
    if status in ("searched", "no_source"):
        n_sinks = len(sinks)
        scoped = {"all": list(paths), "specific": [p for p in paths if p.source.flag == "specific"]}
        for sc, ps in scoped.items():
            hit = {p.sink for p in ps}
            rows[f"sinks;with_path;sources={sc}"] = (len(hit), n_sinks)
            rows[f"paths;sources={sc}"] = (len(ps), n_sinks)
            for h in range(MAX_HOPS + 1):
                rows[f"paths;sources={sc};hops={h}"] = (sum(p.hops == h for p in ps), len(ps))
        rows["sinks;with_path;sources=specific;uncapped"] = (extra["sinks_specific_uncapped"], n_sinks)
        zero = [p for p in paths if p.hops == 0]
        rows["paths;sources=all;defuse_link=1"] = (sum(p.defuse_link == "1" for p in zero), len(zero))
        rows["candidates;nodes"] = (n_candidates, len(graph["nodes"]))
        rows["candidates;tokens"] = (cost, sum(n["tokens"] for n in graph["nodes"]
                                               if n["kind"] == "module"))
    return [(vuln_id, k, n, d) for k, (n, d) in sorted(rows.items())]


def total_rows(rows: Iterable[tuple[str, str, int, int]], scope: str = "ALL"
               ) -> list[tuple[str, str, int, int]]:
    """Anahtar başına pay ve payda toplamı; status ve cwe paydası örnek sayısı."""
    rows = list(rows)
    n_samples = len({r[0] for r in rows})
    tot: dict[str, list[int]] = {}
    for _, k, n, d in rows:
        t = tot.setdefault(k, [0, 0])
        t[0] += n
        t[1] += d
    out = []
    for k, (n, d) in sorted(tot.items()):
        if k.startswith(("status=", "cwe=")):
            d = n_samples
        out.append((scope, k, n, d))
    return out
