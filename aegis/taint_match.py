"""Taint kaynak/havuz/sanitizer eşleştirmesi (Hafta 6 iş 3).

Katalog v1 (aegis.taint_catalog) bir örneğin grafına (aegis.codegraph JSON'u) ve
zafiyetli kaynağına uygulanır; her aday nokta (düğüm, satır, sütun, metin, kalıp)
bir kayıttır. Hedef sayı yoktur; süzme yapılmaz. Varyant, payload, resmî
düzeltme, exploit testi ve advisory okunmaz. Grafa yazılmaz.

TARANAN NOKTALAR. Yalnız graf tarafından ayrıştırılmış (modül düğümü olan) test
dışı dosyalar taranır; dosya codegraph._parse ile yeniden ayrıştırılır.
  call   : her ast.Call. Satır = Call.lineno, sütun = Call.col_offset (graf
           kaydıyla aynı satır). Çağrının çözümü grafın kaydından gelir:
             çözümsüz (unresolved_calls): metin = kaydın callee'si (codegraph
               _callee_text kuralı), resolved=0, düğüm = kaydın src'si.
             çözülen (ref_edges kind=calls): metin = node_callee(dst)
               (`?.<qualname>`), resolved=1, text_kind=node, düğüm = src.
           Eşleme (yol, satır) gruplarıyla yapılır: gruptaki ast çağrı sayısı
           graf kayıt sayısına eşit olmalıdır (değilse GraphMismatch). Önce her
           çözümsüz kayıt, callee metni aynı olan ilk boştaki çağrıya (sütun
           sırasıyla) bağlanır; kalan çağrılar çözülen kayıtlara, önce ham
           metnin son bileşeni hedef düğümün adına eşit olana, sonra sırayla
           bağlanır. Aynı satırda birden çok çözülen çağrı varsa sütun bu
           yaklaşık kurala dayanır (asname'li `from m import f as g; g()` gibi);
           metin ve düğüm her durumda grafın kaydındandır.
  access : çağrısız öznitelik/ad erişimi. Load bağlamındaki ast.Attribute ya da
           ast.Name düğümü, bir Call'un func'u değilse ve noktalı bir zincirin iç
           parçası değilse kaydedilir; metin _callee_text kuralıyla (taban ad
           değilse `?.`). Bir zincirin yalnız en dış Load parçası kaydedilir:
           `x = request.args` -> access `request.args` (`request` ayrıca
           kaydedilmez). Çağrı func'u bir Attribute ise onun tabanı (func.value)
           ayrı bir access noktasıdır: `request.args.get(k)` -> call
           `request.args.get` + access `request.args`; `os.system(c)` -> call
           `os.system` + access `os`. Düz ad func'u (`f(x)`) access vermez.
           Store/Del bağlamındaki zincirin Load tabanı kaydedilir (`a.b = 1` ->
           access `a`). Zincirin tabanı ad değilse (çağrı, indeks) taban ayrıca
           gezilir: `f(x).y` -> access `?.y` + f'in çağrısı ve argümanları.
           Düğüm = graf düğüm aralıklarından satırı kapsayan en dar düğüm (eşit
           genişlikte grafın düğüm sırasında sonraki, yani daha içteki).
           Satır/sütun = düğümün lineno/col_offset'i. resolved = "-".

TAKMA AD. Dosyadaki bütün Import/ImportFrom deyimlerinden (modül düzeyi ve
fonksiyon içi; kapsam ayrımı yok) ad -> kanonik önek tablosu kurulur:
  `import a.b as m`          m -> a.b
  `import a.b`               a -> a (değişmez)
  `from M import x [as y]`   y (ya da x) -> M.x
  göreli `from . import x`   kanonikleşmez (x tabloya girmez)
  `import *`                 bağ üretmez
Bir ad farklı hedeflere (ya da bir göreli içe aktarmaya) bağlanırsa belirsizdir
ve kanonikleşmez. Kanonik metin, ham metnin ilk bileşeni tablodaysa o bileşenin
yerine hedefin yazılmasıdır: `sp.run` -> `subprocess.run`, `run` ->
`subprocess.run`, `ET.fromstring` -> `xml.etree.ElementTree.fromstring`. Tek
adımdır (takma adın takma adı izlenmez). GÖLGELEME YOK SAYILIR: `from os import
path; def f(path): path.join()` yine `os.path.join` olur (bilerek yaklaşık).
Çözülen çağrının `?.` metni kanonikleşmez.

EŞLEME. Her noktada aday metinler sırasıyla ham (raw) ve, farklıysa, kanonik
(canonical) metindir; çözülen çağrıda yalnız node metni. Her rolün kalıpları
katalog sırasıyla ve noktanın biçimiyle (form) süzülerek denenir; bir kalıp
için ilk eşleşen aday metin kayda girer (ikisi de eşleşirse tek kayıt, raw).
Roller:
  source    : katalogun common_sources'u, bütün örneklerde. flag = specificity.
  sink      : örneğin CWE'si `cwes` içindeyse o CWE'nin sinks'i. flag boş.
  sanitizer : aynı koşulla sanitizers. flag = strength.
CWE `out_of_taint` içindeyse havuz ve sanitizer kaydı üretilmez.
specificity ve strength süzülmez, kayda taşınır. pattern_index kalıbın kendi
listesindeki 0-tabanlı sırasıdır.
"""
from __future__ import annotations

import ast
from collections import Counter
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from aegis.codegraph import _callee_text, _parse
from aegis.taint_catalog import SPECIFICITY, STRENGTH, node_callee, pattern_matches

ROLES = ("source", "sink", "sanitizer")
TEXT_KINDS = ("raw", "canonical", "node")
RECORD_COLUMNS = (
    "vuln_id", "cwe", "role", "node_id", "path", "line", "col", "form", "text",
    "text_kind", "resolved", "pattern", "match", "flag", "pattern_index",
)
_ROLE_RANK = {r: i for i, r in enumerate(ROLES)}
_FLAGS = {"specificity": SPECIFICITY, "strength": STRENGTH, None: {""}}
# (form, text_kind, resolved): çözülen çağrı yalnız node metniyle eşlenir
_FORM_KINDS = (("call", "raw", "0"), ("call", "canonical", "0"), ("call", "node", "1"),
               ("access", "raw", "-"), ("access", "canonical", "-"))


class GraphMismatch(ValueError):
    """Kaynak ile graf kayıtları birbirini tutmuyor."""


@dataclass(frozen=True)
class Site:
    path: str
    line: int
    col: int
    form: str  # call | access
    node_id: str
    texts: tuple  # ((metin, text_kind), ...) deneme sırasıyla
    resolved: str  # "1" | "0" | "-"


@dataclass(frozen=True)
class Record:
    vuln_id: str
    cwe: str
    role: str
    node_id: str
    path: str
    line: int
    col: int
    form: str
    text: str
    text_kind: str
    resolved: str
    pattern: str
    match: str
    flag: str
    pattern_index: int

    def sort_key(self) -> tuple:
        return (self.vuln_id, self.path, self.line, self.col, _ROLE_RANK[self.role],
                self.pattern_index, self.form, self.text, self.text_kind,
                self.node_id, self.resolved)

    def row(self) -> list[str]:
        return [str(getattr(self, c)) for c in RECORD_COLUMNS]


# ------------------------------------------------------------------ takma ad
def alias_table(tree: ast.AST) -> dict[str, str]:
    """Ad -> kanonik önek (yalnız ad'dan farklı ve belirsiz olmayanlar)."""
    binds: dict[str, set] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for al in n.names:
                if al.asname:
                    binds.setdefault(al.asname, set()).add(al.name)
                else:
                    top = al.name.split(".")[0]
                    binds.setdefault(top, set()).add(top)
        elif isinstance(n, ast.ImportFrom):
            for al in n.names:
                if al.name == "*":
                    continue
                target = None if n.level else f"{n.module}.{al.name}"
                binds.setdefault(al.asname or al.name, set()).add(target)
    out = {}
    for name, targets in binds.items():
        if len(targets) == 1:
            (t,) = targets
            if t is not None and t != name:
                out[name] = t
    return dict(sorted(out.items()))


def canonical(text: str, aliases: Mapping[str, str]) -> str | None:
    """Ham metnin kanonik hâli; ilk bileşen tabloda değilse None."""
    head, sep, rest = text.partition(".")
    t = aliases.get(head)
    return None if t is None else t + sep + rest


def _texts(raw: str, aliases: Mapping[str, str]) -> tuple:
    c = canonical(raw, aliases)
    return ((raw, "raw"),) if c is None or c == raw else ((raw, "raw"), (c, "canonical"))


# ------------------------------------------------------------------ noktalar
def access_exprs(tree: ast.AST) -> list[ast.expr]:
    """Kaydedilecek access düğümleri (kural modül belgesinde), kaynak sırasıyla."""
    funcs = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    out: list[ast.expr] = []
    stack: list[ast.AST] = [tree]
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.Attribute, ast.Name)):
            if id(n) in funcs:  # çağrı func'u: kendisi call, Attribute tabanı access adayı
                if isinstance(n, ast.Attribute):
                    stack.append(n.value)
                continue
            if not isinstance(n.ctx, ast.Load):
                if isinstance(n, ast.Attribute):
                    stack.append(n.value)
                continue
            out.append(n)
            v = n
            while isinstance(v, ast.Attribute):
                v = v.value
            if not isinstance(v, ast.Name):
                stack.append(v)
            continue
        stack.extend(reversed(list(ast.iter_child_nodes(n))))
    out.sort(key=lambda e: (e.lineno, e.col_offset))
    return out


def _innermost(nodes: Sequence[Mapping[str, Any]], line: int) -> Mapping[str, Any]:
    best = None
    for nd in nodes:  # grafın sırası: ebeveyn çocuklarından önce
        if nd["start"] <= line <= nd["end"]:
            if best is None or nd["end"] - nd["start"] <= best["end"] - best["start"]:
                best = nd
    if best is None:
        raise GraphMismatch(f"satırı kapsayan düğüm yok: {nodes[0]['path']}:{line}")
    return best


def _node_name(node_id: str) -> str:
    if "::" not in node_id:  # modül: adı yok; hedef denetimi aşağıda
        return ""
    return node_id.split("::", 1)[1].split("#", 1)[0].rsplit(".", 1)[-1]


def _call_sites(path: str, tree: ast.AST, aliases: Mapping[str, str],
                unres: list[Mapping[str, Any]], res: list[Mapping[str, Any]]) -> list[Site]:
    calls: dict[int, list[tuple[int, str]]] = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            calls.setdefault(n.lineno, []).append((n.col_offset, _callee_text(n.func)))
    g_unres: dict[int, list] = {}
    for u in unres:
        g_unres.setdefault(u["line"], []).append(u)
    g_res: dict[int, list] = {}
    for e in res:
        g_res.setdefault(e["line"], []).append(e)

    sites: list[Site] = []
    for line in sorted(set(calls) | set(g_unres) | set(g_res)):
        asts = sorted(calls.get(line, []))
        us = sorted(g_unres.get(line, []), key=lambda u: (u["callee"], u["src"], u["reason"]))
        rs = sorted(g_res.get(line, []), key=lambda e: (e["src"], e["dst"], e["rule"]))
        if len(asts) != len(us) + len(rs):
            raise GraphMismatch(f"{path}:{line}: {len(asts)} çağrı, graf {len(us)} çözümsüz "
                                f"+ {len(rs)} çözülen")
        taken: list[Mapping | None] = [None] * len(asts)
        for u in us:
            i = next((i for i, (_, raw) in enumerate(asts)
                      if taken[i] is None and raw == u["callee"]), None)
            if i is None:
                raise GraphMismatch(f"{path}:{line}: graf callee {u['callee']!r} kaynakta yok")
            taken[i] = u
        free = [i for i in range(len(asts)) if taken[i] is None]
        left = list(rs)
        for i in list(free):
            last = asts[i][1].rsplit(".", 1)[-1]
            e = next((e for e in left if _node_name(e["dst"]) == last), None)
            if e is not None:
                taken[i] = e
                left.remove(e)
                free.remove(i)
        for i, e in zip(free, left):
            taken[i] = e
        for (col, raw), rec in zip(asts, taken):
            if "dst" in rec:
                text = node_callee(rec["dst"])
                if text is None:
                    raise GraphMismatch(f"{path}:{line}: çağrı hedefi modül: {rec['dst']}")
                sites.append(Site(path, line, col, "call", rec["src"], ((text, "node"),), "1"))
            else:
                sites.append(Site(path, line, col, "call", rec["src"], _texts(raw, aliases), "0"))
    return sites


def sample_sites(graph: Mapping[str, Any], files: Iterable[tuple[str, bytes]]
                 ) -> tuple[list[Site], dict[str, int]]:
    """Bir örneğin bütün noktaları ve tarama sayıları.

    files: test dışı (yol, bayt) çiftleri. Grafta modül düğümü olmayan dosya
    (ayrıştırılamamış) atlanır. Graf ile kaynak tutmazsa GraphMismatch.
    """
    missing = [k for k in ("nodes", "unresolved_calls", "ref_edges") if k not in graph]
    if missing:
        raise GraphMismatch(f"grafta alan yok: {missing}")
    nodes_by_path: dict[str, list] = {}
    path_of: dict[str, str] = {}
    for nd in graph["nodes"]:
        nodes_by_path.setdefault(nd["path"], []).append(nd)
        path_of[nd["id"]] = nd["path"]

    def node_path(rec: Mapping[str, Any], key: str, where: str) -> str:
        nid = rec.get(key)
        if nid not in path_of:
            raise GraphMismatch(f"{where} kaydının {key}'i düğüm değil: {dict(rec)}")
        return path_of[nid]

    unres_by: dict[str, list] = {}
    for u in graph["unresolved_calls"]:
        unres_by.setdefault(node_path(u, "src", "unresolved_calls"), []).append(u)
    res_by: dict[str, list] = {}
    for e in graph["ref_edges"]:
        if e.get("kind") == "calls":
            node_path(e, "dst", "ref_edges calls")
            res_by.setdefault(node_path(e, "src", "ref_edges calls"), []).append(e)

    files = sorted(files)
    given = {p for p, _ in files}
    if set(nodes_by_path) - given:
        raise GraphMismatch(f"grafta olup verilmeyen dosya: {sorted(set(nodes_by_path) - given)}")
    sites: list[Site] = []
    n_files = n_parsed = 0
    for path, source in files:
        n_files += 1
        if path not in nodes_by_path:
            continue
        tree, err = _parse(path, source)
        if err is not None:
            raise GraphMismatch(f"grafta var ama ayrışmıyor: {path} ({err.error_type})")
        n_parsed += 1
        aliases = alias_table(tree)
        nodes = nodes_by_path[path]
        sites.extend(_call_sites(path, tree, aliases, unres_by.get(path, []),
                                 res_by.get(path, [])))
        for e in access_exprs(tree):
            nd = _innermost(nodes, e.lineno)
            sites.append(Site(path, e.lineno, e.col_offset, "access", nd["id"],
                              _texts(_callee_text(e), aliases), "-"))
    span = {nd["id"]: (nd["start"], nd["end"]) for nd in graph["nodes"]}
    for s in sites:
        lo, hi = span[s.node_id]
        if not lo <= s.line <= hi:
            raise GraphMismatch(f"{s.path}:{s.line} düğüm aralığı dışında: {s.node_id}")
    calls = [s for s in sites if s.form == "call"]
    counts = {
        "files": n_files,
        "files_parsed": n_parsed,
        "call": len(calls),
        "call_resolved": sum(s.resolved == "1" for s in calls),
        "access": len(sites) - len(calls),
    }
    return sites, counts


# ------------------------------------------------------------------ eşleme
def role_patterns(catalog: Mapping[str, Any], cwe: str) -> list[tuple[str, list, str | None]]:
    """(rol, kalıplar, flag alanı); out_of_taint CWE'de yalnız kaynak."""
    out = [("source", catalog["common_sources"], "specificity")]
    entry = catalog["cwes"].get(cwe)
    if entry is not None:
        out.append(("sink", entry["sinks"], None))
        out.append(("sanitizer", entry["sanitizers"], "strength"))
    elif cwe not in catalog["out_of_taint"]:
        raise ValueError(f"katalogda olmayan CWE: {cwe}")
    return out


def taint_scope(catalog: Mapping[str, Any], cwe: str) -> str:
    return "in_taint" if cwe in catalog["cwes"] else "out_of_taint"


def match_sites(vuln_id: str, cwe: str, catalog: Mapping[str, Any],
                sites: Iterable[Site]) -> list[Record]:
    roles = role_patterns(catalog, cwe)
    out: list[Record] = []
    for s in sites:
        for role, patterns, flag_key in roles:
            for idx, p in enumerate(patterns):
                if p["form"] != s.form:
                    continue
                for text, kind in s.texts:
                    if pattern_matches(text, p):
                        out.append(Record(
                            vuln_id, cwe, role, s.node_id, s.path, s.line, s.col, s.form,
                            text, kind, s.resolved, p["pattern"], p["match"],
                            p[flag_key] if flag_key else "", idx))
                        break
    out.sort(key=Record.sort_key)
    return out


def summary_rows(vuln_id: str, cwe: str, catalog: Mapping[str, Any],
                 counts: Mapping[str, int], records: Sequence[Record]
                 ) -> list[tuple[str, str, int, int]]:
    """Uzun biçim (scope, key, numerator, denominator); anahtarlar sıralı."""
    den = {"call": counts["call"], "access": counts["access"]}
    rows: dict[str, tuple[int, int]] = {
        f"taint_scope={taint_scope(catalog, cwe)}": (1, 1),
        f"cwe={cwe}": (1, 1),
        "scanned;files": (counts["files_parsed"], counts["files"]),
        "scanned;form=call;resolved=1": (counts["call_resolved"], den["call"]),
        "scanned;form=call;resolved=0": (counts["call"] - counts["call_resolved"], den["call"]),
        "scanned;form=access": (den["access"], den["access"]),
    }
    # Uygulanabilir her birleşim sıfır da olsa yazılır; ALL paydası böylece doğru toplanır.
    combos = Counter((r.role, r.form, r.flag, r.text_kind, r.resolved) for r in records)
    applicable = set()
    for role, _, flag_key in role_patterns(catalog, cwe):
        for flag in sorted(_FLAGS[flag_key]):
            for form, kind, res in _FORM_KINDS:
                applicable.add((role, form, flag, kind, res))
    if set(combos) - applicable:
        raise ValueError(f"beklenmeyen birleşim: {sorted(set(combos) - applicable)}")
    for role, form, flag, kind, res in applicable:
        rows[f"records;role={role};form={form};flag={flag};text_kind={kind};resolved={res}"] = (
            combos[(role, form, flag, kind, res)], den[form])
    sites: dict[tuple[str, str], set] = {}
    for r in records:
        sites.setdefault((r.role, r.form), set()).add((r.path, r.line, r.col, r.node_id, r.resolved))
    for role, _, _ in role_patterns(catalog, cwe):
        for form in ("call", "access"):
            rows[f"sites;role={role};form={form}"] = (len(sites.get((role, form), ())), den[form])
    return [(vuln_id, k, n, d) for k, (n, d) in sorted(rows.items())]


def total_rows(rows: Iterable[tuple[str, str, int, int]], scope: str = "ALL"
               ) -> list[tuple[str, str, int, int]]:
    """Örnek satırlarının anahtar başına toplamı. taint_scope ve cwe paydası örnek sayısı."""
    rows = list(rows)
    n_samples = len({r[0] for r in rows})
    tot: dict[str, list[int]] = {}
    for _, k, n, d in rows:
        t = tot.setdefault(k, [0, 0])
        t[0] += n
        t[1] += d
    out = []
    for k, (n, d) in sorted(tot.items()):
        if k.startswith(("taint_scope=", "cwe=")):
            d = n_samples
        out.append((scope, k, n, d))
    return out
