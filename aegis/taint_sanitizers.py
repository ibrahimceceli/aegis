"""Taint yolları üzerinde sanitizer kanıtı (Hafta 6 iş 5).

İş 4'ün yol satırları (aegis.taint_paths, paths.tsv) ile iş 3'ün role=sanitizer
eşleşme kayıtları (matches.tsv) birleştirilir: bir sanitizer kaydı, bir yolun
düğümlerinden birinde ve aşağıdaki konum kuralına uyuyorsa o yolun kanıtıdır.
Hedef sayı yoktur; yol süzülmez (kanıtı olan yol da yerinde kalır). Resmî
düzeltme, exploit testi, advisory, varyant, payload ve kaynak kodu okunmaz.

KONUM KURALI (akışa duyarsız; argüman ya da değişken ilişkisi aranmaz). Yolun
düğüm dizisi n_0 (kaynak düğümü) ... n_k (havuz düğümü), k = hops:
  k = 0 (kaynak = havuz düğümü)   : position=same,  source_line <= line <= sink_line
                                   (source_line > sink_line ise aralık boştur)
  k >= 1, i = 0                   : position=source, line >= source_line
  k >= 1, i = k                   : position=sink,   line <= sink_line
  k >= 1, 0 < i < k               : position=intermediate, her satır
Sütun karşılaştırılmaz (aynı satırdaki kayıt sınırın içindedir).

DÜĞÜM TEKRARI. İş 4'ün en kısa yolları bir düğümü iki kez içermez; yine de bir
düğüm yolda birden çok kez geçerse kural her geçiş için ayrı uygulanır ve
sonuçlar birleştirilir: kayıt, geçişlerden en az biri kabul ediyorsa kanıttır.
Kayıt yol başına tek kanıt satırıdır; position, kabul eden ilk geçişin
(yol sırasında) konumudur.

KAYITLAR. Bütün role=sanitizer kayıtları girer (resolved=0 ve resolved=1);
resolved ve flag (strength: strong/weak) kanıt satırına taşınır.

YOL DURUMU (PATH_STATUSES):
  strong    : en az bir strong kanıt
  weak_only : kanıt var, hepsi weak
  none      : kanıt yok

OFF_PATH. Örneğin hiçbir yolunun kanıtı olmayan sanitizer kaydı off_path'tir;
yalnız sayılır, satır yazılmaz. Yolu olmayan örnekte bütün sanitizer kayıtları
off_path'tir.

ÖRNEK DURUMU (SAMPLE_STATUSES). İş 4 özetindeki status=searched olmayan örnek
aynı status'u taşır (out_of_taint, no_sink, no_source). searched örnek, yolu
varsa with_path, yoksa no_path olur.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping, Sequence

from aegis import taint_paths as TP

STRENGTHS = ("strong", "weak")
POSITIONS = ("source", "sink", "intermediate", "same")
PATH_STATUSES = ("strong", "weak_only", "none")
SAMPLE_STATUSES = ("out_of_taint", "no_sink", "no_source", "no_path", "with_path")
SOURCE_SCOPES = ("all", "specific")
EVIDENCE_COLUMNS = ("path_no", "vuln_id", "cwe", "node_id", "position", "line", "col",
                    "text", "pattern", "strength", "resolved")
PATH_STATUS_COLUMNS = ("path_no", "vuln_id", "cwe", "hops", "source_flag", "status",
                       "n_strong", "n_weak")


class PathMismatch(ValueError):
    """Yol satırı ya da sanitizer kaydı kendi içinde veya örnekle tutmuyor."""


@dataclass(frozen=True)
class SanRecord:
    """matches.tsv'deki bir role=sanitizer kaydının kanıta giren alanları."""
    vuln_id: str
    cwe: str
    node_id: str
    path: str
    line: int
    col: int
    text: str
    pattern: str
    pattern_index: int
    strength: str
    resolved: str

    @classmethod
    def from_row(cls, r: Mapping[str, str]) -> "SanRecord":
        if r["role"] != "sanitizer":
            raise PathMismatch(f"sanitizer olmayan kayıt: {r['role']!r}")
        if r["flag"] not in STRENGTHS:
            raise PathMismatch(f"geçersiz sanitizer flag'i: {r['flag']!r}")
        return cls(r["vuln_id"], r["cwe"], r["node_id"], r["path"], int(r["line"]),
                   int(r["col"]), r["text"], r["pattern"], int(r["pattern_index"]),
                   r["flag"], r["resolved"])

    def sort_key(self) -> tuple:
        return (self.path, self.line, self.col, self.pattern_index, self.node_id,
                self.pattern, self.text, self.strength, self.resolved)


@dataclass(frozen=True)
class PathRow:
    """paths.tsv'deki bir yol satırının kanıta giren alanları; path_no 1-tabanlı."""
    path_no: int
    vuln_id: str
    cwe: str
    nodes: tuple
    source_line: int
    sink_line: int
    source_flag: str

    @property
    def hops(self) -> int:
        return len(self.nodes) - 1

    @classmethod
    def from_row(cls, path_no: int, r: Mapping[str, str]) -> "PathRow":
        nodes = tuple(r["nodes"].split(TP.NODE_SEP))
        dirs = tuple(r["dirs"].split(",")) if r["dirs"] else ()
        hops = int(r["hops"])
        if len(nodes) != hops + 1 or len(dirs) != hops:
            raise PathMismatch(f"yol {path_no}: hops/nodes/dirs tutmuyor")
        if nodes[0] != r["source_node"] or nodes[-1] != r["sink_node"]:
            raise PathMismatch(f"yol {path_no}: uç düğümler source_node/sink_node değil")
        if r["source_flag"] not in TP.FLAGS:
            raise PathMismatch(f"yol {path_no}: geçersiz source_flag {r['source_flag']!r}")
        return cls(path_no, r["vuln_id"], r["cwe"], nodes, int(r["source_line"]),
                   int(r["sink_line"]), r["source_flag"])


def position_of(p: PathRow, rec: SanRecord) -> str | None:
    """Kaydı kabul eden ilk geçişin konumu; hiçbir geçiş kabul etmezse None."""
    k = p.hops
    for i, nid in enumerate(p.nodes):
        if nid != rec.node_id:
            continue
        if k == 0:
            if p.source_line <= rec.line <= p.sink_line:
                return "same"
        elif i == 0:
            if rec.line >= p.source_line:
                return "source"
        elif i == k:
            if rec.line <= p.sink_line:
                return "sink"
        else:
            return "intermediate"
    return None


@dataclass(frozen=True)
class Evidence:
    path: PathRow
    rec: SanRecord
    position: str

    def row(self) -> list[str]:
        r = self.rec
        vals = [self.path.path_no, self.path.vuln_id, self.path.cwe, r.node_id,
                self.position, r.line, r.col, r.text, r.pattern, r.strength, r.resolved]
        return [str(v) for v in vals]


def path_status(n_strong: int, n_weak: int) -> str:
    if n_strong:
        return "strong"
    return "weak_only" if n_weak else "none"


def collect(paths: Sequence[PathRow], records: Iterable[SanRecord]
            ) -> tuple[list[Evidence], list[list[str]], list[SanRecord]]:
    """Bir örneğin (kanıtlar, yol durum satırları, off_path kayıtları).

    Kanıtlar path_no, sonra kayıt sort_key sırasıyla; yol durumları path_no
    sırasıyla; off_path kayıtları sort_key sırasıyla.
    """
    recs = sorted(records, key=SanRecord.sort_key)
    ev: list[Evidence] = []
    status_rows: list[list[str]] = []
    used: set[int] = set()
    for p in sorted(paths, key=lambda x: x.path_no):
        n = {"strong": 0, "weak": 0}
        for j, r in enumerate(recs):
            pos = position_of(p, r)
            if pos is None:
                continue
            ev.append(Evidence(p, r, pos))
            n[r.strength] += 1
            used.add(j)
        status_rows.append([str(v) for v in (p.path_no, p.vuln_id, p.cwe, p.hops, p.source_flag,
                                             path_status(n["strong"], n["weak"]),
                                             n["strong"], n["weak"])])
    off = [r for j, r in enumerate(recs) if j not in used]
    return ev, status_rows, off


def sample_status(paths_status: str, n_paths: int) -> str:
    """İş 4 status'undan örnek durumu (bkz. modül belgesi)."""
    if paths_status not in TP.STATUSES:
        raise PathMismatch(f"geçersiz iş 4 status'u: {paths_status!r}")
    if paths_status != "searched":
        if n_paths:
            raise PathMismatch(f"{paths_status} örnekte yol satırı var")
        return paths_status
    return "with_path" if n_paths else "no_path"


# ------------------------------------------------------------------ özet
def summary_rows(vuln_id: str, cwe: str, status: str, paths: Sequence[PathRow],
                 status_rows: Sequence[Sequence[str]], evidence: Sequence[Evidence],
                 records: Sequence[SanRecord], off: Sequence[SanRecord]
                 ) -> list[tuple[str, str, int, int]]:
    """Uzun biçim (scope, key, numerator, denominator); anahtarlar sıralı.

    cwe ve status her örnekte. Yol anahtarları searched örneklerde (with_path,
    no_path; no_path'te paydalar 0):
      paths;sources=all|specific;status=<s>    durumu s olan yol / o kapsamdaki yol
      evidence;rows                            kanıt satırı / yol satırı
      evidence;rows;strength=strong|weak       o güçte kanıt satırı / kanıt satırı
      evidence;rows;position=<p>               o konumda kanıt satırı / kanıt satırı
    Sanitizer anahtarları out_of_taint dışındaki örneklerde:
      sanitizers;off_path                      off_path kayıt / sanitizer kaydı
      sanitizers;off_path;strength=strong|weak off_path kayıt / o güçte sanitizer kaydı
    """
    rows: dict[str, tuple[int, int]] = {f"cwe={cwe}": (1, 1)}
    for s in SAMPLE_STATUSES:
        rows[f"status={s}"] = (int(s == status), 1)
    if status in ("with_path", "no_path"):
        flag_of = {p.path_no: p.source_flag for p in paths}
        for sc in SOURCE_SCOPES:
            sel = [r for r in status_rows if sc == "all" or flag_of[int(r[0])] == sc]
            for s in PATH_STATUSES:
                rows[f"paths;sources={sc};status={s}"] = (sum(r[5] == s for r in sel), len(sel))
        n_ev = len(evidence)
        rows["evidence;rows"] = (n_ev, len(paths))
        for st in STRENGTHS:
            rows[f"evidence;rows;strength={st}"] = (sum(e.rec.strength == st for e in evidence), n_ev)
        for pos in POSITIONS:
            rows[f"evidence;rows;position={pos}"] = (sum(e.position == pos for e in evidence), n_ev)
    if status != "out_of_taint":
        rows["sanitizers;off_path"] = (len(off), len(records))
        for st in STRENGTHS:
            rows[f"sanitizers;off_path;strength={st}"] = (
                sum(r.strength == st for r in off), sum(r.strength == st for r in records))
    return [(vuln_id, k, n, d) for k, (n, d) in sorted(rows.items())]


def total_rows(rows: Iterable[tuple[str, str, int, int]], scope: str = "ALL"
               ) -> list[tuple[str, str, int, int]]:
    """Anahtar başına toplam (taint_paths.total_rows ile aynı kural)."""
    return TP.total_rows(rows, scope)
