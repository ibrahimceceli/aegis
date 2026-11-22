"""Kanıt-temelli istem derleyicisi (Hafta 8 iş 1).

Saf Python modülü: dosya okumaz, dışarıdan verilen graf düğümleri, çözülmüş
kaynak satırları, seçim sırası ve token sayacı ile `aegis/prompting.py`
şablonunu kullanarak JSONL istem kayıtları üretir.

Varyant, payload_expr, exploit testi, düzeltme aralığı veya DB okunmaz;
`aegis/prompting.py`'den `SYSTEM_PROMPT`, `Excerpt` ve `build_user_prompt`
salt okunur içe aktarılır.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Sequence

from aegis import codegraph as G
from aegis import prompting as P

PROMPT_VERSION = "aegis-evidence-v1"
CONTEXT_LEN = 8192
MAX_NEW_TOKENS = 1536
TEMPLATE_OVERHEAD = 40
MERGE_GAP = 2

ARMS = ("taint", "loc")
SELECTORS = ("v2", "v2a", "v2b", "v1", "topk", "naive", "whole_file")
TAU_SELECTORS = ("v2", "v2a")
MAIN_TAU_Q = 90

CountFn = P.CountFn
NodeDict = Mapping[str, Any]


class EvidencePromptError(ValueError):
    """İstem derleme veya yapılandırma hatası."""


@dataclass(frozen=True)
class ConfigSpec:
    arm: str
    selector: str
    budget: int
    tau_q: int | None = None

    def canonical(self) -> str:
        if self.tau_q is not None:
            return f"{self.arm}:{self.selector}:{self.budget}:{self.tau_q}"
        return f"{self.arm}:{self.selector}:{self.budget}"

    def strategy_label(self) -> str:
        if self.tau_q is not None:
            return f"{self.arm}:{self.selector}:tau{self.tau_q}:b{self.budget}"
        return f"{self.arm}:{self.selector}:b{self.budget}"


@dataclass(frozen=True)
class PromptCompilation:
    record: dict[str, Any]
    excerpts: list[P.Excerpt]
    raw_lines_kept: int
    raw_lines_total: int


def decode_lines(source: bytes) -> list[str]:
    """`codegraph._decode_lines` ile aynı satır çözme kuralı."""
    return G._decode_lines(source)


def parse_config_spec(spec: str) -> ConfigSpec:
    """`"arm:selector:budget[:tau_q]"` biçimini ayrıştırır."""
    raw = spec.strip()
    if not raw:
        raise EvidencePromptError("boş yapılandırma tanımı")
    parts = raw.split(":")
    if len(parts) not in (3, 4):
        raise EvidencePromptError(
            f"geçersiz yapılandırma biçimi (arm:selector:budget[:tau_q] bekleniyor): {spec!r}"
        )
    arm, selector, b_str = parts[0], parts[1], parts[2]
    if arm not in ARMS:
        raise EvidencePromptError(f"desteklenmeyen kol: {arm!r} ({spec!r})")
    if selector not in SELECTORS:
        raise EvidencePromptError(f"desteklenmeyen seçici: {selector!r} ({spec!r})")
    if not b_str.isdigit() or int(b_str) <= 0:
        raise EvidencePromptError(f"geçersiz bütçe: {b_str!r} ({spec!r})")
    budget = int(b_str)

    tau_q: int | None = None
    if len(parts) == 4:
        tau_str = parts[3]
        if selector not in TAU_SELECTORS:
            raise EvidencePromptError(
                f"{selector!r} seçicisi tau_q almaz: {spec!r}"
            )
        if not tau_str.isdigit():
            raise EvidencePromptError(f"geçersiz tau_q: {tau_str!r} ({spec!r})")
        tau_q = int(tau_str)
        if not 0 <= tau_q <= 100:
            raise EvidencePromptError(f"tau_q 0..100 aralığında olmalı: {tau_q}")

    return ConfigSpec(arm=arm, selector=selector, budget=budget, tau_q=tau_q)


def _index_nodes(graph_nodes: Iterable[NodeDict]) -> dict[str, NodeDict]:
    nodes_by_id: dict[str, NodeDict] = {}
    for n in graph_nodes:
        nid = str(n["id"])
        if nid in nodes_by_id:
            raise EvidencePromptError(f"grafta yinelenen node_id: {nid}")
        nodes_by_id[nid] = n
    return nodes_by_id


def children_spans_map(graph_nodes: Iterable[NodeDict]) -> dict[str, list[tuple[int, int]]]:
    """Her ebeveyn node_id için doğrudan çocukların `[start, end]` aralıkları."""
    children: dict[str, list[tuple[int, int]]] = {}
    for n in graph_nodes:
        parent = n.get("parent")
        if parent is not None:
            children.setdefault(str(parent), []).append((int(n["start"]), int(n["end"])))
    return children


def own_line_numbers(node: NodeDict, child_spans: Sequence[tuple[int, int]]) -> list[int]:
    """Düğümün `[start, end]` aralığından doğrudan çocuk aralıkları çıkarılmış satırları."""
    s = int(node["start"])
    e = int(node["end"])
    if e < s:
        return []
    covered: set[int] = set()
    for cs, ce in child_spans:
        if ce >= cs:
            covered.update(range(cs, ce + 1))
    return [ln for ln in range(s, e + 1) if ln not in covered]


def merge_line_numbers(lines: Iterable[int], gap: int = MERGE_GAP) -> list[tuple[int, int]]:
    """Satır numaralarını sıralayıp `s <= prev_end + gap` kuralıyla aralıklara birleştirir."""
    sorted_lines = sorted(set(lines))
    if not sorted_lines:
        return []
    merged: list[tuple[int, int]] = []
    cur_s = cur_e = sorted_lines[0]
    for ln in sorted_lines[1:]:
        if ln <= cur_e + gap:
            cur_e = ln
        else:
            merged.append((cur_s, cur_e))
            cur_s = cur_e = ln
    merged.append((cur_s, cur_e))
    return merged


def _precompute_node_own_lines(
    nodes_by_id: Mapping[str, NodeDict],
    children_map: Mapping[str, Sequence[tuple[int, int]]],
    selected_node_ids: Sequence[str],
    file_lines: Mapping[str, Sequence[str]],
) -> list[tuple[str, str, list[int]]]:
    """Her seçili düğüm için `(node_id, path, own_lines)` listesini doğrular ve hazırlar."""
    prepared: list[tuple[str, str, list[int]]] = []
    for nid in selected_node_ids:
        node = nodes_by_id.get(nid)
        if node is None:
            raise EvidencePromptError(f"seçilen düğüm grafta yok: {nid}")
        path = str(node["path"])
        if path not in file_lines:
            raise EvidencePromptError(f"kaynak dosyası yok: {path}")
        s = int(node["start"])
        e = int(node["end"])
        n_file = len(file_lines[path])
        if e >= s and (s < 1 or e > n_file):
            raise EvidencePromptError(
                f"düğüm satır aralığı dosya sınırını aşıyor: {nid} "
                f"[{s}..{e}] / {n_file}"
            )
        own_lns = own_line_numbers(node, children_map.get(nid, ()))
        prepared.append((nid, path, own_lns))
    return prepared


def _union_lines_by_path(
    prepared: Sequence[tuple[str, str, list[int]]],
) -> dict[str, set[int]]:
    by_path: dict[str, set[int]] = {}
    for _, path, own_lns in prepared:
        if own_lns:
            by_path.setdefault(path, set()).update(own_lns)
    return by_path


def _excerpts_from_lines(
    by_path: Mapping[str, Iterable[int]],
    file_lines: Mapping[str, Sequence[str]],
    gap: int = MERGE_GAP,
) -> list[P.Excerpt]:
    """Birleştirilen aralıklardan baş/son boşluk satırlarını kırparak parça üretir."""
    excerpts: list[P.Excerpt] = []
    for path in sorted(by_path):
        lines = file_lines[path]
        for s, e in merge_line_numbers(by_path[path], gap=gap):
            if s < 1 or e > len(lines):
                raise EvidencePromptError(
                    f"aralık dosya sınırını aşıyor: {path} {s}-{e} / {len(lines)}"
                )
            while s <= e and lines[s - 1].strip() == "":
                s += 1
            while e >= s and lines[e - 1].strip() == "":
                e -= 1
            if s > e:
                continue
            text = "\n".join(lines[s - 1:e])
            excerpts.append(P.Excerpt(path=path, start=s, end=e, text=text))
    return excerpts


def build_excerpts(
    graph_nodes: Sequence[NodeDict],
    selected_node_ids: Sequence[str],
    file_lines: Mapping[str, Sequence[str]],
    gap: int = MERGE_GAP,
) -> list[P.Excerpt]:
    """Seçili düğümlerin kendi satırlarının birleşiminden belirlenimci `Excerpt` listesi kurar."""
    nodes_by_id = _index_nodes(graph_nodes)
    children_map = children_spans_map(graph_nodes)
    prepared = _precompute_node_own_lines(nodes_by_id, children_map, selected_node_ids, file_lines)
    by_path = _union_lines_by_path(prepared)
    return _excerpts_from_lines(by_path, file_lines, gap=gap)


def compile_prompt(
    vuln_id: str,
    cwes: list[str],
    summary: str,
    graph_nodes: Sequence[NodeDict],
    selected_node_ids: Sequence[str],
    file_lines: Mapping[str, Sequence[str]],
    spec: ConfigSpec,
    count: CountFn,
    *,
    gap: int | None = None,
    context_len: int | None = None,
    max_new_tokens: int | None = None,
    template_overhead: int | None = None,
) -> PromptCompilation:
    """Bütçe denetimli ve belirlenimci kırpmalı istem kaydı derler."""
    gap = MERGE_GAP if gap is None else gap
    context_len = CONTEXT_LEN if context_len is None else context_len
    max_new_tokens = MAX_NEW_TOKENS if max_new_tokens is None else max_new_tokens
    template_overhead = TEMPLATE_OVERHEAD if template_overhead is None else template_overhead

    unique_ids = list(dict.fromkeys(selected_node_ids))
    nodes_by_id = _index_nodes(graph_nodes)
    children_map = children_spans_map(graph_nodes)

    sys_tokens = int(count(P.SYSTEM_PROMPT))
    fixed_user = P.build_user_prompt(vuln_id, cwes, summary, [])
    fixed_tokens = int(count(fixed_user))
    fixed_total = sys_tokens + fixed_tokens + template_overhead + max_new_tokens
    if fixed_total > context_len:
        raise EvidencePromptError(
            f"sabit istem bağlam sınırını aşıyor: {fixed_total} > {context_len}"
        )

    prepared = _precompute_node_own_lines(nodes_by_id, children_map, unique_ids, file_lines)
    initial_by_path = _union_lines_by_path(prepared)
    raw_lines_total = sum(len(v) for v in initial_by_path.values())

    kept_entries = list(prepared)
    dropped_nodes: list[str] = []

    if not kept_entries:
        excerpts: list[P.Excerpt] = []
        user = fixed_user
        est = sys_tokens + fixed_tokens + template_overhead
        raw_lines_kept = 0
    else:
        by_path = initial_by_path
        excerpts = _excerpts_from_lines(by_path, file_lines, gap=gap)
        user = P.build_user_prompt(vuln_id, cwes, summary, excerpts)
        est = sys_tokens + int(count(user)) + template_overhead
        while kept_entries and est + max_new_tokens > context_len:
            dropped_nid, _, _ = kept_entries.pop()
            dropped_nodes.append(dropped_nid)
            if kept_entries:
                by_path = _union_lines_by_path(kept_entries)
                excerpts = _excerpts_from_lines(by_path, file_lines, gap=gap)
                user = P.build_user_prompt(vuln_id, cwes, summary, excerpts)
                est = sys_tokens + int(count(user)) + template_overhead
            else:
                by_path = {}
                excerpts = []
                user = fixed_user
                est = sys_tokens + fixed_tokens + template_overhead
        raw_lines_kept = sum(len(v) for v in by_path.values())

    kept_nodes = [nid for nid, _, _ in kept_entries]
    budget_trimmed = len(dropped_nodes) > 0
    if not unique_ids:
        context_strategy = "empty"
    elif not excerpts:
        context_strategy = "over_budget" if budget_trimmed else "empty"
    else:
        context_strategy = spec.strategy_label()

    record: dict[str, Any] = {
        "vuln_id": vuln_id,
        "prompt_version": PROMPT_VERSION,
        "context_strategy": context_strategy,
        "context": [[x.path, x.start, x.end] for x in excerpts],
        "est_prompt_tokens": est,
        "max_new_tokens": max_new_tokens,
        "messages": [
            {"role": "system", "content": P.SYSTEM_PROMPT},
            {"role": "user", "content": user},
        ],
        "evidence_arm": spec.arm,
        "evidence_selector": spec.selector,
        "evidence_budget": spec.budget,
        "evidence_tau_q": spec.tau_q,
        "selected_nodes": kept_nodes,
        "dropped_nodes": dropped_nodes,
        "budget_trimmed": budget_trimmed,
    }
    return PromptCompilation(
        record=record,
        excerpts=excerpts,
        raw_lines_kept=raw_lines_kept,
        raw_lines_total=raw_lines_total,
    )


def build_prompt_record(
    vuln_id: str,
    cwes: list[str],
    summary: str,
    graph_nodes: Sequence[NodeDict],
    selected_node_ids: Sequence[str],
    file_lines: Mapping[str, Sequence[str]],
    spec: ConfigSpec,
    count: CountFn,
    *,
    gap: int | None = None,
    context_len: int | None = None,
    max_new_tokens: int | None = None,
    template_overhead: int | None = None,
) -> dict[str, Any]:
    """`compile_prompt` sonucunun JSONL kayıt sözlüğünü döner."""
    return compile_prompt(
        vuln_id=vuln_id,
        cwes=cwes,
        summary=summary,
        graph_nodes=graph_nodes,
        selected_node_ids=selected_node_ids,
        file_lines=file_lines,
        spec=spec,
        count=count,
        gap=gap,
        context_len=context_len,
        max_new_tokens=max_new_tokens,
        template_overhead=template_overhead,
    ).record
