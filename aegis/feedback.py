"""Hafta 9 (K3) tipli geri bildirim: politika tablosu ve yerel kanıt yenileme.

Sözleşme: `data/results/rq4/CRITERIA.md` Bölüm 4 ve 5 (2026-11-25 dondu).

Bu modül Tur t >= 2 için 4 bloklu onarım istemini kurar:
  1. Özgün zafiyet sorgusu (Tur 1 ile aynı başlık satırları),
  2. Önceki tur çıktısının özeti (<= 800 token),
  3. Geri bildirim bloğu (<= 400 token; `typed` sınıfa özgü, `untyped` sabit metin),
  4. Kaynak parçaları (`aegis/evidence_prompt.py` own-lines kuralı).

Sızdırmazlık (CRITERIA 5.1): Bu modül yalnız şunları kullanır: pipeline raporunun
izinli 7 sütunu, `data/src/manifest.tsv` (`is_test == "0"` izin listesi), test dışı
graf düğümleri/kenarları, `data/results/taint_paths/paths.tsv`,
`data/results/evidence_candidates/candidates.tsv`, yerel `PatchResult` alanları ve
statik denetim `new_findings` kayıtları. Mutasyon oracle'ının girdileri, ölçüm
sütunları, exploit testleri ve konteyner günlükleri okunmaz; `aegis.pipeline` içe
aktarılmaz (hata sınıfı adları burada sabit olarak tutulur ve testte eşitlenir).
"""
from __future__ import annotations

import csv
import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from aegis import evidence_prompt as E
from aegis import hunks as H
from aegis import prompting as P

FEEDBACK_VERSION = "aegis-feedback-v1"

ARMS = ("typed", "untyped")

PREV_OUTPUT_TOKEN_CAP = 800
FEEDBACK_TOKEN_CAP = 400
REFRESH_TOKEN_CAP = 1600
CORE_KEEP = 2
TRUNCATION_MARK = "[truncated]"
EMPTY_RESPONSE = "<empty response>"
NO_NEWLINE_MARK = "\\ No newline at end of file"

APPLY_FAIL = "apply_fail"
IMPORT_ERROR = "import_error"
FUNCTIONAL_REGRESSION = "functional_regression"
OFFICIAL_EXPLOIT_FAILED = "official_exploit_failed"
VARIANT_EXPLOIT_FAILED = "variant_exploit_failed"
NEW_STATIC_VULNERABILITY = "new_static_vulnerability"

ERROR_CLASSES: tuple[str, ...] = (
    APPLY_FAIL,
    IMPORT_ERROR,
    FUNCTIONAL_REGRESSION,
    OFFICIAL_EXPLOIT_FAILED,
    VARIANT_EXPLOIT_FAILED,
    NEW_STATIC_VULNERABILITY,
)

# CRITERIA 5.1: önceki tur sonucunun okunabildiği tek sütun kümesi.
VERDICT_COLUMNS: tuple[str, ...] = (
    "gen_id",
    "experiment",
    "vuln_id",
    "attempt",
    "original_decision",
    "static_decision",
    "verdict_class",
)

# CRITERIA Bölüm 4: `untyped` kolunun sabit geri bildirim metni (bayt bayt).
UNTYPED_FEEDBACK = (
    "The previous patch candidate failed validation. Review the vulnerability "
    "description and your previous attempt above, and produce a complete corrected "
    "SEARCH/REPLACE patch that fixes the vulnerability without breaking existing "
    "functionality."
)

# CRITERIA 5.2 "Onarım Politikası Talimatı" sütunu (istem dili İngilizce).
POLICY: dict[str, str] = {
    APPLY_FAIL: (
        "Your previous edit blocks could not be applied. Fix the edit format: start "
        "each block with a '### FILE: <path>' line that names one of the files shown "
        "below exactly (no line ranges or other text on that line), copy the SEARCH "
        "lines verbatim from the shown code including indentation so that they are "
        "unique in that file, and close every block with the '=======' and "
        "'>>>>>>> REPLACE' markers."
    ),
    IMPORT_ERROR: (
        "The patched code failed to compile or import. Fix the error reported below: "
        "check syntax, indentation, bracket and triple-quote boundaries, and make sure "
        "every name you use is imported without adding a circular import."
    ),
    FUNCTIONAL_REGRESSION: (
        "The previous patch broke existing behavior that the project's functional "
        "tests rely on. Keep the existing API, return values and side effects of the "
        "code you change, and add the security check in a way that preserves them. "
        "The vulnerability may also still be open, so the new patch must both keep "
        "the existing behavior and close the vulnerability."
    ),
    OFFICIAL_EXPLOIT_FAILED: (
        "The previous patch did not remove the vulnerability: the attack still "
        "succeeds. Add a stronger check along the whole flow from the untrusted input "
        "to the dangerous operation: validate, escape or restrict the input before it "
        "reaches that operation, and do not rely on a check that can be bypassed."
    ),
    VARIANT_EXPLOIT_FAILED: (
        "The previous patch blocks one form of the attack but not equivalent forms "
        "of it: it is overfitted to a single syntactic pattern. Normalize the input "
        "first (decoding, encoding, case, parsing) and validate it structurally so "
        "that the whole class of equivalent malicious inputs is rejected on every "
        "path that reaches the dangerous operation."
    ),
    NEW_STATIC_VULNERABILITY: (
        "The previous patch added code that a static security analyzer flags (see "
        "the rule below). Replace that code with a safe alternative that does not "
        "trigger the rule, while still fixing the original vulnerability."
    ),
}

FEEDBACK_HEADER = "Validation feedback for your previous attempt:"
PREV_HEADER = "Your previous attempt:"
PREV_OPEN = "--- PREVIOUS ATTEMPT ---"
PREV_CLOSE = "--- END PREVIOUS ATTEMPT ---"

# Önceki çıktıdan temizlenen sızmış ayraç satırları (CRITERIA Bölüm 4, Blok 2).
_LEAKED_SEPARATOR = re.compile(
    r"^\s*(--- FILE: .* ---|--- END ---|--- PREVIOUS ATTEMPT ---|--- END PREVIOUS ATTEMPT ---)\s*$"
)
_FILE_HEADER = re.compile(r"^\s*###\s*FILE:\s*(.+?)\s*$")
_SYNTAX_LOCATION = re.compile(r"^(?P<path>.+?):(?P<line>\d+): ")

_NODE_KEYS = ("id", "kind", "path", "start", "end", "own_tokens")

CountFn = P.CountFn
NodeDict = Mapping[str, Any]


class FeedbackError(ValueError):
    """Geri bildirim istemi kurulamadı (sözleşme, bütçe ya da girdi hatası)."""


# --------------------------------------------------------------------------- okuma

def load_verdict_rows(path: str | Path) -> list[dict[str, str]]:
    """Pipeline raporundan yalnız `VERDICT_COLUMNS` sütunlarını okur.

    İzin listesi dışındaki sütunlar belleğe alınmaz; eksik izinli sütun hata verir.
    """
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.reader(fh, delimiter="\t")
        try:
            header = next(reader)
        except StopIteration:
            raise FeedbackError(f"boş karar dosyası: {path}") from None
        missing = [c for c in VERDICT_COLUMNS if c not in header]
        if missing:
            raise FeedbackError(f"karar dosyasında eksik sütun {missing}: {path}")
        idx = [(c, header.index(c)) for c in VERDICT_COLUMNS]
        rows: list[dict[str, str]] = []
        for lineno, raw in enumerate(reader, start=2):
            if len(raw) != len(header):
                raise FeedbackError(
                    f"{path}:{lineno}: sütun sayısı {len(raw)} != {len(header)}"
                )
            rows.append({c: raw[i] for c, i in idx})
    return rows


def allowed_source_paths(manifest_rows: Iterable[Mapping[str, str]], vuln_id: str) -> frozenset[str]:
    """`data/src/manifest.tsv` satırlarından örneğin `is_test == "0"` yolları."""
    allowed: set[str] = set()
    seen = False
    for row in manifest_rows:
        if row.get("vuln_id") != vuln_id:
            continue
        seen = True
        flag = row.get("is_test")
        if flag == "0":
            allowed.add(str(row["path"]))
        elif flag != "1":
            raise FeedbackError(f"geçersiz is_test değeri {flag!r}: {vuln_id} {row.get('path')}")
    if not seen:
        raise FeedbackError(f"manifest'te örnek yok: {vuln_id}")
    return frozenset(allowed)


def read_tsv(path: str | Path, vuln_id: str) -> list[dict[str, str]]:
    """`vuln_id` sütunu olan bir TSV'den örneğin satırlarını dosya sırasıyla okur."""
    with open(path, newline="", encoding="utf-8") as fh:
        reader = csv.DictReader(fh, delimiter="\t")
        if reader.fieldnames is None or "vuln_id" not in reader.fieldnames:
            raise FeedbackError(f"vuln_id sütunu yok: {path}")
        rows: list[dict[str, str]] = []
        for r in reader:
            if None in r or any(v is None for v in r.values()):
                raise FeedbackError(f"{path}:{reader.line_num}: sütun sayısı başlıkla uyuşmuyor")
            if r["vuln_id"] == vuln_id:
                rows.append(dict(r))
        return rows


@dataclass(frozen=True)
class SourceGraph:
    """`is_test == "0"` izin listesiyle süzülmüş graf görünümü."""

    nodes: tuple[NodeDict, ...]
    calls: tuple[tuple[str, str], ...]     # (src, dst), graf sırasıyla
    imports: tuple[tuple[str, str], ...]   # (src, dst), graf sırasıyla
    allowed_paths: frozenset[str]
    n_nodes_excluded: int

    def node_ids(self) -> list[str]:
        return [str(n["id"]) for n in self.nodes]


def filter_graph(graph: Mapping[str, Any], allowed_paths: frozenset[str]) -> SourceGraph:
    """Graf düğüm ve referans kenarlarını izinli yollara indirger."""
    nodes: list[NodeDict] = []
    excluded = 0
    allowed_ids: set[str] = set()
    for n in graph["nodes"]:
        missing = [k for k in _NODE_KEYS if k not in n]
        if missing:
            raise FeedbackError(f"graf düğümünde eksik alan {missing}: {n.get('id')}")
        if str(n["path"]) in allowed_paths:
            nodes.append(n)
            allowed_ids.add(str(n["id"]))
        else:
            excluded += 1
    calls: list[tuple[str, str]] = []
    imports: list[tuple[str, str]] = []
    if "ref_edges" not in graph:
        raise FeedbackError("grafta ref_edges yok")
    for e in graph["ref_edges"]:
        src, dst, kind = str(e["src"]), str(e["dst"]), e["kind"]
        if kind not in ("calls", "imports"):
            raise FeedbackError(f"bilinmeyen ref_edges türü: {kind!r}")
        if src not in allowed_ids or dst not in allowed_ids:
            continue
        (calls if kind == "calls" else imports).append((src, dst))
    return SourceGraph(
        nodes=tuple(nodes),
        calls=tuple(calls),
        imports=tuple(imports),
        allowed_paths=allowed_paths,
        n_nodes_excluded=excluded,
    )


def load_graph(path: str | Path, allowed_paths: frozenset[str]) -> SourceGraph:
    """`data/graphs/<vid>.json` dosyasını okuyup `filter_graph` ile süzer."""
    with open(path, encoding="utf-8") as fh:
        return filter_graph(json.load(fh), allowed_paths)


# ------------------------------------------------------------------- satır eşleme

def _parse_diff(patch_diff: str | None) -> tuple[H.FileDiff, ...]:
    if not patch_diff:
        return ()
    # `aegis.edits._unified_diff` satır sonu olmayan son satırdan sonra git'in
    # `\ No newline at end of file` işaretini ekler; `hunks.parse_diff` yalnız saf difflib
    # biçimini kabul ettiği için işaret satırları atılır (satır numaraları değişmez).
    text = "".join(
        ln for ln in patch_diff.splitlines(keepends=True)
        if ln.rstrip("\r\n") != NO_NEWLINE_MARK
    )
    try:
        return H.parse_diff(text)
    except H.HunkError as e:
        raise FeedbackError(f"önceki yama diff'i ayrıştırılamadı: {e}") from e


def _insert_anchor(h: H.Hunk, last_old: int | None) -> int:
    """Eklenen satırın eşlendiği özgün satır (önceki özgün satır, yoksa hunk başı)."""
    if last_old is not None:
        return last_old
    if h.old_len > 0:
        return h.old_idx + 1
    return max(1, h.old_idx)


def map_patched_line(diff_files: Sequence[H.FileDiff], path: str, line: int) -> int | None:
    """Yamalı dosyadaki 1 tabanlı satırı özgün dosya satırına eşler.

    Diff'te olmayan dosya: satır değişmez. Yeni dosya: `None` (özgün düğüm yok).
    Eklenen satır: hunk içindeki bir önceki özgün satıra, yoksa hunk'ın ilk özgün
    satırına eşlenir (CRITERIA 5.2, yeni eklenen satır kuralı).
    """
    if line < 1:
        raise FeedbackError(f"geçersiz satır numarası: {line}")
    fd = next((f for f in diff_files if f.path == path), None)
    if fd is None:
        return line
    if fd.is_new:
        return None
    shift = 0
    for h in fd.hunks:
        if line <= h.new_idx:
            return line - shift
        if line <= h.new_idx + h.new_len:
            o, n = h.old_idx, h.new_idx
            last_old: int | None = None
            for ln in h.lines:
                tag = ln[0]
                if tag == " ":
                    o += 1
                    n += 1
                    if n == line:
                        return o
                    last_old = o
                elif tag == "-":
                    o += 1
                    last_old = o
                else:
                    n += 1
                    if n == line:
                        return _insert_anchor(h, last_old)
            raise FeedbackError(f"hunk içinde satır bulunamadı: {path}:{line}")
        shift = (h.new_idx + h.new_len) - (h.old_idx + h.old_len)
    return line - shift


def changed_original_lines(diff_files: Sequence[H.FileDiff]) -> dict[str, set[int]]:
    """Diff'in dokunduğu özgün satırlar: silinenler ve eklemelerin çapa satırları."""
    out: dict[str, set[int]] = {}
    for fd in diff_files:
        if fd.is_new:
            continue
        lines = out.setdefault(fd.path, set())
        for h in fd.hunks:
            o = h.old_idx
            last_old: int | None = None
            for ln in h.lines:
                tag = ln[0]
                if tag == " ":
                    o += 1
                    last_old = o
                elif tag == "-":
                    o += 1
                    last_old = o
                    lines.add(o)
                else:
                    lines.add(_insert_anchor(h, last_old))
    return out


def owner_node(graph: SourceGraph, path: str, line: int) -> str | None:
    """`line`'ı kapsayan en içteki izinli düğüm (eşitlikte graf sırasında ilk)."""
    best: tuple[int, int] | None = None
    best_id: str | None = None
    for order, n in enumerate(graph.nodes):
        if str(n["path"]) != path:
            continue
        s, e = int(n["start"]), int(n["end"])
        if s <= line <= e:
            key = (e - s, order)
            if best is None or key < best:
                best, best_id = key, str(n["id"])
    return best_id


def touched_nodes(graph: SourceGraph, diff_files: Sequence[H.FileDiff]) -> list[str]:
    """Önceki yamanın dokunduğu izinli düğümler, graf sırasıyla."""
    hits: set[str] = set()
    for path, lines in changed_original_lines(diff_files).items():
        if path not in graph.allowed_paths:
            continue
        for ln in lines:
            nid = owner_node(graph, path, ln)
            if nid is not None:
                hits.add(nid)
    return [nid for nid in graph.node_ids() if nid in hits]


def touched_symbols(graph: SourceGraph, node_ids: Sequence[str]) -> list[str]:
    """Düğümlerin sembol adları; modül düzeyinde dosya yolu (CRITERIA 5.2)."""
    by_id = {str(n["id"]): n for n in graph.nodes}
    out: list[str] = []
    for nid in node_ids:
        n = by_id[nid]
        name = str(n.get("qualname") or "") if n.get("kind") != "module" else ""
        label = name or str(n["path"])
        if label not in out:
            out.append(label)
    return out


# --------------------------------------------------------------------- tanı girdisi

@dataclass(frozen=True)
class StaticFinding:
    check_id: str
    path: str
    line: int | None


@dataclass(frozen=True)
class Diagnostics:
    """Bir önceki turun sızdırmasız yerel tanı girdileri (CRITERIA 5.2, 2. sütun)."""

    verdict_class: str
    patch_diff: str | None = None
    patch_errors: tuple[str, ...] = ()
    targeted_paths: tuple[str, ...] = ()
    syntax_error: str | None = None
    static_findings: tuple[StaticFinding, ...] = ()

    def __post_init__(self) -> None:
        if self.verdict_class not in ERROR_CLASSES:
            raise FeedbackError(f"geri beslenemeyen sınıf: {self.verdict_class!r}")


def targeted_paths_from_response(response: str | None) -> tuple[str, ...]:
    """Model yanıtındaki `### FILE:` başlıklarının yolları (sıralı, tekrarsız)."""
    out: list[str] = []
    for ln in (response or "").splitlines():
        m = _FILE_HEADER.match(ln)
        if m:
            p = m.group(1).strip()
            if p.startswith("./"):
                p = p[2:]
            if p not in out:
                out.append(p)
    return tuple(out)


def static_findings_from_json(doc: Mapping[str, Any]) -> tuple[StaticFinding, ...]:
    """`static/<gen_id>.json` içinden yalnız `new_findings` öğelerinin 3 alanı."""
    if "new_findings" not in doc:
        raise FeedbackError("statik kayıtta new_findings yok")
    out: list[StaticFinding] = []
    for f in doc["new_findings"]:
        line = f.get("start_line")
        out.append(StaticFinding(
            check_id=str(f["check_id"]),
            path=str(f["path"]),
            line=int(line) if line is not None else None,
        ))
    uniq = set(out)
    return tuple(sorted(uniq, key=lambda f: (f.path, -1 if f.line is None else f.line, f.check_id)))


def _syntax_location(syntax_error: str | None) -> tuple[str, int] | None:
    if not syntax_error:
        return None
    m = _SYNTAX_LOCATION.match(syntax_error)
    if not m:
        return None
    return m.group("path"), int(m.group("line"))


def diagnostic_lines(
    diag: Diagnostics,
    graph: SourceGraph,
    diff_files: Sequence[H.FileDiff] | None = None,
) -> list[str]:
    """Blok 3'teki sınıfa özgü tanı satırları (`typed`)."""
    cls = diag.verdict_class
    if diff_files is None:
        diff_files = _parse_diff(diag.patch_diff)
    if cls == APPLY_FAIL:
        if not diag.patch_errors:
            return ["Edit errors: (none reported)"]
        return ["Edit errors:"] + [f"- {e}" for e in diag.patch_errors]
    if cls == IMPORT_ERROR:
        if diag.syntax_error:
            return [f"Compile error: {diag.syntax_error}"]
        return ["Compile error: none found locally; the patched code failed to import "
                "when the project was loaded."]
    if cls == FUNCTIONAL_REGRESSION:
        syms = touched_symbols(graph, touched_nodes(graph, diff_files))
        return [f"Code changed by the previous patch: {', '.join(syms) if syms else '(unknown)'}"]
    if cls == OFFICIAL_EXPLOIT_FAILED:
        nodes = touched_nodes(graph, diff_files)
        files = sorted({f.path for f in diff_files if f.path in graph.allowed_paths})
        return [
            f"Files changed by the previous patch: {', '.join(files) if files else '(none)'}",
            f"Code changed by the previous patch: "
            f"{', '.join(touched_symbols(graph, nodes)) if nodes else '(unknown)'}",
        ]
    if cls == VARIANT_EXPLOIT_FAILED:
        return []
    # NEW_STATIC_VULNERABILITY
    allowed = [f for f in diag.static_findings if f.path in graph.allowed_paths]
    if not allowed:
        return ["New static findings: (none in the shown files)"]
    out = ["New static findings:"]
    for f in allowed:
        where = f"{f.path}:{f.line}" if f.line is not None else f.path
        out.append(f"- {f.check_id} at {where}")
    return out


# ------------------------------------------------------------------ kanıt yenileme

@dataclass(frozen=True)
class RefreshPlan:
    """Yenileme adayları ve nereden geldikleri.

    `seed_source` tohumun kaynağıdır; geri dönüş yolları (ör. hedef yol yoksa
    Tur 1 dosyaları) kayda bu alanla düşer, sessiz kalmaz. `n_disallowed`
    test dosyası olduğu için atlanan yol düğümü ve havuzlarının sayısıdır,
    `n_unresolved` ise satırı bir düğüme eşlenemeyen tanıların sayısıdır.
    """

    candidates: tuple[str, ...]
    fallback_used: bool
    n_disallowed: int
    seed_source: str
    n_unresolved: int = 0


def _dedup(ids: Iterable[str], exclude: Iterable[str] = ()) -> list[str]:
    skip = set(exclude)
    out: list[str] = []
    for nid in ids:
        if nid not in skip and nid not in out:
            out.append(nid)
    return out


def _calls_in(graph: SourceGraph, targets: Sequence[str]) -> list[str]:
    t = set(targets)
    return [src for src, dst in graph.calls if dst in t]


def _calls_out(graph: SourceGraph, targets: Sequence[str]) -> list[str]:
    t = set(targets)
    return [dst for src, dst in graph.calls if src in t]


def _imports_out(graph: SourceGraph, targets: Sequence[str]) -> list[str]:
    t = set(targets)
    return [dst for src, dst in graph.imports if src in t]


def _path_nodes(row: Mapping[str, str]) -> list[str]:
    raw = (row.get("nodes") or "").strip()
    if not raw or raw == "-":
        return []
    return [p.strip() for p in raw.split(">") if p.strip()]


def _pr_taint_fallback(
    candidate_rows: Sequence[Mapping[str, str]],
    allowed_ids: set[str],
    exclude: set[str],
) -> list[str]:
    scored: list[tuple[float, int, str]] = []
    for order, r in enumerate(candidate_rows):
        nid = r["node_id"]
        val = (r.get("pr_taint") or "").strip()
        if nid not in allowed_ids or nid in exclude or not val:
            continue
        try:
            score = float(val)
        except ValueError as exc:
            raise FeedbackError(f"pr_taint sayı değil: {nid}={val!r}") from exc
        if not math.isfinite(score):
            raise FeedbackError(f"pr_taint sonlu değil: {nid}={val!r}")
        scored.append((-score, order, nid))
    return [nid for _, _, nid in sorted(scored)]


def refresh_plan(
    diag: Diagnostics,
    graph: SourceGraph,
    tur1_nodes: Sequence[str],
    paths_rows: Sequence[Mapping[str, str]],
    candidate_rows: Sequence[Mapping[str, str]],
    diff_files: Sequence[H.FileDiff] | None = None,
) -> RefreshPlan:
    """Sınıfa özgü yenileme adayları (CRITERIA 5.2, 4. sütun), öncelik sırasıyla.

    Bilgi yolu geri dönüşü (`official`/`variant`) CRITERIA tablosundaki gibi
    Tur 1'de kullanılmamış tüm adayları `pr_taint` sırasıyla dener; 5.2'nin
    altındaki "komşu düğümler" ifadesi bu tabloyla okunur.
    """
    cls = diag.verdict_class
    allowed_ids = set(graph.node_ids())
    tur1 = list(tur1_nodes)
    if diff_files is None:
        diff_files = _parse_diff(diag.patch_diff)
    touched = touched_nodes(graph, diff_files)
    n_disallowed = 0
    n_unresolved = 0
    fallback = False

    if cls == APPLY_FAIL:
        paths = [p for p in diag.targeted_paths if p in graph.allowed_paths]
        source = "targeted_paths"
        if not paths:
            source = "tur1_files"
            paths = _dedup(
                str(n["path"]) for n in graph.nodes if str(n["id"]) in set(tur1)
            )
        order = {p: i for i, p in enumerate(paths)}
        in_files = [
            (order[str(n["path"])], i, str(n["id"]))
            for i, n in enumerate(graph.nodes) if str(n["path"]) in order
        ]
        cands = [nid for _, _, nid in sorted(in_files)]
    elif cls == IMPORT_ERROR:
        seeds: list[str] = []
        source = "syntax_location"
        loc = _syntax_location(diag.syntax_error)
        if loc is not None and loc[0] in graph.allowed_paths:
            orig = map_patched_line(diff_files, loc[0], loc[1])
            if orig is not None:
                nid = owner_node(graph, loc[0], orig)
                if nid is not None:
                    seeds.append(nid)
        if diag.syntax_error and not seeds:
            n_unresolved += 1
        if not seeds:
            source = "touched"
            seeds = touched
        cands = _dedup(seeds + _imports_out(graph, seeds) + _calls_out(graph, seeds))
    elif cls == FUNCTIONAL_REGRESSION:
        seeds = touched
        source = "touched"
        if not seeds:
            source = "touched_file_modules"
            files = {f.path for f in diff_files}
            seeds = [str(n["id"]) for n in graph.nodes
                     if str(n["path"]) in files and n.get("kind") == "module"]
        cands = _dedup(seeds + _calls_in(graph, seeds) + _calls_out(graph, seeds))
    elif cls == OFFICIAL_EXPLOIT_FAILED:
        chain: list[str] = []
        for r in paths_rows:
            for nid in _path_nodes(r):
                if nid in allowed_ids:
                    chain.append(nid)
                else:
                    n_disallowed += 1
        cands = _dedup(chain, exclude=tur1)
        source = "paths"
        if not cands:
            fallback = True
            source = "pr_taint"
            cands = _pr_taint_fallback(candidate_rows, allowed_ids, set(tur1))
    elif cls == VARIANT_EXPLOIT_FAILED:
        known = set(tur1) | set(touched)
        sinks = _dedup(r["sink_node"] for r in paths_rows if r["sink_node"] in known)
        source = "known_sinks"
        if not sinks:
            source = "all_sinks"
            sinks = _dedup(r["sink_node"] for r in paths_rows)
        chain = []
        for r in paths_rows:
            if r["sink_node"] not in sinks:
                continue
            for nid in _path_nodes(r):
                if nid in allowed_ids:
                    chain.append(nid)
                else:
                    n_disallowed += 1
        allowed_sinks = [s for s in sinks if s in allowed_ids]
        n_disallowed += len(sinks) - len(allowed_sinks)
        cands = _dedup(chain + _calls_in(graph, allowed_sinks), exclude=tur1)
        if not cands:
            fallback = True
            source = source + "+pr_taint"
            cands = _pr_taint_fallback(candidate_rows, allowed_ids, set(tur1))
    else:  # NEW_STATIC_VULNERABILITY
        owners: list[str] = []
        for f in diag.static_findings:
            if f.path not in graph.allowed_paths:
                continue
            orig = None if f.line is None else map_patched_line(diff_files, f.path, f.line)
            nid = None if orig is None else owner_node(graph, f.path, orig)
            if nid is None:
                n_unresolved += 1
            else:
                owners.append(nid)
        source = "touched+findings"
        seeds = _dedup(touched + owners)
        cands = _dedup(seeds + _calls_out(graph, owners))
    return RefreshPlan(
        candidates=tuple(cands),
        fallback_used=fallback,
        n_disallowed=n_disallowed,
        seed_source=source,
        n_unresolved=n_unresolved,
    )


# ---------------------------------------------------------------------- istem bloğu

def _cap_lines(text: str, cap: int, count: CountFn, *, close_fences: bool) -> tuple[str, bool]:
    """Metni satır sınırında `cap` tokena sığdırır; keserse `[truncated]` ekler."""
    if int(count(text)) <= cap:
        return text, False
    lines = text.split("\n")
    kept: list[str] = []
    for ln in lines:
        trial = kept + [ln]
        if int(count(_finish(trial, close_fences))) > cap:
            break
        kept = trial
    if not kept and lines:
        kept = [_cut_chars(lines[0], cap, count, close_fences)]
    out = _finish(kept, close_fences)
    if int(count(out)) > cap:
        raise FeedbackError(f"kesme işareti bile {cap} token sınırına sığmıyor")
    return out, True


def _cut_chars(line: str, cap: int, count: CountFn, close_fences: bool) -> str:
    """Tek başına sığmayan satırın sığan en uzun önekini (ikili arama) döndürür."""
    lo, hi = 0, len(line)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if int(count(_finish([line[:mid]], close_fences))) <= cap:
            lo = mid
        else:
            hi = mid - 1
    return line[:lo]


def _finish(kept: list[str], close_fences: bool) -> str:
    tail = list(kept)
    if close_fences and sum(1 for ln in kept if ln.lstrip().startswith("```")) % 2 == 1:
        tail.append("```")
    tail.append(TRUNCATION_MARK)
    return "\n".join(tail)


def summarize_previous(patch_diff: str | None, raw_response: str | None, count: CountFn) -> tuple[str, bool]:
    """Blok 2: diff doluysa diff, değilse ham yanıt; ayraç temizliği ve 800 token sınırı."""
    body = patch_diff if patch_diff else (raw_response or "")
    cleaned = "\n".join(ln for ln in body.split("\n") if not _LEAKED_SEPARATOR.match(ln))
    if not cleaned.strip():
        return EMPTY_RESPONSE, False
    return _cap_lines(cleaned.rstrip("\n"), PREV_OUTPUT_TOKEN_CAP, count, close_fences=True)


def feedback_block(
    arm: str,
    diag: Diagnostics,
    graph: SourceGraph,
    count: CountFn,
    diff_files: Sequence[H.FileDiff] | None = None,
) -> tuple[str, bool]:
    """Blok 3 (`<= 400` token).

    Başlık, sınıf ve politika satırları kesilmez; sığmazlarsa hata verilir.
    Sınır aşılırsa yalnız tanı satırları kısaltılır.
    """
    if arm == "untyped":
        prefix = [FEEDBACK_HEADER, UNTYPED_FEEDBACK]
        diag_lines: list[str] = []
    elif arm == "typed":
        prefix = [FEEDBACK_HEADER,
                  f"Failure class: {diag.verdict_class}",
                  f"Repair instruction: {POLICY[diag.verdict_class]}"]
        diag_lines = diagnostic_lines(diag, graph, diff_files)
    else:
        raise FeedbackError(f"desteklenmeyen kol: {arm!r}")
    text = "\n".join(prefix + diag_lines)
    if int(count(text)) <= FEEDBACK_TOKEN_CAP:
        return text, False
    if int(count("\n".join(prefix + [TRUNCATION_MARK]))) > FEEDBACK_TOKEN_CAP:
        raise FeedbackError(f"geri bildirim öneki {FEEDBACK_TOKEN_CAP} token sınırına sığmıyor")
    kept = list(prefix)
    for ln in diag_lines:
        if int(count("\n".join(kept + [ln, TRUNCATION_MARK]))) > FEEDBACK_TOKEN_CAP:
            break
        kept.append(ln)
    return "\n".join(kept + [TRUNCATION_MARK]), True


def build_repair_user_prompt(
    vuln_id: str,
    cwes: Sequence[str],
    summary: str,
    previous: str,
    feedback: str,
    excerpts: Sequence[P.Excerpt],
) -> str:
    parts = [
        f"Vulnerability: {vuln_id}",
        f"Weakness type: {', '.join(cwes) if cwes else 'unknown'}",
        f"Description: {summary or '(not available)'}",
        "",
        PREV_HEADER,
        PREV_OPEN,
        previous,
        PREV_CLOSE,
        "",
        feedback,
        "",
        "Vulnerable code (the vulnerability is in or around these excerpts):",
        "",
    ]
    parts.extend(_excerpt_lines(excerpts))
    parts.append("Fix the vulnerability. Respond with ONLY edit blocks.")
    return "\n".join(parts)


def _excerpt_lines(excerpts: Sequence[P.Excerpt]) -> list[str]:
    out: list[str] = []
    for x in excerpts:
        out.append(f"--- FILE: {x.path} (lines {x.start}-{x.end}) ---")
        out.append(x.text)
        out.append("--- END ---")
        out.append("")
    return out


# ------------------------------------------------------------------ istem derleme

@dataclass(frozen=True)
class RepairPrompt:
    record: dict[str, Any]
    excerpts: list[P.Excerpt]
    refresh_nodes: list[str] = field(default_factory=list)


class _ExcerptBuilder:
    def __init__(self, graph: SourceGraph, file_lines: Mapping[str, Sequence[str]]):
        self.nodes_by_id = E._index_nodes(graph.nodes)
        self.children = E.children_spans_map(graph.nodes)
        self.file_lines = file_lines

    def has_source(self, nid: str) -> bool:
        return str(self.nodes_by_id[nid]["path"]) in self.file_lines

    def build(self, node_ids: Sequence[str]) -> list[P.Excerpt]:
        # evidence_prompt'un özel yardımcıları bilerek kullanılır: Tur 1 ile
        # aynı parça birleştirme kuralı geçerli olsun.
        try:
            prepared = E._precompute_node_own_lines(
                self.nodes_by_id, self.children, list(node_ids), self.file_lines
            )
            return E._excerpts_from_lines(E._union_lines_by_path(prepared), self.file_lines)
        except E.EvidencePromptError as exc:
            raise FeedbackError(f"kaynak parçası kurulamadı: {exc}") from exc


def _check_inputs(
    graph: SourceGraph,
    tur1_nodes: Sequence[str],
    file_lines: Mapping[str, Sequence[str]],
) -> None:
    bad = sorted(p for p in file_lines if p not in graph.allowed_paths)
    if bad:
        raise FeedbackError(f"izin listesi dışında kaynak dosyası verildi: {bad}")
    ids = set(graph.node_ids())
    missing = [n for n in tur1_nodes if n not in ids]
    if missing:
        raise FeedbackError(f"Tur 1 düğümü test dışı grafta yok: {missing}")
    if not tur1_nodes:
        raise FeedbackError("Tur 1 düğüm listesi boş")


def compile_repair_prompt(
    *,
    arm: str,
    vuln_id: str,
    cwes: Sequence[str],
    summary: str,
    diag: Diagnostics,
    raw_response: str | None,
    graph: SourceGraph,
    tur1_nodes: Sequence[str],
    file_lines: Mapping[str, Sequence[str]],
    paths_rows: Sequence[Mapping[str, str]],
    candidate_rows: Sequence[Mapping[str, str]],
    count: CountFn,
    context_len: int = E.CONTEXT_LEN,
    max_new_tokens: int = E.MAX_NEW_TOKENS,
    template_overhead: int = E.TEMPLATE_OVERHEAD,
) -> RepairPrompt:
    """Tur t >= 2 onarım istemini bütçe denetimiyle derler (CRITERIA Bölüm 4)."""
    if arm not in ARMS:
        raise FeedbackError(f"desteklenmeyen kol: {arm!r}")
    tur1 = list(dict.fromkeys(tur1_nodes))
    _check_inputs(graph, tur1, file_lines)
    for r in paths_rows:
        if r.get("vuln_id") != vuln_id:
            raise FeedbackError(f"paths satırı başka örneğe ait: {r.get('vuln_id')}")
    for r in candidate_rows:
        if r.get("vuln_id") != vuln_id:
            raise FeedbackError(f"candidates satırı başka örneğe ait: {r.get('vuln_id')}")

    # Diff iki kolda da en başta ayrıştırılır: bozuk diff iki kolu da aynı
    # yerde durdurur (kollar arası simetri).
    diff_files = _parse_diff(diag.patch_diff)
    previous, prev_truncated = summarize_previous(diag.patch_diff, raw_response, count)
    feedback, fb_truncated = feedback_block(arm, diag, graph, count, diff_files)
    builder = _ExcerptBuilder(graph, file_lines)
    sys_tokens = int(count(P.SYSTEM_PROMPT))
    limit = context_len - max_new_tokens

    def excerpt_tokens(node_ids: Sequence[str]) -> int:
        if not node_ids:
            return 0
        return int(count("\n".join(_excerpt_lines(builder.build(node_ids)))))

    skipped: list[list[str]] = []
    plan: RefreshPlan | None = None
    refresh: list[str] = []
    if arm == "typed":
        core = tur1[:CORE_KEEP]
        plan = refresh_plan(diag, graph, tur1, paths_rows, candidate_rows, diff_files)
        for nid in plan.candidates:
            if nid in core:
                continue
            if not builder.has_source(nid):
                skipped.append([nid, "no_source"])
                continue
            if int(builder.nodes_by_id[nid]["own_tokens"]) > REFRESH_TOKEN_CAP:
                skipped.append([nid, "node_over_cap"])
                continue
            if not builder.build([nid]):
                skipped.append([nid, "empty_excerpt"])
                continue
            trial = refresh + [nid]
            if excerpt_tokens(trial) <= REFRESH_TOKEN_CAP:
                refresh = trial
            else:
                skipped.append([nid, "refresh_cap"])
        rest = [n for n in tur1 if n not in core and n not in refresh]
    else:
        core, rest = [], list(tur1)

    dropped_rest: list[str] = []
    dropped_refresh: list[str] = []

    def assemble() -> tuple[list[P.Excerpt], str, int]:
        excerpts = builder.build(core + refresh + rest)
        user = build_repair_user_prompt(vuln_id, cwes, summary, previous, feedback, excerpts)
        return excerpts, user, sys_tokens + int(count(user)) + template_overhead

    excerpts, user, est = assemble()
    while est > limit:
        if rest:
            dropped_rest.append(rest.pop())
        elif refresh:
            dropped_refresh.append(refresh.pop())
        else:
            # CRITERIA 4: over_budget; repair_loop bunu PipelineError olarak kaydeder.
            what = "korunan çekirdek düğümler" if core else "sabit bloklar"
            raise FeedbackError(
                f"{vuln_id}: over_budget, {what} bütçeye sığmıyor ({est} > {limit})"
            )
        excerpts, user, est = assemble()
    if not excerpts:
        raise FeedbackError(f"{vuln_id}: kaynak parçası kalmadı (over_budget)")

    selected = core + refresh + rest
    tur1_set = set(tur1)
    dropped = dropped_rest + dropped_refresh
    record: dict[str, Any] = {
        "vuln_id": vuln_id,
        "prompt_version": FEEDBACK_VERSION,
        "feedback_arm": arm,
        "prev_verdict_class": diag.verdict_class,
        "context": [[x.path, x.start, x.end] for x in excerpts],
        "est_prompt_tokens": est,
        "max_new_tokens": max_new_tokens,
        "context_len": context_len,
        "template_overhead": template_overhead,
        "token_caps": {
            "previous": PREV_OUTPUT_TOKEN_CAP,
            "feedback": FEEDBACK_TOKEN_CAP,
            "refresh": REFRESH_TOKEN_CAP,
            "core_keep": CORE_KEEP,
        },
        "block_tokens": {
            "system": sys_tokens,
            "previous": int(count(previous)),
            "feedback": int(count(feedback)),
            "excerpts": int(count("\n".join(_excerpt_lines(excerpts)))),
        },
        "messages": [
            {"role": "system", "content": P.SYSTEM_PROMPT},
            {"role": "user", "content": user},
        ],
        "tur1_nodes": tur1,
        "selected_nodes": selected,
        "dropped_nodes": dropped,
        "dropped_rest": dropped_rest,
        "dropped_refresh": dropped_refresh,
        "refresh_candidates": list(plan.candidates) if plan else [],
        "refresh_nodes": list(refresh),
        "refresh_skipped": skipped,
        # Yenileme parçalarının tek başına (kırpmadan sonraki) token sayısı.
        "refresh_tokens": excerpt_tokens(refresh),
        "refresh_seed_source": plan.seed_source if plan else None,
        "refresh_fallback": plan.fallback_used if plan else False,
        "refresh_disallowed": plan.n_disallowed if plan else 0,
        "refresh_unresolved": plan.n_unresolved if plan else 0,
        "budget_trimmed": bool(dropped),
        "n_tur1_nodes_dropped": len(tur1_set - set(selected)),
        "n_added_nodes": sum(1 for n in refresh if n not in tur1_set),
        "prev_truncated": prev_truncated,
        "feedback_truncated": fb_truncated,
    }
    return RepairPrompt(record=record, excerpts=excerpts, refresh_nodes=list(refresh))
