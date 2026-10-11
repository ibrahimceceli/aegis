"""Baseline (doğrudan prompt) istem kurucusu.

Model hata KONUMUNU görür (düzeltmenin değiştirdiği satırları içeren kod parçaları)
ama düzeltmenin kendisini, commit hash'ini veya varyantları görmez.

Bağlam bütçesi: Kaggle'da 32B-AWQ için bağlam 8K token. İstem bütçesi çıktı payı
düşüldükten sonra kalan kısımdır. Strateji sırası:
  1. whole_files          : değişen dosyaların tamamı bütçeye sığıyorsa
  2. enclosing_functions  : değişen satırları içeren en iç fonksiyonlar
  3. truncated            : tek parça bile sığmıyorsa değişen satırın etrafında pencere
"""
from __future__ import annotations

import ast
import warnings
from dataclasses import dataclass
from typing import Callable

PROMPT_VERSION = "direct-v2"  # v2: 'summary' yoksa OSV 'details' kullanılır (v1'de 15 istemde açıklama eksikti)

SYSTEM_PROMPT = """You are a security engineer fixing a vulnerability in a Python project.
Make the smallest change that removes the vulnerability without breaking existing behavior.

Output ONLY edit blocks in exactly this format, with no other prose:

### FILE: path/relative/to/repo/root.py
<<<<<<< SEARCH
exact existing lines copied verbatim from the provided code
=======
the replacement lines
>>>>>>> REPLACE

Rules:
- SEARCH text must match the provided code exactly (including indentation) and be unique in the file.
- Use several small blocks if needed. Do not rewrite whole files.
- Only edit files shown below."""

CountFn = Callable[[str], int]


@dataclass
class Excerpt:
    path: str
    start: int  # 1-tabanlı, dahil
    end: int
    text: str


def _merge(blocks: list[tuple[int, int]], gap: int = 2) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for s, e in sorted(blocks):
        if out and s <= out[-1][1] + gap:
            out[-1] = (out[-1][0], max(out[-1][1], e))
        else:
            out.append((s, e))
    return out


def _enclosing_blocks(content: str, ranges: list[list[int]], n_lines: int) -> list[tuple[int, int]]:
    """Her değişen aralık için en iç fonksiyonun satır aralığı; yoksa ±15 satır pencere."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # eski kodda geçersiz kaçış uyarıları
            tree = ast.parse(content)
        funcs = [
            n for n in ast.walk(tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        ]
    except SyntaxError:
        funcs = []
    blocks: list[tuple[int, int]] = []
    for a, b in ranges:
        best: tuple[int, int] | None = None
        for f in funcs:
            s = min([f.lineno] + [d.lineno for d in f.decorator_list])
            e = f.end_lineno or f.lineno
            if s <= a and b <= e and (best is None or (e - s) < (best[1] - best[0])):
                best = (s, e)
        if best is None:
            best = (max(1, a - 15), min(n_lines, b + 15))
        blocks.append(best)
    return _merge(blocks)


def _header_cost(path: str, s: int, e: int, count: CountFn) -> int:
    """Bir parçanın başlık/bitiş satırlarının gerçek token maliyeti."""
    return count(f"--- FILE: {path} (lines {s}-{e}) ---\n--- END ---\n\n")


def _slice(content_lines: list[str], s: int, e: int) -> str:
    return "\n".join(content_lines[s - 1: e])


def select_context(files: list[dict], budget: int, count: CountFn) -> tuple[str, list[Excerpt]]:
    """files: export.jsonl'daki 'files' listesi. (strateji, parçalar) döner."""
    # 1) tüm dosyalar
    whole: list[Excerpt] = []
    for f in files:
        lines = f["content"].split("\n")
        whole.append(Excerpt(f["path"], 1, len(lines), f["content"]))
    if sum(count(x.text) + _header_cost(x.path, x.start, x.end, count) for x in whole) <= budget:
        return "whole_files", whole

    # 2) kapsayan fonksiyonlar; sığdığı kadar (dosya sırasıyla)
    chosen: list[Excerpt] = []
    used = 0
    truncated = False
    for f in files:
        lines = f["content"].split("\n")
        for s, e in _enclosing_blocks(f["content"], f["changed_ranges"], len(lines)):
            text = _slice(lines, s, e)
            cost = count(text) + _header_cost(f["path"], s, e, count)
            if used + cost <= budget:
                chosen.append(Excerpt(f["path"], s, e, text))
                used += cost
                continue
            if not chosen:  # hiçbir şey sığmadı: değişen satır etrafında pencere
                lo, hi = s, e
                mid = (max(s, f["changed_ranges"][0][0]) if f["changed_ranges"] else s)
                half = 40
                while True:
                    lo, hi = max(1, mid - half), min(len(lines), mid + half)
                    text = _slice(lines, lo, hi)
                    if count(text) + _header_cost(f["path"], lo, hi, count) <= budget or half <= 5:
                        break
                    half = half // 2
                chosen.append(Excerpt(f["path"], lo, hi, text))
                used += count(text) + _header_cost(f["path"], lo, hi, count)
                truncated = True
    if not chosen:  # değişen satır bilgisi hiç yoksa
        return "empty", []
    return ("truncated" if truncated else "enclosing_functions"), chosen


def build_user_prompt(vuln_id: str, cwes: list[str], summary: str, excerpts: list[Excerpt]) -> str:
    parts = [
        f"Vulnerability: {vuln_id}",
        f"Weakness type: {', '.join(cwes) if cwes else 'unknown'}",
        f"Description: {summary or '(not available)'}",
        "",
        "Vulnerable code (the vulnerability is in or around these excerpts):",
        "",
    ]
    for x in excerpts:
        parts.append(f"--- FILE: {x.path} (lines {x.start}-{x.end}) ---")
        parts.append(x.text)
        parts.append("--- END ---")
        parts.append("")
    parts.append("Fix the vulnerability. Respond with ONLY edit blocks.")
    return "\n".join(parts)
