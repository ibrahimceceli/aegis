"""Modelin SEARCH/REPLACE bloklarını Vul4Py'ın beklediği unified diff'e çevirir.

Neden: LLM'ler unified diff'te satır numaralarını sık yanlış yazar ve yama hiç
uygulanmaz. SEARCH/REPLACE biçiminde model yalnızca değiştirilecek metni ve yeni
metni yazar; diff'i biz deterministik üretiriz. Değerlendirme harness'i değişmez.

Eşleştirme kademeleri (SEARCH metninin dosyada bulunması):
  1. tam eşleşme                       (katı)
  2. satır sonu boşluklarını yok say   (katı sayılır; ihmal edilebilir fark)
  3. girinti kayması toleransı         (TOLERANS): tüm blok sabit bir miktar
     kaymışsa eşleştirir ve REPLACE metnini aynı miktarda geri kaydırır.
Hangi düzenlemelerin kademe 3'e ihtiyaç duyduğu `ApplyResult.lenient_edits`
içinde sayılır; tezde katı ve toleranslı oranlar ayrı raporlanır.

Biçim:
    ### FILE: path/to/file.py
    <<<<<<< SEARCH
    eski metin
    =======
    yeni metin
    >>>>>>> REPLACE
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass, field

_FILE = re.compile(r"^\s*###\s*FILE:\s*(.+?)\s*$")
_SEARCH = "<<<<<<< SEARCH"
_SEP = "======="
_REPLACE = ">>>>>>> REPLACE"

# İstem ayracı sızıntısı toleransı (2026-11-23 kararı). İstem kod parçalarını
# `--- FILE: <yol> (lines a-b) ---` ... `--- END ---` ayraçlarıyla gösterir; model
# bunları bazen yanıta kopyalar. Yalnız (1) `### FILE:` satırının sonundaki
# `(lines a-b)` eki ve (2) SEARCH/REPLACE bloğunun BAŞINDAKİ ya da SONUNDAKİ ayraç
# satırları atılır; blok ortasındaki satırlara dokunulmaz.
_LINES_SUFFIX = re.compile(r"\s*\(lines\s+\d+\s*-\s*\d+\)\s*$")
_PROMPT_DELIM = re.compile(r"^\s*(?:--- END ---|--- FILE: .* ---)\s*$")


@dataclass
class Edit:
    path: str
    search: str
    replace: str
    delimiter_fixed: bool = False  # istem ayracı toleransı uygulandı mı


@dataclass
class ApplyResult:
    diff: str = ""
    errors: list[str] = field(default_factory=list)
    n_edits: int = 0
    lenient_edits: int = 0  # girinti toleransına ihtiyaç duyan düzenleme sayısı

    @property
    def ok(self) -> bool:
        return bool(self.diff) and not self.errors


@dataclass
class _Loc:
    pos: int = -1
    matched: str = ""
    error: str | None = None
    shift: int = 0       # model girintisi - dosya girintisi (yalnızca kademe 3)
    lenient: bool = False


def _strip_edge_delims(block: list[str]) -> tuple[list[str], bool]:
    """Bloğun başındaki ve sonundaki istem ayracı satırlarını atar.

    Ayraçla blok kenarı arasında kalan boş satırlar da ayraçla birlikte atılır.
    Blokta ayraç ve boş satır dışında hiçbir satır yoksa tolerans UYGULANMAZ ve
    blok olduğu gibi döner: yalnız ayraçtan oluşan bir REPLACE'in sessizce
    "SEARCH'i sil" düzenlemesine dönüşmesi böylece engellenir (fail-closed).
    """
    def is_delim_or_blank(line: str) -> bool:
        return not line.strip() or bool(_PROMPT_DELIM.match(line))

    lo, hi = 0, len(block)
    # Kenarda en az bir ayraç varsa, ayraç ve boş satırları birlikte at.
    while lo < hi and is_delim_or_blank(block[lo]):
        lo += 1
    while hi > lo and is_delim_or_blank(block[hi - 1]):
        hi -= 1
    had_delim = any(_PROMPT_DELIM.match(x) for x in block[:lo] + block[hi:])
    if not had_delim or lo >= hi:
        return block, False
    return block[lo:hi], True


def parse_edits(text: str) -> list[Edit]:
    """Model çıktısındaki tüm geçerli SEARCH/REPLACE bloklarını çıkarır."""
    edits: list[Edit] = []
    lines = text.splitlines()
    path: str | None = None
    path_fixed = False
    i = 0
    while i < len(lines):
        m = _FILE.match(lines[i])
        if m:
            raw = m.group(1).strip().strip("`")
            cleaned = _LINES_SUFFIX.sub("", raw).strip().strip("`")
            path_fixed = cleaned != raw and bool(cleaned)
            path = cleaned if cleaned else raw
            i += 1
            continue
        if lines[i].strip() == _SEARCH and path is not None:
            j = i + 1
            search: list[str] = []
            while j < len(lines) and lines[j].strip() != _SEP:
                search.append(lines[j])
                j += 1
            k = j + 1
            replace: list[str] = []
            while k < len(lines) and lines[k].strip() != _REPLACE:
                replace.append(lines[k])
                k += 1
            if j < len(lines) and k < len(lines):  # blok tamam
                search, s_fixed = _strip_edge_delims(search)
                replace, r_fixed = _strip_edge_delims(replace)
                edits.append(Edit(path, "\n".join(search), "\n".join(replace),
                                  delimiter_fixed=path_fixed or s_fixed or r_fixed))
                i = k + 1
                continue
        i += 1
    return edits


def _indent(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def _offset(c_lines: list[str], idx: int) -> int:
    return sum(len(l) + 1 for l in c_lines[:idx])


def _locate(content: str, search: str, lenient: bool = True) -> _Loc:
    if not search.strip():
        return _Loc(error="bos SEARCH blogu")
    n = content.count(search)
    if n == 1:
        return _Loc(pos=content.index(search), matched=search)
    if n > 1:
        return _Loc(error=f"SEARCH metni {n} yerde geciyor (belirsiz)")

    c_lines = content.split("\n")
    s_lines = search.split("\n")
    L = len(s_lines)
    windows = range(len(c_lines) - L + 1)

    # 2) satır sonu boşlukları
    r_hits = [i for i in windows if all(c_lines[i + k].rstrip() == s_lines[k].rstrip() for k in range(L))]
    if len(r_hits) == 1:
        i = r_hits[0]
        return _Loc(pos=_offset(c_lines, i), matched="\n".join(c_lines[i: i + L]))
    if len(r_hits) > 1:
        return _Loc(error=f"SEARCH metni {len(r_hits)} yerde geciyor (belirsiz)")

    if not lenient:
        return _Loc(error="SEARCH metni dosyada bulunamadi")

    # 3) girinti kayması toleransı: kenar boşlukları atılınca eşleşmeli ve
    #    tüm dolu satırlarda girinti farkı AYNI olmalı.
    hits: list[tuple[int, int]] = []
    for i in windows:
        shift: int | None = None
        ok = True
        for k in range(L):
            cl, sl = c_lines[i + k], s_lines[k]
            if cl.strip() != sl.strip():
                ok = False
                break
            if not sl.strip():
                continue
            ci, si = _indent(cl), _indent(sl)
            if "\t" in ci or "\t" in si:
                ok = False
                break
            d = len(si) - len(ci)
            if shift is None:
                shift = d
            elif d != shift:
                ok = False
                break
        if ok and shift is not None and shift != 0:
            hits.append((i, shift))
    if len(hits) == 1:
        i, shift = hits[0]
        return _Loc(pos=_offset(c_lines, i), matched="\n".join(c_lines[i: i + L]),
                    shift=shift, lenient=True)
    if len(hits) > 1:
        return _Loc(error=f"SEARCH metni {len(hits)} yerde geciyor (belirsiz, girinti toleransli)")
    return _Loc(error="SEARCH metni dosyada bulunamadi")


def _reindent(text: str, shift: int) -> str:
    """REPLACE metnini, SEARCH'e uygulanan kaymanın tersiyle dosya girintisine çevirir."""
    out = []
    for line in text.split("\n"):
        if not line.strip():
            out.append(line)
            continue
        new_ind = max(0, len(_indent(line)) - shift)
        out.append(" " * new_ind + line.lstrip())
    return "\n".join(out)


def _unified_diff(path: str, old: str, new: str) -> str:
    a = old.splitlines(keepends=True)
    b = new.splitlines(keepends=True)
    out: list[str] = []
    for line in difflib.unified_diff(a, b, fromfile=f"a/{path}", tofile=f"b/{path}", n=3):
        if line.endswith("\n"):
            out.append(line)
        else:  # dosya sonunda satır sonu yok
            out.append(line + "\n\\ No newline at end of file\n")
    return "".join(out)


def apply_edits(files: dict[str, str], edits: list[Edit], lenient: bool = True) -> ApplyResult:
    """files: yol -> özgün içerik. Tüm düzenlemeler uygulanır; herhangi biri
    uygulanamazsa hata listesine yazılır (diff yine de kalan düzenlemelerden üretilir).
    lenient=False ise girinti toleransı (kademe 3) kapalıdır (katı mod)."""
    res = ApplyResult(n_edits=len(edits))
    current = dict(files)
    for e in edits:
        if e.path not in current:
            res.errors.append(f"{e.path}: dosya baglamda yok")
            continue
        content = current[e.path]
        loc = _locate(content, e.search, lenient=lenient)
        if loc.pos < 0:
            res.errors.append(f"{e.path}: {loc.error}")
            continue
        replace = _reindent(e.replace, loc.shift) if loc.lenient else e.replace
        if loc.lenient:
            res.lenient_edits += 1
        current[e.path] = content[: loc.pos] + replace + content[loc.pos + len(loc.matched):]
    diffs = [
        _unified_diff(p, files[p], current[p])
        for p in files if current[p] != files[p]
    ]
    res.diff = "".join(diffs)
    return res
