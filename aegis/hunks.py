"""Gold diff'lerin hunk'ları ve hunk çıkarılmış (eksik) yamalar (plan 6.3.1 iş 1).

Gold diff'i konteynerde scripts/controls.py üretir: test dışı her .py için
difflib.unified_diff(n=3), başlıklar `--- a/<yol>` / `+++ b/<yol>`; düzeltmenin eklediği
yeni dosyalar `--- /dev/null` ile; dosya bölümleri art arda eklenir (önce değişen
dosyalar sıralı, sonra yeni dosyalar sıralı). Bu modül o çıktıyı ayrıştırır ve
"k. hunk hariç" yamayı şöyle kurar: kalan hunk'lar zafiyetli dosya içeriğine uygulanır,
fark difflib ile n=3 bağlamla yeniden üretilir. Biçim controls.py ile bayt bayt aynıdır:
udiff() ve new_file_diff() controls.py'deki iki çağrının aynısıdır.

Neden kopya, neden içe aktarma değil: controls.py modül düzeyinde iş yapan bir konteyner
betiğidir; içe aktarılınca sys.argv'deki her öğeyi örnek kimliği sayar ve
$AEGIS_VUL4PY_ROOT/runs/jobs.txt'ye yazar (yan etki). Bu yüzden TEST_RE, SKIP_DIRS,
udiff() ve read() buraya kopyalandı; controls.py'dekilerle eşitlikleri
tests/test_hunks.py'de controls.py'nin AST'si okunarak (çalıştırılmadan) sınanır.

Satır bölme controls.py'deki gibi str.splitlines(keepends=True)'dur (\\r\\n, \\r, \\x0c gibi
ayraçlar da satır sonu sayılır); satır sonları korunur, hiçbir dönüşüm yapılmaz.
Yeni dosya tek hunk'tır (difflib boş eski içerikten tek hunk üretir) ve tek birim
olarak çıkarılır. Hiçbir uyuşmazlık sessizce geçmez: biçim, sayım ya da içerik
tutmazsa HunkError.

Varyant, payload_expr, exploit testi ve advisory okunmaz.
"""
from __future__ import annotations

import difflib
import re
from dataclasses import dataclass
from typing import Iterable, Mapping, Optional, Sequence

# --- scripts/controls.py'den (eşitlik testte AST ile sınanır) ---------------------------
TEST_RE = re.compile(r"(^|/)(tests?|testing)(/|$)|(^|/)test_[^/]*\.py$|_test\.py$|(^|/)conftest\.py$")
SKIP_DIRS = ("backported_support/", "backported_tests/")


def read(p):
    with open(p, encoding="utf-8", errors="replace", newline="") as f:
        return f.read()


def udiff(path, a, b):
    return "".join(difflib.unified_diff(
        a.splitlines(keepends=True), b.splitlines(keepends=True),
        fromfile=f"a/{path}", tofile=f"b/{path}", n=3))
# -------------------------------------------------------------------------------------


def new_file_diff(path: str, body: str) -> str:
    """controls.py'deki yeni dosya çağrısının aynısı (/dev/null'dan oluşturma)."""
    return "".join(difflib.unified_diff(
        [], body.splitlines(keepends=True), fromfile="/dev/null", tofile=f"b/{path}", n=3))


DEV_NULL = "/dev/null"
_HUNK_RE = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@\n\Z")


class HunkError(ValueError):
    """Diff biçimi, hunk sayımı ya da içerik uyuşmazlığı."""


@dataclass(frozen=True)
class Hunk:
    old_start: int          # başlıkta yazıldığı gibi
    old_len: int
    new_start: int
    new_len: int
    lines: tuple[str, ...]  # önek (' ', '-', '+') + satır (satır sonu dahil)

    @property
    def old_idx(self) -> int:
        """Eski dosyada hunk'ın başladığı 0 tabanlı satır (difflib: uzunluk 0 ise başlangıç-1 yazılır)."""
        return self.old_start if self.old_len == 0 else self.old_start - 1

    @property
    def new_idx(self) -> int:
        return self.new_start if self.new_len == 0 else self.new_start - 1

    @property
    def old_end(self) -> int:
        return self.old_idx + self.old_len

    @property
    def added(self) -> int:
        return sum(1 for ln in self.lines if ln[0] == "+")

    @property
    def removed(self) -> int:
        return sum(1 for ln in self.lines if ln[0] == "-")

    def old_lines(self) -> list[str]:
        return [ln[1:] for ln in self.lines if ln[0] in " -"]

    def new_lines(self) -> list[str]:
        return [ln[1:] for ln in self.lines if ln[0] in " +"]


@dataclass(frozen=True)
class FileDiff:
    path: str
    is_new: bool            # eski taraf /dev/null
    hunks: tuple[Hunk, ...]


@dataclass(frozen=True)
class HunkRef:
    """Gold diff içindeki bir hunk: global 1 tabanlı sıra, dosya ve dosya içi sıra."""
    no: int
    file_index: int
    hunk_index: int
    path: str
    is_new: bool
    hunk: Hunk


def _header_path(line: str, marker: str, prefix: str) -> Optional[str]:
    """`--- a/<yol>\\n` -> yol; `--- /dev/null\\n` -> None."""
    if not line.startswith(marker) or not line.endswith("\n") or line.endswith("\r\n"):
        raise HunkError(f"başlık bekleniyordu ({marker.strip()}): {line!r}")
    body = line[len(marker):-1]
    if body == DEV_NULL:
        return None
    if not body.startswith(prefix) or len(body) == len(prefix):
        raise HunkError(f"başlık yolu {prefix!r} ile başlamıyor: {line!r}")
    return body[len(prefix):]


def parse_diff(text: str) -> tuple[FileDiff, ...]:
    """controls.py biçimindeki birleşik diff'i dosya ve hunk'lara ayırır.

    Kabul edilen biçim yalnız difflib.unified_diff çıktısıdır (tarih yok, `\\ No newline`
    satırı yok). Silinen dosya (`+++ /dev/null`) controls.py'de üretilmediği için reddedilir.
    Sayımlar, sıralama ve yeni dosya kuralları denetlenir; tutmazsa HunkError.
    """
    lines = text.splitlines(keepends=True)
    for i, ln in enumerate(lines[:-1]):
        if not ln.endswith(("\n", "\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85",
                            " ", " ")):
            raise HunkError(f"satır {i + 1}: satır sonu yok")  # splitlines'ta olamaz; savunma
    files: list[FileDiff] = []
    seen: set[str] = set()
    i = 0
    n = len(lines)
    while i < n:
        old_path = _header_path(lines[i], "--- ", "a/")
        if i + 1 >= n:
            raise HunkError(f"satır {i + 1}: '+++' başlığı yok")
        new_path = _header_path(lines[i + 1], "+++ ", "b/")
        if new_path is None:
            raise HunkError(f"satır {i + 2}: silinen dosya desteklenmiyor (controls.py üretmez)")
        if old_path is not None and old_path != new_path:
            raise HunkError(f"satır {i + 1}: a/ ve b/ yolları farklı: {old_path!r} / {new_path!r}")
        if new_path in seen:
            raise HunkError(f"satır {i + 1}: dosya iki kez geçiyor: {new_path!r}")
        seen.add(new_path)
        is_new = old_path is None
        i += 2
        hunks: list[Hunk] = []
        delta = 0
        prev_end = 0
        while i < n and lines[i].startswith("@@"):
            m = _HUNK_RE.match(lines[i])
            if not m:
                raise HunkError(f"satır {i + 1}: hunk başlığı difflib biçiminde değil: {lines[i]!r}")
            a, b, c, d = m.groups()
            h_old_len = 1 if b is None else int(b)
            h_new_len = 1 if d is None else int(d)
            if (b is not None and h_old_len == 1) or (d is not None and h_new_len == 1):
                raise HunkError(f"satır {i + 1}: difflib uzunluk 1'i yazmaz: {lines[i]!r}")
            header_line = i + 1
            i += 1
            body: list[str] = []
            n_old = n_new = 0
            while n_old < h_old_len or n_new < h_new_len:
                if i >= n:
                    raise HunkError(f"satır {header_line}: hunk eksik bitti")
                ln = lines[i]
                tag = ln[:1]
                if tag == " ":
                    n_old += 1
                    n_new += 1
                elif tag == "-":
                    n_old += 1
                elif tag == "+":
                    n_new += 1
                else:
                    raise HunkError(f"satır {i + 1}: beklenmeyen hunk satırı: {ln!r}")
                if n_old > h_old_len or n_new > h_new_len:
                    raise HunkError(f"satır {header_line}: hunk sayımı başlıkla uyuşmuyor")
                body.append(ln)
                i += 1
            h = Hunk(int(a), h_old_len, int(c), h_new_len, tuple(body))
            if h.added == 0 and h.removed == 0:
                raise HunkError(f"satır {header_line}: değişiklik içermeyen hunk")
            if h.old_idx < prev_end:
                raise HunkError(f"satır {header_line}: hunk'lar sırasız ya da çakışıyor")
            if h.new_idx != h.old_idx + delta:
                raise HunkError(f"satır {header_line}: yeni başlangıç önceki hunk'larla tutarsız")
            if is_new and (h.old_start, h.old_len, h.new_start) != (0, 0, 1):
                raise HunkError(f"satır {header_line}: yeni dosya hunk'ı '@@ -0,0 +1,N @@' değil")
            delta += h.new_len - h.old_len
            prev_end = h.old_end
            hunks.append(h)
        if not hunks:
            raise HunkError(f"{new_path!r}: dosya bölümünde hunk yok")
        if is_new and len(hunks) != 1:
            raise HunkError(f"{new_path!r}: yeni dosya tek hunk olmalı ({len(hunks)})")
        files.append(FileDiff(new_path, is_new, tuple(hunks)))
    return tuple(files)


def hunk_refs(files: Sequence[FileDiff]) -> tuple[HunkRef, ...]:
    """Gold diff'teki hunk'lar, diff'teki sırayla, 1'den numaralı."""
    out = []
    for fi, f in enumerate(files):
        for hi, h in enumerate(f.hunks):
            out.append(HunkRef(len(out) + 1, fi, hi, f.path, f.is_new, h))
    return tuple(out)


def apply_hunks(old_text: str, hunks: Iterable[Hunk]) -> str:
    """Hunk'ları (eski dosya koordinatlarında, artan sırada) eski içeriğe uygular.

    Her hunk'ın bağlam ve silinen satırları eski içerikle bayt bayt aynı olmalıdır;
    değilse HunkError (bulanık eşleme ya da kaydırma yok).
    """
    old = old_text.splitlines(keepends=True)
    out: list[str] = []
    pos = 0
    for h in hunks:
        if h.old_idx < pos:
            raise HunkError("hunk'lar sırasız ya da çakışıyor")
        if h.old_end > len(old):
            raise HunkError(f"hunk dosya sonunu aşıyor (satır {h.old_start}, uzunluk {h.old_len})")
        if old[h.old_idx:h.old_end] != h.old_lines():
            raise HunkError(f"hunk eski içerikle uyuşmuyor (satır {h.old_start})")
        out.extend(old[pos:h.old_idx])
        out.extend(h.new_lines())
        pos = h.old_end
    out.extend(old[pos:])
    return "".join(out)


def apply_files(files: Sequence[FileDiff], sources: Mapping[str, str]) -> dict[str, str]:
    """Diff'i kaynak ağacına (yol -> içerik) uygular; dokunulan yolların yeni içeriği.

    Değişen dosya sources'ta olmalı, yeni dosya olmamalı.
    """
    out: dict[str, str] = {}
    for f in files:
        if f.is_new:
            if f.path in sources:
                raise HunkError(f"{f.path!r}: yeni dosya zafiyetli ağaçta zaten var")
            out[f.path] = apply_hunks("", f.hunks)
        else:
            if f.path not in sources:
                raise HunkError(f"{f.path!r}: değişen dosya zafiyetli ağaçta yok")
            out[f.path] = apply_hunks(sources[f.path], f.hunks)
    return out


def rebuild(files: Sequence[FileDiff], sources: Mapping[str, str],
            exclude: Optional[int] = None) -> str:
    """Hunk'ları (exclude numaralı hariç) uygular ve diff'i controls.py biçiminde yeniden üretir.

    Dosya sırası gold'daki gibidir. Değişikliği kalmayan dosyanın bölümü düşer
    (udiff boş döner); çıkarılan hunk yeni dosyaysa dosya hiç oluşturulmaz.
    """
    refs = hunk_refs(files)
    if exclude is not None and not 1 <= exclude <= len(refs):
        raise HunkError(f"hunk numarası aralık dışında: {exclude} (1..{len(refs)})")
    parts: list[str] = []
    for fi, f in enumerate(files):
        kept = [r.hunk for r in refs if r.file_index == fi and r.no != exclude]
        if f.is_new:
            if f.path in sources:
                raise HunkError(f"{f.path!r}: yeni dosya zafiyetli ağaçta zaten var")
            if kept:
                parts.append(new_file_diff(f.path, apply_hunks("", kept)))
        else:
            if f.path not in sources:
                raise HunkError(f"{f.path!r}: değişen dosya zafiyetli ağaçta yok")
            old = sources[f.path]
            parts.append(udiff(f.path, old, apply_hunks(old, kept)))
    return "".join(parts)


def add_hunk_back(partial: Sequence[FileDiff], removed: HunkRef,
                  sources: Mapping[str, str]) -> dict[str, str]:
    """Kısmi yamayı uygular, sonra çıkarılan hunk'ı (gold koordinatlarından kaydırarak) ekler.

    Dönen sözlük: kısmi yamanın ya da çıkarılan hunk'ın dokunduğu her yolun içeriği.
    "Kısmi + çıkarılan hunk = gold" denetimi bunu apply_files(gold)'la karşılaştırır.
    Kaydırma, aynı dosyada çıkarılan hunk'tan tamamen önce biten kısmi hunk'ların
    uzunluk farkıdır; kısmi hunk çıkarılan hunk'ın eski aralığıyla çakışırsa HunkError.
    """
    tree = apply_files(partial, sources)
    h = removed.hunk
    if removed.is_new:
        if removed.path in tree or removed.path in sources:
            raise HunkError(f"{removed.path!r}: çıkarılan yeni dosya kısmi yamada ya da ağaçta var")
        tree[removed.path] = apply_hunks("", [h])
        return tree
    base = tree.get(removed.path, sources.get(removed.path))
    if base is None:
        raise HunkError(f"{removed.path!r}: değişen dosya zafiyetli ağaçta yok")
    offset = 0
    for f in partial:
        if f.path != removed.path:
            continue
        for p in f.hunks:
            if p.old_end <= h.old_idx:
                offset += p.new_len - p.old_len
            elif p.old_idx >= h.old_end:
                continue
            else:
                raise HunkError(f"{removed.path!r}: kısmi yama hunk'ı çıkarılan hunk'la çakışıyor")
    lines = base.splitlines(keepends=True)
    at = h.old_idx + offset
    if lines[at:at + h.old_len] != h.old_lines():
        raise HunkError(f"{removed.path!r}: çıkarılan hunk kısmi yamanın sonucuna oturmuyor")
    tree[removed.path] = "".join(lines[:at] + h.new_lines() + lines[at + h.old_len:])
    return tree


def path_problem(path: str) -> Optional[str]:
    """Gold'un dokunabileceği yol mu? controls.py kuralı: .py, TEST_RE dışı, SKIP_DIRS dışı.

    Ek olarak mutlak yol, sürücü harfi ya da ':' (`C:/x.py`, `C:x.py`), '.' ve '..'
    parçası, boş parça ve yazdırılamayan karakter (str.isprintable: ord < 32, DEL, \\x85,
    \\u2028/\\u2029 gibi splitlines'ın satır böldüğü karakterler dahil) reddedilir
    (geçici kopyada git apply güvenliği; yol diff başlığına ve manifeste yazılır).
    Sorun yoksa None, varsa nedeni.
    """
    parts = path.split("/")
    if (path.startswith("/") or "\\" in path or ":" in path
            or not path.isprintable()
            or ".." in parts or "." in parts or "" in parts):
        return "geçersiz yol"
    if not path.endswith(".py"):
        return ".py değil"
    if TEST_RE.search(path):
        return "test dosyası (TEST_RE)"
    if path.startswith(SKIP_DIRS):
        return "SKIP_DIRS"
    return None


def first_difference(a: str, b: str) -> str:
    """İki metnin ilk farklı satırı (hata iletisi için)."""
    la, lb = a.splitlines(keepends=True), b.splitlines(keepends=True)
    for i, (x, y) in enumerate(zip(la, lb)):
        if x != y:
            return f"satır {i + 1}: {x!r} != {y!r}"
    return f"satır sayısı {len(la)} != {len(lb)}"
