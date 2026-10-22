"""Kanıt seçiminin LLM'siz çevrimdışı değerlendirmesi: düzeltme satırı kapsaması (Hafta 7 iş 6).

Bu modül dosya okumaz; aday düğümler (iş 1 candidates.tsv satırları), değişen
aralıklar (codegraph_audit_v2/coverage.tsv satırları) ve seçimler çağırandan gelir.
Düzeltme aralıkları yalnız burada, yalnız ölçüm için okunur; hiçbir sonuç seçime
geri beslenmez. Varyant, payload, exploit testi ve advisory okunmaz.

DEĞİŞEN SATIRLAR. coverage.tsv'nin her satırı bir değişen aralıktır: (path, a, b),
1-tabanlı, iki uç dahil. Örneğin değişen satırları aralıklardaki (path, satır)
çiftlerinin kümesidir (aralıklar çakışırsa satır bir kez sayılır). Bütün aralıkların
status'u covered olmalıdır (grafta en iç düğümü var).

SATIR SAHİBİ. Satırın sahibi, aynı dosyada satırı içeren en iç graf düğümüdür:
aralığı satırı içeren düğümler arasında depth'i en büyük olan. Bu, own_tokens
birimiyle tutarlıdır (codegraph: çocukla paylaşılan satır bütünüyle çocuğa yazılır;
düğümün kendi metni çocuk aralıkları çıkarılmış satırlardır). Satırı içeren düğümler
iç içe bir zincir oluşturmalıdır; en büyük depth'te iki düğüm, zincir dışı bir düğüm
ya da hiç düğüm yoksa EvalError. Tutarlılık: sahip, aralığın coverage.tsv'deki
node_id'si (aralığın tamamını içeren en iç düğüm) ya da onun içindeki bir düğümdür.

KAPSAMA (üç düzey). Düğüm kümesi S için satır, sahibi S'teyse kapsanmıştır.
  satır  : kapsanan değişen satır / değişen satır
  aralık : bütün satırları kapsanan aralık / aralık
  örnek  : any = en az bir aralık kapsandı; all = bütün aralıklar kapsandı
Boş seçimin kapsaması 0'dır. Satır aralığı listesiyle verilen bağlamda (direct-v2
istemi) satır, aynı yoldaki bir aralığın içindeyse kapsanmıştır (düğüm sahibi
kullanılmaz).

EŞLEŞMİŞ KARŞILAŞTIRMA. Aynı örnek, kol ve bütçede iki yöntemin kapsanan satır
sayıları karşılaştırılır (aynı örnekte payda aynı): win / tie / loss. Eşitlikler
atılır; kesin işaret testi n = win + loss, X ~ Bin(n, 1/2), iki yönlü
p = min(1, 2 * P(X <= min(win, loss))); n = 0 ise p = 1. Hesap tamsayı ve kesirle.
"""
from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from math import comb
from typing import Iterable, Mapping, Optional, Sequence

WIN, TIE, LOSS = "win", "tie", "loss"
VERDICT_YES = "tuttu"
VERDICT_NO = "tutmadi"


class EvalError(ValueError):
    pass


@dataclass(frozen=True)
class Span:
    node_id: str
    path: str
    start: int
    end: int
    depth: int


@dataclass(frozen=True)
class ChangedRange:
    path: str
    a: int
    b: int
    node_id: str  # coverage.tsv: aralığın tamamını içeren en iç düğüm


@dataclass
class Target:
    """Bir örneğin değişen aralıkları, satırları ve satır sahipleri."""
    vuln_id: str
    ranges: list[ChangedRange]
    lines: list[tuple[str, int]]          # sıralı, tekrarsız
    owner: dict[tuple[str, int], str]     # (path, satır) -> node_id

    def range_lines(self, r: ChangedRange) -> list[tuple[str, int]]:
        return [(r.path, x) for x in range(r.a, r.b + 1)]


@dataclass(frozen=True)
class Coverage:
    lines_covered: int
    lines_total: int
    ranges_covered: int
    ranges_total: int

    @property
    def sample_any(self) -> int:
        return int(self.ranges_covered > 0)

    @property
    def sample_all(self) -> int:
        return int(self.ranges_total > 0 and self.ranges_covered == self.ranges_total)


def spans_of(rows: Iterable[Mapping[str, str]]) -> dict[str, list[Span]]:
    """candidates.tsv satırları (bir örnek) -> path -> düğüm aralıkları (node_id sırası)."""
    out: dict[str, list[Span]] = {}
    for r in rows:
        s = Span(r["node_id"], r["path"], int(r["start"]), int(r["end"]), int(r["depth"]))
        out.setdefault(s.path, []).append(s)
    for v in out.values():
        v.sort(key=lambda s: s.node_id)
    return out


def owner_of(spans: Mapping[str, Sequence[Span]], path: str, line: int) -> Span:
    """Satırı içeren en iç düğüm (bkz. SATIR SAHİBİ)."""
    hits = [s for s in spans.get(path, ()) if s.start <= line <= s.end]
    if not hits:
        raise EvalError(f"satırı içeren düğüm yok: {path}:{line}")
    top = max(s.depth for s in hits)
    best = [s for s in hits if s.depth == top]
    if len(best) != 1:
        raise EvalError(f"satırın en iç düğümü belirsiz: {path}:{line} "
                        f"{[s.node_id for s in best]}")
    own = best[0]
    for s in hits:
        if not (s.start <= own.start and own.end <= s.end):
            raise EvalError(f"satırı içeren düğümler iç içe değil: {path}:{line} "
                            f"{own.node_id} / {s.node_id}")
    return own


def build_target(vuln_id: str, cand_rows: Sequence[Mapping[str, str]],
                 cov_rows: Sequence[Mapping[str, str]]) -> Target:
    """Örneğin değişen aralıkları ve satır sahipleri; tutarlılık denetimleriyle."""
    spans = spans_of(cand_rows)
    by_id = {s.node_id: s for v in spans.values() for s in v}
    ranges: list[ChangedRange] = []
    owner: dict[tuple[str, int], str] = {}
    for r in cov_rows:
        if r["status"] != "covered":
            raise EvalError(f"{vuln_id}: aralığın durumu covered değil: "
                            f"{r['path']}:{r['a']}-{r['b']} {r['status']}")
        cr = ChangedRange(r["path"], int(r["a"]), int(r["b"]), r["node_id"])
        if not 1 <= cr.a <= cr.b:
            raise EvalError(f"{vuln_id}: geçersiz aralık {cr.path}:{cr.a}-{cr.b}")
        enc = by_id.get(cr.node_id)
        if enc is None or enc.path != cr.path or not enc.start <= cr.a <= cr.b <= enc.end:
            raise EvalError(f"{vuln_id}: aralığın düğümü aday kümede yok ya da aralığı "
                            f"içermiyor: {cr.path}:{cr.a}-{cr.b} {cr.node_id}")
        for key in ((cr.path, x) for x in range(cr.a, cr.b + 1)):
            own = owner_of(spans, *key)
            if not (enc.start <= own.start and own.end <= enc.end and own.depth >= enc.depth):
                raise EvalError(f"{vuln_id}: {key[0]}:{key[1]} sahibi {own.node_id} "
                                f"aralığın düğümü {cr.node_id} içinde değil")
            owner[key] = own.node_id
        ranges.append(cr)
    if not ranges:
        raise EvalError(f"{vuln_id}: değişen aralık yok")
    return Target(vuln_id, ranges, sorted(owner), owner)


def _coverage(target: Target, covered) -> Coverage:
    lines = sum(1 for k in target.lines if covered(k))
    rng = sum(1 for r in target.ranges if all(covered(k) for k in target.range_lines(r)))
    return Coverage(lines, len(target.lines), rng, len(target.ranges))


def node_coverage(target: Target, nodes: Iterable[str]) -> Coverage:
    """Düğüm kümesinin kapsaması: satır, sahibi kümedeyse kapsanmış."""
    sel = set(nodes)
    return _coverage(target, lambda k: target.owner[k] in sel)


def span_coverage(target: Target, spans: Iterable[tuple[str, int, int]]) -> Coverage:
    """[yol, başlangıç, bitiş] listesinin kapsaması: satır bir aralığın içindeyse kapsanmış."""
    by_path: dict[str, list[tuple[int, int]]] = {}
    for p, s, e in spans:
        by_path.setdefault(p, []).append((int(s), int(e)))
    return _coverage(target, lambda k: any(s <= k[1] <= e for s, e in by_path.get(k[0], ())))


def outcome(a: int, b: int) -> str:
    return WIN if a > b else LOSS if a < b else TIE


def sign_test(wins: int, losses: int) -> Fraction:
    """Kesin iki yönlü işaret testi (eşitlikler önceden atılmış)."""
    if wins < 0 or losses < 0:
        raise EvalError("negatif sayım")
    n = wins + losses
    if n == 0:
        return Fraction(1)
    tail = sum(comb(n, k) for k in range(min(wins, losses) + 1))
    return min(Fraction(1), Fraction(2 * tail, 2 ** n))


@dataclass(frozen=True)
class Paired:
    n: int          # iki yöntemin de geçerli olduğu örnek
    wins: int
    ties: int
    losses: int
    p: Fraction

    @property
    def n_test(self) -> int:
        return self.wins + self.losses


def paired(a: Mapping[str, Coverage], b: Mapping[str, Coverage]) -> Paired:
    """a'nın b'ye karşı satır kapsaması (ortak örnekler)."""
    common = sorted(set(a) & set(b))
    cnt = {WIN: 0, TIE: 0, LOSS: 0}
    for v in common:
        if a[v].lines_total != b[v].lines_total:
            raise EvalError(f"{v}: iki yöntemin değişen satır sayısı farklı")
        cnt[outcome(a[v].lines_covered, b[v].lines_covered)] += 1
    return Paired(len(common), cnt[WIN], cnt[TIE], cnt[LOSS], sign_test(cnt[WIN], cnt[LOSS]))


def median(values: Sequence[float]) -> Optional[float]:
    """Ortanca (çift sayıda değerde ortadaki ikisinin ortalaması); boşsa None."""
    xs = sorted(values)
    n = len(xs)
    if n == 0:
        return None
    m = n // 2
    return float(xs[m]) if n % 2 else (xs[m - 1] + xs[m]) / 2


# ------------------------------------------------------------------ hipotez kararları
def verdict_more_wins(p: Paired) -> str:
    """H1, H2: 'daha çok örnekte üstündür' = win > loss."""
    return VERDICT_YES if p.wins > p.losses else VERDICT_NO


def verdict_strict_lowest(counts: Mapping[str, int], target: str) -> str:
    """H3: target'ın sayısı diğer her yöntemden kesin küçük."""
    others = [v for k, v in counts.items() if k != target]
    if target not in counts or not others:
        raise EvalError("H3: yöntem sayıları eksik")
    return VERDICT_YES if all(counts[target] < v for v in others) else VERDICT_NO


def verdict_not_significant(p: Paired, alpha: Fraction) -> str:
    """H4: işaret testi anlamlı değil = p >= alpha."""
    return VERDICT_YES if p.p >= alpha else VERDICT_NO


def fmt(x: Optional[float]) -> str:
    return "" if x is None else repr(float(x))
