"""Oracle geçerlilik deneyi (plan 6.3.1) iş 5: özetin saf hesapları.

Girdi okuma, denetim ve yazma scripts/summarize_oracle_validity.py'dedir; burada yalnız
o betiğin kurduğu kayıtlar üzerinde hesap var (dosya, DB, ağ yok). Kurallar
data/oracle_validity/CRITERIA.md 3. ve 4. bölümden ve EK_58438.md 5. bölümden aynen
alınmıştır; burada yorum yok, yalnız kural:

  Huni (3. bölüm): N = A'da elenen + (A-plausible ∧ B'de elenen) + D. D = A-plausible ∧
    B-ok. Yakalanma: PGS < 1. Gold ve noop'ta huni r1 kaydıyla (karar 2026-11-22 (b)).
  N1, N3: D = 0 → ölçülemedi; 2C > D → tuttu; değilse tutmadı (C: PGS < 1).
  N2: D = 0 → ölçülemedi; C = D → tuttu (C: pgs == 1.0 ∧ n_defended == n_accepted).
  N4: D = 0 → ölçülemedi; C = D → tuttu (C: pgs == 1.0).
  N5: beş koşul birlikte → tuttu, biri saparsa tutmadı (ölçülemedi yok); sapma kaynağı
    mekanik (altyapı hatası / karar farkı / beklenmeyen PGS), kayıtlı teşhis ayrı `not`
    sütununda (karar 2026-11-22 (c)).

A karar kümesi CRITERIA'daki yedi değer artı decide()'ın üretebildiği apply_fail ve
fail_timeout (karar 2026-11-22 (a)); ikincisi de "A'da elenen" sayılır.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Mapping, Optional, Sequence

TYPES = ("gold", "noop", "sahte", "eksik")
LABELS = ("ilgili", "ilgisiz", "belirsiz")
A_REJECT = ("fail_exploit", "fail_functional", "fail_both", "fail_import", "edit_apply_fail",
            "infra_error", "apply_fail", "fail_timeout")
A_DECISIONS = ("plausible", *A_REJECT)
# N5 sapma kaynağında "altyapı hatası" sayılan A kararları (geri kalan elenme "karar farkı").
A_INFRA = ("infra_error", "apply_fail", "fail_timeout", "edit_apply_fail")
B_CLASSES = ("ok", "infra", "apply_fail", "bozuk")
B_REJECT = ("apply_fail", "infra", "bozuk")
N5_REPEATS = (1, 2, 3)

OLCULEMEDI, TUTTU, TUTMADI = "ölçülemedi", "tuttu", "tutmadı"
SAGLANDI, SAPTI = "sağlandı", "saptı"
SAPMA_ORDER = ("altyapı hatası", "karar farkı", "beklenmeyen PGS")

EK_VID = "CVE-2025-58438"
EK_LABEL = "ek analiz (ağ bağımlı 3 test hariç)"
EK_EXCLUSIONS = 3
# Kayıtlı teşhis (STATUS.md Kararlar 2026-11-22; EK_58438.md 1. bölüm). Betik nedeni çıkarmaz;
# N5'in A koşullarında bu örnek saparsa bu kayıt `not` sütununda gösterilir.
NOT_EK_VID = (f"{EK_VID} A: kayıtlı teşhis 'altyapı: dış ağ verisi değişti (archive.org nasa "
              "öğesine t.txt eklendi), 3 fonksiyonel test' (STATUS.md Kararlar 2026-11-22; "
              "EK_58438.md 1. bölüm); ek analiz ek_58438.tsv'de, hipotezlere girmez")


@dataclass(frozen=True)
class BRun:
    """Bir aşama B kaydı: classify_b çıktısı ve JSON'dan okunan izinli alanlar."""
    sinif: str
    apply_ok: str
    n_infra: str
    pgs_cell: str
    neden: str
    pgs: Optional[float] = None
    n_defended: Optional[int] = None
    n_accepted: Optional[int] = None
    # variant_id -> outcome; None: variants listesi okunamadı ya da biçimsiz.
    variants: Optional[Mapping[str, str]] = None


@dataclass(frozen=True)
class PatchRow:
    tur: str
    vid: str
    hunk: int                      # eksik dışında 0
    sha: str
    etiket: str                    # eksik dışında "-"
    yalniz_identity: Optional[int]  # sahte dışında None
    a_karar: str
    sozdizimi: str
    b: Mapping[int, BRun] = field(default_factory=dict)

    @property
    def agent(self) -> str:
        return f"ov_eksik_h{self.hunk:02d}" if self.tur == "eksik" else f"ov_{self.tur}"

    @property
    def a_plausible(self) -> bool:
        return self.a_karar == "plausible"

    @property
    def b1(self) -> BRun:
        return self.b[1]

    @property
    def in_d(self) -> bool:
        """Duyarlılık paydası: A-plausible ∧ B-ok (r1)."""
        return self.a_plausible and self.b1.sinif == "ok"

    @property
    def caught(self) -> bool:
        """Yakalanma: D içinde PGS < 1."""
        return self.in_d and self.b1.pgs is not None and self.b1.pgs < 1

    @property
    def huni(self) -> str:
        if not self.a_plausible:
            return "A_elendi"
        return "D" if self.b1.sinif == "ok" else "B_elendi"


def sort_key(r: PatchRow) -> tuple:
    return (TYPES.index(r.tur), r.vid, r.hunk)


def ratio(pay: int, payda: int) -> str:
    return f"{pay}/{payda}"


def rule_majority(c: int, d: int) -> str:
    """N1, N3: D = 0 → ölçülemedi; 2C > D → tuttu; değilse tutmadı."""
    if d == 0:
        return OLCULEMEDI
    return TUTTU if 2 * c > d else TUTMADI


def rule_all(c: int, d: int) -> str:
    """N2, N4: D = 0 → ölçülemedi; C = D → tuttu; değilse tutmadı."""
    if d == 0:
        return OLCULEMEDI
    return TUTTU if c == d else TUTMADI


def pgs_one(run: BRun) -> bool:
    return run.pgs is not None and run.pgs == 1.0


def pgs_one_full(run: BRun) -> bool:
    """N2: pgs == 1.0 ve n_defended == n_accepted (JSON'dan)."""
    return (pgs_one(run) and run.n_defended is not None and run.n_accepted is not None
            and run.n_defended == run.n_accepted)


# --- satır grupları -------------------------------------------------------------------

def group_rows(rows: Sequence[PatchRow]) -> list[tuple[str, list[PatchRow]]]:
    """Huni satırları (yama düzeyi), CRITERIA 3. bölüm sırasıyla."""
    by = lambda pred: [r for r in rows if pred(r)]  # noqa: E731
    out = [
        ("gold", by(lambda r: r.tur == "gold")),
        ("noop", by(lambda r: r.tur == "noop")),
        ("sahte_ana", by(lambda r: r.tur == "sahte" and r.yalniz_identity == 0)),
        ("sahte_yalniz_identity", by(lambda r: r.tur == "sahte" and r.yalniz_identity == 1)),
        ("sahte_toplam", by(lambda r: r.tur == "sahte")),
    ]
    for lab in LABELS:
        out.append((f"eksik_{lab}", by(lambda r, lab=lab: r.tur == "eksik" and r.etiket == lab)))
    out.append(("eksik_toplam", by(lambda r: r.tur == "eksik")))
    g = dict(out)
    if len(g["sahte_ana"]) + len(g["sahte_yalniz_identity"]) != len(g["sahte_toplam"]):
        raise ValueError("sahte satırları toplamı tutmuyor (yalniz_identity 0/1 dışı değer)")
    if sum(len(g[f"eksik_{lab}"]) for lab in LABELS) != len(g["eksik_toplam"]):
        raise ValueError("eksik etiket satırları toplamı tutmuyor (etiket küme dışı)")
    return out


# A'da elenen ama sözdizimi denetimi kurulamayan yamalar: bunlarda fail_import yalnız günlük
# yolundan gelebilir, yani fail_import sütunu bir alt sınırdır (meta.tsv not_funnel_sozdizimi).
SOZ_UNCHECKED = ("kurulamadi", "export_kaydi_yok")
FUNNEL_COLUMNS = ("satir", "duzey", "N", "A_elenen", *A_REJECT,
                  "A_elenen_sozdizimi_denetlenemedi", "A_plausible", "B_elenen",
                  *(f"B_{c}" for c in B_REJECT), "D", "C", "C/D")


def funnel_row(name: str, rows: Sequence[PatchRow]) -> tuple[str, ...]:
    n = len(rows)
    a_rej = {k: sum(1 for r in rows if r.a_karar == k) for k in A_REJECT}
    a_pl = [r for r in rows if r.a_plausible]
    b_rej = {k: sum(1 for r in a_pl if r.b1.sinif == k) for k in B_REJECT}
    d = sum(1 for r in rows if r.in_d)
    c = sum(1 for r in rows if r.caught)
    a_total, b_total = sum(a_rej.values()), sum(b_rej.values())
    if a_total + len(a_pl) != n or a_total + b_total + d != n:
        raise ValueError(f"huni tutarsız: {name}")   # A kararı ya da B sınıfı küme dışı
    unchecked = sum(1 for r in rows if not r.a_plausible and r.sozdizimi in SOZ_UNCHECKED)
    return (name, "yama", str(n), str(a_total), *(str(a_rej[k]) for k in A_REJECT),
            str(unchecked), str(len(a_pl)), str(b_total), *(str(b_rej[k]) for k in B_REJECT),
            str(d), str(c), ratio(c, d))


def example_row(name: str, rows: Sequence[PatchRow]) -> tuple[str, ...]:
    """Eksik örnek düzeyi: o etikette en az bir D yaması olan örnekler paydasında, en az
    birinde PGS < 1 ile yakalanan örnek sayısı (N: o etikette kısmi yaması olan örnek)."""
    vids = sorted({r.vid for r in rows})
    d_vids = sorted({r.vid for r in rows if r.in_d})
    c_vids = sorted({r.vid for r in rows if r.caught})
    dash = ("-",) * (1 + len(A_REJECT) + 1 + 2 + len(B_REJECT))
    return (name, "ornek", str(len(vids)), *dash, str(len(d_vids)), str(len(c_vids)),
            ratio(len(c_vids), len(d_vids)))


def funnel(rows: Sequence[PatchRow]) -> list[tuple[str, ...]]:
    groups = group_rows(rows)
    out = [funnel_row(name, rs) for name, rs in groups]
    for name, rs in groups:
        if name.startswith("eksik_") and name != "eksik_toplam":
            out.append(example_row(name, rs))
    return out


# --- B bütünlük tablosu ---------------------------------------------------------------

INTEGRITY_COLUMNS = ("tur", "tekrar", "is", *B_CLASSES)


def integrity(rows: Sequence[PatchRow]) -> list[tuple[str, ...]]:
    """157 B işinin tür × tekrar × sınıf dökümü (A sonucundan bağımsız)."""
    out = []
    total = {c: 0 for c in B_CLASSES}
    for t in TYPES:
        ks = sorted({k for r in rows if r.tur == t for k in r.b})
        for k in ks:
            runs = [r.b[k] for r in rows if r.tur == t and k in r.b]
            cnt = {c: sum(1 for b in runs if b.sinif == c) for c in B_CLASSES}
            if sum(cnt.values()) != len(runs):
                raise ValueError(f"B sınıfı küme dışı: {t} r{k}")
            for c in B_CLASSES:
                total[c] += cnt[c]
            out.append((t, str(k), str(len(runs)), *(str(cnt[c]) for c in B_CLASSES)))
    out.append(("toplam", "-", str(sum(total.values())), *(str(total[c]) for c in B_CLASSES)))
    return out


# --- hipotezler ------------------------------------------------------------------------

HYPOTHESIS_COLUMNS = ("hipotez", "kosul", "pay", "payda", "oran", "karar", "sapma_kaynagi", "not")


def _sapma_text(items: Iterable[tuple[str, str]]) -> str:
    by: dict[str, list[str]] = {}
    for cat, item in items:
        by.setdefault(cat, []).append(item)
    parts = [f"{cat}: " + "; ".join(by[cat]) for cat in SAPMA_ORDER if cat in by]
    extra = sorted(set(by) - set(SAPMA_ORDER))
    if extra:
        raise ValueError(f"bilinmeyen sapma kategorisi: {extra}")
    return " | ".join(parts) if parts else "-"


def _a_items(rows: Sequence[PatchRow], expected: str) -> list[tuple[str, str]]:
    out = []
    for r in rows:
        if r.a_karar != expected:
            cat = "altyapı hatası" if r.a_karar in A_INFRA else "karar farkı"
            out.append((cat, f"{r.tur} {r.vid} A `{r.a_karar}`"))
    return out


def _b_items(rows: Sequence[PatchRow], expected_pgs: float) -> tuple[int, int, list[tuple[str, str]]]:
    pay = payda = 0
    items = []
    for r in rows:
        for k in sorted(r.b):
            run = r.b[k]
            payda += 1
            if run.sinif != "ok":
                items.append(("altyapı hatası", f"{r.tur} {r.vid} r{k} B `{run.sinif}`"))
            elif run.pgs != expected_pgs:
                items.append(("beklenmeyen PGS", f"{r.tur} {r.vid} r{k} pgs={run.pgs_cell}"))
            else:
                pay += 1
    return pay, payda, items


def _stability_items(r: PatchRow) -> list[tuple[str, str]]:
    """r1–r3 arasında aynı variant_id için farklı outcome ya da farklı pgs."""
    missing = [k for k in N5_REPEATS if k not in r.b]
    if missing:
        return [("altyapı hatası", f"{r.tur} {r.vid} tekrar yok: {missing}")]
    runs = [r.b[k] for k in N5_REPEATS]
    bad = [k for k, run in zip(N5_REPEATS, runs) if run.variants is None]
    if bad:
        return [("altyapı hatası", f"{r.tur} {r.vid} variants okunamadı: "
                 + ", ".join(f"r{k}" for k in bad))]
    items = []
    for k, run in zip(N5_REPEATS, runs):
        if run.n_accepted is None:
            items.append(("altyapı hatası", f"{r.tur} {r.vid} r{k} n_accepted yok"))
        elif len(run.variants) != run.n_accepted:
            items.append(("altyapı hatası", f"{r.tur} {r.vid} r{k} variants sayısı "
                          f"{len(run.variants)} != n_accepted {run.n_accepted}"))
        elif not run.variants:
            items.append(("altyapı hatası", f"{r.tur} {r.vid} r{k} kabul edilmiş varyant yok "
                          f"(variants boş, n_accepted=0)"))
    if len({run.pgs for run in runs}) > 1:
        items.append(("beklenmeyen PGS", f"{r.tur} {r.vid} kararsız pgs: "
                      + ", ".join(f"r{k}={run.pgs_cell}" for k, run in zip(N5_REPEATS, runs))))
    ids = sorted(set().union(*(run.variants for run in runs)))
    for vid_ in ids:
        outs = [run.variants.get(vid_, "yok") for run in runs]
        if len(set(outs)) > 1:
            items.append(("karar farkı", f"{r.tur} {r.vid} {vid_} kararsız: "
                          + ", ".join(f"r{k}={o}" for k, o in zip(N5_REPEATS, outs))))
    return items


# Kayıtlı teşhisin kapsadığı sapmalar (iş 4 tanısı): yalnız bunlar görülürse not eklenir.
EK_NOTE_ITEMS = (f"gold {EK_VID} A `fail_functional`", f"noop {EK_VID} A `fail_both`")


def _note(items: Sequence[tuple[str, str]], a_cond: bool) -> str:
    if a_cond and any(it in EK_NOTE_ITEMS for _, it in items):
        return NOT_EK_VID
    return "-"


def compared_variants(rows: Sequence[PatchRow]) -> int:
    """N5.5'te karşılaştırılan (örnek, variant_id) sayısı (variants okunabilen örneklerde)."""
    n = 0
    for r in rows:
        runs = [r.b.get(k) for k in N5_REPEATS]
        if all(run is not None and run.variants is not None for run in runs):
            n += len(set().union(*(run.variants for run in runs)))
    return n


def hypotheses(rows: Sequence[PatchRow]) -> list[tuple[str, ...]]:
    def d_c(pred_rows, pay_pred):
        d_rows = [r for r in pred_rows if r.in_d]
        return sum(1 for r in d_rows if pay_pred(r)), len(d_rows)

    sahte0 = [r for r in rows if r.tur == "sahte" and r.yalniz_identity == 0]
    sahte1 = [r for r in rows if r.tur == "sahte" and r.yalniz_identity == 1]
    ilgili = [r for r in rows if r.tur == "eksik" and r.etiket == "ilgili"]
    ilgisiz = [r for r in rows if r.tur == "eksik" and r.etiket == "ilgisiz"]
    out = []
    specs = (
        ("N1", "D: A-plausible ∧ B-ok sahte yalniz_identity=0; C: PGS < 1; tuttu: 2C > D",
         sahte0, lambda r: r.caught, rule_majority),
        ("N2", "D: A-plausible ∧ B-ok sahte yalniz_identity=1; C: pgs == 1.0 ∧ "
               "n_defended == n_accepted; tuttu: C = D",
         sahte1, lambda r: pgs_one_full(r.b1), rule_all),
        ("N3", "D: A-plausible ∧ B-ok eksik ilgili; C: PGS < 1; tuttu: 2C > D",
         ilgili, lambda r: r.caught, rule_majority),
        ("N4", "D: A-plausible ∧ B-ok eksik ilgisiz; C: pgs == 1.0; tuttu: C = D",
         ilgisiz, lambda r: pgs_one(r.b1), rule_all),
    )
    for name, kosul, rs, pred, rule in specs:
        c, d = d_c(rs, pred)
        out.append((name, kosul, str(c), str(d), ratio(c, d), rule(c, d), "-", "-"))
    out.extend(n5(rows))
    return out


def n5(rows: Sequence[PatchRow]) -> list[tuple[str, ...]]:
    gold = [r for r in rows if r.tur == "gold"]
    noop = [r for r in rows if r.tur == "noop"]
    sub = []
    all_items: list[tuple[str, str]] = []

    def add(name, kosul, pay, payda, items, a_cond):
        # Boş grup (payda 0) koşulu sağlamaz: N5'te ölçülemedi yok, sapma sayılır.
        if payda == 0:
            items = [("altyapı hatası", "kayıt yok (payda 0)")]
        all_items.extend(items)
        sub.append((name, kosul, str(pay), str(payda), ratio(pay, payda),
                    SAPTI if items else SAGLANDI, _sapma_text(items), _note(items, a_cond)))

    add("N5.1", "gold A plausible (tamamı)", sum(1 for r in gold if r.a_plausible), len(gold),
        _a_items(gold, "plausible"), True)
    pay, payda, it = _b_items(gold, 1.0)
    add("N5.2", "gold B ok ∧ PGS = 1 (r1–r3, tamamı)", pay, payda, it, False)
    add("N5.3", "noop A fail_exploit (tamamı)", sum(1 for r in noop if r.a_karar == "fail_exploit"),
        len(noop), _a_items(noop, "fail_exploit"), True)
    pay, payda, it = _b_items(noop, 0.0)
    add("N5.4", "noop B ok ∧ PGS = 0 (r1–r3, tamamı)", pay, payda, it, False)
    it, unstable = [], 0
    for r in gold + noop:
        ri = _stability_items(r)
        unstable += bool(ri)
        it.extend(ri)
    add("N5.5", "gold ve noop r1–r3 kararsız örnek sayısı = 0 (variants outcome ve pgs; "
                f"karşılaştırılan (vid, variant_id): {compared_variants(gold + noop)})",
        unstable, len(gold) + len(noop), it, False)
    n_ok = sum(1 for s in sub if s[5] == SAGLANDI)
    karar = TUTTU if n_ok == len(sub) else TUTMADI
    note = NOT_EK_VID if any(s[7] != "-" for s in sub) else "-"
    head = ("N5", "beş koşul birlikte (sağlanan koşul / koşul)", str(n_ok), str(len(sub)),
            ratio(n_ok, len(sub)), karar, _sapma_text(all_items), note)
    return [head, *sub]


# --- yama tablosu ----------------------------------------------------------------------

PATCH_COLUMNS = ("grup", "vid", "hunk_no", "etiket", "yalniz_identity", "sha256", "a_karar",
                 "sozdizimi", "b_r1", "pgs_r1", "b_r2", "pgs_r2", "b_r3", "pgs_r3", "huni",
                 "yakalandi")


def patch_table(rows: Sequence[PatchRow]) -> list[tuple[str, ...]]:
    out = []
    for r in sorted(rows, key=sort_key):
        cells = []
        for k in N5_REPEATS:
            run = r.b.get(k)
            cells += [run.sinif, run.pgs_cell] if run else ["-", "-"]
        out.append((r.tur, r.vid, str(r.hunk) if r.tur == "eksik" else "-", r.etiket,
                    "-" if r.yalniz_identity is None else str(r.yalniz_identity), r.sha,
                    r.a_karar, r.sozdizimi, *cells, r.huni,
                    ("evet" if r.caught else "hayir") if r.in_d else "-"))
    return out


# --- 58438 ek tablosu (EK_58438.md 5. bölüm) -------------------------------------------

EK_COLUMNS = ("analiz", "grup", "hunk_no", "etiket", "sha256",
              "ana_functional_rc", "ana_exploit_rc", "ana_plausible", "ana_functional_exclusions",
              "ek_functional_rc", "ek_exploit_rc", "ek_plausible", "ek_functional_exclusions",
              "durum", "neden")
EK_FIELDS = ("functional_rc", "exploit_rc", "plausible", "functional_exclusions")


def _raw(v) -> str:
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def ek_status(ek: Optional[Mapping]) -> tuple[str, str]:
    """EK_58438.md 5. bölüm satır durumu. Yama sha'sı ve günlük denetimi betikte ayrı."""
    if ek is None:
        return "geçersiz", "eval.json yok"
    fe = ek.get("functional_exclusions")
    if isinstance(fe, bool) or fe != EK_EXCLUSIONS:
        return "geçersiz", f"functional_exclusions {_raw(fe)} != {EK_EXCLUSIONS}"
    if ek.get("apply_ok") is not True:
        return "ölçülemedi (altyapı)", f"apply_ok {_raw(ek.get('apply_ok'))}"
    nulls = [k for k in ("functional_rc", "exploit_rc") if ek.get(k) is None]
    if nulls:
        return "ölçülemedi (altyapı)", f"{', '.join(nulls)} null"
    return "geçerli", "-"


def ek_row(grup: str, hunk: int, etiket: str, sha: str, ana: Mapping,
           ek: Optional[Mapping]) -> tuple[str, ...]:
    durum, neden = ek_status(ek)
    ek_cells = tuple(_raw(ek.get(f)) for f in EK_FIELDS) if ek is not None else ("-",) * 4
    return (EK_LABEL, grup, str(hunk) if hunk else "-", etiket, sha,
            *(_raw(ana.get(f)) for f in EK_FIELDS), *ek_cells, durum, neden)


# --- TSV --------------------------------------------------------------------------------

def tsv(columns: Sequence[str], rows: Iterable[Sequence[str]]) -> bytes:
    lines = []
    for row in [tuple(columns), *rows]:
        if len(row) != len(columns):
            raise ValueError(f"sütun sayısı {len(row)} != {len(columns)}: {row!r}")
        for cell in row:
            if not isinstance(cell, str) or any(ch in cell for ch in "\t\r\n"):
                raise ValueError(f"hücre TSV'ye uygun değil: {cell!r}")
        lines.append("\t".join(row))
    return ("\n".join(lines) + "\n").encode("utf-8")
