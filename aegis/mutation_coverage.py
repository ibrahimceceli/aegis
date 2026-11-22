"""Plan 6.3.1 iş 7 (bölüm 6.3.1(3)): mutasyon kapsamı tablosunun saf hesapları.

Girdi okuma, sha256 denetimi ve yazma scripts/summarize_mutation_coverage.py içindedir.
Burada dosya sistemi, veritabanı ya da ağ erişimi yoktur; varyant içeriği veya
payload_expr kullanılmaz.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Sequence

from aegis.eligibility import ELIGIBILITY

PGS_SCOPES = ("etkin_kapsam", "yalniz_identity", "kapsam_disi_kismen", "kapsam_disi_uygulanamaz")
CWE_STATUSES = ("uygulanabilir", "karisik", "kismen", "uygulanamaz")
PLAN_6_1_UNREPRESENTED_CWES = ("CWE-918", "CWE-611")

CATALOG_GROUPS: tuple[tuple[str, str], ...] = (
    ("2.1_kaynak_tukenmesi", "2.1 Kaynak tükenmesi (CWE-1333/400/674/770/20)"),
    ("2.2_kum_havuzu_kod_enjeksiyonu", "2.2 Kum havuzu ve kod enjeksiyonu (CWE-1336/150/134)"),
    ("2.3_xss_cwe79", "2.3 Çapraz site betik çalıştırma (CWE-79)"),
    ("2.4_dizin_asimi_cwe22", "2.4 Dizin aşımı (CWE-22)"),
    ("2.5_seri_halden_cikarma_cwe502", "2.5 Güvensiz seri hâlden çıkarma (CWE-502/345)"),
    ("2.6_komut_enjeksiyonu_cwe78", "2.6 Komut enjeksiyonu (CWE-78)"),
    ("2.7_kismi_eslesme_cwe697", "2.7 Kısmi eşleşme (CWE-697)"),
    ("2.8_parcali_govde_cwe444", "2.8 Kötü biçimli parçalı gövde (CWE-444)"),
    ("2.9_baslik_karakter_cwe93", "2.9 Başlıkta yasak karakter (CWE-93)"),
    ("3_ikinci_dalga_katalog_satirsiz", "3. İkinci dalga (katalog satırsız kısmi örnekler)"),
    ("4_katalog_disi", "4. Katalog dışı (uygulanamaz örnekler)"),
)
GROUP_TITLES: dict[str, str] = dict(CATALOG_GROUPS)

ROW_TO_GROUP: dict[str, str] = {
    "CWE-1333/400": "2.1_kaynak_tukenmesi",
    "CWE-94/95": "2.2_kum_havuzu_kod_enjeksiyonu",
    "CWE-79": "2.3_xss_cwe79",
    "CWE-22": "2.4_dizin_asimi_cwe22",
    "CWE-502": "2.5_seri_halden_cikarma_cwe502",
    "CWE-78/77": "2.6_komut_enjeksiyonu_cwe78",
}
ROW_ALLOWED_CWES: dict[str, frozenset[str]] = {
    "CWE-1333/400": frozenset({"CWE-20", "CWE-400", "CWE-674", "CWE-770", "CWE-1333"}),
    "CWE-94/95": frozenset({"CWE-94", "CWE-95", "CWE-134", "CWE-150", "CWE-1336"}),
    "CWE-79": frozenset({"CWE-79"}),
    "CWE-22": frozenset({"CWE-22"}),
    "CWE-502": frozenset({"CWE-345", "CWE-502"}),
    "CWE-78/77": frozenset({"CWE-77", "CWE-78"}),
}
APPLICABLE_DASH_CWE_TO_GROUP: dict[str, str] = {
    "CWE-697": "2.7_kismi_eslesme_cwe697",
    "CWE-444": "2.8_parcali_govde_cwe444",
    "CWE-93": "2.9_baslik_karakter_cwe93",
}
DASH_ELIGIBILITY_TO_GROUP: dict[str, str] = {
    "partial": "3_ikinci_dalga_katalog_satirsiz",
    "not_applicable": "4_katalog_disi",
}
CWE_RE = re.compile(r"CWE-(\d+)\Z", re.ASCII)


@dataclass(frozen=True)
class ExampleCoverage:
    """Örnek başına mutasyon uygunluğu, kabul kümesi ve Plan 6.3.1 özeti."""
    cve_id: str
    cwe: str
    cwe_source: str
    catalog_row: str
    katalog_grubu: str
    operator_status: str
    operator_families: str
    assertion_kind: str
    payload_in_test: str
    assertion_generalizes: str
    gate_discriminates: str
    variant_space: str
    eligibility: str
    needs_new_operators: int
    reason: str
    measured_variants: int
    accepted_variants: int
    non_identity_accepted: int
    pgs_kapsami: str
    ov_sahte_huni: str
    ov_eksik_yama: int


def cwe_num(cwe: str) -> int:
    m = CWE_RE.match(cwe)
    if not m:
        raise ValueError(f"CWE biçimsiz: {cwe!r}")
    return int(m.group(1))


def catalog_group(catalog_row: str, eligibility: str, cwe: str) -> str:
    """Örneği Katalog Bölüm 2–4 içindeki 11 ayrık gruptan tam olarak birine eşler."""
    if eligibility not in ELIGIBILITY:
        raise ValueError(f"tanımsız eligibility: {eligibility!r}")
    cwe_num(cwe)
    if catalog_row in ROW_TO_GROUP:
        if cwe not in ROW_ALLOWED_CWES[catalog_row]:
            raise ValueError(f"catalog_row={catalog_row!r} için uyumsuz CWE: {cwe!r}")
        return ROW_TO_GROUP[catalog_row]
    if catalog_row != "-":
        raise ValueError(f"tanımsız catalog_row: {catalog_row!r}")
    if eligibility == "applicable":
        if cwe not in APPLICABLE_DASH_CWE_TO_GROUP:
            raise ValueError(f"catalog_row='-' ve applicable için tanımsız CWE: {cwe!r}")
        return APPLICABLE_DASH_CWE_TO_GROUP[cwe]
    return DASH_ELIGIBILITY_TO_GROUP[eligibility]


def pgs_scope(eligibility: str, measured_variants: int, accepted_variants: int,
              non_identity_accepted: int) -> str:
    """Örneğin PGS aşırı-uyum ölçüm kapsamındaki konumu."""
    if eligibility not in ELIGIBILITY:
        raise ValueError(f"tanımsız eligibility: {eligibility!r}")
    if measured_variants < 0 or accepted_variants < 0 or non_identity_accepted < 0:
        raise ValueError("negatif varyant sayısı olamaz")
    if eligibility == "applicable":
        if accepted_variants <= 0 or non_identity_accepted >= accepted_variants:
            raise ValueError(
                f"applicable örnekte geçersiz kabul sayıları: "
                f"accepted={accepted_variants}, non_identity={non_identity_accepted}"
            )
        if non_identity_accepted == 0 and accepted_variants != 1:
            raise ValueError(
                f"identity-dışı kabul yokken accepted={accepted_variants} (yalnız 1 olmalı)"
            )
        if measured_variants < accepted_variants:
            raise ValueError(f"measured {measured_variants} < accepted {accepted_variants}")
        return "etkin_kapsam" if non_identity_accepted >= 1 else "yalniz_identity"
    if measured_variants != 0 or accepted_variants != 0 or non_identity_accepted != 0:
        raise ValueError(f"{eligibility} örnekte varyant sayısı 0 olmalı")
    if eligibility == "partial":
        return "kapsam_disi_kismen"
    return "kapsam_disi_uygulanamaz"


def sahte_funnel_step(huni: str, yakalandi: str) -> str:
    """oracle_validity patches.tsv sahte satırından özet huni adımını çıkarır."""
    if huni == "D":
        if yakalandi == "evet":
            return "D_yakalandi"
        if yakalandi == "hayir":
            return "D_yakalanmadi"
        raise ValueError(f"D adımında beklenmeyen yakalandi değeri: {yakalandi!r}")
    if huni in ("A_elendi", "B_elendi"):
        if yakalandi != "-":
            raise ValueError(f"{huni} adımında yakalandi '-' olmalı: {yakalandi!r}")
        return huni
    raise ValueError(f"beklenmeyen huni adımı: {huni!r}")


@dataclass(frozen=True)
class AggregateCounts:
    """Örnek dilimi için doğrulamalı özet sayılar."""
    n: int
    app: int
    part: int
    na: int
    etkin: int
    yid: int
    measured: int
    accepted: int
    non_id: int


def _aggregate_counts(items: Sequence[ExampleCoverage]) -> AggregateCounts:
    for r in items:
        expected_scope = pgs_scope(
            r.eligibility, r.measured_variants, r.accepted_variants, r.non_identity_accepted
        )
        if r.pgs_kapsami not in PGS_SCOPES or r.pgs_kapsami != expected_scope:
            raise ValueError(
                f"{r.cve_id}: tutarsız pgs_kapsami {r.pgs_kapsami!r} != {expected_scope!r}"
            )
        expected_group = catalog_group(r.catalog_row, r.eligibility, r.cwe)
        if r.katalog_grubu != expected_group:
            raise ValueError(
                f"{r.cve_id}: tutarsız katalog_grubu {r.katalog_grubu!r} != {expected_group!r}"
            )
    n = len(items)
    app = sum(1 for r in items if r.eligibility == "applicable")
    part = sum(1 for r in items if r.eligibility == "partial")
    na = sum(1 for r in items if r.eligibility == "not_applicable")
    etkin = sum(1 for r in items if r.pgs_kapsami == "etkin_kapsam")
    yid = sum(1 for r in items if r.pgs_kapsami == "yalniz_identity")
    if app + part + na != n:
        raise ValueError(f"eligibility toplamı tutmuyor: {app}+{part}+{na} != {n}")
    if etkin + yid != app:
        raise ValueError(f"PGS kapsam toplamı applicable ile tutmuyor: {etkin}+{yid} != {app}")
    measured = sum(r.measured_variants for r in items)
    accepted = sum(r.accepted_variants for r in items)
    non_id = sum(r.non_identity_accepted for r in items)
    return AggregateCounts(
        n=n, app=app, part=part, na=na, etkin=etkin, yid=yid,
        measured=measured, accepted=accepted, non_id=non_id,
    )


def _cwe_status(n: int, app: int, part: int, na: int) -> str:
    if n <= 0 or app < 0 or part < 0 or na < 0 or app + part + na != n:
        raise ValueError(f"geçersiz CWE durum sayıları: n={n}, app={app}, part={part}, na={na}")
    if app == n:
        status = "uygulanabilir"
    elif part == n:
        status = "kismen"
    elif na == n:
        status = "uygulanamaz"
    else:
        status = "karisik"
    if status not in CWE_STATUSES:
        raise AssertionError(f"beklenmeyen CWE durumu: {status!r}")
    return status


def _reason_summary(items: Sequence[ExampleCoverage]) -> str:
    pairs: list[tuple[str, str]] = []
    ordered = sorted(items, key=lambda r: (ELIGIBILITY.index(r.eligibility), r.reason))
    for r in ordered:
        pair = (r.eligibility, r.reason)
        if pair not in pairs:
            pairs.append(pair)
    if len({elig for elig, _ in pairs}) == 1:
        return " | ".join(rsn for _, rsn in pairs)
    return " | ".join(f"{elig}: {rsn}" for elig, rsn in pairs)


# --- Tablolar ---------------------------------------------------------------------------

EXAMPLE_COLUMNS = (
    "cve_id", "cwe", "cwe_source", "catalog_row", "katalog_grubu", "operator_status",
    "operator_families", "assertion_kind", "payload_in_test", "assertion_generalizes",
    "gate_discriminates", "variant_space", "eligibility", "needs_new_operators", "reason",
    "measured_variants", "accepted_variants", "non_identity_accepted", "pgs_kapsami",
    "ov_sahte_huni", "ov_eksik_yama",
)


def example_table(rows: Sequence[ExampleCoverage]) -> list[tuple[str, ...]]:
    if not rows:
        raise ValueError("örnek listesi boş")
    _aggregate_counts(rows)
    out = []
    for r in sorted(rows, key=lambda x: x.cve_id):
        out.append((
            r.cve_id, r.cwe, r.cwe_source, r.catalog_row, r.katalog_grubu,
            r.operator_status, r.operator_families, r.assertion_kind,
            r.payload_in_test, r.assertion_generalizes, r.gate_discriminates,
            r.variant_space, r.eligibility, str(r.needs_new_operators), r.reason,
            str(r.measured_variants), str(r.accepted_variants), str(r.non_identity_accepted),
            r.pgs_kapsami, r.ov_sahte_huni, str(r.ov_eksik_yama),
        ))
    return out


CWE_COLUMNS = (
    "cwe", "ornek_sayisi", "uygulanabilir", "kismen", "uygulanamaz", "sinif_durumu",
    "kabul_varyantli_ornek", "etkin_pgs_ornek", "yalniz_identity_ornek",
    "olculen_varyant", "kabul_varyant", "identity_disi_kabul",
    "katalog_gruplari", "ornekler", "gerekce_ozeti",
)


def cwe_table(rows: Sequence[ExampleCoverage]) -> list[tuple[str, ...]]:
    if not rows:
        raise ValueError("örnek listesi boş")
    by: dict[str, list[ExampleCoverage]] = {}
    for r in rows:
        by.setdefault(r.cwe, []).append(r)
    enriched = []
    for cwe, items in by.items():
        c = _aggregate_counts(items)
        enriched.append((
            (-c.n, -c.app, -c.part, cwe_num(cwe)),
            (
                cwe, str(c.n), str(c.app), str(c.part), str(c.na),
                _cwe_status(c.n, c.app, c.part, c.na),
                str(c.app), str(c.etkin), str(c.yid),
                str(c.measured), str(c.accepted), str(c.non_id),
                ", ".join(sorted({r.katalog_grubu for r in items})),
                ", ".join(sorted(r.cve_id for r in items)),
                _reason_summary(items),
            ),
        ))
    enriched.sort(key=lambda t: t[0])
    out = [t[1] for t in enriched]
    tot = _aggregate_counts(rows)
    out.append((
        "toplam", str(tot.n), str(tot.app), str(tot.part), str(tot.na), "-",
        str(tot.app), str(tot.etkin), str(tot.yid),
        str(tot.measured), str(tot.accepted), str(tot.non_id),
        "-", "-", "-",
    ))
    return out


GROUP_COLUMNS = (
    "grup", "baslik", "cwe_listesi", "ornek_sayisi", "uygulanabilir", "kismen",
    "uygulanamaz", "etkin_pgs_ornek", "yalniz_identity_ornek",
    "olculen_varyant", "kabul_varyant", "identity_disi_kabul", "gerekce_ozeti",
)


def group_table(rows: Sequence[ExampleCoverage]) -> list[tuple[str, ...]]:
    if not rows:
        raise ValueError("örnek listesi boş")
    by: dict[str, list[ExampleCoverage]] = {gid: [] for gid, _ in CATALOG_GROUPS}
    for r in rows:
        if r.katalog_grubu not in by:
            raise ValueError(f"bilinmeyen katalog grubu: {r.katalog_grubu!r}")
        by[r.katalog_grubu].append(r)
    out: list[tuple[str, ...]] = []
    seen = 0
    for gid, title in CATALOG_GROUPS:
        items = by[gid]
        if not items:
            raise ValueError(f"katalog grubunda örnek yok: {gid}")
        seen += len(items)
        c = _aggregate_counts(items)
        cwes = ", ".join(sorted({r.cwe for r in items}, key=cwe_num))
        out.append((
            gid, title, cwes, str(c.n), str(c.app), str(c.part), str(c.na),
            str(c.etkin), str(c.yid), str(c.measured), str(c.accepted), str(c.non_id),
            _reason_summary(items),
        ))
    if seen != len(rows):
        raise ValueError(f"grup toplamı tutmuyor: {seen} != {len(rows)}")
    tot = _aggregate_counts(rows)
    out.append((
        "toplam", "-", "-", str(tot.n), str(tot.app), str(tot.part), str(tot.na),
        str(tot.etkin), str(tot.yid), str(tot.measured), str(tot.accepted), str(tot.non_id), "-",
    ))
    return out
