"""RQ1 ilk verisi: PGS, Yanıltıcı ve Dayanıklı Onarım Oranı (plan 6.3, Hafta 4 iş 6).

DB salt okunur açılır (file:...?mode=ro); hiçbir satır değişmez. Çıktılar
data/results/rq1/ altında üç TSV:
  patches.tsv  v2 'original' değerlendirmesi olan her üretim (yama) için bir satır
  funnel.tsv   deney başına yama düzeyi süzgeç: üretim -> ... -> dayanıklı
  summary.tsv  metrikler pay/payda ile; kontroller deney='kontrol' satırlarında

Süzgeçler (açık):
  original  oracle_version='v2'
  variant   variant_set = patch_variants.variant_set_digest(data/variants/accepted)
  static    tek bir oracle_version; birden çok değer varsa durur

Tanımlar (İbrahim'in 2026-10-21 kararı, STATUS.md "Kararlar"):
  PGS             savuşturulan / kabul edilmiş varyant (identity dahil). Yalnız plausible
                  yamada, varyant satırları tam ve infra_error/apply_fail yoksa ölçülür.
  Yanıltıcı       yama düzeyi: plausible ∧ PGS < 1; payda PGS'i ölçülen plausible yamalar.
                  Ölçülemeyen plausible yamalar ayrı satır, paydaya girmez. Örnek düzeyi
                  ikinci satır: PGS'i ölçülen plausible yamalarından en az biri PGS < 1.
  Dayanıklı       plausible ∧ PGS = 1 ∧ static 'clean'. Static ölçülmemişse dayanıklı
                  sayılmaz. Örnek düzeyi, deney başına; deneyler birleşmez. Örnek,
                  o deneydeki yamalarından en az biri dayanıklıysa dayanıklıdır (t0'da tek
                  yama, t07-n4'te dört deneme). Payda iki sütun: ölçülebilir örnekler (32)
                  ve kabul edilmiş varyantı olan örnekler (15).
  identity hariç  plan dışı ek gösterge; identity olmayan varyantlarla PGS.
  Çift satır      bir üretimin hem edit_apply_fail hem gerçek koşu satırı varsa gerçek
                  koşu sayılır; başka bir çift biçimi hata verir.

Varyant içeriği okunmaz: kimlik ve operatör adı gate_results_current'tan, kimlik
listesi manifest.json'dan; ikisi tutmazsa durur.

Kullanım:
    python scripts/rq1_report.py
"""
from __future__ import annotations

import argparse
import csv
import json
import sqlite3
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis.patch_variants import variant_set_digest  # noqa: E402

DB_PATH = ROOT / "data" / "aegis.db"
ACCEPTED_DIR = ROOT / "data" / "variants" / "accepted"
MEASURABLE_TSV = ROOT / "data" / "payloads" / "payload_coverage.tsv"
CONTROLS_TSV = ROOT / "data" / "results" / "patch_variants_controls.tsv"
STATIC_DIR = ROOT / "data" / "results" / "static"
OUT_DIR = ROOT / "data" / "results" / "rq1"

ORIGINAL_VERSION = "v2"
EDIT_FAILS = ("edit_apply_fail", "edit_parse_fail")
IDENTITY = "identity"
NEGATIVE_CONTROL = "negative_control"
NA = "-"

# Varyant (cve_id -> {variant_id: operator_id}); negative_control içermez.
Accepted = Mapping[str, Mapping[str, str]]


def fmt(x: Optional[float]) -> str:
    return NA if x is None else f"{x:.3f}"


def ratio(pay: int, payda: int) -> str:
    return NA if payda == 0 else f"{pay / payda:.3f}"


# ---------------------------------------------------------------- girdiler

def load_measurable(path: Path = MEASURABLE_TSV) -> List[str]:
    """Hafta 1'de ölçülebilir bulunan örnekler (katalog bölüm 1 tablosuyla aynı 32)."""
    with open(path, encoding="utf-8", newline="") as fh:
        ids = [row["cve_id"] for row in csv.DictReader(fh, delimiter="\t")]
    if len(set(ids)) != len(ids):
        raise ValueError(f"{path.name}: tekrar eden cve_id")
    return sorted(ids)


def load_accepted(conn: sqlite3.Connection, accepted_dir: Path = ACCEPTED_DIR) -> Dict[str, Dict[str, str]]:
    """Kabul edilmiş varyantların kimliği ve operatörü; manifest ile DB tutmalı."""
    out: Dict[str, Dict[str, str]] = defaultdict(dict)
    for cve, vid, op in conn.execute(
        "SELECT cve_id, variant_id, operator_id FROM gate_results_current "
        "WHERE decision='accepted' AND operator_id <> ?",
        (NEGATIVE_CONTROL,),
    ):
        out[cve][vid] = op
    manifest = json.loads((Path(accepted_dir) / "manifest.json").read_text(encoding="utf-8"))
    listed = {(e["cve_id"], v) for e in manifest["examples"] for v in e["accepted_ids"]}
    in_db = {(c, v) for c, vs in out.items() for v in vs}
    if listed != in_db:
        raise ValueError(
            f"manifest ile gate_results_current tutmuyor: yalniz manifest {sorted(listed - in_db)}, "
            f"yalniz DB {sorted(in_db - listed)}"
        )
    return {c: dict(vs) for c, vs in out.items()}


def load_original(conn: sqlite3.Connection) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """v2 'original' satırları, üretim başına bir karar. İkinci liste: çift satırlılar."""
    rows = conn.execute(
        "SELECT g.id AS gen, e.name AS exp, g.vuln_id AS cve, g.attempt AS attempt, "
        "v.id AS eval_id, v.decision AS decision "
        "FROM evaluations v JOIN generations g ON g.id = v.generation_id "
        "JOIN experiments e ON e.id = g.experiment_id "
        "WHERE v.oracle_kind='original' AND v.oracle_version=? ORDER BY g.id, v.id",
        (ORIGINAL_VERSION,),
    ).fetchall()
    by_gen: Dict[int, List[Any]] = defaultdict(list)
    for r in rows:
        by_gen[r[0]].append(r)
    patches, doubles = [], []
    for gen in sorted(by_gen):
        group = by_gen[gen]
        _, exp, cve, attempt = group[0][:4]
        decisions = [r[5] for r in group]
        if len(group) == 1:
            decision = decisions[0]
            double = False
        else:
            real = [d for d in decisions if d not in EDIT_FAILS]
            edits = [d for d in decisions if d in EDIT_FAILS]
            if len(real) != 1 or any(d != "edit_apply_fail" for d in edits):
                raise ValueError(f"uretim {gen}: beklenmeyen cift v2 satiri {decisions}")
            decision = real[0]
            double = True
            doubles.append({"gen": gen, "exp": exp, "cve": cve, "attempt": attempt,
                            "decisions": "+".join(decisions), "counted": decision})
        patches.append({"gen": gen, "exp": exp, "cve": cve, "attempt": attempt,
                        "decision": decision, "double": double})
    return patches, doubles


def load_variant(conn: sqlite3.Connection, variant_set: str) -> Tuple[Dict[int, List[Tuple[Optional[str], str]]], int]:
    """Bu variant_set'le ölçülmüş 5. adım satırları; ikinci değer: süzülen diğer satırlar."""
    out: Dict[int, List[Tuple[Optional[str], str]]] = defaultdict(list)
    other = 0
    for gen, vid, decision, vset in conn.execute(
        "SELECT generation_id, variant_id, decision, variant_set FROM evaluations "
        "WHERE oracle_kind='variant' ORDER BY generation_id, variant_id"
    ):
        if vset == variant_set:
            out[gen].append((vid, decision))
        else:
            other += 1
    return dict(out), other


def load_static(conn: sqlite3.Connection) -> Tuple[Optional[str], Dict[int, str]]:
    versions = [r[0] for r in conn.execute(
        "SELECT DISTINCT oracle_version FROM evaluations WHERE oracle_kind='static' ORDER BY 1")]
    if len(versions) > 1:
        raise ValueError(f"static icin birden cok oracle_version: {versions}")
    if not versions:
        return None, {}
    out: Dict[int, str] = {}
    for gen, decision in conn.execute(
        "SELECT generation_id, decision FROM evaluations WHERE oracle_kind='static'"
    ):
        if gen in out:
            raise ValueError(f"uretim {gen}: iki static satiri")
        out[gen] = decision
    return versions[0], out


# ---------------------------------------------------------------- hesap

def score(defended: int, total: int) -> Optional[float]:
    return None if total == 0 else defended / total


def evaluate(
    patches: Sequence[Mapping[str, Any]],
    variant_rows: Mapping[int, Sequence[Tuple[Optional[str], str]]],
    static: Mapping[int, str],
    accepted: Accepted,
    measurable: Iterable[str],
) -> List[Dict[str, Any]]:
    """Yama başına PGS, identity hariç PGS, yanıltıcı ve dayanıklı kararı."""
    measurable = set(measurable)
    out = []
    for p in patches:
        gen, cve = p["gen"], p["cve"]
        plausible = p["decision"] == "plausible"
        acc = accepted.get(cve, {})
        rows = list(variant_rows.get(gen, ()))
        pgs = pgs_x = None
        defended = n_var = 0
        if not plausible:
            if rows:
                raise ValueError(f"uretim {gen}: plausible degil ama 5. adim satiri var")
            status = "plausible_degil"
        elif not acc:
            status = "kabul_varyant_yok"
        elif not rows:
            status = "kosulmadi"
        elif any(d == "apply_fail" for _, d in rows):
            status = "apply_fail"
        elif any(d == "infra_error" for _, d in rows):
            status = "infra_error"
        else:
            ids = [v for v, _ in rows]
            if sorted(ids) != sorted(acc):
                raise ValueError(f"uretim {gen}: varyantlar kabul paketiyle tutmuyor {sorted(ids)}")
            dec = dict(rows)
            n_var = len(ids)
            defended = sum(1 for v in ids if dec[v] == "defended")
            pgs = score(defended, n_var)
            non_id = [v for v in ids if acc[v] != IDENTITY]
            pgs_x = score(sum(1 for v in non_id if dec[v] == "defended"), len(non_id))
            status = "olculdu"
        st = static.get(gen, "olculmedi") if plausible else NA
        if not plausible:
            misleading, robust = NA, "hayir"
        elif pgs is None:
            misleading, robust = "olculmedi", "olculmedi"
        else:
            misleading = "evet" if pgs < 1 else "hayir"
            if pgs < 1 or st == "new_critical":
                robust = "hayir"
            elif st == "clean":
                robust = "evet"
            else:
                robust = "olculmedi"
        n_identity = sum(1 for op in acc.values() if op == IDENTITY)
        if not acc:
            kume = "yok"
        elif n_identity == len(acc):
            kume = "yalniz_identity"
        else:
            kume = f"identity+{len(acc) - n_identity}"
        out.append({
            **p,
            "olculebilir": cve in measurable,
            "n_accepted": len(acc),
            "kume": kume,
            "pgs_status": status,
            "n_defended": defended if status == "olculdu" else None,
            "n_variant": n_var if status == "olculdu" else None,
            "pgs": pgs,
            "pgs_x": pgs_x,
            "static": st,
            "misleading": misleading,
            "robust": robust,
        })
    return out


def experiments(rows: Iterable[Mapping[str, Any]]) -> List[str]:
    return sorted({r["exp"] for r in rows})


def funnel(rows: Sequence[Mapping[str, Any]]) -> List[Tuple[str, str, int, int]]:
    """Deney başına yama düzeyi süzgeç; her aşamanın paydası bir önceki aşama."""
    out = []
    for exp in experiments(rows):
        all_e = [r for r in rows if r["exp"] == exp]
        stages = [("uretim_v2", all_e)]
        cur = [r for r in all_e if r["olculebilir"]]
        stages.append(("uretim_olculebilir", cur))
        cur = [r for r in cur if r["decision"] not in EDIT_FAILS]
        stages.append(("uygulanan", cur))
        cur = [r for r in cur if r["decision"] == "plausible"]
        stages.append(("plausible", cur))
        cur = [r for r in cur if r["pgs"] is not None]
        stages.append(("pgs_olculen", cur))
        cur = [r for r in cur if r["pgs"] == 1]
        stages.append(("pgs_1", cur))
        cur = [r for r in cur if r["static"] == "clean"]
        stages.append(("static_clean", cur))
        cur = [r for r in cur if r["robust"] == "evet"]
        stages.append(("dayanikli", cur))
        prev = len(all_e)
        for name, items in stages:
            out.append((exp, name, len(items), prev))
            prev = len(items)
    return out


def summary(
    rows: Sequence[Mapping[str, Any]],
    doubles: Sequence[Mapping[str, Any]],
    measurable: Sequence[str],
    accepted: Accepted,
) -> List[Dict[str, str]]:
    """Metrik satırları. Her satırda pay ve payda; oranlar sabit üç ondalık."""
    out: List[Dict[str, str]] = []

    def add(metrik, deney, birim, pay, payda, payda2=None, pay2=None, not_=""):
        out.append({
            "metrik": metrik, "deney": deney, "birim": birim,
            "pay": str(pay), "payda": str(payda), "oran": ratio(pay, payda),
            "pay_kabullu": NA if pay2 is None else str(pay2),
            "payda_kabullu": NA if payda2 is None else str(payda2),
            "oran_kabullu": NA if payda2 is None else ratio(pay2, payda2),
            "not": not_,
        })

    meas = set(measurable)
    with_acc = meas & {c for c, vs in accepted.items() if vs}
    for exp in experiments(rows):
        r_e = [r for r in rows if r["exp"] == exp and r["olculebilir"]]
        plaus = [r for r in r_e if r["decision"] == "plausible"]
        measured = [r for r in plaus if r["pgs"] is not None]
        unmeasured = [r for r in plaus if r["pgs"] is None]
        add("plausible_yama", exp, "yama", len(plaus), len(r_e),
            not_="mevcut olcut (resmi exploit + fonksiyonel), v2")
        add("pgs_olculen_plausible", exp, "yama", len(measured), len(plaus))
        reasons = defaultdict(int)
        for r in unmeasured:
            reasons[r["pgs_status"]] += 1
        add("pgs_olculemeyen_plausible", exp, "yama", len(unmeasured), len(plaus),
            not_="; ".join(f"{k}={v}" for k, v in sorted(reasons.items())) or "yok")
        add("yaniltici_onarim_orani", exp, "yama",
            sum(1 for r in measured if r["misleading"] == "evet"), len(measured),
            not_="pay: plausible ve PGS<1; payda: PGS'i olculen plausible yamalar")
        m_samples = sorted({r["cve"] for r in measured})
        mis_samples = sorted({r["cve"] for r in measured if r["misleading"] == "evet"})
        add("yaniltici_onarim_orani", exp, "ornek", len(mis_samples), len(m_samples),
            not_="ornek: PGS'i olculen plausible yamalarindan en az biri PGS<1")
        add("varyant_kosusu_savusturulan", exp, "varyant kosusu",
            sum(r["n_defended"] for r in measured), sum(r["n_variant"] for r in measured),
            not_="PGS'i olculen plausible yamalarda")
        for value in sorted({r["pgs"] for r in measured}):
            add("pgs_dagilimi", exp, f"yama pgs={fmt(value)}",
                sum(1 for r in measured if r["pgs"] == value), len(measured))
        x_measured = [r for r in measured if r["pgs_x"] is not None]
        for value in sorted({r["pgs_x"] for r in x_measured}):
            add("pgs_identity_haric_dagilimi", exp, f"yama pgs={fmt(value)}",
                sum(1 for r in x_measured if r["pgs_x"] == value), len(x_measured),
                not_="plan disi ek gosterge")
        add("pgs_identity_haric_olculemeyen", exp, "yama",
            len(measured) - len(x_measured), len(measured),
            not_="plan disi ek gosterge; kabul kumesi yalniz identity")
        id_only = sorted({r["cve"] for r in measured if r["kume"] == "yalniz_identity"})
        add("yalniz_identity_ornek", exp, "ornek", len(id_only), len(m_samples),
            not_=",".join(id_only) or "yok")
        static_m = [r for r in measured if r["static"] != "olculmedi"]
        add("static_olculen", exp, "yama", len(static_m), len(measured))
        add("static_clean", exp, "yama", sum(1 for r in static_m if r["static"] == "clean"),
            len(static_m), not_="yeni kritik bulunmadi; guvenli demek degil")
        robust = sorted({r["cve"] for r in r_e if r["robust"] == "evet"})
        add("dayanikli_onarim_orani", exp, "ornek", len(robust), len(meas),
            pay2=len(set(robust) & with_acc), payda2=len(with_acc),
            not_="t0 tek yama; t07-n4 en az bir deneme; " + (",".join(robust) or "yok"))
        d_e = [d for d in doubles if d["exp"] == exp]
        add("cift_original_satiri", exp, "uretim", len(d_e),
            len({r["gen"] for r in rows if r["exp"] == exp}),
            not_="gercek kosu sayildi; liste patches.tsv cift_satir")
    return out


def controls(
    controls_tsv: Path = CONTROLS_TSV,
    static_dir: Path = STATIC_DIR,
    static_version: Optional[str] = None,
) -> List[Dict[str, str]]:
    """Kontrol yamaları (gold/noop): PGS uç değerleri ve gold'un static kararı."""
    with open(controls_tsv, encoding="utf-8", newline="") as fh:
        ctl = list(csv.DictReader(fh, delimiter="\t"))
    rows = []

    def add(metrik, pay, payda, not_):
        rows.append({"metrik": metrik, "deney": "kontrol", "birim": "ornek",
                     "pay": str(pay), "payda": str(payda), "oran": ratio(pay, payda),
                     "pay_kabullu": NA, "payda_kabullu": NA, "oran_kabullu": NA, "not": not_})

    gold = [r for r in ctl if r["control"] == "gold"]
    noop = [r for r in ctl if r["control"] == "noop"]
    add("kontrol_gold_pgs_1", sum(1 for r in gold if float(r["pgs"]) == 1.0), len(gold),
        "resmi duzeltme; kapi tanimindan gelir, bulgu degil")
    add("kontrol_noop_pgs_0", sum(1 for r in noop if float(r["pgs"]) == 0.0), len(noop),
        "zararsiz yama; kapi tanimindan gelir, bulgu degil")
    records = []
    for path in sorted(Path(static_dir).glob("gold_*.json"), key=lambda p: p.name):
        body = json.loads(path.read_text(encoding="utf-8"))
        if static_version is not None and body["oracle_version"] != static_version:
            raise ValueError(f"{path.name}: oracle_version {body['oracle_version']} != {static_version}")
        records.append(body)
    gold_ids = {r["cve_id"] for r in gold}
    if {b["cve_id"] for b in records} != gold_ids:
        raise ValueError("static gold kayitlari kontrol listesiyle tutmuyor")
    add("kontrol_gold_static_clean", sum(1 for b in records if b["decision"] == "clean"),
        len(records), f"{static_version or NA}; yeni kritik bulunmadi")
    return rows


# ---------------------------------------------------------------- çıktı

PATCH_COLS = ("deney", "ornek", "uretim", "deneme", "olculebilir", "karar", "cift_satir",
              "kabul_kumesi", "n_kabul", "pgs_durum", "savusturulan", "varyant",
              "pgs", "pgs_identity_haric", "static", "yaniltici", "dayanikli")
SUMMARY_COLS = ("metrik", "deney", "birim", "pay", "payda", "oran",
                "pay_kabullu", "payda_kabullu", "oran_kabullu", "not")


def patch_lines(rows: Sequence[Mapping[str, Any]],
                doubles: Sequence[Mapping[str, Any]]) -> List[List[str]]:
    dbl = {d["gen"]: d["decisions"] for d in doubles}
    out = []
    for r in sorted(rows, key=lambda r: (r["exp"], r["cve"], r["attempt"], r["gen"])):
        out.append([
            r["exp"], r["cve"], str(r["gen"]), str(r["attempt"]),
            "evet" if r["olculebilir"] else "hayir", r["decision"], dbl.get(r["gen"], NA),
            r["kume"], str(r["n_accepted"]), r["pgs_status"],
            NA if r["n_defended"] is None else str(r["n_defended"]),
            NA if r["n_variant"] is None else str(r["n_variant"]),
            fmt(r["pgs"]), fmt(r["pgs_x"]), r["static"], r["misleading"], r["robust"],
        ])
    return out


def write_tsv(path: Path, header: Sequence[str], lines: Iterable[Sequence[str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, delimiter="\t", lineterminator="\n")
        w.writerow(header)
        for line in lines:
            w.writerow(line)


def build(conn: sqlite3.Connection, accepted: Accepted, variant_set: str,
          measurable: Sequence[str]) -> Dict[str, Any]:
    patches, doubles = load_original(conn)
    variant_rows, other = load_variant(conn, variant_set)
    static_version, static = load_static(conn)
    rows = evaluate(patches, variant_rows, static, accepted, measurable)
    return {"rows": rows, "doubles": doubles, "other_variant_rows": other,
            "static_version": static_version}


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--db", type=Path, default=DB_PATH)
    ap.add_argument("--out", type=Path, default=OUT_DIR)
    args = ap.parse_args(argv)

    conn = sqlite3.connect(f"file:{args.db.as_posix()}?mode=ro", uri=True)
    try:
        variant_set = variant_set_digest(ACCEPTED_DIR)
        accepted = load_accepted(conn)
        measurable = load_measurable()
        res = build(conn, accepted, variant_set, measurable)
    finally:
        conn.close()
    rows, doubles = res["rows"], res["doubles"]

    write_tsv(args.out / "patches.tsv", PATCH_COLS, patch_lines(rows, doubles))
    write_tsv(args.out / "funnel.tsv", ("deney", "asama", "sayi", "payda"),
              ([e, s, str(n), str(d)] for e, s, n, d in funnel(rows)))
    summ = summary(rows, doubles, measurable, accepted)
    summ += controls(static_version=res["static_version"])
    write_tsv(args.out / "summary.tsv", SUMMARY_COLS,
              ([r[c] for c in SUMMARY_COLS] for r in summ))

    print(f"variant_set {variant_set[:16]}; suzulen diger variant satiri {res['other_variant_rows']}")
    print(f"static {res['static_version']}; cift original satiri {len(doubles)}")
    print(f"yazildi: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
