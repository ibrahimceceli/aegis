"""Taint katalogunu 32 örneğin grafına ve kaynağına uygular (Hafta 6 iş 3).

Girdi : data/taint/catalog.json (katalog v1, sha256 CATALOG_SHA256)
        data/graphs/summary.tsv ve data/graphs/<vuln_id>.json (build_codegraph.py)
        data/src/manifest.tsv ve data/src/<vuln_id>/<path> (export_sources.py)
        data/payloads/payload_coverage.tsv (yalnız cve_id ve cwe sütunları)
Çıktı : data/results/taint_match/matches.tsv, summary.tsv, meta.tsv (izlenir)

Eşleme kuralları aegis/taint_match.py belgesindedir. DB okunmaz ve yazılmaz;
varyant, payload_expr, resmî düzeltme, exploit testi ve advisory okunmaz.

Denetimler (hepsi eşlemeden önce; biri tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
  1. Katalog dosyasının sha256'sı CATALOG_SHA256; şema ve CWE kapsamı
     (load_catalog, expected_cwes = payload_coverage'daki CWE'ler).
  2. summary.tsv'deki her örneğin <vuln_id>.json dosyası var ve baytlarının sha256'sı
     summary'nin json_sha256'sı. JSON'un meta.codegraph_sha256'sı içe aktarılan
     aegis/codegraph.py'nin sha256'sı (callee metni aynı kuralla üretilsin diye);
     meta.manifest_digest manifestten yeniden hesaplananla aynı.
  3. Manifestteki her test dışı satırın dosyası okunur ve sha256'sı manifestle
     aynıdır (build_codegraph.read_manifest / load_files). Test dosyaları okunmaz.
  4. Örnek kümeleri (graf summary, manifest, payload_coverage) aynıdır; her
     örneğin tek bir CWE'si vardır.
Kaynak ile graf kayıtları tutmazsa (taint_match.GraphMismatch) de çıkış kodu 2.

matches.tsv: başlık + RECORD_COLUMNS, Record.sort_key sırasıyla (vuln_id, path,
line, col, rol sırası source/sink/sanitizer, pattern_index, ...). summary.tsv:
scope, key, numerator, denominator; örnekler vuln_id sırasıyla, sonra ALL; her
scope içinde key sırasıyla. Anahtarlar:
  taint_scope=in_taint|out_of_taint, cwe=<CWE>   1/1 (ALL: örnek sayısı / örnek sayısı)
  scanned;files                                  ayrıştırılan / test dışı dosya
  scanned;form=call;resolved=1|0                 çözülen|çözümsüz çağrı / çağrı
  scanned;form=access                            access / access
  records;role=..;form=..;flag=..;text_kind=..;resolved=..
                                                 kayıt sayısı / o biçimde taranan nokta
                                                 (uygulanabilir her birleşim, sıfır dahil)
  sites;role=..;form=..                          en az bir kaydı olan nokta / taranan nokta
  (out_of_taint örneğinde sink ve sanitizer satırı yoktur)
ALL satırı aynı anahtarlı örnek satırlarının numerator ve denominator toplamıdır.
meta.tsv: key, value (katalog, codegraph, taint_match, taint_catalog, betik
sha256'ları; parser_version; graf summary sha256'sı; örnek ve kayıt sayısı).
Hepsi UTF-8, LF, sekmeyle ayrılmış; zaman damgası ve makine yolu yok; iki koşu
bayt bayt aynıdır. Yazım dosya başına geçici dosya + os.replace ile.

Kullanım:
    python scripts/match_taint.py
    python scripts/match_taint.py --graphs data/graphs --src data/src --out data/results/taint_match
"""
from __future__ import annotations

import argparse
import csv
import importlib.util
import json
import sys
from pathlib import Path
from typing import Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import codegraph as G  # noqa: E402
from aegis import taint_catalog as TC  # noqa: E402
from aegis import taint_match as TM  # noqa: E402

_spec = importlib.util.spec_from_file_location("build_codegraph", ROOT / "scripts" / "build_codegraph.py")
BC = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(BC)

CATALOG_SHA256 = "966f3976336935166ce6a11d11cd9c18738b04f027130930fc931ea5d705358e"
SUMMARY_COLUMNS = ("scope", "key", "numerator", "denominator")

InputError = BC.InputError
sha256_bytes = BC.sha256_bytes
write_atomic = BC.write_atomic


def read_coverage(path: Path) -> dict[str, str]:
    """cve_id -> cwe; yalnız bu iki sütun okunur."""
    if not path.is_file():
        raise InputError(f"payload_coverage yok: {path}")
    out: dict[str, str] = {}
    with open(path, encoding="utf-8", newline="") as f:
        for r in csv.DictReader(f, delimiter="\t"):
            vid, cwe = r["cve_id"], r["cwe"]
            if vid in out:
                raise InputError(f"payload_coverage'da yinelenen örnek: {vid}")
            if not cwe or ";" in cwe or "," in cwe:
                raise InputError(f"tek CWE bekleniyor: {vid} {cwe!r}")
            out[vid] = cwe
    return dict(sorted(out.items()))


def read_graph_summary(graphs: Path) -> dict[str, dict]:
    spath = graphs / "summary.tsv"
    if not spath.is_file():
        raise InputError(f"graf summary yok: {spath}")
    with open(spath, encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    out = {r["vuln_id"]: r for r in rows}
    if len(out) != len(rows):
        raise InputError("graf summary'de yinelenen vuln_id")
    return dict(sorted(out.items()))


def load_graphs(graphs: Path, summary: dict[str, dict], by_vid: dict[str, list[dict]],
                codegraph_sha: str) -> dict[str, dict]:
    problems: list[str] = []
    out: dict[str, dict] = {}
    for vid, row in summary.items():
        gp = graphs / f"{vid}.json"
        if not gp.is_file():
            problems.append(f"graf yok: {gp.name}")
            continue
        blob = gp.read_bytes()
        if sha256_bytes(blob) != row["json_sha256"]:
            problems.append(f"graf sha256 farklı: {gp.name}")
            continue
        d = json.loads(blob.decode("utf-8"))
        meta = d.get("meta", {})
        if meta.get("codegraph_sha256") != codegraph_sha:
            problems.append(f"graf başka codegraph ile kurulmuş: {gp.name}")
        if vid in by_vid and meta.get("manifest_digest") != BC.manifest_digest(by_vid[vid]):
            problems.append(f"graf manifest_digest farklı: {gp.name}")
        out[vid] = d
    if problems:
        raise InputError(f"{len(problems)} graf denetimi tutmadı:\n  " + "\n  ".join(problems))
    return out


def matches_tsv(records: Sequence[TM.Record]) -> bytes:
    lines = ["\t".join(TM.RECORD_COLUMNS)]
    for r in records:
        vals = r.row()
        assert not any(ch in v for v in vals for ch in "\t\r\n"), vals
        lines.append("\t".join(vals))
    return ("\n".join(lines) + "\n").encode("utf-8")


def summary_tsv(rows: Sequence[tuple]) -> bytes:
    lines = ["\t".join(SUMMARY_COLUMNS)] + ["\t".join(map(str, r)) for r in rows]
    return ("\n".join(lines) + "\n").encode("utf-8")


def meta_tsv(meta: dict) -> bytes:
    lines = ["key\tvalue"] + [f"{k}\t{v}" for k, v in meta.items()]
    return ("\n".join(lines) + "\n").encode("utf-8")


def _file_sha(mod) -> str:
    return sha256_bytes(Path(mod.__file__).read_bytes())


def main(argv: Optional[Sequence[str]] = None,
         expected_catalog_sha: str = CATALOG_SHA256) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--catalog", type=Path, default=ROOT / "data" / "taint" / "catalog.json")
    ap.add_argument("--graphs", type=Path, default=ROOT / "data" / "graphs")
    ap.add_argument("--src", type=Path, default=ROOT / "data" / "src")
    ap.add_argument("--coverage", type=Path,
                    default=ROOT / "data" / "payloads" / "payload_coverage.tsv")
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "results" / "taint_match")
    args = ap.parse_args(argv)

    codegraph_sha = _file_sha(G)
    try:
        if not args.catalog.is_file():
            raise InputError(f"katalog yok: {args.catalog}")
        cat_sha = TC.catalog_sha256(args.catalog)
        if cat_sha != expected_catalog_sha:
            raise InputError(f"katalog sha256 farklı: {cat_sha} != {expected_catalog_sha}")
        cwe_of = read_coverage(args.coverage)
        try:
            catalog = TC.load_catalog(args.catalog, expected_cwes=set(cwe_of.values()))
        except TC.CatalogError as e:
            raise InputError(f"katalog geçersiz: {e}") from e
        summary = read_graph_summary(args.graphs)
        by_vid = BC.read_manifest(args.src)
        sets = {"graf summary": set(summary), "manifest": set(by_vid),
                "payload_coverage": set(cwe_of)}
        if len({frozenset(s) for s in sets.values()}) != 1 or not summary:
            raise InputError("örnek kümeleri farklı: " + ", ".join(
                f"{k}={len(v)}" for k, v in sets.items()))
        graphs = load_graphs(args.graphs, summary, by_vid, codegraph_sha)
        files = BC.load_files(args.src, by_vid)
    except InputError as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2

    records: list[TM.Record] = []
    srows: list[tuple] = []
    try:
        for vid in summary:
            try:
                sites, counts = TM.sample_sites(graphs[vid], files[vid])
            except TM.GraphMismatch as e:
                raise TM.GraphMismatch(f"{vid}: {e}") from e
            recs = TM.match_sites(vid, cwe_of[vid], catalog, sites)
            records.extend(recs)
            srows.extend(TM.summary_rows(vid, cwe_of[vid], catalog, counts, recs))
    except TM.GraphMismatch as e:
        print(f"HATA: graf ile kaynak tutmuyor: {e}", file=sys.stderr)
        return 2
    srows.extend(TM.total_rows(srows))

    parser_versions = sorted({str(r["parser_version"]) for r in summary.values()})
    meta = {
        "catalog_sha256": cat_sha,
        "codegraph_sha256": codegraph_sha,
        "taint_match_sha256": _file_sha(TM),
        "taint_catalog_sha256": _file_sha(TC),
        "script_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "graph_summary_sha256": sha256_bytes((args.graphs / "summary.tsv").read_bytes()),
        "graph_parser_version": ",".join(parser_versions),
        "parser_version": ".".join(map(str, G.PARSER_VERSION)),
        "n_samples": len(summary),
        "n_records": len(records),
    }

    args.out.mkdir(parents=True, exist_ok=True)
    write_atomic(args.out / "matches.tsv", matches_tsv(records))
    write_atomic(args.out / "summary.tsv", summary_tsv(srows))
    write_atomic(args.out / "meta.tsv", meta_tsv(meta))

    by_role = {r: sum(x.role == r for x in records) for r in TM.ROLES}
    scopes = {s: sum(1 for v in summary if TM.taint_scope(catalog, cwe_of[v]) == s)
              for s in ("in_taint", "out_of_taint")}
    print(f"{len(summary)} örnek ({scopes['in_taint']} in_taint, {scopes['out_of_taint']} "
          f"out_of_taint), {len(records)} kayıt -> {args.out}")
    print("  " + "  ".join(f"{k}={v}" for k, v in by_role.items()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
