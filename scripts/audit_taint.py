"""Taint çıkarımının denetimi (Hafta 6 iş 6).

Taint çıkarıcının Hafta 7 (bağlam seçimi) için ne verdiğini ölçer: aday düğüm
kümelerinin düzeltme konumunu (değişen aralıkları) kapsaması, kümelerin token
maliyeti ve elle etiketlenecek katmanlı örneklem. Ölçüm neyse o raporlanır; oran
sütunu yazılmaz, her satırda pay ve payda vardır.

Girdi : data/results/taint_match/matches.tsv, meta.tsv (match_taint.py)
        data/results/taint_paths/paths.tsv, nodes.tsv, meta.tsv (find_taint_paths.py)
        data/results/taint_sanitizers/evidence.tsv, summary.tsv, meta.tsv
            (collect_sanitizers.py; summary.tsv'den yalnız örneğin status= ve cwe= satırı)
        data/results/codegraph_audit_v2/coverage.tsv (düzeltme yalnız buradan, yalnız
            satır aralığı ve en iç düğüm olarak; export.jsonl okunmaz)
        data/graphs/summary.tsv ve data/graphs/<vuln_id>.json (parent zinciri, tokens,
            modül düğümleri)
        data/src/manifest.tsv ve data/src/<vuln_id>/<path> (yalnız örneklem alıntısı;
            --no-excerpt ile hiç okunmaz)
Çıktı : data/results/taint_audit/ altında CRITERIA.md, coverage.tsv, rates.tsv,
        strata.tsv, sample.tsv; --summarize-labels ile label_summary.tsv. labels.tsv bu
        betik tarafından yazılmaz.
DB, konteyner, varyant, payload_expr, exploit testi, advisory ve düzeltmenin içeriği
okunmaz.

Kümeler (örnek başına, düğüm kimlikleri):
  C4  = taint_paths/nodes.tsv'deki düğümler (yollardaki bütün düğümler)
  C3  = matches.tsv'deki bütün kayıtların node_id'leri (source, sink, sanitizer)
  C3h = matches.tsv'de yalnız role sink ve sanitizer kayıtlarının node_id'leri

Örnek durumu: taint_sanitizers/summary.tsv'de örneğin numerator=1 olan tek status=
satırı (STATUSES'tan biri). Örnek kümesi bu dosyadaki örneklerdir.

Denetimler (hepsi yazımdan önce; biri tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
  1. taint_paths/meta.tsv matches_sha256 = matches.tsv'nin sha256'sı;
     taint_sanitizers/meta.tsv matches_sha256 ve paths_sha256 = matches.tsv ve
     paths.tsv'nin sha256'sı.
  2. Her örneğin tek status ve tek cwe satırı var; matches, paths, nodes, evidence ve
     coverage.tsv'deki her örnek bu kümede; evidence.tsv'deki path_no paths.tsv'de
     var ve aynı örneğin yolu.
  3. Her örnek graphs/summary.tsv'de; <vuln_id>.json'un sha256'sı json_sha256.
  4. coverage.tsv'deki node_id'ler ve kümelerdeki bütün düğümler o örneğin grafında var.
  5. Alıntı açıksa audit_codegraph.SourceReader'ın denetimleri (manifest_digest,
     okunan her dosyanın sha256'sı manifest.tsv ile aynı).
  6. Çıktı dizininde içeriği farklı bir CRITERIA.md ya da sample.tsv varsa durur;
     bilerek yenilemek için --force.

coverage.tsv: codegraph_audit_v2/coverage.tsv'nin her satırı için bir satır (aynı
  sırada). Sütunlar COVERAGE_COLUMNS: vuln_id, status (örnek durumu), path, a, b,
  node_id (aralığın en iç düğümü; boşsa aralık kapsanmamış), ve her küme K için
  K_exact     node_id kümede
  K_ancestor  node_id ya da graf parent zincirinde bir atası kümede
  K_file      path'te kümeden en az bir düğüm var (düğümün graf path'i)
  değerler 0/1.

rates.tsv: sütunlar RATES_COLUMNS = scope, set, metric, numerator, denominator.
  scope: vuln_id (sırayla), sonra status=<durum> (STATUSES sırası, sıfırlar dahil),
  en sonda ALL. set: C4, C3, C3h. metric:
    ranges_exact, ranges_ancestor, ranges_file : pay kapsanan aralık, payda aralık sayısı
    files                                     : pay kümeden düğüm içeren değişen dosya,
                                                payda değişen (vuln_id, path) sayısı
    samples_exact, samples_ancestor           : pay en az bir aralığı kapsanan örnek,
                                                payda en az bir aralığı olan örnek
    samples_nonempty                          : pay kümesi boş olmayan örnek, payda örnek
    cost_tokens                               : pay kümeden, parent zincirinde atası da
                                                kümede olanlar çıkarılınca kalanların
                                                tokens toplamı; payda örneğin modül
                                                düğümlerinin tokens toplamı
    nodes                                     : pay küme büyüklüğü, payda graf düğüm sayısı
  Durum ve ALL satırları örnek satırlarının pay ve paydalarının toplamıdır.

Örneklem (sample.tsv, strata.tsv):
  Katmanlar STRATA sırasıyla: path_hop0 10 (paths.tsv hops=0), path_hopN 10 (hops>=1),
  sink 15 (matches role=sink), source_specific 8, source_broad 7 (matches role=source,
  flag), sanitizer_evidence hepsi (evidence.tsv). Öğe anahtarları içerikten kurulur
  (girdi sırası ve path_no anahtara girmez):
    yol     [vuln_id, sink_node, sink_line, sink_col, sink_pattern, source_node,
             source_line, source_col, source_pattern, hops, nodes]
    kayıt   [vuln_id, role, node_id, path, line, col, pattern, text]
    kanıt   [vuln_id, node_id, position, line, col, pattern, text, yolun anahtarı]
  sonuna aynı anahtarlı öğeler arasındaki sıra (occ) eklenir. Puan
      sha256(f"{SEED}|{katman}|" + json.dumps(anahtar + [occ], ensure_ascii=False,
             separators=(",", ":")))
  ve puanı en küçük n öğe (audit_codegraph.score/draw ile aynı yol). Katmanda n'den az
  öğe varsa hepsi alınır; strata.tsv (stratum, population, requested, taken, short)
  bunu yazar ("hepsi" katmanında requested = all).
  sample_id = <katman>-<puan sırası, 2 hane>. Sütunlar SAMPLE_COLUMNS:
    sample_id, stratum, vuln_id, cwe, status
    path_no                 yolda ve kanıtta paths.tsv'nin 1-tabanlı satır numarası
    source_node, source_line, source_pattern, source_flag, sink_node, sink_line,
    sink_pattern, hops, nodes   yol alanları (kanıtta yolun alanları)
    node_id, path, line, text, pattern, flag, position
                            kayıt alanları (kanıtta flag = strength, position yalnız kanıtta)
    source_excerpt, sink_excerpt   yolda kaynak ve havuz satırı ±2
    excerpt                 kayıtta ve kanıtta kayıt satırı ±2
    label, evidence         boş (etiketleyici doldurur)
  Alıntı: satırlar "<satır no>: metin" (ilgili satırda "<satır no>> metin") olarak
  EXCERPT_SEP ile birleştirilir; satır temizliği audit_codegraph.clean_excerpt.

--summarize-labels LABELS: tırnaksız TSV (en az sample_id, label, evidence; stratum
  sütunu varsa sample.tsv ile aynı olmalı). sample_id kümesi sample.tsv ile birebir
  aynı değilse, yinelenen sample_id varsa, etiket katmanın kümesinden değilse ya da
  evidence boşsa durur. label_summary.tsv (stratum, label, numerator, denominator): her
  katman için her izinli etiket (sıfır dahil), payda katmanın satır sayısı.

Bütün TSV'ler belirlenimci sırada, sekmeyle ayrılmış, UTF-8, LF; zaman damgası ve makine
yolu yazılmaz, iki koşu bayt bayt aynıdır. Yazım dosya başına geçici dosya + os.replace.

Kullanım:
    python scripts/audit_taint.py
    python scripts/audit_taint.py --summarize-labels data/results/taint_audit/labels.tsv
"""
from __future__ import annotations

import argparse
import csv
import importlib.util
import json
import sys
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_spec = importlib.util.spec_from_file_location("audit_codegraph", ROOT / "scripts" / "audit_codegraph.py")
AC = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(AC)

InputError = AC.InputError
sha256_bytes = AC.sha256_bytes
write_atomic = AC.write_atomic
tsv = AC.tsv
clean_excerpt = AC.clean_excerpt
SourceReader = AC.SourceReader

SEED = 20261023
EXCERPT_RADIUS = 2
EXCERPT_SEP = " ⏎ "

# (katman, istenen büyüklük ya da None = hepsi, etiket grubu)
STRATA = (
    ("path_hop0", 10, "path"),
    ("path_hopN", 10, "path"),
    ("sink", 15, "sink"),
    ("source_specific", 8, "source"),
    ("source_broad", 7, "source"),
    ("sanitizer_evidence", None, "sanitizer"),
)
LABELS = {
    "path": ("makul", "makul_degil", "belirsiz"),
    "sink": ("ilgili", "ilgisiz", "belirsiz"),
    "source": ("girdi", "girdi_degil", "belirsiz"),
    "sanitizer": ("etkili", "etkisiz", "belirsiz"),
}
STATUSES = ("out_of_taint", "no_sink", "no_source", "no_path", "with_path")
SETS = ("C4", "C3", "C3h")
METRICS = ("ranges_exact", "ranges_ancestor", "ranges_file", "files", "samples_exact",
           "samples_ancestor", "samples_nonempty", "cost_tokens", "nodes")

COVERAGE_COLUMNS = ("vuln_id", "status", "path", "a", "b", "node_id") + tuple(
    f"{s}_{m}" for s in SETS for m in ("exact", "ancestor", "file"))
RATES_COLUMNS = ("scope", "set", "metric", "numerator", "denominator")
STRATA_COLUMNS = ("stratum", "population", "requested", "taken", "short")
SAMPLE_COLUMNS = ("sample_id", "stratum", "vuln_id", "cwe", "status", "path_no",
                  "source_node", "source_line", "source_pattern", "source_flag",
                  "sink_node", "sink_line", "sink_pattern", "hops", "nodes",
                  "node_id", "path", "line", "text", "pattern", "flag", "position",
                  "source_excerpt", "sink_excerpt", "excerpt", "label", "evidence")
LABEL_SUMMARY_COLUMNS = ("stratum", "label", "numerator", "denominator")

CRITERIA = """\
# Taint denetimi: etiketleme ölçütleri (Hafta 6 iş 6)

Bu metin `scripts/audit_taint.py` içindeki `CRITERIA` sabitidir ve örneklem
çekilmeden önce yazıldı. Örneklem (`sample.tsv`) görüldükten sonra değiştirilemez.
Değişiklik gerekirse yeni ölçüt sürümü, yeni tohum ve yeni örneklem gerekir; eski
örneklemin sonucu da raporlanır.

Tohum: SEED = {seed}. Katmanlar ve büyüklükler: {strata}.

## Genel
1. Etiket, zafiyetli kaynağın (`data/src/<vuln_id>/<path>`) statik okunuşuyla verilir:
   alıntı satırları ve gerekirse aynı örneğin başka dosyaları okunur. Kod
   çalıştırılmaz; düzeltme, exploit testi, advisory ve varyantlar açılmaz.
2. Değerlendirme örneğin `cwe` sütunundaki CWE'ye göre yapılır.
3. Her etikete `evidence` sütununa tek satır kanıt yazılması zorunludur (`yol:satır`
   ve bir iki sözcük gerekçe); boş kanıt betikçe reddedilir.
4. Etiket değerleri tam olarak aşağıdaki sözcüklerdir (küçük harf, ASCII).

## Yol katmanları (path_hop0, path_hopN): makul / makul_degil / belirsiz
Soru: kaynak kaydının ürettiği değer, kod okunarak, havuz çağrısının argümanına
ulaşabiliyor mu?
- `makul`: ulaşabildiği görülüyor. 0 kenarlı yolda (hops = 0) aynı fonksiyon içinde
  atama/akış zinciri okunarak; çok kenarlı yolda (`nodes` sırasıyla) her kenarda değer
  çağrı argümanı ya da dönüş değeri üzerinden bir sonraki düğüme geçiyor.
- `makul_degil`: ulaşmadığı görülüyor (değer başka bir yere gidiyor, havuz başka bir
  değerle çağrılıyor, kenar boyunca değer taşınmıyor ya da kaynak havuzdan sonra
  gelip akış yok).
- `belirsiz`: okunarak karar verilemiyor (dinamik erişim, çok dallı akış, dış kod).

## Havuz katmanı (sink): ilgili / ilgisiz / belirsiz
Soru: bu çağrı, örneğin CWE'si için tehlikeli işlem mi?
- `ilgili`: evet; argümanı saldırgan denetiminde olsa CWE'deki zayıflığı doğurabilecek
  işlem (ör. CWE-78'de kabuk/süreç çalıştırma, CWE-22'de dosya yolu açma).
- `ilgisiz`: hayır; çağrı bu CWE için tehlikeli değil ya da eşleşme başka bir şeye
  (aynı adlı başka nesne) denk gelmiş.
- `belirsiz`: çağrının hedefi ya da argümanların anlamı okunarak belirlenemiyor.

## Kaynak katmanları (source_specific, source_broad): girdi / girdi_degil / belirsiz
Soru: bu ifadenin ürettiği değer kullanıcı ya da dış girdi mi?
- `girdi`: evet; istek/argüman/ortam değişkeni/dosya/ağ/ayrıştırılan belge gibi
  programın dışından gelen ve saldırganın etkileyebileceği değer.
- `girdi_degil`: hayır; sabit, yapılandırma içi ya da programın kendi ürettiği değer.
- `belirsiz`: değerin nereden geldiği okunarak belirlenemiyor.

## Sanitizer katmanı (sanitizer_evidence): etkili / etkisiz / belirsiz
Soru: bu kayıt, yoldaki değeri bu CWE için nötrleştiriyor mu?
- `etkili`: evet; yoldaki değer bu çağrıdan geçiyor ve sonuç CWE'deki zayıflığı
  önlüyor (kaçış, doğrulama, sınır denetimi).
- `etkisiz`: hayır; yoldaki değer bu çağrıdan geçmiyor ya da geçse de zayıflığı
  önlemiyor.
- `belirsiz`: okunarak karar verilemiyor.
"""


def criteria_text() -> str:
    strata = ", ".join(f"{s} {'hepsi' if n is None else n}" for s, n, _ in STRATA)
    return CRITERIA.format(seed=SEED, strata=strata)


# ---------- girdi ----------

def read_tsv(path: Path) -> tuple[list[str], list[dict]]:
    """Tırnaksız TSV; her satırda başlık kadar alan."""
    if not path.is_file():
        raise InputError(f"dosya yok: {path}")
    with open(path, encoding="utf-8", newline="") as f:
        rd = csv.reader(f, delimiter="\t", quoting=csv.QUOTE_NONE)
        header = next(rd, None)
        if header is None:
            raise InputError(f"boş dosya: {path}")
        rows = []
        for vals in rd:
            if len(vals) != len(header):
                raise InputError(f"sütun sayısı farklı: {path.name}: {vals[:3]}")
            rows.append(dict(zip(header, vals)))
    return header, rows


def need(path: Path, header: Sequence[str], cols: Sequence[str]) -> None:
    missing = [c for c in cols if c not in header]
    if missing:
        raise InputError(f"{path.name}: sütun yok: {', '.join(missing)}")


def read_meta(path: Path) -> dict[str, str]:
    header, rows = read_tsv(path)
    need(path, header, ("key", "value"))
    return {r["key"]: r["value"] for r in rows}


def file_sha(path: Path) -> str:
    if not path.is_file():
        raise InputError(f"dosya yok: {path}")
    return sha256_bytes(path.read_bytes())


def check_shas(args) -> None:
    m_sha = file_sha(args.match / "matches.tsv")
    p_sha = file_sha(args.paths / "paths.tsv")
    problems = []
    pm = read_meta(args.paths / "meta.tsv")
    if pm.get("matches_sha256") != m_sha:
        problems.append("taint_paths/meta.tsv matches_sha256 != matches.tsv")
    sm = read_meta(args.sanitizers / "meta.tsv")
    if sm.get("matches_sha256") != m_sha:
        problems.append("taint_sanitizers/meta.tsv matches_sha256 != matches.tsv")
    if sm.get("paths_sha256") != p_sha:
        problems.append("taint_sanitizers/meta.tsv paths_sha256 != paths.tsv")
    if problems:
        raise InputError("girdi sha256 uyuşmuyor:\n  " + "\n  ".join(problems))


def read_status(path: Path) -> tuple[dict[str, str], dict[str, str]]:
    """taint_sanitizers summary.tsv -> (vuln_id -> status, vuln_id -> cwe)."""
    header, rows = read_tsv(path)
    need(path, header, ("scope", "key", "numerator"))
    status: dict[str, list[str]] = {}
    cwe: dict[str, list[str]] = {}
    for r in rows:
        vid, key = r["scope"], r["key"]
        if vid == "ALL":
            continue
        status.setdefault(vid, [])
        if key.startswith("status=") and r["numerator"] == "1":
            status[vid].append(key[len("status="):])
        elif key.startswith("cwe=") and r["numerator"] == "1":
            cwe.setdefault(vid, []).append(key[len("cwe="):])
    out_s, out_c = {}, {}
    for vid in sorted(status):
        if len(status[vid]) != 1 or status[vid][0] not in STATUSES:
            raise InputError(f"{vid}: tek ve bilinen status satırı yok: {status[vid]}")
        if len(cwe.get(vid, [])) != 1:
            raise InputError(f"{vid}: tek cwe satırı yok")
        out_s[vid], out_c[vid] = status[vid][0], cwe[vid][0]
    if not out_s:
        raise InputError(f"{path}: örnek yok")
    return out_s, out_c


def load_graphs(graphs: Path, vids: Sequence[str]) -> tuple[list[dict], dict[str, dict]]:
    summary = AC.read_summary(graphs)
    by_vid = {r["vuln_id"]: r for r in summary}
    out, problems = {}, []
    for vid in sorted(vids):
        if vid not in by_vid:
            problems.append(f"graphs/summary.tsv'de yok: {vid}")
            continue
        p = graphs / f"{vid}.json"
        if not p.is_file():
            problems.append(f"eksik: {p.name}")
            continue
        b = p.read_bytes()
        if sha256_bytes(b) != by_vid[vid]["json_sha256"]:
            problems.append(f"sha256 farklı: {p.name}")
            continue
        out[vid] = json.loads(b.decode("utf-8"))
    if problems:
        raise InputError("graf JSON'ları summary.tsv ile uyuşmuyor:\n  " + "\n  ".join(problems))
    return [by_vid[v] for v in sorted(out)], out


class Inputs:
    def __init__(self, args):
        check_shas(args)
        self.status, self.cwe = read_status(args.sanitizers / "summary.tsv")
        vids = set(self.status)

        p = args.match / "matches.tsv"
        h, self.matches = read_tsv(p)
        need(p, h, ("vuln_id", "role", "node_id", "path", "line", "col", "text", "pattern",
                    "flag"))
        p = args.paths / "paths.tsv"
        h, self.paths = read_tsv(p)
        need(p, h, ("vuln_id", "sink_node", "sink_line", "sink_col", "sink_pattern",
                    "source_node", "source_line", "source_col", "source_pattern",
                    "source_flag", "hops", "nodes"))
        for i, r in enumerate(self.paths, 1):
            r["path_no"] = i
        p = args.paths / "nodes.tsv"
        h, self.path_nodes = read_tsv(p)
        need(p, h, ("vuln_id", "node_id"))
        p = args.sanitizers / "evidence.tsv"
        h, self.evidence = read_tsv(p)
        need(p, h, ("path_no", "vuln_id", "node_id", "position", "line", "col", "text",
                    "pattern", "strength"))
        p = args.coverage
        h, self.coverage = read_tsv(p)
        need(p, h, ("vuln_id", "path", "a", "b", "node_id"))

        for name, rows in (("matches.tsv", self.matches), ("paths.tsv", self.paths),
                           ("nodes.tsv", self.path_nodes), ("evidence.tsv", self.evidence),
                           ("coverage.tsv", self.coverage)):
            extra = sorted({r["vuln_id"] for r in rows} - vids)
            if extra:
                raise InputError(f"{name}: summary.tsv'de durumu olmayan örnek(ler): "
                                 f"{', '.join(extra)}")
        for r in self.evidence:
            n = int(r["path_no"]) if r["path_no"].isdigit() else 0
            if not 1 <= n <= len(self.paths) or self.paths[n - 1]["vuln_id"] != r["vuln_id"]:
                raise InputError(f"evidence.tsv: path_no {r['path_no']!r} paths.tsv'de "
                                 f"{r['vuln_id']} yolu değil")
            r["_path"] = self.paths[n - 1]

        self.graph_summary, self.graphs = load_graphs(args.graphs, sorted(vids))
        self.node_maps = {v: {n["id"]: n for n in g["nodes"]} for v, g in self.graphs.items()}

        self.sets: dict[str, dict[str, set]] = {v: {s: set() for s in SETS} for v in vids}
        for r in self.path_nodes:
            self.sets[r["vuln_id"]]["C4"].add(r["node_id"])
        for r in self.matches:
            self.sets[r["vuln_id"]]["C3"].add(r["node_id"])
            if r["role"] in ("sink", "sanitizer"):
                self.sets[r["vuln_id"]]["C3h"].add(r["node_id"])

        problems = []
        for v in sorted(vids):
            nm = self.node_maps[v]
            for s in SETS:
                problems += [f"{v}: {s} düğümü grafta yok: {n}" for n in sorted(self.sets[v][s] - nm.keys())]
        for r in self.coverage:
            if r["node_id"] and r["node_id"] not in self.node_maps[r["vuln_id"]]:
                problems.append(f"{r['vuln_id']}: coverage.tsv düğümü grafta yok: {r['node_id']}")
        if problems:
            raise InputError("düğüm denetimi:\n  " + "\n  ".join(problems))


# ---------- kapsama ----------

def ancestors(nodes: dict[str, dict], nid: str) -> list[str]:
    """nid ve parent zinciri (nid dahil)."""
    out, seen = [], set()
    while nid is not None and nid not in seen:
        out.append(nid)
        seen.add(nid)
        nid = nodes[nid].get("parent") if nid in nodes else None
    return out


def coverage_rows(inp: Inputs) -> list[dict]:
    rows = []
    for r in inp.coverage:
        vid = r["vuln_id"]
        nodes = inp.node_maps[vid]
        chain = ancestors(nodes, r["node_id"]) if r["node_id"] else []
        row = {"vuln_id": vid, "status": inp.status[vid], "path": r["path"], "a": r["a"],
               "b": r["b"], "node_id": r["node_id"]}
        for s in SETS:
            k = inp.sets[vid][s]
            row[f"{s}_exact"] = int(bool(r["node_id"]) and r["node_id"] in k)
            row[f"{s}_ancestor"] = int(any(n in k for n in chain))
            row[f"{s}_file"] = int(any(nodes[n]["path"] == r["path"] for n in k))
        rows.append(row)
    return rows


def cost(nodes: dict[str, dict], k: set) -> int:
    """Atası da kümede olan düğümler çıkarılarak tokens toplamı."""
    return sum(nodes[n]["tokens"] for n in k
               if not any(a in k for a in ancestors(nodes, n)[1:]))


def rates_rows(inp: Inputs, cov: Sequence[dict]) -> list[dict]:
    per: dict[str, dict[tuple[str, str], list[int]]] = {}
    for vid in sorted(inp.status):
        nodes = inp.node_maps[vid]
        mine = [r for r in cov if r["vuln_id"] == vid]
        files = sorted({r["path"] for r in mine})
        block = {}
        for s in SETS:
            k = inp.sets[vid][s]
            n_r = len(mine)
            ex = sum(r[f"{s}_exact"] for r in mine)
            an = sum(r[f"{s}_ancestor"] for r in mine)
            fhit = sum(any(nodes[n]["path"] == p for n in k) for p in files)
            block[(s, "ranges_exact")] = [ex, n_r]
            block[(s, "ranges_ancestor")] = [an, n_r]
            block[(s, "ranges_file")] = [sum(r[f"{s}_file"] for r in mine), n_r]
            block[(s, "files")] = [fhit, len(files)]
            block[(s, "samples_exact")] = [int(ex > 0), int(n_r > 0)]
            block[(s, "samples_ancestor")] = [int(an > 0), int(n_r > 0)]
            block[(s, "samples_nonempty")] = [int(bool(k)), 1]
            block[(s, "cost_tokens")] = [cost(nodes, k),
                                         sum(n["tokens"] for n in nodes.values()
                                             if n["kind"] == "module")]
            block[(s, "nodes")] = [len(k), len(nodes)]
        per[vid] = block

    def emit(scope, vids):
        out = []
        for s in SETS:
            for m in METRICS:
                num = sum(per[v][(s, m)][0] for v in vids)
                den = sum(per[v][(s, m)][1] for v in vids)
                out.append({"scope": scope, "set": s, "metric": m, "numerator": num,
                            "denominator": den})
        return out

    rows = []
    for vid in sorted(per):
        rows += emit(vid, [vid])
    for st in STATUSES:
        rows += emit(f"status={st}", [v for v in sorted(per) if inp.status[v] == st])
    rows += emit("ALL", sorted(per))
    return rows


# ---------- örneklem ----------

def path_key(r: dict) -> list:
    return [r["vuln_id"], r["sink_node"], int(r["sink_line"]), int(r["sink_col"]),
            r["sink_pattern"], r["source_node"], int(r["source_line"]),
            int(r["source_col"]), r["source_pattern"], int(r["hops"]), r["nodes"]]


def stratum_items(inp: Inputs) -> dict[str, list[tuple[list, dict]]]:
    """katman -> [(anahtar + [occ], kayıt)], anahtara göre sıralı."""
    raw: dict[str, list[tuple[list, dict]]] = {s: [] for s, _, _ in STRATA}
    for r in inp.paths:
        s = "path_hop0" if int(r["hops"]) == 0 else "path_hopN"
        raw[s].append((path_key(r), {"kind": "path", **r}))
    for r in inp.matches:
        if r["role"] == "sink":
            s = "sink"
        elif r["role"] == "source" and r["flag"] in ("specific", "broad"):
            s = f"source_{r['flag']}"
        else:
            continue
        raw[s].append(([r["vuln_id"], r["role"], r["node_id"], r["path"], int(r["line"]),
                        int(r["col"]), r["pattern"], r["text"]], {"kind": "record", **r}))
    for r in inp.evidence:
        raw["sanitizer_evidence"].append((
            [r["vuln_id"], r["node_id"], r["position"], int(r["line"]), int(r["col"]),
             r["pattern"], r["text"], path_key(r["_path"])], {"kind": "evidence", **r}))
    out = {}
    for s, items in raw.items():
        items.sort(key=lambda t: t[0])
        occ: Counter = Counter()
        keyed = []
        for k, rec in items:
            tk = json.dumps(k, ensure_ascii=False, separators=(",", ":"))
            keyed.append((k + [occ[tk]], rec))
            occ[tk] += 1
        out[s] = keyed
    return out


def score(stratum: str, key: list) -> str:
    msg = f"{SEED}|{stratum}|" + json.dumps(key, ensure_ascii=False, separators=(",", ":"))
    return sha256_bytes(msg.encode("utf-8"))


def draw(items: dict[str, list[tuple[list, dict]]]) -> tuple[list[dict], list[tuple[str, dict]]]:
    strata_rows, picked = [], []
    for s, n, _ in STRATA:
        pool = items[s]
        want = len(pool) if n is None else n
        ranked = sorted(pool, key=lambda t: (score(s, t[0]), t[0]))[:want]
        strata_rows.append({"stratum": s, "population": len(pool),
                            "requested": "all" if n is None else n, "taken": len(ranked),
                            "short": "yes" if len(pool) < want else "no"})
        for i, (_, rec) in enumerate(ranked, 1):
            picked.append((f"{s}-{i:02d}", {"stratum": s, **rec}))
    return strata_rows, picked


def excerpt(reader, vid: str, path: str, n: int) -> str:
    if reader.src is None:
        return ""
    reader.line(vid, path, n)  # yükler ve sha256'yı denetler
    lines = reader.cache[(vid, path)]
    parts = []
    for i in range(max(1, n - EXCERPT_RADIUS), min(len(lines), n + EXCERPT_RADIUS) + 1):
        parts.append(f"{i}{'>' if i == n else ':'} {clean_excerpt(lines[i - 1])}")
    return EXCERPT_SEP.join(parts)


def sample_rows(inp: Inputs, picked: Sequence[tuple[str, dict]], reader) -> list[dict]:
    rows = []
    for sid, rec in picked:
        vid = rec["vuln_id"]
        nodes = inp.node_maps[vid]
        row = {c: "" for c in SAMPLE_COLUMNS}
        row.update(sample_id=sid, stratum=rec["stratum"], vuln_id=vid, cwe=inp.cwe[vid],
                   status=inp.status[vid])
        p = rec if rec["kind"] == "path" else rec.get("_path")
        if p is not None:
            row.update(path_no=p["path_no"], source_node=p["source_node"],
                       source_line=p["source_line"], source_pattern=p["source_pattern"],
                       source_flag=p["source_flag"], sink_node=p["sink_node"],
                       sink_line=p["sink_line"], sink_pattern=p["sink_pattern"],
                       hops=p["hops"], nodes=p["nodes"])
        if rec["kind"] == "path":
            row["source_excerpt"] = excerpt(reader, vid, nodes[p["source_node"]]["path"],
                                            int(p["source_line"]))
            row["sink_excerpt"] = excerpt(reader, vid, nodes[p["sink_node"]]["path"],
                                          int(p["sink_line"]))
        else:
            fpath = rec["path"] if rec["kind"] == "record" else nodes[rec["node_id"]]["path"]
            row.update(node_id=rec["node_id"], path=fpath, line=rec["line"], text=rec["text"],
                       pattern=rec["pattern"],
                       flag=rec["flag"] if rec["kind"] == "record" else rec["strength"],
                       position=rec.get("position", "") if rec["kind"] == "evidence" else "",
                       excerpt=excerpt(reader, vid, fpath, int(rec["line"])))
        rows.append(row)
    return rows


# ---------- koşu ----------

def run_audit(args) -> int:
    inp = Inputs(args)
    reader = SourceReader(None if args.no_excerpt else args.src, inp.graph_summary)
    strata_rows, picked = draw(stratum_items(inp))
    cov = coverage_rows(inp)
    outputs = {
        "CRITERIA.md": criteria_text().encode("utf-8"),
        "coverage.tsv": tsv(COVERAGE_COLUMNS, cov),
        "rates.tsv": tsv(RATES_COLUMNS, rates_rows(inp, cov)),
        "strata.tsv": tsv(STRATA_COLUMNS, strata_rows),
        "sample.tsv": tsv(SAMPLE_COLUMNS, sample_rows(inp, picked, reader)),
    }
    if not args.force:
        for name in ("CRITERIA.md", "sample.tsv"):
            p = args.out / name
            if p.is_file() and p.read_bytes() != outputs[name]:
                raise InputError(f"{p} var ve içeriği farklı (bilerek yenilemek için --force)")
    args.out.mkdir(parents=True, exist_ok=True)
    for name, data in outputs.items():  # CRITERIA.md örneklemden önce yazılır
        write_atomic(args.out / name, data)

    print(f"{len(inp.status)} örnek, {len(cov)} değişen aralık -> {args.out}")
    for s in SETS:
        ex = sum(r[f"{s}_exact"] for r in cov)
        an = sum(r[f"{s}_ancestor"] for r in cov)
        print(f"  {s}: exact {ex}/{len(cov)}  ancestor {an}/{len(cov)}")
    for r in strata_rows:
        flag = " (yetersiz katman)" if r["short"] == "yes" else ""
        print(f"  {r['stratum']}: {r['taken']}/{r['requested']} (havuz {r['population']}){flag}")
    return 0


def run_summarize(args) -> int:
    _, srows = read_tsv(args.out / "sample.tsv")
    cols, lrows = read_tsv(args.summarize_labels)
    for c in ("sample_id", "label", "evidence"):
        if c not in cols:
            raise InputError(f"labels.tsv'de {c} sütunu yok")
    strat = {r["sample_id"]: r["stratum"] for r in srows}
    group = {s: grp for s, _, grp in STRATA}
    problems = []
    seen: Counter = Counter(r["sample_id"] for r in lrows)
    dup = sorted(k for k, v in seen.items() if v > 1)
    missing = sorted(set(strat) - set(seen))
    extra = sorted(set(seen) - set(strat))
    if dup:
        problems.append(f"yinelenen sample_id: {', '.join(dup)}")
    if missing:
        problems.append(f"eksik sample_id: {', '.join(missing)}")
    if extra:
        problems.append(f"fazla sample_id: {', '.join(extra)}")
    counts: Counter = Counter()
    for r in lrows:
        sid = r["sample_id"]
        if sid not in strat:
            continue
        s = strat[sid]
        if s not in group:
            problems.append(f"{sid}: bilinmeyen katman {s!r}")
            continue
        if "stratum" in cols and r["stratum"] != s:
            problems.append(f"{sid}: stratum {r['stratum']!r} != {s!r}")
        lab = unicodedata.normalize("NFC", (r["label"] or "").strip())
        if lab not in LABELS[group[s]]:
            problems.append(f"{sid}: izinsiz etiket {r['label']!r} "
                            f"(izinli: {', '.join(LABELS[group[s]])})")
            continue
        if not (r["evidence"] or "").strip():
            problems.append(f"{sid}: evidence boş")
        counts[(s, lab)] += 1
    if problems:
        raise InputError("labels.tsv geçersiz:\n  " + "\n  ".join(problems))
    den = Counter(strat.values())
    out = []
    for s, _, grp in STRATA:
        if s not in den:
            continue
        for lab in LABELS[grp]:
            out.append({"stratum": s, "label": lab, "numerator": counts[(s, lab)],
                        "denominator": den[s]})
    write_atomic(args.out / "label_summary.tsv", tsv(LABEL_SUMMARY_COLUMNS, out))
    for r in out:
        print(f"{r['stratum']}\t{r['label']}\t{r['numerator']}/{r['denominator']}")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    res = ROOT / "data" / "results"
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--match", type=Path, default=res / "taint_match")
    ap.add_argument("--paths", type=Path, default=res / "taint_paths")
    ap.add_argument("--sanitizers", type=Path, default=res / "taint_sanitizers")
    ap.add_argument("--coverage", type=Path, default=res / "codegraph_audit_v2" / "coverage.tsv")
    ap.add_argument("--graphs", type=Path, default=ROOT / "data" / "graphs")
    ap.add_argument("--src", type=Path, default=ROOT / "data" / "src")
    ap.add_argument("--out", type=Path, default=res / "taint_audit")
    ap.add_argument("--no-excerpt", action="store_true", help="data/src okunmaz; alıntılar boş")
    ap.add_argument("--force", action="store_true",
                    help="farklı içerikli CRITERIA.md / sample.tsv üzerine yaz")
    ap.add_argument("--summarize-labels", type=Path, metavar="LABELS",
                    help="labels.tsv'yi doğrula ve katman başına özetle")
    args = ap.parse_args(argv)
    try:
        if args.summarize_labels is not None:
            return run_summarize(args)
        try:
            return run_audit(args)
        except (KeyError, TypeError, ValueError) as e:  # eksik ya da yanlış türde alan
            raise InputError(f"girdi alanı eksik ya da yanlış türde: {e!r}") from e
    except InputError as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
