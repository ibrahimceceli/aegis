"""Kod özellik grafının denetimi (plan 6.4, Hafta 5 iş 5).

Grafın Hafta 6 (taint) ve Hafta 7 (bağlam seçimi) için ne kadar güvenilir
olduğunu ölçer: değişen aralıkların düğümlerle kapsanması, kural ve çözümsüz
nedeni başına çağrı/içe aktarma sayıları, elle etiketlenecek katmanlı örneklem.
Ölçüm neyse o raporlanır; oran sütunu yazılmaz, her satırda pay ve payda vardır.

Girdi : data/graphs/summary.tsv ve data/graphs/<vuln_id>.json (build_codegraph.py)
        data/export/export.jsonl (yalnız vuln_id, files[].path, files[].changed_ranges;
            files[].content satırla birlikte ayrıştırılır ama kullanılmaz, hiçbir çıktıya
            yazılmaz)
        data/src/manifest.tsv ve data/src/<vuln_id>/<path> (yalnız örneklem satırlarının
            bağlam alıntısı için; --no-excerpt ile hiç okunmaz)
Çıktı : data/results/codegraph_audit/ altında CRITERIA.md, coverage.tsv, rates.tsv,
        strata.tsv, sample.tsv; --pick-review ile review.tsv; --summarize-labels ile
        label_summary.tsv. labels.tsv bu betik tarafından yazılmaz.
DB, konteyner, varyant, payload_expr, exploit testi ve düzeltmenin içeriği okunmaz.

Denetimler (hepsi yazımdan önce; biri tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
  1. summary.tsv'deki her vuln_id için <vuln_id>.json var ve ham baytlarının sha256'sı
     json_sha256 ile aynı. Dizinde summary.tsv'de olmayan <vuln_id>.json varsa durur.
  2. Her JSON'da kenar kuralı ve çözümsüz nedeni bilinen değerlerden biri; kenarın,
     çözümsüz kaydın ve defuse kaydının düğümü grafta var; counts bloğu kayıtlardan
     yeniden sayılan değerlerle aynı.
  3. export.jsonl'da summary.tsv'deki her örnek tam bir satırda var; yinelenen
     (vuln_id, path) yok; her aralık 1 <= a <= b tamsayı çifti.
     Bozuk JSON satırı ya da eksik/yanlış türde alan da durdurur (graf JSON'larında da).
  4. Alıntı açıksa: her örnek için manifest.tsv'nin test dışı satırlarından
     build_codegraph.py ile aynı biçimde hesaplanan manifest_digest, summary.tsv'deki
     manifest_digest ile aynı (graf bu data/src'den kurulmuş, satır numaraları kaymaz);
     okunan her data/src dosyasının sha256'sı manifest.tsv ile aynı.
  5. Çıktı dizininde içeriği farklı bir CRITERIA.md ya da sample.tsv varsa durur
     (ölçütler ve örneklem sonradan sessizce değişmesin); bilerek yenilemek için --force.

coverage.tsv: export.jsonl'daki her değişen aralık için bir satır (yalnız summary.tsv
örnekleri), (vuln_id, path, a, b, girdi sırası) ile sıralı. Sütunlar COVERAGE_COLUMNS:
  vuln_id, path, a, b
  file_status   parsed (yolun modül düğümü var) | parse_error (graf errors listesinde) |
                not_in_graph (test dosyası, .py olmayan ya da manifest dışı)
  status        covered | uncovered
  node_id, node_kind, tokens, own_tokens
                en iç kapsayan düğüm: aynı path, start <= a ve b <= end; birden çoksa
                (end - start) en küçük olan, eşitlikte id'si küçük olan. Kapsayan yoksa
                status=uncovered ve bu dört sütun boş.
  calls_in, calls_out
                o düğüme gelen / o düğümden giden calls kenarı sayısı (öz kenar ikisinde
                de sayılır; her çağrı ayrı kenar).

rates.tsv: sütunlar RATES_COLUMNS = scope, kind, category, key, numerator, denominator.
  scope vuln_id ya da ALL (toplam, en sonda). kind calls | imports.
  category edge (key = kural: a, b, c, d | import, import_from; ve all),
           unresolved (key = neden; ve all): payda = kenar + çözümsüz (çağrı/birim toplamı);
           self_edge (key = all): pay = src == dst kenarı, payda = kenar sayısı.
  Sıfır sayılar da yazılır. Oran sütunu yoktur (CLAUDE.md kural 6).

Örneklem (sample.tsv, strata.tsv):
  Katmanlar ve istenen büyüklük STRATA sırasıyla: calls_a, calls_b, calls_c, calls_d (15'er;
  calls kenarı kurala göre), imports (15; iki kural birlikte), unres_attr_unknown (15),
  unres_name_unknown (10), defuse (10). Toplam 110. Bütün örnekler tek havuzdur.
  Her öğenin anahtarı: kenar [vuln_id, src, line, dst, rule]; çözümsüz çağrı
  [vuln_id, src, line, callee, reason]; defuse [vuln_id, node, var, def_line, use_line];
  sonuna aynı anahtarlı öğeler arasındaki sıra (occ, 0'dan) eklenir (bir satırda aynı
  hedefe iki çağrı iki ayrı kenardır). Öğeler anahtarla sıralanır; her öğenin puanı
      sha256(f"{SEED}|{katman}|" + json.dumps(anahtar + [occ], ensure_ascii=False,
             separators=(",", ":"))) (UTF-8, hex)
  ve puanı en küçük n öğe seçilir (eşitlikte anahtar). random modülü kullanılmaz; seçim
  Python sürümünden ve dosyaların okunma sırasından bağımsızdır, yalnız SEED'e ve girdi
  JSON'larının içeriğine (sha256'larına) bağlıdır. Katmanda n'den az öğe varsa hepsi
  alınır; strata.tsv (stratum, population, requested, taken, short) bunu yazar.
  sample_id = <katman>-<puan sırası, 2 hane>. sample.tsv katman sırası ve puan sırasıyla.
  Sütunlar SAMPLE_COLUMNS:
    sample_id, stratum, vuln_id
    kind            calls | imports | unresolved_call | defuse
    rule_or_reason  kenar kuralı ya da çözümsüz nedeni (defuse'da boş)
    src, dst        kenarın uçları; çözümsüzde src; defuse'da src = node
    name            çözümsüzde callee, defuse'da var
    line            kenar/çözümsüz satırı; def_line, use_line yalnız defuse'da
    site            <path>:<satır>  çağrı/içe aktarma satırı (defuse'da def_line)
    target          kenarda <dst path>:<dst start>; defuse'da <path>:<use_line>; çözümsüzde boş
    site_text       site satırının metni (data/src'den)
    target_text     kenarda hedef düğümün imzası (modülde boş); defuse'da use_line metni
    label, evidence boş (etiketleyici doldurur)
  Alıntılar: dosya tokenize.detect_encoding ile (olmazsa UTF-8) errors="replace" çözülür,
  \\r\\n ve \\r -> \\n (aegis.codegraph ile aynı satır numaraları), denetim/biçim
  karakterleri ve sekme boşluğa çevrilir, baştan sondan kırpılır, EXCERPT_MAX karakterde
  kesilir ("…"). --no-excerpt ile site_text ve target_text'in kaynaktan gelenleri boştur.

Etiketleme ölçütleri CRITERIA (aşağıda) ve onun yazıldığı CRITERIA.md'dir. Ölçütler
örneklemden önce bu dosyada sabitlendi; örneklem görüldükten sonra değiştirilemez.

--pick-review N: sample.tsv'den N satır (İbrahim'in kontrolü). Her boş olmayan katmandan
  sha256(f"{SEED}|review|{sample_id}") puanı en küçük olan bir satır, kalan N - k satır
  geri kalanların içinden yine puan sırasıyla. N katman sayısından küçükse durur.
  review.tsv (sample_id, stratum) puan sırasıyla yazılır.
--summarize-labels LABELS: LABELS (sample.tsv'nin elle doldurulmuş kopyası; en az
  sample_id, label, evidence sütunları; stratum sütunu varsa sample.tsv ile aynı olmalı)
  okunur; dosya tırnaksız TSV olmalıdır (csv.QUOTE_NONE; tablo programının eklediği
  tırnaklar değerin parçası sayılır). Yalnız sample_id, stratum, label, evidence
  denetlenir; öteki sütunların sample.tsv ile aynı kaldığına bakılmaz. sample_id kümesi sample.tsv ile birebir aynı değilse, yinelenen sample_id
  varsa, etiket katmanın izinli değerlerinden biri değilse ya da kanıt isteyen etikette
  evidence boşsa durur. label_summary.tsv (stratum, label, numerator, denominator):
  her katman için her izinli etiket (sıfır dahil), payda katmanın satır sayısı.

Bütün TSV'ler belirlenimci sırada, sekmeyle ayrılmış, UTF-8, LF; zaman damgası ve makine
yolu yazılmaz, iki koşu bayt bayt aynıdır. Yazım dosya başına geçici dosya + os.replace.

Kullanım:
    python scripts/audit_codegraph.py
    python scripts/audit_codegraph.py --pick-review 10
    python scripts/audit_codegraph.py --summarize-labels data/results/codegraph_audit/labels.tsv
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
import sys
import tokenize
import unicodedata
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Iterable, Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import codegraph as G  # noqa: E402

SEED = 20261022
EXCERPT_MAX = 200

# (katman, istenen büyüklük, etiket grubu)
STRATA = (
    ("calls_a", 15, "edge"),
    ("calls_b", 15, "edge"),
    ("calls_c", 15, "edge"),
    ("calls_d", 15, "edge"),
    ("imports", 15, "edge"),
    ("unres_attr_unknown", 15, "unresolved"),
    ("unres_name_unknown", 10, "unresolved"),
    ("defuse", 10, "defuse"),
)
LABELS = {
    "edge": ("doğru", "yanlış", "belirsiz"),
    "unresolved": ("bağlanabilir", "bağlanamaz", "belirsiz"),
    "defuse": ("doğru", "yanlış"),
}
# Bu etiketlerde evidence boş olamaz (CRITERIA, "Genel" 4).
NEEDS_EVIDENCE = {
    "edge": {"yanlış", "belirsiz"},
    "unresolved": {"bağlanabilir", "belirsiz"},
    "defuse": {"yanlış"},
}

COVERAGE_COLUMNS = ("vuln_id", "path", "a", "b", "file_status", "status", "node_id",
                    "node_kind", "tokens", "own_tokens", "calls_in", "calls_out")
RATES_COLUMNS = ("scope", "kind", "category", "key", "numerator", "denominator")
STRATA_COLUMNS = ("stratum", "population", "requested", "taken", "short")
SAMPLE_COLUMNS = ("sample_id", "stratum", "vuln_id", "kind", "rule_or_reason", "src", "dst",
                  "name", "line", "def_line", "use_line", "site", "target", "site_text",
                  "target_text", "label", "evidence")
REVIEW_COLUMNS = ("sample_id", "stratum")
LABEL_SUMMARY_COLUMNS = ("stratum", "label", "numerator", "denominator")

CRITERIA = """\
# Graf denetimi: etiketleme ölçütleri (Hafta 5 iş 5)

Bu metin `scripts/audit_codegraph.py` içindeki `CRITERIA` sabitidir ve örneklem
çekilmeden önce yazıldı. Örneklem (`sample.tsv`) görüldükten sonra değiştirilemez.
Değişiklik gerekirse yeni ölçüt sürümü, yeni tohum ve yeni örneklem gerekir; eski
örneklemin sonucu da raporlanır.

Tohum: SEED = {seed}. Katmanlar ve büyüklükler: {strata}.

## Genel
1. Etiket, zafiyetli kaynağın (`data/src/<vuln_id>/<path>`) statik okunuşuyla verilir:
   `site` ve `target` satırları açılır, gerekirse aynı örneğin başka dosyalarına
   bakılır. Kod çalıştırılmaz; düzeltme, exploit testi ve varyantlar açılmaz.
2. "Sıradan koşullar": kod paketin olağan kullanımındaki gibi yüklenir; monkeypatch,
   `sys.modules` oyunu, çalışma zamanında `setattr` ile değiştirme yoktur. Bunlardan
   birine bağlı olan sonuç `belirsiz`tir (defuse dışında).
3. Satırda birden çok çağrı ya da ad varsa kayıt, hedefi (`dst`) ya da adı (`name`)
   uyan çağrı/ad için değerlendirilir. Satırda böyle biri hiç yoksa: kenar ve defuse
   katmanlarında `yanlış`; çözümsüz katmanlarda `belirsiz` ve `evidence`'a
   "satırda yok".
4. `evidence` kısa gerekçedir (`yol:satır` ve bir iki sözcük). `yanlış` ve `belirsiz`
   (bütün katmanlar) ile `bağlanabilir` için boş bırakılamaz (betik denetler);
   `bağlanabilir`de hedef düğümün kimliği yazılır. `doğru` ve `bağlanamaz` için
   isteğe bağlıdır (betik denetlemez).
5. Etiket değerleri tam olarak aşağıdaki sözcüklerdir (küçük harf, Türkçe karakterli).

## Kenar katmanları (calls_a, calls_b, calls_c, calls_d, imports)
- `doğru`: Python çalışma zamanında, sıradan koşullarda, bu satırdaki çağrı ya da içe
  aktarma gerçekten `dst` düğümüne gider. Çağrıda `dst`'nin gövdesi çalışır; `dst`
  sınıfsa o sınıf örneklenir. Dekoratörle sarılmış tanımda sarmalayıcı `dst`'nin
  gövdesini çağırıyorsa (ör. `functools.wraps` kalıbı) doğrudur. İçe aktarmada
  `import M` / `from M import ...` deyiminin modül kısmı `dst` dosyasını yükler ya da
  `from M import x` ile bağlanan `x` `dst` düğümüdür (yeniden dışa aktarma zinciri
  sonunda `dst`'ye varıyorsa da doğru).
- `yanlış`: başka bir yere gider: başka bir tanım (gölgeleme, aynı adlı başka modül ya
  da sınıf, MRO'da önce gelen başka bir tanım), dış paket, standart kütüphane ya da
  yerleşik.
- `belirsiz`: hedef bir koşula ya da dinamik davranışa bağlı: `try/except ImportError`
  ya da `if`/platform dalında farklı tanımlar, `if TYPE_CHECKING`, `self.m`/`cls.m`
  için depoda bu metodu ezen bir alt sınıf bulunması, sarmalayıcının gövdeyi çağırıp
  çağırmadığının okunamaması. Neden `evidence`'a yazılır.

## Çözümsüz katmanlar (unres_attr_unknown, unres_name_unknown)
- `bağlanabilir`: çağrının, bu örneğin grafındaki tek bir düğüme (modül, sınıf,
  fonksiyon, metot) gittiği kaynak okunarak gösterilebilir; ör. `x = Foo()` sonra
  `x.bar()` -> `Foo.bar`, parametre anotasyonu, aynı fonksiyondaki açık atama.
  `evidence`'a hedef düğümün kimliği (`<path>::<qualname>`) yazılır.
- `bağlanamaz`: hedef dış paket, standart kütüphane, yerleşik ya da depo dışıdır; ya
  da depo kodudur ama düğümü yoktur (test dosyası, ayrıştırılamayan dosya). İkinci
  durumda `evidence`'a "düğümsüz" yazılması istenir (zorunlu değil, madde 4).
- `belirsiz`: birden çok aday düğüm var ya da nesnenin türü okunarak belirlenemiyor.

## defuse
- `doğru`: `var`, `src` düğümünün kapsamında `def_line`'da gerçekten bağlanıyor
  (atama, artırımlı atama, `for`/`with ... as`/`except ... as` hedefi, parametre,
  içe aktarma, iç `def`/`class` adı, `:=`) ve `use_line`'da aynı kapsamın bu
  değişkeni olarak okunuyor. Kayıt akışa duyarsızdır: tanımın kullanıma ulaşması
  (arada yeniden tanım olmaması) aranmaz; ulaşmıyorsa `evidence`'a not düşülebilir.
- `yanlış`: değil: `def_line`'da bu ad bağlanmıyor, `use_line`'da okunmuyor, ya da
  okunan başka bir kapsamın (comprehension değişkeni, iç fonksiyon, global) adıdır.
"""


class InputError(Exception):
    """Denetimlerden biri tutmadı; çıktı yazılmaz."""


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def criteria_text() -> str:
    strata = ", ".join(f"{s} {n}" for s, n, _ in STRATA)
    return CRITERIA.format(seed=SEED, strata=strata)


# ---------- girdi ----------

def read_summary(graphs: Path) -> list[dict]:
    p = graphs / "summary.tsv"
    if not p.is_file():
        raise InputError(f"summary.tsv yok: {p}")
    with open(p, encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    seen = set()
    for r in rows:
        vid = r.get("vuln_id") or ""
        if not vid or "/" in vid or "\\" in vid or vid in (".", ".."):
            raise InputError(f"summary.tsv geçersiz vuln_id: {vid!r}")
        if vid in seen:
            raise InputError(f"summary.tsv yinelenen vuln_id: {vid}")
        if not r.get("json_sha256"):
            raise InputError(f"summary.tsv json_sha256 yok: {vid}")
        seen.add(vid)
    if not rows:
        raise InputError("summary.tsv boş")
    return sorted(rows, key=lambda r: r["vuln_id"])


def _check_graph(vid: str, g: dict) -> None:
    ids = {n["id"] for n in g["nodes"]}
    rules = {"calls": set(G.CALL_RULES), "imports": set(G.IMPORT_RULES)}
    for e in g["ref_edges"]:
        if e["kind"] not in rules or e["rule"] not in rules[e["kind"]]:
            raise InputError(f"{vid}: bilinmeyen kenar {e['kind']}/{e['rule']}")
        if e["src"] not in ids or e["dst"] not in ids:
            raise InputError(f"{vid}: kenar ucu düğüm değil: {e['src']} -> {e['dst']}")
    for key, reasons in (("unresolved_calls", G.CALL_REASONS),
                         ("unresolved_imports", G.IMPORT_REASONS)):
        for u in g[key]:
            if u["reason"] not in reasons:
                raise InputError(f"{vid}: bilinmeyen çözümsüz nedeni {u['reason']}")
            if u["src"] not in ids:
                raise InputError(f"{vid}: çözümsüz kaydın düğümü yok: {u['src']}")
    for d in g["defuse"]:
        if d["node"] not in ids:
            raise InputError(f"{vid}: defuse düğümü yok: {d['node']}")
    c = g["counts"]
    for kind, unres in (("calls", g["unresolved_calls"]), ("imports", g["unresolved_imports"])):
        edges = [e for e in g["ref_edges"] if e["kind"] == kind]
        want = {"edges": len(edges), "unresolved": len(unres),
                "total": len(edges) + len(unres),
                "by_rule": dict(Counter(e["rule"] for e in edges)),
                "by_reason": dict(Counter(u["reason"] for u in unres))}
        got = c[kind]
        if (got["edges"], got["unresolved"], got["total"]) != (
                want["edges"], want["unresolved"], want["total"]) \
                or {k: v for k, v in got["by_rule"].items() if v} != want["by_rule"] \
                or {k: v for k, v in got["by_reason"].items() if v} != want["by_reason"]:
            raise InputError(f"{vid}: counts.{kind} kayıtlarla tutarsız")
    if c["defuse"] != len(g["defuse"]):
        raise InputError(f"{vid}: counts.defuse kayıtlarla tutarsız")


def load_graphs(graphs: Path, summary: Sequence[dict]) -> dict[str, dict]:
    known = {r["vuln_id"] for r in summary}
    stale = sorted(p.name for p in graphs.glob("*.json") if p.stem not in known)
    if stale:
        raise InputError(f"summary.tsv'de olmayan graf(lar): {', '.join(stale)}")
    out: dict[str, dict] = {}
    problems = []
    for r in summary:
        vid = r["vuln_id"]
        p = graphs / f"{vid}.json"
        if not p.is_file():
            problems.append(f"eksik: {p.name}")
            continue
        b = p.read_bytes()
        if sha256_bytes(b) != r["json_sha256"]:
            problems.append(f"sha256 farklı: {p.name}")
            continue
        out[vid] = json.loads(b.decode("utf-8"))
    if problems:
        raise InputError("graf JSON'ları summary.tsv ile uyuşmuyor:\n  " + "\n  ".join(problems))
    for vid, g in out.items():
        try:
            _check_graph(vid, g)
        except KeyError as e:
            raise InputError(f"{vid}: graf alanı eksik: {e!r}") from e
    return out


def read_export(path: Path, vids: Iterable[str]) -> dict[str, list[tuple[str, list[tuple[int, int]]]]]:
    """vuln_id -> [(path, [(a, b), ...]), ...]; content alanına dokunulmaz."""
    if not path.is_file():
        raise InputError(f"export.jsonl yok: {path}")
    want = set(vids)
    out: dict[str, list] = {}
    with open(path, encoding="utf-8") as f:
        for ln, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError as e:
                raise InputError(f"export.jsonl bozuk JSON (satır {ln}): {e}") from e
            if not isinstance(d, dict):
                raise InputError(f"export.jsonl satır {ln} nesne değil")
            vid = d.get("vuln_id")
            if vid not in want:
                continue
            if vid in out:
                raise InputError(f"export.jsonl yinelenen vuln_id: {vid} (satır {ln})")
            files = []
            seen = set()
            try:
                files_in = [(fe["path"], fe["changed_ranges"]) for fe in d["files"]]
            except (KeyError, TypeError) as e:
                raise InputError(f"export.jsonl alanı eksik/yanlış: {vid} ({e!r})") from e
            for p, ranges in files_in:
                if not isinstance(p, str) or not isinstance(ranges, list):
                    raise InputError(f"export.jsonl alan türü yanlış: {vid} {p!r}")
                if p in seen:
                    raise InputError(f"export.jsonl yinelenen yol: {vid} {p}")
                seen.add(p)
                rs = []
                for r in ranges:
                    if (not isinstance(r, list) or len(r) != 2 or not all(type(x) is int for x in r)
                            or not 1 <= r[0] <= r[1]):
                        raise InputError(f"export.jsonl geçersiz aralık: {vid} {p} {r!r}")
                    rs.append((r[0], r[1]))
                files.append((p, rs))
            out[vid] = files
    missing = sorted(want - set(out))
    if missing:
        raise InputError(f"export.jsonl'da olmayan örnek(ler): {', '.join(missing)}")
    return out


# ---------- kapsama ----------

def coverage_rows(graphs: dict[str, dict], export: dict[str, list]) -> list[dict]:
    rows = []
    for vid in sorted(export):
        g = graphs[vid]
        by_path: dict[str, list[dict]] = {}
        for n in g["nodes"]:
            by_path.setdefault(n["path"], []).append(n)
        err_paths = {e["path"] for e in g["errors"]}
        c_in: Counter = Counter()
        c_out: Counter = Counter()
        for e in g["ref_edges"]:
            if e["kind"] == "calls":
                c_in[e["dst"]] += 1
                c_out[e["src"]] += 1
        items = []
        for p, ranges in export[vid]:
            nodes = by_path.get(p, [])
            if any(n["kind"] == "module" for n in nodes):
                fstat = "parsed"
            elif p in err_paths:
                fstat = "parse_error"
            else:
                fstat = "not_in_graph"
            for i, (a, b) in enumerate(ranges):
                cover = [n for n in nodes if n["start"] <= a and b <= n["end"]]
                row = {"vuln_id": vid, "path": p, "a": a, "b": b, "file_status": fstat}
                if cover:
                    n = min(cover, key=lambda n: (n["end"] - n["start"], n["id"]))
                    row.update(status="covered", node_id=n["id"], node_kind=n["kind"],
                               tokens=n["tokens"], own_tokens=n["own_tokens"],
                               calls_in=c_in[n["id"]], calls_out=c_out[n["id"]])
                else:
                    row.update(status="uncovered", node_id="", node_kind="", tokens="",
                               own_tokens="", calls_in="", calls_out="")
                items.append(((p, a, b, i), row))
        rows.extend(r for _, r in sorted(items, key=lambda t: t[0]))
    return rows


# ---------- oranlar ----------

def _rate_block(scope: str, g_list: Sequence[dict]) -> list[dict]:
    out = []
    for kind, rules, reasons, ukey in (
            ("calls", G.CALL_RULES, G.CALL_REASONS, "unresolved_calls"),
            ("imports", G.IMPORT_RULES, G.IMPORT_REASONS, "unresolved_imports")):
        edges = [e for g in g_list for e in g["ref_edges"] if e["kind"] == kind]
        unres = [u for g in g_list for u in g[ukey]]
        total = len(edges) + len(unres)
        by_rule = Counter(e["rule"] for e in edges)
        by_reason = Counter(u["reason"] for u in unres)

        def row(cat, key, num, den):
            out.append({"scope": scope, "kind": kind, "category": cat, "key": key,
                        "numerator": num, "denominator": den})
        for r in rules:
            row("edge", r, by_rule[r], total)
        row("edge", "all", len(edges), total)
        for r in reasons:
            row("unresolved", r, by_reason[r], total)
        row("unresolved", "all", len(unres), total)
        row("self_edge", "all", sum(e["src"] == e["dst"] for e in edges), len(edges))
    return out


def rates_rows(graphs: dict[str, dict]) -> list[dict]:
    rows = []
    for vid in sorted(graphs):
        rows.extend(_rate_block(vid, [graphs[vid]]))
    rows.extend(_rate_block("ALL", [graphs[v] for v in sorted(graphs)]))
    return rows


# ---------- örneklem ----------

def stratum_items(graphs: dict[str, dict]) -> dict[str, list[tuple[list, dict]]]:
    """katman -> [(anahtar, kayıt)], anahtara göre sıralı; anahtar sonunda occ var."""
    raw: dict[str, list[tuple[list, dict]]] = {s: [] for s, _, _ in STRATA}
    for vid in sorted(graphs):
        g = graphs[vid]
        for e in g["ref_edges"]:
            s = f"calls_{e['rule']}" if e["kind"] == "calls" else "imports"
            rec = {"vuln_id": vid, "kind": e["kind"], **e}
            raw[s].append(([vid, e["src"], e["line"], e["dst"], e["rule"]], rec))
        for u in g["unresolved_calls"]:
            s = f"unres_{u['reason']}"
            if s in raw:
                rec = {"vuln_id": vid, "kind": "unresolved_call", **u}
                raw[s].append(([vid, u["src"], u["line"], u["callee"], u["reason"]], rec))
        for d in g["defuse"]:
            rec = {"vuln_id": vid, "kind": "defuse", **d}
            raw["defuse"].append(([vid, d["node"], d["var"], d["def_line"], d["use_line"]], rec))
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
        ranked = sorted(pool, key=lambda t: (score(s, t[0]), t[0]))[:n]
        strata_rows.append({"stratum": s, "population": len(pool), "requested": n,
                            "taken": len(ranked), "short": "yes" if len(pool) < n else "no"})
        for i, (_, rec) in enumerate(ranked, 1):
            picked.append((f"{s}-{i:02d}", {"stratum": s, **rec}))
    return strata_rows, picked


def clean_excerpt(s: str) -> str:
    chars = []
    for ch in s:
        cat = unicodedata.category(ch)
        chars.append(" " if (cat[0] == "C" or cat in ("Zl", "Zp")) else ch)
    t = "".join(chars).strip()
    return t if len(t) <= EXCERPT_MAX else t[:EXCERPT_MAX - 1] + "…"


def decode_lines(b: bytes) -> list[str]:
    try:
        enc, _ = tokenize.detect_encoding(io.BytesIO(b).readline)
        text = b.decode(enc, errors="replace")
    except (SyntaxError, LookupError):
        text = b.decode("utf-8", errors="replace")
    if text.startswith("﻿"):
        text = text[1:]
    return text.replace("\r\n", "\n").replace("\r", "\n").split("\n")


class SourceReader:
    """data/src'den satır alıntısı; okunan her dosyanın sha256'sı manifestle denetlenir."""

    def __init__(self, src: Optional[Path], summary: Sequence[dict] = ()):
        self.src = src
        self.cache: dict[tuple[str, str], list[str]] = {}
        self.sha: dict[tuple[str, str], str] = {}
        if src is None:
            return
        mp = src / "manifest.tsv"
        if not mp.is_file():
            raise InputError(f"manifest yok: {mp} (alıntısız koşu için --no-excerpt)")
        non_test: dict[str, list[tuple[str, str]]] = {}
        with open(mp, encoding="utf-8", newline="") as f:
            try:
                for r in csv.DictReader(f, delimiter="\t"):
                    self.sha[(r["vuln_id"], r["path"])] = r["sha256"]
                    if str(r["is_test"]) == "0":
                        non_test.setdefault(r["vuln_id"], []).append((r["path"], r["sha256"]))
            except KeyError as e:
                raise InputError(f"manifest.tsv alanı eksik: {e!r}") from e
        for row in summary:  # build_codegraph.manifest_digest ile aynı ifade
            vid = row["vuln_id"]
            want = row.get("manifest_digest")
            if not want:
                raise InputError(f"summary.tsv manifest_digest yok: {vid} "
                                 f"(alıntısız koşu için --no-excerpt)")
            text = "".join(f"{p}\t{h}\n" for p, h in sorted(non_test.get(vid, [])))
            if sha256_bytes(text.encode("utf-8")) != want:
                raise InputError(f"manifest_digest farklı: {vid} (graf bu data/src'den "
                                 f"kurulmamış)")

    def line(self, vid: str, path: str, n: int) -> str:
        if self.src is None:
            return ""
        k = (vid, path)
        if k not in self.cache:
            pp = PurePosixPath(path)
            if pp.is_absolute() or ".." in pp.parts or "\\" in path:
                raise InputError(f"geçersiz yol: {vid} {path!r}")
            if k not in self.sha:
                raise InputError(f"manifestte yok: {vid}/{path}")
            fp = self.src / vid / path
            if not fp.is_file():
                raise InputError(f"kaynak dosya yok: {fp}")
            b = fp.read_bytes()
            if sha256_bytes(b) != self.sha[k]:
                raise InputError(f"sha256 farklı: {vid}/{path}")
            self.cache[k] = decode_lines(b)
        lines = self.cache[k]
        return clean_excerpt(lines[n - 1]) if 1 <= n <= len(lines) else ""


def sample_rows(graphs: dict[str, dict], picked: Sequence[tuple[str, dict]],
                reader: SourceReader) -> list[dict]:
    node_maps = {vid: {n["id"]: n for n in g["nodes"]} for vid, g in graphs.items()}
    rows = []
    for sid, rec in picked:
        vid = rec["vuln_id"]
        nodes = node_maps[vid]
        row = {c: "" for c in SAMPLE_COLUMNS}
        row.update(sample_id=sid, stratum=rec["stratum"], vuln_id=vid, kind=rec["kind"])
        if rec["kind"] in ("calls", "imports"):
            s, d = nodes[rec["src"]], nodes[rec["dst"]]
            row.update(rule_or_reason=rec["rule"], src=rec["src"], dst=rec["dst"],
                       line=rec["line"], site=f"{s['path']}:{rec['line']}",
                       target=f"{d['path']}:{d['start']}",
                       site_text=reader.line(vid, s["path"], rec["line"]),
                       target_text=clean_excerpt(d["signature"] or ""))
        elif rec["kind"] == "unresolved_call":
            s = nodes[rec["src"]]
            row.update(rule_or_reason=rec["reason"], src=rec["src"], name=rec["callee"],
                       line=rec["line"], site=f"{s['path']}:{rec['line']}",
                       site_text=reader.line(vid, s["path"], rec["line"]))
        else:
            s = nodes[rec["node"]]
            row.update(src=rec["node"], name=rec["var"], def_line=rec["def_line"],
                       use_line=rec["use_line"], site=f"{s['path']}:{rec['def_line']}",
                       target=f"{s['path']}:{rec['use_line']}",
                       site_text=reader.line(vid, s["path"], rec["def_line"]),
                       target_text=reader.line(vid, s["path"], rec["use_line"]))
        rows.append(row)
    return rows


# ---------- yazım ----------

def tsv(columns: Sequence[str], rows: Iterable[dict]) -> bytes:
    lines = ["\t".join(columns)]
    for r in rows:
        vals = [str(r[c]) for c in columns]
        bad = [v for v in vals if any(ch in v for ch in "\t\r\n")]
        if bad:
            raise InputError(f"TSV hücresinde sekme/satır sonu: {bad[0]!r}")
        lines.append("\t".join(vals))
    return ("\n".join(lines) + "\n").encode("utf-8")


def write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def read_tsv(path: Path) -> tuple[list[str], list[dict]]:
    if not path.is_file():
        raise InputError(f"dosya yok: {path}")
    with open(path, encoding="utf-8", newline="") as f:
        rd = csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE)
        rows = list(rd)
        return list(rd.fieldnames or []), rows


def run_audit(args) -> int:
    summary = read_summary(args.graphs)
    graphs = load_graphs(args.graphs, summary)
    export = read_export(args.export, graphs)
    reader = SourceReader(None if args.no_excerpt else args.src, summary)
    strata_rows, picked = draw(stratum_items(graphs))
    cov_rows = coverage_rows(graphs, export)
    outputs = {
        "CRITERIA.md": criteria_text().encode("utf-8"),
        "coverage.tsv": tsv(COVERAGE_COLUMNS, cov_rows),
        "rates.tsv": tsv(RATES_COLUMNS, rates_rows(graphs)),
        "strata.tsv": tsv(STRATA_COLUMNS, strata_rows),
        "sample.tsv": tsv(SAMPLE_COLUMNS, sample_rows(graphs, picked, reader)),
    }
    if not args.force:
        for name in ("CRITERIA.md", "sample.tsv"):
            p = args.out / name
            if p.is_file() and p.read_bytes() != outputs[name]:
                raise InputError(f"{p} var ve içeriği farklı (bilerek yenilemek için --force)")
    args.out.mkdir(parents=True, exist_ok=True)
    for name, data in outputs.items():  # CRITERIA.md örneklemden önce yazılır
        write_atomic(args.out / name, data)

    cov = Counter(r["node_kind"] or "uncovered" for r in cov_rows)
    n_ranges = len(cov_rows)
    print(f"{len(graphs)} örnek -> {args.out}")
    print("  değişen aralık: " + "  ".join(f"{k}={v}/{n_ranges}" for k, v in sorted(cov.items())))
    for r in strata_rows:
        flag = " (yetersiz katman)" if r["short"] == "yes" else ""
        print(f"  {r['stratum']}: {r['taken']}/{r['requested']} (havuz {r['population']}){flag}")
    return 0


def run_pick_review(args) -> int:
    _, rows = read_tsv(args.out / "sample.tsv")
    if not rows:
        raise InputError("sample.tsv boş")
    by_s: dict[str, list[str]] = {}
    for r in rows:
        by_s.setdefault(r["stratum"], []).append(r["sample_id"])
    n = args.pick_review
    if n < len(by_s):
        raise InputError(f"--pick-review {n} < katman sayısı {len(by_s)}")
    if n > len(rows):
        raise InputError(f"--pick-review {n} > satır sayısı {len(rows)}")

    def sc(sid):
        return (sha256_bytes(f"{SEED}|review|{sid}".encode("utf-8")), sid)
    first = {min(ids, key=sc) for ids in by_s.values()}
    rest = sorted((r["sample_id"] for r in rows if r["sample_id"] not in first), key=sc)
    chosen = sorted(first | set(rest[:n - len(first)]), key=sc)
    strat = {r["sample_id"]: r["stratum"] for r in rows}
    out = [{"sample_id": s, "stratum": strat[s]} for s in chosen]
    args.out.mkdir(parents=True, exist_ok=True)
    write_atomic(args.out / "review.tsv", tsv(REVIEW_COLUMNS, out))
    for r in out:
        print(f"{r['sample_id']}\t{r['stratum']}")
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
        if "stratum" in cols and r["stratum"] != s:
            problems.append(f"{sid}: stratum {r['stratum']!r} != {s!r}")
        lab = unicodedata.normalize("NFC", (r["label"] or "").strip())
        ev = (r["evidence"] or "").strip()
        if lab not in LABELS[group[s]]:
            problems.append(f"{sid}: izinsiz etiket {r['label']!r} "
                            f"(izinli: {', '.join(LABELS[group[s]])})")
            continue
        if lab in NEEDS_EVIDENCE[group[s]] and not ev:
            problems.append(f"{sid}: {lab} etiketinde evidence boş")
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
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--graphs", type=Path, default=ROOT / "data" / "graphs")
    ap.add_argument("--export", type=Path, default=ROOT / "data" / "export" / "export.jsonl")
    ap.add_argument("--src", type=Path, default=ROOT / "data" / "src")
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "results" / "codegraph_audit")
    ap.add_argument("--no-excerpt", action="store_true", help="data/src okunmaz; alıntılar boş")
    ap.add_argument("--force", action="store_true",
                    help="farklı içerikli CRITERIA.md / sample.tsv üzerine yaz")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--pick-review", type=int, metavar="N",
                      help="sample.tsv'den N satır seç (katman başına en az bir)")
    mode.add_argument("--summarize-labels", type=Path, metavar="LABELS",
                      help="labels.tsv'yi doğrula ve katman başına özetle")
    args = ap.parse_args(argv)
    try:
        if args.pick_review is not None:
            return run_pick_review(args)
        if args.summarize_labels is not None:
            return run_summarize(args)
        try:
            return run_audit(args)
        except (KeyError, TypeError) as e:  # graf JSON'unda eksik ya da yanlış türde alan
            raise InputError(f"girdi alanı eksik ya da yanlış türde: {e!r}") from e
    except InputError as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
