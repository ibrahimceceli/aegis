"""Kod özellik grafını örnek başına kurar ve saklar (plan 6.4, Hafta 5 iş 4).

Girdi : data/src/manifest.tsv ve data/src/<vuln_id>/<path> (scripts/export_sources.py)
        data/tokenizer/tokenizer.json (Qwen2.5-Coder tokenizer'ı; indirilmez)
Çıktı : data/graphs/<vuln_id>.json (git dışı) ve data/graphs/summary.tsv (izlenir)

Graf aegis.codegraph.build_graph(files, count).to_dict()'tir; files, örneğin test
dışı manifest satırlarının (path, ham bayt) çiftleridir (aegis.codegraph.non_test_rows).
Sayaç build_prompts.py ile aynı ifadedir: lambda s: len(tok.encode(s).ids).
DB okunmaz ve yazılmaz; varyant, payload_expr, resmî düzeltme ve exploit testi okunmaz.

Denetimler (hepsi graf kurulmadan önce; biri tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
  1. Tokenizer dosyası var ve sha256'sı TOKENIZER_SHA256. Yoksa indirmeye kalkılmaz.
  2. Manifestteki her test dışı satırın dosyası diskte okunur, sha256'sı manifestle
     karşılaştırılır. Eksik ya da farklı tek dosya koşuyu durdurur. Mutlak ya da '..'
     içeren yol ve yinelenen (vuln_id, path) de durdurur. Test dosyaları okunmaz.
  3. Çıktı dizininde manifestte olmayan bir örneğe ait eski <vuln_id>.json varsa
     koşu durur (sessizce silinmez; elle kaldırılması gerekir).
Graflar önce bellekte kurulur; yazım ondan sonra, dosya başına geçici dosya +
os.replace ile yapılır, summary.tsv en son yazılır. Var olan <vuln_id>.json
üzerine yazılır (çıktı belirlenimci).

JSON biçimi: json.dumps(d, sort_keys=True, ensure_ascii=False, separators=(",", ":")),
UTF-8, LF, sonda tek satır sonu; sıkıştırma yok, kaynak metin yok. d = to_dict() +
"meta" anahtarı:
  schema_version    SCHEMA_VERSION (1)
  codegraph_sha256  içe aktarılan aegis/codegraph.py dosyasının ham baytlarının sha256'sı
  parser_version    "X.Y.Z" (aegis.codegraph.PARSER_VERSION; grafın parser_version'ı)
  tokenizer_sha256  tokenizer.json dosyasının ham baytlarının sha256'sı
  manifest_digest   örneğin test dışı manifest satırları path'e göre (Python str
                    sıralaması) sıralanır; her satır için "<path>\\t<sha256>\\n" metni
                    art arda eklenir; bu metnin UTF-8 baytlarının sha256'sı (küçük hex).
                    sha256 manifestteki değerdir (denetim 2'de diskle aynı olduğu doğrulanır).
Zaman damgası ve makine yolu yazılmaz; iki koşu bayt bayt aynıdır.

summary.tsv: başlık + örnek başına bir satır, vuln_id'ye göre sıralı, sekmeyle ayrılmış,
UTF-8, LF. Sütunlar SUMMARY_COLUMNS sırasıyla:
  vuln_id, json_sha256 (yazılan JSON dosyasının baytları), n_files (test dışı dosya),
  n_parsed, n_errors, n_nodes, n_module, n_class, n_function, n_method, n_contains,
  n_calls_edges, n_imports_edges, n_unresolved_calls, n_unresolved_imports, n_defuse,
  ardından meta: schema_version, codegraph_sha256, parser_version, tokenizer_sha256,
  manifest_digest.
--only ile yalnız seçilen örneklerin JSON'u yazılır; summary.tsv yazılmaz (yarım
summary.tsv olmasın). Denetimler --only ile de bütün manifest için yapılır.

Kullanım:
    python scripts/build_codegraph.py
    python scripts/build_codegraph.py --only CVE-2024-53861
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Callable, Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import codegraph as G  # noqa: E402

SCHEMA_VERSION = 1
TOKENIZER_SHA256 = "c0382117ea329cdf097041132f6d735924b697924d6f6fc3945713e96ce87539"
NODE_KINDS = ("module", "class", "function", "method")
SUMMARY_COLUMNS = (
    "vuln_id", "json_sha256", "n_files", "n_parsed", "n_errors", "n_nodes",
    "n_module", "n_class", "n_function", "n_method", "n_contains",
    "n_calls_edges", "n_imports_edges", "n_unresolved_calls", "n_unresolved_imports",
    "n_defuse",
    "schema_version", "codegraph_sha256", "parser_version", "tokenizer_sha256",
    "manifest_digest",
)

CountFn = Callable[[str], int]


class InputError(Exception):
    """Denetimlerden biri tutmadı; çıktı yazılmaz."""


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_qwen_counter(path: Path) -> CountFn:
    from tokenizers import Tokenizer

    tok = Tokenizer.from_file(str(path))
    return lambda s: len(tok.encode(s).ids)


def check_tokenizer(path: Path, expected_sha: str) -> str:
    if not path.is_file():
        raise InputError(f"tokenizer yok: {path} (indirilmez; build_prompts.py'nin "
                         f"indirdiği dosyayı data/tokenizer/ altına koyun)")
    got = sha256_bytes(path.read_bytes())
    if got != expected_sha:
        raise InputError(f"tokenizer sha256 farklı: {got} != {expected_sha}")
    return got


def read_manifest(src: Path) -> dict[str, list[dict]]:
    """Test dışı satırlar, vuln_id -> satırlar (path'e göre sıralı)."""
    mpath = src / "manifest.tsv"
    if not mpath.is_file():
        raise InputError(f"manifest yok: {mpath}")
    with open(mpath, encoding="utf-8", newline="") as f:
        try:
            rows = G.non_test_rows(csv.DictReader(f, delimiter="\t"))
        except (KeyError, ValueError) as e:
            raise InputError(f"manifest okunamadı: {e!r}") from e
    by_vid: dict[str, list[dict]] = {}
    seen: set[tuple[str, str]] = set()
    for r in rows:
        vid, p = r["vuln_id"], r["path"]
        pp = PurePosixPath(p)
        if not vid or "/" in vid or "\\" in vid or vid in (".", ".."):
            raise InputError(f"geçersiz vuln_id: {vid!r}")
        if not p or pp.is_absolute() or ".." in pp.parts or "\\" in p:
            raise InputError(f"geçersiz yol: {vid} {p!r}")
        if (vid, p) in seen:
            raise InputError(f"yinelenen satır: {vid} {p}")
        seen.add((vid, p))
        by_vid.setdefault(vid, []).append(r)
    for v in by_vid.values():
        v.sort(key=lambda r: r["path"])
    return dict(sorted(by_vid.items()))


def load_files(src: Path, by_vid: dict[str, list[dict]]) -> dict[str, list[tuple[str, bytes]]]:
    """Her test dışı dosyayı okur ve sha256'sını manifestle karşılaştırır."""
    problems: list[str] = []
    out: dict[str, list[tuple[str, bytes]]] = {}
    for vid, rows in by_vid.items():
        files = []
        for r in rows:
            fp = src / vid / r["path"]
            if not fp.is_file():
                problems.append(f"eksik: {vid}/{r['path']}")
                continue
            b = fp.read_bytes()
            if sha256_bytes(b) != r["sha256"]:
                problems.append(f"sha256 farklı: {vid}/{r['path']}")
                continue
            files.append((r["path"], b))
        out[vid] = files
    if problems:
        shown = "\n  ".join(problems[:20])
        more = f"\n  ... (+{len(problems) - 20})" if len(problems) > 20 else ""
        raise InputError(f"{len(problems)} girdi dosyası manifestle uyuşmuyor:\n  {shown}{more}")
    return out


def check_stale(out: Path, vids: Sequence[str]) -> None:
    if not out.is_dir():
        return
    known = set(vids)
    stale = sorted(p.name for p in out.glob("*.json") if p.stem not in known)
    if stale:
        raise InputError(f"çıktı dizininde manifestte olmayan eski graf(lar): {', '.join(stale)}")


def manifest_digest(rows: Sequence[dict]) -> str:
    text = "".join(f"{r['path']}\t{r['sha256']}\n"
                   for r in sorted(rows, key=lambda r: r["path"]))
    return sha256_bytes(text.encode("utf-8"))


def graph_json(graph: G.CodeGraph, meta: dict) -> bytes:
    d = graph.to_dict()
    assert "meta" not in d
    d["meta"] = meta
    return (json.dumps(d, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            + "\n").encode("utf-8")


def summary_row(vid: str, n_files: int, graph: G.CodeGraph, blob: bytes, meta: dict) -> dict:
    kinds = Counter(n.kind for n in graph.nodes)
    c = graph.counts()
    row = {
        "vuln_id": vid,
        "json_sha256": sha256_bytes(blob),
        "n_files": n_files,
        "n_parsed": n_files - len(graph.errors),
        "n_errors": len(graph.errors),
        "n_nodes": len(graph.nodes),
        **{f"n_{k}": kinds.get(k, 0) for k in NODE_KINDS},
        "n_contains": sum(e.kind == "contains" for e in graph.edges),
        "n_calls_edges": c["calls"]["edges"],
        "n_imports_edges": c["imports"]["edges"],
        "n_unresolved_calls": c["calls"]["unresolved"],
        "n_unresolved_imports": c["imports"]["unresolved"],
        "n_defuse": c["defuse"],
    }
    row.update(meta)
    assert tuple(row) == SUMMARY_COLUMNS, tuple(row)
    return row


def summary_tsv(rows: Sequence[dict]) -> bytes:
    lines = ["\t".join(SUMMARY_COLUMNS)]
    for r in sorted(rows, key=lambda r: r["vuln_id"]):
        vals = [str(r[k]) for k in SUMMARY_COLUMNS]
        assert not any(ch in v for v in vals for ch in "\t\r\n"), vals
        lines.append("\t".join(vals))
    return ("\n".join(lines) + "\n").encode("utf-8")


def write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.tmp")
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def main(argv: Optional[Sequence[str]] = None,
         counter_factory: Callable[[Path], CountFn] = load_qwen_counter,
         expected_tokenizer_sha: str = TOKENIZER_SHA256) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--src", type=Path, default=ROOT / "data" / "src")
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "graphs")
    ap.add_argument("--tokenizer", type=Path, default=ROOT / "data" / "tokenizer" / "tokenizer.json")
    ap.add_argument("--only", help="yalnız bu vuln_id'lerin JSON'u (virgülle); summary.tsv yazılmaz")
    args = ap.parse_args(argv)

    try:
        tok_sha = check_tokenizer(args.tokenizer, expected_tokenizer_sha)
        by_vid = read_manifest(args.src)
        if not by_vid:
            raise InputError("manifestte test dışı satır yok")
        only = None
        if args.only:
            only = sorted(set(v for v in args.only.split(",") if v))
            unknown = [v for v in only if v not in by_vid]
            if unknown:
                raise InputError(f"--only manifestte yok: {', '.join(unknown)}")
        files = load_files(args.src, by_vid)
        check_stale(args.out, list(by_vid))
    except InputError as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2

    count = counter_factory(args.tokenizer)
    base_meta = {
        "schema_version": SCHEMA_VERSION,
        "codegraph_sha256": sha256_bytes(Path(G.__file__).read_bytes()),
        "parser_version": ".".join(map(str, G.PARSER_VERSION)),
        "tokenizer_sha256": tok_sha,
    }
    targets = only if only is not None else list(by_vid)
    blobs: dict[str, bytes] = {}
    rows: list[dict] = []
    for vid in targets:
        graph = G.build_graph(files[vid], count)
        meta = {**base_meta, "manifest_digest": manifest_digest(by_vid[vid])}
        blob = graph_json(graph, meta)
        blobs[vid] = blob
        rows.append(summary_row(vid, len(by_vid[vid]), graph, blob, meta))

    args.out.mkdir(parents=True, exist_ok=True)
    for vid, blob in blobs.items():
        write_atomic(args.out / f"{vid}.json", blob)
    if only is None:
        write_atomic(args.out / "summary.tsv", summary_tsv(rows))

    tot = Counter()
    for r in rows:
        for k in SUMMARY_COLUMNS[2:16]:
            tot[k] += r[k]
    print(f"{len(rows)} örnek yazıldı -> {args.out}"
          + ("" if only is None else " (--only; summary.tsv yazılmadı)"))
    print("  " + "  ".join(f"{k}={tot[k]}" for k in SUMMARY_COLUMNS[2:16]))
    print(f"  calls toplam (kenar + çözümsüz) = {tot['n_calls_edges'] + tot['n_unresolved_calls']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
