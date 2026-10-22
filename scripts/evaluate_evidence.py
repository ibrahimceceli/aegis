"""Kanıt derleyicisinin ve tabanların LLM'siz çevrimdışı değerlendirmesi (Hafta 7 iş 6).

Girdi : iş 3'ün girdileri, iş 3 betiğinin load_inputs'u ile (scripts/select_evidence.py,
        denetim 1-6):
          data/results/evidence_candidates/ candidates.tsv, meta.tsv
          data/results/evidence_embeddings/ similarity.tsv, meta.tsv
          data/embeddings/unixcoder-base/<vuln_id>.npy, query.npy (git dışı)
          data/tokenizer/tokenizer.json (git dışı)
        iş 5'in ek girdileri, iş 5 betiğinin load_extra'sı ile (scripts/select_baselines.py,
        denetim 7-10): seeds_taint.tsv, seeds_loc.tsv, taint_paths/paths.tsv,
          taint_sanitizers/meta.tsv, data/graphs/summary.tsv ve <vuln_id>.json (git dışı)
        data/results/evidence_select/ meta.tsv, runs.tsv (iş 4 betiğinin check_select'i
          ile; scripts/solve_evidence_ip.py, denetim 7-9), selections.tsv
        data/results/evidence_ip/ meta.tsv, runs.tsv, selections.tsv, timing.tsv (iş 4)
        data/results/evidence_baselines/ meta.tsv, runs.tsv, selections.tsv (iş 5)
        data/results/codegraph_audit_v2/coverage.tsv (değişen aralıklar; yalnız burada)
        data/prompts/baseline_direct_v2.jsonl (yalnız vuln_id, prompt_version, context,
          est_prompt_tokens; referans)
Çıktı : data/results/evidence_eval/ CRITERIA.md, coverage.tsv, paired.tsv,
        hypotheses.tsv, summary.tsv, timing.tsv, meta.tsv

Ölçütler, kayıtlı hipotezler H1-H4 ve karar kuralları aşağıdaki CRITERIA metnindedir
(CRITERIA.md); kapsama ve işaret testi aegis/evidence_eval.py'dedir. DB, kaynak kodu,
varyant, payload_expr, exploit testi ve advisory okunmaz. Düzeltme aralıkları yalnız
bu betikte, yalnız ölçüm için okunur; hiçbir çıktı iş 1-5'e geri beslenmez.

Kipler:
  --criteria-only  yalnız CRITERIA.md'yi yazar (girdi okunmaz). Diskte farklı içerikli
                   CRITERIA.md varsa --force olmadan çıkış 2.
  (ölçüm)          diskteki CRITERIA.md üretilen metinle bayt bayt aynı değilse (dosya
                   yoksa da) --force olmadan çıkış 2 ve hiçbir girdi okunmaz. --force
                   ile CRITERIA.md yeniden yazılır.

Ek denetimler (hesaptan önce; tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
 11. iş 3 selections.tsv başlığı select_evidence.SELECTION_COLUMNS; runs.tsv'nin koşu
     kümesi örnek x kol x bütçe.
 12. iş 4 meta'sının girdi sha'ları, tokenizer sha'sı, select_meta_sha256 ve
     select_runs_sha256'sı gerçek dosyalarınki; kod sha'ları (evidence_ip, evidence_select,
     prompting, select_evidence, solve_evidence_ip) bu depodaki dosyalarınki; runs.tsv,
     selections.tsv, timing.tsv başlıkları solve_evidence_ip'inki; koşu kümesi küçük
     örnekler (|U| <= SMALL_MAX) x kol x bütçe, small_samples ve n_runs aynı; final ve
     f_final iş 3 runs.tsv'deki; optimal koşuda seçim satırı n_ip, maliyet toplamı cost_ip.
 13. iş 5 meta'sının girdi sha'ları (iş 3 girdileri ve load_extra dosyaları), tokenizer
     ve codegraph sha'sı, kod sha'ları (select_baselines.CODE_SHAS ve script_sha256) bu
     depodakiler; başlıklar select_baselines'inki; koşu kümesi örnek x kol x bütçe x
     taban, n_runs aynı; her koşuda seçilen düğüm n_sel, birim n_units, birim maliyeti
     toplamı cost.
 14. Her seçimin düğümleri örneğin aday kümesinde.
 15. coverage.tsv'nin sha256'sı build_evidence_candidates.COVERAGE_SHA256 ve iş 1
     meta'sının coverage_sha256'sı; vuln_id, path, a, b, status, node_id sütunları var;
     örnek kümesi aday kümeninki; satır sahibi denetimleri (evidence_eval.build_target);
     her örnekte seeds_loc düğüm kümesi coverage.tsv node_id kümesiyle aynı.
 16. Istem dosyasının (CRLF -> LF normalize edilmiş; git blob'uyla aynı) sha256'sı
     DIRECT_V2_SHA256; vuln_id tekrarsız; her örnek var,
     prompt_version direct-v2, context [yol, başlangıç, bitiş] listesi.
Koşu sırasındaki denetim (tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
 17. Açgözlü seçim (evidence_select.select_all) her koşuda TIMING_REPS kez yeniden
     hesaplanır; final algoritması, final ve cb düğüm dizileri her tekrarda iş 3
     selections.tsv / runs.tsv'dekiyle aynı.

coverage.tsv  : vuln_id, arm, budget, method, note, n_nodes (seçilen aday düğüm),
                n_units, cost, lines_covered, lines_total, ranges_covered, ranges_total,
                sample_any, sample_all. note: '' / empty (boş seçim, kapsama 0) /
                not_optimal (iş 4 optimal değil; karşılaştırmaya girmez). direct_v2
                satırında arm=ref, budget boş, cost = est_prompt_tokens, n_units =
                context aralığı, n_nodes boş.
paired.tsv    : a, b, arm, budget, n, wins, ties, losses, n_test, p, p_exact (a'nın b'ye
                karşı satır kapsaması; PAIRS x kol x bütçe).
hypotheses.tsv: hypothesis, arm, budget, quantity, numerator, denominator, value.
summary.tsv   : scope, key, numerator, denominator, value (scope ALL ya da small;
                sayım satırında value boş, istatistik satırında numerator boş ve
                denominator değer sayısı).
timing.tsv    : scope, method, arm, budget, build_s, solve_s, n (duvar saati;
                belirlenimci değil, karşılaştırmaya girmez).
meta.tsv      : key, value (girdi ve kod sha256'ları, CRITERIA.md sha'sı, sabitler).
Sıra: vuln_id, kol (taint, loc, ref), bütçe, yöntem. Kayan noktalar repr(float).
UTF-8, LF; zaman damgası ve makine yolu yok. timing.tsv dışındaki dosyalar iki koşuda
bayt bayt aynı olmalıdır.

Kullanım:
    python scripts/evaluate_evidence.py --criteria-only
    python scripts/evaluate_evidence.py
    python scripts/evaluate_evidence.py --candidates data/results/evidence_candidates \\
        --embeddings data/results/evidence_embeddings --emb data/embeddings/unixcoder-base \\
        --tokenizer data/tokenizer/tokenizer.json --graphs data/graphs \\
        --paths data/results/taint_paths --sanitizers data/results/taint_sanitizers \\
        --select data/results/evidence_select --ip data/results/evidence_ip \\
        --baselines data/results/evidence_baselines \\
        --coverage data/results/codegraph_audit_v2/coverage.tsv \\
        --prompts data/prompts/baseline_direct_v2.jsonl --out data/results/evidence_eval
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import platform
import sys
import time
from fractions import Fraction
from pathlib import Path
from typing import Callable, Optional, Sequence

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import evidence_eval as EV  # noqa: E402
from aegis import evidence_ip as IP  # noqa: E402
from aegis import evidence_select as ES  # noqa: E402
from aegis import prompting as P  # noqa: E402


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SE = _load("select_evidence")
IPS = _load("solve_evidence_ip")
SB = _load("select_baselines")
BEC = _load("build_evidence_candidates")
MT = SE.MT
BC = SE.BC
InputError = SE.InputError
sha256_bytes = SE.sha256_bytes
write_atomic = SE.write_atomic
read_tsv = SE.read_tsv
table_tsv = SE.table_tsv
read_meta = SE.read_meta
expect = SE.expect

DIRECT_V2_SHA256 = "42e66a7b02244753c5a94be5e4ea5fc26e8dcc8c0cefc35e9d67ce6936a2dc9d"
DIRECT_V2_VERSION = "direct-v2"
COVERAGE_NEEDED = ("vuln_id", "path", "a", "b", "status", "node_id")
METHODS = ("final", "cb", "opt", "naive", "topk", "whole_file")
REFERENCE = "direct_v2"
REF_ARM = "ref"
PAIRS = (("final", "topk"), ("final", "naive"), ("final", "whole_file"),
         ("cb", "topk"), ("cb", "naive"), ("cb", "whole_file"),
         ("final", "cb"), ("opt", "final"), ("opt", "cb"))
SMALL_METHODS = ("final", "cb", "opt")      # small kapsamında da özetlenir
H_ARM, H_BUDGET = "taint", 6000
H3_METHODS = ("final", "topk", "naive", "whole_file")
ALPHA = Fraction(5, 100)
TIMING_REPS = 3
NOTE_EMPTY, NOTE_NOT_OPTIMAL = "empty", "not_optimal"

COVERAGE_COLUMNS = ("vuln_id", "arm", "budget", "method", "note", "n_nodes", "n_units",
                    "cost", "lines_covered", "lines_total", "ranges_covered", "ranges_total",
                    "sample_any", "sample_all")
PAIRED_COLUMNS = ("a", "b", "arm", "budget", "n", "wins", "ties", "losses", "n_test", "p",
                  "p_exact")
HYPOTHESIS_COLUMNS = ("hypothesis", "arm", "budget", "quantity", "numerator", "denominator",
                      "value")
SUMMARY_COLUMNS = ("scope", "key", "numerator", "denominator", "value")
TIMING_COLUMNS = ("scope", "method", "arm", "budget", "build_s", "solve_s", "n")
RESULT_FILES = ("CRITERIA.md", "coverage.tsv", "paired.tsv", "hypotheses.tsv",
                "summary.tsv", "meta.tsv")  # timing hariç
ALL_FILES = RESULT_FILES + ("timing.tsv",)

IP_CODE_SHAS = (("evidence_ip_sha256", IP.__file__), ("evidence_select_sha256", ES.__file__),
                ("prompting_sha256", P.__file__), ("select_script_sha256", SE.__file__),
                ("script_sha256", IPS.__file__))

HYPOTHESES = (
    ("H1", "açgözlü `final`, embedding top-k'dan daha çok örnekte üstündür."),
    ("H2", "açgözlü `final`, naif kesmeden daha çok örnekte üstündür (boş naif seçim "
           "kapsama 0 olarak dahil)."),
    ("H3", "tam dosya tabanı dört yöntem (final, top-k, naif, tam dosya) arasında en "
           "düşük örnek düzeyi kapsamayı (≥1 aralık) verir."),
    ("H4", "14 küçük örnekte optimum ile `final` arasındaki satır kapsaması farkı "
           "kazanma/kaybetme sayımında anlamlı değildir (iki yönlü işaret testi, "
           "α = 0,05)."),
)

CRITERIA = """\
# Kanıt derleyicisinin çevrimdışı değerlendirmesi: ölçütler ve kayıtlı hipotezler (Hafta 7 iş 6)

Bu metin `scripts/evaluate_evidence.py` içindeki `CRITERIA` sabitidir. Ölçümden önce
`--criteria-only` ile yazılır ve commit edilir; ölçüm koşusu diskteki `CRITERIA.md`
bu metinle bayt bayt aynı değilse durur (`--force` olmadan çıkış 2). Hipotez metinleri
ölçümden sonra değiştirilmez; tutmayan hipotez raporlanır, düzeltilmez. LLM
kullanılmaz.

## Ana ölçüt: düzeltme satırı kapsaması
1. Değişen satırlar: `data/results/codegraph_audit_v2/coverage.tsv` aralıkları
   (yol, a, b; 1-tabanlı, iki uç dahil). Örneğin değişen satırları aralıklardaki
   (yol, satır) çiftlerinin kümesidir; çakışan satır bir kez sayılır. Düzeltme
   aralıkları yalnız bu değerlendirmede okunur, seçime geri beslenmez.
2. Satırın sahibi, aynı dosyada onu içeren en iç graf düğümüdür (iş 1 aday kümesinin
   `start`/`end`/`depth` alanları; `own_tokens` birimiyle tutarlı: çocukla paylaşılan
   satır çocuğa yazılır). Satır, sahibi seçildiyse kapsanmıştır.
3. Üç düzey: satır (kapsanan değişen satır / değişen satır), aralık (bütün satırları
   kapsanan aralık / aralık), örnek (en az bir aralık kapsandı; bütün aralıklar
   kapsandı). Boş seçimin kapsaması 0'dır ve paydada kalır.

## Değerlendirilen seçimler
- `final` ve `cb`: iş 3 (`data/results/evidence_select/`).
- `opt`: iş 4 optimumu (`data/results/evidence_ip/`), yalnız |U| <= 200 olan küçük
  örneklerde ve durumu `optimal` olan koşularda; optimal olmayan koşu `not_optimal`
  diye yazılır ve karşılaştırmaya girmez.
- `naive`, `topk`, `whole_file`: iş 5 (`data/results/evidence_baselines/`); tam
  dosyada seçilen dosyanın bütün aday düğümleri seçilmiş sayılır.
- Her yöntem iki kolda (`taint`, `loc`) ve B ∈ {{{budgets}}} bütçelerinde.
- Referans `direct_v2`: `data/prompts/baseline_direct_v2.jsonl` istemlerinin `context`
  alanı ([yol, başlangıç, bitiş] listesi); satır, aynı yoldaki bir aralığın içindeyse
  kapsanmıştır (düğüm sahibi kullanılmaz). Lokalizasyon görür ve bütçesi farklıdır;
  yalnız referans olarak yazılır, karşılaştırmaya ve hipotezlere girmez.
- `loc` kolunun tohumları değişen aralıkların en iç düğümleridir; bu kolun kapsaması
  tanımdan gelir ve tutarlılık denetimi olarak raporlanır (tohum kümesinin kendi
  kapsaması dahil). Bilgi taşıyan karşılaştırma `taint` kolu ve top-k'dır.

## Eşleşmiş karşılaştırma
Aynı örnek, kol ve bütçede iki yöntemin kapsanan satır sayısı karşılaştırılır
(aynı örnekte payda aynıdır): kazanma / eşitlik / kaybetme. Eşitlikler atılır; kesin
işaret testi: n = kazanma + kaybetme, X ~ Bin(n, 1/2), iki yönlü
p = min(1, 2 · P(X <= min(kazanma, kaybetme))); n = 0 ise p = 1. Çiftler (a, b):
{pairs}. `opt` içeren çiftlerde yalnız `opt`'un geçerli olduğu örnekler.

## İkincil ölçütler
- Bütçe kullanımı: kullanılan maliyet toplamı / (örnek sayısı · B).
- Seçilen birim sayısı (düğüm; tam dosyada dosya) ve ortanca birim boyu (birim
  maliyeti, token).
- İş 4 eniyilik boşluğu özeti: (OPT − f) / OPT'nin ortancası ve en büyüğü, sıfır
  boşluklu koşu sayısı (`final` ve `cb`).
- 14 küçük örnekte `opt` − `final` kapsanan satır farkının toplamı.
- Süre (ayrı `timing.tsv`, belirlenimcilik karşılaştırmasına girmez): açgözlü seçim
  (iş 3 `select_all`) koşu başına {reps} tekrar, ortanca; IP çözüm süresi iş 4
  `timing.tsv`'den.
- Her oran pay/payda olarak yazılır.

## Kayıtlı hipotezler
Hepsi `taint` kolu, B=6 000, 32 örnekte eşleşmiş satır kapsaması.

{hypotheses}

## Karar kuralları
- H1, H2: "daha çok örnekte üstündür" = kazanma > kaybetme (`final`'e karşı `topk`,
  `naive`). Kesin işaret testinin p'si raporlanır, karara girmez.
- H3: `whole_file`'ın örnek düzeyi kapsaması (≥1 aralık kapsanan örnek sayısı) diğer
  üç yöntemin her birinden kesin küçükse tuttu; eşitlik varsa tutmadı.
- H4: `opt`'a karşı `final` kesin işaret testinde p >= 0,05 ise tuttu (fark anlamlı
  değil), p < 0,05 ise tutmadı. Payda `opt`'un optimal olduğu küçük örnek sayısıdır.
- Paydalar her satırda yazılır; beklenen paydadan (H1-H3 32, H4 14) sapma raporlanır.
"""


def criteria_text() -> str:
    return CRITERIA.format(
        budgets=", ".join(f"{b:,}".replace(",", " ") for b in ES.BUDGETS),
        pairs=", ".join(f"({a}, {b})" for a, b in PAIRS),
        reps=TIMING_REPS,
        hypotheses="\n\n".join(f"**{h}** {t}" for h, t in HYPOTHESES))


# ------------------------------------------------------------------ girdi denetimleri
def check_criteria(path: Path, text: bytes, force: bool, must_exist: bool) -> None:
    if force:
        return
    if path.is_file():
        if path.read_bytes() != text:
            raise InputError(f"{path} içeriği üretilen ölçütlerden farklı "
                             "(bilerek yenilemek için --force)")
    elif must_exist:
        raise InputError(f"{path} yok: önce --criteria-only ile yazıp commit edin "
                         "(ya da --force)")


def _input_sha_keys(sha: dict) -> dict:
    return {k if ";" in k else f"{k}_sha256": v for k, v in sha.items()}


def check_code(meta: dict, shas: Sequence[tuple[str, str]], label: str) -> None:
    for key, path in shas:
        expect(f"{label} {key}", meta.get(key), sha256_bytes(Path(path).read_bytes()))


def check_nodes(label: str, vid: str, nodes, by_vid: dict) -> None:
    known = {r["node_id"] for r in by_vid.get(vid, ())}
    bad = [n for n in nodes if n not in known]
    if bad:
        raise InputError(f"{label}: {vid} seçimi aday kümede olmayan düğüm içeriyor: {bad[0]}")


def read_select(sel_dir: Path, sel_runs: dict, vids: list, by_vid: dict) -> tuple:
    """Denetim 11. ((vid, arm, B) -> {algo: [node_id]}, sha)."""
    p = sel_dir / "selections.tsv"
    header, rows = read_tsv(p)
    if tuple(header) != SE.SELECTION_COLUMNS:
        raise InputError(f"iş 3 selections.tsv başlığı beklenmiyor: {header}")
    want = {(v, a, str(b)) for v in vids for a in ES.ARMS for b in ES.BUDGETS}
    if set(sel_runs) != want:
        raise InputError("iş 3 runs.tsv koşu kümesi örnek x kol x bütçe değil")
    out: dict = {k: {a: [] for a in ES.ALGOS} for k in want}
    for r in rows:
        k = (r["vuln_id"], r["arm"], r["budget"])
        if k not in out or r["algo"] not in ES.ALGOS:
            raise InputError(f"iş 3 selections.tsv'de bilinmeyen koşu: {k} {r['algo']}")
        out[k][r["algo"]].append(r)
    for k, algos in out.items():
        for algo, rs in algos.items():
            if [int(r["step"]) for r in rs] != list(range(1, len(rs) + 1)):
                raise InputError(f"iş 3 selections.tsv adımları sıralı değil: {k} {algo}")
            check_nodes("iş 3", k[0], [r["node_id"] for r in rs], by_vid)
    return out, sha256_bytes(p.read_bytes())


def read_ip(ip_dir: Path, sha: dict, tok_sha: str, sel_sha: dict, sel_runs: dict,
            vids: list, by_vid: dict) -> tuple:
    """Denetim 12. ((vid, arm, B) -> runs satırı, -> [selections satırı], timing, sha'lar)."""
    files = {k: ip_dir / f"{k}.tsv" for k in ("meta", "runs", "selections", "timing")}
    for f in files.values():
        if not f.is_file():
            raise InputError(f"dosya yok: {f}")
    meta = read_meta(files["meta"], ("n_runs", "tokenizer_sha256", "small_max")
                     + tuple(k for k, _ in IP_CODE_SHAS), "iş 4")
    for k, v in _input_sha_keys(sha).items():
        expect(f"iş 4 {k}", meta.get(k), v)
    expect("iş 4 tokenizer_sha256", meta["tokenizer_sha256"], tok_sha)
    for k, v in sel_sha.items():
        expect(f"iş 4 {k}", meta.get(k), v)
    check_code(meta, IP_CODE_SHAS, "iş 4")
    expect("iş 4 small_max", meta["small_max"], IP.SMALL_MAX)
    small = [v for v in vids if len(by_vid[v]) <= IP.SMALL_MAX]
    expect("iş 4 small_samples", meta.get("small_samples", ""), ",".join(small))
    tables = {}
    for name, cols in (("runs", IPS.RUN_COLUMNS), ("selections", IPS.SELECTION_COLUMNS),
                       ("timing", IPS.TIMING_COLUMNS)):
        header, rows = read_tsv(files[name])
        if tuple(header) != tuple(cols):
            raise InputError(f"iş 4 {name}.tsv başlığı beklenmiyor: {header}")
        tables[name] = rows
    expect("iş 4 n_runs", meta["n_runs"], len(tables["runs"]))
    want = {(v, a, str(b)) for v in small for a in ES.ARMS for b in ES.BUDGETS}
    runs = {(r["vuln_id"], r["arm"], r["budget"]): r for r in tables["runs"]}
    timing = {(r["vuln_id"], r["arm"], r["budget"]): r for r in tables["timing"]}
    if set(runs) != want or len(runs) != len(tables["runs"]) or set(timing) != want:
        raise InputError("iş 4 koşu kümesi küçük örnek x kol x bütçe değil")
    sels: dict = {k: [] for k in want}
    for r in tables["selections"]:
        k = (r["vuln_id"], r["arm"], r["budget"])
        if k not in sels:
            raise InputError(f"iş 4 selections.tsv'de bilinmeyen koşu: {k}")
        sels[k].append(r)
    for k, r in runs.items():
        ref = sel_runs[k]
        for col in ("final", "f_final"):
            expect(f"iş 4 {k} {col}", r[col], ref[col])
        if r["status"] == IP.ST_OPTIMAL:
            expect(f"iş 4 {k} n_ip", r["n_ip"], len(sels[k]))
            expect(f"iş 4 {k} cost_ip", r["cost_ip"], sum(int(s["cost"]) for s in sels[k]))
        check_nodes("iş 4", k[0], [s["node_id"] for s in sels[k]], by_vid)
    fsha = {f"ip_{k}_sha256": sha256_bytes(f.read_bytes()) for k, f in files.items()}
    return runs, sels, timing, small, fsha


def read_baselines(bdir: Path, sha: dict, xsha: dict, tok_sha: str, cmeta: dict,
                   vids: list, by_vid: dict) -> tuple:
    """Denetim 13. ((vid, arm, B, taban) -> runs satırı, -> [node_id], -> [birim maliyeti])."""
    files = {k: bdir / f"{k}.tsv" for k in ("meta", "runs", "selections")}
    for f in files.values():
        if not f.is_file():
            raise InputError(f"dosya yok: {f}")
    meta = read_meta(files["meta"], ("n_runs", "tokenizer_sha256", "codegraph_sha256",
                                     "script_sha256"), "iş 5")
    for k, v in _input_sha_keys(sha).items():
        expect(f"iş 5 {k}", meta.get(k), v)
    for k, v in xsha.items():
        expect(f"iş 5 {k}_sha256", meta.get(f"{k}_sha256"), v)
    expect("iş 5 tokenizer_sha256", meta["tokenizer_sha256"], tok_sha)
    expect("iş 5 codegraph_sha256", meta["codegraph_sha256"], cmeta["codegraph_sha256"])
    check_code(meta, SB.CODE_SHAS + (("script_sha256", SB.__file__),), "iş 5")
    tables = {}
    for name, cols in (("runs", SB.RUN_COLUMNS), ("selections", SB.SELECTION_COLUMNS)):
        header, rows = read_tsv(files[name])
        if tuple(header) != tuple(cols):
            raise InputError(f"iş 5 {name}.tsv başlığı beklenmiyor: {header}")
        tables[name] = rows
    expect("iş 5 n_runs", meta["n_runs"], len(tables["runs"]))
    want = {(v, a, str(b), t) for v in vids for a in ES.ARMS for b in ES.BUDGETS
            for t in SB.EB.BASELINES}
    runs = {(r["vuln_id"], r["arm"], r["budget"], r["baseline"]): r for r in tables["runs"]}
    if set(runs) != want or len(runs) != len(tables["runs"]):
        raise InputError("iş 5 koşu kümesi örnek x kol x bütçe x taban değil")
    nodes: dict = {k: [] for k in want}
    units: dict = {k: {} for k in want}
    for r in tables["selections"]:
        k = (r["vuln_id"], r["arm"], r["budget"], r["baseline"])
        if k not in nodes:
            raise InputError(f"iş 5 selections.tsv'de bilinmeyen koşu: {k}")
        nodes[k].append(r["node_id"])
        if units[k].setdefault(r["step"], int(r["unit_cost"])) != int(r["unit_cost"]):
            raise InputError(f"iş 5 {k}: birim {r['step']} maliyeti satırlar arasında farklı")
    for k, r in runs.items():
        expect(f"iş 5 {k} n_sel", r["n_sel"], len(set(nodes[k])))
        expect(f"iş 5 {k} n_units", r["n_units"], len(units[k]))
        expect(f"iş 5 {k} cost", r["cost"], sum(units[k].values()))
        check_nodes("iş 5", k[0], nodes[k], by_vid)
    fsha = {f"baselines_{k}_sha256": sha256_bytes(f.read_bytes()) for k, f in files.items()}
    return runs, nodes, {k: list(v.values()) for k, v in units.items()}, fsha


def read_coverage(path: Path, expected_sha: str, cmeta: dict, by_vid: dict,
                  loc_seeds: dict) -> tuple[dict, str]:
    """Denetim 15. (vuln_id -> evidence_eval.Target, sha)."""
    if not path.is_file():
        raise InputError(f"dosya yok: {path}")
    got = sha256_bytes(path.read_bytes())
    expect("coverage.tsv sha256", expected_sha, got)
    expect("iş 1 coverage_sha256", cmeta.get("coverage_sha256"), got)
    header, rows = read_tsv(path)
    missing = [c for c in COVERAGE_NEEDED if c not in header]
    if missing:
        raise InputError(f"coverage.tsv'de sütun yok: {missing}")
    grouped: dict[str, list[dict]] = {}
    for r in rows:
        grouped.setdefault(r["vuln_id"], []).append(r)
    if set(grouped) != set(by_vid):
        raise InputError(f"coverage.tsv örnek kümesi aday kümeninkinden farklı: "
                         f"{len(grouped)} / {len(by_vid)}")
    targets = {}
    for vid in sorted(grouped):
        try:
            targets[vid] = EV.build_target(vid, by_vid[vid], grouped[vid])
        except EV.EvalError as e:
            raise InputError(str(e)) from e
        nodes = {r.node_id for r in targets[vid].ranges}
        if nodes != set(loc_seeds[vid]):
            raise InputError(f"{vid}: seeds_loc düğümleri coverage.tsv'ninkilerle aynı değil")
    return targets, got


def read_direct(path: Path, expected_sha: str, vids: list) -> tuple[dict, str]:
    """Denetim 16. (vuln_id -> (context aralıkları, est_prompt_tokens), sha)."""
    if not path.is_file():
        raise InputError(f"istem dosyası yok: {path}")
    # Ana dizindeki çalışma kopyası CRLF olabilir (autocrlf, .gitattributes'tan önce
    # çekilmiş); içerik git blob'uyla aynıdır. sha satır sonundan bağımsız alınır.
    blob = path.read_bytes().replace(b"\r\n", b"\n")
    got = sha256_bytes(blob)
    expect("istem dosyası sha256", expected_sha, got)
    out: dict = {}
    for line in blob.decode("utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        vid = rec["vuln_id"]
        if vid in out:
            raise InputError(f"istem dosyasında yinelenen örnek: {vid}")
        if rec["prompt_version"] != DIRECT_V2_VERSION:
            raise InputError(f"{vid}: prompt_version {rec['prompt_version']!r}")
        ctx = []
        for c in rec["context"]:
            if not (isinstance(c, list) and len(c) == 3 and isinstance(c[0], str)
                    and all(isinstance(x, int) for x in c[1:])):
                raise InputError(f"{vid}: context öğesi [yol, başlangıç, bitiş] değil: {c!r}")
            ctx.append((c[0], c[1], c[2]))
        out[vid] = (ctx, int(rec["est_prompt_tokens"]))
    absent = [v for v in vids if v not in out]
    if absent:
        raise InputError(f"istem dosyasında örnek yok: {absent[0]}")
    return {v: out[v] for v in vids}, got


# ------------------------------------------------------------------ yeniden hesap ve süre
def rerun_greedy(vid: str, rows: list[dict], emb: np.ndarray, count: ES.CountFn,
                 sel: dict, sel_runs: dict, clock: Callable[[], float]) -> list:
    """Denetim 17 ve açgözlü süre. timing satırları (örnek, kol, bütçe)."""
    trows = []
    sim = None
    for arm in ES.ARMS:
        t0 = clock()
        inst = ES.build_instance(vid, arm, rows, emb, count, sim)
        build_s = clock() - t0
        sim = inst.sim
        for b in ES.BUDGETS:
            k = (vid, arm, str(b))
            ref = sel[k]
            final_algo = sel_runs[k]["final"]
            times = []
            for _ in range(TIMING_REPS):
                t0 = clock()
                res, final = ES.select_all(inst, b)
                times.append(clock() - t0)
                got = {a: [inst.node_ids[s.node] for s in res[a].steps] for a in ES.ALGOS}
                if final != final_algo:
                    raise IPS.RunError(f"{k}: final {final} != iş 3 {final_algo}")
                for a in ES.ALGOS:
                    if got[a] != [r["node_id"] for r in ref[a]]:
                        raise IPS.RunError(f"{k}: {a} seçimi iş 3 selections.tsv'den farklı")
            trows.append((vid, "greedy", arm, b, build_s, EV.median(times), TIMING_REPS))
    return trows


# ------------------------------------------------------------------ ölçüm
def method_selections(vids, sel, sel_runs, ip_runs, ip_sels, b_runs, b_nodes,
                      b_units) -> dict:
    """(vid, arm, B, method) -> (düğümler, birim maliyetleri, maliyet, note)."""
    out = {}
    for vid in vids:
        for arm in ES.ARMS:
            for b in ES.BUDGETS:
                k = (vid, arm, str(b))
                fin = sel_runs[k]["final"]
                for m, algo in (("final", fin), ("cb", "cb")):
                    ns = [r["node_id"] for r in sel[k][algo]]
                    costs = [int(r["cost"]) for r in sel[k][algo]]
                    out[k + (m,)] = (ns, costs, sum(costs), "")
                if k in ip_runs:
                    ns = [r["node_id"] for r in ip_sels[k]]
                    costs = [int(r["cost"]) for r in ip_sels[k]]
                    note = "" if ip_runs[k]["status"] == IP.ST_OPTIMAL else NOTE_NOT_OPTIMAL
                    out[k + ("opt",)] = (ns, costs, sum(costs), note)
                for t in SB.EB.BASELINES:
                    bk = k + (t,)
                    out[bk] = (b_nodes[bk], b_units[bk], int(b_runs[bk]["cost"]), "")
    for k, (ns, costs, cost, note) in list(out.items()):
        if not ns and not note:
            out[k] = (ns, costs, cost, NOTE_EMPTY)
    return out


def coverage_table(vids, targets, msel, direct) -> tuple[list, dict]:
    """coverage.tsv satırları ve (vid, arm, B, method) -> Coverage (geçerli olanlar)."""
    rows, cov = [], {}
    for vid in vids:
        tg = targets[vid]
        for arm in ES.ARMS:
            for b in ES.BUDGETS:
                for m in METHODS:
                    k = (vid, arm, str(b), m)
                    if k not in msel:
                        continue
                    ns, units, cost, note = msel[k]
                    c = EV.node_coverage(tg, ns)
                    if note != NOTE_NOT_OPTIMAL:
                        cov[k] = c
                    rows.append([vid, arm, b, m, note, len(set(ns)), len(units), cost,
                                 c.lines_covered, c.lines_total, c.ranges_covered,
                                 c.ranges_total, c.sample_any, c.sample_all])
        ctx, tokens = direct[vid]
        c = EV.span_coverage(tg, ctx)
        cov[(vid, REF_ARM, "", REFERENCE)] = c
        rows.append([vid, REF_ARM, "", REFERENCE, "", "", len(ctx), tokens, c.lines_covered,
                     c.lines_total, c.ranges_covered, c.ranges_total, c.sample_any,
                     c.sample_all])
    return rows, cov


def by_method(cov: dict, arm: str, b, m: str) -> dict:
    return {k[0]: c for k, c in cov.items() if k[1:] == (arm, str(b), m)}


def paired_table(cov: dict) -> tuple[list, dict]:
    rows, res = [], {}
    for a, bm in PAIRS:
        for arm in ES.ARMS:
            for b in ES.BUDGETS:
                p = EV.paired(by_method(cov, arm, b, a), by_method(cov, arm, b, bm))
                res[(a, bm, arm, b)] = p
                rows.append([a, bm, arm, b, p.n, p.wins, p.ties, p.losses, p.n_test,
                             EV.fmt(float(p.p)), f"{p.p.numerator}/{p.p.denominator}"])
    return rows, res


def hypothesis_table(cov: dict, pres: dict) -> list:
    rows = []

    def counts(h, p):
        rows.extend([[h, H_ARM, H_BUDGET, q, v, p.n, ""] for q, v in
                     (("wins", p.wins), ("ties", p.ties), ("losses", p.losses))])
        rows.append([h, H_ARM, H_BUDGET, "p", p.p.numerator, p.p.denominator,
                     EV.fmt(float(p.p))])

    for h, other in (("H1", "topk"), ("H2", "naive")):
        p = pres[("final", other, H_ARM, H_BUDGET)]
        counts(h, p)
        rows.append([h, H_ARM, H_BUDGET, "verdict", "", "", EV.verdict_more_wins(p)])
    sample_any = {}
    for m in H3_METHODS:
        cs = by_method(cov, H_ARM, H_BUDGET, m)
        sample_any[m] = sum(c.sample_any for c in cs.values())
        rows.append(["H3", H_ARM, H_BUDGET, f"sample_any;m={m}", sample_any[m], len(cs), ""])
    rows.append(["H3", H_ARM, H_BUDGET, "verdict", "", "",
                 EV.verdict_strict_lowest(sample_any, "whole_file")])
    p = pres[("opt", "final", H_ARM, H_BUDGET)]
    counts("H4", p)
    rows.append(["H4", H_ARM, H_BUDGET, "alpha", ALPHA.numerator, ALPHA.denominator,
                 EV.fmt(float(ALPHA))])
    rows.append(["H4", H_ARM, H_BUDGET, "verdict", "", "", EV.verdict_not_significant(p, ALPHA)])
    return rows


def summary_table(vids, small, n_nodes, targets, msel, cov, ip_runs, loc_seeds,
                  direct) -> list:
    out = []

    def count(scope, key, num, den):
        out.append([scope, key, num, den, ""])

    def stat(scope, key, values, fn):
        out.append([scope, key, "", len(values), EV.fmt(fn(values) if values else None)])

    for scope, sv in (("ALL", vids), ("small", small)):
        for m in METHODS if scope == "ALL" else SMALL_METHODS:
            for arm in ES.ARMS:
                for b in ES.BUDGETS:
                    tag = f"m={m};arm={arm};B={b}"
                    ks = [(v, arm, str(b), m) for v in sv if (v, arm, str(b), m) in cov]
                    if not ks:
                        continue
                    cs = [cov[k] for k in ks]
                    count(scope, f"lines;{tag}", sum(c.lines_covered for c in cs),
                          sum(c.lines_total for c in cs))
                    count(scope, f"ranges;{tag}", sum(c.ranges_covered for c in cs),
                          sum(c.ranges_total for c in cs))
                    count(scope, f"sample_any;{tag}", sum(c.sample_any for c in cs), len(cs))
                    count(scope, f"sample_all;{tag}", sum(c.sample_all for c in cs), len(cs))
                    sels = [msel[k] for k in ks]
                    count(scope, f"empty;{tag}", sum(s[3] == NOTE_EMPTY for s in sels), len(cs))
                    count(scope, f"cost;{tag}", sum(s[2] for s in sels), len(cs) * b)
                    count(scope, f"units;{tag}", sum(len(s[1]) for s in sels), len(cs))
                    count(scope, f"nodes;{tag}", sum(len(set(s[0])) for s in sels),
                          sum(n_nodes[k[0]] for k in ks))
                    stat(scope, f"unit_size_median;{tag}",
                         [u for s in sels for u in s[1]], EV.median)
                    if m == "opt":
                        count(scope, f"not_optimal;arm={arm};B={b}",
                              sum(msel[(v, arm, str(b), m)][3] == NOTE_NOT_OPTIMAL
                                  for v in sv if (v, arm, str(b), m) in msel),
                              sum((v, arm, str(b), m) in msel for v in sv))
        if scope == "small":
            for arm in ES.ARMS:
                for b in ES.BUDGETS:
                    ks = [v for v in sv if (v, arm, str(b), "opt") in cov]
                    count(scope, f"opt_minus_final_lines;arm={arm};B={b}",
                          sum(cov[(v, arm, str(b), "opt")].lines_covered
                              - cov[(v, arm, str(b), "final")].lines_covered for v in ks),
                          sum(cov[(v, arm, str(b), "opt")].lines_total for v in ks))
        if scope == "ALL":
            cs = [cov[(v, REF_ARM, "", REFERENCE)] for v in sv]
            tag = f"m={REFERENCE};arm={REF_ARM}"
            count(scope, f"lines;{tag}", sum(c.lines_covered for c in cs),
                  sum(c.lines_total for c in cs))
            count(scope, f"ranges;{tag}", sum(c.ranges_covered for c in cs),
                  sum(c.ranges_total for c in cs))
            count(scope, f"sample_any;{tag}", sum(c.sample_any for c in cs), len(cs))
            count(scope, f"sample_all;{tag}", sum(c.sample_all for c in cs), len(cs))
            count(scope, f"units;{tag}", sum(len(direct[v][0]) for v in sv), len(sv))
            stat(scope, f"prompt_tokens_median;{tag}", [direct[v][1] for v in sv], EV.median)
            # loc kolu tutarlılığı: tohum kümesinin kendi kapsaması (tanımdan gelir)
            seed_cov = [EV.node_coverage(targets[v], loc_seeds[v]) for v in sv]
            count(scope, "loc_seed_lines", sum(c.lines_covered for c in seed_cov),
                  sum(c.lines_total for c in seed_cov))
            count(scope, "loc_seed_ranges", sum(c.ranges_covered for c in seed_cov),
                  sum(c.ranges_total for c in seed_cov))
            own = [(targets[v].owner[k], {r.node_id for r in targets[v].ranges
                                          if k in targets[v].range_lines(r)})
                   for v in sv for k in targets[v].lines]
            count(scope, "owner_is_range_node", sum(o in rn for o, rn in own), len(own))
            # iş 4 eniyilik boşluğu özeti
            for algo in ("final", "cb"):
                for arm in ES.ARMS:
                    for b in ES.BUDGETS:
                        rs = [ip_runs[(v, arm, str(b))] for v in small
                              if (v, arm, str(b)) in ip_runs]
                        opt = [r for r in rs if r["status"] == IP.ST_OPTIMAL]
                        gaps = [float(r[f"gap_{algo}"]) for r in opt]
                        tag = f"algo={algo};arm={arm};B={b}"
                        count(scope, f"optimal;{tag}", len(opt), len(rs))
                        count(scope, f"gap_zero;{tag}", sum(g <= IP.OPT_TOL for g in gaps),
                              len(opt))
                        stat(scope, f"gap_median;{tag}", gaps, EV.median)
                        stat(scope, f"gap_max;{tag}", gaps, max)
    return out


def timing_table(greedy: list, ip_timing: dict, small: list) -> list:
    rows = [[v, m, a, b, f"{bs:.6f}", f"{s:.6f}", n] for v, m, a, b, bs, s, n in greedy]
    for (v, a, b), r in sorted(ip_timing.items(), key=lambda kv: (kv[0][0],
                               ES.ARMS.index(kv[0][1]), int(kv[0][2]))):
        rows.append([v, "ip", a, int(b), r["build_s"], r["solve_s"], 1])
    agg = []
    for m in ("greedy", "ip"):
        for scope, sv in (("ALL", None), ("small", set(small))):
            if m == "ip" and scope == "ALL":
                continue
            for arm in ES.ARMS:
                for b in ES.BUDGETS:
                    sel = [r for r in rows if r[1] == m and r[2] == arm and r[3] == b
                           and (sv is None or r[0] in sv)]
                    if not sel:
                        continue
                    bs = [float(r[4]) for r in sel]
                    ss = [float(r[5]) for r in sel]
                    agg.append([f"median;{scope}", m, arm, b, f"{EV.median(bs):.6f}",
                                f"{EV.median(ss):.6f}", len(sel)])
                    agg.append([f"sum;{scope}", m, arm, b, f"{sum(bs):.6f}",
                                f"{sum(ss):.6f}", len(sel)])
    return rows + agg


# ------------------------------------------------------------------ ana akış
def main(argv: Optional[Sequence[str]] = None,
         counter_factory: Callable[[Path], ES.CountFn] = BC.load_qwen_counter,
         expected_tokenizer_sha: str = BC.TOKENIZER_SHA256,
         expected_coverage_sha: str = BEC.COVERAGE_SHA256,
         expected_prompts_sha: str = DIRECT_V2_SHA256,
         clock: Callable[[], float] = time.perf_counter) -> int:
    data = ROOT / "data"
    res_dir = data / "results"
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--candidates", type=Path, default=res_dir / "evidence_candidates")
    ap.add_argument("--embeddings", type=Path, default=res_dir / "evidence_embeddings")
    ap.add_argument("--emb", type=Path, default=data / "embeddings" / "unixcoder-base")
    ap.add_argument("--tokenizer", type=Path, default=data / "tokenizer" / "tokenizer.json")
    ap.add_argument("--graphs", type=Path, default=data / "graphs")
    ap.add_argument("--paths", type=Path, default=res_dir / "taint_paths")
    ap.add_argument("--sanitizers", type=Path, default=res_dir / "taint_sanitizers")
    ap.add_argument("--select", type=Path, default=res_dir / "evidence_select")
    ap.add_argument("--ip", type=Path, default=res_dir / "evidence_ip")
    ap.add_argument("--baselines", type=Path, default=res_dir / "evidence_baselines")
    ap.add_argument("--coverage", type=Path,
                    default=res_dir / "codegraph_audit_v2" / "coverage.tsv")
    ap.add_argument("--prompts", type=Path, default=data / "prompts" / "baseline_direct_v2.jsonl")
    ap.add_argument("--out", type=Path, default=res_dir / "evidence_eval")
    ap.add_argument("--criteria-only", action="store_true",
                    help="yalnız CRITERIA.md'yi yaz (girdi okunmaz)")
    ap.add_argument("--force", action="store_true",
                    help="farklı içerikli ya da eksik CRITERIA.md'ye rağmen yaz")
    args = ap.parse_args(argv)

    crit = criteria_text().encode("utf-8")
    crit_path = args.out / "CRITERIA.md"
    try:
        check_criteria(crit_path, crit, args.force, must_exist=not args.criteria_only)
    except InputError as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2
    if args.criteria_only:
        args.out.mkdir(parents=True, exist_ok=True)
        write_atomic(crit_path, crit)
        print(f"CRITERIA.md -> {crit_path}")
        return 0

    try:
        try:
            vids, by_vid, vectors, sha, tok_sha = SE.load_inputs(args, expected_tokenizer_sha)
            smeta, sel_runs, sel_sha = IPS.check_select(args.select, sha, tok_sha)
            cmeta, seeds, _paths, _graphs, xsha = SB.load_extra(args, by_vid, sha)
            sel, sel_file_sha = read_select(args.select, sel_runs, vids, by_vid)
            ip_runs, ip_sels, ip_timing, small, ip_sha = read_ip(
                args.ip, sha, tok_sha, sel_sha, sel_runs, vids, by_vid)
            b_runs, b_nodes, b_units, b_sha = read_baselines(
                args.baselines, sha, xsha, tok_sha, cmeta, vids, by_vid)
            targets, cov_sha = read_coverage(args.coverage, expected_coverage_sha, cmeta,
                                             by_vid, seeds["loc"])
            direct, prompts_sha = read_direct(args.prompts, expected_prompts_sha, vids)
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as e:
            if isinstance(e, (ES.SelectError, SB.EB.BaselineError, SB.EC.SeedMismatch,
                              InputError)):
                raise
            raise InputError(f"girdi alanı eksik ya da yanlış türde: {e!r}") from e
        count = counter_factory(args.tokenizer)
        greedy_t = []
        for vid in vids:
            print(f"  {vid}: {len(by_vid[vid])} düğüm", file=sys.stderr, flush=True)
            greedy_t += rerun_greedy(vid, by_vid[vid], vectors[vid], count, sel, sel_runs,
                                     clock)
    except (InputError, ES.SelectError, SB.EB.BaselineError, SB.EC.SeedMismatch,
            IPS.RunError, EV.EvalError) as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2

    msel = method_selections(vids, sel, sel_runs, ip_runs, ip_sels, b_runs, b_nodes, b_units)
    crows, cov = coverage_table(vids, targets, msel, direct)
    prows, pres = paired_table(cov)
    hrows = hypothesis_table(cov, pres)
    srows = summary_table(vids, small, {v: len(by_vid[v]) for v in vids}, targets, msel, cov,
                          ip_runs, seeds["loc"], direct)
    trows = timing_table(greedy_t, ip_timing, small)

    meta = _input_sha_keys(sha)
    meta.update({f"{k}_sha256": v for k, v in xsha.items()})
    meta.update(sel_sha)
    meta.update({"select_selections_sha256": sel_file_sha, **ip_sha, **b_sha,
                 "coverage_sha256": cov_sha, "prompts_sha256": prompts_sha})
    meta.update({
        "tokenizer_sha256": tok_sha,
        "codegraph_sha256": cmeta["codegraph_sha256"],
        "criteria_sha256": sha256_bytes(crit),
        "evidence_eval_sha256": sha256_bytes(Path(EV.__file__).read_bytes()),
        "evidence_select_sha256": sha256_bytes(Path(ES.__file__).read_bytes()),
        "evidence_ip_sha256": sha256_bytes(Path(IP.__file__).read_bytes()),
        "evidence_baselines_sha256": sha256_bytes(Path(SB.EB.__file__).read_bytes()),
        "select_script_sha256": sha256_bytes(Path(SE.__file__).read_bytes()),
        "ip_script_sha256": sha256_bytes(Path(IPS.__file__).read_bytes()),
        "baselines_script_sha256": sha256_bytes(Path(SB.__file__).read_bytes()),
        "script_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "python_version": platform.python_version(),
        "numpy_version": np.__version__,
        "methods": ",".join(METHODS),
        "reference": REFERENCE,
        "pairs": ",".join(f"{a}>{b}" for a, b in PAIRS),
        "arms": ",".join(ES.ARMS),
        "budgets": ",".join(map(str, ES.BUDGETS)),
        "owner": "innermost_node_max_depth",
        "sign_test": "exact_binomial_two_sided_ties_dropped",
        "hypothesis_scope": f"arm={H_ARM};B={H_BUDGET}",
        "alpha": f"{ALPHA.numerator}/{ALPHA.denominator}",
        "timing_reps": TIMING_REPS,
        "n_samples": len(vids),
        "n_small": len(small),
        "n_ranges": sum(len(t.ranges) for t in targets.values()),
        "n_lines": sum(len(t.lines) for t in targets.values()),
        "n_coverage_rows": len(crows),
    })

    args.out.mkdir(parents=True, exist_ok=True)
    if args.force:
        write_atomic(crit_path, crit)
    write_atomic(args.out / "coverage.tsv", table_tsv(COVERAGE_COLUMNS, crows))
    write_atomic(args.out / "paired.tsv", table_tsv(PAIRED_COLUMNS, prows))
    write_atomic(args.out / "hypotheses.tsv", table_tsv(HYPOTHESIS_COLUMNS, hrows))
    write_atomic(args.out / "summary.tsv", table_tsv(SUMMARY_COLUMNS, srows))
    write_atomic(args.out / "timing.tsv", table_tsv(TIMING_COLUMNS, trows))
    write_atomic(args.out / "meta.tsv", MT.meta_tsv(meta))
    verdicts = {r[0]: r[6] for r in hrows if r[3] == "verdict"}
    print(f"{len(vids)} örnek, {meta['n_ranges']} aralık, {meta['n_lines']} satır, "
          f"{len(crows)} kapsama satırı -> {args.out}")
    print("  " + ", ".join(f"{h} {v}" for h, v in sorted(verdicts.items())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
