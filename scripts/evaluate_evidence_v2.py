"""Amaç v2 kanıt seçiminin LLM'siz çevrimdışı değerlendirmesi (Hafta 7 iş 8).

Keşifsel: v2, v1 sonuçları (iş 6) görüldükten sonra tasarlandı. v1 seçimleri,
değerlendirmesi (data/results/evidence_eval/) ve H1-H4 değişmez; bu betik onlara yazmaz.

Girdi : iş 3'ün girdileri, iş 3 betiğinin load_inputs'u ile (scripts/select_evidence.py,
        denetim 1-6):
          data/results/evidence_candidates/ candidates.tsv, meta.tsv
          data/results/evidence_embeddings/ similarity.tsv, meta.tsv
          data/embeddings/unixcoder-base/<vuln_id>.npy, query.npy (git dışı)
          data/tokenizer/tokenizer.json (git dışı)
        iş 5'in ek girdileri, iş 5 betiğinin load_extra'sı ile (scripts/select_baselines.py,
        denetim 7-10): seeds_taint.tsv, seeds_loc.tsv, taint_paths/paths.tsv,
          taint_sanitizers/meta.tsv, data/graphs/summary.tsv ve <vuln_id>.json (git dışı)
        data/results/evidence_select/ meta.tsv, runs.tsv, selections.tsv (v1, iş 3;
          iş 4 betiğinin check_select'i ve iş 6 betiğinin read_select'i ile)
        data/results/evidence_select_v2/ meta.tsv, runs.tsv, selections.tsv (v2, iş 7)
        data/results/evidence_baselines/ meta.tsv, runs.tsv, selections.tsv (iş 5; iş 6
          betiğinin read_baselines'ı ile; yalnız top-k kullanılır)
        data/results/codegraph_audit_v2/coverage.tsv (değişen aralıklar; iş 6
          betiğinin read_coverage'ı ile)
        data/prompts/baseline_direct_v2.jsonl (referans; iş 6 betiğinin read_direct'i ile,
          sha CRLF -> LF normalize)
        data/results/evidence_eval/ meta.tsv, coverage.tsv (iş 6; yalnız tutarlılık denetimi)
Çıktı : data/results/evidence_eval_v2/ CRITERIA.md, coverage.tsv, paired.tsv,
        hypotheses.tsv, summary.tsv, meta.tsv (süre ölçülmez; timing.tsv yok)

Ölçütler, kayıtlı hipotezler H5-H7 ve karar kuralları aşağıdaki CRITERIA metnindedir
(CRITERIA.md); kapsama ve işaret testi aegis/evidence_eval.py'dedir (iş 6 ile aynı).
DB, kaynak kodu, varyant, payload_expr, exploit testi ve advisory okunmaz. Düzeltme
aralıkları yalnız ölçüm için okunur; hiçbir çıktı iş 1-7'ye geri beslenmez.

Kipler:
  --criteria-only  yalnız CRITERIA.md'yi yazar (girdi okunmaz). Diskte farklı içerikli
                   CRITERIA.md varsa --force olmadan çıkış 2.
  (ölçüm)          diskteki CRITERIA.md üretilen metinle bayt bayt aynı değilse (dosya
                   yoksa da) --force olmadan çıkış 2 ve hiçbir girdi okunmaz. --force
                   ile CRITERIA.md yeniden yazılır.

Ek denetimler (hesaptan önce; tutmazsa çıkış kodu 2, hiçbir çıktı yazılmaz):
 11. iş 3: check_select (meta girdi/kod sha'ları, runs.tsv) ve read_select (başlık, koşu
     kümesi, adımlar, düğümler aday kümede).
 12. iş 7 meta'sının girdi sha'ları (iş 3 girdileri, seeds_taint/seeds_loc), tokenizer
     sha'sı ve kod sha'ları (select_evidence_v2.CODE_SHAS ve script_sha256) bu depodaki
     dosyalarınki; run_keys select_evidence_v2'ninki; runs.tsv / selections.tsv
     başlıkları select_evidence_v2'ninki; koşu kümesi örnek x kol x bütçe x RUN_KEYS,
     n_runs aynı; n_nodes |U|; her (koşu, algo) adımları 1..n, final sütunu runs.final
     ile tutarlı; final seçimin düğüm sayısı n_final, maliyet toplamı cost_final; seçilen
     düğümler aday kümede.
 13. iş 5: read_baselines (meta sha'ları, kod sha'ları, koşu kümesi, n_sel/n_units/cost).
 14. coverage.tsv: read_coverage (sha, iş 1 meta'sı, satır sahibi, seeds_loc = aralık
     düğümleri). İstem dosyası: read_direct.
 15. iş 6 meta'sının girdi sha'ları (coverage, istem, iş 3 ve iş 5 dosyaları) ve
     evidence_eval sha'sı bu koşununkiyle aynı; iş 6 coverage.tsv başlığı iş 6
     betiğininki ve v1 `final`, `topk`, `direct_v2` satırlarının kapsama sayıları
     (lines_*, ranges_*) burada hesaplananla aynı (ölçüt iş 6 ile aynı).

coverage.tsv  : vuln_id, arm, budget, method, tau_q, note, n_nodes (seçilen aday düğüm),
                n_units, cost, lines_covered, lines_total, ranges_covered, ranges_total,
                sample_any, sample_all. method: v1 (iş 3 final), topk (iş 5), v2 / v2a
                (tau_q 50/75/90), v2b (tau_q boş) (iş 7 final); note: '' / empty (boş
                seçim, kapsama 0). direct_v2 satırında arm=ref, budget ve tau_q boş,
                cost = est_prompt_tokens, n_units = context aralığı, n_nodes boş.
paired.tsv    : a, tau_q, b, arm, budget, n, wins, ties, losses, n_test, p, p_exact (iş 7
                koşu anahtarı a'nın b'ye (v1, topk) karşı satır kapsaması; RUN_KEYS x
                karşıt x kol x bütçe).
hypotheses.tsv: hypothesis, arm, budget, a, tau_q, b, quantity, numerator, denominator,
                value.
summary.tsv   : scope, key, numerator, denominator, value (scope ALL; sayım satırında
                value boş, istatistik satırında numerator boş ve denominator değer sayısı).
meta.tsv      : key, value (girdi ve kod sha256'ları, CRITERIA.md sha'sı, sabitler).
Sıra: vuln_id, kol (taint, loc, ref), bütçe, yöntem (METHODS). Kayan noktalar
repr(float). UTF-8, LF; zaman damgası ve makine yolu yok. İki koşu bayt bayt aynı
olmalıdır.

Kullanım:
    python scripts/evaluate_evidence_v2.py --criteria-only
    python scripts/evaluate_evidence_v2.py
    python scripts/evaluate_evidence_v2.py --candidates data/results/evidence_candidates \\
        --embeddings data/results/evidence_embeddings --emb data/embeddings/unixcoder-base \\
        --tokenizer data/tokenizer/tokenizer.json --graphs data/graphs \\
        --paths data/results/taint_paths --sanitizers data/results/taint_sanitizers \\
        --select data/results/evidence_select --select-v2 data/results/evidence_select_v2 \\
        --baselines data/results/evidence_baselines \\
        --coverage data/results/codegraph_audit_v2/coverage.tsv \\
        --prompts data/prompts/baseline_direct_v2.jsonl \\
        --v1-eval data/results/evidence_eval --out data/results/evidence_eval_v2
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import platform
import sys
from pathlib import Path
from typing import Optional, Sequence

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import evidence_eval as EV  # noqa: E402
from aegis import evidence_select as ES  # noqa: E402
from aegis import evidence_select_v2 as V2  # noqa: E402


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


EVS = _load("evaluate_evidence")
V2S = _load("select_evidence_v2")
SE, IPS, SB, BEC = EVS.SE, EVS.IPS, EVS.SB, EVS.BEC
MT = EVS.MT
BC = EVS.BC
InputError = EVS.InputError
sha256_bytes = EVS.sha256_bytes
write_atomic = EVS.write_atomic
read_tsv = EVS.read_tsv
table_tsv = EVS.table_tsv
read_meta = EVS.read_meta
expect = EVS.expect

V1, TOPK = "v1", "topk"
REFS = (V1, TOPK)                    # eşleşmiş karşılaştırmada karşıt yöntemler
RUN_KEYS = tuple((v, "" if q is None else str(q)) for v, q in V2.RUN_KEYS)
METHODS = tuple((m, "") for m in REFS) + RUN_KEYS
MAIN = ("v2", str(V2.MAIN_TAU_Q))
H_BUDGET = 6000
# (hipotez, kol, karşıt): hepsi MAIN'in `final`'ı, B = H_BUDGET
H_SPECS = (("H5", "taint", TOPK), ("H6", "loc", V1), ("H7", "taint", V1))
NOTE_EMPTY = EVS.NOTE_EMPTY
REFERENCE, REF_ARM = EVS.REFERENCE, EVS.REF_ARM
# iş 6 coverage.tsv'sinde karşılaştırılan yöntemler: iş 6 adı -> bu betikteki adı
V1_EVAL_METHODS = (("final", V1), ("topk", TOPK), (REFERENCE, REFERENCE))
V1_EVAL_META = ("coverage_sha256", "prompts_sha256", "select_meta_sha256",
                "select_runs_sha256", "select_selections_sha256", "baselines_meta_sha256",
                "baselines_runs_sha256", "baselines_selections_sha256", "tokenizer_sha256",
                "evidence_eval_sha256")
COUNT_FIELDS = ("lines_covered", "lines_total", "ranges_covered", "ranges_total")

COVERAGE_COLUMNS = ("vuln_id", "arm", "budget", "method", "tau_q", "note", "n_nodes",
                    "n_units", "cost", "lines_covered", "lines_total", "ranges_covered",
                    "ranges_total", "sample_any", "sample_all")
PAIRED_COLUMNS = ("a", "tau_q", "b", "arm", "budget", "n", "wins", "ties", "losses", "n_test",
                  "p", "p_exact")
HYPOTHESIS_COLUMNS = ("hypothesis", "arm", "budget", "a", "tau_q", "b", "quantity",
                      "numerator", "denominator", "value")
SUMMARY_COLUMNS = ("scope", "key", "numerator", "denominator", "value")
RESULT_FILES = ("CRITERIA.md", "coverage.tsv", "paired.tsv", "hypotheses.tsv",
                "summary.tsv", "meta.tsv")

HYPOTHESES = (
    ("H5", "`taint` kolunda v2 `final`, embedding top-k'dan daha çok örnekte üstündür."),
    ("H6", "`loc` kolunda v2 `final`, v1 `final`'dan daha çok örnekte üstündür."),
    ("H7", "`taint` kolunda v2 `final`, v1 `final`'dan daha çok örnekte üstündür."),
)

CRITERIA = """\
# Amaç v2 kanıt seçiminin çevrimdışı değerlendirmesi: ölçütler ve kayıtlı hipotezler (Hafta 7 iş 8)

Bu metin `scripts/evaluate_evidence_v2.py` içindeki `CRITERIA` sabitidir. Ölçümden önce
`--criteria-only` ile yazılır ve commit edilir; ölçüm koşusu diskteki `CRITERIA.md`
bu metinle bayt bayt aynı değilse durur (`--force` olmadan çıkış 2). Hipotez metinleri
ölçümden sonra değiştirilmez; tutmayan hipotez raporlanır, düzeltilmez. LLM
kullanılmaz.

## Keşifsel uyarısı
Amaç v2, v1 sonuçları (iş 6, `data/results/evidence_eval/`) görüldükten sonra
tasarlandı: bu değerlendirme **keşifseldir**. Ayrılmış test kümesi yoktur; v2 v1 ile
aynı 32 örnekte ölçülür ve bu 32 örneğe aşırı uyum riski raporda yazılır. Tasarım
yalnız düzeltme kapsamasından bağımsız tanıya dayanır (benzerlik doyması; `loc`
tohumlarının atlanması).

**Parametreler ölçümden önce sabittir, duyarlılık değerlerinin hepsi raporlanır.**
τ yüzdelikleri {{{tau_qs}}} (ana {main_q}) ve zorunlu tohum payı B/{share} iş 7'de
sabitlendi; kapsamaya göre ayarlanmaz. Bütün varyant x τ x kol x bütçe kapsamaları ve
eşleşmiş sayımları yazılır; en iyisi seçilmez, hipotezler yalnız ana ayarla (v2,
τ yüzdeliği {main_q}) sınanır.

v1 kodu, çıktıları, raporu (`docs/AEGIS_kanit_derleyici.md`) ve H1-H4 değişmez.

## Ana ölçüt: düzeltme satırı kapsaması (iş 6 ile aynı)
1. Değişen satırlar: `data/results/codegraph_audit_v2/coverage.tsv` aralıkları
   (yol, a, b; 1-tabanlı, iki uç dahil). Örneğin değişen satırları aralıklardaki
   (yol, satır) çiftlerinin kümesidir; çakışan satır bir kez sayılır. Düzeltme
   aralıkları yalnız bu değerlendirmede okunur, seçime geri beslenmez.
2. Satırın sahibi, aynı dosyada onu içeren en iç graf düğümüdür (iş 1 aday kümesinin
   `start`/`end`/`depth` alanları; `own_tokens` birimiyle tutarlı). Satır, sahibi
   seçildiyse kapsanmıştır.
3. Üç düzey: satır (kapsanan değişen satır / değişen satır), aralık (bütün satırları
   kapsanan aralık / aralık), örnek (en az bir aralık kapsandı; bütün aralıklar
   kapsandı). Boş seçimin kapsaması 0'dır ve paydada kalır.
4. Kapsama `aegis/evidence_eval.py` ile hesaplanır (iş 6 ile aynı kod). Tutarlılık
   denetimi: v1 `final`, `topk` ve `direct_v2` kapsama sayıları iş 6
   `coverage.tsv`'sindekiyle aynı olmalıdır, değilse ölçüm durur.

## Değerlendirilen seçimler
- `v2`, `v2a` (τ yüzdeliği {tau_list}) ve `v2b` (τ kullanmaz): iş 7
  (`data/results/evidence_select_v2/`), her koşunun `final` seçimi. `v2` = keskin
  benzerlik + önce tohumlar (ana), `v2a` = yalnız keskin benzerlik, `v2b` = yalnız
  önce tohumlar.
- `v1`: iş 3 `final` (`data/results/evidence_select/`).
- `topk`: iş 5 embedding top-k (`data/results/evidence_baselines/`).
- Her yöntem iki kolda (`taint`, `loc`) ve B ∈ {{{budgets}}} bütçelerinde.
- Referans `direct_v2`: iş 6'daki gibi (`context` satır aralıkları); karşılaştırmaya ve
  hipotezlere girmez.
- `loc` kolunun tohumları değişen aralıkların en iç düğümleridir (lokalizasyon
  bilgisi); bu kolun kapsaması iş 6'daki gibi tutarlılık denetimi niteliğindedir ve
  öyle raporlanır. Bilgi taşıyan karşılaştırma `taint` kolu ve top-k'dır.

## Eşleşmiş karşılaştırma
Aynı örnek, kol ve bütçede iki yöntemin kapsanan satır sayısı karşılaştırılır
(aynı örnekte payda aynıdır): kazanma / eşitlik / kaybetme. Eşitlikler atılır; kesin
işaret testi: n = kazanma + kaybetme, X ~ Bin(n, 1/2), iki yönlü
p = min(1, 2 · P(X <= min(kazanma, kaybetme))); n = 0 ise p = 1. Çiftler: her iş 7
koşu anahtarı ({run_keys}) `v1`'e ve `topk`'ya karşı, iki kolda, üç bütçede.

## İkincil ölçütler
- Bütün yöntem x τ x kol x bütçe için satır, aralık, örnek kapsaması (pay/payda).
- Boş seçim sayısı, bütçe kullanımı (kullanılan maliyet / (örnek sayısı · B)), seçilen
  birim sayısı ve ortanca birim boyu (token).
- Süre ölçülmez (v2 için tamsayı programlama kapsam dışı).
- Her oran pay/payda olarak yazılır.

## Kayıtlı hipotezler
Hepsi B=6 000, 32 örnek, eşleşmiş satır kapsaması; v2 = ana ayar (τ yüzdeliği {main_q}).

{hypotheses}

## Karar kuralları
- H5, H6, H7: "daha çok örnekte üstündür" = kazanma > kaybetme (H1 ile aynı kural;
  H5'te v2 `final`'a karşı `topk`, H6 ve H7'de v1 `final`). Kesin işaret testinin p'si
  raporlanır, karara girmez.
- Paydalar her satırda yazılır; beklenen paydadan (32) sapma raporlanır.
"""


def criteria_text() -> str:
    return CRITERIA.format(
        tau_qs=", ".join(map(str, V2.TAU_QS)),
        tau_list="/".join(map(str, V2.TAU_QS)),
        main_q=V2.MAIN_TAU_Q,
        share=V2.FORCED_SHARE,
        budgets=", ".join(f"{b:,}".replace(",", " ") for b in ES.BUDGETS),
        run_keys=", ".join(f"{v}" + (f"@{q}" if q else "") for v, q in RUN_KEYS),
        hypotheses="\n\n".join(f"**{h}** {t}" for h, t in HYPOTHESES))


# ------------------------------------------------------------------ girdi denetimleri
def read_select_v2(sdir: Path, sha: dict, xsha: dict, tok_sha: str, vids: list,
                   by_vid: dict) -> tuple:
    """Denetim 12. ((vid, arm, B, variant, tau_q) -> runs satırı, -> final [(düğüm, maliyet)],
    dosya sha'ları)."""
    files = {k: sdir / f"{k}.tsv" for k in ("meta", "runs", "selections")}
    for f in files.values():
        if not f.is_file():
            raise InputError(f"dosya yok: {f}")
    code = V2S.CODE_SHAS + (("script_sha256", V2S.__file__),)
    meta = read_meta(files["meta"], ("n_runs", "tokenizer_sha256", "run_keys")
                     + tuple(k for k, _ in code), "iş 7")
    for k, v in EVS._input_sha_keys(sha).items():
        expect(f"iş 7 {k}", meta.get(k), v)
    for k in ("seeds_taint", "seeds_loc"):
        expect(f"iş 7 {k}_sha256", meta.get(f"{k}_sha256"), xsha[k])
    expect("iş 7 tokenizer_sha256", meta["tokenizer_sha256"], tok_sha)
    EVS.check_code(meta, code, "iş 7")
    expect("iş 7 run_keys", meta["run_keys"], ",".join(f"{v}:{q}" for v, q in RUN_KEYS))
    tables = {}
    for name, cols in (("runs", V2S.RUN_COLUMNS), ("selections", V2S.SELECTION_COLUMNS)):
        header, rows = read_tsv(files[name])
        if tuple(header) != tuple(cols):
            raise InputError(f"iş 7 {name}.tsv başlığı beklenmiyor: {header}")
        tables[name] = rows
    expect("iş 7 n_runs", meta["n_runs"], len(tables["runs"]))
    want = {(v, a, str(b)) + rk for v in vids for a in ES.ARMS for b in ES.BUDGETS
            for rk in RUN_KEYS}
    runs = {(r["vuln_id"], r["arm"], r["budget"], r["variant"], r["tau_q"]): r
            for r in tables["runs"]}
    if set(runs) != want or len(runs) != len(tables["runs"]):
        raise InputError("iş 7 koşu kümesi örnek x kol x bütçe x (variant, tau_q) değil")
    steps: dict = {}
    for r in tables["selections"]:
        k = (r["vuln_id"], r["arm"], r["budget"], r["variant"], r["tau_q"])
        if k not in runs or r["algo"] not in ES.ALGOS:
            raise InputError(f"iş 7 selections.tsv'de bilinmeyen koşu: {k} {r['algo']}")
        steps.setdefault((k, r["algo"]), []).append(r)
    final: dict = {}
    for k, run in runs.items():
        expect(f"iş 7 {k} n_nodes", run["n_nodes"], len(by_vid[k[0]]))
        if run["final"] not in ES.ALGOS:
            raise InputError(f"iş 7 {k}: final {run['final']!r}")
        for algo in ES.ALGOS:
            rs = steps.get((k, algo), [])
            if [int(r["step"]) for r in rs] != list(range(1, len(rs) + 1)):
                raise InputError(f"iş 7 selections.tsv adımları sıralı değil: {k} {algo}")
            flag = str(int(algo == run["final"]))
            if any(r["final"] != flag for r in rs):
                raise InputError(f"iş 7 {k} {algo}: final sütunu runs.tsv ile tutarsız")
            EVS.check_nodes("iş 7", k[0], [r["node_id"] for r in rs], by_vid)
        fin = [(r["node_id"], int(r["cost"])) for r in steps.get((k, run["final"]), [])]
        expect(f"iş 7 {k} n_final", run["n_final"], len(fin))
        expect(f"iş 7 {k} cost_final", run["cost_final"], sum(c for _, c in fin))
        final[k] = fin
    fsha = {f"select_v2_{k}_sha256": sha256_bytes(f.read_bytes()) for k, f in files.items()}
    return runs, final, fsha


def check_v1_eval(edir: Path, cov: dict, mine: dict, vids: list) -> dict:
    """Denetim 15. iş 6 meta sha'ları ve v1/topk/direct_v2 kapsama sayıları aynı."""
    files = {k: edir / f"{k}.tsv" for k in ("meta", "coverage")}
    for f in files.values():
        if not f.is_file():
            raise InputError(f"dosya yok: {f}")
    meta = read_meta(files["meta"], V1_EVAL_META, "iş 6")
    for k in V1_EVAL_META:
        expect(f"iş 6 {k}", meta[k], mine[k])
    header, rows = read_tsv(files["coverage"])
    if tuple(header) != EVS.COVERAGE_COLUMNS:
        raise InputError(f"iş 6 coverage.tsv başlığı beklenmiyor: {header}")
    old = {(r["vuln_id"], r["arm"], r["budget"], r["method"]): r for r in rows}
    for m6, m in V1_EVAL_METHODS:
        keys = ([(v, REF_ARM, "", m6, (v, REF_ARM, "", m, "")) for v in vids]
                if m == REFERENCE else
                [(v, a, str(b), m6, (v, a, str(b), m, "")) for v in vids for a in ES.ARMS
                 for b in ES.BUDGETS])
        for *k6, k in keys:
            r = old.get(tuple(k6))
            if r is None:
                raise InputError(f"iş 6 coverage.tsv'de satır yok: {tuple(k6)}")
            c = cov[k]
            got = tuple(str(getattr(c, f)) for f in COUNT_FIELDS)
            if tuple(r[f] for f in COUNT_FIELDS) != got:
                raise InputError(f"iş 6 coverage.tsv kapsaması farklı: {tuple(k6)} "
                                 f"{tuple(r[f] for f in COUNT_FIELDS)} != {got}")
    return {f"v1_eval_{k}_sha256": sha256_bytes(f.read_bytes()) for k, f in files.items()}


# ------------------------------------------------------------------ ölçüm
def method_selections(vids, sel, sel_runs, b_runs, b_nodes, b_units, v2_final) -> dict:
    """(vid, arm, B, method, tau_q) -> (düğümler, birim maliyetleri, maliyet, note)."""
    out = {}
    for vid in vids:
        for arm in ES.ARMS:
            for b in ES.BUDGETS:
                k = (vid, arm, str(b))
                rs = sel[k][sel_runs[k]["final"]]
                costs = [int(r["cost"]) for r in rs]
                out[k + (V1, "")] = ([r["node_id"] for r in rs], costs, sum(costs))
                bk = k + (TOPK,)
                out[k + (TOPK, "")] = (b_nodes[bk], b_units[bk], int(b_runs[bk]["cost"]))
                for rk in RUN_KEYS:
                    fin = v2_final[k + rk]
                    costs = [c for _, c in fin]
                    out[k + rk] = ([n for n, _ in fin], costs, sum(costs))
    return {k: (ns, costs, cost, "" if ns else NOTE_EMPTY)
            for k, (ns, costs, cost) in out.items()}


def coverage_table(vids, targets, msel, direct) -> tuple[list, dict]:
    """coverage.tsv satırları ve (vid, arm, B, method, tau_q) -> Coverage."""
    rows, cov = [], {}
    for vid in vids:
        tg = targets[vid]
        for arm in ES.ARMS:
            for b in ES.BUDGETS:
                for m, q in METHODS:
                    k = (vid, arm, str(b), m, q)
                    ns, units, cost, note = msel[k]
                    c = cov[k] = EV.node_coverage(tg, ns)
                    rows.append([vid, arm, b, m, q, note, len(set(ns)), len(units), cost,
                                 c.lines_covered, c.lines_total, c.ranges_covered,
                                 c.ranges_total, c.sample_any, c.sample_all])
        ctx, tokens = direct[vid]
        c = cov[(vid, REF_ARM, "", REFERENCE, "")] = EV.span_coverage(tg, ctx)
        rows.append([vid, REF_ARM, "", REFERENCE, "", "", "", len(ctx), tokens,
                     c.lines_covered, c.lines_total, c.ranges_covered, c.ranges_total,
                     c.sample_any, c.sample_all])
    return rows, cov


def by_method(cov: dict, arm: str, b, m: str, q: str) -> dict:
    return {k[0]: c for k, c in cov.items() if k[1:] == (arm, str(b), m, q)}


def paired_table(cov: dict) -> tuple[list, dict]:
    rows, res = [], {}
    for m, q in RUN_KEYS:
        for ref in REFS:
            for arm in ES.ARMS:
                for b in ES.BUDGETS:
                    p = EV.paired(by_method(cov, arm, b, m, q), by_method(cov, arm, b, ref, ""))
                    res[(m, q, ref, arm, b)] = p
                    rows.append([m, q, ref, arm, b, p.n, p.wins, p.ties, p.losses, p.n_test,
                                 EV.fmt(float(p.p)), f"{p.p.numerator}/{p.p.denominator}"])
    return rows, res


def hypothesis_table(pres: dict, n_samples: int) -> list:
    rows = []
    m, q = MAIN
    for h, arm, ref in H_SPECS:
        p = pres[(m, q, ref, arm, H_BUDGET)]
        head = [h, arm, H_BUDGET, m, q, ref]
        rows.append(head + ["n", p.n, n_samples, ""])
        rows.extend(head + [qty, v, p.n, ""] for qty, v in
                    (("wins", p.wins), ("ties", p.ties), ("losses", p.losses)))
        rows.append(head + ["n_test", p.n_test, p.n, ""])
        rows.append(head + ["p", p.p.numerator, p.p.denominator, EV.fmt(float(p.p))])
        rows.append(head + ["verdict", "", "", EV.verdict_more_wins(p)])
    return rows


def summary_table(vids, n_nodes, msel, cov, direct) -> list:
    out = []

    def count(key, num, den):
        out.append(["ALL", key, num, den, ""])

    for m, q in METHODS:
        for arm in ES.ARMS:
            for b in ES.BUDGETS:
                tag = f"m={m};tau={q};arm={arm};B={b}"
                ks = [(v, arm, str(b), m, q) for v in vids]
                cs = [cov[k] for k in ks]
                sels = [msel[k] for k in ks]
                count(f"lines;{tag}", sum(c.lines_covered for c in cs),
                      sum(c.lines_total for c in cs))
                count(f"ranges;{tag}", sum(c.ranges_covered for c in cs),
                      sum(c.ranges_total for c in cs))
                count(f"sample_any;{tag}", sum(c.sample_any for c in cs), len(cs))
                count(f"sample_all;{tag}", sum(c.sample_all for c in cs), len(cs))
                count(f"empty;{tag}", sum(s[3] == NOTE_EMPTY for s in sels), len(cs))
                count(f"cost;{tag}", sum(s[2] for s in sels), len(cs) * b)
                count(f"units;{tag}", sum(len(s[1]) for s in sels), len(cs))
                count(f"nodes;{tag}", sum(len(set(s[0])) for s in sels),
                      sum(n_nodes[v] for v in vids))
                units = [u for s in sels for u in s[1]]
                out.append(["ALL", f"unit_size_median;{tag}", "", len(units),
                            EV.fmt(EV.median(units) if units else None)])
    cs = [cov[(v, REF_ARM, "", REFERENCE, "")] for v in vids]
    tag = f"m={REFERENCE};arm={REF_ARM}"
    count(f"lines;{tag}", sum(c.lines_covered for c in cs), sum(c.lines_total for c in cs))
    count(f"ranges;{tag}", sum(c.ranges_covered for c in cs), sum(c.ranges_total for c in cs))
    count(f"sample_any;{tag}", sum(c.sample_any for c in cs), len(cs))
    count(f"sample_all;{tag}", sum(c.sample_all for c in cs), len(cs))
    return out


# ------------------------------------------------------------------ ana akış
def main(argv: Optional[Sequence[str]] = None,
         expected_tokenizer_sha: str = BC.TOKENIZER_SHA256,
         expected_coverage_sha: str = BEC.COVERAGE_SHA256,
         expected_prompts_sha: str = EVS.DIRECT_V2_SHA256) -> int:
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
    ap.add_argument("--select-v2", type=Path, default=res_dir / "evidence_select_v2")
    ap.add_argument("--baselines", type=Path, default=res_dir / "evidence_baselines")
    ap.add_argument("--coverage", type=Path,
                    default=res_dir / "codegraph_audit_v2" / "coverage.tsv")
    ap.add_argument("--prompts", type=Path, default=data / "prompts" / "baseline_direct_v2.jsonl")
    ap.add_argument("--v1-eval", type=Path, default=res_dir / "evidence_eval")
    ap.add_argument("--out", type=Path, default=res_dir / "evidence_eval_v2")
    ap.add_argument("--criteria-only", action="store_true",
                    help="yalnız CRITERIA.md'yi yaz (girdi okunmaz)")
    ap.add_argument("--force", action="store_true",
                    help="farklı içerikli ya da eksik CRITERIA.md'ye rağmen yaz")
    args = ap.parse_args(argv)

    crit = criteria_text().encode("utf-8")
    crit_path = args.out / "CRITERIA.md"
    try:
        EVS.check_criteria(crit_path, crit, args.force, must_exist=not args.criteria_only)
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
            vids, by_vid, _vectors, sha, tok_sha = SE.load_inputs(args, expected_tokenizer_sha)
            _smeta, sel_runs, sel_sha = IPS.check_select(args.select, sha, tok_sha)
            cmeta, seeds, _paths, _graphs, xsha = SB.load_extra(args, by_vid, sha)
            sel, sel_file_sha = EVS.read_select(args.select, sel_runs, vids, by_vid)
            v2_runs, v2_final, v2_sha = read_select_v2(args.select_v2, sha, xsha, tok_sha,
                                                       vids, by_vid)
            b_runs, b_nodes, b_units, b_sha = EVS.read_baselines(
                args.baselines, sha, xsha, tok_sha, cmeta, vids, by_vid)
            targets, cov_sha = EVS.read_coverage(args.coverage, expected_coverage_sha, cmeta,
                                                 by_vid, seeds["loc"])
            direct, prompts_sha = EVS.read_direct(args.prompts, expected_prompts_sha, vids)
            msel = method_selections(vids, sel, sel_runs, b_runs, b_nodes, b_units, v2_final)
            crows, cov = coverage_table(vids, targets, msel, direct)
            mine = {"coverage_sha256": cov_sha, "prompts_sha256": prompts_sha,
                    "select_selections_sha256": sel_file_sha, **sel_sha, **b_sha,
                    "tokenizer_sha256": tok_sha,
                    "evidence_eval_sha256": sha256_bytes(Path(EV.__file__).read_bytes())}
            v1e_sha = check_v1_eval(args.v1_eval, cov, mine, vids)
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as e:
            if isinstance(e, (ES.SelectError, SB.EB.BaselineError, SB.EC.SeedMismatch,
                              InputError, EV.EvalError)):
                raise
            raise InputError(f"girdi alanı eksik ya da yanlış türde: {e!r}") from e
    except (InputError, ES.SelectError, SB.EB.BaselineError, SB.EC.SeedMismatch,
            EV.EvalError) as e:
        print(f"HATA: {e}", file=sys.stderr)
        return 2

    prows, pres = paired_table(cov)
    hrows = hypothesis_table(pres, len(vids))
    srows = summary_table(vids, {v: len(by_vid[v]) for v in vids}, msel, cov, direct)

    meta = EVS._input_sha_keys(sha)
    meta.update({f"{k}_sha256": v for k, v in xsha.items()})
    meta.update(mine)
    meta.update({**v2_sha, **v1e_sha})
    meta.update({
        "codegraph_sha256": cmeta["codegraph_sha256"],
        "criteria_sha256": sha256_bytes(crit),
        "evidence_select_sha256": sha256_bytes(Path(ES.__file__).read_bytes()),
        "evidence_select_v2_sha256": sha256_bytes(Path(V2.__file__).read_bytes()),
        "evidence_baselines_sha256": sha256_bytes(Path(SB.EB.__file__).read_bytes()),
        "select_script_sha256": sha256_bytes(Path(SE.__file__).read_bytes()),
        "select_v2_script_sha256": sha256_bytes(Path(V2S.__file__).read_bytes()),
        "baselines_script_sha256": sha256_bytes(Path(SB.__file__).read_bytes()),
        "eval_script_sha256": sha256_bytes(Path(EVS.__file__).read_bytes()),
        "script_sha256": sha256_bytes(Path(__file__).read_bytes()),
        "python_version": platform.python_version(),
        "numpy_version": np.__version__,
        "exploratory": "1",
        "methods": ",".join(f"{m}:{q}" for m, q in METHODS),
        "reference": REFERENCE,
        "pairs": ",".join(f"{m}:{q}>{r}" for m, q in RUN_KEYS for r in REFS),
        "main": f"{MAIN[0]}:{MAIN[1]}",
        "hypotheses": ",".join(f"{h}:{arm}:{MAIN[0]}:{MAIN[1]}>{ref}"
                               for h, arm, ref in H_SPECS),
        "hypothesis_budget": H_BUDGET,
        "decision": "wins>losses;p_reported_not_used",
        "arms": ",".join(ES.ARMS),
        "budgets": ",".join(map(str, ES.BUDGETS)),
        "owner": "innermost_node_max_depth",
        "sign_test": "exact_binomial_two_sided_ties_dropped",
        "n_samples": len(vids),
        "n_ranges": sum(len(t.ranges) for t in targets.values()),
        "n_lines": sum(len(t.lines) for t in targets.values()),
        "n_v2_runs": len(v2_runs),
        "n_coverage_rows": len(crows),
    })

    args.out.mkdir(parents=True, exist_ok=True)
    if args.force:
        write_atomic(crit_path, crit)
    write_atomic(args.out / "coverage.tsv", table_tsv(COVERAGE_COLUMNS, crows))
    write_atomic(args.out / "paired.tsv", table_tsv(PAIRED_COLUMNS, prows))
    write_atomic(args.out / "hypotheses.tsv", table_tsv(HYPOTHESIS_COLUMNS, hrows))
    write_atomic(args.out / "summary.tsv", table_tsv(SUMMARY_COLUMNS, srows))
    write_atomic(args.out / "meta.tsv", MT.meta_tsv(meta))
    verdicts = {r[0]: r[-1] for r in hrows if r[6] == "verdict"}
    print(f"{len(vids)} örnek, {meta['n_ranges']} aralık, {meta['n_lines']} satır, "
          f"{len(crows)} kapsama satırı -> {args.out}")
    print("  " + ", ".join(f"{h} {v}" for h, v in sorted(verdicts.items())))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
