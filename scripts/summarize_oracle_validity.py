"""Oracle geçerlilik deneyinin özetini üretir: plan 6.3.1 iş 5 (ana taraf, konteyner yok).

Girdi: iş 4 ham verisi (data/oracle_validity/raw/, raw_ek58438/), dondurulmuş
CRITERIA.md ve EK_58438.md, yama dizinleri (gold, noop, sahte, partial), hunk_labels.tsv ve
data/export/export.jsonl (A kararındaki sözdizimi denetimi; git dışı, --export ile verilir).
Çıktı (--out, varsayılan data/results/oracle_validity/):
  patches.tsv      97 yama: grup, vid, hunk, etiket, yalniz_identity, sha, A kararı, B sınıfı
                   ve pgs (r1; gold/noop r1–r3), huni basamağı, yakalandı
  funnel.tsv       CRITERIA 3. bölüm: N, A'da elenen (karar karar), A-plausible, B'de elenen,
                   D, C, C/D; eksik için örnek düzeyi ek satırlar
  integrity_b.tsv  157 B işinin tür × tekrar × sınıf dökümü (A'dan bağımsız)
  hypotheses.tsv   N1–N5: pay, payda, karar, sapma kaynağı, not (N5 koşulları alt satırda)
  ek_58438.tsv     EK_58438.md 5. bölüm: 9 yama, ana ve ek değerler yan yana, durum
  meta.tsv         girdi ve kod sha'ları, sayılar, uygulama kararları

Kurallar (STATUS.md iş 5 kartı ve Kararlar 2026-11-22 (a)–(d)):
  A kararı scripts/ingest_evals.py::decide() ile (yeniden kullanım, kopya değil; eval.log ve
  export.jsonl'den static_import_error). B sınıfı scripts/stage_oracle_validity.py::classify_b
  ile; raw/status.tsv ile aynı olmalı. B JSON'larından yalnız apply_ok, pgs, n_defended,
  n_accepted, infra_ids, variants[].variant_id ve variants[].outcome okunur (`tail` okunmaz).
  Hesaplar aegis/oracle_validity_summary.py'de.

Girdi denetimi (biri tutmazsa çıkış 2, hiçbir çıktı yazılmaz):
  CRITERIA.md sha'sı dondurulmuş değer; yama dizinleri stage_oracle_validity.load_all
  denetiminden geçer (gold/noop sha256.txt, sahte/partial manifest, dört grup CRITERIA'da);
  her yamanın sha'sı CRITERIA tablo 1–4'teki değer, sahte yalniz_identity tablo 3'teki;
  hunk_labels.tsv'nin sha'sı CRITERIA'da ve etiketleri CRITERIA 5. bölüm listesiyle aynı;
  raw/meta.tsv'de criteria_sha256 = criteria_sha256_son = dondurulmuş değer, dizin sha'ları
  ve jobs_A/jobs_B sha'ları tutarlı; jobs_A.txt ve jobs_B.tsv yamalardan yeniden üretilen
  hâliyle bayt bayt aynı; 97 eval.json (+ eval.log) ve 157 r<k>.json, fazlası yok; status.tsv
  B satırları classify_b ile aynı; EK_58438.md sha'sı 99d738f'deki değer, tablosu CRITERIA
  sha'larıyla ve raw_ek58438/sha256.txt ile aynı, exclusion_sha256.txt kayıtlı değer, 9/9 ek
  eval.json var; eval.json alan türleri (apply_ok/plausible bool, rc int, notes str ya da null);
  B ok kayıtlarında n_defended/n_accepted tamsayı; hesaplardaki veri kaynaklı ValueError.
Ortam hatası (çıkış 3, hiçbir çıktı yazılmaz): scripts modülleri yüklenemedi, export.jsonl yok,
  okuma OSError'u, beklenmeyen istisna. Yazma küme olarak atomiktir (geçici dizin, sonra yer
  değiştirme); yazma OSError'unda da 3, geçici dizin silinir, önceki çıktı yerinde kalır.
Konsol özeti UTF-8 bayt olarak yazılır (cp1252 konsolda da çıkış 0).

DB açılmaz (CRITERIA 1. bölüm). Zaman damgası ve makine yolu yazılmaz; sıra sabit, LF;
aynı girdiyle iki koşu bayt bayt aynıdır.

Kullanım (worktree'de export.jsonl yoksa ana kopyadakini verin):
    .venv/Scripts/python.exe scripts/summarize_oracle_validity.py [--export <export.jsonl>]
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shutil
import sys
import traceback
from pathlib import Path
from typing import Optional, Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import oracle_validity_summary as S  # noqa: E402
from aegis.oracle_validity import EnvError, InputError, sha256  # noqa: E402


def _load(name: str):
    """scripts/<name>.py'yi modül olarak yükler (yeniden kullanım; kopya yok). Hata: EnvError."""
    path = ROOT / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"_ovsum_{name}", path)
    if spec is None or spec.loader is None:
        raise EnvError(f"{name}.py yüklenemedi: modül tanımı yok")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod  # dataclass, modülü sys.modules'ta arar
    try:
        spec.loader.exec_module(mod)
    except Exception as e:                         # içe aktarma ortam sorunu: çıkış 3
        sys.modules.pop(spec.name, None)
        raise EnvError(f"{name}.py yüklenemedi: {type(e).__name__}: {e}") from e
    return mod


IE = None   # scripts/ingest_evals.py (decide, static_import_error, ...); load_modules()
SO = None   # scripts/stage_oracle_validity.py (load_all, classify_b, ...); load_modules()


def load_modules() -> None:
    global IE, SO
    if IE is None:
        IE = _load("ingest_evals")
    if SO is None:
        SO = _load("stage_oracle_validity")

# Ölçümden önce dondurulmuş değerler (CRITERIA.md: 232a479; EK_58438.md: 99d738f).
CRITERIA_SHA256 = "ca1e3a9564c1dbc6f0b81cca688ca812faa5a2337d7da888cbe1a11bb3ceb3de"
EK_SHA256 = "0c093b4c3753feb0771863d950f35a3e77b56b401685c9ca3737a3dc8768edad"
EK_EXCLUSION_SHA256 = "da73b65bb035ecbd8f57f39cf12723f718d854e5a22e924cb64040f141e95134"
EXPECT_CASES = 15
EXPECT_A = 97
EXPECT_B = 157
OUTPUTS = ("patches.tsv", "funnel.tsv", "integrity_b.tsv", "hypotheses.tsv", "ek_58438.tsv",
           "meta.tsv")
STATUS_COLUMNS = ("asama", "ajan", "vid", "tur", "tekrar", "rc", "durum", "sinif", "apply_ok",
                  "n_infra", "pgs", "neden")
LABEL_COLUMNS = ("vid", "hunk_no", "path", "old_start", "etiket", "gerekce", "onay")
CODE_FILES = ("aegis/oracle_validity_summary.py", "scripts/summarize_oracle_validity.py",
              "scripts/ingest_evals.py", "scripts/stage_oracle_validity.py",
              "aegis/oracle_validity.py", "aegis/edits.py")
EK_TABLE_HEADER = ("Grup", "Hunk", "Yama sha256")
SHA_RE = re.compile(r"[0-9a-f]{64}\Z")
DECISIONS_TEXT = (
    ("karar_a", "decide()'ın ürettiği apply_fail/fail_timeout kendi adıyla A'da elenen; "
                "edit_apply_fail bu deneyde oluşamaz (0) (Kararlar 2026-11-22 (a))"),
    ("karar_b", "gold/noop huni ve patches.tsv huni/yakalandı r1 kaydıyla; r2/r3 yalnız N5 "
                "kararlılığında (Kararlar 2026-11-22 (b))"),
    ("karar_c", "N5 sapma kaynağı mekanik; kayıtlı 58438 teşhisi ayrı not sütununda "
                "(Kararlar 2026-11-22 (c))"),
    ("not_funnel_sozdizimi", "funnel.tsv A_elenen_sozdizimi_denetlenemedi: A'da elenen ve "
                             "sözdizimi denetimi kurulamayan (kurulamadi/export_kaydi_yok) yama; "
                             "bunlarda fail_import sayısı alt sınırdır"),
    ("ek_gunluk_denetimi", "EK_58438.md 5. bölümdeki deselect günlük koşulu betikte "
                           "denetlenmez (fonksiyonel pytest günlükleri git dışı); ana oturum "
                           "denetimi 9/9 '4 deselected' (STATUS.md)"),
)

# --- okuma yardımcıları -----------------------------------------------------------------


def _read_lf(path: Path, label: str) -> str:
    if not path.is_file():
        raise InputError(f"{label} yok: {path.name}")
    raw = path.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise InputError(f"{label} UTF-8 değil: {e}") from e
    if not text.endswith("\n") or "\r" in text:
        raise InputError(f"{label} LF ile bitmiyor ya da CR içeriyor")
    return text


def _tsv_rows(path: Path, columns: Sequence[str], label: str) -> list[dict[str, str]]:
    return SO._read_manifest(path, columns, label)[1]


def md_tables(text: str) -> dict[str, list[list[str]]]:
    """Markdown: başlık (### / ##) -> o başlık altındaki tablo satırları (ayraç hariç;
    ilk satır tablo başlığı). Hücrelerdeki ` işaretleri ve ** kaldırılır."""
    out: dict[str, list[list[str]]] = {}
    head = ""
    for line in text.split("\n"):
        if line.startswith("#"):
            head = line.lstrip("#").strip()
            continue
        if not line.startswith("|"):
            continue
        cells = [c.strip().replace("`", "").replace("**", "") for c in line.strip().strip("|").split("|")]
        if all(set(c) <= set("-:") and c for c in cells):
            continue
        out.setdefault(head, []).append(cells)
    return out


def _table(tables: dict[str, list[list[str]]], prefix: str, header: Sequence[str],
           label: str) -> list[list[str]]:
    hits = [k for k in tables if k.startswith(prefix) or (prefix.startswith("*") and prefix[1:] in k)]
    if len(hits) != 1:
        raise InputError(f"{label}: '{prefix.lstrip('*')}' tablosu {len(hits)} kez bulundu")
    rows = tables[hits[0]]
    if tuple(rows[0]) != tuple(header):
        raise InputError(f"{label}: '{hits[0]}' tablo başlığı beklenen değil: {rows[0]!r}")
    for r in rows[1:]:
        if len(r) != len(header):
            raise InputError(f"{label}: '{hits[0]}' satırında {len(r)} hücre: {r!r}")
    return rows[1:]


def criteria_tables(text: str):
    """CRITERIA tablo 1–4 ve 5. bölüm listesi: (yama sha'ları, sahte yalniz_identity, hunk'lar)."""
    t = md_tables(text)
    shas: dict[tuple[str, str, int], str] = {}

    def put(key, sha):
        if key in shas:
            raise InputError(f"CRITERIA: {key} iki kez")
        if not SHA_RE.match(sha):
            raise InputError(f"CRITERIA: {key} sha biçimsiz: {sha!r}")
        shas[key] = sha

    for r in _table(t, "Tablo 1", ("vid", "Dosya", "SHA-256"), "CRITERIA"):
        put(("gold", r[0], 0), r[2])
    for r in _table(t, "Tablo 2", ("vid", "Dokunulan ilk dosya", "SHA-256"), "CRITERIA"):
        put(("noop", r[0], 0), r[2])
    ident: dict[str, int] = {}
    for r in _table(t, "Tablo 3", ("vid", "dosya_sayisi", "hunk_sayisi", "eklenen", "silinen",
                                   "yalniz_identity", "SHA-256"), "CRITERIA"):
        put(("sahte", r[0], 0), r[6])
        if r[5] not in ("0", "1"):
            raise InputError(f"CRITERIA: sahte {r[0]} yalniz_identity biçimsiz: {r[5]!r}")
        ident[r[0]] = int(r[5])
    for r in _table(t, "Tablo 4", ("vid", "hunk_no", "path", "old_start", "etiket", "durum",
                                   "Dosya", "SHA-256"), "CRITERIA"):
        if r[5] == "uretildi":
            put(("eksik", r[0], _toint(r[1], "CRITERIA tablo 4 hunk_no")), r[7])
    hunks: dict[tuple[str, int], tuple[str, ...]] = {}
    for r in _table(t, "*eksiksiz dondurulmuş listesi", ("vid", "hunk_no", "path", "old_start",
                                                          "etiket", "kismi_yama", "onay"), "CRITERIA"):
        key = (r[0], _toint(r[1], "CRITERIA 5. bölüm hunk_no"))
        if key in hunks:
            raise InputError(f"CRITERIA 5. bölüm: {key} iki kez")
        hunks[key] = (r[2], r[3], r[4], r[6])
    return shas, ident, hunks


def _toint(v: str, label: str) -> int:
    try:
        n = int(v)
    except ValueError as e:
        raise InputError(f"{label}: tamsayı değil: {v!r}") from e
    if str(n) != v:
        raise InputError(f"{label}: tamsayı biçimsiz: {v!r}")
    return n


def _kv(path: Path, label: str) -> dict[str, str]:
    rows = _tsv_rows(path, ("anahtar", "deger"), label)
    out: dict[str, str] = {}
    for r in rows:
        if r["anahtar"] in out:
            raise InputError(f"{label}: {r['anahtar']} iki kez")
        out[r["anahtar"]] = r["deger"]
    return out


def _json_obj(path: Path, label: str) -> dict:
    try:
        rec = json.loads(path.read_bytes().decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise InputError(f"{label}: JSON okunamadı: {type(e).__name__}: {e}") from e
    if not isinstance(rec, dict):
        raise InputError(f"{label}: JSON sözlük değil")
    return rec


def _int(v) -> Optional[int]:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def b_run(path: Path) -> S.BRun:
    """Aşama B kaydı: classify_b (stage_oracle_validity) ve izinli alanlar. `tail` okunmaz."""
    sinif, apply_ok, n_infra, pgs_cell, neden = SO.classify_b(path)
    try:
        rec = json.loads(path.read_bytes().decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        rec = None
    if not isinstance(rec, dict):
        return S.BRun(sinif, apply_ok, n_infra, pgs_cell, neden)
    pgs = rec.get("pgs")
    pgs = float(pgs) if isinstance(pgs, (int, float)) and not isinstance(pgs, bool) else None
    variants: Optional[dict[str, str]] = {}
    raw = rec.get("variants")
    if not isinstance(raw, list):
        variants = None
    else:
        for v in raw:
            vid_ = v.get("variant_id") if isinstance(v, dict) else None
            out = v.get("outcome") if isinstance(v, dict) else None
            if not isinstance(vid_, str) or not isinstance(out, str) or vid_ in variants:
                variants = None
                break
            variants[vid_] = out
    nd, na = _int(rec.get("n_defended")), _int(rec.get("n_accepted"))
    if sinif == "ok" and (nd is None or na is None):
        # classify_b alanlar yokken ok diyebilir; N2 bunları okur, sessiz düşüş olmasın.
        raise InputError(f"{path.parent.parent.name}/{path.parent.name}/{path.name}: ok sınıfında "
                         f"n_defended/n_accepted yok ya da tamsayı değil")
    return S.BRun(sinif, apply_ok, n_infra, pgs_cell, neden, pgs, nd, na, variants)


EVAL_TYPES = (("apply_ok", (bool,)), ("plausible", (bool,)), ("functional_rc", (int,)),
              ("exploit_rc", (int,)), ("notes", (str,)))


def check_eval_types(ev: dict, label: str) -> None:
    """decide()'ın okuduğu alanlar: anahtar mevcut ve bool/int/str ya da null (bool, int sayılmaz)."""
    for key, types in EVAL_TYPES:
        if key not in ev:
            raise InputError(f"{label}: {key} alanı yok")
        v = ev[key]
        if v is None:
            continue
        if not isinstance(v, types) or (types == (int,) and isinstance(v, bool)):
            raise InputError(f"{label}: {key} türü beklenen değil: {v!r}")


CRLF, LF = bytes((13, 10)), bytes((10,))


def _lf(path: Path) -> bytes:
    """Kod sha'sı checkout'un satır sonundan bağımsız olsun: CRLF -> LF."""
    return path.read_bytes().replace(CRLF, LF)


def _tree_digest(root: Path, rels: Sequence[str]) -> str:
    lines = "".join(f"{sha256((root / r).read_bytes())}  {r}\n" for r in sorted(rels))
    return sha256(lines.encode("utf-8"))


# --- denetim ve hesap -------------------------------------------------------------------


def build(data: Path, export_path: Path) -> dict[str, bytes]:
    """Bütün girdileri denetler ve çıktıların baytlarını döndürür; hiçbir şey yazmaz."""
    crit_path = data / "CRITERIA.md"
    if not crit_path.is_file():
        raise InputError("CRITERIA.md yok")
    crit_raw = crit_path.read_bytes()
    if sha256(crit_raw) != CRITERIA_SHA256:
        raise InputError(f"CRITERIA.md sha256 {sha256(crit_raw)} != dondurulmuş {CRITERIA_SHA256}")
    crit_text = crit_raw.decode("utf-8")
    st = SO.load_all(data, EXPECT_CASES, CRITERIA_SHA256)
    patches = sorted(st.patches, key=lambda p: (S.TYPES.index(p.tur), p.vid, p.hunk))

    # CRITERIA tablo 1–4 ve sahte yalniz_identity.
    shas, ident, hunks = criteria_tables(crit_text)
    got = {(p.tur, p.vid, p.hunk): p.sha for p in patches}
    if set(got) != set(shas):
        raise InputError(f"CRITERIA tablolarıyla yama kümesi farklı: tabloda olmayan "
                         f"{sorted(set(got) - set(shas))}, yaması olmayan {sorted(set(shas) - set(got))}")
    bad = sorted(k for k in got if got[k] != shas[k])
    if bad:
        raise InputError(f"yama sha'sı CRITERIA tablosundakinden farklı: {bad}")
    manifest_ident = {r["vid"]: r["yalniz_identity"] for r in
                      _tsv_rows(data / "sahte" / "manifest.tsv", SO.SAHTE_COLUMNS, "sahte")}
    if {v: str(i) for v, i in ident.items()} != manifest_ident:
        raise InputError("sahte yalniz_identity: manifest CRITERIA tablo 3'ten farklı")

    # Hunk etiketleri.
    lab_path = data / "hunk_labels.tsv"
    if not lab_path.is_file():
        raise InputError("hunk_labels.tsv yok")
    lab_sha = sha256(lab_path.read_bytes())
    if lab_sha not in crit_text:
        raise InputError(f"hunk_labels.tsv sha256 {lab_sha} CRITERIA'da yok")
    labels: dict[tuple[str, int], tuple[str, ...]] = {}
    for r in _tsv_rows(lab_path, LABEL_COLUMNS, "hunk_labels"):
        key = (r["vid"], _toint(r["hunk_no"], "hunk_labels hunk_no"))
        if key in labels:
            raise InputError(f"hunk_labels: {key} iki kez")
        labels[key] = (r["path"], r["old_start"], r["etiket"], r["onay"])
    if labels != hunks:
        diff = sorted(k for k in set(labels) | set(hunks) if labels.get(k) != hunks.get(k))
        raise InputError(f"hunk_labels.tsv CRITERIA 5. bölüm listesinden farklı: {diff}")
    bad = sorted(k for k, v in labels.items() if v[2] not in S.LABELS or v[3] != "onaylandi")
    if bad:
        raise InputError(f"hunk_labels: etiket küme dışı ya da onaysız: {bad}")
    missing = sorted((p.vid, p.hunk) for p in patches if p.tur == "eksik" and (p.vid, p.hunk) not in labels)
    if missing:
        raise InputError(f"etiketi olmayan kısmi yama: {missing}")

    # raw/meta.tsv ve iş listeleri.
    raw = data / "raw"
    meta = _kv(raw / "meta.tsv", "raw/meta.tsv")
    want = {"criteria_sha256": CRITERIA_SHA256, "criteria_sha256_son": CRITERIA_SHA256,
            **{f"index_sha256_{t}": st.index_sha[t] for t in S.TYPES},
            **{f"yama_{t}": str(sum(1 for p in patches if p.tur == t)) for t in S.TYPES},
            "is_A": str(EXPECT_A), "is_B": str(EXPECT_B)}
    jobs_a_raw = (raw / "jobs_A.txt").read_bytes() if (raw / "jobs_A.txt").is_file() else None
    jobs_b_raw = (raw / "jobs_B.tsv").read_bytes() if (raw / "jobs_B.tsv").is_file() else None
    if jobs_a_raw is None or jobs_b_raw is None:
        raise InputError("raw/jobs_A.txt ya da raw/jobs_B.tsv yok")
    want["jobs_A_sha256"] = sha256(jobs_a_raw)
    want["jobs_B_sha256"] = sha256(jobs_b_raw)
    bad = sorted(k for k, v in want.items() if meta.get(k) != v)
    if bad:
        raise InputError(f"raw/meta.tsv tutmuyor: {[(k, meta.get(k), want[k]) for k in bad]}")
    if jobs_a_raw != SO.jobs_a(patches) or jobs_b_raw != SO.jobs_b(patches):
        raise InputError("jobs_A.txt/jobs_B.tsv yamalardan yeniden üretilen hâlinden farklı")
    jobs_b = _tsv_rows(raw / "jobs_B.tsv", SO.B_COLUMNS, "jobs_B")
    if len(patches) != EXPECT_A or len(jobs_b) != EXPECT_B:
        raise InputError(f"iş sayısı A {len(patches)} (beklenen {EXPECT_A}), "
                         f"B {len(jobs_b)} (beklenen {EXPECT_B})")

    # Ham dosya kümeleri.
    want_a = {f"A/{p.agent}/{p.vid}/eval.json" for p in patches}
    found_a = {p.relative_to(raw).as_posix() for p in raw.glob("A/*/*/eval.json")}
    if found_a != want_a:
        raise InputError(f"raw/A eval.json kümesi farklı: eksik {sorted(want_a - found_a)}, "
                         f"fazla {sorted(found_a - want_a)}")
    no_log = sorted(r for r in want_a if not (raw / r).with_name("eval.log").is_file())
    if no_log:
        raise InputError(f"eval.log yok: {no_log}")
    want_b = {f"B/{r['ajan']}/{r['vid']}/r{r['tekrar']}.json" for r in jobs_b}
    found_b = {p.relative_to(raw).as_posix() for p in raw.glob("B/*/*/*.json")}
    if found_b != want_b:
        raise InputError(f"raw/B r<k>.json kümesi farklı: eksik {sorted(want_b - found_b)}, "
                         f"fazla {sorted(found_b - want_b)}")

    # B sınıfı: classify_b ve status.tsv.
    runs: dict[tuple[str, str, int], S.BRun] = {}
    for r in jobs_b:
        runs[(r["ajan"], r["vid"], _toint(r["tekrar"], "jobs_B tekrar"))] = b_run(raw / "B" / r["ajan"] / r["vid"]
                                                               / f"r{r['tekrar']}.json")
    status = _tsv_rows(raw / "status.tsv", STATUS_COLUMNS, "status.tsv")
    st_a = sorted((s["ajan"], s["vid"]) for s in status if s["asama"] == "A")
    if st_a != sorted((p.agent, p.vid) for p in patches):
        raise InputError("status.tsv A satırları iş listesinden farklı")
    st_b = {}
    for s in status:
        if s["asama"] == "B":
            key = (s["ajan"], s["vid"], _toint(s["tekrar"], "status.tsv tekrar"))
            if key in st_b:
                raise InputError(f"status.tsv: {key} iki kez")
            st_b[key] = (s["sinif"], s["apply_ok"], s["n_infra"], s["pgs"], s["neden"])
        elif s["asama"] != "A":
            raise InputError(f"status.tsv: aşama {s['asama']!r}")
    if set(st_b) != set(runs):
        raise InputError("status.tsv B satırları iş listesinden farklı")
    diff = sorted(k for k, b in runs.items()
                  if st_b[k] != (b.sinif, b.apply_ok, b.n_infra, b.pgs_cell, b.neden))
    if diff:
        raise InputError(f"classify_b status.tsv'den farklı: {diff}")

    # A kararı: decide() + eval.log + export.jsonl sözdizimi.
    if not export_path.is_file():
        raise EnvError(f"export.jsonl yok: {export_path.name} (--export ile verin)")
    try:
        export = IE.load_export(export_path)
    except (UnicodeDecodeError, ValueError, KeyError, TypeError) as e:
        raise InputError(f"export.jsonl okunamadı: {type(e).__name__}: {e}") from e
    rows: list[S.PatchRow] = []
    a_evals: dict[str, dict] = {}
    for p in patches:
        d = raw / "A" / p.agent / p.vid
        ev = _json_obj(d / "eval.json", f"A/{p.agent}/{p.vid}/eval.json")
        if ev.get("agent") != p.agent or ev.get("vuln_id") != p.vid:
            raise InputError(f"A/{p.agent}/{p.vid}/eval.json: agent/vuln_id tutmuyor")
        check_eval_types(ev, f"A/{p.agent}/{p.vid}/eval.json")
        if p.vid == S.EK_VID:
            a_evals[p.agent] = ev
        log_text = (d / "eval.log").read_text(encoding="utf-8", errors="replace")
        try:
            diff_text = p.data.decode("utf-8")
        except UnicodeDecodeError as e:
            raise InputError(f"{p.agent}/{p.vid}: yama UTF-8 değil") from e
        rec = export.get(p.vid)
        syn = IE.static_import_error(rec, diff_text)
        if rec is None:
            soz = "export_kaydi_yok"
        elif IE.patched_files(rec["files"], diff_text) is None:
            soz = "kurulamadi"
        else:
            soz = "hata" if syn else "yok"
        karar = IE.decide(ev, log_text, syn)
        if karar not in S.A_DECISIONS:
            raise InputError(f"{p.agent}/{p.vid}: decide() küme dışı karar {karar!r}")
        b = {k: runs[(p.agent, p.vid, k)] for k in range(1, SO.REPEATS[p.tur] + 1)}
        rows.append(S.PatchRow(
            p.tur, p.vid, p.hunk, p.sha,
            labels[(p.vid, p.hunk)][2] if p.tur == "eksik" else "-",
            ident[p.vid] if p.tur == "sahte" else None, karar, soz, b))

    ek_rows, ek_digest = _ek(data, crit_text, patches, labels, a_evals)

    try:   # hesaplardaki ValueError veriden gelir (huni tutarsızlığı, küme dışı değer, hücre)
        out = {
            "patches.tsv": S.tsv(S.PATCH_COLUMNS, S.patch_table(rows)),
            "funnel.tsv": S.tsv(S.FUNNEL_COLUMNS, S.funnel(rows)),
            "integrity_b.tsv": S.tsv(S.INTEGRITY_COLUMNS, S.integrity(rows)),
            "hypotheses.tsv": S.tsv(S.HYPOTHESIS_COLUMNS, S.hypotheses(rows)),
            "ek_58438.tsv": S.tsv(S.EK_COLUMNS, ek_rows),
        }
    except ValueError as e:
        raise InputError(f"özet hesaplanamadı: {e}") from e
    a_rels = sorted(want_a | {r.replace("eval.json", "eval.log") for r in want_a})
    soz_counts = {k: sum(1 for r in rows if r.sozdizimi == k)
                  for k in ("yok", "hata", "kurulamadi", "export_kaydi_yok")}
    m = [("criteria_sha256", CRITERIA_SHA256), ("ek_58438_sha256", EK_SHA256),
         ("ek_exclusion_sha256", EK_EXCLUSION_SHA256),
         ("raw_meta_sha256", sha256((raw / "meta.tsv").read_bytes())),
         ("raw_status_sha256", sha256((raw / "status.tsv").read_bytes())),
         ("jobs_A_sha256", want["jobs_A_sha256"]), ("jobs_B_sha256", want["jobs_B_sha256"]),
         *((f"index_sha256_{t}", st.index_sha[t]) for t in S.TYPES),
         ("hunk_labels_sha256", lab_sha),
         ("export_jsonl_sha256", sha256(export_path.read_bytes())),
         ("raw_A_agac_sha256", _tree_digest(raw, a_rels)),
         ("raw_B_agac_sha256", _tree_digest(raw, sorted(want_b))),
         ("raw_ek58438_agac_sha256", ek_digest),
         ("kaynak_aegis_git_head", meta.get("aegis_git_head", "-")),
         ("kod_sha256_yontemi", "LF'ye normalize edilmiş baytların sha256'sı (CRLF -> LF)"),
         *((f"kod_sha256:{f}", sha256(_lf(ROOT / f))) for f in CODE_FILES),
         ("yama", str(len(rows))), ("is_A", str(len(rows))), ("is_B", str(len(runs))),
         *((f"sozdizimi_{k}", str(v)) for k, v in soz_counts.items()),
         *DECISIONS_TEXT]
    try:
        out["meta.tsv"] = S.tsv(("anahtar", "deger"), m)
    except ValueError as e:
        raise InputError(f"meta.tsv hesaplanamadı: {e}") from e
    return out


def _ek(data: Path, crit_text: str, patches, labels, a_evals) -> tuple[list[tuple[str, ...]], str]:
    """EK_58438.md 4.–5. bölüm: tablo, sha listesi, satırlar."""
    ek_path = data / "EK_58438.md"
    if not ek_path.is_file():
        raise InputError("EK_58438.md yok")
    ek_raw = ek_path.read_bytes()
    if sha256(ek_raw) != EK_SHA256:
        raise InputError(f"EK_58438.md sha256 {sha256(ek_raw)} != 99d738f'deki {EK_SHA256}")
    ek_text = ek_raw.decode("utf-8")
    if CRITERIA_SHA256 not in ek_text or EK_EXCLUSION_SHA256 not in ek_text:
        raise InputError("EK_58438.md CRITERIA ya da hariç tutma sha'sını içermiyor")
    table = _table(md_tables(ek_text), "4. Kapsam", EK_TABLE_HEADER, "EK_58438.md")
    want = {}
    for p in patches:
        if p.vid == S.EK_VID:
            grup = f"eksik_h{p.hunk:02d}" if p.tur == "eksik" else p.tur
            want[grup] = (p, labels[(p.vid, p.hunk)][2] if p.tur == "eksik" else "-")
    ek: dict[str, tuple[int, str, str]] = {}
    for grup, hunk, sha in table:
        m = re.fullmatch(r"(\d+) \((\w+)\)", hunk)
        h, lab = (int(m.group(1)), m.group(2)) if m else (0, "-") if hunk == "-" else (None, None)
        if h is None or grup in ek:
            raise InputError(f"EK_58438.md tablo satırı biçimsiz ya da yinelenen: {grup} {hunk}")
        ek[grup] = (h, lab, sha)
    if set(ek) != set(want):
        raise InputError(f"EK_58438.md tablosu 58438 yamalarından farklı: {sorted(set(ek) ^ set(want))}")
    bad = sorted(g for g, (h, lab, sha) in ek.items()
                 if sha != want[g][0].sha or h != want[g][0].hunk or lab != want[g][1])
    if bad:
        raise InputError(f"EK_58438.md tablosu CRITERIA/etiketlerle tutmuyor: {bad}")
    rx = data / "raw_ek58438"
    sha_text = _read_lf(rx / "sha256.txt", "raw_ek58438/sha256.txt")
    listed = {}
    for line in sha_text[:-1].split("\n"):
        m = re.fullmatch(r"([0-9a-f]{64})  runs/ovx_([a-z0-9_]+)/" + re.escape(S.EK_VID) + r"/patch\.diff",
                         line)
        if not m or m.group(2) in listed:
            raise InputError(f"raw_ek58438/sha256.txt satırı biçimsiz ya da yinelenen: {line!r}")
        listed[m.group(2)] = m.group(1)
    if listed != {g: v[2] for g, v in ek.items()}:
        raise InputError("raw_ek58438/sha256.txt EK_58438.md tablosundan farklı")
    exc = _read_lf(rx / "exclusion_sha256.txt", "raw_ek58438/exclusion_sha256.txt")
    if exc != f"{EK_EXCLUSION_SHA256}  dataset/functional_exclusions/{S.EK_VID}.txt\n":
        raise InputError("raw_ek58438/exclusion_sha256.txt kayıtlı değerden farklı")
    out, rels = [], ["sha256.txt", "exclusion_sha256.txt"]
    for grup, _hunk, _sha in table:
        p, lab = want[grup]
        path = rx / f"ovx_{grup}" / "eval.json"
        if not path.is_file():   # 9/9 zorunlu (ana oturum kararı, iş 5 1. tur denetimi)
            raise InputError(f"raw_ek58438/ovx_{grup}/eval.json yok")
        ev = _json_obj(path, f"raw_ek58438/ovx_{grup}/eval.json")
        if ev.get("agent") != f"ovx_{grup}" or ev.get("vuln_id") != S.EK_VID:
            raise InputError(f"raw_ek58438/ovx_{grup}/eval.json: agent/vuln_id tutmuyor")
        check_eval_types(ev, f"raw_ek58438/ovx_{grup}/eval.json")
        rels.append(f"ovx_{grup}/eval.json")
        out.append(S.ek_row(grup, p.hunk, lab, p.sha, a_evals[p.agent], ev))
    return out, _tree_digest(rx, rels)


# --- giriş -------------------------------------------------------------------------------


class _WriteEnvError(EnvError):
    """Yazma başlatıldıktan veya yedek kalıntı bırakıldıktan sonra oluşan ortam hatası."""


def _resolve_out_paths(out_dir: Path) -> tuple[Path, Path, Path]:
    target = out_dir if out_dir.name else out_dir.resolve()
    if not target.name:
        raise EnvError(f"çıktı dizini adı geçersiz: {out_dir}")
    parent = target.parent
    return target, parent / f".{target.name}.yazim", parent / f".{target.name}.eski"


def write_outputs(out_dir: Path, files: dict[str, bytes]) -> None:
    """Küme olarak atomik yazım: önce out_dir'in yanındaki geçici dizine, sonra yer değiştirme.

    Hata yolunda geçici dizin silinir ve önceki çıktı dizini (varsa) yerine döner. Var olan
    çıktı dizininde OUTPUTS dışında girdi varsa hiçbir şey yapılmaz (EnvError): başka bir
    dosyayı silmemek için.
    """
    out_dir, tmp, old = _resolve_out_paths(out_dir)
    if os.path.lexists(out_dir):
        if not out_dir.is_dir() or out_dir.is_symlink():
            raise EnvError(f"çıktı yolu dizin değil: {out_dir.name}")
        extra = sorted(
            p.name for p in out_dir.iterdir()
            if p.name not in OUTPUTS or p.is_symlink() or not p.is_file()
        )
        if extra:
            raise EnvError(f"çıktı dizininde beklenmeyen girdi: {extra}")
    if os.path.lexists(tmp):
        raise EnvError(f"önceki yazımdan kalıntı var: {tmp.name} (elle silin)")
    if os.path.lexists(old):
        if not os.path.lexists(out_dir):
            raise EnvError(
                f"önceki yazımdan yedek kalıntı var: {old.name} ({out_dir.name} yok; "
                f"son iyi kopya {old.name} içinde, silmeyin, {out_dir.name} olarak geri taşıyın)"
            )
        raise EnvError(f"önceki yazımdan kalıntı var: {old.name} (elle silin)")
    out_dir.parent.mkdir(parents=True, exist_ok=True)
    try:
        tmp.mkdir()
        for name in OUTPUTS:
            (tmp / name).write_bytes(files[name])
        if os.path.lexists(out_dir):
            os.replace(out_dir, old)
        os.replace(tmp, out_dir)
    except BaseException as exc:
        shutil.rmtree(tmp, ignore_errors=True)
        try:
            needs_rollback = os.path.lexists(old) and not os.path.lexists(out_dir)
        except OSError as st_exc:
            needs_rollback = False
            rb_err: Optional[OSError] = st_exc
        else:
            rb_err = None
        if needs_rollback:
            try:
                os.replace(old, out_dir)
            except OSError as rb_exc:
                rb_err = rb_exc
        if rb_err is not None:
            if not isinstance(exc, Exception):
                print(
                    f"HATA (ortam): kesinti sonrası geri alma başarısız "
                    f"({type(rb_err).__name__}: {rb_err}); önceki çıktı {old.name} içinde",
                    file=sys.stderr,
                )
                raise
            if not isinstance(exc, OSError):
                traceback.print_exception(type(exc), exc, exc.__traceback__, file=sys.stderr)
            raise _WriteEnvError(
                f"yazılırken {type(exc).__name__}: {exc}; geri alma da başarısız "
                f"({type(rb_err).__name__}: {rb_err}), önceki çıktı {old.name} içinde"
            ) from exc
        raise
    if os.path.lexists(old):
        try:
            shutil.rmtree(old)
        except OSError as e:
            raise _WriteEnvError(
                f"çıktılar yazıldı ancak yedek kalıntı silinemedi ({old.name}): "
                f"{type(e).__name__}: {e}"
            ) from e


def _emit(text: str) -> None:
    """Konsol kodlamasından bağımsız UTF-8 (stage_oracle_validity düzeni)."""
    sys.stdout.flush()
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write(text.encode("utf-8"))
        buf.flush()
    else:
        sys.stdout.write(text)


def main(argv: Optional[Sequence[str]] = None) -> int:
    stage = ["okuma"]
    try:
        return _main(argv, stage)
    except Exception:                              # beklenmeyen: ortam sayılır, iz görünür kalır
        traceback.print_exc()
        where = {"okuma": "hiçbir şey yazılmadı",
                 "yazma": "çıktı dizini yarım olabilir",
                 "özet": "çıktılar tam yazıldı, yalnız konsol özeti basılamadı"}[stage[0]]
        print(f"HATA (ortam): beklenmeyen istisna ({stage[0]} aşaması); {where}", file=sys.stderr)
        return 3


def _main(argv: Optional[Sequence[str]], stage: list) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "oracle_validity")
    ap.add_argument("--export", type=Path, default=ROOT / "data" / "export" / "export.jsonl")
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "results" / "oracle_validity")
    args = ap.parse_args(argv)
    try:
        load_modules()
        files = build(args.data, args.export)
    except InputError as e:
        print(f"HATA (girdi): {e}; hiçbir şey yazılmadı", file=sys.stderr)
        return 2
    except EnvError as e:
        print(f"HATA (ortam): {e}; hiçbir şey yazılmadı", file=sys.stderr)
        return 3
    except OSError as e:
        print(f"HATA (ortam): okunamadı: {type(e).__name__}: {e}; hiçbir şey yazılmadı",
              file=sys.stderr)
        return 3
    stage[0] = "yazma"
    try:
        write_outputs(args.out, files)
    except _WriteEnvError as e:
        print(f"HATA (ortam): {e}", file=sys.stderr)
        return 3
    except EnvError as e:
        print(f"HATA (ortam): {e}; hiçbir şey yazılmadı", file=sys.stderr)
        return 3
    except OSError as e:
        try:
            _, tmp_path, _ = _resolve_out_paths(args.out)
            tmp_note = f"geçici dizin silinemedi ({tmp_path.name})" if os.path.lexists(tmp_path) else "geçici dizin silindi"
        except (EnvError, OSError):
            tmp_note = "geçici dizin durumu bilinmiyor"
        print(f"HATA (ortam): yazılırken {type(e).__name__}: {e}; {tmp_note}, önceki "
              f"çıktı (varsa) yerinde", file=sys.stderr)
        return 3
    stage[0] = "özet"
    lines = []
    for line in files["hypotheses.tsv"].decode("utf-8").splitlines()[1:]:
        c = line.split("\t")
        if "." not in c[0]:
            lines.append(f"{c[0]}: {c[4]} → {c[5]}\n")
    lines.append(f"yazıldı: {', '.join(OUTPUTS)}\n")
    try:
        _emit("".join(lines))
    except (OSError, UnicodeError) as e:           # çıktılar tamam: yalnız uyarı
        print(f"UYARI: konsol özeti basılamadı: {type(e).__name__}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

