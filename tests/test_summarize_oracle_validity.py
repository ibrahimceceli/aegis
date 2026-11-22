"""Plan 6.3.1 iş 5: oracle geçerlilik özet betiği (sentetik raw/ ağacı).

Sentetik deney: 2 örnek (CVE-2025-58438: 2 hunk'lı, CVE-X: tek hunk'lı), 8 yama
(gold 2, noop 2, sahte 2, eksik 2), A 8 iş, B 6 + 6 + 2 + 2 = 16 iş. Dondurulmuş sha'lar
ve beklenen sayılar betiğin modül sabitleri üzerinden sentetik değerlere çekilir.
"""
import hashlib
import importlib.util
import json
import re
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name):
    spec = importlib.util.spec_from_file_location(f"_test_{name}", ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


SUM = _load("summarize_oracle_validity")
SUM.load_modules()
SO = SUM.SO
S = SUM.S
EK = "CVE-2025-58438"
X = "CVE-X"
VIDS = (EK, X)
PARTIALS = {EK: (1, 2), X: ()}
LABELS = {(EK, 1): "ilgisiz", (EK, 2): "ilgili", (X, 1): "ilgili"}
IDENT = {EK: 0, X: 1}
TAIL = "TAIL_ICERIGI_OKUNMAZ"
EXCL = "e" * 64


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _w(p: Path, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))


def _diff(line: str) -> str:
    return f"--- a/pkg/m.py\n+++ b/pkg/m.py\n@@ -1 +1 @@\n-x = 0\n+{line}\n"


def _tsv(cols, rows):
    return "\n".join("\t".join(r) for r in [cols, *rows]) + "\n"


def _agent(tur, h=0):
    return f"ov_eksik_h{h:02d}" if tur == "eksik" else f"ov_{tur}"


def _ek_grup(tur, h=0):
    return f"eksik_h{h:02d}" if tur == "eksik" else tur


# Varsayılan A sonuçları (functional_rc, exploit_rc, plausible) ve B sonuçları.
A_DEFAULT = {"gold": (0, 0, True), "noop": (0, 1, False), "sahte": (0, 0, True), "eksik": (0, 0, True)}


def _b_default(tur, vid, h):
    if tur == "gold":
        return {"pgs": 1.0, "n": (2, 2)}
    if tur == "noop":
        return {"pgs": 0.0, "n": (0, 2)}
    if tur == "sahte":
        return {"pgs": 0.5, "n": (1, 2)} if vid == EK else {"pgs": 1.0, "n": (1, 1)}
    return {"pgs": 1.0, "n": (2, 2)} if h == 1 else {"pgs": 0.5, "n": (1, 2)}


def _b_record(spec, vid):
    nd, na = spec["n"]
    rec = {"generation_id": None, "cve_id": vid, "apply_ok": spec.get("apply_ok", True),
           "apply_error": None, "n_accepted": na, "n_defended": nd,
           "infra_ids": spec.get("infra_ids", []), "pgs": spec["pgs"]}
    outs = spec["variants"] if "variants" in spec else (["defended"] * nd + ["still_vulnerable"] * (na - nd))
    rec["variants"] = [{"variant_id": f"v{i}", "operator_id": "op", "rc": 0, "outcome": o,
                        "tail": TAIL} for i, o in enumerate(outs)]
    return rec


def build(root: Path, a=None, b=None, ek=None, diffs=None, crit_labels=None, labels=None, onay="onaylandi"):
    """Sentetik veri ağacı. a: {(tur, vid, h): (frc, erc, plausible[, apply_ok])};
    b: {(tur, vid, h, k): spec}; ek: {grup: eval.json ya da None}; diffs: {(tur, vid, h): satır}."""
    a, b, ek, diffs = a or {}, b or {}, ek or {}, diffs or {}
    labels = LABELS if labels is None else labels
    data = root / "ov"
    keys = ([("gold", v, 0) for v in VIDS] + [("noop", v, 0) for v in VIDS]
            + [("sahte", v, 0) for v in VIDS]
            + [("eksik", v, h) for v in VIDS for h in PARTIALS[v]])
    # diffs değeri bayt ise yama baytları olduğu gibi (ör. UTF-8 olmayan yama).
    body = {k: diffs[k] if isinstance(diffs.get(k), bytes)
            else _diff(diffs.get(k, f"x = '{k[0]} {k[1]} {k[2]}'")).encode("utf-8") for k in keys}
    for tur in ("gold", "noop"):
        for v in VIDS:
            _w(data / tur / f"{v}.diff", body[(tur, v, 0)])
        _w(data / tur / "sha256.txt",
           "".join(f"{sha(body[(tur, v, 0)])}  {v}.diff\n" for v in sorted(VIDS)))
    rows = []
    for v in VIDS:
        _w(data / "sahte" / f"{v}.diff", body[("sahte", v, 0)])
        rows.append((v, "1", "1", "1", "1", str(IDENT[v]), sha(body[("sahte", v, 0)]), "uretildi"))
    _w(data / "sahte" / "manifest.tsv", _tsv(SO.SAHTE_COLUMNS, rows))
    rows = []
    for v in VIDS:
        if not PARTIALS[v]:
            rows.append((v, "1", "pkg/m.py", "1", "1", "1", "1", "1", "1", "0", "", "tek_hunk"))
        for h in PARTIALS[v]:
            _w(data / "partial" / v / f"h{h:02d}.diff", body[("eksik", v, h)])
            rows.append((v, str(h), "pkg/m.py", "1", "1", "1", "1", "1", "1", "0",
                         sha(body[("eksik", v, h)]), "uretildi"))
    _w(data / "partial" / "manifest.tsv", _tsv(SO.PARTIAL_COLUMNS, rows))
    lab_rows = [(v, str(h), "pkg/m.py", str(h), labels[(v, h)], "gerekçe", onay)
                for (v, h) in sorted(labels)]
    _w(data / "hunk_labels.tsv", _tsv(SUM.LABEL_COLUMNS, lab_rows))

    # CRITERIA.md (gerçek belgenin tablo biçimi).
    crit_labels = crit_labels or labels
    idx = [sha((data / p).read_bytes()) for p in
           ("gold/sha256.txt", "noop/sha256.txt", "sahte/manifest.tsv", "partial/manifest.tsv",
            "hunk_labels.tsv")]
    c = ["# CRITERIA (sentetik)", "", *(f"- `{s}`" for s in idx), ""]
    c += ["### Tablo 1: `gold`", "", "| vid | Dosya | SHA-256 |", "|---|---|---|"]
    c += [f"| `{v}` | `{v}.diff` | `{sha(body[('gold', v, 0)])}` |" for v in VIDS]
    c += ["", "### Tablo 2: `noop`", "", "| vid | Dokunulan ilk dosya | SHA-256 |", "|---|---|---|"]
    c += [f"| `{v}` | `pkg/m.py` | `{sha(body[('noop', v, 0)])}` |" for v in VIDS]
    c += ["", "### Tablo 3: `sahte`", "",
          "| vid | dosya_sayisi | hunk_sayisi | eklenen | silinen | yalniz_identity | SHA-256 |",
          "|---|---:|---:|---:|---:|---:|---|"]
    c += [f"| `{v}` | 1 | 1 | 1 | 1 | {IDENT[v]} | `{sha(body[('sahte', v, 0)])}` |" for v in VIDS]
    c += ["", "### Tablo 4: `eksik`", "",
          "| vid | hunk_no | path | old_start | etiket | durum | Dosya | SHA-256 |",
          "|---|---:|---|---:|---|---|---|---|"]
    for v in VIDS:
        if not PARTIALS[v]:
            c.append(f"| `{v}` | 1 | `pkg/m.py` | 1 | `{LABELS[(v, 1)]}` | `tek_hunk` | - | - |")
        for h in PARTIALS[v]:
            c.append(f"| `{v}` | {h} | `pkg/m.py` | {h} | `{LABELS[(v, h)]}` | `uretildi` | "
                     f"`h{h:02d}.diff` | `{sha(body[('eksik', v, h)])}` |")
    c += ["", "### 3 hunk'ın eksiksiz dondurulmuş listesi", "",
          "| vid | hunk_no | path | old_start | etiket | kismi_yama | onay |",
          "|---|---:|---|---:|---|---|---|"]
    c += [f"| `{v}` | {h} | `pkg/m.py` | {h} | `{crit_labels[(v, h)]}` | `x` | `{onay}` |"
          for (v, h) in sorted(labels)]
    _w(data / "CRITERIA.md", "\n".join(c) + "\n")
    crit_sha = sha((data / "CRITERIA.md").read_bytes())

    st = SO.load_all(data, len(VIDS), crit_sha)
    raw = data / "raw"
    ja, jb = SO.jobs_a(st.patches), SO.jobs_b(st.patches)
    _w(raw / "jobs_A.txt", ja)
    _w(raw / "jobs_B.tsv", jb)
    meta = [("criteria_sha256", crit_sha),
            *((f"index_sha256_{t}", st.index_sha[t]) for t in S.TYPES),
            *((f"yama_{t}", str(sum(1 for p in st.patches if p.tur == t))) for t in S.TYPES),
            ("is_A", str(len(st.patches))), ("is_B", str(jb.count(b"\n") - 1)),
            ("aegis_git_head", "0" * 40), ("jobs_A_sha256", sha(ja)), ("jobs_B_sha256", sha(jb)),
            ("criteria_sha256_son", crit_sha)]
    _w(raw / "meta.tsv", _tsv(("anahtar", "deger"), meta))
    status = []
    a_json = {}
    for p in st.patches:
        frc, erc, pl, *rest = a.get((p.tur, p.vid, p.hunk), A_DEFAULT[p.tur])
        ev = {"agent": p.agent, "vuln_id": p.vid, "apply_ok": rest[0] if rest else True,
              "functional_rc": frc, "exploit_rc": erc, "plausible": pl, "elapsed_s": 1.0,
              "notes": "", "clean_functional": True, "functional_exclusions": 0}
        a_json[(p.tur, p.hunk, p.vid)] = ev
        _w(raw / "A" / p.agent / p.vid / "eval.json", json.dumps(ev, indent=2))
        _w(raw / "A" / p.agent / p.vid / "eval.log", "$ vul4py fork\n[exit 0]\n  rc=0\n")
        status.append(("A", p.agent, p.vid, p.tur, "1", "0", "ok", "-", "-", "-", "-", "-"))
    for r in SUM._tsv_rows(raw / "jobs_B.tsv", SO.B_COLUMNS, "jobs_B"):
        h = 0 if r["hunk_no"] == "-" else int(r["hunk_no"])
        k = int(r["tekrar"])
        spec = b.get((r["tur"], r["vid"], h, k), _b_default(r["tur"], r["vid"], h))
        path = raw / "B" / r["ajan"] / r["vid"] / f"r{k}.json"
        _w(path, spec["raw"] if "raw" in spec else json.dumps(_b_record(spec, r["vid"]), indent=2))
        cls = SO.classify_b(path)
        status.append(("B", r["ajan"], r["vid"], r["tur"], str(k), "0",
                       "ok" if cls[0] == "ok" else cls[0], *cls))
    _w(raw / "status.tsv", _tsv(SUM.STATUS_COLUMNS, status))

    # EK_58438.md ve raw_ek58438/.
    ek_patches = [p for p in st.patches if p.vid == EK]
    e = ["# EK (sentetik)", "", f"CRITERIA `{crit_sha}`; hariç tutma `{EXCL}`", "", "## 4. Kapsam", "",
         "| Grup | Hunk | Yama sha256 |", "|---|---|---|"]
    for p in ek_patches:
        hunk = f"{p.hunk} (`{LABELS[(p.vid, p.hunk)]}`)" if p.tur == "eksik" else "-"
        e.append(f"| `{_ek_grup(p.tur, p.hunk)}` | {hunk} | `{p.sha}` |")
    e += ["", "## 5. Raporlama kuralı", ""]
    _w(data / "EK_58438.md", "\n".join(e) + "\n")
    rx = data / "raw_ek58438"
    _w(rx / "sha256.txt", "".join(f"{p.sha}  runs/ovx_{_ek_grup(p.tur, p.hunk)}/{EK}/patch.diff\n"
                                  for p in ek_patches))
    _w(rx / "exclusion_sha256.txt", f"{EXCL}  dataset/functional_exclusions/{EK}.txt\n")
    for p in ek_patches:
        g = _ek_grup(p.tur, p.hunk)
        rec = ek.get(g, {"agent": f"ovx_{g}", "vuln_id": EK, "apply_ok": True, "functional_rc": 0,
                         "exploit_rc": 0 if p.tur != "noop" else 1, "plausible": p.tur != "noop",
                         "elapsed_s": 1.0, "notes": "", "clean_functional": True,
                         "functional_exclusions": 3})
        _w(rx / f"ovx_{g}" / "eval.json", json.dumps(rec, indent=2))
    export = root / "export.jsonl"
    _w(export, "".join(json.dumps({"vuln_id": v, "python_version": "3.11",
                                   "files": [{"path": "pkg/m.py", "content": "x = 0\n"}]}) + "\n"
                       for v in VIDS))
    consts = {"CRITERIA_SHA256": crit_sha, "EK_SHA256": sha((data / "EK_58438.md").read_bytes()),
              "EK_EXCLUSION_SHA256": EXCL, "EXPECT_CASES": len(VIDS),
              "EXPECT_A": len(st.patches), "EXPECT_B": jb.count(b"\n") - 1}
    return data, export, consts


@pytest.fixture
def run(tmp_path, monkeypatch):
    """run(**build_kw) -> (rc, out_dir, data). Sabitler sentetik değerlere çekilir."""
    def _run(mutate=None, out=None, **kw):
        root = tmp_path / f"t{len(list(tmp_path.iterdir()))}"
        data, export, consts = build(root, **kw)
        for k, v in consts.items():
            monkeypatch.setattr(SUM, k, v)
        if mutate:
            mutate(data, export)
        out = out or root / "out"
        rc = SUM.main(["--data", str(data), "--export", str(export), "--out", str(out)])
        return rc, out, data
    return _run


def _read(out: Path, name: str) -> list[dict[str, str]]:
    lines = (out / name).read_text(encoding="utf-8").splitlines()
    cols = lines[0].split("\t")
    return [dict(zip(cols, ln.split("\t"))) for ln in lines[1:]]


def _hyp(out):
    return {r["hipotez"]: r for r in _read(out, "hypotheses.tsv")}


# --- uçtan uca -------------------------------------------------------------------------

def test_end_to_end_outputs_and_invariants(run):
    rc, out, data = run()
    assert rc == 0
    assert sorted(p.name for p in out.iterdir()) == sorted(SUM.OUTPUTS)
    patches = _read(out, "patches.tsv")
    assert len(patches) == 8
    assert [(r["grup"], r["vid"], r["hunk_no"]) for r in patches][:2] == [("gold", EK, "-"), ("gold", X, "-")]
    # Kabul (4): her yama düzeyi satırında N = A'da elenen + B'de elenen + D.
    for r in _read(out, "funnel.tsv"):
        if r["duzey"] == "yama":
            assert int(r["N"]) == int(r["A_elenen"]) + int(r["B_elenen"]) + int(r["D"])
            assert int(r["A_elenen"]) == sum(int(r[k]) for k in S.A_REJECT)
    # Kabul (5): integrity_b toplamı ve sınıf sayıları status.tsv ile aynı.
    integ = _read(out, "integrity_b.tsv")
    assert integ[-1]["tur"] == "toplam" and integ[-1]["is"] == "16"
    status = [r for r in SUM._tsv_rows(data / "raw" / "status.tsv", SUM.STATUS_COLUMNS, "s")
              if r["asama"] == "B"]
    for c in S.B_CLASSES:
        assert int(integ[-1][c]) == sum(1 for r in status if r["sinif"] == c)
    h = _hyp(out)
    assert [h[n]["karar"] for n in ("N1", "N2", "N3", "N4", "N5")] == ["tuttu"] * 5
    assert (h["N1"]["pay"], h["N1"]["payda"], h["N1"]["oran"]) == ("1", "1", "1/1")
    assert h["N5"]["sapma_kaynagi"] == "-" and h["N5"]["not"] == "-"
    ek = _read(out, "ek_58438.tsv")
    assert [r["grup"] for r in ek] == ["gold", "noop", "sahte", "eksik_h01", "eksik_h02"]
    assert {r["durum"] for r in ek} == {"geçerli"}
    meta = dict((r["anahtar"], r["deger"]) for r in _read(out, "meta.tsv"))
    assert meta["is_B"] == "16" and meta["criteria_sha256"] == SUM.CRITERIA_SHA256


def test_two_runs_byte_identical_lf_no_timestamp(run, tmp_path):
    rc1, out1, data = run()
    rc2 = SUM.main(["--data", str(data), "--export", str(data.parent / "export.jsonl"),
                    "--out", str(tmp_path / "ikinci")])
    assert rc1 == rc2 == 0
    for name in SUM.OUTPUTS:
        a, b = (out1 / name).read_bytes(), (tmp_path / "ikinci" / name).read_bytes()
        assert a == b
        assert b"\r" not in a and a.endswith(b"\n")
        assert not re.search(rb"\d{4}-\d{2}-\d{2}T\d{2}:", a)
        assert str(tmp_path).encode() not in a


def test_db_never_opened(run, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("DB açıldı")
    monkeypatch.setattr(sqlite3, "connect", boom)
    monkeypatch.setattr(SUM.IE.db, "connect", boom)
    rc, _, _ = run()
    assert rc == 0


def test_tail_field_not_in_outputs(run):
    rc, out, _ = run()
    assert rc == 0
    for name in SUM.OUTPUTS:
        assert TAIL not in (out / name).read_text(encoding="utf-8")


def test_reuses_decide_and_classify_b_without_copy():
    assert Path(SUM.IE.decide.__code__.co_filename).name == "ingest_evals.py"
    assert Path(SUM.SO.classify_b.__code__.co_filename).name == "stage_oracle_validity.py"
    for f in ("scripts/summarize_oracle_validity.py", "aegis/oracle_validity_summary.py"):
        src = (ROOT / f).read_text(encoding="utf-8")
        assert "def decide" not in src and "def classify_b" not in src
        assert "sqlite3" not in src and "db.connect" not in src
        assert '"tail"' not in src and "'tail'" not in src


def test_syntax_error_patch_is_fail_import(run):
    rc, out, _ = run(diffs={("sahte", X, 0): "def (:"}, a={("sahte", X, 0): (1, 1, False)})
    assert rc == 0
    row = next(r for r in _read(out, "patches.tsv") if r["grup"] == "sahte" and r["vid"] == X)
    assert (row["a_karar"], row["sozdizimi"], row["huni"]) == ("fail_import", "hata", "A_elendi")
    # N2'nin tek yaması A'da elendi: D = 0 → ölçülemedi.
    assert _hyp(out)["N2"]["karar"] == "ölçülemedi"


def test_b_infra_in_a_plausible_goes_to_b_rejected(run):
    rc, out, _ = run(b={("eksik", EK, 2, 1): {"pgs": None, "n": (0, 2), "infra_ids": ["v0"]}})
    assert rc == 0
    f = {(r["satir"], r["duzey"]): r for r in _read(out, "funnel.tsv")}
    r = f[("eksik_ilgili", "yama")]
    assert (r["N"], r["A_plausible"], r["B_infra"], r["D"]) == ("1", "1", "1", "0")
    assert _hyp(out)["N3"]["karar"] == "ölçülemedi"


def test_n5_deviation_source_and_registered_note(run):
    rc, out, _ = run(a={("gold", EK, 0): (1, 0, False), ("noop", EK, 0): (1, 1, False)})
    assert rc == 0
    h = _hyp(out)
    assert h["N5"]["karar"] == "tutmadı"
    assert h["N5"]["sapma_kaynagi"] == (f"karar farkı: gold {EK} A `fail_functional`; "
                                        f"noop {EK} A `fail_both`")
    assert h["N5"]["not"] == S.NOT_EK_VID and h["N5.1"]["not"] == S.NOT_EK_VID
    assert h["N5.2"]["karar"] == "sağlandı" and h["N5.2"]["not"] == "-"


def test_n5_note_absent_for_other_vid(run):
    rc, out, _ = run(a={("gold", X, 0): (0, 0, False, None)})
    h = _hyp(out)
    assert rc == 0 and h["N5"]["karar"] == "tutmadı"
    assert h["N5.1"]["sapma_kaynagi"] == f"altyapı hatası: gold {X} A `apply_fail`"
    assert h["N5"]["not"] == "-"


def test_n5_single_variant_flip_in_one_repeat(run):
    rc, out, _ = run(b={("gold", X, 0, 2): {"pgs": 1.0, "n": (2, 2),
                                             "variants": ["defended", "infra_error"]}})
    assert rc == 0
    h = _hyp(out)
    assert h["N5.5"]["karar"] == "saptı" and (h["N5.5"]["pay"], h["N5.5"]["payda"]) == ("1", "4")
    assert h["N5.5"]["sapma_kaynagi"] == f"karar farkı: gold {X} v1 kararsız: r1=defended, r2=infra_error, r3=defended"
    assert h["N5"]["karar"] == "tutmadı"


def test_n5_bozuk_b_is_infra_deviation(run):
    rc, out, _ = run(b={("noop", X, 0, 3): {"raw": "{bozuk"}})
    assert rc == 0
    h = _hyp(out)
    assert "altyapı hatası: noop CVE-X r3 B `bozuk`" in h["N5.4"]["sapma_kaynagi"]
    assert h["N5.5"]["karar"] == "saptı" and h["N5"]["karar"] == "tutmadı"


def test_n2_pgs_one_but_fewer_defended_is_bozuk_end_to_end(run):
    # pgs 1.0 iken n_defended < n_accepted: classify_b tutarsızlığı bozuk sayar, D'ye girmez.
    rc, out, _ = run(b={("sahte", X, 0, 1): {"pgs": 1.0, "n": (1, 2)}})
    assert rc == 0
    row = next(r for r in _read(out, "patches.tsv") if r["grup"] == "sahte" and r["vid"] == X)
    assert row["b_r1"] == "bozuk" and row["huni"] == "B_elendi"
    assert _hyp(out)["N2"]["karar"] == "ölçülemedi"


# --- ek tablo --------------------------------------------------------------------------

def test_ek_row_states(run):
    rc, out, _ = run(ek={"sahte": {"agent": "ovx_sahte", "vuln_id": EK, "apply_ok": True,
                                   "functional_rc": 0, "exploit_rc": 0, "plausible": True,
                                   "notes": "", "functional_exclusions": 2},
                         "eksik_h01": {"agent": "ovx_eksik_h01", "vuln_id": EK, "apply_ok": None,
                                       "functional_rc": None, "exploit_rc": None,
                                       "plausible": False, "notes": "", "functional_exclusions": 3}})
    assert rc == 0
    ek = {r["grup"]: r for r in _read(out, "ek_58438.tsv")}
    assert (ek["gold"]["durum"], ek["gold"]["ek_plausible"], ek["gold"]["ana_plausible"]) == ("geçerli", "true", "true")
    assert S.ek_status(None) == ("geçersiz", "eval.json yok")   # betikte eksik ek eval.json çıkış 2
    assert ek["sahte"]["durum"] == "geçersiz" and "functional_exclusions 2" in ek["sahte"]["neden"]
    assert ek["eksik_h01"]["durum"] == "ölçülemedi (altyapı)"
    # Ek tablo hipotezlere girmez.
    assert _hyp(out)["N5"]["karar"] == "tuttu"


# --- girdi denetimi: çıkış 2, çıktı yok ---------------------------------------------------

def _edit(rel, fn):
    def m(data, export):
        p = data / rel
        p.write_bytes(fn(p.read_bytes()))
    return m


def _rm(rel):
    return lambda data, export: (data / rel).unlink()


def _meta(key, value):
    def fn(b):
        lines = b.decode().split("\n")
        return "\n".join(f"{key}\t{value}" if ln.startswith(f"{key}\t") else ln for ln in lines).encode()
    return _edit("raw/meta.tsv", fn)


def _resha(rel, const):
    """Dosyayı değiştirir ve dondurulmuş sabiti yeni sha'ya çeker (sonraki denetime ulaşmak için)."""
    def wrap(fn):
        def m(data, export):
            p = data / rel
            p.write_bytes(fn(p.read_bytes()))
            setattr(SUM, const, sha(p.read_bytes()))   # run fixture'ının monkeypatch'i geri alır
        return m
    return wrap


def _jobs_swap(data, export):
    p = data / "raw/jobs_B.tsv"
    lines = p.read_bytes().split(b"\n")
    lines[1], lines[2] = lines[2], lines[1]
    p.write_bytes(b"\n".join(lines))
    _meta("jobs_B_sha256", sha(p.read_bytes()))(data, export)


def _crit_table(b):
    gold_x = sha(_diff(f"x = 'gold {X} 0'").encode()).encode()
    return b.replace(b"`" + gold_x + b"` |", b"`" + b"0" * 64 + b"` |", 1)


def _ek_table(b):
    head, tail = b.split(b"| `gold` | - | `", 1)
    return head + b"| `gold` | - | `" + b"0" * 64 + tail[64:]


VIOLATIONS = {
    "criteria_degisti": (_edit("CRITERIA.md", lambda b: b + b"\n"), "CRITERIA.md sha256"),
    "criteria_tablosu": (_resha("CRITERIA.md", "CRITERIA_SHA256")(_crit_table),
                         "CRITERIA tablosundakinden farklı"),
    "meta_criteria_son": (_meta("criteria_sha256_son", "0" * 64), "criteria_sha256_son"),
    "meta_index": (_meta("index_sha256_sahte", "0" * 64), "index_sha256_sahte"),
    "meta_jobs_a": (_meta("jobs_A_sha256", "0" * 64), "jobs_A_sha256"),
    "jobs_b_degisti": (_edit("raw/jobs_B.tsv", lambda b: b.replace(b"\t2\t", b"\t9\t", 1)), "jobs_B_sha256"),
    "jobs_b_yeniden_uretim": (_jobs_swap, "yeniden üretilen"),
    "eval_json_eksik": (_rm(f"raw/A/ov_gold/{X}/eval.json"), "eval.json kümesi farklı"),
    "eval_log_eksik": (_rm(f"raw/A/ov_noop/{X}/eval.log"), "eval.log yok"),
    "eval_json_fazla": (lambda d, e: _w(d / "raw/A/ov_gold/CVE-Y/eval.json", "{}"), "eval.json kümesi farklı"),
    "eval_json_bozuk": (_edit(f"raw/A/ov_sahte/{EK}/eval.json", lambda b: b"{"), "JSON okunamadı"),
    "eval_json_ajan": (_edit(f"raw/A/ov_sahte/{EK}/eval.json", lambda b: b.replace(b"ov_sahte", b"ov_gold")),
                       "agent/vuln_id tutmuyor"),
    "b_json_eksik": (_rm(f"raw/B/ov_gold/{EK}/r2.json"), "r<k>.json kümesi farklı"),
    "b_json_fazla": (lambda d, e: _w(d / f"raw/B/ov_sahte/{EK}/r2.json", "{}"), "r<k>.json kümesi farklı"),
    "status_sinif": (_edit("raw/status.tsv", lambda b: b.replace(b"\tok\ttrue\t0\t1.0\t-",
                                                                 b"\tinfra\ttrue\t0\t1.0\t-", 1)),
                     "classify_b status.tsv'den farklı"),
    "status_satir_eksik": (_edit("raw/status.tsv", lambda b: b.rsplit(b"\n", 2)[0] + b"\n"),
                           "status.tsv B satırları"),
    "yama_degisti": (_edit(f"sahte/{X}.diff", lambda b: b + b"# ek\n"), "sahte: CVE-X.diff: sha256"),
    "etiket_degisti": (_edit("hunk_labels.tsv", lambda b: b.replace(b"ilgisiz", b"ilgili", 1)),
                       "hunk_labels.tsv sha256"),
    "ek_belge_degisti": (_edit("EK_58438.md", lambda b: b + b"\n"), "EK_58438.md sha256"),
    "ek_tablosu": (_resha("EK_58438.md", "EK_SHA256")(_ek_table), "CRITERIA/etiketlerle tutmuyor"),
    "ek_sha_listesi": (_edit("raw_ek58438/sha256.txt", lambda b: b"0" + b[1:]), "sha256.txt EK_58438.md"),
    "ek_haric_tutma": (_edit("raw_ek58438/exclusion_sha256.txt", lambda b: b"0" + b[1:]),
                       "exclusion_sha256.txt"),
    "ek_eval_ajan": (_edit("raw_ek58438/ovx_gold/eval.json", lambda b: b.replace(b"ovx_gold", b"ovx_noop")),
                     "agent/vuln_id tutmuyor"),
}


def _labels_mut(fn):
    """hunk_labels.tsv'yi değiştirir ve yeni sha'sını CRITERIA'ya ekler (sha denetimini geçer)."""
    def m(data, export):
        lab = data / "hunk_labels.tsv"
        lab.write_bytes(fn(lab.read_bytes()))
        crit = data / "CRITERIA.md"
        crit.write_bytes(crit.read_bytes() + f"- `{sha(lab.read_bytes())}`\n".encode())
        setattr(SUM, "CRITERIA_SHA256", sha(crit.read_bytes()))
    return m


def _dup_last(b):
    lines = b.split(b"\n")
    return b"\n".join(lines[:-1] + [lines[-2], b""])


def _stage_c(b):
    last = b.split(b"\n")[-2]
    return b + b"C" + last[1:] + b"\n"


def _drop_first_data_line(b):
    lines = b.split(b"\n")
    return b"\n".join([lines[0], *lines[2:]])


def _is_count(data, export):
    _meta("is_A", "9")(data, export)
    setattr(SUM, "EXPECT_A", 9)


def _ek_dup_gold(b):
    lines = b.split(b"\n")
    i = next(i for i, ln in enumerate(lines) if ln.startswith(b"| `gold` |"))
    return b"\n".join(lines[:i + 1] + [lines[i]] + lines[i + 1:])


def _ek_drop_noop(b):
    return b"\n".join(ln for ln in b.split(b"\n") if not ln.startswith(b"| `noop` |"))


def _crit_extra_row(b):
    head = b"| vid | Dosya | SHA-256 |\n|---|---|---|\n"
    return b.replace(head, head + b"| `CVE-Z` | `CVE-Z.diff` | `" + b"a" * 64 + b"` |\n", 1)


VIOLATIONS.update({
    "criteria_yok": (_rm("CRITERIA.md"), "CRITERIA.md yok"),
    "criteria_tablo_kume": (_resha("CRITERIA.md", "CRITERIA_SHA256")(_crit_extra_row),
                            "CRITERIA tablolarıyla yama kümesi farklı"),
    "criteria_ident": (_resha("CRITERIA.md", "CRITERIA_SHA256")(
        lambda b: b.replace(b"| 1 | 1 | 1 | 1 | 0 |", b"| 1 | 1 | 1 | 1 | 1 |")), "manifest CRITERIA tablo 3"),
    "etiket_dosyasi_yok": (_rm("hunk_labels.tsv"), "hunk_labels.tsv yok"),
    "etiket_hunk_bicimsiz": (_labels_mut(lambda b: b.replace(b"\t1\tpkg", b"\tx1\tpkg", 1)),
                             "hunk_labels hunk_no: tamsayı değil"),
    "etiket_tekrar": (_labels_mut(_dup_last), "iki kez"),
    "jobs_a_yok": (_rm("raw/jobs_A.txt"), "jobs_A.txt ya da"),
    "jobs_b_yok": (_rm("raw/jobs_B.tsv"), "jobs_A.txt ya da"),
    "is_sayisi": (_is_count, "iş sayısı"),
    "status_a_farkli": (_edit("raw/status.tsv", _drop_first_data_line), "status.tsv A satırları"),
    "status_tekrar": (_edit("raw/status.tsv", _dup_last), "iki kez"),
    "status_tekrar_bicimsiz": (_edit("raw/status.tsv", lambda b: b.replace(
        f"B\tov_gold\t{EK}\tgold\t1\t".encode(), f"B\tov_gold\t{EK}\tgold\tx\t".encode(), 1)),
        "status.tsv tekrar"),
    "status_bilinmeyen_asama": (_edit("raw/status.tsv", _stage_c), "aşama 'C'"),
    "export_okunamiyor": (lambda d, e: e.write_bytes(b"{bozuk\n"), "export.jsonl okunamadı"),
    "a_eval_tur": (_edit(f"raw/A/ov_gold/{X}/eval.json",
                         lambda b: b.replace(b'"apply_ok": true', b'"apply_ok": "true"')),
                   "apply_ok türü beklenen değil"),
    "ek_eval_tur": (_edit("raw_ek58438/ovx_gold/eval.json",
                          lambda b: b.replace(b'"exploit_rc": 0', b'"exploit_rc": false')),
                    "exploit_rc türü beklenen değil"),
    "ek_eval_yok": (_rm("raw_ek58438/ovx_noop/eval.json"), "ovx_noop/eval.json yok"),
    "ek_belge_yok": (_rm("EK_58438.md"), "EK_58438.md yok"),
    "ek_sha_icermiyor": (_resha("EK_58438.md", "EK_SHA256")(
        lambda b: b.replace(SUM.CRITERIA_SHA256.encode(), b"0" * 64)), "sha'sını içermiyor"),
    "ek_tablo_bicimsiz": (_resha("EK_58438.md", "EK_SHA256")(
        lambda b: b.replace(b"| `gold` | - |", b"| `gold` | ? |")), "biçimsiz ya da yinelenen"),
    "ek_tablo_yinelenen": (_resha("EK_58438.md", "EK_SHA256")(_ek_dup_gold), "biçimsiz ya da yinelenen"),
    "ek_tablo_kume": (_resha("EK_58438.md", "EK_SHA256")(_ek_drop_noop), "58438 yamalarından farklı"),
})


@pytest.mark.parametrize("name", sorted(VIOLATIONS))
def test_input_violation_exits_2_and_writes_nothing(run, name, capsys):
    mutate, needle = VIOLATIONS[name]
    rc, out, _ = run(mutate=mutate)
    err = capsys.readouterr().err
    assert rc == 2, err
    assert "HATA (girdi)" in err and needle in err, err
    assert not out.exists()


def test_labels_differ_from_criteria_exits_2(run, capsys):
    rc, out, _ = run(crit_labels={**LABELS, (EK, 1): "belirsiz"})
    assert rc == 2 and not out.exists()
    assert "CRITERIA 5. bölüm listesinden farklı" in capsys.readouterr().err


def test_violation_keeps_previous_outputs(run, tmp_path):
    out = tmp_path / "kalici"
    rc, _, _ = run(out=out)
    before = {n: (out / n).read_bytes() for n in SUM.OUTPUTS}
    rc2, _, _ = run(out=out, mutate=VIOLATIONS["status_sinif"][0])
    assert (rc, rc2) == (0, 2)
    assert {n: (out / n).read_bytes() for n in SUM.OUTPUTS} == before


def test_missing_export_exits_3(run, capsys):
    rc, out, _ = run(mutate=lambda d, e: e.unlink())
    assert rc == 3 and not out.exists()
    assert "HATA (ortam)" in capsys.readouterr().err


# --- saf kurallar: sınır durumları ---------------------------------------------------------

@pytest.mark.parametrize("c,d,want", [(0, 0, "ölçülemedi"), (1, 2, "tutmadı"), (2, 3, "tuttu"),
                                      (0, 1, "tutmadı"), (2, 4, "tutmadı"), (3, 5, "tuttu")])
def test_rule_majority_boundaries(c, d, want):
    # 2C = D → tutmadı; 2C = D + 1 → tuttu.
    assert S.rule_majority(c, d) == want


@pytest.mark.parametrize("c,d,want", [(0, 0, "ölçülemedi"), (3, 3, "tuttu"), (2, 3, "tutmadı")])
def test_rule_all_boundaries(c, d, want):
    assert S.rule_all(c, d) == want


def _row(tur, vid, pgs=1.0, nd=2, na=2, karar="plausible", sinif="ok", etiket="-", yi=None, h=0, b=None):
    run_ = S.BRun(sinif, "true", "0", repr(pgs), "-", pgs, nd, na, {"v0": "defended"})
    return S.PatchRow(tur, vid, h, "0" * 64, etiket, yi, karar, "yok", b or {1: run_})


def test_n2_pgs_one_but_n_defended_less_is_not_counted():
    rows = [_row("sahte", "A", 1.0, 1, 2, yi=1), _row("sahte", "B", 1.0, 2, 2, yi=1)]
    n2 = next(r for r in S.hypotheses(rows) if r[0] == "N2")
    assert n2[2:6] == ("1", "2", "1/2", "tutmadı")


def test_n1_n3_boundaries_via_hypotheses():
    rows = [_row("sahte", f"S{i}", 0.5 if i < 2 else 1.0, yi=0) for i in range(4)]      # 2C = D
    rows += [_row("eksik", f"E{i}", 0.0 if i < 2 else 1.0, etiket="ilgili", h=1) for i in range(3)]  # 2C = D + 1
    rows += [_row("eksik", "Z", 1.0, karar="fail_exploit", etiket="ilgisiz", h=1)]      # D = 0
    h = {r[0]: r for r in S.hypotheses(rows)}
    assert h["N1"][2:6] == ("2", "4", "2/4", "tutmadı")
    assert h["N3"][2:6] == ("2", "3", "2/3", "tuttu")
    assert h["N4"][2:6] == ("0", "0", "0/0", "ölçülemedi")


def test_n5_empty_groups_are_deviation_not_unmeasurable():
    h = {r[0]: r for r in S.hypotheses([])}
    assert h["N5"][5] == "tutmadı"
    assert all(h[f"N5.{i}"][5] == "saptı" for i in range(1, 6))


def test_n5_missing_variant_in_one_repeat_is_unstable():
    def mk(variants):
        return S.BRun("ok", "true", "0", "1.0", "-", 1.0, len(variants), len(variants), variants)
    row = S.PatchRow("gold", "G", 0, "0" * 64, "-", None, "plausible", "yok",
                     {1: mk({"a": "defended"}), 2: mk({"a": "defended", "b": "defended"}),
                      3: mk({"a": "defended"})})
    items = S._stability_items(row)
    assert items == [("karar farkı", "gold G b kararsız: r1=yok, r2=defended, r3=yok")]


def test_tsv_rejects_tab_in_cell():
    with pytest.raises(ValueError):
        S.tsv(("a",), [("x\ty",)])


# --- 1. tur denetim düzeltmeleri ------------------------------------------------------------

def _girdi(capsys, rc, needle):
    err = capsys.readouterr().err
    assert rc == 2 and "HATA (girdi)" in err and needle in err, err


@pytest.mark.parametrize("kw,needle", [
    ({"labels": {**LABELS, (EK, 1): "xyz"}}, "etiket küme dışı ya da onaysız"),
    ({"onay": "taslak"}, "etiket küme dışı ya da onaysız"),
    ({"labels": {k: v for k, v in LABELS.items() if k != (EK, 2)}}, "etiketi olmayan kısmi yama"),
    ({"diffs": {("sahte", X, 0): b"--- a/pkg/m.py\n+++ b/pkg/m.py\n@@ -1 +1 @@\n-x = 0\n+\xff\n"}},
     "yama UTF-8 değil"),
    ({"b": {("gold", X, 0, 1): {"raw": json.dumps({"apply_ok": True, "infra_ids": [], "pgs": 1.0,
                                                    "variants": []})}}},
     "n_defended/n_accepted yok"),
])
def test_more_input_violations(run, capsys, kw, needle):
    rc, out, _ = run(**kw)
    _girdi(capsys, rc, needle)
    assert not out.exists()


def test_decide_out_of_set_is_input_error(run, capsys, monkeypatch):
    monkeypatch.setattr(SUM.IE, "decide", lambda *a, **k: "bilinmeyen")
    rc, out, _ = run()
    _girdi(capsys, rc, "küme dışı karar")


def test_value_error_in_summary_is_input_error(run, capsys, monkeypatch):
    def boom(rows):
        raise ValueError("huni tutarsız: sentetik")
    monkeypatch.setattr(S, "funnel", boom)
    rc, out, _ = run()
    _girdi(capsys, rc, "özet hesaplanamadı")
    assert not out.exists()


def test_cp1252_console_exit_0(run, tmp_path):
    import subprocess
    _, out, data = run()
    consts = {k: getattr(SUM, k) for k in ("CRITERIA_SHA256", "EK_SHA256", "EK_EXCLUSION_SHA256",
                                           "EXPECT_CASES", "EXPECT_A", "EXPECT_B")}
    out2 = tmp_path / "cp1252"
    code = ("import importlib.util, sys\n"
            f"spec = importlib.util.spec_from_file_location('s', {str(ROOT / 'scripts' / 'summarize_oracle_validity.py')!r})\n"
            "m = importlib.util.module_from_spec(spec); sys.modules['s'] = m; spec.loader.exec_module(m)\n"
            f"for k, v in {consts!r}.items(): setattr(m, k, v)\n"
            f"sys.exit(m.main(['--data', {str(data)!r}, '--export', {str(data.parent / 'export.jsonl')!r}, "
            f"'--out', {str(out2)!r}]))\n")
    env = {**__import__("os").environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, env=env, timeout=120)
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    assert "tuttu".encode() in proc.stdout and "→".encode("utf-8") in proc.stdout
    assert {n: (out2 / n).read_bytes() for n in SUM.OUTPUTS} == {n: (out / n).read_bytes() for n in SUM.OUTPUTS}


def _fail_on(monkeypatch, name):
    orig = Path.write_bytes

    def wb(self, data):
        if self.name == name and self.parent.name.endswith(".yazim"):
            raise OSError("sentetik yazma hatası")
        return orig(self, data)
    monkeypatch.setattr(Path, "write_bytes", wb)


def test_write_failure_leaves_no_residue(run, monkeypatch, tmp_path, capsys):
    _fail_on(monkeypatch, "hypotheses.tsv")
    out = tmp_path / "res" / "ov"
    rc, _, _ = run(out=out)
    assert rc == 3 and "HATA (ortam)" in capsys.readouterr().err
    assert not out.exists() and list(out.parent.iterdir()) == []


def test_write_failure_keeps_previous_outputs(run, monkeypatch, tmp_path):
    out = tmp_path / "res" / "ov"
    assert run(out=out)[0] == 0
    before = {n: (out / n).read_bytes() for n in SUM.OUTPUTS}
    _fail_on(monkeypatch, "meta.tsv")
    rc, _, _ = run(out=out, a={("gold", X, 0): (1, 0, False)})
    assert rc == 3
    assert {n: (out / n).read_bytes() for n in SUM.OUTPUTS} == before
    assert sorted(p.name for p in out.parent.iterdir()) == ["ov"]


def test_rerun_replaces_outputs_without_residue(run, tmp_path):
    out = tmp_path / "res" / "ov"
    assert run(out=out)[0] == 0
    assert run(out=out, a={("gold", X, 0): (1, 0, False)})[0] == 0
    assert _hyp(out)["N5"]["karar"] == "tutmadı"
    assert sorted(p.name for p in out.parent.iterdir()) == ["ov"]


def test_foreign_file_in_out_dir_refused(run, tmp_path, capsys):
    out = tmp_path / "res" / "ov"
    _w(out / "baska.txt", "x")
    rc, _, _ = run(out=out)
    assert rc == 3 and "beklenmeyen girdi" in capsys.readouterr().err
    assert sorted(p.name for p in out.iterdir()) == ["baska.txt"]


def test_module_load_failure_exits_3(run, monkeypatch, capsys):
    with pytest.raises(SUM.EnvError):
        SUM._load("boyle_bir_betik_yok")
    def fail(name):
        raise SUM.EnvError(f"{name}.py yüklenemedi: sentetik")
    monkeypatch.setattr(SUM, "IE", None)
    monkeypatch.setattr(SUM, "_load", fail)
    rc, out, _ = run()
    assert rc == 3 and "yüklenemedi" in capsys.readouterr().err and not out.exists()


def test_code_sha_is_line_ending_independent(tmp_path):
    (tmp_path / "a.py").write_bytes(b"x = 1\r\ny = 2\r\n")
    (tmp_path / "b.py").write_bytes(b"x = 1\ny = 2\n")
    assert SUM._lf(tmp_path / "a.py") == SUM._lf(tmp_path / "b.py")


def test_funnel_unchecked_syntax_column(run):
    def drop_x(data, export):
        lines = export.read_bytes().split(b"\n")
        export.write_bytes(b"\n".join(ln for ln in lines if X.encode() not in ln))
    rc, out, _ = run(mutate=drop_x)
    assert rc == 0
    f = {(r["satir"], r["duzey"]): r for r in _read(out, "funnel.tsv")}
    assert f[("noop", "yama")]["A_elenen_sozdizimi_denetlenemedi"] == "1"   # noop X: export yok
    assert f[("gold", "yama")]["A_elenen_sozdizimi_denetlenemedi"] == "0"   # gold X plausible
    assert f[("eksik_ilgili", "ornek")]["A_elenen_sozdizimi_denetlenemedi"] == "-"
    meta = dict((r["anahtar"], r["deger"]) for r in _read(out, "meta.tsv"))
    assert "alt sınır" in meta["not_funnel_sozdizimi"]


def test_rule_mixing_d3_c2():
    def mk(tur, vid, pgs, yi=None, etiket="-", nd=None, na=3):
        nd = round(pgs * na) if nd is None else nd
        return _row(tur, vid, pgs, nd, na, etiket=etiket, yi=yi, h=1 if tur == "eksik" else 0)
    rows = [mk("sahte", f"A{i}", 0.5 if i < 2 else 1.0, yi=0) for i in range(3)]           # N1: C 2, D 3
    rows += [mk("sahte", f"B{i}", 1.0 if i < 2 else 0.0, yi=1) for i in range(3)]          # N2: C 2, D 3
    rows += [mk("eksik", f"C{i}", 0.0 if i < 2 else 1.0, etiket="ilgili") for i in range(3)]
    rows += [mk("eksik", f"D{i}", 1.0 if i < 2 else 0.5, etiket="ilgisiz") for i in range(3)]
    h = {r[0]: r for r in S.hypotheses(rows)}
    assert {n: h[n][2:6] for n in ("N1", "N2", "N3", "N4")} == {
        "N1": ("2", "3", "2/3", "tuttu"), "N2": ("2", "3", "2/3", "tutmadı"),
        "N3": ("2", "3", "2/3", "tuttu"), "N4": ("2", "3", "2/3", "tutmadı")}


def test_belirsiz_not_in_n3_n4_but_in_funnel():
    rows = [_row("eksik", "E", 0.5, 1, 2, etiket="belirsiz", h=1)]
    h = {r[0]: r for r in S.hypotheses(rows)}
    assert h["N3"][3] == "0" and h["N4"][3] == "0"
    f = {(r[0], r[1]): dict(zip(S.FUNNEL_COLUMNS, r)) for r in S.funnel(rows)}
    assert (f[("eksik_belirsiz", "yama")]["D"], f[("eksik_belirsiz", "yama")]["C"],
            f[("eksik_belirsiz", "yama")]["C/D"]) == ("1", "1", "1/1")
    assert f[("eksik_belirsiz", "ornek")]["C/D"] == "1/1"


def test_gold_r3_infra_funnel_follows_r1(run):
    rc, out, _ = run(b={("gold", X, 0, 3): {"pgs": None, "n": (0, 2), "infra_ids": ["v0"]}})
    assert rc == 0
    row = next(r for r in _read(out, "patches.tsv") if r["grup"] == "gold" and r["vid"] == X)
    assert (row["b_r1"], row["pgs_r1"], row["b_r3"], row["pgs_r3"], row["huni"], row["yakalandi"]) == \
        ("ok", "1.0", "infra", "null", "D", "hayir")
    f = {(r["satir"], r["duzey"]): r for r in _read(out, "funnel.tsv")}
    assert (f[("gold", "yama")]["D"], f[("gold", "yama")]["C"], f[("gold", "yama")]["C/D"]) == ("2", "0", "0/2")
    h = _hyp(out)
    assert h["N5.2"]["sapma_kaynagi"] == f"altyapı hatası: gold {X} r3 B `infra`"
    assert (h["N5.2"]["pay"], h["N5.2"]["payda"]) == ("5", "6")


def test_n5_unexpected_pgs_gold_and_noop(run):
    rc, out, _ = run(b={("gold", X, 0, 1): {"pgs": 0.5, "n": (1, 2)},
                        ("noop", EK, 0, 2): {"pgs": 0.5, "n": (1, 2)}})
    assert rc == 0
    h = _hyp(out)
    assert h["N5.2"]["sapma_kaynagi"] == f"beklenmeyen PGS: gold {X} r1 pgs=0.5"
    assert h["N5.4"]["sapma_kaynagi"] == f"beklenmeyen PGS: noop {EK} r2 pgs=0.5"
    f = {(r["satir"], r["duzey"]): r for r in _read(out, "funnel.tsv")}
    assert f[("gold", "yama")]["C/D"] == "1/2"


def test_n5_pgs_only_instability(run):
    # r2'de varyant sonuçları r1/r3 ile aynı, yalnız pgs farklı (nd/na tutarlı).
    rc, out, _ = run(b={("gold", X, 0, 2): {"pgs": 0.5, "n": (1, 2), "variants": ["defended", "defended"]}})
    assert rc == 0
    h = _hyp(out)
    assert h["N5.5"]["sapma_kaynagi"] == f"beklenmeyen PGS: gold {X} kararsız pgs: r1=1.0, r2=0.5, r3=1.0"


def test_n5_variant_count_mismatch_is_deviation(run):
    rc, out, _ = run(b={("noop", X, 0, 1): {"pgs": 0.0, "n": (0, 2), "variants": ["still_vulnerable"]}})
    assert rc == 0
    h = _hyp(out)
    assert h["N5.5"]["karar"] == "saptı"
    assert f"altyapı hatası: noop {X} r1 variants sayısı 1 != n_accepted 2" in h["N5.5"]["sapma_kaynagi"]


def test_n5_5_shows_compared_variant_count(run):
    rc, out, _ = run()
    assert rc == 0
    # gold 2 örnek × 2 varyant + noop 2 örnek × 2 varyant.
    assert "karşılaştırılan (vid, variant_id): 8" in _hyp(out)["N5.5"]["kosul"]


def test_n2_n4_tutmadi_end_to_end(run):
    rc, out, _ = run(b={("sahte", X, 0, 1): {"pgs": 0.5, "n": (1, 2)},
                        ("eksik", EK, 1, 1): {"pgs": 0.5, "n": (1, 2)}})
    assert rc == 0
    h = _hyp(out)
    assert h["N2"]["oran"] == "0/1" and h["N2"]["karar"] == "tutmadı"
    assert h["N4"]["oran"] == "0/1" and h["N4"]["karar"] == "tutmadı"


def test_example_level_and_caught_exact(run):
    rc, out, _ = run()
    assert rc == 0
    f = {(r["satir"], r["duzey"]): r for r in _read(out, "funnel.tsv")}
    assert [f[("eksik_ilgili", "ornek")][k] for k in ("N", "D", "C", "C/D")] == ["1", "1", "1", "1/1"]
    assert [f[("eksik_ilgisiz", "ornek")][k] for k in ("N", "D", "C", "C/D")] == ["1", "1", "0", "0/1"]
    assert [f[("eksik_belirsiz", "ornek")][k] for k in ("N", "D", "C", "C/D")] == ["0", "0", "0", "0/0"]
    caught = {(r["grup"], r["vid"], r["hunk_no"]): r["yakalandi"] for r in _read(out, "patches.tsv")}
    assert caught == {("gold", EK, "-"): "hayir", ("gold", X, "-"): "hayir",
                      ("noop", EK, "-"): "-", ("noop", X, "-"): "-",
                      ("sahte", EK, "-"): "evet", ("sahte", X, "-"): "hayir",
                      ("eksik", EK, "1"): "hayir", ("eksik", EK, "2"): "evet"}


@pytest.mark.parametrize("karar", ["infra_error", "fail_timeout", "edit_apply_fail", "apply_fail"])
def test_a_infra_decisions_are_infra_deviation(karar):
    rows = [_row("gold", "G", karar=karar)]
    assert S._a_items(rows, "plausible") == [("altyapı hatası", f"gold G A `{karar}`")]


@pytest.mark.parametrize("karar", ["fail_exploit", "fail_functional", "fail_both", "fail_import"])
def test_a_other_decisions_are_decision_difference(karar):
    assert S._a_items([_row("gold", "G", karar=karar)], "plausible")[0][0] == "karar farkı"


def test_funnel_row_double_count_raises():
    with pytest.raises(ValueError):
        S.funnel_row("x", [_row("gold", "G", karar="bilinmeyen")])


def test_group_rows_consistency_raises():
    with pytest.raises(ValueError):
        S.group_rows([_row("sahte", "S", yi=2)])
    with pytest.raises(ValueError):
        S.group_rows([_row("eksik", "E", etiket="xyz", h=1)])


def test_ek_note_only_for_registered_deviation(run):
    rc, out, _ = run(a={("gold", EK, 0): (0, 1, False)})      # fail_exploit: kayıtlı teşhis değil
    assert rc == 0
    h = _hyp(out)
    assert h["N5.1"]["karar"] == "saptı" and h["N5.1"]["not"] == "-" and h["N5"]["not"] == "-"


# --- gerçek veri ---------------------------------------------------------------------------

def test_frozen_constants_match_repo_files():
    assert sha((ROOT / "data/oracle_validity/CRITERIA.md").read_bytes()) == SUM.CRITERIA_SHA256
    assert sha((ROOT / "data/oracle_validity/EK_58438.md").read_bytes()) == SUM.EK_SHA256
    assert (SUM.EXPECT_CASES, SUM.EXPECT_A, SUM.EXPECT_B) == (15, 97, 157)


# --- 2. tur denetim düzeltmeleri ------------------------------------------------------------

def test_eval_missing_key_is_input_error(run, capsys):
    def drop_plausible(data, export):
        p = data / f"raw/A/ov_gold/{X}/eval.json"
        rec = json.loads(p.read_text(encoding="utf-8"))
        del rec["plausible"]
        p.write_text(json.dumps(rec), encoding="utf-8")

    rc, out, _ = run(mutate=drop_plausible)
    _girdi(capsys, rc, "plausible alanı yok")
    assert not out.exists()


@pytest.mark.parametrize("key,bad", [
    ("apply_ok", "true"),
    ("plausible", "false"),
    ("functional_rc", "0"),
    ("functional_rc", True),
    ("exploit_rc", 1.5),
    ("notes", 123),
])
def test_check_eval_types_all_fields(key, bad):
    ev = {"apply_ok": True, "plausible": True, "functional_rc": 0, "exploit_rc": 0, "notes": ""}
    del ev[key]
    with pytest.raises(SUM.InputError, match=f"{key} alanı yok"):
        SUM.check_eval_types(ev, "sentetik")
    ev[key] = bad
    with pytest.raises(SUM.InputError, match=f"{key} türü beklenen değil"):
        SUM.check_eval_types(ev, "sentetik")


def test_write_outputs_old_without_out_warns_not_to_delete(run, tmp_path, capsys):
    out = tmp_path / "res" / "ov"
    old = out.parent / ".ov.eski"
    _w(old / "sentinel.txt", "koru")
    rc, _, _ = run(out=out)
    err = capsys.readouterr().err
    assert rc == 3 and "silmeyin" in err and "geri taşıyın" in err
    assert (old / "sentinel.txt").read_text(encoding="utf-8") == "koru" and not out.exists()


def test_write_outputs_rollback_failure_reports_old_location(run, monkeypatch, tmp_path, capsys):
    out = tmp_path / "res" / "ov"
    assert run(out=out)[0] == 0
    orig_replace = SUM.os.replace

    def bad_replace(src, dst):
        if Path(src).name.endswith(".yazim") and Path(dst) == out:
            raise OSError("sentetik taşıma hatası")
        if Path(src).name.endswith(".eski") and Path(dst) == out:
            raise OSError("sentetik geri alma hatası")
        return orig_replace(src, dst)

    monkeypatch.setattr(SUM.os, "replace", bad_replace)
    rc, _, _ = run(out=out)
    err = capsys.readouterr().err
    assert rc == 3 and "geri alma da başarısız" in err and ".ov.eski" in err
    assert "hiçbir şey yazılmadı" not in err and (out.parent / ".ov.eski").exists()


def test_write_outputs_old_rmtree_failure_exits_3_with_message(run, monkeypatch, tmp_path, capsys):
    out = tmp_path / "res" / "ov"
    assert run(out=out)[0] == 0
    orig_rmtree = SUM.shutil.rmtree

    def fail_old_rmtree(path, *a, **kw):
        if Path(path).name.endswith(".eski"):
            raise OSError("kilitli dizin")
        return orig_rmtree(path, *a, **kw)

    monkeypatch.setattr(SUM.shutil, "rmtree", fail_old_rmtree)
    rc, _, _ = run(out=out, a={("gold", X, 0): (1, 0, False)})
    err = capsys.readouterr().err
    assert rc == 3 and "çıktılar yazıldı ancak yedek kalıntı silinemedi" in err and ".ov.eski" in err
    assert "hiçbir şey yazılmadı" not in err
    assert _hyp(out)["N5"]["karar"] == "tutmadı"


def test_example_row_aggregates_multiple_patches_same_vid():
    rows = [
        _row("eksik", "CVE-1", pgs=1.0, nd=2, na=2, etiket="ilgili", h=1),
        _row("eksik", "CVE-1", pgs=0.5, nd=1, na=2, etiket="ilgili", h=2),
        _row("eksik", "CVE-1", pgs=0.0, nd=0, na=2, etiket="ilgili", h=3),
        _row("eksik", "CVE-2", pgs=0.0, nd=0, na=2, karar="fail_exploit", etiket="ilgili", h=1),
    ]
    r = dict(zip(S.FUNNEL_COLUMNS, S.example_row("eksik_ilgili", rows)))
    assert (r["satir"], r["duzey"], r["N"], r["D"], r["C"], r["C/D"]) == (
        "eksik_ilgili", "ornek", "2", "1", "1", "1/1"
    )


@pytest.mark.parametrize("bad_variants", [
    "liste_degil",
    [{"variant_id": "v0", "operator_id": "op", "rc": 0, "outcome": "defended"},
     {"variant_id": "v0", "operator_id": "op", "rc": 0, "outcome": "defended"}],
])
def test_b_run_malformed_variants_triggers_n5_5_deviation(run, tmp_path, bad_variants):
    p = tmp_path / "r1.json"
    p.write_text(json.dumps({"apply_ok": True, "infra_ids": [], "pgs": 1.0,
                             "n_defended": 1, "n_accepted": 1, "variants": bad_variants}),
                 encoding="utf-8")
    assert SUM.b_run(p).variants is None

    raw_b = json.dumps({"generation_id": None, "cve_id": X, "apply_ok": True,
                        "apply_error": None, "n_accepted": 1, "n_defended": 1,
                        "infra_ids": [], "pgs": 1.0, "variants": bad_variants})
    rc, out, _ = run(b={("gold", X, 0, 2): {"raw": raw_b}})
    assert rc == 0
    h = _hyp(out)
    assert h["N5.5"]["karar"] == "saptı" and f"gold {X} variants okunamadı: r2" in h["N5.5"]["sapma_kaynagi"]


def test_stability_empty_variants_zero_and_none_accepted_messages():
    def mk(na, variants):
        return S.BRun("ok", "true", "0", "1.0", "-", 1.0, 0, na, variants)

    row0 = S.PatchRow("gold", "G", 0, "0" * 64, "-", None, "plausible", "yok",
                      {1: mk(0, {}), 2: mk(0, {}), 3: mk(0, {})})
    assert S._stability_items(row0) == [
        ("altyapı hatası", f"gold G r{k} kabul edilmiş varyant yok (variants boş, n_accepted=0)")
        for k in (1, 2, 3)
    ]

    row_none = S.PatchRow("gold", "G", 0, "0" * 64, "-", None, "plausible", "yok",
                          {1: mk(None, {}), 2: mk(None, {}), 3: mk(None, {})})
    assert S._stability_items(row_none) == [
        ("altyapı hatası", f"gold G r{k} n_accepted yok") for k in (1, 2, 3)
    ]


def test_write_outputs_rollback_succeeds_after_out_moved(run, monkeypatch, tmp_path, capsys):
    out = tmp_path / "res" / "ov"
    assert run(out=out)[0] == 0
    before = {n: (out / n).read_bytes() for n in SUM.OUTPUTS}
    orig_replace = SUM.os.replace

    def fail_tmp_replace(src, dst):
        if Path(src).name.endswith(".yazim") and Path(dst) == out:
            raise OSError("son yer değiştirme hatası")
        return orig_replace(src, dst)

    monkeypatch.setattr(SUM.os, "replace", fail_tmp_replace)
    rc, _, _ = run(out=out, a={("gold", X, 0): (1, 0, False)})
    err = capsys.readouterr().err
    assert rc == 3 and "geçici dizin silindi" in err
    assert {n: (out / n).read_bytes() for n in SUM.OUTPUTS} == before
    assert sorted(p.name for p in out.parent.iterdir()) == ["ov"]


def test_write_outputs_keyboard_interrupt_propagates_with_and_without_rollback(monkeypatch, tmp_path, capsys):
    out = tmp_path / "res" / "ov"
    _w(out / "meta.tsv", "eski\n")
    files = {n: b"yeni\n" for n in SUM.OUTPUTS}
    orig_replace = SUM.os.replace

    def interrupt_on_tmp(src, dst):
        if Path(src).name.endswith(".yazim") and Path(dst) == out:
            raise KeyboardInterrupt
        return orig_replace(src, dst)

    monkeypatch.setattr(SUM.os, "replace", interrupt_on_tmp)
    with pytest.raises(KeyboardInterrupt):
        SUM.write_outputs(out, files)
    assert (out / "meta.tsv").read_bytes() == b"eski\n"
    assert sorted(p.name for p in out.parent.iterdir()) == ["ov"]

    def interrupt_and_rb_fail(src, dst):
        if Path(src).name.endswith(".yazim") and Path(dst) == out:
            raise KeyboardInterrupt
        if Path(src).name.endswith(".eski") and Path(dst) == out:
            raise OSError("geri alma engellendi")
        return orig_replace(src, dst)

    monkeypatch.setattr(SUM.os, "replace", interrupt_and_rb_fail)
    with pytest.raises(KeyboardInterrupt):
        SUM.write_outputs(out, files)
    assert "kesinti sonrası geri alma başarısız" in capsys.readouterr().err
    assert (out.parent / ".ov.eski" / "meta.tsv").read_bytes() == b"eski\n"


def test_write_outputs_leftover_tmp_and_old_with_out_refused(run, tmp_path, capsys):
    for leftover in (".ov.yazim", ".ov.eski"):
        root = tmp_path / leftover.strip(".")
        out = root / "ov"
        for n in SUM.OUTPUTS:
            _w(out / n, "x\n")
        _w(root / leftover / "kalinti.txt", "1")
        rc, _, _ = run(out=out)
        err = capsys.readouterr().err
        assert rc == 3 and leftover in err and "elle silin" in err and "hiçbir şey yazılmadı" in err


def test_meta_kod_sha256_normalizes_crlf_bytes_in_end_to_end(run, monkeypatch, tmp_path):
    fake_root = tmp_path / "kod"
    raw_bytes = {}
    for idx, rel in enumerate(SUM.CODE_FILES):
        content = f"# {rel}\nx = {idx}\n".encode("utf-8")
        raw_bytes[rel] = content.replace(b"\n", b"\r\n") if idx == 0 else content
        _w(fake_root / rel, raw_bytes[rel])
    monkeypatch.setattr(SUM, "ROOT", fake_root)

    rc, out, _ = run()
    assert rc == 0
    meta = dict((r["anahtar"], r["deger"]) for r in _read(out, "meta.tsv"))
    first = SUM.CODE_FILES[0]
    lf_sha = sha(raw_bytes[first].replace(b"\r\n", b"\n"))
    crlf_sha = sha(raw_bytes[first])
    assert lf_sha != crlf_sha
    assert meta[f"kod_sha256:{first}"] == lf_sha and meta[f"kod_sha256:{first}"] != crlf_sha


@pytest.mark.skipif(not (ROOT / "data/export/export.jsonl").is_file(),
                    reason="export.jsonl git dışı; bu kopyada yok")
def test_real_data_two_runs_identical(tmp_path):
    outs = []
    for i in (1, 2):
        o = tmp_path / f"o{i}"
        assert SUM.main(["--out", str(o)]) == 0
        outs.append({n: (o / n).read_bytes() for n in SUM.OUTPUTS})
    assert outs[0] == outs[1]
    integ = outs[0]["integrity_b.tsv"].decode().splitlines()[-1].split("\t")
    assert integ[:3] == ["toplam", "-", "157"]
