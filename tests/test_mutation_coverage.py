"""Plan 6.3.1 iş 7: mutasyon kapsamı tablosu testleri (sentetik ve gerçek veri)."""
import builtins
import csv
import hashlib
import importlib.util
import io
import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(f"_test_{name}", ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


SUM = _load("summarize_mutation_coverage")
MC = SUM.MC

CRIT_SHA = "b" * 64


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _w(p: Path, text: str) -> bytes:
    p.parent.mkdir(parents=True, exist_ok=True)
    raw = text.encode("utf-8")
    p.write_bytes(raw)
    return raw


def _tsv(cols, rows) -> str:
    return "\n".join("\t".join(r) for r in [cols, *rows]) + "\n"


# Sentetik evren: 11 katalog grubunu ve tüm CWE sınıf durumlarını (uygulanabilir/karisik/kismen/uygulanamaz)
# kapsayan 13 örnek (10 applicable [9 etkin_kapsam + 1 yalniz_identity], 2 partial [biri CWE-78/77 biri '-'],
# 1 not_applicable). Böylece cwe_table ve group_table dallarının hepsi sentetik ağaçla test edilir.
SYNTH_SPECS = [
    ("CVE-S01", "CWE-1333", "osv", "CWE-1333/400", "covered", "F3;F4", "timing", "yes", "yes", "yes", "rich", "applicable", 0, "tüm koşullar sağlandı", 4, ["original", "r2"], "D", "evet", 0),
    ("CVE-S02", "CWE-1336", "osv", "CWE-94/95", "covered", "F2;F3", "exception", "yes", "yes", "yes", "rich", "applicable", 0, "tüm koşullar sağlandı", 4, ["original"], "D", "hayir", 2),
    ("CVE-S03", "CWE-79", "osv", "CWE-79", "covered", "F1;F2", "escape_check", "yes", "derivable", "yes", "rich", "applicable", 0, "tüm koşullar sağlandı", 6, ["original", "svg"], "D", "evet", 3),
    ("CVE-S04", "CWE-22", "osv", "CWE-22", "covered", "F1;F2", "exception", "yes", "yes", "yes", "rich", "applicable", 0, "tüm koşullar sağlandı", 5, ["original", "abs"], "A_elendi", "-", 1),
    ("CVE-S05", "CWE-502", "manual", "CWE-502", "covered", "F3", "detect", "yes", "yes", "yes", "rich", "applicable", 0, "tüm koşullar sağlandı", 4, ["original", "gad"], "A_elendi", "-", 0),
    ("CVE-S06", "CWE-78", "manual", "CWE-78/77", "covered", "F2;F3", "exact_output", "yes", "needs_rewrite", "yes", "rich", "partial", 0, "doğrulama yeniden yazılmalı", 0, [], "", "", 0),
    ("CVE-S07", "CWE-697", "osv", "-", "extend", "F2;F3", "exception", "yes", "yes", "yes", "rich", "applicable", 1, "tüm koşullar sağlandı", 5, ["original", "pre"], "D", "evet", 0),
    ("CVE-S08", "CWE-444", "osv", "-", "extend", "F2;F4", "exception", "yes", "yes", "yes", "rich", "applicable", 1, "tüm koşullar sağlandı", 5, ["original", "len4"], "D", "evet", 1),
    ("CVE-S09", "CWE-93", "osv", "-", "extend", "F1;F2", "exception", "yes", "yes", "yes", "rich", "applicable", 1, "tüm koşullar sağlandı", 5, ["original", "ctl"], "D", "evet", 1),
    ("CVE-S10", "CWE-20", "osv", "CWE-1333/400", "covered", "F4;F5", "exception", "yes", "yes", "yes", "rich", "applicable", 0, "tüm koşullar sağlandı", 6, ["original", "h1", "h2"], "D", "evet", 2),
    ("CVE-S11", "CWE-20", "osv", "-", "extend", "F2", "exact_output", "yes", "needs_rewrite", "yes", "narrow", "partial", 1, "doğrulama yeniden yazılmalı; varyant uzayı dar", 0, [], "", "", 0),
    ("CVE-S12", "CWE-776", "manual", "-", "extend", "F4", "exception", "yes", "yes", "no", "narrow", "not_applicable", 1, "kabul kapısı ayırt edemiyor (pozitiflik koşulu boş)", 0, [], "", "", 0),
    ("CVE-S13", "CWE-345", "osv", "CWE-502", "covered", "F3", "detect", "yes", "yes", "yes", "rich", "applicable", 0, "tüm koşullar sağlandı", 4, ["original", "gad2"], "B_elendi", "-", 4),
]


def build_synth(root: Path):
    usable_p = root / "usable32.txt"
    cov_p = root / "payload_coverage.tsv"
    man_p = root / "manifest.json"
    ov_patches_p = root / "ov_patches.tsv"
    ov_meta_p = root / "ov_meta.tsv"

    usable_b = _w(usable_p, "\n".join(s[0] for s in SYNTH_SPECS) + "\n")
    cov_rows = [
        (s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], s[8], s[9], s[10], s[11], str(s[12]), s[13])
        for s in SYNTH_SPECS
    ]
    cov_b = _w(cov_p, _tsv(SUM.COVERAGE_COLUMNS, cov_rows))

    examples_json = []
    ov_rows = []
    tot_m = tot_a = 0
    for s in SYNTH_SPECS:
        cid, measured, acc_ids, huni, yak, eksik_n = s[0], s[14], s[15], s[16], s[17], s[18]
        if s[11] == "applicable":
            examples_json.append({
                "cve_id": cid, "run_labels": ["pilot"], "measured": measured,
                "accepted": len(acc_ids), "accepted_ids": acc_ids,
            })
            tot_m += measured
            tot_a += len(acc_ids)
            yi = "1" if len(acc_ids) == 1 else "0"
            ov_rows.append(("sahte", cid, "-", "-", yi, "a" * 64, "plausible", "yok",
                            "ok", "0.5", "-", "-", "-", "-", huni, yak))
            for h in range(1, eksik_n + 1):
                ov_rows.append(("eksik", cid, f"h{h:02d}", "ilgili", "-", "c" * 64, "fail_both", "yok",
                                "ok", "0.0", "-", "-", "-", "-", "A_elendi", "-"))
    # Gold kontrol satırı farklı grup adıyla yoksayılmalı
    ov_rows.insert(0, ("gold", "CVE-S01", "-", "-", "-", "d" * 64, "plausible", "yok",
                       "ok", "1.0", "ok", "1.0", "ok", "1.0", "D", "hayir"))

    man_b = _w(man_p, json.dumps({"rule": "test", "examples": examples_json}, indent=1) + "\n")
    ov_p_b = _w(ov_patches_p, _tsv(SUM.PATCH_COLUMNS, ov_rows))
    _w(ov_meta_p, _tsv(("anahtar", "deger"), [("criteria_sha256", CRIT_SHA)]))

    consts = {
        "USABLE32_SHA256": sha(usable_b),
        "PAYLOAD_COVERAGE_SHA256": sha(cov_b),
        "ACCEPTED_MANIFEST_SHA256": sha(man_b),
        "OV_PATCHES_SHA256": sha(ov_p_b),
        "CRITERIA_SHA256": CRIT_SHA,
        "EXPECT_EXAMPLES": len(SYNTH_SPECS),
        "EXPECT_APPLICABLE": len(examples_json),
        "EXPECT_MEASURED": tot_m,
        "EXPECT_ACCEPTED": tot_a,
    }
    return {"usable": usable_p, "coverage": cov_p, "manifest": man_p,
            "ov_patches": ov_patches_p, "ov_meta": ov_meta_p}, consts


@pytest.fixture
def run(tmp_path, monkeypatch):
    def _run(mutate=None, out=None):
        root = tmp_path / f"case_{len(list(tmp_path.iterdir()))}"
        paths, consts = build_synth(root)
        for k, v in consts.items():
            monkeypatch.setattr(SUM, k, v)
        if mutate:
            mutate(paths)
        out = out or root / "out"
        argv = [
            "--usable", str(paths["usable"]),
            "--coverage", str(paths["coverage"]),
            "--manifest", str(paths["manifest"]),
            "--ov-patches", str(paths["ov_patches"]),
            "--ov-meta", str(paths["ov_meta"]),
            "--out", str(out),
        ]
        rc = SUM.main(argv)
        return rc, out, paths, consts
    return _run


def _read(out: Path, name: str) -> list[dict[str, str]]:
    lines = (out / name).read_text(encoding="utf-8").splitlines()
    cols = lines[0].split("\t")
    return [dict(zip(cols, ln.split("\t"))) for ln in lines[1:]]


# --- uçtan uca ve belirlenimcilik -------------------------------------------------------

def test_end_to_end_outputs_and_totals(run):
    rc, out, _, consts = run()
    assert rc == 0
    assert sorted(p.name for p in out.iterdir()) == sorted(SUM.OUTPUTS)

    ex = _read(out, "examples.tsv")
    assert len(ex) == consts["EXPECT_EXAMPLES"]
    assert [r["cve_id"] for r in ex] == sorted(r["cve_id"] for r in ex)
    by_id = {r["cve_id"]: r for r in ex}
    assert by_id["CVE-S01"]["pgs_kapsami"] == "etkin_kapsam"
    assert by_id["CVE-S01"]["ov_sahte_huni"] == "D_yakalandi"
    assert by_id["CVE-S01"]["ov_eksik_yama"] == "0"
    assert by_id["CVE-S02"]["pgs_kapsami"] == "yalniz_identity"
    assert by_id["CVE-S02"]["ov_sahte_huni"] == "D_yakalanmadi"
    assert by_id["CVE-S06"]["pgs_kapsami"] == "kapsam_disi_kismen"
    assert by_id["CVE-S06"]["ov_sahte_huni"] == "-"
    assert by_id["CVE-S06"]["ov_eksik_yama"] == "0"
    assert by_id["CVE-S12"]["pgs_kapsami"] == "kapsam_disi_uygulanamaz"
    assert by_id["CVE-S04"]["ov_sahte_huni"] == "A_elendi"
    assert by_id["CVE-S13"]["ov_sahte_huni"] == "B_elendi"
    assert by_id["CVE-S13"]["ov_eksik_yama"] == "4"
    assert by_id["CVE-S03"]["ov_eksik_yama"] == "3"

    cwe_rows = _read(out, "cwe_coverage.tsv")
    assert cwe_rows[-1]["cwe"] == "toplam"
    cwe_order_keys = [
        (-int(r["ornek_sayisi"]), -int(r["uygulanabilir"]), -int(r["kismen"]), MC.cwe_num(r["cwe"]))
        for r in cwe_rows[:-1]
    ]
    assert cwe_order_keys == sorted(cwe_order_keys)
    cwe_by_id = {r["cwe"]: r for r in cwe_rows}
    assert cwe_by_id["CWE-20"]["sinif_durumu"] == "karisik"
    assert cwe_by_id["CWE-20"]["etkin_pgs_ornek"] == "1"
    assert cwe_by_id["CWE-20"]["yalniz_identity_ornek"] == "0"
    assert cwe_by_id["CWE-20"]["olculen_varyant"] == "6"
    assert cwe_by_id["CWE-20"]["kabul_varyant"] == "3"
    assert cwe_by_id["CWE-20"]["identity_disi_kabul"] == "2"
    assert cwe_by_id["CWE-20"]["katalog_gruplari"] == "2.1_kaynak_tukenmesi, 3_ikinci_dalga_katalog_satirsiz"
    assert cwe_by_id["CWE-20"]["ornekler"] == "CVE-S10, CVE-S11"
    assert cwe_by_id["CWE-20"]["gerekce_ozeti"] == (
        "applicable: tüm koşullar sağlandı | partial: doğrulama yeniden yazılmalı; varyant uzayı dar"
    )
    assert cwe_by_id["CWE-1333"]["sinif_durumu"] == "uygulanabilir"
    assert cwe_by_id["CWE-1333"]["gerekce_ozeti"] == "tüm koşullar sağlandı"
    assert cwe_by_id["CWE-1336"]["yalniz_identity_ornek"] == "1"
    assert cwe_by_id["CWE-1336"]["identity_disi_kabul"] == "0"
    assert cwe_by_id["CWE-78"]["sinif_durumu"] == "kismen"
    assert cwe_by_id["CWE-776"]["sinif_durumu"] == "uygulanamaz"
    assert cwe_rows[-1]["ornek_sayisi"] == str(consts["EXPECT_EXAMPLES"])
    assert cwe_rows[-1]["olculen_varyant"] == str(consts["EXPECT_MEASURED"])
    assert cwe_rows[-1]["kabul_varyant"] == str(consts["EXPECT_ACCEPTED"])
    assert int(cwe_rows[-1]["kabul_varyant"]) == (
        int(cwe_rows[-1]["uygulanabilir"]) + int(cwe_rows[-1]["identity_disi_kabul"])
    )
    assert int(cwe_rows[-1]["uygulanabilir"]) == (
        int(cwe_rows[-1]["etkin_pgs_ornek"]) + int(cwe_rows[-1]["yalniz_identity_ornek"])
    )

    grp_rows = _read(out, "group_coverage.tsv")
    assert len(grp_rows) == len(MC.CATALOG_GROUPS) + 1
    assert [r["grup"] for r in grp_rows[:-1]] == [gid for gid, _ in MC.CATALOG_GROUPS]
    assert grp_rows[-1]["grup"] == "toplam"
    grp_by_id = {r["grup"]: r for r in grp_rows}
    assert grp_by_id["2.1_kaynak_tukenmesi"]["cwe_listesi"] == "CWE-20, CWE-1333"
    assert grp_by_id["2.1_kaynak_tukenmesi"]["olculen_varyant"] == "10"
    assert grp_by_id["2.1_kaynak_tukenmesi"]["kabul_varyant"] == "5"
    assert grp_by_id["2.1_kaynak_tukenmesi"]["identity_disi_kabul"] == "3"
    assert grp_rows[-1]["ornek_sayisi"] == cwe_rows[-1]["ornek_sayisi"]
    assert grp_rows[-1]["kabul_varyant"] == cwe_rows[-1]["kabul_varyant"]
    assert grp_rows[-1]["olculen_varyant"] == cwe_rows[-1]["olculen_varyant"]

    meta = {r["anahtar"]: r["deger"] for r in _read(out, "meta.tsv")}
    expected_meta_keys = {
        "usable32_sha256", "payload_coverage_sha256", "accepted_manifest_sha256",
        "oracle_validity_patches_sha256", "oracle_validity_criteria_sha256", "kod_sha256_yontemi",
        *(f"kod_sha256:{f}" for f in SUM.CODE_FILES),
        "toplam_ornek", "cwe_sayisi", "katalog_grubu_sayisi", "plan_6_1_orneksiz_cwe",
        "uygulanabilir", "etkin_pgs_ornek", "yalniz_identity_ornek", "kismen", "uygulanamaz",
        "olculen_varyant", "kabul_varyant", "identity_disi_kabul", "yasak_girdi_politikasi",
    }
    assert set(meta) == expected_meta_keys
    assert meta["usable32_sha256"] == consts["USABLE32_SHA256"]
    assert meta["cwe_sayisi"] == str(len(cwe_rows) - 1)
    assert meta["katalog_grubu_sayisi"] == str(len(MC.CATALOG_GROUPS))
    assert meta["plan_6_1_orneksiz_cwe"] == "CWE-918, CWE-611"


def test_two_runs_byte_identical_lf_no_timestamp_or_paths(run, tmp_path):
    rc1, out1, paths, _ = run()
    out2 = tmp_path / "run2"
    rc2 = SUM.main([
        "--usable", str(paths["usable"]), "--coverage", str(paths["coverage"]),
        "--manifest", str(paths["manifest"]), "--ov-patches", str(paths["ov_patches"]),
        "--ov-meta", str(paths["ov_meta"]), "--out", str(out2),
    ])
    assert rc1 == rc2 == 0
    for name in SUM.OUTPUTS:
        b1, b2 = (out1 / name).read_bytes(), (out2 / name).read_bytes()
        assert b1 == b2
        assert b"\r" not in b1 and b1.endswith(b"\n")
        assert not re.search(rb"\d{4}-\d{2}-\d{2}T\d{2}:", b1)
        assert str(tmp_path).encode() not in b1


def test_forbidden_inputs_and_db_never_opened(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("DB açıldı")

    monkeypatch.setattr(sqlite3, "connect", boom)
    root = tmp_path / "fs_guard"
    paths, consts = build_synth(root)
    for k, v in consts.items():
        monkeypatch.setattr(SUM, k, v)

    allowed = {paths[k].resolve() for k in paths} | {(ROOT / f).resolve() for f in SUM.CODE_FILES}
    opened: list[Path] = []
    orig_read_bytes = Path.read_bytes
    orig_read_text = Path.read_text
    orig_open = builtins.open

    def checked_read_bytes(self: Path) -> bytes:
        opened.append(self.resolve())
        assert self.resolve() in allowed, f"izin dışı okuma (read_bytes): {self}"
        return orig_read_bytes(self)

    def checked_read_text(self: Path, *a, **k) -> str:
        opened.append(self.resolve())
        assert self.resolve() in allowed, f"izin dışı okuma (read_text): {self}"
        return orig_read_text(self, *a, **k)

    def checked_open(file, *a, **k):
        p = Path(file).resolve() if isinstance(file, (str, os.PathLike)) else None
        if p is not None and p not in allowed:
            raise AssertionError(f"izin dışı open(): {p}")
        if p is not None:
            opened.append(p)
        return orig_open(file, *a, **k)

    monkeypatch.setattr(Path, "read_bytes", checked_read_bytes)
    monkeypatch.setattr(Path, "read_text", checked_read_text)
    monkeypatch.setattr(builtins, "open", checked_open)
    out = SUM.build(paths["usable"], paths["coverage"], paths["manifest"],
                    paths["ov_patches"], paths["ov_meta"])
    assert set(out) == set(SUM.OUTPUTS)
    assert set(opened) == allowed

    forbidden_tokens = (
        "sqlite3", "payload_expr", "payload_annotations", "aegis.db",
        "variants/cases", "aegis/operators", "oracle_validity/diag", "sahte_edit",
    )
    for rel in ("aegis/mutation_coverage.py", "scripts/summarize_mutation_coverage.py"):
        src = (ROOT / rel).read_text(encoding="utf-8")
        for lineno, line in enumerate(src.splitlines(), 1):
            if any(tok in line for tok in ("yasak_girdi_politikasi", "okunmaz", "kullanılmaz")):
                continue
            for tok in forbidden_tokens:
                assert tok not in line, f"{rel}:{lineno}: {tok}"
            assert not re.search(r"\btail\b", line), f"{rel}:{lineno}: tail"
            assert not re.search(r"accepted[/\\\\](?!manifest\.json)", line), f"{rel}:{lineno}: accepted"


# --- girdi ihlalleri: çıkış 2, çıktı yok -----------------------------------------------

def _resha(key, const):
    def wrap(fn):
        def mutate(paths):
            p = paths[key]
            p.write_bytes(fn(p.read_bytes()))
            setattr(SUM, const, sha(p.read_bytes()))
        return mutate
    return wrap


def test_input_sha_mismatch_exits_2_and_keeps_previous_outputs(run, tmp_path, capsys):
    out = tmp_path / "kalici"
    rc1, _, _, _ = run(out=out)
    assert rc1 == 0
    before = {n: (out / n).read_bytes() for n in SUM.OUTPUTS}

    def tamper_cov(paths):
        paths["coverage"].write_bytes(paths["coverage"].read_bytes() + b"\n")

    rc2, _, _, _ = run(mutate=tamper_cov, out=out)
    err = capsys.readouterr().err
    assert rc2 == 2 and "HATA (girdi)" in err and "payload_coverage.tsv sha256" in err
    assert {n: (out / n).read_bytes() for n in SUM.OUTPUTS} == before


def _json_mut(mutator):
    def _fn(raw: bytes) -> bytes:
        doc = json.loads(raw.decode("utf-8"))
        mutator(doc)
        return (json.dumps(doc, indent=1) + "\n").encode("utf-8")
    return _resha("manifest", "ACCEPTED_MANIFEST_SHA256")(_fn)


@pytest.mark.parametrize("name,mutate,needle", [
    ("usable_yok", lambda p: p["usable"].unlink(), "usable32.txt yok"),
    ("usable_crlf", _resha("usable", "USABLE32_SHA256")(lambda b: b.replace(b"\n", b"\r\n")), "CR içeriyor"),
    ("usable_whitespace", _resha("usable", "USABLE32_SHA256")(lambda b: b.replace(b"CVE-S01", b" CVE-S01", 1)),
     "boş ya da boşluklu"),
    ("usable_duplicate", _resha("usable", "USABLE32_SHA256")(lambda b: b + b"CVE-S01\n"), "yinelenen örnek"),
    ("usable_count", _resha("usable", "USABLE32_SHA256")(lambda b: b + b"CVE-X99\n"), "örnek sayısı"),
    ("cov_extra_id", _resha("coverage", "PAYLOAD_COVERAGE_SHA256")(
        lambda b: b.replace(b"CVE-S01\t", b"CVE-X99\t", 1)), "usable32 ile farklı"),
    ("cov_invalid_rule", _resha("coverage", "PAYLOAD_COVERAGE_SHA256")(
        lambda b: b.replace(b"\tCWE-1333/400\tcovered\t", b"\t-\tcovered\t", 1)), "eligibility.validate"),
    ("cov_classification_drift", _resha("coverage", "PAYLOAD_COVERAGE_SHA256")(
        lambda b: b.replace("\tapplicable\t0\ttüm koşullar sağlandı".encode("utf-8"),
                            "\tpartial\t0\ttüm koşullar sağlandı".encode("utf-8"), 1)),
     "eligibility türetimiyle tutmuyor"),
    ("cov_reason_drift", _resha("coverage", "PAYLOAD_COVERAGE_SHA256")(
        lambda b: b.replace("\t0\ttüm koşullar sağlandı\n".encode("utf-8"),
                            "\t0\tfarklı gerekçe\n".encode("utf-8"), 1)),
     "eligibility türetimiyle tutmuyor"),
    ("cov_needs_drift", _resha("coverage", "PAYLOAD_COVERAGE_SHA256")(
        lambda b: b.replace("\tapplicable\t0\ttüm koşullar sağlandı".encode("utf-8"),
                            "\tapplicable\t1\ttüm koşullar sağlandı".encode("utf-8"), 1)),
     "eligibility türetimiyle tutmuyor"),
    ("manifest_bad_json", _resha("manifest", "ACCEPTED_MANIFEST_SHA256")(lambda _: b"{bozuk\n"), "okunamadı"),
    ("manifest_dup_id", _json_mut(lambda d: d["examples"].append(d["examples"][0])), "yinelenen örnek"),
    ("manifest_bool_measured", _json_mut(lambda d: d["examples"][0].__setitem__("measured", True)), "tamsayı değil"),
    ("manifest_dup_acc_id", _json_mut(lambda d: d["examples"][0].__setitem__("accepted_ids", ["original", "original"])),
     "accepted_ids biçimsiz"),
    ("manifest_zero_accepted", _json_mut(lambda d: (
        d["examples"][0].__setitem__("accepted", 0), d["examples"][0].__setitem__("accepted_ids", [])
    )), "tutarsız sayılar"),
    ("manifest_measured_lt_accepted", _json_mut(lambda d: d["examples"][0].__setitem__("measured", 1)), "tutarsız sayılar"),
    ("manifest_missing_original", _resha("manifest", "ACCEPTED_MANIFEST_SHA256")(
        lambda b: b.replace(b'"original"', b'"alt"', 1)), "'original' yok"),
    ("manifest_accepted_count_mismatch", _json_mut(lambda d: d["examples"][0].__setitem__("accepted", 9)),
     "tutarsız sayılar"),
    ("manifest_set_mismatch", _resha("manifest", "ACCEPTED_MANIFEST_SHA256")(
        lambda b: b.replace(b'"CVE-S01"', b'"CVE-S06"', 1)), "applicable ile farklı"),
    ("manifest_total_measured_mismatch", _json_mut(lambda d: d["examples"][0].__setitem__("measured", 99)),
     "manifest toplamları"),
    ("manifest_total_accepted_mismatch", _json_mut(lambda d: (
        d["examples"][-2].__setitem__("accepted", 2),
        d["examples"][-2].__setitem__("accepted_ids", ["original", "h1"]),
    )), "manifest toplamları"),
    ("ov_criteria_mismatch", lambda p: _w(p["ov_meta"], "anahtar\tdeger\ncriteria_sha256\t" + "0" * 64 + "\n"),
     "criteria_sha256 tutmuyor"),
    ("ov_meta_dup_key", lambda p: _w(
        p["ov_meta"], f"anahtar\tdeger\ncriteria_sha256\t{CRIT_SHA}\ncriteria_sha256\t{CRIT_SHA}\n"
    ), "iki kez"),
    ("ov_yi_mismatch", _resha("ov_patches", "OV_PATCHES_SHA256")(
        lambda b: b.replace(b"sahte\tCVE-S02\t-\t-\t1\t", b"sahte\tCVE-S02\t-\t-\t0\t", 1)),
     "yalniz_identity tutarsız"),
    ("ov_bad_yi", _resha("ov_patches", "OV_PATCHES_SHA256")(
        lambda b: b.replace(b"sahte\tCVE-S02\t-\t-\t1\t", b"sahte\tCVE-S02\t-\t-\t2\t", 1)),
     "yalniz_identity biçimsiz"),
    ("ov_unexpected_group", _resha("ov_patches", "OV_PATCHES_SHA256")(
        lambda b: b + b"sahte_x\tCVE-S01\t-\t-\t0\t" + b"a" * 64 + b"\tplausible\tyok\tok\t0.5\t-\t-\t-\t-\tD\tevet\n"),
     "beklenmeyen grup"),
    ("ov_dup_sahte", _resha("ov_patches", "OV_PATCHES_SHA256")(
        lambda b: b + b"sahte\tCVE-S01\t-\t-\t0\t" + b"a" * 64 + b"\tplausible\tyok\tok\t0.5\t-\t-\t-\t-\tD\tevet\n"),
     "sahte CVE-S01 iki kez"),
    ("ov_unknown_sahte", _resha("ov_patches", "OV_PATCHES_SHA256")(
        lambda b: b.replace(b"sahte\tCVE-S01\t", b"sahte\tCVE-S06\t", 1)),
     "sahte CVE-S06 applicable değil"),
    ("ov_missing_sahte", _resha("ov_patches", "OV_PATCHES_SHA256")(
        lambda b: "\n".join(ln for ln in b.decode("utf-8").splitlines()
                            if not ln.startswith("sahte\tCVE-S01\t")).encode("utf-8") + b"\n"),
     "sahte kümesi applicable ile farklı"),
    ("ov_bad_funnel", _resha("ov_patches", "OV_PATCHES_SHA256")(
        lambda b: b.replace(b"\tD\tevet\n", b"\tZ\tevet\n", 1)),
     "beklenmeyen huni adımı"),
    ("ov_dup_eksik", _resha("ov_patches", "OV_PATCHES_SHA256")(
        lambda b: b + b"eksik\tCVE-S03\th01\tilgili\t-\t" + b"c" * 64 + b"\tfail_both\tyok\tok\t0.0\t-\t-\t-\t-\tA_elendi\t-\n"),
     "eksik CVE-S03/h01 iki kez"),
    ("ov_eksik_dash_hunk", _resha("ov_patches", "OV_PATCHES_SHA256")(
        lambda b: b + b"eksik\tCVE-S01\t-\tilgili\t-\t" + b"c" * 64 + b"\tfail_both\tyok\tok\t0.0\t-\t-\t-\t-\tA_elendi\t-\n"),
     "hunk_no biçimsiz"),
    ("ov_eksik_unknown_vid", _resha("ov_patches", "OV_PATCHES_SHA256")(
        lambda b: b + b"eksik\tCVE-S06\th01\tilgili\t-\t" + b"c" * 64 + b"\tfail_both\tyok\tok\t0.0\t-\t-\t-\t-\tA_elendi\t-\n"),
     "eksik CVE-S06 applicable değil"),
])
def test_input_violations_exit_2_without_output(run, name, mutate, needle, capsys):
    rc, out, _, _ = run(mutate=mutate)
    err = capsys.readouterr().err
    assert rc == 2, f"{name}: {err}"
    assert "HATA (girdi)" in err and needle in err, err
    assert not out.exists()


def test_decode_lf_and_read_tsv_edge_cases():
    with pytest.raises(SUM.InputError, match="UTF-8"):
        SUM._decode_lf(b"\xff\n", "x")
    with pytest.raises(SUM.InputError, match="LF"):
        SUM._decode_lf(b"a", "x")
    with pytest.raises(SUM.InputError, match="başlık yok"):
        SUM._read_tsv("", ("a",), "x")
    with pytest.raises(SUM.InputError, match="sütun başlığı"):
        SUM._read_tsv("b\n1\n", ("a",), "x")
    with pytest.raises(SUM.InputError, match="!= 2 sütun"):
        SUM._read_tsv("a\tb\n1\n", ("a", "b"), "x")
    # QUOTE_NONE tırnakları soymaz; csv.Error (field_size_limit aşımı) -> InputError yükseltir
    assert SUM._read_tsv('a\tb\n"x"\ty\n', ("a", "b"), "q") == [{"a": '"x"', "b": "y"}]
    old_limit = csv.field_size_limit(4)
    try:
        with pytest.raises(SUM.InputError, match="TSV okunamadı"):
            SUM._read_tsv("a\n12345\n", ("a",), "uzun")
    finally:
        csv.field_size_limit(old_limit)


# --- saf kurallar ve sınırlar -----------------------------------------------------------

def _ex(cve_id="CVE-T1", cwe="CWE-79", catalog_row="CWE-79", grup="2.3_xss_cwe79",
        eligibility="applicable", measured=4, accepted=2, non_id=1,
        pgs_kapsami="etkin_kapsam", ov_sahte="D_yakalandi", reason="tüm koşullar sağlandı"):
    return MC.ExampleCoverage(
        cve_id=cve_id, cwe=cwe, cwe_source="osv", catalog_row=catalog_row,
        katalog_grubu=grup, operator_status="covered", operator_families="F1",
        assertion_kind="escape_check", payload_in_test="yes",
        assertion_generalizes="yes", gate_discriminates="yes", variant_space="rich",
        eligibility=eligibility, needs_new_operators=0, reason=reason,
        measured_variants=measured, accepted_variants=accepted,
        non_identity_accepted=non_id, pgs_kapsami=pgs_kapsami,
        ov_sahte_huni=ov_sahte, ov_eksik_yama=0,
    )


def test_pgs_scope_and_group_and_cwe_boundaries():
    assert MC.cwe_num("CWE-79") == 79
    with pytest.raises(ValueError):
        MC.cwe_num("BAD")
    with pytest.raises(ValueError):
        MC.cwe_num("CWE-79\n")
    with pytest.raises(ValueError):
        MC.cwe_num("CWE-\u0662\u0660")

    assert MC.catalog_group("CWE-79", "partial", "CWE-79") == "2.3_xss_cwe79"
    assert MC.catalog_group("-", "partial", "CWE-20") == "3_ikinci_dalga_katalog_satirsiz"
    assert MC.catalog_group("-", "not_applicable", "CWE-776") == "4_katalog_disi"
    for args in (
        ("CWE-79", "applicable", "CWE-22"),
        ("CWE-918", "applicable", "CWE-918"),
        ("-", "applicable", "CWE-999"),
        ("CWE-79", "bilinmeyen", "CWE-79"),
    ):
        with pytest.raises(ValueError):
            MC.catalog_group(*args)

    assert MC.pgs_scope("applicable", 4, 3, 2) == "etkin_kapsam"
    assert MC.pgs_scope("applicable", 2, 2, 1) == "etkin_kapsam"
    assert MC.pgs_scope("applicable", 4, 1, 0) == "yalniz_identity"
    assert MC.pgs_scope("applicable", 1, 1, 0) == "yalniz_identity"
    assert MC.pgs_scope("partial", 0, 0, 0) == "kapsam_disi_kismen"
    assert MC.pgs_scope("not_applicable", 0, 0, 0) == "kapsam_disi_uygulanamaz"
    for args in (
        ("applicable", -1, 1, 0),
        ("applicable", 4, -1, 0),
        ("applicable", 4, 1, -1),
        ("applicable", 4, 0, 0),
        ("applicable", 4, 2, 2),
        ("applicable", 4, 2, 0),
        ("applicable", 2, 3, 1),
        ("partial", 1, 0, 0),
        ("partial", 0, 1, 0),
        ("not_applicable", 0, 0, 1),
        ("bilinmeyen", 0, 0, 0),
    ):
        with pytest.raises(ValueError):
            MC.pgs_scope(*args)

    assert MC.sahte_funnel_step("B_elendi", "-") == "B_elendi"
    for args in (("D", "-"), ("A_elendi", "evet"), ("B_elendi", "hayir"), ("Z", "-")):
        with pytest.raises(ValueError):
            MC.sahte_funnel_step(*args)

    for args in ((0, 0, 0, 0), (2, -1, 2, 1), (2, 1, 0, 0)):
        with pytest.raises(ValueError):
            MC._cwe_status(*args)

    with pytest.raises(ValueError):
        MC.example_table([])
    with pytest.raises(ValueError):
        MC.cwe_table([])
    with pytest.raises(ValueError):
        MC.group_table([])
    with pytest.raises(ValueError, match="tutarsız pgs_kapsami"):
        MC._aggregate_counts([_ex(pgs_kapsami="yalniz_identity")])
    with pytest.raises(ValueError, match="tutarsız katalog_grubu"):
        MC._aggregate_counts([_ex(grup="4_katalog_disi")])
    with pytest.raises(ValueError, match="katalog grubunda örnek yok"):
        MC.group_table([_ex()])


# --- ortam/yazma yolları ve cp1252 ------------------------------------------------------

def test_write_outputs_rollback_and_leftovers(run, monkeypatch, tmp_path, capsys):
    out = tmp_path / "res" / "mc"
    assert run(out=out)[0] == 0
    before = {n: (out / n).read_bytes() for n in SUM.OUTPUTS}
    orig_replace = SUM.os.replace

    def fail_tmp(src, dst):
        if Path(src).name.endswith(".yazim") and Path(dst) == out:
            raise OSError("yazma hatası")
        return orig_replace(src, dst)

    monkeypatch.setattr(SUM.os, "replace", fail_tmp)
    rc, _, _, _ = run(out=out)
    assert rc == 3 and "geçici dizin silindi" in capsys.readouterr().err
    assert {n: (out / n).read_bytes() for n in SUM.OUTPUTS} == before

    # Geri alma da OSError verirse _WriteEnvError yükselmeli ve _main "hiçbir şey yazılmadı" dememeli
    def fail_tmp_and_rb(src, dst):
        if Path(src).name.endswith(".yazim") and Path(dst) == out:
            raise OSError("birincil hata")
        if Path(src).name.endswith(".eski") and Path(dst) == out:
            raise OSError("geri alma engelli")
        return orig_replace(src, dst)

    monkeypatch.setattr(SUM.os, "replace", fail_tmp_and_rb)
    with pytest.raises(SUM._WriteEnvError, match="geri alma da başarısız"):
        SUM.write_outputs(out, before)
    monkeypatch.setattr(SUM.os, "replace", orig_replace)
    # _main üzerinden de _WriteEnvError dalı ("hiçbir şey yazılmadı" içermemeli)
    SUM.os.replace(out.parent / ".mc.eski", out)
    monkeypatch.setattr(SUM.os, "replace", fail_tmp_and_rb)
    rc_rb, _, _, _ = run(out=out)
    err_rb = capsys.readouterr().err
    assert rc_rb == 3 and "geri alma da başarısız" in err_rb and "hiçbir şey yazılmadı" not in err_rb
    monkeypatch.setattr(SUM.os, "replace", orig_replace)
    SUM.os.replace(out.parent / ".mc.eski", out)

    # Swap başarılı olup rmtree(old) OSError verirse çıktı güncellenir, _WriteEnvError ve rc=3
    orig_rmtree = SUM.shutil.rmtree

    def fail_rmtree_old(path, *a, **k):
        if Path(path).name.endswith(".eski"):
            raise OSError("eski silinemedi")
        return orig_rmtree(path, *a, **k)

    monkeypatch.setattr(SUM.shutil, "rmtree", fail_rmtree_old)
    rc_rm, _, _, _ = run(out=out)
    err_rm = capsys.readouterr().err
    assert rc_rm == 3 and "yedek kalıntı silinemedi" in err_rm and "hiçbir şey yazılmadı" not in err_rm
    assert (out / "meta.tsv").is_file()
    monkeypatch.setattr(SUM.shutil, "rmtree", orig_rmtree)
    orig_rmtree(out.parent / ".mc.eski")

    # KeyboardInterrupt + geri alma hatası
    files = {n: b"y\n" for n in SUM.OUTPUTS}

    def intr_and_rb_fail(src, dst):
        if Path(src).name.endswith(".yazim") and Path(dst) == out:
            raise KeyboardInterrupt
        if Path(src).name.endswith(".eski") and Path(dst) == out:
            raise OSError("rb engelli")
        return orig_replace(src, dst)

    monkeypatch.setattr(SUM.os, "replace", intr_and_rb_fail)
    with pytest.raises(KeyboardInterrupt):
        SUM.write_outputs(out, files)
    assert "kesinti sonrası geri alma başarısız" in capsys.readouterr().err
    monkeypatch.setattr(SUM.os, "replace", orig_replace)

    # .eski kalıntısı varken out yoksa silmeyin uyarısı; out varken kalıntı uyarısı
    out2 = tmp_path / "res2" / "mc"
    _w(out2.parent / ".mc.eski" / "meta.tsv", "koru\n")
    rc2, _, _, _ = run(out=out2)
    err2 = capsys.readouterr().err
    assert rc2 == 3 and "silmeyin" in err2 and "hiçbir şey yazılmadı" in err2
    assert run(out=tmp_path / "res_both" / "mc")[0] == 0
    _w(tmp_path / "res_both" / ".mc.eski" / "k.tsv", "x\n")
    assert run(out=tmp_path / "res_both" / "mc")[0] == 3
    assert "önceki yazımdan kalıntı var: .mc.eski" in capsys.readouterr().err


def test_env_and_cli_error_paths(run, monkeypatch, tmp_path, capsys):
    # Göreli .. yolları, dosya hedefi, symlink, beklenmeyen dosya, .yazim kalıntısı
    for bad in (Path(".."), Path("alt/..")):
        rc_b, _, _, _ = run(out=bad)
        assert rc_b == 3 and "geçersiz" in capsys.readouterr().err

    out_file = tmp_path / "dosya"
    _w(out_file, "x\n")
    assert run(out=out_file)[0] == 3
    assert "dizin değil" in capsys.readouterr().err

    out_extra = tmp_path / "extra_dir"
    _w(out_extra / "yabanci.txt", "x\n")
    assert run(out=out_extra)[0] == 3
    assert "beklenmeyen girdi" in capsys.readouterr().err

    out_tmp = tmp_path / "tmp_kalinti" / "mc"
    _w(out_tmp.parent / ".mc.yazim" / "x", "x\n")
    assert run(out=out_tmp)[0] == 3
    assert ".mc.yazim" in capsys.readouterr().err

    out_sym = tmp_path / "sym_dir"
    out_sym.mkdir()
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == out_sym)
    assert run(out=out_sym)[0] == 3
    assert "dizin değil" in capsys.readouterr().err
    monkeypatch.undo()

    # Ön denetim (iterdir) OSError -> EnvError ("hiçbir şey yazılmadı", asla "geçici dizin silindi" değil)
    out_iter = tmp_path / "iter_err"
    out_iter.mkdir()
    orig_iterdir = Path.iterdir
    monkeypatch.setattr(Path, "iterdir", lambda self: (_ for _ in ()).throw(OSError("izin yok"))
                        if self == out_iter else orig_iterdir(self))
    rc_it, _, _, _ = run(out=out_iter)
    err_it = capsys.readouterr().err
    assert rc_it == 3 and "hiçbir şey yazılmadı" in err_it and "geçici dizin" not in err_it
    monkeypatch.undo()

    # build OSError -> rc=3, build beklenmeyen Exception -> main rc=3
    monkeypatch.setattr(SUM, "build", lambda *a, **k: (_ for _ in ()).throw(OSError("okuma yok")))
    assert run()[0] == 3 and "okunamadı" in capsys.readouterr().err
    monkeypatch.setattr(SUM, "build", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("beklenmeyen")))
    assert run()[0] == 3 and "okuma aşaması" in capsys.readouterr().err
    monkeypatch.undo()

    # _emit UnicodeError -> UYARI ama exit 0; strict cp1252 StringIO stderr -> exit 2 bozulmaz
    monkeypatch.setattr(SUM, "_emit", lambda _s: (_ for _ in ()).throw(OSError("boru kırık")))
    assert run()[0] == 0 and "UYARI" in capsys.readouterr().err
    monkeypatch.undo()

    class _StrictCp1252Err:
        buffer = None

        def __init__(self) -> None:
            self.chunks: list[str] = []

        def write(self, s: str) -> int:
            s.encode("cp1252", "strict")
            self.chunks.append(s)
            return len(s)

        def flush(self) -> None:
            pass

    strict_err = _StrictCp1252Err()
    monkeypatch.setattr(sys, "stderr", strict_err)
    rc_st, _, _, _ = run(mutate=lambda p: p["usable"].unlink())
    assert rc_st == 2 and any("usable32.txt yok" in c for c in strict_err.chunks)


def test_cp1252_console_exit_0(tmp_path):
    out = tmp_path / "mc_cp1252"
    env = {**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONUTF8": "0"}
    proc = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "summarize_mutation_coverage.py"), "--out", str(out)],
        capture_output=True, env=env, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    assert "yazıldı".encode("utf-8") in proc.stdout


def test_real_data_two_runs_identical_and_match_repo(tmp_path):
    o1, o2 = tmp_path / "r1", tmp_path / "r2"
    assert SUM.main(["--out", str(o1)]) == 0
    assert SUM.main(["--out", str(o2)]) == 0
    repo_out = ROOT / "data" / "results" / "mutation_coverage"
    for name in SUM.OUTPUTS:
        b1, b2 = (o1 / name).read_bytes(), (o2 / name).read_bytes()
        assert b1 == b2
        assert (repo_out / name).is_file(), f"eksik çıktı: {repo_out / name}"
        assert b1 == (repo_out / name).read_bytes()
    meta = dict(row.split("\t") for row in (o1 / "meta.tsv").read_text(encoding="utf-8").splitlines()[1:])
    assert (meta["toplam_ornek"], meta["cwe_sayisi"], meta["katalog_grubu_sayisi"],
            meta["uygulanabilir"], meta["etkin_pgs_ornek"], meta["yalniz_identity_ornek"],
            meta["kismen"], meta["uygulanamaz"], meta["olculen_varyant"],
            meta["kabul_varyant"], meta["identity_disi_kabul"]) == (
        "32", "23", "11", "15", "13", "2", "11", "6", "87", "49", "34"
    )
    for rel in SUM.CODE_FILES:
        assert meta[f"kod_sha256:{rel}"] == SUM.sha256(SUM._lf(ROOT / rel))
