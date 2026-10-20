"""5. adım sonuçlarının evaluations tablosuna yazılması (oracle_kind='variant')."""
import csv
import importlib.util
import shutil
import sqlite3
from pathlib import Path

import pytest

from aegis import db
from aegis.patch_variants import (
    evaluation_rows,
    load_accepted,
    outcome_of,
    summarize,
    variant_set_digest,
)

ROOT = Path(__file__).resolve().parents[1]
ACCEPTED = ROOT / "data" / "variants" / "accepted"
CONTROLS_TSV = ROOT / "data" / "results" / "patch_variants_controls.tsv"

_spec = importlib.util.spec_from_file_location(
    "import_patch_variants", ROOT / "scripts" / "import_patch_variants.py"
)
imp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(imp)


def _mem():
    conn = db.connect(":memory:")
    exp = db.get_or_create_experiment(conn, "test", git_commit="abc")
    return conn, exp


def _gen(conn, exp, vuln_id, attempt=1):
    return db.log_generation(
        conn, experiment_id=exp, vuln_id=vuln_id, attempt=attempt,
        model="m", provider="p", prompt_version="1",
    )


def _record(gid, cve_id, rcs, variant_set="s" * 64):
    results = [
        {"variant_id": vid, "operator_id": "op", "rc": rc, "outcome": outcome_of(rc), "tail": ""}
        for vid, rc in rcs
    ]
    return {"generation_id": gid, "variant_set": variant_set,
            **summarize(cve_id, results, apply_ok=True)}


def _variant_rows(conn, gid):
    return conn.execute(
        "SELECT variant_id, apply_ok, exploit_rc, decision, variant_set FROM evaluations "
        "WHERE generation_id=? AND oracle_kind='variant' ORDER BY id", (gid,),
    ).fetchall()


def test_controls_roundtrip_matches_tsv():
    """Kabul ölçütü: kontrol kayıtları bellekteki DB'ye yazılıp geri okununca
    örnek başına sayılar ve PGS patch_variants_controls.tsv ile aynı.

    Varyant başına kontrol JSON'u saklanmadı; kayıtlar TSV sayılarından ve kabul
    paketinden yeniden kurulur. Bu ölçümü değil, içe aktarım yolunu sınar.
    """
    with CONTROLS_TSV.open(encoding="utf-8", newline="") as fh:
        expected = list(csv.DictReader(fh, delimiter="\t"))
    assert len(expected) == 30
    conn, exp = _mem()
    digest = variant_set_digest(ACCEPTED)
    gids = {}
    for attempt, row in enumerate(expected, start=1):
        cve = row["cve_id"]
        ids = [v["variant_id"] for v in load_accepted(ACCEPTED, cve)]
        assert len(ids) == int(row["n_accepted"]), cve
        n_def, n_inf = int(row["n_defended"]), int(row["n_infra"])
        rcs = [0] * n_def + [-1] * n_inf + [1] * (len(ids) - n_def - n_inf)
        gid = _gen(conn, exp, cve, attempt=attempt)
        gids[gid] = (row["control"], cve)
        rec = _record(gid, cve, list(zip(ids, rcs)), variant_set=digest)
        assert imp.import_record(conn, rec, accepted_dir=ACCEPTED) == len(ids)

    got = []
    for r in conn.execute(
        "SELECT generation_id, MIN(apply_ok) AS ok, COUNT(*) AS n, "
        "SUM(decision='defended') AS d, SUM(decision='infra_error') AS i "
        "FROM evaluations WHERE oracle_kind='variant' GROUP BY generation_id ORDER BY generation_id"
    ):
        pgs = "" if r["i"] else str(r["d"] / r["n"])
        control, cve = gids[r["generation_id"]]
        got.append({"control": control, "cve_id": cve, "apply_ok": str(bool(r["ok"])),
                    "n_accepted": str(r["n"]), "n_defended": str(r["d"]),
                    "n_infra": str(r["i"]), "pgs": pgs})
    assert got == expected
    total = conn.execute("SELECT COUNT(*) FROM evaluations").fetchone()[0]
    assert total == 2 * sum(int(r["n_accepted"]) for r in expected if r["control"] == "gold")


def test_apply_fail_writes_one_row_without_variant():
    conn, exp = _mem()
    gid = _gen(conn, exp, "CVE-1")
    rec = {"generation_id": gid, "variant_set": "s" * 64,
           **summarize("CVE-1", [], apply_ok=False, apply_error="patch does not apply")}
    assert imp.import_record(conn, rec) == 1
    rows = _variant_rows(conn, gid)
    assert [tuple(r) for r in rows] == [(None, 0, None, "apply_fail", "s" * 64)]
    assert imp.import_record(conn, rec) == 0  # tekrar: çift satır yok
    assert len(_variant_rows(conn, gid)) == 1


def test_reimport_is_idempotent_and_conflict_is_refused():
    conn, exp = _mem()
    gid = _gen(conn, exp, "CVE-1")
    rec = _record(gid, "CVE-1", [("original", 0), ("v2", 1), ("v3", -1)])
    assert imp.import_record(conn, rec) == 3
    assert [r["decision"] for r in _variant_rows(conn, gid)] == [
        "defended", "still_vulnerable", "infra_error"]
    assert imp.import_record(conn, rec) == 0
    with pytest.raises(ValueError, match="farkli"):
        imp.import_record(conn, _record(gid, "CVE-1", [("original", 0), ("v2", 0), ("v3", -1)]))
    fail = {"generation_id": gid, "variant_set": "s" * 64,
            **summarize("CVE-1", [], apply_ok=False)}
    with pytest.raises(ValueError, match="farkli"):
        imp.import_record(conn, fail)
    assert len(_variant_rows(conn, gid)) == 3
    # Başka bir varyant kümesiyle ölçüm ayrı satır olarak yazılabilir.
    assert imp.import_record(conn, _record(gid, "CVE-1", [("original", 0)], variant_set="t" * 64)) == 1


def test_import_refuses_controls_and_wrong_generation():
    conn, exp = _mem()
    gid = _gen(conn, exp, "CVE-1")
    with pytest.raises(ValueError, match="generation_id yok"):
        imp.import_record(conn, _record(None, "CVE-1", [("original", 0)]))
    with pytest.raises(ValueError, match="CVE-1 icin"):
        imp.import_record(conn, _record(gid, "CVE-2", [("original", 0)]))
    with pytest.raises(ValueError, match="yok"):
        imp.import_record(conn, _record(gid + 1, "CVE-1", [("original", 0)]))
    with pytest.raises(ValueError, match="variant_set"):
        imp.import_record(conn, _record(gid, "CVE-1", [("original", 0)], variant_set=None))
    assert conn.execute("SELECT COUNT(*) FROM evaluations").fetchone()[0] == 0


def test_import_checks_ids_against_package_when_digest_matches():
    conn, exp = _mem()
    cve = "CVE-2024-53861"
    ids = [v["variant_id"] for v in load_accepted(ACCEPTED, cve)]
    gid = _gen(conn, exp, cve)
    rec = _record(gid, cve, [(i, 0) for i in ids[:-1]], variant_set=variant_set_digest(ACCEPTED))
    with pytest.raises(ValueError, match="kabul paketi"):
        imp.import_record(conn, rec, accepted_dir=ACCEPTED)


def test_evaluation_rows_rejects_inconsistent_records():
    rec = _record(1, "CVE-1", [("original", 0)])
    rec["variants"][0]["outcome"] = "still_vulnerable"
    with pytest.raises(ValueError, match="outcome"):
        evaluation_rows(rec)
    with pytest.raises(ValueError, match="iki kez"):
        evaluation_rows(_record(1, "CVE-1", [("original", 0), ("original", 0)]))
    with pytest.raises(ValueError, match="varyant sonucu yok"):
        evaluation_rows(summarize("CVE-1", [], apply_ok=True))


def test_variant_rows_are_constrained_by_check():
    conn, exp = _mem()
    gid = _gen(conn, exp, "CVE-1")
    bad = [
        dict(oracle_kind="variant", variant_id="original", decision="plausible", variant_set="s"),
        dict(oracle_kind="variant", variant_id="original", decision="apply_fail", variant_set="s"),
        dict(oracle_kind="variant", variant_id=None, decision="defended", variant_set="s"),
        dict(oracle_kind="variant", variant_id="original", decision="defended", variant_set=None),
        dict(oracle_kind="original", variant_id=None, decision="plausible", variant_set="s"),
    ]
    for kw in bad:
        with pytest.raises(sqlite3.IntegrityError):
            db.log_evaluation(conn, generation_id=gid, **kw)
    db.log_evaluation(conn, generation_id=gid, oracle_kind="variant", variant_id="original",
                      decision="defended", variant_set="s")
    with pytest.raises(sqlite3.IntegrityError):  # benzersizlik indeksi
        db.log_evaluation(conn, generation_id=gid, oracle_kind="variant", variant_id="original",
                          decision="still_vulnerable", variant_set="s")
    db.log_evaluation(conn, generation_id=gid, oracle_kind="variant", decision="apply_fail",
                      variant_set="s", oracle_version="v3")
    with pytest.raises(sqlite3.IntegrityError):  # NULL variant_id de tekrar edemez
        db.log_evaluation(conn, generation_id=gid, oracle_kind="variant", decision="apply_fail",
                          variant_set="s", oracle_version="v3")


def test_variant_set_digest_tracks_package_content(tmp_path):
    pkg = tmp_path / "accepted"
    shutil.copytree(ACCEPTED, pkg)
    first = variant_set_digest(pkg)
    assert first == variant_set_digest(ACCEPTED)
    assert len(first) == 64
    victim = pkg / "CVE-2024-53861.json"
    victim.write_bytes(victim.read_bytes() + b" ")
    assert variant_set_digest(pkg) != first
    (pkg / "manifest.json").unlink()
    with pytest.raises(FileNotFoundError):
        variant_set_digest(pkg)
