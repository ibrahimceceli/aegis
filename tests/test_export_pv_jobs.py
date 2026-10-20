"""5. adım iş listesi: export_pv_jobs.py (bellekte DB, gerçek DB yalnız salt okunur)."""
import csv
import hashlib
import importlib.util
import sqlite3
from pathlib import Path

import pytest

from aegis import db

ROOT = Path(__file__).resolve().parents[1]
REAL_DB = ROOT / "data" / "aegis.db"
ACCEPTED = ROOT / "data" / "variants" / "accepted"

_spec = importlib.util.spec_from_file_location(
    "export_pv_jobs", ROOT / "scripts" / "export_pv_jobs.py"
)
exp_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(exp_mod)


def _setup():
    conn = db.connect(":memory:")
    t0 = db.get_or_create_experiment(conn, "exp-t0", git_commit="abc")
    t07 = db.get_or_create_experiment(conn, "exp-t07", git_commit="abc")

    def gen(exp, vuln, attempt=1, diff="--- a/x\n+++ b/x\n"):
        return db.log_generation(
            conn, experiment_id=exp, vuln_id=vuln, attempt=attempt,
            model="m", provider="p", prompt_version="1", patch_diff=diff,
        )

    def ev(gid, decision, version="v2"):
        db.log_evaluation(conn, generation_id=gid, oracle_kind="original",
                          decision=decision, oracle_version=version)

    ids = {
        "ok": gen(t0, "CVE-A", diff="--- a/f\n+++ b/f\n@@ -1 +1 @@\n-x\r\n+ü\n"),
        "ok2": gen(t07, "CVE-A", attempt=3),
        "not_accepted": gen(t0, "CVE-B"),
        "v1_only": gen(t0, "CVE-A"),
        "v2_fail": gen(t0, "CVE-A"),
        "mixed": gen(t0, "CVE-A"),
        "empty": gen(t0, "CVE-A", diff=""),
    }
    ev(ids["ok"], "plausible")
    ev(ids["ok"], "plausible", version="v1")
    ev(ids["ok2"], "plausible")
    ev(ids["not_accepted"], "plausible")
    ev(ids["v1_only"], "plausible", version="v1")
    ev(ids["v2_fail"], "exploit_still_passes")
    ev(ids["mixed"], "plausible")
    ev(ids["mixed"], "functional_fail")
    ev(ids["empty"], "plausible", version="v1")
    return conn, ids


def test_default_selects_plausible_v2_with_accepted_cve():
    conn, ids = _setup()
    jobs = exp_mod.select_jobs(conn, {"CVE-A"})
    assert [j["gen_id"] for j in jobs] == [ids["ok"], ids["ok2"]]
    assert jobs[1]["experiment"] == "exp-t07" and jobs[1]["attempt"] == 3


def test_explicit_ids_are_validated():
    conn, ids = _setup()
    assert [j["gen_id"] for j in exp_mod.select_jobs(conn, {"CVE-A"}, [ids["ok2"]])] == [ids["ok2"]]
    for bad in ("not_accepted", "v1_only", "v2_fail", "mixed"):
        with pytest.raises(ValueError):
            exp_mod.select_jobs(conn, {"CVE-A"}, [ids[bad]])
    with pytest.raises(ValueError):
        exp_mod.select_jobs(conn, {"CVE-A"}, [9999])


def test_empty_diff_rejected():
    conn, ids = _setup()
    conn.execute("UPDATE evaluations SET oracle_version='v2' WHERE generation_id=?", (ids["empty"],))
    with pytest.raises(ValueError, match="patch_diff bos"):
        exp_mod.select_jobs(conn, {"CVE-A"})


def test_write_jobs_keeps_bytes_and_hash(tmp_path):
    conn, ids = _setup()
    jobs = exp_mod.select_jobs(conn, {"CVE-A"})
    exp_mod.write_jobs(jobs, tmp_path)
    raw = (tmp_path / f"{ids['ok']}.diff").read_bytes()
    assert raw == "--- a/f\n+++ b/f\n@@ -1 +1 @@\n-x\r\n+ü\n".encode("utf-8")
    with (tmp_path / "jobs.tsv").open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    assert tuple(rows[0]) == exp_mod.COLUMNS
    assert rows[0]["diff_sha256"] == hashlib.sha256(raw).hexdigest()
    assert [int(r["gen_id"]) for r in rows] == [ids["ok"], ids["ok2"]]


def test_accepted_cves_reads_names_only(tmp_path):
    (tmp_path / "CVE-A.json").write_text("not json", encoding="utf-8")
    (tmp_path / "manifest.json").write_text("{}", encoding="utf-8")
    assert exp_mod.accepted_cves(tmp_path) == {"CVE-A"}


def test_connect_ro_refuses_writes(tmp_path):
    path = tmp_path / "x.db"
    db.connect(path).close()
    conn = exp_mod.connect_ro(path)
    with pytest.raises(sqlite3.OperationalError):
        conn.execute("INSERT INTO experiments (name, created_at) VALUES ('x', 0)")
    conn.close()


@pytest.mark.skipif(not REAL_DB.exists(), reason="data/aegis.db yok")
def test_real_db_default_is_the_six():
    """Kart (iş 3): varsayılan sorgu 6 üretimi bulur; 50 ile 178'in diff'i aynı."""
    conn = exp_mod.connect_ro(REAL_DB)
    jobs = {j["gen_id"]: j for j in exp_mod.select_jobs(conn, exp_mod.accepted_cves(ACCEPTED))}
    assert sorted(jobs) == [37, 50, 143, 175, 177, 178]
    assert jobs[50]["diff_sha256"] == jobs[178]["diff_sha256"]
    assert jobs[50]["diff_sha256"].startswith("6b50a304")
