import sqlite3

import pytest

from aegis import db


def _conn(tmp_path):
    return db.connect(tmp_path / "t.db")


def test_roundtrip(tmp_path):
    conn = _conn(tmp_path)
    exp = db.get_or_create_experiment(conn, "baseline-direct")
    assert db.get_or_create_experiment(conn, "baseline-direct") == exp  # idempotent

    gid = db.log_generation(
        conn,
        experiment_id=exp,
        vuln_id="CVE-2018-7753",
        model="Qwen/Qwen2.5-Coder-32B-Instruct-AWQ",
        provider="kaggle-vllm",
        prompt_version="direct-v1",
        prompt_tokens=42,
        completion_tokens=300,
        latency_s=48.3,
        context={"files": ["a.py"]},
    )
    eid = db.log_evaluation(
        conn, generation_id=gid, oracle_kind="original",
        decision="plausible", apply_ok=True, functional_rc=0, exploit_rc=0,
    )
    row = conn.execute("SELECT * FROM evaluations WHERE id = ?", (eid,)).fetchone()
    assert row["apply_ok"] == 1 and row["decision"] == "plausible"


def test_variant_id_only_for_variant_kind(tmp_path):
    conn = _conn(tmp_path)
    exp = db.get_or_create_experiment(conn, "x")
    gid = db.log_generation(
        conn, experiment_id=exp, vuln_id="v", model="m", provider="p", prompt_version="1"
    )
    with pytest.raises(sqlite3.IntegrityError):
        db.log_evaluation(
            conn, generation_id=gid, oracle_kind="original",
            decision="plausible", variant_id="v1",
        )
    with pytest.raises(sqlite3.IntegrityError):
        db.log_evaluation(
            conn, generation_id=gid, oracle_kind="bogus", decision="plausible",
        )


def test_oracle_version_migration_labels_old_rows_v1(tmp_path):
    """Eski (kirli fonksiyonel sinyalli) satirlar v1, yeni satirlar v2 olmali."""
    path = tmp_path / "old.db"
    raw = sqlite3.connect(str(path))
    raw.executescript(db.SCHEMA)  # oracle_version sutunu olmayan eski sema
    raw.execute(
        "INSERT INTO experiments (id, name, created_at) VALUES (1, 'e', 0)"
    )
    raw.execute(
        "INSERT INTO generations (id, experiment_id, vuln_id, model, provider, prompt_version, created_at)"
        " VALUES (1, 1, 'v', 'm', 'p', '1', 0)"
    )
    raw.execute(
        "INSERT INTO evaluations (generation_id, oracle_kind, decision, created_at)"
        " VALUES (1, 'original', 'fail_both', 0)"
    )
    raw.commit()
    raw.close()

    conn = db.connect(path)
    db.connect(path)  # ikinci baglanti: gecis idempotent olmali
    old = conn.execute("SELECT oracle_version FROM evaluations WHERE decision='fail_both'").fetchone()
    assert old["oracle_version"] == "v1"

    db.log_evaluation(conn, generation_id=1, oracle_kind="original", decision="fail_exploit")
    new = conn.execute("SELECT oracle_version FROM evaluations WHERE decision='fail_exploit'").fetchone()
    assert new["oracle_version"] == "v2"


def test_experiment_git_commit_autofilled_and_explicit_wins(tmp_path):
    conn = _conn(tmp_path)
    auto = db.get_or_create_experiment(conn, "auto")
    row = conn.execute("SELECT git_commit FROM experiments WHERE id = ?", (auto,)).fetchone()
    assert row["git_commit"] == db.current_git_commit()  # depo içinde: sha ya da sha-dirty

    expl = db.get_or_create_experiment(conn, "explicit", git_commit="abc123")
    row = conn.execute("SELECT git_commit FROM experiments WHERE id = ?", (expl,)).fetchone()
    assert row["git_commit"] == "abc123"


def test_current_git_commit_outside_repo_is_none(tmp_path):
    assert db.current_git_commit(tmp_path) is None


def test_generations_have_no_variant_columns(tmp_path):
    """Varyant sızdırma yasağı: üretim tablosunda varyant alanı olmamalı."""
    conn = _conn(tmp_path)
    cols = [r["name"] for r in conn.execute("PRAGMA table_info(generations)")]
    assert not any("variant" in c for c in cols)
