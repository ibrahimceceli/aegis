import json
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


# oracle_version sutunu eklenmeden onceki evaluations semasi.
LEGACY_EVALUATIONS = """
CREATE TABLE evaluations (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    generation_id  INTEGER NOT NULL REFERENCES generations(id),
    oracle_kind    TEXT NOT NULL CHECK (oracle_kind IN ('original', 'variant')),
    variant_id     TEXT,
    apply_ok       INTEGER,
    functional_rc  INTEGER,
    exploit_rc     INTEGER,
    decision       TEXT NOT NULL,
    duration_s     REAL,
    log_path       TEXT,
    created_at     REAL NOT NULL,
    CHECK (oracle_kind = 'variant' OR variant_id IS NULL)
);
CREATE INDEX idx_eval_gen ON evaluations(generation_id);
"""


def _legacy_db(path, with_default_column=False):
    raw = sqlite3.connect(str(path))
    raw.execute("CREATE TABLE experiments (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE,"
                " created_at REAL NOT NULL, git_commit TEXT, notes TEXT)")
    raw.execute("CREATE TABLE generations (id INTEGER PRIMARY KEY AUTOINCREMENT, experiment_id INTEGER NOT NULL"
                " REFERENCES experiments(id), vuln_id TEXT NOT NULL, attempt INTEGER NOT NULL DEFAULT 1,"
                " seed INTEGER, model TEXT NOT NULL, provider TEXT NOT NULL, prompt_version TEXT NOT NULL,"
                " context_strategy TEXT, context_json TEXT, temperature REAL, prompt_tokens INTEGER,"
                " completion_tokens INTEGER, latency_s REAL, raw_response TEXT, patch_diff TEXT,"
                " created_at REAL NOT NULL)")
    raw.executescript(LEGACY_EVALUATIONS)
    raw.execute("INSERT INTO experiments (id, name, created_at) VALUES (1, 'e', 0)")
    raw.execute(
        "INSERT INTO generations (id, experiment_id, vuln_id, model, provider, prompt_version, created_at)"
        " VALUES (1, 1, 'v', 'm', 'p', '1', 0)"
    )
    raw.execute(
        "INSERT INTO evaluations (generation_id, oracle_kind, decision, created_at)"
        " VALUES (1, 'original', 'fail_both', 0)"
    )
    if with_default_column:
        # Onceki _migrate'in yaptigi: sutun DEFAULT 'v1' ile eklenmis, sonra bir v2 satiri yazilmis.
        raw.execute("ALTER TABLE evaluations ADD COLUMN oracle_version TEXT NOT NULL DEFAULT 'v1'")
        raw.execute(
            "INSERT INTO evaluations (generation_id, oracle_kind, decision, created_at, oracle_version)"
            " VALUES (1, 'original', 'plausible', 0, 'v2')"
        )
        raw.execute(  # supersede_oracle_rows.py etiketi korunmali
            "INSERT INTO evaluations (generation_id, oracle_kind, decision, created_at, oracle_version)"
            " VALUES (1, 'original', 'fail_exploit', 0, 'v2-superseded')"
        )
    raw.commit()
    raw.close()


def _version_default(conn):
    col = [r for r in conn.execute("PRAGMA table_info(evaluations)") if r["name"] == "oracle_version"]
    assert len(col) == 1
    return col[0]["dflt_value"]


def test_oracle_version_migration_labels_old_rows_v1(tmp_path):
    """Eski (kirli fonksiyonel sinyalli) satirlar v1, yeni satirlar v2 olmali."""
    path = tmp_path / "old.db"
    _legacy_db(path)

    conn = db.connect(path)
    db.connect(path)  # ikinci baglanti: gecis idempotent olmali
    old = conn.execute("SELECT oracle_version FROM evaluations WHERE decision='fail_both'").fetchone()
    assert old["oracle_version"] == "v1"
    assert _version_default(conn) is None

    db.log_evaluation(conn, generation_id=1, oracle_kind="original", decision="fail_exploit")
    new = conn.execute("SELECT oracle_version FROM evaluations WHERE decision='fail_exploit'").fetchone()
    assert new["oracle_version"] == "v2"


def test_migration_drops_v1_default_and_keeps_labels(tmp_path):
    path = tmp_path / "mid.db"
    _legacy_db(path, with_default_column=True)
    conn = db.connect(path)
    assert _version_default(conn) is None
    got = dict(conn.execute("SELECT decision, oracle_version FROM evaluations").fetchall())
    assert got == {"fail_both": "v1", "plausible": "v2", "fail_exploit": "v2-superseded"}
    idx = [r["name"] for r in conn.execute("PRAGMA index_list(evaluations)")]
    assert "idx_eval_gen" in idx
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1


def test_new_db_rejects_evaluation_without_oracle_version(tmp_path):
    """Varsayilan yok: surum verilmeyen kayit sessizce v1 olamaz."""
    conn = _conn(tmp_path)
    assert _version_default(conn) is None
    exp = db.get_or_create_experiment(conn, "x")
    gid = db.log_generation(conn, experiment_id=exp, vuln_id="v", model="m", provider="p", prompt_version="1")
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO evaluations (generation_id, oracle_kind, decision, created_at)"
            " VALUES (?, 'original', 'plausible', 0)", (gid,),
        )


def test_migration_adds_variant_set_and_keeps_rows(tmp_path):
    """Hafta 4 oncesi sema (oracle_version var, variant_set yok): satirlar aynen kalir."""
    path = tmp_path / "w3.db"
    _legacy_db(path, with_default_column=True)
    db.connect(path).close()  # (b) -> Hafta 3 semasi; variant_set'i sonra kaldir
    raw = sqlite3.connect(str(path))
    raw.executescript(
        "DROP INDEX uq_eval_variant;"
        "ALTER TABLE evaluations RENAME TO e_old;"
        + LEGACY_EVALUATIONS.replace(
            "CHECK (oracle_kind = 'variant' OR variant_id IS NULL)",
            "oracle_version TEXT NOT NULL, CHECK (oracle_kind = 'variant' OR variant_id IS NULL)",
        ).replace("CREATE INDEX idx_eval_gen", "DROP INDEX idx_eval_gen; CREATE INDEX idx_eval_gen")
        + "INSERT INTO evaluations SELECT id, generation_id, oracle_kind, variant_id, apply_ok,"
        " functional_rc, exploit_rc, decision, duration_s, log_path, created_at, oracle_version"
        " FROM e_old; DROP TABLE e_old;"
    )
    raw.commit()
    before = [tuple(r) for r in raw.execute("SELECT * FROM evaluations ORDER BY id")]
    raw.close()
    assert len(before) == 3

    conn = db.connect(path)
    db.connect(path).close()  # gecis idempotent
    cols = [r["name"] for r in conn.execute("PRAGMA table_info(evaluations)")]
    assert cols[-1] == "variant_set"
    after = [tuple(r)[:-1] + (r["variant_set"],)
             for r in conn.execute("SELECT * FROM evaluations ORDER BY id")]
    assert after == [row + (None,) for row in before]
    idx = [r["name"] for r in conn.execute("PRAGMA index_list(evaluations)")]
    assert {"idx_eval_gen", "uq_eval_variant"} <= set(idx)
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    db.log_evaluation(conn, generation_id=1, oracle_kind="variant", variant_id="original",
                      decision="defended", variant_set="s")
    with pytest.raises(sqlite3.IntegrityError):
        db.log_evaluation(conn, generation_id=1, oracle_kind="variant", variant_id="original",
                          decision="plausible", variant_set="s")


def _week4_step5_ddl():
    """6. adim oncesi (is 2) evaluations semasi: 'static' yok."""
    ddl = db._evaluations_ddl()
    start = ddl.index("    -- 6. adım kararları")
    old = ddl[:start].rstrip().rstrip(",") + "\n);"
    old = old.replace("'variant', 'static'", "'variant'")
    old = old.replace("CHECK (oracle_kind <> 'variant' OR (", "CHECK (oracle_kind = 'original' OR (")
    assert "'static'" not in old
    return old


def test_migration_adds_static_kind_and_keeps_rows(tmp_path):
    """Is 2 semasi (variant_set var, 'static' yok): satirlar aynen kalir, static yazilabilir."""
    path = tmp_path / "w4.db"
    db.connect(path).close()
    raw = sqlite3.connect(str(path))
    raw.executescript(
        "DROP INDEX uq_eval_variant; DROP INDEX uq_eval_static; DROP INDEX idx_eval_gen;"
        "DROP TABLE evaluations;" + _week4_step5_ddl()
        + "CREATE INDEX idx_eval_gen ON evaluations(generation_id);"
        + db._EVAL_VARIANT_UNIQUE + ";"
        "INSERT INTO experiments (id, name, created_at) VALUES (1, 'e', 0);"
        "INSERT INTO generations (id, experiment_id, vuln_id, model, provider, prompt_version,"
        " created_at) VALUES (1, 1, 'v', 'm', 'p', '1', 0);"
        "INSERT INTO evaluations (generation_id, oracle_kind, decision, created_at, oracle_version)"
        " VALUES (1, 'original', 'plausible', 1.5, 'v2');"
        "INSERT INTO evaluations (generation_id, oracle_kind, variant_id, apply_ok, exploit_rc,"
        " decision, created_at, oracle_version, variant_set)"
        " VALUES (1, 'variant', 'original', 1, 0, 'defended', 2.5, 'v2', 's');"
    )
    raw.commit()
    with pytest.raises(sqlite3.IntegrityError):  # eski sema static'i reddeder
        raw.execute("INSERT INTO evaluations (generation_id, oracle_kind, decision, created_at,"
                    " oracle_version) VALUES (1, 'static', 'clean', 0, 'x')")
    before = [tuple(r) for r in raw.execute("SELECT * FROM evaluations ORDER BY id")]
    raw.close()
    assert len(before) == 2

    conn = db.connect(path)
    db.connect(path).close()  # gecis idempotent
    after = [tuple(r) for r in conn.execute("SELECT * FROM evaluations ORDER BY id")]
    assert after == before
    idx = [r["name"] for r in conn.execute("PRAGMA index_list(evaluations)")]
    assert {"idx_eval_gen", "uq_eval_variant", "uq_eval_static"} <= set(idx)
    assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

    assert db.log_static_evaluation(conn, generation_id=1, decision="clean",
                                    oracle_version="semgrep-1/abc", apply_ok=True) == 1
    assert db.log_static_evaluation(conn, generation_id=1, decision="clean",
                                    oracle_version="semgrep-1/abc", apply_ok=True) == 0
    with pytest.raises(ValueError):
        db.log_static_evaluation(conn, generation_id=1, decision="new_critical",
                                 oracle_version="semgrep-1/abc")
    # Baska arac surumu ayri olcumdur.
    assert db.log_static_evaluation(conn, generation_id=1, decision="new_critical",
                                    oracle_version="semgrep-2/def") == 1


def test_static_rows_are_constrained_by_check(tmp_path):
    conn = _conn(tmp_path)
    exp = db.get_or_create_experiment(conn, "x", git_commit="abc")
    gid = db.log_generation(conn, experiment_id=exp, vuln_id="v", model="m", provider="p",
                            prompt_version="1")
    for decision in ("clean", "new_critical", "infra_error"):
        db.log_evaluation(conn, generation_id=gid, oracle_kind="static", decision=decision,
                          oracle_version=f"s-{decision}")
    bad = [
        dict(decision="plausible"),
        dict(decision="defended"),
        dict(decision="clean", variant_id="original"),
        dict(decision="clean", variant_set="s"),
    ]
    for kw in bad:
        with pytest.raises(sqlite3.IntegrityError):
            db.log_evaluation(conn, generation_id=gid, oracle_kind="static",
                              oracle_version="s-bad", **kw)
    with pytest.raises(sqlite3.IntegrityError):  # uq_eval_static
        db.log_evaluation(conn, generation_id=gid, oracle_kind="static", decision="clean",
                          oracle_version="s-clean")
    # 5. adim CHECK'i static'e uygulanmaz, static CHECK'i variant'a uygulanmaz.
    db.log_evaluation(conn, generation_id=gid, oracle_kind="variant", variant_id="original",
                      decision="defended", variant_set="s")
    with pytest.raises(sqlite3.IntegrityError):
        db.log_evaluation(conn, generation_id=gid, oracle_kind="variant", variant_id="o2",
                          decision="clean", variant_set="s")


def _gate(conn, **kw):
    base = dict(run_label="pilot", cve_id="CVE-1", variant_id="original",
                operator_id="identity", decision="accepted", git_commit="abc")
    base.update(kw)
    return db.log_gate_result(conn, **base)


def test_gate_result_roundtrip(tmp_path):
    conn = _conn(tmp_path)
    rid = _gate(conn, hypothesis="accepted", vulnerable_rc=1, fixed_rc=0,
                vulnerable_failure={"category": "assertion", "token": None, "summary": "assert x", "detail": "uzun"},
                vulnerable_s=0.5, fixed_s=0.1)
    row = conn.execute("SELECT * FROM gate_results WHERE id = ?", (rid,)).fetchone()
    assert row["decision"] == "accepted" and row["recorded_decision"] == "accepted"
    assert row["hypothesis_match"] == 1 and row["source"] == "run"
    stored = json.loads(row["vulnerable_failure"])
    assert stored == {"category": "assertion", "token": None, "summary": "assert x"}  # detail yazilmaz
    assert row["fixed_failure"] is None


def test_gate_result_unique_per_run_and_replace(tmp_path):
    conn = _conn(tmp_path)
    _gate(conn)
    with pytest.raises(sqlite3.IntegrityError):
        _gate(conn)
    _gate(conn, decision="infra_error", error="RuntimeError: x", replace=True)
    rows = conn.execute("SELECT decision, error FROM gate_results").fetchall()
    assert [tuple(r) for r in rows] == [("infra_error", "RuntimeError: x")]
    _gate(conn, run_label="rest")  # baska etiket ayri satir
    assert conn.execute("SELECT COUNT(*) FROM gate_results").fetchone()[0] == 2


def test_gate_result_decisions_match_variant_gate(tmp_path):
    from aegis.variant_gate import DECISIONS

    conn = _conn(tmp_path)
    for i, decision in enumerate(DECISIONS):
        _gate(conn, variant_id=f"v{i}", decision=decision)
    with pytest.raises(sqlite3.IntegrityError):
        _gate(conn, variant_id="bogus", decision="plausible")


def test_gate_results_not_linked_to_generations(tmp_path):
    """Sizdirma yasagi: kapi sonuclari uretime bagli degil."""
    conn = _conn(tmp_path)
    cols = [r["name"] for r in conn.execute("PRAGMA table_info(gate_results)")]
    assert not any("generation" in c for c in cols)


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
