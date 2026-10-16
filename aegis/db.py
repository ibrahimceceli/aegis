"""SQLite loglama şeması ve yardımcıları.

Plan ilkesi: loglama 1. haftadan açık. Her üretim ve her değerlendirme kaydedilir
(model/prompt sürümü, bağlam, token, süre, karar, deneme sayısı).

VARYANT SIZDIRMA YASAĞI: `generations` tablosunda varyantla ilgili hiçbir alan
yoktur; üretim aşaması varyantları görmez. Varyant sonuçları yalnızca
`evaluations` tablosuna, üretimden SONRA yazılır (oracle_kind='variant').
"""
from __future__ import annotations

import json
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any, Optional

_REPO_ROOT = Path(__file__).resolve().parent.parent


def current_git_commit(repo: Optional[Path] = None) -> Optional[str]:
    """Çalışma anındaki kısa commit kimliği; izlenen dosyalar değişmişse '-dirty' eki.

    Git yoksa ya da depo değilse None döner (loglama asla bu yüzden kırılmaz).
    """
    cwd = str(repo or _REPO_ROOT)
    try:
        sha = subprocess.run(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=cwd, capture_output=True, text=True, timeout=10, check=True,
        ).stdout.strip()
        dirty = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"],
            cwd=cwd, capture_output=True, text=True, timeout=10, check=True,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return f"{sha}-dirty" if dirty else sha

SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS experiments (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL UNIQUE,
    created_at  REAL NOT NULL,
    git_commit  TEXT,
    notes       TEXT
);

-- Her satır bir yama üretim denemesi (bir LLM çağrısı).
CREATE TABLE IF NOT EXISTS generations (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    experiment_id     INTEGER NOT NULL REFERENCES experiments(id),
    vuln_id           TEXT NOT NULL,
    attempt           INTEGER NOT NULL DEFAULT 1,   -- aynı örnek için kaçıncı deneme
    seed              INTEGER,
    model             TEXT NOT NULL,                -- örn. Qwen/Qwen2.5-Coder-32B-Instruct-AWQ
    provider          TEXT NOT NULL,                -- örn. kaggle-vllm
    prompt_version    TEXT NOT NULL,
    context_strategy  TEXT,                         -- örn. direct, taint-greedy, ...
    context_json      TEXT,                         -- bağlama giren parçaların kimlikleri
    temperature       REAL,
    prompt_tokens     INTEGER,
    completion_tokens INTEGER,
    latency_s         REAL,
    raw_response      TEXT,
    patch_diff        TEXT,
    created_at        REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_gen_vuln ON generations(experiment_id, vuln_id);

-- Her satır bir yamanın bir oracle'a karşı sonucu.
CREATE TABLE IF NOT EXISTS evaluations (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    generation_id  INTEGER NOT NULL REFERENCES generations(id),
    oracle_kind    TEXT NOT NULL CHECK (oracle_kind IN ('original', 'variant')),
    variant_id     TEXT,                            -- yalnızca oracle_kind='variant' için
    apply_ok       INTEGER,                         -- yama uygulandı mı (0/1)
    functional_rc  INTEGER,
    exploit_rc     INTEGER,
    decision       TEXT NOT NULL,                   -- örn. plausible, apply_fail, ...
    duration_s     REAL,
    log_path       TEXT,
    created_at     REAL NOT NULL,
    oracle_version TEXT NOT NULL,                    -- v1 / v2 / v2-superseded; varsayılan YOK
    CHECK (oracle_kind = 'variant' OR variant_id IS NULL)
);
CREATE INDEX IF NOT EXISTS idx_eval_gen ON evaluations(generation_id);

-- Varyant kabul kapısı (plan 6.2): her satır bir varyantın bir koşudaki kararı.
-- Üretimden bağımsızdır; generations tablosuna bağlanmaz (sızdırma yasağı).
CREATE TABLE IF NOT EXISTS gate_results (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    run_label          TEXT NOT NULL,               -- örn. pilot, catalog, rest
    cve_id             TEXT NOT NULL,
    variant_id         TEXT NOT NULL,
    operator_id        TEXT NOT NULL,
    hypothesis         TEXT,
    vulnerable_rc      INTEGER,
    fixed_rc           INTEGER,
    vulnerable_failure TEXT,                        -- JSON {category, token, summary}
    fixed_failure      TEXT,                        -- JSON {category, token, summary}
    decision           TEXT NOT NULL CHECK (decision IN (
                           'accepted', 'rejected_not_positive', 'rejected_not_relevant',
                           'rejected_wrong_failure', 'infra_error')),
    recorded_decision  TEXT,                        -- koşu anında yazılan karar (içe aktarımda eski kural)
    hypothesis_match   INTEGER,
    vulnerable_s       REAL,
    fixed_s            REAL,
    error              TEXT,                        -- runner istisnası (infra_error)
    source             TEXT NOT NULL,               -- 'run' ya da 'import:<json yolu>'
    git_commit         TEXT,
    created_at         REAL NOT NULL,
    UNIQUE (run_label, cve_id, variant_id)
);
CREATE INDEX IF NOT EXISTS idx_gate_variant ON gate_results(cve_id, variant_id);
"""

# Eski evaluations sütunları (oracle_version hariç), tablo yeniden kurulurken kopyalanır.
_EVAL_COLS = (
    "id, generation_id, oracle_kind, variant_id, apply_ok, functional_rc, "
    "exploit_rc, decision, duration_s, log_path, created_at"
)


# oracle_version:
#   v1 = fonksiyonel kosu exploit testini de iceriyordu (aday dizin 'vulnerable' kalintisi);
#        yalnizca 'plausible' karari gecerli, fail_both/fail_exploit/fail_functional ayrimi GECERSIZ.
#   v2 = aday dizinde exploit testi kalintilari git HEAD'e sifirlandi (fork --clean-tests);
#        fonksiyonel kosu yalnizca regresyonu olcer, tum karar siniflari gecerli.
DEFAULT_ORACLE_VERSION = "v2"


def _evaluations_ddl() -> str:
    """SCHEMA'daki evaluations CREATE ifadesi (IF NOT EXISTS'siz), yeniden kurulum icin."""
    start = SCHEMA.index("CREATE TABLE IF NOT EXISTS evaluations")
    end = SCHEMA.index(");", start) + 2
    return SCHEMA[start:end].replace(" IF NOT EXISTS", "", 1)


def _migrate(conn: sqlite3.Connection) -> None:
    """Eski evaluations tablosunu yeni semaya tasir.

    Iki eski bicim var: (a) oracle_version sutunu hic yok; (b) sutun ALTER ile
    DEFAULT 'v1' olarak eklenmis. (b)'de oracle_version vermeyen her yeni kayit
    sessizce v1 olurdu. SQLite varsayilani kaldirmaya izin vermedigi icin tablo
    yeniden kurulur. Mevcut satirlarin etiketi korunur; sutunu olmayanlar v1 olur
    (kirli fonksiyonel sinyal donemi).
    """
    info = {r["name"]: r for r in conn.execute("PRAGMA table_info(evaluations)")}
    col = info.get("oracle_version")
    if col is not None and col["dflt_value"] is None:
        return
    version_src = "oracle_version" if col is not None else "'v1'"
    conn.commit()
    conn.execute("PRAGMA foreign_keys = OFF")  # transaction icinde etkisiz; once kapatilir
    try:
        # DDL de geri alinabilsin diye acik transaction (sqlite3 DDL'de kendisi baslatmaz).
        conn.execute("BEGIN")
        try:
            conn.execute("ALTER TABLE evaluations RENAME TO evaluations_legacy")
            conn.execute(_evaluations_ddl())
            conn.execute(
                f"INSERT INTO evaluations ({_EVAL_COLS}, oracle_version) "
                f"SELECT {_EVAL_COLS}, {version_src} FROM evaluations_legacy"
            )
            conn.execute("DROP TABLE evaluations_legacy")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_eval_gen ON evaluations(generation_id)")
        except Exception:
            conn.rollback()
            raise
        conn.commit()
    finally:
        conn.execute("PRAGMA foreign_keys = ON")


def connect(path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    _migrate(conn)
    from aegis.accepted_set import ensure_current_view

    ensure_current_view(conn)
    return conn


def get_or_create_experiment(
    conn: sqlite3.Connection,
    name: str,
    git_commit: Optional[str] = None,
    notes: Optional[str] = None,
) -> int:
    row = conn.execute("SELECT id FROM experiments WHERE name = ?", (name,)).fetchone()
    if row:
        return int(row["id"])
    if git_commit is None:
        git_commit = current_git_commit()
    cur = conn.execute(
        "INSERT INTO experiments (name, created_at, git_commit, notes) VALUES (?, ?, ?, ?)",
        (name, time.time(), git_commit, notes),
    )
    conn.commit()
    return int(cur.lastrowid)


def log_generation(
    conn: sqlite3.Connection,
    *,
    experiment_id: int,
    vuln_id: str,
    model: str,
    provider: str,
    prompt_version: str,
    attempt: int = 1,
    seed: Optional[int] = None,
    context_strategy: Optional[str] = None,
    context: Optional[Any] = None,
    temperature: Optional[float] = None,
    prompt_tokens: Optional[int] = None,
    completion_tokens: Optional[int] = None,
    latency_s: Optional[float] = None,
    raw_response: Optional[str] = None,
    patch_diff: Optional[str] = None,
) -> int:
    cur = conn.execute(
        """INSERT INTO generations
           (experiment_id, vuln_id, attempt, seed, model, provider, prompt_version,
            context_strategy, context_json, temperature, prompt_tokens,
            completion_tokens, latency_s, raw_response, patch_diff, created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            experiment_id, vuln_id, attempt, seed, model, provider, prompt_version,
            context_strategy,
            json.dumps(context, ensure_ascii=False) if context is not None else None,
            temperature, prompt_tokens, completion_tokens, latency_s,
            raw_response, patch_diff, time.time(),
        ),
    )
    conn.commit()
    return int(cur.lastrowid)


def log_evaluation(
    conn: sqlite3.Connection,
    *,
    generation_id: int,
    oracle_kind: str,
    decision: str,
    variant_id: Optional[str] = None,
    apply_ok: Optional[bool] = None,
    functional_rc: Optional[int] = None,
    exploit_rc: Optional[int] = None,
    duration_s: Optional[float] = None,
    log_path: Optional[str] = None,
    oracle_version: str = DEFAULT_ORACLE_VERSION,
) -> int:
    cur = conn.execute(
        """INSERT INTO evaluations
           (generation_id, oracle_kind, variant_id, apply_ok, functional_rc,
            exploit_rc, decision, duration_s, log_path, created_at, oracle_version)
           VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        (
            generation_id, oracle_kind, variant_id,
            None if apply_ok is None else int(apply_ok),
            functional_rc, exploit_rc, decision, duration_s, log_path, time.time(),
            oracle_version,
        ),
    )
    conn.commit()
    return int(cur.lastrowid)


GATE_FAILURE_KEYS = ("category", "token", "summary")

# git_commit icin "verilmedi" isareti: None bilerek "bilinmiyor" demektir (ice aktarim).
_AUTO_COMMIT = object()


def _failure_json(failure: Optional[dict]) -> Optional[str]:
    if failure is None:
        return None
    return json.dumps({k: failure.get(k) for k in GATE_FAILURE_KEYS}, ensure_ascii=False)


def log_gate_result(
    conn: sqlite3.Connection,
    *,
    run_label: str,
    cve_id: str,
    variant_id: str,
    operator_id: str,
    decision: str,
    source: str = "run",
    hypothesis: Optional[str] = None,
    vulnerable_rc: Optional[int] = None,
    fixed_rc: Optional[int] = None,
    vulnerable_failure: Optional[dict] = None,
    fixed_failure: Optional[dict] = None,
    recorded_decision: Optional[str] = None,
    vulnerable_s: Optional[float] = None,
    fixed_s: Optional[float] = None,
    error: Optional[str] = None,
    git_commit: Any = _AUTO_COMMIT,
    replace: bool = False,
    commit: bool = True,
) -> int:
    """Bir kapi kararini yazar. Ayni (run_label, cve_id, variant_id) ikinci kez
    yazilirsa IntegrityError; replace=True ise eski satirin yerine gecer.

    git_commit verilmezse calisma anindaki commit yazilir (konteynerde git yoksa None);
    git_commit=None acikca 'bilinmiyor' demektir.
    """
    if git_commit is _AUTO_COMMIT:
        git_commit = current_git_commit()
    if recorded_decision is None:
        recorded_decision = decision
    verb = "INSERT OR REPLACE" if replace else "INSERT"
    cur = conn.execute(
        f"""{verb} INTO gate_results
           (run_label, cve_id, variant_id, operator_id, hypothesis,
            vulnerable_rc, fixed_rc, vulnerable_failure, fixed_failure,
            decision, recorded_decision, hypothesis_match, vulnerable_s, fixed_s,
            error, source, git_commit, created_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            run_label, cve_id, variant_id, operator_id, hypothesis,
            vulnerable_rc, fixed_rc,
            _failure_json(vulnerable_failure), _failure_json(fixed_failure),
            decision, recorded_decision,
            None if hypothesis is None else int(decision == hypothesis),
            vulnerable_s, fixed_s, error, source, git_commit, time.time(),
        ),
    )
    if commit:
        conn.commit()
    return int(cur.lastrowid)
