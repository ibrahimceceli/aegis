"""SQLite loglama şeması ve yardımcıları.

Plan ilkesi: loglama 1. haftadan açık. Her üretim ve her değerlendirme kaydedilir
(model/prompt sürümü, bağlam, token, süre, karar, deneme sayısı).

VARYANT SIZDIRMA YASAĞI: `generations` tablosunda varyantla ilgili hiçbir alan
yoktur; üretim aşaması varyantları görmez. Varyant sonuçları yalnızca
`evaluations` tablosuna, üretimden SONRA yazılır (oracle_kind='variant').
6. adım (statik yeniden analiz) sonuçları oracle_kind='static' satırlarıdır.
"""
from __future__ import annotations

import json
import logging
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

_REPO_ROOT = Path(__file__).resolve().parent.parent
_LOG = logging.getLogger(__name__)

# `-dirty` hesabına giren kod yolları (STATUS.md ve belge değişiklikleri hariç;
# data/ altındaki istem, kaynak ve kabul paketlerinin kendi SHA-256 doğrulamaları vardır).
GIT_DIRTY_PATHS: tuple[str, ...] = ("aegis", "scripts", "kaggle", "patches", "tests")


def current_git_commit(repo: Optional[Path] = None) -> Optional[str]:
    """Çalışma anındaki kısa commit kimliği; kod yollarındaki izlenen dosyalar değişmişse '-dirty' eki.

    Git yoksa ya da depo değilse uyarı günlüğü yazar ve None döner
    (loglama asla bu yüzden kırılmaz).
    """
    cwd = str(repo if repo is not None else _REPO_ROOT)
    dirty_specs = [f":(top){p}" for p in GIT_DIRTY_PATHS]
    step = "rev-parse"
    try:
        sha = subprocess.run(
            ["git", "--no-optional-locks", "rev-parse", "--short=12", "HEAD"],
            cwd=cwd, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=10, check=True,
        ).stdout.strip()
        if not sha:
            _LOG.warning("git_commit alinamadi (cwd=%s): bos rev-parse ciktisi", cwd)
            return None
        step = "status"
        dirty = subprocess.run(
            [
                "git", "--no-optional-locks", "--no-literal-pathspecs",
                "status", "--porcelain", "--untracked-files=no",
                "--", *dirty_specs,
            ],
            cwd=cwd, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=10, check=True,
        ).stdout.strip()
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or "").replace("\r\n", "\n").strip().replace("\n", " | ")[:200]
        _LOG.warning(
            "git_commit alinamadi (%s, cwd=%s, rc=%s): %s",
            step, cwd, exc.returncode, detail or exc,
        )
        return None
    except (OSError, subprocess.SubprocessError) as exc:
        _LOG.warning(
            "git_commit alinamadi (%s, cwd=%s): %s: %s",
            step, cwd, type(exc).__name__, exc,
        )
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
    oracle_kind    TEXT NOT NULL CHECK (oracle_kind IN ('original', 'variant', 'static')),
    variant_id     TEXT,                            -- yalnızca oracle_kind='variant' için
    apply_ok       INTEGER,                         -- yama uygulandı mı (0/1)
    functional_rc  INTEGER,
    exploit_rc     INTEGER,
    decision       TEXT NOT NULL,                   -- örn. plausible, apply_fail, ...
    duration_s     REAL,
    log_path       TEXT,
    created_at     REAL NOT NULL,
    oracle_version TEXT NOT NULL,                    -- v1 / v2 / v2-superseded; static: semgrep-<sürüm>/<kural özeti>; varsayılan YOK
    variant_set    TEXT,                            -- yalnızca 'variant': kabul paketi özeti
    CHECK (oracle_kind = 'variant' OR variant_id IS NULL),
    CHECK (oracle_kind = 'variant' OR variant_set IS NULL),
    -- 5. adım kararları (aegis/patch_variants.py). apply_fail tek satırdır ve
    -- variant_id taşımaz; diğer kararlar bir varyanta aittir.
    CHECK (oracle_kind <> 'variant' OR (
        variant_set IS NOT NULL
        AND decision IN ('defended', 'still_vulnerable', 'infra_error', 'apply_fail')
        AND (decision = 'apply_fail') = (variant_id IS NULL)
    )),
    -- 6. adım kararları, aegis/static_check.py. variant_id ve variant_set
    -- yukarıdaki CHECK'lerle boş.
    CHECK (oracle_kind <> 'static' OR decision IN ('clean', 'new_critical', 'infra_error'))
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

# Eski evaluations sütunları (oracle_version ve variant_set hariç), tablo yeniden
# kurulurken kopyalanır.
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


# 5. adim satirlari icin tekrar ice aktarim korumasi. Kismi indeks: 'original'
# satirlarinin tekrar korumasi ingest_evals.py'de; gercek DB'de ayni uretime ait
# birden cok 'original' satiri olabilir. apply_fail'in NULL variant_id'si COALESCE
# ile esitlenir (SQLite UNIQUE'te NULL'lar birbirinden farkli sayilir).
_EVAL_VARIANT_UNIQUE = (
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_eval_variant ON evaluations("
    "generation_id, COALESCE(variant_id, ''), oracle_version, variant_set) "
    "WHERE oracle_kind = 'variant'"
)
# 6. adim satirlari: uretim basina, olcum araci surumu (oracle_version) basina tek satir.
_EVAL_STATIC_UNIQUE = (
    "CREATE UNIQUE INDEX IF NOT EXISTS uq_eval_static ON evaluations("
    "generation_id, oracle_version) WHERE oracle_kind = 'static'"
)


def _evaluations_sql(conn: sqlite3.Connection) -> str:
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='evaluations'"
    ).fetchone()
    return row[0] if row else ""


def _migrate(conn: sqlite3.Connection) -> None:
    """Eski evaluations tablosunu yeni semaya tasir.

    Dort eski bicim var: (a) oracle_version sutunu hic yok; (b) sutun ALTER ile
    DEFAULT 'v1' olarak eklenmis; (c) variant_set sutunu ve 5. adim CHECK'leri yok;
    (d) oracle_kind CHECK'inde 'static' yok (6. adim oncesi).
    (b)'de oracle_version vermeyen her yeni kayit sessizce v1 olurdu. SQLite
    varsayilani kaldirmaya ve CHECK eklemeye izin vermedigi icin tablo yeniden
    kurulur. Mevcut satirlarin etiketi korunur; sutunu olmayanlar v1 olur (kirli
    fonksiyonel sinyal donemi); variant_set eski satirlarda bos kalir. Eski bir
    'variant' satiri yeni CHECK'lere uymazsa gecis geri alinir ve hata verir.
    """
    info = {r["name"]: r for r in conn.execute("PRAGMA table_info(evaluations)")}
    col = info.get("oracle_version")
    if (col is not None and col["dflt_value"] is None and "variant_set" in info
            and "'static'" in _evaluations_sql(conn)):
        conn.execute(_EVAL_VARIANT_UNIQUE)
        conn.execute(_EVAL_STATIC_UNIQUE)
        conn.commit()
        return
    version_src = "oracle_version" if col is not None else "'v1'"
    set_src = "variant_set" if "variant_set" in info else "NULL"
    conn.commit()
    conn.execute("PRAGMA foreign_keys = OFF")  # transaction icinde etkisiz; once kapatilir
    try:
        # DDL de geri alinabilsin diye acik transaction (sqlite3 DDL'de kendisi baslatmaz).
        conn.execute("BEGIN")
        try:
            conn.execute("ALTER TABLE evaluations RENAME TO evaluations_legacy")
            conn.execute(_evaluations_ddl())
            conn.execute(
                f"INSERT INTO evaluations ({_EVAL_COLS}, oracle_version, variant_set) "
                f"SELECT {_EVAL_COLS}, {version_src}, {set_src} FROM evaluations_legacy"
            )
            conn.execute("DROP TABLE evaluations_legacy")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_eval_gen ON evaluations(generation_id)")
            conn.execute(_EVAL_VARIANT_UNIQUE)
            conn.execute(_EVAL_STATIC_UNIQUE)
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
    variant_set: Optional[str] = None,
    commit: bool = True,
) -> int:
    cur = conn.execute(
        """INSERT INTO evaluations
           (generation_id, oracle_kind, variant_id, apply_ok, functional_rc,
            exploit_rc, decision, duration_s, log_path, created_at, oracle_version,
            variant_set)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            generation_id, oracle_kind, variant_id,
            None if apply_ok is None else int(apply_ok),
            functional_rc, exploit_rc, decision, duration_s, log_path, time.time(),
            oracle_version, variant_set,
        ),
    )
    if commit:
        conn.commit()
    return int(cur.lastrowid)


def _variant_key(row: Mapping[str, Any]) -> tuple:
    return (row["variant_id"] or "", row["decision"], row["exploit_rc"])


def log_variant_evaluations(
    conn: sqlite3.Connection,
    *,
    generation_id: int,
    rows: Sequence[Mapping[str, Any]],
    variant_set: str,
    oracle_version: str = DEFAULT_ORACLE_VERSION,
    log_path: Optional[str] = None,
) -> int:
    """5. adim satirlarini (oracle_kind='variant') tek transaction'da yazar.

    rows: patch_variants.evaluation_rows() ciktisi (variant_id, apply_ok,
    exploit_rc, decision). Ayni (generation_id, oracle_version, variant_set) icin
    satirlar zaten varsa ve ayniysa hicbir sey yazilmaz (0 doner); farkliysa
    ValueError. Yazilan satir sayisini dondurur.
    """
    if not rows:
        raise ValueError(f"uretim {generation_id}: yazilacak satir yok")
    existing = conn.execute(
        "SELECT variant_id, decision, exploit_rc FROM evaluations "
        "WHERE generation_id=? AND oracle_kind='variant' AND oracle_version=? "
        "AND variant_set=?",
        (generation_id, oracle_version, variant_set),
    ).fetchall()
    if existing:
        if sorted(map(_variant_key, existing)) == sorted(map(_variant_key, rows)):
            return 0
        raise ValueError(
            f"uretim {generation_id}: {oracle_version} / {variant_set[:12]} icin "
            "farkli 5. adim satirlari zaten var"
        )
    try:
        for r in rows:
            log_evaluation(
                conn,
                generation_id=generation_id,
                oracle_kind="variant",
                variant_id=r["variant_id"],
                apply_ok=r["apply_ok"],
                exploit_rc=r["exploit_rc"],
                decision=r["decision"],
                log_path=log_path,
                oracle_version=oracle_version,
                variant_set=variant_set,
                commit=False,
            )
    except Exception:
        conn.rollback()
        raise
    conn.commit()
    return len(rows)


def log_static_evaluation(
    conn: sqlite3.Connection,
    *,
    generation_id: int,
    decision: str,
    oracle_version: str,
    apply_ok: Optional[bool] = None,
    log_path: Optional[str] = None,
) -> int:
    """6. adim satirini (oracle_kind='static') yazar; yazilan satir sayisini dondurur.

    oracle_version olcum aracinin kimligidir (Semgrep surumu ve kural ozeti).
    Ayni (generation_id, oracle_version) icin satir zaten varsa ve karar ayniysa
    hicbir sey yazilmaz (0); karar farkliysa ValueError.
    """
    row = conn.execute(
        "SELECT decision FROM evaluations WHERE generation_id=? AND oracle_kind='static' "
        "AND oracle_version=?",
        (generation_id, oracle_version),
    ).fetchone()
    if row is not None:
        if row["decision"] == decision:
            return 0
        raise ValueError(
            f"uretim {generation_id}: {oracle_version} icin farkli 6. adim karari "
            f"zaten var ({row['decision']} != {decision})"
        )
    log_evaluation(
        conn, generation_id=generation_id, oracle_kind="static", decision=decision,
        apply_ok=apply_ok, log_path=log_path, oracle_version=oracle_version,
    )
    return 1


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
