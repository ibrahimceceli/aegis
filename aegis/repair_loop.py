"""Hafta 9 (K3) çok turlu onarım döngüsü: tur istemi üretimi ve yörünge birleştirme.

Sözleşme: `data/results/rq4/CRITERIA.md` Bölüm 3–5 (2026-11-25 dondu).

Bu modül model çağırmaz ve oracle çalıştırmaz. İki iş yapar:
  * `build_round`: Tur 1..t-1 kararlarından (`report/patches.tsv` izinli 7 sütunu) üyelik
    zincirini denetler, aktif örnekleri seçer ve Tur t (t ∈ {2, 3}) için kol başına istem JSONL paketini kurar.
    Paket mevcut A–E hattına (`aegis/pipeline.py`) `prepare_prompts` ile girer.
    Aktif örnek yoksa istem yerine `skipped_empty_round.json` yazar.
  * `merge_trajectory`: Tur 1–3 karar satırlarını örnek başına yörüngeye birleştirir;
    üyelik, tek kayıt ve `pending` denetimleri burada `PipelineError` fırlatır.

Sızdırmazlık (CRITERIA 5.1): Girdi yalnız izinli 7 sütun, DB `generations` tablosu
(salt okunur; `raw_response`, `patch_diff`), statik denetim `new_findings` kayıtları,
Tur 1 istem kaydı (`selected_nodes`, `context_strategy`, kullanıcı mesajının ilk üç
satırı), danışma notları, manifest (`is_test == "0"`), test dışı graf, `paths.tsv`
ve `candidates.tsv`. Varyant kümeleri, ölçüm sütunları, değerlendirme tablosu,
exploit testleri ve konteyner günlükleri okunmaz. Varyant üyeliğine dayanan
ayrımlar (`/15`, `/17`, PGS) bu modülde hesaplanmaz; İş 5 rapor betiğine kalır.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import sqlite3
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aegis import evidence_prompt as E
from aegis import feedback as F
from aegis import pipeline as PL
from aegis.generator import (
    GeneratorError,
    load_vuln_manifest_info,
    patched_files_from_diff,
    patched_syntax_error,
    response_to_patch,
)
from aegis.pipeline import PipelineError

@dataclass(frozen=True)
class K3Profile:
    """K3 onarım döngüsü deney adlandırma profili."""

    name: str
    tur1_experiment: str
    experiment_template: str

    def experiment_name(self, arm: str, t: int) -> str:
        _check_arm(arm)
        if t == 1:
            return self.tur1_experiment
        if t not in REPAIR_ROUNDS:
            raise PipelineError(f"geçersiz tur: {t!r}")
        return self.experiment_template.format(arm=arm, t=t)


DEFAULT_PROFILE = "h9"
PROFILES: dict[str, K3Profile] = {
    "h9": K3Profile(
        name="h9",
        tur1_experiment="w8-taint-v2-t0-p2",
        experiment_template="w9-k3-{arm}-t0-r{t}",
    ),
    "astra": K3Profile(
        name="astra",
        tur1_experiment="w12-gpt-taint-v2-r1",
        experiment_template="w12-k3-{arm}-gpt-r{t}",
    ),
}
TUR1_EXPERIMENT = PROFILES[DEFAULT_PROFILE].tur1_experiment
K = 3
REPAIR_ROUNDS = (2, 3)
ARMS = F.ARMS
ERROR_CLASSES: tuple[str, ...] = tuple(PL.ERROR_VERDICT_CLASSES)
TERMINAL_CLASSES: tuple[str, ...] = (
    PL.VerdictClass.DURABLE_FIX.value,
    PL.VerdictClass.PLAUSIBLE_UNMEASURED.value,
    PL.VerdictClass.INFRA_OR_TIMEOUT.value,
)
PENDING = PL.VerdictClass.PENDING.value
MISSING = "-"

TEMPERATURE = 0.0
N_SAMPLES = 1
SEED = 0

SKIPPED_FILE = "skipped_empty_round.json"
ROUND_META_FILE = "round_meta.tsv"
ROUND_META_COLUMNS = (
    "vuln_id", "prev_gen_id", "prev_verdict_class", "est_prompt_tokens",
    "budget_trimmed", "n_tur1_nodes_dropped", "n_added_nodes",
    "refresh_fallback", "prev_truncated", "feedback_truncated",
)
TRAJECTORY_COLUMNS = (
    "vuln_id", "class_r1", "class_r2", "class_r3", "final_class", "stop_round",
    "gen_r1", "gen_r2", "gen_r3",
)
STOPPED = "terminal_stopped"


# --------------------------------------------------------------------------- adlar

def get_profile(profile: str | K3Profile = DEFAULT_PROFILE) -> K3Profile:
    if isinstance(profile, K3Profile):
        if profile.name not in PROFILES or PROFILES[profile.name] != profile:
            raise PipelineError(f"desteklenmeyen profil: {profile!r}")
        return profile
    if not isinstance(profile, str) or profile not in PROFILES:
        raise PipelineError(f"desteklenmeyen profil: {profile!r}")
    return PROFILES[profile]


def _check_arm(arm: str) -> None:
    if arm not in ARMS:
        raise PipelineError(f"desteklenmeyen kol: {arm!r}")


def experiment_name(arm: str, t: int, profile: str | K3Profile = DEFAULT_PROFILE) -> str:
    """CRITERIA 3: profile göre K3 deney adı (t ∈ {1, 2, 3}); Tur 1 ortak deneydir."""
    return get_profile(profile).experiment_name(arm, t)


def prompts_filename(arm: str, t: int, profile: str | K3Profile = DEFAULT_PROFILE) -> str:
    return f"{experiment_name(arm, t, profile=profile)}.prompts.jsonl"


# ---------------------------------------------------------------- karar satırları

def load_round_rows(path: str | Path) -> list[dict[str, str]]:
    """`report/patches.tsv` dosyasından yalnız izinli 7 sütun."""
    try:
        return F.load_verdict_rows(path)
    except F.FeedbackError as exc:
        raise PipelineError(str(exc)) from exc


def validate_round_rows(rows: Sequence[Mapping[str, str]], experiment: str) -> dict[str, dict[str, str]]:
    """Bir turun karar satırlarını denetler ve `vuln_id -> satır` döndürür.

    CRITERIA 3: Örnek başına tek `attempt == 1` kaydı, bilinen sınıf, `pending` yok,
    `plausible_unmeasured` satırında `static` eksik değil.
    """
    out: dict[str, dict[str, str]] = {}
    for r in rows:
        vid = r["vuln_id"]
        if r["experiment"] != experiment:
            raise PipelineError(f"{vid}: deney adı {r['experiment']!r} != {experiment!r}")
        if r["attempt"] != "1":
            raise PipelineError(f"{experiment}/{vid}: attempt {r['attempt']!r} != '1'")
        if vid in out:
            raise PipelineError(f"{experiment}/{vid}: yinelenen kayıt")
        gid_s = r["gen_id"]
        if not (gid_s.isascii() and gid_s.isdigit()):
            raise PipelineError(f"{experiment}/{vid}: geçersiz gen_id {gid_s!r}")
        gid = int(gid_s)
        if gid <= 0:
            raise PipelineError(f"{experiment}/{vid}: geçersiz gen_id {gid}")
        vc = r["verdict_class"]
        if vc == PENDING:
            raise PipelineError(f"{experiment}/{vid}: pending karar, tur tamamlanmamış")
        if vc not in ERROR_CLASSES and vc not in TERMINAL_CLASSES:
            raise PipelineError(f"{experiment}/{vid}: bilinmeyen sınıf {vc!r}")
        if vc == PL.VerdictClass.PLAUSIBLE_UNMEASURED.value and r["static_decision"] in ("", MISSING):
            raise PipelineError(f"{experiment}/{vid}: plausible_unmeasured ama static yok")
        out[vid] = dict(r)
    if not out:
        raise PipelineError(f"{experiment}: karar satırı yok")
    return out


def active_ids(by_vid: Mapping[str, Mapping[str, str]]) -> list[str]:
    """Bir sonraki tura geçen örnekler (hata sınıfları), `vuln_id` sırasıyla."""
    return sorted(v for v, r in by_vid.items() if r["verdict_class"] in ERROR_CLASSES)


# ------------------------------------------------------------------- yan girdiler

def advisory_info(advisories_dir: str | Path, vuln_id: str) -> tuple[list[str], str]:
    """`scripts/build_evidence_prompts.py::advisory_info` ile aynı CWE/özet kuralı."""
    p = Path(advisories_dir) / f"{vuln_id}.json"
    if not p.exists():
        return [], ""
    rec = json.loads(p.read_bytes().decode("utf-8"))
    cwes = sorted(set((rec.get("database_specific") or {}).get("cwe_ids") or []))
    summary = (rec.get("summary") or "").strip()
    if not summary:
        summary = " ".join((rec.get("details") or "").split())[:800]
    return cwes, summary


def block1_lines(user_content: str) -> list[str]:
    """Kullanıcı isteminin özgün zafiyet sorgusu satırları (ilk üç satır)."""
    return user_content.split("\n")[:3]


def _user_content(record: Mapping[str, Any]) -> str:
    users = [m for m in record.get("messages") or [] if m.get("role") == "user"]
    if len(users) != 1 or not isinstance(users[0].get("content"), str):
        raise PipelineError(f"{record.get('vuln_id')}: istemde tek kullanıcı mesajı yok")
    return users[0]["content"]


def load_tur1_records(path: str | Path) -> dict[str, dict[str, Any]]:
    """Tur 1 istem JSONL'i: `vuln_id -> kayıt` (yalnız düğüm sırası, strateji, mesaj)."""
    out: dict[str, dict[str, Any]] = {}
    with open(path, encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            rec = json.loads(line)
            vid = rec.get("vuln_id")
            if not isinstance(vid, str) or not vid:
                raise PipelineError(f"{path}:{lineno}: vuln_id yok")
            if vid in out:
                raise PipelineError(f"{path}:{lineno}: yinelenen Tur 1 istemi {vid}")
            nodes = rec.get("selected_nodes")
            if not isinstance(nodes, list) or not nodes or not all(isinstance(n, str) for n in nodes):
                raise PipelineError(f"{path}:{lineno}: selected_nodes geçersiz ({vid})")
            strategy = rec.get("context_strategy")
            if not isinstance(strategy, str) or not strategy:
                raise PipelineError(f"{path}:{lineno}: context_strategy yok ({vid})")
            out[vid] = {
                "vuln_id": vid,
                "selected_nodes": list(nodes),
                "context_strategy": strategy,
                "block1": block1_lines(_user_content(rec)),
            }
    return out


def _read_manifest(path: str | Path) -> list[dict[str, str]]:
    with open(path, newline="", encoding="utf-8") as fh:
        return [dict(r) for r in csv.DictReader(fh, delimiter="\t")]


@dataclass(frozen=True)
class PrevGeneration:
    gen_id: int
    raw_response: str | None
    patch_diff: str | None


def load_prev_generations(
    db_path: str | Path,
    by_vid: Mapping[str, Mapping[str, str]],
    vuln_ids: Sequence[str],
    experiment: str,
) -> dict[str, PrevGeneration]:
    """DB `generations` tablosundan salt okunur `raw_response`/`patch_diff`.

    Satır `gen_id` ile alınır ve deney adı, `vuln_id`, `attempt` raporla eşleşmelidir.
    """
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True)
    try:
        out: dict[str, PrevGeneration] = {}
        for vid in vuln_ids:
            gid = int(by_vid[vid]["gen_id"])
            row = conn.execute(
                "SELECT e.name, g.vuln_id, g.attempt, g.raw_response, g.patch_diff "
                "FROM generations g JOIN experiments e ON e.id = g.experiment_id "
                "WHERE g.id = ?",
                (gid,),
            ).fetchone()
            if row is None:
                raise PipelineError(f"{vid}: generations satırı yok (gen_id={gid})")
            name, gvid, attempt, raw, diff = row
            if (name, gvid, int(attempt)) != (experiment, vid, 1):
                raise PipelineError(
                    f"{vid}: gen_id={gid} DB kaydı uyuşmuyor ({name!r}, {gvid!r}, attempt={attempt})"
                )
            out[vid] = PrevGeneration(gen_id=gid, raw_response=raw, patch_diff=diff or None)
        return out
    finally:
        conn.close()


# ------------------------------------------------------------------------- tanılar

def build_diagnostics(
    verdict_class: str,
    prev: PrevGeneration,
    *,
    sources: Mapping[str, str],
    test_paths: set[str] | frozenset[str],
    static_dir: str | Path | None,
    python_version: str | None = None,
) -> F.Diagnostics:
    """CRITERIA 5.2 2. sütun: yerel, sızdırmasız tanılar (iki kol aynı nesneyi alır)."""
    errors: tuple[str, ...] = ()
    syntax: str | None = None
    findings: tuple[F.StaticFinding, ...] = ()
    if verdict_class == F.APPLY_FAIL:
        if not prev.raw_response:
            raise PipelineError(f"gen_id={prev.gen_id}: apply_fail ama raw_response boş")
        res = response_to_patch(
            prev.raw_response, sources,
            forbidden_paths=test_paths, python_version=python_version,
        )
        errors = tuple(str(e) for e in res.errors)
        if not errors:
            # Tur 1 kararıyla çelişki: yerel yeniden uygulama hatasız geçiyor.
            raise PipelineError(f"gen_id={prev.gen_id}: apply_fail ama yerel uygulama hata vermiyor")
    elif verdict_class == F.IMPORT_ERROR:
        if not prev.patch_diff:
            raise PipelineError(f"gen_id={prev.gen_id}: import_error ama patch_diff boş")
        patched = patched_files_from_diff(sources, prev.patch_diff)
        if patched is None:
            raise PipelineError(f"gen_id={prev.gen_id}: patch_diff özgün dosyalara uygulanamadı")
        syntax = patched_syntax_error(sources, patched, python_version)
    elif verdict_class == F.NEW_STATIC_VULNERABILITY:
        if static_dir is None:
            raise PipelineError(f"gen_id={prev.gen_id}: new_static_vulnerability için static dizini yok")
        sp = Path(static_dir) / f"{prev.gen_id}.json"
        if not sp.is_file():
            raise PipelineError(f"statik kayıt yok: {sp}")
        try:
            findings = F.static_findings_from_json(json.loads(sp.read_text(encoding="utf-8")))
        except F.FeedbackError as exc:
            raise PipelineError(f"{sp}: {exc}") from exc
    try:
        return F.Diagnostics(
            verdict_class=verdict_class,
            patch_diff=prev.patch_diff,
            patch_errors=errors,
            targeted_paths=F.targeted_paths_from_response(prev.raw_response),
            syntax_error=syntax,
            static_findings=findings,
        )
    except F.FeedbackError as exc:
        raise PipelineError(str(exc)) from exc


# ----------------------------------------------------------------------- tur kurma

@dataclass(frozen=True)
class RoundInputs:
    db_path: Path
    static_dir: Path | None
    tur1_prompts: Path
    advisories_dir: Path
    manifest_path: Path
    src_root: Path
    graphs_dir: Path
    paths_tsv: Path
    candidates_tsv: Path
    python_version: str | None = None


@dataclass(frozen=True)
class RoundResult:
    arm: str
    round: int
    experiment: str
    prev_experiment: str
    n_prev: int
    n_active: int
    prompts_path: Path | None
    meta_path: Path | None
    skipped_path: Path | None
    records: tuple[dict[str, Any], ...]
    prev_outputs_sha256: str | None = None
    prev_summary_sha256: str | None = None


def _json_line(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True)


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


@dataclass(frozen=True)
class RoundPlan:
    """Diske yazılmamış tur paketi (`plan_round` -> `write_round`)."""
    result: RoundResult
    skip_doc: dict[str, Any] | None
    meta_rows: tuple[tuple[Any, ...], ...]


def resolve_chain(
    arm: str,
    t: int,
    reports: Mapping[int, str | Path | None],
    *,
    profile: str | K3Profile = DEFAULT_PROFILE,
) -> tuple[dict[str, dict[str, str]], list[str], str | None]:
    """Tur 1..t-1 karar tablolarını zincir olarak denetler (CRITERIA 3 üyelik kuralı).

    Her `r_s` (s ≥ 2) için `set(r_s) == active(r_{s-1})`. `reports[s]` yalnız
    `active(r_{s-1})` boşken `None` olabilir. Dönüş: Tur t-1 satırları (yoksa `{}`),
    Tur t'nin aktif kümesi ve Tur t-1 raporunun sha256'sı (yoksa `None`).
    """
    prof = get_profile(profile)
    if set(reports) != set(range(1, t)):
        raise PipelineError(f"Tur {t} için Tur 1..{t - 1} raporları gerekli: {sorted(reports, key=repr)}")
    r1_path = reports[1]
    if r1_path is None:
        raise PipelineError("Tur 1 raporu zorunlu")
    by_vid = validate_round_rows(load_round_rows(r1_path), experiment_name(arm, 1, profile=prof))
    active = active_ids(by_vid)
    sha: str | None = _sha256_file(Path(r1_path))
    for s in range(2, t):
        exp_s = experiment_name(arm, s, profile=prof)
        ps = reports[s]
        if ps is None:
            if active:
                raise PipelineError(f"{exp_s}: rapor eksik ama {len(active)} aktif örnek var")
            by_vid, sha = {}, None
            continue
        rs = validate_round_rows(load_round_rows(ps), exp_s)
        if set(rs) != set(active):
            extra = sorted(set(rs) - set(active))
            lost = sorted(set(active) - set(rs))
            raise PipelineError(f"{exp_s}: üyelik uyuşmuyor (fazla={extra}, eksik={lost})")
        by_vid, active, sha = rs, active_ids(rs), _sha256_file(Path(ps))
    return by_vid, active, sha


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"geçersiz JSON sabiti: {token}")


def _normalize_prev_outputs(
    prev_outputs: Mapping[str, str | Path | None] | None,
) -> dict[str, Path | None]:
    if prev_outputs is None:
        return {}
    if not isinstance(prev_outputs, Mapping):
        raise PipelineError(f"prev_outputs eşleme olmalı: {type(prev_outputs).__name__}")
    unknown = sorted(set(prev_outputs) - set(ARMS), key=repr)
    if unknown:
        raise PipelineError(f"prev_outputs bilinmeyen kollar içeriyor: {unknown}")
    out: dict[str, Path | None] = {}
    for arm, val in prev_outputs.items():
        if val is None:
            out[arm] = None
        elif isinstance(val, Path):
            if not str(val).strip():
                raise PipelineError(f"{arm} için geçersiz prev_outputs yolu: {val!r}")
            out[arm] = val
        elif isinstance(val, str):
            if not val.strip():
                raise PipelineError(f"{arm} için geçersiz prev_outputs yolu: {val!r}")
            out[arm] = Path(val)
        else:
            raise PipelineError(f"{arm} için geçersiz prev_outputs yolu: {val!r}")
    return out


def _normalize_prev_summary(prev_summary: str | Path | None) -> Path | None:
    if prev_summary is None:
        return None
    if isinstance(prev_summary, Path):
        if not str(prev_summary).strip():
            raise PipelineError(f"geçersiz prev_summary yolu: {prev_summary!r}")
        return prev_summary
    if isinstance(prev_summary, str):
        if not prev_summary.strip():
            raise PipelineError(f"geçersiz prev_summary yolu: {prev_summary!r}")
        return Path(prev_summary)
    raise PipelineError(f"geçersiz prev_summary yolu: {prev_summary!r}")


def _load_prev_summary(
    path: Path,
    arm: str,
    prev_t: int,
    prev_exp: str,
    *,
    require_ok: bool,
    has_prev_rows: bool,
) -> tuple[str, str | None]:
    """Tur t-1 `check-outputs` JSON özetini okur, doğrular ve `(summary_sha256, outputs_sha256)` döner."""
    if not path.is_file():
        raise PipelineError(f"{path}:1: Tur {prev_t} özet dosyası bulunamadı")
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise PipelineError(f"{path}:1: Tur {prev_t} özet dosyası okunamadı: {exc}") from exc
    summary_sha = hashlib.sha256(raw_bytes).hexdigest()
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        err_line = raw_bytes[:exc.start].count(b"\n") + 1
        raise PipelineError(
            f"{path}:{err_line}: Tur {prev_t} özet dosyası UTF-8 olarak çözülemedi: {exc}"
        ) from exc
    try:
        doc = json.loads(text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError) as exc:
        raise PipelineError(f"{path}:1: bozuk özet JSON: {exc}") from None
    if not isinstance(doc, dict):
        raise PipelineError(f"{path}:1: Tur {prev_t} özeti JSON nesnesi (dict) bekleniyor")

    doc_round = doc.get("round")
    if isinstance(doc_round, bool) or not isinstance(doc_round, int) or doc_round != prev_t:
        raise PipelineError(f"{path}:1: prev_summary round={doc_round!r} != {prev_t}")

    arms = doc.get("arms")
    if not isinstance(arms, Mapping) or arm not in arms or not isinstance(arms[arm], Mapping):
        raise PipelineError(f"{path}:1: prev_summary arms.{arm} alanı eksik veya geçersiz")
    arm_info = arms[arm]

    if arm_info.get("experiment") != prev_exp:
        raise PipelineError(
            f"{path}:1: prev_summary arms.{arm}.experiment={arm_info.get('experiment')!r} != {prev_exp!r}"
        )

    status = arm_info.get("status")
    if require_ok:
        if status != "ok":
            raise PipelineError(
                f"{path}:1: prev_summary arms.{arm}.status={status!r} != 'ok'"
            )
        out_sha = arm_info.get("outputs_sha256")
        if (
            not isinstance(out_sha, str)
            or len(out_sha) != 64
            or any(c not in "0123456789abcdef" for c in out_sha)
        ):
            raise PipelineError(
                f"{path}:1: prev_summary arms.{arm}.outputs_sha256 geçersiz: {out_sha!r}"
            )
        return summary_sha, out_sha

    expected_status = "ok" if has_prev_rows else "skipped_empty_round"
    if status != expected_status:
        raise PipelineError(
            f"{path}:1: prev_summary arms.{arm}.status={status!r} != {expected_status!r}"
        )
    return summary_sha, None


def _load_prev_output_responses(
    path: Path,
    arm: str,
    prev_t: int,
    prev_exp: str,
) -> tuple[dict[str, str], str]:
    """Önceki tur çıktı JSONL'sini bir kez bayt olarak okur, doğrular ve `vuln_id -> response` döner."""
    if not path.is_file():
        raise PipelineError(f"{path}:1: Tur {prev_t} çıktı dosyası bulunamadı")
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise PipelineError(f"{path}:1: Tur {prev_t} çıktı dosyası okunamadı: {exc}") from exc
    sha = hashlib.sha256(raw_bytes).hexdigest()
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        err_line = raw_bytes[:exc.start].count(b"\n") + 1
        raise PipelineError(
            f"{path}:{err_line}: Tur {prev_t} çıktı dosyası UTF-8 olarak çözülemedi: {exc}"
        ) from exc

    responses: dict[str, str] = {}
    for lineno, raw in enumerate(io.StringIO(text), start=1):
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError) as exc:
            raise PipelineError(f"{path}:{lineno}: bozuk JSON satırı: {exc}") from None
        if not isinstance(obj, dict):
            raise PipelineError(f"{path}:{lineno}: JSON nesnesi (dict) bekleniyor")
        vid = obj.get("vuln_id")
        if not isinstance(vid, str) or not vid:
            raise PipelineError(f"{path}:{lineno}: vuln_id eksik veya geçersiz: {vid!r}")
        if vid in responses:
            raise PipelineError(f"{path}:{lineno}: yinelenen vuln_id: {vid}")
        exp = obj.get("experiment")
        if exp != prev_exp:
            raise PipelineError(f"{path}:{lineno} ({vid}): experiment={exp!r} != {prev_exp!r}")
        rec_round = obj.get("round")
        if isinstance(rec_round, bool) or not isinstance(rec_round, int) or rec_round != prev_t:
            raise PipelineError(f"{path}:{lineno} ({vid}): round={rec_round!r} != {prev_t}")
        if "feedback_arm" in obj and obj["feedback_arm"] != arm:
            raise PipelineError(
                f"{path}:{lineno} ({vid}): feedback_arm={obj['feedback_arm']!r} != {arm!r}"
            )
        if "response" not in obj:
            raise PipelineError(f"{path}:{lineno} ({vid}): response alanı eksik")
        resp = obj["response"]
        if not isinstance(resp, str):
            raise PipelineError(
                f"{path}:{lineno} ({vid}): response str olmalı, gelen={type(resp).__name__}"
            )
        responses[vid] = resp
    return responses, sha


def _verify_prev_outputs(
    path: Path,
    arm: str,
    prev_t: int,
    prev_exp: str,
    active: Sequence[str],
    prevs: Mapping[str, PrevGeneration],
) -> str:
    """DB `raw_response` değerlerini Tur t-1 çıktı dosyasındaki `response` ile birebir doğrular."""
    responses, sha = _load_prev_output_responses(path, arm, prev_t, prev_exp)
    for vid in active:
        if vid not in responses:
            raise PipelineError(
                f"{arm} {vid}: Tur {prev_t} çıktı dosyasında aktif örnek yok ({path})"
            )
        prev_gen = prevs[vid]
        if prev_gen.raw_response is None or responses[vid] != prev_gen.raw_response:
            raise PipelineError(
                f"{arm} {vid}: DB raw_response Tur {prev_t} cikti dosyasindaki response ile ayni degil "
                f"(gen_id={prev_gen.gen_id})"
            )
    return sha


def plan_round(
    *,
    arm: str,
    t: int,
    reports: Mapping[int, str | Path | None],
    inputs: RoundInputs,
    out_dir: str | Path,
    count: F.CountFn,
    prev_outputs: Mapping[str, str | Path | None] | None = None,
    prev_summary: str | Path | None = None,
    profile: str | K3Profile = DEFAULT_PROFILE,
) -> RoundPlan:
    """Tur 1..t-1 kararlarından Tur t paketini kurar; diske yazmaz."""
    prof = get_profile(profile)
    _check_arm(arm)
    if t not in REPAIR_ROUNDS:
        raise PipelineError(f"onarım turu 2 ya da 3 olmalı: {t!r}")
    norm_prev_outputs = _normalize_prev_outputs(prev_outputs)
    prev_summary_path = _normalize_prev_summary(prev_summary)
    prev_out_path = norm_prev_outputs.get(arm)
    if t == 2:
        if any(p is not None for p in norm_prev_outputs.values()):
            raise PipelineError("Tur 2 için prev_outputs verilmemeli")
        if prev_summary_path is not None:
            raise PipelineError("Tur 2 için prev_summary verilmemeli")
    exp = experiment_name(arm, t, profile=prof)
    prev_exp = experiment_name(arm, t - 1, profile=prof)
    by_vid, active, prev_sha = resolve_chain(arm, t, reports, profile=prof)

    odir = Path(out_dir)
    prompts_path = odir / prompts_filename(arm, t, profile=prof)
    meta_path = odir / f"{exp}.{ROUND_META_FILE}"
    skipped_path = odir / f"{exp}.{SKIPPED_FILE}"

    if not active:
        if prompts_path.exists() or meta_path.exists():
            raise PipelineError(f"boş tur ama eski istem paketi duruyor: {prompts_path}")
        if prev_out_path is not None:
            raise PipelineError(f"{arm} Tur {t} bos tur: prev_outputs verilmemeli")
        prev_sum_sha: str | None = None
        if t >= 3 and prev_summary_path is not None:
            prev_sum_sha, _ = _load_prev_summary(
                prev_summary_path, arm, t - 1, prev_exp,
                require_ok=False, has_prev_rows=bool(by_vid),
            )
        doc = {
            "status": "skipped_empty_round",
            "experiment": exp,
            "arm": arm,
            "round": t,
            "prev_experiment": prev_exp,
            "prev_report_sha256": prev_sha,
            "n_prev": len(by_vid),
            "n_active": 0,
        }
        res = RoundResult(
            arm, t, exp, prev_exp, len(by_vid), 0, None, None, skipped_path, (),
            prev_outputs_sha256=None, prev_summary_sha256=prev_sum_sha,
        )
        return RoundPlan(res, doc, ())

    if skipped_path.exists():
        raise PipelineError(f"aktif örnek var ama boş tur bildirimi duruyor: {skipped_path}")

    prev_sum_sha = None
    want_prev_out_sha: str | None = None
    if t >= 3:
        if prev_out_path is None:
            raise PipelineError(
                f"Tur {t} icin prev_outputs[{arm}] zorunlu: DB yaniti denetlenmis Tur {t - 1} ciktisiyla baglanmali"
            )
        if prev_summary_path is None:
            raise PipelineError(
                f"Tur {t} icin prev_summary zorunlu: Tur {t - 1} ozetindeki outputs_sha256 ile baglanmali"
            )
        prev_sum_sha, want_prev_out_sha = _load_prev_summary(
            prev_summary_path, arm, t - 1, prev_exp,
            require_ok=True, has_prev_rows=True,
        )

    tur1 = load_tur1_records(inputs.tur1_prompts)
    missing = [v for v in active if v not in tur1]
    if missing:
        raise PipelineError(f"Tur 1 istemi olmayan aktif örnek: {missing}")
    prevs = load_prev_generations(inputs.db_path, by_vid, active, prev_exp)
    prev_out_sha: str | None = None
    if prev_out_path is not None:
        prev_out_sha = _verify_prev_outputs(
            prev_out_path, arm, t - 1, prev_exp, active, prevs
        )
        if want_prev_out_sha is not None and prev_out_sha != want_prev_out_sha:
            raise PipelineError(
                f"{arm} Tur {t - 1} cikti SHA-256 prev_summary ile uyusmuyor "
                f"(dosya={prev_out_sha}, ozet={want_prev_out_sha})"
            )
    manifest_rows = _read_manifest(inputs.manifest_path)

    records: list[dict[str, Any]] = []
    meta_rows: list[tuple[Any, ...]] = []
    for vid in active:
        row = by_vid[vid]
        t1 = tur1[vid]
        try:
            sources, test_paths = load_vuln_manifest_info(vid, inputs.manifest_path, inputs.src_root)
        except GeneratorError as exc:
            raise PipelineError(str(exc)) from exc
        diag = build_diagnostics(
            row["verdict_class"], prevs[vid],
            sources=sources, test_paths=test_paths,
            static_dir=inputs.static_dir, python_version=inputs.python_version,
        )
        cwes, summary = advisory_info(inputs.advisories_dir, vid)
        try:
            allowed = F.allowed_source_paths(manifest_rows, vid)
            graph = F.load_graph(inputs.graphs_dir / f"{vid}.json", allowed)
            file_lines = {
                p: E.decode_lines((inputs.src_root / vid / p).read_bytes()) for p in sorted(allowed)
            }
            rp = F.compile_repair_prompt(
                arm=arm, vuln_id=vid, cwes=cwes, summary=summary, diag=diag,
                raw_response=prevs[vid].raw_response, graph=graph,
                tur1_nodes=t1["selected_nodes"], file_lines=file_lines,
                paths_rows=F.read_tsv(inputs.paths_tsv, vid),
                candidate_rows=F.read_tsv(inputs.candidates_tsv, vid),
                count=count,
            )
        except F.FeedbackError as exc:
            raise PipelineError(f"{exp}/{vid}: {exc}") from exc
        rec = dict(rp.record)
        got = block1_lines(_user_content(rec))
        if got != t1["block1"]:
            raise PipelineError(f"{exp}/{vid}: Blok 1 Tur 1 istemiyle aynı değil")
        rec.update({
            "context_strategy": f"k3-{arm}:{t1['context_strategy']}",
            "temperature": TEMPERATURE,
            "n": N_SAMPLES,
            "seed": SEED,
            "round": t,
            "experiment": exp,
            "prev_experiment": prev_exp,
            "prev_gen_id": prevs[vid].gen_id,
            "prev_report_sha256": prev_sha,
        })
        records.append(rec)
        meta_rows.append((
            vid, prevs[vid].gen_id, row["verdict_class"], rec["est_prompt_tokens"],
            int(rec["budget_trimmed"]), rec["n_tur1_nodes_dropped"], rec["n_added_nodes"],
            int(rec["refresh_fallback"]), int(rec["prev_truncated"]), int(rec["feedback_truncated"]),
        ))

    res = RoundResult(
        arm, t, exp, prev_exp, len(by_vid), len(active),
        prompts_path, meta_path, None, tuple(records),
        prev_outputs_sha256=prev_out_sha,
        prev_summary_sha256=prev_sum_sha,
    )
    return RoundPlan(res, None, tuple(meta_rows))


def write_round(plan: RoundPlan) -> RoundResult:
    """`plan_round` çıktısını atomik yazar (istem + meta ya da boş tur bildirimi)."""
    res = plan.result
    if plan.skip_doc is not None:
        if res.skipped_path is None:
            raise PipelineError(f"{res.experiment}: boş tur yolu yok")
        PL._write_atomic(
            res.skipped_path, (json.dumps(plan.skip_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
        )
        return res
    if res.prompts_path is None or res.meta_path is None:
        raise PipelineError(f"{res.experiment}: istem/meta yolu yok")
    PL._write_atomic(res.prompts_path, "".join(_json_line(r) + "\n" for r in res.records).encode("utf-8"))
    PL._write_atomic(res.meta_path, PL._tsv_bytes(ROUND_META_COLUMNS, plan.meta_rows))
    return res


def build_round(
    *,
    arm: str,
    t: int,
    reports: Mapping[int, str | Path | None],
    inputs: RoundInputs,
    out_dir: str | Path,
    count: F.CountFn,
    prev_outputs: Mapping[str, str | Path | None] | None = None,
    prev_summary: str | Path | None = None,
    profile: str | K3Profile = DEFAULT_PROFILE,
) -> RoundResult:
    """Tur 1..t-1 kararlarından Tur t istem paketini (ya da boş tur bildirimini) yazar."""
    return write_round(
        plan_round(
            arm=arm,
            t=t,
            reports=reports,
            inputs=inputs,
            out_dir=out_dir,
            count=count,
            prev_outputs=prev_outputs,
            prev_summary=prev_summary,
            profile=profile,
        )
    )


# ----------------------------------------------------------------- yörünge birleştirme

@dataclass(frozen=True)
class Trajectory:
    arm: str
    n: int
    rows: tuple[tuple[str, ...], ...]
    summary: dict[str, Any]


def merge_trajectory(
    arm: str,
    rounds: Mapping[int, Sequence[Mapping[str, str]] | None],
    *,
    profile: str | K3Profile = DEFAULT_PROFILE,
) -> Trajectory:
    """Tur 1–3 karar satırlarını örnek başına yörüngeye birleştirir (CRITERIA 3).

    `rounds[1]` zorunludur. `rounds[t]` (t ∈ {2, 3}) `None` ise o tur yalnız
    `active(r_{t-1}) == 0` iken eksik sayılabilir. Birleştirmeden sonra her örnek
    her turda ya yeniden üretilmiş ya da `terminal_stopped` olarak taşınmıştır.
    """
    prof = get_profile(profile)
    _check_arm(arm)
    if set(rounds) - {1, *REPAIR_ROUNDS}:
        raise PipelineError(f"beklenmeyen tur anahtarları: {sorted(rounds, key=repr)}")
    if rounds.get(1) is None:
        raise PipelineError("Tur 1 karar satırları zorunlu")
    exp1 = experiment_name(arm, 1, profile=prof)
    r1 = validate_round_rows(rounds[1], exp1)
    vids = sorted(r1)
    classes: dict[str, list[str]] = {v: [r1[v]["verdict_class"]] for v in vids}
    gens: dict[str, list[str]] = {v: [r1[v]["gen_id"]] for v in vids}
    prev_active = active_ids(r1)
    per_round: list[dict[str, Any]] = [_round_summary(1, classes, vids, prev_active, len(vids), exp1)]
    transitions: dict[str, dict[str, dict[str, int]]] = {}
    skipped_rounds: list[int] = []

    for t in REPAIR_ROUNDS:
        exp = experiment_name(arm, t, profile=prof)
        rows = rounds.get(t)
        if rows is None:
            if prev_active:
                raise PipelineError(f"{exp}: tur eksik ama {len(prev_active)} aktif örnek var")
            skipped_rounds.append(t)
            for v in vids:
                classes[v].append(STOPPED)
                gens[v].append("")
            per_round.append(_round_summary(t, classes, vids, [], 0, exp))
            continue
        rt = validate_round_rows(rows, exp)
        if set(rt) != set(prev_active):
            extra = sorted(set(rt) - set(prev_active))
            lost = sorted(set(prev_active) - set(rt))
            raise PipelineError(f"{exp}: üyelik uyuşmuyor (fazla={extra}, eksik={lost})")
        trans: Counter[tuple[str, str]] = Counter()
        for v in vids:
            if v in rt:
                trans[(classes[v][-1], rt[v]["verdict_class"])] += 1
                classes[v].append(rt[v]["verdict_class"])
                gens[v].append(rt[v]["gen_id"])
            else:
                classes[v].append(STOPPED)
                gens[v].append("")
        transitions[f"r{t - 1}_to_r{t}"] = _matrix(trans)
        prev_active = active_ids(rt)
        per_round.append(_round_summary(t, classes, vids, prev_active, len(rt), exp))

    out_rows: list[tuple[str, ...]] = []
    final_counts: Counter[str] = Counter()
    for v in vids:
        seq = classes[v]
        final = _final_class(seq)
        stop = next((str(i + 1) for i, c in enumerate(seq) if c in TERMINAL_CLASSES), "")
        final_counts[final] += 1
        out_rows.append((v, *seq, final, stop, *gens[v]))

    n = len(vids)
    summary = {
        "arm": arm,
        "k": K,
        "n": n,
        "experiments": [experiment_name(arm, t, profile=prof) for t in (1, *REPAIR_ROUNDS)],
        "skipped_rounds": skipped_rounds,
        "per_round": per_round,
        "transitions": transitions,
        "final_counts": dict(sorted(final_counts.items())),
        "final_durable_fix": f"{final_counts.get(PL.VerdictClass.DURABLE_FIX.value, 0)}/{n}",
    }
    return Trajectory(arm=arm, n=n, rows=tuple(out_rows), summary=summary)


def _final_class(seq: Sequence[str]) -> str:
    for c in reversed(seq):
        if c != STOPPED:
            return c
    raise PipelineError("yörüngede sınıf yok")


def _matrix(trans: Counter[tuple[str, str]]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for (a, b), c in sorted(trans.items()):
        out.setdefault(a, {})[b] = c
    return out


def _round_summary(
    t: int,
    classes: Mapping[str, Sequence[str]],
    vids: Sequence[str],
    active_after: Sequence[str],
    n_generated: int,
    experiment: str | None,
) -> dict[str, Any]:
    """Tur t sonunda tüm `n` örneğin birikimli durumu (taşınan terminaller dahil)."""
    n = len(vids)
    state = Counter(_final_class(classes[v][: t]) for v in vids)
    return {
        "round": t,
        "experiment": experiment if experiment is not None else TUR1_EXPERIMENT,
        "n_generated": f"{n_generated}/{n}",
        "n_terminal_stopped": f"{sum(1 for v in vids if classes[v][t - 1] == STOPPED)}/{n}",
        "n_active_after": f"{len(active_after)}/{n}",
        "state_counts": dict(sorted(state.items())),
        "durable_fix": f"{state.get(PL.VerdictClass.DURABLE_FIX.value, 0)}/{n}",
    }


def write_trajectory(traj: Trajectory, out_dir: str | Path) -> tuple[Path, Path]:
    odir = Path(out_dir)
    tsv = odir / f"trajectory_{traj.arm}.tsv"
    js = odir / f"trajectory_{traj.arm}.json"
    PL._write_atomic(tsv, PL._tsv_bytes(TRAJECTORY_COLUMNS, traj.rows))
    PL._write_atomic(js, (json.dumps(traj.summary, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8"))
    return tsv, js
