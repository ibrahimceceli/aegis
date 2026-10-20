"""Vul4Py evaluate.py sonuclarini (eval.json) data/aegis.db'ye isler.

Kullanim:
    python scripts/ingest_evals.py --evals data/evals/qwen_direct --experiment baseline-direct-v2-t0

Kararlar: plausible | fail_exploit | fail_functional | fail_both | fail_import |
          apply_fail | fail_timeout | infra_error
  fail_import: yama uygulandi ama yamali kod ice aktarilamiyor (plan 6, 2. adim).
               Kanit iki yoldan gelir: (1) yamanin degistirdigi bir .py dosyasi
               derlenmiyor (SyntaxError/IndentationError; ozgun dosya derleniyorsa),
               (2) pytest rc 2/4 (toplama/kullanim hatasi) VE eval.log'da ice aktarma
               isareti. rc 1 + isaret fail_both kalir (testin icindeki import olabilir).
               (1) rc'ye bakmaz: testlerin yuklemedigi bozuk bir dosya da fail_import olur
               (yamali kod yine de ice aktarilamaz). Derleme yerel Python ile; proje
               surumune ozgu farklar kacabilir, yani fail_import eksik sayilabilir.
               plausible karari bu kuraldan once verilir, hic degismez. Kurulum
               (pip install) hatasi rc uretmez -> infra_error kalir.
Oracle surumu: eval.json'da clean_functional=True -> 'v2' (fail_* ayrimi gecerli),
               aksi halde 'v1' (yalnizca 'plausible' karari gecerli).
Yalnizca oracle_kind='original' yazilir (varyant oracle'i sonraki haftalarda).
Ayni uretim icin ikinci kez islemez (idempotent).
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import warnings
from collections import Counter
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aegis import db  # noqa: E402


# pytest/pip ciktisinda kurulum ya da ice aktarma hatasini gosteren isaretler.
IMPORT_MARKERS = re.compile(
    r"ImportError|ModuleNotFoundError|SyntaxError|IndentationError|TabError"
    r"|ERROR collecting|ImportError while loading conftest"
    r"|error: subprocess-exited-with-error|ERROR: Could not (?:find|install|build)"
)
# pytest cikis kodlari: 2 = kesildi (toplama hatasi), 4 = kullanim/conftest hatasi.
COLLECTION_RCS = (2, 4)


def find_import_marker(log_text: Optional[str]) -> Optional[str]:
    """Log'da ilk ice aktarma/kurulum isaretini tasiyan satiri dondurur (yoksa None)."""
    for line in (log_text or "").splitlines():
        if IMPORT_MARKERS.search(line):
            return line.strip()
    return None


def _diff_sections(diff: str) -> dict[str, str]:
    """aegis/edits.py'nin urettigi diff'i dosya bolumlerine ayirir: yol -> bolum metni."""
    out: dict[str, str] = {}
    cur: Optional[str] = None
    lines = diff.splitlines(keepends=True)
    for i, line in enumerate(lines):
        if line.startswith("--- a/") and i + 1 < len(lines) and lines[i + 1].startswith("+++ b/"):
            cur = lines[i + 1][len("+++ b/"):].rstrip("\n")
            out[cur] = ""
        if cur is not None:
            out[cur] += line
    return out


_HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+\d+(?:,\d+)? @@")


def _apply_section(old: str, section: str) -> Optional[str]:
    """Tek dosyalik diff bolumunu ozgun icerige uygular; baglam tutmazsa None."""
    a = old.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    prev = ""
    for line in section.splitlines(keepends=True)[2:]:
        m = _HUNK.match(line)
        if m:
            start = int(m.group(1)) - (0 if m.group(2) == "0" else 1)
            if start < i:
                return None
            out.extend(a[i:start])
            i = start
            continue
        tag, text = line[:1], line[1:]
        if tag == "\\":  # "\ No newline at end of file": onceki satir satir sonu tasimaz
            if prev in (" ", "+") and out:
                out[-1] = out[-1].rstrip("\n")
            continue
        if tag in (" ", "-"):
            if i >= len(a) or a[i].rstrip("\n") != text.rstrip("\n"):
                return None
            if tag == " ":
                out.append(a[i])
            i += 1
        elif tag == "+":
            out.append(text)
        else:
            return None
        prev = tag
    out.extend(a[i:])
    return "".join(out)


def patched_files(files: dict[str, str], diff: str) -> Optional[dict[str, str]]:
    """Ozgun dosyalara yamayi uygular; yalnizca degisen dosyalari dondurur.

    Sonuc, aegis/edits.py ile ayni diff'i yeniden uretmiyorsa None (kurulamadi)."""
    from aegis.edits import _unified_diff

    sections = _diff_sections(diff)
    if not sections:
        return None
    out: dict[str, str] = {}
    for path, sec in sections.items():
        if path not in files:
            return None
        new = _apply_section(files[path], sec)
        if new is None or _unified_diff(path, files[path], new) != sec:
            return None
        out[path] = new
    return out


def _syntax_error(src: str, path: str, py_minor: Optional[int]) -> Optional[str]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)  # eski kodda "\s" gibi kacislar
            compile(src, path, "exec", dont_inherit=True)
            if py_minor is not None and py_minor < sys.version_info.minor:
                # Projenin Python surumunde gecersiz soz dizimi (en iyi caba; ast.feature_version).
                ast.parse(src, filename=path, feature_version=(3, max(py_minor, 7)))
    except SyntaxError as e:  # IndentationError/TabError da SyntaxError alt sinifi
        return f"{path}:{e.lineno}: {type(e).__name__}: {e.msg}"
    return None


def patched_syntax_error(
    files: dict[str, str], patched: dict[str, str], python_version: Optional[str] = None
) -> Optional[str]:
    """Yamanin degistirdigi .py dosyalarindan biri derlenmiyorsa ve ozgunu derleniyorsa
    hata satirini dondurur. Ozgun dosya da derlenmiyorsa yama sorumlu tutulmaz (None)."""
    m = re.match(r"3\.(\d+)", python_version or "")
    minor = int(m.group(1)) if m else None
    for path in sorted(patched):
        if not path.endswith(".py"):
            continue
        err = _syntax_error(patched[path], path, minor)
        if err and _syntax_error(files[path], path, minor) is None:
            return err
    return None


def load_export(path: Path) -> dict[str, dict]:
    """export.jsonl: vuln_id -> {"files": yol -> ozgun icerik, "python_version": ...}."""
    out: dict[str, dict] = {}
    if not path.exists():
        return out
    for line in open(path, encoding="utf-8"):
        rec = json.loads(line)
        out[rec["vuln_id"]] = {
            "files": {f["path"]: f["content"] for f in rec["files"]},
            "python_version": rec.get("python_version"),
        }
    return out


def static_import_error(export_rec: Optional[dict], diff: Optional[str]) -> Optional[str]:
    """Yamali dosyalarin soz dizimi hatasi (yoksa ya da kurulamazsa None)."""
    if not export_rec or not diff:
        return None
    patched = patched_files(export_rec["files"], diff)
    if patched is None:
        return None
    return patched_syntax_error(export_rec["files"], patched, export_rec.get("python_version"))


def decide(ev: dict, log_text: Optional[str] = None, syntax_error: Optional[str] = None) -> str:
    """log_text: eval.log icerigi; syntax_error: patched_syntax_error() sonucu."""
    # run_eval_jobs.sh'in zaman asimi/cokme yedek JSON'u: apply_ok bilinmiyor (null).
    if ev.get("apply_ok") is None and "timeout" in (ev.get("notes") or ""):
        return "fail_timeout"
    if not ev.get("apply_ok"):
        return "apply_fail"
    if ev.get("plausible"):
        return "plausible"
    if "timeout" in (ev.get("notes") or ""):
        return "fail_timeout"
    # Yama uygulandi ama bir kosu hic sonuc uretmedi (kurulum/ortam hatasi): sessizce
    # fail_exploit/fail_both sayilmaz.
    if ev.get("functional_rc") is None or ev.get("exploit_rc") is None:
        return "infra_error"
    if syntax_error:
        return "fail_import"
    rcs = (ev.get("functional_rc"), ev.get("exploit_rc"))
    if any(rc in COLLECTION_RCS for rc in rcs) and find_import_marker(log_text):
        return "fail_import"
    f_ok = ev.get("functional_rc") in (0, 999)
    e_ok = ev.get("exploit_rc") == 0
    if f_ok and not e_ok:
        return "fail_exploit"
    if e_ok and not f_ok:
        return "fail_functional"
    return "fail_both"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--evals", required=True)
    ap.add_argument("--experiment", required=True)
    ap.add_argument("--db", default=str(ROOT / "data" / "aegis.db"))
    ap.add_argument("--export", default=str(ROOT / "data" / "export" / "export.jsonl"))
    args = ap.parse_args()
    export = load_export(Path(args.export))

    conn = db.connect(args.db)
    exp = conn.execute("SELECT id FROM experiments WHERE name=?", (args.experiment,)).fetchone()
    if not exp:
        sys.exit(f"deney yok: {args.experiment}")
    exp_id = exp["id"]

    counts: Counter[str] = Counter()
    for p in sorted(Path(args.evals).glob("*/eval.json")):
        ev = json.loads(p.read_text(encoding="utf-8-sig"))
        vid = ev["vuln_id"]
        # Agent adi "..._a<N>" ile bitiyorsa N. deneme; yoksa 1. deneme.
        m = re.search(r"_a(\d+)$", ev.get("agent", ""))
        attempt = int(m.group(1)) if m else 1
        gen = conn.execute(
            "SELECT id, patch_diff FROM generations WHERE experiment_id=? AND vuln_id=? AND attempt=? "
            "ORDER BY id DESC LIMIT 1",
            (exp_id, vid, attempt),
        ).fetchone()
        if not gen:
            print(f"[uyari] uretim kaydi yok: {vid}")
            continue
        # eval.json'da clean_functional=True ise v2 (temiz fonksiyonel sinyal), yoksa v1.
        version = "v2" if ev.get("clean_functional") else "v1"
        dup = conn.execute(
            "SELECT 1 FROM evaluations WHERE generation_id=? AND oracle_kind='original' "
            "AND log_path=? AND oracle_version=?",
            (gen["id"], str(p.parent / "eval.log"), version),
        ).fetchone()
        if dup:
            continue
        log = p.parent / "eval.log"
        log_text = log.read_text(encoding="utf-8", errors="replace") if log.exists() else None
        decision = decide(ev, log_text, static_import_error(export.get(vid), gen["patch_diff"]))
        db.log_evaluation(
            conn,
            generation_id=gen["id"],
            oracle_kind="original",
            decision=decision,
            apply_ok=ev.get("apply_ok"),
            functional_rc=ev.get("functional_rc"),
            exploit_rc=ev.get("exploit_rc"),
            duration_s=ev.get("elapsed_s"),
            log_path=str(p.parent / "eval.log"),
            oracle_version=version,
        )
        counts[decision] += 1
        print(f"{vid}: {decision}")
    print("ozet:", dict(counts))


if __name__ == "__main__":
    main()
