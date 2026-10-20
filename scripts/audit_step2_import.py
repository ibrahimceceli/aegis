"""2. adim denetimi (kur/ice aktar): v2 fail_both/fail_exploit satirlarinda ice aktarma hatasi var mi?

DB salt okunur acilir; hicbir satir degismez. Sonuc data/results/step2_import_audit.tsv.

Kanit kaynaklari ve sinirlari:
  - eval.log yalniz vul4py.py'nin stdout'unu tutar (fork/functional/exploit "rc=" satirlari);
    pytest ciktisi workspace'teki logs/ dizininde kalir ve yerelde yoktur. Log isaretleri
    (ImportError, "ERROR collecting", ...) yine de aranir.
  - Statik kanit: yama data/export/export.jsonl'daki ozgun dosyalara yeniden uygulanir
    (sonuc DB'deki diff'i birebir uretmeli) ve degisen .py dosyalari derlenir. Ozgun dosya
    derlenip yamali dosya derlenmiyorsa hata yamanin dokundugu modulden gelir.
  - Yamanin ekledigi import'lar: standart kutuphane (ad var mi, yerel Python ile) ya da
    ozgun dosyalarda zaten ice aktarilan bir ust paket ise cozumlu sayilir (gevsek kural:
    alt modul ve ad dogrulanmaz); aksi halde dogrulanamaz -> belirsiz.
  - Derleme yerel Python ile yapilir (3.12); projenin surumu (export.jsonl, or. 3.11) icin
    ast.feature_version yalniz bazi farklari yakalar (PEP 701 f-string'leri yakalamaz).
    Bu yuzden import_error sayisi bir ALT SINIRDIR.
  - Varsayim (dogrulanmadi, pytest ciktisi yok): pytest --continue-on-collection-errors
    olmadan kosar, toplama/ice aktarma hatasi rc 2 (conftest hatasi rc 4) verir; rc 1 ise
    toplama tamamlanmis ve en az bir test basarisiz olmustur. Calisma zamaninda (test
    icinde) eksik bagimlilik bu denetimin disindadir.

Siniflar:
  import_error  yamali dosya derlenmiyor, ya da rc 2/4 + log'da ice aktarma isareti.
  test_failure  yamali dosyalar derleniyor, yeni import'lar cozumlu, rc'ler 2/4 degil
                (varsayim: rc 1 = toplama tamam, en az bir test basarisiz; bkz. yukari).
  belirsiz      yama yeniden kurulamadi, cozumlenemeyen yeni import var, ya da rc 2/4
                ama statik/log kaniti yok (ornegin zafiyetli kodun eski bagimliligi).

Kullanim:
    python scripts/audit_step2_import.py
"""
from __future__ import annotations

import argparse
import ast
import csv
import importlib
import importlib.util
import sqlite3
import sys
import warnings
from collections import Counter
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import ingest_evals as ie  # noqa: E402

DECISIONS = ("fail_both", "fail_exploit")
COLUMNS = [
    "evaluation_id", "generation_id", "cve", "experiment", "decision",
    "functional_rc", "exploit_rc", "class", "evidence",
]


def _imports(src: str) -> set[tuple[int, str, Optional[str]]]:
    """(level, modul, ad) kumesi; 'import x' icin ad None."""
    out: set[tuple[int, str, Optional[str]]] = set()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out |= {(0, a.name, None) for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            out |= {(node.level, node.module or "", a.name) for a in node.names}
    return out


# Ice aktarinca yan etkisi olan (pencere, tarayici, cikti) stdlib modulleri: yalniz varlik.
_SIDE_EFFECT_MODULES = {"antigravity", "this", "tkinter", "turtle", "turtledemo", "idlelib", "webbrowser"}


def _stdlib_ok(module: str, name: Optional[str]) -> bool:
    if module.split(".")[0] in _SIDE_EFFECT_MODULES:
        return name is None and importlib.util.find_spec(module) is not None
    try:
        mod = importlib.import_module(module)
    except Exception:
        return False
    return name is None or name == "*" or hasattr(mod, name)


def unresolved_new_imports(files: dict[str, str], patched: dict[str, str]) -> list[str]:
    """Yamanin ekledigi ve cozumlenemeyen import'lar (okunur metin)."""
    known_tops: set[str] = set()
    for path, src in files.items():
        if path.endswith(".py"):
            try:
                known_tops |= {m.split(".")[0] for lvl, m, _ in _imports(src) if lvl == 0 and m}
            except SyntaxError:
                pass
    out: list[str] = []
    for path in sorted(patched):
        if not path.endswith(".py"):
            continue
        try:
            new = _imports(patched[path]) - _imports(files[path])
        except SyntaxError:
            continue  # derleme hatasi zaten ayri kanit
        for lvl, mod, name in sorted(new, key=str):
            label = f"{'.' * lvl}{mod}" + (f".{name}" if name else "")
            top = mod.split(".")[0]
            if lvl == 0 and top in sys.stdlib_module_names:
                if not _stdlib_ok(mod, name):
                    out.append(f"{path}: {label} (stdlib'de yok)")
            elif lvl == 0 and top in known_tops:
                continue
            else:
                out.append(f"{path}: {label} (dogrulanamadi)")
    return out


def classify(row: dict, export_rec: Optional[dict], log_text: Optional[str]) -> tuple[str, str]:
    """(sinif, kanit) dondurur. row: decision, functional_rc, exploit_rc, patch_diff."""
    rcs = (row["functional_rc"], row["exploit_rc"])
    rc_txt = f"rc {rcs[0]}/{rcs[1]}"
    collection = any(rc in ie.COLLECTION_RCS for rc in rcs)
    marker = ie.find_import_marker(log_text)
    if log_text is None:
        log_note = "eval.log yok"
    else:
        log_note = f"eval.log isareti: {marker}" if marker else "eval.log'da isaret yok (pytest ciktisi log'da degil)"

    if collection and marker:
        return "import_error", f"{rc_txt}; {log_note}"
    if not export_rec or not row["patch_diff"]:
        return "belirsiz", f"{rc_txt}; ozgun dosya ya da diff yok; {log_note}"
    patched = ie.patched_files(export_rec["files"], row["patch_diff"])
    if patched is None:
        return "belirsiz", f"{rc_txt}; yama ozgun dosyaya yeniden uygulanamadi; {log_note}"
    err = ie.patched_syntax_error(export_rec["files"], patched, export_rec.get("python_version"))
    if err:
        return "import_error", f"{rc_txt}; yamali dosya derlenmiyor (ozgun derleniyor): {err}"
    unresolved = unresolved_new_imports(export_rec["files"], patched)
    if unresolved:
        return "belirsiz", f"{rc_txt}; cozumlenemeyen yeni import: {'; '.join(unresolved)}"
    if collection:
        return "belirsiz", f"{rc_txt}: pytest toplama/kullanim hatasi, nedeni gorulemiyor; {log_note}"
    n_py = sum(1 for p in patched if p.endswith(".py"))
    return "test_failure", (
        f"{rc_txt}: rc 1 = test basarisiz (varsayim: toplama hatasi rc 2/4 verir); yamali {n_py} .py dosyasi "
        f"derleniyor, yeni import yok ya da cozumlu; {log_note}"
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(ROOT / "data" / "aegis.db"))
    ap.add_argument("--export", default=str(ROOT / "data" / "export" / "export.jsonl"))
    ap.add_argument("--out", default=str(ROOT / "data" / "results" / "step2_import_audit.tsv"))
    args = ap.parse_args()

    conn = sqlite3.connect(f"file:{Path(args.db).as_posix()}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    export = ie.load_export(Path(args.export))
    rows = conn.execute(
        "SELECT e.id, e.generation_id, g.vuln_id, x.name AS experiment, e.decision, "
        "e.functional_rc, e.exploit_rc, e.log_path, g.patch_diff "
        "FROM evaluations e JOIN generations g ON g.id = e.generation_id "
        "JOIN experiments x ON x.id = g.experiment_id "
        "WHERE e.oracle_version = 'v2' AND e.oracle_kind = 'original' "
        f"AND e.decision IN ({','.join('?' * len(DECISIONS))}) ORDER BY e.id",
        DECISIONS,
    ).fetchall()

    out_rows = []
    for r in rows:
        log = ROOT / Path(r["log_path"].replace("\\", "/")) if r["log_path"] else None
        log_text = log.read_text(encoding="utf-8", errors="replace") if log and log.exists() else None
        cls, evidence = classify(dict(r), export.get(r["vuln_id"]), log_text)
        out_rows.append([
            r["id"], r["generation_id"], r["vuln_id"], r["experiment"], r["decision"],
            r["functional_rc"], r["exploit_rc"], cls, evidence,
        ])

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="") as f:
        w = csv.writer(f, delimiter="\t", lineterminator="\n")
        w.writerow(COLUMNS)
        w.writerows(out_rows)

    by_decision = Counter(r[4] for r in out_rows)
    print(f"satir: {len(out_rows)} ({dict(by_decision)}) -> {out}")
    for dec in DECISIONS:
        c = Counter(r[7] for r in out_rows if r[4] == dec)
        print(f"  {dec} (n={by_decision[dec]}): {dict(c)}")
    unclear = [r for r in out_rows if r[7] == "belirsiz"]
    print(f"belirsiz: {len(unclear)}")
    for r in unclear:
        print(f"  eval {r[0]} {r[2]} {r[3]} {r[4]} rc {r[5]}/{r[6]}: {r[8]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
