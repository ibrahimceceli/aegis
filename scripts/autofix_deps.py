"""Vul4Py tarama günlüklerinden eksik TEST bağımlılıklarını çıkarıp override yazar.

KONTEYNER İÇİNDE çalışır (yalnızca stdlib). Sağlıksız (OK olmayan) örneklerin
günlüklerinde AÇIKÇA görülen iki tür eksikliği giderir:
  1. ModuleNotFoundError: No module named 'X'     -> pip paketi X (eşleme tablosuyla)
  2. pytest: unrecognized arguments: --cov ...     -> pytest eklentisi (pytest-cov, ...)

Kurallar:
  - Projenin KENDİ paketini (çalışma alanında dizin/dosya olarak bulunan modülü)
    asla PyPI'dan kurmaz; zafiyetli kodu ezmesin diye.
  - Test oracle'ını DEĞİŞTİRMEZ: yalnızca kurulum komutlarına paket ekler.
  - dataset/meta_overrides/<id>.json içindeki set.install_cmds'e ekler (mevcut
    düzeltmeler korunur) ve "_autofix" alanına ne eklendiğini yazar (denetim izi).

Kullanım:
  python3 scripts/autofix_deps.py --report workspaces/scan_report.tsv [--dry-run]
Sonra:  python3 scripts/apply_overrides.py  &&  scan --only <id,...>
"""
from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
WS = HERE / "workspaces"
OV = HERE / "dataset" / "meta_overrides"

MODULE_TO_PIP = {
    "yaml": "PyYAML", "PIL": "Pillow", "bs4": "beautifulsoup4", "dateutil": "python-dateutil",
    "OpenSSL": "pyOpenSSL", "jose": "python-jose", "attr": "attrs", "jwt": "PyJWT",
    "Crypto": "pycryptodome", "git": "GitPython", "magic": "python-magic", "sklearn": "scikit-learn",
    "markdown": "Markdown", "dotenv": "python-dotenv", "multipart": "python-multipart",
    "docutils": "docutils", "pkg_resources": "setuptools<70", "mock": "mock",
    "xprocess": "pytest-xprocess", "requests_mock": "requests-mock", "IPython": "ipython",
}
ARG_TO_PLUGIN = [
    (re.compile(r"--cov"), "pytest-cov"),
    (re.compile(r"--force-sugar"), "pytest-sugar"),
    (re.compile(r"--timeout"), "pytest-timeout"),
    (re.compile(r"--benchmark"), "pytest-benchmark"),
    (re.compile(r"--forked"), "pytest-forked"),
    (re.compile(r"(^|\s)-n(\s|=|\d)|--dist"), "pytest-xdist"),
    (re.compile(r"--asyncio-mode"), "pytest-asyncio"),
    (re.compile(r"--reruns"), "pytest-rerunfailures"),
    (re.compile(r"--mypy"), "pytest-mypy"),
    (re.compile(r"--flake8"), "pytest-flake8"),
    (re.compile(r"--doctest-glob|--doctest-modules"), None),  # yerleşik, atla
    (re.compile(r"--durations|--strict-markers|--tb"), None),  # yerleşik, atla
]
# Çok büyük bağımlılıklar (GB'larca indirme): otomatik kurulmaz, elle karar gerekir.
HEAVY = {"torch", "tensorflow", "transformers", "jax", "jaxlib", "torchvision", "torchaudio"}
MOD_RE = re.compile(r"No module named '([A-Za-z0-9_\.]+)'")
ARG_RE = re.compile(r"unrecognized arguments:(.*)")
LOGS = ("functional_fixed.log", "functional_vulnerable.log", "exploit_fixed.log", "exploit_vulnerable.log")


def own_module(case: Path, mod: str) -> bool:
    """Modül, projenin kendi kodu mu? (çalışma alanında dizin/dosya olarak var)"""
    top = mod.split(".")[0]
    for sub in ("fixed", "vulnerable"):
        base = case / sub
        for root in (base, base / "src", base / "lib"):
            if (root / top).is_dir() or (root / f"{top}.py").is_file():
                return True
    return top in ("tests", "test", "conftest")


def find_needs(case: Path) -> tuple[set[str], list[str]]:
    pkgs: set[str] = set()
    notes: list[str] = []
    for name in LOGS:
        p = case / "logs" / name
        if not p.exists():
            continue
        text = p.read_text(errors="replace")
        for m in MOD_RE.finditer(text):
            mod = m.group(1)
            if own_module(case, mod):
                notes.append(f"atlandi(proje modulu): {mod}")
                continue
            if mod.split(".")[0] in HEAVY:
                notes.append(f"atlandi(agir paket): {mod}")
                continue
            pkgs.add(MODULE_TO_PIP.get(mod.split(".")[0], mod.split(".")[0]))
        for m in ARG_RE.finditer(text):
            for rx, plugin in ARG_TO_PLUGIN:
                if rx.search(m.group(1)) and plugin:
                    pkgs.add(plugin)
    return pkgs, notes


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", type=Path, default=WS / "scan_report.tsv")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    rows = list(csv.DictReader(open(args.report, encoding="utf-8"), delimiter="\t"))
    todo = [r["cve_id"] for r in rows if r["status"] != "OK"]
    changed: list[str] = []
    for vid in todo:
        case = WS / vid
        if not (case / "meta.json").exists():
            continue
        pkgs, notes = find_needs(case)
        if not pkgs:
            continue
        meta = json.loads((case / "meta.json").read_text(encoding="utf-8"))
        ov_path = OV / f"{vid}.json"
        ov = json.loads(ov_path.read_text(encoding="utf-8")) if ov_path.exists() else {}
        cmds = list((ov.get("set") or {}).get("install_cmds") or meta.get("install_cmds") or [])
        # Onceki turlarda eklenen paketleri KORU (eski komut degistirilirken kaybolmasin).
        pkgs = pkgs | set(ov.get("_autofix", []))
        quoted = " ".join(f"'{p}'" for p in sorted(pkgs))
        new_cmd = f"python -m pip install {quoted}"
        if new_cmd in cmds:
            continue
        # eski bir autofix komutu varsa onu yeni olanla değiştir (paket kümesi büyüyebilir)
        cmds = [c for c in cmds if not c.startswith("python -m pip install ") or "# autofix" not in c]
        cmds.append(new_cmd + "  # autofix")
        print(f"{vid}: + {sorted(pkgs)} {('| ' + '; '.join(notes)) if notes else ''}")
        changed.append(vid)
        if args.dry_run:
            continue
        ov.setdefault("set", {})["install_cmds"] = cmds
        ov["_autofix"] = sorted(set(ov.get("_autofix", [])) | pkgs)
        ov_path.write_text(json.dumps(ov, indent=2), encoding="utf-8")
    print(f"\n{len(changed)} ornek icin override {'onerildi' if args.dry_run else 'yazildi'}")
    print("ids:", ",".join(changed))


if __name__ == "__main__":
    main()
