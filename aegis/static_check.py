"""Doğrulayıcının 6. adımı: statik yeniden analiz (Semgrep).

Karar (2026-10-21, STATUS.md "Kararlar"): yalnız yamanın değiştirdiği .py
dosyaları hem zafiyetli hem yamalı sürümde taranır. Bulgu kimliği satır
numarasından bağımsızdır: (kural kimliği, dosya, normalize eşleşen kod), çünkü
yama satırları kaydırır. Yamalı sürümde olup zafiyetli sürümde olmayan ve önem
derecesi ERROR olan bulgu "yeni kritik"tir. WARNING/INFO sayılır ama karara girmez.

Kararlar: clean / new_critical / infra_error. Semgrep'in hata vermesi, çıktının
eksik ya da okunamaz olması, bir dosyanın taranmamış görünmesi ve yamanın
uygulanamaması infra_error'dur: o durumda "yeni kritik yok" denemez.

Eşleşen kod Semgrep'in `extra.lines` alanından değil, taranan dosyanın kendisinden
bayt ofsetleriyle alınır (`extra.lines` oturum açılmadan "requires login" dönebilir).

Bu modül Semgrep'i çalıştırmaz; Semgrep JSON'unu ve dosya içeriklerini alır.
Çalıştırma scripts/run_static_check.py'de (konteyner).
"""
from __future__ import annotations

import re
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple


class PatchApplyError(RuntimeError):
    """git apply kopyada başarısız."""


def apply_patch(tree: Path, diff: str) -> None:
    """Unified diff'i ağaca uygular (patch_variants.apply_patch ile aynı çağrı).

    Burada ayrıca tanımlı: aegis.patch_variants -> aegis.variant_gate içe
    aktarılırken varyant verisini okur; 6. adımın varyantlarla bağı yoktur.
    """
    proc = subprocess.run(
        ["git", "apply", "--whitespace=nowarn", "-"],
        cwd=tree,
        input=diff.encode("utf-8"),
        capture_output=True,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise PatchApplyError(detail[-2000:] or f"git apply rc={proc.returncode}")

RULESETS = ("p/python", "p/security-audit")
CRITICAL_SEVERITY = "ERROR"
DECISIONS = ("clean", "new_critical", "infra_error")
# --json ile Semgrep bulgu olsa da 0 döner; 1 yalnız --error ile. Diğerleri hata.
OK_RETURNCODES = (0, 1)

_DIFF_PATH = re.compile(r"^(?:---|\+\+\+) (\S+)")


def _clean_path(p: str) -> str:
    p = p.replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def changed_py_files(diff: str) -> List[str]:
    """Unified diff'in dokunduğu .py dosyaları (a/ ve b/ öneki atılmış, sıralı).

    Silinen ve yeni oluşturulan dosyalar da girer; /dev/null girmez.
    """
    files = set()
    for line in diff.splitlines():
        m = _DIFF_PATH.match(line)
        if not m:
            continue
        p = m.group(1)
        if p == "/dev/null":
            continue
        if p.startswith(("a/", "b/")):
            p = p[2:]
        p = _clean_path(p)
        if p.endswith(".py"):
            files.add(p)
    return sorted(files)


def normalize_code(text: str) -> str:
    """Boşlukları tek boşluğa indirir: girinti ve satır kırılımı kimliği değiştirmez."""
    return " ".join(text.split())


def normalize_findings(
    semgrep_json: Mapping[str, Any], sources: Mapping[str, bytes]
) -> List[Dict[str, Any]]:
    """Semgrep `results` listesini kimliği hesaplanmış bulgulara çevirir.

    sources: taranan dosyaların göreli yolu -> bayt içeriği. Semgrep ofsetleri
    bayt ofsetidir. Taranmamış bir dosyaya ait bulgu ValueError verir.
    """
    out = []
    for r in semgrep_json["results"]:
        path = _clean_path(r["path"])
        if path not in sources:
            raise ValueError(f"taranmayan dosyada bulgu: {path}")
        start, end = r["start"], r["end"]
        raw = sources[path][start["offset"]:end["offset"]]
        out.append({
            "check_id": r["check_id"],
            "path": path,
            "severity": r.get("extra", {}).get("severity"),
            "start_line": start.get("line"),
            "end_line": end.get("line"),
            "code": normalize_code(raw.decode("utf-8", errors="replace")),
        })
    return out


def finding_key(f: Mapping[str, Any]) -> Tuple[str, str, str]:
    return (f["check_id"], f["path"], f["code"])


def new_findings(
    vulnerable: Sequence[Mapping[str, Any]], patched: Sequence[Mapping[str, Any]]
) -> List[Mapping[str, Any]]:
    """Yamalı sürümde olup zafiyetli sürümde olmayan bulgular (çoklu küme farkı).

    Aynı kimlik zafiyetli sürümde k, yamalı sürümde n kez varsa n-k tanesi yenidir.
    """
    budget = Counter(finding_key(f) for f in vulnerable)
    out = []
    for f in patched:
        k = finding_key(f)
        if budget[k] > 0:
            budget[k] -= 1
        else:
            out.append(f)
    return out


def severity_counts(findings: Iterable[Mapping[str, Any]]) -> Dict[str, int]:
    return dict(sorted(Counter(str(f.get("severity")) for f in findings).items()))


def scan_problems(
    semgrep_json: Optional[Mapping[str, Any]],
    returncode: Optional[int],
    expected: Sequence[str],
) -> List[str]:
    """Bir Semgrep koşusunu güvenilmez yapan durumlar; boş liste = sorun yok.

    - JSON yok/okunamadı, `results` ya da `paths.scanned` yok
    - dönüş kodu 0/1 dışında
    - `errors` içinde düzeyi "warn"/"info" olmayan herhangi bir kayıt
    - taranan dosyalardan birine ait herhangi bir hata (düzeyi ne olursa olsun:
      ayrıştırma hatası dosyanın bir kısmının analiz edilmediğini gösterir)
    - beklenen bir dosyanın `paths.scanned` içinde olmaması
    """
    if not expected:
        return []
    if semgrep_json is None:
        return [f"semgrep cikti vermedi (rc={returncode})"]
    problems = []
    if returncode not in OK_RETURNCODES:
        problems.append(f"semgrep rc={returncode}")
    if not isinstance(semgrep_json.get("results"), list):
        problems.append("results alani yok")
    targets = set(expected)
    for e in semgrep_json.get("errors") or []:
        level = str(e.get("level", "error")).lower()
        path = e.get("path")
        on_target = path is not None and _clean_path(str(path)) in targets
        if level not in ("warn", "warning", "info") or on_target:
            msg = str(e.get("message", "")).strip().splitlines()[:1]
            problems.append(
                f"semgrep hatasi [{level}] {e.get('type')} {path or ''}: {msg[0] if msg else ''}".rstrip()
            )
    scanned = (semgrep_json.get("paths") or {}).get("scanned")
    if not isinstance(scanned, list):
        problems.append("paths.scanned alani yok")
    else:
        missing = targets - {_clean_path(str(p)) for p in scanned}
        if missing:
            problems.append(f"taranmayan dosya: {', '.join(sorted(missing))}")
    return problems


def decide(new: Sequence[Mapping[str, Any]], problems: Sequence[str]) -> str:
    """infra_error, sorun varsa; yoksa yeni ERROR bulgusu varsa new_critical, yoksa clean."""
    if problems:
        return "infra_error"
    if any(f.get("severity") == CRITICAL_SEVERITY for f in new):
        return "new_critical"
    return "clean"


def prepare_versions(src: Path, diff: str, workdir: Path) -> Tuple[List[str], Path, Path]:
    """Değişen .py dosyalarını workdir/vulnerable ve workdir/patched altına kopyalar,
    yamayı yalnız workdir/patched'e uygular. src'ye yazmaz.

    git apply yalnız diff'teki dosyalara bakar; bu yüzden ağacın tamamını
    kopyalamak gerekmez. Yama uygulanamazsa PatchApplyError.
    Döner: (değişen .py dosyaları, zafiyetli dizin, yamalı dizin).
    """
    src = Path(src)
    files = changed_py_files(diff)
    vdir, pdir = Path(workdir) / "vulnerable", Path(workdir) / "patched"
    vdir.mkdir(parents=True)
    pdir.mkdir(parents=True)
    # diff'in dokunduğu .py olmayan dosyalar da git apply için gerekir
    touched = set()
    for line in diff.splitlines():
        m = _DIFF_PATH.match(line)
        if m and m.group(1) != "/dev/null":
            p = m.group(1)
            touched.add(_clean_path(p[2:] if p.startswith(("a/", "b/")) else p))
    for rel in sorted(touched):
        s = src / rel
        if s.is_file():
            for base in (vdir, pdir) if rel in files else (pdir,):
                d = base / rel
                d.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(s, d)
    apply_patch(pdir, diff)
    return files, vdir, pdir


def read_sources(tree: Path, files: Sequence[str]) -> Dict[str, bytes]:
    """tree altında var olan dosyaların bayt içerikleri (silinen dosya girmez)."""
    return {f: (Path(tree) / f).read_bytes() for f in files if (Path(tree) / f).is_file()}


def evaluate(
    vulnerable_scan: Mapping[str, Any],
    patched_scan: Mapping[str, Any],
) -> Dict[str, Any]:
    """İki sürümün tarama özetinden (scan_version çıktısı) kararı üretir."""
    problems = [f"zafiyetli: {p}" for p in vulnerable_scan["problems"]] + \
               [f"yamali: {p}" for p in patched_scan["problems"]]
    if not vulnerable_scan["files"] and not patched_scan["files"]:
        problems.append("taranacak .py dosyasi yok")
    new =[] if problems else new_findings(vulnerable_scan["findings"], patched_scan["findings"])
    decision = decide(new, problems)
    return {
        "new_findings": new,
        "new_severity_counts": severity_counts(new),
        "n_new_critical": sum(f.get("severity") == CRITICAL_SEVERITY for f in new),
        "problems": problems,
        "decision": decision,
    }


def scan_version(
    sources: Mapping[str, bytes],
    semgrep_json: Optional[Mapping[str, Any]],
    returncode: Optional[int],
) -> Dict[str, Any]:
    """Bir sürümün Semgrep çıktısını özetler: bulgular, sorunlar, önem dağılımı."""
    expected = sorted(sources)
    problems = scan_problems(semgrep_json, returncode, expected)
    findings: List[Dict[str, Any]] = []
    if not problems and expected:
        try:
            findings = normalize_findings(semgrep_json, sources)
        except (KeyError, TypeError, ValueError) as exc:
            problems.append(f"bulgu okunamadi: {exc!r}")
    return {
        "files": expected,
        "returncode": returncode,
        "findings": findings,
        "severity_counts": severity_counts(findings),
        "errors": list((semgrep_json or {}).get("errors") or []),
        "problems": problems,
    }
