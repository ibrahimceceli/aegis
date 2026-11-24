"""Konteynerde kosan AEGIS kodunun ozeti (Is 8 denetim karti (B)).

`scripts/run_mvp_eval.sh` bu modulu konteynerde betik olarak calistirir ve
sonucu `$OUT/meta.tsv`'ye `aegis_code_sha256` olarak yazar; `ingest-eval`
ayni fonksiyonla yerel kodun ozetini hesaplayip karsilastirir. Bu yuzden
yalniz standart kutuphane kullanir ve aegis paketinden bir sey import etmez.

Kapsam: `aegis/` altindaki butun `.py` dosyalari (alt paketler dahil,
`__pycache__` haric; `.py` olmayan dosyalar ozete girmez) ve betigin
konteynerde calistirdigi ya da yukledigi Python betikleri (`CALLED_SCRIPTS`;
`run_patch_variants.py`, `run_variant_gate.py`'yi importlib ile yukler).
`scripts/run_mvp_eval.sh` ayri alanda (`run_mvp_eval_sha256`) duz SHA-256 ile
tutulur. vul4py tarafi (`scripts/evaluate.py`, oracle yamasi) kapsam disidir.

Ozet: Sirali goreli yollar (POSIX) icin `"<yol>\\0<dosya sha256>\\n"`
satirlarinin SHA-256'si. Dosyalar bayt bayt okunur (`.gitattributes` ile
LF). Sembolik bag (dosya ya da dizin) ve kontrol karakterli yol reddedilir.

Sinir: Ozeti hesaplayan kod da ozetlenen agacin icindedir; kontrol kazara
sapmayi (yanlis commit, eski kopya) yakalar, kasitli kurcalamaya karsi
koruma degildir.
"""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

CODE_PACKAGE_DIR = "aegis"
CALLED_SCRIPTS = (
    "scripts/run_patch_variants.py",
    "scripts/run_static_check.py",
    "scripts/run_variant_gate.py",
)
RUN_MVP_EVAL_REL = "scripts/run_mvp_eval.sh"


class CodeDigestError(RuntimeError):
    pass


def _sha256_file(path: Path) -> str:
    if path.is_symlink():
        raise CodeDigestError(f"sembolik bag ozete alinmaz: {path}")
    if not path.is_file():
        raise CodeDigestError(f"dosya bulunamadi: {path}")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def code_files(root: Path | str) -> list[str]:
    """Ozete giren dosyalarin sirali goreli yollari (POSIX)."""
    root = Path(root)
    pkg = root / CODE_PACKAGE_DIR
    if pkg.is_symlink() or not pkg.is_dir():
        raise CodeDigestError(f"aegis paket dizini bulunamadi: {pkg}")
    rels: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(pkg, followlinks=False):
        here = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for d in dirnames:
            if (here / d).is_symlink():
                raise CodeDigestError(f"sembolik bag dizin ozete alinmaz: {here / d}")
        for name in filenames:
            if not name.endswith(".py"):
                continue
            rel = (here / name).relative_to(root).as_posix()
            if any(ord(c) < 32 or ord(c) == 127 for c in rel):
                raise CodeDigestError(f"kontrol karakterli yol ozete alinmaz: {rel!r}")
            rels.add(rel)
    if not rels:
        raise CodeDigestError(f"aegis altinda .py dosyasi yok: {pkg}")
    rels.update(CALLED_SCRIPTS)
    return sorted(rels)


def aegis_code_sha256(root: Path | str) -> str:
    root = Path(root)
    h = hashlib.sha256()
    for rel in code_files(root):
        h.update(f"{rel}\0{_sha256_file(root / rel)}\n".encode("utf-8"))
    return h.hexdigest()


def run_mvp_eval_sha256(root: Path | str) -> str:
    return _sha256_file(Path(root) / RUN_MVP_EVAL_REL)


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("Kullanim: python code_digest.py <aegis_kok>", file=sys.stderr)
        return 2
    try:
        print(aegis_code_sha256(argv[0]))
    except (CodeDigestError, OSError, UnicodeError) as exc:
        print(f"HATA: kod ozeti hesaplanamadi: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
