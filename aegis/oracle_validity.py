"""Oracle geçerlilik deneyi (plan 6.3.1) betiklerinin ortak parçaları.

scripts/make_partial_patches.py (iş 1, eksik yamalar) ve scripts/make_fake_patches.py
(iş 2, sahte yamalar) bunları içe aktarır: hata türleri ve çıkış kodu anlamları, gold
dizininin sha256 denetimi (G1) ve geçici kopyada `git apply --check`. Davranış iş 1'deki
hâliyle aynıdır; yalnız yer değiştirdi.

Çıkış kodları: 0 tamam, 1 en az bir örnek durdu (CaseError), 2 girdi (InputError),
3 ortam (EnvError).

DB, varyant, payload_expr, exploit testi ve advisory okunmaz.
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
from pathlib import Path

SHA_LINE_RE = re.compile(r"([0-9a-f]{64}) [ *](\S+)\n\Z")
# git apply --check: kullanıcı yapılandırması sonucu değiştirmesin (satır sonu dönüşümü,
# boşluk uyarısının hataya çevrilmesi); depo ortam değişkenleri dışarıda kalsın ve
# GIT_CEILING_DIRECTORIES geçici dizine kurulsun: üst dizinlerde bir depo varsa git onu
# bulup yolları onun köküne göre çözmesin (depo dışı kip, yollar kopyanın köküne göre).
GIT_APPLY = ("git", "-c", "core.autocrlf=false", "-c", "core.safecrlf=false",
             "apply", "--check", "--whitespace=nowarn")
GIT_ENV_DROP = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_PREFIX",
                "GIT_COMMON_DIR", "GIT_DISCOVERY_ACROSS_FILESYSTEM")
GIT_TIMEOUT_S = 120
EXPECTED_CASES = 15  # plan 6.3.1: 15 örnek (Kararlar 2026-11-09)


class InputError(Exception):
    """Girdi bütünlüğü bozuk: çıkış kodu 2, çıktı yok."""


class EnvError(Exception):
    """Ortam hatası (git yok, OSError, zaman aşımı): çıkış kodu 3, çıktı yok."""


class CaseError(Exception):
    """Tek örnek durdu: o örneğin yaması yazılmaz, manifestte neden."""


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_gold(gold_dir: Path) -> list[tuple[str, bytes]]:
    """G1: gold diff'leri okur, sha256.txt ile karşılaştırır. Sıra: vid."""
    if not gold_dir.is_dir():
        raise InputError(f"gold dizini yok: {gold_dir}")
    sha_file = gold_dir / "sha256.txt"
    if not sha_file.is_file():
        raise InputError(f"sha256.txt yok: {sha_file}")
    recorded: dict[str, str] = {}
    with open(sha_file, encoding="utf-8", newline="") as f:
        for i, line in enumerate(f, 1):
            m = SHA_LINE_RE.match(line)
            if not m:
                raise InputError(f"sha256.txt satır {i} biçimsiz: {line!r}")
            name = m.group(2)
            if name in recorded:
                raise InputError(f"sha256.txt satır {i}: {name} iki kez")
            recorded[name] = m.group(1)
    diffs = sorted(p.name for p in gold_dir.iterdir() if p.is_file() and p.name.endswith(".diff"))
    if not diffs:
        raise InputError(f"gold dizininde .diff yok: {gold_dir}")
    if set(diffs) != set(recorded):
        missing = sorted(set(recorded) - set(diffs))
        extra = sorted(set(diffs) - set(recorded))
        raise InputError(f"sha256.txt ile dizin farklı: dosyası olmayan {missing}, kaydı olmayan {extra}")
    out = []
    for name in diffs:
        data = (gold_dir / name).read_bytes()
        got = sha256(data)
        if got != recorded[name]:
            raise InputError(f"{name}: sha256 {got} != kayıtlı {recorded[name]}")
        out.append((name[:-len(".diff")], data))
    return out


TREE_PLACEHOLDER = "<kopya>"
PATCH_PLACEHOLDER = "<yama>"
TMP_PLACEHOLDER = "<gecici>"


def _path_forms(p: Path) -> set[str]:
    forms = {str(p), p.as_posix()}
    try:
        r = p.resolve()
        forms |= {str(r), r.as_posix()}
    except OSError:
        pass
    return {f for f in forms if f}


def scrub_paths(msg: str, replacements: list[tuple[Path, str]]) -> str:
    """Makine yollarını yer tutucuyla değiştirir (manifest makineden bağımsız kalsın).

    Uzun yol önce: yama dosyası ve kopya ağacı, sonra ortak geçici kök.
    """
    pairs = sorted(((f, ph) for p, ph in replacements for f in _path_forms(p)),
                   key=lambda t: len(t[0]), reverse=True)
    for form, ph in pairs:
        msg = msg.replace(form, ph)
    return msg


def git_apply_check(tree: Path, patch: bytes, scratch: Path, name: str) -> None:
    """Geçici kopyada `git apply --check`; başarısızsa CaseError (stderr ile).

    İletideki geçici yollar (yama dosyası, kopya ağacı, ortak kök) yer tutucuyla değişir.
    """
    pfile = scratch / name
    pfile.write_bytes(patch)
    env = {k: v for k, v in os.environ.items() if k not in GIT_ENV_DROP}
    env["GIT_CEILING_DIRECTORIES"] = str(tree.parent)
    proc = subprocess.run([*GIT_APPLY, str(pfile)], cwd=tree, env=env, timeout=GIT_TIMEOUT_S,
                          capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip().replace("\n", " | ")
        msg = scrub_paths(msg, [(pfile, PATCH_PLACEHOLDER), (tree, TREE_PLACEHOLDER),
                                (scratch, TMP_PLACEHOLDER), (tree.parent, TMP_PLACEHOLDER)])
        raise CaseError(f"{name}: git apply --check başarısız (çıkış {proc.returncode}): {msg}")
