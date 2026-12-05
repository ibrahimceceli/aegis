"""Hafta 9 (RQ4) koşu öncesi CRITERIA ve sabit girdi SHA-256 doğrulayıcısı.

Sözleşme: data/results/rq4/CRITERIA.md Bölüm 1 ve Bölüm 2.
Bu betik data/variants/ altındaki dosyayı yalnız ham bayt SHA-256 özeti için açar;
JSON olarak ayrıştırmaz, içeriğini yazdırmaz, DB ya da .env okumaz.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aegis import db as DB  # noqa: E402
from aegis import pipeline as PL  # noqa: E402
from aegis.pipeline import PipelineError  # noqa: E402

DEFAULT_PROFILE = "h9"
VALID_PROFILES: tuple[str, ...] = ("h9", "astra")

CRITERIA_PATH = Path("data/results/rq4/CRITERIA.md")
# Commit 6d5be6f'teki dondurulmuş CRITERIA.md SHA-256 özeti.
CRITERIA_SHA256 = "b34a541dd175df3490683c52a6224dedefdfa2bea7c23bb8b0f3a142c8c4f2a8"

ASTRA_CRITERIA_PATH = Path("data/results/rq4_astra/CRITERIA.md")
ASTRA_CRITERIA_SHA256 = "5bc42cf813c9e14073063b3ac5ff9f22156829c33fcb1210f74f0bc53779bbd0"

EXPECTED_VARIANT_SET = "13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6"
EXPECTED_ORACLE_VERSION = "v2.1"
TUR1_REPORT_META_PATH = Path("data/results/mvp/w8-taint-v2-t0-p2/report/meta.tsv")
ASTRA_TUR1_REPORT_META_PATH = Path("data/results/mvp/w12-gpt-taint-v2-r1/report/meta.tsv")
CVE_58438_EXCLUSION_REL = PL.CVE_58438_EXCLUSION_REL
CVE_58438_EXCLUSION_SHA256 = PL.CVE_58438_EXCLUSION_SHA256
GIT_TIMEOUT_S = 10

EXPECTED_INPUTS: dict[str, str] = {
    "data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl": (
        "0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8"
    ),
    "data/src/manifest.tsv": (
        "38edecda4a4a9d0c418cfa9797118426a0b4d25bc8e0e6e978c48a4562f19757"
    ),
    "data/graphs/summary.tsv": (
        "c369dece9b7f6dfef615c72da7150fddbd620f832234f0ba54742f3b35ce05f4"
    ),
    "data/variants/accepted/manifest.json": (
        "63d948cd859a12ae43677aca36f5096fa048f03246f6039e82b66bb16113cc30"
    ),
    "data/tokenizer/tokenizer.json": (
        "c0382117ea329cdf097041132f6d735924b697924d6f6fc3945713e96ce87539"
    ),
    "data/results/mvp/w8-taint-v2-t0-p2/report/patches.tsv": (
        "7c90c0cf949c8490373f127cf70442dbc1cfb6f442f156b93a0910f8da8b6c49"
    ),
    "data/results/mvp/w8-taint-v2-t0-p2/out/meta.tsv": (
        "e14fb97148d15090203207a4537938de5676be024828af0ae062350ad5393b64"
    ),
}

SHARED_INPUT_KEYS: tuple[str, ...] = (
    "data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl",
    "data/src/manifest.tsv",
    "data/graphs/summary.tsv",
    "data/variants/accepted/manifest.json",
    "data/tokenizer/tokenizer.json",
)
ASTRA_SECTION2_KEYS: tuple[str, ...] = (
    "data/results/mvp/w12-gpt-taint-v2-r1/report/patches.tsv",
    "data/results/mvp/w12-gpt-taint-v2-r1/out/meta.tsv",
    "data/outputs/outputs_w12-gpt-taint-v2-r1.jsonl",
)
ASTRA_EXPECTED_INPUTS: dict[str, str] = {
    **{k: EXPECTED_INPUTS[k] for k in SHARED_INPUT_KEYS},
    "data/results/mvp/w12-gpt-taint-v2-r1/report/patches.tsv": (
        "d23115a4bef0324464d15a23a4336a2ad0e7216cdf7615d922e2e2f31b676ba4"
    ),
    "data/results/mvp/w12-gpt-taint-v2-r1/out/meta.tsv": (
        "3d46fb181a3672deb8c2cdb941465ccb8508c6b7f39d47e4786fa0ea4f09def1"
    ),
    "data/outputs/outputs_w12-gpt-taint-v2-r1.jsonl": (
        "8455e4a9fd309d63bfdaf6095464c54f5bcd29151e73104bc6614c07c4c6f8d6"
    ),
}

_SECTION2_HEADING_RE = re.compile(r"^##\s+2\.")
_ANY_HEADING_RE = re.compile(r"^##\s+")
_CRITERIA_ENTRY_RE = re.compile(
    r"^\s*-\s+`([^`]+)`(?:\s*\([^)]*\))?:\s*`([^`]+)`(?:\s*\(([^)]*)\))?\s*$"
)
_VARIANT_SET_NOTE_RE = re.compile(r"\bvariant_set\s*=\s*([^\s)`]+)")


@dataclass(frozen=True)
class CheckItem:
    label: str
    ok: bool
    expected: str = ""
    found: str = ""
    skipped: bool = False
    skip_line: str = ""

    def format_line(self) -> str:
        if self.skipped:
            return self.skip_line
        if self.ok:
            return f"OK {self.label}"
        return f"HATA {self.label}: beklenen={self.expected} bulunan={self.found}"


def _hash_file(path: Path) -> tuple[str | None, str | None]:
    """Dosyayı ham bayt olarak okur (LF normalizasyonu yok) ve SHA-256 döner."""
    try:
        if path.is_symlink() and not path.exists():
            return None, "KIRIK_BAG"
        if not path.exists():
            return None, "YOK"
        if not path.is_file():
            return None, "DOSYA_DEGIL"
        raw = path.read_bytes()
    except OSError as exc:
        return None, f"OKUNAMADI({type(exc).__name__}: {exc})"
    return PL._sha256_bytes(raw), None


def _check_sha_item(label: str, path: Path, expected_sha: str) -> CheckItem:
    got_sha, err = _hash_file(path)
    if err is not None:
        return CheckItem(label=label, ok=False, expected=expected_sha, found=err)
    return CheckItem(
        label=label,
        ok=(got_sha == expected_sha),
        expected=expected_sha,
        found=got_sha or "",
    )


def parse_criteria_section2(text: str) -> tuple[dict[str, str], str | None]:
    """CRITERIA.md Bölüm 2 sabit girdi listesini ve `variant_set` değerini ayrıştırır."""
    in_sec2 = False
    sec2_lines: list[str] = []
    for line in text.splitlines():
        if not in_sec2:
            if _SECTION2_HEADING_RE.match(line):
                in_sec2 = True
            continue
        if _ANY_HEADING_RE.match(line):
            break
        sec2_lines.append(line)

    if not in_sec2:
        raise PipelineError("CRITERIA.md icinde '## 2.' bolumu bulunamadi")

    parsed: dict[str, str] = {}
    variant_set: str | None = None
    for raw_line in sec2_lines:
        m = _CRITERIA_ENTRY_RE.match(raw_line)
        if not m:
            continue
        rel_path = m.group(1).strip()
        digest = m.group(2).strip()
        note = m.group(3)
        if rel_path == CVE_58438_EXCLUSION_REL:
            continue
        if rel_path in parsed:
            raise PipelineError(f"CRITERIA Bolum 2 icinde yinelenen yol: {rel_path}")
        parsed[rel_path] = digest
        if rel_path == "data/variants/accepted/manifest.json" and note:
            vm = _VARIANT_SET_NOTE_RE.search(note)
            if vm:
                variant_set = vm.group(1)
    return parsed, variant_set


def _profile_config(
    profile: str,
) -> tuple[Path, str, dict[str, str], dict[str, str], Path, bool]:
    if profile == "h9":
        return (
            CRITERIA_PATH,
            CRITERIA_SHA256,
            EXPECTED_INPUTS,
            EXPECTED_INPUTS,
            TUR1_REPORT_META_PATH,
            True,
        )
    if profile == "astra":
        sec2 = {k: ASTRA_EXPECTED_INPUTS[k] for k in ASTRA_SECTION2_KEYS if k in ASTRA_EXPECTED_INPUTS}
        return (
            ASTRA_CRITERIA_PATH,
            ASTRA_CRITERIA_SHA256,
            ASTRA_EXPECTED_INPUTS,
            sec2,
            ASTRA_TUR1_REPORT_META_PATH,
            False,
        )
    raise PipelineError(f"desteklenmeyen profil: {profile!r}")


def _check_criteria_drift(
    criteria_path: Path,
    *,
    profile: str = DEFAULT_PROFILE,
) -> tuple[CheckItem, str | None]:
    """CRITERIA Bölüm 2 ile betik sabitlerinin birebir eşitliğini denetler (kayma koruması)."""
    c_rel, _, _, expected_sec2, _, require_variant_set = _profile_config(profile)
    label = f"{c_rel.as_posix()}#bolum2"
    expected_desc = (
        f"{len(expected_sec2)}_girdi+variant_set={EXPECTED_VARIANT_SET}"
        if require_variant_set
        else f"{len(expected_sec2)}_girdi"
    )
    try:
        if criteria_path.is_symlink() and not criteria_path.exists():
            return CheckItem(label=label, ok=False, expected=expected_desc, found="KIRIK_BAG"), None
        if not criteria_path.exists():
            return CheckItem(label=label, ok=False, expected=expected_desc, found="YOK"), None
        if not criteria_path.is_file():
            return CheckItem(label=label, ok=False, expected=expected_desc, found="DOSYA_DEGIL"), None
        text = criteria_path.read_text(encoding="utf-8")
        parsed_inputs, parsed_vset = parse_criteria_section2(text)
    except (OSError, UnicodeDecodeError, PipelineError) as exc:
        return (
            CheckItem(
                label=label,
                ok=False,
                expected=expected_desc,
                found=f"AYRISTIRILAMADI({type(exc).__name__}: {exc})",
            ),
            None,
        )

    diffs: list[str] = []
    missing = sorted(set(expected_sec2) - set(parsed_inputs))
    extra = sorted(set(parsed_inputs) - set(expected_sec2))
    changed = sorted(
        k for k in set(expected_sec2) & set(parsed_inputs) if parsed_inputs[k] != expected_sec2[k]
    )
    if missing:
        diffs.append(f"eksik={','.join(missing)}")
    if extra:
        diffs.append(f"fazla={','.join(extra)}")
    if changed:
        diffs.append(f"farkli={','.join(changed)}")
    if require_variant_set:
        if parsed_vset is None:
            diffs.append("variant_set=EKSIK")
        elif parsed_vset != EXPECTED_VARIANT_SET:
            diffs.append(f"variant_set={parsed_vset}")

    if diffs:
        return (
            CheckItem(label=label, ok=False, expected=expected_desc, found="; ".join(diffs)),
            parsed_vset,
        )
    return CheckItem(label=label, ok=True), parsed_vset


def _check_tur1_report_meta(
    root: Path,
    expected_variant_set: str,
    *,
    meta_rel_path: Path = TUR1_REPORT_META_PATH,
) -> list[CheckItem]:
    """Tur 1 report/meta.tsv içindeki variant_set ve oracle_version değerlerini denetler."""
    meta_rel = meta_rel_path.as_posix()
    label_vset = f"{meta_rel}#variant_set"
    label_ov = f"{meta_rel}#oracle_version"
    meta_path = root / meta_rel_path
    try:
        meta = PL._read_kv_meta(meta_path, required=(), label=meta_rel)
    except PipelineError as exc:
        err_msg = f"OKUNAMADI({exc})"
        return [
            CheckItem(label=label_vset, ok=False, expected=expected_variant_set, found=err_msg),
            CheckItem(label=label_ov, ok=False, expected=EXPECTED_ORACLE_VERSION, found=err_msg),
        ]

    got_vset = meta.get("variant_set", "")
    got_ov = meta.get("oracle_version", "")
    return [
        CheckItem(
            label=label_vset,
            ok=(got_vset == expected_variant_set),
            expected=expected_variant_set,
            found=got_vset or "EKSIK",
        ),
        CheckItem(
            label=label_ov,
            ok=(got_ov == EXPECTED_ORACLE_VERSION),
            expected=EXPECTED_ORACLE_VERSION,
            found=got_ov or "EKSIK",
        ),
    ]


def _check_git_clean(root: Path) -> CheckItem:
    """GIT_DIRTY_PATHS altında izlenen değişiklik ve izlenmeyen dosya olmadığını denetler."""
    dirty_specs = [f":(top){p}" for p in DB.GIT_DIRTY_PATHS]
    cmd = [
        "git",
        "--no-optional-locks",
        "--no-literal-pathspecs",
        "status",
        "--porcelain",
        "--untracked-files=all",
        "--",
        *dirty_specs,
    ]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=GIT_TIMEOUT_S,
            check=True,
        )
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or "").replace("\r\n", "\n").strip().replace("\n", " | ")[:200]
        return CheckItem(
            label="git",
            ok=False,
            expected="GIT_DIRTY_PATHS temiz",
            found=f"GIT_HATASI(rc={exc.returncode}: {detail or exc})",
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return CheckItem(
            label="git",
            ok=False,
            expected="GIT_DIRTY_PATHS temiz",
            found=f"GIT_CALISMADI({type(exc).__name__}: {exc})",
        )

    dirty = proc.stdout.strip()
    if dirty:
        summary = "; ".join(line.strip() for line in dirty.splitlines() if line.strip())[:200]
        return CheckItem(
            label="git",
            ok=False,
            expected="GIT_DIRTY_PATHS temiz",
            found=summary,
        )
    return CheckItem(label="git", ok=True)


def run_checks(
    root: Path,
    *,
    profile: str = DEFAULT_PROFILE,
    vul4py_root: Path | None = None,
    check_git: bool = False,
) -> tuple[list[CheckItem], int, int]:
    """Tüm doğrulamaları ilk hatada durmadan toplar ve (öğeler, geçen, toplam) döner."""
    c_rel, c_sha, expected_inputs, _, meta_rel_path, _ = _profile_config(profile)
    root = Path(root)
    items: list[CheckItem] = []

    criteria_file = root / c_rel
    items.append(_check_sha_item(c_rel.as_posix(), criteria_file, c_sha))
    drift_item, parsed_vset = _check_criteria_drift(criteria_file, profile=profile)
    items.append(drift_item)

    for rel_path, expected_sha in expected_inputs.items():
        items.append(_check_sha_item(rel_path, root / rel_path, expected_sha))

    want_vset = parsed_vset if parsed_vset is not None else EXPECTED_VARIANT_SET
    items.extend(_check_tur1_report_meta(root, want_vset, meta_rel_path=meta_rel_path))

    if vul4py_root is not None:
        items.append(
            _check_sha_item(
                CVE_58438_EXCLUSION_REL,
                Path(vul4py_root) / CVE_58438_EXCLUSION_REL,
                CVE_58438_EXCLUSION_SHA256,
            )
        )
    else:
        items.append(
            CheckItem(
                label="cve_58438",
                ok=True,
                skipped=True,
                skip_line="ATLANDI cve_58438: konteynerde run_mvp_eval.sh denetler",
            )
        )

    if check_git:
        items.append(_check_git_clean(root))
    else:
        items.append(
            CheckItem(
                label="git",
                ok=True,
                skipped=True,
                skip_line="ATLANDI git: --check-git verilmedi (calisma agaci temizligi denetlenmedi)",
            )
        )

    executed = [it for it in items if not it.skipped]
    n_total = len(executed)
    n_passed = sum(1 for it in executed if it.ok)
    return items, n_passed, n_total


def format_report(items: Sequence[CheckItem], n_passed: int, n_total: int) -> list[str]:
    """Rapor satırlarını ve son özet satırını üretir."""
    lines = [it.format_line() for it in items]
    skipped_labels = [it.label for it in items if it.skipped]
    skip_suffix = (
        f" (atlanan: {len(skipped_labels)}: {', '.join(skipped_labels)})"
        if skipped_labels
        else ""
    )
    n_failed = n_total - n_passed
    if n_failed > 0:
        lines.append(f"HATA: {n_failed} uyusmazlik{skip_suffix}")
    else:
        lines.append(f"OK rq4 girdileri: {n_passed}/{n_total}{skip_suffix}")
    return lines


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--profile",
        default=DEFAULT_PROFILE,
        choices=VALID_PROFILES,
        help=f"Doğrulama profili (varsayılan: {DEFAULT_PROFILE})",
    )
    ap.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Depo kök dizini (varsayılan: betiğin iki üst dizini)",
    )
    ap.add_argument(
        "--vul4py-root",
        type=Path,
        default=None,
        help="İsteğe bağlı vul4py kök dizini (CVE-2025-58438 hariç tutma dosyasını denetler)",
    )
    ap.add_argument(
        "--check-git",
        action="store_true",
        help="GIT_DIRTY_PATHS altında izlenen değişiklik veya izlenmeyen dosya olmadığını denetle",
    )
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        items, n_passed, n_total = run_checks(
            args.root,
            profile=args.profile,
            vul4py_root=args.vul4py_root,
            check_git=args.check_git,
        )
        for line in format_report(items, n_passed, n_total):
            print(line)
        return 0 if n_passed == n_total else 1
    except (PipelineError, OSError, ValueError) as exc:
        print(f"HATA: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
