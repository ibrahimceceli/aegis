"""Hafta 10 (RQ2 ve RQ3) koşu öncesi CRITERIA ve sabit girdi SHA-256 doğrulayıcısı.

Sözleşme: data/results/rq2_rq3/CRITERIA.md Bölüm 1 ve Bölüm 2.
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

CRITERIA_PATH = Path("data/results/rq2_rq3/CRITERIA.md")
# Dondurulmuş data/results/rq2_rq3/CRITERIA.md SHA-256 özeti.
CRITERIA_SHA256 = "528e4409c7399105f1322adeebd5005d85ab26b3d61ce660d85d6e31a3b5ab63"

EXPECTED_VARIANT_SET = "13b4e5d2d56938796d4cc927e65b11146b8b1f510cec0ac428f504711419fde6"
EXPECTED_ORACLE_VERSION = "v2.1"
INHERITED_REPORT_META_PATHS: tuple[Path, ...] = (
    Path("data/results/mvp/w8-taint-v2-t0-p2/report/meta.tsv"),
    Path("data/results/mvp/w8-taint-topk-t0-p2/report/meta.tsv"),
    Path("data/results/mvp/w8-loc-v2-t0-p2/report/meta.tsv"),
    Path("data/results/mvp/w9-k3-typed-t0-r2/report/meta.tsv"),
    Path("data/results/mvp/w9-k3-typed-t0-r3/report/meta.tsv"),
)
CVE_58438_EXCLUSION_REL = PL.CVE_58438_EXCLUSION_REL
CVE_58438_EXCLUSION_SHA256 = PL.CVE_58438_EXCLUSION_SHA256
GIT_TIMEOUT_S = 10

EXPECTED_INPUTS: dict[str, str] = {
    "data/scan/usable32.txt": (
        "2e96fa6afd105bacdcbfbc64533e94239fc02d2831ae70f711a5b3a50109a56f"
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
    "data/results/evidence_baselines/selections.tsv": (
        "66f2b99f95456163742360393819ba7622f90dd12f05a2e905f4e1a8a281e1df"
    ),
    "data/results/evidence_baselines/summary.tsv": (
        "33478d52b7994de3a4601e60ee130838c1c05412366e56052fea495fa46d5965"
    ),
    "data/results/evidence_ip/summary.tsv": (
        "e1b637a37425d73b08632c68ec9246740cc06ee508d2c3e7b65874fa5ac98d82"
    ),
    "data/prompts/aegis_evidence_v1_taint_v2_b6000.jsonl": (
        "0679dfa09e5682b3079f763cd4fc4e7b4b6ba00cfacdf4f217588cba98bcd2d8"
    ),
    "data/prompts/aegis_evidence_v1_taint_topk_b6000.jsonl": (
        "f887889317fd466733861aee024935ad36e6733f8489ae5285c9502fdb5fe69a"
    ),
    "data/prompts/aegis_evidence_v1_loc_v2_b6000.jsonl": (
        "3c097ee55b2ceb3cb30e3b89b5330f3a519d6cf3da7964b4aee79c0a5c554aac"
    ),
    "data/results/mvp/w8-taint-v2-t0-p2/report/patches.tsv": (
        "7c90c0cf949c8490373f127cf70442dbc1cfb6f442f156b93a0910f8da8b6c49"
    ),
    "data/results/mvp/w8-taint-v2-t0-p2/report/summary.tsv": (
        "9f4d544656b0e42beaf49a688ca9d9221570d8054a1c76a4d37fb74fe28aea84"
    ),
    "data/results/mvp/w8-taint-v2-t0-p2/report/meta.tsv": (
        "8a29ca9d17e7436288a83223309a88a7e8e6d4a591d389fb4d5d753bee20f153"
    ),
    "data/results/mvp/w8-taint-v2-t0-p2/out/meta.tsv": (
        "e14fb97148d15090203207a4537938de5676be024828af0ae062350ad5393b64"
    ),
    "data/results/mvp/w8-taint-topk-t0-p2/report/patches.tsv": (
        "2c3714208add2329594ffda37dbf61e8ff5199a55e08bfda30970d9d0ddb9327"
    ),
    "data/results/mvp/w8-taint-topk-t0-p2/report/summary.tsv": (
        "a9a2a0b8adc478cf04fdcecd929546835340713d90699c47096b1b0a76e38908"
    ),
    "data/results/mvp/w8-taint-topk-t0-p2/report/meta.tsv": (
        "e992da9a9878b98cff9d8b94de8ba8b2c583627242b3e1de7d0ff6be251a8b13"
    ),
    "data/results/mvp/w8-taint-topk-t0-p2/out/meta.tsv": (
        "2a6c4a78f5bbaa28a8ad1e3a0f336a92ab4f51ad37322b41685ba5ddbb9e668f"
    ),
    "data/results/mvp/w8-loc-v2-t0-p2/report/patches.tsv": (
        "71d256f813e3d9e74308b6f8203e5f9800925f2af707f6be225a687d792f5aef"
    ),
    "data/results/mvp/w8-loc-v2-t0-p2/report/summary.tsv": (
        "41150e9b1d7fc2f0ea66f87c7982c1e79f6d33fab54413bdfec269f40bb1942f"
    ),
    "data/results/mvp/w8-loc-v2-t0-p2/report/meta.tsv": (
        "7ed7b30b4289ceff5c03494c93f3bea0381880ef9c8bc9b7c251c51dbd20b27f"
    ),
    "data/results/mvp/w8-loc-v2-t0-p2/out/meta.tsv": (
        "b1f9119e4013a8e59b56c855b6887cb724c48a4b319b0f39add360ce8636a878"
    ),
    "data/results/mvp/w9-k3-typed-t0-r2/report/patches.tsv": (
        "830f2917f00111b2708850e5b0438ffebab282a569f17cafb4308e5bcccf8c08"
    ),
    "data/results/mvp/w9-k3-typed-t0-r2/report/summary.tsv": (
        "5bc680a0f8aa86a56c0f50feee2ded8515a5eba293e374c1ea39a780d08370f9"
    ),
    "data/results/mvp/w9-k3-typed-t0-r2/report/meta.tsv": (
        "2c6c95e409fbd20b7d6d17a06fbd095adcaca0a66200f91277cf03282e2a7d4e"
    ),
    "data/results/mvp/w9-k3-typed-t0-r2/out/meta.tsv": (
        "5af03f06c3a4b9fd12979cfc468e2fabd53a7b6dd9799c296cba519ac10cb5bc"
    ),
    "data/results/mvp/w9-k3-typed-t0-r3/report/patches.tsv": (
        "3220f35efa2112d92088fabd0ff57b44ee63c8c3ee07c03d444ac30639d8df57"
    ),
    "data/results/mvp/w9-k3-typed-t0-r3/report/summary.tsv": (
        "8fc61d26230b16fed93ed1386072b4b759303767cca975686a2a838b446552d7"
    ),
    "data/results/mvp/w9-k3-typed-t0-r3/report/meta.tsv": (
        "fc046def6b8d85c3a6a70c2d658e3376c6f1a53643cdaf1384b4dbd2c2a68d36"
    ),
    "data/results/mvp/w9-k3-typed-t0-r3/out/meta.tsv": (
        "81391f5ed9fe51a2461beee6214eb1e143875a93d530dfd049bfea54894ccd8e"
    ),
    "data/results/rq4/trajectory_typed.tsv": (
        "3b4a904d9df9006fbb64a519817171600551647331fa3667f0b11a89cca825c8"
    ),
    "data/results/rq4/trajectory_typed.json": (
        "a7c2ce1a6a7234828e1bfcce563e701643e0bdd75d82b696639268acd844d20c"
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


def parse_criteria_section2(text: str) -> tuple[dict[str, str], str | None, str | None]:
    """CRITERIA.md Bölüm 2 sabit girdi listesini, `variant_set` ve `CVE-2025-58438.txt` özetini ayrıştırır."""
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
    cve_58438_sha: str | None = None
    for raw_line in sec2_lines:
        m = _CRITERIA_ENTRY_RE.match(raw_line)
        if not m:
            continue
        rel_path = m.group(1).strip()
        digest = m.group(2).strip()
        note = m.group(3)
        if rel_path == CVE_58438_EXCLUSION_REL:
            if cve_58438_sha is not None:
                raise PipelineError(f"CRITERIA Bolum 2 icinde yinelenen yol: {rel_path}")
            cve_58438_sha = digest
            continue
        if rel_path in parsed:
            raise PipelineError(f"CRITERIA Bolum 2 icinde yinelenen yol: {rel_path}")
        parsed[rel_path] = digest
        if rel_path == "data/variants/accepted/manifest.json" and note:
            vm = _VARIANT_SET_NOTE_RE.search(note)
            if vm:
                variant_set = vm.group(1)
    return parsed, variant_set, cve_58438_sha


def _check_criteria_drift(criteria_path: Path) -> CheckItem:
    """CRITERIA Bölüm 2 ile betik sabitlerinin birebir eşitliğini denetler (kayma koruması)."""
    label = f"{CRITERIA_PATH.as_posix()}#bolum2"
    expected_desc = (
        f"{len(EXPECTED_INPUTS)}_girdi+variant_set={EXPECTED_VARIANT_SET}"
        f"+cve_58438={CVE_58438_EXCLUSION_SHA256}"
    )
    try:
        if criteria_path.is_symlink() and not criteria_path.exists():
            return CheckItem(label=label, ok=False, expected=expected_desc, found="KIRIK_BAG")
        if not criteria_path.exists():
            return CheckItem(label=label, ok=False, expected=expected_desc, found="YOK")
        if not criteria_path.is_file():
            return CheckItem(label=label, ok=False, expected=expected_desc, found="DOSYA_DEGIL")
        text = criteria_path.read_text(encoding="utf-8")
        parsed_inputs, parsed_vset, parsed_cve_sha = parse_criteria_section2(text)
    except (OSError, UnicodeDecodeError, PipelineError) as exc:
        return CheckItem(
            label=label,
            ok=False,
            expected=expected_desc,
            found=f"AYRISTIRILAMADI({type(exc).__name__}: {exc})",
        )

    diffs: list[str] = []
    missing = sorted(set(EXPECTED_INPUTS) - set(parsed_inputs))
    extra = sorted(set(parsed_inputs) - set(EXPECTED_INPUTS))
    changed = sorted(
        k for k in set(EXPECTED_INPUTS) & set(parsed_inputs) if parsed_inputs[k] != EXPECTED_INPUTS[k]
    )
    if missing:
        diffs.append(f"eksik={','.join(missing)}")
    if extra:
        diffs.append(f"fazla={','.join(extra)}")
    if changed:
        diffs.append(f"farkli={','.join(changed)}")
    if parsed_vset is None:
        diffs.append("variant_set=EKSIK")
    elif parsed_vset != EXPECTED_VARIANT_SET:
        diffs.append(f"variant_set={parsed_vset}")
    if parsed_cve_sha is None:
        diffs.append("cve_58438=EKSIK")
    elif parsed_cve_sha != CVE_58438_EXCLUSION_SHA256:
        diffs.append(f"cve_58438={parsed_cve_sha}")

    if diffs:
        return CheckItem(label=label, ok=False, expected=expected_desc, found="; ".join(diffs))
    return CheckItem(label=label, ok=True)


def _check_inherited_report_metas(root: Path, expected_variant_set: str) -> list[CheckItem]:
    """Devralınan report/meta.tsv dosyalarındaki variant_set ve oracle_version değerlerini denetler."""
    items: list[CheckItem] = []
    for meta_rel_path in INHERITED_REPORT_META_PATHS:
        meta_rel = meta_rel_path.as_posix()
        label_vset = f"{meta_rel}#variant_set"
        label_ov = f"{meta_rel}#oracle_version"
        meta_path = root / meta_rel_path
        try:
            meta = PL._read_kv_meta(meta_path, required=(), label=meta_rel)
        except PipelineError as exc:
            err_msg = f"OKUNAMADI({exc})"
            items.append(
                CheckItem(label=label_vset, ok=False, expected=expected_variant_set, found=err_msg)
            )
            items.append(
                CheckItem(label=label_ov, ok=False, expected=EXPECTED_ORACLE_VERSION, found=err_msg)
            )
            continue

        got_vset = meta.get("variant_set", "")
        got_ov = meta.get("oracle_version", "")
        items.append(
            CheckItem(
                label=label_vset,
                ok=(got_vset == expected_variant_set),
                expected=expected_variant_set,
                found=got_vset or "EKSIK",
            )
        )
        items.append(
            CheckItem(
                label=label_ov,
                ok=(got_ov == EXPECTED_ORACLE_VERSION),
                expected=EXPECTED_ORACLE_VERSION,
                found=got_ov or "EKSIK",
            )
        )
    return items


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
    vul4py_root: Path | None = None,
    check_git: bool = False,
) -> tuple[list[CheckItem], int, int]:
    """Tüm doğrulamaları ilk hatada durmadan toplar ve (öğeler, geçen, toplam) döner."""
    root = Path(root)
    items: list[CheckItem] = []

    criteria_file = root / CRITERIA_PATH
    items.append(_check_sha_item(CRITERIA_PATH.as_posix(), criteria_file, CRITERIA_SHA256))
    items.append(_check_criteria_drift(criteria_file))

    for rel_path, expected_sha in EXPECTED_INPUTS.items():
        items.append(_check_sha_item(rel_path, root / rel_path, expected_sha))

    items.extend(_check_inherited_report_metas(root, EXPECTED_VARIANT_SET))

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
        lines.append(f"OK rq2_rq3 girdileri: {n_passed}/{n_total}{skip_suffix}")
    return lines


def _build_parser() -> argparse.ArgumentParser:
    desc = (__doc__ or "").splitlines()[0] if __doc__ else "RQ2/RQ3 girdi dogrulayicisi"
    ap = argparse.ArgumentParser(description=desc)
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
