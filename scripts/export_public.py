"""Public depoya gidecek ağacın ve filtrelenmiş klonun denetimi.

Kullanim:
  python scripts/export_public.py check [--repo DİZİN] [--rev REV]
  python scripts/export_public.py verify-clone KLON [--source-repo DİZİN] [--source-rev REV] [--branch DAL]

Private çalışma deposunun `main` dalı, temiz bir klonda `git filter-branch` ile
filtrelenip public depoya gönderilir (yöntem: STATUS.md "Kararlar" 2026-12-03).
Bu betik yalnız DENETLER: `filter-branch` çalıştırmaz, hiçbir depoyu değiştirmez.

`check`: İzlenen her yol "public" ya da "private" sınıfına düşmeli. Kökteki ve
`docs/` altındaki her dosya tek tek sınıflandırılmıştır; yeni bir kök dosyası, yeni
bir `docs/` dosyası ya da bilinmeyen bir üst dizin "sınıfsız" bulgusudur. Böylece
yeni bir hassas dosya listeye girmeden public'e gidemez.

`verify-clone`: Filtrelenmiş klonda (1) private yollar dalın bütün geçmişinde yok,
(2) yazar ve committer e-postaları yalnız GitHub `noreply`, (3) dal dışında dal,
etiket ya da `refs/original` yok, (4) uç ağaç kaynak ağaçtan yalnız private yollarla
ayrışıyor, (5) uç ağaç `check` kurallarından geçiyor, (6) commit mesajlarında kişisel
e-posta, yerel kullanıcı yolu ya da anahtar öneki yok. Bulunan değerler maskelenir.

Çıkış kodu: 0 temiz, 1 bulgu var, 2 denetim yapılamadı (git ya da iç hata).
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

# Bütün geçmişten çıkarılan dosyalar (tam yol eşleşmesi).
PRIVATE_PATHS: frozenset[str] = frozenset({
    "CLAUDE.md",
    "STATUS.md",
    "STATUS_arsiv.md",
    "docs/AEGIS_Savunma_Sorulari.md",
    "docs/AEGIS_Savunma_Sorulari.docx",
    "docs/AEGIS_Konu_Oneri_Formu.md",
    "docs/AEGIS_Konu_Oneri_Formu.docx",
})

# Kökteki public dosyalar; kökte bunların ve PRIVATE_PATHS'ın dışında dosya olamaz.
PUBLIC_ROOT_FILES: frozenset[str] = frozenset({
    ".gitignore",
    ".gitattributes",
    ".env.example",
    "LICENSE",
    "README.md",
    "README.tr.md",
    "requirements.txt",
    "pytest.ini",
})

# Bütünüyle public sayılan üst dizinler.
PUBLIC_DIR_PREFIXES: tuple[str, ...] = (
    "aegis/", "scripts/", "tests/", "kaggle/", "patches/", "data/",
    ".claude/", ".agents/", ".githooks/",
)

DOCS_PREFIX = "docs/"

# docs/ altındaki public dosyalar (tek tek; alt dizin yok).
PUBLIC_DOCS: frozenset[str] = frozenset({
    "docs/AEGIS_Mutasyon_Katalogu.docx",
    "docs/AEGIS_Mutasyon_Katalogu.md",
    "docs/AEGIS_Proje_Plani.md",
    "docs/AEGIS_RQ1_ilk_veri.md",
    "docs/AEGIS_hafta10_ablasyon.md",
    "docs/AEGIS_hafta10_kosu.md",
    "docs/AEGIS_hafta11_kosu.md",
    "docs/AEGIS_hafta11_rq5.md",
    "docs/AEGIS_hafta12_model.md",
    "docs/AEGIS_hafta8_mvp.md",
    "docs/AEGIS_hafta9_k3_rq4.md",
    "docs/AEGIS_hafta9_kosu.md",
    "docs/AEGIS_ham_cikti_arsivi.md",
    "docs/AEGIS_kanit_derleyici.md",
    "docs/AEGIS_kanit_derleyici_v2.md",
    "docs/AEGIS_kod_grafi_denetim.md",
    "docs/AEGIS_model2_kosu.md",
    "docs/AEGIS_model3_kosu.md",
    "docs/AEGIS_model4_kosu.md",
    "docs/AEGIS_oracle_gecerlilik.md",
    "docs/AEGIS_rq23_astra_kosu.md",
    "docs/AEGIS_rq4_astra_kosu.md",
    "docs/AEGIS_taint_denetim.md",
    "docs/_md2docx.py",
})

PUBLIC = "public"
PRIVATE = "private"
UNCLASSIFIED = "sınıfsız"

# --- verify-clone: e-posta kuralları ---
NOREPLY_SUFFIX = "@users.noreply.github.com"
GITHUB_WEB_EMAIL = "noreply@github.com"  # GitHub web arayüzündeki birleştirme commit'i

# Commit mesajı taraması (check_secrets.py ile aynı mantık, bağımsız tanım; o dosya import edilmez).
# Ters bölüden sonra başlayan eşleşme e-posta değildir; son etiket bilinen bir üst alan adı olmalı.
EMAIL_RE = re.compile(r"(?<![\\\w.%+-])[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+([A-Za-z]{2,24}))\b")
COMMON_TLDS = {
    "com", "net", "org", "edu", "gov", "mil", "int", "io", "dev", "ai", "app", "info", "biz",
    "me", "co", "xyz", "tech", "cloud", "online", "site", "email", "name", "pro", "mail",
}
# Mesajda geçmesi olağan adresler: Co-authored-by araç adresleri, noreply ve belge örnekleri.
MESSAGE_ALLOWED_EMAILS = frozenset({
    GITHUB_WEB_EMAIL,
    "noreply@anthropic.com",
    "cursoragent@cursor.com",
    "git@github.com",
})
MESSAGE_ALLOWED_DOMAINS = ("users.noreply.github.com", "example.com", "example.org", "example.net")

# Anahtarın önünde harf/rakam olmamalı; `_` serbest.
_L = r"(?<![A-Za-z0-9])"
# (tür, desen, görünür önek uzunluğu)
MESSAGE_KEY_PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    ("aws_access_key", re.compile(_L + r"(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"), 4),
    ("github_token", re.compile(_L + r"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})"), 4),
    ("api_key", re.compile(_L + r"sk-[A-Za-z0-9_-]{20,}"), 3),
    ("huggingface_token", re.compile(_L + r"hf_[A-Za-z0-9]{20,}"), 3),
]
# Yerel kullanıcı dizini; grup 1 sabit önek, grup 2 kullanıcı adı (maskelenir).
LOCAL_PATH_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?i)(?<![A-Za-z])([A-Z]:[\\/]+Users[\\/]+)([^\\/\s\"'`]+)"),
    re.compile(r"(?i)(?<![\w/])(/[a-z]/Users/)([^/\s\"'`]+)"),
    re.compile(r"(?<![\w/])(/home/)([^/\s\"'`]+)"),
]

# Git çıktısını kullanıcı ayarlarından bağımsız kılar.
GIT_EXE = "git"
GIT_OPTS = ["-c", "core.quotepath=off"]
# Bunlar ayarlıysa `-C` yok sayılır ve yanlış depo okunur; çağrılardan önce temizlenir.
GIT_ENV_DROP = (
    "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_NAMESPACE",
)

PREFIX = "[export_public]"


class GitError(RuntimeError):
    """Git komutu başarısız oldu; denetim yapılamadı."""


@dataclass
class Report:
    findings: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    info: list[str] = field(default_factory=list)


# --------------------------------------------------------------------- maskeleme

def mask(value: str, keep: int = 0) -> str:
    """Değeri gizler: Yalnız önek ve uzunluk görünür."""
    keep = min(keep, len(value) // 3)
    return f"{value[:keep]}***(len={len(value)})"


def mask_email(value: str) -> str:
    """E-postada yalnız ilk harf ve alan adı görünür."""
    local, _, domain = value.partition("@")
    return (local[:1] + "***@" + domain) if local else "***@" + domain


# --------------------------------------------------------------------- sınıflandırma

def classify(path: str) -> str:
    """Bir izlenen yolu public / private / sınıfsız olarak sınıflandırır."""
    if path in PRIVATE_PATHS:
        return PRIVATE
    if "/" not in path:
        return PUBLIC if path in PUBLIC_ROOT_FILES else UNCLASSIFIED
    if path.startswith(DOCS_PREFIX):
        return PUBLIC if path in PUBLIC_DOCS else UNCLASSIFIED
    if path.startswith(PUBLIC_DIR_PREFIXES):
        return PUBLIC
    return UNCLASSIFIED


def config_conflicts() -> list[str]:
    """Hem private hem public listelerde geçen yollar (sabitlerin tutarlılığı)."""
    out = []
    for p in sorted(PRIVATE_PATHS):
        if p in PUBLIC_ROOT_FILES or p in PUBLIC_DOCS or p.startswith(PUBLIC_DIR_PREFIXES):
            out.append(p)
    return out


def classify_tree(paths: Iterable[str], report: Report, *, label: str = "") -> dict[str, list[str]]:
    """Yolları sınıflandırır; sınıfsızları ve sabit çelişkilerini bulgu olarak ekler."""
    groups: dict[str, list[str]] = {PUBLIC: [], PRIVATE: [], UNCLASSIFIED: []}
    for p in paths:
        groups[classify(p)].append(p)
    for k in groups:
        groups[k].sort()
    where = f" ({label})" if label else ""
    for p in groups[UNCLASSIFIED]:
        report.findings.append(f"sınıfsız yol{where}: {p}")
    for p in config_conflicts():
        report.findings.append(f"yol hem private hem public listede: {p}")
    return groups


# --------------------------------------------------------------------- git

def _git_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in GIT_ENV_DROP}
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def git(repo: Path, args: list[str]) -> str:
    """Git komutunu `repo` içinde çalıştırır; çıktıyı UTF-8 metin olarak verir."""
    cmd = [GIT_EXE, "-C", str(repo), *GIT_OPTS, *args]
    try:
        proc = subprocess.run(cmd, capture_output=True, check=False, env=_git_env())
    except FileNotFoundError as exc:
        raise GitError(f"git bulunamadı ({GIT_EXE}): {exc}") from exc
    except OSError as exc:
        raise GitError(f"git çalıştırılamadı: {exc}") from exc
    if proc.returncode != 0:
        msg = proc.stderr.decode("utf-8", errors="replace").strip()
        raise GitError(f"git {' '.join(args)} başarısız ({proc.returncode}) [{repo}]: {msg}")
    return proc.stdout.decode("utf-8", errors="replace")


def _same_dir(a: Path | str, b: Path | str) -> bool:
    return os.path.normcase(os.path.realpath(str(a))) == os.path.normcase(os.path.realpath(str(b)))


def repo_root(path: Path) -> Path:
    """`path` bir çalışma ağacının kökü olmalı (alt dizin verilirse üst depo okunmasın)."""
    if not path.is_dir():
        raise GitError(f"dizin yok: {path}")
    top = git(path, ["rev-parse", "--show-toplevel"]).strip()
    if not top or not _same_dir(top, path):
        raise GitError(f"{path} bir git deposunun kökü değil (kök: {top or '?'})")
    return path


def resolve_commit(repo: Path, rev: str) -> str:
    try:
        return git(repo, ["rev-parse", "--verify", "--end-of-options", f"{rev}^{{commit}}"]).strip()
    except GitError as exc:
        raise GitError(f"rev bulunamadı: {rev!r} [{repo}]") from exc


def tree_entries(repo: Path, rev: str) -> dict[str, tuple[str, str]]:
    """Yol → (kip, nesne sha). `ls-tree -r -z --full-tree`."""
    out = git(repo, ["ls-tree", "-r", "-z", "--full-tree", rev])
    entries: dict[str, tuple[str, str]] = {}
    for rec in out.split("\0"):
        if not rec:
            continue
        meta, sep, path = rec.partition("\t")
        parts = meta.split()
        if not sep or len(parts) != 3:
            raise GitError(f"ls-tree beklenmeyen satır: {rec!r}")
        entries[path] = (parts[0], parts[2])
    return entries


def tree_paths(repo: Path, rev: str) -> list[str]:
    out = git(repo, ["ls-tree", "-r", "-z", "--full-tree", "--name-only", rev])
    return [p for p in out.split("\0") if p]


# --------------------------------------------------------------------- check

def run_check(repo: Path, rev: str) -> Report:
    report = Report()
    repo_root(repo)
    commit = resolve_commit(repo, rev)
    paths = tree_paths(repo, commit)
    groups = classify_tree(paths, report)
    present = set(paths)
    for p in sorted(PRIVATE_PATHS - present):
        report.warnings.append(f"private listesindeki yol ağaçta yok (silinmiş olabilir): {p}")
    for p in sorted((PUBLIC_DOCS | PUBLIC_ROOT_FILES) - present):
        report.warnings.append(f"public listesindeki yol ağaçta yok (silinmiş olabilir): {p}")
    report.info.append(f"rev: {rev} ({commit[:10]}), izlenen yol: {len(paths)}")
    report.info.append(f"public: {len(groups[PUBLIC])}")
    report.info.append(f"private ({len(groups[PRIVATE])}): " + ", ".join(groups[PRIVATE]))
    report.info.append(f"sınıfsız: {len(groups[UNCLASSIFIED])}")
    return report


# --------------------------------------------------------------------- verify-clone

def email_is_noreply(email: str) -> bool:
    low = email.strip().lower()
    return low == GITHUB_WEB_EMAIL or (low.endswith(NOREPLY_SUFFIX) and len(low) > len(NOREPLY_SUFFIX))


def message_email_allowed(email: str) -> bool:
    low = email.lower()
    if low in MESSAGE_ALLOWED_EMAILS:
        return True
    domain = low.partition("@")[2]
    return any(domain == d or domain.endswith("." + d) for d in MESSAGE_ALLOWED_DOMAINS)


def scan_message(text: str) -> list[tuple[str, str]]:
    """Commit mesajındaki hassas desenler: (tür, maskeli değer)."""
    hits: list[tuple[str, str]] = []
    for m in EMAIL_RE.finditer(text):
        tld = m.group(2).lower()
        if (len(tld) == 2 or tld in COMMON_TLDS) and not message_email_allowed(m.group(0)):
            hits.append(("email", mask_email(m.group(0))))
    for pat in LOCAL_PATH_PATTERNS:
        for m in pat.finditer(text):
            hits.append(("local_path", m.group(1) + mask(m.group(2))))
    for kind, pat, keep in MESSAGE_KEY_PATTERNS:
        for m in pat.finditer(text):
            hits.append((kind, mask(m.group(0), keep)))
    return hits


def _check_private_history(clone: Path, branch: str, report: Report) -> None:
    out = git(clone, [
        "log", branch, "-m", "--no-renames", "--name-only", "-z", "--format=commit %H", "--",
        *sorted(PRIVATE_PATHS),
    ])
    seen: dict[str, list[str]] = {}
    commit = ""
    for item in out.split("\0"):
        for part in item.split("\n"):
            if part.startswith("commit ") and len(part.split()) == 2:
                commit = part.split()[1]
            elif part in PRIVATE_PATHS:
                lst = seen.setdefault(part, [])
                if commit and commit not in lst:
                    lst.append(commit)
    for p in sorted(seen):
        commits = seen[p]
        report.findings.append(
            f"private yol dal geçmişinde var: {p} ({len(commits)} commit, ör. {commits[0][:10]})"
        )


def _check_emails(clone: Path, branch: str, report: Report) -> None:
    out = git(clone, ["log", branch, "-z", "--format=%H%x01%ae%x01%ce"])
    bad: dict[tuple[str, str], list[str]] = {}
    n = 0
    for rec in out.split("\0"):
        rec = rec.strip("\n")
        if not rec:
            continue
        parts = rec.split("\x01")
        if len(parts) != 3:
            raise GitError(f"git log beklenmeyen kayıt: {len(parts)} alan")
        sha, author, committer = parts
        n += 1
        for role, email in (("yazar", author), ("committer", committer)):
            if not email_is_noreply(email):
                bad.setdefault((role, mask_email(email)), []).append(sha)
    report.info.append(f"dal geçmişi: {n} commit")
    for (role, masked), shas in sorted(bad.items()):
        report.findings.append(
            f"{role} e-postası noreply değil: {masked} ({len(shas)} commit, ör. {shas[0][:10]})"
        )


def _check_refs(clone: Path, branch: str, report: Report) -> None:
    out = git(clone, ["for-each-ref", "--format=%(refname)"])
    own = f"refs/heads/{branch}"
    remotes = []
    for ref in (r.strip() for r in out.splitlines()):
        if not ref or ref == own:
            continue
        if ref.startswith("refs/remotes/"):
            remotes.append(ref)
        elif ref.startswith("refs/heads/"):
            report.findings.append(f"fazladan dal: {ref}")
        elif ref.startswith("refs/tags/"):
            report.findings.append(f"etiket var: {ref}")
        elif ref.startswith("refs/original/"):
            report.findings.append(f"filter-branch yedeği var (eski commit'leri taşır): {ref}")
        else:
            report.findings.append(f"beklenmeyen ref: {ref}")
    if remotes:
        report.warnings.append(
            f"uzak izleme ref'i var ({len(remotes)}): " + ", ".join(remotes[:5])
            + (" ..." if len(remotes) > 5 else "")
            + "; push edilmez ama klonda eski geçmişi tutar"
        )


def _check_tree(clone: Path, branch: str, source: Path, source_rev: str, report: Report) -> None:
    clone_tree = tree_entries(clone, branch)
    src_tree = {p: v for p, v in tree_entries(source, source_rev).items() if p not in PRIVATE_PATHS}
    only_src = sorted(set(src_tree) - set(clone_tree))
    only_clone = sorted(set(clone_tree) - set(src_tree))
    differ = sorted(p for p in set(src_tree) & set(clone_tree) if src_tree[p] != clone_tree[p])
    for p in only_src:
        report.findings.append(f"uç ağaç: yalnız kaynakta (klonda eksik): {p}")
    for p in only_clone:
        report.findings.append(f"uç ağaç: yalnız klonda (kaynakta yok ya da private): {p}")
    for p in differ:
        report.findings.append(f"uç ağaç: içerik ya da kip farklı: {p}")
    groups = classify_tree(clone_tree, report, label="klon ucu")
    for p in groups[PRIVATE]:
        report.findings.append(f"klon ucunda private yol var: {p}")
    report.info.append(
        f"uç ağaç: klon {len(clone_tree)} yol, kaynak (private hariç) {len(src_tree)} yol"
    )


def _check_messages(clone: Path, branch: str, report: Report) -> None:
    out = git(clone, ["log", branch, "-z", "--format=%H%n%B"])
    for rec in out.split("\0"):
        if not rec.strip():
            continue
        sha, _, body = rec.lstrip("\n").partition("\n")
        for kind, masked in scan_message(body):
            report.findings.append(f"commit mesajı {sha[:10]} [{kind}]: {masked}")


def run_verify_clone(clone: Path, source: Path, source_rev: str, branch: str) -> Report:
    report = Report()
    repo_root(clone)
    repo_root(source)
    if _same_dir(clone, source):
        raise GitError("klon dizini kaynak depoyla aynı; filtrelenmiş klonun yolunu verin")
    try:
        git(clone, ["rev-parse", "--verify", "--end-of-options", f"refs/heads/{branch}"])
    except GitError as exc:
        raise GitError(f"klonda dal yok: {branch!r}") from exc
    src_commit = resolve_commit(source, source_rev)
    report.info.append(f"klon: {clone} (dal {branch}), kaynak: {source} ({source_rev} = {src_commit[:10]})")
    ref = f"refs/heads/{branch}"  # tam ad: aynı adlı etiket ya da dosyayla karışmasın
    _check_private_history(clone, ref, report)
    _check_emails(clone, ref, report)
    _check_refs(clone, branch, report)
    _check_tree(clone, ref, source, src_commit, report)
    _check_messages(clone, ref, report)
    return report


# --------------------------------------------------------------------- çıktı

def emit(report: Report) -> int:
    for line in report.info:
        print(f"{PREFIX} {line}")
    for line in report.warnings:
        print(f"{PREFIX} UYARI: {line}", file=sys.stderr)
    if not report.findings:
        print(f"{PREFIX} temiz: bulgu yok")
        return 0
    print(f"{PREFIX} {len(report.findings)} bulgu:", file=sys.stderr)
    for line in report.findings:
        print(f"  {line}", file=sys.stderr)
    return 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Public yayın denetimi (yalnız okur, hiçbir depoyu değiştirmez).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="izlenen yolları public/private olarak sınıflandır")
    c.add_argument("--repo", type=Path, default=REPO_ROOT, help="depo kökü (varsayılan: bu betiğin deposu)")
    c.add_argument("--rev", default="HEAD", help="denetlenecek rev (varsayılan: HEAD)")
    v = sub.add_parser("verify-clone", help="filtrelenmiş klonu denetle")
    v.add_argument("clone", type=Path, help="filtrelenmiş klonun kök dizini")
    v.add_argument("--source-repo", type=Path, default=REPO_ROOT,
                   help="kaynak (private) depo kökü (varsayılan: bu betiğin deposu)")
    v.add_argument("--source-rev", default="main", help="kaynak rev (varsayılan: main)")
    v.add_argument("--branch", default="main", help="klonda yayımlanacak dal (varsayılan: main)")
    args = ap.parse_args(argv)
    # Windows'ta çıktı yerel kod sayfasına düşüp Türkçe harfleri bozmasın.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        if args.cmd == "check":
            report = run_check(args.repo, args.rev)
        else:
            report = run_verify_clone(args.clone, args.source_repo, args.source_rev, args.branch)
    except GitError as exc:
        print(f"{PREFIX} HATA: denetim yapılamadı: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - iç hata bulgu ya da temiz gibi görünmesin
        print(f"{PREFIX} HATA: beklenmeyen iç hata, denetim yapılamadı: {exc!r}", file=sys.stderr)
        return 2
    return emit(report)


if __name__ == "__main__":
    sys.exit(main())
