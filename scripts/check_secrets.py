"""Gizli anahtar ve kişisel veri taraması (commit öncesi ve geçmiş).

Kullanim:
  python scripts/check_secrets.py            # staged değişiklikler (pre-commit)
  python scripts/check_secrets.py --history  # bütün git geçmişi (--all, merge'ler dahil)
  python scripts/check_secrets.py --unpushed # yalnız push edilmemiş commit'ler (push öncesi)

`--unpushed`, mevcut dalın (HEAD) `origin`'deki hiçbir dalda olmayan commit'lerini
tarar (`git log HEAD --not --remotes=origin`); yani `git push origin <dal>` ile
gidecek olanları. Push edilmeyecek eski yerel dallar taranmaz. `origin` dalı yoksa
HEAD'in bütün geçmişi taranır (daha geniş tarama yönünde başarısız olur). Başka bir
dal, `--all` ya da etiket push edilecekse `--history` kullanılır.

Yalnız eklenen satırlara bakar. Bulunan değerler maskelenerek yazdırılır.

Commit mesajları: `--history` ve `--unpushed` kiplerinde her commit'in tam mesajı
(konu ve gövde, `Co-authored-by` satırları dahil) satır satır taranır; bulgu
`<commit message>:<satır>` sahte yoluyla ve commit kimliğiyle yazılır. Staged kipte
mesaj henüz yoktur, taranmaz.

Yazar ve committer e-postası: Yalnız `--unpushed` kipinde, push edilecek her
commit'in yazar ve committer e-postası `@users.noreply.github.com` ile bitmeli ya da
`noreply@github.com` olmalıdır; değilse `author_email` bulgusu. `--history` bu
denetimi yapmaz (private geçmişteki eski commit'ler bilinen ve kabul edilmiş durum).

Kişisel veri sınıfı: e-posta, TC kimlik no ve yerel kullanıcı yolu (`C:\\Users\\<ad>`,
`/c/Users/<ad>`, `/mnt/c/Users/<ad>`, `/home/<ad>/`; yer tutucu adlar sayılmaz,
maskede yalnız kök ve ad uzunluğu görünür). Bu sınıf `PII_EXEMPT_PREFIXES`
yollarında atlanır; anahtar desenleri (`Bearer <token>` dahil) her yerde taranır.
Bir satırı bilerek geçirmek için satıra `secrets-scan: allow` yazılır. Varyant,
payload, şablon ve exploit testi satırlarına bu işaret konmaz (içerikleri ve
parmak izleri donmuştur, CLAUDE.md kural 3 ve 5); orada yanlış alarm çıkarsa
İbrahim `git commit --no-verify` ile geçer ve STATUS.md'ye yazar.

İkili (binary) dosyalar: Staged kipte zip tabanlı belgelerin (docx/xlsx/pptx) XML
metni ve BOM'lu UTF-16/32 dosyalar içerikten taranır; okunamayanlar ve geçmiş
kipindeki bütün ikililer uyarı olarak listelenir (commit'i durdurmaz).

Çıkış kodu: 0 temiz, 1 bulgu var, 2 tarama yapılamadı (git ya da iç hata).
"""
from __future__ import annotations

import argparse
import codecs
import io
import re
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath

ALLOW_MARKER = "secrets-scan: allow"

# Anahtarın önünde harf/rakam olmamalı; `_` serbest (FOO_ghp_... da yakalansın).
_L = r"(?<![A-Za-z0-9])"

# (tür, desen, görünür önek uzunluğu). Sağlayıcıya özgü desenler önce gelir.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str], int]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY"), 30),
    ("aws_access_key", re.compile(_L + r"(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"), 4),
    ("github_token", re.compile(_L + r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})"), 4),
    ("anthropic_key", re.compile(_L + r"sk-ant-[A-Za-z0-9_-]{20,}"), 7),
    ("openai_key", re.compile(_L + r"sk-(?!ant-)(?:proj-)?[A-Za-z0-9_-]{20,}"), 3),
    ("huggingface_token", re.compile(_L + r"hf_[A-Za-z0-9]{30,}"), 3),
    ("google_api_key", re.compile(_L + r"AIza[0-9A-Za-z_-]{35}"), 4),
    ("slack_token", re.compile(_L + r"xox[abprs]-[A-Za-z0-9-]{10,}"), 5),
    ("groq_key", re.compile(_L + r"gsk_[A-Za-z0-9]{40,}"), 4),
    ("replicate_token", re.compile(_L + r"r8_[A-Za-z0-9]{30,}"), 3),
    ("kaggle_token", re.compile(_L + r"KGAT_[0-9a-f]{20,}"), 5),
    ("jwt", re.compile(_L + r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), 3),
    # HTTP Authorization başlığı; `Bearer ${TOKEN}`, `<token>`, `[REDACTED]` karakter kümesine girmez.
    ("bearer_token", re.compile(r"(?i)" + _L + r"bearer\s+([A-Za-z0-9._~+/=-]{20,})"), 0),
    # kaggle.json içeriği; .ipynb JSON'unda tırnaklar \" olarak kaçışlıdır.
    ("kaggle_key", re.compile(r"""\\?["']key\\?["']\s*:\s*\\?["']([0-9a-f]{32})\\?["']"""), 0),
    ("url_credentials", re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s:/@]+:([^\s@/]{6,})@"), 0),
    (
        # password = "...", "password": "...", DB_PASSWORD='...', KAGGLE_KEY = "..."
        "generic_secret",
        re.compile(
            r"(?i)(?<![A-Za-z0-9])(?:[A-Za-z0-9]+[_-])*"
            r"(?:api[_-]?key|secret[_-]?key|client[_-]?secret|(?:access|auth|hf)[_-]?token"
            r"|kaggle[_-]?key|password|passwd)"
            r"""\\?["']?\s*[:=]\s*\\?["']([^"'\\\s]{12,})\\?["']"""
        ),
        0,
    ),
    (
        # .env biçimi: PASSWORD=..., export API_KEY=..., KAGGLE_KEY=<hex>
        "generic_secret",
        re.compile(
            r"^\s*(?:export\s+)?[A-Z0-9_]*(?:PASSWORD|PASSWD|API_KEY|SECRET|TOKEN|KAGGLE_KEY)[A-Z0-9_]*"
            r"=([^\s\"'#]{8,})"
        ),
        0,
    ),
]

# Değerin tamamı yer tutucuysa generic_secret sayılmaz.
PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:x{4,}|\*{4,}|\.{3,}|<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|%\([^)]*\)s"
    r"|changeme|placeholder|redacted|your[_-][a-z_-]+"
    # Belge örneği: amqp://user:password@host gibi.
    r"|\[?:?(?:password|passwd|pass|pwd|secret|token)\]?"
    # Upstream internetarchive/files.py docstring örneği (CVE-2025-58438).
    r"|yoursecretkeyzzzz)$"
)
PLACEHOLDER_KINDS = {"generic_secret", "url_credentials", "bearer_token"}

# Yerel kullanıcı dizini (kişisel veri sınıfı). Ad grubu harf/rakam/_ ile başlar;
# `<ad>`, `$USER`, `%USERNAME%`, `{user}` gibi yer tutucular böylece hiç eşleşmez.
_USER_NAME = r"([A-Za-z0-9_][A-Za-z0-9._-]*)"
LOCAL_PATH_RES = (
    # C:\Users\<ad>, C:\\Users\\<ad> (JSON kaçışı), C:/Users/<ad>
    re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)" + _USER_NAME),
    # Git Bash /c/Users/<ad> ve WSL /mnt/c/Users/<ad>
    re.compile(r"(?<![\w./~-])(?:/mnt)?/[A-Za-z]/Users/" + _USER_NAME),
    re.compile(r"(?<![\w./~-])/home/" + _USER_NAME + r"/"),
)
PLACEHOLDER_USERS = {
    "user", "username", "user_name", "you", "yourname", "your_name", "name", "me",
    "runner", "ubuntu", "public", "default", "all",
}

# Ters bölüden sonra başlayan eşleşme e-posta değildir: JSON'daki "\n@click.option" gibi.
# Son etiket bilinen bir üst alan adı olmalı: `w@self.weight` (matmul) e-posta sayılmaz.
EMAIL_RE = re.compile(r"(?<![\\\w.%+-])[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9-]+\.)+([A-Za-z]{2,24}))\b")
COMMON_TLDS = {
    "com", "net", "org", "edu", "gov", "mil", "int", "io", "dev", "ai", "app", "info", "biz",
    "me", "co", "xyz", "tech", "cloud", "online", "site", "email", "name", "pro", "mail",
}
ALLOWED_EMAIL_DOMAINS = (
    "example.com",
    "example.org",
    "example.net",
    "users.noreply.github.com",
    "noreply.github.com",
)
# cursoragent@cursor.com: Eski commit mesajlarındaki `Co-authored-by: Cursor` satırı (araç kimliği).
ALLOWED_EMAILS = {"git@github.com", "cursoragent@cursor.com"}

# Harf ya da rakamla bitişik sayı (sha, hex, kimlik) ve ondalık sayı sayılmaz; cümle sonu nokta serbest.
TCKN_RE = re.compile(r"(?<![\w.])[1-9]\d{10}(?!\w|\.\d)")

# Upstream kaynak kodu taşıyan yollar: Açık kaynak yazarlarının yayımlanmış e-postaları
# burada beklenir. Bu yollarda yalnız kişisel veri (e-posta, TC) atlanır; anahtar taraması sürer.
PII_EXEMPT_PREFIXES = ("data/prompts/", "patches/")

# Repoya hiç girmemesi gereken dosya adları (küçük harfle karşılaştırılır).
FORBIDDEN_NAMES = {
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials.json", "kaggle.json",
    "settings.local.json", ".netrc", ".pgpass", ".pypirc", ".npmrc", ".git-credentials",
    "secrets.json", "secrets.yaml", "secrets.yml", "secrets.toml",
}
# ".env" son eki hem ".env" hem "prod.env" adını kapsar.
FORBIDDEN_SUFFIXES = (".env", ".key", ".pem", ".p12", ".pfx", ".p8", ".jks", ".keystore", ".kdbx")
ALLOWED_NAMES = {".env.example"}

# Commit'i durdurmayan, yalnız uyarı olarak yazılan türler.
WARNING_KINDS = {"binary_not_scanned", "allowed_by_marker"}

# Git çıktısını kullanıcı ayarlarından bağımsız kılar.
GIT_BASE = ["git", "-c", "core.quotepath=off"]
DIFF_FLAGS = ["--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", "-U0"]


@dataclass(frozen=True)
class Finding:
    kind: str
    path: str
    line: int  # 0: dosya adı ya da ikili dosya bulgusu
    masked: str
    commit: str = ""

    def render(self) -> str:
        where = f"{self.path}:{self.line}" if self.line else self.path
        prefix = f"{self.commit[:10]} " if self.commit else ""
        return f"{prefix}{where}  [{self.kind}]  {self.masked}"


class GitError(RuntimeError):
    """Git komutu başarısız oldu; tarama yapılamadı."""


def mask(value: str, keep: int = 0) -> str:
    """Değeri gizler: Yalnız sağlayıcı öneki (ghp_, sk-ant- gibi) ve uzunluk görünür."""
    keep = min(keep, len(value) // 3)
    return f"{value[:keep]}***(len={len(value)})"


def mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    return (local[:1] + "***@" + domain) if local else "***@" + domain


def tckn_valid(digits: str) -> bool:
    if len(digits) != 11 or not digits.isdigit() or digits[0] == "0":
        return False
    d = [int(c) for c in digits]
    d10 = ((d[0] + d[2] + d[4] + d[6] + d[8]) * 7 - (d[1] + d[3] + d[5] + d[7])) % 10
    d11 = sum(d[:10]) % 10
    return d[9] == d10 and d[10] == d11


def email_allowed(email: str) -> bool:
    low = email.lower()
    if low in ALLOWED_EMAILS:
        return True
    local, _, domain = low.partition("@")
    if local in {"noreply", "no-reply"}:
        return True
    return any(domain == d or domain.endswith("." + d) for d in ALLOWED_EMAIL_DOMAINS)


def scan_line(text: str, pii: bool = True) -> Iterator[tuple[str, str]]:
    """Bir satırdaki bulguları (tür, maskeli değer) olarak verir.

    pii=False: yalnız anahtar desenleri; e-posta ve TC kimlik no atlanır.
    İşaretli satırdaki bulgular susturulur ama `allowed_by_marker` olarak
    bildirilir (denetim izi, commit'i durdurmaz).
    """
    if ALLOW_MARKER in text:
        hidden = sorted({k for k, _ in _scan_line(text, pii)})
        if hidden:
            yield "allowed_by_marker", ",".join(hidden)
        return
    yield from _scan_line(text, pii)


def _scan_line(text: str, pii: bool) -> Iterator[tuple[str, str]]:
    for kind, pattern, keep in SECRET_PATTERNS:
        for m in pattern.finditer(text):
            value = m.group(1) if m.groups() else m.group(0)
            if kind in PLACEHOLDER_KINDS and PLACEHOLDER_RE.match(value):
                continue
            yield kind, mask(value, keep)
    if not pii:
        return
    for m in EMAIL_RE.finditer(text):
        tld = m.group(2).lower()
        if (len(tld) == 2 or tld in COMMON_TLDS) and not email_allowed(m.group(0)):
            yield "email", mask_email(m.group(0))
    for m in TCKN_RE.finditer(text):
        if tckn_valid(m.group(0)):
            yield "tc_kimlik_no", mask(m.group(0))
    for pattern in LOCAL_PATH_RES:
        for m in pattern.finditer(text):
            name = m.group(1)
            if name.lower() in PLACEHOLDER_USERS:
                continue
            root = m.group(0)[: m.start(1) - m.start(0)]
            yield "local_path", root + mask(name)


def forbidden_path(path: str) -> bool:
    name = PurePosixPath(path).name.lower()
    if name in ALLOWED_NAMES:
        return False
    if name in FORBIDDEN_NAMES:
        return True
    if name.startswith(".env.") or (name.startswith("service-account") and name.endswith(".json")):
        return True
    return name.endswith(FORBIDDEN_SUFFIXES)


HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
XML_TAG_RE = re.compile(r"<[^>]+>")
BINARY_RE = re.compile(r"^Binary files (?:a/(.*)|/dev/null) and (?:b/(.*)|/dev/null) differ$")


def _strip_dst(target: str) -> str:
    target = target.rstrip("\t")
    if target == "/dev/null":
        return ""
    return target[2:] if target.startswith("b/") else target


def scan_diff(lines: Iterable[str]) -> Iterator[Finding]:
    """`git diff -U0` ya da `git log -p -U0 --format='commit %H'` çıktısını tarar.

    Başlık satırları (---/+++/Binary) yalnız `diff --git` ile ilk `@@` arasında
    tanınır; içerikte `+++` ile başlayan satır böylece başlık sanılmaz.
    """
    commit = ""
    path = ""
    line_no = 0
    in_header = False
    for raw in lines:
        if raw.startswith("diff --git "):
            in_header = True
            path = ""
            continue
        # Hunk'sız diff (yalnız mod, ad değişikliği, ikili) başlığı açık bırakır; commit satırı
        # gerçek bir başlık satırı olamayacağı için önce bakılır.
        if raw.startswith("commit ") and len(raw.split()) == 2:
            commit = raw.split()[1]
            path = ""
            in_header = False
            continue
        if in_header:
            if raw.startswith("+++ "):
                path = _strip_dst(raw[4:])
            elif raw.startswith("Binary files ") or raw == "GIT binary patch":
                m = BINARY_RE.match(raw)
                bin_path = (m.group(2) or "") if m else path
                if bin_path:
                    yield Finding("binary_not_scanned", bin_path, 0, "ikili dosya taranmadı", commit)
            elif HUNK_RE.match(raw):
                in_header = False
                line_no = int(HUNK_RE.match(raw).group(1))
            continue
        hunk = HUNK_RE.match(raw)
        if hunk:
            line_no = int(hunk.group(1))
            continue
        if raw.startswith("+"):
            if path:
                pii = not path.startswith(PII_EXEMPT_PREFIXES)
                for kind, masked in scan_line(raw[1:], pii=pii):
                    yield Finding(kind, path, line_no, masked, commit)
            line_no += 1


def iter_git(args: list[str]) -> Iterator[str]:
    """Git çıktısını satır satır (yalnız \\n'de bölerek) akıtır; hata olursa GitError."""
    with tempfile.TemporaryFile() as err:
        proc = subprocess.Popen([*GIT_BASE, *args], stdout=subprocess.PIPE, stderr=err)
        if proc.stdout is None:  # PIPE verildiği için olmamalı; -O altında assert atlanır
            raise GitError("git çıktısı okunamadı")
        try:
            for raw in proc.stdout:  # ikili kipte yalnız b"\n" satır sonudur
                yield raw.decode("utf-8", errors="replace").rstrip("\n").rstrip("\r")
        finally:
            proc.stdout.close()
            code = proc.wait()
        if code != 0:
            err.seek(0)
            msg = err.read().decode("utf-8", errors="replace").strip()
            raise GitError(f"git {' '.join(args)} başarısız ({code}): {msg}")


def git_names(args: list[str]) -> list[str]:
    """`-z` ile alınan dosya adı listesi."""
    # `-z` seçenektir: sondaki `--` ayırıcısından ÖNCE gelmeli, yoksa yol sayılır.
    opts = [*args[:-1], "-z", "--"] if args and args[-1] == "--" else [*args, "-z"]
    out = "\n".join(iter_git(opts))
    return [p for p in out.replace("\n", "\0").split("\0") if p]


def blob_text(data: bytes) -> str | None:
    """İkili sayılan dosyadan taranabilir metin çıkarır; çıkaramazsa None.

    Zip tabanlı belgeler (docx/xlsx/pptx): XML parçalarının metni (etiketler atılır).
    BOM'lu UTF-16/UTF-32 metin (PowerShell `>` yönlendirmesinin varsayılanı).
    """
    if data.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                parts = [
                    z.read(n).decode("utf-8", errors="replace")
                    for n in z.namelist()
                    if n.endswith((".xml", ".rels", ".txt", ".json"))
                ]
        except (zipfile.BadZipFile, OSError, RuntimeError):
            return None
        return "\n".join(XML_TAG_RE.sub(" ", p) for p in parts)
    for bom, enc in ((codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"),
                     (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16")):
        if data.startswith(bom):
            return data.decode(enc, errors="replace")
    return None


def git_blob(spec: str) -> bytes:
    proc = subprocess.run([*GIT_BASE, "show", spec], capture_output=True, check=False)
    if proc.returncode != 0:
        raise GitError(f"git show {spec} başarısız ({proc.returncode}): {proc.stderr.decode('utf-8', 'replace').strip()}")
    return proc.stdout


def rescan_binaries(findings: list[Finding]) -> list[Finding]:
    """Staged ikili dosyaları içerikten tarar; okunamayanlar uyarı olarak kalır."""
    out: list[Finding] = []
    for f in findings:
        if f.kind != "binary_not_scanned":
            out.append(f)
            continue
        text = blob_text(git_blob(f":{f.path}"))
        if text is None:
            out.append(f)
            continue
        pii = not f.path.startswith(PII_EXEMPT_PREFIXES)
        for line_no, line in enumerate(text.split("\n"), start=1):
            for kind, masked in scan_line(line, pii=pii):
                out.append(Finding(kind, f.path, line_no, masked + " (ikili içerik)"))
    return out


def scan_staged() -> list[Finding]:
    findings = [
        Finding("forbidden_file", p, 0, PurePosixPath(p).name)
        for p in git_names(["diff", "--cached", "--name-only", "--diff-filter=ACMR"])
        if forbidden_path(p)
    ]
    findings.extend(scan_diff(iter_git(["diff", "--cached", *DIFF_FLAGS, "--diff-filter=ACMR"])))
    return rescan_binaries(findings)


HISTORY_REVS = ("--all",)
UNPUSHED_REVS = ("HEAD", "--not", "--remotes=origin")


def git_text(args: list[str]) -> str:
    return "".join(iter_git(args)).strip()


def unpushed_context() -> tuple[str, bool]:
    """(taranan dal adı ya da 'detached HEAD', origin'de dal var mı)."""
    branch = git_text(["branch", "--show-current"]) or "detached HEAD"
    has_origin = bool(git_text(["for-each-ref", "--count=1", "--format=%(refname)", "refs/remotes/origin/"]))
    return branch, has_origin


def count_commits(revs: Iterable[str]) -> int:
    out = "".join(iter_git(["rev-list", "--count", *revs, "--"])).strip()
    try:
        return int(out)
    except ValueError as exc:
        raise GitError(f"rev-list --count beklenmeyen çıktı: {out!r}") from exc


COMMIT_MSG_PATH = "<commit message>"
SHA_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")


def _split_records(text: str, fields: int) -> list[list[str]]:
    """NUL ile ayrılmış kayıtları böler; biçim tutmazsa GitError (sessiz yanlış ayrıştırma olmasın)."""
    parts = text.split("\0")
    if len(parts) % fields != 1 or parts[0].strip():
        raise GitError(f"git log beklenmeyen çıktı biçimi ({len(parts)} parça)")
    records = [parts[i:i + fields] for i in range(1, len(parts), fields)]
    for rec in records:
        rec[0] = rec[0].strip()
        if not SHA_RE.fullmatch(rec[0]):
            raise GitError(f"git log beklenmeyen commit kimliği: {rec[0][:12]!r}")
    return records


def scan_messages(revs: Iterable[str]) -> Iterator[Finding]:
    """Commit mesajlarını (konu + gövde) satır satır tarar; kişisel veri dahil."""
    # Her kayıt: \0<sha>\0<mesaj>. Mesajda satır sonu olabilir, NUL olamaz.
    out = "\n".join(iter_git(["log", *revs, "--encoding=UTF-8", "--format=%x00%H%x00%B", "--"]))
    for sha, body in _split_records(out, 2):
        for line_no, line in enumerate(body.split("\n"), start=1):
            for kind, masked in scan_line(line):
                yield Finding(kind, COMMIT_MSG_PATH, line_no, masked, sha)


def noreply_email(email: str) -> bool:
    low = email.strip().lower()
    return low.endswith("@users.noreply.github.com") or low == "noreply@github.com"


def scan_identities(revs: Iterable[str]) -> Iterator[Finding]:
    """Yazar ve committer e-postası noreply değilse bulgu (yalnız --unpushed kipinde çağrılır)."""
    # %ae/%ce ham e-postadır (mailmap uygulanmaz); push edilen de odur.
    out = "\n".join(iter_git(["log", *revs, "--format=%x00%H%x00%ae%x00%ce", "--"]))
    for sha, author, committer in _split_records(out, 3):
        for role, email in (("author", author), ("committer", committer)):
            email = email.strip()
            if not noreply_email(email):
                shown = mask_email(email) if "@" in email else mask(email)
                yield Finding("author_email", f"<commit {role}>", 0, shown, sha)


def scan_history(revs: Iterable[str] | None = None, identities: bool = False) -> list[Finding]:
    """Geçmiş taraması: dosya adları, eklenen satırlar ve commit mesajları.

    identities=True (yalnız --unpushed): yazar/committer e-postası da denetlenir.
    """
    revs = list(HISTORY_REVS if revs is None else revs)
    findings: list[Finding] = []
    if identities:
        findings.extend(scan_identities(revs))
    commit = ""
    for item in git_names(["log", *revs, "-m", "--diff-filter=ACR", "--name-only", "--format=commit %H", "--"]):
        for part in item.split("\n"):
            if part.startswith("commit ") and len(part.split()) == 2:
                commit = part.split()[1]
            elif part and forbidden_path(part):
                findings.append(Finding("forbidden_file", part, 0, PurePosixPath(part).name, commit))
    findings.extend(scan_diff(iter_git(["log", *revs, "-m", "-p", *DIFF_FLAGS, "--format=commit %H", "--"])))
    findings.extend(scan_messages(revs))
    # -m merge'leri her ebeveyne karşı gösterir; aynı bulgu tekrar edebilir.
    return list(dict.fromkeys(findings))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Gizli anahtar ve kişisel veri taraması.")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--history", action="store_true", help="bütün git geçmişini tara")
    mode.add_argument("--unpushed", action="store_true",
                      help="yalnız push edilmemiş commit'leri tara (push öncesi)")
    args = ap.parse_args(argv)
    # Windows'ta hook çıktısı yerel kod sayfasına düşüp Türkçe harfleri bozmasın.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    try:
        if args.history:
            findings = scan_history()
        elif args.unpushed:
            branch, has_origin = unpushed_context()
            if branch == "detached HEAD":
                print("[check_secrets] UYARI: detached HEAD; yalnız HEAD taranıyor. Başka bir"
                      " dal push edilecekse o dala geçin ya da --history kullanın.", file=sys.stderr)
            if not has_origin:
                print("[check_secrets] UYARI: origin'de dal yok; HEAD'in bütün geçmişi taranıyor.",
                      file=sys.stderr)
            n = count_commits(UNPUSHED_REVS)
            print(f"[check_secrets] push edilmemiş commit: {n} (dal: {branch}, karşı: origin)")
            findings = scan_history(UNPUSHED_REVS, identities=True) if n else []
        else:
            findings = scan_staged()
    except (GitError, OSError) as exc:
        print(f"[check_secrets] HATA: tarama yapılamadı: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - iç hata bulgu gibi görünmesin
        print(f"[check_secrets] HATA: beklenmeyen iç hata, tarama yapılamadı: {exc!r}", file=sys.stderr)
        return 2
    warnings = [f for f in findings if f.kind in WARNING_KINDS]
    blocking = [f for f in findings if f.kind not in WARNING_KINDS]
    for f in warnings:
        print("[check_secrets] UYARI: " + f.render(), file=sys.stderr)
    unscanned = sum(1 for f in warnings if f.kind == "binary_not_scanned")
    if not blocking:
        suffix = f" ({unscanned} ikili dosya taranamadı, yukarıdaki UYARI'lara bakın)" if unscanned else ""
        print(f"[check_secrets] temiz: bulgu yok{suffix}")
        return 0
    print(f"[check_secrets] {len(blocking)} bulgu:", file=sys.stderr)
    for f in blocking:
        print("  " + f.render(), file=sys.stderr)
    if not (args.history or args.unpushed):
        print(
            "Commit durduruldu. Gerçek sızıntıysa dosyadan çıkarın; yanlış alarmsa satıra"
            f" `{ALLOW_MARKER}` ekleyin (varyant/payload/exploit testi satırlarına değil).",
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    sys.exit(main())
