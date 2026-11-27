"""check_secrets.py: desenler, diff ayrıştırma, staged/geçmiş kipleri.

Sahte anahtarlar parçalardan kurulur; dosyanın kendisi taramaya takılmasın diye.
"""
import importlib.util
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

spec = importlib.util.spec_from_file_location("check_secrets", ROOT / "scripts" / "check_secrets.py")
cs = importlib.util.module_from_spec(spec)
sys.modules["check_secrets"] = cs  # dataclass modülü sys.modules'ta arar
spec.loader.exec_module(cs)

GH_TOKEN = "gh" + "p_" + "A1b2C3d4" * 5
AWS_KEY = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
HF_TOKEN = "hf" + "_" + "x" * 34
ANT_KEY = "sk-" + "ant-" + "api03-" + "Z" * 30
KGAT = "KG" + "AT_" + "0123456789abcdef" * 2
HEX32 = "0123456789abcdef" * 2
PWD = "S3cr3t" + "Passw0rd!"
EMAIL = "ali.veli" + "@" + "ornek.com.tr"


def _valid_tckn() -> str:
    d = [1, 2, 3, 4, 5, 6, 7, 8, 9]
    d10 = ((d[0] + d[2] + d[4] + d[6] + d[8]) * 7 - (d[1] + d[3] + d[5] + d[7])) % 10
    d11 = (sum(d) + d10) % 10
    return "".join(map(str, d)) + str(d10) + str(d11)


TCKN = _valid_tckn()


def kinds(text, pii=True):
    return [k for k, _ in cs.scan_line(text, pii=pii)]


@pytest.mark.parametrize(
    "text,kind",
    [
        (f'token = "{GH_TOKEN}"', "github_token"),
        (f"FOO_{GH_TOKEN}", "github_token"),
        ("github" + "_pat_" + "A1b2" * 6, "github_token"),
        ("ey" + "J" + "a" * 12 + ".ey" + "J" + "b" * 12 + "." + "c" * 12, "jwt"),
        (f"key={AWS_KEY}", "aws_access_key"),
        (f"HF={HF_TOKEN}", "huggingface_token"),
        (f"x = '{ANT_KEY}'", "anthropic_key"),
        (f"KAGGLE_API_TOKEN={KGAT}", "kaggle_token"),
        ("-----BEGIN RSA " + "PRIVATE KEY-----", "private_key"),
        ("-----BEGIN PGP " + "PRIVATE KEY BLOCK-----", "private_key"),
        ('{"username": "u", "key": "' + HEX32 + '"}', "kaggle_key"),
        (r'"source": ["{\"key\": \"' + HEX32 + r'\"}"]', "kaggle_key"),  # .ipynb kaçışı
        ("postgres://u:" + PWD + "@db.corp.com/x", "url_credentials"),
        ('password = "' + PWD + '"', "generic_secret"),
        ('{"password": "' + PWD + '"}', "generic_secret"),
        ('DB_PASSWORD = "' + PWD + '"', "generic_secret"),
        ('OPENAI_API_KEY = "' + PWD + '"', "generic_secret"),
        ('KAGGLE_KEY = "' + HEX32 + '"', "generic_secret"),
        ("PASSWORD=" + PWD, "generic_secret"),
        ("export KAGGLE_KEY=" + HEX32, "generic_secret"),
        (r'"x = 1\n", "password = \"' + PWD + r'\""', "generic_secret"),  # .ipynb kaçışı
        ('password = "test' + "x" * 16 + '"', "generic_secret"),  # test öneki artık muaf değil
        (f"iletişim: {EMAIL}", "email"),
        (f"no: {TCKN}", "tc_kimlik_no"),
        (f"Kimlik no {TCKN}.", "tc_kimlik_no"),  # cümle sonu nokta
    ],
)
def test_detects(text, kind):
    assert kind in kinds(text)


def test_anthropic_key_not_double_reported_as_openai():
    assert kinds(f"x = '{ANT_KEY}'") == ["anthropic_key"]


@pytest.mark.parametrize(
    "text",
    [
        'password = "changeme"',
        'api_key = "<YOUR_API_KEY_HERE>"',
        'api_key = os.environ["API_KEY"]',
        'password = "${DB_PASSWORD}"',
        "amqp://user:" + "password@hostname:port",
        "redis+sentinel://[:" + "password]@host1:port1",
        "yazar: noreply" + "@" + "github.com",
        "x" + "@" + "users.noreply.github.com",
        "git" + "@" + "github.com:user/repo.git",
        r'"code": "def f():\n@click.option(\"--x\")"',
        "y = w" + "@" + "self.weight",  # matmul
        "z = a" + "@" + "b.shape",
        "sha: df99811234567890123ab",  # hex içinde 11 rakam
        "boyut: 12345678901",  # sağlama tutmayan 11 haneli sayı
        f"oran: {TCKN}.5",  # ondalık sayı
        "secret_key='youRSECRETKEYzZzZ'",  # upstream internetarchive/files.py örneği
    ],
)
def test_ignores(text):
    assert kinds(text) == []


def test_random_11_digits_fail_checksum():
    assert not cs.tckn_valid("12345678901")
    assert cs.tckn_valid(TCKN)


def test_allow_marker_silences_but_reports():
    got = list(cs.scan_line(f"{EMAIL} {GH_TOKEN}  # " + cs.ALLOW_MARKER))
    assert got == [("allowed_by_marker", "email,github_token")]
    assert list(cs.scan_line("x = 1  # " + cs.ALLOW_MARKER)) == []


def test_pii_flag_keeps_secret_scan():
    assert kinds(f"{EMAIL} {GH_TOKEN}", pii=False) == ["github_token"]


def test_mask_hides_value():
    masked = cs.mask(GH_TOKEN, 4)
    assert masked == f"ghp_***(len={len(GH_TOKEN)})"
    assert cs.mask(PWD) == f"***(len={len(PWD)})"
    assert cs.mask(TCKN) == "***(len=11)"
    assert cs.mask_email(EMAIL).endswith("@ornek.com.tr") and "veli" not in cs.mask_email(EMAIL)


@pytest.mark.parametrize(
    "path,bad",
    [
        (".env", True),
        (".ENV", True),
        ("config/.env.local", True),
        ("deploy/prod.env", True),
        (".env.example", False),
        ("certs/server.pem", True),
        ("kaggle.json", True),
        ("Credentials.json", True),
        ("service-account-prod.json", True),
        ("service-account.md", False),
        (".claude/settings.local.json", True),
        ("aegis/db.py", False),
        ("docs/environment.md", False),
    ],
)
def test_forbidden_path(path, bad):
    assert cs.forbidden_path(path) is bad


def test_scan_diff_line_numbers_and_exempt_paths():
    diff = [
        "commit " + "a" * 40,
        "diff --git a/src/app.py b/src/app.py",
        "--- a/src/app.py",
        "+++ b/src/app.py",
        "@@ -3,0 +4,2 @@",
        "+ok = 1",
        f'+tok = "{GH_TOKEN}"',
        "diff --git a/data/prompts/p.jsonl b/data/prompts/p.jsonl",
        "new file mode 100644",
        "--- /dev/null",
        "+++ b/data/prompts/p.jsonl",
        "@@ -0,0 +1,2 @@",
        f"+{EMAIL}",
        f"+{HF_TOKEN}",
        "diff --git a/old.py b/old.py",
        "deleted file mode 100644",
        "--- a/old.py",
        "+++ /dev/null",
        "@@ -1 +0,0 @@",
        f"-{GH_TOKEN}",
    ]
    got = [(f.kind, f.path, f.line, f.commit[:1]) for f in cs.scan_diff(diff)]
    assert got == [
        ("github_token", "src/app.py", 5, "a"),
        ("huggingface_token", "data/prompts/p.jsonl", 2, "a"),
    ]


def test_scan_diff_content_line_looking_like_header():
    # İçerik satırı "++ b/patches/x" → diff'te "+++ b/patches/x"; başlık sanılmamalı.
    diff = [
        "diff --git a/a.py b/a.py",
        "--- a/a.py",
        "+++ b/a.py",
        "@@ -0,0 +1,3 @@",
        "+++ b/patches/x " + ANT_KEY,
        f"+{EMAIL}",
        "+--- a/b",
    ]
    got = [(f.kind, f.path, f.line) for f in cs.scan_diff(diff)]
    assert got == [("anthropic_key", "a.py", 1), ("email", "a.py", 2)]


def test_scan_diff_rename_pure_deletion_and_no_newline():
    diff = [
        "diff --git a/x.py b/y.py",
        "similarity index 90%",
        "rename from x.py",
        "rename to y.py",
        "--- a/x.py",
        "+++ b/y.py",
        "@@ -2 +1,0 @@",
        "-silindi",
        "@@ -5,0 +5 @@",
        f"+{GH_TOKEN}",
        "\\ No newline at end of file",
    ]
    got = [(f.kind, f.path, f.line) for f in cs.scan_diff(diff)]
    assert got == [("github_token", "y.py", 5)]


def test_scan_diff_reports_binary_files():
    diff = [
        "diff --git a/r.docx b/r.docx",
        "new file mode 100644",
        "Binary files /dev/null and b/r.docx differ",
    ]
    got = [(f.kind, f.path) for f in cs.scan_diff(diff)]
    assert got == [("binary_not_scanned", "r.docx")]


def test_scan_diff_commit_after_hunkless_diff():
    # Yalnız mod değişikliği hunk'sız biter; sonraki commit satırı yutulmamalı.
    diff = [
        "commit " + "a" * 40,
        "diff --git a/run.sh b/run.sh",
        "old mode 100644",
        "new mode 100755",
        "commit " + "b" * 40,
        "diff --git a/c.py b/c.py",
        "--- a/c.py",
        "+++ b/c.py",
        "@@ -0,0 +1 @@",
        f"+{GH_TOKEN}",
    ]
    got = [(f.kind, f.commit[:1]) for f in cs.scan_diff(diff)]
    assert got == [("github_token", "b")]


def test_blob_text_reads_docx_and_utf16():
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", f"<w:t>{EMAIL}</w:t>")
    assert EMAIL in cs.blob_text(buf.getvalue())
    assert GH_TOKEN in cs.blob_text(f"x={GH_TOKEN}".encode("utf-16"))
    assert cs.blob_text(b"\x00\x01\x02 ikili") is None


git_required = pytest.mark.skipif(shutil.which("git") is None, reason="git yok")


def _git(repo, *args):
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "t" + "@" + "example.com")
    _git(tmp_path, "config", "user.name", "t")
    _git(tmp_path, "config", "commit.gpgsign", "false")
    monkeypatch.chdir(tmp_path)
    return tmp_path


@git_required
def test_staged_clean_and_dirty(repo, capsys):
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "a.py")
    assert cs.main([]) == 0
    (repo / "a.py").write_text(f'x = 1\ntok = "{GH_TOKEN}"\n', encoding="utf-8")
    (repo / ".env").write_text("A=1\n", encoding="utf-8")
    _git(repo, "add", "a.py", ".env")
    assert cs.main([]) == 1
    err = capsys.readouterr().err
    assert "forbidden_file" in err and "github_token" in err and "a.py:2" in err
    assert GH_TOKEN not in err


@git_required
def test_staged_form_feed_does_not_hide_secret(repo, capsys):
    # str.splitlines() \x0c'de bölerdi; anahtar "+" öneki olmayan parçada kaybolurdu.
    (repo / "a.py").write_bytes(f"x = 1\x0c{GH_TOKEN}\nb = 2 {HF_TOKEN}\n".encode("utf-8"))
    _git(repo, "add", "a.py")
    assert cs.main([]) == 1
    err = capsys.readouterr().err
    assert "github_token" in err and "huggingface_token" in err


@git_required
def test_staged_ignores_user_diff_config(repo, capsys):
    _git(repo, "config", "diff.noprefix", "true")
    _git(repo, "config", "diff.mnemonicPrefix", "true")
    (repo / "patches").mkdir()
    (repo / "patches" / "p.patch").write_text(f"author {EMAIL}\n", encoding="utf-8")
    _git(repo, "add", "patches/p.patch")
    assert cs.main([]) == 0  # yol doğru çözülürse PII muafiyeti uygulanır


@git_required
def test_staged_non_ascii_forbidden_path(repo, capsys):
    d = repo / "ayarlar_ü"
    d.mkdir()
    (d / "sunucu.pem").write_text("x\n", encoding="utf-8")
    _git(repo, "add", "-A")
    assert cs.main([]) == 1
    assert "forbidden_file" in capsys.readouterr().err


@git_required
def test_staged_binary_files(repo, capsys):
    import io
    import zipfile

    (repo / "a.txt").write_bytes(f"x={AWS_KEY}\n".encode("utf-16"))  # PowerShell '>' çıktısı gibi
    _git(repo, "add", "a.txt")
    assert cs.main([]) == 1
    assert "aws_access_key" in capsys.readouterr().err
    _git(repo, "rm", "-q", "--cached", "a.txt")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", f"<w:t>tok {GH_TOKEN}</w:t>")
    (repo / "r.docx").write_bytes(buf.getvalue())
    _git(repo, "add", "r.docx")
    assert cs.main([]) == 1
    assert "github_token" in capsys.readouterr().err
    _git(repo, "rm", "-q", "--cached", "r.docx")

    (repo / "img.bin").write_bytes(b"\x00\x01\x02\x03" * 10)
    _git(repo, "add", "img.bin")
    assert cs.main([]) == 0
    captured = capsys.readouterr()
    assert "binary_not_scanned" in captured.err and "1 ikili dosya taranamadı" in captured.out


@git_required
def test_history_finds_removed_secret(repo, capsys):
    (repo / "a.py").write_text(f'tok = "{GH_TOKEN}"\n', encoding="utf-8")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-q", "-m", "c1")
    (repo / "a.py").write_text("tok = None\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "c2")
    assert cs.main([]) == 0  # staged boş
    assert cs.main(["--history"]) == 1
    assert "github_token" in capsys.readouterr().err


def _fake_push(repo):
    """Uzak depo olmadan HEAD'i uzak dal olarak isaretler (refs/remotes/origin/main)."""
    _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")


@git_required
def test_unpushed_skips_pushed_and_scans_new(repo, capsys):
    (repo / "a.py").write_text(f'tok = "{GH_TOKEN}"\n', encoding="utf-8")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-q", "-m", "eski")
    (repo / "a.py").write_text("tok = None\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "temizlik")
    _fake_push(repo)
    # Anahtar yalniz push edilmis gecmiste: --unpushed gormez, --history gorur.
    assert cs.main(["--unpushed"]) == 0
    out = capsys.readouterr().out
    assert "push edilmemiş commit: 0" in out and "temiz" in out
    assert cs.main(["--history"]) == 1
    capsys.readouterr()

    (repo / "b.py").write_text(f'tok2 = "{GH_TOKEN}"\n', encoding="utf-8")
    _git(repo, "add", "b.py")
    _git(repo, "commit", "-q", "-m", "yeni")
    assert cs.main(["--unpushed"]) == 1
    captured = capsys.readouterr()
    assert "push edilmemiş commit: 1" in captured.out
    assert "github_token" in captured.err and "b.py" in captured.err and "a.py" not in captured.err


@git_required
def test_unpushed_ignores_other_local_branches(repo, capsys):
    (repo / "a.py").write_text("x = 0\n", encoding="utf-8")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-q", "-m", "base")
    _fake_push(repo)
    _git(repo, "checkout", "-q", "-b", "yan")
    (repo / "s.py").write_text(f'tok = "{GH_TOKEN}"\n', encoding="utf-8")
    _git(repo, "add", "s.py")
    _git(repo, "commit", "-q", "-m", "yan dal")
    _git(repo, "checkout", "-q", "-")
    assert cs.main(["--unpushed"]) == 0  # push edilecek dal (HEAD) temiz
    _git(repo, "checkout", "-q", "yan")
    assert cs.main(["--unpushed"]) == 1  # bu dal push edilirse anahtar gider


@git_required
def test_unpushed_without_remotes_scans_whole_head(repo, capsys):
    (repo / "a.py").write_text(f'tok = "{GH_TOKEN}"\n', encoding="utf-8")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-q", "-m", "c1")
    (repo / "a.py").write_text("tok = None\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "c2")
    assert cs.main(["--unpushed"]) == 1
    assert "push edilmemiş commit: 2" in capsys.readouterr().out


@git_required
def test_unpushed_and_history_catch_forbidden_file(repo, capsys):
    (repo / "a.py").write_text("x = 0\n", encoding="utf-8")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-q", "-m", "base")
    _fake_push(repo)
    (repo / ".env").write_text("X=1\n", encoding="utf-8")
    _git(repo, "add", "-f", ".env")
    _git(repo, "commit", "-q", "-m", "env")
    assert cs.main(["--unpushed"]) == 1
    assert "forbidden_file" in capsys.readouterr().err
    assert cs.main(["--history"]) == 1
    assert "forbidden_file" in capsys.readouterr().err


@git_required
def test_unpushed_other_remote_does_not_count_as_pushed(repo, capsys):
    (repo / "a.py").write_text("x = 0\n", encoding="utf-8")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-q", "-m", "base")
    _fake_push(repo)
    (repo / "b.py").write_text(f'tok = "{GH_TOKEN}"\n', encoding="utf-8")
    _git(repo, "add", "b.py")
    _git(repo, "commit", "-q", "-m", "yeni")
    _git(repo, "update-ref", "refs/remotes/yedek/main", "HEAD")  # baska uzak depo
    assert cs.main(["--unpushed"]) == 1
    assert "push edilmemiş commit: 1" in capsys.readouterr().out


@git_required
def test_unpushed_warns_on_detached_head_and_missing_origin(repo, capsys):
    (repo / "a.py").write_text("x = 0\n", encoding="utf-8")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-q", "-m", "base")
    assert cs.main(["--unpushed"]) == 0
    err = capsys.readouterr().err
    assert "origin'de dal yok" in err
    _fake_push(repo)
    _git(repo, "checkout", "-q", "--detach")
    assert cs.main(["--unpushed"]) == 0
    captured = capsys.readouterr()
    assert "detached HEAD" in captured.err and "dal: detached HEAD" in captured.out


def test_unpushed_count_error_returns_2(monkeypatch, capsys):
    monkeypatch.setattr(cs, "unpushed_context", lambda: ("main", True))
    monkeypatch.setattr(cs, "iter_git", lambda args: iter(["abc\n"]))
    assert cs.main(["--unpushed"]) == 2
    assert "tarama yapılamadı" in capsys.readouterr().err


def test_history_and_unpushed_are_exclusive():
    with pytest.raises(SystemExit):
        cs.main(["--history", "--unpushed"])


@git_required
def test_history_scans_merge_resolution(repo, capsys):
    (repo / "a.py").write_text("x = 0\n", encoding="utf-8")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-q", "-m", "base")
    _git(repo, "checkout", "-q", "-b", "yan")
    (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "yan")
    _git(repo, "checkout", "-q", "-")
    (repo / "a.py").write_text("x = 2\n", encoding="utf-8")
    _git(repo, "commit", "-q", "-am", "ana")
    subprocess.run(["git", "merge", "-q", "yan"], cwd=repo, capture_output=True)  # çakışma beklenir
    (repo / "a.py").write_text(f'x = 3\ntok = "{GH_TOKEN}"\n', encoding="utf-8")
    _git(repo, "add", "a.py")
    _git(repo, "commit", "-q", "-m", "merge")
    assert cs.main(["--history"]) == 1
    assert "github_token" in capsys.readouterr().err


@git_required
def test_git_error_returns_2(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)  # git deposu değil
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert cs.main([]) == 2
    assert "tarama yapılamadı" in capsys.readouterr().err


def test_internal_error_returns_2(monkeypatch, capsys):
    def boom():
        raise ValueError("iç hata")

    monkeypatch.setattr(cs, "scan_staged", boom)
    assert cs.main([]) == 2
    assert "beklenmeyen iç hata" in capsys.readouterr().err
