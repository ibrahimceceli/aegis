"""export_public.py: sınıflandırma, `check` ve `verify-clone` denetimleri.

Geçici git depoları `tmp_path` altında kurulur; kullanıcı ve sistem git ayarından
yalıtılır. Kişisel e-posta, yerel yol ve anahtar biçimli değerler parçalardan
kurulur; dosyanın kendisi check_secrets taramasına takılmasın diye.
"""
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

spec = importlib.util.spec_from_file_location("export_public", ROOT / "scripts" / "export_public.py")
ep = importlib.util.module_from_spec(spec)
sys.modules["export_public"] = ep  # dataclass modülü sys.modules'ta arar
spec.loader.exec_module(ep)

git_required = pytest.mark.skipif(shutil.which("git") is None, reason="git yok")

PERSONAL_EMAIL = "ali.veli" + "@" + "ornek-posta.com"
NOREPLY_A = "12345+ali" + "@users.noreply.github.com"
NOREPLY_C = "67890+veli" + "@users.noreply.github.com"
WIN_PATH = "C:" + "\\" + "Users" + "\\" + "aliveli" + "\\" + "proje"
GITBASH_PATH = "/c/" + "Users/" + "aliveli/proje"
HOME_PATH = "/ho" + "me/" + "aliveli/proje"
OPENAI_LIKE = "sk-" + "Zx9" * 9
GH_LIKE = "gh" + "p_" + "A1b2C3d4" * 5

PUBLIC_FILES = {
    "README.md": "# demo\n",
    "requirements.txt": "pytest\n",
    "aegis/core.py": "X = 1\n",
    "scripts/tool.py": "print('x')\n",
    "docs/AEGIS_Proje_Plani.md": "plan\n",
}
PRIVATE_FILES = {
    "CLAUDE.md": "kurallar\n",
    "STATUS.md": "durum\n",
    "docs/AEGIS_Savunma_Sorulari.md": "sorular\n",
}


# --------------------------------------------------------------------- yardımcılar

@pytest.fixture(autouse=True)
def _isolated_git(monkeypatch, tmp_path_factory):
    for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
              "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_NAMESPACE",
              "GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"):
        monkeypatch.delenv(k, raising=False)
    cfg = tmp_path_factory.mktemp("gitcfg") / "gitconfig"
    cfg.write_text("", encoding="utf-8")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(cfg))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


def _git(repo, *args, author=None, committer=None):
    env = dict(os.environ)
    if author:
        env["GIT_AUTHOR_NAME"], env["GIT_AUTHOR_EMAIL"] = "t", author
    if committer:
        env["GIT_COMMITTER_NAME"], env["GIT_COMMITTER_EMAIL"] = "t", committer
    proc = subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com",
         "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *args],
        cwd=repo, capture_output=True, env=env, check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", "replace")
    return proc.stdout.decode("utf-8", "replace")


def _init(path):
    path.mkdir(parents=True, exist_ok=True)
    _git(path, "init", "-q", "-b", "main")
    return path


def _write(repo, files):
    for rel, text in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(text.encode("utf-8"))


def _commit(repo, msg, author=NOREPLY_A, committer=NOREPLY_C):
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "--allow-empty", "-m", msg, author=author, committer=committer)


@pytest.fixture
def source(tmp_path):
    """Private kaynak depo: public + private dosyalar, kişisel e-postayla."""
    repo = _init(tmp_path / "src")
    _write(repo, {**PUBLIC_FILES, **PRIVATE_FILES})
    _commit(repo, "ilk", author=PERSONAL_EMAIL, committer=PERSONAL_EMAIL)
    _write(repo, {"aegis/core.py": "X = 2\n"})
    _commit(repo, "ikinci", author=PERSONAL_EMAIL, committer=PERSONAL_EMAIL)
    return repo


def _make_clean_clone(path, msg2="ikinci"):
    """Filtrelenmiş klonun beklenen hali: yalnız public dosyalar, noreply e-postalar."""
    repo = _init(path)
    _write(repo, PUBLIC_FILES)
    _commit(repo, "ilk")
    _write(repo, {"aegis/core.py": "X = 2\n"})
    _commit(repo, msg2)
    return repo


@pytest.fixture
def clone(tmp_path):
    return _make_clean_clone(tmp_path / "clone")


def verify(clone, source, *extra):
    return ep.main(["verify-clone", str(clone), "--source-repo", str(source), *extra])


# --------------------------------------------------------------------- sınıflandırma

@pytest.mark.parametrize("path,expected", [
    ("README.md", ep.PUBLIC),
    (".env.example", ep.PUBLIC),
    ("aegis/pipeline.py", ep.PUBLIC),
    ("data/outputs/x/meta.tsv", ep.PUBLIC),
    (".claude/agents/reviewer.md", ep.PUBLIC),
    ("docs/AEGIS_Proje_Plani.md", ep.PUBLIC),
    ("docs/_md2docx.py", ep.PUBLIC),
    ("CLAUDE.md", ep.PRIVATE),
    ("STATUS_arsiv.md", ep.PRIVATE),
    ("docs/AEGIS_Konu_Oneri_Formu.docx", ep.PRIVATE),
    ("NOTLAR.md", ep.UNCLASSIFIED),             # yeni kök dosyası
    ("claude.md", ep.UNCLASSIFIED),             # büyük/küçük harf farkı private sayılmaz
    ("docs/AEGIS_tez_taslak.md", ep.UNCLASSIFIED),  # yeni docs dosyası
    ("docs/eski/AEGIS_Proje_Plani.md", ep.UNCLASSIFIED),
    ("notes/a.txt", ep.UNCLASSIFIED),           # bilinmeyen üst dizin
    ("aegisx/a.py", ep.UNCLASSIFIED),           # önek dizin sınırında
])
def test_classify(path, expected):
    assert ep.classify(path) == expected


def test_constants_consistent():
    assert len(ep.PRIVATE_PATHS) == 7
    assert ep.config_conflicts() == []
    assert all(p.startswith("docs/") for p in ep.PUBLIC_DOCS)
    assert all("/" not in p for p in ep.PUBLIC_ROOT_FILES)


def test_config_conflict_is_finding(monkeypatch):
    monkeypatch.setattr(ep, "PUBLIC_ROOT_FILES", ep.PUBLIC_ROOT_FILES | {"CLAUDE.md"})
    report = ep.Report()
    ep.classify_tree(["README.md"], report)
    assert report.findings == ["yol hem private hem public listede: CLAUDE.md"]


# --------------------------------------------------------------------- check

@git_required
def test_check_real_repo_clean(capsys):
    """Gerçek depo (yalnız okunur): Çıkış 0 ve private kümesi tam olarak 7 yol."""
    assert ep.main(["check"]) == 0
    report = ep.run_check(ep.REPO_ROOT, "HEAD")
    assert report.findings == []
    paths = ep.tree_paths(ep.REPO_ROOT, "HEAD")
    assert {p for p in paths if ep.classify(p) == ep.PRIVATE} == set(ep.PRIVATE_PATHS)


@git_required
def test_check_temp_repo_clean_with_missing_warnings(source, capsys):
    assert ep.main(["check", "--repo", str(source)]) == 0
    out, err = capsys.readouterr()
    assert "private (3)" in out
    assert "UYARI: private listesindeki yol ağaçta yok" in err  # STATUS_arsiv.md vb.


@git_required
@pytest.mark.parametrize("rel", ["NOTLAR.md", "docs/AEGIS_tez_taslak.md", "notes/a.txt"])
def test_check_unclassified_is_finding(source, rel, capsys):
    _write(source, {rel: "x\n"})
    _commit(source, "yeni dosya")
    assert ep.main(["check", "--repo", str(source)]) == 1
    _, err = capsys.readouterr()
    assert f"sınıfsız yol: {rel}" in err


@git_required
def test_check_uses_rev_not_worktree(source):
    _write(source, {"NOTLAR.md": "x\n"})
    _commit(source, "yeni dosya")
    assert ep.main(["check", "--repo", str(source), "--rev", "HEAD~1"]) == 0


# --------------------------------------------------------------------- verify-clone: temiz

@git_required
def test_verify_clean(clone, source, capsys):
    assert verify(clone, source) == 0
    out, err = capsys.readouterr()
    assert "temiz: bulgu yok" in out
    assert PERSONAL_EMAIL not in out + err


@git_required
def test_verify_allows_github_web_merge_and_tool_coauthors(tmp_path, source, capsys):
    clone = _make_clean_clone(
        tmp_path / "c2",
        msg2="ikinci\n\nCo-Authored-By: Claude <noreply" + "@anthropic.com>\n"
             "Co-authored-by: Cursor <cursoragent" + "@cursor.com>\n",
    )
    _git(clone, "commit", "-q", "--allow-empty", "-m", "web birlestirme",
         author=NOREPLY_A, committer="noreply" + "@github.com")
    assert verify(clone, source) == 0


@git_required
def test_verify_remote_refs_only_warning(clone, source, capsys):
    _git(clone, "update-ref", "refs/remotes/origin/main", "HEAD")
    assert verify(clone, source) == 0
    _, err = capsys.readouterr()
    assert "UYARI: uzak izleme ref'i var (1)" in err


# --------------------------------------------------------------------- verify-clone: ihlaller

def _findings(capsys):
    _, err = capsys.readouterr()
    return [line.strip() for line in err.splitlines() if line.startswith("  ")]


@git_required
def test_private_file_left_in_history(tmp_path, source, capsys):
    repo = _init(tmp_path / "c")
    _write(repo, {**PUBLIC_FILES, "STATUS.md": "durum\n"})
    _commit(repo, "ilk")
    (repo / "STATUS.md").unlink()
    _write(repo, {"aegis/core.py": "X = 2\n"})
    _commit(repo, "ikinci")
    assert verify(repo, source) == 1
    found = _findings(capsys)
    assert len(found) == 1 and found[0].startswith("private yol dal geçmişinde var: STATUS.md (2 commit")  # ekleyen ve silen


@git_required
def test_private_file_in_merged_side_branch(tmp_path, source, capsys):
    repo = _make_clean_clone(tmp_path / "c")
    _git(repo, "checkout", "-q", "-b", "yan", "HEAD~1")
    _write(repo, {"CLAUDE.md": "kurallar\n"})
    _commit(repo, "yan")
    (repo / "CLAUDE.md").unlink()
    _commit(repo, "yan sil")
    _git(repo, "checkout", "-q", "main")
    _git(repo, "merge", "-q", "--no-ff", "-m", "birlestir", "yan", author=NOREPLY_A, committer=NOREPLY_C)
    _git(repo, "branch", "-q", "-D", "yan")
    assert verify(repo, source) == 1
    found = _findings(capsys)
    assert len(found) == 1 and found[0].startswith("private yol dal geçmişinde var: CLAUDE.md")


@git_required
@pytest.mark.parametrize("role,kw", [("yazar", "author"), ("committer", "committer")])
def test_non_noreply_email(tmp_path, source, role, kw, capsys):
    repo = _init(tmp_path / "c")
    _write(repo, PUBLIC_FILES)
    _commit(repo, "ilk")
    _write(repo, {"aegis/core.py": "X = 2\n"})
    _commit(repo, "ikinci", **{kw: PERSONAL_EMAIL})
    assert verify(repo, source) == 1
    out, err = capsys.readouterr()
    found = [line.strip() for line in err.splitlines() if line.startswith("  ")]
    assert len(found) == 1
    assert found[0].startswith(f"{role} e-postası noreply değil: a***@ornek-posta.com (1 commit")
    assert PERSONAL_EMAIL not in out + err  # maskeleme


@pytest.mark.parametrize("email,ok", [
    (NOREPLY_A, True),
    ("noreply" + "@github.com", True),
    ("NoReply" + "@GitHub.com", True),
    ("@users.noreply.github.com", False),
    ("x" + "@noreply.github.com", False),
    ("t@example.com", False),
    ("noreply" + "@anthropic.com", False),
])
def test_email_is_noreply(email, ok):
    assert ep.email_is_noreply(email) is ok


@git_required
@pytest.mark.parametrize("args,expected", [
    (("branch", "yedek"), "fazladan dal: refs/heads/yedek"),
    (("tag", "v1"), "etiket var: refs/tags/v1"),
    (("update-ref", "refs/original/refs/heads/main", "HEAD"),
     "filter-branch yedeği var (eski commit'leri taşır): refs/original/refs/heads/main"),
    (("update-ref", "refs/notes/commits", "HEAD"), "beklenmeyen ref: refs/notes/commits"),
])
def test_extra_refs(clone, source, args, expected, capsys):
    _git(clone, *args)
    assert verify(clone, source) == 1
    assert _findings(capsys) == [expected]


@git_required
def test_tip_tree_extra_public_file(clone, source, capsys):
    _write(clone, {"scripts/yeni.py": "y = 1\n"})
    _commit(clone, "fazla")
    assert verify(clone, source) == 1
    assert _findings(capsys) == ["uç ağaç: yalnız klonda (kaynakta yok ya da private): scripts/yeni.py"]


@git_required
def test_tip_tree_missing_file(clone, source, capsys):
    (clone / "scripts" / "tool.py").unlink()
    _commit(clone, "eksik")
    assert verify(clone, source) == 1
    assert _findings(capsys) == ["uç ağaç: yalnız kaynakta (klonda eksik): scripts/tool.py"]


@git_required
def test_tip_tree_different_content(clone, source, capsys):
    _write(clone, {"README.md": "# baska\n"})
    _commit(clone, "farkli")
    assert verify(clone, source) == 1
    assert _findings(capsys) == ["uç ağaç: içerik ya da kip farklı: README.md"]


@git_required
def test_tip_tree_unclassified_file_in_both(clone, source, capsys):
    """Kaynakta da olan sınıfsız dosya ağaç farkı vermez ama `check` kuralına takılır."""
    for repo in (source, clone):
        _write(repo, {"NOTLAR.md": "x\n"})
        _commit(repo, "not")
    assert verify(clone, source) == 1
    assert _findings(capsys) == ["sınıfsız yol (klon ucu): NOTLAR.md"]


@git_required
def test_tip_tree_private_file_at_tip(clone, source, capsys):
    """Private dosya uçta: geçmiş, ağaç farkı ve uç denetimi üçü de yakalar."""
    _write(clone, {"CLAUDE.md": "kurallar\n"})
    _commit(clone, "private")
    assert verify(clone, source) == 1
    found = _findings(capsys)
    assert "klon ucunda private yol var: CLAUDE.md" in found
    assert "uç ağaç: yalnız klonda (kaynakta yok ya da private): CLAUDE.md" in found
    assert any(f.startswith("private yol dal geçmişinde var: CLAUDE.md") for f in found)


@git_required
@pytest.mark.parametrize("text,kind,masked_part,secret", [
    (f"iletisim: {PERSONAL_EMAIL}", "email", "a***@ornek-posta.com", PERSONAL_EMAIL),
    (f"dosya {WIN_PATH} altinda", "local_path", "Users" + "\\" + "***(len=7)", "aliveli"),
    (f"bash: {GITBASH_PATH}", "local_path", "/c/Users/***(len=7)", "aliveli"),
    (f"sunucu: {HOME_PATH}", "local_path", "/home/***(len=7)", "aliveli"),
    (f"anahtar {OPENAI_LIKE}", "api_key", f"***(len={len(OPENAI_LIKE)})", OPENAI_LIKE),
    (f"token {GH_LIKE}", "github_token", f"ghp_***(len={len(GH_LIKE)})", GH_LIKE),
])
def test_commit_message_patterns(tmp_path, source, text, kind, masked_part, secret, capsys):
    repo = _make_clean_clone(tmp_path / "c", msg2="ikinci\n\n" + text)
    assert verify(repo, source) == 1
    out, err = capsys.readouterr()
    found = [line.strip() for line in err.splitlines() if line.startswith("  ")]
    assert len(found) == 1
    assert f"[{kind}]" in found[0] and masked_part in found[0]
    assert secret not in out + err  # maskeleme


@pytest.mark.parametrize("text", [
    "Co-Authored-By: Claude <noreply" + "@anthropic.com>",
    "bkz. git" + "@github.com:org/repo.git",
    "ornek: kisi" + "@example.com",
    "@pytest.fixture ve w" + "@self.weight",
    "docs/AEGIS_Proje_Plani.md 6.3.1",
    "Users klasoru, /home dizini",
])
def test_scan_message_no_false_positive(text):
    assert ep.scan_message(text) == []


# --------------------------------------------------------------------- hata yolları

def test_check_not_a_repo(tmp_path, capsys):
    assert ep.main(["check", "--repo", str(tmp_path)]) == 2
    assert "HATA" in capsys.readouterr().err


def test_check_missing_dir(tmp_path, capsys):
    assert ep.main(["check", "--repo", str(tmp_path / "yok")]) == 2
    assert "dizin yok" in capsys.readouterr().err


@git_required
def test_check_subdir_is_not_repo_root(source, capsys):
    assert ep.main(["check", "--repo", str(source / "aegis")]) == 2
    assert "kökü değil" in capsys.readouterr().err


@git_required
def test_check_bad_rev(source, capsys):
    assert ep.main(["check", "--repo", str(source), "--rev", "yok-boyle-rev"]) == 2
    assert "rev bulunamadı" in capsys.readouterr().err


def test_git_missing(monkeypatch, source, capsys):
    monkeypatch.setattr(ep, "GIT_EXE", "git-bulunmayan-komut-xyz")
    assert ep.main(["check", "--repo", str(source)]) == 2
    assert "git bulunamadı" in capsys.readouterr().err


@git_required
def test_verify_clone_not_a_repo(tmp_path, source, capsys):
    d = tmp_path / "bos"
    d.mkdir()
    assert verify(d, source) == 2


@git_required
def test_verify_clone_missing_branch(clone, source, capsys):
    assert verify(clone, source, "--branch", "yayin") == 2
    assert "klonda dal yok" in capsys.readouterr().err


@git_required
def test_verify_clone_bad_source_rev(clone, source, capsys):
    assert verify(clone, source, "--source-rev", "yok-boyle-rev") == 2
    assert "rev bulunamadı" in capsys.readouterr().err


@git_required
def test_verify_clone_same_as_source(source, capsys):
    assert verify(source, source) == 2
    assert "kaynak depoyla aynı" in capsys.readouterr().err
