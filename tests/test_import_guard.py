"""Kopyalanmış ağaçta paketin kopyadan import edilmesi: PYTHONPATH sırası ve import koruması."""
import json
import os
import subprocess
from pathlib import Path

from aegis import variant_gate as vg


def _pkg(root: Path, name: str) -> None:
    (root / name).mkdir(parents=True)
    (root / name / "__init__.py").write_text("", encoding="utf-8")


def test_package_root_prefers_src_layout(tmp_path):
    assert vg.package_root(tmp_path) == tmp_path
    (tmp_path / "src").mkdir()
    assert vg.package_root(tmp_path) == tmp_path / "src"


def test_env_puts_package_root_first(tmp_path, monkeypatch):
    (tmp_path / "src").mkdir()
    monkeypatch.setenv("PYTHONPATH", "/runner/code")
    env = vg.isolated_pytest_env(tmp_path)
    parts = env["PYTHONPATH"].split(os.pathsep)
    assert parts == [str(tmp_path / "src"), "/runner/code"]


def test_env_without_previous_pythonpath(tmp_path, monkeypatch):
    monkeypatch.delenv("PYTHONPATH", raising=False)
    assert vg.isolated_pytest_env(tmp_path)["PYTHONPATH"] == str(tmp_path)


def test_top_level_packages_skip_tests_and_docs(tmp_path):
    for name in ("jinja2", "tests", "docs", "examples", "_vendor"):
        _pkg(tmp_path / "src", name)
    (tmp_path / "src" / "notapkg").mkdir()
    assert vg.top_level_packages(tmp_path) == ["jinja2"]


def _fake_venv(project: Path) -> None:
    py = project / ".venv" / "bin" / "python"
    py.parent.mkdir(parents=True)
    py.write_text("", encoding="utf-8")


def _probe_returns(monkeypatch, origins):
    def fake_run(*args, **kwargs):
        return subprocess.CompletedProcess(args[0], 0, stdout=json.dumps(origins) + "\n", stderr="")
    monkeypatch.setattr(vg.subprocess, "run", fake_run)


def test_guard_flags_package_loaded_from_original_tree(tmp_path, monkeypatch):
    copy = tmp_path / "copy"
    _pkg(copy / "src", "jinja2")
    _fake_venv(copy)
    original = tmp_path / "vulnerable" / "src" / "jinja2" / "__init__.py"
    _probe_returns(monkeypatch, {"jinja2": str(original)})
    problems = vg.foreign_imports(copy)
    assert len(problems) == 1 and "jinja2" in problems[0]


def test_guard_passes_when_loaded_from_copy(tmp_path, monkeypatch):
    copy = tmp_path / "copy"
    _pkg(copy / "src", "jinja2")
    _fake_venv(copy)
    _probe_returns(monkeypatch, {"jinja2": str(copy / "src" / "jinja2" / "__init__.py")})
    assert vg.foreign_imports(copy) == []


def test_guard_ignores_import_errors_and_reports_missing_venv(tmp_path, monkeypatch):
    copy = tmp_path / "copy"
    _pkg(copy, "pkg")
    assert vg.foreign_imports(copy)[0].startswith("venv python yok")
    _fake_venv(copy)
    _probe_returns(monkeypatch, {"pkg": "ERROR: ImportError"})
    assert vg.foreign_imports(copy) == []
