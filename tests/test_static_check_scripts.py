"""run_static_check.py ve import_static_check.py: Semgrep yerine sahte koşucu ile."""
import copy
import hashlib
import importlib.util
import shutil
from pathlib import Path

import pytest

from aegis import db

ROOT = Path(__file__).resolve().parents[1]


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


run = _load("run_static_check")
imp = _load("import_static_check")

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git yok")

DIFF = ("--- a/pkg/a.py\n+++ b/pkg/a.py\n@@ -1,2 +1,3 @@\n import os\n+import shlex\n"
        " os.system(x)\n")
RULESETS = [{"name": "p/python", "file": "python.yml", "sha256": "1" * 64},
            {"name": "p/security-audit", "file": "security-audit.yml", "sha256": "2" * 64}]


def _tool():
    digest = run.rules_digest(RULESETS)
    return {"semgrep_version": "1.0.0", "rulesets": RULESETS, "rules_digest": digest,
            "oracle_version": run.oracle_version("1.0.0", digest)}


def _fake_semgrep(extra_in_patched=None):
    """Her dosyada 'os.system(x)' için bir ERROR bulgusu; yamalıda isteğe bağlı ek bulgu."""
    def fake(semgrep, rule_files, tree, files, timeout):
        results = []
        for f in files:
            data = (tree / f).read_bytes()
            snippets = [("r.os-system", "ERROR", b"os.system(x)")]
            if extra_in_patched and tree.name == "patched":
                snippets.append(extra_in_patched)
            for rule, sev, snip in snippets:
                pos = data.find(snip)
                if pos < 0:
                    continue
                line = data[:pos].count(b"\n") + 1
                results.append({"check_id": rule, "path": f,
                                "start": {"line": line, "offset": pos},
                                "end": {"line": line, "offset": pos + len(snip)},
                                "extra": {"severity": sev}})
        return {"results": results, "errors": [], "paths": {"scanned": list(files)}}, 0, ""
    return fake


def _tree(tmp_path):
    src = tmp_path / "ws" / "vulnerable"
    (src / "pkg").mkdir(parents=True)
    (src / "pkg" / "a.py").write_bytes(b"import os\nos.system(x)\n")
    return src


def _check(tmp_path, diff=DIFF, expected_sha=None, gid=7, kind="llm"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    p = tmp_path / "7.diff"
    p.write_bytes(diff.encode())
    return run.check_one(label=str(gid), kind=kind, cve_id="CVE-1", generation_id=gid,
                         src=_tree(tmp_path), diff_path=p, expected_sha=expected_sha,
                         tool=_tool(), semgrep="semgrep", rule_files=[], timeout=10)


def test_shifted_existing_finding_is_clean(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "run_semgrep", _fake_semgrep())
    rec = _check(tmp_path)
    assert rec["apply_ok"] is True and rec["scanned_files"] == ["pkg/a.py"]
    assert rec["vulnerable"]["findings"][0]["start_line"] == 2
    assert rec["patched"]["findings"][0]["start_line"] == 3
    assert rec["decision"] == "clean" and rec["new_findings"] == []
    assert rec["diff_sha256"] == hashlib.sha256(DIFF.encode()).hexdigest()


def test_new_error_finding_is_new_critical(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "run_semgrep", _fake_semgrep(("r.shlex", "ERROR", b"import shlex")))
    rec = _check(tmp_path)
    assert rec["decision"] == "new_critical" and rec["n_new_critical"] == 1


def test_sha_mismatch_and_apply_failure_are_infra_error(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "run_semgrep", _fake_semgrep())
    rec = _check(tmp_path / "a", expected_sha="0" * 64)
    assert rec["decision"] == "infra_error" and rec["vulnerable"] is None
    rec = _check(tmp_path / "b", diff=DIFF.replace(" os.system(x)", " os.popen(x)"))
    assert rec["decision"] == "infra_error" and rec["apply_ok"] is False


def _mem(diff=DIFF, vuln_id="CVE-1"):
    conn = db.connect(":memory:")
    exp = db.get_or_create_experiment(conn, "t", git_commit="abc")
    gid = db.log_generation(conn, experiment_id=exp, vuln_id=vuln_id, model="m",
                            provider="p", prompt_version="1", patch_diff=diff)
    return conn, gid


def test_import_writes_once_and_rejects_gold_and_tampering(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "run_semgrep", _fake_semgrep())
    conn, gid = _mem()
    rec = _check(tmp_path, gid=gid)
    assert imp.import_record(conn, rec) == 1
    assert imp.import_record(conn, rec) == 0
    rows = conn.execute("SELECT oracle_kind, decision, variant_id, variant_set, apply_ok,"
                        " oracle_version FROM evaluations").fetchall()
    assert [tuple(r) for r in rows] == [("static", "clean", None, None, 1, rec["oracle_version"])]

    gold = dict(rec, generation_id=None, kind="gold", label="gold_CVE-1")
    with pytest.raises(ValueError, match="generation_id"):
        imp.import_record(conn, gold)

    forged = copy.deepcopy(rec)
    forged["decision"] = "new_critical"
    with pytest.raises(ValueError, match="yeniden"):
        imp.import_record(conn, forged)
    with pytest.raises(ValueError, match="oracle_version"):
        imp.import_record(conn, dict(rec, oracle_version="semgrep-9/x"))
    with pytest.raises(ValueError, match="kural"):
        imp.import_record(conn, dict(rec, rulesets=RULESETS[:1]))


def test_import_checks_generation_and_diff(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "run_semgrep", _fake_semgrep())
    conn, gid = _mem(vuln_id="CVE-2")
    with pytest.raises(ValueError, match="CVE-2"):
        imp.import_record(conn, _check(tmp_path / "a", gid=gid))
    conn, gid = _mem(diff=DIFF + "\n")
    with pytest.raises(ValueError, match="sha256"):
        imp.import_record(conn, _check(tmp_path / "b", gid=gid))
    with pytest.raises(ValueError, match="generations.id"):
        imp.import_record(conn, _check(tmp_path / "c", gid=gid + 100))


def test_infra_error_record_imports_as_infra_error(tmp_path, monkeypatch):
    monkeypatch.setattr(run, "run_semgrep", lambda *a, **k: (None, 2, "boom"))
    conn, gid = _mem()
    rec = _check(tmp_path, gid=gid)
    assert rec["decision"] == "infra_error"
    assert imp.import_record(conn, rec) == 1


def test_rules_must_be_the_decided_sets():
    with pytest.raises(SystemExit):
        run.parse_rules(["p/python=a.yml"])
    with pytest.raises(SystemExit):
        run.parse_rules(["p/python=a.yml", "p/ci=b.yml"])
    assert len(run.parse_rules(["p/security-audit=b.yml", "p/python=a.yml"])) == 2


def test_gold_list_comes_from_controls_tsv():
    cves = run.gold_cves(ROOT / "data" / "results" / "patch_variants_controls.tsv")
    assert len(cves) == 15


def test_rule_count_detects_empty_rule_file():
    assert run.count_rules(b"") == 0
    assert run.count_rules(b"rules: []\n") == 0
    yml = b"rules:\n- id: a.b\n  pattern: eval(...)\n  severity: ERROR\n  - id: c\n"
    assert run.count_rules(yml) == 2
    assert run.count_rules(b'{"rules": [{"id": "a", "metadata": {"id": 1}}, {"id": "b"}]}') == 2
    assert run.count_rules(b'{"rules": []}') == 0
