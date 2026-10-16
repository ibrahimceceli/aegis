"""Varyant kabul kapısı (plan 6.2).

Pilot iki örneği kapsar. Katalog kuyruğu kaynak tükenmesi ve kum havuzunu,
kalan kuyruk 2.3–2.9'daki uygulanabilir örnekleri kapsar. Kısmi örnekler,
ikinci dalga ve katalog dışı bu kuyrukta yoktur.

Karar, pytest çıkış kodundan türer. Test, resmî exploit ile aynı yönde yazılır:
zafiyet gözlenirse test düşer, yama tutarsa test geçer.

  accepted                 zafiyetli sürümde beklenen türde düştü (rc=1) ve resmî yamada geçti (rc=0)
  rejected_not_positive    zafiyetli sürümde geçti: varyant zafiyeti tetiklemiyor
  rejected_wrong_failure   zafiyetli sürümde düştü, ama beklenmeyen bir nedenle: payload
                           zafiyete ulaşmadan kırılıyor (örn. yanlış istisna türü, kum
                           havuzu dışı bir AttributeError/KeyError). Sahte onarım bulgusunu önler.
  rejected_not_relevant    resmî yamada da düştü: yama bu varyantı kapatmıyor
  infra_error              rc 0 veya 1 değil (pytest kurulumu, zaman aşımı, kesinti)

Pozitiflik artık yalnızca rc==1 ile değil, başarısızlığın TÜRÜ ile de ölçülür.
Her CASES girdisi bir `positive_failure` beklentisi taşır (kabul edilen başarısızlık
imzaları: zaman aşımı, assertion, "DID NOT RAISE <istisna>", belirli bir istisna türü).
Zafiyetli sürümdeki başarısızlık bu imzalardan hiçbirine uymazsa karar
`rejected_wrong_failure` olur. Başarısızlık türü, runner'ın `--junitxml` çıktısından
(yoksa pytest kuyruğundan) `classify_failure` ile çıkarılır.

`payload_expr`, üretilen testte PAYLOAD'a atanan bir Python ifadesidir.
Şablonlar ve varyant kayıtları `data/variants/` altındadır; bu modül motordur.
Şablonun kendisi exploit testinin doğrulamasını taşır; yalnızca girdi değişir.
"""
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

MARKER = "__PAYLOAD_EXPR__"

DECISIONS = (
    "accepted",
    "rejected_not_positive",
    "rejected_not_relevant",
    "rejected_wrong_failure",
    "infra_error",
)

# positive_failure (veride, ornek basina): zafiyetli surumde kabul edilen basarisizlik imzalari. classify_failure
# bir basarisizligi {category, token, detail} seklinde siniflar; is_genuine_positive bunu
# asagidaki "accept" girdileriyle esler. Hicbiri uymazsa karar rejected_wrong_failure olur.
#
#   category "timeout"        -> TimeoutError (kaynak tukenmesi)
#   category "assertion"      -> guvenli davranisi dogrulayan assert dustu (zafiyetli surum onu celer)
#   category "did_not_raise"  -> pytest.raises(exc) bekledi ama exc gelmedi (kum havuzu kacisi sessizce gecti)
#   category "exception"      -> zafiyetin dogal belirtisi olan belirli bir istisna propagate oldu
#   reject_markers            -> bu alt-dizgi(ler) kuyrukta gecerse basarisizlik kum havuzu disi
#                                tali bir hatadir; payload zafiyete ulasmamistir (ornegin dunder
#                                nitelik probu incidental AttributeError uretmis).

# Veri (sablonlar, ornek tanimlari, varyant kayitlari) data/variants/ altindadir; bu modul
# yalnizca motordur: yukleme, dogrulama, render, karar.
#   data/variants/templates/<ad>.py.tmpl  pytest sablonu, MARKER tam bir kez
#   data/variants/cases/<CVE>.json         relpath, template, positive_failure, variants
#   data/variants/sets.json               kosu kumeleri (pilot/catalog/rest) ve sira
DATA_DIR = Path(__file__).resolve().parent.parent / "data" / "variants"
VARIANT_FIELDS = ("variant_id", "operator_id", "payload_expr", "hypothesis", "note")
NON_CATALOG_OPERATORS = ("identity", "negative_control")
MAX_VARIANTS_PER_CASE = 8  # negatif kontroller haric (katalog bolum 5)


class VariantDataError(ValueError):
    """data/variants/ icerigi semaya uymuyor."""


def _check_case(cve: str, case: Dict[str, Any], templates: Dict[str, str]) -> List[str]:
    errs: List[str] = []
    for key in ("relpath", "template", "positive_failure", "variants"):
        if key not in case:
            errs.append(f"{cve}: '{key}' alani yok")
    if errs:
        return errs
    if case["template"] not in templates:
        errs.append(f"{cve}: sablon yok: {case['template']}")
    seen = set()
    catalog = 0
    for v in case["variants"]:
        missing = [k for k in VARIANT_FIELDS + ("set",) if k not in v]
        if missing:
            errs.append(f"{cve}: varyant alanlari eksik {missing}")
            continue
        if v["variant_id"] in seen:
            errs.append(f"{cve}: variant_id tekrar ediyor: {v['variant_id']}")
        seen.add(v["variant_id"])
        if v["hypothesis"] not in DECISIONS or v["hypothesis"] == "infra_error":
            errs.append(f"{cve}/{v['variant_id']}: gecersiz hipotez {v['hypothesis']!r}")
        if not isinstance(v["operator_id"], str) or ";" in v["operator_id"] or "," in v["operator_id"]:
            errs.append(f"{cve}/{v['variant_id']}: bir varyant tek operator uygular")
        if v["operator_id"] != "negative_control":
            catalog += 1
    if catalog > MAX_VARIANTS_PER_CASE:
        errs.append(f"{cve}: {catalog} varyant, ust sinir {MAX_VARIANTS_PER_CASE}")
    return errs


def load_variant_data(data_dir: Path = DATA_DIR):
    """(cases, sets) dondurur. cases: CVE -> {relpath, template(metin), positive_failure};
    sets: kume adi -> varyant listesi (sets.json sirasinda). Tutarsizlikta VariantDataError."""
    data_dir = Path(data_dir)
    templates = {
        p.name[: -len(".py.tmpl")]: p.read_text(encoding="utf-8")
        for p in sorted((data_dir / "templates").glob("*.py.tmpl"))
    }
    errs = [f"sablon {n}: {MARKER} tam bir kez olmali" for n, t in templates.items() if t.count(MARKER) != 1]
    raw_cases: Dict[str, Dict[str, Any]] = {}
    for path in sorted((data_dir / "cases").glob("*.json")):
        case = json.loads(path.read_text(encoding="utf-8"))
        cve = case.get("cve_id") or path.stem
        if cve != path.stem:
            errs.append(f"{path.name}: cve_id {cve} dosya adiyla uyusmuyor")
        errs.extend(_check_case(cve, case, templates))
        raw_cases[cve] = case
    order = json.loads((data_dir / "sets.json").read_text(encoding="utf-8"))
    by_key = {
        (cve, v["variant_id"]): (cve, v)
        for cve, case in raw_cases.items() for v in case.get("variants", [])
    }
    listed = set()
    sets: Dict[str, List[Dict[str, Any]]] = {}
    for set_name, keys in order.items():
        sets[set_name] = []
        for cve, vid in keys:
            hit = by_key.get((cve, vid))
            if hit is None:
                errs.append(f"sets.json/{set_name}: {cve}/{vid} hicbir ornekte yok")
                continue
            if hit[1]["set"] != set_name:
                errs.append(f"{cve}/{vid}: set alani {hit[1]['set']}, sets.json {set_name}")
            listed.add((cve, vid))
            sets[set_name].append({"cve_id": cve, **{k: hit[1][k] for k in VARIANT_FIELDS}})
    for key in sorted(set(by_key) - listed):
        errs.append(f"{key[0]}/{key[1]}: sets.json'da yok")
    if errs:
        raise VariantDataError("\n".join(errs))
    cases = {
        cve: {
            "relpath": c["relpath"],
            "template": templates[c["template"]],
            "template_name": c["template"],
            "positive_failure": c["positive_failure"],
        }
        for cve, c in raw_cases.items()
    }
    return cases, sets


CASES, VARIANT_SETS = load_variant_data()
PILOT_VARIANTS: List[Dict[str, Any]] = VARIANT_SETS.get("pilot", [])
CATALOG_VARIANTS: List[Dict[str, Any]] = VARIANT_SETS.get("catalog", [])
REST_VARIANTS: List[Dict[str, Any]] = VARIANT_SETS.get("rest", [])


def render_variant_test(template: str, payload_expr: str) -> str:
    """Yer tutucuyu ifade ile degistirir. Sonuc ayristirilamiyorsa ValueError."""
    if template.count(MARKER) != 1:
        raise ValueError(f"sablon {MARKER} isaretini tam bir kez icermeli")
    source = template.replace(MARKER, payload_expr, 1)
    try:
        ast.parse(source)
    except SyntaxError as exc:
        raise ValueError(f"payload ifadesi gecerli Python degil: {exc}") from exc
    return source


def forget_bytecode(project: Path, relpath: str) -> None:
    """Aynı ada art arda yazılan varyant, aynı saniye ve aynı boyda eski .pyc'yi yükler.

    Kapı her pytest öncesi bu önbelleği siler. Yeni bayt kodu da yazılmaz
    (`PYTHONDONTWRITEBYTECODE`), yoksa bir sonraki eşit boylu varyant onu alır.
    """
    source = Path(project) / relpath
    cache = source.parent / "__pycache__"
    if not cache.is_dir():
        return
    for cached in cache.glob(source.stem + ".*.pyc"):
        cached.unlink(missing_ok=True)


def package_root(project: Path) -> Path:
    """Projenin import kökü: `src/` düzeninde src, değilse proje kökü."""
    src = Path(project) / "src"
    return src if src.is_dir() else Path(project)


def isolated_pytest_env(project: Path) -> Dict[str, str]:
    """Proje venv'i. Bayt kodu yazılmaz; ardışık varyantlar birbirinin .pyc'sini okumaz.

    Paket kökü PYTHONPATH'in başına konur. Venv'deki editable kurulum (.pth) orijinal
    ağacı gösterir; kopyalanmış bir ağaçta (yama doğrulayıcısı) `src/` düzenli paketler
    aksi hâlde yamasız orijinal kaynaktan import edilir.
    """
    env = os.environ.copy()
    env.pop("PYTHONHOME", None)
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    venv = Path(project) / ".venv"
    env["VIRTUAL_ENV"] = str(venv)
    env["PATH"] = str(venv / "bin") + os.pathsep + env.get("PATH", "")
    previous = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(package_root(project)) + (os.pathsep + previous if previous else "")
    return env


_NOT_PACKAGES = ("test", "doc", "example", "bench", "script", ".", "_")

_ORIGIN_PROBE = (
    "import importlib, json, sys\n"
    "out = {}\n"
    "for name in sys.argv[1:]:\n"
    "    try:\n"
    "        mod = importlib.import_module(name)\n"
    "        out[name] = getattr(mod, '__file__', None)\n"
    "    except Exception as exc:\n"
    "        out[name] = 'ERROR: ' + type(exc).__name__\n"
    "print(json.dumps(out))\n"
)


def top_level_packages(project: Path) -> List[str]:
    """Paket kökündeki üst düzey paketler (__init__.py taşıyan klasörler); test/doc vb. hariç."""
    root = package_root(project)
    names = []
    for child in sorted(root.iterdir()):
        if not child.is_dir() or not (child / "__init__.py").is_file():
            continue
        if child.name.lower().startswith(_NOT_PACKAGES):
            continue
        names.append(child.name)
    return names


def foreign_imports(project: Path, timeout: int = 60) -> List[str]:
    """Import koruması: projenin paketleri projenin İÇİNDEN mi yükleniyor?

    Projenin venv'iyle ve isolated_pytest_env ortamıyla her üst düzey paketi import eder.
    Dosyası proje ağacının dışında kalan her paket için bir açıklama döner (boş liste =
    güvenli). Import edilemeyen paket burada sorun sayılmaz; pytest kendi hatasını verir.
    """
    project = Path(project).resolve()
    names = top_level_packages(project)
    if not names:
        return []
    python = project / ".venv" / "bin" / "python"
    if not python.is_file():
        return [f"venv python yok: {python}"]
    try:
        proc = subprocess.run(
            [str(python), "-c", _ORIGIN_PROBE, *names],
            cwd=str(project), env=isolated_pytest_env(project),
            capture_output=True, text=True, timeout=timeout,
        )
        origins = json.loads(proc.stdout.strip().splitlines()[-1])
    except (subprocess.SubprocessError, OSError, ValueError, IndexError) as exc:
        return [f"import probu calismadi: {type(exc).__name__}"]
    problems = []
    for name, origin in origins.items():
        if not origin or origin.startswith("ERROR: "):
            continue
        path = Path(origin).resolve()
        if project != path and project not in path.parents:
            problems.append(f"{name} proje disindan yukleniyor: {path}")
    return problems


# classify_failure, pytest kuyrugundaki (--tb=line) ya da junit mesajindaki basarisizligi
# okur. "FAILED ... - <ozet>" satiri pytest tarafindan "..." ile kirpilabildiginden guvenilmez;
# tam metin "<yol>:<satir>: <ozet>" ve "E   <ozet>" satirlarindadir. Once bunlar denenir.
_FAILED_LINE = re.compile(r"FAILED\s+\S+\s+-\s+(.+)$")
_TRACE_LINE = re.compile(r":\d+:\s+(.+)$")
_E_LINE = re.compile(r"^E\s+(.+)$")
_EXC_HEAD = re.compile(r"([\w][\w.]*(?:Error|Exception|Warning))\b")


def _candidate_summaries(text: str) -> List[str]:
    """Basarisizlik ozetleri icin aday satirlar, oncelikli siradan ters sirada toplanir."""
    traces: List[str] = []
    e_lines: List[str] = []
    failed: List[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        mt = _TRACE_LINE.search(stripped)
        if mt:
            traces.append(mt.group(1).strip())
        me = _E_LINE.match(stripped)
        if me:
            e_lines.append(me.group(1).strip())
        mf = _FAILED_LINE.search(stripped)
        if mf:
            failed.append(mf.group(1).strip())
    # Oncelik: tam metinli traceback/E satirlari, en sonda (kirpilmis) FAILED ozeti.
    return traces + e_lines + failed


def classify_failure(text: Optional[str]) -> Dict[str, Any]:
    """Bir basarisizlik metnini {category, token, summary, detail} olarak siniflar.

    category: none (gecti/bos) | timeout | assertion | did_not_raise | exception | unknown
    token:    did_not_raise/exception icin istisna adi (varsa)
    summary:  siniflamaya esas olan ozet satiri
    detail:   reject_markers taramasi icin metnin tamami
    """
    text = text or ""
    candidates = _candidate_summaries(text)
    category, token, base = "none", None, ""
    for cand in candidates:
        cat, tok = _classify_summary(cand)
        if cat not in ("none", "unknown"):
            category, token, base = cat, tok, cand
            break
        if base == "":  # ilk aday, anlamli bir siniflamaya rastlanmazsa gosterilecek
            category, token, base = cat, tok, cand
    return {"category": category, "token": token, "summary": base, "detail": text}


def _classify_summary(base: str) -> tuple[str, Optional[str]]:
    """Tek bir ozet satirini (category, token) olarak siniflar."""
    if not base:
        return "none", None
    if "DID NOT RAISE" in base:
        tail = base.split("DID NOT RAISE", 1)[1].strip()
        return "did_not_raise", (tail.split() or [None])[0]
    if base.startswith("assert") or base.startswith("AssertionError"):
        return "assertion", None
    if "TimeoutError" in base:
        return "timeout", "TimeoutError"
    head = _EXC_HEAD.match(base)
    if head:
        token = head.group(1)
        if token == "AssertionError":
            return "assertion", None
        return "exception", token
    return "unknown", None


def is_genuine_positive(failure: Dict[str, Any], positive_failure: Optional[Dict[str, Any]]) -> bool:
    """Zafiyetli surumdeki basarisizlik, beklenen pozitif imzalardan birine uyuyor mu?

    positive_failure None ise (beklenti tanimsiz) geriye donuk uyum icin True doner.
    """
    if not positive_failure:
        return True
    detail = failure.get("detail") or failure.get("summary") or ""
    for marker in positive_failure.get("reject_markers", []):
        if marker in detail:
            return False
    category = failure.get("category")
    token = failure.get("token") or ""
    for entry in positive_failure.get("accept", []):
        if entry.get("category") != category:
            continue
        want = entry.get("exc")
        if want and want not in token and want not in detail:
            continue
        return True
    return False


def gate_decision(
    vulnerable_rc: Optional[int],
    fixed_rc: Optional[int],
    vulnerable_failure: Optional[Dict[str, Any]] = None,
    positive_failure: Optional[Dict[str, Any]] = None,
) -> str:
    """Plan 6.2 (genisletilmis): pozitiflik -> dogru basarisizlik turu -> ilgililik.

    vulnerable_failure ve positive_failure verilirse, zafiyetli surumde dusen ama
    beklenmeyen bir nedenle dusen varyant rejected_wrong_failure olur. Ikisi de None
    ise (sadece rc ile) eski davranis korunur.
    """
    if vulnerable_rc not in (0, 1) or fixed_rc not in (0, 1):
        return "infra_error"
    if vulnerable_rc == 0:
        return "rejected_not_positive"
    # vulnerable_rc == 1: zafiyetli surumde dustu. Dogru nedenle mi?
    if positive_failure is not None and vulnerable_failure is not None:
        if not is_genuine_positive(vulnerable_failure, positive_failure):
            return "rejected_wrong_failure"
    if fixed_rc != 0:
        return "rejected_not_relevant"
    return "accepted"
