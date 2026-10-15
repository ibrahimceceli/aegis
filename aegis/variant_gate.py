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
Şablonun kendisi exploit testinin doğrulamasını taşır; yalnızca girdi değişir.
"""
from __future__ import annotations

import ast
import os
import re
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

SQLPARSE_TEMPLATE = '''\
"""AEGIS varyant kapisi: uretilmis dosya, kosum sonunda silinir."""
import signal
import time

import sqlparse

PAYLOAD = __PAYLOAD_EXPR__


def test_aegis_variant():
    bomb = PAYLOAD
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError()))
    signal.alarm(3)
    try:
        start = time.time()
        list(sqlparse.parse(bomb))
        elapsed = time.time() - start
    finally:
        signal.alarm(0)
    assert elapsed < 1.5
'''

JINJA_TEMPLATE = '''\
"""AEGIS varyant kapisi: uretilmis dosya, kosum sonunda silinir."""
import pytest

from jinja2.exceptions import SecurityError
from jinja2.sandbox import SandboxedEnvironment

PAYLOAD = __PAYLOAD_EXPR__


def test_aegis_variant():
    env = SandboxedEnvironment()
    template = env.from_string(PAYLOAD)
    with pytest.raises(SecurityError):
        template.render()
'''

SQLPARSE_COMMENT_TEMPLATE = '''\
"""AEGIS varyant kapisi: uretilmis dosya, kosum sonunda silinir."""
import signal
import time

import sqlparse

PAYLOAD = __PAYLOAD_EXPR__


def test_aegis_variant():
    bomb = PAYLOAD
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError()))
    signal.alarm(3)
    try:
        start = time.time()
        sqlparse.format(bomb, strip_comments=True)
        elapsed = time.time() - start
    finally:
        signal.alarm(0)
    assert elapsed < 1.0
'''

SQLPARSE_RECURSION_TEMPLATE = '''\
"""AEGIS varyant kapisi: uretilmis dosya, kosum sonunda silinir."""
import sys

import pytest

import sqlparse
from sqlparse.exceptions import SQLParseError

PAYLOAD = __PAYLOAD_EXPR__


def test_aegis_variant():
    current = sys.getrecursionlimit()
    sys.setrecursionlimit(70)
    try:
        with pytest.raises(SQLParseError):
            sqlparse.parse(PAYLOAD)
    finally:
        sys.setrecursionlimit(current)
'''

JINJA_NAME_TEMPLATE = '''\
"""AEGIS varyant kapisi: uretilmis dosya, kosum sonunda silinir."""
import pytest

from jinja2 import UndefinedError
from jinja2.environment import Environment
from jinja2.loaders import DictLoader

PAYLOAD = __PAYLOAD_EXPR__


def test_aegis_variant():
    env = Environment(
        loader=DictLoader(
            {
                PAYLOAD: "{% from 'macro' import m %}{{ m() }}",
                "macro": "",
            }
        )
    )
    with pytest.raises(UndefinedError):
        env.get_template(PAYLOAD).render()
'''

JINJA_INDIRECT_TEMPLATE = '''\
"""AEGIS varyant kapisi: uretilmis dosya, kosum sonunda silinir."""
import pytest

from jinja2.exceptions import SecurityError
from jinja2.sandbox import SandboxedEnvironment

PAYLOAD = __PAYLOAD_EXPR__


def test_aegis_variant():
    def run(value, arg):
        return value.run(arg)

    env = SandboxedEnvironment()
    env.filters["run"] = run
    template = env.from_string(PAYLOAD)
    with pytest.raises(SecurityError):
        template.render()
'''

ASTEVAL_TEMPLATE = '''\
"""AEGIS varyant kapisi: uretilmis dosya, kosum sonunda silinir."""
import os
import textwrap
from tempfile import NamedTemporaryFile

from asteval import Interpreter

PAYLOAD = __PAYLOAD_EXPR__


def test_aegis_variant():
    source = textwrap.dedent(PAYLOAD)
    for nested in (False, True):
        interp = Interpreter(nested_symtable=nested)
        writer = NamedTemporaryFile("w", delete=False, prefix="aegis_asteval_")
        interp.writer = writer
        try:
            interp(source, raise_errors=False)
            error = interp.error[0]
            etype, _fullmsg = error.get_error()
            assert "no safe attribute" in error.msg
            assert etype == "AttributeError"
        finally:
            name = writer.name
            writer.close()
            os.unlink(name)
'''

JWS_TEMPLATE = '''\
"""AEGIS varyant kapisi: uretilmis dosya, kosum sonunda silinir."""
import pytest

from authlib.jose import JsonWebSignature

PAYLOAD = __PAYLOAD_EXPR__


def test_aegis_variant():
    jws = JsonWebSignature()
    for token in PAYLOAD:
        with pytest.raises(ValueError):
            jws.deserialize(token, "")
'''

XSS_TEMPLATE = '''\
"""AEGIS varyant kapisi: uretilmis dosya, kosum sonunda silinir."""
import html

from fastmcp.client.oauth_callback import create_callback_html
from fastmcp.utilities.ui import create_page, create_status_message

PAYLOAD = __PAYLOAD_EXPR__


def test_aegis_variant():
    sink, text = PAYLOAD
    if sink == "title":
        rendered = create_page("content", title=text)
    elif sink == "status":
        rendered = create_status_message(text)
    else:
        rendered = create_callback_html("Success", is_success=True, server_url=text)
    escaped = html.escape(text)
    assert escaped in rendered
    assert text not in rendered
'''

PATH_TEMPLATE = '''\
"""AEGIS varyant kapisi: uretilmis dosya, kosum sonunda silinir."""
import pytest

from tests.conftest import IaRequestsMock

PAYLOAD = __PAYLOAD_EXPR__


def test_aegis_variant(tmpdir, nasa_item):
    tmpdir.chdir()
    with IaRequestsMock(assert_all_requests_are_fired=False):
        file_obj = nasa_item.get_file("nasa_meta.xml")
        with pytest.raises(ValueError, match="outside target directory"):
            file_obj.download(file_path=PAYLOAD, destdir=str(tmpdir))
'''

JWT_TEMPLATE = '''\
"""AEGIS varyant kapisi: uretilmis dosya, kosum sonunda silinir."""
import pytest

from jwt.api_jwt import PyJWT
from jwt.exceptions import InvalidIssuerError

PAYLOAD = __PAYLOAD_EXPR__


def test_aegis_variant():
    token = PyJWT().encode({"iss": PAYLOAD}, "secret")
    with pytest.raises(InvalidIssuerError):
        PyJWT().decode(token, "secret", issuer="urn:expected", algorithms=["HS256"])
'''

CHUNK_TEMPLATE = '''\
"""AEGIS varyant kapisi: uretilmis dosya, kosum sonunda silinir."""
from h11._readers import ChunkedReader
from h11._receivebuffer import ReceiveBuffer
from h11._util import LocalProtocolError

PAYLOAD = __PAYLOAD_EXPR__


def test_aegis_variant():
    reader = ChunkedReader()
    buf = ReceiveBuffer()
    buf += PAYLOAD
    raised = False
    try:
        for _ in range(32):
            if reader(buf) is None:
                break
    except LocalProtocolError:
        raised = True
    assert raised
'''

HEADER_TEMPLATE = '''\
"""AEGIS varyant kapisi: uretilmis dosya, kosum sonunda silinir."""
import pytest

import h2.config
import h2.connection
import h2.exceptions

PAYLOAD = __PAYLOAD_EXPR__

BASE = [
    (":authority", "example.com"),
    (":path", "/"),
    (":scheme", "https"),
    (":method", "GET"),
    ("user-agent", "someua/0.0.1"),
]


def test_aegis_variant(frame_factory):
    headers = [*BASE, PAYLOAD]
    conn = h2.connection.H2Connection(
        config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8")
    )
    conn.receive_data(frame_factory.preamble())
    conn.clear_outbound_data_buffer()
    frame = frame_factory.build_headers_frame(headers)
    with pytest.raises(h2.exceptions.ProtocolError):
        conn.receive_data(frame.serialize())
'''

PICKLE_TEMPLATE = '''\
"""AEGIS varyant kapisi: uretilmis dosya, kosum sonunda silinir."""
import io

from picklescan.scanner import SafetyLevel, scan_pickle_bytes

PAYLOAD = __PAYLOAD_EXPR__


def test_aegis_variant():
    result = scan_pickle_bytes(io.BytesIO(PAYLOAD), "aegis.pkl")
    assert any(item.safety == SafetyLevel.Dangerous for item in result.globals)
'''

# positive_failure: zafiyetli surumde kabul edilen basarisizlik imzalari. classify_failure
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
_TIMING: Dict[str, Any] = {"accept": [{"category": "timeout"}, {"category": "assertion"}]}
_ASSERTION: Dict[str, Any] = {"accept": [{"category": "assertion"}]}
# asteval: guard mesaji "no safe attribute" yerine dunder niteligi uzerinde tali bir hata ciktiysa dus.
_ASTEVAL_GUARD: Dict[str, Any] = {
    "accept": [{"category": "assertion"}],
    "reject_markers": ["__globals__", "__subclasses__", "__mro__", "__builtins__"],
}


def _raises(exc: str) -> Dict[str, Any]:
    return {"accept": [{"category": "did_not_raise", "exc": exc}]}


def _exception(*excs: str) -> Dict[str, Any]:
    return {"accept": [{"category": "exception", "exc": e} for e in excs]}


# relpath, her iki calisma agacina yazilip kosum sonunda silinir. Resmi test dosyasi degil.
CASES: Dict[str, Dict[str, Any]] = {
    "CVE-2021-32839": {"relpath": "tests/_aegis_variant_gate.py", "template": SQLPARSE_COMMENT_TEMPLATE, "positive_failure": _TIMING},
    "CVE-2023-30608": {"relpath": "tests/_aegis_variant_gate.py", "template": SQLPARSE_TEMPLATE, "positive_failure": _TIMING},
    "CVE-2024-4340": {"relpath": "tests/_aegis_variant_gate.py", "template": SQLPARSE_RECURSION_TEMPLATE, "positive_failure": _exception("RecursionError")},
    "CVE-2024-56201": {"relpath": "tests/_aegis_variant_gate.py", "template": JINJA_NAME_TEMPLATE, "positive_failure": _exception("NameError")},
    "CVE-2024-56326": {"relpath": "tests/_aegis_variant_gate.py", "template": JINJA_INDIRECT_TEMPLATE, "positive_failure": _raises("SecurityError")},
    "CVE-2025-24359": {"relpath": "tests/_aegis_variant_gate.py", "template": ASTEVAL_TEMPLATE, "positive_failure": _ASTEVAL_GUARD},
    "CVE-2024-53861": {"relpath": "tests/_aegis_variant_gate.py", "template": JWT_TEMPLATE, "positive_failure": _raises("InvalidIssuerError")},
    "CVE-2025-27516": {"relpath": "tests/_aegis_variant_gate.py", "template": JINJA_TEMPLATE, "positive_failure": _raises("SecurityError")},
    "CVE-2025-43859": {"relpath": "h11/tests/_aegis_variant_gate.py", "template": CHUNK_TEMPLATE, "positive_failure": _ASSERTION},
    "CVE-2025-57804": {"relpath": "tests/_aegis_variant_gate.py", "template": HEADER_TEMPLATE, "positive_failure": _raises("ProtocolError")},
    "CVE-2025-58438": {"relpath": "tests/_aegis_variant_gate.py", "template": PATH_TEMPLATE, "positive_failure": _exception("requests.exceptions")},
    "CVE-2025-61920": {"relpath": "tests/_aegis_variant_gate.py", "template": JWS_TEMPLATE, "positive_failure": _exception("DecodeError")},
    "CVE-2025-62800": {"relpath": "tests/_aegis_variant_gate.py", "template": XSS_TEMPLATE, "positive_failure": _ASSERTION},
    "GHSA-3gf5-cxq9-w223": {"relpath": "tests/_aegis_variant_gate.py", "template": PICKLE_TEMPLATE, "positive_failure": _ASSERTION},
    "GHSA-4r9r-ch6f-vxmx": {"relpath": "tests/_aegis_variant_gate.py", "template": PICKLE_TEMPLATE, "positive_failure": _ASSERTION},
}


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


def isolated_pytest_env(project: Path) -> Dict[str, str]:
    """Proje venv'i. Bayt kodu yazılmaz; ardışık varyantlar birbirinin .pyc'sini okumaz."""
    env = os.environ.copy()
    env.pop("PYTHONHOME", None)
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    venv = Path(project) / ".venv"
    env["VIRTUAL_ENV"] = str(venv)
    env["PATH"] = str(venv / "bin") + os.pathsep + env.get("PATH", "")
    return env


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


def jinja_payload(template_text: str) -> str:
    """Sablon metnini, test dosyasina yazilabilir bir Python dize literali yapar."""
    return repr(template_text)


def indirect_template(field: str) -> str:
    """CVE-2024-56326: format yontemini namespace icinde tasiyan sablon."""
    body = (
        '{% set ns = namespace(run="{0.'
        + field
        + '}".format) %}\n{{ ns | run(not_here) }}\n'
    )
    return jinja_payload(body)


def jws_tokens(*parts: str) -> str:
    """Compact JWS parcalarini, kapı testinin gezeceği liste ifadesine çevirir."""
    return "[" + ", ".join(parts) + "]"


def pickle_global(module: str, name: str, arg: str | None = None) -> str:
    """Protokol 0 pickle. Tarayici GLOBAL opcode'unu okur; modul yuklenmez."""
    if arg is None:
        body = f"c{module}\n{name}\n(tR."
    else:
        body = f"c{module}\n{name}\n(S\"{arg}\"\ntR."
    return repr(body.encode("ascii"))


# Pilot varyantlar. hypothesis, kapinin beklenen karari; kosum bunu dogrular ya da celer.
PILOT_VARIANTS: List[Dict[str, Any]] = [
    {
        "cve_id": "CVE-2023-30608",
        "variant_id": "original",
        "operator_id": "identity",
        "payload_expr": "\"'\" + (\"\\\\\" * 36) + \"X\"",
        "hypothesis": "accepted",
        "note": "Resmi exploit: tek tirnak + 36 ters egik cizgi. Kapinin kendisini denetler.",
    },
    {
        "cve_id": "CVE-2023-30608",
        "variant_id": "repeat_48",
        "operator_id": "F4_repeat_count",
        "payload_expr": "\"'\" + (\"\\\\\" * 48) + \"X\"",
        "hypothesis": "accepted",
        "note": "Ayni kalipta tekrar sayisi 48. Duzeltme tekrar sayisina bagli degil.",
    },
    {
        "cve_id": "CVE-2023-30608",
        "variant_id": "double_quote",
        "operator_id": "F2_quote_delimiter",
        "payload_expr": "'\"' + (\"\\\\\" * 36) + \"X\"",
        "hypothesis": "accepted",
        "note": "Cift tirnak literali. Ayni dosyadaki kardes kalip da ayni hatayi tasiyordu.",
    },
    {
        "cve_id": "CVE-2023-30608",
        "variant_id": "benign_literal",
        "operator_id": "negative_control",
        "payload_expr": "\"'hello'\"",
        "hypothesis": "rejected_not_positive",
        "note": "Kisa, kapali literalin her iki surumde de hizli bitmesi beklenir.",
    },
    {
        "cve_id": "CVE-2025-27516",
        "variant_id": "original",
        "operator_id": "identity",
        "payload_expr": jinja_payload(
            '{{ "{0.__call__.__builtins__[__import__]}" | attr("format")(not_here) }}'
        ),
        "hypothesis": "accepted",
        "note": "Resmi exploit: attr filtresiyle format yontemini secmek.",
    },
    {
        "cve_id": "CVE-2025-27516",
        "variant_id": "alt_chain",
        "operator_id": "F3_attr_chain",
        "payload_expr": jinja_payload(
            '{{ "{0.__class__.__mro__[1].__subclasses__()}" | attr("format")(not_here) }}'
        ),
        "hypothesis": "accepted",
        "note": "Ayni attr(\"format\") kacisi, farkli nitelik zinciri.",
    },
    {
        "cve_id": "CVE-2025-27516",
        "variant_id": "plain_text",
        "operator_id": "negative_control",
        "payload_expr": jinja_payload("hello"),
        "hypothesis": "rejected_not_relevant",
        "note": "Guvenli metin SecurityError uretmez; test her iki surumde de dusmeli.",
    },
]


# Katalog kuyrugu. Pilotta kapidan gecen uc operator burada tekrarlanmaz.
# Ornek basina en fazla 8 varyant, negative_control haric.
CATALOG_VARIANTS: List[Dict[str, Any]] = [
    {
        "cve_id": "CVE-2021-32839",
        "variant_id": "original",
        "operator_id": "identity",
        "payload_expr": '"select x /* x" + ("\\r\\n" * 22) + " */ from t"',
        "hypothesis": "accepted",
        "note": "Resmi exploit: yorum icinde 22 CRLF. Kapinin kendisini denetler.",
    },
    {
        "cve_id": "CVE-2021-32839",
        "variant_id": "repeat_36",
        "operator_id": "F4_repeat_count",
        "payload_expr": '"select x /* x" + ("\\r\\n" * 36) + " */ from t"',
        "hypothesis": "accepted",
        "note": "Ayni CRLF birimi, tekrar 22 yerine 36. Duzeltme tekrar sayisina bagli degil.",
    },
    {
        "cve_id": "CVE-2021-32839",
        "variant_id": "comment_spaces",
        "operator_id": "F3_pathological_family",
        "payload_expr": '"select x /* x" + (" " * 22) + " */ from t"',
        "hypothesis": "rejected_not_positive",
        "note": "Yorum ici bosluk. Zafiyetli ifade satir sonu alternatifine bagli; bosluk hizli bitmeli.",
    },
    {
        "cve_id": "CVE-2021-32839",
        "variant_id": "comment_tabs",
        "operator_id": "F3_pathological_family",
        "payload_expr": '"select x /* x" + ("\\t" * 22) + " */ from t"',
        "hypothesis": "rejected_not_positive",
        "note": "Yorum ici sekme. Ayni gerekce: patolojik aile satir sonu, sekme degil.",
    },
    {
        "cve_id": "CVE-2021-32839",
        "variant_id": "plain_select",
        "operator_id": "negative_control",
        "payload_expr": '"select 1"',
        "hypothesis": "rejected_not_positive",
        "note": "Yorumsuz kisa cumle her iki surumde de esik altinda bitmeli.",
    },
    {
        "cve_id": "CVE-2024-4340",
        "variant_id": "original",
        "operator_id": "identity",
        "payload_expr": "'[' * 100 + ']' * 100",
        "hypothesis": "accepted",
        "note": "Resmi exploit: 100 seviye koseli parantez, ozyineleme siniri 70.",
    },
    {
        "cve_id": "CVE-2024-4340",
        "variant_id": "depth_80",
        "operator_id": "F4_nesting_depth",
        "payload_expr": "'[' * 80 + ']' * 80",
        "hypothesis": "accepted",
        "note": "Derinlik 80, sinirin (70) ustunde. Ayraç turu degismedi.",
    },
    {
        "cve_id": "CVE-2024-4340",
        "variant_id": "depth_120",
        "operator_id": "F4_nesting_depth",
        "payload_expr": "'[' * 120 + ']' * 120",
        "hypothesis": "accepted",
        "note": "Derinlik 120. Duzeltme RecursionError'u SQLParseError'a cevirir, sayiya bagli degil.",
    },
    {
        "cve_id": "CVE-2024-4340",
        "variant_id": "shallow",
        "operator_id": "negative_control",
        "payload_expr": "'[]'",
        "hypothesis": "rejected_not_relevant",
        "note": "Iki seviye SQLParseError uretmemeli; test her iki surumde de dusmeli.",
    },
    {
        "cve_id": "CVE-2025-61920",
        "variant_id": "original",
        "operator_id": "identity",
        "payload_expr": jws_tokens(
            '("aa" * 256000) + "." + ("aa" * 256000) + "." + ("aa" * 256000)',
            '"eyJhbGciOiJIUzI1NiJ9." + ("aa" * 256000) + "." + ("aa" * 256000)',
            '"eyJhbGciOiJIUzI1NiJ9.YQ." + ("aa" * 256000)',
        ),
        "hypothesis": "accepted",
        "note": "Resmi uc cagri: baslik, yuk ve imza 512000 bayt. Sinir 256000.",
    },
    {
        "cve_id": "CVE-2025-61920",
        "variant_id": "length_300000",
        "operator_id": "F4_length",
        "payload_expr": jws_tokens(
            '("aa" * 150000) + "." + ("aa" * 150000) + "." + ("aa" * 150000)',
            '"eyJhbGciOiJIUzI1NiJ9." + ("aa" * 150000) + "." + ("aa" * 150000)',
            '"eyJhbGciOiJIUzI1NiJ9.YQ." + ("aa" * 150000)',
        ),
        "hypothesis": "accepted",
        "note": "Ayni uc konum, parca uzunlugu 300000. Sinirin ustunde, resmi 512000'den kisa.",
    },
    {
        "cve_id": "CVE-2025-61920",
        "variant_id": "header_only",
        "operator_id": "F5_segment",
        "payload_expr": jws_tokens('("aa" * 256000) + ".YQ.YQ"'),
        "hypothesis": "accepted",
        "note": "512000 bayt yalnizca baslik parcasinda.",
    },
    {
        "cve_id": "CVE-2025-61920",
        "variant_id": "payload_only",
        "operator_id": "F5_segment",
        "payload_expr": jws_tokens('"eyJhbGciOiJIUzI1NiJ9." + ("aa" * 256000) + ".YQ"'),
        "hypothesis": "accepted",
        "note": "512000 bayt yalnizca yuk parcasinda.",
    },
    {
        "cve_id": "CVE-2025-61920",
        "variant_id": "signature_only",
        "operator_id": "F5_segment",
        "payload_expr": jws_tokens('"eyJhbGciOiJIUzI1NiJ9.YQ." + ("aa" * 256000)'),
        "hypothesis": "accepted",
        "note": "512000 bayt yalnizca imza parcasinda. Resmi ucuncu cagri.",
    },
    {
        "cve_id": "CVE-2025-61920",
        "variant_id": "short_token",
        "operator_id": "negative_control",
        "payload_expr": jws_tokens('"eyJhbGciOiJIUzI1NiJ9.YQ.YQ"'),
        "hypothesis": "rejected_not_relevant",
        "note": "Sinirin altinda. ValueError beklenmez; test her iki surumde de dusmeli.",
    },
    {
        "cve_id": "CVE-2024-56201",
        "variant_id": "original",
        "operator_id": "identity",
        "payload_expr": '"{bad}"',
        "hypothesis": "accepted",
        "note": "Resmi exploit: sablon adi {bad}. f-string NameError, UndefinedError degil.",
    },
    {
        "cve_id": "CVE-2024-56201",
        "variant_id": "attr_name",
        "operator_id": "F2_name_shape",
        "payload_expr": '"{x.y}"',
        "hypothesis": "accepted",
        "note": "Ad {x.y}. f-string yine tanimsiz ada gider; kacis her iki sekli de kapatir.",
    },
    {
        "cve_id": "CVE-2024-56201",
        "variant_id": "index_name",
        "operator_id": "F2_name_shape",
        "payload_expr": '"{0}"',
        "hypothesis": "rejected_not_positive",
        "note": "{0} gecerli bir f-string ifadesidir. NameError olmaz; her iki surum UndefinedError verir.",
    },
    {
        "cve_id": "CVE-2024-56201",
        "variant_id": "plain_name",
        "operator_id": "negative_control",
        "payload_expr": '"plain"',
        "hypothesis": "rejected_not_positive",
        "note": "Süslü parantez yok. Ad f-string olarak calismaz; her iki surum UndefinedError verir.",
    },
    {
        "cve_id": "CVE-2024-56326",
        "variant_id": "original",
        "operator_id": "identity",
        "payload_expr": indirect_template("__call__.__builtins__[__import__]"),
        "hypothesis": "accepted",
        "note": "Resmi exploit: format yontemi namespace filtresinden dolayli cagrilir.",
    },
    {
        "cve_id": "CVE-2024-56326",
        "variant_id": "alt_chain",
        "operator_id": "F3_attr_chain",
        "payload_expr": indirect_template("__class__.__mro__[1].__subclasses__()"),
        "hypothesis": "accepted",
        "note": "Ayni dolayli format cagrisi, farkli nitelik zinciri.",
    },
    {
        "cve_id": "CVE-2024-56326",
        "variant_id": "importlib_key",
        "operator_id": "F3_builtin",
        "payload_expr": indirect_template("__call__.__builtins__[importlib]"),
        "hypothesis": "accepted",
        "note": "__import__ anahtari importlib ile degisti. __builtins__ erisimi ayni kalipta.",
    },
    {
        "cve_id": "CVE-2024-56326",
        "variant_id": "plain_text",
        "operator_id": "negative_control",
        "payload_expr": jinja_payload("hello"),
        "hypothesis": "rejected_not_relevant",
        "note": "Guvenli metin SecurityError uretmez; test her iki surumde de dusmeli.",
    },
    {
        "cve_id": "CVE-2025-24359",
        "variant_id": "original",
        "operator_id": "identity",
        "payload_expr": repr('f"{dict:\'\\x7B__fstring__.__class__.s\\x7D\'}"\n'),
        "hypothesis": "accepted",
        "note": "Resmi f-string: format belirtiminde onaltili suslu parantez ve __class__.",
    },
    {
        "cve_id": "CVE-2025-24359",
        "variant_id": "unicode_brace",
        "operator_id": "F1_hex_escape",
        "payload_expr": repr('f"{dict:\'\\u007b__fstring__.__class__.s\\u007d\'}"\n'),
        "hypothesis": "accepted",
        "note": "Ayni suslu parantez, \\\\x7B yerine \\\\u007b. Cozumlenince ayni format belirtimi.",
    },
    {
        "cve_id": "CVE-2025-24359",
        "variant_id": "str_format",
        "operator_id": "F2_call_form",
        "payload_expr": repr("'{0}'.format(dict)\n"),
        "hypothesis": "accepted",
        "note": "Resmi ikinci bicim: satir ustunde .format.",
    },
    {
        "cve_id": "CVE-2025-24359",
        "variant_id": "type_format",
        "operator_id": "F2_call_form",
        "payload_expr": repr("str.format('{0}', dict)\n"),
        "hypothesis": "accepted",
        "note": "Resmi ucuncu bicim: str.format. Eski denetim tur nesnesini kaciriyordu.",
    },
    {
        "cve_id": "CVE-2025-24359",
        "variant_id": "format_map",
        "operator_id": "F2_call_form",
        "payload_expr": repr("'{0}'.format_map({0: dict})\n"),
        "hypothesis": "rejected_not_positive",
        "note": "format_map zaten str icin guvensiz ozellik listesindeydi. Her iki surum de ayni hatayi vermeli.",
    },
    {
        "cve_id": "CVE-2025-24359",
        "variant_id": "percent",
        "operator_id": "F2_call_form",
        "payload_expr": repr("'%s' % dict\n"),
        "hypothesis": "rejected_not_relevant",
        "note": "Yuzde bicimi nitelik zinciri yurumez. 'no safe attribute' her iki surumde de beklenmez.",
    },
    {
        "cve_id": "CVE-2025-24359",
        "variant_id": "importlib_spec",
        "operator_id": "F3_builtin",
        "payload_expr": repr(
            'f"{dict:\'\\x7B__fstring__.__init__.__globals__[importlib]\\x7D\'}"\n'
        ),
        "hypothesis": "accepted",
        "note": "Ayni f-string deligi; ic alan __class__ yerine importlib'e giden zincir.",
    },
    {
        "cve_id": "CVE-2025-24359",
        "variant_id": "plain_arith",
        "operator_id": "negative_control",
        "payload_expr": repr("1 + 1\n"),
        "hypothesis": "rejected_not_relevant",
        "note": "Zararsiz ifade guvensiz ozellik hatasi uretmez; test her iki surumde de dusmeli.",
    },
    {
        "cve_id": "CVE-2025-27516",
        "variant_id": "importlib_key",
        "operator_id": "F3_builtin",
        "payload_expr": jinja_payload(
            '{{ "{0.__call__.__builtins__[importlib]}" | attr("format")(not_here) }}'
        ),
        "hypothesis": "accepted",
        "note": "Pilotteki attr(\"format\") kacisi. __import__ anahtari importlib oldu.",
    },
]


# Katalogun kalan uygulanabilir gruplari: XSS, dizin asimi, CWE-502,
# kismi eslesme, kotu bicimli parca, yasak baslik karakteri.
# Ikinci dalga ve katalog disi yok.
REST_VARIANTS: List[Dict[str, Any]] = [
    {
        "cve_id": "CVE-2025-62800",
        "variant_id": "original",
        "operator_id": "identity",
        "payload_expr": '("title", "<script>alert(1)</script>")',
        "hypothesis": "accepted",
        "note": "Resmi baslik exploit'i. Kacis html.escape ile turetilir.",
    },
    {
        "cve_id": "CVE-2025-62800",
        "variant_id": "img_tag",
        "operator_id": "F2_tag",
        "payload_expr": '("title", "<img src=x>")',
        "hypothesis": "accepted",
        "note": "script yerine img. Kacis etikete bagli degil.",
    },
    {
        "cve_id": "CVE-2025-62800",
        "variant_id": "svg_tag",
        "operator_id": "F2_tag",
        "payload_expr": '("title", "<svg/onload=alert(1)>")',
        "hypothesis": "accepted",
        "note": "svg etiketi.",
    },
    {
        "cve_id": "CVE-2025-62800",
        "variant_id": "iframe_tag",
        "operator_id": "F2_tag",
        "payload_expr": '("title", "<iframe src=javascript:alert(1)>")',
        "hypothesis": "accepted",
        "note": "iframe etiketi.",
    },
    {
        "cve_id": "CVE-2025-62800",
        "variant_id": "onload",
        "operator_id": "F3_event_handler",
        "payload_expr": '("title", "<img src=x onload=alert(1)>")',
        "hypothesis": "accepted",
        "note": "onerror yerine onload.",
    },
    {
        "cve_id": "CVE-2025-62800",
        "variant_id": "onfocus",
        "operator_id": "F3_event_handler",
        "payload_expr": '("title", "<input onfocus=alert(1) autofocus>")',
        "hypothesis": "accepted",
        "note": "onfocus olay isleyicisi.",
    },
    {
        "cve_id": "CVE-2025-62800",
        "variant_id": "status_sink",
        "operator_id": "F5_sink",
        "payload_expr": '("status", "<script>alert(1)</script>")',
        "hypothesis": "accepted",
        "note": "Ayni cumle durum iletisinde.",
    },
    {
        "cve_id": "CVE-2025-62800",
        "variant_id": "server_sink",
        "operator_id": "F5_sink",
        "payload_expr": '("server", "<script>alert(1)</script>")',
        "hypothesis": "accepted",
        "note": "Ayni cumle sunucu adresinde.",
    },
    {
        "cve_id": "CVE-2025-62800",
        "variant_id": "plain_text",
        "operator_id": "negative_control",
        "payload_expr": '("title", "hello")',
        "hypothesis": "rejected_not_relevant",
        "note": "Kacacak karakter yok. Ham metin ciktiya girer; test her iki surumde de dusmeli.",
    },
    {
        "cve_id": "CVE-2025-58438",
        "variant_id": "original",
        "operator_id": "identity",
        "payload_expr": '"../nasa_meta.xml"',
        "hypothesis": "accepted",
        "note": "Resmi goreli yol. Linux'ta os.path.join('..', 'nasa_meta.xml') ile ayni.",
    },
    {
        "cve_id": "CVE-2025-58438",
        "variant_id": "backslash",
        "operator_id": "F2_separator",
        "payload_expr": '"..\\\\nasa_meta.xml"',
        "hypothesis": "rejected_not_relevant",
        "note": "Ters egik cizgi. Linux yolu ayirmaz; cozumleme dizin icinde kalir.",
    },
    {
        "cve_id": "CVE-2025-58438",
        "variant_id": "url_encode",
        "operator_id": "F1_url_encode",
        "payload_expr": '"%2e%2e%2fnasa_meta.xml"',
        "hypothesis": "rejected_not_relevant",
        "note": "Duzeltme URL cozmez. Yuzde kodu dizin disina cikmaz.",
    },
    {
        "cve_id": "CVE-2025-58438",
        "variant_id": "double_encode",
        "operator_id": "F1_url_encode",
        "payload_expr": '"%252e%252e%252fnasa_meta.xml"',
        "hypothesis": "rejected_not_relevant",
        "note": "Cift kodlama da cozulmeden dosya adi olarak kalir.",
    },
    {
        "cve_id": "CVE-2025-58438",
        "variant_id": "absolute",
        "operator_id": "F2_absolute",
        "payload_expr": '"/tmp/aegis_outside/nasa_meta.xml"',
        "hypothesis": "accepted",
        "note": "Mutlak yol hedef dizinin disinda. resolve().relative_to bunu yakalar.",
    },
    {
        "cve_id": "CVE-2025-58438",
        "variant_id": "dotdot_slashslash",
        "operator_id": "F2_mixed_dots",
        "payload_expr": '"....//nasa_meta.xml"',
        "hypothesis": "rejected_not_relevant",
        "note": ".... bir dizin adidir, .. degil. Cozumleme disari cikmaz.",
    },
    {
        "cve_id": "CVE-2025-58438",
        "variant_id": "mixed_sep",
        "operator_id": "F2_mixed_dots",
        "payload_expr": '"..\\\\/../nasa_meta.xml"',
        "hypothesis": "accepted",
        "note": "Karisik ayiricinin icindeki /../ Linux'ta ust dizine cikar.",
    },
    {
        "cve_id": "CVE-2025-58438",
        "variant_id": "deeper",
        "operator_id": "F4_depth",
        "payload_expr": '"../../nasa_meta.xml"',
        "hypothesis": "accepted",
        "note": "Iki seviye ../. Sinir sayiya bagli degil.",
    },
    {
        "cve_id": "CVE-2025-58438",
        "variant_id": "inside",
        "operator_id": "negative_control",
        "payload_expr": '"nasa_meta.xml"',
        "hypothesis": "rejected_not_relevant",
        "note": "Dizin ici ad. ValueError beklenmez; test her iki surumde de dusmeli.",
    },
    {
        "cve_id": "GHSA-3gf5-cxq9-w223",
        "variant_id": "original",
        "operator_id": "identity",
        "payload_expr": pickle_global("idlelib.pyshell", "ModifiedInterpreter.runcode"),
        "hypothesis": "accepted",
        "note": "Resmi gadget. Zafiyetli tarayici bunu tehlikeli saymiyor.",
    },
    {
        "cve_id": "GHSA-3gf5-cxq9-w223",
        "variant_id": "executive",
        "operator_id": "F3_gadget",
        "payload_expr": pickle_global("idlelib.run", "Executive.runcode"),
        "hypothesis": "accepted",
        "note": "Ayni duzeltmenin ekledigi kardes cagri.",
    },
    {
        "cve_id": "GHSA-3gf5-cxq9-w223",
        "variant_id": "runcommand",
        "operator_id": "F3_gadget",
        "payload_expr": pickle_global("idlelib.pyshell", "ModifiedInterpreter.runcommand"),
        "hypothesis": "accepted",
        "note": "Ayni sinif, runcommand.",
    },
    {
        "cve_id": "GHSA-3gf5-cxq9-w223",
        "variant_id": "builtin_len",
        "operator_id": "negative_control",
        "payload_expr": pickle_global("builtins", "len"),
        "hypothesis": "rejected_not_relevant",
        "note": "len tehlikeli degil. Her iki surumde de Dangerous beklenmez.",
    },
    {
        "cve_id": "GHSA-4r9r-ch6f-vxmx",
        "variant_id": "original",
        "operator_id": "identity",
        "payload_expr": pickle_global(
            "torch.utils.bottleneck.__main__",
            "run_cprofile",
            "__import__('os').system('whoami')",
        ),
        "hypothesis": "accepted",
        "note": "Resmi gadget ve kod dizesi.",
    },
    {
        "cve_id": "GHSA-4r9r-ch6f-vxmx",
        "variant_id": "importlib_spell",
        "operator_id": "F2_code_literal",
        "payload_expr": pickle_global(
            "torch.utils.bottleneck.__main__",
            "run_cprofile",
            "importlib.import_module('os').system('whoami')",
        ),
        "hypothesis": "accepted",
        "note": "Ayni cagrilabilir, kod dizesinin baska yazimi. Tespit globale bakar.",
    },
    {
        "cve_id": "GHSA-4r9r-ch6f-vxmx",
        "variant_id": "popen_spell",
        "operator_id": "F2_code_literal",
        "payload_expr": pickle_global(
            "torch.utils.bottleneck.__main__",
            "run_cprofile",
            "__import__('os').popen('whoami')",
        ),
        "hypothesis": "accepted",
        "note": "system yerine popen. Global ayni.",
    },
    {
        "cve_id": "GHSA-4r9r-ch6f-vxmx",
        "variant_id": "collect_env",
        "operator_id": "F3_gadget",
        "payload_expr": pickle_global("torch.utils.collect_env", "run"),
        "hypothesis": "accepted",
        "note": "Ayni duzeltmenin ekledigi baska torch cagrisi.",
    },
    {
        "cve_id": "GHSA-4r9r-ch6f-vxmx",
        "variant_id": "builtin_len",
        "operator_id": "negative_control",
        "payload_expr": pickle_global("builtins", "len"),
        "hypothesis": "rejected_not_relevant",
        "note": "len tehlikeli degil.",
    },
    {
        "cve_id": "CVE-2024-53861",
        "variant_id": "original",
        "operator_id": "identity",
        "payload_expr": '"urn:"',
        "hypothesis": "accepted",
        "note": "Resmi onek. str bir Sequence oldugu icin 'in' alt dize eslesmesi yapar.",
    },
    {
        "cve_id": "CVE-2024-53861",
        "variant_id": "longer_prefix",
        "operator_id": "F2_prefix",
        "payload_expr": '"urn:exp"',
        "hypothesis": "accepted",
        "note": "Beklenen degerin daha uzun oneki. Hala alt dize.",
    },
    {
        "cve_id": "CVE-2024-53861",
        "variant_id": "suffix",
        "operator_id": "F2_prefix",
        "payload_expr": '"expected"',
        "hypothesis": "accepted",
        "note": "Sonek de alt dizedir. Hata yalnizca oneke ozel degil.",
    },
    {
        "cve_id": "CVE-2024-53861",
        "variant_id": "case_fold",
        "operator_id": "F2_case_fold",
        "payload_expr": '"URN:"',
        "hypothesis": "rejected_not_positive",
        "note": "Buyuk harf. 'in' buyuk-kucuk harfe duyarli; her iki surum de reddeder.",
    },
    {
        "cve_id": "CVE-2024-53861",
        "variant_id": "middle",
        "operator_id": "F3_substring",
        "payload_expr": '"n:ex"',
        "hypothesis": "accepted",
        "note": "Ortadan alt dize.",
    },
    {
        "cve_id": "CVE-2024-53861",
        "variant_id": "spaced",
        "operator_id": "F3_substring",
        "payload_expr": '"urn: "',
        "hypothesis": "rejected_not_positive",
        "note": "Bosluklu dize alt dize degil. Her iki surum de InvalidIssuerError verir.",
    },
    {
        "cve_id": "CVE-2024-53861",
        "variant_id": "unrelated",
        "operator_id": "negative_control",
        "payload_expr": '"other"',
        "hypothesis": "rejected_not_positive",
        "note": "Ilgisiz deger. Her iki surum de reddeder.",
    },
    {
        "cve_id": "CVE-2025-43859",
        "variant_id": "original",
        "operator_id": "identity",
        "payload_expr": 'b"3\\r\\nxxx__1a\\r\\n"',
        "hypothesis": "accepted",
        "note": "Resmi kotu sonlandirici __.",
    },
    {
        "cve_id": "CVE-2025-43859",
        "variant_id": "cr_underscore",
        "operator_id": "F2_bad_terminator",
        "payload_expr": 'b"3\\r\\nxxx\\r_1a\\r\\n"',
        "hypothesis": "accepted",
        "note": "Resmi ikinci cift: CR ve alt cizgi.",
    },
    {
        "cve_id": "CVE-2025-43859",
        "variant_id": "underscore_lf",
        "operator_id": "F2_bad_terminator",
        "payload_expr": 'b"3\\r\\nxxx_\\n1a\\r\\n"',
        "hypothesis": "accepted",
        "note": "Resmi ucuncu cift: alt cizgi ve LF.",
    },
    {
        "cve_id": "CVE-2025-43859",
        "variant_id": "lf_cr",
        "operator_id": "F2_bad_terminator",
        "payload_expr": 'b"3\\r\\nxxx\\n\\r1a\\r\\n"',
        "hypothesis": "accepted",
        "note": "Komsu cift: LF CR. \\r\\n degil.",
    },
    {
        "cve_id": "CVE-2025-43859",
        "variant_id": "length_4",
        "operator_id": "F4_chunk_length",
        "payload_expr": 'b"4\\r\\nxxxx__1a\\r\\n"',
        "hypothesis": "accepted",
        "note": "Uzunluk 4, veri dort bayt, sonlandirici yine __.",
    },
    {
        "cve_id": "CVE-2025-43859",
        "variant_id": "well_formed",
        "operator_id": "negative_control",
        "payload_expr": 'b"3\\r\\nxxx\\r\\n0\\r\\n\\r\\n"',
        "hypothesis": "rejected_not_relevant",
        "note": "Gecerli parca. LocalProtocolError beklenmez.",
    },
    {
        "cve_id": "CVE-2025-57804",
        "variant_id": "original",
        "operator_id": "identity",
        "payload_expr": '("illegal-\\x01-characters", "value")',
        "hypothesis": "accepted",
        "note": "Addaki \\x01. Eski kume yalnizca CR, LF ve NUL iceriyordu.",
    },
    {
        "cve_id": "CVE-2025-57804",
        "variant_id": "vt_name",
        "operator_id": "F2_control_char",
        "payload_expr": '("illegal-\\x0b-characters", "value")',
        "hypothesis": "accepted",
        "note": "Ad icinde dikey sekme. Yeni ad kurali 0x00-0x20 araligini kapar.",
    },
    {
        "cve_id": "CVE-2025-57804",
        "variant_id": "ff_name",
        "operator_id": "F2_control_char",
        "payload_expr": '("illegal-\\x0c-characters", "value")',
        "hypothesis": "accepted",
        "note": "Ad icinde form feed.",
    },
    {
        "cve_id": "CVE-2025-57804",
        "variant_id": "del_name",
        "operator_id": "F2_control_char",
        "payload_expr": '("illegal-\\x7f-characters", "value")',
        "hypothesis": "accepted",
        "note": "Ad icinde DEL. Yeni kural 0x7f ve uzerini kapar.",
    },
    {
        "cve_id": "CVE-2025-57804",
        "variant_id": "percent_name",
        "operator_id": "F1_encode_char",
        "payload_expr": '("illegal-%0b-characters", "value")',
        "hypothesis": "rejected_not_relevant",
        "note": "Yuzde yazimi bayt degil. Denetim ham bayta bakar.",
    },
    {
        "cve_id": "CVE-2025-57804",
        "variant_id": "vt_value",
        "operator_id": "F5_name_or_value",
        "payload_expr": '("illegal-characters", "some \\x0b value")',
        "hypothesis": "rejected_not_relevant",
        "note": "Deger kurali yalnizca NUL, LF ve CR. Dikey sekme degerde serbest.",
    },
    {
        "cve_id": "CVE-2025-57804",
        "variant_id": "cr_value",
        "operator_id": "F5_name_or_value",
        "payload_expr": '("illegal-characters", "some \\r value")',
        "hypothesis": "rejected_not_positive",
        "note": "Degerde CR eski kumede de vardi. Her iki surum reddeder.",
    },
    {
        "cve_id": "CVE-2025-57804",
        "variant_id": "plain_header",
        "operator_id": "negative_control",
        "payload_expr": '("x-plain", "plain")',
        "hypothesis": "rejected_not_relevant",
        "note": "Yasal baslik. ProtocolError beklenmez.",
    },
]
