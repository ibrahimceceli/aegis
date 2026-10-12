"""Varyant kabul kapısı (plan 6.2), pilot: iki örnek.

Karar, pytest çıkış kodundan türer. Test, resmî exploit ile aynı yönde yazılır:
zafiyet gözlenirse test düşer, yama tutarsa test geçer.

  accepted                 zafiyetli sürümde düştü (rc=1) ve resmî yamada geçti (rc=0)
  rejected_not_positive    zafiyetli sürümde geçti: varyant zafiyeti tetiklemiyor
  rejected_not_relevant    resmî yamada da düştü: yama bu varyantı kapatmıyor
                           ya da varyant alakasız bir hataya düşüyor
  infra_error              rc 0 veya 1 değil (pytest kurulumu, zaman aşımı, kesinti)

`payload_expr`, üretilen testte PAYLOAD'a atanan bir Python ifadesidir.
Şablonun kendisi exploit testinin doğrulamasını taşır; yalnızca girdi değişir.
"""
from __future__ import annotations

import ast
from typing import Any, Dict, List, Optional

MARKER = "__PAYLOAD_EXPR__"

DECISIONS = (
    "accepted",
    "rejected_not_positive",
    "rejected_not_relevant",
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

# relpath, her iki calisma agacina yazilip kosum sonunda silinir. Resmi test dosyasi degil.
CASES: Dict[str, Dict[str, str]] = {
    "CVE-2023-30608": {"relpath": "tests/_aegis_variant_gate.py", "template": SQLPARSE_TEMPLATE},
    "CVE-2025-27516": {"relpath": "tests/_aegis_variant_gate.py", "template": JINJA_TEMPLATE},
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


def gate_decision(vulnerable_rc: Optional[int], fixed_rc: Optional[int]) -> str:
    """Plan 6.2: once pozitiflik (zafiyetli surumde dusmeli), sonra ilgililik (yamada gecmeli)."""
    if vulnerable_rc not in (0, 1) or fixed_rc not in (0, 1):
        return "infra_error"
    if vulnerable_rc == 0:
        return "rejected_not_positive"
    if fixed_rc != 0:
        return "rejected_not_relevant"
    return "accepted"


def jinja_payload(template_text: str) -> str:
    """Sablon metnini, test dosyasina yazilabilir bir Python dize literali yapar."""
    return repr(template_text)


# Pilot varyantlar. operator_id gecicidir: katalog belgesi henuz yazilmadi.
# hypothesis, kapinin beklenen karari; kosum bunu dogrular ya da celer.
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
