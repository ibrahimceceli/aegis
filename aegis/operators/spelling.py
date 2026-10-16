"""Payload değerini, varyant kayıtlarındaki Python yazımına çevirir.

Kapıya giren şey `payload_expr` metnidir. Operatör değer döndürür; bu modül
onu kayıttaki kaçışlarla (``\\n``, ``\\x0b``, tırnak seçimi) yeniden yazar.
Literal kayıtların hepsi ``spell(literal_eval(expr), stil) == expr`` diye
yuvarlanır.
"""
from __future__ import annotations


def _esc(text: str, quote: str) -> str:
    out = []
    for ch in text:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif ch == quote:
            out.append("\\" + quote)
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 32 or code == 127:
            out.append(f"\\x{code:02x}")
        else:
            out.append(ch)
    return "".join(out)


def spell_str(text: str, quote: str) -> str:
    if quote not in ("'", '"'):
        raise ValueError(f"tirnak {quote!r}")
    return quote + _esc(text, quote) + quote


def spell_bytes(data: bytes, quote: str) -> str:
    return "b" + spell_str(data.decode("latin-1"), quote)


def spell(value, style: str) -> str:
    """``dq``/``sq`` dize, ``bdq``/``bsq`` bayt, ``pair`` iki dize, ``list`` dize listesi."""
    if style == "dq":
        return spell_str(value, '"')
    if style == "sq":
        return spell_str(value, "'")
    if style == "bdq":
        return spell_bytes(value, '"')
    if style == "bsq":
        return spell_bytes(value, "'")
    if style == "pair":
        left, right = value
        return f"({spell_str(left, '"')}, {spell_str(right, '"')})"
    if style == "list":
        return "[" + ", ".join(spell_str(item, '"') for item in value) + "]"
    raise ValueError(f"bilinmeyen yazim: {style}")
