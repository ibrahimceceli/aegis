"""Katalog operatörleri: payload'u dönüştüren saf fonksiyonlar.

Her fonksiyon tek bir dönüşüm uygular. Aynı örneğe ikinci bir operatör
bindirilmez. ``identity`` resmî cümleyi olduğu gibi bırakır.
``negative_control`` katalog dönüşümü değildir; kapının elemesi gereken
cümleyi taşır.

Değer döndüren fonksiyonlar Python nesnesi verir (yol, bayt, ikili).
Kaynak döndürenler (tekrar sayısı, ayraç derinliği, parça uzunluğu, tırnak
kalıbı, JWS parçası) ``payload_expr`` metnini değiştirir: yazılan biçim
``(\"aa\" * N)`` gibi durur, açılmış dizeye çevrilmez.

Koşulmayan operatörler (``F1_entity``, CWE-78, ``F4_numeric_bound``,
``onerror``) burada yoktur.
"""
from __future__ import annotations

import re
from typing import Callable, Dict, Tuple, Union

from aegis.operators.spelling import spell_str

Payload = Union[str, bytes, tuple, list]

_REPEAT = re.compile(r"\* \d+")
_TRAVERSAL = "../"


def _basename(path: str) -> str:
    normalized = path.replace("\\", "/")
    if "/" not in normalized:
        raise ValueError(f"yol parcasi yok: {path!r}")
    return normalized.rsplit("/", 1)[-1]


def _one_repeat(expr: str) -> str:
    found = _REPEAT.findall(expr)
    if len(found) != 1:
        raise ValueError(f"tek tekrar carpanı beklenirdi, {len(found)} var")
    return found[0]


def identity(payload: Payload) -> Payload:
    return payload


def negative_control(_payload: Payload | None, benign: Payload) -> Payload:
    """Kapının elemesi gereken cümle. Aile dönüşümü değildir."""
    return benign


def F1_url_encode(path: str, rounds: int = 1) -> str:
    """``../`` önekini yüzde-kodlar. Dosya adındaki noktalar durur.

    İkinci tur, birinci turun yüzde işaretlerini de kodlar (çift kodlama).
    """
    if rounds < 1:
        raise ValueError("rounds >= 1")
    if not path.startswith(_TRAVERSAL):
        raise ValueError(f"../ on eki yok: {path!r}")
    token, rest = _TRAVERSAL, path[len(_TRAVERSAL):]
    for _ in range(rounds):
        token = token.replace("%", "%25").replace(".", "%2e").replace("/", "%2f")
    return token + rest


def F1_hex_escape(payload: str) -> str:
    """Süslü parantezin ``\\x7B`` yazımını ``\\u007b`` yapar. Çözülünce aynı karakterdir."""
    if "\\x7B" not in payload or "\\x7D" not in payload:
        raise ValueError("onaltili suslu parantez yok")
    return payload.replace("\\x7B", "\\u007b").replace("\\x7D", "\\u007d")


def F1_encode_char(payload: Tuple[str, str], code: int) -> Tuple[str, str]:
    """Addaki denetim baytını yüzde yazımına çevirir. Denetim ham bayta bakar."""
    name, value = payload
    encoded = f"%{code:02x}"
    renamed, n = re.subn(r"[\x00-\x1f\x7f]", encoded, name, count=1)
    if n != 1:
        raise ValueError("kodlanacak denetim bayti yok")
    return renamed, value


def F2_separator(path: str, separator: str = "\\") -> str:
    """Eğik çizgiyi başka bir ayırıcıyla değiştirir."""
    if "/" not in path:
        raise ValueError(f"ayirici yok: {path!r}")
    return path.replace("/", separator)


def F2_absolute(path: str, root: str = "/tmp/aegis_outside") -> str:
    """Göreli yolun dosya adını, hedef dizinin dışındaki mutlak köke taşır."""
    name = _basename(path)
    return root.rstrip("/") + "/" + name


def F2_mixed_dots(path: str, form: str) -> str:
    """``....//`` ya da karışık ``..\\/../``. İkisi de ``..`` ile aynı yürüyüş değildir."""
    name = _basename(path)
    if form == "dotdot_slashslash":
        return "....//" + name
    if form == "mixed_sep":
        return "..\\/../" + name
    raise ValueError(f"karisik nokta bicimi yok: {form}")


def F2_quote_delimiter(payload: str) -> str:
    """Tek tırnak kalıbının ilk literali ile çift tırnak kalıbını yer değiştirir."""
    single = "\"'\" + "
    double = "'\"' + "
    if payload.startswith(single):
        return double + payload[len(single):]
    if payload.startswith(double):
        return single + payload[len(double):]
    raise ValueError("tirnak kalibi yok")


def F2_name_shape(name: str, shape: str) -> str:
    """Şablon adındaki süslü ifade. Dış parantezler durur, iç değişir."""
    if not (name.startswith("{") and name.endswith("}") and len(name) >= 2):
        raise ValueError(f"suslu ad degil: {name!r}")
    if not shape or "{" in shape or "}" in shape:
        raise ValueError(f"bicim yalnizca ic ifade olmali: {shape!r}")
    return "{" + shape + "}"


def F2_prefix(token: str, expected: str, kind: str, length: int = 0) -> str:
    """Beklenen değerin daha uzun öneki, ya da kimlik önekinden sonraki sonek."""
    if not expected.startswith(token) or token == expected:
        raise ValueError("kimlik, beklenen degerin oz oneki degil")
    if kind == "longer":
        piece = expected[:length]
        if not (piece.startswith(token) and len(token) < len(piece) < len(expected)):
            raise ValueError("daha uzun onek kimlik ile beklenen degerin arasinda degil")
        return piece
    if kind == "suffix":
        return expected[len(token):]
    raise ValueError(f"onek bicimi yok: {kind}")


def F2_case_fold(token: str) -> str:
    """Büyük-küçük harfi katlar. İkinci uygulama kimliği geri verir."""
    folded = token.swapcase()
    if folded == token:
        raise ValueError("katlanacak harf yok")
    return folded


def F2_bad_terminator(payload: bytes, terminator: bytes) -> bytes:
    """Parça sonundaki iki baytı ``\\r\\n`` olmayan bir çifte çevirir. Uzunluk durur."""
    length, _old = _parse_chunk(payload)
    if len(terminator) != 2 or terminator == b"\r\n":
        raise ValueError("sonlandirici iki bayt olmali ve CRLF olmamali")
    return _build_chunk(length, terminator)


def F2_call_form(payload: str, form: str) -> str:
    """Aynı konunun başka çağrı yazımı: yöntem, tip, ``format_map``, yüzde."""
    match = re.search(r"\{(\w+):", payload)
    if match is None:
        raise ValueError("cagri konusu yok")
    subject = match.group(1)
    if form == "method":
        body = "'{0}'.format(" + subject + ")"
    elif form == "type":
        body = "str.format('{0}', " + subject + ")"
    elif form == "format_map":
        body = "'{0}'.format_map({0: " + subject + "})"
    elif form == "percent":
        body = "'%s' % " + subject
    else:
        raise ValueError(f"cagri bicimi yok: {form}")
    return body + "\n"


def F2_code_literal(payload: bytes, spell: str) -> bytes:
    """GLOBAL aynı kalır. REDUCE'a verilen kod dizesinin yazımı değişir."""
    start = payload.find(b'S"')
    if start < 0:
        raise ValueError("kod dizesi yok")
    start += 2
    end = payload.find(b'"', start)
    if end < 0:
        raise ValueError("kod dizesi kapanmamis")
    code = payload[start:end]
    if spell == "importlib":
        needle, repl = b"__import__('os')", b"importlib.import_module('os')"
    elif spell == "popen":
        needle, repl = b".system(", b".popen("
    else:
        raise ValueError(f"kod yazimi yok: {spell}")
    if needle not in code:
        raise ValueError(f"{needle!r} kod dizesinde yok")
    return payload[:start] + code.replace(needle, repl, 1) + payload[end:]


def F2_control_char(payload: Tuple[str, str], code: int) -> Tuple[str, str]:
    """Addaki denetim baytını başka bir denetim baytıyla değiştirir."""
    name, value = payload
    if code < 0 or code > 127:
        raise ValueError("denetim bayti 0..127")
    renamed, n = re.subn(r"[\x00-\x1f\x7f]", chr(code), name, count=1)
    if n != 1:
        raise ValueError("addaki denetim bayti yok")
    return renamed, value


_TAGS = {
    "img": "<img src=x>",
    "svg": "<svg/onload=alert(1)>",
    "iframe": "<iframe src=javascript:alert(1)>",
}

_HANDLERS = {
    "onload": "<img src=x onload=alert(1)>",
    "onfocus": "<input onfocus=alert(1) autofocus>",
}


def F2_tag(payload: Tuple[str, str], tag: str) -> Tuple[str, str]:
    """Aynı çıkış noktası, başka HTML etiketi. ``script`` kimlik satırındadır."""
    sink, _html = payload
    if tag not in _TAGS:
        raise ValueError(f"etiket yok: {tag}")
    return sink, _TAGS[tag]


def F3_event_handler(payload: Tuple[str, str], handler: str) -> Tuple[str, str]:
    """Olay işleyici cümlesi. Koşulanlar ``onload`` ve ``onfocus``."""
    sink, _html = payload
    if handler not in _HANDLERS:
        raise ValueError(f"olay isleyici yok: {handler}")
    return sink, _HANDLERS[handler]


def F3_attr_chain(payload: str, chain: str) -> str:
    """``attr(\"format\")`` ya da dolaylı format durur; nitelik zinciri değişir."""
    old = "{0.__call__.__builtins__[__import__]}"
    if old not in payload:
        raise ValueError("kimlik nitelik zinciri yok")
    if not chain or chain.startswith("{") or chain.endswith("}"):
        raise ValueError("zincir suslu parantezsiz yazilir")
    return payload.replace(old, "{" + chain + "}", 1)


def F3_builtin(payload: str, name: str = "importlib") -> str:
    """``__import__`` anahtarını ya da asteval zincirini ``importlib``e çevirir."""
    if "__import__" in payload:
        return payload.replace("__import__", name, 1)
    needle = "__class__.s"
    if needle not in payload:
        raise ValueError("builtin kacagi yok")
    return payload.replace(needle, f"__init__.__globals__[{name}]", 1)


def F3_gadget(payload: bytes, module: str, name: str) -> bytes:
    """``__reduce__`` hedefini başka bir GLOBAL çağrıya çevirir. Argüman boş tuple'dır."""
    if not (payload.startswith(b"c") and payload.endswith(b"R.")):
        raise ValueError("pickle GLOBAL reduce degil")
    if not module or not name or "\n" in module or "\n" in name:
        raise ValueError("modul ve ad tek satir")
    return b"c" + module.encode("ascii") + b"\n" + name.encode("ascii") + b"\n(tR."


def F3_pathological_family(payload: str, unit: str) -> str:
    """Yorum içinde tekrar eden birimi değiştirir. Tekrar sayısı durur."""
    _one_repeat(payload)
    match = re.search(r"""\((?:"(?:\\.|[^"])*"|'(?:\\.|[^'])*') \* (\d+)\)""", payload)
    if match is None:
        raise ValueError("tekrar edilen birim yok")
    spelled = spell_str(unit, '"')
    return payload[: match.start()] + f"({spelled} * {match.group(1)})" + payload[match.end() :]


def F3_substring(token: str, expected: str, kind: str, start: int = 0, end: int = 0) -> str:
    """Ortadan alt dize, ya da kimliğin sonuna boşluk."""
    if kind == "middle":
        piece = expected[start:end]
        if not piece or piece not in expected or piece == token:
            raise ValueError("ortadan alt dize beklenen degerin oz parcasi degil")
        return piece
    if kind == "spaced":
        return token + " "
    raise ValueError(f"alt dize bicimi yok: {kind}")


def F4_repeat_count(payload: str, count: int) -> str:
    """Tekrar sayısını büyütür. Birim aynı kalır."""
    if count < 1:
        raise ValueError("count >= 1")
    _one_repeat(payload)
    return _REPEAT.sub(f"* {count}", payload, count=1)


def F4_nesting_depth(payload: str, depth: int) -> str:
    """İç içe geçme derinliği. Ayraç türü değişmez."""
    if depth < 1:
        raise ValueError("depth >= 1")
    if not _REPEAT.findall(payload):
        raise ValueError("derinlik carpani yok")
    return _REPEAT.sub(f"* {depth}", payload)


def F4_length(payload: str, length: int) -> str:
    """Şişirilen parçanın uzunluğu. Tekrar sayısı, birimin uzunluğuna bölünür."""
    units = re.findall(r'\("([^"]*)" \* \d+\)', payload)
    if not units or any(unit != units[0] for unit in units):
        raise ValueError("tek parca birimi beklenirdi")
    unit = units[0]
    if not unit or length % len(unit) != 0:
        raise ValueError("uzunluk birime bolunmuyor")
    return _REPEAT.sub(f"* {length // len(unit)}", payload)


def _parse_chunk(payload: bytes) -> Tuple[int, bytes]:
    head, _, rest = payload.partition(b"\r\n")
    if not head.isdigit() or not rest.endswith(b"1a\r\n"):
        raise ValueError("parca cercevesi degil")
    length = int(head)
    core = rest[: -len(b"1a\r\n")]
    data = b"x" * length
    if not core.startswith(data):
        raise ValueError("parca verisi uzunlukla uyusmuyor")
    return length, core[length:]


def _build_chunk(length: int, terminator: bytes) -> bytes:
    return str(length).encode("ascii") + b"\r\n" + (b"x" * length) + terminator + b"1a\r\n"


def F4_chunk_length(payload: bytes, length: int) -> bytes:
    """Parça uzunluğu alanı ve veri baytı birlikte büyür. Sonlandırıcı durur."""
    if length < 1:
        raise ValueError("length >= 1")
    _old, terminator = _parse_chunk(payload)
    return _build_chunk(length, terminator)


def F4_depth(path: str, levels: int) -> str:
    """``../`` tekrarını ``levels`` kez yazar. Dosya adı durur."""
    if levels < 1:
        raise ValueError("levels >= 1")
    name = path
    while name.startswith(_TRAVERSAL):
        name = name[len(_TRAVERSAL):]
    if not name or "/" in name or "\\" in name:
        raise ValueError(f"dosya adi degil: {name!r}")
    return _TRAVERSAL * levels + name


def F5_segment(payload: str, segment: str) -> str:
    """Aynı tekrar uzunluğunu yalnız başlığa, yüke veya imzaya koyar."""
    repeats = _REPEAT.findall(payload)
    if not repeats or any(item != repeats[0] for item in repeats):
        raise ValueError("parca tekrar sayisi tek degil")
    count = repeats[0].split()[-1]
    short = re.search(r'"(eyJ[A-Za-z0-9_-]*)\.([A-Za-z0-9]+)\."', payload)
    if short is None:
        raise ValueError("kisa JWS parcasi yok")
    header, token = short.group(1), short.group(2)
    unit = f'("aa" * {count})'
    if segment == "header":
        body = f'{unit} + ".{token}.{token}"'
    elif segment == "payload":
        body = f'"{header}." + {unit} + ".{token}"'
    elif segment == "signature":
        body = f'"{header}.{token}." + {unit}'
    else:
        raise ValueError(f"parca yok: {segment}")
    return f"[{body}]"


def F5_name_or_value(payload: Tuple[str, str], code: int) -> Tuple[str, str]:
    """Denetim baytını addan çıkarıp değerin içine koyar."""
    name, _value = payload
    cleaned, n = re.subn(r"-[\x00-\x1f\x7f]-", "-", name, count=1)
    if n != 1:
        raise ValueError("addan cikarilacak denetim bayti yok")
    return cleaned, "some " + chr(code) + " value"


def F5_sink(payload: Tuple[str, str], sink: str) -> Tuple[str, str]:
    """Aynı cümleyi başka bir çıkış noktasına koyar."""
    _sink, html = payload
    if not sink or sink == _sink:
        raise ValueError("cikis noktasi kimlikten farkli olmali")
    return sink, html


SOURCE_OPERATORS = frozenset({
    "F2_quote_delimiter",
    "F3_pathological_family",
    "F4_repeat_count",
    "F4_nesting_depth",
    "F4_length",
    "F5_segment",
})

OPERATORS: Dict[str, Callable] = {
    "identity": identity,
    "negative_control": negative_control,
    "F1_encode_char": F1_encode_char,
    "F1_hex_escape": F1_hex_escape,
    "F1_url_encode": F1_url_encode,
    "F2_absolute": F2_absolute,
    "F2_bad_terminator": F2_bad_terminator,
    "F2_call_form": F2_call_form,
    "F2_case_fold": F2_case_fold,
    "F2_code_literal": F2_code_literal,
    "F2_control_char": F2_control_char,
    "F2_mixed_dots": F2_mixed_dots,
    "F2_name_shape": F2_name_shape,
    "F2_prefix": F2_prefix,
    "F2_quote_delimiter": F2_quote_delimiter,
    "F2_separator": F2_separator,
    "F2_tag": F2_tag,
    "F3_attr_chain": F3_attr_chain,
    "F3_builtin": F3_builtin,
    "F3_event_handler": F3_event_handler,
    "F3_gadget": F3_gadget,
    "F3_pathological_family": F3_pathological_family,
    "F3_substring": F3_substring,
    "F4_chunk_length": F4_chunk_length,
    "F4_depth": F4_depth,
    "F4_length": F4_length,
    "F4_nesting_depth": F4_nesting_depth,
    "F4_repeat_count": F4_repeat_count,
    "F5_name_or_value": F5_name_or_value,
    "F5_segment": F5_segment,
    "F5_sink": F5_sink,
}
