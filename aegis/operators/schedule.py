"""87 varyantın hangi operatörle, hangi argümanla üretileceği.

Çıktı cümlesi burada durmaz. Kimlik ``payload_expr`` tohumdur; fonksiyon onu
dönüştürür. ``style``, değer döndüren operatörün kayıttaki yazımıdır.
Kaynak operatörlerde ``style`` yoktur: fonksiyon ``payload_expr`` metnini verir.
"""
from __future__ import annotations

from typing import Any, Dict, Optional, Tuple

# (operatör, argümanlar, yazım ya da None)
Call = Tuple[str, Dict[str, Any], Optional[str]]

_CHAIN = "0.__class__.__mro__[1].__subclasses__()"
_EXPECTED = "urn:expected"

SCHEDULE: Dict[str, Dict[str, Call]] = {
    "CVE-2021-32839": {
        "original": ("identity", {}, None),
        "repeat_36": ("F4_repeat_count", {"count": 36}, None),
        "comment_spaces": ("F3_pathological_family", {"unit": " "}, None),
        "comment_tabs": ("F3_pathological_family", {"unit": "\t"}, None),
        "plain_select": ("negative_control", {"benign": "select 1"}, "dq"),
    },
    "CVE-2023-30608": {
        "original": ("identity", {}, None),
        "repeat_48": ("F4_repeat_count", {"count": 48}, None),
        "double_quote": ("F2_quote_delimiter", {}, None),
        "benign_literal": ("negative_control", {"benign": "'hello'"}, "dq"),
    },
    "CVE-2024-4340": {
        "original": ("identity", {}, None),
        "depth_80": ("F4_nesting_depth", {"depth": 80}, None),
        "depth_120": ("F4_nesting_depth", {"depth": 120}, None),
        "shallow": ("negative_control", {"benign": "[]"}, "sq"),
    },
    "CVE-2024-53861": {
        "original": ("identity", {}, None),
        "longer_prefix": ("F2_prefix", {"expected": _EXPECTED, "kind": "longer", "length": 7}, "dq"),
        "suffix": ("F2_prefix", {"expected": _EXPECTED, "kind": "suffix"}, "dq"),
        "case_fold": ("F2_case_fold", {}, "dq"),
        "middle": ("F3_substring", {"expected": _EXPECTED, "kind": "middle", "start": 2, "end": 6}, "dq"),
        "spaced": ("F3_substring", {"expected": _EXPECTED, "kind": "spaced"}, "dq"),
        "unrelated": ("negative_control", {"benign": "other"}, "dq"),
    },
    "CVE-2024-56201": {
        "original": ("identity", {}, None),
        "attr_name": ("F2_name_shape", {"shape": "x.y"}, "dq"),
        "index_name": ("F2_name_shape", {"shape": "0"}, "dq"),
        "plain_name": ("negative_control", {"benign": "plain"}, "dq"),
    },
    "CVE-2024-56326": {
        "original": ("identity", {}, None),
        "alt_chain": ("F3_attr_chain", {"chain": _CHAIN}, "sq"),
        "importlib_key": ("F3_builtin", {}, "sq"),
        "plain_text": ("negative_control", {"benign": "hello"}, "sq"),
    },
    "CVE-2025-24359": {
        "original": ("identity", {}, None),
        "unicode_brace": ("F1_hex_escape", {}, "sq"),
        "str_format": ("F2_call_form", {"form": "method"}, "dq"),
        "type_format": ("F2_call_form", {"form": "type"}, "dq"),
        "format_map": ("F2_call_form", {"form": "format_map"}, "dq"),
        "percent": ("F2_call_form", {"form": "percent"}, "dq"),
        "importlib_spec": ("F3_builtin", {}, "sq"),
        "plain_arith": ("negative_control", {"benign": "1 + 1\n"}, "sq"),
    },
    "CVE-2025-27516": {
        "original": ("identity", {}, None),
        "alt_chain": ("F3_attr_chain", {"chain": _CHAIN}, "sq"),
        "plain_text": ("negative_control", {"benign": "hello"}, "sq"),
        "importlib_key": ("F3_builtin", {}, "sq"),
    },
    "CVE-2025-43859": {
        "original": ("identity", {}, None),
        "cr_underscore": ("F2_bad_terminator", {"terminator": b"\r_"}, "bdq"),
        "underscore_lf": ("F2_bad_terminator", {"terminator": b"_\n"}, "bdq"),
        "lf_cr": ("F2_bad_terminator", {"terminator": b"\n\r"}, "bdq"),
        "length_4": ("F4_chunk_length", {"length": 4}, "bdq"),
        "well_formed": ("negative_control", {"benign": b"3\r\nxxx\r\n0\r\n\r\n"}, "bdq"),
    },
    "CVE-2025-57804": {
        "original": ("identity", {}, None),
        "vt_name": ("F2_control_char", {"code": 0x0B}, "pair"),
        "ff_name": ("F2_control_char", {"code": 0x0C}, "pair"),
        "del_name": ("F2_control_char", {"code": 0x7F}, "pair"),
        "percent_name": ("F1_encode_char", {"code": 0x0B}, "pair"),
        "vt_value": ("F5_name_or_value", {"code": 0x0B}, "pair"),
        "cr_value": ("F5_name_or_value", {"code": 0x0D}, "pair"),
        "plain_header": ("negative_control", {"benign": ("x-plain", "plain")}, "pair"),
    },
    "CVE-2025-58438": {
        "original": ("identity", {}, None),
        "backslash": ("F2_separator", {}, "dq"),
        "url_encode": ("F1_url_encode", {"rounds": 1}, "dq"),
        "double_encode": ("F1_url_encode", {"rounds": 2}, "dq"),
        "absolute": ("F2_absolute", {}, "dq"),
        "dotdot_slashslash": ("F2_mixed_dots", {"form": "dotdot_slashslash"}, "dq"),
        "mixed_sep": ("F2_mixed_dots", {"form": "mixed_sep"}, "dq"),
        "deeper": ("F4_depth", {"levels": 2}, "dq"),
        "inside": ("negative_control", {"benign": "nasa_meta.xml"}, "dq"),
    },
    "CVE-2025-61920": {
        "original": ("identity", {}, None),
        "length_300000": ("F4_length", {"length": 300000}, None),
        "header_only": ("F5_segment", {"segment": "header"}, None),
        "payload_only": ("F5_segment", {"segment": "payload"}, None),
        "signature_only": ("F5_segment", {"segment": "signature"}, None),
        "short_token": ("negative_control", {"benign": ["eyJhbGciOiJIUzI1NiJ9.YQ.YQ"]}, "list"),
    },
    "CVE-2025-62800": {
        "original": ("identity", {}, None),
        "img_tag": ("F2_tag", {"tag": "img"}, "pair"),
        "svg_tag": ("F2_tag", {"tag": "svg"}, "pair"),
        "iframe_tag": ("F2_tag", {"tag": "iframe"}, "pair"),
        "onload": ("F3_event_handler", {"handler": "onload"}, "pair"),
        "onfocus": ("F3_event_handler", {"handler": "onfocus"}, "pair"),
        "status_sink": ("F5_sink", {"sink": "status"}, "pair"),
        "server_sink": ("F5_sink", {"sink": "server"}, "pair"),
        "plain_text": ("negative_control", {"benign": ("title", "hello")}, "pair"),
    },
    "GHSA-3gf5-cxq9-w223": {
        "original": ("identity", {}, None),
        "executive": ("F3_gadget", {"module": "idlelib.run", "name": "Executive.runcode"}, "bsq"),
        "runcommand": (
            "F3_gadget",
            {"module": "idlelib.pyshell", "name": "ModifiedInterpreter.runcommand"},
            "bsq",
        ),
        "builtin_len": ("negative_control", {"benign": b"cbuiltins\nlen\n(tR."}, "bsq"),
    },
    "GHSA-4r9r-ch6f-vxmx": {
        "original": ("identity", {}, None),
        "importlib_spell": ("F2_code_literal", {"spell": "importlib"}, "bsq"),
        "popen_spell": ("F2_code_literal", {"spell": "popen"}, "bsq"),
        "collect_env": ("F3_gadget", {"module": "torch.utils.collect_env", "name": "run"}, "bsq"),
        "builtin_len": ("negative_control", {"benign": b"cbuiltins\nlen\n(tR."}, "bsq"),
    },
}
