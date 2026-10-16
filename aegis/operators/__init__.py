"""Operatör kütüphanesi. Kimlik cümlesinden 87 varyantın ``payload_expr`` metnini üretir."""
from __future__ import annotations

import ast
from typing import Any, Dict, List, Mapping

from aegis.operators.schedule import SCHEDULE
from aegis.operators.spelling import spell
from aegis.operators.transforms import OPERATORS, SOURCE_OPERATORS
from aegis.operators.transforms import (  # noqa: F401
    F1_encode_char,
    F1_hex_escape,
    F1_url_encode,
    F2_absolute,
    F2_bad_terminator,
    F2_call_form,
    F2_case_fold,
    F2_code_literal,
    F2_control_char,
    F2_mixed_dots,
    F2_name_shape,
    F2_prefix,
    F2_quote_delimiter,
    F2_separator,
    F2_tag,
    F3_attr_chain,
    F3_builtin,
    F3_event_handler,
    F3_gadget,
    F3_pathological_family,
    F3_substring,
    F4_chunk_length,
    F4_depth,
    F4_length,
    F4_nesting_depth,
    F4_repeat_count,
    F5_name_or_value,
    F5_segment,
    F5_sink,
    identity,
    negative_control,
)


class OperatorError(ValueError):
    """Çizelge ile kayıtlı varyant örtüşmüyor ya da dönüşüm uygulanamıyor."""


def produce_payload_expr(cve_id: str, variant_id: str, identity_expr: str, operator_id: str) -> str:
    """Kayıtlı operatör kimliği ile çizelgedeki çağrı aynı olmalıdır."""
    try:
        operator, args, style = SCHEDULE[cve_id][variant_id]
    except KeyError as exc:
        raise OperatorError(f"cizelgede yok: {cve_id}/{variant_id}") from exc
    if operator != operator_id:
        raise OperatorError(
            f"{cve_id}/{variant_id}: kayit {operator_id}, cizelge {operator}"
        )
    if operator == "identity":
        return identity_expr
    fn = OPERATORS[operator]
    if operator in SOURCE_OPERATORS:
        if style is not None:
            raise OperatorError(f"{operator} kaynak dondurur, yazim stili almaz")
        return fn(identity_expr, **args)
    if style is None:
        raise OperatorError(f"{operator} deger dondurur, yazim stili yok")
    # Negatif kontrol kimliği dönüştürmez. Tohum ifade literal olmayabilir.
    payload = None if operator == "negative_control" else ast.literal_eval(identity_expr)
    try:
        value = fn(payload, **args)
    except (ValueError, TypeError) as exc:
        raise OperatorError(f"{cve_id}/{variant_id}: {exc}") from exc
    return spell(value, style)


def reproduce_variant_sets(recorded: Mapping[str, List[Mapping[str, Any]]]) -> Dict[str, List[Dict[str, Any]]]:
    """Kayıtlı kümelerin kopyası. Yalnız ``payload_expr`` operatörden gelir.

    Sıra, hipotez ve not kayıttan alınır. Parmak izi bu yüzden, üretilen
    cümle kayıttakinden sapınca değişir.
    """
    identities: Dict[str, str] = {}
    recorded_keys = set()
    for variants in recorded.values():
        for variant in variants:
            recorded_keys.add((variant["cve_id"], variant["variant_id"]))
            if variant["operator_id"] == "identity":
                identities[variant["cve_id"]] = variant["payload_expr"]
    scheduled = {(cve, vid) for cve, rows in SCHEDULE.items() for vid in rows}
    if scheduled != recorded_keys:
        missing = sorted(recorded_keys - scheduled)
        extra = sorted(scheduled - recorded_keys)
        raise OperatorError(f"cizelge farki: eksik {missing}, fazla {extra}")
    if set(identities) != {cve for cve, _vid in recorded_keys}:
        raise OperatorError("her ornegin bir identity satiri olmali")

    out: Dict[str, List[Dict[str, Any]]] = {}
    for name, variants in recorded.items():
        rows = []
        for variant in variants:
            cve_id = variant["cve_id"]
            expr = produce_payload_expr(
                cve_id, variant["variant_id"], identities[cve_id], variant["operator_id"]
            )
            rows.append({**variant, "payload_expr": expr})
        out[name] = rows
    return out
