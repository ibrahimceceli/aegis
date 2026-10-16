"""Geçerli kapı kararlarının örnek, operatör ve aile dökümü.

Sayımlar `gate_results_current` satırlarıdır: aynı varyantın eski koşusu
yeniden sayılmaz. Aile, operatör kimliğinin F1–F5 önekidir. `identity` ve
`negative_control` aile değildir.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

DECISIONS = (
    "accepted",
    "rejected_not_positive",
    "rejected_not_relevant",
    "rejected_wrong_failure",
    "infra_error",
)

DECISION_LABELS = {
    "accepted": "Kabul",
    "rejected_not_positive": "Pozitif değil",
    "rejected_not_relevant": "İlgili değil",
    "rejected_wrong_failure": "Yanlış başarısızlık",
    "infra_error": "Altyapı",
}

FAMILIES = ("F1", "F2", "F3", "F4", "F5")


def family_of(operator_id: str) -> Optional[str]:
    head = operator_id.split("_", 1)[0]
    return head if head in FAMILIES else None


def _blank() -> Dict[str, int]:
    return {name: 0 for name in DECISIONS}


def _add(bucket: Dict[str, int], decision: str) -> None:
    if decision not in bucket:
        raise ValueError(f"bilinmeyen karar: {decision}")
    bucket[decision] += 1


def summarize(rows: Iterable[Mapping[str, Any]]) -> Dict[str, Any]:
    """Üç kesit. Her kovada karar sayıları ve measured toplamı vardır."""
    by_example: Dict[str, Dict[str, int]] = defaultdict(_blank)
    by_operator: Dict[str, Dict[str, Any]] = {}
    by_family: Dict[str, Dict[str, int]] = {name: _blank() for name in FAMILIES}
    outside = _blank()
    for row in rows:
        decision = row["decision"]
        cve_id = row["cve_id"]
        operator_id = row["operator_id"]
        _add(by_example[cve_id], decision)
        slot = by_operator.get(operator_id)
        if slot is None:
            slot = {"counts": _blank(), "examples": set(), "family": family_of(operator_id)}
            by_operator[operator_id] = slot
        _add(slot["counts"], decision)
        slot["examples"].add(cve_id)
        family = family_of(operator_id)
        if family is None:
            _add(outside, decision)
        else:
            _add(by_family[family], decision)
    return {
        "by_example": dict(by_example),
        "by_operator": by_operator,
        "by_family": by_family,
        "outside_family": outside,
    }


def measured(counts: Mapping[str, int]) -> int:
    return sum(counts[name] for name in DECISIONS)


def markdown_tables(stats: Mapping[str, Any], example_order: Optional[Sequence[str]] = None) -> str:
    """Kataloga yapıştırılacak üç tablo."""
    examples = list(example_order or sorted(stats["by_example"]))
    for cve_id in stats["by_example"]:
        if cve_id not in examples:
            examples.append(cve_id)
    lines = ["### Örnek", "", _header("Örnek"), _rule()]
    total = _blank()
    for cve_id in examples:
        counts = stats["by_example"].get(cve_id, _blank())
        lines.append(_row(cve_id, counts))
        for name in DECISIONS:
            total[name] += counts[name]
    lines.append(_row("Toplam", total))
    lines += ["", "### Aile", ""]
    lines.append(_header("Aile"))
    lines.append(_rule())
    family_total = _blank()
    for family in FAMILIES:
        counts = stats["by_family"][family]
        lines.append(_row(family, counts))
        for name in DECISIONS:
            family_total[name] += counts[name]
    lines.append(_row("F1–F5 toplam", family_total))
    lines.append(_row("identity ve negative_control", stats["outside_family"]))
    lines += ["", "### Operatör", ""]
    lines.append(_header("Operatör", "Aile", "Örnekler"))
    lines.append(_rule(extra=2))
    operators = sorted(
        stats["by_operator"],
        key=lambda name: (stats["by_operator"][name]["family"] or "Z", name),
    )
    n_examples = len(stats["by_example"])
    for name in operators:
        slot = stats["by_operator"][name]
        if n_examples > 1 and len(slot["examples"]) == n_examples:
            examples_cell = "ölçülen örneklerin hepsi"
        else:
            examples_cell = ", ".join(sorted(slot["examples"]))
        lines.append(_row(f"`{name}`", slot["counts"], slot["family"] or "—", examples_cell))
    return "\n".join(lines) + "\n"


def _header(*lead: str) -> str:
    cols = list(lead) + ["Ölçülen", *[DECISION_LABELS[name] for name in DECISIONS]]
    return "| " + " | ".join(cols) + " |"


def _rule(extra: int = 0) -> str:
    return "| " + " | ".join(["---"] * (1 + extra + 1 + len(DECISIONS))) + " |"


def _row(label: str, counts: Mapping[str, int], *middle: str) -> str:
    cells: List[str] = [label, *middle, str(measured(counts))]
    cells.extend(str(counts[name]) for name in DECISIONS)
    return "| " + " | ".join(cells) + " |"
