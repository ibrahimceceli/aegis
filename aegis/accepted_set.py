"""Geçerli kapı kararı ve kabul edilmiş varyant paketi.

Aynı varyant birden fazla koşuda durabilir. Geçerli satır şöyle seçilir:

- `SUPERSEDING_RUN` içindeki örnekte yazılı etiket, eski koşunun yerine geçer.
  CVE-2025-58438 için `rest-witness`, CVE-2025-24359 için `catalog-guard`.
- `flaky` içeren etiketler teyittir. Kararı değiştirmemişlerse geçerli satır
  flaky olmayan etikettir (CVE-2021-32839 `catalog`, CVE-2023-30608 `pilot`).
- Bunun dışında bir varyantın flaky olmayan tek etiketi olmalıdır. İki tane varsa
  kural eksiktir ve seçim hata verir; en yeni satır sessizce alınmaz.

`gate_results_current` görünümü aynı kuralı taşır. Kabul paketi bu satırlardan
`accepted` olanları alır. `negative_control` paydaya girmez.
"""
from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

SUPERSEDING_RUN = {
    "CVE-2025-58438": "rest-witness",
    "CVE-2025-24359": "catalog-guard",
}

RULE = (
    "superseding_runs tablosundaki etiket eski kosunun yerine gecer. "
    "flaky iceren etiketler teyittir, gecerli satirin yerine gecmez. "
    "Tabloda olmayan ornekte flaky olmayan tam bir etiket gecerlidir."
)

Key = Tuple[str, str]


class CanonicalRunError(ValueError):
    """Geçerli koşu tek satıra inmiyor."""


def canonical_label(cve_id: str, labels: Iterable[str]) -> str:
    """Bu örneğin bu varyantı için geçerli run_label."""
    found = set(labels)
    preferred = SUPERSEDING_RUN.get(cve_id)
    if preferred is not None:
        if preferred not in found:
            raise CanonicalRunError(f"{cve_id}: gecerli kosu yok: {preferred} (bulunan {sorted(found)})")
        return preferred
    ordinary = sorted(label for label in found if "flaky" not in label)
    if len(ordinary) != 1:
        raise CanonicalRunError(f"{cve_id}: tek gecerli kosu yok, bulunan {sorted(found)}")
    return ordinary[0]


def current_view_sql() -> str:
    """gate_results_current. Python kuraliyla ayni secimi yapar."""
    branches = " ".join(
        f"WHEN '{cve}' THEN '{label}'" for cve, label in SUPERSEDING_RUN.items()
    )
    return f"""
DROP VIEW IF EXISTS gate_results_current;
CREATE VIEW gate_results_current AS
SELECT g.*
FROM gate_results g
WHERE g.run_label = (
    CASE g.cve_id
        {branches}
        ELSE (
            SELECT s.run_label
            FROM gate_results s
            WHERE s.cve_id = g.cve_id
              AND s.variant_id = g.variant_id
              AND instr(s.run_label, 'flaky') = 0
            GROUP BY s.cve_id, s.variant_id
            HAVING COUNT(DISTINCT s.run_label) = 1
        )
    END
);
"""


def ensure_current_view(conn: sqlite3.Connection) -> None:
    conn.executescript(current_view_sql())


def current_rows(conn: sqlite3.Connection) -> List[sqlite3.Row]:
    """Her (cve_id, variant_id) için tek geçerli satır. Görünümle aynı küme olmalı."""
    grouped: Dict[Key, List[sqlite3.Row]] = defaultdict(list)
    for row in conn.execute("SELECT * FROM gate_results"):
        grouped[(row["cve_id"], row["variant_id"])].append(row)
    chosen: List[sqlite3.Row] = []
    for (cve_id, variant_id), group in sorted(grouped.items()):
        label = canonical_label(cve_id, [row["run_label"] for row in group])
        match = [row for row in group if row["run_label"] == label]
        if len(match) != 1:
            raise CanonicalRunError(f"{cve_id}/{variant_id}: {label} satiri tek degil")
        chosen.append(match[0])
    return chosen


def _payload(spec: Mapping[str, Any], cve_id: str, variant_id: str) -> str:
    if spec.get("operator_id") is None or "payload_expr" not in spec:
        raise CanonicalRunError(f"{cve_id}/{variant_id}: payload kaydi eksik")
    return spec["payload_expr"]


def build_package(
    conn: sqlite3.Connection,
    payloads: Mapping[Key, Mapping[str, Any]],
    order: Optional[Sequence[Key]] = None,
) -> Dict[str, Any]:
    """Geçerli kararların kabul paketi. payloads: (cve, variant) -> kayıt."""
    rows = current_rows(conn)
    rank = {key: i for i, key in enumerate(order or [])}
    by_cve: Dict[str, List[sqlite3.Row]] = defaultdict(list)
    for row in rows:
        by_cve[row["cve_id"]].append(row)

    examples = []
    files: Dict[str, Dict[str, Any]] = {}
    excluded: List[Key] = []
    for cve_id in sorted(by_cve):
        group = by_cve[cve_id]
        accepted = []
        for row in sorted(group, key=lambda r: rank.get((cve_id, r["variant_id"]), 10**9)):
            if row["decision"] != "accepted":
                continue
            if row["operator_id"] == "negative_control":
                excluded.append((cve_id, row["variant_id"]))
                continue
            spec = payloads.get((cve_id, row["variant_id"]))
            if spec is None:
                raise CanonicalRunError(f"{cve_id}/{row['variant_id']}: payload katalogda yok")
            if spec["operator_id"] != row["operator_id"]:
                raise CanonicalRunError(
                    f"{cve_id}/{row['variant_id']}: operator {row['operator_id']} "
                    f"katalogda {spec['operator_id']}"
                )
            accepted.append(
                {
                    "variant_id": row["variant_id"],
                    "operator_id": row["operator_id"],
                    "payload_expr": _payload(spec, cve_id, row["variant_id"]),
                    "run_label": row["run_label"],
                    "decision": "accepted",
                }
            )
        run_labels = sorted({row["run_label"] for row in group})
        examples.append(
            {
                "cve_id": cve_id,
                "run_labels": run_labels,
                "measured": len(group),
                "accepted": len(accepted),
                "accepted_ids": [item["variant_id"] for item in accepted],
            }
        )
        files[cve_id] = {"cve_id": cve_id, "run_labels": run_labels, "variants": accepted}
    return {
        "manifest": {
            "rule": RULE,
            "superseding_runs": dict(SUPERSEDING_RUN),
            "examples": examples,
            "excluded_negative_controls": [
                {"cve_id": cve, "variant_id": vid} for cve, vid in excluded
            ],
        },
        "files": files,
    }


def write_package(package: Mapping[str, Any], out_dir: Path) -> None:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    _dump(out_dir / "manifest.json", package["manifest"])
    keep = {"manifest.json"}
    for cve_id, body in package["files"].items():
        name = f"{cve_id}.json"
        keep.add(name)
        _dump(out_dir / name, body)
    for stale in out_dir.glob("*.json"):
        if stale.name not in keep:
            stale.unlink()


def _dump(path: Path, body: Any) -> None:
    text = json.dumps(body, ensure_ascii=False, indent=1) + "\n"
    path.write_bytes(text.encode("utf-8"))
