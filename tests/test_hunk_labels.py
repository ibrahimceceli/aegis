"""Plan 6.3.1 iş 3 (parça): hunk etiketleri taslağı (`data/oracle_validity/hunk_labels.tsv`).

Etiketler yalnız gold diff + advisory'den yazılır (karar 2026-11-09 (7)); bu test
yalnız biçimi ve manifestle birebir eşleşmeyi sınar, etiketin içeriğini değil.
"""
import csv
import io
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LABELS = ROOT / "data" / "oracle_validity" / "hunk_labels.tsv"
MANIFEST = ROOT / "data" / "oracle_validity" / "partial" / "manifest.tsv"

COLUMNS = ["vid", "hunk_no", "path", "old_start", "etiket", "gerekce", "onay"]
ETIKETLER = {"ilgili", "ilgisiz", "belirsiz"}
ONAYLAR = {"taslak", "onaylandi"}
KEY = ("vid", "hunk_no", "path", "old_start")


def _read_tsv(raw: bytes) -> tuple[list[str], list[dict]]:
    text = raw.decode("utf-8")
    reader = csv.reader(io.StringIO(text, newline=""), delimiter="\t",
                        quoting=csv.QUOTE_NONE)
    rows = list(reader)
    header, body = rows[0], rows[1:]
    return header, [dict(zip(header, r)) | {"_n": len(r)} for r in body]


def validate(raw: bytes, manifest_keys: list[tuple]) -> list[str]:
    """Bulunan sorunların listesi; boş liste geçerli demek."""
    problems = []
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return ["utf-8 değil"]
    if raw.startswith(b"\xef\xbb\xbf"):
        problems.append("BOM var")
    if b"\r" in raw:
        problems.append("CR var (LF bekleniyor)")
    if not raw.endswith(b"\n"):
        problems.append("son satır LF ile bitmiyor")
    header, rows = _read_tsv(raw.replace(b"\r", b""))
    if header != COLUMNS:
        problems.append(f"başlık: {header}")
        return problems
    for i, r in enumerate(rows, start=2):
        if r["_n"] != len(COLUMNS):
            problems.append(f"satır {i}: {r['_n']} alan")
            continue
        if r["etiket"] not in ETIKETLER:
            problems.append(f"satır {i}: etiket {r['etiket']!r}")
        if r["onay"] not in ONAYLAR:
            problems.append(f"satır {i}: onay {r['onay']!r}")
        if not r["gerekce"].strip():
            problems.append(f"satır {i}: gerekçe boş")
    keys = [tuple(r.get(k) for k in KEY) for r in rows]
    if keys != manifest_keys:
        problems.append("anahtarlar ya da sıra manifestle aynı değil")
    if len(set(keys)) != len(keys):
        problems.append("yinelenen anahtar")
    return problems


def _manifest_keys() -> list[tuple]:
    with MANIFEST.open(encoding="utf-8", newline="") as f:
        return [tuple(r[k] for k in KEY) for r in csv.DictReader(f, delimiter="\t")]


@pytest.fixture(scope="module")
def raw() -> bytes:
    return LABELS.read_bytes()


@pytest.fixture(scope="module")
def mkeys() -> list[tuple]:
    return _manifest_keys()


def test_manifest_has_56_hunks(mkeys):
    assert len(mkeys) == 56


def test_labels_file_valid(raw, mkeys):
    assert validate(raw, mkeys) == []


def test_labels_cover_all_56(raw, mkeys):
    _, rows = _read_tsv(raw)
    assert len(rows) == 56
    assert {tuple(r[k] for k in KEY) for r in rows} == set(mkeys)


def test_every_vid_in_manifest_labelled(raw, mkeys):
    _, rows = _read_tsv(raw)
    assert {r["vid"] for r in rows} == {k[0] for k in mkeys}


# --- validate() sorunları gerçekten yakalıyor mu (sentetik) ---

_HDR = "\t".join(COLUMNS)
_KEYS = [("V1", "1", "a.py", "10"), ("V1", "2", "a.py", "40")]


def _make(rows: list[list[str]], sep: str = "\n") -> bytes:
    return (sep.join([_HDR] + ["\t".join(r) for r in rows]) + sep).encode("utf-8")


_GOOD = [["V1", "1", "a.py", "10", "ilgili", "denetim ekliyor", "taslak"],
         ["V1", "2", "a.py", "40", "ilgisiz", "biçim", "onaylandi"]]


def test_validate_accepts_good():
    assert validate(_make(_GOOD), _KEYS) == []


@pytest.mark.parametrize("mutate, expect", [
    (lambda r: r[0].__setitem__(4, "ilgili?"), "etiket"),
    (lambda r: r[0].__setitem__(6, "onayli"), "onay"),
    (lambda r: r[1].__setitem__(5, "  "), "gerekçe boş"),
    (lambda r: r[1].__setitem__(5, "a\tb"), "alan"),
    (lambda r: r.reverse(), "sıra"),
    (lambda r: r.pop(), "manifestle"),
    (lambda r: r[1].__setitem__(3, "41"), "manifestle"),
])
def test_validate_rejects(mutate, expect):
    rows = [list(r) for r in _GOOD]
    mutate(rows)
    problems = validate(_make(rows), _KEYS)
    assert any(expect in p for p in problems), problems


def test_validate_rejects_crlf():
    assert any("CR" in p for p in validate(_make(_GOOD, sep="\r\n"), _KEYS))


def test_validate_rejects_non_utf8():
    raw = _make(_GOOD).replace("biçim".encode("utf-8"), "biçim".encode("cp1254"))
    assert validate(raw, _KEYS) == ["utf-8 değil"]


def test_validate_rejects_bom():
    assert any("BOM" in p for p in validate(b"\xef\xbb\xbf" + _make(_GOOD), _KEYS))
