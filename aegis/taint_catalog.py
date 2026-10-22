"""Taint kaynak/havuz katalogu: yükleme, şema denetimi ve kalıp eşleme.

Katalog `data/taint/catalog.json` içindedir ve eşleştirmeden (Hafta 6 iş 3) önce
sabitlenir. Yalnız CWE tanımlarından ve genel Python API bilgisinden yazılmıştır;
örneklerin kaynağına, grafına, düzeltmesine, exploit testine ya da varyantlarına
bakılmamıştır. Örneğe özel kural yoktur.

Şema (bilinmeyen alan hatadır):
  version         "1"
  common_sources  kalıp listesi; tüm CWE'ler için ortak kullanıcı girdisi
  cwes            CWE -> {name, why, sinks, sanitizers}; yol aramaya girer
  out_of_taint    CWE -> gerekçe; klasik taint akışına uymaz, yol aramaya girmez
Bir CWE ya `cwes` ya `out_of_taint` içindedir, ikisinde birden olamaz.
`sinks` boş olamaz; `sanitizers` boş olabilir.

Kalıp: {pattern, match, form, why} ve listeye göre bir ek zorunlu alan.
`why` tek satır, boş olamaz.
  common_sources kalıbı: specificity
         specific: adı kullanıcı/dış girdiyi doğrudan anlatır (HTTP istek
                   alanları, argv, ortam değişkeni, stdin).
         broad:    genel okuma/çözme çağrısı (`?.read`, `json.loads`,
                   `base64.b64decode`); dönen veri girdi olabilir de olmayabilir de.
  sanitizers kalıbı: strength
         strong: çağrının kendisi bu CWE için nötrleştirir ya da reddeder.
         weak:   yalnız aday; etkisi argümana, desene ya da sonrasındaki
                 karşılaştırmaya bağlıdır (`?.replace`, `len`, `os.path.realpath`).
  sinks kalıbı: ek alan yok.
Bu iki işaretin iş 3–6'da nasıl kullanılacağına burada karar verilmez.
Aynı kalıp hem kaynak hem bir CWE'nin havuzu olabilir (`?.read`: 400/770/1284);
bu durum kaynağın gerekçesinde yazılıdır.
  form   call:   çağrılan şey (grafın `UnresolvedCall.callee` metni ya da çözülen
                 çağrının hedef düğümü).
         access: çağrısız öznitelik/ad erişimi (ör. `sys.argv`). Graf bugün
                 yalnız çağrıları metin olarak tutar; access kalıplarını hangi
                 metinle eşleyeceğine iş 3 karar verir.
  match  exact:  metin kalıba birebir eşit. Kalıp `?` içermez.
                 `open` -> `open`; `x.open` eşleşmez.
         suffix: metin kalıba eşit ya da `.` + kalıp ile biter (nokta sınırında
                 sonek). Kalıpta en az bir nokta vardır, `?` yoktur.
                 `request.args` -> `request.args`, `self.request.args`,
                 `?.request.args`; `req.args` eşleşmez.
         attr:   kalıp `?.ad` biçimindedir; metinde en az bir nokta vardır ve
                 son bileşen `ad`dır. `?.read` -> `f.read`, `?.read`,
                 `a.b.read`; çıplak `read` eşleşmez.

Takma ad çözümü yoktur. `import subprocess as sp; sp.run(...)` metni `sp.run`
olur ve `subprocess.run` kalıbıyla eşleşmez; `from subprocess import run` sonrası
`run(...)` da eşleşmez. Çok yaygın takma adlar (`ET`, `np`, `pd`) katalogda ayrı
kalıp olarak yazılır; diğerleri bilinen kaçaktır ve denetimde (iş 6) sayılır.

Çözülen çağrının hedefi düğüm kimliğidir (`<path>::<qualname>`). `node_callee`
bunu `?.<qualname>` metnine çevirir (`#k` son eki atılır); böylece yalnız attr kalıpları (son bileşen)
ve `?`'siz sonekler (qualname soneki) eşleşebilir. Yol bilgisi eşlemeye girmez.

Eşleme belirlenimcidir: `match` eşleşen kalıpları katalog sırasıyla döndürür.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional

VERSION = "1"
TOP_KEYS = {"version", "common_sources", "cwes", "out_of_taint"}
CWE_KEYS = {"name", "why", "sinks", "sanitizers"}
PATTERN_KEYS = {"pattern", "match", "form", "why"}
MATCH_KINDS = {"exact", "suffix", "attr"}
FORMS = {"call", "access"}
SPECIFICITY = {"specific", "broad"}
STRENGTH = {"strong", "weak"}
# liste -> (ek zorunlu alan, değer kümesi)
SOURCE_EXTRA = ("specificity", SPECIFICITY)
SANITIZER_EXTRA = ("strength", STRENGTH)

_CWE_RE = re.compile(r"CWE-[1-9][0-9]*")


class CatalogError(ValueError):
    """Katalog şemaya uymuyor."""


def _no_dup_keys(pairs: List[tuple]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise CatalogError(f"tekrarlanan anahtar: {k}")
        out[k] = v
    return out


def _why(where: str, value: Any) -> None:
    if not isinstance(value, str) or not value.strip():
        raise CatalogError(f"{where}: bos gerekce")
    if "\n" in value:
        raise CatalogError(f"{where}: gerekce tek satir olmali")


def _keys(where: str, obj: Any, keys: set) -> None:
    if not isinstance(obj, dict):
        raise CatalogError(f"{where}: nesne bekleniyor")
    missing = sorted(keys - obj.keys())
    unknown = sorted(obj.keys() - keys)
    if missing:
        raise CatalogError(f"{where}: eksik alan {missing}")
    if unknown:
        raise CatalogError(f"{where}: bilinmeyen alan {unknown}")


def _check_pattern(where: str, p: Any, extra: Optional[tuple] = None) -> None:
    _keys(where, p, PATTERN_KEYS | ({extra[0]} if extra else set()))
    if extra and p[extra[0]] not in extra[1]:
        raise CatalogError(f"{where}: {extra[0]} {p[extra[0]]!r} {sorted(extra[1])} disinda")
    text, kind = p["pattern"], p["match"]
    if p["form"] not in FORMS:
        raise CatalogError(f"{where}: form {p['form']!r} {sorted(FORMS)} disinda")
    if kind not in MATCH_KINDS:
        raise CatalogError(f"{where}: match {kind!r} {sorted(MATCH_KINDS)} disinda")
    if not isinstance(text, str) or not text:
        raise CatalogError(f"{where}: bos kalip")
    parts = text.split(".")
    if kind == "attr":
        ok = len(parts) == 2 and parts[0] == "?" and parts[1].isidentifier()
    else:
        ok = all(s.isidentifier() for s in parts) and (kind == "exact" or len(parts) > 1)
    if not ok:
        raise CatalogError(f"{where}: {text!r} {kind} kalibi bicimine uymuyor")
    _why(where, p["why"])


def _check_patterns(where: str, items: Any, allow_empty: bool,
                    extra: Optional[tuple] = None) -> None:
    if not isinstance(items, list):
        raise CatalogError(f"{where}: liste bekleniyor")
    if not items and not allow_empty:
        raise CatalogError(f"{where}: bos liste")
    seen = set()
    for i, p in enumerate(items):
        _check_pattern(f"{where}[{i}]", p, extra)
        key = (p["pattern"], p["match"], p["form"])
        if key in seen:
            raise CatalogError(f"{where}[{i}]: tekrarlanan kalip {key}")
        seen.add(key)


def validate(doc: Any, expected_cwes: Optional[Iterable[str]] = None) -> None:
    """Şema denetimi; uymayan ilk yerde CatalogError."""
    _keys("katalog", doc, TOP_KEYS)
    if doc["version"] != VERSION:
        raise CatalogError(f"version {doc['version']!r}, beklenen {VERSION!r}")
    _check_patterns("common_sources", doc["common_sources"], allow_empty=False,
                    extra=SOURCE_EXTRA)
    for side in ("cwes", "out_of_taint"):
        if not isinstance(doc[side], dict):
            raise CatalogError(f"{side}: nesne bekleniyor")
        for cwe in doc[side]:
            if not _CWE_RE.fullmatch(cwe):
                raise CatalogError(f"{side}: gecersiz CWE anahtari {cwe!r}")
    for cwe, entry in doc["cwes"].items():
        _keys(cwe, entry, CWE_KEYS)
        if not isinstance(entry["name"], str) or not entry["name"].strip():
            raise CatalogError(f"{cwe}: bos ad")
        _why(cwe, entry["why"])
        _check_patterns(f"{cwe}.sinks", entry["sinks"], allow_empty=False)
        _check_patterns(f"{cwe}.sanitizers", entry["sanitizers"], allow_empty=True,
                        extra=SANITIZER_EXTRA)
    for cwe, why in doc["out_of_taint"].items():
        _why(f"out_of_taint.{cwe}", why)
    both = sorted(doc["cwes"].keys() & doc["out_of_taint"].keys())
    if both:
        raise CatalogError(f"iki tarafta birden: {both}")
    if expected_cwes is not None:
        expected = set(expected_cwes)
        present = doc["cwes"].keys() | doc["out_of_taint"].keys()
        if present - expected:
            raise CatalogError(f"beklenmeyen CWE: {sorted(present - expected)}")
        if expected - present:
            raise CatalogError(f"katalogda olmayan CWE: {sorted(expected - present)}")


def load_catalog(path: str | Path, expected_cwes: Optional[Iterable[str]] = None
                 ) -> Dict[str, Any]:
    """Katalogu okur ve şemayı denetler. `expected_cwes` verilirse her biri tam bir tarafta olmalı."""
    with open(path, encoding="utf-8") as f:
        doc = json.load(f, object_pairs_hook=_no_dup_keys)
    validate(doc, expected_cwes)
    return doc


def catalog_sha256(path: str | Path) -> str:
    """Katalog dosyasının baytlarının sha256'sı."""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def node_callee(node_id: str) -> Optional[str]:
    """Çözülen çağrı hedefi `<path>::<qualname>[#k]` -> `?.<qualname>`; modül düğümü için None.

    Yineleme son eki (`#2`) atılır: aynı qualname'in her tanımı aynı metni verir.
    """
    if "::" not in node_id:
        return None
    return "?." + node_id.split("::", 1)[1].split("#", 1)[0]


def pattern_matches(text: str, p: Mapping[str, Any]) -> bool:
    """Tek kalıp; anlam modül belgesinde."""
    pat, kind = p["pattern"], p["match"]
    if kind == "exact":
        return text == pat
    if kind == "suffix":
        return text == pat or text.endswith("." + pat)
    if kind == "attr":
        head, _, last = text.rpartition(".")
        return bool(head) and last == pat[2:]
    raise CatalogError(f"bilinmeyen match: {kind!r}")


def match(text: str, patterns: Iterable[Mapping[str, Any]],
          form: Optional[str] = None) -> List[Mapping[str, Any]]:
    """`text` ile eşleşen kalıplar, verilen sırayla. `form` verilirse yalnız o biçimdekiler."""
    return [p for p in patterns
            if (form is None or p["form"] == form) and pattern_matches(text, p)]
