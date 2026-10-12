"""K1 mutasyon uygunluğu: elle notlandırılan girdilerden kararı KODLA türetir.

Karar, `data/payloads/payload_annotations.json` içindeki dört yargıdan çıkar. Yargılar
elle verilir ve gözden geçirilebilir; karar kuralı burada tek yerde durur, böylece
bir yargı değişince tablo yeniden üretilir ve kural tezde olduğu gibi anlatılabilir.

Yargılar:
  payload_in_test        Testte, değiştirilebilir bir girdi (dize/bayt/sayı/yapı/çağrılabilir)
                         var mı? Yalnızca durum, sahte nesne ya da kategorik yapılandırma
                         doğrulayan testlerde 'no'.
  operator_status        covered: plan 6.1 kataloğunda bu zayıflık için satır var.
                         extend:  satır yok ama F1-F5 ailelerinden operatör tanımlanabilir.
                         none:    anlamlı bir mutasyon boyutu yok.
  gate_discriminates     Varyant kabul kapısının pozitiflik koşulu (zafiyetli sürümde
                         başarısız) payload'a bağlı mı? 'no' ise test, payload'dan
                         bağımsız bir nedenle (ör. yalnızca düzeltmede var olan sınıf adı)
                         başarısız olur ve kapı ayırt edemez.
  assertion_generalizes  yes:          doğrulama varyantlarda aynen geçerli
                                       (istisna, zaman eşiği, göreli eşitlik, tespit).
                         derivable:    beklenen çıktı payload'dan sabit bir fonksiyonla
                                       türetilebilir (ör. html.escape).
                         needs_rewrite: tam çıktı eşitliği ya da yapılandırmaya bağlı
                                       beklenti; özelliğe yeniden yazılmalı.
                         no:           durum/sahte nesne doğrulaması.
  variant_space          rich:   birden çok bağımsız boyut ya da aile.
                         narrow: tek boyut (ör. yalnızca bir sayı ya da harf büyüklüğü).

Kural:
  not_applicable  payload_in_test != yes  VEYA  operator_status == none  VEYA
                  gate_discriminates != yes
  applicable      aksi hâlde, assertion_generalizes in {yes, derivable} VE variant_space == rich
  partial         diğer tüm durumlar
`needs_new_operators` = (operator_status == extend): uygunluk, katalogun genişletilmesine bağlı.
"""
from __future__ import annotations

from typing import Any, Dict, List

PAYLOAD_IN_TEST = {"yes", "no"}
OPERATOR_STATUS = {"covered", "extend", "none"}
GATE = {"yes", "no"}
GENERALIZES = {"yes", "derivable", "needs_rewrite", "no"}
VARIANT_SPACE = {"rich", "narrow", "-"}
FAMILIES = {"F1", "F2", "F3", "F4", "F5"}
CATALOG_ROWS = {"CWE-22", "CWE-78/77", "CWE-94/95", "CWE-502", "CWE-918", "CWE-79", "CWE-1333/400", "CWE-611", "-"}
ELIGIBILITY = ("applicable", "partial", "not_applicable")


def validate(a: Dict[str, Any]) -> List[str]:
    """Kayıttaki tutarsızlıkları listeler (boş liste = geçerli)."""
    errs: List[str] = []
    cid = a.get("cve_id", "?")

    def need(field: str, allowed) -> None:
        if a.get(field) not in allowed:
            errs.append(f"{cid}: {field}={a.get(field)!r} geçersiz (beklenen {sorted(allowed)})")

    need("payload_in_test", PAYLOAD_IN_TEST)
    need("operator_status", OPERATOR_STATUS)
    need("gate_discriminates", GATE)
    need("assertion_generalizes", GENERALIZES)
    need("variant_space", VARIANT_SPACE)
    need("catalog_row", CATALOG_ROWS)

    fams = a.get("operator_families", "")
    if fams == "-":
        if a.get("operator_status") != "none":
            errs.append(f"{cid}: operator_families '-' ama operator_status={a.get('operator_status')}")
    else:
        bad = set(fams.split(";")) - FAMILIES
        if bad:
            errs.append(f"{cid}: bilinmeyen operatör ailesi {sorted(bad)}")
        if a.get("operator_status") == "none":
            errs.append(f"{cid}: operator_status=none ama aileler verilmiş")
    if a.get("operator_status") == "covered" and a.get("catalog_row") == "-":
        errs.append(f"{cid}: operator_status=covered ama catalog_row '-'")
    if a.get("operator_status") == "extend" and a.get("catalog_row") != "-":
        errs.append(f"{cid}: operator_status=extend ama catalog_row dolu (satır varsa 'covered' olmalı)")
    return errs


def classify(a: Dict[str, Any]) -> str:
    if (
        a["payload_in_test"] != "yes"
        or a["operator_status"] == "none"
        or a["gate_discriminates"] != "yes"
    ):
        return "not_applicable"
    if a["assertion_generalizes"] in ("yes", "derivable") and a["variant_space"] == "rich":
        return "applicable"
    return "partial"


def reason(a: Dict[str, Any]) -> str:
    """Kararın hangi koşuldan çıktığı (tabloda gerekçe sütunu)."""
    if a["payload_in_test"] != "yes":
        return "testte değiştirilebilir payload yok"
    if a["operator_status"] == "none":
        return "anlamlı mutasyon boyutu yok"
    if a["gate_discriminates"] != "yes":
        return "kabul kapısı ayırt edemiyor (pozitiflik koşulu boş)"
    why = []
    if a["assertion_generalizes"] not in ("yes", "derivable"):
        why.append("doğrulama yeniden yazılmalı" if a["assertion_generalizes"] == "needs_rewrite" else "doğrulama genellenemiyor")
    if a["variant_space"] != "rich":
        why.append("varyant uzayı dar")
    return "; ".join(why) if why else "tüm koşullar sağlandı"


def needs_new_operators(a: Dict[str, Any]) -> bool:
    return a["operator_status"] == "extend"
