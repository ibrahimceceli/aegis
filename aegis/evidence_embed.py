"""Kanıt derleyicinin düğüm ve sorgu embedding'leri (Hafta 7 iş 2, plan 6.5).

Bu modül saf Python'dur: model, tokenizer, torch ve numpy yüklemez. Model ve
tokenizer dışarıdan verilir (scripts/embed_candidates.py yerel UniXcoder'ı yükler,
testler sahte nesne verir):
  - tokenizer.encode(metin) -> list[int]   özel tokenlar olmadan, kesmeden
  - tokenizer.wrap(ids)     -> list[int]   özel tokenları ekler (UniXcoder:
                                           <s> <encoder-only> </s> ... </s>)
  - encoder(grup)           -> list[list[float]]
        grup: aynı uzunlukta girdi kimliği dizileri; dönüş dizi başına havuzlanmış
        (normalize edilmemiş) vektör, aynı sırayla.

Düğüm metni (node_text):
  "# <path>::<qualname>\\n# <imza>\\n<kendi kaynağı>"   (class / function / method)
  "# <path>\\n<kendi kaynağı>"                           (module)
qualname'de #2 gibi kimlik son eki yoktur (başlık kaynaktaki adı verir). Kendi kaynağı
aegis.codegraph'ın own_tokens için saydığı metnin aynısıdır: own_texts, file_nodes'u
sayacı kaydeden bir sayaçla çağırır ve düğüm başına ikinci metni (own) alır; kural
codegraph'ta tek yerde kalır (satır düzeyinde doğrudan çocuklar çıkarılır).

Sorgu metni (query_text): istemin modele gösterdiği aralık: aegis.prompting.
build_user_prompt'un ilk satırından ("Vulnerability: <id>") sonra başlayıp kod
bölümünün başlığından (QUERY_END) önce biten metin, yani "Weakness type: ..." ve
"Description: ..." satırları; özet çok satırlıysa (boş satır içerse bile) bütünüyle.
CWE ve özet scripts/build_prompts.py::advisory_info'dan gelir; burada yeni metin
yazılmaz. prompt_has_query istem dosyasındaki kullanıcı mesajında aynı aralığı
karşılaştırır.

Kesme (encode_one): ids = tokenizer.encode(metin); n_tokens = len(ids) (özel tokenlar
hariç). Özel tokenlarla birlikte max_tokens'ı aşan metin baştan kesilir: ilk
max_tokens - len(wrap([])) içerik tokenı tutulur (UniXcoder'da 1 024 - 4 = 1 020). truncated = 1, cut = atılan
içerik tokenı sayısı.

Gruplama (length_groups): dolgu yoktur. Diziler (uzunluk, girdi sırası) ile sıralanır,
yalnız aynı uzunluktakiler bir gruba girer, grup en çok batch_max dizi. Dolayısıyla
attention mask hep birdir ve dolgu sonucu etkilemez; sıra belirlenimcidir.

Normalizasyon (l2_normalize): float64'te L2 normu math.fsum ile, bölüm float32'ye
yuvarlanır. Sıfır vektör hatadır. Kosinüs (cosine) float32 değerler üzerinden float64
ve math.fsum ile (toplama sırasından bağımsız) hesaplanır.

.npy (npy_bytes / read_npy): NumPy biçim 1.0, '<f4', C sırası, iki boyutlu. Başlık
numpy.save'in yazdığıyla aynıdır; numpy.load okur. Zaman damgası yok, iki koşu bayt
bayt aynıdır.
"""
from __future__ import annotations

import ast
import math
import struct
from typing import Callable, Iterable, Protocol, Sequence

from aegis import codegraph as G
from aegis import prompting as P

NPY_MAGIC = b"\x93NUMPY\x01\x00"
# build_user_prompt'ta açıklamadan sonra gelen ilk sabit metin (boş satır + kod başlığı)
QUERY_END = "\n\nVulnerable code (the vulnerability is in or around these excerpts):\n"


class Tokenizer(Protocol):
    def encode(self, text: str) -> list[int]: ...
    def wrap(self, ids: list[int]) -> list[int]: ...


Encoder = Callable[[list[list[int]]], list[list[float]]]


class EmbedError(ValueError):
    pass


def own_texts(path: str, source: bytes) -> tuple[list[G.Node], dict[str, str]]:
    """file_nodes'un düğümleri ve düğüm başına kendi metni (own_tokens'ın saydığı metin).

    _file_nodes her düğüm için sırayla count(text), count(own) çağırır; sayaç bu
    metinleri kaydeder. Ayrıştırılamayan dosyada ([], {}).
    """
    seen: list[str] = []

    def record(s: str) -> int:
        seen.append(s)
        return 0

    nodes, _, err = G.file_nodes(path, source, record)
    if err is not None:
        return [], {}
    if len(seen) != 2 * len(nodes):
        raise EmbedError(f"{path}: sayaç çağrı sayısı beklenmiyor ({len(seen)} != 2x{len(nodes)})")
    return nodes, {n.id: seen[2 * i + 1] for i, n in enumerate(nodes)}


def node_text(kind: str, path: str, qualname: str, signature: str | None, own: str) -> str:
    if kind == "module":
        return f"# {path}\n{own}"
    return f"# {path}::{qualname}\n# {signature}\n{own}"


def _query_head(vuln_id: str) -> str:
    return f"Vulnerability: {vuln_id}\n"


def query_text(vuln_id: str, cwes: list[str], summary: str) -> str:
    full = P.build_user_prompt(vuln_id, cwes, summary, [])
    head = _query_head(vuln_id)
    if not full.startswith(head):
        raise EmbedError(f"istem kalıbı beklenmiyor: {full[:40]!r}")
    end = full.rindex(QUERY_END)  # özet bu metni içerse bile kalıbınki sonuncudur
    q = full[len(head):end]
    if not q.startswith("Weakness type: ") or "\nDescription: " not in q:
        raise EmbedError(f"istem kalıbı beklenmiyor: {q[:40]!r}")
    return q


def prompt_has_query(user: str, vuln_id: str, query: str) -> bool:
    """Kullanıcı mesajı tam olarak başlık + sorgu + QUERY_END ile mi başlıyor."""
    return user.startswith(_query_head(vuln_id) + query + QUERY_END)


def encode_one(tok: Tokenizer, text: str, max_tokens: int) -> tuple[list[int], int, int]:
    """(girdi kimlikleri, n_tokens, cut); n_tokens özel tokenlar hariç tam uzunluk."""
    ids = list(tok.encode(text))
    room = max_tokens - len(tok.wrap([]))
    if room <= 0:
        raise EmbedError(f"max_tokens çok küçük: {max_tokens}")
    kept = ids[:room]
    return list(tok.wrap(kept)), len(ids), len(ids) - len(kept)


def length_groups(lengths: Sequence[int], batch_max: int) -> list[list[int]]:
    """Dizin grupları: eşit uzunluk, (uzunluk, sıra) sırasıyla, grup başına <= batch_max."""
    if batch_max < 1:
        raise EmbedError(f"batch_max >= 1 olmalı: {batch_max}")
    order = sorted(range(len(lengths)), key=lambda i: (lengths[i], i))
    groups: list[list[int]] = []
    for i in order:
        if groups and lengths[groups[-1][0]] == lengths[i] and len(groups[-1]) < batch_max:
            groups[-1].append(i)
        else:
            groups.append([i])
    return groups


def f32(x: float) -> float:
    return struct.unpack("<f", struct.pack("<f", x))[0]


def l2_normalize(vec: Sequence[float]) -> list[float]:
    norm = math.sqrt(math.fsum(float(x) * float(x) for x in vec))
    if not norm or not math.isfinite(norm):
        raise EmbedError(f"normlanamayan vektör (norm={norm})")
    return [f32(float(x) / norm) for x in vec]


def cosine(u: Sequence[float], v: Sequence[float]) -> float:
    if len(u) != len(v):
        raise EmbedError(f"boyut farklı: {len(u)} != {len(v)}")
    dot = math.fsum(a * b for a, b in zip(u, v))
    nu = math.sqrt(math.fsum(a * a for a in u))
    nv = math.sqrt(math.fsum(b * b for b in v))
    return dot / (nu * nv)


def embed_texts(texts: Sequence[str], tok: Tokenizer, encoder: Encoder, max_tokens: int,
                batch_max: int) -> list[tuple[list[float], int, int]]:
    """Metin başına (normalize float32 vektör, n_tokens, cut), girdi sırasıyla."""
    enc = [encode_one(tok, t, max_tokens) for t in texts]
    out: list = [None] * len(texts)
    for grp in length_groups([len(e[0]) for e in enc], batch_max):
        pooled = encoder([enc[i][0] for i in grp])
        if len(pooled) != len(grp):
            raise EmbedError(f"encoder {len(grp)} dizi için {len(pooled)} vektör döndü")
        for i, vec in zip(grp, pooled):
            out[i] = (l2_normalize(vec), enc[i][1], enc[i][2])
    dims = {len(o[0]) for o in out}
    if len(dims) > 1:
        raise EmbedError(f"vektör boyutları farklı: {sorted(dims)}")
    return out


def ranking(sims: dict[str, float]) -> list[str]:
    """Düğüm kimlikleri benzerliğe göre azalan; eşitlikte kimlik sırası."""
    return sorted(sims, key=lambda k: (-sims[k], k))


def npy_bytes(rows: Sequence[Sequence[float]], dim: int) -> bytes:
    for r in rows:
        if len(r) != dim:
            raise EmbedError(f"satır boyutu {len(r)} != {dim}")
    header = f"{{'descr': '<f4', 'fortran_order': False, 'shape': ({len(rows)}, {dim}), }}"
    pad = 64 - (len(NPY_MAGIC) + 2 + len(header) + 1) % 64
    header = header + " " * (pad % 64) + "\n"
    body = b"".join(struct.pack(f"<{dim}f", *r) for r in rows)
    return NPY_MAGIC + struct.pack("<H", len(header)) + header.encode("latin1") + body


def read_npy(blob: bytes) -> tuple[tuple[int, int], list[list[float]]]:
    if not blob.startswith(NPY_MAGIC):
        raise EmbedError("npy biçimi 1.0 değil")
    hlen = struct.unpack("<H", blob[8:10])[0]
    meta = ast.literal_eval(blob[10:10 + hlen].decode("latin1"))
    if meta.get("descr") != "<f4" or meta.get("fortran_order") or len(meta.get("shape", ())) != 2:
        raise EmbedError(f"beklenmeyen npy başlığı: {meta}")
    n, d = meta["shape"]
    body = blob[10 + hlen:]
    if len(body) != 4 * n * d:
        raise EmbedError("npy gövde uzunluğu tutmuyor")
    flat = struct.unpack(f"<{n * d}f", body)
    return (n, d), [list(flat[i * d:(i + 1) * d]) for i in range(n)]


def total_rows(rows: Iterable[tuple]) -> list[tuple]:
    """Örnek satırlarından ALL satırları: anahtar başına pay ve payda toplamı."""
    tot: dict[str, list[int]] = {}
    for _, key, num, den in rows:
        t = tot.setdefault(key, [0, 0])
        t[0] += num
        t[1] += den
    return [("ALL", k, v[0], v[1]) for k, v in sorted(tot.items())]
