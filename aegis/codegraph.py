"""Kod özellik grafı: düğümler (Hafta 5 iş 2, plan 6.4).

Graf yalnız zafiyetli sürümün test dışı kaynağından kurulur. Kapsam süzgeci
çağırandadır: manifestin is_test=1 dosyaları bu modüle verilmez
(bkz. non_test_rows). Varyant, payload, düzeltme veya exploit testi okunmaz.

Düğüm türleri: module, class, function, method.
  - method   : gövdesi doğrudan bir sınıf gövdesinde (if/try/with gibi bileşik
               deyimlerin içi dahil) tanımlanan def / async def.
               staticmethod ve classmethod da metottur.
  - function : diğer her def / async def (modül düzeyi, fonksiyon içi, metot içi).
  - class    : her class (iç içe ve fonksiyon içi dahil).
  - Lambda düğüm olmaz.

qualname kuralı Python'un __qualname__ kuralıdır:
  - sınıf gövdesindeki tanım      : <sınıf qualname>.<ad>      (Dış.İç, C.m)
  - fonksiyon gövdesindeki tanım  : <fonksiyon qualname>.<locals>.<ad>
                                    (f.<locals>.g, C.m.<locals>.h)
  - modül düzeyi                  : <ad>
Kapsam yalnız class / def / async def ile açılır; if, try, with, for, while,
match gövdeleri kapsam açmaz.

Kimlik: modül için <path>, diğerleri için <path>::<qualname> (path POSIX göreli).
Aynı kimlik bir dosyada birden çok kez çıkarsa (koşullu tanım, yeniden tanım)
kaynaktaki ilk tanım düz kimliği alır, sonrakiler sırasıyla #2, #3, ... son ekini
alır. Aynı qualname'li iki tanım iç içe olamaz, dolayısıyla "kaynak sırası"
başlangıç satırı sırasıdır. Yinelenen bir sınıfın çocuklarının qualname'i
değişmez (A.m); onların kimliği de aynı kurala göre ayrışır (A.m#2). Ebeveyn
bağı kimlikle tutulduğundan çocuk-ebeveyn eşleşmesi belirsiz kalmaz. '#'
tanımlayıcılarda geçmediği için son ek gerçek bir qualname ile çakışmaz.

Satır aralığı (1-tabanlı, iki uç dahil): başlangıç = min(lineno, dekoratör
lineno'ları), bitiş = end_lineno (prompting._enclosing_blocks ile aynı). Modülün
aralığı 1..n_lines; boş dosyada end = 0 (boş aralık). n_lines, manifestteki
count_lines ile aynıdır (lone \\r satır sonu da sayılır, aşağıya bakın).

İmza ast.unparse ile: "def ad(args) -> dönüş", "async def ...",
"class Ad(tabanlar, anahtar=...)"; tip parametreleri (3.12) varsa ad ile
parantez arasına yazılır. Dekoratörler imzaya girmez. Modülün imzası None.

Token maliyeti dışarıdan verilen sayaçla (CountFn) hesaplanır; bu modül
tokenizer yüklemez. Metin, prompting._slice gibi satırların "\\n" ile
birleşimidir (son satırdan sonra "\\n" yok). İstem başlığının maliyeti eklenmez.
  - tokens     = count(düğümün [başlangıç, bitiş] satırları)
  - own_tokens = count(aynı satırlardan, doğrudan çocuk düğümlerin aralıklarındaki
                 satırlar çıkarıldıktan sonra kalan satırlar, sıraları korunarak
                 "\\n" ile birleştirilmiş). Çıkarma satır düzeyindedir; çocukların
                 aralıkları tüm torunları kapsar. Bir çocukla paylaşılan satır
                 bütünüyle çocuğa yazılır; Python sözdiziminde class/def kendi
                 mantıksal satırında başladığından bu yalnız çocuğun ilk ve son
                 satırı için olur ve o satırlarda ebeveyne ait kod bulunmaz.
  Yaprak düğümde iki metin aynıdır, dolayısıyla her belirlenimci sayaçta
  own_tokens == tokens. own_tokens <= tokens yalnız satır çıkarınca artmayan
  (monoton) sayaçlarda garantidir (kelime sayısı, karakter sayısı). BPE gibi
  toplamsal olmayan sayaçlarda bu GARANTİ EDİLMEZ ve değer kırpılmaz: own_tokens
  o metnin gerçek maliyetidir, çünkü bütçe kısıtlı seçimde (Hafta 7) kırpılmış
  bir değer bütçe aşımına yol açar.

Ayrıştırma bayt girdi üzerinde, uyarılar bastırılarak yapılır (kodlama
bildirimi ve BOM ast.parse'ta doğru işlenir). Ayrıştırılamayan dosya düğüm
üretmez; ParseFailure kaydı döner (yol, hata türü, mesaj, satır). Ayrışıp da
metni çözülemeyen ya da gezinmede/ast.unparse'ta RecursionError veren dosya da
aynı biçimde kaydedilir. Metin için
çözme tokenize.detect_encoding ile yapılır; \\r\\n ve tek \\r, ast'in satır
numaralarıyla tutarlı olsun diye \\n'e çevrilir (str.splitlines kullanılmaz:
\\x0c, \\x1c, \\u2028 gibi karakterlerde de böler ve satırları kaydırır).

Belirlenimcilik: düğümler (path, başlangıç, -bitiş, kimlik) anahtarıyla
sıralanır (ebeveyn çocuklarından önce gelir); kenarlar (src, dst) ile, hatalar
path ile. to_dict() JSON'a çevrilebilir; parser_version = sys.version_info[:3].
Bu işte tek kenar türü 'contains'dir (ebeveyn → doğrudan çocuk). İçe aktarma,
çağrı ve tanım-kullanım kenarları iş 3'tedir. Anlamsal gömme yok (Hafta 7).
"""
from __future__ import annotations

import ast
import io
import sys
import tokenize
import warnings
from dataclasses import asdict, dataclass, field
from typing import Callable, Iterable

CountFn = Callable[[str], int]

PARSER_VERSION = tuple(sys.version_info[:3])

_DEF = (ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass(frozen=True)
class Node:
    id: str
    kind: str  # module | class | function | method
    path: str
    qualname: str  # modülde ""
    name: str  # modülde dosya adı (uzantısız)
    parent: str | None  # ebeveyn kimliği; modülde None
    start: int  # 1-tabanlı, dahil
    end: int
    signature: str | None
    tokens: int
    own_tokens: int


@dataclass(frozen=True)
class Edge:
    src: str
    dst: str
    kind: str = "contains"


@dataclass(frozen=True)
class ParseFailure:
    path: str
    error_type: str
    message: str
    lineno: int | None


@dataclass
class NodeGraph:
    nodes: list[Node] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
    errors: list[ParseFailure] = field(default_factory=list)
    parser_version: tuple[int, int, int] = PARSER_VERSION

    def to_dict(self) -> dict:
        return {
            "parser_version": list(self.parser_version),
            "nodes": [asdict(n) for n in self.nodes],
            "edges": [asdict(e) for e in self.edges],
            "errors": [asdict(e) for e in self.errors],
        }


def non_test_rows(rows: Iterable[dict]) -> list[dict]:
    """Manifest satırlarından is_test=0 olanlar (sıra korunur).

    is_test "0"/"1" (TSV) ya da 0/1 olabilir; başka değer hatadır.
    """
    out = []
    for r in rows:
        v = str(r["is_test"])
        if v not in ("0", "1"):
            raise ValueError(f"geçersiz is_test: {r['is_test']!r} ({r.get('path')})")
        if v == "0":
            out.append(r)
    return out


def _decode_lines(source: bytes) -> list[str]:
    enc, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
    text = source.decode(enc).replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()  # sondaki satır sonu yeni satır açmaz (count_lines ile aynı)
    return lines


def _span(n: ast.AST) -> tuple[int, int]:
    decos = getattr(n, "decorator_list", [])
    s = min([n.lineno] + [d.lineno for d in decos])
    return s, n.end_lineno or n.lineno


def _type_params(n: ast.AST) -> str:
    tps = getattr(n, "type_params", None) or []
    return f"[{', '.join(ast.unparse(t) for t in tps)}]" if tps else ""


def _signature(n: ast.AST) -> str:
    if isinstance(n, ast.ClassDef):
        parts = [ast.unparse(b) for b in n.bases] + [ast.unparse(k) for k in n.keywords]
        args = f"({', '.join(parts)})" if parts else ""
        return f"class {n.name}{_type_params(n)}{args}"
    prefix = "async def" if isinstance(n, ast.AsyncFunctionDef) else "def"
    sig = f"{prefix} {n.name}{_type_params(n)}({ast.unparse(n.args)})"
    if n.returns is not None:
        sig += f" -> {ast.unparse(n.returns)}"
    return sig


def _defs_in(n: ast.AST) -> list[ast.AST]:
    """n'nin altında, araya başka class/def girmeden ulaşılan tanımlar (kaynak sırasıyla)."""
    found: list[ast.AST] = []
    stack = list(reversed(list(ast.iter_child_nodes(n))))
    while stack:
        c = stack.pop()
        if isinstance(c, (ast.ClassDef, *_DEF)):
            found.append(c)
        else:
            stack.extend(reversed(list(ast.iter_child_nodes(c))))
    return found


def _parse(path: str, source: bytes) -> tuple[ast.Module | None, ParseFailure | None]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # eski kodda geçersiz kaçış uyarıları
            return ast.parse(source, filename=path), None
    except SyntaxError as e:
        return None, ParseFailure(path, type(e).__name__, str(e.msg), e.lineno)
    except (ValueError, UnicodeDecodeError, RecursionError, MemoryError) as e:
        return None, ParseFailure(path, type(e).__name__, str(e), None)


def file_nodes(path: str, source: bytes, count: CountFn
               ) -> tuple[list[Node], list[Edge], ParseFailure | None]:
    """Tek dosyanın düğümleri ve contains kenarları (sırasız); hata varsa ([], [], kayıt)."""
    if path.startswith("/") or "\\" in path or not path:
        raise ValueError(f"POSIX göreli yol bekleniyor: {path!r}")
    tree, err = _parse(path, source)
    if err is not None:
        return [], [], err
    try:
        lines = _decode_lines(source)
    except (SyntaxError, LookupError, UnicodeDecodeError) as e:  # ast geçti ama çözme başarısız
        return [], [], ParseFailure(path, type(e).__name__, str(e), None)

    # (ast düğümü ya da None=modül, kimlik, qualname, tür, ebeveyn kimliği, s, e)
    recs: list[tuple] = []
    seen: dict[str, int] = {}

    def make_id(qual: str) -> str:
        base = f"{path}::{qual}"
        k = seen.get(base, 0) + 1
        seen[base] = k
        return base if k == 1 else f"{base}#{k}"

    def visit(scope: ast.AST, scope_qual: str, scope_is_class: bool, parent_id: str) -> None:
        for d in _defs_in(scope):
            if not scope_qual:
                qual = d.name
            elif scope_is_class:
                qual = f"{scope_qual}.{d.name}"
            else:
                qual = f"{scope_qual}.<locals>.{d.name}"
            if isinstance(d, ast.ClassDef):
                kind = "class"
            else:
                kind = "method" if scope_is_class else "function"
            nid = make_id(qual)
            s, e = _span(d)
            recs.append((d, nid, qual, kind, parent_id, s, e))
            visit(d, qual, isinstance(d, ast.ClassDef), nid)

    stem = path.rsplit("/", 1)[-1]
    stem = stem[:-3] if stem.endswith(".py") else stem
    recs.append((None, path, "", "module", None, 1, len(lines)))
    try:
        visit(tree, "", False, path)
        sigs = {r[1]: _signature(r[0]) for r in recs if r[0] is not None}
    except RecursionError as e:  # aşırı derin ifade: ast.unparse / gezinme
        return [], [], ParseFailure(path, type(e).__name__, str(e), None)

    children: dict[str, list[tuple[int, int]]] = {}
    for r in recs:
        if r[4] is not None:
            children.setdefault(r[4], []).append((r[5], r[6]))

    nodes: list[Node] = []
    edges: list[Edge] = []
    for d, nid, qual, kind, parent, s, e in recs:
        text = "\n".join(lines[s - 1: e])
        covered = set()
        for cs, ce in children.get(nid, []):
            covered.update(range(cs, ce + 1))
        own = "\n".join(lines[i - 1] for i in range(s, e + 1) if i not in covered)
        nodes.append(Node(
            id=nid, kind=kind, path=path, qualname=qual,
            name=stem if d is None else d.name, parent=parent, start=s, end=e,
            signature=sigs.get(nid),
            tokens=count(text), own_tokens=count(own),
        ))
        if parent is not None:
            edges.append(Edge(parent, nid))
    return nodes, edges, None


def build_nodes(files: Iterable[tuple[str, bytes]], count: CountFn) -> NodeGraph:
    """files: (POSIX göreli yol, ham bayt) çiftleri; test dosyaları süzülmüş olmalı.

    Aynı yol iki kez verilirse ValueError.
    """
    g = NodeGraph()
    paths: set[str] = set()
    for path, source in files:
        if path in paths:
            raise ValueError(f"yinelenen yol: {path}")
        paths.add(path)
        nodes, edges, err = file_nodes(path, source, count)
        g.nodes.extend(nodes)
        g.edges.extend(edges)
        if err is not None:
            g.errors.append(err)
    g.nodes.sort(key=lambda n: (n.path, n.start, -n.end, n.id))
    g.edges.sort(key=lambda e: (e.src, e.dst, e.kind))
    g.errors.sort(key=lambda e: e.path)
    return g
