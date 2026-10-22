"""Kod özellik grafı: düğümler (Hafta 5 iş 2) ve kenarlar (iş 3), plan 6.4.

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
build_nodes'un tek kenar türü 'contains'dir (ebeveyn → doğrudan çocuk). İçe
aktarma, çağrı ve tanım-kullanım build_graph'tadır (iş 3, aşağıda). Anlamsal
gömme yok (Hafta 7).

==== İş 3: kenarlar ve tanım-kullanım (build_graph) ====
Kurallar ad tabanlıdır, tip çıkarımı yapılmaz; analiz bilerek yaklaşık ve
eksiktir. Çözülemeyen her şey nedeniyle sayılır.

MODÜL ADI (module_names). Dosyanın modül adı, dosyanın atası olan dizinlerden
içinde __init__.py bulunan EN ÜSTTEKİNDEN başlayan noktalı yoldur; aradaki
__init__.py'siz dizinler (paket içindeki namespace alt paketi) adın parçasıdır.
Böyle bir ata yoksa ad yalnız yapraktır. "x/__init__.py" paketin kendisidir.
Örnekler: "src/pkg/m.py" (src'de __init__.py yok, pkg'de var) -> "pkg.m";
"pkg/__init__.py" -> "pkg"; kök düzey betik "setup.py" -> "setup";
"docs/conf.py" (docs'ta __init__.py yok) -> "conf"; "src/pkg/__init__.py"
varken "src/pkg/contrib/mix/x.py" (contrib ve mix'te __init__.py yok) ->
"pkg.contrib.mix.x". Depo kökü sınırdır: kökte __init__.py olsa da ad kökten
başlar; kökteki "__init__.py"nin adı yoktur (None) ve içe aktarılamaz.
__init__.py varlığı build_graph'a verilen yollara bakılarak belirlenir
(ayrıştırılamayan __init__.py da sayılır; test dosyaları verilmediği için
yoktur). __init__.py'li atası olmayan namespace dizini ad köküdür:
"ns/pkg/m.py" -> "pkg.m"; bu yüzden "import ns.pkg.m" çözülmez ve "ns"
depodaki hiçbir modül adının en üst bileşeni değilse external sayılır. Kural
değişikliği (Hafta 6 iş 1, 2026-10-22): önceki kural ad kökünü yapraktan
yukarı ilk __init__.py'siz dizinde kesiyordu; paket içindeki namespace alt
paketlerinde adı kısaltıyordu. Aynı ad birden çok dosyaya çıkarsa
(module_collisions) o ad çözümsüzdür: ona giden içe aktarma ve çağrı
ambiguous sayılır.

İÇE AKTARMA BİRİMLERİ ve imports kenarları. Kaynak her zaman dosyanın modül
düğümüdür (içe aktarma fonksiyon içinde olsa bile); hedef modül ya da düğüm.
  - "import a.b.c [as m]": her ad bir birimdir. Ad tam olarak bir dosyaya
    çözülürse modül -> o modül, rule="import".
  - "from M import x, y" (göreli dahil): deyimin modül kısmı bir birimdir;
    M çözülürse modül -> M, rule="import_from". M ayrışmış bir dosyaya
    çözüldüyse ayrıca her ad bir birimdir: x, M'nin üst düzey bir düğümüyse
    modül -> o düğüm; değilse ve "M.x" bir modülse modül -> M.x; değilse
    M'nin x bağı (yeniden dışa aktarma, BAĞ TABLOSU) izlenir; hepsi
    rule="import_from". Paket __init__.py'sindeki "from . import sub"
    M olarak paketin kendisine çözülür ve öz kenar verir
    (pkg/__init__.py -> pkg/__init__.py); bu bilerek tutulur, birim sayımı
    bozulmasın diye. Tüketici src == dst kenarlarını süzebilir.
  - Göreli içe aktarma: paket = dosya __init__.py ise dosyanın kendi adı,
    değilse adın son bileşeni atılmış hâli; level=k için paketten k-1 bileşen
    daha atılır, sonra modül adı eklenir. Paket boşsa (kök düzey betik,
    namespace altı) ya da bileşen yetmezse çözülmez.
  - Çözülemeyen her birim tam olarak bir nedenle sayılır (unresolved_imports):
      external   : adın en üst bileşeni depodaki hiçbir modül adının en üst
                   bileşeni değil (name = en üst ad; external_modules sayacı
                   bundan gelir). M'nin x bağı dış modüle gidiyorsa da bu.
      unresolved : en üst bileşen depoda var ama tam ad yok, ya da göreli
                   içe aktarma paketin dışına taşıyor.
      ambiguous  : ad birden çok dosyaya çıkıyor ya da x için birden çok aday.
      unparsed   : ad ayrıştırılamamış bir dosyaya çıkıyor (düğümü yok).
      star       : "from M import *", M depoda ve ayrışmış. M dış ya da
                   çözümsüzse yalnız deyim birimi sayılır.
      not_node   : M çözüldü ama x düğüm, alt modül ya da izlenebilen bir bağ
                   değil (değişken, sabit, döngüde kesilen bağ).

BAĞ TABLOSU. Bir dosyada bir adın içe aktarma bağı, dosyanın HER yerindeki
(fonksiyon içi ve try/except dahil; kapsam ayrımı yok) Import/ImportFrom
deyimlerinden toplanır: "import a.b" -> a (modül "a"), "import a.b as m" ->
m (modül "a.b"), "from M import x as y" -> y (sırayla: M'nin düğümü, alt
modül M.x, M'nin kendi x bağı). Değer türleri: depo düğümü, depo modülü, dış
modül, ambiguous, çözümsüz. Aynı ada farklı değerler bağlanırsa ambiguous;
hepsi dış modülse dış kalır. Yeniden dışa aktarma (paket __init__'inde
"from .impl import f") zincir boyunca izlenir; döngü görülen dalda kesilir
(o dal çözümsüz). "import *" bağ üretmez.

ÇAĞRILAR (calls kenarı). Her ast.Call'un kaynağı, çağrıyı içeren en içteki
düğümdür; bu düğüm aralığıyla aynıdır: dekoratör, varsayılan değer, taban
sınıf ve anotasyon içindeki çağrı o def/class düğümüne yazılır, ama ad çözümü
Python'daki gibi dış kapsamda yapılır. Gövdedeki çağrının kapsamı o düğümdür.
Lambda ve comprehension kapsam açmaz. Kurallar şu sırayla denenir:
  (a) func düz ad (ast.Name). Kapsam zinciri: önce en içteki kapsam (sınıf
      gövdesindeki çağrıda sınıfın kendisi), sonra dıştaki fonksiyon
      kapsamları (sınıf kapsamları atlanır: sınıf gövdesi metotların kapsamı
      değildir), en son modül. Adı taşıyan doğrudan çocuk düğümü olan ilk
      kapsamda durulur; tek aday varsa kenar (rule "a"), birden çoksa (#2 ekli
      yeniden tanım) ambiguous.
  (b) (a) bulamazsa ve ad zincirdeki bir fonksiyonda yerel olarak bağlı
      değilse (aşağıda GÖLGELEME) adın bağına bakılır: depo içi düğümse kenar
      (rule "b"; asname ve yeniden dışa aktarma dahil).
  (c) func tam olarak "self.m" ya da "cls.m". Çağrının kapsamından dışa doğru
      ilk sınıf alınır; m o sınıfın doğrudan çocuklarında, yoksa taban
      sınıflarında aranır. Sıra BASİT DERİNLİK ÖNCELİKLİDİR (C3 değil):
      sınıfın kendisi, sonra tabanlar soldan sağa, her taban kendi atalarıyla
      birlikte; daha önce görülen sınıf atlanır. Taban ifadesi (a)/(b)/(d)
      ile bir sınıf düğümüne çözülürse kullanılır; çözülemeyen (dış, builtin,
      ambiguous) taban atlanır. Bulunursa kenar (rule "c"), MRO'daki ilk
      eşleşen sınıfta iki aday varsa ambiguous.
  (d) func "mod.f" ya da "a.b.f": en soldaki ad (a)'da yerel bir tanım değilse
      ve bağı bir depo modülüyse ara öznitelikler alt modül olarak izlenir
      ("a" + ".b" bir modül adıysa), son öznitelik o modülde (b)'deki sırayla
      aranır (düğüm, sonra modülün bağı). Düğümse kenar (rule "d").
GÖLGELEME. Bağ dosya genelinde toplandığı için (b) ve (d)'den önce Python
kapsam kuralının yerel yarısı uygulanır: çağrının kapsamındaki fonksiyonda ya
da onu çevreleyen fonksiyonlarda (sınıf kapsamları hariç) ad yerel olarak
bağlıysa (parametre, Store adı, except ... as; global / nonlocal ilanı hariç;
yani defuse'un tanım kümesi) içe aktarma bağına bakılmaz: düz ad name_unknown,
zincir tabanı attr_unknown olur. Örnek: "from pkg import g" varken
"def k(g): g()" kenar vermez. Fonksiyon içi "from x import g" Store adı
olmadığından gölgelemez. Modül ve sınıf gövdesindeki atamalar gölgeleme
sayılmaz; self / cls yeniden atansa da (c) uygulanır.
Sınıf çağrısı sınıf düğümüne bağlanır (__init__'e değil). Her çağrı ayrı bir
kenar satırıdır (src, dst, "calls", satır, kural); aynı çift arasındaki
çağrı sayısı satır sayısıdır (aynı satırdaki iki çağrı iki özdeş satırdır).

Çözülemeyen her çağrı tam olarak bir nedenle sayılır (unresolved_calls):
  dynamic      : func ne ast.Name ne ast.Attribute (f()(), x[0](), (a or b)()).
  ambiguous    : bir kural birden çok aday buldu, ya da adın / zincirdeki
                 modülün bağı ambiguous.
  external     : düz ad ya da öznitelik zincirinin en soldaki adı dış bir
                 modüle bağlı (import os; os.path.join(); from x import f; f()),
                 ya da (d)'de son öznitelik depo modülünün dışa bağıdır.
  builtin      : düz ad; (a), yerel bağ ve içe aktarma bağı yok; ad builtins
                 modülünde (koşan Python sürümüne göre; parser_version
                 çıktıda). Yerel değişken builtin adını gölgeliyorsa
                 name_unknown olur.
  name_unknown : düz ad; yukarıdakilerin hiçbiri (yerel değişken, parametre,
                 global atama, "import *" ile gelen ad, depo modülüne ya da
                 çözümsüz bir bağa giden ad). Kartın beş nedenine EK altıncı
                 nedendir: bu durum öteki beşinin tanımına girmiyor.
  attr_unknown : func ast.Attribute ve yukarıdakilerin hiçbiri (obj.m(),
                 "".join(), self.a.m(), Sinif.m() ve içe aktarılmış sınıfta
                 Sinif.m(), super().m(), MRO'da bulunamayan self.m, çevreleyen
                 sınıfı olmayan self.m, modülde bulunamayan mod.f).
Değişmez: ayrışmış dosyalardaki her ast.Call ya bir calls kenarı ya da bir
unresolved_calls kaydı üretir, ikisi birden değil. Çağrı dışı referanslar
(argüman olarak geçen fonksiyon, parantezsiz dekoratör) kenar değildir.

TANIM-KULLANIM (defuse). Her function / method düğümü için, fonksiyon içi ve
akışa duyarsız tablo: (node, var, def_line, use_line), aynı adın her tanım
satırı ile her kullanım satırı çiftinden def_line <= use_line olanlar
(tekrarsız; döngü ve dallanma yok sayılır; aynı satırdaki "x = x + 1" de
çift verir). Düğümler arası kenar değildir.
  Tanım: ast.Name Store bağlamı (atama, artırılmış atama, açıklamalı atama
    yalnız değerliyse, demet/liste/starred hedefler, for, with ... as, :=,
    comprehension hedefi; satır Name'in satırı); "except ... as ad" (handler
    satırı); parametreler (posonly, normal, *args, kwonly, **kw; satır def
    satırı, dekoratör satırı değil); lambda parametreleri (lambda satırı).
  Kullanım: ast.Name Load bağlamı. Artırılmış atamanın hedefi Store olduğu
    için kullanım sayılmaz.
  Sayılmayan bağlamalar: import adları, def/class adları, match yakalamaları.
  Kapsam: iç içe def/class GÖVDESİ dış fonksiyonun tablosuna girmez; o
    tanımın dekoratörleri, varsayılan değerleri, anotasyonları ve tabanları
    dış kapsamda değerlendiği için girer. Lambda ve comprehension kapsam
    AÇMAZ: hedefleri ve parametreleri çevreleyen fonksiyonun tanımıdır
    (Python 3'te ayrı kapsamdır; aynı adlı dış değişkenle karışabilir,
    bilerek yaklaşıktır). global / nonlocal ilan edilen adlar tablodan
    çıkarılır.

ÇIKTI (CodeGraph). build_nodes çıktısının alanlarına ek: modules
(yol -> ad), module_collisions (ad -> yollar), ref_edges (kind, src, dst,
line, rule ile sıralı), unresolved_calls (src, line, reason, callee),
unresolved_imports (src, line, reason, name), defuse (node, var, def_line,
use_line), counts (özet). Ayrıştırılamayan dosya kenar, bağ ve defuse üretmez.
"""
from __future__ import annotations

import ast
import builtins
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
    nodes, edges, err, _, _ = _file_nodes(path, source, count)
    return nodes, edges, err


def _file_nodes(path: str, source: bytes, count: CountFn):
    """file_nodes + ast ağacı ve {ast düğümü: kimlik} eşlemi (kenarlar için)."""
    if path.startswith("/") or "\\" in path or not path:
        raise ValueError(f"POSIX göreli yol bekleniyor: {path!r}")
    tree, err = _parse(path, source)
    if err is not None:
        return [], [], err, None, {}
    try:
        lines = _decode_lines(source)
    except (SyntaxError, LookupError, UnicodeDecodeError) as e:  # ast geçti ama çözme başarısız
        return [], [], ParseFailure(path, type(e).__name__, str(e), None), None, {}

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
        return [], [], ParseFailure(path, type(e).__name__, str(e), None), None, {}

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
    return nodes, edges, None, tree, {r[0]: r[1] for r in recs if r[0] is not None}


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


# ---------------------------------------------------------------- iş 3: kenarlar
# Kurallar modül docstring'inde ("İş 3").

_BUILTINS = frozenset(dir(builtins))
CALL_REASONS = ("ambiguous", "attr_unknown", "builtin", "dynamic", "external", "name_unknown")
IMPORT_REASONS = ("ambiguous", "external", "not_node", "star", "unparsed", "unresolved")
CALL_RULES = ("a", "b", "c", "d")
IMPORT_RULES = ("import", "import_from")


@dataclass(frozen=True)
class RefEdge:
    src: str
    dst: str
    kind: str  # imports | calls
    line: int
    rule: str  # a | b | c | d | import | import_from


@dataclass(frozen=True)
class UnresolvedCall:
    src: str
    line: int
    reason: str
    callee: str  # Name: ad; Attribute: noktalı zincir (taban ad değilse "?."); dynamic: <tür>


@dataclass(frozen=True)
class UnresolvedImport:
    src: str
    line: int
    reason: str
    name: str  # external: en üst ad; diğerleri: denenen ad


@dataclass(frozen=True)
class DefUse:
    node: str
    var: str
    def_line: int
    use_line: int


@dataclass
class CodeGraph(NodeGraph):
    modules: dict[str, str | None] = field(default_factory=dict)
    module_collisions: dict[str, list[str]] = field(default_factory=dict)
    ref_edges: list[RefEdge] = field(default_factory=list)
    unresolved_calls: list[UnresolvedCall] = field(default_factory=list)
    unresolved_imports: list[UnresolvedImport] = field(default_factory=list)
    defuse: list[DefUse] = field(default_factory=list)

    def counts(self) -> dict:
        def block(kind: str, rules: tuple, reasons: tuple, unres: list) -> dict:
            by_rule = {r: 0 for r in rules}
            for e in self.ref_edges:
                if e.kind == kind:
                    by_rule[e.rule] += 1
            why = {r: 0 for r in reasons}
            for u in unres:
                why[u.reason] += 1
            n_edges = sum(by_rule.values())
            return {"total": n_edges + len(unres), "edges": n_edges, "by_rule": by_rule,
                    "unresolved": len(unres), "by_reason": why}

        ext: dict[str, int] = {}
        for u in self.unresolved_imports:
            if u.reason == "external":
                ext[u.name] = ext.get(u.name, 0) + 1
        return {
            "calls": block("calls", CALL_RULES, CALL_REASONS, self.unresolved_calls),
            "imports": block("imports", IMPORT_RULES, IMPORT_REASONS, self.unresolved_imports),
            "external_modules": dict(sorted(ext.items())),
            "defuse": len(self.defuse),
            "module_collisions": len(self.module_collisions),
        }

    def to_dict(self) -> dict:
        d = super().to_dict()
        d.update({
            "modules": dict(sorted(self.modules.items())),
            "module_collisions": {k: list(v) for k, v in sorted(self.module_collisions.items())},
            "ref_edges": [asdict(e) for e in self.ref_edges],
            "unresolved_calls": [asdict(u) for u in self.unresolved_calls],
            "unresolved_imports": [asdict(u) for u in self.unresolved_imports],
            "defuse": [asdict(x) for x in self.defuse],
            "counts": self.counts(),
        })
        return d


def module_names(paths: Iterable[str]) -> dict[str, str | None]:
    """Her yolun modül adı (kural modül docstring'inde, "MODÜL ADI")."""
    pset = set(paths)

    def has_init(d: list[str]) -> bool:
        return "/".join(d + ["__init__.py"]) in pset

    out: dict[str, str | None] = {}
    for p in sorted(pset):
        if not p.endswith(".py"):
            out[p] = None
            continue
        parts = p[:-3].split("/")
        dirs, leaf = parts[:-1], parts[-1]
        comps = [] if leaf == "__init__" else [leaf]
        top = next((i for i in range(1, len(dirs) + 1) if has_init(dirs[:i])), None)
        if top is not None:
            comps = dirs[top - 1:] + comps
        out[p] = ".".join(comps) or None
    return out


def _children(val) -> list[ast.AST]:
    if isinstance(val, ast.AST):
        return [val]
    if isinstance(val, list):
        return [x for x in val if isinstance(x, ast.AST)]
    return []


def _merge(vals: list[tuple]) -> tuple | None:
    if not vals:
        return None
    if all(v == vals[0] for v in vals):
        return vals[0]
    if all(v[0] == "ext" for v in vals):
        return ("ext", min(v[1] for v in vals))
    return ("amb",)


def _is_init(path: str) -> bool:
    return path == "__init__.py" or path.endswith("/__init__.py")


class _Resolver:
    """Ad çözümü. Bağ değerleri: ("node", id) | ("mod", ad) | ("ext", en üst ad)
    | ("amb",) | ("unres",)."""

    def __init__(self, names: dict[str, str | None], nodes: list[Node],
                 imports: dict[str, list[ast.AST]], class_ast: dict[str, ast.ClassDef],
                 local_names: dict[str, set[str]]):
        self.names = names
        self.local_names = local_names  # fonksiyon kimliği -> yerel bağlanan adlar
        self.index: dict[str, list[str]] = {}
        for p, n in names.items():
            if n:
                self.index.setdefault(n, []).append(p)
        self.tops = {n.split(".")[0] for n in self.index}
        self.ok = {n.path for n in nodes}  # ayrışmış dosyalar
        self.kind = {n.id: n.kind for n in nodes}
        self.parent = {n.id: n.parent for n in nodes}
        self.path_of = {n.id: n.path for n in nodes}
        self.children: dict[str, dict[str, list[str]]] = {}
        for n in nodes:  # nodes sıralı: adaylar kaynak sırasıyla
            if n.parent is not None:
                self.children.setdefault(n.parent, {}).setdefault(n.name, []).append(n.id)
        self.imports = imports
        self.class_ast = class_ast
        self._bind: dict[tuple[str, str], tuple | None] = {}
        self._mro: dict[str, list[str]] = {}

    # -- modüller ve bağlar
    def module(self, dotted: str) -> tuple:
        ps = self.index.get(dotted)
        top = dotted.split(".")[0]
        if ps is None:
            return ("unres",) if top in self.tops else ("ext", top)
        return ("amb",) if len(ps) > 1 else ("path", ps[0])

    def from_module(self, path: str, stmt: ast.ImportFrom) -> str | None:
        if not stmt.level:
            return stmt.module
        cur = self.names.get(path)
        if not cur:
            return None
        pkg = cur if _is_init(path) else cur.rpartition(".")[0]
        parts = pkg.split(".") if pkg else []
        keep = len(parts) - (stmt.level - 1)
        if keep < 1:
            return None
        base = ".".join(parts[:keep])
        return f"{base}.{stmt.module}" if stmt.module else base

    def from_target(self, mpath: str, mname: str, x: str, seen: frozenset) -> tuple | None:
        ids = self.children.get(mpath, {}).get(x, [])
        if len(ids) == 1:
            return ("node", ids[0])
        if ids:
            return ("amb",)
        if f"{mname}.{x}" in self.index:
            return ("mod", f"{mname}.{x}")
        return self.binding(mpath, x, seen)

    def alias_value(self, path: str, stmt: ast.AST, al: ast.alias, seen: frozenset) -> tuple:
        if isinstance(stmt, ast.Import):
            top = al.name.split(".")[0]
            if top not in self.tops:
                return ("ext", top)
            return ("mod", al.name if al.asname else top)
        m = self.from_module(path, stmt)
        if m is None:
            return ("unres",)
        r = self.module(m)
        if r[0] != "path":
            return r
        return self.from_target(r[1], m, al.name, seen) or ("unres",)

    def binding(self, path: str, name: str, seen: frozenset | None = None) -> tuple | None:
        key = (path, name)
        top_query = seen is None
        if top_query and key in self._bind:
            return self._bind[key]
        seen = seen or frozenset()
        if key in seen:
            return None  # döngü: bu dal kesilir
        seen = seen | {key}
        vals = []
        for stmt in self.imports.get(path, []):
            for al in stmt.names:
                if al.name == "*":
                    continue
                if al.asname:
                    bound = al.asname
                elif isinstance(stmt, ast.Import):
                    bound = al.name.split(".")[0]
                else:
                    bound = al.name
                if bound == name:
                    vals.append(self.alias_value(path, stmt, al, seen))
        out = _merge(vals)
        if top_query:
            self._bind[key] = out
        return out

    # -- kapsam ve sınıflar
    def lookup(self, scope: str, name: str) -> list[str]:
        chain = [scope]
        s = self.parent[scope]
        while s is not None:
            if self.kind[s] != "class":
                chain.append(s)
            s = self.parent[s]
        for s in chain:
            ids = self.children.get(s, {}).get(name)
            if ids:
                return ids
        return []

    def shadowed(self, scope: str, name: str) -> bool:
        """Ad, kapsam zincirindeki bir fonksiyonda yerel olarak bağlanmış mı
        (parametre ya da Store; içe aktarma bağını gölgeler)."""
        s = scope
        first = True
        while s is not None:
            if (first or self.kind[s] != "class") and name in self.local_names.get(s, ()):
                return True
            first = False
            s = self.parent[s]
        return False

    def bases(self, cid: str) -> list[str]:
        out = []
        for b in self.class_ast[cid].bases:
            r = self.resolve(self.path_of[cid], self.parent[cid], b)
            if r[0] == "edge" and self.kind[r[1]] == "class" and r[1] != cid:
                out.append(r[1])
        return out

    def mro(self, cid: str) -> list[str]:
        if cid not in self._mro:
            out, seen, stack = [], set(), [cid]
            while stack:
                k = stack.pop()
                if k in seen:
                    continue
                seen.add(k)
                out.append(k)
                stack.extend(reversed(self.bases(k)))
            self._mro[cid] = out
        return self._mro[cid]

    # -- çağrı hedefi
    def resolve(self, path: str, scope: str, func: ast.AST) -> tuple:
        """("edge", hedef, kural) ya da ("unres", neden)."""
        if isinstance(func, ast.Name):
            ids = self.lookup(scope, func.id)
            if len(ids) == 1:
                return ("edge", ids[0], "a")
            if ids:
                return ("unres", "ambiguous")
            if self.shadowed(scope, func.id):
                return ("unres", "name_unknown")
            b = self.binding(path, func.id)
            if b is not None:
                if b[0] == "node":
                    return ("edge", b[1], "b")
                return ("unres", {"amb": "ambiguous", "ext": "external"}.get(b[0], "name_unknown"))
            return ("unres", "builtin" if func.id in _BUILTINS else "name_unknown")
        if not isinstance(func, ast.Attribute):
            return ("unres", "dynamic")
        attrs, v = [], func
        while isinstance(v, ast.Attribute):
            attrs.append(v.attr)
            v = v.value
        attrs.reverse()
        if not isinstance(v, ast.Name):
            return ("unres", "attr_unknown")
        if v.id in ("self", "cls") and len(attrs) == 1:
            return self.self_method(scope, attrs[0])
        if self.lookup(scope, v.id) or self.shadowed(scope, v.id):
            return ("unres", "attr_unknown")
        b = self.binding(path, v.id)
        if b is None or b[0] in ("node", "unres"):
            return ("unres", "attr_unknown")
        if b[0] == "amb":
            return ("unres", "ambiguous")
        if b[0] == "ext":
            return ("unres", "external")
        return self.module_attr(b[1], attrs)

    def self_method(self, scope: str, m: str) -> tuple:
        s = scope
        while s is not None and self.kind[s] != "class":
            s = self.parent[s]
        if s is None:
            return ("unres", "attr_unknown")
        for k in self.mro(s):
            ids = self.children.get(k, {}).get(m, [])
            if len(ids) == 1:
                return ("edge", ids[0], "c")
            if ids:
                return ("unres", "ambiguous")
        return ("unres", "attr_unknown")

    def module_attr(self, mname: str, attrs: list[str]) -> tuple:
        for a in attrs[:-1]:
            if f"{mname}.{a}" not in self.index:
                return ("unres", "attr_unknown")
            mname = f"{mname}.{a}"
        r = self.module(mname)
        if r[0] == "amb":
            return ("unres", "ambiguous")
        if r[0] != "path":
            return ("unres", "attr_unknown")
        t = self.from_target(r[1], mname, attrs[-1], frozenset())
        if t is None:
            return ("unres", "attr_unknown")
        if t[0] == "node":
            return ("edge", t[1], "d")
        return ("unres", {"amb": "ambiguous", "ext": "external"}.get(t[0], "attr_unknown"))


def _callee_text(func: ast.AST) -> str:
    if isinstance(func, ast.Name):
        return func.id
    if not isinstance(func, ast.Attribute):
        return f"<{type(func).__name__}>"
    attrs, v = [], func
    while isinstance(v, ast.Attribute):
        attrs.append(v.attr)
        v = v.value
    head = v.id if isinstance(v, ast.Name) else "?"
    return ".".join([head] + attrs[::-1])


def _import_edges(r: _Resolver, path: str) -> tuple[list[RefEdge], list[UnresolvedImport]]:
    edges: list[RefEdge] = []
    unres: list[UnresolvedImport] = []

    def to_module(line: int, dotted: str, rule: str) -> None:
        m = r.module(dotted)
        if m[0] == "path" and m[1] in r.ok:
            edges.append(RefEdge(path, m[1], "imports", line, rule))
        elif m[0] == "path":
            unres.append(UnresolvedImport(path, line, "unparsed", dotted))
        elif m[0] == "ext":
            unres.append(UnresolvedImport(path, line, "external", m[1]))
        else:
            reason = "ambiguous" if m[0] == "amb" else "unresolved"
            unres.append(UnresolvedImport(path, line, reason, dotted))

    for stmt in r.imports.get(path, []):
        line = stmt.lineno
        if isinstance(stmt, ast.Import):
            for al in stmt.names:
                to_module(line, al.name, "import")
            continue
        m = r.from_module(path, stmt)
        if m is None:
            unres.append(UnresolvedImport(path, line, "unresolved",
                                          "." * stmt.level + (stmt.module or "")))
            continue
        to_module(line, m, "import_from")
        mod = r.module(m)
        if not (mod[0] == "path" and mod[1] in r.ok):
            continue
        for al in stmt.names:
            if al.name == "*":
                unres.append(UnresolvedImport(path, line, "star", m))
                continue
            t = r.from_target(mod[1], m, al.name, frozenset())
            full = f"{m}.{al.name}"
            if t is None or t[0] == "unres":
                unres.append(UnresolvedImport(path, line, "not_node", full))
            elif t[0] == "node":
                edges.append(RefEdge(path, t[1], "imports", line, "import_from"))
            elif t[0] == "mod":
                to_module(line, t[1], "import_from")
            elif t[0] == "ext":
                unres.append(UnresolvedImport(path, line, "external", t[1]))
            else:
                unres.append(UnresolvedImport(path, line, "ambiguous", full))
    return edges, unres


def _call_edges(r: _Resolver, path: str, tree: ast.Module, astmap: dict
                ) -> tuple[list[RefEdge], list[UnresolvedCall]]:
    edges: list[RefEdge] = []
    unres: list[UnresolvedCall] = []
    # (ast düğümü, kaynak düğüm kimliği, ad çözümünün kapsamı); yığınla gezinme,
    # derin ağaçlarda RecursionError olmasın diye
    stack: list[tuple[ast.AST, str, str]] = [(c, path, path) for c in ast.iter_child_nodes(tree)]
    while stack:
        n, src, scope = stack.pop()
        nid = astmap.get(n)
        if nid is not None:  # class / def: gövde kendi kapsamında, gerisi dış kapsamda
            for fname, val in ast.iter_fields(n):
                for c in _children(val):
                    stack.append((c, nid, nid if fname == "body" else scope))
            continue
        if isinstance(n, ast.Call):
            res = r.resolve(path, scope, n.func)
            if res[0] == "edge":
                edges.append(RefEdge(src, res[1], "calls", n.lineno, res[2]))
            else:
                unres.append(UnresolvedCall(src, n.lineno, res[1], _callee_text(n.func)))
        for c in ast.iter_child_nodes(n):
            stack.append((c, src, scope))
    return edges, unres


def _scan(fn: ast.AST) -> tuple[dict[str, set[int]], dict[str, set[int]], set[str]]:
    """Fonksiyonun kendi tablosu: (tanımlar, kullanımlar, global/nonlocal adlar)."""
    defs: dict[str, set[int]] = {}
    uses: dict[str, set[int]] = {}
    excluded: set[str] = set()

    def add_params(a: ast.arguments, line: int) -> None:
        for arg in [*a.posonlyargs, *a.args, a.vararg, *a.kwonlyargs, a.kwarg]:
            if arg is not None:
                defs.setdefault(arg.arg, set()).add(line)

    add_params(fn.args, fn.lineno)
    stack: list[ast.AST] = list(fn.body)
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.ClassDef, *_DEF)):  # iç içe tanım: gövde hariç
            for fname, val in ast.iter_fields(n):
                if fname != "body":
                    stack.extend(_children(val))
            continue
        if isinstance(n, ast.Name):
            if isinstance(n.ctx, ast.Store):
                defs.setdefault(n.id, set()).add(n.lineno)
            elif isinstance(n.ctx, ast.Load):
                uses.setdefault(n.id, set()).add(n.lineno)
            continue
        if isinstance(n, (ast.Global, ast.Nonlocal)):
            excluded.update(n.names)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            defs.setdefault(n.name, set()).add(n.lineno)
        elif isinstance(n, ast.Lambda):
            add_params(n.args, n.lineno)
        elif isinstance(n, ast.AnnAssign) and n.value is None and isinstance(n.target, ast.Name):
            stack.append(n.annotation)  # "x: int" bağlamaz
            continue
        stack.extend(ast.iter_child_nodes(n))
    return defs, uses, excluded


def _defuse(fn: ast.AST, nid: str) -> list[DefUse]:
    defs, uses, excluded = _scan(fn)
    out = []
    for var, dl in defs.items():
        if var in excluded or var not in uses:
            continue
        for d in dl:
            for u in uses[var]:
                if d <= u:
                    out.append(DefUse(nid, var, d, u))
    return out


def build_graph(files: Iterable[tuple[str, bytes]], count: CountFn) -> CodeGraph:
    """build_nodes'un düğüm, contains kenarı ve hata çıktısı + imports / calls
    kenarları, çözümsüz kayıtlar ve defuse (kurallar modül docstring'inde).

    Aynı yol iki kez verilirse ValueError. Çıktı girdi sırasından bağımsızdır.
    """
    g = CodeGraph()
    parsed: dict[str, tuple[ast.Module, dict]] = {}
    paths: set[str] = set()
    for path, source in files:
        if path in paths:
            raise ValueError(f"yinelenen yol: {path}")
        paths.add(path)
        nodes, edges, err, tree, astmap = _file_nodes(path, source, count)
        g.nodes.extend(nodes)
        g.edges.extend(edges)
        if err is not None:
            g.errors.append(err)
        else:
            parsed[path] = (tree, astmap)
    g.nodes.sort(key=lambda n: (n.path, n.start, -n.end, n.id))
    g.edges.sort(key=lambda e: (e.src, e.dst, e.kind))
    g.errors.sort(key=lambda e: e.path)

    g.modules = module_names(paths)
    by_name: dict[str, list[str]] = {}
    for p, n in g.modules.items():
        if n:
            by_name.setdefault(n, []).append(p)
    g.module_collisions = {n: sorted(ps) for n, ps in by_name.items() if len(ps) > 1}

    imports: dict[str, list[ast.AST]] = {}
    class_ast: dict[str, ast.ClassDef] = {}
    local_names: dict[str, set[str]] = {}
    for path, (tree, astmap) in parsed.items():
        imports[path] = sorted(
            (n for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))),
            key=lambda n: (n.lineno, n.col_offset))
        class_ast.update({nid: a for a, nid in astmap.items() if isinstance(a, ast.ClassDef)})
        for a, nid in astmap.items():
            if isinstance(a, _DEF):
                defs, _, excluded = _scan(a)
                local_names[nid] = set(defs) - excluded
    r = _Resolver(g.modules, g.nodes, imports, class_ast, local_names)

    for path in sorted(parsed):
        tree, astmap = parsed[path]
        e, u = _import_edges(r, path)
        g.ref_edges.extend(e)
        g.unresolved_imports.extend(u)
        e, u = _call_edges(r, path, tree, astmap)
        g.ref_edges.extend(e)
        g.unresolved_calls.extend(u)
        for a, nid in astmap.items():
            if isinstance(a, _DEF):
                g.defuse.extend(_defuse(a, nid))
    g.ref_edges.sort(key=lambda e: (e.kind, e.src, e.dst, e.line, e.rule))
    g.unresolved_calls.sort(key=lambda u: (u.src, u.line, u.reason, u.callee))
    g.unresolved_imports.sort(key=lambda u: (u.src, u.line, u.reason, u.name))
    g.defuse = sorted(set(g.defuse), key=lambda x: (x.node, x.var, x.def_line, x.use_line))
    return g
