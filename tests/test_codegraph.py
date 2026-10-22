import json
import sys
import textwrap

import pytest

from aegis import codegraph as G


def words(text: str) -> int:
    return len(text.split())


def chars(text: str) -> int:
    return len(text)


def _nodes(src: str | bytes, path: str = "pkg/m.py", count=words) -> dict[str, G.Node]:
    data = src.encode("utf-8") if isinstance(src, str) else src
    g = G.build_nodes([(path, data)], count)
    assert g.errors == []
    return {n.id: n for n in g.nodes}


NESTED = """\
import os


class Outer:
    x = 1

    class Inner:
        def deep(self):
            return 1

    def meth(self):
        def helper():
            class Local:
                pass
            return Local
        return helper

    @staticmethod
    def st():
        return 2

    @classmethod
    def cm(cls):
        return 3


def top(a, b=2, *args, k: int = 3, **kw) -> int:
    def inner():
        return a
    f = lambda y: y + 1
    return inner()


async def coro(x):
    await x
"""


def test_nested_qualnames_and_kinds():
    ns = _nodes(NESTED)
    kinds = {i.split("::", 1)[-1]: n.kind for i, n in ns.items()}
    assert kinds == {
        "pkg/m.py": "module",
        "Outer": "class",
        "Outer.Inner": "class",
        "Outer.Inner.deep": "method",
        "Outer.meth": "method",
        "Outer.meth.<locals>.helper": "function",
        "Outer.meth.<locals>.helper.<locals>.Local": "class",
        "Outer.st": "method",
        "Outer.cm": "method",
        "top": "function",
        "top.<locals>.inner": "function",
        "coro": "function",
    }
    # lambda düğüm olmaz
    assert not any("lambda" in i for i in ns)


def test_parent_and_contains_edges():
    g = G.build_nodes([("pkg/m.py", NESTED.encode())], words)
    ns = {n.id: n for n in g.nodes}
    assert ns["pkg/m.py"].parent is None
    assert ns["pkg/m.py::Outer"].parent == "pkg/m.py"
    assert ns["pkg/m.py::Outer.meth.<locals>.helper"].parent == "pkg/m.py::Outer.meth"
    edges = {(e.src, e.dst) for e in g.edges}
    assert all(e.kind == "contains" for e in g.edges)
    assert edges == {(n.parent, n.id) for n in g.nodes if n.parent is not None}


def test_decorator_included_in_span():
    ns = _nodes(NESTED)
    st = ns["pkg/m.py::Outer.st"]
    lines = NESTED.split("\n")
    assert lines[st.start - 1].strip() == "@staticmethod"
    assert lines[st.end - 1].strip() == "return 2"


def test_multiline_decorators_span_minimum():
    src = "@a\n@b(\n  1)\ndef f():\n    pass\n"
    f = _nodes(src)["pkg/m.py::f"]
    assert (f.start, f.end) == (1, 5)


def test_signatures():
    ns = _nodes(NESTED)
    assert ns["pkg/m.py::top"].signature == "def top(a, b=2, *args, k: int=3, **kw) -> int"
    assert ns["pkg/m.py::coro"].signature == "async def coro(x)"
    assert ns["pkg/m.py::Outer"].signature == "class Outer"
    assert ns["pkg/m.py"].signature is None
    src = "class C(Base, metaclass=M):\n    pass\n"
    assert _nodes(src)["pkg/m.py::C"].signature == "class C(Base, metaclass=M)"


@pytest.mark.skipif(sys.version_info < (3, 12), reason="tip parametreleri 3.12")
def test_signature_type_params():
    ns = _nodes("def f[T](x: T) -> T:\n    return x\nclass B[T]:\n    pass\n")
    assert ns["pkg/m.py::f"].signature == "def f[T](x: T) -> T"
    assert ns["pkg/m.py::B"].signature == "class B[T]"


def test_defs_under_compound_statements_keep_scope():
    src = (
        "try:\n    def f():\n        pass\nexcept ImportError:\n    def f():\n        pass\n"
        "class C:\n    if True:\n        def m(self):\n            pass\n"
    )
    ns = _nodes(src)
    assert ns["pkg/m.py::f"].kind == "function"
    assert ns["pkg/m.py::f#2"].kind == "function"
    assert ns["pkg/m.py::C.m"].kind == "method"


def test_match_body_and_async_method():
    src = (
        "match x:\n    case 1:\n        def f():\n            pass\n"
        "class C:\n    async def am(self):\n        pass\n"
    )
    ns = _nodes(src)
    assert ns["pkg/m.py::f"].kind == "function"
    am = ns["pkg/m.py::C.am"]
    assert am.kind == "method" and am.signature == "async def am(self)"


def test_bom_with_conflicting_coding_is_error():
    src = b"\xef\xbb\xbf# -*- coding: latin-1 -*-\nx = 1\n"
    g = G.build_nodes([("x.py", src)], words)
    assert g.nodes == [] and g.errors[0].error_type == "SyntaxError"


def test_decode_failure_after_parse_is_recorded(monkeypatch):
    def boom(source):
        raise LookupError("kodlama yok")
    monkeypatch.setattr(G, "_decode_lines", boom)
    g = G.build_nodes([("x.py", b"x = 1\n")], words)
    assert g.nodes == []
    assert (g.errors[0].error_type, g.errors[0].lineno) == ("LookupError", None)


def test_recursion_error_in_signature_is_recorded(monkeypatch):
    def boom(n):
        raise RecursionError("derin")
    monkeypatch.setattr(G, "_signature", boom)
    g = G.build_nodes([("x.py", b"def f():\n    pass\n"), ("y.py", b"x = 1\n")], words)
    assert [n.id for n in g.nodes] == ["y.py"]
    assert g.errors[0].path == "x.py" and g.errors[0].error_type == "RecursionError"


def test_duplicate_qualnames_resolved_in_source_order():
    src = (
        "class A:\n    def m(self):\n        pass\n"
        "class A:\n    def m(self):\n        pass\n"
        "    def m(self):\n        pass\n"
    )
    ns = _nodes(src)
    assert ns["pkg/m.py::A"].start == 1
    assert ns["pkg/m.py::A#2"].start == 4
    assert ns["pkg/m.py::A.m"].parent == "pkg/m.py::A"
    assert ns["pkg/m.py::A.m#2"].parent == "pkg/m.py::A#2"
    assert ns["pkg/m.py::A.m#3"].parent == "pkg/m.py::A#2"
    assert ns["pkg/m.py::A.m#3"].start == 7
    assert all(n.qualname.count("#") == 0 for n in ns.values())


@pytest.mark.parametrize("count", [words, chars])
def test_own_tokens_le_tokens_and_leaf_equality(count):
    g = G.build_nodes([("pkg/m.py", NESTED.encode())], count)
    parents = {n.parent for n in g.nodes}
    for n in g.nodes:
        assert n.own_tokens <= n.tokens
        if n.id not in parents:
            assert n.own_tokens == n.tokens


def test_token_definitions_exact():
    src = "class C:\n    x = 1\n    def m(self):\n        return 2\n    y = 3\n"
    ns = _nodes(src, count=chars)
    c = ns["pkg/m.py::C"]
    assert c.tokens == chars(src.rstrip("\n"))
    assert c.own_tokens == chars("class C:\n    x = 1\n    y = 3")
    m = ns["pkg/m.py::C.m"]
    assert m.tokens == m.own_tokens == chars("    def m(self):\n        return 2")
    mod = ns["pkg/m.py"]
    assert mod.tokens == c.tokens and mod.own_tokens == 0


def test_own_tokens_not_clamped_for_non_monotone_counter():
    # Satır çıkarınca artan bir sayaç: own_tokens > tokens olabilir; değer kırpılmaz.
    def weird(text: str) -> int:
        return 100 if "def" not in text else 1

    ns = _nodes("class C:\n    def m(self):\n        pass\n", count=weird)
    c = ns["pkg/m.py::C"]
    assert c.tokens == 1 and c.own_tokens == 100


def test_parse_error_python2_except():
    bad = b"try:\n    pass\nexcept A, B:\n    pass\n"
    good = b"def f():\n    pass\n"
    g = G.build_nodes([("a/bad.py", bad), ("a/good.py", good)], words)
    assert [n.path for n in g.nodes] == ["a/good.py", "a/good.py"]
    assert len(g.errors) == 1
    e = g.errors[0]
    assert (e.path, e.error_type, e.lineno) == ("a/bad.py", "SyntaxError", 3)
    assert e.message
    assert g.to_dict()["errors"][0]["path"] == "a/bad.py"


def test_null_byte_is_recorded_not_raised():
    g = G.build_nodes([("x.py", b"a = 1\x00\n")], words)
    assert g.nodes == [] and len(g.errors) == 1


def test_bom_file():
    src = "\ufeffdef f():\n    return 'ğ'\n".encode("utf-8")
    ns = _nodes(src, count=chars)
    f = ns["pkg/m.py::f"]
    assert (f.start, f.end) == (1, 2)
    assert f.tokens == chars("def f():\n    return 'ğ'")  # BOM metne girmez


def test_coding_declaration_latin1():
    src = "# -*- coding: latin-1 -*-\ndef f():\n    return 'é'\n".encode("latin-1")
    ns = _nodes(src, count=chars)
    f = ns["pkg/m.py::f"]
    assert (f.start, f.end) == (2, 3)
    assert f.tokens == chars("def f():\n    return 'é'")


def test_crlf_and_lone_cr_line_numbers():
    ns = _nodes(b"x = 1\r\ndef f():\r\n    pass\r\n")
    assert (ns["pkg/m.py::f"].start, ns["pkg/m.py::f"].end) == (2, 3)
    assert ns["pkg/m.py"].end == 3
    ns = _nodes(b"x = 1\rdef f():\r    pass\r")
    assert (ns["pkg/m.py::f"].start, ns["pkg/m.py::f"].end) == (2, 3)


def test_form_feed_does_not_shift_lines():
    ns = _nodes(b"x = 1\x0c\ny = 2\ndef f():\n    pass\n")
    f = ns["pkg/m.py::f"]
    assert (f.start, f.end) == (3, 4)
    assert f.tokens == words("def f():\n    pass")


def test_empty_file():
    g = G.build_nodes([("pkg/__init__.py", b"")], words)
    assert g.errors == []
    (m,) = g.nodes
    assert (m.kind, m.id, m.name, m.start, m.end, m.tokens, m.own_tokens) == (
        "module", "pkg/__init__.py", "__init__", 1, 0, 0, 0)
    assert g.edges == []


def test_deterministic_and_input_order_independent():
    files = [("b.py", NESTED.encode()), ("a.py", b"def g():\n    pass\n")]
    d1 = json.dumps(G.build_nodes(files, words).to_dict(), sort_keys=True)
    d2 = json.dumps(G.build_nodes(list(reversed(files)), words).to_dict(), sort_keys=True)
    assert d1 == d2
    d = json.loads(d1)
    assert d["parser_version"] == list(sys.version_info[:3])
    keys = [(n["path"], n["start"], -n["end"], n["id"]) for n in d["nodes"]]
    assert keys == sorted(keys)
    # ebeveyn çocuklarından önce gelir
    pos = {n["id"]: i for i, n in enumerate(d["nodes"])}
    assert all(pos[n["parent"]] < pos[n["id"]] for n in d["nodes"] if n["parent"])


def test_counts_match_ast_walk():
    import ast
    g = G.build_nodes([("pkg/m.py", NESTED.encode())], words)
    tree = ast.parse(NESTED)
    n_cls = sum(isinstance(n, ast.ClassDef) for n in ast.walk(tree))
    n_def = sum(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) for n in ast.walk(tree))
    kinds = [n.kind for n in g.nodes]
    assert kinds.count("class") == n_cls
    assert kinds.count("function") + kinds.count("method") == n_def


def test_duplicate_path_and_bad_path_rejected():
    with pytest.raises(ValueError):
        G.build_nodes([("a.py", b""), ("a.py", b"")], words)
    with pytest.raises(ValueError):
        G.build_nodes([("a\\b.py", b"")], words)
    with pytest.raises(ValueError):
        G.build_nodes([("/abs.py", b"")], words)


def test_non_test_rows():
    rows = [
        {"path": "a.py", "is_test": "0"},
        {"path": "tests/t.py", "is_test": "1"},
        {"path": "docs/ex.py", "is_test": 0},
    ]
    assert [r["path"] for r in G.non_test_rows(rows)] == ["a.py", "docs/ex.py"]
    with pytest.raises(ValueError):
        G.non_test_rows([{"path": "x.py", "is_test": "yes"}])


# --------------------------------------------------------------- iş 3: kenarlar

def _graph(files: dict[str, str]) -> G.CodeGraph:
    g = G.build_graph([(p, textwrap.dedent(s).encode()) for p, s in files.items()], words)
    assert g.errors == []
    return g


def _calls(g) -> set[tuple[str, str, str]]:
    return {(e.src, e.dst, e.rule) for e in g.ref_edges if e.kind == "calls"}


def _unres(g) -> set[tuple[str, str, str]]:
    return {(u.src, u.callee, u.reason) for u in g.unresolved_calls}


def _imps(g) -> set[tuple[str, str, str]]:
    return {(e.src, e.dst, e.rule) for e in g.ref_edges if e.kind == "imports"}


def _uimps(g) -> set[tuple[str, str]]:
    return {(u.reason, u.name) for u in g.unresolved_imports}


def test_module_names():
    paths = [
        "src/pkg/__init__.py", "src/pkg/m.py", "src/pkg/sub/__init__.py", "src/pkg/sub/x.py",
        "setup.py", "docs/conf.py", "ns/pkg2/__init__.py", "ns/pkg2/y.py", "__init__.py", "top.py",
    ]
    assert G.module_names(paths) == {
        "src/pkg/__init__.py": "pkg",
        "src/pkg/m.py": "pkg.m",
        "src/pkg/sub/__init__.py": "pkg.sub",
        "src/pkg/sub/x.py": "pkg.sub.x",
        "setup.py": "setup",
        "docs/conf.py": "conf",
        "ns/pkg2/__init__.py": "pkg2",  # namespace dizini ad köküdür
        "ns/pkg2/y.py": "pkg2.y",
        "__init__.py": None,  # kökteki __init__.py'nin adı yok
        "top.py": "top",  # kökte __init__.py olsa da kök sınırdır
    }



def test_module_names_namespace_inside_package():
    # paket içindeki __init__.py'siz ara dizinler adın parçasıdır (Hafta 6 iş 1)
    paths = [
        "src/fastmcp/__init__.py", "src/fastmcp/server.py",
        "src/fastmcp/contrib/mcp_mixin/x.py", "src/fastmcp/contrib/mcp_mixin/__init__.py",
        "src/fastmcp/contrib/bulk/y.py",
        "a/__init__.py", "a/b/c/__init__.py", "a/b/c/d.py",
        "ns/q/r.py", "tools/gen.py",
    ]
    assert G.module_names(paths) == {
        "src/fastmcp/__init__.py": "fastmcp",
        "src/fastmcp/server.py": "fastmcp.server",
        "src/fastmcp/contrib/mcp_mixin/x.py": "fastmcp.contrib.mcp_mixin.x",
        "src/fastmcp/contrib/mcp_mixin/__init__.py": "fastmcp.contrib.mcp_mixin",
        "src/fastmcp/contrib/bulk/y.py": "fastmcp.contrib.bulk.y",
        "a/__init__.py": "a",
        "a/b/c/__init__.py": "a.b.c",  # eski kural: "c"
        "a/b/c/d.py": "a.b.c.d",  # eski kural: "c.d"
        "ns/q/r.py": "r",  # __init__.py'li ata yok: yalnız yaprak
        "tools/gen.py": "gen",
    }


def test_module_names_namespace_collision_kept():
    # __init__.py'li atası olmayan aynı yapraklar yine çakışır
    g = _graph({"a/x.py": "", "b/x.py": "", "pkg/__init__.py": "", "pkg/ns/x.py": ""})
    assert g.modules["pkg/ns/x.py"] == "pkg.ns.x"
    assert g.module_collisions == {"x": ["a/x.py", "b/x.py"]}


def test_relative_import_in_namespace_subpackage():
    g = _graph({
        "pkg/__init__.py": "",
        "pkg/util.py": "def h():\n    pass\n",
        "pkg/ns/m.py": "from ..util import h\ndef run():\n    h()\n",
    })
    assert ("pkg/ns/m.py", "pkg/util.py", "import_from") in _imps(g)


def test_src_layout_import_and_calls():
    g = _graph({
        "src/pkg/__init__.py": "",
        "src/pkg/m.py": "def f():\n    pass\n",
        "app.py": """\
            from pkg.m import f
            import pkg.m as mm
            import pkg.m
            def run():
                f()
                mm.f()
                pkg.m.f()
            """,
    })
    assert _imps(g) == {
        ("app.py", "src/pkg/m.py", "import_from"),
        ("app.py", "src/pkg/m.py::f", "import_from"),
        ("app.py", "src/pkg/m.py", "import"),
    }
    assert _calls(g) == {
        ("app.py::run", "src/pkg/m.py::f", "b"),
        ("app.py::run", "src/pkg/m.py::f", "d"),
    }
    assert len([e for e in g.ref_edges if e.kind == "calls"]) == 3  # her çağrı ayrı satır
    assert g.unresolved_calls == []


def test_relative_imports_dot_and_dotdot():
    g = _graph({
        "pkg/__init__.py": "",
        "pkg/a.py": "def f():\n    pass\n",
        "pkg/sub/__init__.py": "from . import c\n",
        "pkg/sub/c.py": "",
        "pkg/sub/b.py": """\
            from . import c
            from ..a import f
            from .. import a
            from ... import nope
            def g():
                f()
                a.f()
            """,
        "script.py": "from . import x\n",
    })
    imps = _imps(g)
    assert ("pkg/sub/b.py", "pkg/sub/__init__.py", "import_from") in imps
    assert ("pkg/sub/b.py", "pkg/sub/c.py", "import_from") in imps
    assert ("pkg/sub/b.py", "pkg/a.py", "import_from") in imps
    assert ("pkg/sub/b.py", "pkg/a.py::f", "import_from") in imps
    assert ("pkg/sub/b.py", "pkg/__init__.py", "import_from") in imps
    # __init__.py'de "." paketin kendisidir
    assert ("pkg/sub/__init__.py", "pkg/sub/c.py", "import_from") in imps
    assert _calls(g) == {("pkg/sub/b.py::g", "pkg/a.py::f", "b"),
                         ("pkg/sub/b.py::g", "pkg/a.py::f", "d")}
    # paketten taşan göreli içe aktarma ve kök betikte "." çözülmez
    assert {(u.src, u.reason, u.name) for u in g.unresolved_imports} == {
        ("pkg/sub/b.py", "unresolved", "..."),  # deyim birimi: modül kısmı
        ("script.py", "unresolved", "."),
    }


def test_colliding_module_name_is_ambiguous():
    g = _graph({
        "a/util.py": "def f():\n    pass\n",
        "b/util.py": "def f():\n    pass\n",
        "main.py": "import util\nfrom util import f\nutil.f()\nf()\n",
    })
    assert g.module_collisions == {"util": ["a/util.py", "b/util.py"]}
    assert _imps(g) == set()
    assert _uimps(g) == {("ambiguous", "util")}
    assert _calls(g) == set()
    assert _unres(g) == {("main.py", "util.f", "ambiguous"), ("main.py", "f", "ambiguous")}


def test_import_star_counted_not_resolved():
    g = _graph({
        "lib.py": "def f():\n    pass\n",
        "main.py": "from lib import *\nf()\n",
    })
    assert _imps(g) == {("main.py", "lib.py", "import_from")}
    assert _uimps(g) == {("star", "lib")}
    assert _unres(g) == {("main.py", "f", "name_unknown")}


def test_asname_rule_b_and_negative():
    g = _graph({
        "lib.py": "def f():\n    pass\n",
        "main.py": "from lib import f as g\ng()\nf()\n",
    })
    assert _calls(g) == {("main.py", "lib.py::f", "b")}
    assert _unres(g) == {("main.py", "f", "name_unknown")}


def test_external_modules_and_names():
    g = _graph({
        "main.py": """\
            import os.path
            import numpy as np
            from requests import get
            from requests.auth import Basic
            os.path.join("a")
            np.array([])
            get()
            """,
    })
    assert _imps(g) == set()
    assert g.counts()["external_modules"] == {"numpy": 1, "os": 1, "requests": 2}
    assert _unres(g) == {
        ("main.py", "os.path.join", "external"),
        ("main.py", "np.array", "external"),
        ("main.py", "get", "external"),
    }


def test_from_import_submodule_and_not_node():
    g = _graph({
        "pkg/__init__.py": "",
        "pkg/m.py": "CONST = 1\ndef f():\n    pass\n",
        "main.py": "from pkg import m\nfrom pkg.m import CONST\nm.f()\n",
    })
    assert _imps(g) == {
        ("main.py", "pkg/__init__.py", "import_from"),
        ("main.py", "pkg/m.py", "import_from"),
    }
    assert _uimps(g) == {("not_node", "pkg.m.CONST")}
    assert _calls(g) == {("main.py", "pkg/m.py::f", "d")}


def test_reexport_followed_and_cycle_cut():
    g = _graph({
        "pkg/__init__.py": "from .impl import f\n",
        "pkg/impl.py": "def f():\n    pass\n",
        "main.py": "from pkg import f\nimport pkg\nf()\npkg.f()\n",
        "a.py": "from b import x\nx()\n",
        "b.py": "from a import x\n",
    })
    assert ("main.py", "pkg/impl.py::f", "import_from") in _imps(g)
    assert ("main.py", "pkg/impl.py::f", "b") in _calls(g)
    assert ("main.py", "pkg/impl.py::f", "d") in _calls(g)
    assert ("not_node", "b.x") in _uimps(g) and ("not_node", "a.x") in _uimps(g)
    assert ("a.py", "x", "name_unknown") in _unres(g)


def test_rule_a_scopes_and_class_body_not_scope():
    g = _graph({"m.py": """\
        def m():
            pass
        def outer():
            def inner():
                pass
            inner()
            m()
        class C:
            def m(self):
                pass
            def n(self):
                m()
                inner()
            def h():
                pass
            v = h()
        """})
    calls = _calls(g)
    assert ("m.py::outer", "m.py::outer.<locals>.inner", "a") in calls
    assert ("m.py::outer", "m.py::m", "a") in calls
    # sınıf gövdesi metodun kapsamı değil: m() modüldeki m'ye gider, C.m'ye değil
    assert ("m.py::C.n", "m.py::m", "a") in calls
    assert ("m.py::C.n", "m.py::C.m", "a") not in calls
    # başka fonksiyonun iç tanımı kapsamda değil
    assert ("m.py::C.n", "inner", "name_unknown") in _unres(g)
    # sınıf gövdesindeki çağrı için sınıfın kendisi kapsamdır
    assert ("m.py::C", "m.py::C.h", "a") in calls


def test_redefinition_makes_call_ambiguous():
    g = _graph({"m.py": "def f():\n    pass\ndef f():\n    pass\nf()\n"})
    assert _calls(g) == set()
    assert _unres(g) == {("m.py", "f", "ambiguous")}


def test_rule_c_self_cls_and_two_level_mro():
    g = _graph({
        "base.py": "class A:\n    def deep(self):\n        pass\n",
        "mid.py": "from base import A\nclass B(A):\n    def mid(self):\n        pass\n",
        "top.py": """\
            import mid
            class C(mid.B):
                def run(self):
                    self.deep()
                    self.mid()
                    self.run()
                    self.nope()
                    self.x.y()
                @classmethod
                def make(cls):
                    cls.run(None)
            def free(self):
                self.run()
            """,
    })
    calls = _calls(g)
    assert ("top.py::C.run", "base.py::A.deep", "c") in calls
    assert ("top.py::C.run", "mid.py::B.mid", "c") in calls
    assert ("top.py::C.run", "top.py::C.run", "c") in calls
    assert ("top.py::C.make", "top.py::C.run", "c") in calls
    unres = _unres(g)
    assert ("top.py::C.run", "self.nope", "attr_unknown") in unres
    assert ("top.py::C.run", "self.x.y", "attr_unknown") in unres
    assert ("top.py::free", "self.run", "attr_unknown") in unres  # çevreleyen sınıf yok


def test_rule_c_mro_is_depth_first_not_c3():
    g = _graph({"m.py": """\
        class Base:
            def m(self):
                pass
        class L(Base):
            pass
        class R(Base):
            def m(self):
                pass
        class D(L, R):
            def run(self):
                self.m()
        """})
    # basit derinlik öncelikli: D, L, Base, R -> Base.m (C3 olsaydı R.m)
    assert ("m.py::D.run", "m.py::Base.m", "c") in _calls(g)


def test_rule_d_negative_and_attr_unknown():
    g = _graph({
        "lib.py": "VALUE = 1\nclass K:\n    def s(self):\n        pass\n",
        "main.py": """\
            import lib
            from lib import K
            lib.missing()
            lib.K.s()
            K.s()
            obj = object()
            obj.m()
            "".join([])
            lib.K()
            """,
    })
    unres = _unres(g)
    assert ("main.py", "lib.missing", "attr_unknown") in unres
    assert ("main.py", "lib.K.s", "attr_unknown") in unres
    assert ("main.py", "K.s", "attr_unknown") in unres
    assert ("main.py", "obj.m", "attr_unknown") in unres
    assert ("main.py", "?.join", "attr_unknown") in unres
    assert ("main.py", "object", "builtin") in unres
    # sınıf çağrısı sınıf düğümüne bağlanır
    assert _calls(g) == {("main.py", "lib.py::K", "d")}


def test_dynamic_builtin_and_shadowed_builtin():
    g = _graph({"m.py": """\
        def f():
            return f
        f()()
        x = [f]
        x[0]()
        len(x)
        def g():
            def len(v):
                return 0
            len(x)
        """})
    unres = _unres(g)
    assert ("m.py", "<Call>", "dynamic") in unres
    assert ("m.py", "<Subscript>", "dynamic") in unres
    assert ("m.py", "len", "builtin") in unres
    calls = _calls(g)
    assert ("m.py", "m.py::f", "a") in calls  # f()()'nin içteki çağrısı
    assert ("m.py::g", "m.py::g.<locals>.len", "a") in calls


def test_non_call_references_and_decorator_source():
    g = _graph({"m.py": """\
        def deco(fn=None):
            return fn
        def helper():
            pass
        @deco
        def a():
            return list(map(helper, []))
        class K:
            def h():
                pass
            @deco()
            def b(self, x=helper()):
                pass
        """})
    calls = _calls(g)
    # parantezsiz dekoratör ve argüman olarak geçen fonksiyon kenar değil
    assert not any(dst in ("m.py::deco", "m.py::helper") and src == "m.py::a"
                   for src, dst, _ in calls)
    # dekoratör ve varsayılan değerdeki çağrı def düğümüne yazılır, ad dış kapsamda çözülür
    assert ("m.py::K.b", "m.py::deco", "a") in calls
    assert ("m.py::K.b", "m.py::helper", "a") in calls


INVARIANT_SRC = """\
import os
from lib import f as ff


def deco(*a):
    return lambda fn: fn


@deco(len([1]))
class C(dict(a=1).__class__):
    attr = [str(i) for i in range(3)]

    @deco(int("1"))
    def m(self, x=abs(-1), *args, k=max(1, 2), **kw) -> type(None):
        y = f"{self.m(min(1))}" + os.path.join("a")
        z = (lambda q: q())(lambda: 1)
        return {k: ff(v) for k, v in kw.items()}

    def n(self):
        return [g()() for g in (lambda: (lambda: 1),)] + getattr(self, "x")()


try:
    unknown()
except Exception as e:
    print(e)
"""


def test_call_total_invariant():
    import ast
    from collections import Counter
    files = {"lib.py": "def f(x):\n    return x\n", "m.py": INVARIANT_SRC}
    g = _graph(files)
    walk = Counter()
    for p, s in files.items():
        walk.update((p, n.lineno) for n in ast.walk(ast.parse(s)) if isinstance(n, ast.Call))
    got = Counter()
    got.update((e.src.split("::")[0], e.line) for e in g.ref_edges if e.kind == "calls")
    got.update((u.src.split("::")[0], u.line) for u in g.unresolved_calls)
    assert got == walk
    c = g.counts()["calls"]
    assert c["total"] == sum(walk.values()) == c["edges"] + c["unresolved"]
    assert c["edges"] == sum(c["by_rule"].values())
    assert c["unresolved"] == sum(c["by_reason"].values())
    assert set(c["by_reason"]) == set(G.CALL_REASONS)


def _du(g, node):
    return {(d.var, d.def_line, d.use_line) for d in g.defuse if d.node == node}


def test_defuse_params_tuple_for_walrus():
    g = _graph({"m.py": """\
        def f(a, *args, k=1, **kw):
            b, (c, d) = a, (args, kw)
            for i in b:
                print(i, c, d, k)
            if (n := len(b)) > 0:
                return n
        """})
    du = _du(g, "m.py::f")
    assert {("a", 1, 2), ("args", 1, 2), ("kw", 1, 2), ("k", 1, 4)} <= du
    assert {("b", 2, 3), ("b", 2, 5), ("c", 2, 4), ("d", 2, 4), ("i", 3, 4)} <= du
    assert ("n", 5, 6) in du and ("n", 5, 5) not in du  # := tanım, kullanım değil (satır 5'te Load yok)
    # yalnız def_line <= use_line
    assert all(d <= u for _, d, u in du)
    # builtin ve global adların tanımı yok, çifti de yok
    assert not any(v in ("print", "len") for v, _, _ in du)


def test_defuse_shadowing_and_order():
    g = _graph({"m.py": """\
        def f(x):
            y = x
            x = 2
            return x + y
        """})
    du = _du(g, "m.py::f")
    assert du == {("x", 1, 2), ("x", 1, 4), ("x", 3, 4), ("y", 2, 4)}
    assert ("x", 3, 2) not in du  # sonraki tanım önceki kullanıma bağlanmaz


def test_defuse_nested_function_separate_and_comprehension_rule():
    g = _graph({"m.py": """\
        def outer(p):
            q = p
            def inner(r=q):
                s = r
                return s + p
            t = [v for v in q]
            return inner, t
        """})
    out = _du(g, "m.py::outer")
    inn = _du(g, "m.py::outer.<locals>.inner")
    # iç fonksiyonun gövdesi dışarıya girmez; varsayılan değer dış kapsamdadır
    assert not any(v in ("r", "s") for v, _, _ in out)
    assert ("q", 2, 3) in out
    assert ("p", 1, 5) not in out
    assert inn == {("r", 3, 4), ("s", 4, 5)}  # p dış kapsamda: tanımı yok
    # comprehension hedefi çevreleyen fonksiyonun tanımıdır
    assert ("v", 6, 6) in out


def test_defuse_with_except_global_and_bare_annotation():
    g = _graph({"m.py": """\
        G = 0
        def f():
            global G
            G = 1
            with open("x") as fh:
                data = fh
            try:
                pass
            except E as err:
                data = err
            z: int
            print(G, data, z)
            return 1
        """})
    du = _du(g, "m.py::f")
    assert ("fh", 5, 6) in du
    assert ("err", 9, 10) in du
    assert {("data", 6, 12), ("data", 10, 12)} <= du
    assert not any(v in ("G", "z") for v, _, _ in du)


def test_unparsed_file_has_no_edges_and_is_counted():
    g = G.build_graph([
        ("bad.py", b"def f(:\n"),
        ("main.py", b"import bad\nbad.f()\n"),
    ], words)
    assert [e.path for e in g.errors] == ["bad.py"]
    assert _imps(g) == set()
    assert _uimps(g) == {("unparsed", "bad")}
    assert _unres(g) == {("main.py", "bad.f", "attr_unknown")}
    assert not any(e.src == "bad.py" for e in g.ref_edges)


def test_build_graph_matches_build_nodes_and_is_deterministic():
    files = [
        ("pkg/__init__.py", b"from .a import f\n"),
        ("pkg/a.py", b"def f():\n    return g()\ndef g():\n    pass\n"),
        ("main.py", NESTED.encode() + b"\nfrom pkg import f\nf()\n"),
    ]
    g1 = G.build_graph(files, words)
    n = G.build_nodes(files, words)
    assert (g1.nodes, g1.edges, g1.errors) == (n.nodes, n.edges, n.errors)
    d1 = json.dumps(g1.to_dict(), sort_keys=True)
    d2 = json.dumps(G.build_graph(files, words).to_dict(), sort_keys=True)
    d3 = json.dumps(G.build_graph(list(reversed(files)), words).to_dict(), sort_keys=True)
    assert d1 == d2 == d3
    d = json.loads(d1)
    assert d["counts"]["calls"]["total"] == len(d["unresolved_calls"]) + sum(
        1 for e in d["ref_edges"] if e["kind"] == "calls")
    with pytest.raises(ValueError):
        G.build_graph([("a.py", b""), ("a.py", b"")], words)


def test_local_binding_shadows_import():
    g = _graph({
        "lib.py": "def g():\n    pass\n",
        "main.py": """\
            from lib import g
            import lib
            def k(g, lib):
                g()
                lib.g()
            def outer():
                g = None
                def inner():
                    g()
                return inner
            def ok():
                g()
                lib.g()
            def local_import():
                from lib import g
                g()
            def bi(len):
                len(1)
            """,
    })
    calls = _calls(g)
    unres = _unres(g)
    assert ("main.py::k", "g", "name_unknown") in unres
    assert ("main.py::k", "lib.g", "attr_unknown") in unres
    assert ("main.py::outer.<locals>.inner", "g", "name_unknown") in unres  # dış fonksiyonun yereli
    assert ("main.py::bi", "len", "name_unknown") in unres
    assert ("main.py::ok", "lib.py::g", "b") in calls
    assert ("main.py::ok", "lib.py::g", "d") in calls
    assert ("main.py::local_import", "lib.py::g", "b") in calls
    assert not any(src in ("main.py::k", "main.py::outer.<locals>.inner") for src, _, _ in calls)


def test_package_self_import_edge_is_kept():
    g = _graph({"pkg/__init__.py": "from . import sub\n", "pkg/sub.py": ""})
    assert _imps(g) == {("pkg/__init__.py", "pkg/__init__.py", "import_from"),
                        ("pkg/__init__.py", "pkg/sub.py", "import_from")}
