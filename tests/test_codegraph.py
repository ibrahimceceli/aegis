import json
import sys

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
