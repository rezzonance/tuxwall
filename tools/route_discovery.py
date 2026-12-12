"""Static route discovery for www/includes/api_server.py (AST, no import).

Entry points are the do_<METHOD> methods of every BaseHTTPRequestHandler
subclass. Inside them (and, transitively, inside every helper that is
handed the request path as an argument - interfaces_get(path, ...),
self._backup_post(path, ...), _agent_ro_identity(self, path), ...) these
patterns on the path variable become routes:

    path == "/api/x"                      exact
    path in ("/api/a", "/api/b")          exact (literal tuple/list/set)
    path in SOME_CONSTANT                 exact (module-level str collection)
    path.startswith("/api/x/")            prefix   (also tuples / constants)
    re.match(r"^/api/x/(a|b)$", path)     regex    (expanded to sample paths)
    TABLE.get(path) / TABLE[path]         exact    (module-level dict keys)

Helpers and constants may live in the sibling modules api_server.py imports
(the 3.6.0 split moves code out of it): `import plugin_host as _ph` makes
`_ph.fn(self, path)` and `path in _ph.ROUTES` / `_ph.TABLE.get(path)` count,
`from plugin_host import fn, ROUTES` the bare names, and self.<method>(path)
calls follow Handler's base classes into them (Handler(_agp.AgentProxy, ...)).
Siblings are the .py
files next to api_server.py; their own imports are followed the same way.
The "/api/..." literal coverage includes every sibling the target imports.

The method of a route is the do_<METHOD> it was reached from. Prefixes
that come from the gate lists (GATE_LISTS) and the bare "/api/" are gates,
not routes; they are returned separately so the checker can probe them.

    python3 tools/route_discovery.py [api_server.py]   # print the route list
    python3 tools/route_discovery.py --self-test       # sibling-module patterns on a synthetic tree
"""
import ast
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.path.join(ROOT, "www", "includes", "api_server.py")
# module-level collections the handlers use as role/token gates
GATE_LISTS = ("ADMIN_GET_PREFIXES", "VIEWER_POST_PATHS", "AGENT_API_READ_PATHS")
ROUTE_LITERAL_RE = re.compile(r"^/api(/[A-Za-z0-9._~/-]*)?$")


class Route:
    __slots__ = ("method", "kind", "value", "line", "via", "samples", "file")

    def __init__(self, method, kind, value, line, via, samples=(), file="api_server.py"):
        self.method, self.kind, self.value, self.line, self.via = method, kind, value, line, via
        self.samples = tuple(samples)
        self.file = file

    @property
    def key(self):
        if self.kind == "prefix":
            return "%s %s*" % (self.method, self.value)
        return "%s %s" % (self.method, self.value)

    def paths(self):
        """Concrete request paths that exercise this route."""
        if self.kind == "exact":
            return [self.value]
        if self.kind == "prefix":
            base = self.value
            deep = base + ("" if base.endswith("/") else "/") + "probe/deep"
            return [base, deep] if not base.endswith("/") else [base + "probe", deep]
        return list(self.samples)

    def matches(self, literal):
        if self.kind == "exact":
            return literal == self.value
        if self.kind == "prefix":
            return literal.startswith(self.value)
        return re.match(self.value, literal) is not None

    def __repr__(self):
        return "<%s %s %s %s:%d via %s>" % (self.method, self.kind, self.value, self.file, self.line, self.via)


def _str_collection(node):
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and \
            node.func.id in ("frozenset", "set", "tuple", "list") and node.args:
        node = node.args[0]
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)) and node.elts and \
            all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts):
        return [e.value for e in node.elts]
    if isinstance(node, ast.Dict) and node.keys and \
            all(isinstance(k, ast.Constant) and isinstance(k.value, str) for k in node.keys):
        return [k.value for k in node.keys]
    return None


def _regex_samples(pattern):
    """All alternation expansions of a route regex, one sample value per
    character class/repeat. Returns [] for constructs it does not model."""
    try:
        import re._parser as sre_parse
        import re._constants as sre_c
    except ImportError:            # Python < 3.11
        import sre_parse
        import sre_constants as sre_c

    def gen(items):
        outs = [""]
        for op, av in items:
            if op is sre_c.LITERAL:
                parts = [chr(av)]
            elif op is sre_c.AT:
                parts = [""]
            elif op is sre_c.SUBPATTERN:
                parts = gen(av[-1])
            elif op is sre_c.BRANCH:
                parts = [s for b in av[1] for s in gen(b)]
            elif op is sre_c.IN:
                ch = None
                for cop, cav in av:
                    if cop is sre_c.LITERAL:
                        ch = chr(cav)
                    elif cop is sre_c.RANGE:
                        ch = chr(cav[0])
                    if ch:
                        break
                if ch is None:
                    return []
                parts = [ch]
            elif op in (sre_c.MAX_REPEAT, sre_c.MIN_REPEAT):
                lo, _hi, sub = av
                one = gen(sub)
                if not one:
                    return []
                parts = [one[0] * max(lo, 1)] if len(one) == 1 else [o * max(lo, 1) for o in one]
            else:
                return []
            outs = [o + p for o in outs for p in parts]
            if len(outs) > 64:
                return outs
        return outs
    try:
        return gen(sre_parse.parse(pattern))
    except Exception:
        return []


class Module:
    """One parsed file: its functions, methods, str-collection constants and
    imports of sibling modules."""

    def __init__(self, name, path, source):
        self.name, self.path, self.source = name, path, source
        self.file = os.path.basename(path)
        self.tree = ast.parse(source)
        self.consts = {}
        for n in self.tree.body:
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                vals = _str_collection(n.value)
                if vals is not None:
                    self.consts[n.targets[0].id] = vals
        self.funcs = {}
        self.classes = []          # (class name, FunctionDef) for do_<METHOD> handlers
        self.bases = {}            # class name -> its base expressions (mixins, maybe in a sibling module)
        self.tables = {}           # NAME -> [(match node, handler node)]: route tables (2.7 dispatch)
        for n in self.tree.body:
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name) \
                    and isinstance(n.value, ast.Tuple) and n.value.elts \
                    and all(isinstance(e, ast.Tuple) and len(e.elts) == 2
                            and isinstance(e.elts[1], (ast.Name, ast.Attribute)) for e in n.value.elts):
                self.tables[n.targets[0].id] = [tuple(e.elts) for e in n.value.elts]
            if isinstance(n, ast.FunctionDef):
                self.funcs[n.name] = n
            elif isinstance(n, ast.ClassDef):
                self.bases[n.name] = list(n.bases)
                for m in n.body:
                    if isinstance(m, ast.FunctionDef):
                        self.funcs["%s.%s" % (n.name, m.name)] = m
                        if m.name.startswith("do_") and m.name[3:].isupper():
                            self.classes.append((n.name, m.name[3:], m))
        self.aliases = {}          # local name -> module name   (import x / import x as y)
        self.from_names = {}       # local name -> (module name, name there)
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    if "." not in a.name:
                        self.aliases[a.asname or a.name] = a.name
            elif isinstance(n, ast.ImportFrom) and n.module and not n.level and "." not in n.module:
                for a in n.names:
                    if a.name != "*":
                        self.from_names[a.asname or a.name] = (n.module, a.name)


class Discovery:
    def __init__(self, source, path=TARGET, sibling_dir=None):
        self.dir = sibling_dir if sibling_dir is not None else os.path.dirname(os.path.abspath(path))
        self.mods = {}
        self.main = Module("__main__", path, source)
        self.tree, self.source = self.main.tree, source
        self.consts = self.main.consts
        self.funcs = self.main.funcs
        self.handlers = list(self.main.classes)
        self.routes = {}          # key -> Route
        self.gates = {}           # (method, prefix) -> source
        self.notes = []
        for cls, method, fn in self.handlers:
            self._walk(fn, self.main, cls, method, self._path_vars(fn), set(), fn.name)
        # every sibling the target imports counts for the literal coverage, reached by the walk or not
        for name in sorted(set(self.main.aliases.values()) | {m for m, _n in self.main.from_names.values()}):
            self._module(name)

    # ── sibling modules ──
    def _module(self, name):
        """The sibling module `name` (parsed once), or None when it is not a
        file next to the target (stdlib, missing)."""
        if name in self.mods:
            return self.mods[name]
        path = os.path.join(self.dir, name + ".py")
        mod = None
        if os.path.isfile(path) and os.path.realpath(path) != os.path.realpath(self.main.path):
            try:
                with open(path, encoding="utf-8") as f:
                    mod = Module(name, path, f.read())
            except (OSError, SyntaxError, UnicodeDecodeError) as exc:
                self.notes.append("sibling module %s not parsed: %s" % (name, exc))
        self.mods[name] = mod
        return mod

    def _ref(self, node, mod):
        """(module, name) a Name / alias.Attribute refers to, following
        imports of sibling modules; (None, None) otherwise."""
        if isinstance(node, ast.Name):
            if node.id in mod.from_names:
                mname, orig = mod.from_names[node.id]
                other = self._module(mname)
                if other is not None:
                    return other, orig
            return mod, node.id
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in mod.aliases:
            other = self._module(mod.aliases[node.value.id])
            if other is not None:
                return other, node.attr
        return None, None

    def _const(self, node, mod):
        """(values, name) of a str-collection constant the node refers to."""
        m, name = self._ref(node, mod)
        if m is not None and name in m.consts:
            return m.consts[name], name
        return None, None

    @staticmethod
    def _path_vars(fn):
        """Variables holding the request path: `path = self.path...`."""
        names = set()
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                src = ast.unparse(n.value)
                if src.startswith("self.path") or src.startswith("urllib.parse.urlsplit(self.path).path"):
                    names.add(n.targets[0].id)
        return names or {"path"}

    def _add(self, method, kind, value, line, via, gate=False, samples=(), file="api_server.py"):
        if gate or value == "/api/" or value == "/api":
            self.gates.setdefault((method, value), via)
            return
        r = Route(method, kind, value, line, via, samples, file)
        self.routes.setdefault(r.key, r)

    def _values(self, node, mod):
        """(values, from_gate_list) for a comparator node."""
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return [node.value], False
        vals, name = self._const(node, mod)
        if vals is not None:
            return vals, name in GATE_LISTS
        vals = _str_collection(node)
        return (vals or []), False

    def _resolve(self, call, mod, cls):
        """(FunctionDef, args to skip, its module) for a call, or (None, 0, None)."""
        f = call.func
        if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == "self":
            fn = mod.funcs.get("%s.%s" % (cls, f.attr))
            for base in (mod.bases.get(cls, []) if fn is None else []):
                # a base class / mixin, also one in a sibling module (Handler(_agp.AgentProxy, ...))
                bmod, bname = self._ref(base, mod)
                if bmod is not None and "%s.%s" % (bname, f.attr) in bmod.funcs:
                    return bmod.funcs["%s.%s" % (bname, f.attr)], 1, bmod
            if fn is None:   # inherited / mixin: any class defining it
                fn = next((v for k, v in mod.funcs.items() if k.endswith("." + f.attr)), None)
            return (fn, 1, mod) if fn is not None else (None, 0, None)
        m, name = self._ref(f, mod)
        if m is not None and name in m.funcs:
            return m.funcs[name], 0, m
        return None, 0, None

    def _walk(self, fn, mod, cls, method, pvars, seen, via):
        if (mod.name, fn.name, method, frozenset(pvars)) in seen:
            return
        seen.add((mod.name, fn.name, method, frozenset(pvars)))
        file = mod.file
        for n in ast.walk(fn):
            if isinstance(n, ast.For):
                self._walk_table(n, mod, cls, method, pvars, seen, via)
            if isinstance(n, ast.Compare) and isinstance(n.left, ast.Name) and n.left.id in pvars:
                for op, comp in zip(n.ops, n.comparators):
                    if isinstance(op, (ast.Eq, ast.NotEq, ast.In, ast.NotIn)):
                        vals, gate = self._values(comp, mod)
                        for v in vals:
                            if v.startswith("/"):
                                self._add(method, "exact", v, n.lineno, via, gate, file=file)
            elif isinstance(n, ast.Call):
                f = n.func
                if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in pvars \
                        and f.attr == "startswith" and n.args:
                    vals, gate = self._values(n.args[0], mod)
                    for v in vals:
                        if v.startswith("/"):
                            self._add(method, "prefix", v, n.lineno, via, gate, file=file)
                elif isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == "re" \
                        and f.attr in ("match", "fullmatch", "search") and len(n.args) >= 2 \
                        and isinstance(n.args[1], ast.Name) and n.args[1].id in pvars \
                        and isinstance(n.args[0], ast.Constant):
                    pat = n.args[0].value
                    samples = _regex_samples(pat)
                    if not samples:
                        self.notes.append("regex at %s line %d not expanded: %s" % (file, n.lineno, pat))
                    self._add(method, "regex", pat, n.lineno, via, samples=samples, file=file)
                elif isinstance(f, ast.Attribute) and f.attr == "get" and n.args \
                        and isinstance(n.args[0], ast.Name) and n.args[0].id in pvars \
                        and self._const(f.value, mod)[0] is not None:
                    for v in self._const(f.value, mod)[0]:
                        if v.startswith("/"):
                            self._add(method, "exact", v, n.lineno, via, file=file)
                else:
                    callee, skip, cmod = self._resolve(n, mod, cls)
                    if callee is None:
                        continue
                    params = [a.arg for a in callee.args.args][skip:]
                    sub = set()
                    for i, a in enumerate(n.args):
                        if isinstance(a, ast.Name) and a.id in pvars and i < len(params):
                            sub.add(params[i])
                    for kw in n.keywords:
                        if isinstance(kw.value, ast.Name) and kw.value.id in pvars and kw.arg:
                            sub.add(kw.arg)
                    if sub:
                        name = callee.name if cmod is self.main else "%s.%s" % (cmod.name, callee.name)
                        self._walk(callee, cmod, cls, method, sub, seen, "%s>%s" % (via, name))
            elif isinstance(n, ast.Subscript) and isinstance(n.slice, ast.Name) and n.slice.id in pvars \
                    and self._const(n.value, mod)[0] is not None:
                for v in self._const(n.value, mod)[0]:
                    if v.startswith("/"):
                        self._add(method, "exact", v, n.lineno, via, file=file)

    def _walk_table(self, loop, mod, cls, method, pvars, seen, via):
        """`for match, route in TABLE: ... route(self, path, identity)` over a route
        table (2.7 dispatch): a str is an exact route, a tuple of str exact routes, a
        lambda is read like a function of the path; every route function is walked
        with the parameters the loop hands the path to."""
        tm, tname = self._ref(loop.iter, mod)
        if tm is None or tname not in tm.tables or not isinstance(loop.target, ast.Tuple) \
                or len(loop.target.elts) != 2 or not all(isinstance(e, ast.Name) for e in loop.target.elts):
            return
        route_var = loop.target.elts[1].id
        calls = [c for c in ast.walk(loop) if isinstance(c, ast.Call) and isinstance(c.func, ast.Name)
                 and c.func.id == route_var]
        tvia = "%s>%s" % (via, tname if tm is self.main else "%s.%s" % (tm.name, tname))
        for i, (match, handler) in enumerate(tm.tables[tname]):
            if isinstance(match, ast.Constant) and isinstance(match.value, str):
                if match.value.startswith("/"):
                    self._add(method, "exact", match.value, match.lineno, tvia, file=tm.file)
            elif isinstance(match, ast.Tuple):
                for e in match.elts:
                    if isinstance(e, ast.Constant) and isinstance(e.value, str) and e.value.startswith("/"):
                        self._add(method, "exact", e.value, match.lineno, tvia, file=tm.file)
            elif isinstance(match, ast.Lambda) and match.args.args:
                fake = ast.FunctionDef(name="%s[%d]" % (tname, i), args=match.args,
                                       body=[ast.Expr(match.body)], decorator_list=[], returns=None,
                                       type_comment=None, type_params=[], lineno=match.lineno, col_offset=0)
                self._walk(fake, tm, cls, method, {match.args.args[0].arg}, seen, tvia)
            hm, hname = self._ref(handler, tm)
            callee = hm.funcs.get(hname) if hm is not None else None
            if callee is None:
                self.notes.append("route table %s entry %d: handler not found" % (tname, i))
                continue
            params = [a.arg for a in callee.args.args]
            sub = set()
            for c in calls:
                for j, a in enumerate(c.args):
                    if isinstance(a, ast.Name) and a.id in pvars and j < len(params):
                        sub.add(params[j])
            if sub:
                name = callee.name if hm is self.main else "%s.%s" % (hm.name, callee.name)
                self._walk(callee, hm, cls, method, sub, seen, "%s>%s" % (tvia, name))

    def methods(self):
        return sorted({m for _c, m, _f in self.handlers})

    def literals(self):
        """The crude grep: every "/api..." string literal in the target and
        in the sibling modules (imported by it or reached by the walk) -> "file:line"."""
        out = {}
        for mod in [self.main] + [m for _n, m in sorted(self.mods.items()) if m is not None]:
            for n in ast.walk(mod.tree):
                if isinstance(n, ast.Constant) and isinstance(n.value, str) and ROUTE_LITERAL_RE.match(n.value):
                    out.setdefault(n.value, "%s:%d" % (mod.file, n.lineno))
        return out

    def coverage(self):
        """(covered literals, uncovered {literal: "file:line"})."""
        routes = list(self.routes.values())
        lits = self.literals()
        covered, uncovered = {}, {}
        for lit, where in sorted(lits.items()):
            hit = next((r for r in routes if r.matches(lit)), None)
            if hit is None and any(lit == g or lit.rstrip("/") == g.rstrip("/") for _m, g in self.gates):
                hit = "gate"
            (covered if hit else uncovered)[lit] = where
        return covered, uncovered


def discover(path=TARGET):
    with open(path, encoding="utf-8") as f:
        return Discovery(f.read(), path)


# ── self-test: the sibling-module patterns on a synthetic tree ──────────────

_SELF_TEST_FILES = {
    "api_server.py": '''
import routes_a as _ra
import routes_m as _rm
from routes_b import TABLE, b_post, B_PREFIXES
ADMIN_GET_PREFIXES = ("/api/admin/",)


def t_one(self, path, identity):
    return


def t_sub(self, path, identity):
    if path == "/api/t/sub/x":
        return


GET_TABLE = (
    ("/api/t/one", t_one),
    (("/api/t/a", "/api/t/b"), t_one),
    (lambda path: path.startswith("/api/t/sub/"), t_sub),
    (lambda p: p in _ra.PATHS2, _rm.t_mixin_fn),
)

class Handler(_rm.Mixin, BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/api/main":
            return
        if self._mixin_get(path):
            return
        for match, route in GET_TABLE:
            if _match(match, path):
                route(self, path, None)
                return
        if path.startswith(ADMIN_GET_PREFIXES):
            pass
        if _ra.get_routes(self, path):
            return
        if path in _ra.PATHS:
            return
        handler = TABLE.get(path)
        if path.startswith(B_PREFIXES):
            return

    def do_POST(self):
        path = self.path
        b_post(self, path)
        _ra.DISPATCH[path](self)
''',
    "routes_a.py": '''
import routes_c
PATHS = ("/api/a/list", "/api/a/set")
PATHS2 = ("/api/t/p2",)
DISPATCH = {"/api/a/post1": None, "/api/a/post2": None}

def get_routes(handler, p):
    if p == "/api/a/one":
        return True
    if re.match(r"^/api/a/(x|y)$", p):
        return True
    return routes_c.deeper(handler, p)
''',
    "routes_b.py": '''
TABLE = {"/api/b/t1": 1, "/api/b/t2": 2}
B_PREFIXES = ("/api/b/files/",)

def b_post(h, path):
    if path in ("/api/b/save", "/api/b/delete"):
        return True
''',
    "routes_m.py": '''
def t_mixin_fn(self, path, identity):
    return re.match(r"^/api/t/(c|d)$", path)


class Mixin:
    def _mixin_get(self, path):
        if path == "/api/m/one":
            return True
        return self._mixin_more(path)

    def _mixin_more(self, path):
        return path.startswith("/api/m/more/")
''',
    "routes_c.py": '''
def deeper(h, path):
    return path == "/api/c/deep"

UNUSED_LITERAL = "/api/c/not-a-route"
''',
}
_SELF_TEST_WANT = {
    "GET /api/main", "GET /api/a/one", "GET /api/a/list", "GET /api/a/set", "GET /api/b/t1", "GET /api/b/t2",
    "GET /api/b/files/*", "GET /api/c/deep", "GET ^/api/a/(x|y)$", "GET /api/m/one", "GET /api/m/more/*",
    "GET /api/t/one", "GET /api/t/a", "GET /api/t/b", "GET /api/t/sub/*", "GET /api/t/sub/x", "GET /api/t/p2",
    "GET ^/api/t/(c|d)$",
    "POST /api/b/save", "POST /api/b/delete", "POST /api/a/post1", "POST /api/a/post2",
}


def self_test():
    import tempfile
    ok = True
    with tempfile.TemporaryDirectory(prefix="tw-route-disc-") as d:
        for name, src in _SELF_TEST_FILES.items():
            with open(os.path.join(d, name), "w") as f:
                f.write(src)
        disc = discover(os.path.join(d, "api_server.py"))
        got = set(disc.routes)
        for k in sorted(_SELF_TEST_WANT - got):
            print("FAIL: route %s not discovered" % k)
            ok = False
        for k in sorted(got - _SELF_TEST_WANT):
            print("FAIL: unexpected route %s" % k)
            ok = False
        r = disc.routes.get("GET /api/c/deep")
        if r is None or r.file != "routes_c.py" or "routes_a.get_routes" not in r.via:
            print("FAIL: GET /api/c/deep should come from routes_c.py via routes_a.get_routes (%r)" % (r,))
            ok = False
        if ("GET", "/api/admin/") not in disc.gates:
            print("FAIL: the gate list prefix is not a gate")
            ok = False
        _cov, unc = disc.coverage()
        if unc != {"/api/c/not-a-route": "routes_c.py:5"}:
            print("FAIL: coverage should flag exactly the sibling literal that is no route: %r" % (unc,))
            ok = False
    print("route_discovery self-test: %s (%d routes from 5 modules)" % ("ok" if ok else "FAILED", len(got)))
    return ok


if __name__ == "__main__":
    if "--self-test" in sys.argv:
        sys.exit(0 if self_test() else 1)
    d = discover(sys.argv[1] if len(sys.argv) > 1 else TARGET)
    for key in sorted(d.routes, key=lambda k: (k.split()[1], k)):
        r = d.routes[key]
        print("%-6s %-7s %-60s line %-6d via %s" % (r.method, r.kind, r.value, r.line, r.via)
              + ("" if r.file == "api_server.py" else "  (%s)" % r.file))
    for (m, g), via in sorted(d.gates.items()):
        print("gate   %-6s %-60s via %s" % (m, g, via))
    cov, unc = d.coverage()
    print("routes: %d  (%s)" % (len(d.routes), ", ".join(
        "%s %d" % (m, sum(1 for r in d.routes.values() if r.method == m)) for m in d.methods())))
    print("modules: %s" % ", ".join([d.main.file] + sorted(m.file for m in d.mods.values() if m is not None)))
    print("literal coverage: %d/%d" % (len(cov), len(cov) + len(unc)))
    for lit, where in unc.items():
        print("  not a route: %s (%s)" % (lit, where))
    for n in d.notes:
        print("note:", n)
