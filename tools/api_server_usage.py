#!/usr/bin/env python3
"""Who uses www/includes/api_server.py, and through which names (AST, no import).

    python3 tools/api_server_usage.py            # the map (markdown)
    python3 tools/api_server_usage.py --json     # the same as JSON
    python3 tools/api_server_usage.py --check    # CI: the names others use still work

Python users are found in every .py file and Python script of the repo:
`import api_server` / `from api_server import x` / importlib.import_module,
loads by file path (spec_from_file_location + module_from_spec, load helpers
called with the path), and the loopback harness (tools/api_harness.py:
`<harness>.mod.x`, `self.mod`), also through the file's own helpers (a
function returning the module, a function it is passed to). For each user
the module attributes it reads
and the ones it replaces (`mod.x = ...`, setattr) are listed; replaced names
are monkeypatch points of the tests. Files that read api_server.py as text
(string checks) and non-Python files naming it (deploy lists, package
scripts, docs) are listed too.

--check (kept in CI while api_server.py is split into modules):
- every name a user reads or replaces is still a module-level name of
  api_server.py (defined there or re-exported with an import);
- every module split out of api_server.py (it has a bind()) is in
  tools/api_harness.py SPLIT_MODULES, and every _host.<name> (_host.<alias>.<name>)
  it reads exists in api_server.py (in that split module);
- a replaced name must be DEFINED in api_server.py: replacing a name that
  api_server.py only re-exports (`from sqm import x`) changes api_server's
  copy, not the one the moved code uses, so the test would silently stop
  isolating the host. Patch the new module instead.
"""
import ast
import builtins
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INC = os.path.join(ROOT, "www", "includes")
TARGET = os.path.join(INC, "api_server.py")
SKIP_DIRS = {".git", "__pycache__", ".ruff_cache", "node_modules"}
MODULE_ATTRS = {"__file__", "__name__", "__dict__", "__spec__", "__loader__", "__doc__", "print"}
MENTION_RE = re.compile(r"api_server")
# Shipped code outside this package's release cycle that reads api_server.py
# as SOURCE: these must stay top-level definitions (def/assignment, not an
# import) in api_server.py itself, or old copies on routers break.
SOURCE_CONTRACTS = (
    # cloudflared plugin helper/setup-helper.sh (plugin 0.1.x, installed by the owner as root) execs these
    # out of api_server.py's AST to verify the plugin's integrity pin before installing root code
    ("_plugin_hash_skip", "def", "plugins/cloudflared-plugin/helper/setup-helper.sh"),
    ("_plugin_content_hash", "def", "plugins/cloudflared-plugin/helper/setup-helper.sh"),
    ("PLUGIN_CONFIG_FILE", "assign", "plugins/cloudflared-plugin/helper/setup-helper.sh"),
    ("PLUGIN_PIN_FILE", "assign", "plugins/cloudflared-plugin/helper/setup-helper.sh"),
    ("PLUGIN_HASH_V", "assign", "plugins/cloudflared-plugin/helper/setup-helper.sh"),
    # pkg/usr/local/sbin/tuxwall-tripwire-restore seds the line `TUXWALL_VERSION = "..."`
    ("TUXWALL_VERSION", "line", "pkg/usr/local/sbin/tuxwall-tripwire-restore"),
)
BUILTINS = set(dir(builtins))


def repo_files():
    for dp, dns, fns in os.walk(ROOT):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for fn in fns:
            yield os.path.join(dp, fn)


def is_python(path):
    if path.endswith(".py"):
        return True
    try:
        with open(path, "rb") as f:
            head = f.readline(200)
    except OSError:
        return False
    return head.startswith(b"#!") and b"python" in head


def module_names(tree):
    """Module-level names of api_server.py: {name: how} with how one of
    def/class/assign/import/from:<module>."""
    names = {}

    def visit(body):
        for n in body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names[n.name] = "def"
            elif isinstance(n, ast.ClassDef):
                names[n.name] = "class"
            elif isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                for t in targets:
                    for x in ast.walk(t):
                        if isinstance(x, ast.Name):
                            names.setdefault(x.id, "assign")
            elif isinstance(n, ast.Import):
                for a in n.names:
                    names[(a.asname or a.name).split(".")[0]] = "import"
            elif isinstance(n, ast.ImportFrom):
                for a in n.names:
                    names[a.asname or a.name] = "from:%s" % (n.module or "")
            elif isinstance(n, ast.Try):
                visit(n.body)
                for h in n.handlers:
                    visit(h.body)
                visit(n.orelse)
                visit(n.finalbody)
            elif isinstance(n, (ast.If, ast.With, ast.For, ast.While)):
                visit(n.body)
                visit(getattr(n, "orelse", []))
    visit(tree.body)
    # names created by `global x` assignments inside functions
    for n in ast.walk(tree):
        if isinstance(n, ast.Global):
            for g in n.names:
                names.setdefault(g, "global")
    return names


class FileUsage:
    def __init__(self, path, src):
        self.path = path
        self.rel = os.path.relpath(path, ROOT)
        self.tree = ast.parse(src)
        self.src = src
        self.how = set()
        self.reads = {}       # name -> [line]
        self.patches = {}     # name -> [line]
        self.text_reads = []  # lines that read api_server.py as text
        self.uses_harness = "api_harness" in src
        self._scan()

    def _mentions(self, node):
        try:
            s = ast.unparse(node)
        except Exception:
            return False
        return "api_server" in s

    def _binds_module(self, value, spec_vars):
        """value expression evaluates to the api_server module object."""
        if isinstance(value, ast.Call):
            f = value.func
            fname = f.attr if isinstance(f, ast.Attribute) else f.id if isinstance(f, ast.Name) else ""
            if fname == "module_from_spec" and value.args and isinstance(value.args[0], ast.Name) \
                    and value.args[0].id in spec_vars:
                return "path-load"
            if fname == "import_module" and value.args and isinstance(value.args[0], ast.Constant) \
                    and value.args[0].value == "api_server":
                return "import"
            if ("load" in fname.lower() or "import" in fname.lower()) and self._mentions(value):
                return "path-load"      # a load helper called with the path / an api_server_* module name
            if isinstance(f, ast.Name) and f.id in getattr(self, "returns_module", ()):
                return "path-load"      # a helper of this file that returns the module
        if isinstance(value, ast.Attribute) and value.attr == "mod" and isinstance(value.value, ast.Name):
            return "harness"
        return None

    def _scan(self):
        scopes = [self.tree] + [n for n in ast.walk(self.tree)
                                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        funcs = {n.name: n for n in self.tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
        # the module also travels through helpers: `def load_api(): ... return mod` makes
        # `m = load_api()` the module, and `t_x(m)` makes t_x's parameter the module
        self.returns_module = set()
        params = {}                      # function node -> parameter names holding the module
        bound_in = {}
        for _ in range(5):
            before = (len(self.returns_module), sum(len(v) for v in params.values()))
            module_bound = self._bindings(self.tree, set())
            for scope in scopes:
                bound = set(module_bound[0]) if scope is not self.tree else set()
                own, other = self._bindings(scope, set())
                bound = ((bound - other) | own | params.get(scope, set()))
                bound_in[scope] = bound
                for n in self._own_nodes(scope):
                    if isinstance(n, ast.Return) and isinstance(n.value, ast.Name) and n.value.id in bound \
                            and scope is not self.tree:
                        self.returns_module.add(scope.name)
                    elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in funcs:
                        callee = funcs[n.func.id]
                        names = [a.arg for a in callee.args.args]
                        for i, a in enumerate(n.args):
                            if isinstance(a, ast.Name) and a.id in bound and i < len(names):
                                params.setdefault(callee, set()).add(names[i])
                        for kw in n.keywords:
                            if isinstance(kw.value, ast.Name) and kw.value.id in bound and kw.arg in names:
                                params.setdefault(callee, set()).add(kw.arg)
            if before == (len(self.returns_module), sum(len(v) for v in params.values())):
                break
        for scope in scopes:
            self._attrs(scope, bound_in[scope])
        # names holding the file's path (TARGET = os.path.join(..., "api_server.py"))
        path_names = set()
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Assign) and "api_server.py" in ast.unparse(n.value):
                path_names |= {t.id for t in n.targets if isinstance(t, ast.Name)}
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("open", "read") \
                    and n.args and isinstance(n.args[0], ast.Name) and n.args[0].id in path_names:
                if n.lineno not in self.text_reads:
                    self.text_reads.append(n.lineno)
            elif isinstance(n, ast.ImportFrom) and n.module == "api_server":
                self.how.add("from-import")
                for a in n.names:
                    self.reads.setdefault(a.name, []).append(n.lineno)
            elif isinstance(n, ast.Import) and any(a.name == "api_server" for a in n.names):
                self.how.add("import")
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "read" \
                    and isinstance(n.func.value, ast.Call) and self._mentions(n.func.value) \
                    and "api_server.py" in ast.unparse(n.func.value):
                self.text_reads.append(n.lineno)
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("open", "read") \
                    and n.args and "api_server.py" in ast.unparse(n.args[0]):
                if n.lineno not in self.text_reads:
                    self.text_reads.append(n.lineno)

    def _own_nodes(self, scope):
        """Nodes of a scope without the bodies of nested functions/classes."""
        stack = list(ast.iter_child_nodes(scope))
        while stack:
            n = stack.pop()
            yield n
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            stack.extend(ast.iter_child_nodes(n))

    def _bindings(self, scope, _seen):
        own, other, spec_vars = set(), set(), set()
        nodes = sorted((n for n in self._own_nodes(scope) if isinstance(n, ast.Assign)), key=lambda n: n.lineno)
        for n in nodes:
            pairs = []
            for t in n.targets:
                if isinstance(t, ast.Name):
                    pairs.append((t, n.value))
                elif isinstance(t, ast.Tuple) and isinstance(n.value, ast.Tuple) and len(t.elts) == len(n.value.elts):
                    pairs += list(zip(t.elts, n.value.elts))
            for t, v in pairs:
                if not isinstance(t, ast.Name):
                    continue
                if isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute) \
                        and v.func.attr == "spec_from_file_location" and self._mentions(v):
                    spec_vars.add(t.id)
                    continue
                how = self._binds_module(v, spec_vars)
                if how == "harness" and not self.uses_harness and self.rel != "tools/api_harness.py":
                    how = None
                if how:
                    own.add(t.id)
                    self.how.add(how)
                else:
                    other.add(t.id)
        return own, other - own

    def _attrs(self, scope, bound):
        for n in self._own_nodes(scope):
            if isinstance(n, ast.Attribute):
                base = n.value
                is_mod = (isinstance(base, ast.Name) and base.id in bound) or (
                    isinstance(base, ast.Attribute) and base.attr == "mod" and isinstance(base.value, ast.Name)
                    and (self.uses_harness or self.rel == "tools/api_harness.py"))
                if not is_mod:
                    continue
                if isinstance(base, ast.Attribute):
                    self.how.add("harness")
                target = self.patches if isinstance(n.ctx, (ast.Store, ast.Del)) else self.reads
                target.setdefault(n.attr, []).append(n.lineno)
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "object" \
                    and ast.unparse(n.func.value).endswith("patch") and len(n.args) >= 2 \
                    and isinstance(n.args[1], ast.Constant) and isinstance(n.args[1].value, str) \
                    and isinstance(n.args[0], ast.Name) and n.args[0].id in bound:
                self.patches.setdefault(n.args[1].value, []).append(n.lineno)      # mock.patch.object(mod, "x")
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("setattr", "getattr",
                                                                                          "hasattr") \
                    and len(n.args) >= 2 and isinstance(n.args[1], ast.Constant) \
                    and isinstance(n.args[1].value, str):
                base = n.args[0]
                is_mod = (isinstance(base, ast.Name) and base.id in bound) or (
                    isinstance(base, ast.Attribute) and base.attr == "mod")
                probe = n.func.id == "hasattr" or (n.func.id == "getattr" and len(n.args) >= 3)
                if is_mod and not probe:      # getattr(mod, "x", default) / hasattr: may be missing
                    target = self.patches if n.func.id == "setattr" else self.reads
                    target.setdefault(n.args[1].value, []).append(n.lineno)

    @property
    def is_user(self):
        return bool(self.how or self.reads or self.patches)


def collect():
    with open(TARGET, encoding="utf-8") as f:
        defined = module_names(ast.parse(f.read()))
    users, text_users, mentions = [], [], []
    for path in sorted(repo_files()):
        if os.path.realpath(path) == os.path.realpath(TARGET):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                src = f.read()
        except (UnicodeDecodeError, OSError):
            continue
        if "api_server" not in src and "api_harness" not in src:
            continue      # (a check may load it only through the harness, never naming the file)
        rel = os.path.relpath(path, ROOT)
        if is_python(path):
            try:
                u = FileUsage(path, src)
            except SyntaxError:
                continue
            if u.is_user:
                users.append(u)
            if u.text_reads:
                text_users.append((rel, sorted(u.text_reads)))
            if u.is_user or u.text_reads:
                continue
        lines = [i for i, line in enumerate(src.splitlines(), 1) if MENTION_RE.search(line)]
        mentions.append((rel, lines))
    return defined, users, text_users, mentions


def contract_problems():
    with open(TARGET, encoding="utf-8") as f:
        src = f.read()
    top = {}
    for n in ast.parse(src).body:
        if isinstance(n, ast.FunctionDef):
            top[n.name] = "def"
        elif isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name):
                    top[t.id] = "assign"
    out = []
    for name, kind, who in SOURCE_CONTRACTS:
        if kind == "line":
            ok = re.search(r'^%s = "[^"]*"$' % re.escape(name), src, re.M) is not None
        else:
            ok = top.get(name) == kind
        if not ok:
            out.append("%s reads api_server.py's source and needs a top-level %s `%s` in it (keep it there: "
                       "copies of that file already on routers read the new api_server.py)" % (who, kind, name))
    return out


def split_module_problems():
    """Every module api_server.py hands names to with bind() (split out of it)
    is in api_harness.SPLIT_MODULES, so each loaded copy gets a fresh one."""
    harness = ast.parse(open(os.path.join(ROOT, "tools", "api_harness.py"), encoding="utf-8").read())
    listed = set()
    for n in harness.body:
        if isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "SPLIT_MODULES" for t in n.targets):
            listed = {e.value for e in n.value.elts}
    out = []
    for fn in sorted(os.listdir(INC)):
        if not fn.endswith(".py") or fn == "api_server.py":
            continue
        tree = ast.parse(open(os.path.join(INC, fn), encoding="utf-8").read())
        if any(isinstance(n, ast.FunctionDef) and n.name == "bind" for n in tree.body) and fn[:-3] not in listed:
            out.append("www/includes/%s has a bind() (split out of api_server.py): add it to "
                       "tools/api_harness.py SPLIT_MODULES" % fn)
    return out


def host_problems(defined):
    """Split-out modules read api_server.py's globals as _host.<name> (and a
    sibling split module as _host.<alias>.<name>): every such name must exist,
    or the code fails only when that line runs."""
    harness = ast.parse(open(os.path.join(ROOT, "tools", "api_harness.py"), encoding="utf-8").read())
    split = []
    for n in harness.body:
        if isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "SPLIT_MODULES" for t in n.targets):
            split = [e.value for e in n.value.elts]
    api = ast.parse(open(TARGET, encoding="utf-8").read())
    aliases = {}
    for n in ast.walk(api):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.asname and a.name in split:
                    aliases[a.asname] = a.name

    out = []
    for alias, mname in sorted(aliases.items()):
        binds = [n.lineno for n in ast.walk(api) if (isinstance(n, ast.Name) and n.id == alias and
                                                    isinstance(n.ctx, (ast.Store, ast.Del)))]
        binds += [n.lineno for n in ast.walk(api) if isinstance(n, (ast.Import, ast.ImportFrom))
                  for a in n.names if (a.asname or a.name) == alias]
        if len(binds) != 1:
            out.append("api_server.py binds %s (the split module %s) %d times (lines %s): an alias must be unique"
                       % (alias, mname, len(binds), ", ".join(map(str, sorted(binds)))))

    def names_of(modname):
        return module_names(ast.parse(open(os.path.join(INC, modname + ".py"), encoding="utf-8").read()))
    for m in split:
        tree = ast.parse(open(os.path.join(INC, m + ".py"), encoding="utf-8").read())
        for x in ast.walk(tree):
            if not (isinstance(x, ast.Attribute) and isinstance(x.value, ast.Name) and x.value.id == "_host"):
                continue
            if x.attr not in defined:
                out.append("www/includes/%s.py:%d reads _host.%s, which api_server.py does not have" % (m, x.lineno,
                                                                                                    x.attr))
    # second pass for _host.<alias>.<name>
    for m in split:
        tree = ast.parse(open(os.path.join(INC, m + ".py"), encoding="utf-8").read())
        for x in ast.walk(tree):
            if isinstance(x, ast.Attribute) and isinstance(x.value, ast.Attribute) \
                    and isinstance(x.value.value, ast.Name) and x.value.value.id == "_host" \
                    and x.value.attr in aliases and x.attr not in names_of(aliases[x.value.attr]):
                out.append("www/includes/%s.py:%d reads _host.%s.%s, which %s.py does not have" % (
                    m, x.lineno, x.value.attr, x.attr, aliases[x.value.attr]))
    return out


def problems(defined, users):
    out = contract_problems() + split_module_problems() + host_problems(defined)
    for u in users:
        for name, lines in sorted(u.reads.items()):
            if name not in defined and name not in MODULE_ATTRS:
                out.append("%s:%d reads api_server.%s, which api_server.py no longer has (moved? re-export it "
                           "or point the user at the new module)" % (u.rel, lines[0], name))
        for name, lines in sorted(u.patches.items()):
            how = defined.get(name)
            if how is None and name in BUILTINS:
                continue        # shadows a builtin for api_server.py's own code (see the report)
            if how is None and name not in MODULE_ATTRS:
                out.append("%s:%d replaces api_server.%s, which api_server.py does not have: the patch has no "
                           "effect" % (u.rel, lines[0], name))
            elif how and how.startswith("from:") and how[5:] in local_modules():
                out.append("%s:%d replaces api_server.%s, but api_server.py only re-exports it from %s: patch "
                           "%s.%s (the code that uses it reads that one)" % (u.rel, lines[0], name, how[5:],
                                                                             how[5:], name))
    return out


_LOCAL = None


def local_modules():
    global _LOCAL
    if _LOCAL is None:
        _LOCAL = {fn[:-3] for fn in os.listdir(INC) if fn.endswith(".py")}
    return _LOCAL


def as_dict(defined, users, text_users, mentions):
    names = {}
    for u in users:
        for kind, table in (("reads", u.reads), ("patches", u.patches)):
            for name, lines in table.items():
                e = names.setdefault(name, {"defined_as": defined.get(name, "MISSING"), "reads": [], "patches": []})
                e[kind] += ["%s:%d" % (u.rel, ln) for ln in sorted(set(lines))]
    return {
        "users": [{"file": u.rel, "how": sorted(u.how), "reads": len(u.reads), "patches": len(u.patches)}
                  for u in users],
        "names": dict(sorted(names.items())),
        "text_users": [{"file": f, "lines": ls} for f, ls in text_users],
        "mentions": [{"file": f, "lines": ls} for f, ls in mentions],
    }


def report(d):
    print("# api_server.py usage map (tools/api_server_usage.py)\n")
    print("## Python users (%d)\n" % len(d["users"]))
    print("| file | how | names read | names replaced |\n|---|---|---|---|")
    for u in d["users"]:
        print("| %s | %s | %d | %d |" % (u["file"], ", ".join(u["how"]) or "-", u["reads"], u["patches"]))
    patched = {k: v for k, v in d["names"].items() if v["patches"]}
    print("\n## Replaced names: monkeypatch points (%d)\n" % len(patched))
    print("A function that moves out of api_server.py and uses one of these must be patched in its new "
          "module by these tests.\n")
    for name, e in patched.items():
        files = sorted({x.rsplit(":", 1)[0] for x in e["patches"]})
        how = e["defined_as"] if not (e["defined_as"] == "MISSING" and name in BUILTINS) else \
            "builtin shadowed in api_server's namespace only"
        print("- `%s` (%s): %s" % (name, how, ", ".join(files)))
    read_only = {k: v for k, v in d["names"].items() if not v["patches"]}
    print("\n## Names read by other files (%d)\n" % len(read_only))
    for name, e in read_only.items():
        files = sorted({x.rsplit(":", 1)[0] for x in e["reads"]})
        print("- `%s` (%s): %s" % (name, e["defined_as"], ", ".join(files)))
    print("\n## Checks that read api_server.py as text (%d)\n" % len(d["text_users"]))
    print("Their string checks must follow code that moves to another module.\n")
    for t in d["text_users"]:
        print("- %s lines %s" % (t["file"], ", ".join(map(str, t["lines"]))))
    print("\n## Other files naming api_server (%d)\n" % len(d["mentions"]))
    print("Deploy and package lists, maintainer scripts, docs: new modules must be added where the file is "
          "listed.\n")
    for m in d["mentions"]:
        print("- %s lines %s" % (m["file"], ", ".join(map(str, m["lines"][:12])) +
                                  (" ..." if len(m["lines"]) > 12 else "")))


def main():
    defined, users, text_users, mentions = collect()
    if "--check" in sys.argv:
        probs = problems(defined, users)
        for p in probs:
            print("FAIL", p)
        n_names = len({n for u in users for n in list(u.reads) + list(u.patches)})
        print("api_server usage: %d Python users, %d names used (%d replaced), %d text checks, %d other files: "
              "%s" % (len(users), n_names, len({n for u in users for n in u.patches}), len(text_users),
                      len(mentions), "%d problems" % len(probs) if probs else "ok"))
        sys.exit(1 if probs else 0)
    d = as_dict(defined, users, text_users, mentions)
    if "--json" in sys.argv:
        json.dump(d, sys.stdout, indent=1)
        print()
    else:
        report(d)


if __name__ == "__main__":
    main()
