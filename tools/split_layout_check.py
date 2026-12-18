#!/usr/bin/env python3
"""The api_server.py split (3.6.0) stays complete: a new module is never
forgotten by the tests, CI or the docs.

    python3 tools/split_layout_check.py

Every www/includes module with bind() is in api_harness.SPLIT_MODULES (the
sandbox loads it fresh per test) and api_server.py imports + binds it; every
SPLIT_MODULES entry exists. CI compiles / name-checks / lints all modules by
glob, not by a hand list. The README ("Where the code lives") and the
assistant's dashboard skill name every split module and no module that does
not exist; no doc cites api_server.py line numbers (they moved). The deb's
module set is checked by deb_contents_check, tuxwall-tripwire-restore by
tripwire_restore_check.
"""
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.dont_write_bytecode = True
PASS = FAIL = 0


def check(cond, name):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", name)


def read(*p):
    with open(os.path.join(ROOT, *p)) as fh:
        return fh.read()


INC = os.path.join(ROOT, "www", "includes")
files = {os.path.basename(p)[:-3] for p in glob.glob(os.path.join(INC, "*.py"))}
bound = {m for m in files if re.search(r"^def bind\(", read("www", "includes", m + ".py"), re.M)}

src = read("tools", "api_harness.py")
m = re.search(r"^SPLIT_MODULES = \(([^)]*)\)", src, re.M)
split = set(re.findall(r'"(\w+)"', m.group(1))) if m else set()
check(len(bound) >= 19, "found the bound modules (%d)" % len(bound))
check(bound <= split, "every module with bind() is in api_harness.SPLIT_MODULES (missing: %s)" % sorted(bound - split))
check(split <= files, "every SPLIT_MODULES entry exists (stale: %s)" % sorted(split - files))

api = read("www", "includes", "api_server.py")
imported = dict(re.findall(r"^import (\w+) as (_\w+)\b", api, re.M))
for mod in sorted(bound):
    alias = imported.get(mod)
    check(alias and re.search(r"^%s\.bind\(" % re.escape(alias), api, re.M),
          "api_server.py imports and binds %s" % mod)

ci = read(".github", "workflows", "ci.yml")
for step in ("python3 -m py_compile", "tools/py-name-check.py", "ruff check --select F821"):
    line = next((l for l in ci.splitlines() if step in l and "run:" in l), "")
    check("www/includes/*.py" in line and not re.search(r"www/includes/\w+\.py", line),
          "CI %r covers every module by glob" % step)
for t in ("tripwire_restore_check.py", "split_layout_check.py", "deb_contents_check.py"):
    check("tools/" + t in ci, "CI runs " + t)

readme = read("README.md")
sec = readme.split("### Where the code lives", 1)[1].split("\n## ", 1)[0] if "### Where the code lives" in readme else ""
skill = read("pkg", "usr", "share", "tuxwall", "agent-skills", "tuxwall-dashboard-dev", "SKILL.md")
for name, text in (("README", sec), ("dashboard skill", skill)):
    named = set(re.findall(r"^\s*- `(?:/var/www/html/includes/)?(\w+)\.py`", text, re.M))
    check(text and not (split - named), "%s names every split module (missing: %s)" % (name, sorted(split - named)))
    check(named <= files, "%s names no module that does not exist (%s)" % (name, sorted(named - files)))

docs = ["README.md", "pkg/usr/share/tuxwall/AGENTS.md"] + \
    [os.path.relpath(p, ROOT) for p in glob.glob(os.path.join(ROOT, "pkg/usr/share/tuxwall/agent-skills/*/SKILL.md"))] + \
    [os.path.relpath(p, ROOT) for p in glob.glob(os.path.join(ROOT, "docs/*.md"))]
for d in docs:
    check(not re.search(r"api_server\.py(?::| line |#L)\s*\d+", read(d)), "%s cites no api_server.py line numbers" % d)

print("split_layout_check: %d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
