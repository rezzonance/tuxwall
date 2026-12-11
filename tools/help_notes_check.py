#!/usr/bin/env python3
"""Help notes: every dashboard page and subtab starts with exactly one help note.

www/scripts/help-notes.js holds the notes (plain JSON between the help-notes
markers) and turns each <div class="tw-help-slot" data-help="KEY"> into the
collapsed note (window.twHelpNote). This check fails when

- a view in www/index.html without subtabs lacks exactly one slot "view", or
  a view with subtabs has a pane (.fw-pane / [data-if-body]) without exactly
  one slot "view/pane" as its first element; a slot elsewhere also fails;
- a pane built in JS (a subtab added with setAttribute("data-if-pane", X))
  has no slot "interfaces/X" in the same file, or a script empties a pane
  that holds a slot (fpane.innerHTML = ..., the timeline pane.innerHTML = ...);
- a slot names a key help-notes.js doesn't have, or a note is unused;
- a note lacks a one-line summary (<= 130 characters), 2-5 points or an Ask AI
  prompt, has an unknown "Read more" anchor format, or its context selectors
  point into a form;
- help-notes.js is not loaded after ai-panel.js (Ask AI needs twAskButton);
- a plugin with web/plugin.js doesn't define HELP_NOTES for each of its
  subtabs (same rules) and call addHelpNotes() with a feature-detected hook;
  a plugin without a web page lacks plugin.json "help" (summary, >= 2 points,
  ask) for its settings dialog.

    python3 tools/help_notes_check.py            # the check
    python3 tools/help_notes_check.py --mutants  # also proves it fails on a missing note
"""
import glob
import json
import os
import re
import sys
from html.parser import HTMLParser

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INDEX = os.path.join(ROOT, "www", "index.html")
JS = os.path.join(ROOT, "www", "scripts", "help-notes.js")
SCRIPTS = os.path.join(ROOT, "www", "scripts")
MARK = re.compile(r"/\*help-notes\*/(.*?)/\*end-help-notes\*/", re.S)
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}


class Node:
    def __init__(self, tag, attrs, parent):
        self.tag, self.attrs, self.parent, self.children = tag, attrs, parent, []

    def cls(self):
        return (self.attrs.get("class") or "").split()

    def walk(self):
        for c in self.children:
            yield c
            yield from c.walk()


class Tree(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = Node("root", {}, None)
        self.cur = self.root

    def handle_starttag(self, tag, attrs):
        n = Node(tag, dict(attrs), self.cur)
        self.cur.children.append(n)
        if tag not in VOID:
            self.cur = n

    def handle_startendtag(self, tag, attrs):
        self.cur.children.append(Node(tag, dict(attrs), self.cur))

    def handle_endtag(self, tag):
        n = self.cur
        while n is not None and n.tag != tag:
            n = n.parent
        if n is not None and n.parent is not None:
            self.cur = n.parent


def valid_note(where, h, errs):
    if not isinstance(h, dict):
        errs.append("%s: not an object" % where)
        return
    s, p, ask = h.get("s"), h.get("p"), h.get("ask")
    if not isinstance(s, str) or not s.strip() or len(re.sub(r"\*\*|`", "", s)) > 130:
        errs.append("%s: summary missing or longer than one line (130 chars): %r" % (where, s))
    if not isinstance(p, list) or not 2 <= len(p) <= 5 or not all(isinstance(x, str) and x.strip() for x in p):
        errs.append("%s: needs 2-5 key points, got %r" % (where, p if not isinstance(p, list) else len(p)))
    if not isinstance(ask, str) or len(ask.strip()) < 20:
        errs.append("%s: no Ask AI prompt" % where)
    if "a" in h and not re.fullmatch(r"t-[a-z0-9-]+", str(h["a"])):
        errs.append("%s: Read more anchor %r is not a help.html topic (t-...)" % (where, h["a"]))
    for c in h.get("ctx") or []:
        if not isinstance(c, str) or re.search(r"input|textarea|password|token|secret|key", c, re.I):
            errs.append("%s: context selector %r may read input or secrets" % (where, c))


def registry(src, where, errs):
    m = MARK.search(src)
    if not m:
        errs.append("%s: no /*help-notes*/ JSON block" % where)
        return {}
    try:
        return json.loads(m.group(1))
    except ValueError as exc:
        errs.append("%s: help-notes block is not plain JSON (%s)" % (where, exc))
        return {}


def check_core(html, src, scripts, errs):
    reg = registry(src, "help-notes.js", errs)
    for k, h in reg.items():
        valid_note("help-notes.js %s" % k, h, errs)
    t = Tree()
    t.feed(html)
    used = []
    slots = [n for n in t.root.walk() if "tw-help-slot" in n.cls()]
    owned = set()
    views = [n for n in t.root.walk() if n.tag == "section" and (n.attrs.get("id") or "").startswith("view-") and "view" in n.cls()]
    if len(views) < 10:
        errs.append("index.html: only %d views found" % len(views))
    for v in views:
        name = v.attrs["id"][5:]
        tabs = [n for n in v.walk() if "fw-subtab" in n.cls() and any(a.endswith("-pane") and a.startswith("data-") for a in n.attrs)]
        if not tabs:
            mine = [n for n in v.children if "tw-help-slot" in n.cls()]
            keys = [n.attrs.get("data-help") for n in mine]
            if keys != [name]:
                errs.append("view %s: expected one help slot %r as a direct child, got %r" % (name, name, keys))
            owned.update(id(n) for n in mine)
            used += keys
            continue
        for b in tabs:
            attr = next(a for a in b.attrs if a.startswith("data-") and a.endswith("-pane"))
            pane_name = b.attrs[attr]
            panes = [n for n in v.walk() if n is not b and n.attrs.get(attr) == pane_name and "fw-pane" in n.cls()]
            if not panes and attr == "data-if-pane":
                panes = [n for n in v.walk() if n.attrs.get("data-if-body") == pane_name]
            key = "%s/%s" % (name, pane_name)
            if len(panes) != 1:
                errs.append("%s: %d panes for the subtab" % (key, len(panes)))
                continue
            kids = [c for c in panes[0].children]
            mine = [n for n in panes[0].walk() if "tw-help-slot" in n.cls()]
            if [n.attrs.get("data-help") for n in mine] != [key] or not kids or kids[0] is not mine[0]:
                errs.append("%s: expected exactly one help slot %r as the pane's first element, got %r"
                            % (key, key, [n.attrs.get("data-help") for n in mine]))
            owned.update(id(n) for n in mine)
            used += [n.attrs.get("data-help") for n in mine]
    for n in slots:
        if id(n) not in owned:
            errs.append("index.html: help slot %r outside a view's top or a pane" % n.attrs.get("data-help"))
    # panes built in scripts
    for f, s in scripts.items():
        for pane in re.findall(r'setAttribute\("data-if-pane", "([a-z]+)"\)', s):
            key = "interfaces/" + pane
            if s.count('data-help="%s"' % key) != 1:
                errs.append("%s: built pane %s has no help slot %r" % (f, pane, key))
            else:
                used.append(key)
        if "tw-help-slot" in s and f not in ("help-notes.js", "interfaces.js"):
            errs.append("%s: help slots in an unexpected script" % f)
    fp = scripts.get("firewall-plus.js", "")
    if re.search(r"\bfpane\.innerHTML\s*=", fp):
        errs.append("firewall-plus.js: the Findings pane is emptied (its help slot would go): use insertAdjacentHTML")
    nm = scripts.get("netmap.js", "")
    m = re.search(r"function buildTimeline\(\)(.*?)\n  \}", nm, re.S)
    if not m or re.search(r"\bpane\.innerHTML\s*=", m.group(1)):
        errs.append("netmap.js: the Timeline pane is emptied (its help slot would go): use insertAdjacentHTML")
    for k in sorted(set(used)):
        if k not in reg:
            errs.append("help slot %r has no note in help-notes.js" % k)
    for k in sorted(set(reg) - set(used)):
        errs.append("help-notes.js: note %r is not used by any page" % k)
    dup = sorted({k for k in used if used.count(k) > 1})
    if dup:
        errs.append("help slots used more than once: %r" % dup)
    i_ai, i_hn = html.find('src="/scripts/ai-panel.js'), html.find('src="/scripts/help-notes.js')
    if i_hn < 0 or i_hn < i_ai:
        errs.append("index.html: help-notes.js must be loaded after ai-panel.js")
    for need in ("window.twHelpNote = twHelpNote", "aria-expanded", "aria-controls", 'aria-hidden="true"', "localStorage",
                 "twAskButton", 'rel = "noopener"', 'target = "_blank"'):
        if need not in src:
            errs.append("help-notes.js: %s missing" % need)
    return len(used)


def check_plugins(plugins, errs):
    n = 0
    for d, (manifest, js) in sorted(plugins.items()):
        if js is None:
            h = manifest.get("help")
            if not isinstance(h, dict):
                errs.append("%s: no web page and no plugin.json \"help\" for its settings dialog" % d)
                continue
            valid_note("%s plugin.json help" % d, {"s": h.get("summary"), "p": h.get("points"), "ask": h.get("ask")}, errs)
            n += 1
            continue
        reg = registry(js, d + "/web/plugin.js", errs)
        panes = []
        for m in re.finditer(r'<button class="fw-subtab[^"]*"[^>]*data-([a-z]+)-pane="([a-z]+)"', js):
            panes.append(m.group(2))
        if not panes:
            errs.append("%s: no subtabs found in plugin.js" % d)
        if sorted(panes) != sorted(reg):
            errs.append("%s: help notes %r don't match the subtabs %r" % (d, sorted(reg), sorted(panes)))
        for k, h in reg.items():
            valid_note("%s %s" % (d, k), h, errs)
        if not re.search(r"skeleton\(\);\s*\n\s*addHelpNotes\(\);", js):
            errs.append("%s: mount() doesn't call addHelpNotes() after skeleton()" % d)
        if 'typeof state.api.helpNote === "function"' not in js or 'typeof window.twHelpNote === "function"' not in js:
            errs.append("%s: the help-note hook is not feature-detected (older cores)" % d)
        n += len(reg)
    return n


def load():
    html = open(INDEX, encoding="utf-8").read()
    src = open(JS, encoding="utf-8").read()
    scripts = {os.path.basename(f): open(f, encoding="utf-8").read() for f in glob.glob(os.path.join(SCRIPTS, "*.js"))}
    plugins = {}
    for pj in glob.glob(os.path.join(ROOT, "plugins", "*", "plugin.json")):
        d = os.path.basename(os.path.dirname(pj))
        wj = os.path.join(os.path.dirname(pj), "web", "plugin.js")
        plugins[d] = (json.load(open(pj, encoding="utf-8")),
                      open(wj, encoding="utf-8").read() if os.path.isfile(wj) else None)
    return html, src, scripts, plugins


def run(html, src, scripts, plugins):
    errs = []
    core = check_core(html, src, scripts, errs)
    plug = check_plugins(plugins, errs)
    return errs, core, plug


def mutants(html, src, scripts, plugins):
    """Each broken variant must fail: proves the check really catches a missing note."""
    first = re.search(r'\s*<div class="tw-help-slot" data-help="[^"]+"></div>', html)
    reg = json.loads(MARK.search(src).group(1))
    k0 = next(iter(reg))
    short = dict(reg)
    short[k0] = dict(reg[k0], p=reg[k0]["p"][:1])
    noask = dict(reg)
    noask[k0] = {x: y for x, y in reg[k0].items() if x != "ask"}
    cases = {
        "a slot removed from index.html": (html[:first.start()] + html[first.end():], src, scripts, plugins),
        "a slot duplicated": (html.replace(first.group(0), first.group(0) * 2, 1), src, scripts, plugins),
        "a note with one point": (html, MARK.sub(lambda m: "/*help-notes*/" + json.dumps(short) + "/*end-help-notes*/", src), scripts, plugins),
        "a note without Ask AI": (html, MARK.sub(lambda m: "/*help-notes*/" + json.dumps(noask) + "/*end-help-notes*/", src), scripts, plugins),
        "the VLANs slot removed from interfaces.js": (html, src, dict(scripts, **{"interfaces.js": scripts["interfaces.js"].replace(
            '\'<div class="tw-help-slot" data-help="interfaces/vlans"></div>\' +', "")}), plugins),
        "a plugin without addHelpNotes()": (html, src, scripts, {d: (m, (j or "").replace("addHelpNotes();", "") if j else j)
                                                                 for d, (m, j) in plugins.items()}),
        "a headless plugin without help": (html, src, scripts, {d: ({k: v for k, v in m.items() if k != "help"}, j)
                                                                for d, (m, j) in plugins.items()}),
    }
    bad = 0
    for name, args in cases.items():
        errs = run(*args)[0]
        print("%s mutant: %s -> %d error(s)%s" % ("ok " if errs else "FAIL", name, len(errs), (": " + errs[0][:90]) if errs else ""))
        bad += not errs
    return bad


def main():
    html, src, scripts, plugins = load()
    errs, core, plug = run(html, src, scripts, plugins)
    for e in errs:
        print("FAIL:", e)
    bad = mutants(html, src, scripts, plugins) if "--mutants" in sys.argv else 0
    print("help notes: %d page/subtab notes, %d plugin notes, %d error(s)%s"
          % (core, plug, len(errs), (", %d mutant(s) not caught" % bad) if bad else ""))
    return 1 if errs or bad else 0


if __name__ == "__main__":
    sys.exit(main())
