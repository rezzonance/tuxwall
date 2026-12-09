#!/usr/bin/env python3
"""Static button labels must not end in "…" / "..." unless they are a busy state.

www/scripts/buttons.js marks every .btn / <button> whose text ends in "…" or
"..." as busy (data-btn-busy: spinner, cursor: progress). A button that opens
a dialog ("Adopt…") then spins forever without being clicked. Busy labels
("Saving…", "Applying…", "Installing…": a first word ending in -ing) are
the intended use.

    python3 tools/button_labels_check.py

Scans the static markup in www/*.html, www/scripts/*.js and
plugins/*/web/*.js: <button ...>label</button> and any element with class
"btn". Template expressions (${...}) and nested tags are dropped first; a
label that is only an expression is skipped.
"""
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# one pattern per tag: a match on an outer <div> must not hide a <button> nested in it
ELEM_RES = [re.compile(r"<(%s)\b([^>]*)>(.*?)</%s>" % (t, t), re.S | re.I) for t in ("button", "a", "span", "div")]
TPL_RE = re.compile(r"\$\{(?:[^{}]|\{[^{}]*\})*\}")
TAG_RE = re.compile(r"<[^>]*>")
PASS = FAIL = 0


def check(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def label_of(inner):
    text = TAG_RE.sub(" ", TPL_RE.sub(" ", inner))
    text = text.replace("&hellip;", "…").replace("&#8230;", "…")
    return " ".join(text.split())


def is_busy_label(text):
    words = re.findall(r"[A-Za-z]+", text)
    return bool(words) and words[0].lower().endswith("ing")


def offending(src):
    """-> [(line, label)] of static button labels ending in …/... that are not busy states."""
    out = []
    for m in (m for rx in ELEM_RES for m in rx.finditer(src)):
        tag, attrs, inner = m.group(1).lower(), m.group(2), m.group(3)
        if tag != "button" and not re.search(r"class\s*=\s*[\"'][^\"']*\bbtn\b", attrs):
            continue
        text = label_of(inner)
        if not text or not re.search(r"(…|\.\.\.)$", text):
            continue
        if is_busy_label(text):
            continue
        out.append((src.count("\n", 0, m.start()) + 1, text))
    return sorted(set(out))


def main():
    # self-test
    check(offending('<button class="btn">Adopt…</button>') == [(1, "Adopt…")], "fixture: Adopt… is caught")
    check(offending('<a class="btn btn-sm" href="#">Remove tunnel...</a>') == [(1, "Remove tunnel...")],
          "fixture: an <a class=btn> with ... is caught")
    check(not offending('<button class="btn">Saving…</button><button>Installing...</button>'),
          "fixture: busy labels pass")
    check(not offending('<button class="btn">Adopt</button><a href="#x">Take over…</a>'),
          "fixture: plain label and a non-btn link pass")
    check(offending('<div class="x">${ok ? `<button class="btn">Remove…</button>` : ""}</div>') == [(1, "Remove…")],
          "fixture: a button nested in another element is caught")
    check(not offending('<button class="btn">${busy ? "Saving…" : "Save"}</button>'),
          "fixture: a label that is only an expression is skipped")
    files = (sorted(glob.glob(os.path.join(ROOT, "www", "*.html")))
             + sorted(glob.glob(os.path.join(ROOT, "www", "scripts", "*.js")))
             + sorted(glob.glob(os.path.join(ROOT, "plugins", "*", "web", "*.js"))))
    check(len(files) > 10, "scanned %d files" % len(files))
    for path in files:
        with open(path, encoding="utf-8", errors="replace") as f:
            src = f.read()
        for line, text in offending(src):
            check(False, "%s:%d button label %r ends in an ellipsis: buttons.js shows it as busy (spinner) "
                  "- drop the ellipsis, or use a busy verb (Saving…)" % (os.path.relpath(path, ROOT), line, text))
    print("button_labels_check: %d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
