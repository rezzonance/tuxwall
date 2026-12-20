#!/usr/bin/env python3
"""Dashboard structure after the 3.3.7 UI tidy-up (static: index.html + scripts).

Security > Local (device monitoring):
- the status cards (#dev-stats) use the shared stats-row / stat-card stat-c
  tiles of Tripwire and Deception, five in a fixed order and colour
  (Flagged red, Quarantined amber, New 24 h blue, Active clients green,
  Threat feeds teal), each clickable (data-dev-st, role=button, tabindex);
  the old .dev-threat-stats counters are gone everywhere;
- the device threats card, the Silenced card and the cards that used to be
  Settings > Threat (#dev-src-card with the Zeek "Ignore checksums" switch,
  #ti-card, #ti-viewer-card) live in the Local pane, in that order;
- the silence dialog (#dev-s-modal) is global (opened from Security and from
  the Clients device panel, so it must not sit inside one view).
Settings:
- no "Threat" sub-tab or pane any more (3.4.3: no "Alerts" either - System > Alerts);
- old deep links (#settings/threat, data-tw-settings="threat") land on
  Security > Local (dashboard.js openSettingsPane -> openSecurityPane), and
  #security/<pane> works as a deep link.
Scripts: no "Settings → Threat" link left; button labels never end in "…"
(buttons.js shows such a button as busy); every POST URL devices.js uses is
routed by api_server.py; changed assets carry a ?v= cache-buster.
Session 2 (A4/A5/A8/B):
- DHCP Pools: a third sub-tab "Pools" on the DHCP page (after Devices,
  Static; icon key `pools`) with the pools card (#sys-pools, Add pool, raw
  Kea edit) in its pane; gone from System (no data-sys-pane="dhcp");
  setDhcpTab refreshes the pools; #clients/<pane> and the old #system/dhcp
  deep links land on it;
- CrowdSec > Community Bans: no community switches (no data-community-
  settings mount, no switch explanation) but the ban list, a state line and
  a link to Security > Deception > Community; the Deception card no longer
  says "the same switches as CrowdSec";
- Suricata suppression: "Suppress rule" on Sensors alert rows and on IDS
  findings in the device panel, the global #sur-s-modal, the Suppressed
  rules card (#sur-sup-card) on the Sensors pane, the API route;
- "What to do": guidance rows in the device panel and the Security > Local
  table (shared chevron button + detail row the row cap keeps with its row).
3.4.0 Backups > Restore: "Restore selected" (was "Preview selected"),
  "Select all" (filter + service aware) next to "Select none", a visible
  Restore / Import text button per row, a hint line under the toolbar;
  restore still goes through the preview + confirm.
3.4.2 System > Alerts: a sub-tab after Status (#system/alerts) with the
  incident history card (filters, table, pager, Alert settings button); the
  bell's "All alerts" button opens it.
3.4.2 Overview Services: built from the router's essential list (groups,
  "what stops working" tooltips, Degraded, timers; Off not counted).
3.4.2 the old VLANs page and nav item are gone (#vlans -> #interfaces/networks),
  no Interfaces apply-lock UI; legacy inter-VLAN rules removable on
  Interfaces > Networks (Needs attention). Interfaces tabs are static and in order;
  the confirm banner, IPv6 card, review panel and change bar sit at view level.
UI consistency pass (Dec 2026), so drift can't come back:
- every checkbox (index.html and JS-built markup) is a tw-check (selection)
  or tw-toggle (on/off setting) or sits in a switch wrapper (fw-switch,
  tw-switch, toggle, mapfx-toggle); every <select> has tw-select; selects
  and checkboxes are built as markup, not createElement;
- every .modal is the dialog family: hidden, one direct .modal-box with one
  size class (modal-s|m|l), role + aria-modal + aria-labelledby, a
  .modal-close button first; in .modal-actions the primary / destructive
  button is the last one; no legacy vlan-modal / wg- / fw-modal-actions;
  JS-built .modal-box carry a size class too. Not dialogs (NOT_MODALS):
  the AI terminal overlay, command palette, bell popover, assistant drawer,
  firewall rule editor panel, map callouts;
- no native prompt/confirm/alert (or twConfirm || confirm fallbacks) in
  www/scripts (vendored leaflet/qrcode excluded; plugins ship their own
  pages and are not checked here); enhance.js defines twConfirm, twPrompt,
  twAlert;
- a muted paragraph of 160+ characters in index.html is an explanatory
  note and must be a .bl-note (or .vl-info); exemptions in NOTE_EXEMPT.
3.5.0 Bandwidth > Top Downloaders: the pane is rendered by bwTopRender from
  /api/bandwidth/top (range + direction segmented controls, share bar,
  ordered list, tooltip); no inline <style> in the pane, no infinite
  animation, theme variables only, the old donut code is gone.
3.5.0 Ookla's terms dialog (#sqm-ookla-modal: EULA + privacy links, "I
  accept" tw-check, admin only, POST /api/sqm/ookla/accept) before the Ookla
  engine is used; Line speed asks first ("Run a line-speed test?"), With
  shaping starts directly; Security > Timeline time filter (range / From-To,
  ?since=&until=) and a Hits bucket click opens exactly its window + source.

    python3 tools/ui_structure_check.py
"""
import os
import re
import sys
from html.parser import HTMLParser

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INDEX = os.path.join(ROOT, "www", "index.html")
DASH = os.path.join(ROOT, "www", "scripts", "dashboard.js")
DEVJS = os.path.join(ROOT, "www", "scripts", "devices.js")
API = os.path.join(ROOT, "www", "includes", "api_server.py")
CSS_DIR = os.path.join(ROOT, "www", "css")

PASS = FAIL = 0
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}


def check(cond, msg):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", msg)


def read(p):
    with open(p, encoding="utf-8") as f:
        return f.read()


class Node:
    __slots__ = ("tag", "attrs", "parent", "children", "order")

    def __init__(self, tag, attrs, parent, order):
        self.tag, self.attrs, self.parent, self.children, self.order = tag, attrs, parent, [], order

    def cls(self):
        return (self.attrs.get("class") or "").split()

    def ancestors(self):
        n = self.parent
        while n is not None:
            yield n
            n = n.parent

    def walk(self):
        for c in self.children:
            yield c
            yield from c.walk()


class Tree(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = Node("#root", {}, None, 0)
        self.cur = self.root
        self.n = 0
        self.ids = {}
        self.dup = []

    def handle_starttag(self, tag, attrs):
        self.n += 1
        node = Node(tag, {k: (v or "") for k, v in attrs}, self.cur, self.n)
        self.cur.children.append(node)
        i = node.attrs.get("id")
        if i:
            if i in self.ids:
                self.dup.append(i)
            self.ids[i] = node
        if tag not in VOID:
            self.cur = node

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID:
            self.cur = self.cur.parent

    def handle_endtag(self, tag):
        n = self.cur
        while n is not None and n.tag != tag:
            n = n.parent
        if n is not None and n.parent is not None:
            self.cur = n.parent



# ---------------------------------------------------------------------------
# UI consistency guard rails (Dec 2026): one control style, one dialog family,
# no native prompt/confirm/alert, explanatory notes in the note component.
# ---------------------------------------------------------------------------
SWITCH_WRAPS = {"fw-switch", "tw-switch", "toggle", "mapfx-toggle"}   # input hidden, drawn by the wrapper
SWITCH_WRAP_RE = re.compile(r'class="(?:fw-switch|tw-switch|toggle|mapfx-toggle)\b')
VENDORED_JS = {"leaflet.js", "qrcode.js"}
# dialog-like UI that is deliberately not a .modal (reason)
NOT_MODALS = {
    "oc-modal": "AI page terminal overlay: lives inside the terminal pane in the terminal palette",
    "tw-pal": "command palette (search box, not a dialog with actions)",
    "incident-panel": "bell popover anchored to the top bar",
    "aip": "assistant side drawer, non-modal",
    "fwp-edpanel": "firewall rule editor side panel, non-modal",
    "leaflet-popup": "map callouts",
}
# loose long muted paragraphs that are not notes (reason)
NOTE_EXEMPT = {
    "wg-unconfigured": "set-up state of the WireGuard page (body text of an empty card)",
    "plugins-intro": "card header strip next to the plugins path chip",
}
LEGACY_DIALOG = ("vlan-modal", "wg-modal-actions", "fw-modal-actions")


def graph_checks(t, html, dash):
    """Phase C graphs (3.5.0): one shared chart module, used by both charts."""
    ids = t.ids
    tw = read(os.path.join(ROOT, "www", "scripts", "twchart.js"))
    m_tw = re.search(r'<script src="/scripts/twchart\.js\?v=\d{12}"></script>', html)
    m_dash = re.search(r'<script src="/scripts/dashboard\.js\?v=\d{12}"></script>', html)
    check(m_tw and m_dash and m_tw.start() < m_dash.start(), "index.html: twchart.js (cache-busted) loads before dashboard.js")
    check(not re.search(r"(?i)\b(https?:)?//[a-z0-9.-]+\.[a-z]{2,}", re.sub(r"(?m)^\s*(//|/\*|\*).*$", "", tw)),
          "twchart.js: no external URLs")
    check(not re.search(r"\brequire\(|\bimport\s*[(\w{*]|createElement\([\"']script|fetch\(", tw),
          "twchart.js: no imports, script injection or requests")
    check(re.search(r"else root\.TWChart = api;", tw) and len(re.findall(r"\b(window|self|globalThis)\.\w+\s*=", tw)) == 0,
          "twchart.js: one namespace (TWChart), no other globals")
    for feat, pat in (("ResizeObserver", r"new ResizeObserver"), ("devicePixelRatio", r"devicePixelRatio"),
                      ("theme variables", r"getPropertyValue\("), ("theme change", r"new MutationObserver\(themeChanged\)"),
                      ("reduced motion", r"prefers-reduced-motion"), ("keyboard", r'e\.key === "ArrowLeft"'),
                      ("aria-live", r'"aria-live", "polite"')):
        check(re.search(pat, tw), "twchart.js: %s" % feat)
    for hid in ("bw-graph", "sec-graph"):
        check(hid in ids and "twc-host" in ids[hid].cls(), "index.html: #%s chart host" % hid)
    check('TWChart.create(host, {\n      kind: "mirror"' in dash and 'TWChart.create(host, {\n      kind: "stack"' in dash,
          "dashboard.js: both charts are TWChart charts (mirror + stack)")
    check("bw-charts" not in html and "bwCharts" not in dash and "drawSecurityChart" not in dash and 'id="sec-chart"' not in html,
          "old per-interface canvases and the old hits canvas are gone")
    for seg, rng in (("bw-range", ["live", "1h", "24h", "7d", "30d"]), ("sec-range", ["live", "1h", "24h", "7d"])):
        node = ids.get(seg)
        got = [n.attrs.get("data-range") for n in (node.walk() if node else []) if n.attrs.get("data-range")]
        check(node is not None and "seg-btns" in node.cls() and node.attrs.get("role") == "radiogroup" and got == rng,
              "#%s: range tabs %r" % (seg, got))
    check("/api/bandwidth/history?range=" in dash and "/api/security/hits?range=" in dash, "dashboard.js: history endpoints")
    check('".twc-chip"' in read(os.path.join(ROOT, "www", "scripts", "buttons.js")), "buttons.js: chart chips are not buttons")


def top_checks(t, html, dash):
    """Bandwidth > Top Downloaders (3.5.0): the ranked list from /api/bandwidth/top."""
    ids = t.ids
    m = re.search(r'<div class="fw-pane" data-bw-pane="top"[^>]*>(.*?)<!-- ── Pane: Clients', html, re.S)
    pane = m.group(1) if m else ""
    check(pane, "index.html: Top Downloaders pane found")
    check("<style" not in pane and " style=" not in pane, "Top Downloaders pane: no inline <style> block or style attributes")
    css = "".join(read(os.path.join(CSS_DIR, f)) for f in os.listdir(CSS_DIR) if f.endswith(".css"))
    top_css = "\n".join(l for l in css.splitlines() if "bw-top" in l)
    check("bw-top-row" in top_css and not re.search(r"\binfinite\b", top_css), "Top Downloaders CSS: in the CSS files, no infinite animation")
    check(re.search(r"prefers-reduced-motion: reduce\) \{ \.bw-top-enter \.bw-top-row \{ animation: none", css),
          "Top Downloaders: the one entrance animation respects prefers-reduced-motion")
    check(not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", top_css), "Top Downloaders CSS: theme variables only (no literal colours)")
    for old in ("renderTopDownloaders", "topPieSVG", "donutPath", "bw-top-pie", "bw-top-legend", "bw-sheen", "bw-orbit"):
        check(old not in dash and old not in html and old not in css, "old Top Downloaders donut gone: %s" % old)
    for seg, attr, want in (("bw-top-range", "data-range", ["now", "1h", "24h", "7d"]), ("bw-top-dir", "data-dir", ["down", "up", "total"])):
        node = ids.get(seg)
        got = [n.attrs.get(attr) for n in (node.walk() if node else []) if n.attrs.get(attr)]
        check(node is not None and "seg-btns" in node.cls() and node.attrs.get("role") == "radiogroup" and got == want,
              "#%s: segmented %r" % (seg, got))
    for hid in ("bw-top-list", "bw-top-bar", "bw-top-summary", "bw-top-more", "bw-top-tip"):
        check(hid in ids, "index.html: #%s" % hid)
    check(ids.get("bw-top-list") is not None and ids["bw-top-list"].tag == "ol", "#bw-top-list is an ordered list")
    foot = ids.get("bw-top-foot")
    in_foot = {n.attrs.get("id") for n in (foot.walk() if foot else [])}
    more = ids.get("bw-top-more")
    check(foot is not None and "show-more-bar" in foot.cls() and {"bw-top-summary", "bw-top-more"} <= in_foot
          and more is not None and "tw-more-btn" in more.cls() and more.attrs.get("aria-controls") == "bw-top-list"
          and pane.index('id="bw-top-list"') < pane.index('id="bw-top-foot"'),
          "Top Downloaders: summary + Show all in the shared .show-more-bar under the list")
    check('"Show fewer" : "Show all"' in dash and "`(${devs.length})`" in dash, "dashboard.js: Show all (N) / Show fewer")
    check("/api/bandwidth/top?range=" in dash and "function bwTopRender()" in dash and "bwTopRefresh(false);" in dash,
          "dashboard.js: the pane uses the new renderer (GET /api/bandwidth/top)")
    check("TWChart.math.shares(" in dash and "TWChart.math.spark(" in dash, "dashboard.js: share bar + sparklines from TWChart.math")
    check(re.search(r'e\.key === "ArrowDown"', dash) and 'aria-describedby="bw-top-tip"' in dash and "twClients.openDevice(r.dev)" in dash,
          "dashboard.js: rows keyboard-navigable, tooltip described, Enter/click opens the device")
    check('".bw-top-row"' in read(os.path.join(ROOT, "www", "scripts", "buttons.js")), "buttons.js: ranked rows are not buttons")
    # 3.5.2: the share bar sits fully below the card-head border (it was pulled 2 px up into it and cut off)
    enh = read(os.path.join(CSS_DIR, "enhance.css"))
    rules = re.findall(r"(?m)^\s*\.bw-top-bar \{([^}]*)\}", enh)
    tops = [re.search(r"margin(?:-top)?:\s*(-?\d+)px", r) for r in rules]
    check(rules and all(not re.search(r"margin(?:-top)?:\s*-", r) for r in rules)
          and re.search(r"margin:\s*(\d+)px 14px", rules[0]) and int(tops[0].group(1)) >= 6,
          "Top Downloaders: the share bar keeps >= 6 px below the card head, never a negative top margin %r" % [r[:60] for r in rules])


def shaping_checks(t, html, dash):
    """Bandwidth > Traffic Shaping (3.5.0): charts from /api/sqm/history, bufferbloat tests, one panel at a time."""
    ids = t.ids
    m = re.search(r'<div class="fw-pane" data-bw-pane="shaping"[^>]*>(.*?sqm-t-note[^<]*</p>)', html, re.S)
    pane = m.group(1) if m else ""
    check(pane, "index.html: Traffic Shaping pane found")
    check("<style" not in pane and " style=" not in pane, "Traffic Shaping pane: no inline <style> block or style attributes")
    css = "".join(read(os.path.join(CSS_DIR, f)) for f in os.listdir(CSS_DIR) if f.endswith(".css"))
    sqm_css = "\n".join(ln for ln in css.splitlines() if re.search(r"\bsqm-|#sqm", ln))
    check(".sqm-panel" in sqm_css and not re.search(r"\binfinite\b|@keyframes sqm", sqm_css), "Traffic Shaping CSS: in the CSS files, no infinite animation")
    check(not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(", sqm_css), "Traffic Shaping CSS: theme variables only (no literal colours)")
    for old in ("sqm-stats", "sys-cache-item", "sys-arrow", "sqm-status-active", "sqm-down-value", "sqm-use-suggested"):
        check(old not in pane and old not in sqm_css and "class=\"" + old not in dash and old + "\"" not in dash,
              "old Traffic Shaping tiles / pulsing dot gone: %s" % old)
    for seg, attr, want in (("sqm-view", "data-view", ["shaping", "queues", "tests"]), ("sqm-range", "data-range", ["live", "1h", "24h"]),
                            ("sqm-dir", "data-dir", ["down", "up"]), ("sqm-mode", "data-mode", ["line", "shaped"]),
                            ("sqm-engine", "data-engine", ["cloudflare", "ookla"])):
        node = ids.get(seg)
        got = [n.attrs.get(attr) for n in (node.walk() if node else []) if n.attrs.get(attr)]
        check(node is not None and "seg-btns" in node.cls() and node.attrs.get("role") == "radiogroup" and got == want,
              "#%s: segmented %r" % (seg, got))
    for hid in ("sqm-graph", "sqm-q-share", "sqm-q-delay", "sqm-q-drops", "sqm-t-graph"):
        check(hid in ids and "twc-host" in ids[hid].cls(), "index.html: #%s chart host" % hid)
    panels = [n.attrs.get("data-panel") for n in t.root.walk() if "sqm-panel" in n.cls()]
    check(panels == ["shaping", "queues", "tests"], "three panels, one shown at a time: %r" % panels)
    check(len(re.findall(r'class="[^"]*\bbl-note\b', pane)) == 2 and "sqm-qnote" in pane and "sqm-t-note" in pane,
          "Traffic Shaping: two bl-notes (what good looks like; where the speed test comes from)")
    # 3.5.2: the one speed-test note sits under the card grid and says why Ookla on multi-gigabit lines
    note = [n for n in t.root.walk() if "sqm-t-note" in n.cls()]
    shp = note[0].parent if len(note) == 1 else None
    sibs = [c for c in shp.children if isinstance(c, Node)] if shp else []
    check(len(note) == 1 and shp is not None and shp.attrs.get("data-bw-pane") == "shaping" and "fw-pane" in shp.cls()
          and len(sibs) == 3 and "tw-help-slot" in sibs[0].cls() and "card-grid" in sibs[1].cls() and sibs[2] is note[0],
          "Traffic Shaping: the help note on top; the speed-test note is the pane's last element, directly under its card grid")
    m = re.search(r'class="[^"]*\bsqm-t-note\b[^"]*">([^<]*)<', pane)
    check(bool(m) and m.group(1) == ("The built-in test uses Cloudflare's speed test service, which usually tops out around 1 Gbit/s — "
                                     "on multi-gigabit lines use Ookla to measure your maximum speed. "
                                     "Ookla is optional and comes under its own licence."),
          "Traffic Shaping: the note says the built-in test tops out around 1 Gbit/s - Ookla for multi-gigabit lines, optional, own licence")
    check("runs on the router itself" not in html and "Wi-Fi doesn't affect it" not in html and "Wi-Fi is usually the bottleneck" not in html,
          "Traffic Shaping: the 3.5.1 router / Wi-Fi sentence is gone")
    check(not re.search(r'class="[^"]*\bbw-hint\b', html) and not re.search(r'(?<![\w-])\.bw-hint\b', css),
          "Bandwidth: the interface-rates hint under the panes is gone (its content is in the Interfaces / Clients help notes)")
    # 3.5.2: Ookla not installed -> one line with the install command + Copy, for everyone, worded as the API's hint
    hint = ids.get("sqm-engine-hint")
    form = hint.parent if hint else None
    check(hint is not None and "hidden" in hint.attrs and form is not None and "sqm-form" in form.cls()
          and ids.get("sqm-engine") is not None and ids["sqm-engine"].parent is form,
          "Traffic Shaping: the Ookla hint sits in the test toolbar, next to the engine choice (hidden until needed)")
    m = re.search(r'<p class="sqm-engine-hint" id="sqm-engine-hint" hidden>(.*?)</p>', html, re.S)
    api = read(os.path.join(ROOT, "www", "includes", "sqm.py"))
    am = re.search(r'SQM_SPEEDTEST_INSTALL = "([^"]+)"\nSQM_SPEEDTEST_HINT = \("([^"]+)"\n\s+"([^"]+)" % SQM_SPEEDTEST_INSTALL\)', api)
    api_hint = (am.group(2) + am.group(3)) % ("`%s`" % am.group(1)).strip("`") if am else ""
    ui_hint = re.sub(r"\s+", " ", re.sub(r"<button[^>]*>Copy</button>", "", re.sub(r"</?code[^>]*>", "", m.group(1)))) if m else ""
    check(am and m and ui_hint == api_hint.replace("`", "") and am.group(1) == "sudo bash /var/www/html/scripts/install-speedtest.sh"
          and '<code id="sqm-engine-cmd">sudo bash /var/www/html/scripts/install-speedtest.sh</code>' in m.group(1),
          "Traffic Shaping: the hint's text == sqm.py SQM_SPEEDTEST_HINT, the command in a <code> (%r)" % ui_hint)
    cp = ids.get("sqm-engine-copy")
    check(cp is not None and cp.tag == "button" and cp.attrs.get("type") == "button" and "btn" in cp.cls() and "btn-sm" in cp.cls()
          and cp.parent is hint, "Traffic Shaping: a Copy button (existing btn btn-sm) in the hint")
    check('engHint.hidden = engines.includes("ookla");' in dash and "copyLogText(engCmd.textContent.trim())" in dash,
          "dashboard.js: the hint shows while Ookla's CLI is missing (status refresh), Copy copies the command")
    inst = read(os.path.join(ROOT, "www", "scripts", "install-speedtest.sh"))
    check("[[ -t 0 ]]" in inst and "Type yes to download" in inst and "--accept-ookla-license) ACCEPT=1" in inst
          and "install -m 0755 \"$BIN\" /usr/local/bin/speedtest" in inst,
          "install-speedtest.sh: asks 'yes' on a terminal (scripts: --accept-ookla-license), installs to /usr/local/bin")
    # 3.5.1: "With shaping" figures are the limits, not the line; Line speed says the shaper was off
    check('const SQM_SHAPED_LABEL = "Shaped throughput (≈ your limits)";' in dash
          and 'const SQM_SHAPED_TIP = "Measured through the shaper — not your line speed; use Line speed for that";' in dash
          and dash.count("SQM_SHAPED_TIP") >= 5 and "${sqmSpeedDT(lastT.shaped)}" in dash
          and '"Shaper was off during this test"' in dash and "measured without shaping" not in dash,
          "dashboard.js: With shaping speeds labelled 'Shaped throughput (≈ your limits)' + tooltip (latest run, result, history, chart); "
          "Line speed results say the shaper was off")
    check("function sqmMaxedNote(t)" in dash and "const held = sg.held || {};" in dash,
          "dashboard.js: 'line may be faster than this test can measure' note; held limit suggestions keep the limit, with the reason")
    # 3.5.2: each message once - the held-limit notes only in the latest-test (bufferbloat results) block
    m = re.search(r"function sqmRenderTests\(\) \{(.*?)\n  \}", dash, re.S)
    body = m.group(1) if m else ""
    run_part = body.split("const sg = d.suggestion;")[0]
    sug_part = body.split("const sg = d.suggestion;")[-1]
    check(len(re.findall(r"\.notes\)? \|\| \[\]\)\.map\(", dash)) == 1 and "((d.suggestion && d.suggestion.notes) || []).map(" in run_part
          and "notes" not in sug_part.split("const btn =")[0].replace("see the note above", ""),
          "dashboard.js: held-limit notes rendered once, in the latest-test block (not under the suggestion)")
    check(dash.count("sqmMaxedNote(lastT)") == 1, "dashboard.js: the 'may be faster' note rendered once (latest-test block)")
    check(dash.count('class="sqm-warn"') == 3 and 'id="sqm-t-run"' in html and html.count('id="sqm-test-result"') == 1
          and html.count('id="sqm-t-sug"') == 1, "Traffic Shaping: one container per message kind (no duplicate warning blocks)")
    for hid in ("sqm-test-box", "sqm-test-stage", "sqm-test-result", "sqm-t-list", "sqm-opts"):
        check(hid in ids, "index.html: #%s" % hid)
    check(dash.count("TWChart.create(host, o)") == 1 and 'mk("sqm-graph", {\n        kind: "mirror"' in dash
          and 'mk("sqm-t-graph", {\n        kind: "stack"' in dash, "dashboard.js: the Traffic Shaping charts are TWChart charts")
    check("/api/sqm/history?range=" in dash and 'fetchJSON("/api/sqm/tests")' in dash, "dashboard.js: history + tests endpoints")
    check("overlay: { t: s.t, dur: s.dur, v: s.lat" in dash, "dashboard.js: latency on the right-hand axis of the shaping chart")
    m = re.search(r"async function sqmApplySuggestion\(sg\) \{(.*?)\n  \}", dash, re.S)
    body = m.group(1) if m else ""
    check("isAdminUser()" in body and "window.twConfirm(" in body and "sqmApplyLimits(" in body
          and 'postJSON("/api/sqm", { down_mbit: down, up_mbit: up })' in dash,
          "dashboard.js: suggested limits: admin only, twConfirm, the existing POST /api/sqm")
    m = re.search(r"function sqmLoop\(\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and "if (!sqmVisible()) { clearInterval(sqm.timer)" in m.group(1), "dashboard.js: the 10 s chart poll stops when the pane is left")
    check('mode: "line",' in dash and 'engine: "cloudflare",' in dash
          and 'postJSON("/api/sqm/speedtest/start", shaped ? { engine, shaped: true } : { engine })' in dash
          and "shapedBtn.disabled = st !== \"on\"" in dash,
          "dashboard.js: Line speed + the built-in engine by default, With shaping only while shaping is on")
    check(ids.get("sqm-engine") is not None and "hidden" in ids["sqm-engine"].attrs and 'engSeg.hidden = !engines.includes("ookla")' in dash
          and "speedtest_available === false" not in dash,
          "dashboard.js: Ookla offered only when its CLI is installed; Run speedtest never disabled for a missing Ookla")
    check("rings: tests.map(" in dash and "function sqmCompareHTML(" in dash and "function sqmKindHTML(" in dash,
          "dashboard.js: shaped runs marked in the list + chart, Line -> With shaping grade comparison")
    tw = read(os.path.join(ROOT, "www", "scripts", "twchart.js"))
    check("d.rings" in tw, "twchart.js: ring markers on stacked bars")
    check("function drawOverlay(" in tw and "if (!s.line)" in tw and "opts.xLabels === false" in tw and "bucket" in tw,
          "twchart.js: right-hand axis overlay, line series, no-time-axis option, re-bucketing")


def ookla_timeline_checks(t, html, dash):
    """3.5.0: Ookla's terms dialog, the line-speed confirm, the Timeline time filter + Hits click."""
    ids = t.ids
    m = ids.get("sqm-ookla-modal")
    check(m is not None and "modal" in m.cls() and "hidden" in m.attrs, "index.html: #sqm-ookla-modal in the dialog family")
    box = [n for n in (m.walk() if m else []) if True]
    hrefs = [n.attrs.get("href") for n in box if n.tag == "a"]
    check("https://www.speedtest.net/about/eula" in hrefs and "https://www.speedtest.net/about/privacy" in hrefs
          and all(n.attrs.get("target") == "_blank" and "noopener" in (n.attrs.get("rel") or "") for n in box if n.tag == "a"),
          "Ookla dialog: links to Ookla's EULA + privacy policy (new tab, noopener)")
    ag = ids.get("sqm-ookla-agree")
    check(ag is not None and ag.attrs.get("type") == "checkbox" and "tw-check" in ag.cls(), "Ookla dialog: the acceptance checkbox (tw-check)")
    check("I accept Ookla's licence and privacy terms" in html, "Ookla dialog: \"I accept Ookla's licence and privacy terms\"")
    ok = ids.get("sqm-ookla-ok")
    check(ok is not None and "disabled" in ok.attrs and "btn-primary" in ok.cls(), "Ookla dialog: accept button disabled until ticked")
    f = re.search(r"function sqmOoklaAccept\(\) \{(.*?)\n  \}", dash, re.S)
    body = f.group(1) if f else ""
    check('postJSON("/api/sqm/ookla/accept", { accept: true })' in body and 'state.role === "admin"' in body
          and "agree.disabled = !admin" in body, "dashboard.js: accept = admin only -> POST /api/sqm/ookla/accept")
    check('x === "ookla" && !(sqm.status && sqm.status.ookla && sqm.status.ookla.accepted) && !(await sqmOoklaAccept())' in dash,
          "dashboard.js: choosing Ookla opens the terms dialog until accepted (also with the CLI already installed)")
    check("--accept-license" not in dash and "accept-gdpr" not in dash, "dashboard.js: no licence flags in the UI code")
    # line-speed confirm (owner, Dec 5)
    check('const SQM_LINE_CONFIRM = "Uses the full internet connection for about a minute with traffic shaping off — others on the '
          'network may notice lag (video calls, games). Nobody is disconnected. Tip: \\"With shaping\\" is gentler and fine any time.";' in dash,
          "dashboard.js: the line-speed confirm text")
    check('if (!shaped && !(await window.twConfirm(SQM_LINE_CONFIRM, { title: "Run a line-speed test?", ok: "Run test", danger: false }))) return;' in dash,
          "dashboard.js: Line speed asks first (twConfirm: Run a line-speed test? / Cancel / Run test); With shaping starts directly")
    check(dash.count("SQM_LINE_CONFIRM") == 2 and "Run a bufferbloat test with shaping on" not in dash,
          "dashboard.js: no confirm for With shaping")
    # Security > Timeline time filter + Hits over time click
    nm = read(os.path.join(ROOT, "www", "scripts", "netmap.js"))
    check('<select class="tw-select tl-range" aria-label="Time range">' in nm and 'data-dt="from"' in nm and 'data-dt="to"' in nm
          and 'type="datetime-local"' in nm, "netmap.js: Timeline time filter (range select + From/To)")
    check('"?since=" + Math.floor(tl.from) + "&until=" + Math.ceil(tl.to)' in nm and 'get("/api/security" + qs, 20000)' in nm
          and 'get("/api/security/suricata" + qs, 20000)' in nm, "netmap.js: a window asks the API (?since=&until=)")
    check("e.ts >= win[0] && e.ts < win[1]" in nm, "netmap.js: every source filtered to the window")
    check("if (d.from && d.to) tlSetWindow(d.from, d.to);" in nm, "netmap.js: tw:timeline-focus takes the bucket's window")
    check('detail: { src: SEC_SRC_TIMELINE[src] || "", from: d.t[i], to: d.t[i] + d.step }' in dash,
          "dashboard.js: a clicked Hits bucket opens the Timeline on exactly its time window + source")
    css = read(os.path.join(CSS_DIR, "netmap.css"))
    check(".tl-head-r" in css and ".tl-time" in css, "netmap.css: time filter in the card head (no extra row)")


def ddns_checks(t, html, dash):
    """DNS > Dynamic DNS (3.5.3): a subtab + pane on the DNS page (no new stat
    card, nothing visible on the other panes), admins only, existing table /
    modal / action-button components, no token ever put back into a field."""
    ids = t.ids
    tab = [n for n in t.root.walk() if n.attrs.get("data-dns-pane") == "ddns" and "fw-subtab" in n.cls()]
    check(len(tab) == 1 and "hidden" in tab[0].attrs and ids.get("dns-subtabs") in tab[0].ancestors(),
          "DNS: a Dynamic DNS subtab, hidden until the admin role is known")
    pane = [n for n in t.root.walk() if n.attrs.get("data-dns-pane") == "ddns" and "fw-pane" in n.cls()]
    check(len(pane) == 1 and "hidden" in pane[0].attrs and ids.get("view-dns") in pane[0].ancestors(),
          "DNS: one Dynamic DNS pane, hidden by default")
    p = pane[0] if pane else Node("x", {}, None, 0)
    inside = lambda i: i in ids and p in ids[i].ancestors()  # noqa: E731
    check(all(inside(i) for i in ("ddns-table", "ddns-body", "ddns-empty", "ddns-add", "ddns-hint", "ddns-detected")),
          "Dynamic DNS pane: table, empty note, Add entry, hint, detected address")
    check(not [n for n in p.walk() if "stat-card" in n.cls()], "Dynamic DNS pane: no stat cards")
    check([c.tag for c in ids["ddns-table"].walk() if c.tag == "th"] == ["th"] * 6 if "ddns-table" in ids else False,
          "Dynamic DNS table: provider, hostname, last IP, last update, status, actions")
    m = ids.get("ddns-modal")
    check(m is not None and "modal" in m.cls() and "hidden" in m.attrs
          and any("modal-box" in c.cls() for c in m.walk()), "Dynamic DNS dialog: the shared .modal / .modal-box")
    check(all(ids.get(i) is not None and ids[i].attrs.get("type") == "password" for i in ("ddns-token", "ddns-pass")),
          "token / password fields are password inputs")
    check('ddnsTab.hidden = !isAdmin;' in dash and 'if (pane === "ddns") loadDdns();' in dash,
          "dashboard.js: Dynamic DNS tab admin-only, loaded when opened")
    check('val("ddns-token", "");' in dash and 'val("ddns-pass", "");' in dash and 'val("ddns-url", "");' in dash,
          "dashboard.js: the edit dialog never fills a token / password / URL (blank keeps the stored one)")
    for route in ("/api/ddns/save", "/api/ddns/delete", "/api/ddns/update"):
        check('postJSON("%s"' % route in dash, "dashboard.js posts %s" % route)
    check('actBtn("updates", "Update now"' in dash, "rows use the shared action buttons (Update now / Edit / Delete)")


def consistency_checks(t, html):
    nodes = list(t.root.walk())
    # controls
    for n in nodes:
        if n.tag == "input" and n.attrs.get("type") == "checkbox":
            wrapped = any(SWITCH_WRAPS & set(a.cls()) for a in n.ancestors())
            check(wrapped or {"tw-check", "tw-toggle"} & set(n.cls()),
                  "index.html: checkbox #%s uses tw-check / tw-toggle or a switch wrapper" % n.attrs.get("id", "?"))
        if n.tag == "select":
            check("tw-select" in n.cls(), "index.html: select #%s has class tw-select" % n.attrs.get("id", "?"))
    # dialogs
    modals = [n for n in nodes if "modal" in n.cls()]
    check(len(modals) >= 16, "index.html: dialogs found (%d)" % len(modals))
    for m in modals:
        mid = m.attrs.get("id", "?")
        check("hidden" in m.attrs, "dialog #%s starts hidden" % mid)
        boxes = [c for c in m.children if "modal-box" in c.cls()]
        check(len(boxes) == 1, "dialog #%s: one direct .modal-box" % mid)
        if not boxes:
            continue
        b = boxes[0]
        check(len({"modal-s", "modal-m", "modal-l"} & set(b.cls())) == 1, "dialog #%s: one size class modal-s|m|l" % mid)
        check(b.attrs.get("role") in ("dialog", "alertdialog") and b.attrs.get("aria-modal") == "true"
              and b.attrs.get("aria-labelledby"), "dialog #%s: role, aria-modal, aria-labelledby" % mid)
        x = [c for c in b.children if "modal-close" in c.cls()]
        check(len(x) == 1 and x[0].tag == "button" and x[0].attrs.get("type") == "button" and x[0].attrs.get("aria-label"),
              "dialog #%s: one .modal-close button (type=button, aria-label) first in the box" % mid)
        check(b.children and "modal-close" in b.children[0].cls(), "dialog #%s: close button first" % mid)
        for acts in [n for n in b.walk() if "modal-actions" in n.cls()]:
            btns = [c for c in acts.children if c.tag == "button"]
            strong = [i for i, c in enumerate(btns) if {"btn-primary", "btn-danger"} & set(c.cls())]
            check(not strong or strong == [len(btns) - 1],
                  "dialog #%s: the primary / destructive action is the last (right-most) button" % mid)
    for legacy in LEGACY_DIALOG:
        check(legacy not in html, "index.html: no legacy %s markup" % legacy)
    # notes: a long loose muted paragraph is an explanatory note -> bl-note
    for m in re.finditer(r'<p\b([^>]*)>(.*?)</p>', html, re.S):
        attrs, text = m.group(1), re.sub(r"<[^>]+>", "", m.group(2)).strip()
        cls = (re.search(r'class="([^"]*)"', attrs) or [None, ""])[1].split()
        if "muted" not in cls or len(text) < 160 or {"bl-note", "sec-note", "vl-info"} & set(cls):
            continue
        head = html[:m.start()]
        exempt = [k for k in NOTE_EXEMPT if head.rfind('id="%s"' % k) > head.rfind("</section>") or
                  head.rfind('class="%s"' % k) > head.rfind("</div>", 0, head.rfind('class="%s"' % k) + 1) and
                  head.rfind('class="%s"' % k) > len(head) - 400]
        check(exempt, "index.html: long muted paragraph is a note -> bl-note: %r" % text[:60])

    # scripts: same rules where the markup is built in JS
    sdir = os.path.join(ROOT, "www", "scripts")
    for f in sorted(os.listdir(sdir)):
        if not f.endswith(".js") or f in VENDORED_JS:
            continue
        src = read(os.path.join(sdir, f))
        for m in re.finditer(r"<select\b[^>]*>", src):
            check("tw-select" in m.group(0), "%s: built <select> has class tw-select: %s" % (f, m.group(0)[:60]))
        for m in re.finditer(r'<input\b[^>]*type="checkbox"[^>]*>', src):
            tag = m.group(0)
            wrapped = SWITCH_WRAP_RE.search(src[max(0, m.start() - 160):m.start()])
            check("tw-check" in tag or "tw-toggle" in tag or wrapped,
                  "%s: built checkbox uses tw-check / tw-toggle or a switch wrapper: %s" % (f, tag[:70]))
        check('createElement("select")' not in src and "type = \"checkbox\"" not in src,
              "%s: selects/checkboxes are built as markup (so this check sees their classes)" % f)
        code = "\n".join(ln for ln in src.split("\n") if not ln.lstrip().startswith(("//", "*", "/*")))
        for m in re.finditer(r"(?<![\w.$])(?:window\.)?(prompt|confirm|alert)\((?!s\))", code):
            check(False, "%s: native %s() - use twPrompt / twConfirm / twAlert" % (f, m.group(1)))
        check("twConfirm ||" not in src and "window.confirm" not in src and "window.prompt" not in src,
              "%s: no native confirm/prompt fallback" % f)
        for m in re.finditer(r'class="modal-box([^"]*)"|"modal-box([^"]*)"', src):
            c = (m.group(1) or m.group(2) or "").split()
            check(len({"modal-s", "modal-m", "modal-l"} & set(c)) == 1, "%s: built .modal-box has a size class" % f)
        for legacy in LEGACY_DIALOG:
            check(legacy not in src, "%s: no legacy %s markup" % (f, legacy))
        for m in re.finditer(r'<div class="modal-actions[^"]*">(.*?)</div>', src, re.S):
            btns = re.findall(r'<button\b[^>]*class="([^"]*)"', m.group(1))
            strong = [i for i, c in enumerate(btns) if re.search(r"\bbtn-(primary|danger)\b", c)]
            check(not strong or strong == [len(btns) - 1], "%s: primary / destructive action last in .modal-actions" % f)
    enh = read(os.path.join(sdir, "enhance.js"))
    for api in ("window.twConfirm = ", "window.twPrompt = ", "window.twAlert = twAlert", "window.alert = twAlert"):
        check(api in enh, "enhance.js defines %s" % api.strip())
    css = "".join(read(os.path.join(CSS_DIR, c)) for c in sorted(os.listdir(CSS_DIR)) if c.endswith(".css"))
    for sel in ("input.tw-check", "input.tw-toggle", "select.tw-select", ".modal-box.modal-s", ".modal-box.modal-m",
                ".modal-box.modal-l", ".modal-actions", ".bl-note.bl-note-sm", ".empty.empty-sm"):
        check(sel in css, "css: %s is defined" % sel)
    check(".vlan-modal" not in css, "css: no legacy .vlan-modal rules")


def main():
    html = read(INDEX)
    t = Tree()
    t.feed(html)
    ids = t.ids
    check(not t.dup, "index.html: duplicate ids %r" % t.dup[:10])
    local = [n for n in t.root.walk() if n.attrs.get("data-sec-pane") == "local" and "fw-pane" in n.cls()]
    check(len(local) == 1, "one Security > Local pane")
    local = local[0] if local else Node("x", {}, None, 0)
    inside = lambda i: i in ids and local in ids[i].ancestors()  # noqa: E731

    # status cards
    stats = ids.get("dev-stats")
    check(stats is not None and inside("dev-stats") and {"stats-row", "dev-stats"} <= set(stats.cls()),
          "#dev-stats: a stats-row inside the Local pane")
    cards = [c for c in (stats.children if stats else []) if "stat-card" in c.cls()]
    want = [("dev-st-flagged-card", "stat-c-red", "flagged", "Flagged"),
            ("dev-st-quar-card", "stat-c-amber", "quarantined", "Quarantined"),
            ("dev-st-new-card", "stat-c-blue", "new", "New (24 h)"),
            ("dev-st-active-card", "stat-c-green", "active", "Active clients"),
            ("dev-st-feeds-card", "stat-c-teal", "feeds", "Threat feeds")]
    check([c.attrs.get("id") for c in cards] == [w[0] for w in want],
          "Local status cards in order: %r" % [c.attrs.get("id") for c in cards])
    for c, (cid, colour, key, label) in zip(cards, want):
        check({"stat-card", "stat-c", colour} <= set(c.cls()), "%s: shared tile classes + %s" % (cid, colour))
        check(c.attrs.get("data-dev-st") == key and c.attrs.get("role") == "button" and c.attrs.get("tabindex") == "0",
              "%s: clickable (data-dev-st=%s, role=button, tabindex=0)" % (cid, key))
        base = cid[:-len("-card")]
        sub = [n for n in c.walk() if n.attrs.get("id") in (base, base + "-sub")]
        check(len(sub) == 2, "%s: value + sub-text (#%s, #%s-sub)" % (cid, base, base))
        m = re.search(r'id="%s".*?<div class="stat-label">([^<]+)<' % re.escape(cid), html, re.S)
        check(bool(m) and m.group(1).strip() == label, "%s label %r" % (cid, label))
    for name, src in [("index.html", html), ("devices.js", read(DEVJS)), ("dashboard.js", read(DASH))] + \
            [(n, read(os.path.join(CSS_DIR, n))) for n in sorted(os.listdir(CSS_DIR)) if n.endswith(".css")]:
        check("dev-threat-stat" not in src, "%s: the old .dev-threat-stats counters are gone" % name)

    # cards of the Local pane and their order
    order = ["dev-stats", "dev-threat-card", "dev-threat-table", "dev-silence-card", "dev-tune-card", "dev-src-card",
             "ti-card", "ti-viewer-card"]
    for i in order:
        check(inside(i), "#%s is inside Security > Local" % i)
    seq = [ids[i].order for i in order if i in ids]
    check(seq == sorted(seq) and len(seq) == len(order), "Local pane order: %s" % " < ".join(order))
    check(inside("dev-zeek-ck") and ids["dev-src-card"] in ids["dev-zeek-ck"].ancestors(),
          "Zeek checksum switch inside the Monitoring sources card")
    zin = ids.get("dev-zeek-ck-in")
    check(zin is not None and zin.attrs.get("type") == "checkbox" and "fw-switch" in zin.parent.cls(),
          "Zeek switch: shared fw-switch checkbox")
    check(ids.get("dev-thr-silenced") is not None and ids["dev-threat-card"] in ids["dev-thr-silenced"].ancestors(),
          "Show silenced toggle on the device threats card")
    sm = ids.get("dev-s-modal")
    check(sm is not None and "modal" in sm.cls() and not any("view" in a.cls() for a in sm.ancestors()),
          "#dev-s-modal: a global modal (outside every .view)")

    # Settings: no Threat tab/pane; no Alerts tab/pane (3.4.3: part of System > Alerts)
    check(not [n for n in t.root.walk() if n.attrs.get("data-settings-pane") == "threat"],
          "Settings: no Threat sub-tab or pane")
    check(not [n for n in t.root.walk() if n.attrs.get("data-settings-pane") == "alerts"],
          "Settings: no Alerts sub-tab or pane (3.4.3)")
    check('href="#settings/threat"' not in html and 'data-tw-settings="threat"' not in html,
          "index.html: no link to Settings > Threat")

    # redirects + deep links (dashboard.js)
    dash = read(DASH)
    m = re.search(r"function openSettingsPane\(pane\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and re.search(r'pane === "threat"\)\s*\{\s*openSecurityPane\("local", "dev-src-card"\);\s*return;', m.group(1)),
          "dashboard.js: openSettingsPane('threat') -> Security > Local (Monitoring sources)")
    check("window.twSecurity = { open: openSecurityPane }" in dash and "function openSecurityPane(pane, cardId)" in dash,
          "dashboard.js: window.twSecurity.open(pane, card)")
    check(re.search(r"/\^security\\/\(\[a-z\]\+\)\$/\.exec\(initial\)", dash) and "openSecurityPane(securityPane[1])" in dash,
          "dashboard.js: #security/<pane> deep link")
    check("showNewest()" in dash and 'key === "first_seen"' in dash, "dashboard.js: Clients newest-first for the New card")

    # devices.js
    dev = read(DEVJS)
    check('settingsLink("threat"' not in dev and 'data-tw-settings="threat"' not in dev and "Settings → Threat" not in dev,
          "devices.js: no Settings → Threat link left")
    check("data-tw-local" in dev and "window.twSecurity.open(" in dev, "devices.js: links to Security > Local cards")
    for lab in re.findall(r"<button[^>]*>([^<${}]*)</button>", dev) + re.findall(r"<button[^>]*>([^<${}]*)</button>", html):
        check(not lab.strip().endswith("…"), "button label %r ends in … (buttons.js shows it as busy)" % lab.strip())
    api = read(API)
    for url in sorted(set(re.findall(r'post\(\s*"(/api/devices/[a-z/-]+)"', dev))):
        check('"%s"' % url in api, "devices.js POST %s is routed by api_server.py" % url)
    check('"/api/devices/silence"' in api and '"/api/devices/zeek-checksums"' in api, "API routes for silence + Zeek switch")

    # A4: DHCP Pools on the DHCP page
    strip = ids.get("dhcp-subtabs")
    tabs = [c.attrs.get("data-dhcp-pane") for c in (strip.children if strip else []) if "fw-subtab" in c.cls()]
    check(tabs == ["dynamic", "static", "pools"], "DHCP sub-tabs: Devices, Static, Pools (%r)" % tabs)
    ptab = [c for c in (strip.children if strip else []) if c.attrs.get("data-dhcp-pane") == "pools"]
    check(bool(re.search(r'data-dhcp-pane="pools">Pools</button>', html)), "DHCP: the tab reads 'Pools'")
    pane = [n for n in t.root.walk() if n.attrs.get("data-dhcp-pane") == "pools" and "fw-pane" in n.cls()]
    clients = ids.get("view-clients")
    check(len(pane) == 1 and clients in pane[0].ancestors() and "hidden" in pane[0].attrs, "Pools pane inside #view-clients, hidden by default")
    for i in ("sys-pools", "sys-pools-note", "sys-pool-add", "sys-edit-kea"):
        check(i in ids and pane and pane[0] in ids[i].ancestors(), "#%s lives in the DHCP Pools pane" % i)
    check(not [n for n in t.root.walk() if n.attrs.get("data-sys-pane") == "dhcp"]
          and "DHCP Pools</button>" not in html, "System: the DHCP Pools sub-tab and pane are gone")
    system = ids.get("view-system")
    check(system is not None and not any(system in ids[i].ancestors() for i in ("sys-pools", "sys-pool-add") if i in ids),
          "System: no pools elements left")
    cfg = ids.get("cfg-modal")
    check(cfg is not None and not any("view" in a.cls() for a in cfg.ancestors()) and "dhcp-f-iface" in ids,
          "the pool form (#cfg-modal) stays global, so it opens from the DHCP page")
    m = re.search(r"const SUBTAB_ICONS = \{(.*?)\n  \};", dash, re.S)
    check(bool(m) and re.search(r"\n    pools: '", m.group(1)) and not re.search(r"\n    dhcp: '", m.group(1)),
          "SUBTAB_ICONS: icon key 'pools' (no stale 'dhcp')")
    m = re.search(r"function setDhcpTab\(pane\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and 'if (pane === "pools") refreshPools();' in m.group(1), "setDhcpTab refreshes the pools when opened")
    check("function openClientsPane(pane)" in dash and 'initial === "system/dhcp" ? [initial, "pools"]' in dash
          and "openClientsPane(clientsPane[1])" in dash and "/^clients\\/([a-z]+)$/.exec(initial)" in dash,
          "deep links: #clients/<pane>, #system/dhcp -> DHCP > Pools")
    enh = read(os.path.join(ROOT, "www", "scripts", "enhance.js"))
    check('"system/dhcp": "clients/pools"' in enh and "s = MOVED[s] || s;" in enh,
          "enhance.js: #system/dhcp (load and in-page hash change) -> #clients/pools")
    m = re.search(r"async function refreshSystem\(\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and "refreshPools" not in m.group(1), "refreshSystem no longer loads the pools")
    check(len(ptab) == 1, "one Pools tab")

    # A5: CrowdSec > Community Bans without the switches
    cpane = [n for n in t.root.walk() if n.attrs.get("data-cs-pane") == "community" and "fw-pane" in n.cls()]
    check(len(cpane) == 1, "one CrowdSec Community Bans pane")
    cp = cpane[0] if cpane else Node("x", {}, None, 0)
    check(not [n for n in cp.walk() if "data-community-settings" in n.attrs], "Community Bans: no community switches mounted")
    cps = html[html.find('data-cs-pane="community" hidden'):html.find('<section id="view-bandwidth"')]
    check("Use community bans</b> &mdash;" not in cps and "Report catches to the community</b> &mdash;" not in cps
          and "The same two switches" not in cps, "Community Bans: the switch explanation is gone")
    for i in ("cban-table", "cban-body", "cban-ban-all", "cban-generated", "cban-settings-line", "cban-settings-state"):
        check(i in ids and cp in ids[i].ancestors(), "Community Bans keeps #%s" % i)
    link = [n for n in cp.walk() if "data-tw-community-settings" in n.attrs]
    check(len(link) == 1 and link[0].tag == "a" and link[0].attrs.get("href") == "#security/deception"
          and "Security &rsaquo; Deception &rsaquo; Community" in cps, "Community Bans: link to Security > Deception > Community")
    check('openSecurityPane("deception", "dec-community-card")' in dash and "renderCbanSettingsLine" in dash,
          "dashboard.js: the link opens the Deception Community card; the state line is rendered")
    dec = [n for n in t.root.walk() if n.attrs.get("data-community-settings") == "dec-cs"]
    check(len(dec) == 1 and ids.get("dec-community-card") in dec[0].ancestors(), "Deception keeps the shared switches")
    check("the same switches as CrowdSec" not in html and "(or on CrowdSec &rsaquo; Community Bans)" not in html,
          "Deception texts no longer point at switches on CrowdSec")

    # A8: Suricata rule suppression
    supjs = read(os.path.join(ROOT, "www", "scripts", "suricata-suppress.js"))
    smod = ids.get("sur-s-modal")
    check(smod is not None and "modal" in smod.cls() and not any("view" in a.cls() for a in smod.ancestors()),
          "#sur-s-modal: a global modal")
    sens = [n for n in t.root.walk() if n.attrs.get("data-sec-pane") == "sensors" and "fw-pane" in n.cls()]
    check(len(sens) == 1 and "sur-sup-card" in ids and sens[0] in ids["sur-sup-card"].ancestors()
          and ids["sur-sup-card"].order > ids["sec-suricata-table"].order and "hidden" in ids["sur-sup-card"].attrs,
          "Suppressed rules card on the Sensors pane, after the alerts table, hidden until the role is known")
    check(re.search(r'<thead><tr><th>Time</th><th>Signature</th><th>Severity</th><th>Source</th><th>Destination</th><th></th></tr></thead>', html),
          "Sensors table: an action column")
    check("data-sur-suppress" in dash and "window.twSuricataSuppress.open(" in dash and "Suppress rule</button>" in dash,
          "Sensors rows: Suppress rule button")
    check("data-dev-suppress" in dev and "window.twSuricataSuppress.open(" in dev and 'x.kind === "ids_alert"' in dev,
          "device panel: Suppress rule on IDS findings")
    check('/api/security/suricata/suppress' in supjs and '"/api/security/suricata/suppress"' in api
          and '"/api/security/suricata/suppress",' in api, "API route (GET admin prefix + POST) for suppression")
    check("Addresses change" in supjs and "not an INFO or POLICY rule" in supjs and 'opt("network", true' in supjs,
          "suppress dialog: network-wide default, address warning, non-INFO warning")
    check("Hits / 24 h before" in supjs and "Unsuppress" in supjs and "data-sur-unsup" in supjs,
          "Suppressed rules list: hits before + Unsuppress")
    for lab in re.findall(r"<button[^>]*>([^<${}]*)</button>", supjs) + re.findall(r"<button[^>]*>([^<${}]*)</button>", dash):
        check(not lab.strip().endswith("…"), "button label %r ends in …" % lab.strip())

    # B: "What to do"
    check("data-dev-guide" in dev and "dev-guide-row tw-detail-row" in dev and "guideRow(gid, x.guidance, 6)" in dev
          and "guideRow(gid, x.guidance, 5)" in dev, "devices.js: guidance rows in the Local table (6 cols) and panel (5 cols)")
    check('!r.classList.contains("tw-detail-row")' in dash and "function capRow(r, on)" in dash,
          "row cap: detail rows follow their parent row, never counted")

    # Phase 2 (3.3.8): Detector tuning card (behaviour detectors, shadow mode)
    tune = ids.get("dev-tune-card")
    check(tune is not None and "card" in tune.cls() and "hidden" in tune.attrs,
          "#dev-tune-card: a card, hidden until an admin role is known")
    for i in ("dev-tune-badge", "dev-tune-set", "dev-tune-msg", "dev-tune-rows", "dev-tune-table", "dev-tune-empty"):
        check(i in ids and tune in ids[i].ancestors(), "#%s inside the Detector tuning card" % i)
    check(ids.get("dev-tune-set") is not None and "cs-set" in ids["dev-tune-set"].cls()
          and "dev-table" in (ids.get("dev-tune-table") or Node("x", {}, None, 0)).cls(),
          "Detector tuning: shared cs-set rows + dev-table")
    check(re.search(r'<thead><tr><th>Severity</th><th>Detector</th><th>Would report</th><th>Client</th><th>Seen</th><th></th></tr></thead>', html),
          "Detector tuning table columns")
    check("Shadow</b> mode" in html and "no push or Home Assistant alert" in html, "Detector tuning: shadow mode explained")
    check('class="seg-btns" role="group"' in dev and "data-dev-tune-mode" in dev and 'getJSON("/api/devices/detectors")' in dev
          and 'post("/api/devices/detectors"' in dev, "devices.js: modes as shared seg-btns, GET/POST /api/devices/detectors")
    check("data-dev-tune-exp" in dev and "data-dev-tune-silence" in dev and "guideRow(gid, r.guidance, 6)" in dev
          and "openSilence(tuneRows[" in dev, "devices.js: tuning rows with What to do, Silence, Mark expected / Unmark")
    check('const tc = $("dev-tune-card");' in dev and "if (tc) tc.hidden = !isAdmin;" in dev,
          "devices.js: the tuning card is admin-only")
    check('"dev-tune-table",' in dash, "row cap: the tuning table gets the shared Show all bar")
    check('"/api/devices/detectors"' in api and '"/api/devices/detectors",' in api,
          "API: /api/devices/detectors routed (GET admin prefix + POST)")
    for k in ("beaconing", "dns_bypass", "internal_scan"):
        check(re.search(r"\b%s: \"" % k, dev), "devices.js: label for %s" % k)

    # 3.4.0: Backups > Restore - restore is visible (Restore selected, Select all,
    # per-row Restore button, a hint), still preview + confirm before writing
    bar = ids.get("bk-sys-multi").parent if ids.get("bk-sys-multi") else None
    check(bar is not None and "bk-files-toolbar" in bar.cls(), "Restore: #bk-sys-multi in the files toolbar")
    btns = [c.attrs.get("id") for c in (bar.children if bar else []) if c.tag == "button"]
    check(btns == ["bk-sys-pick-all", "bk-sys-pick-none", "bk-sys-multi"],
          "Restore toolbar: Select all, Select none, Restore selected (%r)" % btns)
    check(re.search(r'id="bk-sys-pick-all"[^>]*>Select all</button>', html)
          and re.search(r'id="bk-sys-multi"[^>]*>Restore selected</button>', html)
          and "Preview selected" not in html, "Restore toolbar labels (no \"Preview selected\" left)")
    check("before anything is written" in ids["bk-sys-multi"].attrs.get("title", "") if "bk-sys-multi" in ids else False,
          "Restore selected: tooltip says it shows what changes first")
    hint = ids.get("bk-sys-restore-hint")
    sib = bar.parent.children if bar else []
    check(hint is not None and bar in sib and hint in sib and sib.index(hint) == sib.index(bar) + 1,
          "Restore: the hint line right under the toolbar")
    check(re.search(r'id="bk-sys-restore-hint"[^>]*>Pick files or a service, then <b>Restore selected</b> — '
                    r"you'll see what changes before anything is written\.</p>", html), "Restore hint text")
    check("Preview selected" not in dash and "`Restore ${n} selected`" in dash and '"Restore selected"' in dash,
          "dashboard.js: Restore N selected label")
    m = re.search(r"function bkRestoreBtn\(f, name\) \{(.*?)\n  \}", dash, re.S)
    rb = m.group(1) if m else ""
    check('"Import as firewall snapshot (preview first)"' in rb and "<span>${fw ? \"Import\" : \"Restore\"}</span>" in rb
          and "bk-file-rst" in rb and "ICONS.backup" in rb and "before anything is written" in rb,
          "row action: visible Restore / Import text button with the icon, firewall wording kept")
    check("${bkRestoreBtn(f, data.backup)}" in dash and 'e.target.closest(".bk-file-rst");' in dash
          and "await previewBkRestore(rst.dataset.name, rst.dataset.file)" in dash,
          "row Restore opens the preview (nothing is written before it)")
    m = re.search(r"function bkPickable\(\) \{(.*?)\n  \}", dash, re.S)
    check(m and '!c.closest("tr").hidden' in m.group(1) and "c.dataset.svc === svc" in m.group(1)
          and "els.bkSysPickAll.addEventListener(\"click\"" in dash,
          "Select all: rows the filter shows, only the chosen service's")
    check(re.search(r"els\.bkSysMulti\.addEventListener\(\"click\", previewBkMulti\)", dash)
          and 'data-bk-act="applymany"' in dash, "Restore selected still previews first, applies on confirm")

    # 3.4.1 honeypot libraries: block inside the canary card, admin buttons, POST routes
    libs = ids.get("sec-canary-libs")
    check(libs is not None and "dec-canary-card" in ids and ids["dec-canary-card"] in libs.ancestors(),
          "Honeypot libraries block inside the Canary emulators card")
    for bid, label in (("sec-canary-libs-check", "Check now"), ("sec-canary-libs-update", "Update honeypot libraries")):
        check(bid in ids and libs in ids[bid].ancestors() and ids[bid].tag == "button"
              and re.search(r'id="%s"[^>]*>%s</button>' % (bid, re.escape(label)), html),
              "#%s: %r button in the block" % (bid, label))
    check("sec-canary-libs-table" in ids and ids["sec-canary-libs-table"].attrs.get("data-tw-cap"),
          "libraries table capped like the other deception tables")
    for url in ("/api/security/canary/libs/check", "/api/security/canary/libs/update"):
        check('postJSON("%s"' % url in dash and '"%s"' % url in api, "dashboard.js POST %s is routed" % url)
    m = re.search(r"function renderCanaryLibs\(l\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and 'state.role === "admin"' in m.group(1) and "chk.hidden = !isAdmin" in m.group(1)
          and "upd.hidden = !isAdmin" in m.group(1), "library buttons are admin-only")
    check(re.search(r"window\.twConfirm\(`Update the honeypot libraries\?", dash)
          and "{ confirm: true }" in dash, "update asks for confirmation and sends confirm: true")

    # 3.4.1 Clients: lease-less offline devices are "No lease" (not "Static IP"); admin Forget for offline ones
    m = re.search(r"function deviceSource\(d\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and 'return d.online ? "Static IP" : "No lease";' in m.group(1),
          "deviceSource: \"Static IP\" only for online lease-less devices, else \"No lease\"")
    check(re.search(r'if \(!l\.online && state\.role === "admin" && l\.dev\) \{\s*actions \+= ` \$\{actBtn\("delete", `Forget ', dash)
          and '"forget-btn act-danger"' in dash, "Clients: Forget button for offline devices, admins only")
    check("postJSON(`/api/devices/${encodeURIComponent(fb.dataset.devId)}/forget`" in dash
          and re.search(r"window\.twConfirm\(`Forget \$\{fb\.dataset\.name\}\?", dash)
          and "|forget)$" in api, "Forget asks for confirmation; POST /api/devices/<id>/forget is routed")

    # 3.4.1 fetchJSON: a 4xx with {"error"} shows the server's text (reservation dialogs); 401/404 keep "HTTP <n>"
    m = re.search(r"async function fetchJSON\(url, opts = \{\}\) \{(.*?)\n  \}", dash, re.S)
    body = m.group(1) if m else ""
    check("res.status !== 401 && res.status !== 404" in body and "typeof d.error === \"string\"" in body
          and "err.status = res.status" in body and "let msg = `HTTP ${res.status}`" in body,
          "fetchJSON: server error text for 4xx (not 401/404), status kept on the Error")
    check('err.message.includes("HTTP 404")' in dash, "the RPZ 404 probe still sees \"HTTP 404\"")

    # 3.4.1 Traffic Shaping: a fourth Bandwidth sub-tab (after Clients), gone from System; old links redirect
    bw_tabs = [n.attrs.get("data-bw-pane") for n in (ids["bw-subtabs"].children if "bw-subtabs" in ids else [])
               if "fw-subtab" in n.cls()]
    check(bw_tabs == ["interfaces", "top", "clients", "shaping"], "Bandwidth sub-tabs in order: %r" % bw_tabs)
    check(re.search(r'data-bw-pane="shaping">Traffic Shaping</button>', html), "Bandwidth tab label \"Traffic Shaping\"")
    spane = [n for n in t.root.walk() if n.attrs.get("data-bw-pane") == "shaping" and "fw-pane" in n.cls()]
    check(len(spane) == 1 and "view-bandwidth" in ids and ids["view-bandwidth"] in spane[0].ancestors(),
          "one Traffic Shaping pane inside Bandwidth")
    for i in ("sqm-card", "sqm-status", "sqm-status-note", "sqm-wan", "sqm-down", "sqm-up", "sqm-drops", "sqm-down-in",
              "sqm-up-in", "sqm-apply", "sqm-test", "sqm-hint", "sqm-test-box", "sqm-test-stage", "sqm-test-result"):
        check(i in ids and spane and spane[0] in ids[i].ancestors(), "#%s lives in Bandwidth > Traffic Shaping" % i)
    check(not [n for n in t.root.walk() if n.attrs.get("data-sys-pane") == "shaping"],
          "System: the Traffic Shaping sub-tab and pane are gone")
    check("#view-system .sqm-note" not in html and "sqm-pulse" not in html,
          "SQM styling left System (3.5.0: in enhance.css / bento.css, no inline <style>)")
    m = re.search(r"function setBwTab\(pane\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and 'if (pane === "shaping") refreshSqm();' in m.group(1), "setBwTab refreshes SQM when opened")
    m = re.search(r"async function refreshSystem\(\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and "refreshSqm" not in m.group(1) and "if (sqmVisible()) refreshSqm();" in dash,
          "SQM is polled only while its Bandwidth sub-tab is open")
    check('"system/shaping": "bandwidth/shaping"' in enh and 'if (initial === "system/shaping") initial = "bandwidth";' in dash,
          "old #system/shaping links land on Bandwidth > Traffic Shaping")
    check("System > Traffic Shaping" not in api and "System → Traffic Shaping" not in read(os.path.join(ROOT, "README.md")),
          "no \"System > Traffic Shaping\" pointer left (API sqm.conf header, README)")

    # 3.4.1 canary card: the ban count is counted in the background ("…" until it arrives)
    check('["Active canary bans", c.bans_active == null ? "…" : formatNumber(c.bans_active)]' in dash,
          "canary card shows \"…\" while the ban count is pending")

    # 3.4.2 System > Alerts: a sub-tab after Status with the incident history; the bell's button opens it
    sys_tabs = [n.attrs.get("data-sys-pane") for n in (ids["sys-subtabs"].children if "sys-subtabs" in ids else [])
                if "fw-subtab" in n.cls()]
    check(sys_tabs == ["status", "alerts", "maintenance", "plugins"], "System sub-tabs in order: %r" % sys_tabs)
    apane = [n for n in t.root.walk() if n.attrs.get("data-sys-pane") == "alerts" and "fw-pane" in n.cls()]
    check(len(apane) == 1 and "view-system" in ids and ids["view-system"] in apane[0].ancestors()
          and "hidden" in apane[0].attrs, "one Alerts pane inside System, hidden by default")
    for i in ("sys-alerts-card", "sys-alerts-chip", "sys-alerts-settings", "sys-alerts-q", "sys-alerts-status",
              "sys-alerts-sev", "sys-alerts-src", "sys-alerts-ack-all", "sys-alerts", "sys-alerts-body",
              "sys-alerts-range", "sys-alerts-prev", "sys-alerts-next"):
        check(i in ids and apane and apane[0] in ids[i].ancestors(), "#%s lives in System > Alerts" % i)
    check({"card", "svc-card", "trip-hist-card"} <= set((ids.get("sys-alerts-card") or Node("x", {}, None, 0)).cls()),
          "Alerts card reuses the System card + history table components")
    check(re.search(r'id="sys-alerts-settings"[^>]*>Alert settings</button>', html), "Alerts page: Alert settings button")
    check(re.search(r'id="incident-settings"[^>]*>All alerts</button>', html), "bell panel: \"All alerts\" button")
    m = re.search(r"function setSysTab\(pane\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and re.search(r'if \(pane === "alerts"\) \{\s*refreshAlertsPage\(\);\s*showAlertSettings\(\);', m.group(1)),
          "setSysTab loads the alerts and (admins) the alert settings")
    check('window.twGo("system", "alerts"' in dash and 'openAlertsPage("history");' in dash,
          "the bell's All alerts opens #system/alerts at the history")
    m = re.search(r"function bindAlertsPage\(\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and 'openAlertsPage("settings")' in m.group(1) and "setSettingsTab" not in m.group(1),
          "Alerts page: Alert settings -> the settings section of System > Alerts")
    m = re.search(r"function openAlertsPage\(section, opts\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and '"sys-alerts-settings-section"' in m.group(1) and '"sys-alerts-card"' in m.group(1)
          and "scrollIntoView" in m.group(1), "openAlertsPage scrolls to the settings / history section")

    # 3.4.3 Settings > Alerts merged into System > Alerts: same IDs, old links redirected
    sec = ids.get("sys-alerts-settings-section")
    check(sec is not None and apane and apane[0] in sec.ancestors(), "alert settings section inside System > Alerts")
    for i in ("sys-alerts-notify-card", "alerts-enabled", "alerts-webhook", "alerts-ntfy", "alerts-severity",
              "alerts-resolved", "alerts-webdown", "alerts-save", "alerts-test", "alerts-msg", "alerts-hint",
              "dev-alerts-card", "dev-al-new", "dev-al-sev", "dev-al-findings", "dev-al-quar", "dev-al-save", "dev-al-msg"):
        check(i in ids and sec is not None and sec in ids[i].ancestors(), "#%s moved to System > Alerts (same id)" % i)
    check("view-settings" in ids and not any(ids["view-settings"] in ids[i].ancestors()
                                             for i in ("alerts-save", "dev-alerts-card") if i in ids),
          "no alert settings left in the Settings view")
    m = re.search(r"function openSettingsPane\(pane\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and re.search(r'pane === "alerts"\)\s*\{\s*openAlertsPage\("settings", \{ replace: true \}\);\s*return;', m.group(1)),
          "dashboard.js: #settings/alerts (openSettingsPane) -> System > Alerts settings")
    check('"settings/alerts": "system/alerts"' in enh, "enhance.js: #settings/alerts -> #system/alerts")
    check('setSettingsTab("alerts")' not in dash and 'twGo("settings", "alerts"' not in dash
          and 'data-tw-settings="alerts"' not in html and 'href="#settings/alerts"' not in html,
          "no link to Settings > Alerts left")
    check('data-tw-alerts="settings"' in html and "window.twAlerts = { open: openAlertsPage };" in dash
          and "[data-tw-alerts]" in read(DEVJS), "Device alerts link -> System > Alerts (data-tw-alerts)")
    m = re.search(r"function showAlertSettings\(\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and "sys-alerts-notify-card" in m.group(1) and "loadAlertConfig()" in m.group(1)
          and "tw:alerts-pane" in m.group(1), "alert settings: admin-only card, loaded when the pane shows")
    check('"tw:alerts-pane"' in read(DEVJS) and '#settings-subtabs [data-settings-pane]")' not in read(DEVJS),
          "devices.js loads the device alert settings with System > Alerts")

    # 3.4.3 Alert types: the registry-driven table replaces the static "Monitored checks" list
    check("Monitored checks" not in html and "alerts-checks" not in html
          and not any(".alerts-checks" in read(os.path.join(CSS_DIR, n)) for n in os.listdir(CSS_DIR) if n.endswith(".css")),
          "no static Monitored checks list (HTML/CSS)")
    for i in ("sys-atypes-card", "sys-atypes-chip", "sys-atypes-q", "sys-atypes-src", "sys-atypes-mode",
              "sys-atypes", "sys-atypes-body", "sys-atypes-msg"):
        check(i in ids and sec is not None and sec in ids[i].ancestors(), "#%s in the System > Alerts settings" % i)
    check({"card", "svc-card", "trip-hist-card"} <= set((ids.get("sys-atypes-card") or Node("x", {}, None, 0)).cls()),
          "Alert types card reuses the System card + history table components")
    check(not (ids.get("sys-atypes-card") and "hidden" in ids["sys-atypes-card"].attrs),
          "Alert types card is shown to viewers too (read-only)")
    m = re.search(r"function setSysTab\(pane\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and "refreshAlertTypes();" in m.group(1), "setSysTab loads the alert types")
    check('alertsFetch("/api/incidents/types")' in dash and '"/api/incidents/types"' in api,
          "Alert types read GET /api/incidents/types (routed)")
    m = re.search(r"async function refreshAlertTypes\(\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and "alertsWhenAuthed(refreshAlertTypes)" in m.group(1) and "finally" in m.group(1)
          and "data-alerts-retry" in m.group(1),
          "alert types wait for the session (deep link / reload), time out and offer Retry")
    check('postJSON("/api/alerts/types"' in dash and '"/api/alerts/types"' in api,
          "mode changes POST /api/alerts/types (routed)")
    m = re.search(r"function atypeRow\(t, admin\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and '!admin || t.fixed ? " disabled" : ""' in m.group(1), "mode select disabled for viewers")
    check("settings.hidden = false;" in dash, "the Alert settings button is shown to viewers too")

    # 3.4.3 silence: from an open row of System > Alerts (admin); greyed in the bell, out of its badge
    m = re.search(r"function alertDetails\(r\) \{(.*?)\n  \}", dash, re.S)
    ad = m.group(1) if m else ""
    check('r.status === "open" && !r.push_only' in ad and all('["%s", ' % v in ad for v in ("1h", "8h", "24h", "resolved"))
          and 'data-alert-silence="cancel"' in ad and "isAdminUser()" in ad,
          "open alert rows: Silence 1 h / 8 h / 24 h / Until resolved, Unsilence (admins)")
    check('postJSON("/api/incidents/silence"' in dash and '"/api/incidents/silence"' in api,
          "silence POSTs /api/incidents/silence (routed)")
    m = re.search(r"function incidentItemHtml\(inc\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and '" is-silenced"' in m.group(1) and "silencedText(inc.silenced)" in m.group(1),
          "bell: silenced alerts greyed with their end")
    m = re.search(r"function renderIncidents\(d\) \{(.*?)\n  \}", dash, re.S)
    check(bool(m) and "d.attention" in m.group(1) and "String(attention)" in m.group(1),
          "bell badge counts unacknowledged alerts that need attention (server-side rule)")
    # status label next to the logo: "Degraded" only for alerts that need attention, the rest are notices
    m = re.search(r"function tick\(\) \{(.*?)\n  \}", enh, re.S)
    tk = m.group(1) if m else ""
    check("inc.attention_degraded" in tk and "inc.notices" in tk and '" notice"' in tk
          and "inc.critical" not in tk and '"All checks passing"' in tk,
          "status label: Degraded from attention_degraded, tooltip adds N notices")
    glue = read(os.path.join(ROOT, "www", "includes", "alerts_glue.py"))   # build_incidents, since 3.6.0
    check('"attention_degraded": len(degraded)' in glue and '"notices": len(active) - len(degraded)' in glue
          and '"attention": len([i for i in degraded if not i.get("acknowledged")])' in glue,
          "api: /api/incidents attention_degraded / notices / attention share one rule")
    check(".incident-item.is-silenced" in read(os.path.join(CSS_DIR, "bento.css")), "CSS for silenced alerts")
    check('alertsFetch("/api/incidents/history?"' in dash and '"/api/incidents/history"' in api,
          "Alerts page reads GET /api/incidents/history (routed)")
    check("els.incidentSettings.hidden" not in dash, "the bell's All alerts button is shown to viewers too")

    # 3.4.2 Overview Services: the router's essential list (grouped, why-texts, Degraded, timers); no client list
    check("const OV_SERVICES" not in dash and "ensureOvServicesCard" not in dash and "ov-svc-table" not in dash,
          "dashboard.js: no hard-coded OV_SERVICES list / dead services table left")
    m = re.search(r"function renderOvServices\(\) \{(.*?)\n  \}", dash, re.S)
    rs = m.group(1) if m else ""
    check("ovEssential()" in rs and "ov-svc-group" in rs and "ess.healthy" in rs and "ess.counted" in rs,
          "renderOvServices: groups + N of M healthy from the router's list")
    m = re.search(r"function ovSvcChip\(r, isAdmin\) \{(.*?)\n  \}", dash, re.S)
    ch = m.group(1) if m else ""
    check("If it is down: " in ch and "OV_PROTECTED_SERVICES[r.unit]" in ch and "r.actions" in ch and "Last run" in ch,
          "service chip: what-breaks tooltip, nginx protected, server-side actions, timer last run")
    check("running: \"ok\", ok: \"ok\", off: \"off\", degraded: \"warn\", run_failed: \"warn\", stopped: \"bad\", failed: \"bad\"" in dash,
          "chip classes: Running ok, Degraded / failed run warn, Stopped / Failed bad, Off neutral")
    check('!c.classList.contains("off")' in enh, "enhance.js: N/M healthy leaves Off units out")
    enh_css = read(os.path.join(CSS_DIR, "enhance.css"))
    check(".ov-svc-group:not(:has(.ov-svc-chip:not(.ok):not(.off)))" in enh_css,
          "collapsed card: only groups with a problem are shown")

    # 3.4.2 the old VLANs page is gone (Interfaces > VLANs); no apply lock UI
    check(not [n for n in t.root.walk() if "ni-vlans" in n.cls() or n.attrs.get("data-view") == "vlans"]
          and "view-vlans" not in ids and 'href="#vlans"' not in html, "index.html: no VLANs nav item or #view-vlans")
    for gone in ("refreshVlans", "/api/vlans/add", "/api/vlans/edit", "/api/vlans/delete", "/api/vlans/policy/add",
                 'view === "vlans"', "vlan-table", "pol-table"):
        check(gone not in dash, "dashboard.js: %s is gone" % gone)
    check(re.search(r'if \(/\^vlans\(\\/\|\$\)/\.test\(initial\)\) initial = "interfaces";', dash),
          "dashboard.js: #vlans on load -> Interfaces")
    check('"vlans": "interfaces/networks"' in enh and "if (/^vlans\\//.test(s)) s = \"vlans\";" in enh,
          "enhance.js: #vlans and #vlans/... -> #interfaces/networks")
    for old, new in (("ports", "networks"), ("vlans", "networks"), ("edit", "networks"), ("services", "diagnostics")):
        check('"interfaces/%s": "interfaces/%s"' % (old, new) in enh, "enhance.js: #interfaces/%s -> #interfaces/%s" % (old, new))
    check('"interfaces", "vlans", "wireguard"' not in enh and 'v: "vlans"' not in enh,
          "enhance.js: no VLANs nav-group entry or shortcut")
    ifjs = read(os.path.join(ROOT, "www", "scripts", "interfaces.js"))
    for gone in ("LOCK_TEXT", "lockNav", "/api/interfaces/lock", "if-lockbar", "ni-vlans", "view-vlans"):
        check(gone not in ifjs, "interfaces.js: %s is gone (no apply lock UI, no old page)" % gone)
    check('postJSON("/api/vlans/policy/delete"' in ifjs and '"/api/vlans/policy/delete"' in api
          and "data-vl-legacy-rm" in ifjs, "Interfaces > Networks: legacy inter-VLAN rules removable (routed)")
    ix = read(os.path.join(ROOT, "www", "index.html"))
    sec = ix[ix.find('<section id="view-interfaces"'):ix.find('<section id="view-security"')]
    if_tabs = re.findall(r'data-if-pane="([a-z]+)"', sec)
    check(if_tabs == ["networks", "connection", "policy", "diagnostics"], "Interfaces sub-tabs in order, all in index.html: %r" % if_tabs)
    check('setAttribute("data-if-pane"' not in ifjs, "interfaces.js builds no sub-tabs (they are static markup)")
    at = lambda s: sec.find(s)
    check(0 < at('id="if-pending"') < at('id="if-v6card"') < at('id="if-subtabs"'),
          "Interfaces: confirm banner and IPv6 card above the tabs (seen from every tab)")
    check(at('id="if-services"') < at("<!-- view level: one review") < at('id="if-plan"') < at('id="if-changebar"'),
          "Interfaces: one review panel and one change bar after the panes")
    check("if-wz-modal" not in ifjs and 'data-k="wan.mode"' not in ifjs and "if-plan-pm" not in ifjs,
          "Interfaces: Connection type is a tab (no modal, no mode select in a row); one plan panel")
    for gone in ('"/api/vlans/add"', '"/api/vlans/edit"', '"/api/vlans/delete"', '"/api/vlans/policy/add"',
                 '"/api/interfaces/lock"'):
        check(gone not in api, "api_server.py: dead route %s removed" % gone)
    check('"/api/vlans"' in api, "GET /api/vlans kept (network map)")
    for name in sorted(os.listdir(CSS_DIR)):
        if name.endswith(".css"):
            css = read(os.path.join(CSS_DIR, name))
            check("#view-vlans" not in css and ".ni-vlans" not in css and ".if-lockbar" not in css,
                  "%s: no CSS for the removed page / lock bar" % name)

    # 3.4.4 Chrome DOM notes ("Password field is not contained in a form",
    # "Password forms should have (optionally hidden) username fields"):
    # every password field sits in exactly one form - data-nosubmit (the
    # buttons are JS-driven; enhance.js prevents the submit) except the login
    # form - and a form with a current-/new-password field has a text field
    # before it (a visually hidden, read-only autocomplete="username" one
    # where the form has none).
    pws = [n for n in t.root.walk() if n.tag == "input" and n.attrs.get("type") == "password"]
    check(len(pws) >= 10, "index.html: password fields found (%d)" % len(pws))
    for n in pws:
        forms = [a for a in n.ancestors() if a.tag == "form"]
        check(len(forms) == 1, "index.html: password #%s inside exactly one <form> (%d)" % (n.attrs.get("id"), len(forms)))
        if not forms:
            continue
        f = forms[0]
        if f.attrs.get("id") != "login-form":
            check("data-nosubmit" in f.attrs, "index.html: form of #%s is data-nosubmit" % n.attrs.get("id"))
        if n.attrs.get("autocomplete") in ("current-password", "new-password"):
            before = [x for x in f.walk() if x.tag == "input" and x.order < n.order
                      and x.attrs.get("type", "text") == "text"]
            check(before, "index.html: password form of #%s has a username field before it" % n.attrs.get("id"))
    for fid, uid in (("bk-enc", "bk-enc-user"), ("totp-disable-row", "totp-disable-user")):
        u = ids.get(uid)
        check(u is not None and ids.get(fid) in u.ancestors() and u.attrs.get("autocomplete") == "username"
              and "bk-sr" in u.cls() and "readonly" in u.attrs and u.attrs.get("aria-hidden") == "true"
              and u.attrs.get("tabindex") == "-1", "index.html: #%s hidden username field #%s" % (fid, uid))
    for fid in ("bk-enc", "bk-sys-drop"):
        check(fid in ids and ids[fid].tag == "form", "index.html: #%s is a form" % fid)
    check(re.search(r"(?m)^\.bk-sr \{", read(os.path.join(CSS_DIR, "polish.css"))),
          "polish.css: .bk-sr is a global visually-hidden class")
    check('els.totpDisableUser.value = state.username || ""' in dash, "dashboard.js: TOTP hidden username = signed-in user")
    enh_js = read(os.path.join(ROOT, "www", "scripts", "enhance.js"))
    check('matches("form[data-nosubmit]")) ev.preventDefault()' in enh_js, "enhance.js: data-nosubmit forms never submit")

    # cache-busters
    for asset in ("/scripts/devices.js", "/scripts/dashboard.js", "/css/polish.css", "/scripts/suricata-suppress.js",
                  "/scripts/community-settings.js", "/scripts/enhance.js"):
        check(re.search(re.escape(asset) + r"\?v=\d{12}\"", html), "index.html: %s has a ?v= cache-buster" % asset)

    graph_checks(t, html, dash)
    top_checks(t, html, dash)
    shaping_checks(t, html, dash)
    ookla_timeline_checks(t, html, dash)
    ddns_checks(t, html, dash)
    consistency_checks(t, html)

    print("ui_structure_check: %d passed, %d failed" % (PASS, FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
