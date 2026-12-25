/* TuxWall — Interfaces page.
   Tabs: Networks (one card per network with its port, edited in place; ports not
   in use; things that need attention), Connection type (the WAN wizard), Access
   rules (the policy matrix) and Diagnostics (the services bound to each network).
   At view level, seen from every tab: the confirm / roll back banner, the IPv6
   setup card (take-over / undo), one change bar and one plan review.
   Data: GET /api/interfaces, /api/interfaces/policy, /api/interfaces/vlans;
   changes via the plan/apply routes (preview, apply with confirm + automatic rollback). */
(function () {
  "use strict";
  var view = document.getElementById("view-interfaces");
  if (!view) return;

  var state = { data: null, policy: null, at: 0, loading: false, sel: null,
    draft: null, draftBase: "", base: null, pedits: {}, plan: null, planning: false, pmEdit: false, pending: null, tick: 0,
    vlans: null, vlAt: 0, vlLoading: false, vlPolls: 0, vlTimer: 0,
    editing: {}, advOpen: {}, focusKey: "", addOpen: false, nk: 0, foTimer: 0, foBusy: false };
  var $ = function (s, r) { return (r || view).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || view).querySelectorAll(s)); };

  function esc(v) {
    return String(v == null ? "" : v).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function code(v) { return "<code>" + esc(v) + "</code>"; }
  function getJSON(url) {
    return fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } })
      .then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (j) {
          if (!r.ok || j.ok === false) throw new Error(j.error || ("HTTP " + r.status));
          return j;
        });
      });
  }
  function postJSON(url, body) {
    return fetch(url, { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", Accept: "application/json" }, body: JSON.stringify(body || {}) })
      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { j.__status = r.status; return j; }); });
  }
  function clone(o) { return JSON.parse(JSON.stringify(o == null ? null : o)); }
  // admin-only controls (editing, wizards, take-over); viewers see the same page read-only
  function toAdmin() { var a = window.twAgent; return !(a && a.isAdmin) || a.isAdmin(); }

  var ROLE_LABEL = { wan: "WAN", lan: "LAN", opt: "OPT", vpn: "VPN", wan_backup: "BACKUP" };
  function roleClass(role) {
    if (!role) return "if-role-none";
    if (role === "wan_backup") return "if-role-wan";
    if (role === "wan" || role === "lan" || role === "vpn") return "if-role-" + role;
    return "if-role-opt";
  }
  function roleChip(role, label) {
    var txt = label || (role ? (ROLE_LABEL[role] || role.toUpperCase()) : "unassigned");
    return '<span class="if-chip ' + roleClass(role) + '">' + esc(txt) + "</span>";
  }
  function yesno(b, on, off) {
    return '<span class="if-flag ' + (b ? "on" : "off") + '">' + esc(b ? (on || "on") : (off || "off")) + "</span>";
  }
  function fmtSpeed(m) {
    if (!m) return "—";
    return m >= 1000 ? (m / 1000).toFixed(m % 1000 ? 1 : 0) + " Gb/s" : m + " Mb/s";
  }

  /* IPv6 per network (3.5.3): Delegated + ULA / ULA only / Off; state from /api/interfaces "ipv6" */
  var V6_LABEL = { pd: "Delegated + ULA", ula: "ULA only", off: "Off" };
  var V6_SHORT = { pd: "IPv6 PD + ULA", ula: "IPv6 ULA only", off: "IPv6 off" };
  var V6_HELP = "Delegated + ULA: a /64 of the prefix your ISP delegates (DHCPv6-PD) plus the fixed local ULA; " +
    "devices get global IPv6 by SLAAC and keep using the router's ULA for DNS. The prefix follows the ISP's changes by itself. " +
    "ULA only: local IPv6 addresses, no internet over IPv6 (IPv4 still works). Off: no IPv6 router advertisements. " +
    "Subnet ID (hex) picks which /64 of the delegation the network gets; 0 is the LAN's, and a /64-only delegation " +
    "covers just that one. Changes go through Review changes + Apply (60 s roll back).";
  function v6() { return (state.data && state.data.ipv6) || {}; }
  function v6net(id) { return (v6().nets || {})[id] || null; }
  function v6Manual() { return v6().managed === "outside"; }
  function v6Tip(x) {
    if (!x) return "";
    var pf = (x.prefixes || []).join(", ");
    if (x.mode === "manual") return "IPv6 managed outside TuxWall" + (pf ? " · " + pf : " · no global prefix");
    var t = V6_LABEL[x.mode] || x.mode;
    if (x.mode !== "off") t += " · subnet ID " + x.subnet_id + (x.ula ? " · ULA " + x.ula : "");
    if (x.mode === "pd") {
      t += x.state === "ok" ? " · " + (x.expected || pf) :
        x.state === "waiting" ? " · waiting for " + (x.expected || "the delegated /64") :
        x.state === "no-room" ? " · no room in the delegated prefix: ULA only for now" :
        " · no prefix from the ISP yet: ULA only for now";
    }
    return t;
  }
  // a pointer to the IPv6 setup card at the top of the page
  function v6CardLink(txt) { return '<button type="button" class="if-linkbtn" data-v6-card="1">' + esc(txt || "see the IPv6 card above") + "</button>"; }

  /* ------------------------------------------------------------ lookups */
  function networksById() {
    var map = {};
    (state.data.networks || []).forEach(function (n) { map[n.id] = n; });
    return map;
  }
  function invOf(dev) {
    if (!dev) return null;
    return (state.data.inventory || []).filter(function (i) { return i.device === dev; })[0] || null;
  }
  function vlanOf(id) { return (((state.vlans || {}).vlans) || []).filter(function (v) { return v.id === id; })[0] || null; }
  function ppp0() { return (state.data && state.data.pppoe) || {}; }
  function ppp0Mtu() { return ppp0().mtu_default || 1492; }

  // the draft holds every network and connection edit until Review changes + Apply
  function netKey(o) { return o.id || o.__k; }
  function draft() {
    if (!state.draft) {
      var t = clone(state.data.topology || {});
      var b = state.data.bindings || {};
      var pool = function (id) { var k = (b[id] || {}).kea || {}; return (((k.subnets || [])[0] || {}).pools || [])[0] || ""; };
      if (t.lan && t.lan.dhcp && !t.lan.pool) t.lan.pool = pool("lan");
      (t.opt || []).forEach(function (o) { if (o.dhcp && !o.pool) o.pool = pool(o.id); });
      // DNS servers and lease time: the form edits text; what Kea hands out now fills a value the
      // record does not have. dns "" = this router.
      var sub = function (id) { return (((b[id] || {}).kea || {}).subnets || [])[0] || {}; };
      [["lan", t.lan]].concat((t.opt || []).map(function (o) { return [o.id, o]; })).forEach(function (p) {
        var n = p[1]; if (!n || !n.dhcp) return;
        var own = String(n.address || "").split("/")[0];
        var dns = Array.isArray(n.dns) ? n.dns : (sub(p[0]).dns || []);
        n.dns = dns.length === 1 && dns[0] === own ? "" : dns.join(", ");
        n.lease = String(n.lease || sub(p[0]).lease || "");
        n.domain = typeof n.domain === "string" ? n.domain : (sub(p[0]).domain || "");
      });
      if (!v6Manual() && v6().nets) {
        [["lan", t.lan]].concat((t.opt || []).map(function (o) { return [o.id, o]; })).forEach(function (p) {
          var x = v6net(p[0]);
          if (p[1] && x && !p[1].ipv6 && V6_LABEL[x.mode]) p[1].ipv6 = { mode: x.mode, subnet_id: x.subnet_id };
        });
        if (t.wan && t.wan.ipv6_pd_hint == null && v6().hint != null) t.wan.ipv6_pd_hint = v6().hint;
      }
      state.draft = { wan: t.wan || {}, lan: t.lan || {}, opt: t.opt || [], vpn: t.vpn || [], wan_backup: t.wan_backup || [] };
      state.draftBase = JSON.stringify(state.draft);
      state.base = JSON.parse(state.draftBase);
    }
    return state.draft;
  }
  function draftDirty() { return state.draft && JSON.stringify(state.draft) !== state.draftBase; }
  function peditCount() { var n = 0; Object.keys(state.pedits).forEach(function (s) { n += Object.keys(state.pedits[s]).length; }); return n; }
  function findNet(d, key) {
    if (!d) return null;
    if (key === "lan") return { o: d.lan, prefix: "lan" };
    if (key === "wan") return { o: d.wan, prefix: "wan" };
    if (key === "wan_backup") return (d.wan_backup || [])[0] ? { o: d.wan_backup[0], i: 0, prefix: "wan_backup.0" } : null;
    for (var i = 0; i < (d.opt || []).length; i++) if (netKey(d.opt[i]) === key) return { o: d.opt[i], i: i, prefix: "opt." + i };
    return null;
  }
  function draftNet(key) { return findNet(state.draft, key); }
  function baseNet(key) { var b = findNet(state.base, key); return b ? b.o : null; }
  function changed(key) {
    if (!state.draft) return false;
    var d = draftNet(key), b = baseNet(key);
    return !!(d && b && JSON.stringify(d.o) !== JSON.stringify(b));
  }
  function changeList() {
    var out = [];
    if (state.draft) {
      if (changed("wan")) out.push("Connection type");
      if (changed("lan")) out.push("LAN");
      state.draft.opt.forEach(function (o) {
        if (!baseNet(netKey(o))) out.push((o.name || "new network") + " (new)");
        else if (changed(netKey(o))) out.push(o.name || String(o.id).toUpperCase());
      });
      (state.base.opt || []).forEach(function (o) { if (!draftNet(o.id)) out.push("remove " + (o.name || o.id)); });
      var bd = draftNet("wan_backup"), bb = baseNet("wan_backup");
      if (bd && !bb) out.push("Backup internet line (new)");
      else if (bb && !bd) out.push("remove backup internet line");
      else if (changed("wan_backup")) out.push("Backup internet line");
    }
    var n = peditCount();
    if (n) out.push(n + " access rule" + (n > 1 ? "s" : ""));
    return out;
  }

  /* ------------------------------------------------------------ stats + source line */
  function renderStats() {
    var d = state.data, t = d.topology || {};
    var inv = d.inventory || [];
    var wanDev = (t.wan || {}).device || "—";
    var wanInv = inv.filter(function (i) { return i.device === wanDev; })[0];
    var wanIp = wanInv ? (wanInv.addresses.filter(function (a) { return a.family === "inet"; })[0] || {}).cidr : "";
    var phys = inv.filter(function (i) { return i.kind === "ethernet"; });
    $("#if-stat-wan").textContent = wanDev;
    var pp = d.pppoe || {};
    $("#if-stat-wan-sub").textContent = (t.wan || {}).mode === "static" ? "static " + (wanIp || "") : (t.wan || {}).mode === "pppoe" ?
      "PPPoE " + (pp.ipv4 || (pp.state === "auth" ? "(login refused)" : pp.state === "no-server" ? "(no server)" : "(not connected)")) : "DHCP " + (wanIp || "(no address)");
    $("#if-stat-lan").textContent = ((t.lan || {}).address || "—");
    $("#if-stat-lan-sub").textContent = (t.lan || {}).device || "";
    $("#if-stat-opt").textContent = String((t.opt || []).length);
    $("#if-stat-nics").textContent = phys.filter(function (i) { return i.carrier; }).length + " / " + phys.length;
    var src = $("#if-source");
    src.innerHTML = (d.source === "file"
      ? "Roles from <code>" + esc(d.path) + "</code>"
      : "Roles detected live (no <code>" + esc(d.path) + "</code> yet)") +
      (d.apply_locked ? ' · Apply is switched off on this router (<code>"apply_locked": "always"</code>)' : "");
    var v = d.validation || {};
    var msgs = (v.errors || []).map(function (m) { return '<li class="err">' + esc(m) + "</li>"; })
      .concat((v.warnings || []).map(function (m) { return '<li class="warn">' + esc(m) + "</li>"; }));
    var vb = $("#if-validation");
    vb.hidden = !msgs.length;
    vb.innerHTML = msgs.length ? "<ul>" + msgs.join("") + "</ul>" : "";
  }

  /* ------------------------------------------------------------ IPv6 setup card (take-over / undo) */
  // Shown at view level whenever IPv6 runs on a hand-made setup ("outside") or a take-over can be undone,
  // so it is plain which setup is in use and what Take over / Undo would do.
  function fmtWhen(ts) {
    if (!ts) return "";
    var d = new Date(typeof ts === "number" ? ts * 1000 : ts);
    return isNaN(d) ? "" : d.toLocaleString();
  }
  function renderV6Card() {
    var box = $("#if-v6card");
    if (!box) return;
    var s = v6(), admin = toAdmin();
    if (!state.data || !state.data.ipv6) { box.hidden = true; return; }
    var deleg = (s.delegated || []).map(function (p) { return code(p.prefix); }).join(" ");
    // compact two-line banner: kicker + title, one short line with folded details, the action on the right
    var ICON_WARN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/></svg>';
    var ICON_OK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="m8.4 12.4 2.5 2.5 4.7-5"/></svg>';
    var banner = function (cls, icon, kicker, title, line, more, act) {
      box.className = "card if-v6card " + cls;
      box.innerHTML = '<div class="if-v6c"><span class="if-v6c-ic" aria-hidden="true">' + icon + "</span>" +
        '<div class="if-v6c-main"><div class="if-v6c-top"><span class="if-v6c-kicker">' + esc(kicker) + "</span><h2>" + esc(title) + "</h2></div>" +
        '<div class="if-v6c-line">' + line + (more ? ' <details class="if-v6c-more"><summary>How it works</summary><div class="if-v6c-more-body">' + more + "</div></details>" : "") + "</div></div>" +
        '<div class="if-v6c-act">' + act + "</div></div>";
      box.hidden = false;
    };
    if (s.managed === "outside") {
      var why = s.reasons || [];
      banner("is-old", ICON_WARN, "Old IPv6 setup in use", "IPv6 runs on your own hand-made setup, not on TuxWall's",
        "TuxWall can't change it, so IPv6 on each network is locked." + (deleg ? " Prefix now: " + deleg + "." : ""),
        "<p><strong>Taking over</strong> moves IPv6 to TuxWall's own setup: preview every file it would change (nothing changes yet), " +
          "back up the current files, apply and check IPv6, IPv4 and DNS, then confirm within 60 s or the old setup comes back by itself. You can undo it later.</p>" +
          (why.length ? '<p class="if-sub">What TuxWall found:</p><ul class="if-list">' + why.map(function (r) { return "<li>" + esc(r) + "</li>"; }).join("") + "</ul>" : ""),
        admin ? '<button type="button" class="btn btn-primary btn-sm" id="if-v6to-open">Preview take-over</button>' : '<span class="if-sub">An administrator can take this over.</span>');
      return;
    }
    var to = s.takeover || {};
    if (to.available) {
      var when = fmtWhen(to.confirmed_at || to.at);
      banner("is-new", ICON_OK, "Managed by TuxWall", "IPv6 was taken over from your earlier hand-made setup",
        "Your earlier files are kept in a backup" + (when ? " from " + esc(when) : "") + ".",
        "<p>TuxWall asks the ISP for the prefix" + (deleg ? " (" + deleg + ")" : "") + " and hands it to your networks." +
          (to.backup ? " Backup: " + code(to.backup) + "." : "") + "</p>" +
          "<p><strong>Undo take-over</strong> puts those files back and switches the old sync-ipv6-pd timer on again: a few seconds without global IPv6; IPv4 is not affected.</p>",
        admin ? '<button type="button" class="btn btn-sm" id="if-v6to-undo">Undo take-over</button>' : "");
      return;
    }
    box.hidden = true;
  }

  /* ------------------------------------------------------------ Networks tab */
  var PRESETS = { trusted: "Trusted LAN", internet: "Internet only (IoT)", guest: "Isolated guest", management: "Management" };
  var PRESET_DEF = {
    trusted: { wan: "allow", gw: "allow", out: "allow", "in": "block", in_lan: "allow" },
    internet: { wan: "allow", gw: "dns_dhcp", out: "block", "in": "block", in_lan: "allow" },
    guest: { wan: "allow", gw: "dns_dhcp", out: "block", "in": "block", in_lan: "block" },
    management: { wan: "block", gw: "allow", out: "allow", "in": "block", in_lan: "block" }
  };
  var STATE_LABEL = { allow: "Allow", block: "Block", established: "Return only", dns_dhcp: "DNS + DHCP", custom: "Some ports", self: "—" };
  var PSHORT = { allow: "allow", block: "block", established: "return only", dns_dhcp: "DNS + DHCP", custom: "some ports" };

  function fact(k, v, cls) { return v ? '<div class="if-fact' + (cls ? " " + cls : "") + '"><div class="if-fk">' + esc(k) + '</div><div class="if-fv">' + v + "</div></div>" : ""; }
  function badge(cls, txt) { return '<span class="if-badge ' + cls + '">' + esc(txt) + "</span>"; }
  function linkHTML(i) {
    if (!i) return '<span class="if-link down">not found</span>';
    return i.carrier ? '<span class="if-link up">link up</span>' : '<span class="if-link down">' + esc(i.operstate === "up" ? "no carrier" : "no link") + "</span>";
  }
  function portHTML(dev, parent, vlan) {
    var isVlan = vlan != null && vlan !== "";
    var i = invOf(isVlan ? (dev || (parent && parent + "." + vlan)) : dev);
    var hw = isVlan ? invOf(parent) : i;
    var main = isVlan ? "VLAN " + esc(vlan) + ' on <strong class="if-dev">' + esc(parent || "?") + "</strong>"
      : '<strong class="if-dev">' + esc(dev || "none chosen") + "</strong>";
    if (!dev && !isVlan) return main;
    var bits = [linkHTML(i)];
    if (hw && hw.speed_mbit) bits.push(esc(fmtSpeed(hw.speed_mbit)));
    var sub = [];
    if (hw && hw.mac) sub.push(esc(hw.mac));
    if (hw && hw.driver) sub.push(esc(hw.driver));
    return main + " · " + bits.join(" · ") + (sub.length ? '<div class="if-sub if-mono">' + sub.join(" · ") + "</div>" : "");
  }
  function dhcpHTML(id, n, live) {
    if (!n.dhcp) return '<span class="muted">Off · devices need a fixed address</span>';
    var k = ((state.data.bindings || {})[id] || {}).kea || {}, s = (k.subnets || [])[0], vl = vlanOf(id);
    var parts = ["On"];
    if (s && (s.pools || []).length) parts.push("hands out " + s.pools.join(", ").replace(/-/g, " – "));
    if (vl && vl.leases != null) parts.push(vl.leases + " in use");
    if (s && s.reservations) parts.push(s.reservations + " reserved");
    var h = esc(parts.join(" · "));
    if (live && !s) h += ' <span class="if-warn">no DHCP range is set up yet</span>';
    else if (s && k.listening === false) h += ' <span class="if-warn">not answering</span>';
    return h;
  }
  function v6HTML(id, n) {
    if (!state.data.ipv6) return n.ra ? "Router advertisements on" : '<span class="muted">Off</span>';
    var x = v6net(id);
    if (!x) return '<span class="muted">Off</span>';
    var pf = (x.prefixes || []).map(code).join(" ");
    if (x.mode === "manual") return "Your own setup " + (pf || '<span class="muted">no global prefix</span>') + " · " + v6CardLink();
    if (x.mode === "off") return '<span class="muted">Off</span>';
    var h = esc(V6_LABEL[x.mode] || x.mode) + (pf ? " " + pf : "");
    if (x.mode === "pd" && x.state !== "ok") {
      h += ' <span class="if-warn">' + esc(x.state === "waiting" ? "waiting for the ISP's prefix" :
        x.state === "no-room" ? "no room in the ISP's prefix: local only for now" : "no prefix from the ISP yet: local only for now") + "</span>";
    }
    return h;
  }
  function cellState(r, c) {
    var e = (state.pedits[r] || {})[c];
    if (e) return e;
    var p = state.policy;
    return p && p.cells && p.cells[r] && p.cells[r][c] ? p.cells[r][c].state : "";
  }
  function presetLabel(id) {
    var vl = vlanOf(id);
    if (vl && vl.policy && vl.policy.preset && !peditCount()) return vl.policy.preset.label;
    var p = state.policy;
    if (!p || !p.cells || !p.cells[id]) return "";
    var rows = p.rows || [];
    for (var k in PRESET_DEF) {
      var d = PRESET_DEF[k], ok = cellState(id, "wan") === d.wan && cellState(id, "gw") === d.gw;
      rows.forEach(function (z) {
        if (!ok || z.id === id || z.id === "wan") return;
        if (cellState(id, z.id) !== d.out || cellState(z.id, id) !== (z.role === "lan" ? d.in_lan : d["in"])) ok = false;
      });
      if (ok) return PRESETS[k];
    }
    return "Custom";
  }
  function accessHTML(id, labIn) {
    var p = state.policy;
    if (!p || !p.cells || !p.cells[id]) return '<span class="muted">not in the access rules yet (they are set when you apply)</span>';
    var chips = (p.columns || []).filter(function (c) { return c.id !== id; }).map(function (c) {
      var cell = p.cells[id][c.id] || {}, st = cellState(id, c.id) || "block";
      var to = c.id === "gw" ? "Router" : c.id === "wan" ? "Internet" : c.name;
      return '<span class="if-vl-pc st-' + esc(st) + '" title="' + esc(to + ": " + (STATE_LABEL[st] || st) + (cell.source === "iptables" ? " (raw iptables rule)" : "")) + '">→ ' +
        esc(to) + " " + esc(PSHORT[st] || st) + "</span>";
    });
    var lab = labIn || presetLabel(id);
    return (lab ? "<strong>" + esc(lab) + "</strong> · " : "") + '<button type="button" class="if-linkbtn" data-net-rules="' + esc(id) + '">open in Access rules</button>' +
      '<div class="if-vl-pcs">' + chips.join("") + "</div>";
  }
  // Access sits in its own footer at the bottom of a card, under a dividing line
  function accessFoot(id, lab) {
    return '<div class="if-net-access"><div class="if-fk">Access</div><div class="if-fv">' + accessHTML(id, lab) + "</div></div>";
  }
  function wifiHTML(id) {
    var d = state.vlans;
    if (!d) return "";
    var st = (d.aps || {}).status;
    if (st === "pending") return '<span class="muted">checking the access points…</span>';
    if (st !== "ok") return "";
    var list = id === "lan" ? (d.lan_ssids || []) : ((vlanOf(id) || {}).aps || []);
    if (!list.length) return '<span class="muted">no WiFi network carries it</span>';
    return list.map(function (c) {
      return '<span class="if-vl-ssid"><strong>' + esc(c.ssid) + "</strong>" + (c.aps ? " on " + esc(c.aps.join(", ")) +
        ' <span class="if-sub">' + esc(c.clients) + " client" + (c.clients === 1 ? "" : "s") + (c.match === "name" ? " · matched by name" : "") + "</span>" : "") + "</span>";
    }).join("");
  }

  function wanSummary(w) {
    if (!w) return "";
    if (w.mode === "pppoe") return "PPPoE login" + (w.user ? " as " + w.user : "") + " on " + (w.port || "?");
    if (w.mode === "static") return "Fixed address " + (w.address || "?") + " via " + (w.gateway || "?") + " on " + (w.device || "?");
    return "Automatic address from the ISP (DHCP) on " + (w.device || "?");
  }
  function v6WanHTML() {
    var s = v6();
    if (!state.data.ipv6 || !s.managed) return "";
    var d = (s.delegated || []).map(function (p) { return code(p.prefix); }).join(" ");
    if (s.managed === "outside") return "Your own setup" + (d ? " · " + d : "") + " · " + v6CardLink();
    if (s.managed === "off") return '<span class="muted">Not used by any network</span>';
    return d ? "Prefix from the ISP " + d : '<span class="if-warn">no prefix from the ISP yet</span>';
  }
  /* ------------------------------------------------------------ backup internet line (WAN failover, 3.6.4) */
  function fo() { return (state.data && state.data.failover) || {}; }
  function hhmm(ts) { return ts ? new Date(ts * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : ""; }
  // colour meaning: green = healthy, amber = warning, red = down
  var FO_STATUS = {
    standby: ["ok", "Ready: takes over if the main line fails"],
    failed_over: ["warn", "Carrying the traffic"],
    test: ["warn", "Test running"],
    unavailable: ["bad", "Not ready"],
    captive: ["warn", "Sign-in page: sign in on the backup network first"],
    monitor_down: ["warn", "Failover monitor not running: no failover would happen"],
    starting: ["muted", "Starting"]
  };
  function foStatusHTML(f) {
    var st = FO_STATUS[f.status] || ["muted", f.status || "unknown"];
    var txt = st[1];
    if (f.status === "test" && f.test && f.test.until) txt += " until " + hhmm(f.test.until);
    if (f.status === "failed_over") txt += (f.since ? " since " + hhmm(f.since) : "") + ": the main line is down";
    var why = f.status === "unavailable" ? ((f.backup || {}).why || "") : "";
    return '<span class="if-fo-st is-' + st[0] + '">' + esc(txt) + "</span>" + (why ? '<span class="if-sub">' + esc(why) + "</span>" : "");
  }
  function activeLineHTML() {
    var f = fo();
    if (!f.configured) return "";
    if (f.active === "backup") {
      var dev = (f.backup || {}).device || "backup";
      var why = String(f.reason || "no answer").replace(/^primary line down:\s*/i, "");
      return '<span class="if-fo-st is-warn">Backup line (' + esc(dev) + ")" + (f.since ? " since " + esc(hhmm(f.since)) : "") + "</span>" +
        (f.status === "test" ? '<span class="if-sub">Failover test: the main line is fine</span>' : '<span class="if-sub"><span class="if-fo-st is-bad">Main line down</span>: ' + esc(why) + "</span>");
    }
    if (f.status === "monitor_down") return '<span class="if-fo-st is-ok">Main line</span><span class="if-sub">Failover monitor not running</span>';
    return '<span class="if-fo-st is-ok">Main line</span>' + (f.flapping ? '<span class="if-sub if-warn">Unstable: returns after ' + esc(f.return_after_s || "") + " s</span>" : "");
  }
  function foTimers(b) {
    var f = (b && b.failover) || {};
    var dn = f.down_after_s || 15, up = f.up_after_s || 120, ls = f.loss_down_pct || 60;
    return "After " + dn + " s down" + (ls < 100 ? " or " + ls + " % loss" : "") + "; back after " + up + " s healthy";
  }
  function backupForm(n) {
    var f = [], pre = "wan_backup.0", fs = n.failover || {};
    f.push(field("Port", '<select class="tw-select if-in" data-k="' + pre + '.device">' + nicOptions(n.device, true) + "</select>", "",
      "Its own Ethernet port: plug in the LTE/5G router, a second modem or a phone hotspot box."));
    f.push(field("Gets its address", '<select class="tw-select if-in" data-k="' + pre + '.mode"><option value="dhcp"' + (n.mode !== "static" ? " selected" : "") +
        ">Automatic (DHCP)</option><option value=\"static\"" + (n.mode === "static" ? " selected" : "") + ">Fixed address</option></select>", "",
        "Most LTE routers and hotspots hand out an address by DHCP."));
    if (n.mode === "static") {
      f.push(field("Address", inp(pre + ".address", n.address, "192.168.8.2/24"), "", "This router's address on the backup network, with its size."));
      f.push(field("Gateway", inp(pre + ".gateway", n.gateway, "192.168.8.1"), "", "The backup router or modem."));
    }
    f.push(field("Name", inp(pre + ".label", n.label, "e.g. LTE, Hotspot"), "", "Shown on the dashboard and in the alerts."));
    f.push('<details class="if-adv" data-adv="wan_backup"' + (state.advOpen.wan_backup ? " open" : "") + "><summary>Advanced: when to switch, MTU</summary>" +
      '<div class="if-adv-body"><div class="if-fo-pair">' +
      field("Switch after (s)", inp(pre + ".failover.down_after_s", fs.down_after_s, "15", ' inputmode="numeric"'), "if-f-sm", "5–300 s without internet on the main line.") +
      field("Return after (s)", inp(pre + ".failover.up_after_s", fs.up_after_s, "120", ' inputmode="numeric"'), "if-f-sm", "30–3600 s of a healthy main line.") +
      field("Switch at loss (%)", inp(pre + ".failover.loss_down_pct", fs.loss_down_pct, "60", ' inputmode="numeric"'), "if-f-sm", "10–100 % of test packets lost over 30 s: a main line that still answers but barely works. 100 = only a full outage.") +
      field("MTU", inp(pre + ".mtu", n.mtu, "1500", ' inputmode="numeric"'), "if-f-sm", "1280–1500. Empty = the port's default; LTE routers and hotspots sometimes need less (1400 to 1428).") +
      "</div><p class=\"if-hint\">Both lines are checked every 2 s against 1.1.1.1, 8.8.8.8 and 9.9.9.9, each over its own port. The backup must also pass a sign-in page check (a hotspot's login page) before it is used.</p></div></details>");
    f.push('<p class="if-hint if-fo-note">While the backup carries the traffic: nothing is reachable from the internet over it (port forwards, WireGuard, honeypot), IPv6 to the internet pauses (IPv4 only), traffic shaping is off and Dynamic DNS keeps the main line\'s address.</p>');
    return '<div class="if-form">' + f.join("") + "</div>";
  }
  function backupCard() {
    var t = state.data.topology || {}, f = fo(), admin = toAdmin();
    var live = (t.wan_backup || [])[0] || null, dn = draftNet("wan_backup");
    var n = (dn && dn.o) || (state.draft ? null : live);
    if (state.draft && live && !dn) {
      return '<article class="if-net if-net-wan if-net-wanb is-removed" data-net="wan_backup"><div class="if-net-head">' + roleChip("wan_backup", "BACKUP") +
        ' <h3 class="if-net-name">' + esc(live.label || "Backup internet") + "</h3>" + badge("rm", "will be removed") + '<span class="toolbar-spacer"></span>' +
        '<button type="button" class="btn btn-sm" data-bk-keep="1">Keep it</button></div>' +
        '<p class="if-sub if-net-note">Removed in your unsaved changes: the failover monitor stops and its routing goes when you apply; the router is single-WAN again.</p></article>';
    }
    if (!n) return "";
    var isNew = !live, editing = admin && (state.editing.wan_backup || isNew);
    var h = '<article class="if-net if-net-wan if-net-wanb' + (editing ? " is-editing" : "") + (isNew ? " is-new" : "") + (changed("wan_backup") ? " is-edited" : "") +
      '" data-net="wan_backup"><div class="if-net-head">' + roleChip("wan_backup", "BACKUP") + ' <h3 class="if-net-name">' + esc(n.label || "Backup internet") + "</h3>" +
      (isNew ? badge("new", "new · not applied") : badge("edited", "changes not applied")) + '<span class="toolbar-spacer"></span>';
    if (admin && !editing && !isNew) {
      if (f.status === "test") h += '<button type="button" class="btn btn-sm" data-fo-cancel="1">End test</button>';
      else if (f.configured && f.status !== "failed_over") h += '<button type="button" class="btn btn-sm" data-fo-test="1"' + (f.status === "standby" ? "" : ' disabled title="The backup line must be ready first"') + ">Test failover</button>";
      h += '<button type="button" class="btn btn-sm" data-net-edit="wan_backup">Edit</button>';
    }
    h += "</div>";
    if (editing) {
      h += backupForm(n);
      h += '<div class="if-form-foot"><button type="button" class="btn btn-sm btn-danger" data-bk-rm="1">' + (isNew ? "Discard backup line" : "Remove backup line") + "</button>" +
        '<span class="toolbar-spacer"></span>' + (!isNew ? '<button type="button" class="btn btn-sm if-revert" data-net-revert="wan_backup">Undo changes</button>' : "") +
        (isNew ? "" : '<button type="button" class="btn btn-sm btn-primary" data-net-done="wan_backup">Done</button>') + "</div>";
      return h + "</article>";
    }
    var src = live || n, b = f.backup || {};
    var conn = src.mode === "static" ? "Fixed address " + code(src.address || "?") + " via " + code(src.gateway || "?") : "Automatic address (DHCP)";
    var addr = b.live_address ? code(b.live_address) : (f.configured ? '<span class="muted">none yet</span>' : "");
    var cap = b.captive === "ok" ? '<span class="if-fo-st is-ok">Passed</span>' : b.captive === "captive" ? '<span class="if-fo-st is-warn">Sign-in page found</span>' :
      b.captive ? '<span class="muted">No answer yet</span>' : '<span class="muted">Not checked yet</span>';
    h += '<div class="if-facts">' + fact("Port", portHTML(src.device)) + fact("Connection", conn) +
      fact("Status", f.configured ? foStatusHTML(f) : '<span class="muted">Starts when you apply</span>') + fact("Address", addr) +
      (f.configured ? fact("Sign-in page check", cap) : "") + fact("Switching", esc(foTimers(src))) + "</div>";
    if (changed("wan_backup")) h += '<p class="if-sub if-net-note">Your changes to the backup line are waiting: Review changes at the bottom of the page.</p>';
    if ((f.monitor || {}).notes && f.monitor.notes.length && admin) h += '<p class="if-sub if-net-note">Monitor: ' + esc(f.monitor.notes.join(" · ")) + "</p>";
    return h + '<p class="if-sub if-net-note">Nothing is reachable from the internet over the backup line; IPv6 to the internet pauses while it carries the traffic.</p></article>';
  }
  function wanCard() {
    var w = (state.data.topology || {}).wan || {}, P = ppp0();
    var ppp = w.mode === "pppoe";
    var inv = invOf(w.device);
    var ip4 = inv ? ((inv.addresses || []).filter(function (a) { return a.family === "inet"; })[0] || {}).cidr : "";
    var conn = w.mode === "static" ? "Fixed address from the ISP" : ppp ? "PPPoE login" + (w.user ? " as " + esc(w.user) : "") : "Automatic address from the ISP (DHCP)";
    if (ppp && P.message) conn = esc(conn) + ' <span class="if-sub">' + esc(P.message) + "</span>";
    else conn = esc(conn);
    var acts = (toAdmin() ? '<button type="button" class="btn btn-sm" data-go-pane="connection">Change connection type</button>' : "");
    return '<article class="if-net if-net-wan' + (changed("wan") ? " is-edited" : "") + '" data-net="wan">' +
      '<div class="if-net-head">' + roleChip("wan", "WAN") + ' <h3 class="if-net-name">Internet</h3>' + badge("edited", "change not applied") +
      '<span class="toolbar-spacer"></span>' + acts + "</div>" +
      '<div class="if-facts">' + fact("Port", portHTML(ppp ? w.port : w.device)) + fact("Connection", conn) +
      fact("Public address", ip4 ? code(ip4) : '<span class="if-warn">none yet</span>') + fact("IPv6", v6WanHTML()) +
      (fo().configured ? fact("Active line", activeLineHTML()) : "") + "</div>" + accessFoot("wan", "From the internet") + "</article>";
  }
  function vpnCard(v) {
    return '<article class="if-net if-net-vpn is-ro" data-net="' + esc(v.id) + '"><div class="if-net-head">' + roleChip("vpn", "VPN") +
      ' <h3 class="if-net-name">' + esc(v.name || "WireGuard") + '</h3><span class="toolbar-spacer"></span>' +
      '<button type="button" class="btn btn-sm" data-go-view="wireguard">WireGuard page</button></div>' +
      '<div class="if-facts">' + fact("Interface", portHTML(v.device)) + fact("Address", v.address ? code(v.address) : "") + "</div>" +
      '<p class="if-sub if-net-note">Peers, keys and the listen port are managed on the WireGuard page.</p>' + accessFoot(v.id) + "</article>";
  }

  function field(label, inner, cls, hint) {
    return '<label class="if-f' + (cls ? " " + cls : "") + '"><span>' + esc(label) + "</span>" + inner +
      (hint ? '<small class="if-hint">' + esc(hint) + "</small>" : "") + "</label>";
  }
  function inp(k, v, ph, extra) { return '<input type="text" class="if-in" data-k="' + k + '" value="' + esc(v == null ? "" : v) + '" placeholder="' + esc(ph || "") + '" spellcheck="false" autocomplete="off"' + (extra || "") + ">"; }
  function chk(k, v, label) { return '<label class="if-chk"><input type="checkbox" class="tw-check" data-k="' + k + '"' + (v ? " checked" : "") + "> " + esc(label) + "</label>"; }
  function nicOptions(sel, allowNone) {
    var inv = (state.data.inventory || []).filter(function (i) { return i.kind === "ethernet"; });
    var html = allowNone ? '<option value="">— choose a port —</option>' : "";
    var seen = false;
    inv.forEach(function (i) {
      if (i.device === sel) seen = true;
      html += '<option value="' + esc(i.device) + '"' + (i.device === sel ? " selected" : "") + ">" + esc(i.device) +
        " · " + (i.carrier ? "link up" : "no link") + (i.speed_mbit ? " · " + fmtSpeed(i.speed_mbit) : "") + "</option>";
    });
    if (sel && !seen) html += '<option value="' + esc(sel) + '" selected>' + esc(sel) + "</option>";
    return html;
  }
  function v6Field(prefix, n) {
    if (!state.data.ipv6) return chk(prefix + ".ra", n.ra, "IPv6 router advertisements");
    if (v6Manual()) return '<span class="if-v6-locked">Locked: IPv6 runs on your own setup · ' + v6CardLink("see the IPv6 card above") + "</span>";
    var m = (n.ipv6 && n.ipv6.mode) || (n.ra ? "ula" : "off");
    return '<select class="tw-select if-in if-v6" data-k="' + prefix + '.ipv6.mode">' +
      ["pd", "ula", "off"].map(function (k) { return '<option value="' + k + '"' + (k === m ? " selected" : "") + ">" + esc(V6_SHORT[k]) + "</option>"; }).join("") + "</select>";
  }
  // the subnet ID, only for "Delegated + ULA"
  function v6Sid(prefix, n) {
    if (!state.data.ipv6 || v6Manual() || !n.ipv6 || n.ipv6.mode !== "pd") return "";
    return inp(prefix + ".ipv6.subnet_id", n.ipv6.subnet_id, "ID").replace('class="if-in"', 'class="if-in if-v6-sid"');
  }
  // WAN: the prefix size to ask the ISP for (Connection type tab)
  function v6WanField(w) {
    var s = v6();
    if (!state.data.ipv6 || !s.managed || s.managed === "outside") return "";
    var h = w.ipv6_pd_hint == null ? s.hint : +w.ipv6_pd_hint;
    return '<select class="tw-select if-in if-v6-hint" data-k="wan.ipv6_pd_hint"' + (toAdmin() ? "" : " disabled") + ">" +
      [[60, "/60 · 16 networks"], [56, "/56 · 256 networks"], [0, "any size the ISP gives"]].map(function (o) {
        return '<option value="' + o[0] + '"' + (o[0] === h ? " selected" : "") + ">" + o[1] + "</option>";
      }).join("") + "</select>";
  }
  function v6WanNotes() {
    var s = v6();
    return state.data.ipv6 && s.managed === "tuxwall" && (s.notices || []).length ? '<p class="if-sub">' + esc(s.notices.join(" ")) + "</p>" : "";
  }
  function v6NextSid() {
    var d = draft(), used = {};
    [d.lan].concat(d.opt || []).forEach(function (o) { if (o && o.ipv6 && o.ipv6.subnet_id != null) used[parseInt(o.ipv6.subnet_id, 16)] = 1; });
    var k = 1; while (used[k]) k++;
    return k.toString(16);
  }
  // A new network starts with a real, free router address (3.6.4). The form only showed a grey
  // example, which reads as filled in: accepting it saved a network with no address at all.
  function suggestAddress() {
    var used = {}, d = state.data ? draft() : {};
    var note = function (a) { var v = ip4(String(a || "").split("/")[0]); if (v != null && (v >>> 16) === 0xc0a8) used[(v >>> 8) & 255] = 1; };
    [d.lan].concat(d.opt || []).forEach(function (n) { if (n) note(n.address); });
    ((state.data || {}).inventory || []).forEach(function (i) { (i.addresses || []).forEach(function (a) { note(a.cidr); }); });
    for (var pass = 0; pass < 2; pass++)
      for (var x = pass ? 2 : 20; x < 255; x += pass ? 1 : 10) if (!used[x]) return "192.168." + x + ".1/24";
    return "";
  }
  function newOpt(o) {
    o.__k = "new" + (++state.nk);
    if (!o.address) o.address = suggestAddress();
    if (state.data && state.data.ipv6 && !v6Manual()) {
      var lan = v6net("lan");
      o.ipv6 = { mode: lan && lan.ula ? "ula" : "off", subnet_id: v6NextSid() };
      o.ra = o.ipv6.mode !== "off";
    }
    return o;
  }

  function netForm(key, n, prefix, kind, isNew) {
    var f = [];
    var placeholder = kind === "lan" ? "e.g. 192.168.1.1/24" : "e.g. 192.168.20.1/24";
    if (n.vlan != null && kind === "opt") {
      f.push('<div class="if-f-pair">' + field("Shared port", '<select class="tw-select if-in" data-k="' + prefix + '.parent">' + nicOptions(n.parent, false) + "</select>", "",
        "The port that carries tagged traffic to your switch or access point.") +
        field("VLAN ID", inp(prefix + ".vlan", n.vlan, "e.g. 20", ' inputmode="numeric"').replace('class="if-in"', isNew ? 'class="if-in if-ed-focus"' : 'class="if-in"'), "if-f-sm", "1–4094; the switch or access point uses the same number.") + "</div>");
    } else {
      f.push(field("Port", '<select class="tw-select if-in" data-k="' + prefix + '.device">' + nicOptions(n.device, kind !== "lan") + "</select>", "",
        kind === "lan" ? "The port your main switch or devices plug into." : "A port of its own for this network."));
    }
    if (kind !== "lan") f.push(field("Name", inp(prefix + ".name", n.name, "e.g. IoT, Guests").replace('class="if-in"', isNew && n.vlan == null ? 'class="if-in if-ed-focus"' : 'class="if-in"'), "", "Shown on the dashboard and in the access rules."));
    f.push(field("Router address", inp(prefix + ".address", n.address, placeholder), "",
      "The router's own address on this network and its size: /24 fits 254 devices."));
    f.push('<div class="if-f"><span>Addresses for devices</span>' + chk(prefix + ".dhcp", n.dhcp, "Hand out addresses automatically (DHCP)") +
      (n.dhcp ? poolFields(prefix, n) +
        '<small class="if-hint">The range of addresses handed out. Leave both empty and TuxWall picks the range shown in grey. Addresses outside it stay free for devices you set by hand; a fixed address for one device is set under DHCP → Static.</small>'
        : '<small class="if-hint">Off: every device needs an address set by hand.</small>') + "</div>");
    if (n.dhcp) {
      var own = String(n.address || "").split("/")[0];
      f.push('<div class="if-f-pair if-dhcp-pair">' +
        field("DNS servers for devices", inp(prefix + ".dns", n.dns, "This router" + (own ? " (" + own + ")" : ""), ' inputmode="decimal"'), "",
          "Empty: devices ask this router, so the DNS filter and local names work. Other servers, separated by commas, bypass both.") +
        field("Lease time", '<select class="tw-select if-in" data-k="' + prefix + '.lease">' + leaseOptions(n.lease) + "</select>", "",
          "How long a device keeps its address before asking again.") +
        field("Domain name", inp(prefix + ".domain", n.domain, "none"), "",
          "Optional, e.g. lan: devices can then use short names such as printer for printer.lan.") + "</div>");
    }
    if (kind === "opt") {
      f.push(field("Access", '<select class="tw-select if-in" data-preset-new="' + esc(key) + '"><option value="">' +
        (isNew ? "Internet only (IoT): the default" : "Keep the current rules") + "</option>" +
        Object.keys(PRESETS).map(function (p) { return '<option value="' + p + '"' + (n.__preset === p ? " selected" : "") + ">" + esc(PRESETS[p]) + "</option>"; }).join("") +
        "</select>", "", "What this network may reach. Fine-tune it later on Access rules."));
    }
    var sid = v6Sid(prefix, n);
    f.push('<details class="if-adv" data-adv="' + esc(key) + '"' + (state.advOpen[key] ? " open" : "") + "><summary>Advanced: IPv6</summary>" +
      '<div class="if-adv-body"><div class="if-f-pair">' + field("IPv6", v6Field(prefix, n)) + (sid ? field("Subnet ID (hex)", sid, "if-f-sm") : "") + "</div>" +
      (v6Manual() ? "" : '<p class="if-hint">' + esc(V6_HELP) + "</p>") + "</div></details>");
    return '<div class="if-form">' + f.join("") + "</div>";
  }

  var LEASES = [[3600, "1 hour"], [7200, "2 hours"], [14400, "4 hours"], [43200, "12 hours"], [86400, "1 day"], [259200, "3 days"], [604800, "7 days"]];
  function leaseOptions(cur) {
    cur = String(cur || "");
    var known = LEASES.some(function (l) { return String(l[0]) === cur; });
    // no lease time in Kea at all = its built-in 2 hours; a value set elsewhere stays selectable
    return (cur ? "" : '<option value="" selected>Not set (2 hours)</option>') +
      (cur && !known ? '<option value="' + esc(cur) + '" selected>' + esc(cur) + " seconds</option>" : "") +
      LEASES.map(function (l) { return '<option value="' + l[0] + '"' + (String(l[0]) === cur ? " selected" : "") + ">" + l[1] + "</option>"; }).join("");
  }

  // The DHCP range as two fields (3.6.4; it was one free-text "first-last" box that was easy to
  // miss). The record keeps "pool": "first-last"; both empty = TuxWall picks (assign_plan.default_pool,
  // mirrored by poolDefault for the placeholders).
  function ip4s(v) { return [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255].join("."); }
  function poolDefault(address) {
    var a = String(address || "").split("/"), gw = ip4(a[0]), len = +a[1];
    if (gw == null || !(len >= 8 && len <= 30)) return null;
    var mask = (0xffffffff << (32 - len)) >>> 0, net = (gw & mask) >>> 0, bc = (net | (~mask >>> 0)) >>> 0;
    var hosts = bc - net - 1, lo = net + (hosts > 60 ? 20 : 2), hi = bc - 1;
    if (lo <= gw && gw <= hi) { if (gw - lo > hi - gw) hi = gw - 1; else lo = gw + 1; }
    return hi >= lo ? [lo, hi] : null;
  }
  function poolCount(n) {
    var pr = String(n.pool || "").split("-"), lo = ip4(pr[0]), hi = ip4(pr[1]), d = poolDefault(n.address);
    if (!n.pool && d) { lo = d[0]; hi = d[1]; }
    if (lo == null || hi == null) return n.pool ? "Enter the first and the last address." : "";
    if (hi < lo) return "The last address is before the first.";
    return (hi - lo + 1) + " address" + (hi === lo ? "" : "es") + (n.pool ? "" : " (automatic)");
  }
  function poolFields(prefix, n) {
    var pr = String(n.pool || "").split("-"), d = poolDefault(n.address);
    var one = function (i, label) {
      return '<label class="if-pool-f"><span>' + label + '</span><input class="if-in" type="text" data-pool="' + esc(prefix) + '" data-part="' + i + '" value="' + esc((pr[i] || "").trim()) +
        '" placeholder="' + esc(d ? ip4s(d[i]) : "automatic") + '" spellcheck="false" autocomplete="off" inputmode="decimal"></label>';
    };
    return '<div class="if-pool" data-pool-box="' + esc(prefix) + '">' + one(0, "First address") + one(1, "Last address") +
      '<span class="if-pool-n" aria-live="polite">' + esc(poolCount(n)) + "</span></div>";
  }
  function poolInput(el) {
    var prefix = el.getAttribute("data-pool"), box = el.closest(".if-pool");
    var parts = prefix.split("."), n = draft()[parts[0]];
    if (parts.length > 1 && n) n = n[+parts[1]];
    if (!n || !box) return;
    var v = [].map.call(box.querySelectorAll("[data-pool]"), function (i) { return i.value.trim(); });
    n.pool = v[0] || v[1] ? v[0] + "-" + v[1] : "";
    var c = box.querySelector(".if-pool-n"); if (c) c.textContent = poolCount(n);
    touched();
  }
  function poolRefresh(prefix, clear) {
    var box = $('[data-pool-box="' + prefix + '"]');
    if (!box) return;
    var parts = prefix.split("."), n = draft()[parts[0]];
    if (parts.length > 1 && n) n = n[+parts[1]];
    if (!n) return;
    var d = poolDefault(n.address);
    [].forEach.call(box.querySelectorAll("[data-pool]"), function (i, k) { if (clear) i.value = ""; i.placeholder = d ? ip4s(d[k]) : "automatic"; });
    var c = box.querySelector(".if-pool-n"); if (c) c.textContent = poolCount(n);
  }

  function netCard(key) {
    var live = networksById()[key] || null;
    var dn = draftNet(key);
    var isNew = !live, admin = toAdmin();
    var kind = key === "lan" ? "lan" : "opt";
    var n = (dn && dn.o) || live;
    if (!n) return "";
    var lab = key === "lan" ? "LAN" : isNew ? "NEW" : String(key).toUpperCase();
    if (state.draft && live && !dn) {   // removed in the draft
      return '<article class="if-net is-removed" data-net="' + esc(key) + '"><div class="if-net-head">' + roleChip(kind === "lan" ? "lan" : key, lab) +
        ' <h3 class="if-net-name">' + esc(live.name || lab) + "</h3>" + badge("rm", "will be removed") + '<span class="toolbar-spacer"></span>' +
        '<button type="button" class="btn btn-sm" data-net-undo="' + esc(key) + '">Keep it</button></div>' +
        '<p class="if-sub if-net-note">Removed in your unsaved changes: its address, DHCP range and access rules go when you apply.</p></article>';
    }
    var editing = admin && (state.editing[key] || isNew);
    var name = n.name && n.name !== lab ? n.name : (kind === "lan" ? "Main network" : isNew ? "New network" : "");
    var acts = "";
    if (admin && !editing) acts += '<button type="button" class="btn btn-sm" data-net-edit="' + esc(key) + '">Edit</button>';
    var h = '<article class="if-net if-net-' + kind + (editing ? " is-editing" : "") + (isNew ? " is-new" : "") + (changed(key) ? " is-edited" : "") +
      '" data-net="' + esc(key) + '"><div class="if-net-head">' + roleChip(kind === "lan" ? "lan" : (live ? key : "opt"), lab) +
      ' <h3 class="if-net-name">' + esc(name) + "</h3>" + (isNew ? badge("new", "new · not applied") : badge("edited", "changes not applied")) +
      '<span class="toolbar-spacer"></span>' + acts + "</div>";
    if (editing) {
      h += netForm(key, n, dn ? dn.prefix : "", kind, isNew);
      h += '<div class="if-form-foot">' + (kind === "opt" ? '<button type="button" class="btn btn-sm btn-danger" data-net-rm="' + esc(key) + '">' + (isNew ? "Discard this network" : "Remove network") + "</button>" : "") +
        '<span class="toolbar-spacer"></span>' + (!isNew ? '<button type="button" class="btn btn-sm if-revert" data-net-revert="' + esc(key) + '">Undo changes</button>' : "") +
        (isNew ? "" : '<button type="button" class="btn btn-sm btn-primary" data-net-done="' + esc(key) + '">Done</button>') + "</div>";
      return h + "</article>";
    }
    var src = live || n;
    h += '<div class="if-facts">' + fact("Port", portHTML(src.device, src.parent, src.vlan)) +
      fact("Address", src.address ? code(src.address) : '<span class="if-warn">none</span>') +
      fact("DHCP", dhcpHTML(key, src, !!live)) + fact("IPv6", v6HTML(key, src)) + fact("WiFi", wifiHTML(key)) + "</div>";
    if (changed(key)) h += '<p class="if-sub if-net-note">Your changes to this network are waiting: Review changes at the bottom of the page.</p>';
    return h + accessFoot(key) + "</article>";
  }

  function renderNets() {
    var box = $("#if-nets");
    if (!box || !state.data) return;
    var t = state.data.topology || {};
    var cards = [wanCard(), backupCard(), netCard("lan")];
    var ids = (t.opt || []).map(function (o) { return o.id; });
    ids.forEach(function (id) { cards.push(netCard(id)); });
    if (state.draft) state.draft.opt.forEach(function (o) { if (ids.indexOf(o.id) < 0) cards.push(netCard(netKey(o))); });
    (t.vpn || []).forEach(function (v) { cards.push(vpnCard(v)); });
    box.innerHTML = cards.join("");
    renderFree(); renderAdd();
    if (state.focusKey) {
      var card = $('[data-net="' + state.focusKey + '"]');
      state.focusKey = "";
      if (card) {
        card.scrollIntoView({ block: "center", behavior: "smooth" });
        var el = $(".if-ed-focus", card) || $("input.if-in, select.if-in", card);
        if (el) el.focus({ preventScroll: true });
      }
    }
  }
  function markEdited() {
    $$("[data-net]").forEach(function (c) {
      var k = c.getAttribute("data-net");
      if (!c.classList.contains("is-new")) c.classList.toggle("is-edited", changed(k));
    });
  }

  function usedDevs() {
    var used = {}, t = state.data.topology || {};
    var d = state.draft || { wan: t.wan, lan: t.lan, opt: t.opt || [], wan_backup: t.wan_backup || [] };
    [d.wan, d.lan].concat(d.opt || [], d.wan_backup || []).forEach(function (n) {
      if (n) [n.device, n.port, n.parent].forEach(function (x) { if (x) used[x] = 1; });
    });
    return used;
  }
  function freePorts() {
    var u = usedDevs();
    return (state.data.inventory || []).filter(function (i) { return i.kind === "ethernet" && !u[i.device]; });
  }
  function renderFree() {
    var box = $("#if-free");
    if (!box) return;
    var list = freePorts();
    box.hidden = !list.length;
    if (!list.length) { box.innerHTML = ""; return; }
    box.innerHTML = '<div class="card-head"><h2>Ports not in use</h2></div>' +
      '<p class="if-sub">These ports have no network. Give one a network of its own, for example to keep guests or smart-home devices apart.</p>' +
      '<div class="if-free-list">' + list.map(function (i) {
        var addrs = (i.addresses || []).filter(function (a) { return a.scope !== "link"; }).map(function (a) { return code(a.cidr); }).join(" ");
        return '<div class="if-free-row"><div class="if-free-main"><strong class="if-dev">' + esc(i.device) + "</strong> · " + linkHTML(i) +
          (i.speed_mbit ? " · " + esc(fmtSpeed(i.speed_mbit)) : "") + '<div class="if-sub if-mono">' + esc([i.mac, i.driver].filter(Boolean).join(" · ")) + (addrs ? " · " + addrs : "") + "</div></div>" +
          (toAdmin() ? '<button type="button" class="btn btn-sm" data-free-use="' + esc(i.device) + '">Use for a new network</button>' : "") + "</div>";
      }).join("") + "</div>";
  }
  function apLine() {
    var d = state.vlans, st = d && (d.aps || {}).status;
    if (st !== "ok" && st !== "pending") return "";
    return '<span class="if-ap-line"><span class="if-vl-apstat" data-state="' + esc(st) + '">' + apStatus(d) + "</span> " +
      '<button type="button" class="if-linkbtn" id="if-vl-aps">Re-check access points</button></span>';
  }
  function renderAdd() {
    var box = $("#if-net-add");
    if (!box || !state.data) return;
    if (!toAdmin()) { box.innerHTML = '<div class="if-add-row"><span class="toolbar-spacer"></span>' + apLine() + "</div>"; return; }
    if (!state.addOpen) {
      var d0 = state.draft || state.data.topology || {};
      var canBk = !(d0.wan_backup || []).length && freePorts().length;
      box.innerHTML = '<div class="if-add-row"><button type="button" class="btn btn-sm" id="if-add-net">Add network</button>' +
        (canBk ? '<button type="button" class="btn btn-sm" id="if-add-backup">Add backup internet line</button>' : "") +
        '<span class="toolbar-spacer"></span>' + apLine() + "</div>";
      return;
    }
    var free = freePorts();
    box.innerHTML = '<div class="if-add-choose"><h3>Where should the new network live?</h3><div class="if-add-opts">' +
      '<button type="button" class="if-add-opt" id="if-add-opt"' + (free.length ? "" : " disabled") + "><strong>On a port of its own</strong>" +
      '<span class="if-sub">' + (free.length ? "Uses a free port (" + esc(free.map(function (i) { return i.device; }).join(", ")) + "). The simplest choice: plug a switch or access point into it."
        : "No free port: every port already carries a network. Use a VLAN instead.") + "</span></button>" +
      '<button type="button" class="if-add-opt" id="if-add-vlan"><strong>As a VLAN on a shared port</strong>' +
      '<span class="if-sub">Tagged traffic on a port that already carries a network. Needs a switch or access point that understands VLANs.</span></button></div>' +
      '<button type="button" class="btn btn-sm" id="if-add-cancel">Cancel</button></div>';
  }
  function apStatus(d) {
    var a = d.aps || {};
    var when = a.at ? " · checked " + new Date(a.at * 1000).toLocaleTimeString() : "";
    switch (a.status) {
      case "ok":
        return "WiFi: " + a.count + " access point" + (a.count === 1 ? "" : "s") + " via the OpenWrt plugin" + when +
          (a.vlan_list ? "" : " · SSIDs are matched by their OpenWrt network name (the APs report no switch VLANs)") +
          (a.error ? ' · <span class="if-warn">' + esc(a.error) + "</span>" : "");
      case "pending": return '<span class="muted">Checking the access points…</span>';
      case "absent": return '<span class="muted">OpenWrt plugin not installed: SSIDs per VLAN are not shown.</span>';
      case "disabled": return '<span class="muted">OpenWrt plugin is disabled: SSIDs per VLAN are not shown.</span>';
      case "unconfigured": return '<span class="muted">OpenWrt plugin has no access points configured.</span>';
      default: return '<span class="if-warn">Access points could not be checked' + (a.error ? ": " + esc(a.error) : "") + "</span>" + when;
    }
  }
  // VLANs on the router that are not in the record, rules left from the former VLANs page, AP errors
  function renderAttn() {
    var box = $("#if-attn"), d = state.vlans;
    if (!box) return;
    var items = [], admin = toAdmin();
    if (d) {
      (d.vlans || []).filter(function (v) { return !v.managed; }).forEach(function (v) {
        items.push("<li><strong>VLAN " + esc(v.vlan) + " on " + esc(v.parent || "?") + "</strong> (" + code(v.device) + ") exists on the router but not in TuxWall's record, " +
          "so it has no access rules here." + (admin ? ' <button type="button" class="btn btn-sm" data-vl-adopt="' + esc(v.device) + '">Add to record</button>' : "") + "</li>");
      });
      (d.legacy_policies || []).forEach(function (x) {
        items.push("<li>Rule " + code(x.rule || x.src + " → " + x.dst) + " from the former VLANs page (<code>/etc/tuxwall/vlans.json</code>)" +
          (x.cell ? ": the Access rules cell " + esc(x.cell[0]) + " → " + esc(x.cell[1]) + " shows it" : ' <span class="if-warn">(no matching networks)</span>') + ". " +
          "Remove deletes its ufw rule now; new rules belong in Access rules or Firewall." +
          (x.id && admin ? ' <button type="button" class="btn btn-sm btn-danger" data-vl-legacy-rm="' + esc(x.id) + '" data-rule="' + esc(x.rule || "") + '">Remove</button>' : "") + "</li>");
      });
      var st = (d.aps || {}).status;
      if (st && ["ok", "pending", "absent", "disabled", "unconfigured"].indexOf(st) < 0) {
        items.push("<li>" + apStatus(d) + ' <button type="button" class="btn btn-sm" id="if-vl-aps">Check again</button></li>');
      }
    }
    box.hidden = !items.length;
    box.innerHTML = items.length ? '<div class="card-head"><h2>Needs attention</h2></div><ul class="if-attn-list">' + items.join("") + "</ul>" : "";
  }

  /* ------------------------------------------------------------ Diagnostics tab (services bound to each network) */
  function list(items) {
    if (!items.length) return '<span class="muted">none</span>';
    var li = function (a) { return a.map(function (x) { return "<li>" + x + "</li>"; }).join(""); };
    if (items.length <= 6) return '<ul class="if-list">' + li(items) + "</ul>";
    return '<ul class="if-list">' + li(items.slice(0, 5)) + '</ul><details class="if-more"><summary>' +
      (items.length - 5) + ' more</summary><ul class="if-list">' + li(items.slice(5)) + "</ul></details>";
  }
  function svcRow(name, ok, body, tip) {
    return '<div class="if-svc"' + (tip ? ' title="' + esc(tip) + '"' : "") + '><div class="if-svc-name"><span class="if-dot ' + (ok ? "on" : "off") + '"></span>' + esc(name) + '</div><div class="if-svc-body">' + body + "</div></div>";
  }
  function renderServices() {
    var b = state.data.bindings || {};
    var nets = (state.data.networks || []).slice();
    nets.unshift({ id: "wan", role: "wan", name: "WAN / Internet", device: (state.data.topology.wan || {}).device });
    ((state.data.topology || {}).wan_backup || []).forEach(function (bk, k) {
      nets.splice(1 + k, 0, { id: k ? "wan_backup" + (k + 1) : "wan_backup", role: "wan_backup", name: bk.label || "Backup internet", device: bk.device, backup: true });
    });
    $("#if-services").innerHTML = nets.map(function (n) {
      var x = b[n.id] || {};
      if (n.backup) {
        var bx = [];
        bx.push(svcRow("Firewall (ufw)", (x.ufw || []).length > 0, list((x.ufw || []).map(function (r) { return "<code>" + esc(r) + "</code>"; }))));
        bx.push(svcRow("NAT", (x.nat || []).length > 0, list((x.nat || []).map(function (r) { return "<code>" + esc(r) + "</code>"; }))));
        bx.push(svcRow("DHCP (Kea)", !(x.kea || {}).listening, (x.kea || {}).listening ? '<span class="if-warn">Kea listens on a WAN</span>' : "never served"));
        if (x.avahi) bx.push(svcRow("mDNS (Avahi)", x.avahi === "denied", esc(x.avahi)));
        bx.push(svcRow("Failover monitor", (fo().monitor || {}).fresh, esc(((fo().monitor || {}).active || "unknown")) + " · tuxwall-wanmon"));
        return '<div class="card if-svc-card" data-svc="' + esc(n.id) + '"><div class="card-head"><h2>' + roleChip("wan_backup", "BACKUP") + " " + esc(n.name) +
          ' <span class="if-sub">' + esc(n.device || "") + "</span></h2></div>" + '<div class="if-svc-grid">' + bx.join("") + "</div></div>";
      }
      var rows = [];
      var kea = x.kea || {};
      if (n.role !== "wan" || (kea.subnets || []).length) {
        rows.push(svcRow("DHCP (Kea)", kea.listening && (kea.subnets || []).length,
          (kea.subnets || []).length ? list(kea.subnets.map(function (s) {
            return "<code>" + esc(s.subnet) + "</code> pool " + esc((s.pools || []).join(", ") || "—") + " · " + esc(s.reservations) + " reservations" + (kea.listening ? "" : ' <span class="if-warn">not listening</span>');
          })) : '<span class="muted">no subnet</span>'));
      }
      if (n.role !== "wan" && n.role !== "vpn") {
        var ra = x.radvd || {}, x6 = v6net(n.id), g6 = (x6 && x6.prefixes) || [];
        rows.push(svcRow("IPv6 RA (radvd)", ra.enabled, (ra.enabled ? list(ra.prefixes.map(function (p) {
          return "<code>" + esc(p) + "</code>" + (p === "::/64" ? " → " + (g6.length ? g6.map(function (q) { return "<code>" + esc(q) + "</code>"; }).join(" ") : '<span class="muted">no delegated /64 yet</span>') : "");
        })) : '<span class="muted">off</span>'), x6 ? v6Tip(x6) : ""));
      }
      if (n.role !== "wan") {
        var ub = x.unbound || {};
        var acl = (ub.access || []).map(function (a) { return "<code>" + esc(a.net) + "</code> " + esc(a.action) + ' <span class="if-sub">' + esc(a.file) + "</span>"; });
        var ifs = (ub.interfaces || []).map(function (a) { return "listens on <code>" + esc(a.addr) + "</code>"; });
        rows.push(svcRow("DNS (Unbound)", acl.length > 0, list(ifs.concat(acl))));
      }
      rows.push(svcRow("Firewall (ufw)", (x.ufw || []).length > 0, list((x.ufw || []).map(function (r) { return "<code>" + esc(r) + "</code>"; }))));
      if ((x.nat || []).length || n.role === "wan") rows.push(svcRow("NAT", (x.nat || []).length > 0, list((x.nat || []).map(function (r) { return "<code>" + esc(r) + "</code>"; }))));
      var su = x.suricata || {};
      rows.push(svcRow("Suricata", su.af_packet || (su.home_net || []).length, (su.af_packet ? "captures (af-packet)" : '<span class="muted">not captured</span>') + ((su.home_net || []).length ? " · in HOME_NET" : "")));
      if (x.avahi) rows.push(svcRow("mDNS (Avahi)", x.avahi === "allowed", esc(x.avahi)));
      if (n.role === "wan") {
        var sq = x.sqm || {};
        rows.push(svcRow("SQM (CAKE)", sq.matches, sq.wan ? "sqm.conf WAN=<code>" + esc(sq.wan) + "</code>" + (sq.matches ? "" : ' <span class="if-warn">differs from the WAN role</span>') : '<span class="muted">not configured</span>'));
        var hp = x.honeypot || {};
        rows.push(svcRow("Honeypot / canary", hp.enabled || x.canary_rules > 0,
          (hp.enabled ? "honeypot on ports " + esc((hp.ports || []).join(", ")) : "honeypot off") + " · " + esc(x.canary_rules || 0) + " canary rules"));
        if (x.nat_dropin) rows.push(svcRow("NAT override", true, "TUXWALL_WAN_IFACE=<code>" + esc(x.nat_dropin) + "</code>"));
      }
      if (n.role === "vpn" && x.wireguard) {
        rows.push(svcRow("WireGuard", true, "Address <code>" + esc(x.wireguard.address || "—") + "</code> · port " + esc(x.wireguard.listenport || "—")));
      }
      var lab = n.role === "wan" ? "WAN" : n.role === "lan" ? "LAN" : n.role === "vpn" ? "VPN" : (n.id || "").toUpperCase();
      return '<div class="card if-svc-card" data-svc="' + esc(n.id) + '"><div class="card-head"><h2>' + roleChip(n.role === "opt" ? n.id : n.role, lab) + " " + esc(n.name || "") +
        ' <span class="if-sub">' + esc(n.device || "") + (n.subnet ? " · " + esc(n.subnet) : "") + "</span></h2></div>" +
        '<div class="if-svc-grid">' + rows.join("") + "</div></div>";
    }).join("");
  }

  /* ------------------------------------------------------------ Access rules tab (policy matrix) */
  function renderPolicy() {
    var p = state.policy;
    if (!p) return;
    var cols = p.columns || [], rows = p.rows || [];
    var head = '<tr><th class="if-mx-corner">From ↓ / To →</th>' + cols.map(function (c) {
      return '<th scope="col"><span class="if-mx-col">' + esc(c.id === "gw" ? "Router" : c.name) + '</span><span class="if-sub">' + esc(c.device || (c.id === "gw" ? "DNS, DHCP, dashboard" : "")) + "</span></th>";
    }).join("") + "</tr>";
    var body = rows.map(function (r) {
      return '<tr><th scope="row"><span class="if-mx-col">' + esc(r.name) + '</span><span class="if-sub">' + esc(r.device) + "</span></th>" +
        cols.map(function (c) {
          var cell = (p.cells[r.id] || {})[c.id] || {};
          var ed = (state.pedits[r.id] || {})[c.id];
          var st = ed || cell.state || "block";
          var extra = (cell.exceptions || []).length ? ' <span class="if-mx-exc" title="exceptions">+' + cell.exceptions.length + "</span>" : "";
          var v6 = cell.v6 ? '<span class="if-mx-v6">v6: ' + esc(STATE_LABEL[cell.v6] || cell.v6) + "</span>" : "";
          var ports = st === "custom" && cell.ports ? '<span class="if-mx-ports">' + esc(cell.ports.slice(0, 4).join(" ")) + (cell.ports.length > 4 ? " …" : "") + "</span>" : "";
          if (st === "self") return '<td role="gridcell" class="if-mx-self" aria-label="same network">—</td>';
          if (ed) { extra = ' <span class="if-mx-exc" title="was: ' + esc(STATE_LABEL[cell.state] || cell.state) + '">edited</span>'; ports = ""; v6 = ""; }
          return '<td role="gridcell" tabindex="0" aria-selected="false" class="if-mx-cell st-' + esc(st) + (ed ? " edited" : "") + (cell.source === "iptables" ? " raw" : "") + '" data-r="' + esc(r.id) + '" data-c="' + esc(c.id) + '">' +
            '<span class="if-mx-label">' + esc(STATE_LABEL[st] || st) + extra + "</span>" + ports + v6 + "</td>";
        }).join("") + "</tr>";
    }).join("");
    $("#if-matrix").innerHTML = "<table class=\"if-mx\" role=\"grid\" aria-label=\"Traffic policy between networks\"><thead>" + head + "</thead><tbody>" + body + "</tbody></table>";
    $("#if-mx-notes").innerHTML = (p.notes || []).map(function (n) { return "<li>" + esc(n) + "</li>"; }).join("") +
      "<li>Default policies: input " + esc((p.defaults || {}).input || "?") + ", forward " + esc((p.defaults || {}).forward || "?") + ". Replies to allowed connections always pass.</li>";
    $("#if-matrix").classList.toggle("editing", state.pmEdit);
    showCell(state.sel);
  }
  function showCell(sel) {
    var box = $("#if-mx-detail");
    if (!sel || !state.policy) { box.innerHTML = '<span class="muted">Select a cell to see the rules that decide it.</span>'; return; }
    var p = state.policy, cell = (p.cells[sel.r] || {})[sel.c];
    if (!cell) return;
    var rn = (p.rows.filter(function (x) { return x.id === sel.r; })[0] || {}).name;
    var cn = (p.columns.filter(function (x) { return x.id === sel.c; })[0] || {}).name;
    $$(".if-mx-cell").forEach(function (b) {
      var on = b.dataset.r === sel.r && b.dataset.c === sel.c;
      b.classList.toggle("sel", on);
      b.setAttribute("aria-selected", on ? "true" : "false");
    });
    var codes = function (a) { return a.map(function (x) { return "<li><code>" + esc(x) + "</code></li>"; }).join(""); };
    box.innerHTML = "<h3>" + esc(rn) + " → " + esc(cn) + ': <span class="if-mx-state st-' + esc(cell.state) + '">' + esc(STATE_LABEL[cell.state] || cell.state) + "</span></h3>" +
      "<div class=\"if-sub\">Decided by" + (cell.default ? " the default policy" : "") + ":</div><ul class=\"if-list\">" + codes(cell.rules || []) + "</ul>" +
      ((cell.exceptions || []).length ? '<div class="if-sub">Narrower rules (checked first):</div><ul class="if-list">' + codes(cell.exceptions) + "</ul>" : "") +
      (cell.v6 ? '<div class="if-sub">IPv6: ' + esc(STATE_LABEL[cell.v6] || cell.v6) + "</div><ul class=\"if-list\">" + codes(cell.v6_rules || []) + "</ul>" : "") +
      ((cell.legacy || []).length ? '<div class="if-sub">From the former VLANs page (source: <code>/etc/tuxwall/vlans.json</code>; remove it under Needs attention on the Networks tab):</div><ul class="if-list">' +
        cell.legacy.map(function (lp) { return "<li>policy <code>" + esc(lp.id) + "</code> " + esc(lp.policy) + " · <code>" + esc(lp.rule) + "</code></li>"; }).join("") + "</ul>" : "") +
      (state.pmEdit ? cellEditor(sel, cell, rn, cn) : "");
  }
  var CELL_CHOICES = { fwd: ["allow", "block", "established"], gw: ["allow", "dns_dhcp", "block"] };
  function cellEditor(sel, cell, rn, cn) {
    if (sel.r === "wan") return '<p class="if-sub if-pm-ro">Traffic from the internet is managed on the Firewall and Port forwarding pages.</p>';
    var kind = sel.c === "gw" ? "gw" : "fwd";
    var cur = (state.pedits[sel.r] || {})[sel.c] || cell.state;
    var h = '<div class="if-pm-edit"><label class="if-f"><span>Set ' + esc(rn) + " → " + esc(cn) + "</span>" +
      '<select class="tw-select if-in" id="if-cell-sel">' + CELL_CHOICES[kind].map(function (s) {
        return '<option value="' + s + '"' + (s === cur ? " selected" : "") + ">" + esc(STATE_LABEL[s]) + "</option>";
      }).join("") + (CELL_CHOICES[kind].indexOf(cur) < 0 ? '<option value="" selected>' + esc(STATE_LABEL[cur] || cur) + " (current)</option>" : "") + "</select></label>";
    if ((state.pedits[sel.r] || {})[sel.c]) h += '<button type="button" class="btn btn-sm" id="if-cell-undo">Undo this cell</button>';
    h += "</div>";
    if (cell.source === "iptables") {
      h += '<p class="if-warnline">This cell is opened by a raw iptables rule (<code>FORWARD -i/-o wg0 ACCEPT</code>) that bypasses ufw. ' +
        "Changing it makes the plan replace those raw rules with tagged ufw rules; existing ufw deny rules for the VPN then take effect. Nothing changes until Apply.</p>";
    }
    if (kind === "fwd") h += '<p class="if-sub">“Return only” blocks new connections in this direction; replies to connections opened from the other side still pass (same as Block for ufw).</p>';
    return h;
  }
  function renderPolicyBar() {
    var bar = $("#if-pm-bar");
    if (!bar || !state.policy) return;
    if (!toAdmin()) { bar.innerHTML = ""; return; }
    var n = peditCount();
    var nets = (state.policy.rows || []).filter(function (r) { return r.id !== "wan"; });
    bar.innerHTML = '<button type="button" class="btn btn-sm" id="if-pm-toggle" aria-pressed="' + state.pmEdit + '">' + (state.pmEdit ? "Done editing" : "Edit rules") + "</button>" +
      (state.pmEdit ? '<span class="if-pm-preset"><span class="if-sub">Give</span><select class="tw-select if-in" id="if-pm-net" aria-label="Network">' + nets.map(function (r) { return '<option value="' + esc(r.id) + '">' + esc(r.name) + "</option>"; }).join("") +
        '</select><span class="if-sub">the preset</span><select class="tw-select if-in" id="if-pm-preset" aria-label="Preset">' + Object.keys(PRESETS).map(function (p) { return '<option value="' + p + '">' + esc(PRESETS[p]) + "</option>"; }).join("") +
        '</select><button type="button" class="btn btn-sm" id="if-pm-apply-preset">Use preset</button></span>' : "") +
      '<span class="toolbar-spacer"></span>' + (n ? '<span class="if-sub">' + n + " rule" + (n > 1 ? "s" : "") + " changed · Review changes at the bottom of the page</span>" :
        state.pmEdit ? '<span class="if-sub">Select a cell to change it.</span>' : "");
  }
  function setCell(r, c, st) {
    var cur = (((state.policy.cells || {})[r] || {})[c] || {}).state;
    state.pedits[r] = state.pedits[r] || {};
    if (!st || st === cur) delete state.pedits[r][c]; else state.pedits[r][c] = st;
    if (!Object.keys(state.pedits[r]).length) delete state.pedits[r];
  }
  function usePreset(zid, preset) {
    var p = PRESET_DEF[preset]; if (!p) return;
    (state.policy.rows || []).forEach(function (z) {
      if (z.id === zid) return;
      if (z.id === "wan") { setCell(zid, "wan", p.wan); return; }
      setCell(zid, z.id, p.out);
      setCell(z.id, zid, z.role === "lan" ? p.in_lan : p["in"]);
    });
    setCell(zid, "gw", p.gw);
  }
  function policyChanged() { renderPolicy(); renderPolicyBar(); renderNets(); touched(); }

  /* ------------------------------------------------------------ Connection type tab (WAN wizard, 3.7.0) */
  // Line type (presets from GET /api/interfaces .pppoe) -> port -> details -> test; "Use these settings"
  // puts them in the draft, then the usual Review changes / Apply / Confirm. The password is write-only:
  // it lives in the draft until the plan is sent and is never shown again.
  var WZ = { init: false };
  function curWan() { return (state.draft ? state.draft.wan : (state.data.topology || {}).wan) || {}; }
  function wzPreset(id) { return (ppp0().presets || []).filter(function (p) { return p.id === id; })[0] || null; }
  function wzEnsure(force) {
    if (WZ.init && !force) return;
    var w = curWan();
    var mode = w.mode || "dhcp";
    var pre = wzPreset(w.preset);
    if (pre && pre.id !== "custom" && pre.mode !== mode) pre = null;
    pre = pre || (ppp0().presets || []).filter(function (p) { return p.mode === mode && p.id !== "custom"; })[0];
    WZ = { init: true, preset: pre ? pre.id : "custom", mode: mode, port: mode === "pppoe" ? w.port : w.device, user: w.user || "", pw: "",
           mtu: (mode === "pppoe" && w.mtu) || ppp0Mtu(), lmtu: mode !== "pppoe" && w.mtu ? String(w.mtu) : "", address: w.address || "", gateway: w.gateway || "", test: null, testing: false, err: "", msg: "" };
  }
  function wzRead() {
    [["#if-wz-user", "user"], ["#if-wz-pw", "pw"], ["#if-wz-mtu", "mtu"], ["#if-wz-lmtu", "lmtu"], ["#if-wz-addr", "address"], ["#if-wz-gw", "gateway"], ["#if-wz-port", "port"]]
      .forEach(function (x) {
        var el = $(x[0]);
        if (!el) return;
        if (x[1] === "pw") { if (el.value) WZ.pw = el.value; }   // re-renders empty the field: keep what was typed
        else WZ[x[1]] = el.value.trim();
      });
  }
  function wzStep(n, title, body) {
    return '<li class="if-wz-step"><span class="if-step-n">' + n + '</span><div class="if-wz-step-body"><h3>' + esc(title) + "</h3>" + body + "</div></li>";
  }
  function wzRender() {
    var body = $("#if-wz-body"), act = $("#if-wz-actions");
    if (!body || !state.data) return;
    if (!toAdmin()) {
      body.innerHTML = '<p class="if-sub">An administrator can change how the router connects to the internet.</p>';
      act.innerHTML = "";
      return;
    }
    var P = ppp0(), pre = wzPreset(WZ.preset), s = [];
    var types = (P.presets || []).map(function (p) {
      var on = p.id === WZ.preset;
      return '<label class="if-wz-type' + (on ? " on" : "") + '"><input type="radio" name="if-wz-preset" value="' + esc(p.id) + '"' + (on ? " checked" : "") + ">" +
        "<span><strong>" + esc(p.label) + "</strong>" + (p.hint ? '<span class="if-sub">' + esc(p.hint) + "</span>" : "") + "</span></label>";
    }).join("");
    s.push(wzStep(1, "What kind of internet line do you have?", '<div class="if-wz-types" role="radiogroup" aria-label="Line type">' + types + "</div>"));
    s.push(wzStep(2, "Which port is the " + (WZ.mode === "pppoe" ? "modem or ONT" : "modem, ONT or ISP router") + " plugged into?",
      field("Port", '<select class="tw-select if-in" id="if-wz-port">' + nicOptions(WZ.port, false) + "</select>", "if-f-mid",
        "The port with the cable from your modem, ONT or the ISP's router.")));
    var d = [];
    if (WZ.preset === "custom" || !pre) {
      d.push(field("How does the line get its address?", '<select class="tw-select if-in" id="if-wz-mode">' + [["dhcp", "Automatically (DHCP client)"], ["static", "A fixed address from the ISP"], ["pppoe", "A PPPoE login"]]
        .map(function (o) { return '<option value="' + o[0] + '"' + (WZ.mode === o[0] ? " selected" : "") + ">" + o[1] + "</option>"; }).join("") + "</select>", "if-f-mid"));
    }
    if (WZ.mode === "pppoe") {
      if (P.available === false) d.push('<p class="if-warn">PPPoE needs the ppp package. Install it while this connection still works: <code>sudo apt install ppp</code></p>');
      var w = curWan();
      var keep = (P.active && P.password_set && WZ.user === (((state.data.topology || {}).wan || {}).user || "")) || (w.password && WZ.user === (w.user || ""));
      d.push('<div class="if-wz-grid">' +
        field("User name", '<input type="text" class="if-in" id="if-wz-user" value="' + esc(WZ.user) + '" spellcheck="false" autocomplete="off" placeholder="name@isp">', "", "From your ISP's letter or account page.") +
        field("Password", '<input type="password" class="if-in" id="if-wz-pw" value="" autocomplete="new-password" placeholder="' +
          (WZ.pw ? "entered (hidden)" : keep ? "unchanged: leave it empty to keep it" : "from the ISP") + '">') +
        field("MTU", '<input type="number" class="if-in" id="if-wz-mtu" value="' + esc(WZ.mtu) + '" min="' + (P.mtu_min || 1280) + '" max="' + (P.mtu_max || 1500) + '">', "",
          "1492 suits most PPPoE lines; 1500 only if the ISP supports it (RFC 4638).") + "</div>");
    } else if (WZ.mode === "static") {
      d.push('<div class="if-wz-grid">' + field("Address / prefix", '<input type="text" class="if-in" id="if-wz-addr" value="' + esc(WZ.address) + '" placeholder="203.0.113.2/24" spellcheck="false" autocomplete="off">', "",
        "The address and size the ISP gave you.") +
        field("Gateway", '<input type="text" class="if-in" id="if-wz-gw" value="' + esc(WZ.gateway) + '" placeholder="203.0.113.1" spellcheck="false" autocomplete="off">', "",
          "The ISP's side of the line.") + lineMtuField() + "</div>");
    } else {
      d.push('<p class="if-sub">Nothing you have to fill in: the modem or the ISP hands the router its address automatically.</p><div class="if-wz-grid">' + lineMtuField() + "</div>");
    }
    s.push(wzStep(3, WZ.mode === "pppoe" ? "Your login from the ISP" : WZ.mode === "static" ? "The address from your ISP" : "Details", d.join("")));
    if (WZ.mode === "pppoe") {
      var t = WZ.test;
      s.push(wzStep(4, "Test the line (optional)", '<p class="if-wz-test"><button type="button" class="btn btn-sm" id="if-wz-test"' + (WZ.testing || P.available === false ? " disabled" : "") + ">" +
        (WZ.testing ? "Testing…" : "Test line") + '</button> <span class="if-sub">' + (WZ.testing ? "Asking for a PPPoE server on " + esc(WZ.port) + " (a few seconds; the current connection keeps working)" :
          t ? esc(t.message || t.error || "") : "Checks that a PPPoE server answers on this port. No login, nothing changes.") + "</span></p>" +
        (P.active && P.message ? '<p class="if-sub">Now: ' + esc(P.message) + "</p>" : "")));
    }
    body.innerHTML = '<ol class="if-wz-steps">' + s.join("") + "</ol>";
    act.innerHTML = (WZ.err ? '<p class="if-err" role="alert">' + esc(WZ.err) + "</p>" : WZ.msg ? '<p class="if-ok" role="status">' + esc(WZ.msg) + "</p>" : "") +
      '<div class="if-wz-btns"><span class="if-sub">Adds these settings to your unsaved changes. Nothing changes until you review and apply them, and a connection change you do not confirm within 60 s is undone by itself.</span>' +
      '<span class="toolbar-spacer"></span><button type="button" class="btn btn-sm" id="if-wz-reset">Revert to current</button>' +
      '<button type="button" class="btn btn-sm btn-primary" id="if-wz-use"' + (WZ.mode === "pppoe" && P.available === false ? " disabled" : "") + ">Use these settings</button></div>";
  }
  function lineMtuField() {
    return field("MTU (optional)", '<input type="number" class="if-in" id="if-wz-lmtu" value="' + esc(WZ.lmtu || "") + '" min="1280" max="1500" placeholder="1500">', "if-f-sm",
      "Leave it empty unless the ISP or modem names a smaller packet size (some LTE, cable and tunnel lines need 1400 to 1492).");
  }
  function wzField(el) {
    wzRead();
    WZ.err = ""; WZ.msg = "";
    if (el.name === "if-wz-preset") {
      WZ.preset = el.value; var p = wzPreset(el.value);
      if (p && p.mode && p.id !== "custom") WZ.mode = p.mode;
      if (p && p.mtu) WZ.mtu = p.mtu;
      WZ.test = null; wzRender();
    } else if (el.id === "if-wz-mode") { WZ.mode = el.value; wzRender(); }
    else if (el.id === "if-wz-port") { WZ.test = null; wzRender(); }
  }
  function wzTest() {
    wzRead(); WZ.testing = true; WZ.test = null; wzRender();
    postJSON("/api/interfaces/pppoe-test", { port: WZ.port }).then(function (r) { WZ.testing = false; WZ.test = r; wzRender(); })
      .catch(function (e) { WZ.testing = false; WZ.test = { error: "Test failed: " + e.message }; wzRender(); });
  }
  function wzUse() {
    wzRead();
    var w = draft().wan || {}, P = ppp0(), err = "";
    var liveUser = ((state.data.topology || {}).wan || {}).user || "";
    if (!WZ.port) err = "Choose the port.";
    else if (WZ.mode === "pppoe") {
      var keep = (P.active && P.password_set && WZ.user === liveUser) || (w.password && WZ.user === (w.user || ""));
      var mtu = +WZ.mtu;
      if (!WZ.user) err = "Enter the PPPoE user name from your ISP.";
      else if (!WZ.pw && !keep) err = "Enter the PPPoE password from your ISP.";
      else if (!(mtu >= (P.mtu_min || 1280) && mtu <= (P.mtu_max || 1500))) err = "MTU must be " + (P.mtu_min || 1280) + "-" + (P.mtu_max || 1500) + ".";
    } else if (WZ.mode === "static" && (!WZ.address || !WZ.gateway)) err = "Enter the address and the gateway.";
    else if (WZ.lmtu !== "" && WZ.lmtu != null && !(/^\d+$/.test(String(WZ.lmtu)) && +WZ.lmtu >= 1280 && +WZ.lmtu <= 1500)) err = "MTU must be 1280-1500, or empty for the default.";
    if (err) { WZ.err = err; WZ.msg = ""; wzRender(); return; }
    var nw = { mode: WZ.mode, preset: WZ.preset };
    if (WZ.mode === "pppoe") {
      nw.device = P.ifname || "ppp0"; nw.port = WZ.port; nw.user = WZ.user; nw.mtu = +WZ.mtu;
      if (WZ.pw) nw.password = WZ.pw;
      else if (w.password && WZ.user === (w.user || "")) nw.password = w.password;
    } else {
      nw.device = WZ.port;
      if (WZ.mode === "static") { nw.address = WZ.address; nw.gateway = WZ.gateway; }
      if (WZ.lmtu !== "" && WZ.lmtu != null) nw.mtu = +WZ.lmtu;
    }
    if (w.ipv6_pd_hint != null) nw.ipv6_pd_hint = w.ipv6_pd_hint;
    draft().wan = nw;
    WZ.pw = ""; WZ.err = "";
    var pwEl = $("#if-wz-pw"); if (pwEl) pwEl.value = "";
    WZ.msg = changed("wan") ? "Added to your unsaved changes: review and apply them at the bottom of the page." : "These are the settings in use now: nothing to change.";
    renderConn(); renderNets(); touched();
  }
  function renderConn() {
    var box = $("#if-conn-now");
    if (!box || !state.data) return;
    var w = (state.data.topology || {}).wan || {}, P = ppp0(), pre = wzPreset(w.preset);
    var inv = invOf(w.device);
    var ip4 = inv ? ((inv.addresses || []).filter(function (a) { return a.family === "inet"; })[0] || {}).cidr : "";
    var pend = changed("wan");
    box.innerHTML = '<div class="card-head"><h2>In use now</h2></div><div class="if-conn-body">' +
      '<div class="if-conn-main">' + roleChip("wan", "WAN") + " <strong>" + esc(pre && pre.id !== "custom" ? pre.label : w.mode === "pppoe" ? "PPPoE login" : w.mode === "static" ? "Fixed address" : "Automatic address (DHCP)") + "</strong></div>" +
      "<p>" + esc(wanSummary(w)) + (ip4 ? " · public address " + code(ip4) : "") + "</p>" +
      (w.mode === "pppoe" && P.message ? '<p class="if-sub">' + esc(P.message) + "</p>" : "") +
      (pend ? '<div class="if-conn-pending"><strong>Waiting in your unsaved changes:</strong> ' + esc(wanSummary(state.draft.wan)) +
        (toAdmin() ? ' <button type="button" class="btn btn-sm" data-net-revert="wan">Undo</button>' : "") + "</div>" : "") + "</div>";
    if ($("#if-wz-body") && $("#if-wz-body").firstChild) wzRead();
    wzEnsure(); wzRender();
    var v = $("#if-conn-v6"), s = v6();
    if (!v) return;
    v.hidden = !(state.data.ipv6 && s.managed);
    if (v.hidden) return;
    v.innerHTML = '<div class="card-head"><h2>IPv6 from your ISP</h2></div><div class="if-conn-body">' +
      (s.managed === "outside" ? "<p>IPv6 runs on your own hand-made setup, so TuxWall does not ask the ISP for a prefix itself. " + v6CardLink("See the IPv6 card at the top of the page.") + "</p>" :
        field("Prefix size to ask the ISP for", v6WanField(curWan()), "if-f-mid",
          "/60 gives 16 networks, /56 gives 256. Asking for a different size can get you a new prefix from the ISP. Applies with your other changes.") + v6WanNotes()) + "</div>";
  }

  /* ------------------------------------------------------------ one change bar, one review, apply, confirm */
  var STEP_ICON = { netplan: "1", ipv6: "2", kea: "3", radvd: "4", unbound: "5", ufw: "6", nat: "7", avahi: "8", suricata: "9", sqm: "10", failover: "11", honeypot: "12", record: "13" };
  function renderChangeBar() {
    var bar = $("#if-changebar");
    if (!bar) return;
    var items = changeList();
    bar.hidden = !items.length;
    markEdited();
    if (!items.length) { bar.innerHTML = ""; return; }
    bar.innerHTML = '<div class="if-cb-text"><strong>' + items.length + " unsaved change" + (items.length > 1 ? "s" : "") + "</strong>" +
      '<span class="if-sub">' + esc(items.join(" · ")) + ". Nothing changes on the router until you apply.</span></div>" +
      '<span class="toolbar-spacer"></span><button type="button" class="btn btn-sm" id="if-discard">Discard all</button>' +
      '<button type="button" class="btn btn-primary btn-sm" id="if-review">Review changes</button>';
  }
  // any edit makes a shown plan stale: drop it, so Apply always matches what is on screen
  function touched() {
    if (state.plan || state.planning) { state.plan = null; var b = $("#if-plan"); if (b) b.innerHTML = ""; }
    renderChangeBar();
  }
  function planBody() {
    var body = {};
    if (draftDirty()) {
      var d = clone(state.draft);
      var presets = {};
      (d.opt || []).forEach(function (o, k) {
        if (o.__preset) { if (!o.id) o.id = nextOptId(d, k); presets[o.id] = o.__preset; }
        delete o.__preset; delete o.__k;
        if (o.vlan === "" || o.vlan == null) { delete o.vlan; delete o.parent; }
      });
      [d.lan].concat(d.opt || []).forEach(function (o) {
        if (!o) return;
        if (!o.dhcp) { delete o.pool; delete o.dns; delete o.lease; delete o.domain; return; }
        if (typeof o.domain !== "string") delete o.domain;
        // empty range = the automatic one shown in grey (the server would keep Kea's current range)
        var pd = !o.pool && poolDefault(o.address);
        if (pd) o.pool = ip4s(pd[0]) + "-" + ip4s(pd[1]);
        if (typeof o.dns === "string") o.dns = o.dns.split(/[\s,]+/).filter(Boolean);
        else if (!Array.isArray(o.dns)) delete o.dns;      // a network that just got DHCP: the router
        if (/^\d+$/.test(String(o.lease || ""))) o.lease = +o.lease; else delete o.lease;
      });
      (d.wan_backup || []).forEach(function (b) {
        if (b.mode !== "static") { delete b.address; delete b.gateway; }
        ["label", "address", "gateway", "mtu"].forEach(function (k) { if (b[k] === "") delete b[k]; });
        if (/^\d+$/.test(String(b.mtu))) b.mtu = +b.mtu;
        var f = b.failover;
        if (f) {
          ["down_after_s", "up_after_s", "loss_down_pct"].forEach(function (k) { if (f[k] === "" || f[k] == null) delete f[k]; else if (/^\d+$/.test(String(f[k]))) f[k] = +f[k]; });
          if (!Object.keys(f).length) delete b.failover;
        }
      });
      body.topology = d;
      body.presets = presets;
    }
    if (peditCount()) body.policy = clone(state.pedits);
    return body;
  }
  function nextOptId(d, k) {
    var used = {}; (d.opt || []).forEach(function (o) { if (o.id) used[o.id] = 1; });
    var n = 1; while (used["opt" + n]) n++;
    return "opt" + n;
  }
  function review() {
    if (state.planning) return;
    state.planning = true;
    var box = $("#if-plan");
    box.innerHTML = '<div class="card if-plan-card"><span class="muted">Rendering and validating every affected file…</span></div>';
    box.scrollIntoView({ block: "start", behavior: "smooth" });
    postJSON("/api/interfaces/plan", planBody()).then(function (p) {
      state.plan = p;
      renderPlan();
    }).catch(function (e) {
      box.innerHTML = '<div class="card if-plan-card"><p class="if-err">Plan failed: ' + esc(e.message) + "</p></div>";
    }).then(function () { state.planning = false; });
  }
  function renderPlan() {
    var p = state.plan;
    var box = $("#if-plan");
    if (!box) return;
    if (!p) { box.innerHTML = ""; return; }
    var h = ['<div class="card if-plan-card"><div class="card-head"><h2>Review changes</h2><span class="if-plan-sum">' + esc(p.summary || "") + "</span></div>"];
    if (p.ok === false) {
      h.push('<div class="if-plan-errs"><h3>Fix these first</h3><ul>' + (p.errors || [p.error]).map(function (e) { return "<li>" + esc(e) + "</li>"; }).join("") + "</ul></div>");
      box.innerHTML = h.join("") + "</div>";
      return;
    }
    if (!(p.changes || []).length) {
      h.push('<p class="if-plan-none">No changes — the requested setup matches what is running.</p>');
      box.innerHTML = h.join("") + "</div>";
      return;
    }
    if ((p.warnings || []).length) {
      h.push('<div class="if-plan-warn"><h3>Warnings</h3><ul>' + p.warnings.map(function (w) {
        var hot = /you are connected|lose the dashboard|bypass ufw/i.test(w);
        return '<li class="' + (hot ? "hot" : "") + '">' + esc(w) + "</li>";
      }).join("") + "</ul></div>");
    }
    h.push('<ol class="if-steps">' + p.changes.map(function (g) {
      return '<li class="if-step"><div class="if-step-head"><span class="if-step-n">' + esc(STEP_ICON[g.step] || "") + "</span><strong>" + esc(g.title) + "</strong></div>" +
        '<ul class="if-list">' + g.items.map(function (x) { return "<li>" + esc(x) + "</li>"; }).join("") + "</ul>" +
        ((g.files || []).length ? '<div class="if-sub">Files: ' + g.files.map(function (f) { return "<code>" + esc(f) + "</code>"; }).join(" ") + "</div>" : "") +
        ((g.actions || []).length ? '<div class="if-sub">Then: ' + g.actions.map(function (a) { return "<code>" + esc(a) + "</code>"; }).join(" ") + "</div>" : "") + "</li>";
    }).join("") + "</ol>");
    var vals = p.validators || [];
    if (vals.length) {
      h.push('<div class="if-vals"><h3>Checks on the rendered files</h3><ul>' + vals.map(function (v) {
        var st = v.skipped ? "skip" : v.ok ? "ok" : "bad";
        return '<li class="if-val ' + st + '"><span class="if-val-st">' + (st === "ok" ? "passed" : st === "bad" ? "FAILED" : "skipped") + "</span> <code>" + esc(v.tool) + "</code>" +
          (v.output && st !== "ok" ? '<pre class="if-val-out">' + esc(v.output) + "</pre>" : (v.output && /stand-in/.test(v.output) ? ' <span class="if-sub">' + esc(v.output.split("\n")[0]) + "</span>" : "")) + "</li>";
      }).join("") + "</ul></div>");
    }
    h.push('<div class="if-diffs"><h3>File changes in apply order</h3>' + (p.files || []).map(function (f, k) {
      return '<details class="if-diff" data-diff="' + k + '"><summary><code>' + esc(f.path) + '</code> <span class="if-sub">' + esc(f.action) + "</span>" +
        ' <span class="if-add">+' + f.added + '</span> <span class="if-del">−' + f.removed + "</span></summary><div class=\"if-diff-body\"></div></details>";
    }).join("") + "</div>");
    h.push(applyBox(p));
    box.innerHTML = h.join("") + "</div>";
  }
  function applyBox(p) {
    // only when an admin switched Apply off on purpose ("apply_locked": "always", 3.4.2)
    if (p.apply_locked) {
      return '<div class="if-apply"><button type="button" class="btn btn-sm" disabled aria-disabled="true">Apply plan</button>' +
        '<span class="if-sub">' + esc(p.lock_message || "Apply is switched off on this router.") + "</span></div>";
    }
    return '<div class="if-apply">' + (p.lockout ? '<label class="if-chk hot"><input type="checkbox" class="tw-check" id="if-ack"> I understand I may lose this session; it rolls back after 60 s unless confirmed.</label>' : "") +
      '<label class="if-chk"><input type="checkbox" class="tw-check" id="if-after-reboot"> Write files only; take effect after a reboot</label>' +
      '<button type="button" class="btn btn-primary btn-sm" id="if-apply">Apply plan</button></div>';
  }
  function diffHTML(text) {
    return '<pre class="if-diff-pre">' + String(text || "").split("\n").map(function (l) {
      var c = l.slice(0, 3) === "+++" || l.slice(0, 3) === "---" ? "f" : l[0] === "+" ? "a" : l[0] === "-" ? "d" : l.slice(0, 2) === "@@" ? "h" : "";
      return c ? '<span class="dl-' + c + '">' + esc(l) + "</span>" : esc(l);
    }).join("\n") + "</pre>";
  }
  function clearDraft() {
    state.draft = null; state.draftBase = ""; state.base = null; state.pedits = {};
    state.editing = {}; state.addOpen = false; state.plan = null; WZ.init = false;
    var b = $("#if-plan"); if (b) b.innerHTML = "";
  }
  function doApply() {
    var p = state.plan;
    if (!p || p.apply_locked) return;
    var body = planBody();
    body.plan_hash = p.plan_hash;
    body.ack_lockout = !!($("#if-ack") && $("#if-ack").checked);
    body.after_reboot = !!($("#if-after-reboot") && $("#if-after-reboot").checked);
    if (p.lockout && !body.ack_lockout) { setStatus("Tick the session warning first.", true); return; }
    var btn = $("#if-apply"); if (btn) { btn.disabled = true; btn.textContent = "Applying…"; }
    postJSON("/api/interfaces/apply", body).then(function (r) {
      if (r.__status === 423) { state.data.apply_locked = true; p.apply_locked = true; p.lock_message = r.error; setStatus(r.error || "Apply is switched off on this router.", true); renderPlan(); return; }
      if (!r.ok) { setStatus("Apply failed: " + (r.error || r.__status), true); if (btn) { btn.disabled = false; btn.textContent = "Apply plan"; } return; }
      state.pending = { id: r.id, after_reboot: r.after_reboot, until: r.confirm_within_s ? Date.now() + r.confirm_within_s * 1000 : 0 };
      clearDraft();
      render();
      var pb = $("#if-pending"); if (pb) pb.scrollIntoView({ block: "center", behavior: "smooth" });
      setStatus(r.message || "Applied.");
    });
  }
  function renderPending() {
    var box = $("#if-pending");
    if (!box) return;
    if (!state.pending && state.data && (state.data.pending || []).length) {
      var x = state.data.pending[0];
      state.pending = { id: x.id, after_reboot: x.after_reboot, until: x.expires_in ? Date.now() + x.expires_in * 1000 : 0, kind: x.kind, confirmable: x.confirmable !== false };
    }
    var pd = state.pending;
    box.hidden = !pd;
    if (!pd) { box.classList.remove("is-live", "is-urgent"); return; }
    var left = pd.until ? Math.max(0, Math.round((pd.until - Date.now()) / 1000)) : null;
    if (pd.kind === "ipv6-takeover" && !pd.confirmable) { box.classList.remove("is-live", "is-urgent"); box.innerHTML = "<strong>IPv6 take-over: health check running…</strong>"; return; }
    // The confirm prompt must be impossible to miss (first live failover test: it sat at the top of
    // the page in theme colours and the 60 s ran out unnoticed): a fixed panel at the bottom of the
    // window, amber, with a large countdown, a shrinking bar and one obvious button.
    var live = !pd.after_reboot && left != null;
    box.classList.toggle("is-live", live);
    var total = pd.total || (pd.total = Math.max(left || 0, 60));
    if (!live) {
      box.innerHTML = "<strong>" + (pd.after_reboot ? "Written for the next reboot." : pd.kind === "ipv6-takeover" ? "IPv6 take-over applied — confirm to keep it." : "Applied — confirm to keep it.") + "</strong> " +
        (pd.after_reboot ? "" : '<button type="button" class="btn btn-primary btn-sm" id="if-confirm">Keep changes</button> ') +
        '<button type="button" class="btn btn-sm" id="if-rollback">Undo now</button>';
    } else {
      box.innerHTML = '<div class="if-pd-clock" aria-hidden="true"><span class="if-count">' + left + '</span><span class="if-pd-unit">s</span></div>' +
        '<div class="if-pd-text"><strong class="if-pd-title">' + (pd.kind === "ipv6-takeover" ? "IPv6 take-over applied. Keep it?" : "Changes applied. Keep them?") + "</strong>" +
        '<span class="if-pd-sub">Check that the internet still works, then press <b>Keep changes</b>. If you do nothing, the old setup comes back by itself when the time runs out.</span></div>' +
        '<div class="if-pd-btns"><button type="button" class="btn btn-primary" id="if-confirm">Keep changes</button>' +
        '<button type="button" class="btn btn-sm" id="if-rollback">Undo now</button></div>' +
        '<div class="if-pd-bar" aria-hidden="true"><span style="width:' + Math.round(100 * left / total) + '%"></span></div>' +
        '<span class="sr-only" aria-live="assertive">Changes applied. Press Keep changes within ' + left + " seconds or they are undone.</span>";
    }
    if (left != null && !state.tick) {
      state.tick = setInterval(function () {
        var c = $(".if-count", box), bar = $(".if-pd-bar span", box);
        var l = Math.max(0, Math.round((state.pending ? state.pending.until - Date.now() : 0) / 1000));
        if (c) c.textContent = l;
        if (bar && state.pending) bar.style.width = Math.round(100 * l / (state.pending.total || 60)) + "%";
        box.classList.toggle("is-urgent", l <= 15);
        if (!state.pending || l <= 0) { clearInterval(state.tick); state.tick = 0; if (state.pending) { state.pending = null; load(true); } }
      }, 1000);
    }
  }
  function pendingAction(kind) {
    var pd = state.pending; if (!pd) return;
    postJSON("/api/interfaces/" + kind, { id: pd.id }).then(function (r) {
      setStatus(r.ok ? (kind === "confirm" ? "Change kept." : "Rolled back.") : (r.error || "Failed"), !r.ok);
      state.pending = null; if (state.tick) { clearInterval(state.tick); state.tick = 0; }
      load(true);
    });
  }

  /* ------------------------------------------------------------ network actions */
  function showPane(pane) {
    var tab = $('.fw-subtab[data-if-pane="' + pane + '"]');
    if (tab && !tab.classList.contains("active")) tab.click();
    try { if (location.hash.indexOf("#interfaces") === 0) history.replaceState(null, "", "#interfaces/" + pane); } catch (_) { }
  }
  function withData(fn) {
    if (state.data) { fn(); return; }
    setStatus("Loading…");
    var n = 0, t = setInterval(function () { if (state.data) { clearInterval(t); fn(); } else if (++n > 200) clearInterval(t); }, 150);
    load(true);
  }
  function openNet(o) {
    draft().opt.push(o);
    state.editing[netKey(o)] = true;
    state.focusKey = netKey(o);
    state.addOpen = false;
    showPane("networks"); renderNets(); touched();
  }
  function addNet(dev) {
    withData(function () {
      var free = freePorts();
      openNet(newOpt({ name: "", device: dev || (free[0] ? free[0].device : ""), address: "", dhcp: true, ra: false }));
    });
  }
  function vlanAdd(meta) {
    withData(function () {
      var d = draft();
      openNet(meta ? newOpt(meta) : newOpt({ name: "", vlan: "", parent: (d.lan || {}).device || "", address: "", dhcp: true, ra: false }));
    });
  }
  function vlanAdopt(dev) {
    var v = ((state.vlans || {}).vlans || []).filter(function (x) { return x.device === dev; })[0];
    if (!v) return;
    vlanAdd({ name: v.name !== dev ? v.name : "", vlan: +v.vlan || v.vlan, parent: v.parent, device: dev, address: v.address, dhcp: false, ra: false });
  }
  function removeNet(key) {
    var dn = draftNet(key);
    if (!dn || dn.i == null) return;
    state.draft.opt.splice(dn.i, 1);
    delete state.editing[key];
    renderNets(); touched();
  }
  function keepNet(key) {
    var bo = baseNet(key);
    if (!bo || draftNet(key)) return;
    var at = 0;
    state.base.opt.some(function (o) { if (o.id === key) return true; if (draftNet(o.id)) at++; return false; });
    state.draft.opt.splice(at, 0, clone(bo));
    renderNets(); touched();
  }
  function revertNet(key) {
    var bo = baseNet(key), dn = draftNet(key);
    if (!bo || !dn) return;
    if (key === "wan") { state.draft.wan = clone(bo); WZ.init = false; renderConn(); }
    else if (key === "wan_backup") state.draft.wan_backup = [clone(bo)];
    else if (key === "lan") state.draft.lan = clone(bo);
    else state.draft.opt[dn.i] = clone(bo);
    renderNets(); touched();
  }
  function addBackup() {
    withData(function () {
      var d = draft(), free = freePorts();
      if ((d.wan_backup || []).length) return;
      d.wan_backup = [{ device: free[0] ? free[0].device : "", mode: "dhcp", label: "" }];
      state.editing.wan_backup = true; state.focusKey = "wan_backup"; state.addOpen = false;
      showPane("networks"); renderNets(); touched();
    });
  }
  function removeBackup() { var d = draft(); d.wan_backup = []; delete state.editing.wan_backup; renderNets(); touched(); }
  function keepBackup() { var bo = baseNet("wan_backup"); if (bo) { draft().wan_backup = [clone(bo)]; renderNets(); touched(); } }
  function foTest() {
    if (state.foBusy) return;
    var b = (fo().backup || {});
    Promise.resolve(window.twConfirm("Test failover for 5 minutes?\n\nNew connections use the backup line (" + (b.label || b.device || "backup") +
      ") until the test ends; running connections stay where they are. Nothing is reachable from the internet over the backup, and IPv6 to the internet pauses. " +
      "It returns to the main line by itself, or with End test.")).then(function (ok) {
      if (!ok) return;
      state.foBusy = true;
      postJSON("/api/wan/failover/test", { minutes: 5 }).then(function (r) {
        setStatus(r.ok ? (r.result === "pending" ? r.message : "Failover test started: the backup line carries new connections for 5 minutes.") : "Test refused: " + (r.error || r.__status), !r.ok);
        foPoll(true);
      }).catch(function (e) { setStatus("Test failed: " + e.message, true); }).then(function () { state.foBusy = false; });
    });
  }
  function foCancel() {
    if (state.foBusy) return;
    state.foBusy = true;
    postJSON("/api/wan/failover/cancel", {}).then(function (r) {
      setStatus(r.ok ? "Test ended: back on the main line." : "Could not end the test: " + (r.error || r.__status), !r.ok);
      foPoll(true);
    }).catch(function (e) { setStatus("Could not end the test: " + e.message, true); }).then(function () { state.foBusy = false; });
  }
  // the failover state changes by itself (the monitor): a light poll while the page is open
  function foPoll(now) {
    clearTimeout(state.foTimer);
    var go = function () {
      if (view.hidden || !state.data || !fo().configured) return;
      getJSON("/api/wan/failover").then(function (f) {
        if (!f || f.configured == null || !state.data) return;
        state.data.failover = f;
        var editing = Object.keys(state.editing).length > 0;
        if (!editing) renderNets();
      }).catch(function () { }).then(function () { state.foTimer = setTimeout(go, 10000); });
    };
    if (now) go(); else state.foTimer = setTimeout(go, 10000);
  }
  function showRules(key) {
    showPane("policy");
    state.sel = { r: key, c: key === "wan" ? "gw" : "wan" }; showCell(state.sel);
    var c0 = $('.if-mx-cell[data-r="' + key + '"]'); if (c0) c0.scrollIntoView({ block: "center", behavior: "smooth" });
  }
  function flash(el) { el.classList.add("if-flash"); setTimeout(function () { el.classList.remove("if-flash"); }, 1400); }

  // Rules made on the former VLANs page (vlans.json __policies__): removable here
  function legacyRemove(btn) {
    var id = btn.getAttribute("data-vl-legacy-rm"), rule = btn.getAttribute("data-rule") || id;
    var ask = window.twConfirm;
    Promise.resolve(ask("Remove the rule " + rule + "? Its ufw rule is deleted now (no plan step)."))
      .then(function (ok) {
        if (!ok) return;
        btn.disabled = true;
        return postJSON("/api/vlans/policy/delete", { id: id }).then(function (r) {
          setStatus(r.ok ? "Removed " + rule + "." : "Remove failed: " + (r.error || r.__status), !r.ok);
          if (!r.ok) btn.disabled = false;
          load(true); loadVlans(true);
        });
      });
  }
  // Firewall > Findings: a review without an edit (a plan repairs rule order by itself, e.g. the mDNS allow)
  window.twIfReview = function () { withData(function () { review(); }); };
  window.twIfVlanAdd = function () { if (window.twGo) window.twGo("interfaces", "networks").then(function () { vlanAdd(); }); };

  /* ------------------------------------------------------------ loading */
  function setStatus(msg, err) {
    var s = $("#if-status");
    s.textContent = msg || "";
    s.classList.toggle("err", !!err);
  }
  function render() {
    if (!state.data) return;
    renderStats(); renderV6Card(); renderPending();
    renderNets(); renderAttn(); renderConn(); renderServices();
    renderPolicy(); renderPolicyBar(); renderPlan(); renderChangeBar();
  }
  function load(force) {
    if (state.loading) return;
    if (!force && state.data && Date.now() - state.at < 30000) return;
    state.loading = true;
    setStatus("Loading…");
    Promise.all([getJSON("/api/interfaces"), getJSON("/api/interfaces/policy")])
      .then(function (res) {
        state.data = res[0]; state.policy = res[1]; state.at = Date.now();
        render();
        setStatus("Updated " + new Date().toLocaleTimeString());
        if (fo().configured) foPoll(false);
      })
      .catch(function (e) { setStatus("Could not load interfaces: " + e.message, true); })
      .then(function () { state.loading = false; });
  }
  function loadVlans(force, refreshAps) {
    if (state.vlLoading) return;
    if (!force && state.vlans && Date.now() - state.vlAt < 30000) return;
    state.vlLoading = true;
    getJSON("/api/interfaces/vlans" + (refreshAps ? "?refresh=1" : "")).then(function (d) {
      state.vlans = d; state.vlAt = Date.now();
      if (state.data) { renderNets(); renderAttn(); }
      var st = (d.aps || {}).status;
      clearTimeout(state.vlTimer);
      if ((st === "pending" || (d.aps || {}).refreshing) && state.vlPolls < 6) {
        state.vlPolls++;
        state.vlTimer = setTimeout(function () { loadVlans(true); }, 4000);
      } else { state.vlPolls = 0; }
    }).catch(function (e) {
      setStatus("Could not load VLANs and access points: " + e.message, true);
    }).then(function () { state.vlLoading = false; });
  }
  function refresh() {
    var go = function () { clearDraft(); load(true); loadVlans(true); };
    if (!changeList().length) { go(); return; }
    Promise.resolve(window.twConfirm("Refresh and discard your unsaved changes?")).then(function (ok) { if (ok) go(); });
  }

  /* ------------------------------------------------------------ IPv6 take-over wizard (3.5.3) */
  var TO = { res: null, job: null, id: "", poll: 0, tick: 0, busy: false };
  function toModal() {
    var m = $("#if-v6to-modal");
    if (m) return m;
    m = document.createElement("div");
    m.className = "modal"; m.id = "if-v6to-modal"; m.hidden = true;
    m.innerHTML = '<div class="modal-box modal-m" role="dialog" aria-modal="true" aria-labelledby="if-v6to-title">' +
      '<button type="button" class="modal-close" id="if-v6to-close" aria-label="Close">&times;</button>' +
      '<h3 id="if-v6to-title">Take over IPv6 from your own setup</h3>' +
      '<div class="modal-body if-v6to" id="if-v6to-body" aria-live="polite"></div><div class="modal-actions" id="if-v6to-actions"></div></div>';
    view.appendChild(m);
    return m;
  }
  function toOpen() {
    var m = toModal();
    TO.res = null; TO.job = null; TO.id = "";
    m.hidden = false; toRender();
    getJSON("/api/interfaces/ipv6-takeover").then(function (r) { TO.res = r.preview || r; toRender(); })
      .catch(function (e) { TO.res = { refusals: ["Could not load the preview: " + e.message] }; toRender(); });
  }
  function toClose() {
    if (TO.id && TO.job && /applying|checking|confirm|reverting/.test(TO.job.phase)) return;  // stays until settled
    var m = $("#if-v6to-modal"); if (m) m.hidden = true;
    clearInterval(TO.poll); TO.poll = 0; clearInterval(TO.tick); TO.tick = 0;
    if (TO.id) { TO.id = ""; load(true); }
  }
  function toChoice() {
    var hint = $("#if-v6to-hint"), nets = $$(".if-v6to-net");
    return { hint: hint ? hint.value : "60", nets: nets.filter(function (c) { return c.checked; }).map(function (c) { return c.value; }) };
  }
  function toPreview() {
    var c = toChoice();
    postJSON("/api/interfaces/ipv6-takeover/preview", c).then(function (r) { TO.res = r.preview || r; toRender(); });
  }
  function toList(cls, title, items, hot) {
    return items && items.length ? '<div class="' + cls + '"><h3>' + esc(title) + "</h3><ul>" + items.map(function (x) {
      return '<li class="' + (hot ? "hot" : "") + '">' + esc(x) + "</li>"; }).join("") + "</ul></div>" : "";
  }
  // refusals: what, the file + line numbers + the offending lines, and how to fix it (scrolls inside the dialog)
  function toRefusals(p) {
    var d = p.refusal_details || (p.refusals || []).map(function (t) { return { what: t }; });
    if (!d.length) return "";
    return '<div class="if-plan-errs if-v6to-ref"><h3>Can\'t take over yet (' + d.length + ")</h3><ol>" + d.map(function (x) {
      var ls = x.lines || [];
      return "<li><strong>" + esc(x.what) + "</strong>" +
        (x.file ? '<div class="if-sub"><code>' + esc(x.file) + "</code>" + (ls.length ? " · line" + (ls.length > 1 ? "s " : " ") +
          ls.map(function (l) { return l.n; }).join(", ") : "") + "</div>" : "") +
        (ls.length ? '<pre class="if-diff-pre">' + ls.map(function (l) { return esc(l.n + ": " + l.text); }).join("\n") + "</pre>" : "") +
        (x.fix ? '<div class="if-v6to-fix">How to fix: ' + esc(x.fix) + "</div>" : "") + "</li>";
    }).join("") + "</ol></div>";
  }
  function toRecheck() {
    var b = $("#if-v6to-recheck"); if (b) { b.disabled = true; b.textContent = "Checking…"; }
    var req = $("#if-v6to-hint") ? postJSON("/api/interfaces/ipv6-takeover/preview", toChoice()) : getJSON("/api/interfaces/ipv6-takeover");
    req.then(function (r) { TO.res = r.preview || r; toRender(); })
      .catch(function (e) { TO.res = { refusals: ["Could not load the preview: " + e.message] }; toRender(); });
  }
  function toRender() {
    var body = $("#if-v6to-body"), act = $("#if-v6to-actions");
    if (!body) return;
    var p = TO.res, j = TO.job, h = [], a = [];
    var close = '<button type="button" class="btn btn-sm" id="if-v6to-cancel">Close</button>';
    if (TO.id && j) {
      var lbl = { applying: "Applying…", checking: "Checking IPv6, IPv4 and DNS…", confirm: "Health check passed — confirm to keep it.",
        done: "Done: IPv6 is now managed by TuxWall.", reverting: "Restoring the backup…", reverted: "Rolled back: the previous setup is restored.",
        failed: "Stopped before anything was written." }[j.phase] || j.phase;
      h.push('<p class="' + (/reverted|failed/.test(j.phase) ? "if-plan-errs" : j.phase === "done" ? "if-plan-none" : "") + '"><strong>' + esc(lbl) + "</strong>" +
        (j.phase === "confirm" ? ' <span class="if-count" id="if-v6to-left"></span>' : "") + "</p>");
      if (j.error) h.push('<p class="if-sub">' + esc(j.error) + "</p>");
      if ((j.health || []).length) {
        h.push('<div class="if-vals"><h3>Health check</h3><ul>' + j.health.map(function (c) {
          return '<li class="if-val ' + (c.ok ? "ok" : "bad") + '"><span class="if-val-st">' + (c.ok ? "passed" : "FAILED") + "</span> " + esc(c.check) +
            (c.detail ? ' <span class="if-sub">' + esc(c.detail) + "</span>" : "") + "</li>"; }).join("") + "</ul></div>");
      }
      if (j.restore) h.push('<p class="if-sub">Restore check: ' + esc(j.restore.ok ? "every file byte-identical to the backup, units as before" :
        "problems: " + (j.restore.verify || []).concat(j.restore.restore_errors || []).join("; ")) + (j.restore.backup ? " · backup " + j.restore.backup : "") + "</p>");
      if (j.backup && !j.restore) h.push('<p class="if-sub">Backup: <code>' + esc(j.backup) + "</code></p>");
      h.push('<details class="if-diff"><summary>Log</summary><pre class="if-diff-pre">' + esc((j.log || []).map(function (l) { return l.msg; }).join("\n")) + "</pre></details>");
      if (j.phase === "confirm") a.push('<button type="button" class="btn btn-sm" id="if-v6to-rollback">Roll back now</button><button type="button" class="btn btn-primary btn-sm" id="if-v6to-confirm">Confirm (keep)</button>');
      else if (!/applying|checking|reverting/.test(j.phase)) a.push(close);
    } else if (!p) {
      h.push('<p class="muted">Checking this router…</p>');
    } else if (p.message && !(p.items || []).length) {
      h.push('<p>' + esc(p.message) + "</p>"); a.push(close);
    } else {
      h.push('<p class="if-sub">IPv6 on this router is set up by hand. The wizard moves it to TuxWall\'s own setup (systemd-networkd prefix delegation, radvd, the DNS access list) and changes only the lines below. ' +
        '<span class="if-v6to-help" tabindex="0" title="' + esc(p.supported || "") + '">Supported setups</span></p>');
      h.push(toRefusals(p));
      h.push(toList("if-plan-warn", "Before you start", [p.warning].filter(Boolean), true).replace("</ul>", (p.notes || []).map(function (n) { return "<li>" + esc(n) + "</li>"; }).join("") +
        "<li>Everything is backed up first; a health check runs and you confirm within 60 s, otherwise everything is restored. Undo stays available later.</li></ul>"));
      if ((p.items || []).length) {
        h.push("<h3>Found (" + p.items.length + ")</h3><ol class=\"if-steps\">" + p.items.map(function (it, k) {
          return '<li class="if-step"><div class="if-step-head"><span class="if-step-n">' + (k + 1) + "</span><strong>" + esc(it.title) + "</strong></div>" +
            '<ul class="if-list">' + (it.changes || []).map(function (x) { return "<li>" + esc(x) + "</li>"; }).join("") + "</ul></li>";
        }).join("") + "</ol>");
      }
      if (p.choice && (p.nets || []).length) {
        var hints = (p.hints || []).map(function (o) { return '<option value="' + esc(o.id) + '"' + (o.id === p.choice.hint ? " selected" : "") + ">" + esc(o.label) + "</option>"; }).join("");
        h.push('<div class="if-ed-card if-v6to-opts">' + field("Prefix size to ask the ISP for", '<select class="tw-select if-in" id="if-v6to-hint">' + hints + "</select>") +
          '<p class="if-sub">/60 (16 networks) is the default and /56 gives 256; asking for a larger prefix may get a NEW prefix from the ISP. “Keep current size” sends no hint: the least disruptive, the prefix normally stays the same.' +
          (p.delegated && p.delegated.length ? " Delegated now: " + esc(p.delegated.map(function (d) { return "/" + d.split("/")[1]; }).join(", ")) + "." : "") + "</p>" +
          '<div class="if-f"><span>Networks that get IPv6 PD + ULA</span><div class="if-v6to-nets">' + p.nets.map(function (n) {
            return '<label class="if-chk"><input type="checkbox" class="tw-check if-v6to-net" value="' + esc(n.id) + '"' + (p.choice.nets.indexOf(n.id) >= 0 ? " checked" : "") + "> " +
              esc(n.name) + ' <span class="if-sub">' + esc(n.device) + (n.global.length ? " · global IPv6 now" : "") + "</span></label>"; }).join("") + "</div></div></div>");
      }
      h.push(toList("if-plan-errs", "Fix these first", p.errors));
      if ((p.writes || []).length && !(p.refusals || []).length) {
        h.push('<div class="if-diffs"><h3>File changes in apply order</h3>' + p.writes.map(function (f) {
          var add = 0, del = 0;
          String(f.diff || "").split("\n").forEach(function (l) { if (l[0] === "+" && l.slice(0, 3) !== "+++") add++; else if (l[0] === "-" && l.slice(0, 3) !== "---") del++; });
          return '<details class="if-diff"><summary><code>' + esc(f.path) + '</code> <span class="if-sub">' + esc(f.kind) + '</span> <span class="if-add">+' + add + '</span> <span class="if-del">−' + del + "</span></summary>" + diffHTML(f.diff) + "</details>";
        }).join("") + "</div>");
      }
      a.push('<button type="button" class="btn btn-sm" id="if-v6to-cancel">Cancel</button>');
      if ((p.refusals || []).length) a.push('<button type="button" class="btn btn-sm" id="if-v6to-recheck">Check again</button>');
      a.push('<button type="button" class="btn btn-primary btn-sm" id="if-v6to-apply"' + (p.ok ? "" : " disabled") + ">Take over</button>");
    }
    body.innerHTML = h.join("");
    act.innerHTML = a.join("");
    toCount();
  }
  function toCount() {
    var el = $("#if-v6to-left"), j = TO.job;
    if (el && j && j.until) el.textContent = Math.max(0, Math.round((j.until - Date.now()) / 1000)) + " s left before automatic roll back.";
  }
  function toPoll() {
    getJSON("/api/interfaces/ipv6-takeover?job=1").then(function (r) {
      var j = r.job || {};
      if (j.id !== TO.id) return;
      if (j.phase === "confirm" && j.expires_in != null && !(TO.job && TO.job.until)) j.until = Date.now() + j.expires_in * 1000;
      else if (TO.job && TO.job.until) j.until = TO.job.until;
      TO.job = j; toRender();
      if (!/applying|checking|confirm|reverting/.test(j.phase)) { clearInterval(TO.poll); TO.poll = 0; }
    });
  }
  function toApply() {
    var p = TO.res; if (!p || !p.ok || TO.busy) return;
    var c = toChoice(); c.plan_hash = p.plan_hash;
    TO.busy = true;
    postJSON("/api/interfaces/ipv6-takeover/apply", c).then(function (r) {
      TO.busy = false;
      if (!r.ok) { p.errors = [r.error || ("HTTP " + r.__status)]; p.ok = false; toRender(); if (r.plan_hash) toPreview(); return; }
      TO.id = r.id; TO.job = { id: r.id, phase: "applying", log: [{ msg: r.message }] }; toRender();
      TO.poll = setInterval(toPoll, 1500);
      TO.tick = setInterval(toCount, 1000);
    });
  }
  function toDecide(kind) {
    postJSON("/api/interfaces/ipv6-takeover/" + kind, { id: TO.id }).then(function (r) {
      if (!r.ok && r.__status !== 200) setStatus(r.error || "Failed", true);
      toPoll();
    });
  }
  function toUndo() {
    var go = window.twConfirm ? window.twConfirm("Undo the IPv6 take-over?\n\nEvery file the take-over changed is restored from its backup and the sync-ipv6-pd timer is switched on again; a few seconds without global IPv6, IPv4 is not affected.") : Promise.resolve(true);
    Promise.resolve(go).then(function (ok) {
      if (!ok) return;
      setStatus("Undoing the IPv6 take-over…");
      postJSON("/api/interfaces/ipv6-takeover/undo", {}).then(function (r) {
        setStatus(r.ok ? "IPv6 take-over undone: the previous setup is back (checked byte-identical)." : (r.error || "Undo failed") +
          (r.verify && r.verify.length ? " " + r.verify.join("; ") : ""), !r.ok);
        load(true);
      });
    });
  }

  /* ------------------------------------------------------------ tab icons */
  // Sub-tab glyphs in the shared 24px / 1.8 stroke style (dashboard.js SUBTAB_ICONS covers the other views)
  var TAB_ICONS = {
    networks: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7.5 15.5v-4h2v-2h5v2h2v4z"/>',
    connection: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.6 2.8 2.6 15.2 0 18M12 3c-2.6 2.8-2.6 15.2 0 18"/>',
    policy: '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M3 15h18M9 3v18M15 3v18"/>',
    diagnostics: '<path d="M3 12h4l3-8 4 16 3-8h4"/>'
  };
  function tabIcons() {
    var strip = $("#if-subtabs");
    if (!strip) return;
    var added = false;
    $$(".fw-subtab[data-if-pane]", strip).forEach(function (t) {
      t.setAttribute("role", "tab");
      t.setAttribute("aria-selected", t.classList.contains("active") ? "true" : "false");
      var body = TAB_ICONS[t.getAttribute("data-if-pane")];
      if (!body || t.querySelector(".tab-ic")) return;
      var i = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      i.setAttribute("class", "tab-ic"); i.setAttribute("viewBox", "0 0 24 24"); i.setAttribute("aria-hidden", "true");
      i.setAttribute("fill", "none"); i.setAttribute("stroke", "currentColor");
      i.innerHTML = body;
      t.insertBefore(i, t.firstChild);
      added = true;
    });
    // tabs got wider: let the shared strip re-measure its sliding pill
    if (added) strip.dispatchEvent(new Event("scroll"));
  }

  /* ------------------------------------------------------------ events */
  view.addEventListener("click", function (e) {
    if (e.target.id === "if-v6to-modal") { toClose(); return; }
    var tb = e.target.closest("#if-v6to-open, #if-v6to-undo, #if-v6to-close, #if-v6to-cancel, #if-v6to-apply, #if-v6to-confirm, #if-v6to-rollback, #if-v6to-recheck");
    if (tb) {
      e.preventDefault();
      ({ "if-v6to-open": toOpen, "if-v6to-undo": toUndo, "if-v6to-close": toClose, "if-v6to-cancel": toClose, "if-v6to-apply": toApply,
        "if-v6to-recheck": toRecheck, "if-v6to-confirm": function () { toDecide("confirm"); }, "if-v6to-rollback": function () { toDecide("rollback"); } })[tb.id]();
      return;
    }
    var tab = e.target.closest(".fw-subtab[data-if-pane]");
    if (tab) {
      $$(".fw-subtab[data-if-pane]").forEach(function (t) {
        var on = t === tab;
        t.classList.toggle("active", on);
        t.setAttribute("aria-selected", on ? "true" : "false");
      });
      $$("[data-if-body]").forEach(function (p) { p.hidden = p.dataset.ifBody !== tab.dataset.ifPane; });
      if (tab.dataset.ifPane === "networks") loadVlans(false);
      return;
    }
    var cell = e.target.closest(".if-mx-cell");
    if (cell) { state.sel = { r: cell.dataset.r, c: cell.dataset.c }; showCell(state.sel); return; }
    if (e.target.closest("#if-refresh")) { refresh(); return; }
    if (e.target.closest("[data-v6-card]")) {
      e.preventDefault();
      var vc = $("#if-v6card");
      if (vc && !vc.hidden) { vc.scrollIntoView({ block: "center", behavior: "smooth" }); flash(vc); }
      return;
    }
    var t = e.target.closest("button");
    if (!t) return;
    switch (t.id) {
      case "if-add-net": state.addOpen = true; renderAdd(); return;
      case "if-add-backup": addBackup(); return;
      case "if-add-cancel": state.addOpen = false; renderAdd(); return;
      case "if-add-opt": addNet(""); return;
      case "if-add-vlan": vlanAdd(); return;
      case "if-vl-aps": state.vlPolls = 0; loadVlans(true, true); return;
      case "if-discard": clearDraft(); render(); setStatus("Unsaved changes discarded."); return;
      case "if-review": review(); return;
      case "if-apply": doApply(); return;
      case "if-confirm": pendingAction("confirm"); return;
      case "if-rollback": pendingAction("rollback"); return;
      case "if-wz-test": wzTest(); return;
      case "if-wz-use": wzUse(); return;
      case "if-wz-reset": wzEnsure(true); wzRender(); return;
      case "if-pm-toggle": state.pmEdit = !state.pmEdit; renderPolicy(); renderPolicyBar(); return;
      case "if-pm-apply-preset": usePreset($("#if-pm-net").value, $("#if-pm-preset").value); policyChanged(); return;
      case "if-cell-undo": if (state.sel) { setCell(state.sel.r, state.sel.c, ""); policyChanged(); } return;
    }
    var a = function (n) { return t.getAttribute(n); };
    if (t.hasAttribute("data-net-edit")) { var k = a("data-net-edit"); withData(function () { draft(); state.editing[k] = true; state.focusKey = k; renderNets(); }); return; }
    if (t.hasAttribute("data-net-done")) { delete state.editing[a("data-net-done")]; renderNets(); return; }
    if (t.hasAttribute("data-net-rm")) { removeNet(a("data-net-rm")); return; }
    if (t.hasAttribute("data-bk-rm")) { removeBackup(); return; }
    if (t.hasAttribute("data-bk-keep")) { keepBackup(); return; }
    if (t.hasAttribute("data-fo-test")) { foTest(); return; }
    if (t.hasAttribute("data-fo-cancel")) { foCancel(); return; }
    if (t.hasAttribute("data-net-undo")) { keepNet(a("data-net-undo")); return; }
    if (t.hasAttribute("data-net-revert")) { revertNet(a("data-net-revert")); return; }
    if (t.hasAttribute("data-net-rules")) { showRules(a("data-net-rules")); return; }
    if (t.hasAttribute("data-go-pane")) { showPane(a("data-go-pane")); return; }
    if (t.hasAttribute("data-go-view")) { if (window.twGo) window.twGo(a("data-go-view")); return; }
    if (t.hasAttribute("data-free-use")) { addNet(a("data-free-use")); return; }
    if (t.hasAttribute("data-vl-adopt")) { vlanAdopt(a("data-vl-adopt")); return; }
    if (t.hasAttribute("data-vl-legacy-rm")) { legacyRemove(t); return; }
  });

  function onField(e) {
    var el = e.target;
    if (el.id === "if-v6to-hint" || (el.classList && el.classList.contains("if-v6to-net"))) { toPreview(); return; }
    if (el.name === "if-wz-preset" || (el.id && el.id.indexOf("if-wz-") === 0)) { if (e.type === "change") wzField(el); return; }
    if (el.id === "if-cell-sel" && state.sel) { setCell(state.sel.r, state.sel.c, el.value); policyChanged(); return; }
    if (el.hasAttribute && el.hasAttribute("data-preset-new")) {
      var dn = draftNet(el.getAttribute("data-preset-new"));
      if (dn) { if (el.value) dn.o.__preset = el.value; else delete dn.o.__preset; }
      touched(); return;
    }
    if (el.hasAttribute && el.hasAttribute("data-pool")) { poolInput(el); return; }
    var k = el.getAttribute && el.getAttribute("data-k");
    if (!k) return;
    setPath(k, el.type === "checkbox" ? el.checked : el.value.trim());
    touched();
    // text fields never re-render the cards (a re-render on blur would swallow the click that caused it)
    if (/\.address$/.test(k)) {
      var pre = k.replace(/\.address$/, "");
      if (e.type === "change" && dropStalePool(pre)) {
        poolRefresh(pre, true);
        setStatus("The DHCP range no longer fit the new address, so it was cleared: TuxWall picks one, or enter your own.");
      } else poolRefresh(pre, false);
      if (e.type === "change") return;
    }
    if (e.type === "change" && (el.type === "checkbox" || el.tagName === "SELECT") && k !== "wan.ipv6_pd_hint") renderNets();
  }
  function setPath(k, val) {
    var d = draft(), parts = k.split("."), o = d;
    for (var i = 0; i < parts.length - 1; i++) {
      if (parts[i] === "ipv6" && !o.ipv6) o.ipv6 = {};
      if (parts[i] === "failover" && !o.failover) o.failover = {};
      o = o[/^\d+$/.test(parts[i]) ? +parts[i] : parts[i]]; if (!o) return;
    }
    var last = parts[parts.length - 1];
    if (last === "vlan") { val = val === "" ? "" : (/^\d+$/.test(val) ? +val : val); }
    if (last === "ipv6_pd_hint") val = +val;
    o[last] = val;
    if (parts[parts.length - 2] === "ipv6" && last === "mode") {
      var net = d[parts[0]]; if (parts.length > 3) net = net[+parts[1]];
      if (net) { net.ra = val !== "off"; if (val !== "off" && o.subnet_id == null) o.subnet_id = net === d.lan ? "0" : v6NextSid(); }
    }
    if (last === "parent" || last === "vlan") { if (o.parent && o.vlan) o.device = o.parent + "." + o.vlan; }
  }
  function ip4(s) {
    var m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(String(s || "").trim());
    return m ? ((+m[1] << 24) >>> 0) + (+m[2] << 16) + (+m[3] << 8) + +m[4] : null;
  }
  function dropStalePool(prefix) {
    var parts = prefix.split("."), n = draft()[parts[0]];
    if (parts.length > 1) n = n[+parts[1]];
    if (!n || !n.pool) return false;
    var a = String(n.address || "").split("/"), base = ip4(a[0]), len = +a[1];
    var pr = String(n.pool).split("-"), lo = ip4(pr[0]), hi = ip4(pr[1]);
    if (base == null || !(len >= 0 && len <= 32) || lo == null || hi == null) return false;
    var mask = len ? (0xffffffff << (32 - len)) >>> 0 : 0;
    var net = (base & mask) >>> 0;
    if (((lo & mask) >>> 0) === net && ((hi & mask) >>> 0) === net) return false;
    n.pool = "";
    return true;
  }
  view.addEventListener("input", function (e) { if (e.target.type !== "checkbox" && e.target.type !== "radio" && e.target.tagName !== "SELECT") onField(e); });
  view.addEventListener("change", onField);
  view.addEventListener("toggle", function (e) {
    var det = e.target;
    if (!det.classList) return;
    if (det.classList.contains("if-adv")) { state.advOpen[det.getAttribute("data-adv")] = det.open; return; }
    if (!det.classList.contains("if-diff") || !det.open || !state.plan) return;
    var f = (state.plan.files || [])[+det.getAttribute("data-diff")];
    var b = det.querySelector(".if-diff-body");
    if (f && b && !b.firstChild) b.innerHTML = diffHTML((state.plan.diffs || {})[f.path]);
  }, true);

  view.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && $("#if-v6to-modal") && !$("#if-v6to-modal").hidden) { toClose(); return; }
    var cell = e.target.closest && e.target.closest(".if-mx-cell");
    if (!cell || (e.key !== "Enter" && e.key !== " ")) return;
    e.preventDefault();
    state.sel = { r: cell.dataset.r, c: cell.dataset.c }; showCell(state.sel);
  });

  function onShow() {
    load(false);
    var nb = $('[data-if-body="networks"]');
    if (nb && !nb.hidden) loadVlans(false);
  }
  tabIcons();
  new MutationObserver(function () { if (!view.hidden) onShow(); })
    .observe(view, { attributes: true, attributeFilter: ["hidden"] });
  if (!view.hidden) onShow();
})();
