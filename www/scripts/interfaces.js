/* TuxWall — Interfaces page: NIC inventory, role assignments, services bound
   to each network, the effective policy matrix, VLANs, IPv6 prefix delegation,
   and Edit & plan (preview, apply with confirm + automatic rollback).
   Data: GET /api/interfaces, GET /api/interfaces/policy; changes via the
   plan/apply routes. */
(function () {
  "use strict";
  var view = document.getElementById("view-interfaces");
  if (!view) return;

  var state = { data: null, policy: null, at: 0, loading: false, sel: null,
    draft: null, pedits: {}, presets: {}, plan: null, planning: false, pmEdit: false, pending: null, tick: 0,
    vlans: null, vlAt: 0, vlLoading: false, vlPolls: 0, vlTimer: 0, focusOpt: null };
  var $ = function (s, r) { return (r || view).querySelector(s); };
  var $$ = function (s, r) { return Array.prototype.slice.call((r || view).querySelectorAll(s)); };

  function esc(v) {
    return String(v == null ? "" : v).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function getJSON(url) {
    return fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } })
      .then(function (r) {
        return r.json().catch(function () { return {}; }).then(function (j) {
          if (!r.ok || j.ok === false) throw new Error(j.error || ("HTTP " + r.status));
          return j;
        });
      });
  }

  var ROLE_LABEL = { wan: "WAN", lan: "LAN", opt: "OPT", vpn: "VPN" };
  function roleClass(role) {
    if (!role) return "if-role-none";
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
    "covers just that one. Changes go through Review plan + Apply (60 s roll back).";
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
  function v6Flag(n) {
    var x = v6net(n.id);
    if (!x) return " IPv6 RA " + yesno(n.ra);
    var txt = x.mode === "manual" ? "manual" : x.mode === "pd" ? "PD" : x.mode === "ula" ? "ULA" : "off";
    var on = x.mode === "manual" ? (x.prefixes || []).length > 0 : x.mode === "pd" ? x.state === "ok" : x.mode === "ula";
    return ' IPv6 <span class="if-flag ' + (on ? "on" : "off") + '" title="' + esc(v6Tip(x)) + '">' + esc(txt) + "</span>";
  }
  function v6Wan() {
    var s = v6();
    if (!s.managed || s.managed === "off") return "";
    var d = s.delegated || [];
    var tip = (s.notices || []).join(" ");
    var txt = s.managed === "outside" ? "IPv6 manual" + (d.length ? " /" + d[0].length : "") :
      d.length ? "IPv6 PD /" + d[0].length : "no IPv6 prefix";
    return ' · <span title="' + esc(tip || (d.length ? d.map(function (p) { return p.prefix; }).join(", ") : "")) + '">' + esc(txt) + "</span>";
  }

  /* ------------------------------------------------------------ render */
  function networksById() {
    var map = {};
    (state.data.networks || []).forEach(function (n) { map[n.id] = n; });
    return map;
  }
  function roleNameFor(dev) {
    var t = state.data.topology || {};
    if ((t.wan || {}).device === dev) return { role: "wan", label: "WAN" };
    if ((t.lan || {}).device === dev) return { role: "lan", label: "LAN" };
    var hit = null;
    (t.opt || []).forEach(function (o) {
      if (o.device !== dev) return;
      var id = (o.id || "opt").toUpperCase();
      hit = { role: o.id, label: id + (o.name && o.name !== id ? " · " + o.name : "") };
    });
    (t.vpn || []).forEach(function (v) { if (v.device === dev) hit = { role: "vpn", label: "VPN" }; });
    return hit || { role: "", label: "" };
  }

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

  function renderNics() {
    var rows = (state.data.inventory || []).filter(function (i) { return i.kind !== "ifb"; })
      .sort(function (a, b) {
        var ra = roleNameFor(a.device).role ? 0 : 1, rb = roleNameFor(b.device).role ? 0 : 1;
        return ra - rb || a.device.localeCompare(b.device);
      });
    $("#if-nic-table tbody").innerHTML = rows.map(function (i) {
      var r = roleNameFor(i.device);
      var addrs = i.addresses.filter(function (a) { return a.scope !== "link"; })
        .map(function (a) { return '<span class="if-addr' + (a.family === "inet6" ? " v6" : "") + '">' + esc(a.cidr) + "</span>"; }).join("");
      var kind = i.kind === "vlan" ? "VLAN " + esc(i.vlan) + " on " + esc(i.parent) : esc(i.kind);
      var link = i.carrier ? '<span class="if-link up">up</span>' : '<span class="if-link down">' + esc(i.operstate === "up" ? "no carrier" : (i.operstate || "down")) + "</span>";
      return "<tr>" +
        '<td data-label="Device"><strong class="if-dev">' + esc(i.device) + '</strong><div class="if-sub">' + kind + "</div></td>" +
        '<td data-label="Role">' + roleChip(r.role, r.label) + "</td>" +
        '<td data-label="MAC" class="if-mono">' + esc(i.mac || "—") + "</td>" +
        '<td data-label="Driver">' + esc(i.driver || "—") + "</td>" +
        '<td data-label="Speed">' + fmtSpeed(i.speed_mbit) + "</td>" +
        '<td data-label="Link">' + link + "</td>" +
        '<td data-label="Addresses">' + (addrs || '<span class="muted">—</span>') + "</td>" +
        "</tr>";
    }).join("") || '<tr><td colspan="7" class="muted">No interfaces found.</td></tr>';
  }

  function renderRoles() {
    var t = state.data.topology || {};
    var nets = state.data.networks || [];
    var cards = [];
    var w = t.wan || {};
    cards.push('<div class="if-role-card">' + roleChip("wan", "WAN") + toActions() +
      '<div class="if-role-dev">' + esc(w.device || "unassigned") + "</div>" +
      '<div class="if-role-meta">' + esc(w.mode === "static" ? "Static " + (w.address || "") : w.mode === "pppoe" ? "PPPoE on " + (w.port || "?") +
        (ppp0().message ? " · " + ppp0().message.replace(/\.$/, "") : "") : "DHCP client") + v6Wan() + "</div></div>");
    nets.forEach(function (n) {
      var lab = n.role === "lan" ? "LAN" : n.role === "vpn" ? "VPN" : (n.id || "opt").toUpperCase();
      var meta = [];
      if (n.address) meta.push(esc(n.address));
      if (n.vlan) meta.push("VLAN " + esc(n.vlan) + " on " + esc(n.parent));
      cards.push('<div class="if-role-card">' + roleChip(n.role === "opt" ? n.id : n.role, lab) +
        (n.name && n.name !== lab ? ' <span class="if-role-name">' + esc(n.name) + "</span>" : "") +
        '<div class="if-role-dev">' + esc(n.device) + "</div>" +
        '<div class="if-role-meta">' + meta.join(" · ") + "</div>" +
        (n.role !== "vpn" ? '<div class="if-role-flags">DHCP ' + yesno(n.dhcp) + v6Flag(n) + "</div>" : "") +
        "</div>");
    });
    $("#if-roles").innerHTML = cards.join("");
  }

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
    $("#if-services").innerHTML = nets.map(function (n) {
      var x = b[n.id] || {};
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
      return '<div class="card if-svc-card"><div class="card-head"><h2>' + roleChip(n.role === "opt" ? n.id : n.role, lab) + " " + esc(n.name || "") +
        ' <span class="if-sub">' + esc(n.device || "") + (n.subnet ? " · " + esc(n.subnet) : "") + "</span></h2></div>" +
        '<div class="if-svc-grid">' + rows.join("") + "</div></div>";
    }).join("");
  }

  var STATE_LABEL = { allow: "Allow", block: "Block", established: "Return only", dns_dhcp: "DNS + DHCP", custom: "Some ports", self: "—" };
  function renderPolicy() {
    var p = state.policy;
    if (!p) return;
    var cols = p.columns || [], rows = p.rows || [];
    var head = '<tr><th class="if-mx-corner">From ↓ / To →</th>' + cols.map(function (c) {
      return '<th scope="col"><span class="if-mx-col">' + esc(c.id === "gw" ? "Gateway" : c.name) + '</span><span class="if-sub">' + esc(c.device || (c.id === "gw" ? "router" : "")) + "</span></th>";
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
    var code = function (a) { return a.map(function (x) { return "<li><code>" + esc(x) + "</code></li>"; }).join(""); };
    box.innerHTML = "<h3>" + esc(rn) + " → " + esc(cn) + ': <span class="if-mx-state st-' + esc(cell.state) + '">' + esc(STATE_LABEL[cell.state] || cell.state) + "</span></h3>" +
      "<div class=\"if-sub\">Decided by" + (cell.default ? " the default policy" : "") + ":</div><ul class=\"if-list\">" + code(cell.rules || []) + "</ul>" +
      ((cell.exceptions || []).length ? '<div class="if-sub">Narrower rules (checked first):</div><ul class="if-list">' + code(cell.exceptions) + "</ul>" : "") +
      (cell.v6 ? '<div class="if-sub">IPv6: ' + esc(STATE_LABEL[cell.v6] || cell.v6) + "</div><ul class=\"if-list\">" + code(cell.v6_rules || []) + "</ul>" : "") +
      ((cell.legacy || []).length ? '<div class="if-sub">From the former VLANs page (source: <code>/etc/tuxwall/vlans.json</code>; remove on the VLANs tab):</div><ul class="if-list">' +
        cell.legacy.map(function (lp) { return "<li>policy <code>" + esc(lp.id) + "</code> " + esc(lp.policy) + " · <code>" + esc(lp.rule) + "</code></li>"; }).join("") + "</ul>" : "") +
      (state.pmEdit ? cellEditor(sel, cell, rn, cn) : "");
  }

  function render() {
    if (!state.data) return;
    renderStats(); renderNics(); renderRoles(); renderServices(); renderPolicy();
    ensureEditUI(); renderPolicyBar(); renderEdit(); renderPending();
  }

  /* ------------------------------------------------------------ editor (phase 3) */
  var PRESETS = { trusted: "Trusted LAN", internet: "Internet only (IoT)", guest: "Isolated guest", management: "Management" };
  var PRESET_DEF = {
    trusted: { wan: "allow", gw: "allow", out: "allow", "in": "block", in_lan: "allow" },
    internet: { wan: "allow", gw: "dns_dhcp", out: "block", "in": "block", in_lan: "allow" },
    guest: { wan: "allow", gw: "dns_dhcp", out: "block", "in": "block", in_lan: "block" },
    management: { wan: "block", gw: "allow", out: "allow", "in": "block", in_lan: "block" }
  };
  var STEP_ICON = { netplan: "1", ipv6: "2", kea: "3", radvd: "4", unbound: "5", ufw: "6", nat: "7", avahi: "8", suricata: "9", sqm: "10", honeypot: "11", record: "12" };

  function postJSON(url, body) {
    return fetch(url, { method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", Accept: "application/json" }, body: JSON.stringify(body || {}) })
      .then(function (r) { return r.json().catch(function () { return {}; }).then(function (j) { j.__status = r.status; return j; }); });
  }
  function clone(o) { return JSON.parse(JSON.stringify(o == null ? null : o)); }

  // Sub-tab glyphs in the shared 24px / 1.8 stroke style (dashboard.js
  // SUBTAB_ICONS covers the other views; these tabs are partly built here).
  var TAB_ICONS = {
    ports: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7.5 15.5v-4h2v-2h5v2h2v4z"/>',
    vlans: '<path d="M20.6 13.4 13.4 20.6a2 2 0 0 1-2.8 0L3 13.2V3h10.2l7.4 7.6a2 2 0 0 1 0 2.8z"/><circle cx="7.6" cy="7.6" r="1.4"/>',
    services: '<path d="M9 2v5M15 2v5M6 7h12v4a6 6 0 0 1-12 0zM12 17v5"/>',
    policy: '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M3 15h18M9 3v18M15 3v18"/>',
    edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4z"/>'
  };
  function tabIcons() {
    var strip = $("#if-subtabs");
    if (!strip) return;
    var added = false;
    $$(".fw-subtab[data-if-pane]", strip).forEach(function (t) {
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

  function ensureEditUI() {
    ensureVlanUI();
    tabIcons();
    if ($("#if-edit-tab")) return;
    var tabs = $("#if-subtabs");
    var b = document.createElement("button");
    b.className = "fw-subtab"; b.type = "button"; b.id = "if-edit-tab";
    b.setAttribute("data-if-pane", "edit"); b.setAttribute("role", "tab"); b.setAttribute("aria-selected", "false");
    b.textContent = "Edit & plan";
    tabs.appendChild(b);
    $$(".fw-subtab[data-if-pane]").forEach(function (t) { t.setAttribute("role", "tab"); });
    tabIcons();
    var body = document.createElement("div");
    body.setAttribute("data-if-body", "edit"); body.hidden = true;
    body.innerHTML = '<div class="tw-help-slot" data-help="interfaces/edit"></div>' +
      '<div class="if-pending" id="if-pending" hidden></div>' +
      '<div class="card"><div class="card-head"><h2>Assignments</h2></div>' +
      '<p class="if-sub if-ed-intro">Change roles, addresses and services, then review the plan: every affected file is rendered, checked with its own tool and shown as a diff. Nothing changes until Apply.</p>' +
      '<div class="table-wrap if-ed-wrap"><div class="if-ed" id="if-ed"></div></div>' +
      '<div class="if-ed-actions"><button type="button" class="btn btn-sm" id="if-add-opt">Add network on a port</button>' +
      '<button type="button" class="btn btn-sm" id="if-add-vlan">Add VLAN</button>' +
      '<span class="toolbar-spacer"></span><button type="button" class="btn btn-sm" id="if-reset">Reset edits</button>' +
      '<button type="button" class="btn btn-primary btn-sm" id="if-review">Review plan</button></div></div>' +
      '<div class="if-plan" id="if-plan" aria-live="polite"></div>';
    var pol = $('[data-if-body="policy"]');
    pol.parentNode.insertBefore(body, pol.nextSibling);
    if (window.twHelpNotes) window.twHelpNotes.hydrate(body);
    var bar = document.createElement("div");
    bar.className = "if-pm-bar"; bar.id = "if-pm-bar";
    var mx = $("#if-matrix");
    mx.parentNode.insertBefore(bar, mx);
    var pp = document.createElement("div");
    pp.className = "if-plan"; pp.id = "if-plan-pm";
    $("#if-mx-notes").parentNode.appendChild(pp);
  }

  /* ---------------------------------------------- WAN connection wizard (PPPoE, 3.7.0) */
  // Line type (presets from GET /api/interfaces .pppoe) -> port -> login; "Use these settings"
  // fills the draft, then the usual Plan / Apply / Confirm. The password is write-only: it
  // lives in the draft until the plan is sent and is never shown again.
  var WZ = {};
  function ppp0() { return (state.data && state.data.pppoe) || {}; }
  function ppp0Mtu() { return ppp0().mtu_default || 1492; }
  function wanMode(w, mode) {
    if (!w) return;
    var was = w.mode === "pppoe";
    w.mode = mode;
    if (mode === "pppoe" && !was) {
      w.port = w.device && w.device !== (ppp0().ifname || "ppp0") ? w.device : w.port;
      w.device = ppp0().ifname || "ppp0"; if (!w.mtu) w.mtu = ppp0Mtu();
      setTimeout(wzOpen, 0);       // a login is needed: open the wizard on the PPPoE step
    } else if (mode !== "pppoe" && was) {
      w.device = w.port || w.device;
      delete w.port; delete w.user; delete w.mtu; delete w.password;
    }
    if (mode !== "static") { delete w.address; delete w.gateway; }
  }
  function wzModal() {
    var m = $("#if-wz-modal");
    if (m) return m;
    m = document.createElement("div");
    m.className = "modal"; m.id = "if-wz-modal"; m.hidden = true;
    m.innerHTML = '<div class="modal-box modal-m" role="dialog" aria-modal="true" aria-labelledby="if-wz-title">' +
      '<button type="button" class="modal-close" id="if-wz-close" aria-label="Close">&times;</button>' +
      '<h3 id="if-wz-title">WAN connection</h3>' +
      '<div class="modal-body if-v6to if-wz" id="if-wz-body" aria-live="polite"></div><div class="modal-actions" id="if-wz-actions"></div></div>';
    view.appendChild(m);
    return m;
  }
  function wzPreset(id) { return (ppp0().presets || []).filter(function (p) { return p.id === id; })[0] || null; }
  function wzOpen() {
    var w = draft().wan || {};
    var mode = w.mode || "dhcp";
    var pre = wzPreset(w.preset);
    if (pre && pre.id !== "custom" && pre.mode !== mode) pre = null;   // the mode was changed in the row
    pre = pre || (ppp0().presets || []).filter(function (p) { return p.mode === mode && p.id !== "custom"; })[0];
    WZ = { preset: pre ? pre.id : "custom", mode: mode, port: mode === "pppoe" ? w.port : w.device, user: w.user || "", pw: "",
           mtu: w.mtu || ppp0Mtu(), address: w.address || "", gateway: w.gateway || "", test: null, testing: false };
    wzModal().hidden = false; wzRender();
    var f = $("#if-wz-preset"); if (f) f.focus();
  }
  function wzClose() { var m = $("#if-wz-modal"); if (m) m.hidden = true; WZ.pw = ""; }
  function wzRead() {
    [["#if-wz-user", "user"], ["#if-wz-pw", "pw"], ["#if-wz-mtu", "mtu"], ["#if-wz-addr", "address"], ["#if-wz-gw", "gateway"], ["#if-wz-port", "port"]]
      .forEach(function (x) { var el = $(x[0]); if (el) WZ[x[1]] = x[1] === "pw" ? el.value : el.value.trim(); });
  }
  function wzRender() {
    var P = ppp0(), pre = wzPreset(WZ.preset), h = [];
    var types = (P.presets || []).map(function (p) {
      return '<option value="' + esc(p.id) + '"' + (p.id === WZ.preset ? " selected" : "") + ">" + esc(p.label) + "</option>"; }).join("");
    h.push('<div class="if-wz-grid">' + field("Line type", '<select class="tw-select if-in" id="if-wz-preset">' + types + "</select>") +
      field(WZ.mode === "pppoe" ? "Port the modem / ONT is plugged into" : "WAN port", '<select class="tw-select if-in" id="if-wz-port">' + nicOptions(WZ.port, false) + "</select>") + "</div>");
    if (pre && pre.hint) h.push('<p class="if-sub">' + esc(pre.hint) + "</p>");
    if (WZ.preset === "custom") {
      h.push('<div class="if-wz-grid">' + field("Mode", '<select class="tw-select if-in" id="if-wz-mode">' + [["dhcp", "DHCP client"], ["static", "Static address"], ["pppoe", "PPPoE login"]]
        .map(function (o) { return '<option value="' + o[0] + '"' + (WZ.mode === o[0] ? " selected" : "") + ">" + o[1] + "</option>"; }).join("") + "</select>") + "</div>");
    }
    if (WZ.mode === "pppoe") {
      if (P.available === false) h.push('<p class="if-warn">PPPoE needs the ppp package. Install it while this connection still works: <code>sudo apt install ppp</code></p>');
      var keep = P.active && P.password_set && WZ.user === ((draft().wan || {}).user || "");
      h.push('<div class="if-wz-grid">' +
        field("User name (from the ISP)", '<input type="text" class="if-in" id="if-wz-user" value="' + esc(WZ.user) + '" spellcheck="false" autocomplete="off" placeholder="name@isp">') +
        field("Password", '<input type="password" class="if-in" id="if-wz-pw" value="" autocomplete="new-password" placeholder="' + (keep ? "unchanged - leave empty to keep it" : "from the ISP") + '">') +
        field("MTU", '<input type="number" class="if-in" id="if-wz-mtu" value="' + esc(WZ.mtu) + '" min="' + (P.mtu_min || 1280) + '" max="' + (P.mtu_max || 1500) + '" title="1492 for most PPPoE lines; 1500 only if the ISP supports RFC 4638 (baby jumbo frames)">') + "</div>");
      var t = WZ.test;
      h.push('<p><button type="button" class="btn btn-sm" id="if-wz-test"' + (WZ.testing || P.available === false ? " disabled" : "") + ">" + (WZ.testing ? "Testing" : "Test line") + "</button> " +
        '<span class="if-sub">' + (WZ.testing ? "Asking for a PPPoE server on " + esc(WZ.port) + " (a few seconds; the current connection keeps working)" :
          t ? esc(t.message || t.error || "") : "Checks that a PPPoE server answers on this port - no login, nothing changes.") + "</span></p>");
      if (P.active && P.message) h.push('<p class="if-sub">Now: ' + esc(P.message) + "</p>");
    } else if (WZ.mode === "static") {
      h.push('<div class="if-wz-grid">' + field("Address / prefix", '<input type="text" class="if-in" id="if-wz-addr" value="' + esc(WZ.address) + '" placeholder="203.0.113.2/24" spellcheck="false" autocomplete="off">') +
        field("Gateway", '<input type="text" class="if-in" id="if-wz-gw" value="' + esc(WZ.gateway) + '" placeholder="203.0.113.1" spellcheck="false" autocomplete="off">') + "</div>");
    } else {
      h.push('<p class="if-sub">TuxWall gets its address from the ISP by DHCP.</p>');
    }
    h.push('<p class="if-sub">Nothing changes until you review the plan and apply it; a WAN change that is not confirmed within 60 s is rolled back by itself.</p>');
    $("#if-wz-body").innerHTML = h.join("");
    $("#if-wz-actions").innerHTML = '<button type="button" class="btn btn-sm" id="if-wz-cancel">Cancel</button>' +
      '<button type="button" class="btn btn-sm btn-primary" id="if-wz-use"' + (WZ.mode === "pppoe" && P.available === false ? " disabled" : "") + ">Use these settings</button>";
  }
  function wzField(el) {
    wzRead();
    if (el.id === "if-wz-preset") {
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
    if (!WZ.port) err = "Choose the port.";
    else if (WZ.mode === "pppoe") {
      var keep = P.active && P.password_set && WZ.user === (w.user || "");
      var mtu = +WZ.mtu;
      if (!WZ.user) err = "Enter the PPPoE user name from your ISP.";
      else if (!WZ.pw && !keep) err = "Enter the PPPoE password from your ISP.";
      else if (!(mtu >= (P.mtu_min || 1280) && mtu <= (P.mtu_max || 1500))) err = "MTU must be " + (P.mtu_min || 1280) + "-" + (P.mtu_max || 1500) + ".";
    } else if (WZ.mode === "static" && (!WZ.address || !WZ.gateway)) err = "Enter the address and the gateway.";
    if (err) { WZ.test = { error: err }; wzRender(); return; }
    var keepKeys = {};
    ["ipv6_pd_hint"].forEach(function (k) { if (w[k] != null) keepKeys[k] = w[k]; });
    var nw = { mode: WZ.mode, preset: WZ.preset };
    if (WZ.mode === "pppoe") {
      nw.device = P.ifname || "ppp0"; nw.port = WZ.port; nw.user = WZ.user; nw.mtu = +WZ.mtu;
      if (WZ.pw) nw.password = WZ.pw;
    } else {
      nw.device = WZ.port;
      if (WZ.mode === "static") { nw.address = WZ.address; nw.gateway = WZ.gateway; }
    }
    Object.keys(keepKeys).forEach(function (k) { nw[k] = keepKeys[k]; });
    draft().wan = nw;
    wzClose(); renderEdit();
    setStatus("WAN settings are in the draft: review the plan, then apply.", false);
  }

  function draft() {
    if (!state.draft) {
      var t = clone(state.data.topology || {});
      var b = state.data.bindings || {};
      var pool = function (id) { var k = (b[id] || {}).kea || {}; return (((k.subnets || [])[0] || {}).pools || [])[0] || ""; };
      if (t.lan && t.lan.dhcp && !t.lan.pool) t.lan.pool = pool("lan");
      (t.opt || []).forEach(function (o) { if (o.dhcp && !o.pool) o.pool = pool(o.id); });
      if (!v6Manual() && v6().nets) {
        [["lan", t.lan]].concat((t.opt || []).map(function (o) { return [o.id, o]; })).forEach(function (p) {
          var x = v6net(p[0]);
          if (p[1] && x && !p[1].ipv6 && V6_LABEL[x.mode]) p[1].ipv6 = { mode: x.mode, subnet_id: x.subnet_id };
        });
        if (t.wan && t.wan.ipv6_pd_hint == null && v6().hint != null) t.wan.ipv6_pd_hint = v6().hint;
      }
      state.draft = { wan: t.wan || {}, lan: t.lan || {}, opt: t.opt || [], vpn: t.vpn || [] };
      state.draftBase = JSON.stringify(state.draft);
    }
    return state.draft;
  }
  function draftDirty() { return state.draft && JSON.stringify(state.draft) !== state.draftBase; }
  function peditCount() { var n = 0; Object.keys(state.pedits).forEach(function (s) { n += Object.keys(state.pedits[s]).length; }); return n; }

  function nicOptions(sel, allowNone) {
    var inv = (state.data.inventory || []).filter(function (i) { return i.kind === "ethernet"; });
    var html = allowNone ? '<option value="">— unassigned —</option>' : "";
    var seen = false;
    inv.forEach(function (i) {
      if (i.device === sel) seen = true;
      html += '<option value="' + esc(i.device) + '"' + (i.device === sel ? " selected" : "") + ">" + esc(i.device) +
        " · " + (i.carrier ? "link up" : "no link") + (i.speed_mbit ? " · " + fmtSpeed(i.speed_mbit) : "") + "</option>";
    });
    if (sel && !seen) html += '<option value="' + esc(sel) + '" selected>' + esc(sel) + "</option>";
    return html;
  }
  function field(label, inner, cls) { return '<label class="if-f' + (cls ? " " + cls : "") + '"><span>' + esc(label) + "</span>" + inner + "</label>"; }
  function inp(k, v, ph, extra) { return '<input type="text" class="if-in" data-k="' + k + '" value="' + esc(v || "") + '" placeholder="' + esc(ph || "") + '" spellcheck="false" autocomplete="off"' + (extra || "") + ">"; }
  function chk(k, v, label) { return '<label class="if-chk"><input type="checkbox" class="tw-check" data-k="' + k + '"' + (v ? " checked" : "") + "> " + esc(label) + "</label>"; }

  function ariaIn(html, label) { return html.replace(/^<(input|select)/, '<$1 aria-label="' + esc(label) + '"'); }
  function chkOnly(k, v, label) { return '<input type="checkbox" class="tw-check" data-k="' + k + '"' + (v ? " checked" : "") + ' aria-label="' + esc(label) + '" title="' + esc(label) + '">'; }
  var NONE = '<span class="muted">—</span>';
  var ED_COLS = ["Network", "Port", "Name", "Address / prefix", "DHCP", "DHCP pool", "IPv6", "Subnet ID", "Policy preset", ""];
  // one editor row (td cells in ED_COLS order) for the LAN or an OPT/VLAN
  function netCells(prefix, n, kind) {
    var c = [];
    if (n.vlan != null && kind === "opt") {
      c.push('<span class="if-ed-pair">' + ariaIn('<select class="tw-select if-in" data-k="' + prefix + '.parent">' + nicOptions(n.parent, false) + "</select>", "Parent port") +
        ariaIn(inp(prefix + ".vlan", n.vlan, "VLAN", ' inputmode="numeric" title="VLAN id (1-4094)"'), "VLAN id").replace('class="if-in"', 'class="if-in if-ed-vid"') + "</span>");
    } else {
      c.push(ariaIn('<select class="tw-select if-in" data-k="' + prefix + '.device">' + nicOptions(n.device, kind !== "lan") + "</select>", "Port"));
    }
    c.push(kind !== "lan" ? ariaIn(inp(prefix + ".name", n.name, "e.g. IoT"), "Name") : NONE);
    c.push(ariaIn(inp(prefix + ".address", n.address, "192.168.20.1/24"), "Address / prefix"));
    c.push(chkOnly(prefix + ".dhcp", n.dhcp, "DHCP server"));
    c.push(n.dhcp ? ariaIn(inp(prefix + ".pool", n.pool, "first-last (blank = automatic)", ' title="DHCP pool: first-last (blank = automatic)"'), "DHCP pool") : NONE);
    c.push(v6Field(prefix, n));
    c.push(v6Sid(prefix, n) || NONE);
    return c;
  }
  function edRow(cells, cls, attrs) {
    return '<tr' + (cls ? ' class="' + cls + '"' : "") + (attrs || "") + ">" + cells.map(function (x, i) {
      return '<td data-label="' + esc(ED_COLS[i] || "") + '">' + x + "</td>"; }).join("") + "</tr>";
  }

  function v6Field(prefix, n) {
    if (!state.data.ipv6) return chk(prefix + ".ra", n.ra, "IPv6 RA");
    if (v6Manual()) {
      return '<select class="tw-select if-in if-v6" disabled aria-label="IPv6" title="' + esc(v6Tip(v6net(n.id)) || "IPv6 managed outside TuxWall") +
        '"><option>IPv6 manual</option></select>';
    }
    var m = (n.ipv6 && n.ipv6.mode) || (n.ra ? "ula" : "off");
    return '<select class="tw-select if-in if-v6" data-k="' + prefix + '.ipv6.mode" aria-label="IPv6" title="' + esc(V6_HELP) + '">' +
      ["pd", "ula", "off"].map(function (k) { return '<option value="' + k + '"' + (k === m ? " selected" : "") + ">" + esc(V6_SHORT[k]) + "</option>"; }).join("") + "</select>";
  }
  // the subnet ID sits next to the address (no extra row): only for "Delegated + ULA"
  function v6Sid(prefix, n) {
    if (!state.data.ipv6 || v6Manual() || !n.ipv6 || n.ipv6.mode !== "pd") return "";
    return inp(prefix + ".ipv6.subnet_id", n.ipv6.subnet_id, "ID", ' aria-label="IPv6 subnet ID (hex)" title="' + esc(V6_HELP) + '"')
      .replace('class="if-in"', 'class="if-in if-v6-sid"');
  }
  // WAN: the prefix size to ask the ISP for, next to the mode (no extra row)
  function v6WanField(w) {
    var s = v6();
    if (!state.data.ipv6 || !s.managed) return "";
    if (s.managed === "outside") {
      var d = (s.delegated || []).map(function (p) { return p.prefix; }).join(", ");
      return '<select class="tw-select if-in if-v6-hint" disabled aria-label="IPv6 prefix" title="IPv6 managed outside TuxWall' + esc(d ? " · " + d : "") + '"><option>manual</option></select>';
    }
    var h = w.ipv6_pd_hint == null ? s.hint : +w.ipv6_pd_hint;
    return '<select class="tw-select if-in if-v6-hint" data-k="wan.ipv6_pd_hint" aria-label="IPv6 prefix size to ask the ISP for" title="' +
      esc("IPv6 prefix size to ask the ISP for (DHCPv6-PD): /60 = 16 networks, /56 = 256, or let the ISP decide. " + V6_HELP) + '">' +
      [[60, "/60"], [56, "/56"], [0, "any"]].map(function (o) {
        return '<option value="' + o[0] + '"' + (o[0] === h ? " selected" : "") + ">" + o[1] + "</option>";
      }).join("") + "</select>";
  }
  function v6WanNotes() {
    var s = v6();
    return state.data.ipv6 && s.managed === "tuxwall" && (s.notices || []).length ? '<div class="if-sub">' + esc(s.notices.join(" ")) + "</div>" : "";
  }
  function v6NextSid() {
    var d = draft(), used = {};
    [d.lan].concat(d.opt || []).forEach(function (o) { if (o && o.ipv6 && o.ipv6.subnet_id != null) used[parseInt(o.ipv6.subnet_id, 16)] = 1; });
    var k = 1; while (used[k]) k++;
    return k.toString(16);
  }
  function newOpt(o) {
    if (state.data && state.data.ipv6 && !v6Manual()) {
      var lan = v6net("lan");
      o.ipv6 = { mode: lan && lan.ula ? "ula" : "off", subnet_id: v6NextSid() };
      o.ra = o.ipv6.mode !== "off";
    }
    return o;
  }

  function renderEdit() {
    var box = $("#if-ed");
    if (!box || !state.data) return;
    var d = draft();
    var rows = [];
    var w = d.wan || {};
    var head = function (role, label, sub, extra) {
      return '<span class="if-ed-net">' + roleChip(role, label) + (sub ? ' <span class="if-sub">' + esc(sub) + "</span>" : "") + (extra || "") + "</span>";
    };
    var ppp = w.mode === "pppoe";
    var mode = ariaIn('<select class="tw-select if-in" data-k="wan.mode" data-rerender="1">' + [["dhcp", "DHCP client"], ["static", "Static address"], ["pppoe", "PPPoE login"]]
      .map(function (o) { return '<option value="' + o[0] + '"' + ((w.mode || "dhcp") === o[0] ? " selected" : "") + ">" + o[1] + "</option>"; }).join("") + "</select>", "WAN mode");
    var wzLink = toAdmin() ? ' <a href="#" role="button" class="if-v6to-link" id="if-wz-open" title="Choose the line type (cable, fibre, DSL, PPPoE login...): the wizard fills in the WAN settings; nothing changes until you apply">Connection type…</a>' : "";
    rows.push(edRow([head("wan", "WAN", "uplink", wzLink),
      ariaIn('<select class="tw-select if-in" data-k="' + (ppp ? "wan.port" : "wan.device") + '">' + nicOptions(ppp ? w.port : w.device, false) + "</select>", ppp ? "PPPoE port" : "WAN port"), NONE,
      w.mode === "static" ? '<span class="if-ed-pair">' + mode + ariaIn(inp("wan.address", w.address, "203.0.113.2/24"), "WAN address / prefix") +
        ariaIn(inp("wan.gateway", w.gateway, "203.0.113.1", ' title="Gateway"'), "WAN gateway") + "</span>" :
      ppp ? '<span class="if-ed-pair">' + mode + '<a href="#" role="button" class="if-v6to-link if-wz-sum" id="if-wz-edit" title="' +
        esc("PPPoE login" + (w.user ? " " + w.user : "") + ", MTU " + (w.mtu || ppp0Mtu()) + ": change the login, password or MTU") + '">' +
        esc(w.user ? w.user : "set the login") + "</a></span>" : mode,
      NONE, NONE, v6WanField(w) || NONE, NONE, NONE, ""], "", ' data-ed-row="wan"'));
    var notes = v6WanNotes();
    if (notes) rows.push('<tr class="if-ed-note"><td colspan="' + ED_COLS.length + '">' + notes + "</td></tr>");
    rows.push(edRow([head("lan", "LAN", "main")].concat(netCells("lan", d.lan || {}, "lan"), [NONE, ""]), "", ' data-ed-row="lan"'));
    (d.opt || []).forEach(function (o, k) {
      var isNew = !o.id || !(state.data.topology.opt || []).some(function (x) { return x.id === o.id; });
      var preset = ariaIn('<select class="tw-select if-in" data-preset-new="' + k + '"><option value="">' + (isNew ? "Internet only (IoT) — default" : "keep current rules") + "</option>" +
        Object.keys(PRESETS).map(function (p) { return '<option value="' + p + '"' + (o.__preset === p ? " selected" : "") + ">" + esc(PRESETS[p]) + "</option>"; }).join("") + "</select>", "Policy preset");
      rows.push(edRow([head("opt", (o.id || "new").toUpperCase(), o.vlan != null ? "VLAN" : "", isNew ? ' <span class="if-new">new</span>' : "")]
        .concat(netCells("opt." + k, o, "opt"), [preset, '<button type="button" class="btn btn-sm" data-rm-opt="' + k + '">Remove</button>']),
        (isNew ? "is-new" : "") + (state.focusOpt === o ? " if-focus" : ""), ' data-opt-card="' + k + '"'));
    });
    (d.vpn || []).forEach(function (v) {
      rows.push('<tr class="is-ro"><td data-label="Network">' + head("vpn", "VPN") + '</td><td data-label="Port"><span class="if-dev">' + esc(v.device) + "</span></td>" +
        '<td colspan="' + (ED_COLS.length - 2) + '" class="if-sub">' + esc([v.name, v.address].filter(Boolean).join(" · ")) + " · managed on the WireGuard page</td></tr>");
    });
    box.innerHTML = '<table class="if-nic-table if-ed-table"><thead><tr>' + ED_COLS.map(function (c) { return "<th>" + esc(c) + "</th>"; }).join("") +
      "</tr></thead><tbody>" + rows.join("") + "</tbody></table>";
  }

  function setPath(k, val) {
    var d = draft(), parts = k.split("."), o = d;
    for (var i = 0; i < parts.length - 1; i++) {
      if (parts[i] === "ipv6" && !o.ipv6) o.ipv6 = {};
      o = o[/^\d+$/.test(parts[i]) ? +parts[i] : parts[i]]; if (!o) return;
    }
    var last = parts[parts.length - 1];
    if (k === "wan.mode") { wanMode(d.wan, val); return; }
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

  function planBody() {
    var body = {};
    if (draftDirty()) {
      var d = clone(state.draft);
      var presets = {};
      (d.opt || []).forEach(function (o, k) {
        if (o.__preset) { if (!o.id) o.id = nextOptId(d, k); presets[o.id] = o.__preset; }
        delete o.__preset;
        if (o.vlan === "" || o.vlan == null) { delete o.vlan; delete o.parent; }
        if (!o.dhcp) delete o.pool;
      });
      if (d.lan && !d.lan.dhcp) delete d.lan.pool;
      body.topology = d;
      body.presets = presets;
    } else if (state.draft) {
      body.presets = {};
      (state.draft.opt || []).forEach(function (o) { if (o.__preset && o.id) body.presets[o.id] = o.__preset; });
    }
    if (peditCount()) body.policy = clone(state.pedits);
    return body;
  }
  function nextOptId(d, k) {
    var used = {}; (d.opt || []).forEach(function (o) { if (o.id) used[o.id] = 1; });
    var n = 1; while (used["opt" + n]) n++;
    return "opt" + n;
  }

  function review(target) {
    if (state.planning) return;
    state.planning = true;
    var box = $(target || "#if-plan");
    box.innerHTML = '<div class="card if-plan-card"><span class="muted">Rendering and validating every affected file…</span></div>';
    postJSON("/api/interfaces/plan", planBody()).then(function (p) {
      state.plan = p; state.planTarget = target || "#if-plan";
      renderPlan();
    }).catch(function (e) {
      box.innerHTML = '<div class="card if-plan-card"><p class="if-err">Plan failed: ' + esc(e.message) + "</p></div>";
    }).then(function () { state.planning = false; });
  }

  function renderPlan() {
    var p = state.plan;
    ["#if-plan", "#if-plan-pm"].forEach(function (s) { if (s !== state.planTarget && $(s)) $(s).innerHTML = ""; });
    var box = $(state.planTarget || "#if-plan");
    if (!p || !box) return;
    var h = ['<div class="card if-plan-card"><div class="card-head"><h2>Plan</h2><span class="if-plan-sum">' + esc(p.summary || "") + "</span></div>"];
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
      state.plan = null; state.draft = null; state.pedits = {};
      renderPending(); renderPlan();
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
    if (!pd) return;
    var left = pd.until ? Math.max(0, Math.round((pd.until - Date.now()) / 1000)) : null;
    if (pd.kind === "ipv6-takeover" && !pd.confirmable) { box.innerHTML = "<strong>IPv6 take-over: health check running…</strong>"; return; }
    box.innerHTML = "<strong>" + (pd.after_reboot ? "Written for the next reboot." : pd.kind === "ipv6-takeover" ? "IPv6 take-over applied — confirm to keep it." : "Applied — confirm to keep it.") + "</strong> " +
      (left != null ? '<span class="if-count">' + left + " s left before automatic roll back.</span> " : "") +
      (pd.after_reboot ? "" : '<button type="button" class="btn btn-primary btn-sm" id="if-confirm">Confirm (keep)</button> ') +
      '<button type="button" class="btn btn-sm" id="if-rollback">Roll back now</button>';
    if (left != null && !state.tick) {
      state.tick = setInterval(function () {
        var c = $(".if-count", box);
        var l = Math.max(0, Math.round((state.pending ? state.pending.until - Date.now() : 0) / 1000));
        if (c) c.textContent = l + " s left before automatic roll back.";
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

  /* ------------------------------------------------------------ policy editing (phase 4) */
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
    var n = peditCount();
    var nets = (state.policy.rows || []).filter(function (r) { return r.id !== "wan"; });
    bar.innerHTML = '<button type="button" class="btn btn-sm" id="if-pm-toggle" aria-pressed="' + state.pmEdit + '">' + (state.pmEdit ? "Done editing" : "Edit policy") + "</button>" +
      (state.pmEdit ? '<span class="if-pm-preset"><select class="tw-select if-in" id="if-pm-net" aria-label="Network">' + nets.map(function (r) { return '<option value="' + esc(r.id) + '">' + esc(r.name) + "</option>"; }).join("") +
        '</select><select class="tw-select if-in" id="if-pm-preset" aria-label="Preset">' + Object.keys(PRESETS).map(function (p) { return '<option value="' + p + '">' + esc(PRESETS[p]) + "</option>"; }).join("") +
        '</select><button type="button" class="btn btn-sm" id="if-pm-apply-preset">Use preset</button></span>' : "") +
      '<span class="toolbar-spacer"></span>' + (n ? '<span class="if-sub">' + n + " edited cell" + (n > 1 ? "s" : "") + '</span><button type="button" class="btn btn-sm" id="if-pm-discard">Discard edits</button>' : "") +
      '<button type="button" class="btn btn-primary btn-sm" id="if-pm-review">Review plan</button>';
    $("#if-matrix").classList.toggle("editing", state.pmEdit);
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



  /* ------------------------------------------------------------ VLANs tab */
  function ensureVlanUI() {
    if ($("#if-vlan-tab")) return;
    var first = $('.fw-subtab[data-if-pane="ports"]');
    if (!first) return;
    var b = document.createElement("button");
    b.className = "fw-subtab"; b.type = "button"; b.id = "if-vlan-tab";
    b.setAttribute("data-if-pane", "vlans"); b.setAttribute("role", "tab"); b.setAttribute("aria-selected", "false");
    b.textContent = "VLANs";
    first.parentNode.insertBefore(b, first.nextSibling);
    var body = document.createElement("div");
    body.setAttribute("data-if-body", "vlans"); body.hidden = true;
    body.innerHTML = '<div class="tw-help-slot" data-help="interfaces/vlans"></div>' +
      '<div class="card card-mt if-vl-card"><div class="card-head"><h2>VLANs</h2><span class="toolbar-spacer"></span>' +
      '<button type="button" class="btn btn-sm" id="if-vl-aps">Re-check access points</button>' +
      '<button type="button" class="btn btn-primary btn-sm" id="if-vl-add">Add VLAN</button></div>' +
      '<div class="if-vl-apstat" id="if-vl-apstat" aria-live="polite"></div>' +
      '<div class="if-vl-list" id="if-vl-list"><span class="muted">Loading VLANs…</span></div>' +
      '<div class="if-vl-legacy" id="if-vl-legacy"></div></div>';
    var ports = $('[data-if-body="ports"]');
    ports.parentNode.insertBefore(body, ports.nextSibling);
    if (window.twHelpNotes) window.twHelpNotes.hydrate(body);
  }

  function loadVlans(force, refreshAps) {
    if (state.vlLoading) return;
    if (!force && state.vlans && Date.now() - state.vlAt < 30000) return;
    state.vlLoading = true;
    getJSON("/api/interfaces/vlans" + (refreshAps ? "?refresh=1" : "")).then(function (d) {
      state.vlans = d; state.vlAt = Date.now();
      renderVlans();
      var st = (d.aps || {}).status;
      clearTimeout(state.vlTimer);
      if ((st === "pending" || (d.aps || {}).refreshing) && state.vlPolls < 6) {
        state.vlPolls++;
        state.vlTimer = setTimeout(function () { loadVlans(true); }, 4000);
      } else { state.vlPolls = 0; }
    }).catch(function (e) {
      var l = $("#if-vl-list"); if (l) l.innerHTML = '<p class="if-err">Could not load VLANs: ' + esc(e.message) + "</p>";
    }).then(function () { state.vlLoading = false; });
  }

  function apStatus(d) {
    var a = d.aps || {};
    var when = a.at ? " · checked " + new Date(a.at * 1000).toLocaleTimeString() : "";
    switch (a.status) {
      case "ok":
        return "WiFi: " + a.count + " access point" + (a.count === 1 ? "" : "s") + " via the OpenWrt plugin" + when +
          (a.vlan_list ? "" : " · SSIDs are matched by their OpenWrt network name (the APs report no switch VLANs)") +
          (a.error ? ' · <span class="if-warn">' + esc(a.error) + "</span>" : "") +
          ((d.lan_ssids || []).length ? " · untagged on the LAN: " + d.lan_ssids.map(function (c) { return "<strong>" + esc(c.ssid) + "</strong>"; }).join(", ") : "");
      case "pending": return '<span class="muted">Checking the access points…</span>';
      case "absent": return '<span class="muted">OpenWrt plugin not installed: SSIDs per VLAN are not shown.</span>';
      case "disabled": return '<span class="muted">OpenWrt plugin is disabled: SSIDs per VLAN are not shown.</span>';
      case "unconfigured": return '<span class="muted">OpenWrt plugin has no access points configured.</span>';
      default: return '<span class="if-warn">Access points could not be checked' + (a.error ? ": " + esc(a.error) : "") + "</span>" + when;
    }
  }

  var PSHORT = { allow: "allow", block: "block", established: "return only", dns_dhcp: "DNS + DHCP", custom: "some ports" };
  function vlanCard(v) {
    var link = v.link || {};
    var lk = !link.present ? '<span class="if-link down">missing</span>' : link.carrier ? '<span class="if-link up">up</span>' : '<span class="if-link down">' + esc(link.state || "down") + "</span>";
    var rows = [];
    var row = function (k, val) { rows.push('<div class="if-vl-k">' + esc(k) + '</div><div class="if-vl-v">' + val + "</div>"); };
    row("Interface", "<code>" + esc(v.device) + "</code> on <code>" + esc(v.parent || "?") + "</code> · " + lk);
    row("Subnet", v.subnet ? "<code>" + esc(v.subnet) + "</code> · gateway <code>" + esc(v.gateway) + "</code>" : '<span class="muted">no IPv4 address</span>');
    row("DHCP", v.dhcp ? yesno(true) + " pool <code>" + esc((v.pools || []).join(", ") || "—") + "</code> · <strong>" + esc(v.leases) + "</strong> active lease" + (v.leases === 1 ? "" : "s") +
      (v.reservations ? " · " + esc(v.reservations) + " reserved" : "") + (v.dhcp_listening === false ? ' <span class="if-warn">Kea not listening</span>' : "") : yesno(false));
    var x6 = v.id ? v6net(v.id) : null;
    if (x6) row("IPv6", '<span title="' + esc(v6Tip(x6)) + '">' + esc(x6.mode === "manual" ? "manual" : V6_LABEL[x6.mode] || x6.mode) + "</span>" +
      ((x6.prefixes || []).length ? " " + x6.prefixes.map(function (p) { return "<code>" + esc(p) + "</code>"; }).join(" ") :
        x6.mode === "pd" ? ' <span class="muted">no /64 yet</span>' : ""));
    else row("IPv6 RA", v.ra ? yesno(true) + " " + (v.ra_prefixes || []).map(function (p) { return "<code>" + esc(p) + "</code>"; }).join(" ") : yesno(false));
    var p = v.policy;
    if (p) {
      var chips = p.out.map(function (c) {
        return '<span class="if-vl-pc st-' + esc(c.state) + '" title="' + esc(v.name + " → " + c.name + ": " + (STATE_LABEL[c.state] || c.state) + (c.source === "iptables" ? " (raw iptables rule)" : "") + (c.exceptions && c.dst !== "gw" ? "; " + c.exceptions + " narrower rule(s) checked first" : "")) + '">→ ' +
          esc(c.dst === "gw" ? "Gateway" : c.dst === "wan" ? "Internet" : c.name) + " " + esc(PSHORT[c.state] || c.state) + (c.exceptions && c.dst !== "gw" ? " +" + c.exceptions : "") + "</span>";
      }).concat(p["in"].filter(function (c) { return c.src !== "wan"; }).map(function (c) {
        return '<span class="if-vl-pc in st-' + esc(c.state) + '" title="' + esc(c.name + " → " + v.name + ": " + (STATE_LABEL[c.state] || c.state)) + '">← ' + esc(c.name) + " " + esc(PSHORT[c.state] || c.state) + "</span>";
      }));
      row("Policy", '<div><strong>' + esc(p.preset.label) + '</strong> <button type="button" class="btn btn-sm if-vl-mx" data-vl-mx="' + esc(v.id) + '">Matrix</button></div><div class="if-vl-pcs">' + chips.join("") + "</div>" +
        ((p.legacy || []).length ? '<div class="if-sub">' + p.legacy.length + " polic" + (p.legacy.length === 1 ? "y" : "ies") + " from the old VLANs page (shown in the matrix cells)</div>" : ""));
    } else {
      row("Policy", '<span class="muted">not in the policy matrix (not in the interface record)</span>');
    }
    var aps = v.aps || [];
    var ast = ((state.vlans || {}).aps || {}).status;
    row("WiFi", aps.length ? aps.map(function (c) {
      return '<span class="if-vl-ssid"><strong>' + esc(c.ssid) + "</strong> on " + esc(c.aps.join(", ")) + ' <span class="if-sub">' + esc(c.clients) + " client" + (c.clients === 1 ? "" : "s") + " · network " + esc(c.network) + (c.match === "name" ? " (matched by name)" : "") + "</span></span>";
    }).join("") : '<span class="muted">' + (ast === "ok" ? "no SSID carries this VLAN" : ast === "pending" ? "checking…" : "unknown") + "</span>");
    var acts = v.managed
      ? '<button type="button" class="btn btn-sm" data-vl-edit="' + esc(v.id) + '">Edit</button><button type="button" class="btn btn-sm btn-danger" data-vl-rm="' + esc(v.id) + '">Remove</button>'
      : '<button type="button" class="btn btn-sm" data-vl-adopt="' + esc(v.device) + '">Add to record</button>';
    return '<div class="if-vl-item' + (v.managed ? "" : " unmanaged") + '" data-vl="' + esc(v.device) + '"><div class="if-vl-head">' +
      '<span class="if-chip if-role-opt">VLAN ' + esc(v.vlan) + '</span> <strong class="if-vl-name">' + esc(v.name) + "</strong>" +
      (v.id ? ' <span class="if-sub">' + esc(String(v.id).toUpperCase()) + "</span>" : ' <span class="if-warn">not in interfaces.json</span>') +
      '<span class="toolbar-spacer"></span>' + acts + '</div><div class="if-vl-grid">' + rows.join("") + "</div></div>";
  }

  function renderVlans() {
    var d = state.vlans, list = $("#if-vl-list");
    if (!d || !list) return;
    var apEl = $("#if-vl-apstat"), apSt = (d.aps || {}).status;
    apEl.innerHTML = apStatus(d);
    apEl.dataset.state = ["ok", "pending", "absent", "disabled", "unconfigured"].indexOf(apSt) >= 0 ? apSt : "error";
    list.innerHTML = (d.vlans || []).length ? d.vlans.map(vlanCard).join("") :
      '<p class="muted">No VLANs yet. Use Add VLAN to tag a new network on a port.</p>';
    var lp = d.legacy_policies || [];
    $("#if-vl-legacy").innerHTML = lp.length
      ? '<p class="bl-note">Inter-VLAN rules from the former VLANs page (<code>/etc/tuxwall/vlans.json</code>); the matrix cells show them too. ' +
        "Remove deletes the ufw rule and the entry; new rules: the policy matrix or Firewall.</p>" +
        '<ul class="if-list if-vl-legacy-list">' + lp.map(function (x) {
          return "<li><code>" + esc(x.rule || x.src + " → " + x.dst) + "</code>" +
            (x.cell ? " → matrix cell " + esc(x.cell[0]) + "→" + esc(x.cell[1]) : ' <span class="if-warn">(no matching networks)</span>') +
            (x.id ? ' <button type="button" class="btn btn-sm btn-danger" data-vl-legacy-rm="' + esc(x.id) + '" data-rule="' + esc(x.rule || "") + '">Remove</button>' : "") + "</li>";
        }).join("") + "</ul>"
      : '<p class="bl-note">No inter-VLAN rules from the former VLANs page; the matrix on the Policy tab shows the effective rules.</p>';
  }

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
  function focusOptCard(k, field) {
    var card = $('[data-opt-card="' + k + '"]');
    if (!card) return;
    card.scrollIntoView({ block: "center", behavior: "smooth" });
    var el = $('[data-k="opt.' + k + "." + (field || "name") + '"]', card) || $("input, select", card);
    if (el) el.focus({ preventScroll: true });
  }
  function optIndex(id) {
    var opts = draft().opt || [];
    for (var k = 0; k < opts.length; k++) if (opts[k].id === id) return k;
    return -1;
  }
  function vlanAdd(meta) {
    withData(function () {
      var d = draft();
      var o = meta || newOpt({ name: "", vlan: "", parent: (d.lan || {}).device || "", address: "", dhcp: true, ra: false });
      d.opt.push(o);
      state.focusOpt = o;
      showPane("edit"); renderEdit();
      focusOptCard(d.opt.length - 1, meta ? "name" : "vlan");
    });
  }
  function vlanEdit(id) {
    withData(function () {
      var k = optIndex(id);
      if (k < 0) { setStatus("That VLAN is not in the editor's record; refresh the page.", true); return; }
      state.focusOpt = draft().opt[k];
      showPane("edit"); renderEdit(); focusOptCard(k, "name");
    });
  }
  function vlanRemove(id) {
    withData(function () {
      var k = optIndex(id);
      if (k < 0) return;
      var o = draft().opt.splice(k, 1)[0];
      state.focusOpt = null;
      showPane("edit"); renderEdit();
      setStatus("Removed " + (o.name || o.id) + " (VLAN " + o.vlan + ") from the draft. Review the plan below; nothing changes until Apply.");
      review("#if-plan");
      var pl = $("#if-plan"); if (pl) pl.scrollIntoView({ block: "start", behavior: "smooth" });
    });
  }
  function vlanAdopt(dev) {
    var v = ((state.vlans || {}).vlans || []).filter(function (x) { return x.device === dev; })[0];
    if (!v) return;
    vlanAdd({ name: v.name !== dev ? v.name : "", vlan: +v.vlan || v.vlan, parent: v.parent, device: dev, address: v.address, dhcp: false, ra: false });
  }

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
  window.twIfVlanAdd = function () { if (window.twGo) window.twGo("interfaces", "vlans").then(function () { vlanAdd(); }); };

  function setStatus(msg, err) {
    var s = $("#if-status");
    s.textContent = msg || "";
    s.classList.toggle("err", !!err);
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
      })
      .catch(function (e) { setStatus("Could not load interfaces: " + e.message, true); })
      .then(function () { state.loading = false; });
  }

  /* ------------------------------------------------------------ IPv6 take-over wizard (3.5.3) */
  var TO = { res: null, job: null, id: "", poll: 0, tick: 0, busy: false };
  function toAdmin() { var a = window.twAgent; return !(a && a.isAdmin) || a.isAdmin(); }
  function toActions() {
    var s = v6();
    if (!state.data || !state.data.ipv6 || !toAdmin()) return "";
    if (s.managed === "outside") return '<a href="#" role="button" class="if-v6to-link" id="if-v6to-open" title="IPv6 is managed outside TuxWall: move this hand-made setup to TuxWall (preview first; nothing changes until you apply)">Take over…</a>';
    if (s.takeover && s.takeover.available) return '<a href="#" role="button" class="if-v6to-link" id="if-v6to-undo" title="Restore the IPv6 setup from before the take-over (its backup)">Undo take-over</a>';
    return "";
  }
  function toModal() {
    var m = $("#if-v6to-modal");
    if (m) return m;
    m = document.createElement("div");
    m.className = "modal"; m.id = "if-v6to-modal"; m.hidden = true;
    m.innerHTML = '<div class="modal-box modal-m" role="dialog" aria-modal="true" aria-labelledby="if-v6to-title">' +
      '<button type="button" class="modal-close" id="if-v6to-close" aria-label="Close">&times;</button>' +
      '<h3 id="if-v6to-title">Take over IPv6 prefix delegation</h3>' +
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

  /* ------------------------------------------------------------ events */
  view.addEventListener("click", function (e) {
    if (e.target.id === "if-v6to-modal") { toClose(); return; }
    if (e.target.id === "if-wz-modal") { wzClose(); return; }
    var wb = e.target.closest("#if-wz-open, #if-wz-edit, #if-wz-close, #if-wz-cancel, #if-wz-test, #if-wz-use");
    if (wb) {
      e.preventDefault();
      ({ "if-wz-open": wzOpen, "if-wz-edit": wzOpen, "if-wz-close": wzClose, "if-wz-cancel": wzClose, "if-wz-test": wzTest, "if-wz-use": wzUse })[wb.id]();
      return;
    }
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
      if (tab.dataset.ifPane === "vlans") loadVlans(false);
      return;
    }
    var cell = e.target.closest(".if-mx-cell");
    if (cell) { state.sel = { r: cell.dataset.r, c: cell.dataset.c }; showCell(state.sel); return; }
    if (e.target.closest("#if-refresh")) { state.draft = null; load(true); if (state.vlans) loadVlans(true); return; }
    var t = e.target.closest("button");
    if (!t) return;
    var d, inv, used, free;
    switch (t.id) {
      case "if-add-opt":
        d = draft(); used = {};
        [d.wan, d.lan].concat(d.opt).forEach(function (n) { if (n && n.device) used[n.device] = 1; });
        inv = (state.data.inventory || []).filter(function (i) { return i.kind === "ethernet" && !used[i.device]; });
        free = inv[0] ? inv[0].device : "";
        d.opt.push(newOpt({ name: "", device: free, address: "", dhcp: true, ra: false }));
        renderEdit(); return;
      case "if-add-vlan":
        d = draft();
        d.opt.push(newOpt({ name: "", vlan: "", parent: (d.lan || {}).device || "", address: "", dhcp: true, ra: false }));
        renderEdit(); return;
      case "if-vl-add": vlanAdd(); return;
      case "if-vl-aps": state.vlPolls = 0; loadVlans(true, true); return;
      case "if-reset": state.draft = null; state.plan = null; state.focusOpt = null; renderEdit(); renderPlan(); $("#if-plan").innerHTML = ""; return;
      case "if-review": review("#if-plan"); return;
      case "if-apply": doApply(); return;
      case "if-confirm": pendingAction("confirm"); return;
      case "if-rollback": pendingAction("rollback"); return;
      case "if-pm-toggle": state.pmEdit = !state.pmEdit; renderPolicyBar(); showCell(state.sel); return;
      case "if-pm-apply-preset": usePreset($("#if-pm-net").value, $("#if-pm-preset").value); renderPolicy(); renderPolicyBar(); return;
      case "if-pm-discard": state.pedits = {}; renderPolicy(); renderPolicyBar(); return;
      case "if-pm-review": review("#if-plan-pm"); return;
      case "if-cell-undo": if (state.sel) { setCell(state.sel.r, state.sel.c, ""); renderPolicy(); renderPolicyBar(); } return;
    }
    if (t.hasAttribute("data-rm-opt")) { draft().opt.splice(+t.getAttribute("data-rm-opt"), 1); renderEdit(); return; }
    if (t.hasAttribute("data-vl-edit")) { vlanEdit(t.getAttribute("data-vl-edit")); return; }
    if (t.hasAttribute("data-vl-rm")) { vlanRemove(t.getAttribute("data-vl-rm")); return; }
    if (t.hasAttribute("data-vl-adopt")) { vlanAdopt(t.getAttribute("data-vl-adopt")); return; }
    if (t.hasAttribute("data-vl-legacy-rm")) { legacyRemove(t); return; }
    if (t.hasAttribute("data-vl-mx")) {
      var zid = t.getAttribute("data-vl-mx");
      showPane("policy"); state.sel = { r: zid, c: "wan" }; showCell(state.sel);
      var c0 = $('.if-mx-cell[data-r="' + zid + '"]'); if (c0) c0.scrollIntoView({ block: "center", behavior: "smooth" });
    }
  });

  function onField(e) {
    var el = e.target;
    if (el.id === "if-v6to-hint" || (el.classList && el.classList.contains("if-v6to-net"))) { toPreview(); return; }
    if (el.id && el.id.indexOf("if-wz-") === 0) { if (e.type === "change") wzField(el); return; }
    if (el.id === "if-cell-sel" && state.sel) {
      setCell(state.sel.r, state.sel.c, el.value); renderPolicy(); renderPolicyBar(); return;
    }
    if (el.hasAttribute && el.hasAttribute("data-preset-new")) {
      draft().opt[+el.getAttribute("data-preset-new")].__preset = el.value || undefined; return;
    }
    var k = el.getAttribute && el.getAttribute("data-k");
    if (!k) return;
    setPath(k, el.type === "checkbox" ? el.checked : el.value.trim());
    if (e.type === "change" && /\.address$/.test(k) && dropStalePool(k.replace(/\.address$/, ""))) { renderEdit(); return; }
    if (e.type === "change" && (el.type === "checkbox" || el.tagName === "SELECT")) renderEdit();
  }
  view.addEventListener("input", function (e) { if (e.target.type !== "checkbox" && e.target.tagName !== "SELECT") onField(e); });
  view.addEventListener("change", onField);
  view.addEventListener("toggle", function (e) {
    var det = e.target;
    if (!det.classList || !det.classList.contains("if-diff") || !det.open || !state.plan) return;
    var f = (state.plan.files || [])[+det.getAttribute("data-diff")];
    var b = det.querySelector(".if-diff-body");
    if (f && b && !b.firstChild) b.innerHTML = diffHTML((state.plan.diffs || {})[f.path]);
  }, true);

  view.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && $("#if-v6to-modal") && !$("#if-v6to-modal").hidden) { toClose(); return; }
    if (e.key === "Escape" && $("#if-wz-modal") && !$("#if-wz-modal").hidden) { wzClose(); return; }
    var cell = e.target.closest && e.target.closest(".if-mx-cell");
    if (!cell || (e.key !== "Enter" && e.key !== " ")) return;
    e.preventDefault();
    state.sel = { r: cell.dataset.r, c: cell.dataset.c }; showCell(state.sel);
  });

  function onShow() {
    load(false);
    var vb = $('[data-if-body="vlans"]');
    if (vb && !vb.hidden) loadVlans(false);
  }
  ensureEditUI();
  new MutationObserver(function () { if (!view.hidden) onShow(); })
    .observe(view, { attributes: true, attributeFilter: ["hidden"] });
  if (!view.hidden) onShow();
})();
