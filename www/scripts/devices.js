/* Device monitoring UI (3.3.7): the device panel and quarantine dialog on
   Clients (rows of the device table open it - dashboard.js merges the
   inventory into the lease table and calls twDevices.open), the "Flagged
   devices" figure on the Overview Security monitor, and Security > Local:
   status cards (Flagged, Quarantined, New 24 h, Active clients = seen in the
   last 10 minutes, Threat feeds; clickable), the device threats table (with
   "Show silenced"), silence rules (Silenced card + the Silence dialog, also
   on the device panel's findings), Detector tuning (behaviour detectors:
   Off / Shadow / On, their shadow findings with Silence / Mark expected),
   monitoring sources and their warnings
   (Suricata without a LAN interface, Zeek without MACs / with bad checksums;
   the Zeek "Ignore checksums" switch), threat intelligence (feeds, abuse.ch
   Auth-Key, local indicators). System > Alerts > Device alerts. The same
   source warnings show on Clients with a link to Security > Local
   ([data-tw-local="<card id>"] -> window.twSecurity.open; the old
   Settings > Threat links land there too). Every finding row (device panel,
   Security > Local table) has a "What to do" detail row from the server's
   guidance (finding kind x device type); IDS findings in the panel also
   "Suppress rule" (window.twSuricataSuppress, scripts/suricata-suppress.js).
   Data: GET /api/devices/summary, /feeds (everyone), /api/devices/<id>,
   /indicators, /alerts, /silence, /detectors, /findings/recent[?silenced=1] (admin);
   POST /api/devices/<id>/{quarantine,unquarantine,rename,expected,new-ack},
   /api/devices/feeds/{update,key}, /api/devices/indicators, /alerts,
   /silence, /zeek-checksums, /detectors (admin + same Origin).
   The per-device outbound profile ("LAN Device Activity", formerly a
   Security card) comes from GET /api/security/zeek. Markup: index.html
   (#dev-modal, #dev-q-modal, #dev-s-modal, #dev-stats, #dev-threat-card,
   #dev-threat-table, #dev-silence-card, #dev-tune-card, #dev-tune-table,
   #dev-src-card, #dev-zeek-ck,
   #dev-src-hint, #ti-card, #ti-viewer-card, #dev-alerts-card, #ov-dev-flagged);
   shared classes only (card, modal, badge, dot, btn, stat-card, cs-set,
   fw-switch, vl-info, alerts-grid, ov-kv, chart-legend, bw-canvas). */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
  const confirmDlg = (msg) => (window.twConfirm || ((m) => Promise.resolve(window.confirm(m))))(msg);
  const SEV_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
  const SEV_CLASS = { critical: "badge-err", high: "sev-HIGH", medium: "sev-MEDIUM", low: "badge-static", info: "badge-static" };
  const HEALTH = {
    critical: ["Critical", "badge-err", "dot-err"], warning: ["Warning", "sev-MEDIUM", "dot-warn"],
    new: ["New", "", "dot-new"], normal: ["Normal", "badge-ok", "dot-ok"],
  };
  const KIND_LABEL = {
    c2_connection: "Botnet C2 connection", intel_connection: "Malware host connection",
    intel_attempt: "Blocked/failed connection attempt", intel_inbound: "Inbound from a listed host",
    dns_lookup: "Malware domain lookup", dns_blocked: "Blocked malware domain lookup", ids_alert: "IDS alert",
    beaconing: "Beaconing", dns_bypass: "DNS bypass", internal_scan: "Internal scanning",
  };
  const EXPIRY_LABEL = { none: "No expiry", "1h": "1 hour", "24h": "24 hours", "7d": "7 days" };
  const SILENCE_EXPIRY = { "7d": "7 days", "30d": "30 days", forever: "Forever" };
  const POLL_MS = 30000;

  let isAdmin = false;
  let roleKnown = false;
  let activeView = "";
  let pollTimer = null;
  let current = null;           // {id, detail, zeek}
  let tiData = null;
  let recent = [];              // newest not-expected findings (admin), for the Security card + popup
  let recentHidden = 0;         // silenced findings left out of `recent`
  let showSilenced = false;
  let silenceRules = null;
  let zeekPoll = null;
  const openGuides = new Set();  // "What to do" rows left open (survive re-renders)

  // ── helpers ──────────────────────────────────────────────────────────────
  async function getJSON(url, timeoutMs = 20000) {
    const ctl = typeof AbortController === "function" ? new AbortController() : null;
    const timer = ctl ? setTimeout(() => ctl.abort(), timeoutMs) : null;
    let res;
    try {
      res = await fetch(url, { cache: "no-store", credentials: "same-origin", signal: ctl ? ctl.signal : undefined });
    } catch (e) {
      throw new Error(e && e.name === "AbortError" ? `No answer from the router after ${Math.round(timeoutMs / 1000)} s` : (e && e.message) || "Network error");
    } finally {
      if (timer) clearTimeout(timer);
    }
    let d = null;
    try { d = await res.json(); } catch (_) { d = null; }
    if (!res.ok) throw Object.assign(new Error((d && d.error) || `HTTP ${res.status}`), { status: res.status, data: d });
    return d || {};
  }

  async function post(url, body) {
    const res = await fetch(url, {
      method: "POST", headers: { "Content-Type": "application/json" }, credentials: "same-origin",
      cache: "no-store", body: JSON.stringify(body || {}),
    });
    let d = null;
    try { d = await res.json(); } catch (_) { d = null; }
    return { status: res.status, ok: res.ok && d && d.ok !== false, data: d || {} };
  }

  function bytes(n) {
    n = Number(n) || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1073741824) return `${(n / 1048576).toFixed(1)} MB`;
    return `${(n / 1073741824).toFixed(2)} GB`;
  }
  const num = (n) => (Number(n) || 0).toLocaleString();
  function ago(ts) {
    if (!ts) return "—";
    const d = Math.max(0, Math.floor(Date.now() / 1000 - ts));
    if (d < 60) return "just now";
    if (d < 3600) return `${Math.floor(d / 60)} min ago`;
    if (d < 86400) return `${Math.floor(d / 3600)} h ago`;
    return `${Math.floor(d / 86400)} d ago`;
  }
  const when = (ts) => (ts ? new Date(ts * 1000).toLocaleString() : "—");
  const sevBadge = (sev) => `<span class="badge ${SEV_CLASS[sev] || ""}">${esc(SEV_LABEL[sev] || sev || "?")}</span>`;
  function healthBadge(h) {
    const x = HEALTH[h] || HEALTH.normal;
    return `<span class="badge ${x[1]}">${x[0]}</span>`;
  }
  function cssVar(name, fb) {
    const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    return v || fb;
  }
  function kv(label, value, raw) {
    return `<div class="ov-kv-row"><span class="ov-kv-label">${esc(label)}</span><span class="ov-kv-value">${raw ? value : esc(value)}</span></div>`;
  }

  // ── "What to do" (server-side guidance per finding kind x device type) ───
  // A ghost button with the shared chevron opens a detail row under the
  // finding (Security > Local table and the device panel).
  const CHEV = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>';
  function guideId(scope, fid) {
    return `dev-g-${scope}-${String(fid || "").replace(/[^A-Za-z0-9_-]/g, "_")}`;
  }
  function guideBtn(id, g) {
    if (!g) return "";
    const open = openGuides.has(id);
    return `<button class="btn btn-sm btn-ghost dev-guide-btn" type="button" data-dev-guide="${esc(id)}" aria-expanded="${open}" aria-controls="${esc(id)}" title="What this means and what to do">${CHEV}<span>What to do</span></button>`;
  }
  function guideRow(id, g, cols) {
    if (!g) return "";
    const steps = (g.steps || []).map((x) => `<li>${esc(x)}</li>`).join("");
    return `<tr class="dev-guide-row tw-detail-row" id="${esc(id)}"${openGuides.has(id) ? "" : " hidden"}><td colspan="${cols}">
        <div class="dev-guide"><p><b>What this means:</b> ${esc(g.meaning)}</p>
        <p class="dev-guide-h"><b>What to do</b></p><ol>${steps}</ol>
        ${g.expected_hint ? `<p class="muted">${esc(g.expected_hint)}</p>` : ""}</div></td></tr>`;
  }
  function toggleGuide(btn) {
    const id = btn.dataset.devGuide;
    const row = $(id);
    if (!row) return;
    row.hidden = !row.hidden;
    if (row.hidden) openGuides.delete(id); else openGuides.add(id);
    btn.setAttribute("aria-expanded", row.hidden ? "false" : "true");
  }

  // ── Security > Local status cards + Overview figure ─────────────────────
  async function loadSummary() {
    let s;
    try {
      s = await getJSON("/api/devices/summary");
    } catch (_) {
      return;
    }
    const ov = $("ov-dev-flagged");
    if (ov) {
      ov.textContent = s.available ? num(s.flagged) : "—";
      ov.title = s.available
        ? `${num(s.flagged)} flagged · ${num(s.quarantined)} quarantined · ${num(s.devices)} devices`
        : "Device monitoring has no data yet";
    }
    renderStats(s);
    renderThreatCard(s);
    renderSourceHint(s.warnings || []);
  }

  // links to a card of Security > Local (formerly Settings > Threat)
  const localLink = (card, text) => `<a href="#security/local" data-tw-local="${card}">${esc(text)}</a>`;

  function warningLines(list) {
    return list.map((w) => `<p>${esc(w.text)}.</p>`).join("");
  }

  // Clients page: why some detections are missing (DW-2 / DW-12)
  function renderSourceHint(list) {
    const el = $("dev-src-hint");
    if (!el) return;
    el.hidden = !list.length;
    el.innerHTML = list.length ? `${warningLines(list)}<p>How to fix it: ${localLink("dev-src-card", "Security → Local → Monitoring sources")}.</p>` : "";
  }

  function untilText(ts) {
    const d = Math.max(0, Math.floor(ts - Date.now() / 1000));
    if (d < 3600) return `${Math.max(1, Math.floor(d / 60))} min`;
    if (d < 86400) return `${Math.floor(d / 3600)} h`;
    return `${Math.floor(d / 86400)} d`;
  }

  function setStat(key, value, sub, tone) {
    const v = $(`dev-st-${key}`);
    const sb = $(`dev-st-${key}-sub`);
    const card = $(`dev-st-${key}-card`);
    if (v) v.textContent = value;
    if (sb) sb.textContent = sub || "";
    if (card) {
      if (tone) card.dataset.tone = tone;
      else delete card.dataset.tone;
    }
  }

  // Tripwire/Deception-style tiles; viewers get counts only (no device
  // names or reasons in the sub-texts)
  function renderStats(s) {
    if (!$("dev-stats")) return;
    if (!s.available) {
      ["flagged", "quar", "new", "active"].forEach((k) => setStat(k, "—", k === "flagged" ? "no data yet" : ""));
    } else {
      const w = s.worst;
      setStat("flagged", num(s.flagged),
        s.flagged ? (isAdmin && w ? w.reason : `${num(s.critical)} critical · ${num(s.warning)} warning`)
          : (s.findings_silenced ? `none · ${num(s.findings_silenced)} silenced` : "none"),
        s.flagged ? "red" : "");
      setStat("quar", num(s.quarantined),
        !s.quarantined ? "none"
          : s.quarantine_next_expiry ? `next ends in ${untilText(s.quarantine_next_expiry)}` : "no expiry",
        s.quarantined ? "amber" : "");
      const zones = Object.entries(s.new_zones || {});
      setStat("new", num(s.new_24h),
        !s.new_24h ? "none today" : zones.map(([z, n]) => `${num(n)} on ${z}`).join(" · "));
      setStat("active", num(s.active != null ? s.active : s.online), `of ${num(s.devices)} known`);
    }
    setStat("feeds", s.feeds_total ? `${num(s.feeds_ok)}/${num(s.feeds_total)}` : "—",
      s.key_missing ? "needs key" : s.key_set ? "key set" : s.feeds_total ? "current / enabled" : "",
      s.feeds_total && (s.feeds_ok < s.feeds_total || s.key_missing) ? "amber" : "");
    const live = $("dev-st-live");
    if (live) live.textContent = s.available ? `${num(s.flagged)} flagged, ${num(s.quarantined)} quarantined, ${num(s.new_24h)} new, ${num(s.active)} active` : "";
  }

  function statClick(card) {
    const k = card.dataset.devSt;
    if (k === "flagged" || k === "quarantined") {
      if (window.twClients) window.twClients.showFlagged(true);
    } else if (k === "new") {
      if (window.twClients && window.twClients.showNewest) window.twClients.showNewest();
    } else if (k === "active") {
      if (window.twClients) window.twClients.showFlagged(false);
    } else if (k === "feeds") {
      const t = isAdmin ? $("ti-card") : $("ti-viewer-card");
      if (t && !t.hidden) t.scrollIntoView({ block: "start", behavior: "smooth" });
    }
  }

  function renderThreatCard(s) {
    const card = $("dev-threat-card");
    const body = $("dev-threat-body");
    if (!card || !body) return;
    card.hidden = !roleKnown;
    const hint = $("dev-threat-hint");
    if (!s.available) {
      if (hint) hint.textContent = "not running";
      body.hidden = false;
      body.innerHTML = `<p class="vl-info">Device monitoring has no data yet — tuxwall-devicewatch.service is not running or has not finished its first pass.</p>`;
      return;
    }
    if (hint) hint.textContent = s.running ? `${num(s.devices)} devices · ${num(s.active != null ? s.active : s.online)} active` : "engine stalled — data may be old";
    const warn = (s.warnings || []).length
      ? `<div class="vl-info">${warningLines(s.warnings)}<p>How to fix it: ${localLink("dev-src-card", "Monitoring sources")} (below).</p></div>` : "";
    const viewer = isAdmin ? "" : `<p class="muted dev-threat-recent">Details are for administrators</p>`;
    body.innerHTML = `${warn}${viewer}`;
    body.hidden = !(warn || viewer);
    const rec = $("dev-threat-recent");
    if (rec) rec.hidden = !isAdmin;
    const sw = $("dev-thr-silenced-wrap");
    if (sw) sw.hidden = !isAdmin;
    if (isAdmin) {
      renderRecent();
      loadRecent();
    }
  }

  // ── recent threats: Security ▸ Local table (25 rows, then "Show all") ───
  // The table is static markup (#dev-threat-table) so dashboard.js's shared
  // row-cap helper can attach to it at page load.
  async function loadRecent() {
    try {
      const d = await getJSON(`/api/devices/findings/recent?limit=50${showSilenced ? "&silenced=1" : ""}`);
      recent = Array.isArray(d.findings) ? d.findings : [];
      recentHidden = Number(d.silenced_hidden) || 0;
    } catch (_) {
      return;
    }
    renderRecent();
  }

  const ACTION_LABEL = {
    blocked: "blocked", attempted: "attempted, no answer", lookup: "looked up", contacted: "contacted",
    beacon: "regular check-ins", dns: "own encrypted DNS", scanned: "scan pattern",
  };

  function recentRows(list) {
    return list.map((x, i) => {
      // a new device (Inventory): no host involved, dismissed instead of marked expected
      const isNew = x.kind === "new_device";
      const host = isNew
        ? `—${x.detail ? `<br><span class="muted">${esc(x.detail)}</span>` : ""}`
        : `<span class="mono">${esc(x.indicator || "—")}</span><br><span class="muted">${esc(ACTION_LABEL[x.action] || x.action)}</span>`;
      const act = isNew
        ? `<button class="btn btn-sm btn-ghost" type="button" data-dev-new-ack="${esc(x.device)}" title="Dismiss: removes this new-device row">Dismiss</button>`
        : x.silenced
          ? `<span class="badge badge-static" title="Hidden by a silence rule (Silenced card below)">Silenced</span>
             <button class="btn btn-sm btn-ghost" type="button" data-dev-unsilence="${esc(x.silenced)}" title="Remove the silence rule that hides this finding">Unsilence</button>`
          : `<button class="btn btn-sm btn-ghost" type="button" data-dev-silence-row="${i}" title="Silence: a rule for this and similar findings (all devices, this device, a domain, a kind)">Silence</button>
             <button class="btn btn-sm btn-ghost" type="button" data-dev-thr-exp="${esc(x.id)}" data-dev="${esc(x.device)}" title="Mark as expected: stops counting toward health and stops its alerts">Mark expected</button>`;
      const gid = guideId("r", x.id);
      return `<tr class="${x.silenced ? "dev-f-expected" : ""}">
        <td>${sevBadge(x.severity)}</td>
        <td>${esc(x.feed)}</td>
        <td>${host}</td>
        <td><a href="#clients" data-dev-goto="${esc(x.device)}">${esc(x.device_name || x.device)}</a></td>
        <td title="${esc(when(x.ts))}">${esc(ago(x.ts))}</td>
        <td class="td-right dev-row-acts">${guideBtn(gid, x.guidance)}${act}</td>
      </tr>${guideRow(gid, x.guidance, 6)}`;
    }).join("");
  }

  function renderRecent() {
    const table = $("dev-threat-table");
    if (!table) return;
    const wrap = table.closest(".table-wrap");
    const empty = $("dev-threat-empty");
    table.tBodies[0].innerHTML = recentRows(recent);
    if (wrap) wrap.hidden = !recent.length;
    if (empty) {
      empty.hidden = !!recent.length;
      empty.textContent = recentHidden ? `No threats in the last 30 days except ${num(recentHidden)} silenced` : "No threats in the last 30 days";
    }
    const n = $("dev-thr-silenced-n");
    if (n) n.textContent = !showSilenced && recentHidden ? `(${num(recentHidden)} hidden)` : "";
  }

  async function markExpected(btn) {
    if (!(await confirmDlg("Mark this finding as expected? It stops counting toward the device's health and stops its alerts. Unmark it any time from the device panel."))) return;
    btn.disabled = true;
    const r = await post(`/api/devices/${btn.dataset.dev}/expected`, { finding: btn.dataset.devThrExp, expected: true });
    if (!r.ok) {
      btn.disabled = false;
      const msg = $("dev-thr-msg");
      if (msg) msg.textContent = r.data.error || "Failed";
      return;
    }
    await loadRecent();
    loadSummary();
    if (window.twClients) window.twClients.refresh();
  }

  async function dismissNew(btn) {
    btn.disabled = true;
    const r = await post(`/api/devices/${btn.dataset.devNewAck}/new-ack`, {});
    if (!r.ok) {
      btn.disabled = false;
      const msg = $("dev-thr-msg");
      if (msg) msg.textContent = r.data.error || "Failed";
      return;
    }
    await loadRecent();
  }

  function localPaneVisible() {
    const p = document.querySelector('#view-security .fw-pane[data-sec-pane="local"]');
    return !!p && !p.hidden;
  }

  function schedulePoll() {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = null;
    const local = activeView === "security" && localPaneVisible();
    if (local) loadFeeds();
    if (activeView === "overview" || activeView === "clients" || local) {
      loadSummary();
      pollTimer = setInterval(() => { if (!document.hidden) loadSummary(); }, POLL_MS);
    }
  }

  // ── device panel ─────────────────────────────────────────────────────────
  function modal() { return $("dev-modal"); }

  function closePanel() {
    const m = modal();
    if (m) m.hidden = true;
    current = null;
  }

  async function open(id) {
    const m = modal();
    if (!m || !isAdmin) return;
    current = { id, detail: null, zeek: null };
    $("dev-body").innerHTML = `<p class="muted">Loading…</p>`;
    m.hidden = false;
    await reload();
  }

  async function reload() {
    if (!current) return;
    const id = current.id;
    const [detail, zeek] = await Promise.allSettled([getJSON("/api/devices/" + id), getJSON("/api/security/zeek")]);
    if (!current || current.id !== id) return;
    if (detail.status !== "fulfilled") {
      $("dev-body").innerHTML = `<p class="login-error">${esc(detail.reason.message || "Could not load the device")}</p>`;
      return;
    }
    current.detail = detail.value;
    current.zeek = zeek.status === "fulfilled" ? zeek.value : null;
    try {
      renderPanel();
    } catch (e) {
      // never leave the panel on "Loading…": say what failed
      console.error("device panel", e);
      $("dev-body").innerHTML = `<p class="login-error">Could not show this device: ${esc((e && e.message) || String(e))}</p>
        <p class="muted dev-small">Please report this message. Reloading the page (Ctrl+Shift+R) may help if the dashboard was just updated.</p>`;
    }
  }

  function leaseFor(dev) {
    const v4 = [...(dev.current_ips || []), ...(dev.ips || [])].find((ip) => !ip.includes(":") && !ip.includes("/"));
    return dev.mac && v4 ? { ip: v4, mac: dev.mac } : null;
  }

  function renderPanel() {
    const { device: d, findings, quarantine: q } = current.detail;
    const f = findings || [];
    const name = d.name || d.mac || d.id;
    // current addresses first; the others were seen in the last 24 h (DW-5)
    const cur = new Set(d.current_ips || []);
    const addrs = [...new Set([...(d.current_ips || []).filter((a) => !a.includes("/")), ...(d.ips || []), ...(d.ipv6 || [])])];
    const zone = [d.zone_name || d.zone, d.vlan != null ? `VLAN ${d.vlan}` : "", d.iface].filter(Boolean).join(" · ");
    const qBox = q && q.active ? `
      <div class="vl-info dev-q-status">
        <p><b>Quarantined</b> — ${q.mode === "isolate" ? "isolated: nothing is forwarded to or from this device; of the router it reaches only DNS, DHCP and ping" : "internet blocked: the device keeps the LAN and the router, nothing reaches the WAN"}.</p>
        <p class="muted">Since ${esc(when(q.since))} by ${esc(q.by || "?")} · ${q.expires ? `expires ${esc(when(q.expires))}` : "no expiry"}
          · matches ${esc([q.mac, ...(q.ips || []), ...(q.ipv6 || []), ...(q.nets || [])].filter(Boolean).join(", ") || "—")}</p>
      </div>` : "";
    const banNote = q && (q.lease_banned || []).length ? `<p class="vl-info">The Access column also bans ${esc(q.lease_banned.join(", "))} (UFW + DNS). Quarantine and ban are separate — lift each where it was set.</p>` : "";
    const ident = [
      kv("Vendor", d.vendor || "unknown"),
      kv("Type (guess)", (d.type && d.type !== "unknown" ? d.type : "unknown") + (d.type_reason ? ` — from ${d.type_reason}` : "")),
      kv("MAC", d.mac ? esc(d.mac) + (d.private_mac ? ` <span class="badge badge-static" title="A randomised (locally administered) address: the phone or laptop may show a different one on another network or after a reset">private MAC</span>` : "") : "— (VPN peer)", true),
      kv("Addresses", addrs.length ? addrs.map((a) => `<span class="mono">${esc(a)}</span>${cur.size && !cur.has(a) ? ` <span class="muted" title="Used by this device in the last 24 hours, not now">(earlier)</span>` : ""}`).join("<br>") : "—", true),
      kv("Network", zone || "—"),
      kv("First seen", when(d.first_seen)),
      kv("Last seen", `${when(d.last_seen)}${d.online ? " · online" : ""}`),
    ];
    const hostnames = Object.entries(d.hostnames || {}).map(([k, v]) => `${v} (${k})`).join(", ");
    if (hostnames) ident.push(kv("Names seen", hostnames));
    const fRows = f.map((x) => {
      const det = x.details || {};
      const why = [x.indicator ? `<span class="mono">${esc(x.indicator)}</span>` : "",
        det.malware ? esc(det.malware) : "", det.threat ? esc(det.threat) : "",
        det.query && det.query !== x.indicator ? `query <span class="mono">${esc(det.query)}</span>` : "",
        det.category ? esc(det.category) : "", det.listed_status ? esc(det.listed_status) : "",
        det.note ? esc(det.note) : ""].filter(Boolean).join(" · ");
      const silenced = x.silenced && !x.expected;
      const gid = guideId("p", x.id);
      const sid = x.kind === "ids_alert" ? (det.sid || String(x.indicator || "").replace(/^sid:/, "")) : "";
      const supp = sid && window.twSuricataSuppress
        ? `<button class="btn btn-sm btn-ghost" type="button" data-dev-suppress="${esc(x.id)}" title="Stop Suricata raising this alert (network-wide or for this device)">Suppress rule</button>` : "";
      return `<tr class="${x.expected || silenced ? "dev-f-expected" : ""}">
        <td title="first ${esc(when(x.first))}">${esc(ago(x.last))}${x.count > 1 ? `<br><span class="muted">×${num(x.count)}</span>` : ""}</td>
        <td>${sevBadge(x.severity)}</td>
        <td>${esc(x.title || KIND_LABEL[x.kind] || x.kind)}<br><span class="muted">${esc(KIND_LABEL[x.kind] || x.kind)}</span></td>
        <td>${why || "—"}</td>
        <td class="td-right dev-row-acts">${guideBtn(gid, x.guidance)}${supp}${silenced
          ? `<span class="badge badge-static" title="Hidden by a silence rule">Silenced</span>
             <button class="btn btn-sm btn-ghost" type="button" data-dev-unsilence="${esc(x.silenced)}" title="Remove the silence rule that hides this finding">Unsilence</button>`
          : `${x.expected ? "" : `<button class="btn btn-sm btn-ghost" type="button" data-dev-silence-f="${esc(x.id)}" title="Silence: a rule for this and similar findings">Silence</button>`}
             <button class="btn btn-sm btn-ghost" type="button" data-dev-exp="${esc(x.id)}" data-on="${x.expected ? 0 : 1}" title="${x.expected ? "Count this finding again" : "Mark as expected: stops counting toward health and stops its alerts"}">${x.expected ? "Unmark" : "Expected"}</button>`}</td>
      </tr>${guideRow(gid, x.guidance, 5)}`;
    }).join("");
    const tops = (d.top_destinations || []).map((t) => `<tr>
        <td><span class="mono">${esc(t.ip)}</span>${t.name ? `<br><span class="muted">${esc(t.name)}</span>` : ""}</td>
        <td>${esc(t.country || "—")}</td><td>${esc(bytes(t.bytes))}</td><td>${num(t.conns)}</td></tr>`).join("");
    const countries = (d.top_countries || []).map((c) => `<span class="badge badge-static" title="${esc(bytes(c.bytes))} · ${num(c.conns)} connections">${esc(c.iso || c.country || "??")} ${esc(bytes(c.bytes))}</span>`).join(" ");
    const a = d.activity || {};
    const lanAct = lanActivity(d);
    const lease = leaseFor(d);
    const acts = (q && q.actions || []).slice().reverse().map((x) => `<li>${esc(when(x.ts))} — ${esc(x.action)}${x.mode ? ` (${esc(x.mode)})` : ""}${x.code ? ` [${esc(x.code)}]` : ""} by ${esc(x.by || "?")}</li>`).join("");
    $("dev-body").innerHTML = `
      <div class="dev-head">
        <h3 id="dev-title">${esc(name)}</h3>
        ${healthBadge(d.health)} ${q && q.active ? `<span class="badge badge-err">Quarantined</span>` : ""}
        ${d.reason ? `<span class="muted dev-head-reason">${esc(d.reason)}</span>` : ""}
      </div>
      ${qBox}${banNote}
      <div class="dev-actions">
        ${q && q.supported ? (q.active
          ? `<button class="btn btn-sm btn-primary" type="button" data-dev-act="release">Release</button>
             <button class="btn btn-sm" type="button" data-dev-act="quarantine">Change quarantine</button>`
          : `<button class="btn btn-sm btn-danger" type="button" data-dev-act="quarantine">Quarantine</button>`) : ""}
        <button class="btn btn-sm" type="button" data-dev-act="rename">Rename</button>
        ${lease ? `<button class="btn btn-sm btn-ghost" type="button" data-dev-act="reserve">Reserve IP</button>` : ""}
        <span class="muted" id="dev-msg" role="status" aria-live="polite"></span>
      </div>
      <form class="dev-rename" id="dev-rename" hidden data-nosubmit>
        <input type="text" id="dev-rename-in" maxlength="64" value="${esc(d.name_source === "user" ? d.name : "")}" placeholder="${esc(d.name || "Name")}" autocomplete="off" spellcheck="false">
        <button class="btn btn-sm btn-primary" type="submit">Save name</button>
        <span class="muted">Empty = back to the name the device reports.</span>
      </form>
      <div class="dev-grid">
        <section class="dev-sec">
          <h4>Identity</h4>
          <div class="ov-kv">${ident.join("")}</div>
        </section>
        <section class="dev-sec">
          <h4>Traffic, last 24 h</h4>
          <div class="chart-legend">
            <span class="lg-item"><i style="--lg:var(--accent)"></i>Received today<b>${esc(bytes(a.bytes_in))}</b></span>
            <span class="lg-item"><i style="--lg:var(--amber)"></i>Sent today<b>${esc(bytes(a.bytes_out))}</b></span>
            <span class="lg-item">Today<b>${num(a.conns)} conns · ${num(a.destinations)} destinations</b></span>
          </div>
          <div class="bw-canvas-wrap"><canvas id="dev-chart" class="bw-canvas"></canvas></div>
        </section>
      </div>
      <section class="dev-sec">
        <h4>Findings <span class="muted">(${num((d.findings || {}).active)} active, ${num((d.findings || {}).expected)} expected${(d.findings || {}).silenced ? `, ${num(d.findings.silenced)} silenced` : ""})</span></h4>
        ${f.length ? `<div class="table-wrap"><table class="dev-table"><thead><tr><th>When</th><th>Severity</th><th>What</th><th>Why (indicator, feed)</th><th></th></tr></thead><tbody>${fRows}</tbody></table></div>`
          : `<p class="muted">No findings — nothing this device did matched a threat feed, a local indicator or an IDS signature (feeds, indicators and monitoring sources: ${localLink("dev-src-card", "Security → Local")}).</p>`}
      </section>
      <div class="dev-grid">
        <section class="dev-sec">
          <h4>Top destinations, 24 h</h4>
          ${tops ? `<div class="table-wrap"><table class="dev-table"><thead><tr><th>Destination</th><th>Country</th><th>Traffic</th><th>Conns</th></tr></thead><tbody>${tops}</tbody></table></div>` : `<p class="muted">No traffic to the internet in the last 24 hours.</p>`}
          ${countries ? `<p class="dev-countries">${countries}</p>` : ""}
        </section>
        <section class="dev-sec">
          <h4>LAN Device Activity <span class="muted">(Zeek, last hour)</span></h4>
          ${lanAct}
          ${acts ? `<h4>Quarantine log</h4><ul class="dev-log">${acts}</ul>` : ""}
        </section>
      </div>`;
    bindPanel(d, lease);
    requestAnimationFrame(() => drawChart($("dev-chart"), d.hourly || []));
  }

  function lanActivity(d) {
    const z = current.zeek;
    if (!z || !z.ok) return `<p class="muted">Zeek data unavailable.</p>`;
    if (!z.enabled) return `<p class="muted">${esc(z.hint || "Zeek is not running.")}</p>`;
    const mine = new Set([...(d.ips || []), ...(d.ipv6 || [])]);
    const rows = (z.devices || []).filter((v) => mine.has(v.device));
    if (!rows.length) return `<p class="muted">No connections to external hosts in the last hour.</p>`;
    return `<div class="ov-kv">${rows.map((v) => [
      kv("Address", v.device),
      kv("External connections", num(v.conns)),
      kv("Distinct peers", num(v.peer_count)),
      kv("Top peer", `${v.top_peer || "—"}${v.top_peer_hits ? ` ×${num(v.top_peer_hits)}` : ""}`),
      kv("Last seen", ago(v.last_ts)),
    ].join("")).join("")}</div>
      <p class="muted dev-small">Many unknown external hosts, or the same host at a fixed interval, is the classic malware check-in pattern.</p>`;
  }

  function say(msg) {
    const el = $("dev-msg");
    if (el) el.textContent = msg || "";
  }

  function bindPanel(d, lease) {
    const body = $("dev-body");
    body.querySelectorAll("[data-dev-act]").forEach((b) => b.addEventListener("click", async () => {
      const act = b.dataset.devAct;
      if (act === "quarantine") openQuarantine(d);
      else if (act === "release") release(d);
      else if (act === "rename") {
        const f = $("dev-rename");
        f.hidden = !f.hidden;
        if (!f.hidden) $("dev-rename-in").focus();
      } else if (act === "reserve" && lease && window.twClients) {
        closePanel();
        window.twClients.reserveFill(lease.ip, lease.mac);
      }
    }));
    $("dev-rename").addEventListener("submit", async (e) => {
      e.preventDefault();
      const r = await post(`/api/devices/${d.id}/rename`, { name: $("dev-rename-in").value });
      if (!r.ok) { say(r.data.error || "Rename failed"); return; }
      await reload();
      say("Renamed.");
      if (window.twClients) window.twClients.refresh();
    });
    body.querySelectorAll("[data-dev-suppress]").forEach((b) => b.addEventListener("click", () => {
      const f = (current.detail.findings || []).find((x) => x.id === b.dataset.devSuppress);
      if (!f || !window.twSuricataSuppress) return;
      const det = f.details || {};
      window.twSuricataSuppress.open({
        sid: det.sid || String(f.indicator || "").replace(/^sid:/, ""), sig: f.title, category: det.category,
        severity: f.severity, device: d.id, device_name: d.name || d.mac || d.id,
        addrs: (d.current_ips || []).filter((a) => !String(a).includes("/")),
      });
    }));
    body.querySelectorAll("[data-dev-silence-f]").forEach((b) => b.addEventListener("click", () => {
      const f = (current.detail.findings || []).find((x) => x.id === b.dataset.devSilenceF);
      if (f) openSilence(Object.assign({}, f, { device_name: d.name || d.mac || d.id }), () => reload());
    }));
    body.querySelectorAll("[data-dev-exp]").forEach((b) => b.addEventListener("click", async () => {
      const on = b.dataset.on === "1";
      if (on && !(await confirmDlg("Mark this finding as expected? It stops counting toward the device's health and stops its alerts. Unmark it any time."))) return;
      b.disabled = true;
      const r = await post(`/api/devices/${d.id}/expected`, { finding: b.dataset.devExp, expected: on });
      if (!r.ok) { b.disabled = false; say(r.data.error || "Failed"); return; }
      await reload();
      if (window.twClients) window.twClients.refresh();
    }));
  }

  async function release(d) {
    if (!(await confirmDlg(`Release ${d.name || d.id}? Its network access is restored at once.`))) return;
    const r = await post(`/api/devices/${d.id}/unquarantine`, {});
    if (!r.ok) { say(r.data.error || "Release failed"); return; }
    await reload();
    say("Released.");
    if (window.twClients) window.twClients.refresh();
    loadSummary();
  }

  // hourly traffic: bars (received / sent) in the dashboard's chart style
  function drawChart(canvas, hourly) {
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 10 || rect.height < 10) return;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const w = rect.width, h = rect.height;
    ctx.clearRect(0, 0, w, h);
    const padT = 10, padB = 16, padL = 4, padR = 4;
    const pw = w - padL - padR, ph = h - padT - padB;
    const muted = cssVar("--muted", "#8b949e");
    const n = hourly.length;
    const max = Math.max(1, ...hourly.map((x) => Math.max(x.in || 0, x.out || 0)));
    if (!n || hourly.every((x) => !x.in && !x.out)) {
      ctx.fillStyle = muted;
      ctx.font = "11px sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("No traffic in the last 24 hours", w / 2, h / 2);
      return;
    }
    ctx.font = "10px sans-serif";
    for (let i = 0; i <= 4; i++) {
      const y = padT + (ph * i) / 4;
      ctx.globalAlpha = 0.12;
      ctx.strokeStyle = cssVar("--text", "#e6edf3");
      ctx.setLineDash([3, 4]);
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(padL + pw, y); ctx.stroke();
      ctx.setLineDash([]);
      ctx.globalAlpha = 0.8;
      ctx.fillStyle = muted;
      ctx.textAlign = "left";
      if (i < 4) ctx.fillText(bytes(max * (1 - i / 4)), padL + 2, y + 10);
      ctx.globalAlpha = 1;
    }
    const slot = pw / n;
    const bw = Math.max(1, slot / 2 - 1.5);
    const cIn = cssVar("--accent", "#4f8cff"), cOut = cssVar("--amber", "#d29922");
    hourly.forEach((x, i) => {
      const x0 = padL + i * slot + 1;
      const hi = ph * ((x.in || 0) / max), ho = ph * ((x.out || 0) / max);
      ctx.fillStyle = cIn;
      ctx.fillRect(x0, padT + ph - hi, bw, hi);
      ctx.fillStyle = cOut;
      ctx.fillRect(x0 + bw + 1, padT + ph - ho, bw, ho);
    });
    ctx.fillStyle = muted;
    [[0, "left", padL], [Math.floor(n / 2), "center", null], [n - 1, "right", padL + pw]].forEach(([i, align, x]) => {
      const t = new Date((hourly[i].t || 0) * 1000);
      ctx.textAlign = align;
      ctx.fillText(`${String(t.getHours()).padStart(2, "0")}:00`, x == null ? padL + i * slot + slot / 2 : x, padT + ph + 12);
    });
  }

  // ── quarantine dialog ────────────────────────────────────────────────────
  function openQuarantine(d) {
    const m = $("dev-q-modal");
    const q = (current && current.detail && current.detail.quarantine) || {};
    const mode = q.active ? q.mode : "internet";
    const opts = (q.expires_options || Object.keys(EXPIRY_LABEL)).map((k) =>
      `<option value="${esc(k)}"${k === "24h" && !q.active ? " selected" : ""}>${esc(EXPIRY_LABEL[k] || k)}</option>`).join("");
    $("dev-q-body").innerHTML = `
      <h3 id="dev-q-title">Quarantine ${esc(d.name || d.id)}</h3>
      <div class="dev-q-modes">
        <label class="dev-q-mode"><input type="radio" name="dev-q-mode" value="internet"${mode === "internet" ? " checked" : ""}>
          <span><b>Block internet</b><br><span class="muted">The device keeps the LAN and the router (printing, casting, this dashboard); nothing it sends reaches the internet.</span></span></label>
        <label class="dev-q-mode"><input type="radio" name="dev-q-mode" value="isolate"${mode === "isolate" ? " checked" : ""}>
          <span><b>Isolate</b><br><span class="muted">Nothing is forwarded to or from the device — no internet, no other networks or VLANs, no VPN. Of the router it can only reach DNS, DHCP and ping, so it stays diagnosable and can be released.</span></span></label>
      </div>
      <div class="alerts-grid dev-q-grid">
        <label class="fw-field"><span>Ends</span><select class="tw-select" id="dev-q-exp">${opts}</select></label>
        <label class="fw-field"><span>Note (optional)</span><input type="text" id="dev-q-note" maxlength="200" autocomplete="off"></label>
      </div>
      <p class="vl-info">Matched by ${d.mac ? `its MAC address (<span class="mono">${esc(d.mac)}</span>) and ` : ""}its current addresses; the router keeps them up to date as they change. It survives reboots${d.private_mac ? ". This device uses a <b>private MAC</b>: if it picks a new one, only its current addresses stay blocked" : ""}.${d.kind === "wg" ? "" : " Devices on the same switch or Wi-Fi network still reach it directly."}</p>
      <div class="login-error dev-q-err" id="dev-q-err" hidden></div>
      <div class="vlan-modal-actions dev-q-actions">
        <button class="btn btn-danger" type="button" id="dev-q-go">Quarantine</button>
        <button class="btn" type="button" id="dev-q-cancel">Cancel</button>
      </div>`;
    m.hidden = false;
    $("dev-q-cancel").addEventListener("click", () => { m.hidden = true; });
    $("dev-q-go").addEventListener("click", () => submitQuarantine(d, false));
  }

  async function submitQuarantine(d, confirmSelf) {
    const mode = (document.querySelector('input[name="dev-q-mode"]:checked') || {}).value;
    const err = $("dev-q-err");
    const go = $("dev-q-go");
    err.hidden = true;
    go.disabled = true;
    const r = await post(`/api/devices/${d.id}/quarantine`, {
      mode, expires: $("dev-q-exp").value, note: $("dev-q-note").value, confirm_self: !!confirmSelf,
    });
    go.disabled = false;
    if (r.status === 409 && r.data.code === "self") {
      err.innerHTML = `<b>This is the device you are using right now.</b> ${esc(r.data.error || "")}
        ${mode === "isolate" ? " You will lose the dashboard on this device; release it from another device." : ""}
        <div class="dev-q-actions"><button class="btn btn-danger btn-sm" type="button" id="dev-q-self">Quarantine my own device</button></div>`;
      err.hidden = false;
      $("dev-q-self").addEventListener("click", () => submitQuarantine(d, true));
      return;
    }
    if (!r.ok) {
      err.textContent = r.data.error || `Not quarantined (HTTP ${r.status})`;
      err.hidden = false;
      return;
    }
    $("dev-q-modal").hidden = true;
    await reload();
    say((r.data.warnings || []).length ? `Quarantined. ${r.data.warnings.join(" ")}` : "Quarantined.");
    if (window.twClients) window.twClients.refresh();
    loadSummary();
  }

  // ── silence rules: dialog (finding rows, device panel) + Silenced card ──
  const DOMAIN_RE = /^(\*\.)?([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z0-9-]{2,63}$/i;
  const kindLabel = (k) => KIND_LABEL[k] || String(k || "").replace(/_/g, " ");

  function findingDomain(f) {
    const det = f.details || {};
    for (const v of [f.indicator, f.query, det.query]) {
      const d = String(v || "").trim().toLowerCase().replace(/\.$/, "");
      if (d && DOMAIN_RE.test(d) && !/^[\d.]+$/.test(d)) return d.replace(/^\*\./, "");
    }
    return "";
  }

  function suffixGuess(domain) {
    const parts = domain.split(".");
    return parts.length > 2 ? parts.slice(1).join(".") : domain;
  }

  let silenceDone = null;

  function openSilence(f, onDone) {
    const m = $("dev-s-modal");
    if (!m || !isAdmin) return;
    silenceDone = onDone || null;
    const isSig = String(f.indicator || "").startsWith("sid:");
    const isKey = f.indicator_type === "provider" || f.indicator_type === "pattern";   // behaviour detector keys
    const dom = findingDomain(f);
    const crit = !!f.critical || f.kind === "c2_connection";
    const kl = kindLabel(f.kind);
    const dev = f.device_name || f.device;
    const exp = Object.entries(SILENCE_EXPIRY).map(([k, v]) => `<option value="${k}"${k === "30d" ? " selected" : ""}>${esc(v)}</option>`).join("");
    const opt = (val, checked, title, sub) => `<label class="dev-q-mode"><input type="radio" name="dev-s-scope" value="${val}"${checked ? " checked" : ""}>
          <span><b>${title}</b><br><span class="muted">${sub}</span></span></label>`;
    $("dev-s-body").innerHTML = `
      <h3 id="dev-s-title">Silence findings</h3>
      <p class="muted dev-small">${sevBadge(f.severity)} ${esc(f.title || kl)} — ${esc(dev)}${f.indicator ? ` · <span class="mono">${esc(f.indicator)}</span>` : ""}</p>
      <div class="dev-q-modes">
        ${f.indicator ? opt("indicator", true, isSig ? "This signature on all devices" : isKey ? `This ${f.indicator_type} on all devices` : "This address or domain on all devices",
          `<span class="mono">${esc(f.indicator)}</span>, whatever device it shows up on`) : ""}
        ${opt("device_kind", !f.indicator, `${esc(dev)}: every “${esc(kl)}”`, "Only this device, every indicator of this kind")}
        ${dom ? `<label class="dev-q-mode"><input type="radio" name="dev-s-scope" value="suffix">
          <span><b>A domain and its subdomains, all devices</b><br>
          <input type="text" id="dev-s-suffix" value="${esc(suffixGuess(dom))}" maxlength="253" autocomplete="off" spellcheck="false" aria-label="Domain suffix"></span></label>` : ""}
        ${opt("kind", false, `Every “${esc(kl)}” on every device`, "Network-wide, for this finding kind")}
      </div>
      <div class="alerts-grid dev-q-grid">
        <label class="fw-field"><span>Silence for</span><select class="tw-select" id="dev-s-exp">${exp}</select></label>
        <label class="fw-field"><span>Note (optional)</span><input type="text" id="dev-s-note" maxlength="200" autocomplete="off" placeholder="e.g. TV vendor telemetry"></label>
      </div>
      ${crit ? `<div class="vl-info dev-s-crit">
          <p><b>This finding is critical</b> (a botnet C2 connection or an attack response the device sent). Silencing it means a compromised device may go unnoticed.</p>
          <label class="alerts-check"><input type="checkbox" class="tw-check" id="dev-s-crit"> Including critical findings — I know the cause</label>
        </div>`
        : `<p class="muted dev-small">Silenced findings stay recorded (Security → Local, “Show silenced”) but no longer count toward health or Flagged and send no alerts. Critical findings (botnet C2 connections, outbound attack responses) stay visible.</p>`}
      <div class="login-error dev-q-err" id="dev-s-err" hidden></div>
      <div class="vlan-modal-actions dev-q-actions">
        <button class="btn btn-primary" type="button" id="dev-s-go">Silence</button>
        <button class="btn" type="button" id="dev-s-cancel">Cancel</button>
      </div>`;
    m.hidden = false;
    const sfx = $("dev-s-suffix");
    if (sfx) sfx.addEventListener("focus", () => { const r = m.querySelector('input[name="dev-s-scope"][value="suffix"]'); if (r) r.checked = true; });
    $("dev-s-cancel").addEventListener("click", closeSilence);
    $("dev-s-go").addEventListener("click", () => submitSilence(f, crit));
  }

  function closeSilence() {
    const m = $("dev-s-modal");
    if (m) m.hidden = true;
  }

  async function submitSilence(f, crit) {
    const err = $("dev-s-err");
    const scope = (document.querySelector('input[name="dev-s-scope"]:checked') || {}).value;
    const inclCrit = !!($("dev-s-crit") && $("dev-s-crit").checked);
    err.hidden = true;
    if (crit && !inclCrit) {
      err.textContent = "This finding is critical: tick “Including critical findings”, or it stays visible.";
      err.hidden = false;
      return;
    }
    const rule = { scope, expires: $("dev-s-exp").value, note: $("dev-s-note").value, include_critical: inclCrit };
    if (scope === "indicator") rule.indicator = f.indicator;
    else if (scope === "device_kind") Object.assign(rule, { device: f.device, kind: f.kind });
    else if (scope === "suffix") rule.suffix = ($("dev-s-suffix").value || "").trim();
    else if (scope === "kind") rule.kind = f.kind;
    const go = $("dev-s-go");
    go.disabled = true;
    const r = await post("/api/devices/silence", { action: "add", rule });
    go.disabled = false;
    if (!r.ok) {
      err.textContent = r.data.error || `Not saved (HTTP ${r.status})`;
      err.hidden = false;
      return;
    }
    closeSilence();
    silenceRules = r.data.rules || null;
    afterSilenceChange();
  }

  function afterSilenceChange() {
    renderSilence();
    loadTune();
    loadRecent();
    loadSummary();
    if (silenceDone) silenceDone();
    if (current && $("dev-modal") && !$("dev-modal").hidden) reload();
    if (window.twClients) window.twClients.refresh();
  }

  async function loadSilence() {
    if (!$("dev-silence-card") || !isAdmin) return;
    try {
      silenceRules = (await getJSON("/api/devices/silence")).rules || [];
    } catch (err) {
      silenceRules = { error: err.message };
    }
    renderSilence();
  }

  function ruleText(r) {
    const scope = {
      indicator: () => `<span class="mono">${esc(r.indicator)}</span> on all devices`,
      device_kind: () => `${esc(r.device_name || r.device)}: every “${esc(kindLabel(r.kind))}”`,
      suffix: () => `<span class="mono">${esc(r.suffix)}</span> and its subdomains, all devices`,
      kind: () => `Every “${esc(kindLabel(r.kind))}” on all devices`,
    }[r.scope];
    const only = r.kind && (r.scope === "indicator" || r.scope === "suffix") ? ` <span class="muted">(${esc(kindLabel(r.kind))} only)</span>` : "";
    return (scope ? scope() : esc(r.scope)) + only + (r.include_critical ? ` <span class="badge badge-err" title="Also hides critical findings">incl. critical</span>` : "");
  }

  function renderSilence() {
    const body = $("dev-silence-body");
    const badge = $("dev-silence-badge");
    if (!body || silenceRules == null) return;
    if (silenceRules.error) {
      body.innerHTML = `<p class="login-error">${esc(silenceRules.error)}</p>`;
      return;
    }
    const rules = silenceRules;
    const hidden = rules.reduce((a, r) => a + (r.hides || 0), 0);
    if (badge) {
      badge.textContent = rules.length ? `${num(rules.length)} rule${rules.length === 1 ? "" : "s"} · hides ${num(hidden)}` : "none";
      badge.className = "badge " + (rules.length ? "badge-static" : "");
    }
    const rows = rules.map((r) => `<tr>
        <td>${ruleText(r)}</td>
        <td>${r.expires ? `<span title="${esc(when(r.expires))}">${r.expired ? "expired" : `${esc(untilText(r.expires))} left`}</span>` : "forever"}</td>
        <td>${esc(r.note || "")}</td>
        <td>hides ${num(r.hides)} finding${r.hides === 1 ? "" : "s"}${r.critical_visible ? `<br><span class="muted">${num(r.critical_visible)} critical stay visible</span>` : ""}</td>
        <td title="${esc(when(r.at))}">${esc(r.at ? ago(r.at) : "")}${r.by ? ` · ${esc(r.by)}` : ""}</td>
        <td class="td-right"><button class="btn btn-sm btn-ghost" type="button" data-dev-unsilence="${esc(r.id)}">Unsilence</button></td></tr>`).join("");
    body.innerHTML = rules.length
      ? `<div class="table-wrap"><table class="dev-table"><thead><tr><th>Rule</th><th>Expires</th><th>Note</th><th>Effect</th><th>Added</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`
      : `<p class="muted dev-silence-empty">No silence rules.</p>`;
  }

  async function unsilence(btn) {
    if (!(await confirmDlg("Remove this silence rule? The findings it hides count again (health, Flagged, alerts for new ones)."))) return;
    btn.disabled = true;
    const r = await post("/api/devices/silence", { action: "remove", id: btn.dataset.devUnsilence });
    if (!r.ok) {
      btn.disabled = false;
      const msg = $("dev-thr-msg");
      if (msg) msg.textContent = r.data.error || "Failed";
      return;
    }
    silenceRules = r.data.rules || null;
    afterSilenceChange();
  }

  // ── Security > Local: Detector tuning (behaviour detectors, shadow mode) ─
  // Modes Off / Shadow / On (shared seg-btns), counts of the would-be
  // findings (24 h / 7 days), top keys, and the shadow rows with Silence /
  // Mark expected; nothing here counts toward health or sends alerts.
  const MODE_LABEL = { off: "Off", shadow: "Shadow", on: "On" };
  const MODE_STATE = { off: "off", shadow: "warn", on: "on" };
  let tuneData = null;
  let tuneRows = [];             // the table's rows (Silence opens the dialog with one)

  async function loadTune() {
    if (!$("dev-tune-card") || !isAdmin) return;
    try {
      tuneData = await getJSON("/api/devices/detectors");
    } catch (err) {
      tuneData = { error: err.message };
    }
    renderTune();
  }

  function tuneDetail(r) {
    const d = r.details || {};
    if (r.kind === "beaconing") {
      return [d.interval_s != null ? `every ${d.interval_s < 120 ? `${d.interval_s} s` : `${Math.round(d.interval_s / 60)} min`}` : "",
        d.checkins ? `${num(d.checkins)} check-ins over ${d.span_h} h` : "", d.score != null ? `score ${d.score}` : "",
        d.devices > 1 ? `${num(d.devices)} devices use it` : ""].filter(Boolean).join(" · ");
    }
    if (r.kind === "dns_bypass") return [d.protocol, d.server || d.peer].filter(Boolean).join(" · ");
    if (r.kind === "internal_scan") {
      return d.pattern === "hosts" ? `${num(d.hosts)} hosts in ${d.window_min} min · ${Math.round((d.failed_share || 0) * 100)} % unanswered`
        : `${num(d.ports)} ports in ${d.window_min} min · ${Math.round((d.failed_share || 0) * 100)} % unanswered`;
    }
    return "";
  }

  function renderTune(msg) {
    const set = $("dev-tune-set");
    const badge = $("dev-tune-badge");
    const table = $("dev-tune-table");
    if (!set || !tuneData) return;
    const m = $("dev-tune-msg");
    if (m && msg != null) m.textContent = msg;
    if (tuneData.error) {
      set.innerHTML = `<p class="login-error">${esc(tuneData.error)}</p>`;
      return;
    }
    const dets = tuneData.detectors || [];
    const d7 = dets.reduce((a, d) => a + ((d.counts || {}).d7 || 0), 0);
    if (badge) {
      const modes = dets.map((d) => d.mode);
      const sh = modes.filter((x) => x === "shadow").length;
      const on = modes.filter((x) => x === "on").length;
      badge.textContent = [sh ? `${sh} in shadow` : "", on ? `${on} on` : "", `${num(d7)} in 7 days`].filter(Boolean).join(" · ");
      badge.className = "badge " + (on ? "badge-ok" : "badge-static");
    }
    const bl = tuneData.baselines || {};
    set.innerHTML = dets.map((d) => {
      const c = d.counts || {};
      const seg = (tuneData.modes || ["off", "shadow", "on"]).map((x) => `<button type="button" class="seg-btn${x === d.mode ? " active" : ""}" data-dev-tune-mode="${esc(x)}" data-dev-tune-det="${esc(d.name)}" aria-pressed="${x === d.mode}">${esc(MODE_LABEL[x] || x)}</button>`).join("");
      const top = (d.top || []).slice(0, 3).map((k) => `<span class="mono">${esc(k.key)}</span> (${num(k.devices)} device${k.devices === 1 ? "" : "s"}, ${num(k.hits)}×)`).join(", ");
      const status = [`${num(c.h24)} in 24 h · ${num(c.d7)} in 7 days (${num(c.hits_7d)} time${c.hits_7d === 1 ? "" : "s"})`,
        c.expected || c.silenced ? `${num(c.expected)} expected · ${num(c.silenced)} silenced` : "",
        c.learning ? `${num(c.learning)} held back while devices learn` : ""].filter(Boolean).join(" · ");
      return `<div class="cs-set-row" data-dev-tune="${esc(d.name)}">
          <div class="cs-set-copy">
            <span class="cs-set-title">${esc(d.title)}</span>
            <span class="cs-set-desc">${esc(d.description)}</span>
            <span class="cs-set-status">${esc(status)}</span>
            ${top ? `<span class="cs-set-desc">Top: ${top}</span>` : ""}
          </div>
          <div class="cs-set-ctl">
            <span class="cs-badge" data-state="${MODE_STATE[d.mode] || "unknown"}">${esc(MODE_LABEL[d.mode] || d.mode)}</span>
            <div class="seg-btns" role="group" aria-label="${esc(d.title)} mode">${seg}</div>
          </div>
        </div>`;
    }).join("") + `<p class="cs-set-desc dev-tune-learn">Baselines: ${num(bl.established)} of ${num(bl.devices)} devices established, ${num(bl.learning)} still learning (${num(tuneData.learn_days)} days and ${num(tuneData.learn_min_hours)} active hours each).</p>`;
    const rows = [];
    dets.forEach((d) => (d.rows || []).forEach((r) => rows.push(Object.assign({ detector_title: d.title }, r))));
    rows.sort((a, b) => (b.last || 0) - (a.last || 0));
    tuneRows = rows;
    if (table) {
      table.tBodies[0].innerHTML = rows.map((r, i) => {
        const gid = guideId("t", r.id);
        const act = r.expected
          ? `<span class="badge badge-static" title="Marked expected">Expected</span>
             <button class="btn btn-sm btn-ghost" type="button" data-dev-tune-exp="${esc(r.id)}" data-dev="${esc(r.device)}" data-unmark="1" title="Remove the expected mark">Unmark</button>`
          : r.silenced
            ? `<span class="badge badge-static" title="Hidden by a silence rule">Silenced</span>
               <button class="btn btn-sm btn-ghost" type="button" data-dev-unsilence="${esc(r.silenced)}">Unsilence</button>`
            : `<button class="btn btn-sm btn-ghost" type="button" data-dev-tune-silence="${i}" title="Silence: a rule for this and similar findings">Silence</button>
               <button class="btn btn-sm btn-ghost" type="button" data-dev-tune-exp="${esc(r.id)}" data-dev="${esc(r.device)}" title="Mark as expected: also once the detector is on">Mark expected</button>`;
        const det = tuneDetail(r);
        return `<tr class="${r.expected || r.silenced ? "dev-f-expected" : ""}">
          <td>${sevBadge(r.severity)}${r.reason === "learning" ? `<br><span class="muted" title="Detector on, but the device is still learning">learning</span>` : ""}</td>
          <td>${esc(r.detector_title)}</td>
          <td>${esc(r.title)}<br><span class="mono">${esc(r.indicator)}</span>${det ? `<br><span class="muted">${esc(det)}</span>` : ""}</td>
          <td><a href="#clients" data-dev-goto="${esc(r.device)}">${esc(r.device_name || r.device)}</a></td>
          <td title="${esc(when(r.last))}">${esc(ago(r.last))}<br><span class="muted">${num(r.count)}×</span></td>
          <td class="td-right dev-row-acts">${guideBtn(gid, r.guidance)}${act}</td>
        </tr>${guideRow(gid, r.guidance, 6)}`;
      }).join("");
    }
    const wrap = $("dev-tune-rows");
    if (wrap) wrap.hidden = !rows.length;
    const empty = $("dev-tune-empty");
    if (empty) empty.hidden = !!rows.length;
  }

  async function setTuneMode(btn) {
    const det = btn.dataset.devTuneDet;
    const mode = btn.dataset.devTuneMode;
    const d = ((tuneData && tuneData.detectors) || []).find((x) => x.name === det);
    if (!d || d.mode === mode) return;
    const what = {
      on: `Switch “${d.title}” on? Its findings then count toward device health and Flagged and send alerts (at most medium unless a threat feed lists the server; devices still learning stay in shadow).`,
      shadow: `Put “${d.title}” in shadow mode? It keeps recording here only — no health change and no alerts.`,
      off: `Switch “${d.title}” off? It stops looking; its recorded shadow findings stay until they age out.`,
    }[mode];
    if (!(await confirmDlg(what))) return;
    btn.disabled = true;
    const r = await post("/api/devices/detectors", { detector: det, mode });
    btn.disabled = false;
    if (!r.ok) {
      renderTune(r.data.error || `Not changed (HTTP ${r.status})`);
      return;
    }
    tuneData = r.data;
    renderTune(`${d.title}: ${MODE_LABEL[mode]} — the engine applies it within a minute.`);
  }

  async function tuneExpected(btn) {
    const mark = !btn.dataset.unmark;
    if (mark && !(await confirmDlg("Mark this as expected? It is greyed out here and never alerts once the detector is on. Unmark it here any time."))) return;
    btn.disabled = true;
    const r = await post(`/api/devices/${btn.dataset.dev}/expected`, { finding: btn.dataset.devTuneExp, expected: mark });
    if (!r.ok) {
      btn.disabled = false;
      renderTune(r.data.error || "Failed");
      return;
    }
    await loadTune();
  }

  // ── Security > Local: monitoring sources + threat intelligence ─────────
  const FEED_STATUS = {
    ok: ["Current", "badge-ok"], needs_key: ["Needs Auth-Key", "badge-static"], disabled: ["Off", "badge-static"],
    pending: ["Waiting", ""], error: ["Failed", "badge-err"], stale: ["Old", "sev-MEDIUM"],
  };

  async function loadFeeds() {
    if (!$("dev-src-card") || !roleKnown) return;
    if (isAdmin) { loadSilence(); loadTune(); }
    try {
      const [feeds, ind] = await Promise.all([getJSON("/api/devices/feeds"),
        isAdmin ? getJSON("/api/devices/indicators") : Promise.resolve(null)]);
      tiData = { feeds, ind };
    } catch (err) {
      tiData = { error: err.message };
    }
    renderSources();
    if (isAdmin) renderFeeds();
  }

  function renderSources() {
    const body = $("dev-src-body");
    const badge = $("dev-src-badge");
    if (!body || !tiData) return;
    if (tiData.error) {
      body.innerHTML = `<p class="login-error">${esc(tiData.error)}</p>`;
      return;
    }
    const src = tiData.feeds.sources;
    const warns = tiData.feeds.warnings || [];
    if (!src) {
      if (badge) { badge.textContent = "no data"; badge.className = "badge"; }
      body.innerHTML = `<p class="vl-info">Device monitoring has no data yet — tuxwall-devicewatch.service is not running or has not finished its first pass.</p>`;
      return;
    }
    if (badge) {
      badge.textContent = !src.engine_running ? "engine stalled" : warns.length ? `${warns.length} to fix` : "sources OK";
      badge.className = "badge " + (!src.engine_running ? "badge-err" : warns.length ? "sev-MEDIUM" : "badge-ok");
    }
    const z = src.zeek || {};
    const su = src.suricata || {};
    const cap = (su.capture || []).join(", ");
    const rows = [
      kv("Analysis engine", src.engine_running ? "running" : "not running or stalled — data may be old"),
      kv("Zeek connections", z.lines ? `${num(z.lines)} in the last hour · MAC addresses ${z.mac_logging ? "logged" : "not logged"}`
        : (z.conn_ok ? "no connections seen yet" : "no Zeek connection log")),
      kv("Suricata capture", cap ? `${cap}${su.lan_capture === false ? " — no LAN interface" : su.lan_capture ? ` — LAN: ${(su.captured_lan || []).join(", ")}` : ""}` : "unknown"),
      kv("DNS block log", src.unbound_journal ? "read" : "not readable"),
      kv("DHCP leases", src.kea ? "read" : "not readable"),
      kv("Unmatched addresses", `${num(src.unattributed_addresses_1h)} in the last hour`),
    ];
    const wl = warns.map((w) => `<div class="vl-info">
        <p><span class="badge sev-MEDIUM">Fix</span> ${esc(w.text)}.</p>
        ${w.hint ? `<p>On the router: <span class="mono dev-src-cmd">${esc(w.hint)}</span></p>` : ""}
      </div>`).join("");
    body.innerHTML = `${wl}<div class="ov-kv">${rows.join("")}</div>
      <p class="muted dev-small">Unmatched addresses: LAN addresses seen in traffic that could not be tied to a device (typically IPv6 privacy addresses when Zeek logs no MAC addresses).</p>`;
    renderZeekSwitch();
  }

  // Zeek "Ignore checksums" (redef ignore_checksums = T in the TuxWall site
  // policy): state + the symptom it fixes; admins flip it (Zeek restarts)
  function renderZeekSwitch(msg) {
    const box = $("dev-zeek-ck");
    if (!box || !tiData || tiData.error) return;
    const z = tiData.feeds.zeek_checksums;
    box.hidden = !z || !z.installed;
    if (box.hidden) return;
    const job = z.job || {};
    const on = !!(z.enabled || z.elsewhere);
    const input = $("dev-zeek-ck-in");
    input.checked = job.running ? !!job.want : on;
    input.disabled = !isAdmin || !!job.running || !z.supported || (z.elsewhere && !z.enabled);
    const badge = $("dev-zeek-ck-badge");
    const share = z.bad_share != null ? Math.round(z.bad_share * 100) : null;
    const [st, label] = job.running ? ["warn", "applying"] : on ? ["on", "On"] : z.warning ? ["bad", "Off"] : ["off", "Off"];
    badge.dataset.state = st;
    badge.textContent = label;
    const symptom = z.warning
      ? `Zeek sees bad checksums on ${share != null ? `${share} %` : "most"} of TCP connections (last hour): completed connections count only as attempts.`
      : share != null ? `${share} % of TCP connections in the last hour had bad checksums.` : "No TCP connections counted yet.";
    const parts = [on ? "On — Zeek does not verify checksums." : "Off — Zeek drops packets with bad checksums.", symptom];
    if (z.elsewhere && !z.enabled) parts.push("Set by hand in Zeek's local.zeek — change it there.");
    if (!z.supported) parts.push("Needs a newer zeek-site-setup.sh (update TuxWall).");
    if (!isAdmin) parts.push("Administrators can change this.");
    $("dev-zeek-ck-status").textContent = parts.join(" ");
    const m = $("dev-zeek-ck-msg");
    if (msg != null) m.textContent = msg;
    else if (job.running) m.textContent = "Applying — Zeek restarts, about 40 s without connection logs.";
    else if (job.finished) m.textContent = `${job.ok ? "Done" : "Failed"}: ${job.message || ""}`;
  }

  async function toggleZeek() {
    const input = $("dev-zeek-ck-in");
    const want = input.checked;
    if (!(await confirmDlg(`${want ? "Turn on" : "Turn off"} “Ignore checksums”? Zeek restarts — about 40 s without connection logs. A failed check restores the previous policy.`))) {
      input.checked = !want;
      return;
    }
    input.disabled = true;
    const r = await post("/api/devices/zeek-checksums", { enabled: want });
    if (!r.ok) {
      input.checked = !want;
      input.disabled = false;
      renderZeekSwitch(r.data.error || `Not changed (HTTP ${r.status})`);
      return;
    }
    renderZeekSwitch("Applying — Zeek restarts, about 40 s without connection logs.");
    pollZeek(0);
  }

  function pollZeek(n) {
    if (zeekPoll) clearTimeout(zeekPoll);
    zeekPoll = setTimeout(async () => {
      zeekPoll = null;
      await loadFeeds();
      const z = tiData && tiData.feeds && tiData.feeds.zeek_checksums;
      if (z && z.job && z.job.running && n < 80) pollZeek(n + 1);
    }, 5000);
  }

  function renderFeeds(msg) {
    const body = $("ti-body");
    if (!body || !tiData) return;
    const badge = $("ti-badge");
    if (tiData.error) {
      body.innerHTML = `<p class="login-error">${esc(tiData.error)}</p>`;
      return;
    }
    const { feeds, ind } = tiData;
    const rows = feeds.feeds || [];
    const ok = rows.filter((f) => f.status === "ok").length;
    if (badge) {
      badge.textContent = `${ok} of ${rows.length} feeds`;
      badge.className = "badge " + (ok ? "badge-ok" : "");
    }
    const feedRows = rows.map((f) => {
      const st = FEED_STATUS[f.status] || [f.status, ""];
      const c = f.count || {};
      return `<tr>
        <td><a href="${esc(f.homepage)}" target="_blank" rel="noopener">${esc(f.title)}</a>${f.error ? `<br><span class="muted">${esc(f.error)}</span>` : ""}</td>
        <td><span class="badge ${st[1]}">${esc(st[0])}</span></td>
        <td title="${esc(when(f.last_attempt))}">${esc(f.last_ok ? ago(f.last_ok) : "never")}</td>
        <td>${num(c.ip)} IPs · ${num(c.domain)} domains</td>
        <td>${esc(f.licence)}${f.attribution ? `<br><span class="muted">${esc(f.attribution)}</span>` : ""}</td></tr>`;
    }).join("");
    const items = ind.indicators || [];
    const indRows = items.map((x) => `<tr>
        <td class="mono">${esc(x.value)}</td><td>${esc(x.type)}</td><td>${sevBadge(x.severity)}</td>
        <td>${esc(x.note || "")}</td><td>${esc(x.added ? ago(x.added) : "")}${x.added_by ? ` · ${esc(x.added_by)}` : ""}</td>
        <td class="td-right"><button class="btn btn-sm btn-ghost" type="button" data-ti-rm="${esc(x.value)}">Remove</button></td></tr>`).join("");
    body.innerHTML = `
      <div class="table-wrap"><table class="dev-table"><thead><tr><th>Feed</th><th>Status</th><th>Updated</th><th>Entries</th><th>Licence</th></tr></thead>
        <tbody>${feedRows}</tbody></table></div>
      <div class="card-toolbar">
        <button class="btn btn-sm" type="button" id="ti-update">Update now</button>
        <span class="muted">${esc(feeds.note || "")}</span>
      </div>
      <form class="card-toolbar ti-key" id="ti-key" data-nosubmit>
        <label class="fw-field ti-key-field"><span>abuse.ch Auth-Key</span>
          <input type="password" id="ti-key-in" autocomplete="off" spellcheck="false" placeholder="${feeds.key_set ? "Key set — paste a new one to replace it" : "Paste your Auth-Key"}"></label>
        <button class="btn btn-sm btn-primary" type="submit">Save key</button>
        ${feeds.key_set ? `<button class="btn btn-sm btn-ghost" type="button" id="ti-key-clear">Remove key</button>` : ""}
        <span class="badge ${feeds.key_set ? "badge-ok" : "badge-static"}">${feeds.key_set ? "key set" : "no key"}</span>
      </form>
      <h4 class="ti-sub">Local indicators <span class="muted">(${num(items.length)} of ${num(ind.max)})</span></h4>
      <p class="vl-info">Your own list of addresses, networks and domains to watch for — for example from a security advisory. Examples: <span class="mono">192.0.2.10</span>, <span class="mono">198.51.100.0/24</span>, <span class="mono">2001:db8::/48</span>, <span class="mono">bad.example</span>, <span class="mono">*.bad.example</span> (every subdomain). A device that connects to or looks up one of them is flagged with the severity you choose.</p>
      ${items.length ? `<div class="table-wrap"><table class="dev-table"><thead><tr><th>Indicator</th><th>Type</th><th>Severity</th><th>Note</th><th>Added</th><th></th></tr></thead><tbody>${indRows}</tbody></table></div>` : ""}
      <form class="card-toolbar ti-add" id="ti-add" data-nosubmit>
        <input type="text" id="ti-add-val" placeholder="IP, CIDR or domain" autocomplete="off" spellcheck="false">
        <select class="tw-select" id="ti-add-sev" aria-label="Severity">
          <option value="high" selected>High</option><option value="critical">Critical</option>
          <option value="medium">Medium</option><option value="low">Low</option>
        </select>
        <input type="text" id="ti-add-note" placeholder="Note (optional)" maxlength="200" autocomplete="off">
        <button class="btn btn-sm btn-primary" type="submit">Add</button>
      </form>
      <p class="muted ti-msg" id="ti-msg" role="status" aria-live="polite">${esc(msg || "")}</p>`;
    $("ti-update").addEventListener("click", async () => {
      const r = await post("/api/devices/feeds/update", {});
      renderFeeds(r.ok ? "Update started — the list refreshes in a minute (abuse.ch is never polled more than every 5 minutes)." : (r.data.error || "Failed"));
      if (r.ok) setTimeout(loadFeeds, 60000);
    });
    $("ti-key").addEventListener("submit", async (e) => {
      e.preventDefault();
      const key = $("ti-key-in").value.trim();
      if (!key) { tiSay("Paste the key first."); return; }
      const r = await post("/api/devices/feeds/key", { key });
      $("ti-key-in").value = "";
      if (!r.ok) { tiSay(r.data.error || "Not saved"); return; }
      await loadFeeds();
      tiSay("Key saved; the keyed feeds download in the background.");
    });
    const clr = $("ti-key-clear");
    if (clr) clr.addEventListener("click", async () => {
      if (!(await confirmDlg("Remove the abuse.ch Auth-Key? URLhaus and ThreatFox stop updating (their last lists stay in use)."))) return;
      const r = await post("/api/devices/feeds/key", { key: "" });
      await loadFeeds();
      tiSay(r.ok ? "Key removed." : (r.data.error || "Failed"));
    });
    $("ti-add").addEventListener("submit", async (e) => {
      e.preventDefault();
      const r = await post("/api/devices/indicators", {
        action: "add",
        indicator: { value: $("ti-add-val").value.trim(), severity: $("ti-add-sev").value, note: $("ti-add-note").value },
      });
      if (!r.ok) { tiSay(r.data.error || "Not added"); return; }
      tiData.ind.indicators = r.data.indicators || [];
      renderFeeds("Added — the engine picks it up within a minute.");
    });
    body.querySelectorAll("[data-ti-rm]").forEach((b) => b.addEventListener("click", async () => {
      const r = await post("/api/devices/indicators", { action: "remove", value: b.dataset.tiRm });
      if (!r.ok) { tiSay(r.data.error || "Failed"); return; }
      tiData.ind.indicators = r.data.indicators || [];
      renderFeeds("Removed.");
    }));
  }

  function tiSay(msg) {
    const el = $("ti-msg");
    if (el) el.textContent = msg || "";
  }

  // ── System > Alerts > Device alerts (Settings > Alerts before 3.4.3) ────
  async function loadAlerts() {
    if (!$("dev-alerts-card") || !isAdmin) return;
    try {
      const d = await getJSON("/api/devices/alerts");
      const c = d.config || {};
      $("dev-al-new").value = c.new_device || "lan";
      $("dev-al-sev").value = c.min_severity || "medium";
      $("dev-al-findings").checked = c.findings !== false;
      $("dev-al-quar").checked = c.quarantine !== false;
      $("dev-al-msg").textContent = "";
    } catch (err) {
      $("dev-al-msg").textContent = err.message;
    }
  }

  async function saveAlerts() {
    const btn = $("dev-al-save");
    btn.disabled = true;
    const r = await post("/api/devices/alerts", {
      new_device: $("dev-al-new").value, min_severity: $("dev-al-sev").value,
      findings: $("dev-al-findings").checked, quarantine: $("dev-al-quar").checked,
    });
    btn.disabled = false;
    $("dev-al-msg").textContent = r.ok ? "Saved." : (r.data.error || "Not saved");
  }

  // ── wiring ───────────────────────────────────────────────────────────────
  function setRole(admin) {
    isAdmin = !!admin;
    roleKnown = true;
    const ti = $("ti-card");
    if (ti) ti.hidden = !isAdmin;
    const tv = $("ti-viewer-card");
    if (tv) tv.hidden = isAdmin;
    const al = $("dev-alerts-card");
    if (al) al.hidden = !isAdmin;
    const sc = $("dev-silence-card");
    if (sc) sc.hidden = !isAdmin;
    const tc = $("dev-tune-card");
    if (tc) tc.hidden = !isAdmin;
    const card = $("dev-threat-card");
    if (card) card.hidden = false;
    if (!isAdmin) { closePanel(); closeSilence(); recent = []; renderRecent(); }
    loadSummary();
    if (localPaneVisible()) loadFeeds();
  }

  function init() {
    const m = modal();
    if (m) {
      $("dev-modal-close").addEventListener("click", closePanel);
      m.addEventListener("click", (e) => { if (e.target === m) closePanel(); });
    }
    document.addEventListener("click", (e) => {
      const g = e.target.closest && e.target.closest("[data-dev-goto]");
      if (g) {
        e.preventDefault();
        if (window.twClients) window.twClients.openDevice(g.dataset.devGoto);
        return;
      }
      const x = e.target.closest && e.target.closest("[data-dev-thr-exp]");
      if (x) markExpected(x);
      const n = e.target.closest && e.target.closest("[data-dev-new-ack]");
      if (n) dismissNew(n);
      const sr = e.target.closest && e.target.closest("[data-dev-silence-row]");
      if (sr && recent[Number(sr.dataset.devSilenceRow)]) openSilence(recent[Number(sr.dataset.devSilenceRow)]);
      const us = e.target.closest && e.target.closest("[data-dev-unsilence]");
      if (us) unsilence(us);
      const tm = e.target.closest && e.target.closest("[data-dev-tune-mode]");
      if (tm) setTuneMode(tm);
      const te = e.target.closest && e.target.closest("[data-dev-tune-exp]");
      if (te) tuneExpected(te);
      const ts = e.target.closest && e.target.closest("[data-dev-tune-silence]");
      if (ts && tuneRows[Number(ts.dataset.devTuneSilence)]) openSilence(tuneRows[Number(ts.dataset.devTuneSilence)]);
      const st = e.target.closest && e.target.closest("#dev-stats [data-dev-st]");
      if (st) statClick(st);
      const gb = e.target.closest && e.target.closest("[data-dev-guide]");
      if (gb) toggleGuide(gb);
    });
    const stats = $("dev-stats");
    if (stats) stats.addEventListener("keydown", (e) => {
      const st = e.target.closest && e.target.closest("[data-dev-st]");
      if (st && (e.key === "Enter" || e.key === " ")) {
        e.preventDefault();
        statClick(st);
      }
    });
    const shs = $("dev-thr-silenced");
    if (shs) shs.addEventListener("change", () => { showSilenced = shs.checked; loadRecent(); });
    const zin = $("dev-zeek-ck-in");
    if (zin) zin.addEventListener("change", toggleZeek);
    const sm = $("dev-s-modal");
    if (sm) {
      $("dev-s-close").addEventListener("click", closeSilence);
      sm.addEventListener("click", (e) => { if (e.target === sm) closeSilence(); });
    }
    const qm = $("dev-q-modal");
    if (qm) {
      $("dev-q-close").addEventListener("click", () => { qm.hidden = true; });
      qm.addEventListener("click", (e) => { if (e.target === qm) qm.hidden = true; });
    }
    document.addEventListener("keydown", (e) => {
      if (e.key !== "Escape") return;
      if (sm && !sm.hidden) closeSilence();
      else if (qm && !qm.hidden) qm.hidden = true;
      else if ($("sur-s-modal") && !$("sur-s-modal").hidden) return;   // suricata-suppress.js closes its dialog
      else if (m && !m.hidden) closePanel();
    });
    const save = $("dev-al-save");
    if (save) save.addEventListener("click", saveAlerts);
    window.addEventListener("resize", () => {
      if (current && current.detail && m && !m.hidden) drawChart($("dev-chart"), current.detail.device.hourly || []);
    });
    // a rule suppressed from the panel: reload it (the finding stays; new alerts stop)
    document.addEventListener("tw:suricata-suppress", () => { if (current && m && !m.hidden) reload(); });
  }

  document.addEventListener("tw:role", (e) => setRole(e.detail && e.detail.admin));
  document.addEventListener("tw:view", (e) => {
    activeView = (e.detail && e.detail.view) || "";
    schedulePoll();
  });
  // System > Alerts shown (dashboard.js)
  document.addEventListener("tw:alerts-pane", () => { if (isAdmin) loadAlerts(); });
  // Security > Local: fetch only while it is shown
  document.addEventListener("click", (e) => {
    if (e.target.closest && e.target.closest('#sec-subtabs [data-sec-pane]')) schedulePoll();
  });
  // links to Security > Local cards (Clients hint, device panel) and to
  // Settings panes; old links to the "threat" pane land on Local too
  document.addEventListener("click", (e) => {
    const l = e.target.closest && e.target.closest("[data-tw-local]");
    if (l && window.twSecurity) {
      e.preventDefault();
      closePanel();
      if (activeView === "security" && localPaneVisible()) {
        const c = $(l.dataset.twLocal);
        if (c) c.scrollIntoView({ block: "start", behavior: "smooth" });
      } else {
        window.twSecurity.open("local", l.dataset.twLocal);
      }
      return;
    }
    const al = e.target.closest && e.target.closest("[data-tw-alerts]");
    if (al && window.twAlerts) {
      e.preventDefault();
      closePanel();
      window.twAlerts.open(al.dataset.twAlerts);
      return;
    }
    const a = e.target.closest && e.target.closest("[data-tw-settings]");
    if (!a || !window.twSettings) return;
    e.preventDefault();
    closePanel();
    window.twSettings.open(a.dataset.twSettings);
  });
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();

  window.twDevices = { open, refreshSummary: loadSummary, reloadFeeds: loadFeeds, close: closePanel, silence: openSilence };
})();
