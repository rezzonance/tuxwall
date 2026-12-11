/* TuxWall Cloudflare Tunnel plugin - status, security notes, setup.
   Uses the dashboard's own components (fw-subtabs, stats-row, card, table,
   badge, btn); plugin.css only lays them out. The tunnel token is typed
   into a password field, sent once to the router and never shown again. */
(function () {
  "use strict";
  const state = { el: null, api: null, tab: "overview", data: null, busy: false, timer: null, job: null };

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }
  function $(sel) { return state.el ? state.el.querySelector(sel) : null; }
  function askConfirm(msg, opts) {
    if (typeof window.twConfirm === "function") return window.twConfirm(msg, opts || {});
    return Promise.resolve(window.confirm(msg));
  }
  function setMsg(text, bad) {
    const el = $("#cfd-msg");
    if (!el) return;
    el.textContent = text || "";
    el.hidden = !text;
    el.className = bad ? "login-error" : "muted";
  }
  function dur(s) {
    if (s == null) return "—";
    s = Math.max(0, Math.floor(s));
    const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    if (d) return `${d} d ${h} h`;
    if (h) return `${h} h ${m} min`;
    return `${m} min`;
  }
  const STATE_LABEL = { connected: "Connected", degraded: "Degraded", down: "Down", stopped: "Stopped", unknown: "Running (no metrics)", "not-configured": "No tunnel", "not-installed": "Not installed" };
  function stateBadge(st) {
    const cls = st === "connected" ? "badge badge-ok" : (st === "down" || st === "degraded") ? "badge badge-err" : "badge";
    return `<span class="${cls}">${esc(STATE_LABEL[st] || st)}</span>`;
  }
  const STATE_TONE = { connected: "green", degraded: "amber", down: "red" };
  function stateCard(st) {
    // like the core's stat cards: the value in .stat-value, coloured by the card's stat-c-* tone
    const v = $("#cfd-k-state"), card = v.closest(".stat-card"), tone = STATE_TONE[st];
    v.textContent = STATE_LABEL[st] || st || "—";
    ["green", "amber", "red"].forEach((t) => card.classList.toggle("stat-c-" + t, t === tone));
    if (tone) card.style.removeProperty("--stat-c");
    else card.style.setProperty("--stat-c", "var(--muted)");
  }
  function journalRow(t) {
    const errs = t.journal_errors || [], notes = t.journal_notices || [];
    const out = errs.length ? errs.map((e) => `<div class="cfd-err-item">${esc(e.summary)}${e.ts ? ` <span class="muted">· ${esc(new Date(e.ts * 1000).toLocaleString())}</span>` : ""}<div class="mono cfd-err">${esc(e.level)} ${esc(e.text)}</div></div>`).join("")
      : '<span class="muted">none</span>';
    const sum = notes.length ? `<div class="muted cfd-notices">Notices: ${notes.map((n) => `<span title="${esc(n.help)}">${esc(n.count)} ${esc(n.label)}</span>`).join(", ")} in 24 h <span title="Known-harmless log lines: not errors, they raise no alert.">(harmless)</span></div>` : "";
    return out + sum;
  }
  function sevBadge(sev) {
    const cls = sev === "critical" || sev === "warning" ? "badge badge-err" : "badge";
    return `<span class="${cls}">${esc(sev)}</span>`;
  }

  function skeleton() {
    state.el.innerHTML = `
      <div class="cfd-page">
        <div class="fw-subtabs" id="cfd-subtabs">
          <button class="fw-subtab active" type="button" data-cfd-pane="overview">Overview</button>
          <button class="fw-subtab" type="button" data-cfd-pane="security">Security</button>
          <button class="fw-subtab" type="button" data-cfd-pane="setup">Setup</button>
          <span class="fw-subtabs-fill"></span>
        </div>
        <p id="cfd-msg" class="muted" hidden></p>
        <div class="fw-pane" data-cfd-pane="overview">
          <div class="stats-row">
            <div class="stat-card stat-c stat-c-green"><div class="stat-value" id="cfd-k-state">—</div><div class="stat-label">Tunnel</div></div>
            <div class="stat-card stat-c stat-c-blue"><div class="stat-value" id="cfd-k-conns">—</div><div class="stat-label">Edge connections</div></div>
            <div class="stat-card stat-c stat-c-purple"><div class="stat-value" id="cfd-k-version">—</div><div class="stat-label" id="cfd-k-version-sub">cloudflared</div></div>
            <div class="stat-card stat-c stat-c-teal"><div class="stat-value" id="cfd-k-uptime">—</div><div class="stat-label">Uptime</div></div>
          </div>
          <div class="card">
            <div class="card-head">
              <h2>Tunnels</h2>
              <span class="card-head-note muted" id="cfd-generated"></span>
              <span class="toolbar-spacer"></span>
              <button class="btn btn-sm" id="cfd-refresh" type="button">Refresh</button>
            </div>
            <div id="cfd-tunnels"></div>
          </div>
          <div class="card card-mt" id="cfd-adopt-card" hidden></div>
          <div class="card card-mt" id="cfd-job-card" hidden></div>
        </div>
        <div class="fw-pane" data-cfd-pane="security" hidden>
          <div class="card">
            <div class="card-head"><h2>Security checks</h2><span class="card-head-note muted" id="cfd-sec-count"></span></div>
            <div class="table-wrap"><table><thead><tr><th>Level</th><th>Finding</th><th>What to do</th></tr></thead><tbody id="cfd-findings"></tbody></table></div>
          </div>
          <div class="card card-mt" id="cfd-ingress-card" hidden>
            <div class="card-head"><h2>Ingress rules (config.yml, read-only)</h2></div>
            <div class="table-wrap"><table><thead><tr><th>Tunnel</th><th>Hostname</th><th>Service</th><th>Access</th></tr></thead><tbody id="cfd-ingress"></tbody></table></div>
          </div>
        </div>
        <div class="fw-pane" data-cfd-pane="setup" hidden>
          <div class="card">
            <div class="card-head"><h2>Privileged helper</h2><span class="card-head-note muted" id="cfd-helper-state"></span></div>
            <div id="cfd-helper"></div>
          </div>
          <div class="card card-mt" id="cfd-install-card">
            <div class="card-head"><h2>Set up a tunnel</h2></div>
            <div id="cfd-install"></div>
          </div>
          <div class="card card-mt" id="cfd-remove-card" hidden>
            <div class="card-head"><h2>Remove the plugin's tunnel</h2></div>
            <div id="cfd-remove"></div>
          </div>
        </div>
      </div>`;
    state.el.querySelectorAll("[data-cfd-pane].fw-subtab").forEach((btn) => {
      btn.addEventListener("click", () => showTab(btn.dataset.cfdPane));
    });
    $("#cfd-refresh").addEventListener("click", () => load());
    state.el.addEventListener("click", onClick);
  }

  function showTab(tab) {
    state.tab = tab;
    state.el.querySelectorAll(".fw-subtab[data-cfd-pane]").forEach((b) => b.classList.toggle("active", b.dataset.cfdPane === tab));
    state.el.querySelectorAll(".fw-pane[data-cfd-pane]").forEach((p) => { p.hidden = p.dataset.cfdPane !== tab; });
  }

  async function load() {
    if (!state.api) return;
    try {
      const d = await state.api.api("status");
      if (!d || d.ok === false) throw new Error((d && d.error) || "status failed");
      state.data = d;
      render();
    } catch (err) {
      setMsg(err.message || String(err), true);
    }
  }

  function render() {
    const d = state.data;
    if (!d) return;
    const s = d.summary || {};
    stateCard(s.state);
    $("#cfd-k-conns").textContent = s.connections == null ? "—" : `${s.connections} / ${s.expected}`;
    $("#cfd-k-version").textContent = s.version || "—";
    $("#cfd-k-version-sub").textContent = s.update_available ? `cloudflared · ${s.candidate} available` : (s.version ? "cloudflared · up to date" : "cloudflared");
    $("#cfd-k-uptime").textContent = dur(s.uptime_s);
    $("#cfd-generated").textContent = (d.privileged ? "via the helper" : "unprivileged view") + " · " + new Date(d.generated * 1000).toLocaleTimeString();
    renderTunnels(d);
    renderFindings(d);
    renderHelper(d);
    renderSetup(d);
  }

  function renderTunnels(d) {
    const el = $("#cfd-tunnels");
    const ts = d.tunnels || [];
    if (!ts.length) {
      el.innerHTML = `<div class="empty">${d.package && d.package.binary ? "cloudflared is installed but no tunnel is set up." : "cloudflared is not installed."} See the Setup tab.</div>`;
      return;
    }
    el.innerHTML = ts.map((t) => {
      const rows = [
        ["Management", `<b>${esc(t.ownership_label)}</b>${t.ownership === "external" ? ' <span class="muted">· configuration read-only</span>' : ""}`],
        ["State", `${stateBadge(t.state)} <span class="muted">${esc(t.active_state)}${t.sub_state ? " / " + esc(t.sub_state) : ""}${t.enabled ? " · " + esc(t.enabled) : ""}</span>`],
        ["Connections", t.connections == null ? "—" : `${t.connections} of ${t.expected}`],
        ["Edge locations", t.locations && t.locations.length ? t.locations.map((l) => `<code>${esc(l)}</code>`).join(" ") : "—"],
        ["Uptime", t.uptime_s == null ? "—" : `${dur(t.uptime_s)}${t.pid ? ` <span class="muted">· pid ${esc(t.pid)}</span>` : ""}`],
        ["Reconnects (24 h)", t.reconnects_24h == null ? "—" : `${t.reconnects_24h} <span class="muted">· ${esc(t.reconnects_note)}${t.restarts_24h ? ` · ${t.restarts_24h} process restart(s)` : ""}</span>`],
        ["Authentication", esc(t.auth_label) + (t.token_file ? ` <span class="muted">· <code>${esc(t.token_file)}</code></span>` : "")],
        ["Type", esc(t.management_label) + (t.quick_url ? ` <span class="muted">→ <code>${esc(t.quick_url)}</code></span>` : "")],
        ["Metrics", t.metrics && t.metrics.address ? `<code>${esc(t.metrics.address)}</code> <span class="muted">· ${esc(t.metrics.source)}</span>` : '<span class="muted">not found (status from systemd only)</span>'],
        ["Version running", esc(t.version_running || "—")],
        ["Unit", t.unit ? `<code>${esc(t.fragment || t.unit)}</code>${t.dropins && t.dropins.length ? ` <span class="muted">+ ${t.dropins.map((x) => esc(x.name) + (x.plugin ? " (plugin)" : "")).join(", ")}</span>` : ""}` : `<span class="muted">${esc(t.process_unit || "started outside systemd")}</span>`],
        ["Flags", t.flags && t.flags.length ? t.flags.map((f) => `<code>${esc(f)}</code>`).join(" ") : "—"],
        ["Restart policy", esc(t.restart_policy || "none")]
      ];
      if (t.journal_read) rows.push(["Recent errors", journalRow(t)]);
      const acts = [];
      const u = esc(t.unit);
      if (t.can.adopt) acts.push(`<button class="btn btn-sm" type="button" data-cfd-adopt="${u}">Adopt</button>`);
      if (t.can.restart) acts.push(`<button class="btn btn-sm" type="button" data-cfd-restart="${u}">Restart</button>`);
      if (t.can.update && d.summary.update_available) acts.push(`<button class="btn btn-sm btn-primary" type="button" data-cfd-update="${u}">Update to ${esc(d.summary.candidate)}</button>`);
      if (t.can.release) acts.push(`<button class="btn btn-sm" type="button" data-cfd-release="${u}">Release</button>`);
      return `<div class="cfd-tunnel">
        <div class="cfd-tunnel-head"><h3>${esc(t.label)}</h3><span class="toolbar-spacer"></span>${acts.join(" ")}</div>
        <div class="table-wrap"><table class="cfd-kv"><tbody>${rows.map((r) => `<tr><th>${esc(r[0])}</th><td>${r[1]}</td></tr>`).join("")}</tbody></table></div>
        ${t.ownership === "external" ? '<p class="muted bl-note">This tunnel was set up outside the plugin. The plugin only reads its status; it never restarts, updates or edits it. <b>Adopt</b> lets the plugin restart and update it and raise its alerts, without changing how it authenticates (preview first).</p>' : ""}
      </div>`;
    }).join("");
  }

  function renderFindings(d) {
    const fs = d.findings || [];
    const n = fs.filter((f) => f.severity !== "info").length;
    $("#cfd-sec-count").textContent = n ? `${n} to fix` : "nothing to fix";
    $("#cfd-findings").innerHTML = fs.map((f) => `<tr><td>${sevBadge(f.severity)}</td><td>${esc(f.title)}</td><td class="cfd-wrap">${esc(f.detail)}</td></tr>`).join("");
    const rows = [];
    (d.tunnels || []).forEach((t) => (t.ingress || []).forEach((r) => {
      rows.push(`<tr><td>${esc(t.label)}</td><td>${esc(r.hostname || "(catch-all)")}</td><td><code>${esc(r.service)}</code>${r.risk ? ` ${sevBadge("warning")}` : ""}</td><td>${r.access ? '<span class="badge badge-ok">required</span>' : '<span class="muted">not set</span>'}</td></tr>`);
    }));
    $("#cfd-ingress-card").hidden = !rows.length;
    $("#cfd-ingress").innerHTML = rows.join("");
  }

  function renderHelper(d) {
    const h = d.helper || {};
    const ok = h.state === "ok";
    $("#cfd-helper-state").innerHTML = ok ? `<span class="badge badge-ok">installed ${esc(h.version)}</span>` : '<span class="badge">not active</span>';
    $("#cfd-helper").innerHTML = `
      ${helpNoteMaker() ? "" : `<p class="muted bl-note">Reading the status needs no privileges. Installing, adopting, restarting, updating and token changes go through a small root helper that you install once (the dashboard cannot use sudo). The AI assistant may only read the status (<code>sudo tuxwall-diag cloudflared</code>). Needs TuxWall 3.5.3+: only the plugin's own account may talk to the helper.</p>`}
      ${ok ? (h.outdated ? `<div class="vl-info">The helper (${esc(h.version)}) is older than the plugin: run the setup command again.</div>` : "")
        : `<div class="vl-info">${h.error ? esc(h.error) + "<br>" : ""}Install it in a root shell on the router:<br><code>${esc(h.setup)}</code><br>Remove it again with <code>${esc(h.setup)} --remove</code>.</div>`}`;
  }

  function renderSetup(d) {
    const s = d.setup || {};
    const pkg = d.package || {};
    const helperOk = d.helper && d.helper.state === "ok";
    const dis = helperOk ? "" : " disabled";
    let html = "";
    if (s.blocked_reason) {
      html += `<div class="vl-info">${esc(s.blocked_reason)} Use <b>Adopt</b> on the Overview tab to let the plugin manage it.</div>`;
    }
    html += `<ol class="cfd-steps">
      <li><b>Install cloudflared</b> from Cloudflare's signed apt repository (pkg.cloudflare.com, key in <code>/usr/share/keyrings</code>).
        ${pkg.source === "none" ? `<div><button class="btn btn-sm btn-primary" type="button" data-cfd-install${dis}>Install cloudflared</button></div>` : `<div class="muted">Installed: ${esc(pkg.version || pkg.binary_version)} (${esc(pkg.source === "apt" ? "apt" : pkg.binary)})</div>`}</li>
      <li><b>Create a tunnel</b> in the Cloudflare dashboard: Zero Trust → Networks → Tunnels → Create a tunnel → Cloudflared. Copy the token from the install command (the long text after <code>--token</code>).</li>
      <li><b>Paste the token</b>. It is stored root-only (0600) in <code>/etc/cloudflared/token</code> and read with <code>--token-file</code>: never on a command line, never shown again.
        ${(s.can_create_service || s.can_set_token) ? `
        <form class="cfd-token-form" data-nosubmit autocomplete="off">
          <input type="text" class="cfd-sr" autocomplete="username" value="cloudflared tunnel" readonly aria-hidden="true" tabindex="-1">
          <label class="fw-field"><span>Tunnel token</span><input id="cfd-token" type="password" autocomplete="new-password" spellcheck="false" maxlength="4096" placeholder="eyJ…"></label>
          <button class="btn btn-sm btn-primary" type="button" data-cfd-token="${s.can_set_token ? "set" : "create"}"${dis}>${s.can_set_token ? "Replace token" : "Create service and connect"}</button>
        </form>` : ""}</li>
      <li><b>Add a public hostname</b> for the tunnel in the Cloudflare dashboard. If it is this dashboard or SSH, put a Cloudflare Access application in front of it.</li>
    </ol>`;
    $("#cfd-install").innerHTML = html;
    $("#cfd-remove-card").hidden = !s.can_uninstall;
    $("#cfd-remove").innerHTML = s.can_uninstall ? `
      <p class="muted">Stops and disables <code>cloudflared.service</code> and deletes the unit the plugin wrote.</p>
      <label class="alerts-check"><input class="tw-check" type="checkbox" id="cfd-rm-token"> Also delete the token</label>
      <label class="alerts-check"><input class="tw-check" type="checkbox" id="cfd-rm-pkg"> Also remove the cloudflared package</label>
      <div class="cfd-actions"><button class="btn btn-sm" type="button" data-cfd-uninstall${dis}>Remove tunnel</button></div>` : "";
  }

  async function privileged(action, payload, question) {
    if (state.busy) return;
    if (question && !(await askConfirm(question))) return;
    state.busy = true;
    setMsg("");
    try {
      const r = await state.api.api(action, payload || {});
      if (!r || !r.ok) throw new Error((r && r.error) || "failed");
      if (r.job) watchJob(r.job, action);
    } catch (err) {
      setMsg(err.message || String(err), true);
    } finally {
      state.busy = false;
    }
  }

  function watchJob(id, action) {
    state.job = id;
    const card = $("#cfd-job-card");
    card.hidden = false;
    showTab("overview");
    const tick = async () => {
      if (state.job !== id) return;
      let j = null;
      try { const r = await state.api.api("job", { id }); j = r && r.job; } catch (_) { /* keep polling */ }
      if (j) {
        const done = j.state === "ok" || j.state === "failed";
        card.innerHTML = `<div class="card-head"><h2>${esc(action)}</h2><span class="card-head-note">${j.state === "ok" ? '<span class="badge badge-ok">done</span>' : j.state === "failed" ? '<span class="badge badge-err">failed</span>' : '<span class="badge">running…</span>'}</span></div>
          <ul class="cfd-job">${(j.steps || []).map((s) => `<li>${esc(s.msg)}</li>`).join("")}</ul>
          ${j.error ? `<div class="vl-info">${esc(j.error)}</div>` : ""}`;
        if (done) { state.job = null; load(); return; }
      }
      setTimeout(tick, 2000);
    };
    tick();
  }

  async function adoptPreview(unit) {
    const card = $("#cfd-adopt-card");
    card.hidden = false;
    card.innerHTML = '<div class="card-head"><h2>Adopt — preview</h2></div><p class="muted">Reading the unit…</p>';
    let r;
    try { r = await state.api.api("adopt-preview", { unit }); } catch (err) { r = { ok: false, error: err.message }; }
    if (!r || !r.ok) { card.innerHTML = `<div class="card-head"><h2>Adopt — preview</h2></div><div class="vl-info">${esc((r && r.error) || "failed")}</div>`; return; }
    const p = r.plan;
    const helperOk = state.data && state.data.helper && state.data.helper.state === "ok";
    card.innerHTML = `<div class="card-head"><h2>Adopt ${esc(p.unit)} — preview</h2><span class="toolbar-spacer"></span><button class="btn btn-sm" type="button" data-cfd-adopt-close>Close</button></div>
      ${p.refuse.length ? `<div class="vl-info">${p.refuse.map(esc).join("<br>")}</div>` : ""}
      <div class="cfd-plan"><h3>What happens</h3><ol>${p.steps.map((s) => `<li>${esc(s)}</li>`).join("")}</ol>
      <h3>What stays as it is</h3><ul>${p.unchanged.map((s) => `<li>${esc(s)}</li>`).join("")}</ul>
      <h3>Afterwards</h3><ul>${p.after.map((s) => `<li>${esc(s)}</li>`).join("")}</ul></div>
      ${p.ok ? `<div class="cfd-actions"><button class="btn btn-sm btn-primary" type="button" data-cfd-adopt-go="${esc(p.unit)}" data-plan="${esc(p.plan_hash)}"${helperOk ? "" : " disabled"}>Adopt ${esc(p.unit)}</button>${helperOk ? "" : ' <span class="muted">needs the helper (Setup tab)</span>'}</div>` : ""}`;
  }

  function onClick(e) {
    const b = e.target.closest("button");
    if (!b || !state.el.contains(b)) return;
    if (b.dataset.cfdAdopt) return adoptPreview(b.dataset.cfdAdopt);
    if (b.hasAttribute("data-cfd-adopt-close")) { $("#cfd-adopt-card").hidden = true; return; }
    if (b.dataset.cfdAdoptGo) return privileged("adopt", { unit: b.dataset.cfdAdoptGo, plan_hash: b.dataset.plan }, `Adopt ${b.dataset.cfdAdoptGo}? The tunnel keeps running; the steps above are undone automatically if it is not connected afterwards.`);
    if (b.dataset.cfdRestart) return privileged("restart", { unit: b.dataset.cfdRestart }, `Restart ${b.dataset.cfdRestart}? Published hostnames are unreachable for a few seconds.`);
    if (b.dataset.cfdUpdate) return privileged("update", {}, `Update cloudflared to ${state.data.summary.candidate}? The tunnel restarts; on a failed reconnect the previous version is reinstalled.`);
    if (b.dataset.cfdRelease) return privileged("release", { unit: b.dataset.cfdRelease }, `Release ${b.dataset.cfdRelease}? It is then managed outside the plugin again (the plugin's drop-in, if any, is removed).`);
    if (b.hasAttribute("data-cfd-install")) return privileged("install-package", {}, "Add Cloudflare's apt repository and install cloudflared?");
    if (b.dataset.cfdToken) {
      const inp = $("#cfd-token");
      const token = inp ? inp.value.trim() : "";
      if (!token) { setMsg("Paste the tunnel token first.", true); return; }
      if (inp) inp.value = "";
      return privileged(b.dataset.cfdToken === "set" ? "set-token" : "create-service", { token }, null);
    }
    if (b.hasAttribute("data-cfd-uninstall")) {
      const rmTok = !!($("#cfd-rm-token") || {}).checked, rmPkg = !!($("#cfd-rm-pkg") || {}).checked;
      return privileged("uninstall", { remove_token: rmTok, remove_package: rmPkg },
        `Stop and remove the plugin's tunnel service?${rmTok ? "\nThe token is deleted." : "\nThe token is kept (root 0600)."}${rmPkg ? "\nThe cloudflared package is removed." : ""}`);
    }
  }

  // Help note at the top of each pane: api.helpNote (TuxWall 3.5.3+) or window.twHelpNote; older cores show none.
  // tools/help_notes_check.py reads the notes between the markers (plain JSON).
  const HELP_NOTES = /*help-notes*/{
    "overview": {
      "s": "Your Cloudflare Tunnel: state, edge connections, version and uptime.",
      "p": [
        "A tunnel set up outside the plugin is only read: it is never restarted, updated or edited. **Adopt** lets the plugin restart, update and alert on it without changing how it authenticates (preview first).",
        "Reading the status needs no privileges; it refreshes every 30 seconds while this page is open."
      ],
      "ask": "Is my Cloudflare Tunnel healthy (connections, version, uptime)? Explain anything unusual.",
      "a": "t-plugins"
    },
    "security": {
      "s": "Security checks for the tunnel and the hostnames it publishes.",
      "p": [
        "The checks cover the token on the command line, readable or stray token files, and a dashboard or SSH published without Cloudflare Access.",
        "Ingress rules are read from config.yml (read-only); **Access** shows whether a hostname is protected."
      ],
      "ask": "Explain my tunnel's security findings and the safest fix for each.",
      "a": "t-plugins"
    },
    "setup": {
      "s": "Install, adopt, restart, update or remove a tunnel through a small root helper.",
      "p": [
        "The dashboard can't use sudo: these actions go through a root helper you install once. Reading the status needs no privileges.",
        "The tunnel token is typed into a password field, sent once to the router and never shown again.",
        "The AI assistant may only read the status (`sudo tuxwall-diag cloudflared`)."
      ],
      "ask": "Walk me through setting up or updating my Cloudflare Tunnel safely with this plugin.",
      "a": "t-plugins"
    }
  }/*end-help-notes*/;
  function helpNoteMaker() {
    if (state.api && typeof state.api.helpNote === "function") return (o) => state.api.helpNote(o);
    if (typeof window.twHelpNote === "function") return (o) => window.twHelpNote(Object.assign({}, o, { id: "plugin:cloudflared/" + o.id }));
    return null;
  }
  function addHelpNotes() {
    const make = helpNoteMaker();
    if (!make || !state.el) return false;
    state.el.querySelectorAll(".fw-pane[data-cfd-pane]").forEach((pane) => {
      const key = pane.dataset.cfdPane, h = HELP_NOTES[key];
      if (!h || pane.querySelector(":scope > .tw-help")) return;
      const note = make({ id: key, summary: h.s, points: h.p, askText: h.ask, helpAnchor: h.a });
      if (note) pane.insertBefore(note, pane.firstChild);
    });
    return true;
  }

  function mount(el, api) {
    if (!el.dataset.cfdNoSubmit) {
      el.dataset.cfdNoSubmit = "1";
      el.addEventListener("submit", (e) => { if (e.target.closest("form[data-nosubmit]")) e.preventDefault(); }, true);
    }
    state.el = el;
    state.api = api;
    skeleton();
    addHelpNotes();
    load();
    if (state.timer) clearInterval(state.timer);
    state.timer = setInterval(() => {
      if (state.el && state.el.offsetParent !== null && !state.job) load();
    }, 30000);
  }

  function refresh() {
    if (state.el) load();
  }

  window.TuxWallPlugins.register("cloudflared", { mount, refresh });
})();
