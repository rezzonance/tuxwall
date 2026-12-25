/* TuxWall — System > Maintenance > System Updates (3.6.5).
   What apt would install now, what arrives later (phased by Ubuntu) and what
   is held back; a run with stages, real progress and the installer's output;
   questions from the installer answered here; a result that stays until it is
   dismissed. The update runs detached from the dashboard (sysupdate.py), so
   this page only ever reads its state: a dashboard restart in the middle
   shows as "reconnecting", never as a lost update.
   Data: GET /api/system/updates, POST …/check|apply|repair|answer|dismiss. */
(function () {
  "use strict";
  var card = document.getElementById("sys-updates-card");
  if (!card) return;
  function $(id) { return document.getElementById(id); }
  var el = {
    chip: $("sys-upd-chip"), count: $("sys-upd-count"), countSub: $("sys-upd-count-sub"), sec: $("sys-upd-sec"),
    phased: $("sys-upd-phased"), held: $("sys-upd-held"), size: $("sys-upd-size"), sizeSub: $("sys-upd-size-sub"),
    distro: $("sys-upd-distro"), kernel: $("sys-upd-kernel"), checked: $("sys-upd-checked"), last: $("sys-upd-last"),
    alerts: $("sys-upd-alerts"), check: $("sys-upd-check"), apply: $("sys-upd-apply"), repair: $("sys-upd-repair"),
    note: $("sys-upd-note"), opts: $("sys-upd-opts"), ask: $("sys-upd-ask"), run: $("sys-upd-run"), steps: $("sys-upd-steps"),
    barwrap: $("sys-upd-barwrap"), bar: $("sys-upd-bar"), status: $("sys-upd-status"), question: $("sys-upd-question"),
    result: $("sys-upd-result"), details: $("sys-upd-details"), log: $("sys-upd-log"), tabs: $("sys-upd-tabs"),
    pkgsNote: $("sys-upd-pkgs-note"), pkgs: $("sys-upd-pkgs")
  };
  var S = { data: null, tab: "ready", timer: 0, lost: 0, busy: false, optsSeen: false, wasRunning: false, qid: null, logKey: "", err: "" };

  function esc(v) {
    return String(v == null ? "" : v).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  function req(method, url, body) {
    return fetch(url, {
      method: method, credentials: "same-origin", cache: "no-store",
      headers: body ? { "Content-Type": "application/json", Accept: "application/json" } : { Accept: "application/json" },
      body: body ? JSON.stringify(body) : undefined
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        j = j || {};
        if (!r.ok || j.ok === false) {
          var e = new Error(j.error || ("HTTP " + r.status));
          e.status = r.status;
          throw e;
        }
        return j;
      });
    });
  }
  function plural(n, one, many) { return n + " " + (n === 1 ? one : (many || one + "s")); }
  function bytes(n) {
    if (!n) return "—";
    if (n < 1024) return n + " B";
    if (n < 1048576) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + " kB";
    if (n < 1073741824) return (n / 1048576).toFixed(n < 10485760 ? 1 : 0) + " MB";
    return (n / 1073741824).toFixed(2) + " GB";
  }
  function when(ts) { return ts ? new Date(ts * 1000).toLocaleString() : "Never"; }
  function dur(s) {
    s = Math.max(0, Math.round(s || 0));
    return s < 60 ? s + " s" : Math.floor(s / 60) + " min " + (s % 60) + " s";
  }
  function isKernel(n) { return /^linux-(image|headers|modules|generic|virtual)/.test(n); }

  // ---- the package lists
  function groups(d) {
    var p = d.plan || {};
    var other = (p.remove || []).map(function (x) { return { name: x.name, old: x.old, new: "", kind: "remove" }; })
      .concat((p.autoremove || []).map(function (n) { return { name: n, old: "", new: "", kind: "unused" }; }));
    return {
      ready: p.install || [], phased: (p.phased || []).map(function (x) { return { name: x.name, old: x.old, new: x.new, kind: "phased" }; }),
      held: (p.held || []).map(function (x) { return { name: x.name, old: x.old, new: x.new, kind: "held" }; }), other: other
    };
  }
  var TAB_LABEL = { ready: "Ready to install", phased: "Arriving later", held: "Held back", other: "Removals and leftovers" };
  var TAB_COLOR = { ready: "var(--green)", phased: "var(--accent)", held: "var(--amber)", other: "var(--muted)" };
  var TAB_NOTE = {
    ready: "Installed when you press Install updates.",
    phased: "Ubuntu releases these updates to a growing share of machines over a few days, to catch problems early. " +
      "This router gets them when its turn comes. There is nothing to do, and Install updates does not include them.",
    held: "apt keeps these back because installing them needs a change it will not make on its own, for example a package " +
      "that is on hold or one that needs another package removed. They are not part of Install updates.",
    other: "Packages an update removes, and packages nothing needs any more. Leftovers are only listed: remove them with " +
      "'sudo apt autoremove' if you want the space back."
  };
  function badge(p) {
    var out = [];
    if (p.kind === "phased") out.push(["later", "Arriving later"]);
    else if (p.kind === "held") out.push(["held", "Held back"]);
    else if (p.kind === "remove") out.push(["bad", "Will be removed"]);
    else if (p.kind === "unused") out.push(["muted", "No longer needed"]);
    else {
      if (p.security) out.push(["sec", "Security"]);
      else out.push([p.kind === "new" ? "new" : "upd", p.kind === "new" ? "New" : "Update"]);
      if (p.name === "tuxwall") out.push(["later", "Restarts the dashboard"]);
      if (isKernel(p.name)) out.push(["held", "Needs a restart"]);
    }
    return out.map(function (b) { return '<span class="upd-badge" data-tone="' + b[0] + '">' + esc(b[1]) + "</span>"; }).join(" ");
  }
  function renderPkgs(d) {
    var g = groups(d);
    var keys = ["ready", "phased", "held", "other"].filter(function (k) { return k === "ready" || g[k].length; });
    if (keys.indexOf(S.tab) < 0) S.tab = "ready";
    el.tabs.innerHTML = keys.map(function (k) {
      return '<button class="svc-tab' + (k === S.tab ? " active" : "") + '" type="button" data-upd-tab="' + k +
        '" style="--svc-color: ' + TAB_COLOR[k] + '">' + esc(TAB_LABEL[k]) + ' <span class="upd-tab-n">' + g[k].length + "</span></button>";
    }).join("");
    el.pkgsNote.textContent = TAB_NOTE[S.tab];
    var rows = g[S.tab].slice().sort(function (a, b) {
      return (b.security ? 1 : 0) - (a.security ? 1 : 0) || a.name.localeCompare(b.name);
    });
    var body = el.pkgs.querySelector("tbody");
    if (!rows.length) {
      var empty = d.running ? "The list is refreshed when the update has finished."
        : (d.plan && d.plan.error) ? d.plan.error
          : d.last_check ? "Nothing to install. The system is up to date." : "Run a check to see what is available.";
      body.innerHTML = '<tr><td colspan="5" class="muted upd-empty">' + esc(empty) + "</td></tr>";
      return;
    }
    body.innerHTML = rows.map(function (p) {
      return "<tr><td class=\"mono\">" + esc(p.name) + "</td><td class=\"mono muted\">" + esc(p.old || "—") + "</td><td class=\"mono\">" +
        esc(p.new || "—") + "</td><td>" + badge(p) + "</td><td class=\"num mono\">" + esc(p.bytes ? bytes(p.bytes) : "—") + "</td></tr>";
    }).join("");
  }

  // ---- alerts under the tiles
  function renderAlerts(d) {
    var out = [];
    if (d.broken && d.broken.length && !d.running) {
      out.push('<div class="upd-alert" data-tone="bad"><b>An earlier installation was interrupted.</b> ' +
        esc(plural(d.broken.length, "package is", "packages are")) + " half installed" +
        (d.broken[0] !== "dpkg journal" ? " (" + esc(d.broken.slice(0, 6).join(", ")) + (d.broken.length > 6 ? ", …" : "") + ")" : "") +
        ". Nothing else can be installed until it is finished: press <b>Finish interrupted installation</b>.</div>");
    }
    if (d.reboot_required) {
      out.push('<div class="upd-alert" data-tone="warn"><b>A restart is needed</b> to start using ' +
        (d.reboot_pkgs && d.reboot_pkgs.length ? "the new " + esc(d.reboot_pkgs.slice(0, 4).join(", ")) + (d.reboot_pkgs.length > 4 ? ", …" : "")
          : "the installed updates") + ". The router keeps working until then. Use <b>Reboot</b> on this page when it suits you.</div>");
    }
    if (d.plan && d.plan.error && !d.running) {
      out.push('<div class="upd-alert" data-tone="bad"><b>apt reports a problem:</b> ' + esc(d.plan.error) + "</div>");
    }
    el.alerts.innerHTML = out.join("");
  }

  // ---- the run panel
  function renderSteps(d) {
    el.steps.innerHTML = (d.stages || []).map(function (s) {
      return '<li data-state="' + esc(s.state) + '"><i aria-hidden="true"></i><span>' + esc(s.label) + "</span></li>";
    }).join("");
  }
  function renderQuestion(d) {
    var q = d.question;
    if (!q) { el.question.hidden = true; S.qid = null; return; }
    el.question.hidden = false;
    var left = Math.max(0, Math.round((q.deadline || 0) - Date.now() / 1000));
    var clock = Math.floor(left / 60) + ":" + String(left % 60).padStart(2, "0");
    if (S.qid === q.id) {                      // keep what is being typed
      var c = el.question.querySelector("[data-upd-clock]");
      if (c) c.textContent = clock;
      return;
    }
    S.qid = q.id;
    var head, body = "";
    if (q.kind === "conffile") {
      head = "A configuration file you changed has a new version";
      body = '<p><span class="mono">' + esc(q.file || "this file") + "</span> was changed on this router, and the update brings a new version of it. " +
        "Whichever you choose, the other one is saved next to it.</p>";
    } else if (q.kind === "yesno") {
      head = "The installer asks";
      body = '<p class="mono">' + esc(q.text) + "</p>";
    } else {
      head = "The installer seems to be waiting for an answer";
      body = "<p>Its last output is below. If it is a question, type the answer. If it is only slow, do nothing: it continues on its own.</p>";
    }
    var ctx = (q.context || []).slice(-10).join("\n");
    var btns = (q.choices || []).map(function (c) {
      var def = q.default && String(c.value).toUpperCase() === String(q.default).toUpperCase();
      return '<button class="btn btn-sm' + (def ? " btn-act" : "") + '" type="button" data-upd-answer="' + esc(c.value) + '">' +
        esc(c.label) + (def ? " (default)" : "") + "</button>";
    }).join("");
    if (!btns) {
      btns = '<input type="text" id="sys-upd-answer" maxlength="200" autocomplete="off" aria-label="Answer">' +
        '<button class="btn btn-sm btn-act" type="button" data-upd-send="1">Send answer</button>' +
        '<button class="btn btn-sm" type="button" data-upd-answer="">Use the default (Enter)</button>';
    }
    el.question.innerHTML = '<div class="upd-q-head"><b>' + esc(head) + '</b><span class="muted">default answer in <span data-upd-clock>' +
      clock + "</span></span></div>" + body + (ctx && q.kind !== "yesno" ? '<pre class="upd-log upd-q-ctx">' + esc(ctx) + "</pre>" : "") +
      '<div class="upd-q-actions">' + btns + '</div><p class="upd-q-err" hidden></p>';
  }
  function list(title, items, tone, fmt) {
    if (!items || !items.length) return "";
    return '<details class="upd-res-list" data-tone="' + tone + '"><summary>' + esc(title) + "</summary><ul>" +
      items.map(function (x) { return "<li>" + fmt(x) + "</li>"; }).join("") + "</ul></details>";
  }
  function renderResult(d) {
    var r = d.result;
    if (!r || d.running) { el.result.hidden = true; return; }
    el.result.hidden = false;
    el.result.dataset.tone = r.ok ? "ok" : "bad";
    var ver = function (p) { return '<span class="mono">' + esc(p.name) + '</span> <span class="muted mono">' + esc(p.old || "new") + " → " + esc(p.new) + "</span>"; };
    var file = function (suffix) { return function (f) { return '<span class="mono">' + esc(f) + '</span> <span class="muted">the other version is <span class="mono">' + esc(f + suffix) + "</span></span>"; }; };
    var txt = function (x) { return esc(x); };
    var html = '<div class="upd-res-head"><span class="upd-res-ico" aria-hidden="true">' + (r.ok ? "✓" : "!") + "</span><div><b>" +
      esc(r.message || (r.ok ? "Done." : "Failed.")) + '</b><small class="muted">' +
      esc((d.op === "check" ? "Check" : d.op === "repair" ? "Repair" : "Update") + " finished " + when(d.finished) +
        (r.duration != null ? " · took " + dur(r.duration) : "")) + "</small></div>" +
      '<button class="btn btn-sm" type="button" data-upd-dismiss="1">Dismiss</button></div>';
    if (!r.ok && d.op !== "check") {
      html += '<p class="upd-res-hint">' + (r.broken && r.broken.length
        ? "Some packages are left half installed. Press <b>Finish interrupted installation</b> above to complete them."
        : "Nothing is left half installed. The installer output under Details shows where it stopped.") + "</p>";
    }
    html += list("What went wrong (" + (r.errors || []).length + ")", r.errors, "bad", txt);
    html += list(plural((r.failed || []).length, "package was", "packages were") + " not updated", r.failed, "bad", ver);
    html += list(plural((r.updated || []).length, "package") + " updated", r.updated, "ok", ver);
    html += list(plural((r.removed || []).length, "package") + " removed", r.removed, "muted", function (n) { return '<span class="mono">' + esc(n) + "</span>"; });
    html += list(plural((r.conf_kept || []).length, "configuration file") + ": your version was kept", r.conf_kept, "warn", file(".dpkg-dist"));
    html += list(plural((r.conf_replaced || []).length, "configuration file") + " replaced by the new version", r.conf_replaced, "warn", file(".dpkg-old"));
    html += list("Warnings (" + (r.warnings || []).length + ")", r.ok ? r.warnings : [], "muted", txt);
    if (r.reboot_required) html += '<p class="upd-res-hint">A restart is needed to start using the new versions. The router keeps working until then.</p>';
    el.result.innerHTML = html;
  }
  function renderRun(d) {
    var show = d.running || (d.result && !d.dismissed);
    el.run.hidden = !show;
    if (!show) return;
    renderSteps(d);
    var pct = Math.max(0, Math.min(100, d.percent || 0));
    el.barwrap.hidden = !d.running;
    el.bar.style.width = pct + "%";
    el.barwrap.classList.toggle("upd-bar-wait", d.running && d.stage_percent == null);
    if (d.running) {
      var cur = S.lost ? "The dashboard is restarting. The update keeps running; this page reconnects on its own…"
        : d.question ? "Waiting for your answer" : (d.current || d.phase || "Working");
      el.status.textContent = pct + "% · " + cur;
    } else {
      el.status.textContent = "";
    }
    renderQuestion(d);
    renderResult(d);
    var lines = d.log || [];
    var key = lines.length + ":" + (lines[lines.length - 1] || "");
    if (key !== S.logKey) {
      S.logKey = key;
      var stick = el.log.scrollTop + el.log.clientHeight >= el.log.scrollHeight - 30;
      el.log.textContent = lines.join("\n");
      if (stick) el.log.scrollTop = el.log.scrollHeight;
    }
    if (d.running && !S.wasRunning && d.op !== "check") el.details.open = true;
    if (!d.running && d.result && !d.result.ok) el.details.open = true;
  }

  function render(d) {
    S.data = d;
    var p = d.plan || {};
    var n = d.upgradable, running = !!d.running;
    var ph = (p.phased || []).length, held = (p.held || []).length, sec = p.security || 0;
    el.distro.textContent = d.distro || "—";
    el.kernel.textContent = d.kernel || "—";
    el.checked.textContent = when(d.last_check);
    el.last.textContent = when(d.last_upgrade);
    el.count.textContent = n >= 0 ? String(n) : "—";
    var news = (p.install || []).filter(function (x) { return x.kind === "new"; }).length;
    el.countSub.textContent = n > 0 ? (news ? plural(n - news, "update") + ", " + news + " new" : plural(n, "package")) : n === 0 ? "nothing pending" : "unknown";
    el.sec.textContent = n >= 0 ? String(sec) : "—";
    el.phased.textContent = String(ph);
    el.held.textContent = String(held);
    el.size.textContent = n > 0 ? (p.download_bytes ? bytes(p.download_bytes) : "0") : "—";
    el.sizeSub.textContent = n > 0 ? (p.download_bytes ? "to fetch" : "already downloaded") : "\u00a0";
    card.querySelectorAll(".upd-tile[data-tone]").forEach(function (t) {
      t.classList.toggle("is-zero", !(parseInt(t.querySelector("b").textContent, 10) > 0));
    });

    var broken = !!(d.broken && d.broken.length);
    var state = "idle", label = "Not checked";
    if (running) { state = "warn"; label = d.op === "check" ? "Checking" : d.op === "repair" ? "Repairing" : "Updating"; }
    else if (broken) { state = "bad"; label = "Needs repair"; }
    else if (n > 0) { state = "warn"; label = sec ? plural(sec, "security update") : plural(n, "update") + " ready"; }
    else if (n === 0) { state = "ok"; label = d.reboot_required ? "Restart needed" : "Up to date"; if (d.reboot_required) state = "warn"; }
    else if (d.last_check) { state = "bad"; label = "Unknown"; }
    card.dataset.state = state;
    el.chip.textContent = label;
    el.chip.dataset.state = state;

    el.check.disabled = running || S.busy;
    el.apply.disabled = running || S.busy || !(n > 0) || broken;
    el.apply.querySelector("span").textContent = n > 0 ? "Install " + plural(n, "update") : "Install updates";
    el.repair.hidden = !broken || running;
    el.repair.disabled = S.busy;
    if (S.err) { el.note.textContent = S.err; el.note.className = "upd-note upd-note-bad"; }
    else if (running) { el.note.textContent = "You can leave this page: the update continues and the result waits here."; el.note.className = "upd-note upd-note-muted"; }
    else if (n > 0) { el.note.textContent = ""; el.note.className = "upd-note"; }
    else if (n === 0) { el.note.textContent = ph ? "Up to date. " + plural(ph, "update arrives", "updates arrive") + " later." : "System is up to date"; el.note.className = "upd-note upd-note-ok"; }
    else { el.note.textContent = d.last_check ? "" : "Run a check to refresh the package lists."; el.note.className = "upd-note upd-note-muted"; }

    if (!S.optsSeen && d.options) {
      S.optsSeen = true;
      var r = card.querySelector('input[name="sys-upd-conf"][value="' + d.options.conf + '"]');
      if (r) r.checked = true;
      el.ask.checked = !!d.options.ask;
    }
    renderAlerts(d);
    renderRun(d);
    renderPkgs(d);
    if (S.wasRunning && !running && d.result && window.twToast) {
      window.twToast(d.result.message || (d.result.ok ? "Update finished" : "Update failed"), d.result.ok ? "success" : "error");
    }
    if (S.wasRunning !== running && typeof loadReboot === "function") loadReboot();
    S.wasRunning = running;
  }

  // ---- data
  function poll() {
    if (S.timer) return;
    S.timer = setInterval(function () {
      load(true).then(function (d) {
        if (d && !d.running) { clearInterval(S.timer); S.timer = 0; }
      });
    }, 1000);
  }
  function load(quiet) {
    return req("GET", "/api/system/updates").then(function (d) {
      S.lost = 0;
      if (!quiet) S.err = "";
      render(d);
      if (d.running) poll();
      return d;
    }).catch(function (e) {
      // a dashboard restart during an update is expected: keep the last picture and keep trying
      if (S.data && S.data.running && e.status !== 401 && e.status !== 403) {
        S.lost++;
        render(S.data);
        return S.data;
      }
      if (e.status === 401 || e.status === 403) {   // logged out (the dashboard restarted): stop asking until the page is shown again
        if (S.timer) { clearInterval(S.timer); S.timer = 0; }
      }
      S.err = "Updates: " + e.message;
      if (S.data) render(S.data);
      else { el.note.textContent = S.err; el.note.className = "upd-note upd-note-bad"; }
      return null;
    });
  }
  function opts() {
    var r = card.querySelector('input[name="sys-upd-conf"]:checked');
    return { conf: r ? r.value : "keep", ask: !!el.ask.checked };
  }
  function start(op) {
    S.busy = true; S.err = ""; S.logKey = "";
    if (S.data) render(S.data);
    return req("POST", "/api/system/updates/" + op, op === "check" ? {} : opts()).then(function () {
      S.busy = false;
      S.wasRunning = false;
      return load();
    }).catch(function (e) {
      S.busy = false;
      S.err = e.message;
      if (S.data) render(S.data);
    });
  }
  function confirmText(d) {
    var p = d.plan || {}, n = d.upgradable, o = opts();
    var names = (p.install || []).map(function (x) { return x.name; });
    var t = "Install " + plural(n, "update") + " now" + (p.security ? " (" + p.security + " security)" : "") +
      (p.download_bytes ? ", " + bytes(p.download_bytes) + " to download" : "") + "?";
    if ((p.remove || []).length) t += "\n\n" + plural(p.remove.length, "package") + " will be REMOVED: " + p.remove.map(function (x) { return x.name; }).slice(0, 8).join(", ") + ".";
    if (names.indexOf("tuxwall") >= 0) t += "\n\nTuxWall itself is updated last: the dashboard restarts for a few seconds and you may have to log in again. The result waits on this page.";
    if (names.some(isKernel)) t += "\n\nA new kernel is included: a restart is needed afterwards to start using it.";
    t += "\n\nConfiguration files you changed: " + (o.conf === "keep" ? "your version is kept." : o.conf === "new" ? "replaced by the new version." : "you are asked for each one.");
    t += "\nServices that use an updated library are restarted. An update cannot be cancelled once it installs.";
    return t;
  }

  el.check.addEventListener("click", function () { start("check"); });
  el.apply.addEventListener("click", function () {
    if (!S.data) return;
    window.twConfirm(confirmText(S.data)).then(function (ok) { if (ok) start("apply"); });
  });
  el.repair.addEventListener("click", function () {
    window.twConfirm("Finish the interrupted installation now? This runs 'dpkg --configure -a' and 'apt-get -f install' to complete the packages that were left half installed.")
      .then(function (ok) { if (ok) start("repair"); });
  });
  el.tabs.addEventListener("click", function (ev) {
    var t = ev.target.closest("[data-upd-tab]");
    if (!t || !S.data) return;
    S.tab = t.getAttribute("data-upd-tab");
    renderPkgs(S.data);
  });
  function sendAnswer(text) {
    var q = S.data && S.data.question;
    if (!q) return;
    var err = el.question.querySelector(".upd-q-err");
    el.question.querySelectorAll("button").forEach(function (b) { b.disabled = true; });
    req("POST", "/api/system/updates/answer", { id: q.id, text: text }).then(function () { load(true); }).catch(function (e) {
      el.question.querySelectorAll("button").forEach(function (b) { b.disabled = false; });
      if (err) { err.hidden = false; err.textContent = e.message; }
    });
  }
  el.question.addEventListener("click", function (ev) {
    var b = ev.target.closest("[data-upd-answer]");
    if (b) return sendAnswer(b.getAttribute("data-upd-answer"));
    if (ev.target.closest("[data-upd-send]")) {
      var i = document.getElementById("sys-upd-answer");
      sendAnswer(i ? i.value : "");
    }
  });
  el.question.addEventListener("keydown", function (ev) {
    if (ev.key === "Enter" && ev.target.id === "sys-upd-answer") { ev.preventDefault(); sendAnswer(ev.target.value); }
  });
  el.result.addEventListener("click", function (ev) {
    if (!ev.target.closest("[data-upd-dismiss]")) return;
    req("POST", "/api/system/updates/dismiss", {}).then(function () { load(); }).catch(function () {});
  });

  // ---- Reboot card: is a restart needed or scheduled, a restart that is followed until the router is back
  var rb = {
    card: $("sys-reboot-card"), chip: $("sys-reboot-chip"), uptime: $("sys-reboot-uptime"), boot: $("sys-reboot-boot"),
    need: $("sys-reboot-need"), sched: $("sys-reboot-sched"), cancel: $("sys-reboot-cancel"), btn: $("sys-reboot"),
    hint: $("sys-reboot-hint"), msg: $("sys-reboot-msg"), progress: $("sys-reboot-progress"), steps: $("sys-reboot-steps"),
    status: $("sys-reboot-status")
  };
  var R = { data: null, going: false, timer: 0, tick: 0 };
  function upText(s) {
    s = Math.floor(s);
    var d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    return d ? d + "d " + h + "h" : h ? h + "h " + m + "m" : m + "m";
  }
  function rbMsg(text, bad) {
    rb.msg.textContent = text || "";
    rb.msg.dataset.tone = bad ? "bad" : "";
  }
  function renderReboot(d) {
    R.data = d;
    if (R.going) return;
    var sched = d.scheduled && (d.scheduled.mode === "reboot" || d.scheduled.mode === "poweroff" || d.scheduled.mode === "halt") ? d.scheduled : null;
    rb.uptime.textContent = d.uptime != null ? upText(d.uptime) : "—";
    rb.boot.textContent = d.uptime != null
      ? new Date(Date.now() - d.uptime * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "—";
    rb.need.textContent = d.required
      ? "Yes" + (d.pkgs && d.pkgs.length ? ", for " + d.pkgs.slice(0, 3).join(", ") + (d.pkgs.length > 3 ? " and " + (d.pkgs.length - 3) + " more" : "") : "")
      : "No";
    rb.need.title = d.required && d.pkgs ? d.pkgs.join(", ") : "";
    rb.need.parentNode.dataset.tone = d.required ? "warn" : "ok";
    rb.sched.textContent = sched
      ? (sched.mode === "reboot" ? "" : "Shutdown, ") + new Date(sched.when * 1000).toLocaleString(undefined, { weekday: "short", dateStyle: undefined, hour: "2-digit", minute: "2-digit", day: "numeric", month: "short" })
      : "None";
    rb.sched.parentNode.dataset.tone = sched ? "warn" : "";
    rb.cancel.hidden = !sched;
    var state = "ok", label = d.uptime != null ? "Up " + upText(d.uptime) : "—";
    if (d.update_running) { state = "idle"; label = "Update running"; }
    else if (sched) { state = "warn"; label = "Restart scheduled"; }
    else if (d.required) { state = "warn"; label = "Restart needed"; }
    rb.card.dataset.state = state;
    rb.chip.textContent = label;
    rb.chip.dataset.state = state;
    rb.btn.disabled = !!d.update_running;
    rb.hint.textContent = d.update_running
      ? "An update is running. The router can be restarted when it has finished."
      : "Restarts the router. The dashboard and network go offline for about a minute.";
  }
  function loadReboot() {
    if (R.going) return Promise.resolve();
    return req("GET", "/api/system/reboot").then(renderReboot).catch(function (e) {
      if (!R.data) rbMsg("Reboot status: " + e.message, true);
    });
  }
  function rebootSteps(n, failed) {
    var names = ["Restart requested", "Router is shutting down", "Router is offline", "Router is back"];
    rb.steps.innerHTML = names.map(function (t, i) {
      var st = i < n ? "done" : i === n ? (failed ? "failed" : "active") : "todo";
      return '<li data-state="' + st + '"><i aria-hidden="true"></i><span>' + t + "</span></li>";
    }).join("");
  }
  // After the request: wait for the router to stop answering, then to answer again, then reload (login page).
  function followReboot() {
    var t0 = Date.now(), wentDown = 0, phase = 1;
    R.going = true;
    rb.progress.hidden = false;
    rb.btn.disabled = true;
    rb.cancel.hidden = true;
    rb.btn.querySelector("span").textContent = "Rebooting…";
    rb.card.dataset.state = "warn";
    rb.chip.textContent = "Rebooting";
    rb.chip.dataset.state = "warn";
    rebootSteps(1);
    function probe() {
      var ctl = new AbortController(), kill = setTimeout(function () { ctl.abort(); }, 2500);
      return fetch("/health?t=" + Date.now(), { cache: "no-store", signal: ctl.signal })
        .then(function (r) { clearTimeout(kill); return r.status < 500; }, function () { clearTimeout(kill); return false; });
    }
    R.timer = setInterval(function () {
      var secs = Math.round((Date.now() - t0) / 1000);
      probe().then(function (up) {
        if (!R.going) return;
        if (!wentDown) {
          if (!up) { wentDown = Date.now(); phase = 2; rebootSteps(2); }
          else if (secs > 120) {
            clearInterval(R.timer); R.going = false;
            rebootSteps(1, true);
            rb.status.textContent = "The router is still answering after 2 minutes: it did not restart. Check Logs, or try again.";
            rb.btn.querySelector("span").textContent = "Reboot system";
            loadReboot();
            return;
          }
        } else if (up) {
          clearInterval(R.timer);
          rebootSteps(4);
          rb.status.textContent = "The router is back after " + dur((Date.now() - t0) / 1000) + ". Reloading the dashboard…";
          setTimeout(function () { location.reload(); }, 2500);
          return;
        }
        rb.status.textContent = (phase === 1 ? "Waiting for the router to shut down" : "Router is offline, waiting for it to come back") +
          " · " + dur(secs) + (wentDown && secs > 300 ? " · This takes longer than usual. If it does not come back, check the router itself." : "");
      });
    }, 2000);
  }
  if (rb.card && rb.btn) {
    rb.btn.addEventListener("click", function () {
      var d = R.data || {};
      var first = "Reboot the router now? The dashboard and network go offline for about a minute." +
        (d.required ? "\n\nThis also starts the updated software that is waiting for a restart." : "");
      window.twConfirm(first).then(function (ok) {
        if (!ok) return null;
        return window.twConfirm("Are you sure? All connections through this router will drop.");
      }).then(function (ok) {
        if (!ok) return;
        rb.btn.disabled = true;
        rbMsg("");
        req("POST", "/api/system/reboot", {}).then(followReboot).catch(function (e) {
          rb.btn.disabled = false;
          rbMsg(e.message, true);
          loadReboot();
        });
      });
    });
    rb.cancel.addEventListener("click", function () {
      window.twConfirm("Cancel the scheduled restart? Updates that need a restart stay inactive until the router is restarted another time.").then(function (ok) {
        if (!ok) return;
        rb.cancel.disabled = true;
        req("POST", "/api/system/reboot/cancel", {}).then(function () {
          rb.cancel.disabled = false;
          rbMsg("The scheduled restart was cancelled.");
          loadReboot();
        }).catch(function (e) { rb.cancel.disabled = false; rbMsg(e.message, true); });
      });
    });
    setInterval(function () { if (rb.card.offsetParent !== null && !document.hidden) loadReboot(); }, 30000);
  }

  window.twSysUpdates = { refresh: function () { if (rb.card) loadReboot(); return load(); } };
})();
