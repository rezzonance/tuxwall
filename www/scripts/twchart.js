/* TuxWall chart module (3.5.0) - one small, dependency-free canvas chart
   used by Bandwidth > Interfaces, Bandwidth > Traffic Shaping and Security > Hits over time.

   Exposes one namespace, window.TWChart:
     TWChart.create(host, opts)   -> chart  (kind "mirror" | "area" | "stack")
     TWChart.legend(host, items, onToggle)   legend chips with toggles
     TWChart.math / TWChart.fmt   pure helpers (unit-tested by tools/twchart_test.js), incl. the
                                  share/stacking and sparkline maths of Bandwidth > Top Downloaders

   Charts are crisp on HiDPI screens (backing store = CSS px x devicePixelRatio),
   follow their host's size (ResizeObserver), take every colour from the theme's
   CSS variables (re-read when the theme changes), show a crosshair + tooltip on
   hover, and are keyboard accessible: the chart is focusable, arrow keys move
   the cursor (Shift / PageUp / PageDown jump, Home / End), Enter activates the
   bucket, Escape clears; an aria-live line reads the cursor's summary. The only
   motion (bars growing in) is skipped under prefers-reduced-motion.

   Data shapes
     mirror / area: { x0, x1, series: [{ id, label, color, t: [start s], dur: [s],
                      top: [values], bottom: [values] (mirror only), line: true (no fill), dash }],
                      lines: [{ v, side: "top"|"bottom", label, color, dash }],
                      marks: [{ series, i, side, label }],
                      overlay: { t, dur, v: [values | null], color, format(v) } -> a line on its own
                               right-hand axis (0 at the bottom of the plot), e.g. latency in ms }
     stack:         { x0, x1, step, t: [bucket start s], keys: [{ id, label, color }],
                      values: [[per-key counts] per bucket], spikes: [bucket index],
                    rings: [bucket index] (a hollow marker above the bar: a run of another kind) }
   Options: { kind, label, yFormat(v), tip(i) -> HTML (caller escapes),
              describe(i) -> text, onClick(i, keyId), clickable(i), empty, xLabels: false (no time axis) } */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.TWChart = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  // ── pure math ──────────────────────────────────────────────────────────
  function niceNum(x, round) {
    if (!(x > 0)) return 1;
    const e = Math.floor(Math.log10(x));
    const f = x / Math.pow(10, e);
    let nf;
    if (round) nf = f < 1.5 ? 1 : f < 3 ? 2 : f < 7 ? 5 : 10;
    else nf = f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10;
    return nf * Math.pow(10, e);
  }

  /** Round axis: ticks from 0 (or min) to >= max in 1-2-5 steps, at most `count` intervals. */
  function niceTicks(min, max, count) {
    count = Math.max(1, count || 4);
    if (!(max > min)) max = min + 1;
    const step = niceNum((max - min) / count, true);
    const lo = Math.floor(min / step) * step;
    let hi = Math.ceil(max / step - 1e-9) * step;
    if (hi <= lo) hi = lo + step;
    const ticks = [];
    for (let v = lo; v <= hi + step / 2; v += step) ticks.push(Math.round(v / step) * step);
    return { min: lo, max: ticks[ticks.length - 1], step, ticks };
  }

  /** p-th percentile (0-100), linear between closest ranks; nulls ignored. */
  function percentile(values, p) {
    const v = values.filter((x) => typeof x === "number" && isFinite(x)).sort((a, b) => a - b);
    if (!v.length) return null;
    const r = (Math.min(100, Math.max(0, p)) / 100) * (v.length - 1);
    const lo = Math.floor(r), hi = Math.ceil(r);
    return v[lo] + (v[hi] - v[lo]) * (r - lo);
  }

  function median(values) { return percentile(values, 50); }

  /** Cumulative stacks: rows [[a,b,c]...], on [bool per key] -> [[[y0,y1] per key] per row] + totals. */
  function stack(rows, on) {
    const out = [], totals = [];
    for (const row of rows) {
      let y = 0;
      const seg = row.map((v, k) => {
        if (on && on[k] === false) return [y, y];
        const y0 = y; y += Math.max(0, v || 0); return [y0, y];
      });
      out.push(seg); totals.push(y);
    }
    return { segs: out, totals };
  }

  /** Buckets at least `factor` x the trailing median (window `win`) and >= `floor`. */
  function spikes(totals, opt) {
    const o = Object.assign({ win: 12, factor: 3, floor: 10, min: 4 }, opt || {});
    const out = [];
    for (let i = 0; i < totals.length; i++) {
      const prev = totals.slice(Math.max(0, i - o.win), i);
      if (prev.length < o.min) continue;
      const m = Math.max(1, median(prev) || 0);
      if (totals[i] >= o.floor && totals[i] >= o.factor * m) out.push(i);
    }
    return out;
  }

  /** Share of the first n values (sorted largest first) + "others" in %: exact parts for bar
      widths and one-decimal labels that add up to exactly 100.0 (largest remainder). */
  function shares(values, n) {
    const v = (values || []).map((x) => Math.max(0, +x || 0));
    const k = Math.max(0, Math.min(n == null ? v.length : n, v.length));
    const total = v.reduce((a, b) => a + b, 0);
    if (!(total > 0)) return { total: 0, parts: v.slice(0, k).map(() => 0), others: 0, labels: v.slice(0, k).map(() => "0.0"), othersLabel: "0.0" };
    const parts = v.slice(0, k).map((x) => (x / total) * 100);
    const others = Math.max(0, 100 - parts.reduce((a, b) => a + b, 0));
    const all = parts.concat(k < v.length ? [others] : []);
    const tenths = all.map((p) => Math.floor(p * 10 + 1e-9));
    let left = 1000 - tenths.reduce((a, b) => a + b, 0);
    all.map((p, i) => [p * 10 - tenths[i], i]).sort((a, b) => b[0] - a[0] || a[1] - b[1])
      .forEach(([, i]) => { if (left > 0) { tenths[i]++; left--; } });
    const labels = tenths.map((t) => (t / 10).toFixed(1));
    return { total, parts, others: k < v.length ? others : 0, labels: labels.slice(0, k), othersLabel: k < v.length ? labels[k] : "0.0" };
  }

  /** Sparkline paths for values in a w x h box (pad px inside): { line, area, max }. */
  function spark(values, w, h, pad) {
    pad = pad == null ? 1.5 : pad;
    const v = (values || []).map((x) => Math.max(0, +x || 0));
    const max = v.reduce((a, b) => Math.max(a, b), 0);
    if (!v.length) return { line: "", area: "", max: 0 };
    const n = v.length;
    const x = (i) => (n === 1 ? w / 2 : pad + (i * (w - 2 * pad)) / (n - 1));
    const y = (val) => (max > 0 ? h - pad - (val / max) * (h - 2 * pad) : h - pad);
    const r = (z) => Math.round(z * 10) / 10;
    const pts = v.map((val, i) => r(x(i)) + " " + r(y(val)));
    const line = "M" + pts.join("L");
    const area = line + "L" + r(x(n - 1)) + " " + r(h - pad) + "L" + r(x(0)) + " " + r(h - pad) + "Z";
    return { line, area, max };
  }

  const TIME_STEPS = [10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800];

  /** Time ticks for [x0, x1] (s) so labels are >= minPx apart; aligned to local time. */
  function timeTicks(x0, x1, px, minPx) {
    const span = Math.max(1, x1 - x0);
    const maxN = Math.max(2, Math.floor(px / (minPx || 84)));
    let step = TIME_STEPS[TIME_STEPS.length - 1];
    for (const s of TIME_STEPS) { if (span / s <= maxN) { step = s; break; } }
    const out = [];
    const tz = (t) => new Date(t * 1000).getTimezoneOffset() * 60;
    let t;
    if (step >= 86400) {
      const d = new Date(x0 * 1000); d.setHours(0, 0, 0, 0);
      t = d.getTime() / 1000;
      while (t < x0) { const n = new Date(t * 1000); n.setDate(n.getDate() + step / 86400); t = n.getTime() / 1000; }
    } else {
      t = Math.ceil((x0 - tz(x0)) / step) * step + tz(x0);
    }
    for (let n = 0; t <= x1 && n < 400; n++) {
      out.push({ t, label: timeLabel(t, step, span) });
      if (step >= 86400) { const d = new Date(t * 1000); d.setDate(d.getDate() + step / 86400); t = d.getTime() / 1000; }
      else t += step;
    }
    return { step, ticks: out };
  }

  const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  const p2 = (n) => String(n).padStart(2, "0");

  function timeLabel(t, step, span) {
    const d = new Date(t * 1000);
    const hm = p2(d.getHours()) + ":" + p2(d.getMinutes());
    if (step < 60) return hm + ":" + p2(d.getSeconds());
    if (step < 86400 && !(d.getHours() === 0 && d.getMinutes() === 0 && span > 86400)) return hm;
    if (span > 14 * 86400) return MONTHS[d.getMonth()] + " " + d.getDate();
    return DAYS[d.getDay()] + " " + d.getDate();
  }

  /** Index of the point of a series (t[], dur[]) covering time `at`, else -1. */
  function at(series, time) {
    const t = series.t, d = series.dur || [];
    let lo = 0, hi = t.length - 1, best = -1;
    while (lo <= hi) {
      const m = (lo + hi) >> 1;
      if (t[m] <= time) { best = m; lo = m + 1; } else hi = m - 1;
    }
    if (best < 0) return -1;
    return time < t[best] + (d[best] || 1) + 0.5 ? best : -1;
  }

  // ── formatting ─────────────────────────────────────────────────────────
  function sig(v) { return v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2); }
  function bits(bps) {
    bps = Math.max(0, bps || 0);
    if (bps >= 1e9) return sig(bps / 1e9) + " Gb/s";
    if (bps >= 1e6) return sig(bps / 1e6) + " Mb/s";
    if (bps >= 1e3) return sig(bps / 1e3) + " kb/s";
    return Math.round(bps) + " b/s";
  }
  /** Axis label: no trailing zeros ("400 Mb/s", "1.5 Gb/s"). */
  function bitsShort(bps) {
    const u = bps >= 1e9 ? [1e9, "G"] : bps >= 1e6 ? [1e6, "M"] : bps >= 1e3 ? [1e3, "k"] : [1, ""];
    return String(+((bps / u[0]).toFixed(2))) + " " + u[1] + "b/s";
  }
  function bytes(b) {
    b = Math.max(0, b || 0);
    if (b >= 1e12) return sig(b / 1e12) + " TB";
    if (b >= 1e9) return sig(b / 1e9) + " GB";
    if (b >= 1e6) return sig(b / 1e6) + " MB";
    if (b >= 1e3) return sig(b / 1e3) + " kB";
    return Math.round(b) + " B";
  }
  function count(n) {
    n = n || 0;
    if (n >= 1e6) return +(n / 1e6).toFixed(1) + "M";
    if (n >= 1e4) return +(n / 1e3).toFixed(0) + "k";
    if (n >= 1e3) return +(n / 1e3).toFixed(1) + "k";
    return String(Math.round(n));
  }
  function clock(t, withSec) {
    const d = new Date(t * 1000);
    return p2(d.getHours()) + ":" + p2(d.getMinutes()) + (withSec ? ":" + p2(d.getSeconds()) : "");
  }
  function day(t) { const d = new Date(t * 1000); return DAYS[d.getDay()] + " " + MONTHS[d.getMonth()] + " " + d.getDate(); }
  /** "14:05-14:10", "Sat Dec 5, 14:00-15:00" or "Sat Dec 5" for a bucket. */
  function span(t, dur) {
    if (dur >= 86400) return day(t);
    const sec = dur < 60;
    const r = clock(t, sec) + "–" + clock(t + dur, sec);
    const today = new Date(); today.setHours(0, 0, 0, 0);
    return t * 1000 >= today.getTime() ? r : day(t) + ", " + r;
  }

  /** Re-bucket rows onto a coarser step: t [start s], rows [[numbers]] -> { t: [bucket start], values: [[sums]] }
      (nulls count as 0; buckets aligned to multiples of step; empty buckets are left out). */
  function bucket(t, rows, step) {
    const out = { t: [], values: [] };
    let cur = null;
    for (let i = 0; i < t.length; i++) {
      const k = Math.floor(t[i] / step) * step;
      if (!cur || cur.k !== k) { cur = { k, v: rows[i].map(() => 0) }; out.t.push(k); out.values.push(cur.v); }
      rows[i].forEach((x, j) => { cur.v[j] += typeof x === "number" && isFinite(x) ? x : 0; });
    }
    return out;
  }

  const math = { niceNum, niceTicks, percentile, median, stack, spikes, timeTicks, at, shares, spark, bucket };
  const fmt = { bits, bitsShort, bytes, count, clock, day, span };
  if (typeof document === "undefined") return { math, fmt };

  // ── theme ──────────────────────────────────────────────────────────────
  let theme = null;
  const charts = new Set();
  const probe = document.createElement("canvas").getContext("2d");

  function rgba(c) {
    probe.fillStyle = "#000";
    probe.fillStyle = c;
    const s = probe.fillStyle;
    if (s[0] === "#") return [parseInt(s.slice(1, 3), 16), parseInt(s.slice(3, 5), 16), parseInt(s.slice(5, 7), 16), 1];
    const m = s.match(/[\d.]+/g) || [0, 0, 0, 1];
    return [+m[0], +m[1], +m[2], m[3] == null ? 1 : +m[3]];
  }
  function alpha(c, a) { const v = rgba(c); return "rgba(" + v[0] + "," + v[1] + "," + v[2] + "," + (v[3] * a).toFixed(3) + ")"; }
  function luminance(c) { const v = rgba(c); return (0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]) / 255; }

  function readTheme() {
    const cs = getComputedStyle(document.documentElement);
    const get = (n, f) => (cs.getPropertyValue(n) || "").trim() || f;
    const t = {
      text: get("--text", "#e6edf3"), muted: get("--muted", "#8b949e"), border: get("--border", "#2d333b"),
      card: get("--card", "#1c2333"), bg: get("--bg", "#0f1419"), accent: get("--accent", "#4f8cff"),
      green: get("--green", "#3fb950"), red: get("--red", "#f85149"), amber: get("--amber", "#d29922"),
      purple: get("--h-purple", "#bc8cff"), teal: get("--h-teal", "#39c5cf"),
    };
    t.light = luminance(t.card) > 0.6;
    return t;
  }
  function getTheme() { return theme || (theme = readTheme()); }
  let varCache = {};
  /** A colour, or "--name" for a theme variable (resolved at draw time, so theme switches just redraw). */
  function col(c) {
    if (!c || c.slice(0, 2) !== "--") return c;
    if (!(c in varCache)) varCache[c] = getComputedStyle(document.documentElement).getPropertyValue(c).trim() || "#8b949e";
    return varCache[c];
  }
  function themeChanged() { theme = null; varCache = {}; charts.forEach((c) => c.draw()); }
  const mo = new MutationObserver(themeChanged);
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ["style", "class", "data-theme", "data-theme-style"] });
  const watchBody = () => document.body && mo.observe(document.body, { attributes: true, attributeFilter: ["class"] });
  if (document.body) watchBody(); else document.addEventListener("DOMContentLoaded", watchBody);
  const reduceMq = window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)") : { matches: false };

  function el(tag, cls, parent) { const e = document.createElement(tag); if (cls) e.className = cls; if (parent) parent.appendChild(e); return e; }

  // ── chart ──────────────────────────────────────────────────────────────
  function create(host, opts) {
    opts = Object.assign({ kind: "area", label: "Chart", yFormat: count, empty: "No data yet" }, opts || {});
    host.classList.add("twc");
    host.innerHTML = "";
    host.tabIndex = 0;
    host.setAttribute("role", "group");
    host.setAttribute("aria-roledescription", "chart");
    host.setAttribute("aria-label", opts.label + " - use the arrow keys to read values");
    const canvas = el("canvas", "twc-canvas", host);
    canvas.setAttribute("aria-hidden", "true");
    const tip = el("div", "twc-tip", host); tip.hidden = true; tip.setAttribute("aria-hidden", "true");
    const live = el("div", "twc-sr", host); live.setAttribute("aria-live", "polite");
    const st = { data: null, hidden: new Set(), cur: -1, slots: [], geo: null, grow: 1, raf: 0, hoverKey: null };

    const chart = {
      host, opts,
      setData(data, o) {
        st.data = data;
        st.slots = slotsOf(data);
        if (st.cur >= st.slots.length) st.cur = st.slots.length - 1;
        if (o && o.animate && opts.kind === "stack" && !reduceMq.matches) animate();
        else draw();
        if (st.cur >= 0) announce();
      },
      setHidden(id, hide) { if (hide) st.hidden.add(id); else st.hidden.delete(id); draw(); },
      isHidden(id) { return st.hidden.has(id); },
      draw, cursor: () => st.cur,
      setCursor(i) { st.cur = i; draw(); announce(); },
      destroy() { charts.delete(chart); ro.disconnect(); host.innerHTML = ""; },
    };

    function slotsOf(d) {
      if (!d) return [];
      if (opts.kind === "stack") return d.t.map((t) => t + d.step / 2);
      const s = (d.series || []).find((x) => !st.hidden.has(x.id) && x.t.length) || (d.series || [])[0];
      return s ? s.t.map((t, i) => t + (s.dur[i] || 0) / 2) : [];
    }

    function animate() {
      cancelAnimationFrame(st.raf);
      const t0 = performance.now();
      const step = (now) => {
        const k = Math.min(1, (now - t0) / 320);
        st.grow = 1 - Math.pow(1 - k, 3);
        draw();
        if (k < 1) st.raf = requestAnimationFrame(step); else st.grow = 1;
      };
      st.grow = 0;
      st.raf = requestAnimationFrame(step);
    }

    function draw() {
      const w = host.clientWidth, h = host.clientHeight;
      if (w < 20 || h < 20) return;
      const dpr = window.devicePixelRatio || 1;
      if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
        canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
      }
      canvas.style.width = w + "px"; canvas.style.height = h + "px";
      const ctx = canvas.getContext("2d");
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, w, h);
      const T = getTheme();
      const font = getComputedStyle(host).fontFamily || "sans-serif";
      ctx.font = "11px " + font;
      const d = st.data;
      const hasData = d && (opts.kind === "stack" ? d.t.length : (d.series || []).some((s) => s.t.length && !st.hidden.has(s.id)));
      if (!hasData) {
        st.geo = null;
        ctx.fillStyle = T.muted; ctx.textAlign = "center"; ctx.textBaseline = "middle";
        ctx.fillText(opts.empty, w / 2, h / 2);
        hideTip();
        return;
      }
      if (opts.kind === "stack") drawStack(ctx, w, h, T, d);
      else drawArea(ctx, w, h, T, d);
      drawCursor(ctx, T);
    }

    function gridAndYLabels(ctx, T, g, ticks, y, fmtv, from) {
      ctx.textAlign = "right"; ctx.textBaseline = "middle";
      for (const v of ticks) {
        const yy = Math.round(y(v)) + 0.5;
        ctx.strokeStyle = alpha(T.text, v === 0 ? 0.22 : 0.07);
        ctx.lineWidth = 1;
        ctx.beginPath(); ctx.moveTo(g.l, yy); ctx.lineTo(g.r, yy); ctx.stroke();
        if (v === 0 && from === "bottom") continue;
        ctx.fillStyle = alpha(T.muted, 0.95);
        ctx.fillText(fmtv(v), g.l - 8, yy);
      }
    }

    function xLabels(ctx, T, g, x0, x1) {
      if (opts.xLabels === false) return;
      const tt = timeTicks(x0, x1, g.r - g.l, 86);
      ctx.textAlign = "center"; ctx.textBaseline = "top"; ctx.fillStyle = alpha(T.muted, 0.95);
      for (const k of tt.ticks) {
        const x = g.l + ((k.t - x0) / (x1 - x0)) * (g.r - g.l);
        if (x < g.l + 12 || x > g.r - 12) continue;
        ctx.strokeStyle = alpha(T.text, 0.05);
        ctx.beginPath(); ctx.moveTo(Math.round(x) + 0.5, g.t); ctx.lineTo(Math.round(x) + 0.5, g.b); ctx.stroke();
        ctx.fillText(k.label, x, g.b + 7);
      }
    }

    function yPad(ctx, labels) {
      let m = 0;
      for (const s of labels) m = Math.max(m, ctx.measureText(s).width);
      return Math.ceil(m) + 14;
    }

    // mirrored / single-sided areas
    function drawArea(ctx, w, h, T, d) {
      const mirror = opts.kind === "mirror";
      const vis = d.series.filter((s) => !st.hidden.has(s.id));
      let topMax = 0, botMax = 0;
      for (const s of vis) {
        for (const v of s.top) if (v > topMax) topMax = v;
        if (mirror) for (const v of s.bottom) if (v > botMax) botMax = v;
      }
      for (const ln of d.lines || []) {
        if (ln.v > (ln.side === "bottom" ? botMax : topMax) * 1.6) continue;
        if (ln.side === "bottom") botMax = Math.max(botMax, ln.v); else topMax = Math.max(topMax, ln.v);
      }
      const ov = d.overlay && (d.overlay.v || []).some((v) => v != null) ? d.overlay : null;
      const g = { t: 10, b: h - (opts.xLabels === false ? 6 : 24), l: 0, r: w - 12 };
      let oT = null;
      if (ov) {
        let om = 0;
        for (const v of ov.v) if (v != null && v > om) om = v;
        oT = niceTicks(0, om * 1.15 || 1, Math.max(2, Math.round((g.b - g.t) / 40)));
        const of = ov.format || count;
        g.r = w - yPad(ctx, oT.ticks.map(of));
      }
      const ph = g.b - g.t;
      const frac = mirror ? Math.min(0.42, Math.max(0.3, botMax / ((topMax + botMax) || 1))) : 0;
      const zero = g.t + ph * (1 - frac);
      const nTop = Math.max(1, Math.round((zero - g.t) / 38)), nBot = Math.max(1, Math.round((g.b - zero) / 30));
      const tTop = niceTicks(0, topMax || 1, nTop);
      const tBot = mirror ? niceTicks(0, botMax || 1, nBot) : null;
      const yf = opts.yFormat;
      g.l = yPad(ctx, tTop.ticks.map(yf).concat(tBot ? tBot.ticks.map(yf) : []));
      const yTop = (v) => zero - (Math.min(v, tTop.max) / tTop.max) * (zero - g.t);
      const yBot = (v) => zero + (Math.min(v, tBot.max) / tBot.max) * (g.b - zero);
      const x0 = d.x0, x1 = d.x1;
      const X = (t) => g.l + ((t - x0) / (x1 - x0)) * (g.r - g.l);
      const yOv = oT ? (v) => g.b - (Math.min(v, oT.max) / oT.max) * (g.b - g.t) : null;
      st.geo = { g, X, x0, x1, yTop, yBot: mirror ? yBot : null, zero, yOv };

      gridAndYLabels(ctx, T, g, tTop.ticks, yTop, yf, "top");
      if (mirror) gridAndYLabels(ctx, T, g, tBot.ticks, yBot, yf, "bottom");
      xLabels(ctx, T, g, x0, x1);

      ctx.save();
      ctx.beginPath(); ctx.rect(g.l, g.t - 2, g.r - g.l, g.b - g.t + 4); ctx.clip();
      const multi = vis.length > 1;
      for (const side of mirror ? ["bottom", "top"] : ["top"]) {
        const Y = side === "top" ? yTop : yBot;
        for (const s of vis) {
          const color = col(side === "top" ? s.color : (s.colorBottom || s.color));
          drawRun(ctx, s, s[side], X, Y, zero, color, multi ? 0.16 : 0.32, side);
        }
      }
      if (ov) drawOverlay(ctx, ov, X, yOv);
      ctx.restore();
      if (ov) {
        ctx.textAlign = "left"; ctx.textBaseline = "middle";
        const c = col(ov.color) || T.muted, of = ov.format || count;
        for (const v of oT.ticks) { ctx.fillStyle = alpha(c, 0.9); ctx.fillText(of(v), g.r + 6, Math.round(yOv(v)) + 0.5); }
      }
      // reference lines (95th percentile, SQM limit) and peak markers; labels
      // stay inside the plot and step aside when they would overlap
      ctx.font = "10.5px " + getComputedStyle(host).fontFamily;
      const placed = [];
      const put = (text, x, y, align, color, boxed, below, near) => {
        const tw = ctx.measureText(text).width + 8;
        const bx = align === "right" ? x - tw : x;
        const alt = align === "right" ? g.l + 4 : g.r - tw - 4;
        const up = y - 17, down = y + 3;
        const ys = below ? [down, up, down + 16, up - 16] : [up, down, up - 16, down + 16];
        const cands = [];
        for (const xx of near ? [bx] : [bx, alt]) for (const yy of ys) if (yy >= g.t - 2 && yy + 15 <= g.b + 2) cands.push([xx, yy]);
        const free = (c) => !placed.some((p) => c[0] < p[0] + p[2] && c[0] + tw > p[0] && c[1] < p[1] + 15 && c[1] + 15 > p[1]);
        const pick = cands.find(free) || cands[0] || [bx, Math.max(g.t, Math.min(g.b - 15, up))];
        placed.push([pick[0], pick[1], tw]);
        label(ctx, T, text, pick[0], pick[1], color, boxed);
      };
      for (const m of d.marks || []) {
        const s = d.series.find((x) => x.id === m.series);
        if (!s || st.hidden.has(s.id) || m.i < 0 || m.i >= s.t.length) continue;
        const Y = m.side === "bottom" ? yBot : yTop;
        const x = X(s.t[m.i] + s.dur[m.i] / 2), y = Y(s[m.side][m.i]);
        const c = col(m.side === "bottom" ? (s.colorBottom || s.color) : s.color);
        ctx.fillStyle = T.card; ctx.strokeStyle = c; ctx.lineWidth = 2;
        ctx.beginPath(); ctx.arc(x, y, 4, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
        const right = x > (g.l + g.r) / 2;
        put(m.label, right ? x - 8 : x + 8, y, right ? "right" : "left", c, true, m.side === "bottom", true);
      }
      for (const ln of d.lines || []) {
        const Y = ln.side === "bottom" ? yBot : yTop;
        const lim = ln.side === "bottom" ? tBot && tBot.max : tTop.max;
        if (!lim || ln.v > lim) continue;
        const yy = Math.round(Y(ln.v)) + 0.5;
        const c = col(ln.color) || T.muted;
        ctx.strokeStyle = alpha(c, 0.85); ctx.lineWidth = 1;
        ctx.setLineDash(ln.dash || [4, 4]);
        ctx.beginPath(); ctx.moveTo(g.l, yy); ctx.lineTo(g.r, yy); ctx.stroke();
        ctx.setLineDash([]);
        put(ln.label, g.r - 4, yy, "right", c, false, ln.side === "bottom");
      }
    }

    function label(ctx, T, text, bx, by, color, boxed) {
      const tw = ctx.measureText(text).width + 8;
      ctx.fillStyle = alpha(T.card, boxed ? 0.94 : 0.82);
      ctx.beginPath();
      if (ctx.roundRect) ctx.roundRect(bx, by, tw, 15, 4); else ctx.rect(bx, by, tw, 15);
      ctx.fill();
      ctx.fillStyle = color; ctx.textAlign = "left"; ctx.textBaseline = "middle";
      ctx.fillText(text, bx + 4, by + 8);
    }

    function drawOverlay(ctx, ov, X, Y) {
      const c = col(ov.color);
      ctx.strokeStyle = c; ctx.lineWidth = 1.6; ctx.lineJoin = "round"; ctx.setLineDash([]);
      ctx.beginPath();
      let open = false, last = -1;
      for (let i = 0; i < ov.t.length; i++) {
        const v = ov.v[i];
        if (v == null) continue;
        const x = X(ov.t[i] + (ov.dur[i] || 0) / 2), y = Y(v);
        const gap = last >= 0 && ov.t[i] > ov.t[last] + (ov.dur[last] || 0) * 3.2 + 2;
        if (!open || gap) { ctx.moveTo(x, y); open = true; } else ctx.lineTo(x, y);
        last = i;
      }
      ctx.stroke();
    }

    function drawRun(ctx, s, vals, X, Y, zero, color, fillA, side) {
      const n = s.t.length;
      const runs = [];
      let run = [];
      for (let i = 0; i < n; i++) {
        if (run.length) {
          const p = run[run.length - 1];
          if (s.t[i] > s.t[p] + s.dur[p] * 1.6 + 2) { runs.push(run); run = []; }
        }
        run.push(i);
      }
      if (run.length) runs.push(run);
      for (const r of runs) {
        const pts = r.map((i) => [X(s.t[i] + s.dur[i] / 2), Y(Math.max(0, vals[i] || 0))]);
        const xa = X(s.t[r[0]]), xb = X(s.t[r[r.length - 1]] + s.dur[r[r.length - 1]]);
        pts.unshift([xa, pts[0][1]]); pts.push([xb, pts[pts.length - 1][1]]);
        if (!s.line) {
          const grad = ctx.createLinearGradient(0, side === "top" ? Y(0) - 160 : Y(0) + 160, 0, Y(0));
          grad.addColorStop(0, alpha(color, fillA));
          grad.addColorStop(1, alpha(color, fillA * 0.25));
          ctx.beginPath(); ctx.moveTo(pts[0][0], zero);
          for (const p of pts) ctx.lineTo(p[0], p[1]);
          ctx.lineTo(pts[pts.length - 1][0], zero); ctx.closePath();
          ctx.fillStyle = grad; ctx.fill();
        }
        ctx.beginPath();
        pts.forEach((p, k) => (k ? ctx.lineTo(p[0], p[1]) : ctx.moveTo(p[0], p[1])));
        ctx.setLineDash(s.dash || []);
        ctx.strokeStyle = color; ctx.lineWidth = s.line ? 1.4 : 1.6; ctx.lineJoin = "round"; ctx.stroke();
        ctx.setLineDash([]);
      }
    }

    // stacked bars
    function drawStack(ctx, w, h, T, d) {
      const on = d.keys.map((k) => !st.hidden.has(k.id));
      const S = stack(d.values, on);
      const max = Math.max(1, ...S.totals);
      const g = { t: 14, b: h - (opts.xLabels === false ? 6 : 24), l: 0, r: w - 10 };
      const ticks = niceTicks(0, max, Math.max(2, Math.round((g.b - g.t) / 40)));
      g.l = yPad(ctx, ticks.ticks.map(opts.yFormat));
      const Y = (v) => g.b - (v / ticks.max) * (g.b - g.t);
      const x0 = d.x0, x1 = d.x1;
      const X = (t) => g.l + ((t - x0) / (x1 - x0)) * (g.r - g.l);
      st.geo = { g, X, x0, x1, Y, vmax: ticks.max, totals: S.totals };
      gridAndYLabels(ctx, T, g, ticks.ticks, Y, opts.yFormat, "top");
      xLabels(ctx, T, g, x0, x1);
      const slotW = Math.max(1, X(x0 + d.step) - X(x0));
      const bw = Math.max(1, slotW > 6 ? slotW * 0.74 : slotW - 0.5);
      const spikes = new Set(d.spikes || []), rings = new Set(d.rings || []);
      for (let i = 0; i < d.t.length; i++) {
        const xc = X(d.t[i] + d.step / 2), xl = xc - bw / 2;
        if (spikes.has(i)) {
          ctx.fillStyle = alpha(T.red, 0.08);
          ctx.fillRect(xc - slotW / 2, g.t, slotW, g.b - g.t);
        }
        const segs = S.segs[i];
        let topK = -1;
        for (let k = 0; k < segs.length; k++) if (segs[k][1] > segs[k][0]) topK = k;
        for (let k = 0; k < segs.length; k++) {
          const [a, b] = segs[k];
          if (b <= a) continue;
          const ya = g.b - (g.b - Y(a)) * st.grow, yb = g.b - (g.b - Y(b)) * st.grow;
          const hgt = Math.max(1, ya - yb);
          ctx.fillStyle = col(d.keys[k].color);
          ctx.beginPath();
          if (k === topK && ctx.roundRect && bw > 3) ctx.roundRect(xl, ya - hgt, bw, hgt, [Math.min(2.5, bw / 3), Math.min(2.5, bw / 3), 0, 0]);
          else ctx.rect(xl, ya - hgt, bw, hgt);
          ctx.fill();
        }
        if (spikes.has(i) && st.grow === 1) {
          const yt = Y(S.totals[i]) - 5;
          ctx.fillStyle = T.red;
          ctx.beginPath(); ctx.moveTo(xc, yt); ctx.lineTo(xc - 4.5, yt - 7); ctx.lineTo(xc + 4.5, yt - 7); ctx.closePath(); ctx.fill();
        }
        if (rings.has(i) && st.grow === 1) {
          const r = Math.max(2.5, Math.min(4, bw / 3));
          ctx.strokeStyle = T.text; ctx.lineWidth = 1.5;
          ctx.beginPath(); ctx.arc(xc, Math.max(g.t - 8 + r, Y(S.totals[i]) - 4 - r), r, 0, Math.PI * 2); ctx.stroke();
        }
      }
    }

    function drawCursor(ctx, T) {
      const g = st.geo;
      if (!g || st.cur < 0 || st.cur >= st.slots.length) { hideTip(); return; }
      const d = st.data, gg = g.g;
      const xm = g.X(st.slots[st.cur]);
      if (opts.kind === "stack") {
        const slotW = Math.max(2, g.X(g.x0 + d.step) - g.X(g.x0));
        ctx.fillStyle = alpha(T.text, T.light ? 0.07 : 0.09);
        ctx.fillRect(xm - slotW / 2, gg.t, slotW, gg.b - gg.t);
      } else {
        ctx.strokeStyle = alpha(T.text, 0.45); ctx.lineWidth = 1; ctx.setLineDash([3, 3]);
        ctx.beginPath(); ctx.moveTo(Math.round(xm) + 0.5, gg.t); ctx.lineTo(Math.round(xm) + 0.5, gg.b); ctx.stroke();
        ctx.setLineDash([]);
        const time = st.slots[st.cur];
        for (const s of d.series) {
          if (st.hidden.has(s.id)) continue;
          const i = at(s, time);
          if (i < 0) continue;
          for (const side of opts.kind === "mirror" ? ["top", "bottom"] : ["top"]) {
            const Y = side === "top" ? g.yTop : g.yBot;
            const c = col(side === "top" ? s.color : (s.colorBottom || s.color));
            ctx.fillStyle = c; ctx.strokeStyle = T.card; ctx.lineWidth = 2;
            ctx.beginPath(); ctx.arc(xm, Y(s[side][i] || 0), 3.5, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
          }
        }
        const ov = d.overlay;
        if (ov && g.yOv) {
          const i = at(ov, time);
          if (i >= 0 && ov.v[i] != null) {
            ctx.fillStyle = col(ov.color); ctx.strokeStyle = T.card; ctx.lineWidth = 2;
            ctx.beginPath(); ctx.arc(xm, g.yOv(ov.v[i]), 3.5, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
          }
        }
      }
      showTip(xm);
    }

    function showTip(xm) {
      if (!opts.tip) return;
      const html = opts.tip(st.cur);
      if (!html) { hideTip(); return; }
      tip.innerHTML = html;
      tip.hidden = false;
      const w = host.clientWidth, tw = tip.offsetWidth;
      let x = xm + 14;
      if (x + tw > w - 4) x = xm - tw - 14;
      tip.style.transform = "translate(" + Math.max(4, Math.round(x)) + "px, 6px)";
    }
    function hideTip() { tip.hidden = true; }

    function announce() {
      if (st.cur < 0 || !opts.describe) { live.textContent = ""; return; }
      live.textContent = opts.describe(st.cur) || "";
    }

    function idxAt(clientX) {
      const g = st.geo;
      if (!g || !st.slots.length) return -1;
      const r = canvas.getBoundingClientRect();
      const x = clientX - r.left;
      if (x < g.g.l - 6 || x > g.g.r + 6) return -1;
      const t = g.x0 + ((x - g.g.l) / (g.g.r - g.g.l)) * (g.x1 - g.x0);
      let best = -1, bd = Infinity;
      for (let i = 0; i < st.slots.length; i++) {
        const dd = Math.abs(st.slots[i] - t);
        if (dd < bd) { bd = dd; best = i; }
      }
      return best;
    }
    function keyAt(i, clientY) {
      const g = st.geo;
      if (opts.kind !== "stack" || !g || !g.vmax) return null;
      const r = canvas.getBoundingClientRect();
      const val = ((g.g.b - (clientY - r.top)) / (g.g.b - g.g.t)) * g.vmax;
      const d = st.data, on = d.keys.map((k) => !st.hidden.has(k.id));
      const segs = stack([d.values[i]], on).segs[0];
      for (let k = 0; k < segs.length; k++) if (val >= segs[k][0] && val < segs[k][1]) return d.keys[k].id;
      return null;
    }

    // Touch / pen: the first tap on a bucket shows its tooltip, a second tap
    // on the same bucket activates it; the tooltip stays after the finger lifts.
    let tapArmed = false, lastPointer = "mouse";
    host.addEventListener("pointerdown", (e) => {
      lastPointer = e.pointerType || "mouse";
      if (lastPointer === "mouse") return;
      const i = idxAt(e.clientX);
      tapArmed = i >= 0 && i === st.cur;
      if (i >= 0 && i !== st.cur) { st.cur = i; draw(); announce(); }
    });
    host.addEventListener("pointermove", (e) => {
      if (e.pointerType && e.pointerType !== "mouse") return;
      const i = idxAt(e.clientX);
      host.classList.toggle("twc-clickable", i >= 0 && !!opts.onClick && (!opts.clickable || opts.clickable(i)));
      if (i !== st.cur) { st.cur = i; draw(); }
    });
    host.addEventListener("pointerleave", (e) => { if (!e.pointerType || e.pointerType === "mouse") { st.cur = -1; draw(); } });
    host.addEventListener("click", (e) => {
      const i = idxAt(e.clientX);
      if (lastPointer !== "mouse" && !tapArmed) return;
      if (i >= 0 && opts.onClick && (!opts.clickable || opts.clickable(i))) opts.onClick(i, keyAt(i, e.clientY));
    });
    host.addEventListener("focus", () => { if (st.cur < 0 && st.slots.length) { st.cur = st.slots.length - 1; draw(); announce(); } });
    host.addEventListener("blur", () => { st.cur = -1; draw(); });
    host.addEventListener("keydown", (e) => {
      const n = st.slots.length;
      if (!n) return;
      const big = Math.max(2, Math.round(n / 10));
      let i = st.cur < 0 ? n - 1 : st.cur;
      if (e.key === "ArrowLeft") i -= e.shiftKey ? big : 1;
      else if (e.key === "ArrowRight") i += e.shiftKey ? big : 1;
      else if (e.key === "PageUp") i -= big;
      else if (e.key === "PageDown") i += big;
      else if (e.key === "Home") i = 0;
      else if (e.key === "End") i = n - 1;
      else if (e.key === "Escape") { st.cur = -1; draw(); live.textContent = ""; return; }
      else if ((e.key === "Enter" || e.key === " ") && st.cur >= 0 && opts.onClick) {
        e.preventDefault();
        if (!opts.clickable || opts.clickable(st.cur)) opts.onClick(st.cur, null);
        return;
      } else return;
      e.preventDefault();
      st.cur = Math.max(0, Math.min(n - 1, i));
      draw(); announce();
    });

    const ro = new ResizeObserver(() => draw());
    ro.observe(host);
    charts.add(chart);
    return chart;
  }

  /** Legend chips with toggles. items: [{ id, label, color, on, extra (HTML), title }]. */
  function legend(host, items, onToggle) {
    host.classList.add("twc-legend");
    host.setAttribute("role", "group");
    host.innerHTML = "";
    for (const it of items) {
      const b = el("button", "twc-chip", host);
      b.type = "button";
      b.dataset.id = it.id;
      b.style.setProperty("--c", it.color.slice(0, 2) === "--" ? "var(" + it.color + ")" : it.color);
      b.setAttribute("aria-pressed", it.on === false ? "false" : "true");
      if (it.title) b.title = it.title;
      const sw = el("i", "twc-sw", b); sw.setAttribute("aria-hidden", "true");
      el("span", "twc-chip-l", b).textContent = it.label;
      if (it.extra) { const x = el("span", "twc-chip-x", b); x.innerHTML = it.extra; }
      if (it.disabled) b.disabled = true;
      b.addEventListener("click", () => {
        const on = b.getAttribute("aria-pressed") !== "true";
        b.setAttribute("aria-pressed", on ? "true" : "false");
        if (onToggle) onToggle(it.id, on, b);
      });
    }
    return host;
  }

  return { math, fmt, create, legend, theme: getTheme, color: col, alpha, refreshTheme: themeChanged };
});
