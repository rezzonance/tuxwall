#!/usr/bin/env node
/* Chart math of www/scripts/twchart.js (pure part, no DOM):
     node tools/twchart_test.js
   nice ticks, percentiles (p95), stacking with hidden keys, spike detection,
   time ticks (spacing, local alignment, labels), point lookup, unit formatting,
   Top Downloaders share bar (top n + others, labels add up to 100.0) and sparklines, re-bucketing (Traffic Shaping). */
"use strict";
const path = require("path");
const T = require(path.join(__dirname, "..", "www", "scripts", "twchart.js"));
const { math, fmt } = T;
let pass = 0, fail = 0;
function check(cond, name) { if (cond) pass++; else { fail++; console.log("FAIL:", name); } }
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);

// module shape: one namespace, nothing global in node
check(typeof T.math === "object" && typeof T.fmt === "object" && T.create === undefined, "node: pure helpers only");
check(typeof globalThis.TWChart === "undefined", "node: no global leaked");

// nice ticks
let t = math.niceTicks(0, 412e6, 4);
check(t.min === 0 && t.max >= 412e6 && t.ticks.length <= 6 && [1, 2, 5].includes(t.step / Math.pow(10, Math.floor(Math.log10(t.step)))),
  "niceTicks 0..412M: 1-2-5 step, covers max " + JSON.stringify(t));
check(eq(math.niceTicks(0, 7, 3).ticks, [0, 2, 4, 6, 8]), "niceTicks 0..7 / 3");
check(eq(math.niceTicks(0, 100, 4).ticks, [0, 20, 40, 60, 80, 100]) || eq(math.niceTicks(0, 100, 4).ticks, [0, 25, 50, 75, 100]) ||
  math.niceTicks(0, 100, 4).max === 100, "niceTicks 0..100 ends at 100");
check(eq(math.niceTicks(0, 0, 4).ticks.slice(0, 2), [0, 0.2]) || math.niceTicks(0, 0, 4).max > 0, "niceTicks empty range still has a span");
t = math.niceTicks(0, 1, 4);
check(t.ticks.every((v, i, a) => i === 0 || Math.abs(v - a[i - 1] - t.step) < 1e-12), "niceTicks evenly spaced, no float drift");
check(math.niceTicks(0, 3, 4).max === 3, "niceTicks 0..3 -> max 3 (step 1)");

// percentile / median
const ten = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
check(Math.abs(math.percentile(ten, 95) - 9.55) < 1e-9, "p95 linear between ranks");
check(math.percentile(ten, 0) === 1 && math.percentile(ten, 100) === 10, "p0 / p100");
check(math.percentile([5, null, NaN, 1, undefined], 50) === 3, "nulls ignored");
check(math.percentile([], 95) === null, "empty -> null");
check(math.median([3, 1, 2]) === 2 && math.median([4, 1, 3, 2]) === 2.5, "median");
check(math.percentile([7], 95) === 7, "single value");

// stacking
let s = math.stack([[1, 2, 3], [0, 5, 1]]);
check(eq(s.segs[0], [[0, 1], [1, 3], [3, 6]]) && eq(s.totals, [6, 6]), "stack cumulative");
s = math.stack([[1, 2, 3]], [true, false, true]);
check(eq(s.segs[0], [[0, 1], [1, 1], [1, 4]]) && s.totals[0] === 4, "stack skips hidden keys");
s = math.stack([[-4, 2, null]]);
check(eq(s.segs[0], [[0, 0], [0, 2], [2, 2]]), "stack clamps negatives / nulls");

// spikes
check(eq(math.spikes([5, 6, 4, 5, 30, 5, 6, 5, 7, 40, 6], { floor: 10 }), [4, 9]), "spikes vs trailing median");
check(eq(math.spikes([5, 6, 4, 5, 9, 5], { floor: 10 }), []), "below the floor: no spike");
check(eq(math.spikes([0, 0, 0, 0, 12], { floor: 10 }), [4]), "from zero: 3 x max(1, median)");
check(eq(math.spikes([50, 30], { floor: 10 }), []), "not enough history: no spike");
check(eq(math.spikes([10, 10, 10, 10, 29, 30], { floor: 1 }), [5]), "exactly 3x counts, below does not");
check(eq(math.spikes([1, 1, 1, 1, 100, 100, 100, 100, 100, 100, 100, 100, 100], { floor: 10, win: 4 }), [4, 5]),
  "a new level stops being a spike once it is the usual level");

// time ticks
const H = 3600, D = 86400;
const now = Math.floor(Date.now() / 1000);
function tt(span, px) { return math.timeTicks(now - span, now, px, 84); }
for (const [span, px] of [[600, 1200], [3600, 900], [D, 1200], [7 * D, 1200], [30 * D, 1200], [D, 300]]) {
  const r = tt(span, px);
  check(r.ticks.length >= 2 && r.ticks.length <= Math.floor(px / 84) + 1, `timeTicks ${span}s/${px}px count ${r.ticks.length}`);
  check(r.ticks.every((k) => k.t >= now - span && k.t <= now), `timeTicks ${span}s inside the range`);
  check(r.ticks.every((k, i, a) => i === 0 || k.t > a[i - 1].t), `timeTicks ${span}s increasing`);
}
const live = tt(600, 1200);
check(live.step === 60 && live.ticks.every((k) => /^\d\d:\d\d$/.test(k.label)), "10 min: minute ticks HH:MM");
check(tt(120, 1200).ticks.every((k) => /^\d\d:\d\d:\d\d$/.test(k.label)), "2 min: seconds shown");
const day = tt(D, 1200);
check(day.ticks.every((k) => new Date(k.t * 1000).getMinutes() === 0), "24 h: ticks on whole local hours");
const week = tt(7 * D, 1200);
check(week.ticks.some((k) => /^(Sun|Mon|Tue|Wed|Thu|Fri|Sat) \d+$/.test(k.label)), "7 d: day labels at midnight");
check(week.ticks.filter((k) => /^[A-Z]/.test(k.label)).every((k) => { const d = new Date(k.t * 1000); return d.getHours() === 0 && d.getMinutes() === 0; }),
  "7 d: day labels sit on local midnight");
const month = tt(30 * D, 1200);
check(month.ticks.every((k) => /^[A-Z][a-z]{2} \d+$/.test(k.label)), "30 d: month-day labels");

// point lookup
const ser = { t: [100, 110, 120, 200], dur: [10, 10, 10, 10] };
check(math.at(ser, 105) === 0 && math.at(ser, 110) === 1 && math.at(ser, 129) === 2, "at: covering point");
check(math.at(ser, 150) === -1 && math.at(ser, 50) === -1, "at: gap / before -> -1");

// formatting
check(fmt.bits(412345678) === "412 Mb/s" && fmt.bits(41234567) === "41.2 Mb/s" && fmt.bits(4123456) === "4.12 Mb/s", "bits sig. digits");
check(fmt.bits(1.5e9) === "1.50 Gb/s" && fmt.bits(950) === "950 b/s" && fmt.bits(0) === "0 b/s" && fmt.bits(-3) === "0 b/s", "bits units");
check(fmt.bitsShort(4e8) === "400 Mb/s" && fmt.bitsShort(1.5e9) === "1.5 Gb/s" && fmt.bitsShort(0) === "0 b/s", "bitsShort");
check(fmt.bytes(12.3e9) === "12.3 GB" && fmt.bytes(999) === "999 B" && fmt.bytes(2.5e12) === "2.50 TB", "bytes (decimal)");
check(fmt.count(950) === "950" && fmt.count(1234) === "1.2k" && fmt.count(41234) === "41k" && fmt.count(2.5e6) === "2.5M", "count");
// a fixed slot at local noon: "now - 600" was yesterday just after midnight
const noonToday = new Date(); noonToday.setHours(12, 0, 0, 0);
check(/^\d\d:\d\d–\d\d:\d\d$/.test(fmt.span(noonToday.getTime() / 1000, 300)), "span: today's bucket");
check(/^(Sun|Mon|Tue|Wed|Thu|Fri|Sat) [A-Z][a-z]{2} \d+$/.test(fmt.span(now - 3 * D, D)), "span: a day");
check(/, \d\d:\d\d–\d\d:\d\d$/.test(fmt.span(now - 3 * D, H)), "span: an older hour carries its day");

// Bandwidth > Top Downloaders: share bar (top n + others) and sparklines
let sh = math.shares([600, 300, 60, 30, 10], 3);
check(sh.total === 1000 && eq(sh.parts, [60, 30, 6]) && Math.abs(sh.others - 4) < 1e-9, "shares: top 3 + others " + JSON.stringify(sh));
check(eq(sh.labels, ["60.0", "30.0", "6.0"]) && sh.othersLabel === "4.0", "shares: labels");
sh = math.shares([1, 1, 1], 3);
check(sh.others === 0 && sh.labels.reduce((a, b) => a + +b, 0).toFixed(1) === "100.0" && eq(sh.labels, ["33.4", "33.3", "33.3"]),
  "shares: thirds add up to 100.0 (largest remainder) " + JSON.stringify(sh.labels));
sh = math.shares([5, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], 8);
const lsum = sh.labels.concat([sh.othersLabel]).reduce((a, b) => a + Math.round(+b * 10), 0);
check(lsum === 1000 && sh.parts.length === 8 && Math.abs(sh.parts.reduce((a, b) => a + b, 0) + sh.others - 100) < 1e-9,
  "shares: 8 + others: parts + others = 100 %, labels = 100.0");
sh = math.shares([0, 0], 2);
check(sh.total === 0 && eq(sh.parts, [0, 0]) && sh.others === 0, "shares: nothing -> zeros, no NaN");
sh = math.shares([10, -5, null, "x", 10], 5);
check(eq(sh.parts, [50, 0, 0, 0, 50]) && sh.others === 0, "shares: negatives / junk count as 0");
check(math.shares([4, 2], 5).parts.length === 2 && math.shares([], 3).parts.length === 0, "shares: n larger than the list");
check(math.shares([7, 3], 0).others === 100 && math.shares([7, 3], 0).othersLabel === "100.0", "shares: n = 0 -> all others");
let sp = math.spark([0, 5, 10], 40, 20, 2);
check(sp.max === 10 && sp.line === "M2 18L20 10L38 2" && sp.area === sp.line + "L38 18L2 18Z", "spark: points, area " + sp.line);
sp = math.spark([0, 0, 0], 40, 20, 2);
check(sp.line === "M2 18L20 18L38 18" && sp.max === 0, "spark: all zero -> flat on the baseline");
check(math.spark([3], 40, 20, 2).line === "M20 2", "spark: a single point in the middle, at the top");
check(math.spark([], 40, 20).line === "" && math.spark(null, 40, 20).area === "", "spark: nothing -> empty paths");

// re-bucketing (Traffic Shaping: 10 s rows -> drops / marks / ACK drops per minute)
let bk = math.bucket([0, 10, 50, 60, 70, 185], [[1, 0, 2], [2, null, 0], [3, 1, 1], [4, 4, 4], [NaN, 1, 0], [9, 9, 9]], 60);
check(eq(bk.t, [0, 60, 180]) && eq(bk.values, [[6, 1, 3], [4, 5, 4], [9, 9, 9]]), "bucket: sums per aligned minute, nulls/NaN as 0, gaps left out " + JSON.stringify(bk));
check(eq(math.bucket([], [], 60), { t: [], values: [] }), "bucket: empty");
bk = math.bucket([300, 600], [[1], [2]], 300);
check(eq(bk.t, [300, 600]) && eq(bk.values, [[1], [2]]), "bucket: same step -> unchanged");

console.log(`twchart_test: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
