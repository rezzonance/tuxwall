#!/usr/bin/env python3
"""Firewall > Traffic "Blocked over time" backend (www/includes/firewall.py),
without a router:

- ufw.log timestamps (RFC 3339 with offset) parse to unix time; junk is None;
- _block_timeline: no blocks -> empty rows; every block lands in exactly one
  bucket (column per top port + "other"), bucket starts are step-aligned and
  contiguous, the bucket size grows with the window so a long log window
  stays at most FW_TIMELINE_MAX buckets.

    python3 tools/fw_timeline_check.py
"""
import os
import sys

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "www", "includes"))
import firewall as F  # noqa: E402

fails = []


def check(cond, name):
    if not cond:
        fails.append(name)
        print("FAIL:", name)


# -- timestamps ----------------------------------------------------------------
check(F._ufw_ts("2026-12-20T04:20:39.750557-05:00") == 1797758439.750557, "RFC 3339 with offset")
check(F._ufw_ts("2026-12-20T09:20:39+00:00") == 1797758439.0, "UTC offset")
for junk in ("Dec 20 04:20:39", "", None, "2026-13-40T00:00:00"):
    check(F._ufw_ts(junk) is None, "junk timestamp %r -> None" % (junk,))

# -- empty ---------------------------------------------------------------------
e = F._block_timeline([], ["80/TCP"])
check(e["rows"] == [] and e["step"] == 0 and e["t0"] is None, "no blocks: empty timeline")
check(e["ports"] == ["80/TCP"], "ports echoed")

# -- buckets -------------------------------------------------------------------
T = 1800000000.0
blocks = [(T, "80/TCP"), (T + 30, "22/TCP"), (T + 61, "80/TCP"), (T + 3000, "443/TCP"), (T + 3599, "80/TCP")]
tl = F._block_timeline(blocks, ["80/TCP", "443/TCP"])
rows, step = tl["rows"], tl["step"]
check(step in F.FW_TIMELINE_STEPS, "step from the list: %r" % step)
check(len(rows) <= F.FW_TIMELINE_MAX, "at most FW_TIMELINE_MAX buckets: %d" % len(rows))
check(all(len(r) == 1 + 2 + 1 for r in rows), "row = t + top ports + other")
check(all(r[0] % step == 0 for r in rows), "bucket starts are step-aligned")
check(all(rows[i + 1][0] - rows[i][0] == step for i in range(len(rows) - 1)), "buckets contiguous")
check(sum(sum(r[1:]) for r in rows) == len(blocks), "every block counted once")
check(sum(r[1] for r in rows) == 3 and sum(r[2] for r in rows) == 1 and sum(r[3] for r in rows) == 1,
      "per-port columns + other: %r" % ([sum(r[k] for r in rows) for k in (1, 2, 3)],))
check(rows[0][0] <= T < rows[0][0] + step and rows[-1][0] <= T + 3599 < rows[-1][0] + step, "first/last block inside the range")

# a long window (5 days) still fits
long_blocks = [(T + i * 3600.0, "x") for i in range(120)]
tl = F._block_timeline(long_blocks, [])
check(len(tl["rows"]) <= F.FW_TIMELINE_MAX, "5-day window bounded: %d rows" % len(tl["rows"]))
check(sum(r[1] for r in tl["rows"]) == 120, "5-day window: all counted in other")

print("fw timeline: %d failure(s)" % len(fails))
sys.exit(1 if fails else 0)
