#!/usr/bin/env python3
"""Unit tests for the OpenWrt Access Points plugin (stdlib only).

    python3 plugins/wifi-openwrt-plugin/tests/test_openwrt.py

Fixtures under tests/fixtures/ are real OpenWrt 25.12 outputs, sanitised:
documentation MACs (00:00:5e:00:53:xx), 192.0.2.0/24 addresses, example
SSIDs/hostnames/passphrases. Nothing here talks to a network.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True        # never leave __pycache__ in the plugin tree
HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.dirname(HERE)
sys.path.insert(0, PLUGIN)

import main  # noqa: E402
import owrt_actions as act  # noqa: E402
import owrt_state as ost  # noqa: E402
import owrt_stats as st  # noqa: E402

FIX = os.path.join(HERE, "fixtures")
KEY_A = "AAAAC3NzaC1lZDI1NTE5AAAAINmUN3HOPSTdmf8VQLX72EuOzY1YyqAJzyoTodVJE9X0"
KEY_B = "AAAAC3NzaC1lZDI1NTE5AAAAILKFktNYeBpY0eSGMY2b1UOCFBFC1IsPH3Tpg4pC8r9T"


def fixture(name):
    with open(os.path.join(FIX, name)) as f:
        return f.read()


class StateDirMixin:
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="owrt-test-")
        self._old_state = ost.STATE_DIR
        ost.STATE_DIR = os.path.join(self.tmp, "state")

    def tearDown(self):
        ost.STATE_DIR = self._old_state
        shutil.rmtree(self.tmp, ignore_errors=True)


# ── parsers ─────────────────────────────────────────────────────────────────

class ParserTests(unittest.TestCase):
    def setUp(self):
        self.sec = main._sections(fixture("ap1_collect.txt"))

    def test_iw_dev(self):
        dev = st.parse_iw_dev(self.sec["@@IWDEV"])
        self.assertEqual(set(dev), {"phy0-ap0", "phy1-ap0"})
        five = dev["phy1-ap0"]
        self.assertEqual((five["phy"], five["channel"], five["freq"], five["width"], five["center1"]),
                         ("phy1", 36, 5180, 80, 5210))
        self.assertEqual(five["txpower"], 23.0)
        self.assertEqual(dev["phy0-ap0"]["width"], 20)

    def test_station_dump(self):
        sta = st.parse_station_dump(self.sec["@@STATION:phy1-ap0"])
        self.assertGreaterEqual(len(sta), 1)
        for mac, s in sta.items():
            self.assertRegex(mac, r"^([0-9A-F]{2}:){5}[0-9A-F]{2}$")
            self.assertIsInstance(s["tx_packets"], int)
            self.assertIsInstance(s["signal"], int)
            self.assertLess(s["signal"], 0)
            self.assertIn("tx_bitrate", s)
            self.assertIn(s["tx_bitrate"]["std"], ("legacy", "ht", "vht", "he", "eht"))
            self.assertIsInstance(s["connected_s"], int)
            self.assertIsInstance(s["inactive_ms"], int)
        two = st.parse_station_dump(self.sec["@@STATION:phy0-ap0"])
        self.assertGreater(len(two), 3)

    def test_station_dump_inline(self):
        text = (
            "Station 00:00:5e:00:53:01 (on phy1-ap0)\n"
            "\tinactive time:\t120 ms\n\trx bytes:\t1000\n\ttx packets:\t2000\n"
            "\ttx retries:\t100\n\ttx failed:\t20\n"
            "\tsignal:  \t-61 [-63, -64] dBm\n\tsignal avg:\t-60 [-62, -63] dBm\n"
            "\ttx bitrate:\t1200.9 MBit/s 80MHz HE-MCS 11 HE-NSS 2 HE-GI 0 HE-DCM 0\n"
            "\trx bitrate:\t866.7 MBit/s VHT-MCS 9 80MHz short GI VHT-NSS 2\n"
            "\tconnected time:\t3600 seconds\n\tauthorized:\tyes\n")
        s = st.parse_station_dump(text)["00:00:5E:00:53:01"]
        self.assertEqual((s["signal"], s["signal_avg"], s["tx_failed"], s["connected_s"]), (-61, -60, 20, 3600))
        self.assertEqual(s["tx_bitrate"]["std"], "he")
        self.assertEqual((s["tx_bitrate"]["mcs"], s["tx_bitrate"]["nss"], s["tx_bitrate"]["width"]), (11, 2, 80))
        self.assertEqual(s["rx_bitrate"]["std"], "vht")
        self.assertTrue(s["authorized"])

    def test_bitrates(self):
        b = st.parse_bitrate("300.0 MBit/s MCS 15 40MHz short GI")
        self.assertEqual((b["std"], b["mcs"], b["nss"], b["width"], b["gi"]), ("ht", 7, 2, 40, "short"))
        b = st.parse_bitrate("390.0 MBit/s VHT-MCS 9 80MHz VHT-NSS 1")
        self.assertEqual((b["std"], b["mcs"], b["nss"], b["mbps"]), ("vht", 9, 1, 390.0))
        b = st.parse_bitrate("2882.4 MBit/s 160MHz EHT-MCS 13 EHT-NSS 2 EHT-GI 0")
        self.assertEqual((b["std"], b["mcs"], b["nss"], b["width"]), ("eht", 13, 2, 160))
        b = st.parse_bitrate("6.0 MBit/s")
        self.assertEqual((b["std"], b["mcs"], b["mbps"]), ("legacy", None, 6.0))
        b = st.parse_bitrate("72.2 MBit/s VHT-MCS 7 short GI VHT-NSS 1")    # hwsim / ath10k style
        self.assertEqual((b["std"], b["mcs"], b["nss"], b["gi"]), ("vht", 7, 1, "short"))

    def test_survey(self):
        rows = st.parse_survey(fixture("survey_dump_5g.txt"))
        self.assertGreater(len(rows), 3)
        used = [r for r in rows if r["in_use"]]
        self.assertEqual(len(used), 1)
        u = st.survey_in_use(fixture("survey_dump_5g.txt"))
        self.assertEqual((u["freq"], u["noise"]), (5180, -91))
        self.assertTrue(u["active"] > u["busy"] > u["rx"] > 0)
        # the collector's awk filter keeps only the in-use block
        filtered = st.survey_in_use(self.sec["@@SURVEY:phy1-ap0"])
        self.assertEqual(filtered["freq"], 5180)

    def test_airtime(self):
        prev = {"freq": 5180, "active": 1000000, "busy": 100000, "rx": 80000, "bss_rx": 10000, "tx": 10000}
        cur = {"freq": 5180, "active": 1060000, "busy": 130000, "rx": 100000, "bss_rx": 12000, "tx": 15000}
        a = st.airtime(prev, cur)
        self.assertEqual(a["basis"], "interval")
        self.assertEqual(a["busy"], 50.0)
        self.assertEqual(a["tx"], round(100 * 5000 / 60000, 1))
        self.assertEqual(a["obss"], 30.0)
        # counter reset (radio restart) -> cumulative fallback, never negative
        reset = dict(cur, active=5000, busy=1000, rx=500, bss_rx=100, tx=100)
        r = st.airtime(cur, reset)
        self.assertEqual(r["basis"], "since-up")
        self.assertEqual(r["busy"], 20.0)
        self.assertIsNone(st.airtime(None, {"active": 10, "busy": 5}))
        self.assertIsNone(st.airtime(None, None))
        # channel change -> since-up
        self.assertEqual(st.airtime(prev, dict(cur, freq=5745))["basis"], "since-up")
        hint = st.interference_hint({"busy": 85, "rx": 70, "tx": 5, "obss": 60}, -80)
        self.assertIn("congested", hint)
        self.assertIn("noise", hint)
        self.assertEqual(st.interference_hint({"busy": 10, "rx": 5, "tx": 3, "obss": 1}, -95), "clean")

    def test_health(self):
        sensors = st.parse_thermal(self.sec["@@THERMAL"])
        self.assertTrue(any(s["type"] == "cpu-thermal" for s in sensors))
        self.assertTrue(all(20 < s["temp"] < 100 for s in sensors))
        info = json.loads(self.sec["@@INFO"])
        board = json.loads(self.sec["@@BOARD"])
        h = st.health(info, board, "2", sensors)
        self.assertEqual(h["cores"], 2)
        self.assertEqual(len(h["load"]), 3)
        self.assertAlmostEqual(h["load"][0], info["load"][0] / 65536.0, places=2)
        self.assertTrue(0 < h["mem_pct"] < 100)
        self.assertEqual(h["release"], "25.12.6")
        self.assertEqual(h["target"], "mediatek/filogic")
        self.assertTrue(h["kernel"])
        self.assertTrue(h["storage"]["free_kb"] > 0)
        self.assertIsNotNone(h["temp"])
        self.assertEqual(st.parse_thermal("tz0 cpu 45500\nbad line\nhw x notanumber\n"),
                         [{"name": "tz0", "type": "cpu", "temp": 45.5}])

    def test_cpu(self):
        a = st.parse_proc_stat("cpu  100 0 100 800 0 0 0 0 0 0")
        b = st.parse_proc_stat("cpu  150 0 150 900 0 0 0 0 0 0")
        self.assertEqual(st.cpu_percent(a, b), 50.0)
        self.assertIsNone(st.cpu_percent(b, a))
        self.assertIsNone(st.parse_proc_stat("intr 1 2 3"))

    def test_leds(self):
        leds = st.parse_leds(self.sec["@@LEDS"])
        self.assertTrue(leds)
        self.assertEqual(st.pick_led(leds), "amber:status")
        self.assertIsNone(st.pick_led([]))


# ── history, grading, problems ──────────────────────────────────────────────

class HistoryTests(unittest.TestCase):
    def test_min_gap_and_bounds(self):
        h = []
        t0 = 1_000_000
        h, ok = st.history_append(h, {"t": t0, "aps": {}, "radios": {}}, now=t0)
        self.assertTrue(ok)
        h, ok = st.history_append(h, {"t": t0 + 60, "aps": {}, "radios": {}}, now=t0 + 60)
        self.assertFalse(ok)
        self.assertEqual(len(h), 1)
        for i in range(1, 1000):
            t = t0 + i * 300
            h, _ = st.history_append(h, {"t": t, "aps": {}, "radios": {}}, now=t)
        self.assertLessEqual(len(h), st.HISTORY_MAX)
        self.assertGreaterEqual(h[0]["t"], h[-1]["t"] - st.HISTORY_SECONDS)
        self.assertEqual(len(h), st.HISTORY_SECONDS // 300 + 1)
        big = {"t": h[-1]["t"] + 300, "aps": {str(i): {} for i in range(100)},
               "radios": {str(i): {} for i in range(500)}}
        h, _ = st.history_append(h, big, now=big["t"])
        self.assertEqual(len(h[-1]["aps"]), st.HISTORY_MAX_APS)
        self.assertEqual(len(h[-1]["radios"]), st.HISTORY_MAX_RADIOS)
        # garbage entries are dropped
        h2, _ = st.history_append([{"x": 1}, "junk"], {"t": t0, "aps": {}, "radios": {}}, now=t0)
        self.assertEqual(len(h2), 1)

    def test_rate(self):
        self.assertEqual(st.rate(1000, 4000, 3), 1000)
        self.assertIsNone(st.rate(4000, 1000, 3))
        self.assertIsNone(st.rate(None, 10, 3))


class GradeTests(unittest.TestCase):
    def test_grades(self):
        self.assertEqual(st.grade_client(-55, -92, None)[0], "good")
        g, why = st.grade_client(-72, -92, None)
        self.assertEqual(g, "fair")
        self.assertIn("weak signal", why[0])
        self.assertEqual(st.grade_client(-80, -92, None)[0], "poor")
        g, why = st.grade_client(-60, -70, None)
        self.assertEqual(g, "poor")
        self.assertIn("SNR", " ".join(why))
        tx = {"packets": 1000, "failed_pct": 30.0, "basis": "interval", "enough": True}
        self.assertEqual(st.grade_client(-55, -92, tx)[0], "poor")
        tx = dict(tx, failed_pct=12.0)
        self.assertEqual(st.grade_client(-55, -92, tx)[0], "fair")
        # totals since association never grade (driver quirks / old history)
        tx = dict(tx, failed_pct=40.0, basis="since-connect")
        self.assertEqual(st.grade_client(-55, -92, tx)[0], "good")
        self.assertEqual(st.grade_client(None, None, None), (None, ["no signal data"]))

    def test_tx_stats(self):
        prev = {"tx_packets": 1000, "tx_failed": 10, "tx_retries": 50}
        cur = {"tx_packets": 2000, "tx_failed": 110, "tx_retries": 250}
        t = st.tx_stats(prev, cur)
        self.assertEqual((t["packets"], t["failed_pct"], t["retry_pct"], t["basis"]), (1000, 10.0, 20.0, "interval"))
        self.assertTrue(t["enough"])
        t = st.tx_stats(cur, prev)
        self.assertEqual(t["basis"], "since-connect")
        self.assertIsNone(st.tx_stats(None, {}))

    def test_standard(self):
        self.assertEqual(st.wifi_standard({"he": True, "vht": True}, None, None), "he")
        self.assertEqual(st.wifi_standard({}, st.parse_bitrate("26.0 MBit/s MCS 3"), None), "ht")
        self.assertEqual(st.wifi_standard({}, st.parse_bitrate("6.0 MBit/s"), None), "legacy")


class ProblemTests(unittest.TestCase):
    def radio(self, ap, name, band, ch, freq, center, width):
        return {"ap": ap, "radio": name, "band": band, "channel": str(ch), "freq": freq,
                "center1": center, "width_mhz": width}

    def test_overlaps(self):
        r = [self.radio("a", "radio0", "2g", 1, 2412, 2412, 20),
             self.radio("b", "radio0", "2g", 6, 2437, 2437, 20)]
        self.assertEqual(st.overlaps(r), [])
        r[1] = self.radio("b", "radio0", "2g", 3, 2422, 2422, 20)
        self.assertEqual(len(st.overlaps(r)), 1)
        self.assertFalse(st.overlaps(r)[0]["co_channel"])
        r = [self.radio("a", "radio1", "5g", 36, 5180, 5210, 80),
             self.radio("b", "radio1", "5g", 44, 5220, 5220, 20)]
        self.assertEqual(len(st.overlaps(r)), 1)
        r[1] = self.radio("b", "radio1", "5g", 149, 5745, 5775, 80)
        self.assertEqual(st.overlaps(r), [])
        r[1] = self.radio("a", "radio2", "5g", 36, 5180, 5210, 80)   # same AP: ignored
        self.assertEqual(st.overlaps(r), [])
        r[1] = self.radio("b", "radio1", "5g", 36, 5180, 5210, 80)
        self.assertTrue(st.overlaps(r)[0]["co_channel"])

    def test_congested(self):
        hist = [{"t": i, "radios": {"h|radio1": {"b": b}}} for i, b in enumerate([20, 75, 80, 72])]
        out = st.congested_radios(hist, {"h|radio1": 72})
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["samples"], 3)
        hist[-2]["radios"]["h|radio1"]["b"] = 30
        self.assertEqual(st.congested_radios(hist, {"h|radio1": 72}), [])
        self.assertEqual(st.congested_radios(hist[:1], {"h|radio1": 90}), [])   # one sample is not enough

    def test_failed(self):
        good = {"mac": "A", "tx": {"basis": "interval", "packets": 5000, "failed_pct": 3.0}}
        bad = {"mac": "B", "tx": {"basis": "interval", "packets": 5000, "failed_pct": 40.0}}
        few = {"mac": "C", "tx": {"basis": "interval", "packets": 50, "failed_pct": 90.0}}
        old = {"mac": "D", "tx": {"basis": "since-connect", "packets": 50000, "failed_pct": 90.0}}
        self.assertEqual([c["mac"] for c in st.high_failed([good, bad, few, old])], ["B"])

    def test_sticky(self):
        now = 10_000
        s = st.update_sightings({}, [{"mac": "M", "ap": "ap-two", "signal_avg": -58}], now - 600)
        cur = [{"mac": "M", "ap": "ap-one", "signal_avg": -80, "name": "phone"}]
        s = st.update_sightings(s, cur, now)
        out = st.sticky_clients(cur, s, now)
        self.assertEqual(len(out), 1)
        self.assertEqual((out[0]["better_ap"], out[0]["minutes_ago"]), ("ap-two", 10))
        # too old, or not much better, or not weak -> nothing
        s_old = st.update_sightings({}, [{"mac": "M", "ap": "ap-two", "signal_avg": -58}], now - 3600)
        self.assertEqual(st.sticky_clients(cur, s_old, now), [])
        s2 = st.update_sightings({}, [{"mac": "M", "ap": "ap-two", "signal_avg": -74}], now - 60)
        self.assertEqual(st.sticky_clients(cur, s2, now), [])
        self.assertEqual(st.sticky_clients([dict(cur[0], signal_avg=-70)], s, now), [])

    def test_firmware(self):
        versions = {"stable_version": "25.12.7", "versions_list": [
            "25.12.7", "25.12.6", "25.12.0-rc1", "25.12.0", "24.10.9", "24.10.8"]}
        c = st.firmware_candidates("25.12.6", versions)
        self.assertEqual((c["series"], c["stable"]), ("25.12.7", None))
        c = st.firmware_candidates("24.10.8", versions)
        self.assertEqual((c["series"], c["stable"]), ("24.10.9", "25.12.7"))
        c = st.firmware_candidates("25.12.7", versions)
        self.assertEqual((c["series"], c["stable"]), (None, None))
        self.assertFalse(st.firmware_candidates("SNAPSHOT", versions)["comparable"])
        self.assertLess(st.version_key("25.12.0-rc1"), st.version_key("25.12.0"))


# ── action scripts: validation / no injection ───────────────────────────────

class ActionScriptTests(unittest.TestCase):
    BAD_MACS = ["", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:ff;reboot", "$(reboot)", "aa:bb:cc:dd:ee:ff\nreboot",
                "aa:bb:cc:dd:ee:fg", "' ; reboot ; '", "aa-bb-cc-dd-ee-ff"]

    def sh_ok(self, script):
        p = subprocess.run(["/bin/sh", "-n"], input=script, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)

    def test_kick(self):
        s = act.kick_script("00:00:5E:00:53:0A", 30)
        self.sh_ok(s)
        self.assertIn("M='00:00:5e:00:53:0a'", s)
        self.assertIn('"ban_time":30000', s)
        self.assertIn("del_client", s)
        self.assertIn("logger -t tuxwall", s)
        self.assertIn('"ban_time":3600000', act.kick_script("00:00:5e:00:53:0a", 999999))
        self.assertIn('"ban_time":0', act.kick_script("00:00:5e:00:53:0a", "x"))
        for bad in self.BAD_MACS:
            with self.assertRaises(ValueError, msg=repr(bad)):
                act.kick_script(bad)

    def test_radio(self):
        s = act.radio_restart_script("radio1")
        self.sh_ok(s)
        self.assertIn("R='radio1'", s)
        self.assertIn("wifi down", s)
        for bad in ("radio0; reboot", "$(id)", "../x", "radio 0", "", "r" * 40, "radio0\nreboot"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                act.radio_restart_script(bad)

    def test_locate(self):
        s = act.locate_script("amber:status", 2)
        self.sh_ok(s)
        self.assertIn("L=/sys/class/leds/'amber:status'", s)
        self.assertIn("' _ 5 \"$L\"", s)            # clamped to >= 5 s
        self.assertIn("' _ 300 \"$L\"", act.locate_script("amber:status", 10_000))
        for bad in ("../../../etc", "a b", "led;reboot", "$(x)", "", "..", "a/b", "x'y"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                act.locate_script(bad)

    def test_reboot(self):
        s = act.reboot_script()
        self.sh_ok(s)
        self.assertIn("reboot", s)
        self.assertIn("@@APPLIED", s)

    def test_scripts_execute_safely(self):
        """Run the kick script against stub ubus/iw/logger binaries: the MAC
        reaches ubus as one JSON argument, nothing else runs; del_client is
        only called on the interface that has the client (hostapd answers
        success for any address)."""
        tmp = tempfile.mkdtemp()
        try:
            log = os.path.join(tmp, "calls")
            for name in ("ubus", "iw", "logger"):
                with open(os.path.join(tmp, name), "w") as f:
                    f.write('#!/bin/sh\nprintf "%%s|" "%s" "$@" >> %s\necho >> %s\n'
                            '[ "$1" = list ] && printf "hostapd.phy0-ap0\\nhostapd.phy1-ap0\\n"\n'
                            '[ "$3" = get_clients ] && [ "$2" = hostapd.phy1-ap0 ] && '
                            'echo \'{"clients": {"00:00:5e:00:53:0a": {"assoc": true}}}\'\n'
                            '[ "$1" = station ] && exit 1\n'
                            'exit 0\n' % (name, log, log))
                os.chmod(os.path.join(tmp, name), 0o755)
            idf = os.path.join(tmp, "id")
            with open(idf, "w") as f:
                f.write("#!/bin/sh\necho 1000\n")
            os.chmod(idf, 0o755)
            env = {"PATH": tmp + ":/usr/bin:/bin"}
            for script in (act.kick_script("00:00:5e:00:53:0a"), act.reboot_script(),
                           act.radio_restart_script("radio0"), act.locate_script("x:status")):
                p = subprocess.run(["/bin/sh"], input=script, capture_output=True, text=True, env=env)
                self.assertEqual(p.stdout.strip().splitlines(), ["@@ERR management actions need the root user on "
                                 "the access point (the SSH username in the plugin settings)"])
            self.assertFalse(os.path.exists(log))
            with open(idf, "w") as f:
                f.write("#!/bin/sh\necho 0\n")
            p = subprocess.run(["/bin/sh"], input=act.kick_script("00:00:5E:00:53:0A", 0),
                               capture_output=True, text=True, env=env)
            self.assertIn("@@APPLIED", p.stdout)
            with open(log) as f:
                calls = f.read().splitlines()
            self.assertIn('ubus|call|hostapd.phy1-ap0|del_client|'
                          '{"addr":"00:00:5e:00:53:0a","reason":5,"deauth":true,"ban_time":0}|', calls)
            self.assertFalse([c for c in calls if "phy0-ap0|del_client" in c], calls)
            os.remove(log)
            p = subprocess.run(["/bin/sh"], input=act.kick_script("00:00:5e:00:53:0b", 0),
                               capture_output=True, text=True, env=env)
            self.assertIn("@@ERR client is not associated", p.stdout)
            with open(log) as f:
                self.assertNotIn("del_client", f.read())
        finally:
            shutil.rmtree(tmp)

    def test_detached_steps_survive_without_nohup(self):
        """OpenWrt's busybox has no nohup: detached steps ignore SIGHUP in a
        subshell instead, and actually run after the session's shell exits."""
        for s in (act.reboot_script(), act.radio_restart_script("radio0"), act.locate_script("x:status")):
            self.assertNotIn("nohup", s)
            self.assertIn("(trap '' HUP; exec sh -c ", s)
        tmp = tempfile.mkdtemp()
        try:
            out = os.path.join(tmp, "ran")
            script = act.detach('echo "$1" > "$2"', "'it ran'", st.shell_quote(out)) + "\nexit 0\n"
            self.sh_ok(script)
            subprocess.run(["/bin/sh"], input=script, text=True, timeout=10)
            for _ in range(50):
                if os.path.exists(out) and os.path.getsize(out):
                    break
                time.sleep(0.05)
            with open(out) as f:
                self.assertEqual(f.read().strip(), "it ran")
        finally:
            shutil.rmtree(tmp)


# ── host-key pinning ────────────────────────────────────────────────────────

class PinTests(StateDirMixin, unittest.TestCase):
    def test_parse_format(self):
        text = "192.0.2.10 ssh-ed25519 %s; [192.0.2.11]:2222 ssh-ed25519 %s\nbad line\n" \
               "192.0.2.12 ssh-evil %s\n$(x) ssh-ed25519 %s" % (KEY_A, KEY_B, KEY_A, KEY_A)
        pins = ost.parse_pins(text)
        self.assertEqual(set(pins), {"192.0.2.10", "192.0.2.11"})
        again = ost.parse_pins(ost.format_pins(pins))
        self.assertEqual(again, pins)
        self.assertNotIn("\n", ost.format_pins(pins))
        self.assertTrue(ost.fingerprint(KEY_A).startswith("SHA256:"))
        self.assertEqual(ost.fingerprint("not base64!"), "")

    def test_tofu_and_precedence(self):
        self.assertTrue(ost.record_pin("192.0.2.10", [("ssh-ed25519", KEY_A)]))
        self.assertFalse(ost.record_pin("192.0.2.10", [("ssh-ed25519", KEY_B)]))   # never overwritten
        self.assertEqual(ost.state_pins()["192.0.2.10"], [("ssh-ed25519", KEY_A)])
        eff = ost.effective_pins("192.0.2.10 ssh-ed25519 %s" % KEY_B)
        self.assertEqual(eff["192.0.2.10"]["source"], "config")       # config wins
        self.assertEqual(eff["192.0.2.10"]["keys"], [("ssh-ed25519", KEY_B)])
        self.assertEqual(ost.effective_pins("")["192.0.2.10"]["source"], "plugin")
        merged = ost.merged_config_pins("", ["192.0.2.10", "192.0.2.11"])
        self.assertIn("192.0.2.10 ssh-ed25519 " + KEY_A, merged)
        self.assertIsNone(ost.merged_config_pins(merged, ["192.0.2.10"]))
        mode = os.stat(os.path.join(ost.STATE_DIR, ost.KNOWN_HOSTS)).st_mode & 0o777
        self.assertEqual(mode, 0o600)
        self.assertEqual(os.stat(ost.STATE_DIR).st_mode & 0o777, 0o700)

    def test_unsafe_state_dir(self):
        os.makedirs(ost.STATE_DIR)
        os.chmod(ost.STATE_DIR, 0o777)
        self.assertIsNone(ost.state_dir())
        self.assertFalse(ost.record_pin("192.0.2.10", [("ssh-ed25519", KEY_A)]))
        os.rmdir(ost.STATE_DIR)
        os.symlink(self.tmp, ost.STATE_DIR)
        self.assertIsNone(ost.state_dir())

    def _fake_ssh(self, behaviour):
        calls = []

        def run(argv, input=None, capture_output=True, text=True, timeout=None, env=None):
            calls.append(argv)
            kh = [a.split("=", 1)[1] for a in argv if a.startswith("UserKnownHostsFile=")][0]
            with open(kh) as f:
                known = f.read()
            if behaviour == "tofu":
                with open(kh, "a") as f:
                    f.write("192.0.2.10 ssh-ed25519 %s\n" % KEY_A)
                return subprocess.CompletedProcess(argv, 0, "@@BOARD\n{}\n@@DONE\n", "")
            if behaviour == "pinned":
                ok = KEY_A in known
                return subprocess.CompletedProcess(argv, 0 if ok else 255, "@@DONE\n" if ok else "",
                                                   "" if ok else "Host key verification failed.")
            return subprocess.CompletedProcess(
                argv, 255, "", "@@@@@@@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n"
                "Host key verification failed.\n")
        return run, calls

    def cfg(self, host_keys=""):
        return main._cfg({"config": {"hosts": "192.0.2.10", "ssh_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n",
                                     "host_keys": host_keys}})

    def test_collect_pins_on_first_connect(self):
        run, calls = self._fake_ssh("tofu")
        with mock.patch.object(main.subprocess, "run", run):
            main._collect_host(self.cfg(), "192.0.2.10", "/nonexistent", script="true")
        argv = calls[0]
        self.assertIn("StrictHostKeyChecking=accept-new", argv)
        self.assertIn("HostKeyAlias=192.0.2.10", argv)
        self.assertIn("BatchMode=yes", argv)
        self.assertEqual(ost.state_pins()["192.0.2.10"], [("ssh-ed25519", KEY_A)])
        run, calls = self._fake_ssh("pinned")
        with mock.patch.object(main.subprocess, "run", run):
            main._collect_host(self.cfg(), "192.0.2.10", "/nonexistent", script="true")
        self.assertIn("StrictHostKeyChecking=yes", calls[0])

    def test_changed_key_refused(self):
        ost.record_pin("192.0.2.10", [("ssh-ed25519", KEY_A)])
        run, _ = self._fake_ssh("changed")
        with mock.patch.object(main.subprocess, "run", run):
            with self.assertRaises(main.HostKeyChanged) as cm:
                main._collect_host(self.cfg(), "192.0.2.10", "/nonexistent", script="true")
        self.assertIn("re-trust", str(cm.exception).lower())
        self.assertEqual(ost.state_pins()["192.0.2.10"], [("ssh-ed25519", KEY_A)])   # not replaced
        # a config pin also forces strict checking
        run, calls = self._fake_ssh("pinned")
        with mock.patch.object(main.subprocess, "run", run):
            with self.assertRaises(main.HostKeyChanged):
                main._collect_host(self.cfg("192.0.2.10 ssh-ed25519 " + KEY_B), "192.0.2.10", "", script="true")
        self.assertIn("StrictHostKeyChecking=yes", calls[0])

    def test_retrust(self):
        cfg = self.cfg("192.0.2.10 ssh-ed25519 " + KEY_A)
        with mock.patch.object(main, "_keyscan", return_value=[("ssh-ed25519", KEY_B)]):
            r = main.handle({"action": "hostkey-retrust", "config": {**self._conf(), "host_keys": cfg["host_keys"]},
                             "payload": {"ap": "192.0.2.10"}})
            self.assertTrue(r["needs_confirm"])
            self.assertEqual(r["fingerprint"], ost.fingerprint(KEY_B))
            r = main.handle({"action": "hostkey-retrust", "config": {**self._conf(), "host_keys": cfg["host_keys"]},
                             "payload": {"ap": "192.0.2.10", "confirm": True, "fingerprint": "SHA256:other"}})
            self.assertFalse(r["ok"])
            r = main.handle({"action": "hostkey-retrust", "config": {**self._conf(), "host_keys": cfg["host_keys"]},
                             "payload": {"ap": "192.0.2.10", "confirm": True,
                                         "fingerprint": ost.fingerprint(KEY_B)}})
        self.assertTrue(r["ok"])
        self.assertEqual(ost.parse_pins(r["save_config"])["192.0.2.10"], [("ssh-ed25519", KEY_B)])
        self.assertEqual(ost.audit_log()[0]["action"], "hostkey-retrust")

    def _conf(self):
        return {"hosts": "192.0.2.10", "ssh_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n"}


# ── end to end on the fixtures (no network) ─────────────────────────────────

class EndToEndTests(StateDirMixin, unittest.TestCase):
    HOSTS = ["192.0.2.10", "192.0.2.11"]

    def conf(self, **kw):
        c = {"hosts": " ".join(self.HOSTS), "ssh_key": "-----BEGIN OPENSSH PRIVATE KEY-----\nx\n"}
        c.update(kw)
        return c

    def outputs(self, bump=0):
        texts = [fixture("ap1_collect.txt"), fixture("ap2_collect.txt")]
        if bump:
            # advance survey + interface + cpu counters as a later poll would
            out = []
            for t in texts:
                lines = []
                for line in t.split("\n"):
                    if "channel active time" in line:
                        line = line.replace(line.split()[-2], str(int(line.split()[-2]) + 300000))
                    elif "channel busy time" in line:
                        line = line.replace(line.split()[-2], str(int(line.split()[-2]) + 240000))
                    lines.append(line)
                out.append("\n".join(lines))
            texts = out
        return dict(zip(self.HOSTS, texts))

    def run_overview(self, bump=0, now=None):
        with mock.patch.object(main, "_gather", return_value=self.outputs(bump)), \
                mock.patch.object(main, "_enriched_names", return_value={}), \
                mock.patch.object(main, "_local_arp", return_value={}), \
                mock.patch.object(main.time, "time", return_value=now or 2_000_000):
            return main.handle({"action": "overview", "config": self.conf()})

    def test_overview_shape(self):
        d = self.run_overview()
        self.assertTrue(d["ok"], d.get("errors"))
        self.assertEqual([a["name"] for a in d["aps"]], ["ap-one", "ap-two"])
        for ap in d["aps"]:
            self.assertNotIn("_cpustat", ap)
            self.assertEqual(ap["health"]["cores"], 2)
            self.assertEqual(ap["locate_led"], "amber:status")
            self.assertEqual(len(ap["radios"]), 2)
            for r in ap["radios"]:
                self.assertNotIn("_survey", r)
                self.assertIsNotNone(r["freq"])
                self.assertIsNotNone(r["noise"])
                self.assertEqual(r["airtime"]["basis"], "since-up")
            self.assertTrue(all(v.get("ssid", "").startswith("ExampleNet") for v in ap["vaps"]))
        self.assertGreater(len(d["clients"]), 5)
        for c in d["clients"]:
            self.assertIn(c["grade"], ("good", "fair", "poor"))
            self.assertTrue(c["grade_reasons"])
            self.assertIn(c["band"], ("2g", "5g"))
        self.assertEqual(d["problems"], [])        # 1/6 and 36/149: no overlap
        self.assertTrue(d["hostkeys"]["hosts"]["192.0.2.10"] is not None)

    def test_disabled_radio_is_not_down(self):
        """A radio switched off in /etc/config/wireless is "disabled", not a
        "Radio down" incident; a radio that should be up and is not, is."""
        texts = self.outputs()
        t = texts["192.0.2.10"]
        wl = json.loads(main._sections(t)["@@WIRELESS"])
        wl["radio2"] = {"up": False, "pending": False, "disabled": True, "interfaces": [],
                        "config": {"band": "5g", "channel": "auto", "disabled": True}}
        wl["radio1"]["up"] = False
        texts["192.0.2.10"] = t.replace(main._sections(t)["@@WIRELESS"], json.dumps(wl))
        with mock.patch.object(main, "_gather", return_value=texts), \
                mock.patch.object(main, "_enriched_names", return_value={}), \
                mock.patch.object(main, "_local_arp", return_value={}):
            d = main.handle({"action": "incidents", "config": self.conf()})
            ov = main.handle({"action": "overview", "config": self.conf()})
        keys = [i["key"] for i in d["incidents"] if i["key"].startswith("ap-radio:")]
        self.assertEqual(len(keys), 1, keys)
        self.assertTrue(keys[0].endswith(":radio1"))
        radios = {r["name"]: r for r in ov["aps"][0]["radios"]}
        self.assertTrue(radios["radio2"]["disabled"])
        self.assertFalse(radios["radio0"]["disabled"])

    def test_second_poll_deltas_and_history(self):
        self.run_overview(now=2_000_000)
        d = self.run_overview(bump=1, now=2_000_300)
        busy = [r["busy"] for a in d["aps"] for r in a["radios"]]
        self.assertEqual(busy, [80.0] * 4)
        self.assertTrue(all(r["airtime"]["basis"] == "interval" for a in d["aps"] for r in a["radios"]))
        self.assertTrue(all(a["throughput"]["rx_bps"] == 0 for a in d["aps"]))
        kinds = [p["kind"] for p in d["problems"]]
        self.assertIn("busy", kinds)                 # hint only, history too short to call it congested
        self.assertNotIn("congested", kinds)
        h = main.handle({"action": "history", "config": self.conf()})
        self.assertEqual(len(h["history"]), 2)
        self.assertEqual(h["history"][1]["radios"]["192.0.2.10|radio1"]["b"], 80.0)
        self.assertEqual(h["history"][1]["aps"]["192.0.2.10"]["n"], "ap-one")
        # sustained busy -> congested incident
        st_ = ost.load_state()
        for i in range(3):
            st_["history"].append({"t": 2_000_600 + i * 300, "aps": {},
                                   "radios": {"192.0.2.10|radio1": {"b": 85}}})
        ost.save_state(st_)
        with mock.patch.object(main, "_gather", return_value=self.outputs(1)), \
                mock.patch.object(main, "_enriched_names", return_value={}), \
                mock.patch.object(main, "_local_arp", return_value={}), \
                mock.patch.object(main.time, "time", return_value=2_001_700):
            inc = main.handle({"action": "incidents", "config": self.conf()})
        keys = [i["key"] for i in inc["incidents"]]
        self.assertIn("congested:ap-one:radio1", keys)

    def test_management_gate(self):
        r = main.handle({"action": "ap-reboot", "config": self.conf(), "payload": {"ap": self.HOSTS[0]}})
        self.assertFalse(r["ok"])
        self.assertIn("management is disabled", r["error"])
        conf = self.conf(manage_enabled=True)
        r = main.handle({"action": "ap-reboot", "config": conf, "payload": {"ap": self.HOSTS[0]}})
        self.assertTrue(r["needs_confirm"])
        r = main.handle({"action": "ap-reboot", "config": conf, "payload": {"ap": "198.51.100.1", "confirm": True}})
        self.assertIn("Unknown access point", r["error"])
        r = main.handle({"action": "client-kick", "config": conf,
                         "payload": {"ap": self.HOSTS[0], "mac": "aa:bb;reboot", "confirm": True}})
        self.assertIn("invalid client MAC", r["error"])
        r = main.handle({"action": "radio-restart", "config": conf,
                         "payload": {"ap": self.HOSTS[0], "radio": "radio0$(id)", "confirm": True}})
        self.assertIn("invalid radio", r["error"])
        sent = {}

        def fake_apply(cfg, scripts, extra_timeout=10):
            sent.update(scripts)
            return {h: {"ok": True} for h in scripts}
        with mock.patch.object(main, "_apply_script", fake_apply):
            r = main.handle({"action": "client-kick", "config": conf,
                             "payload": {"ap": self.HOSTS[1], "mac": "00:00:5E:00:53:22", "ban_seconds": 60,
                                         "confirm": True}})
        self.assertTrue(r["ok"], r)
        self.assertEqual(list(sent), [self.HOSTS[1]])
        self.assertIn('"ban_time":60000', sent[self.HOSTS[1]])
        log = ost.audit_log()
        self.assertEqual((log[0]["action"], log[0]["ap"], log[0]["ok"]), ("client-kick", self.HOSTS[1], True))
        self.assertTrue(any(e["detail"] == "rejected" for e in log))

    def test_fw_check_images(self):
        """Board listed -> image True; generic profile without a device list
        (x86 / armsr) -> not verified (None), never "no image"; else False."""
        def board(name, ver="25.12.5", target="x86/64"):
            return ('@@BOARD\n{"hostname": "h", "board_name": "%s", "release": '
                    '{"version": "%s", "target": "%s"}}\n@@DONE\n' % (name, ver, target))
        profiles = {
            "x86/64": {"profiles": {"generic": {"supported_devices": []}}},
            "ath79/generic": {"profiles": {"p": {"supported_devices": ["vendor,ap-one"]}}},
        }

        def fake_http(url, limit=0, timeout=0):
            if url.endswith(".versions.json"):
                return {"stable_version": "25.12.6", "versions_list": ["25.12.6", "25.12.5"]}
            for t, prof in profiles.items():
                if "/targets/%s/" % t in url:
                    return prof
            raise RuntimeError("unexpected " + url)
        conf = self.conf(manage_enabled=True)
        outs = {self.HOSTS[0]: board("qemu-standard-pc-i440fx-piix-1996"),
                self.HOSTS[1]: board("vendor,ap-two", target="ath79/generic")}
        with mock.patch.object(main, "_http_json", fake_http), \
                mock.patch.object(main, "_gather", return_value=outs):
            r = main.handle({"action": "fw-check", "config": conf, "payload": {"confirm": True}})
        self.assertTrue(r["ok"], r)
        a, b = r["aps"]
        self.assertEqual((a["status"], a["series"], a["image"]), ("update", "25.12.6", {"25.12.6": None}))
        self.assertEqual(b["image"], {"25.12.6": False})

    def test_invalid_hosts_reported(self):
        cfg = main._cfg({"config": {"hosts": "192.0.2.10, -oProxyCommand=x, a;b"}})
        self.assertEqual(cfg["hosts"], ["192.0.2.10"])
        self.assertEqual(len(cfg["bad_hosts"]), 2)
        with self.assertRaises(RuntimeError):
            main._ssh_argv(dict(cfg, username="-oProxyCommand=x", mode="key", key="k"), "192.0.2.10", "/x", False)


# ── failed transmissions: band limits, streaks, severity, mute, ESP hint ────

def _txc(mac, pct, band="2g", packets=2000, basis="interval", name=None):
    return {"mac": mac, "name": name or mac, "ap": "ap-one", "band": band,
            "tx": {"basis": basis, "packets": packets, "failed_pct": pct}}


class TxAlertTests(unittest.TestCase):
    M1, M2 = "00:00:5E:00:53:31", "00:00:5E:00:53:32"

    def polls(self, pcts, start=1_000_000, step=300, band="2g", streaks=None, **kw):
        s = streaks or {}
        for i, pct in enumerate(pcts):
            s = st.update_streaks(s, [_txc(self.M1, pct, band, **kw)] if pct is not None else [],
                                  start + i * step)
        return s, start + (len(pcts) - 1) * step

    def test_streak_two_polls_none_three_info(self):
        s, now = self.polls([50, 50])
        self.assertEqual(st.tx_alerts([_txc(self.M1, 50)], s, now), [])
        s, now = self.polls([50, 50, 50])
        out = st.tx_alerts([_txc(self.M1, 50)], s, now)
        self.assertEqual([(p["key"], p["severity"], p["incident"]) for p in out],
                         [("tx-failed-clients", "info", True)])
        self.assertIn("50% on ap-one, 2.4 GHz", out[0]["detail"])

    def test_streak_rules(self):
        # dashboard refreshes inside one poll interval count once
        s, now = self.polls([50] * 6, step=30)
        self.assertEqual(s[self.M1]["n"], 1)
        # a clean poll ends the run; too little traffic leaves it alone
        s, now = self.polls([50, 50, 10, 50])
        self.assertEqual(s[self.M1]["n"], 1)
        s, now = self.polls([50, 50, 50], packets=100)
        self.assertNotIn(self.M1, s)
        s, _ = self.polls([50, 50])
        s, now = self.polls([90], start=1_000_600, streaks=s, packets=100)    # neutral
        s, now = self.polls([50], start=1_000_900, streaks=s)
        self.assertTrue(st.sustained(s, self.M1, now))
        # since-connect totals never count
        s, _ = self.polls([90, 90, 90], basis="since-connect")
        self.assertEqual(s, {})
        # a long gap without a bad poll starts the run over
        s, _ = self.polls([50, 50])
        s, now = self.polls([50], start=1_000_300 + st.STREAK_HOLD_S + 60, streaks=s)
        self.assertEqual(s[self.M1]["n"], 1)
        # sustained clients stay flagged for a while, then expire
        s, now = self.polls([50, 50, 50])
        self.assertTrue(st.sustained(s, self.M1, now + 600))
        self.assertFalse(st.sustained(s, self.M1, now + st.STREAK_HOLD_S + 1))

    def test_band_limits(self):
        lim = {"2g": 40, "5g": 25}
        self.assertEqual(st.band_limit("2g", lim), 40)
        self.assertEqual(st.band_limit("5g", lim), 25)
        self.assertEqual(st.band_limit("6g", lim), 25)
        self.assertEqual(st.band_limit("", None), 25)
        s, now = self.polls([35, 35, 35], band="2g")          # typical ESP32 on 2.4 GHz: fine
        self.assertEqual(s, {})
        s, now = self.polls([35, 35, 35], band="5g")
        self.assertTrue(st.sustained(s, self.M1, now))
        s, now = self.polls([45, 45, 45], band="2g")
        self.assertTrue(st.sustained(s, self.M1, now))
        s2 = {}
        for i in range(3):
            s2 = st.update_streaks(s2, [_txc(self.M1, 45)], 1_000_000 + i * 300, {"2g": 50, "5g": 25})
        self.assertEqual(s2, {})
        bad = st.high_failed([_txc(self.M1, 35), _txc(self.M2, 35, "5g")], lim)
        self.assertEqual([c["mac"] for c in bad], [self.M2])

    def test_flapping_escalates_to_warning(self):
        s, now = self.polls([50, 50, 50])
        s[self.M2] = dict(s[self.M1])
        clients = [_txc(self.M1, 50, name="plug"), _txc(self.M2, 50, name="sensor")]
        out = st.tx_alerts(clients, s, now, unstable={self.M1: "flapping: 8 disconnects"})
        by = {p["key"]: p for p in out}
        self.assertEqual(by["tx-failed-unstable"]["severity"], "warning")
        self.assertEqual(by["tx-failed-unstable"]["macs"], [self.M1])
        self.assertIn("flapping: 8 disconnects", by["tx-failed-unstable"]["detail"])
        self.assertEqual(by["tx-failed-clients"]["severity"], "info")
        self.assertEqual(by["tx-failed-clients"]["macs"], [self.M2])

    def test_unstable_sources(self):
        flaps = [{"mac": self.M1, "ap": "ap-one", "connects": 7, "disconnects": 7}]
        u = main._unstable(flaps, {self.M2: 3, "00:00:5E:00:53:33": 2})
        self.assertEqual(set(u), {self.M1, self.M2})
        self.assertIn("flapping", u[self.M1])
        self.assertIn("dropped 3×", u[self.M2])
        log = "\n".join("Wed Dec  2 %s 2026 daemon.notice hostapd: phy0-ap0: AP-STA-DISCONNECTED %s" % (t, m)
                        for t, m in [("03:40:00", self.M2.lower()), ("03:50:00", self.M2.lower()),
                                     ("03:59:00", self.M2.lower()), ("01:00:00", self.M2.lower()),
                                     ("03:55:00", self.M1.lower())])
        d = main._recent_drops({"ap-one": log}, {"ap-one": "2026-12-02 04:00:00"})
        self.assertEqual(d, {self.M2: 3, self.M1: 1})
        self.assertEqual(main._recent_drops({"ap-one": log}, {"ap-one": ""}), {})    # no AP clock: none

    def test_mute(self):
        s, now = self.polls([50, 50, 50])
        self.assertEqual(st.tx_alerts([_txc(self.M1, 50)], s, now, mute={self.M1}), [])
        self.assertEqual(st.tx_alerts([_txc(self.M1, 50)], s, now, mute={self.M1},
                                      unstable={self.M1: "flapping"}), [])
        macs, bad = st.parse_mute("00:00:5e:00:53:31, 00-00-5E-00-53-32;nonsense\n$(id)")
        self.assertEqual(macs, {self.M1, self.M2})
        self.assertEqual(bad, ["nonsense", "$(id)"])

    def test_esp_hint(self):
        self.assertTrue(st.looks_esp("shellyplus1-example"))
        self.assertTrue(st.looks_esp("living-room-esphome"))
        self.assertTrue(st.looks_esp("lwip0"))
        self.assertTrue(st.looks_esp("espressif"))
        self.assertTrue(st.looks_esp("ble-proxy", espressif_oui=True))
        self.assertTrue(st.looks_esp("ble-proxy", esphome_mdns=True))
        self.assertFalse(st.looks_esp("pixel-8"))
        self.assertFalse(st.looks_esp(""))
        s, now = self.polls([50, 50, 50])
        out = st.tx_alerts([_txc(self.M1, 50)], s, now, esp={self.M1})
        self.assertTrue(out[0]["detail"].endswith(st.ESP_HINT))
        out = st.tx_alerts([_txc(self.M1, 50)], s, now)
        self.assertNotIn("ESP32", out[0]["detail"])
        # many clients: the list is shortened, the hint stays whole
        many = [_txc("00:00:5E:00:53:%02X" % i, 50, name="shelly-device-with-a-long-name-%d" % i)
                for i in range(40)]
        s = {c["mac"]: {"n": 3, "inc": now, "over": now, "seen": now, "pct": 50} for c in many}
        out = st.tx_alerts(many, s, now, esp={c["mac"] for c in many})
        self.assertLessEqual(len(out[0]["detail"]), 600)
        self.assertTrue(out[0]["detail"].endswith(st.ESP_HINT))
        self.assertIn("…", out[0]["detail"])

    def test_settings_validation(self):
        a = st.alert_settings({})
        self.assertEqual((a["limits"], a["min_packets"], a["mute"], a["warnings"]),
                         ({"2g": 40, "5g": 25}, 500, set(), []))
        a = st.alert_settings({"tx_limit_2g": "50%", "tx_limit_5g": " 30 ", "tx_min_packets": "1000",
                               "tx_mute": "00:00:5e:00:53:31"})
        self.assertEqual((a["limits"], a["min_packets"], a["mute"], a["warnings"]),
                         ({"2g": 50, "5g": 30}, 1000, {self.M1}, []))
        a = st.alert_settings({"tx_limit_2g": "99", "tx_limit_5g": "4", "tx_min_packets": "abc",
                               "tx_mute": "bogus"})
        self.assertEqual((a["limits"], a["min_packets"]), ({"2g": 40, "5g": 25}, 500))
        self.assertEqual(len(a["warnings"]), 4)
        self.assertIn("outside 5–95", a["warnings"][0])
        self.assertEqual(main._cfg({"config": {"tx_limit_2g": "60"}})["tx_alerts"]["limits"]["2g"], 60)
        with open(os.path.join(PLUGIN, "plugin.json")) as f:
            fields = {x["key"]: x for x in json.load(f)["settings"]}
        self.assertEqual((fields["tx_limit_2g"]["default"], fields["tx_limit_5g"]["default"],
                          fields["tx_min_packets"]["default"], fields["tx_mute"]["default"]),
                         ("40", "25", "500", ""))
        self.assertEqual(st.alert_settings({k: f.get("default", "") for k, f in fields.items()})["warnings"], [])

    def test_grade_band_limits(self):
        tx = {"packets": 2000, "failed_pct": 30.0, "basis": "interval", "enough": True}
        self.assertEqual(st.grade_client(-45, -92, tx)[0], "poor")              # default 25 %
        self.assertEqual(st.grade_client(-45, -92, tx, 25)[0], "poor")
        self.assertEqual(st.grade_client(-45, -92, tx, 40)[0], "fair")          # 2.4 GHz IoT
        self.assertEqual(st.grade_client(-45, -92, dict(tx, failed_pct=15.0), 40)[0], "good")
        self.assertEqual(st.grade_client(-45, -92, dict(tx, failed_pct=16.0), 40)[0], "fair")
        self.assertEqual(st.grade_client(-45, -92, dict(tx, failed_pct=41.0), 40)[0], "poor")
        self.assertEqual(st.grade_client(-45, -92, dict(tx, failed_pct=10.0), 25)[0], "fair")

    def test_state_pruning(self):
        s, now = self.polls([50, 50])
        # the client left: kept for the TTL (it may come back), then dropped
        s = st.update_streaks(s, [], now + 600)
        self.assertIn(self.M1, s)
        s = st.update_streaks(s, [], now + st.STREAK_TTL_S + 1)
        self.assertEqual(s, {})
        # junk in the state file is ignored; size is bounded
        self.assertEqual(st.update_streaks({"x": "junk", "y": {"n": "3"}}, [], now), {})
        self.assertEqual(st.update_streaks(None, [], now), {})
        big = {"00:00:5E:%02X:%02X:%02X" % (i >> 16, (i >> 8) & 255, i & 255):
               {"n": 1, "inc": now, "over": now, "seen": now - i % 100, "pct": 50}
               for i in range(st.STREAK_MAX + 50)}
        self.assertEqual(len(st.update_streaks(big, [], now)), st.STREAK_MAX)


class AlertTypeTests(unittest.TestCase):
    """0.5.2: plugin.json "alert_types" covers every incident key the plugin raises."""

    def setUp(self):
        with open(os.path.join(PLUGIN, "plugin.json")) as f:
            self.man = json.load(f)
        self.types = {d["type"]: d for d in self.man["alert_types"]}

    def covered(self, key):
        return any(key == t or key.startswith(t + ":") for t in self.types)

    def test_declarations(self):
        self.assertIs(self.man["alerts"], True)
        self.assertEqual(len(self.types), len(self.man["alert_types"]))
        for t, d in self.types.items():
            self.assertRegex(t, r"^[a-z0-9][a-z0-9._-]{0,47}$")
            self.assertTrue(0 < len(d["title"]) <= 80 and len(d.get("description", "")) <= 300, t)
            self.assertIn(d.get("default", "push"), ("push", "dashboard", "off"))
        self.assertEqual(self.types["tx-failed-clients"]["severity"], "info")
        self.assertEqual(self.types["tx-failed-clients"].get("default"), "dashboard")
        self.assertEqual(self.types["sticky-clients"].get("default"), "dashboard")
        self.assertEqual({d.get("default", "push") for t, d in self.types.items()
                          if t not in ("tx-failed-clients", "sticky-clients")}, {"push"})

    def test_incident_keys_declared(self):
        mac = "00:00:5E:00:53:0B"
        data = {
            "errors": [{"host": "192.0.2.5", "error": "timeout", "hostkey_changed": False},
                       {"host": "192.0.2.6", "error": "key", "hostkey_changed": True},
                       {"host": "", "error": "statistics: boom"}],
            "aps": [{"name": "ap1", "mac": "00:00:5e:00:53:01",
                     "radios": [{"name": "radio0", "radio": "2g", "up": False, "disabled": False}]}],
            "clients": [{"name": "phone", "signal": -80}],
            "parity": {"match": False, "mismatches": ["ssid differs"]},
            "flaps": [{"mac": mac, "disconnects": 7, "connects": 7, "ap": "ap1"}],
            "problems": [
                {"incident": True, "key": "congested:ap1:radio0", "severity": "warning", "title": "c", "detail": ""},
                {"incident": True, "key": "overlap:2g:ap1:ap2", "severity": "warning", "title": "o", "detail": ""},
                {"incident": True, "key": "sticky-clients", "severity": "info", "title": "s", "detail": ""},
                {"incident": True, "key": "tx-failed-clients", "severity": "info", "title": "t", "detail": ""},
                {"incident": True, "key": "tx-failed-unstable", "severity": "warning", "title": "u", "detail": ""},
                {"incident": False, "key": "busy:ap1:radio0", "severity": "info", "title": "b", "detail": ""}],
        }
        with mock.patch.object(main, "_overview", return_value=data):
            keys = [i["key"] for i in main._incidents({})["incidents"]]
        self.assertEqual(len(keys), 12, keys)
        for k in keys:
            self.assertTrue(self.covered(k), "undeclared incident key %s" % k)


class TxAlertEndToEndTests(StateDirMixin, unittest.TestCase):
    HOSTS = ["192.0.2.10", "192.0.2.11"]
    IOT = "00:00:5e:00:53:22"          # 2.4 GHz client on ap-one
    LAPTOP = "00:00:5e:00:53:2a"       # 5 GHz client on ap-one

    def texts(self, step, fail, log=""):
        """Fixture outputs with the clients' tx counters advanced `step`
        polls of 2000 packets each, `fail[mac]` % of them failed."""
        a1 = fixture("ap1_collect.txt")
        for mac, pct in fail.items():
            head = "Station %s (on" % mac
            i = a1.index(head)
            j = a1.index("\n\n", i)
            block = a1[i:j]
            new = block
            for field, add in (("tx packets", 2000 * step), ("tx retries", int(20 * pct) * step),
                               ("tx failed", int(20 * pct) * step)):
                old = re.search(r"\t%s:\t(\d+)" % field, new)
                new = new.replace(old.group(0), "\t%s:\t%d" % (field, int(old.group(1)) + add))
            a1 = a1[:i] + new + a1[j:]
        if log:
            a1 = a1.replace("@@HOSTAPDLOG\n", "@@NOW\n2026-12-02 04:00:00\n@@HOSTAPDLOG\n" + log + "\n")
        return {self.HOSTS[0]: a1, self.HOSTS[1]: fixture("ap2_collect.txt")}

    def incidents(self, step, fail, conf=None, log="", esp=False):
        with mock.patch.object(main, "_gather", return_value=self.texts(step, fail, log)), \
                mock.patch.object(main, "_enriched_names", return_value={}), \
                mock.patch.object(main, "_local_arp", return_value={}), \
                mock.patch.object(main, "_espressif_ouis", return_value={"00005E"} if esp else set()), \
                mock.patch.object(main.time, "time", return_value=2_000_000 + step * 300):
            c = {"hosts": " ".join(self.HOSTS), "ssh_key": "k"}
            c.update(conf or {})
            inc = main.handle({"action": "incidents", "config": c})
        self.assertTrue(inc["ok"], inc)
        return {i["key"]: i for i in inc["incidents"] if i["key"].startswith("tx-failed")}

    def test_three_polls_info_not_warning(self):
        fail = {self.IOT: 30, self.LAPTOP: 30}         # 30 %: over 25 (5 GHz), under 40 (2.4 GHz)
        for step in range(3):
            self.assertEqual(self.incidents(step, fail), {})
        got = self.incidents(3, fail)
        self.assertEqual(list(got), ["tx-failed-clients"])
        self.assertEqual(got["tx-failed-clients"]["severity"], "info")
        self.assertIn("00:00:5E:00:53:2A", got["tx-failed-clients"]["detail"])
        self.assertNotIn("00:00:5E:00:53:22", got["tx-failed-clients"]["detail"])
        ov = ost.load_state()["txstreak"]
        self.assertEqual(set(ov), {"00:00:5E:00:53:2A"})

    def test_drops_escalate_and_mute(self):
        fail = {self.IOT: 50}
        log = "\n".join("Wed Dec  2 03:%02d:00 2026 daemon.notice hostapd: phy0-ap0: AP-STA-DISCONNECTED %s"
                        % (m, self.IOT) for m in (40, 48, 55))
        for step in range(3):
            self.incidents(step, fail, log=log, esp=True)
        got = self.incidents(3, fail, log=log, esp=True)
        self.assertEqual(list(got), ["tx-failed-unstable"])
        self.assertEqual(got["tx-failed-unstable"]["severity"], "warning")
        self.assertIn("dropped 3×", got["tx-failed-unstable"]["detail"])
        self.assertIn("power_save_mode: none", got["tx-failed-unstable"]["detail"])
        got = self.incidents(4, fail, log=log, conf={"tx_mute": self.IOT})
        self.assertEqual(got, {})

    def test_overview_fields(self):
        for step in range(4):
            with mock.patch.object(main, "_gather", return_value=self.texts(step, {self.IOT: 50})), \
                    mock.patch.object(main, "_enriched_names", return_value={}), \
                    mock.patch.object(main, "_local_arp", return_value={}), \
                    mock.patch.object(main.time, "time", return_value=2_000_000 + step * 300):
                d = main.handle({"action": "overview", "config": {
                    "hosts": " ".join(self.HOSTS), "ssh_key": "k", "tx_mute": self.IOT + ", junk",
                    "tx_limit_5g": "200"}})
        c = {x["mac"]: x for x in d["clients"]}
        iot = c["00:00:5E:00:53:22"]
        self.assertEqual((iot["tx_limit"], iot["tx_muted"], iot["tx_streak"], iot["tx_sustained"]), (40, True, 3, True))
        self.assertEqual(iot["grade"], "poor")                 # muted clients still show their grade
        self.assertEqual(c["00:00:5E:00:53:2A"]["tx_limit"], 25)
        kinds = {p["kind"]: p for p in d["problems"]}
        self.assertNotIn("tx-failed", kinds)
        self.assertFalse(kinds["settings"]["incident"])
        self.assertIn("outside 5–95", kinds["settings"]["detail"])
        self.assertIn("junk", kinds["settings"]["detail"])


# ── 0.5.3: "Don't warn about these devices" covers every client alert ───────

class MuteAllClientAlertsTests(StateDirMixin, unittest.TestCase):
    M1 = "00:00:5E:00:53:41"
    M2 = "00:00:5E:00:53:42"

    def data(self, flaps=(), clients=(), problems=()):
        return {"errors": [], "aps": [], "parity": {}, "flaps": [dict(f) for f in flaps],
                "clients": [dict(c) for c in clients], "problems": list(problems)}

    def keys(self, data, mute=""):
        cfg = main._cfg({"config": {"hosts": "192.0.2.10", "ssh_key": "k", "tx_mute": mute}})
        with mock.patch.object(main, "_overview", return_value=data):
            return {i["key"]: i for i in main._incidents(cfg)["incidents"]}

    def test_flapping_muted_no_incident_open_one_resolves(self):
        d = self.data(flaps=[{"mac": self.M1, "disconnects": 9, "connects": 9, "ap": "ap1"},
                             {"mac": self.M2, "disconnects": 7, "connects": 7, "ap": "ap1"}])
        got = self.keys(d)
        self.assertIn("flapping-client:" + self.M1, got)
        self.assertIn("flapping-client:" + self.M2, got)
        # muted (any case, "-" separators): its key is no longer raised -> the open incident resolves
        got = self.keys(d, mute=self.M1.lower().replace(":", "-"))
        self.assertNotIn("flapping-client:" + self.M1, got)
        self.assertIn("flapping-client:" + self.M2, got)
        got = self.keys(d, mute="%s, %s" % (self.M1, self.M2))
        self.assertFalse([k for k in got if k.startswith("flapping-client")], got)
        # the overview's own flag is honoured too
        d["flaps"][1]["muted"] = True
        self.assertNotIn("flapping-client:" + self.M2, self.keys(d))

    def test_weak_signal_muted_excluded_resolves_when_none_left(self):
        d = self.data(clients=[{"mac": self.M1, "name": "doorbell", "signal": -82},
                               {"mac": self.M2, "name": "phone", "signal": -79},
                               {"mac": "00:00:5E:00:53:43", "name": "tv", "signal": -50}])
        got = self.keys(d)
        self.assertIn("2 WiFi clients", got["weak-wifi-clients"]["title"])
        got = self.keys(d, mute=self.M1)
        self.assertIn("1 WiFi client ", got["weak-wifi-clients"]["title"])
        self.assertNotIn("doorbell", got["weak-wifi-clients"]["detail"])
        self.assertIn("phone", got["weak-wifi-clients"]["detail"])
        self.assertNotIn("weak-wifi-clients", self.keys(d, mute="%s %s" % (self.M1, self.M2)))
        # the overview's tx_muted flag (set from the same list) also counts
        d["clients"][0]["tx_muted"] = d["clients"][1]["tx_muted"] = True
        self.assertNotIn("weak-wifi-clients", self.keys(d))

    def test_sticky_muted_excluded(self):
        now = 10_000
        s = st.update_sightings({}, [{"mac": self.M1, "ap": "ap-two", "signal_avg": -58},
                                     {"mac": self.M2, "ap": "ap-two", "signal_avg": -55}], now - 600)
        cur = [{"mac": self.M1, "ap": "ap-one", "signal_avg": -80, "name": "doorbell"},
               {"mac": self.M2, "ap": "ap-one", "signal_avg": -81, "name": "phone"}]
        s = st.update_sightings(s, cur, now)

        def sticky(mute):
            out = [p for p in main._problems([], cur, [], {}, s, now, [], mute) if p["kind"] == "sticky"]
            return out[0] if out else None
        self.assertEqual(sticky(set())["macs"], [self.M1, self.M2])
        p = sticky({self.M1})
        self.assertEqual((p["macs"], p["title"]), ([self.M2], "1 possibly sticky client"))
        self.assertNotIn("doorbell", p["detail"])
        self.assertIsNone(sticky({self.M1, self.M2}))          # none left -> no incident: an open one resolves

    def test_tx_failed_unstable_and_clients_muted(self):
        now = 5000.0
        streaks = {self.M1: {"n": 3, "over": now, "pct": 60.0},
                   self.M2: {"n": 3, "over": now, "pct": 60.0}}
        clients = [{"mac": self.M1, "band": "2g", "ap": "ap1"}, {"mac": self.M2, "band": "2g", "ap": "ap1"}]
        unstable = {self.M1: "flapping: 9 disconnects"}
        out = {p["key"]: p for p in st.tx_alerts(clients, streaks, now, unstable=unstable)}
        self.assertEqual((out["tx-failed-unstable"]["macs"], out["tx-failed-clients"]["macs"]), ([self.M1], [self.M2]))
        out = {p["key"]: p for p in st.tx_alerts(clients, streaks, now, mute={self.M1}, unstable=unstable)}
        self.assertEqual(list(out), ["tx-failed-clients"])
        self.assertEqual(st.tx_alerts(clients, streaks, now, mute={self.M1, self.M2}, unstable=unstable), [])

    def test_other_alerts_untouched(self):
        d = self.data(flaps=[{"mac": self.M1, "disconnects": 9, "connects": 9, "ap": "ap1"}],
                      problems=[{"incident": True, "key": "congested:ap1:radio0", "severity": "warning",
                                 "title": "c", "detail": ""}])
        d["errors"] = [{"host": "192.0.2.5", "error": "timeout", "hostkey_changed": False}]
        got = self.keys(d, mute=self.M1)
        self.assertEqual(set(got), {"ap-offline:192.0.2.5", "congested:ap1:radio0"})

    def test_end_to_end_flapping_muted_still_shown(self):
        iot = "00:00:5e:00:53:22"
        log = "\n".join("Wed Dec  2 03:%02d:00 2026 daemon.notice hostapd: phy0-ap0: AP-STA-%s %s"
                        % (m, ev, iot) for m in range(10, 58, 4)
                        for ev in ("DISCONNECTED", "CONNECTED"))
        e2e = TxAlertEndToEndTests()
        texts = e2e.texts(0, {}, log=log)

        def run(action, mute):
            with mock.patch.object(main, "_gather", return_value=texts), \
                    mock.patch.object(main, "_enriched_names", return_value={}), \
                    mock.patch.object(main, "_local_arp", return_value={}), \
                    mock.patch.object(main.time, "time", return_value=2_000_000):
                return main.handle({"action": action, "config": {
                    "hosts": " ".join(TxAlertEndToEndTests.HOSTS), "ssh_key": "k", "tx_mute": mute}})
        key = "flapping-client:" + iot.upper()
        self.assertIn(key, [i["key"] for i in run("incidents", "")["incidents"]])
        self.assertNotIn(key, [i["key"] for i in run("incidents", iot)["incidents"]])
        d = run("overview", iot)
        flap = [f for f in d["flaps"] if f["mac"] == iot.upper()]
        self.assertTrue(flap and flap[0]["muted"])               # still listed on the WiFi page, marked muted
        c = {x["mac"]: x for x in d["clients"]}[iot.upper()]
        self.assertTrue(c["tx_muted"])
        self.assertTrue(c["grade"])                              # stats / grade still shown
        self.assertFalse([f for f in run("overview", "")["flaps"] if f.get("muted")])

    def test_setting_text(self):
        with open(os.path.join(PLUGIN, "plugin.json")) as f:
            man = json.load(f)
        field = {x["key"]: x for x in man["settings"]}["tx_mute"]
        self.assertEqual(field["label"], "Don't warn about these devices: no failed-transmission, flapping, "
                                         "weak-signal or sticky alerts")
        self.assertIn("flapping", field["help"])
        with open(os.path.join(PLUGIN, "web", "plugin.js")) as f:
            js = f.read()
        self.assertIn("No failed-transmission, flapping, weak-signal or sticky alerts for this device.", js)
        self.assertIn("f.muted ?", js)



# ── 0.5.4: the core TuxWall dialog, password fields in forms ───────────────
class WebPage054(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(PLUGIN, "web", "plugin.js")) as f:
            self.js = f.read()

    def test_confirm_uses_core_dialog(self):
        js = self.js
        self.assertIn('if (typeof window.twConfirm === "function") return window.twConfirm(msg, opts || {});', js)
        # the native dialog only as the fallback for cores without twConfirm
        self.assertEqual(js.count("window.confirm("), 1)
        self.assertIn("return Promise.resolve(window.confirm(msg));", js)
        self.assertNotRegex(js, r"(?<![\w.])(alert|prompt)\(")
        self.assertNotIn("window.alert", js)
        self.assertNotIn("window.prompt", js)
        self.assertGreaterEqual(js.count("await askConfirm("), 9)

    def test_password_fields_in_forms(self):
        js = self.js
        for pid in ("wifi-pass", "wifi-net-key"):
            i = js.index('id="%s" type="password"' % pid)
            start = js.rfind("<form ", 0, i)
            self.assertGreater(start, js.rfind("</form>", 0, i), pid)
            self.assertIn("data-nosubmit", js[start:js.index(">", start)], pid)
            self.assertIn('autocomplete="username"', js[start:i], pid + ": a (hidden) username field first")
        self.assertIn('e.target.closest("form[data-nosubmit]")) e.preventDefault();', js)
        self.assertNotRegex(js, r'type="submit"')
        with open(os.path.join(PLUGIN, "web", "plugin.css")) as f:
            self.assertIn("#view-plugin-openwrt .wifi-sr {", f.read())


class SshpassTests(unittest.TestCase):
    """0.5.6: the AP password never appears in argv (sshpass -e, SSHPASS in the child env only)."""

    def test_password_not_in_argv(self):
        cfg = {"username": "root", "port": 22, "timeout": 5, "mode": "password", "password": "s3cret-Pa55",
               "key": ""}
        with mock.patch.object(main.os.path, "exists", return_value=True):
            argv = main._ssh_argv(cfg, "192.0.2.43", "/nonexistent/known_hosts", True)
        self.assertEqual(argv[:2], ["/usr/bin/sshpass", "-e"])
        self.assertNotIn("s3cret-Pa55", " ".join(argv))
        self.assertNotIn("-p", argv[:3])
        env = main._ssh_env(cfg)
        self.assertEqual(env["SSHPASS"], "s3cret-Pa55")
        self.assertNotIn("SSHPASS", os.environ)
        self.assertIsNone(main._ssh_env(dict(cfg, mode="key")))

    def test_collect_passes_the_env_to_ssh_only(self):
        cfg = {"username": "root", "port": 22, "timeout": 5, "mode": "password", "password": "s3cret-Pa55",
               "key": "", "host_keys": ""}
        seen = {}

        def fake_run(argv, **kw):
            seen["argv"], seen["env"] = argv, kw.get("env")
            return subprocess.CompletedProcess(argv, 255, "", "ssh: connect to host 192.0.2.43 port 22: timed out")
        with mock.patch.object(main.os.path, "exists", return_value=True), \
                mock.patch.object(main.subprocess, "run", side_effect=fake_run), \
                mock.patch.object(main.ost, "effective_pins", return_value={}):
            try:
                main._collect_host(cfg, "192.0.2.43", "")
            except Exception:
                pass
        self.assertNotIn("s3cret-Pa55", " ".join(seen["argv"]))
        self.assertEqual((seen["env"] or {}).get("SSHPASS"), "s3cret-Pa55")


if __name__ == "__main__":
    unittest.main(verbosity=1)
