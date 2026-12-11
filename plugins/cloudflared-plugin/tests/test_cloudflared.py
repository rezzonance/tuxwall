#!/usr/bin/env python3
"""Unit tests for the Cloudflare Tunnel plugin (stdlib only).

    python3 plugins/cloudflared-plugin/tests/test_cloudflared.py

Every host access goes through a fake System over a temp root: systemctl,
apt, dpkg, journalctl, ss, gpg and the metrics endpoint are answered from
memory, nothing runs on the host and nothing talks to a network. Times are
relative to the clock at start (no fixed dates). Fixture values are
made up: example.com hostnames, all-zero tunnel IDs, generated tokens.
"""
import base64
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True        # never leave __pycache__ in the plugin tree
HERE = os.path.dirname(os.path.abspath(__file__))
PLUGIN = os.path.dirname(HERE)
sys.path.insert(0, PLUGIN)

import cfd_state  # noqa: E402
import main  # noqa: E402
import tuxwall_cloudflared_helper as core  # noqa: E402

ZERO_TUNNEL = "00000000-0000-0000-0000-000000000000"


def make_token(secret=b"\x01" * 32):
    raw = json.dumps({"a": "0" * 32, "t": ZERO_TUNNEL, "s": base64.b64encode(secret).decode()})
    return base64.b64encode(raw.encode()).decode()


TOKEN = make_token(b"\x07" * 32)
TOKEN2 = make_token(b"\x09" * 32)


def metrics_text(conns, locs=("fra08", "ams01"), reg=None, version="2025.9.1"):
    reg = conns if reg is None else reg
    lines = ['build_info{goversion="go1",revision="x",type="",version="%s"} 1' % version,
             "cloudflared_tunnel_ha_connections %d" % conns,
             'cloudflared_tunnel_tunnel_register_success{rpcName="registerConnection"} %d' % reg,
             "cloudflared_tunnel_total_requests 12"]
    for i in range(conns):
        lines.append('cloudflared_tunnel_server_locations{connection_id="%d",edge_location="%s"} 1'
                     % (i, locs[i % len(locs)]))
    lines.append('cloudflared_tunnel_server_locations{connection_id="9",edge_location="lhr01"} 0')
    return "\n".join(lines) + "\n"


OWNER_UNIT = """[Unit]
Description=Cloudflare Tunnel client
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
TimeoutStartSec=0
ExecStart=/usr/bin/cloudflared --no-autoupdate tunnel run --token-file /etc/cloudflared/token
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
"""
OWNER_DROPIN = """[Unit]
Wants=network-online.target
After=network-online.target
[Service]
Restart=on-failure
RestartSec=10
"""


class Fake(core.System):
    """A host: files under a temp root, commands answered from memory."""

    root_uid = os.getuid()          # files the test creates count as root-owned

    def __init__(self, root):
        super().__init__(root)
        self.t = time.time()
        self.metric_uid = {}            # port -> uid owning the listener (default 0)
        self.gpg_keys = [core.KEY_FPRS[0]]
        self.account = (4321, 4321)
        self.chowns = []
        self.calls = []
        self.units = {}
        self.metrics = {}
        self.journal = {}
        self.pkg = None                 # installed version or None
        self.candidate = None
        self.token_file_flag = True
        self.on_start = None            # unit -> metrics text (or None) after start/restart
        self.helper = None

    # files
    def put(self, path, text, mode=0o644):
        full = self.p(path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as f:
            f.write(text)
        os.chmod(full, mode)

    def add_unit(self, name, text, pid, port=None, conns=4, started_ago=3600, active="active", enabled="enabled",
                 dropins=(), argv=None, reg=None):
        self.put("/etc/systemd/system/" + name, text)
        for dn, dt in dropins:
            self.put("/etc/systemd/system/%s.d/%s" % (name, dn), dt)
        self.units[name] = {"active": active, "sub": "running" if active == "active" else "dead",
                            "enabled": enabled, "pid": pid if active == "active" else 0,
                            "start": int(self.t - started_ago) if active == "active" else 0,
                            "inactive": 0 if active == "active" else int(self.t - started_ago), "nrestarts": 0}
        if active == "active" and pid:
            if argv is None:
                execs = [ln for ln in text.splitlines() if ln.startswith("ExecStart=")]
                argv = core.split_exec(execs[-1].split("=", 1)[1])
            self.put("/proc/%d/cmdline" % pid, "\0".join(argv) + "\0")
            self.put("/proc/%d/comm" % pid, "cloudflared\n")
            self.put("/proc/%d/status" % pid, "Name:\tcloudflared\nUid:\t0\t0\t0\t0\n")
            self.put("/proc/%d/cgroup" % pid, "0::/system.slice/%s\n" % name)
        if port:
            self.metrics[port] = metrics_text(conns, reg=reg)

    def install_pkg(self, version="2025.9.1", candidate=None):
        self.pkg = version
        self.candidate = candidate or version
        self.put("/usr/bin/cloudflared", "#!/bin/false\n", 0o755)

    # host
    def read(self, path, limit=1 << 20):
        if path in ("/proc/net/tcp", "/proc/net/tcp6"):
            if path.endswith("6"):
                return "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n"
            lines = ["  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid"]
            for i, port in enumerate(sorted(self.metrics)):
                lines.append("   %d: 0100007F:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000 %5d"
                             % (i, port, self.metric_uid.get(port, 0)))
            return "\n".join(lines) + "\n"
        return super().read(path, limit)

    def plugin_account(self):
        return self.account

    def chown(self, path, uid, gid):
        self.chowns.append((path, uid, gid))
        return True

    def now(self):
        return self.t

    def sleep(self, s):
        self.t += s

    def http_get(self, url, timeout=2.0, limit=4 << 20):
        port = int(url.split(":")[2].split("/")[0])
        text = self.metrics.get(port)
        return (200, text) if text else (0, "")

    def fetch(self, url, limit=65536, timeout=20):
        return b"fake key bytes"

    def _show(self, unit):
        u = self.units.get(unit)
        if not u:
            return "Id=%s\nLoadState=not-found\nActiveState=inactive\n" % unit
        frag = "/etc/systemd/system/" + unit
        dd = "/etc/systemd/system/%s.d" % unit
        drops = " ".join("%s/%s" % (dd, f) for f in self.listdir(dd) if f.endswith(".conf"))
        return ("Id=%s\nLoadState=loaded\nActiveState=%s\nSubState=%s\nUnitFileState=%s\nMainPID=%d\n"
                "ExecMainStartTimestamp=%s\nActiveEnterTimestamp=\nInactiveEnterTimestamp=%s\nNRestarts=%d\n"
                "FragmentPath=%s\nDropInPaths=%s\nResult=success\n" % (
                    unit, u["active"], u["sub"], u["enabled"], u["pid"], "@%d" % u["start"] if u["start"] else "",
                    "@%d" % u["inactive"] if u["inactive"] else "", u["nrestarts"],
                    frag if self.isfile(frag) else "", drops))

    def _kill(self, u):
        if u.get("pid"):
            shutil.rmtree(self.p("/proc/%d" % u["pid"]), ignore_errors=True)

    def _start(self, unit):
        u = self.units.setdefault(unit, {"enabled": "disabled", "nrestarts": 0})
        self._kill(u)
        pid = 7000 + len(self.calls)
        u.update(active="active", sub="running", pid=pid, start=int(self.t), inactive=0)
        text = self.read("/etc/systemd/system/" + unit) or ""
        port = None
        for ln in text.splitlines():
            if ln.startswith("ExecStart="):
                ex = core.analyze_exec(core.split_exec(ln.split("=", 1)[1]))
                self.put("/proc/%d/cmdline" % pid, "\0".join(core.split_exec(ln.split("=", 1)[1])) + "\0")
                self.put("/proc/%d/comm" % pid, "cloudflared\n")
                self.put("/proc/%d/status" % pid, "Name:\tcloudflared\nUid:\t61234\t61234\t61234\t61234\n")
                port = int(ex["metrics"].rsplit(":", 1)[1]) if ex["metrics"] else None
                if port:
                    self.metric_uid[port] = 61234
        if port:
            res = self.on_start(unit) if self.on_start else metrics_text(4)
            if res is None:
                self.metrics.pop(port, None)
            else:
                self.metrics[port] = res

    def run(self, argv, timeout=30, input=None, env=None):
        self.calls.append(list(argv))
        a = argv
        if a[0] == "dpkg-query":
            return (0, "installed %s\n" % self.pkg, "") if self.pkg else (1, "", "no packages found")
        if a[:2] == ["apt-cache", "policy"]:
            if not self.pkg and not self.candidate:
                return 0, "", ""
            return 0, "cloudflared:\n  Installed: %s\n  Candidate: %s\n" % (self.pkg or "(none)",
                                                                            self.candidate or "(none)"), ""
        if a[0].endswith("cloudflared") and a[1:] == ["--version"]:
            return 0, "cloudflared version %s (built x)\n" % (self.pkg or "2024.1.0"), ""
        if a[0].endswith("cloudflared") and a[1:3] == ["tunnel", "run"]:
            return 0, ("--token-file value  Filepath ...\n" if self.token_file_flag else "--token value\n"), ""
        if a[0] == "systemctl":
            verb = a[1]
            if verb in ("list-units", "list-unit-files"):
                return 0, "".join("%s loaded active running x\n" % n for n in sorted(self.units)), ""
            if verb == "show":
                return 0, self._show(a[2]), ""
            if verb == "daemon-reload":
                return 0, "", ""
            rest = [x for x in a[2:] if not x.startswith("--")]
            unit = rest[0] if rest else ""
            u = self.units.setdefault(unit, {"active": "inactive", "sub": "dead", "enabled": "disabled", "pid": 0,
                                             "start": 0, "inactive": int(self.t), "nrestarts": 0})
            if verb == "enable":
                u["enabled"] = "enabled"
                if "--now" in a:
                    self._start(unit)
            elif verb in ("start", "restart"):
                self._start(unit)
            elif verb in ("stop", "disable"):
                if verb == "disable":
                    u["enabled"] = "disabled"
                if verb == "stop" or "--now" in a:
                    self._kill(u)
                    u.update(active="inactive", sub="dead", pid=0, inactive=int(self.t))
            return 0, "", ""
        if a[0] == "journalctl":
            unit = a[a.index("-u") + 1]
            return 0, self.journal.get(unit, ""), ""
        if a[0] == "ss":
            return 0, "", ""
        if a[0] == "ip":
            return 0, json.dumps([{"addr_info": [{"local": "192.0.2.1"}, {"local": "127.0.0.1"}]}]), ""
        if a[0] == "gpg":
            if "--show-keys" in a:
                path = a[-1]
                fprs = ([open(path).read().split(":", 1)[1]] if path.endswith("export.gpg") else self.gpg_keys)
                return 0, "".join("pub:-:4096:1:X:1::::\nfpr:::::::::%s:\n" % f for f in fprs), ""
            if "--export" in a:
                with open(a[a.index("--output") + 1], "w") as f:
                    f.write("exported:" + a[-1])
                return 0, "", ""
            return 0, "", ""
        if a[0] == "systemd-run":
            self.helper.run_job(a[-1])
            return 0, "", ""
        if a[0] == "apt-get":
            if a[1] == "update":
                return 0, "", ""
            if a[1] == "install":
                if "--allow-downgrades" in a and getattr(self, "downgrade_fails", False):
                    return 100, "", "E: Version '2025.9.1' for 'cloudflared' was not found"
                if "--only-upgrade" in a:
                    self.pkg = self.candidate
                elif any(x.startswith("cloudflared=") for x in a):
                    self.pkg = [x for x in a if x.startswith("cloudflared=")][0].split("=", 1)[1]
                else:
                    self.install_pkg(self.candidate or "2025.9.1")
                return 0, "", ""
            if a[1] == "remove":
                self.pkg = None
                os.unlink(self.p("/usr/bin/cloudflared"))
                return 0, "", ""
        return 127, "", "not faked: %s" % a[0]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="cfd-test-")
        self.fake = Fake(os.path.join(self.tmp, "root"))
        os.makedirs(self.fake.p("/etc/cloudflared"))
        os.chmod(self.fake.p("/etc/cloudflared"), 0o755)
        os.makedirs(self.fake.p("/proc"))
        os.makedirs(self.fake.p("/etc/systemd/system"))
        self._state_dir = cfd_state.STATE_DIR
        cfd_state.STATE_DIR = os.path.join(self.tmp, "state")
        main.SYSTEM = self.fake
        self.helper = core.Helper(self.fake, verify_seconds=20)
        self.fake.helper = self.helper

    def tearDown(self):
        cfd_state.STATE_DIR = self._state_dir
        main.SYSTEM = None
        shutil.rmtree(self.tmp, ignore_errors=True)

    def owner_setup(self, restart=True):
        """The style of a typical hand-made install (masked): apt package,
        remotely-managed tunnel, token file + a stray backup, a drop-in."""
        self.fake.install_pkg("2025.9.1")
        self.fake.put("/etc/apt/sources.list.d/cloudflared.list", core.REPO_LINE)
        self.fake.put(core.KEYRING, "k")
        unit = OWNER_UNIT if restart else OWNER_UNIT.replace("Restart=on-failure\n", "")
        self.fake.add_unit("cloudflared.service", unit, pid=4242, port=20241, reg=9, started_ago=2 * 86400,
                           dropins=[("10-boot-order.conf", OWNER_DROPIN if restart else
                                     OWNER_DROPIN.replace("Restart=on-failure\n", ""))])
        self.fake.put("/etc/cloudflared/token", TOKEN + "\n", 0o600)
        self.fake.put("/etc/cloudflared/token.bak-1", TOKEN + "\n", 0o600)
        # the package's own update unit is not a tunnel
        self.fake.add_unit("cloudflared-update.service",
                           "[Service]\nType=oneshot\nExecStart=/usr/bin/cloudflared update\n", pid=0,
                           active="inactive", enabled="static")

    def status(self, cfg=None, now=None):
        return main.build_status(cfg or {}, sysm=self.fake, now=now if now is not None else self.fake.t,
                                 use_helper=False)

    def job(self, verb, args):
        jid = self.helper.start_job(verb, args)
        return json.loads(self.fake.read("%s/%s.json" % (core.JOBS_DIR, jid)))


# ── detection ───────────────────────────────────────────────────────────────

class DetectionTests(Base):
    def test_owner_style_existing_tunnel(self):
        self.owner_setup()
        v = self.status()
        self.assertEqual(len(v["tunnels"]), 1, "the update unit is not a tunnel")
        t = v["tunnels"][0]
        self.assertEqual(t["ownership_label"], "Existing tunnel (managed outside the plugin)")
        self.assertEqual((t["auth"], t["management"], t["state"]), ("token-file", "remote", "connected"))
        self.assertEqual((t["connections"], t["locations"]), (4, ["fra08", "ams01", "fra08", "ams01"]))
        self.assertEqual(t["metrics"]["address"], "127.0.0.1:20241")
        self.assertEqual(t["flags"], ["--no-autoupdate", "--token-file"])
        self.assertEqual(t["token_file"], "/etc/cloudflared/token")
        self.assertEqual(t["reconnects_24h"], 5)
        self.assertEqual(t["dropins"], [{"name": "10-boot-order.conf", "plugin": False}])
        self.assertEqual(t["can"], {"adopt": True, "release": False, "restart": False, "update": False,
                                    "set_token": False, "uninstall": False})
        self.assertGreater(t["uptime_s"], 86400)
        ids = [f["id"] for f in v["findings"]]
        self.assertIn("stray-backup", ids)
        self.assertNotIn("world-readable", ids)
        stray = [f for f in v["findings"] if f["id"] == "stray-backup"][0]
        self.assertIn("/etc/cloudflared/token.bak-1", stray["title"])
        self.assertIn("never deletes", stray["detail"])
        self.assertEqual(v["summary"]["version"], "2025.9.1")
        self.assertFalse(v["setup"]["can_create_service"])
        self.assertTrue(v["setup"]["blocked_reason"])

    def test_token_on_command_line(self):
        self.fake.install_pkg()
        self.fake.add_unit("cloudflared.service", OWNER_UNIT.replace(
            "--token-file /etc/cloudflared/token", "--token " + TOKEN), pid=4300, port=20241)
        v = self.status()
        t = v["tunnels"][0]
        self.assertEqual(t["auth"], "token-cmdline")
        self.assertIn("token-cmdline", [f["id"] for f in v["findings"]])
        self.assertNotIn(TOKEN, json.dumps(v))
        self.assertNotIn(TOKEN[10:40], json.dumps(core.detect(self.fake, privileged=True)))

    def test_token_in_unit_environment_and_env_file(self):
        self.fake.install_pkg()
        self.fake.add_unit("cf-a.service", "[Service]\nEnvironment=TUNNEL_TOKEN=%s\n"
                           "ExecStart=/usr/bin/cloudflared tunnel run\n" % TOKEN, pid=4301, port=20241)
        self.fake.add_unit("cf-b.service", "[Service]\nEnvironmentFile=-/etc/cloudflared/b.env\n"
                           "ExecStart=/usr/bin/cloudflared tunnel --metrics 127.0.0.1:20242 run\n", pid=4302,
                           port=20242)
        self.fake.put("/etc/cloudflared/b.env", "TUNNEL_TOKEN=%s\n" % TOKEN2, 0o644)
        v = self.status()
        by = {t["unit"]: t for t in v["tunnels"]}
        self.assertEqual(by["cf-a.service"]["auth"], "token-unit-env")
        self.assertEqual(by["cf-b.service"]["auth"], "token-env-file")
        self.assertEqual(by["cf-b.service"]["metrics"]["source"], "flag")
        ids = [(f["id"], f.get("path", "")) for f in v["findings"]]
        self.assertIn(("token-unit-env", ""), ids)
        self.assertIn(("world-readable", "/etc/cloudflared/b.env"), ids)
        dumped = json.dumps(v)
        self.assertNotIn(TOKEN, dumped)
        self.assertNotIn(TOKEN2, dumped)

    def test_locally_managed_config_with_ingress(self):
        self.fake.install_pkg()
        self.fake.put("/etc/cloudflared/config.yml", (
            "tunnel: %s\ncredentials-file: /etc/cloudflared/%s.json\nmetrics: 127.0.0.1:20243\n"
            "ingress:\n  - hostname: router.example.com\n    service: https://localhost:443\n"
            "  - hostname: ssh.example.com\n    service: ssh://localhost:22\n"
            "  - hostname: app.example.com\n    service: http://192.0.2.10:8080\n"
            "  - hostname: admin.example.com\n    service: https://192.0.2.1\n    originRequest:\n"
            "      access:\n        required: true\n        teamName: example\n"
            "  - service: http_status:404\n") % (ZERO_TUNNEL, ZERO_TUNNEL))
        self.fake.put("/etc/cloudflared/%s.json" % ZERO_TUNNEL, '{"TunnelSecret": "x"}', 0o600)
        self.fake.put("/etc/cloudflared/old-tunnel.json", '{"TunnelSecret": "y"}', 0o600)
        self.fake.add_unit("cloudflared.service", "[Service]\nExecStart=/usr/bin/cloudflared --no-autoupdate "
                           "--config /etc/cloudflared/config.yml tunnel run\nRestart=always\n", pid=4400, port=20243)
        v = self.status()
        t = v["tunnels"][0]
        self.assertEqual((t["auth"], t["management"]), ("credentials", "local"))
        self.assertEqual(t["metrics"]["source"], "flag")
        risks = {r["hostname"]: (r["risk"], r["access"]) for r in t["ingress"]}
        self.assertEqual(risks["router.example.com"], ("dashboard", False))
        self.assertEqual(risks["ssh.example.com"], ("ssh", False))
        self.assertEqual(risks["app.example.com"], ("", False))
        self.assertEqual(risks["admin.example.com"], ("dashboard", True))
        ids = [f["id"] for f in v["findings"]]
        self.assertEqual(ids.count("ingress-dashboard"), 1)
        self.assertEqual(ids.count("ingress-ssh"), 1)
        self.assertIn("unreferenced", ids)
        self.assertNotIn("remote-ingress", ids)
        self.assertIn("TunnelSecret", self.fake.read("/etc/cloudflared/%s.json" % ZERO_TUNNEL))
        self.assertNotIn("TunnelSecret", json.dumps(v))

    def test_mini_yaml_matches_pyyaml_shape(self):
        text = ("tunnel: x\ningress:\n  - hostname: a.example.com\n    service: ssh://localhost:22\n"
                "    originRequest:\n      access:\n        required: true\n  - service: http_status:404\n")
        got = core._mini_yaml(text)
        self.assertEqual(got["ingress"][0]["hostname"], "a.example.com")
        self.assertTrue(got["ingress"][0]["originRequest"]["access"]["required"])
        self.assertEqual(got["ingress"][1]["service"], "http_status:404")

    def test_multiple_tunnels_and_quick_tunnel_process(self):
        self.fake.install_pkg()
        self.fake.add_unit("cloudflared-a.service", OWNER_UNIT, pid=5001, port=20241, started_ago=7200)
        self.fake.add_unit("cloudflared-b.service", OWNER_UNIT.replace("/token", "/token-b"), pid=5002,
                           port=20242, conns=2, started_ago=3600)
        argv = ["/usr/bin/cloudflared", "tunnel", "--url", "http://localhost:8080"]
        self.fake.put("/proc/5003/cmdline", "\0".join(argv) + "\0")
        self.fake.put("/proc/5003/comm", "cloudflared\n")
        self.fake.put("/proc/5003/cgroup", "0::/user.slice/user-1000.slice/session-2.scope\n")
        self.fake.metrics[20243] = metrics_text(4)
        v = self.status()
        by = {t["label"]: t for t in v["tunnels"]}
        self.assertEqual(by["cloudflared-a.service"]["metrics"]["address"], "127.0.0.1:20241")
        self.assertEqual(by["cloudflared-b.service"]["metrics"]["address"], "127.0.0.1:20242")
        self.assertEqual(by["cloudflared-b.service"]["state"], "degraded")
        # a cloudflared started outside systemd is listed, never inspected (M2)
        self.assertNotIn("cloudflared (pid 5003)", by)
        det = core.detect(self.fake)
        self.assertEqual([p["pid"] for p in det["foreign_processes"]], [5003])
        self.assertEqual(v["foreign_processes"][0]["pid"], 5003)

    def test_no_restart_and_hand_made_unit_name(self):
        self.fake.install_pkg()
        self.fake.add_unit("my-tunnel.service", "[Service]\nExecStart=/usr/local/bin/cloudflared tunnel run "
                           "--token-file /etc/cloudflared/token\n", pid=4500, port=20241)
        self.fake.units.pop("my-tunnel.service")["x"] = 1           # not listed by list-units: found by the scan
        self.fake.units["my-tunnel.service"] = {"active": "active", "sub": "running", "enabled": "enabled",
                                                "pid": 4500, "start": int(self.fake.t - 60), "inactive": 0,
                                                "nrestarts": 0}
        orig = self.fake.run

        def run(argv, **kw):
            if argv[:2] in (["systemctl", "list-units"], ["systemctl", "list-unit-files"]):
                return 0, "", ""
            return orig(argv, **kw)
        self.fake.run = run
        self.fake.put("/etc/cloudflared/token", TOKEN, 0o644)
        v = self.status()
        t = v["tunnels"][0]
        self.assertEqual(t["unit"], "my-tunnel.service")
        ids = [f["id"] for f in v["findings"]]
        self.assertIn("no-restart", ids)
        self.assertIn("world-readable", ids)
        plan = core.adopt_plan(core.detect(self.fake)["tunnels"][0])
        self.assertTrue(plan["ok"] and plan["needs_dropin"])

    def test_not_installed(self):
        v = self.status()
        self.assertEqual(v["summary"]["state"], "not-installed")
        self.assertTrue(v["setup"]["can_install_package"])
        self.assertFalse(v["setup"]["can_create_service"])
        self.assertEqual(v["tunnels"], [])

    def test_metrics_and_journal_parsers(self):
        m = core.parse_metrics(metrics_text(3, reg=7, version="2025.9.1"))
        self.assertEqual((m["connections"], m["registrations"], m["version"]), (3, 7, "2025.9.1"))
        self.assertEqual(len(m["locations"]), 3)
        j = core.parse_journal_events(
            "100.0 host cloudflared[1]: INF Registered tunnel connection connIndex=0 event=0 location=fra08\n"
            "101.0 host cloudflared[1]: INF Registered tunnel connection connIndex=1 event=0 location=ams01\n"
            "102.0 host cloudflared[1]: ERR Connection terminated error=\"timeout\" connIndex=1\n"
            "103.0 host cloudflared[1]: INF Registered tunnel connection connIndex=1 event=0 location=ams02\n")
        self.assertEqual((j["registrations"], j["connections"], j["errors"]), (3, 2, 0))
        self.assertEqual(j["notices"], {"edge-reconnect": 1}, "terminated, then registered again")
        self.assertEqual(j["locations"], ["fra08", "ams02"])
        self.assertEqual(core.metrics_url("localhost:20250"), "http://127.0.0.1:20250/metrics")
        self.assertEqual(core.metrics_url("192.0.2.5:20250"), "")
        self.assertTrue(core.metrics_exposed("0.0.0.0:20241"))


# ── journal classification (Recent errors / notices) ─────────────────────────

def jl(ts, text, pid=2887, unit="cloudflared"):
    """One journalctl -o short-unix line with cloudflared's own UTC time stamp."""
    iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))
    return "%.6f host %s[%d]: %s %s" % (ts, unit, pid, iso, text)


def boot_sequence(t0):
    """A router reboot: the old process stops gracefully, the new one starts
    before the WAN has DNS and fails, systemd restarts it 11 s later, it connects."""
    old, bad, good = 6216, 2010, 2887
    lines = [jl(t0, "INF Initiating graceful shutdown due to signal terminated ...", old)]
    lines += [jl(t0, "ERR Connection terminated connIndex=%d" % i, old) for i in range(4)]
    lines += [jl(t0, "ERR no more connections active and exiting", old),
              "%.6f host systemd[1]: Stopped cloudflared.service - Cloudflare Tunnel client." % t0]
    b = t0 + 33
    lines += [jl(b, "INF Starting tunnel tunnelID=%s" % ZERO_TUNNEL, bad),
              jl(b, 'ERR Failed to fetch features, default to disable error="lookup cfd-features.argotunnel.com on '
                    '127.0.0.1:53: no such host"', bad),
              jl(b, "WRN No ingress rules were defined in provided config (if any) nor from the cli, cloudflared "
                    "will return 503 for all incoming HTTP requests", bad)]
    for _ in range(3):
        lines += [jl(b, "ERR edge discovery: error looking up Cloudflare edge IPs: the DNS query failed "
                        'error="lookup _v2-origintunneld._tcp.argotunnel.com on 127.0.0.1:53: no such host" event=0',
                     bad),
                  jl(b, "ERR Please try the following things to diagnose this issue: event=0", bad),
                  jl(b, 'ERR   1. ensure that argotunnel.com is returning "origintunneld" service records. event=0',
                     bad),
                  jl(b, "ERR      Run your system's equivalent of: dig srv _origintunneld._tcp.argotunnel.com "
                        "event=0", bad),
                  jl(b, "ERR   2. ensure that your DNS resolver is not returning compressed SRV records. event=0",
                     bad),
                  jl(b, "ERR      See GitHub issue https://github.com/golang/go/issues/27546 event=0", bad),
                  jl(b, "ERR      For example, you could use Cloudflare's 1.1.1.1 as your resolver: event=0", bad),
                  jl(b, "ERR      https://developers.cloudflare.com/1.1.1.1/setting-up-1.1.1.1/ event=0", bad)]
    lines += [jl(b, 'ERR Initiating shutdown error="Could not lookup srv records on _v2-origintunneld._tcp.'
                    'argotunnel.com: lookup _v2-origintunneld._tcp.argotunnel.com on 127.0.0.1:53: no such host"',
                 bad),
              "%.6f host systemd[1]: Failed to start cloudflared.service - Cloudflare Tunnel client." % (b + 1)]
    g = t0 + 44
    lines += [jl(g, "INF Starting tunnel tunnelID=%s" % ZERO_TUNNEL, good),
              jl(g, "WRN No ingress rules were defined in provided config (if any) nor from the cli, cloudflared "
                    "will return 503 for all incoming HTTP requests", good)]
    lines += [jl(g + 1 + i, "INF Registered tunnel connection connIndex=%d connection=x event=0 ip=198.51.100.%d "
                            "location=fra0%d protocol=quic" % (i, i + 1, i + 1), good) for i in range(4)]
    lines.append(jl(g + 1, 'INF Updated to new configuration config="{\\"ingress\\":[]}" version=3', good))
    return lines


VISITOR = ['ERR  error="Incoming request ended abruptly: context canceled" connIndex=1 event=1 ingressRule=3 '
           'originService=http://192.168.1.20:8080',
           'ERR Request failed error="Incoming request ended abruptly: context canceled" connIndex=1 '
           'dest=https://private.example.com/secret-path?q=1 event=0 ip=198.51.100.23 type=http']
EDGE_ROTATE = ['WRN Serve tunnel error error="datagram manager error: Application error 0x0 (remote)" connIndex=2 '
               'event=0 ip=198.51.100.9',
               'WRN Connection terminated error="datagram manager error: Application error 0x0 (remote)" connIndex=2']


class JournalTests(Base):
    def classify(self, lines):
        return core.parse_journal_events("\n".join(lines) + "\n")

    def assert_private(self, obj):
        text = json.dumps(obj)
        for leak in ("private.example.com", "secret-path", "198.51.100", "192.168.1.20", "http://", "https://"):
            self.assertNotIn(leak, text)

    def test_visitor_cancellations_are_notices(self):
        t = self.fake.t - 3600
        j = self.classify([jl(t, VISITOR[0]), jl(t, VISITOR[1]), jl(t + 50, VISITOR[1])])
        self.assertEqual((j["notices"], j["errors"], j["last_errors"]), ({"visitor-cancel": 2}, 0, []))
        j = self.classify([jl(t, 'ERR  error="Error writing response header: stream 2265 canceled by remote with '
                                 'error code 0" connIndex=2 event=1 ingressRule=3')])
        self.assertEqual((j["notices"], j["errors"]), ({"visitor-cancel": 1}, 0))

    def test_edge_rotation_is_a_notice(self):
        t = self.fake.t - 3600
        j = self.classify([jl(t, EDGE_ROTATE[0]), jl(t + 1, EDGE_ROTATE[1])])
        self.assertEqual((j["notices"], j["errors"]), ({"edge-reconnect": 1}, 0), "no re-registration needed")

    def test_terminated_then_registered_again_is_a_notice(self):
        t = self.fake.t - 3600
        lost = jl(t, 'ERR Connection terminated error="timeout: no recent network activity" connIndex=3')
        back = jl(t + 40, "INF Registered tunnel connection connIndex=3 event=0 location=ams01 protocol=quic")
        j = self.classify([lost, back])
        self.assertEqual((j["notices"], j["errors"]), ({"edge-reconnect": 1}, 0))
        other = jl(t + 40, "INF Registered tunnel connection connIndex=1 event=0 location=ams01 protocol=quic")
        late = jl(t + 400, "INF Registered tunnel connection connIndex=3 event=0 location=ams01 protocol=quic")
        for lines in ([lost], [lost, other], [lost, late]):
            j = self.classify(lines)
            self.assertEqual((j["notices"], j["errors"]), ({}, 1), lines)
            self.assertIn("dropped", j["unexplained"][0]["summary"])

    def test_boot_sequence_is_notices_only(self):
        lines = boot_sequence(self.fake.t - 7200)
        j = self.classify(lines)
        self.assertEqual(j["errors"], 0, j["unexplained"])
        self.assertEqual(j["notices"], {"service-stop": 1, "startup-dns": 1, "remote-config": 1})
        self.assertEqual((j["connections"], j["registrations"]), (4, 4))
        self.assert_private(j)
        names = [n["label"] for n in core.notice_list(j["notices"])]
        self.assertEqual(names, ["start-up DNS failure", "service stop", "start-up config notice"])

    def test_dns_failure_without_a_start_within_60s_is_an_error(self):
        t0 = self.fake.t - 7200
        lines = [l for l in boot_sequence(t0) if "connIndex=" not in l or "Registered" not in l]
        lines.append(jl(t0 + 33 + 61, "INF Registered tunnel connection connIndex=0 event=0 protocol=quic"))
        j = self.classify(lines)
        self.assertGreater(j["errors"], 0)
        self.assertTrue(all("DNS" in u["summary"] or "ingress" in u["summary"] for u in j["unexplained"]))
        self.assertNotIn("startup-dns", j["notices"])
        self.assert_private(j)

    def test_graceful_stop_is_a_notice_but_a_crash_is_not(self):
        t = self.fake.t - 600
        j = self.classify([jl(t, "INF Initiating graceful shutdown due to signal terminated ..."),
                           jl(t + 1, "ERR Connection terminated connIndex=0"),
                           jl(t + 1, "ERR Connection terminated connIndex=1"),
                           jl(t + 1, "ERR no more connections active and exiting")])
        self.assertEqual((j["notices"], j["errors"]), ({"service-stop": 1}, 0))
        j = self.classify([jl(t + 1, "ERR no more connections active and exiting")])
        self.assertEqual(j["errors"], 1)

    def test_unexplained_lines_are_plain_and_private(self):
        t = self.fake.t - 600
        req = ('ERR Request failed error="Unable to reach the origin service. The service may be down or it may not '
               'be responding to traffic from cloudflared: dial tcp 192.168.1.20:8123: connect: connection refused" '
               'connIndex=3 dest=https://private.example.com/secret-path event=0 ip=198.51.100.23 type=http')
        det = ('ERR  error="Unable to reach the origin service. The service may be down or it may not be responding '
               'to traffic from cloudflared: dial tcp 192.168.1.20:8123: connect: connection refused" connIndex=3 '
               'event=1 ingressRule=0 originService=http://192.168.1.20:8123')
        v6 = 'WRN Failed to serve tunnel error="dial udp [2001:db8::7]:7844: i/o timeout" ip=2001:db8::7'
        j = self.classify([jl(t, req), jl(t, det), jl(t + 5, v6), jl(t + 9, "ERR something new happened " + TOKEN)])
        self.assertEqual(j["errors"], 3, "the request's two lines are one error")
        self.assertIn("could not reach the local service", j["unexplained"][0]["summary"])
        self.assertIn("[ip]", j["unexplained"][0]["text"])
        self.assertIn("edge", j["unexplained"][1]["summary"])
        self.assertEqual(j["unexplained"][2]["summary"], "cloudflared logged an error.")
        self.assert_private(j)
        self.assertNotIn(TOKEN, json.dumps(j))
        self.assertNotIn("2001:db8", json.dumps(j))

    def test_older_helper_lines_classified_by_the_worker(self):
        """A 0.1.3 helper sends its last 5 raw ERR lines without the journal prefix."""
        t0 = self.fake.t - 7200
        raw = [l.split(": ", 1)[1] for l in boot_sequence(t0) if "cloudflared[" in l and " ERR " in l][-3:]
        raw += [l.split(": ", 1)[1] for l in (jl(t0 + 3000, EDGE_ROTATE[1]), jl(t0 + 3100, VISITOR[1]))]
        t = {"journal": {"registrations": 4, "errors": 30, "connections": 4, "last_errors": raw},
             "started_at": t0 + 44, "active_state": "active"}
        r = main.journal_review(t, 4)
        self.assertEqual((r["notices"], r["unexplained"]),
                         ({"startup-dns": 1, "edge-reconnect": 1, "visitor-cancel": 1}, []))
        r = main.journal_review(dict(t, started_at=t0 + 200), 4)       # no start within 60 s
        self.assertTrue(r["unexplained"] and all("DNS" in u["summary"] for u in r["unexplained"]))
        self.assert_private(r)
        r = main.journal_review(dict(t, active_state="failed"), 0)
        self.assertNotIn("startup-dns", r["notices"])

    def test_status_view_and_alerts_use_only_unexplained_lines(self):
        self.owner_setup()
        now = self.fake.t
        harmless = boot_sequence(now - 7200) + [jl(now - 600, VISITOR[1]), jl(now - 500, EDGE_ROTATE[1])]
        self.fake.journal["cloudflared.service"] = "\n".join(harmless) + "\n"
        real = core.detect
        with mock.patch.object(core, "detect", lambda s, privileged=False: real(s, True)):
            t = self.status(now=now)["tunnels"][0]
            self.assertTrue(t["journal_read"])
            self.assertEqual(t["journal_errors"], [])
            self.assertEqual([(n["kind"], n["count"]) for n in t["journal_notices"]],
                             [("visitor-cancel", 1), ("edge-reconnect", 1), ("startup-dns", 1),
                              ("service-stop", 1), ("remote-config", 1)])
            self.assert_private(t["journal_notices"])
            self.fake.metrics[20241] = metrics_text(2)
            cfg = {"alert_external": True}
            main.build_incidents(cfg, now=now)
            inc = main.build_incidents(cfg, now=now + 700)["incidents"]
            self.assertEqual([i["key"] for i in inc], ["tunnel-degraded:cloudflared.service"])
            self.assertNotIn("Last unexplained", inc[0]["detail"])
            self.fake.journal["cloudflared.service"] += jl(now - 60, 'ERR Request failed error="Unable to reach '
                                                                     'the origin service" dest=https://x.example.com/'
                                                                     ' ip=198.51.100.1') + "\n"
            inc = main.build_incidents(cfg, now=now + 800)["incidents"]
            self.assertIn("Last unexplained log line: Cloudflare could not reach the local service", inc[0]["detail"])
            self.assertNotIn("x.example.com", inc[0]["detail"])
        self.assertFalse(self.status(now=now)["tunnels"][0]["journal_read"], "unprivileged: no journal row")


# ── secrets ─────────────────────────────────────────────────────────────────

class TokenTests(Base):
    def test_validate_token(self):
        self.assertEqual(core.validate_token(TOKEN), (TOKEN, ""))
        self.assertEqual(core.validate_token("sudo cloudflared service install " + TOKEN)[0], TOKEN)
        for bad in ("", "hello", "eyJhbGciOiJIUzI1NiJ9" * 3, "a b;rm -rf /", "x" * 5000):
            tok, why = core.validate_token(bad)
            self.assertEqual(tok, "")
            self.assertTrue(why)
            self.assertNotIn(bad[:30] if len(bad) > 8 else "\0", why)

    def test_redact(self):
        self.assertNotIn(TOKEN, core.redact("ExecStart=cloudflared tunnel run --token " + TOKEN))
        self.assertEqual(core.redact("secret abcdefgh here", ["abcdefgh"]), "secret [token] here")

    def test_token_never_leaks_through_create_service(self):
        self.fake.install_pkg()
        out = []
        with mock.patch("sys.stderr") as err, mock.patch("sys.stdout") as so:
            job = self.job("create-service", {"token": TOKEN})
            out = [str(c) for c in err.mock_calls + so.mock_calls]
        self.assertEqual(job["state"], "ok", job)
        self.assertEqual(self.fake.read(core.TOKEN_FILE).strip(), TOKEN)
        self.assertEqual(oct(os.stat(self.fake.p(core.TOKEN_FILE)).st_mode & 0o777), "0o600")
        unit = self.fake.read("/etc/systemd/system/cloudflared.service")
        everything = [json.dumps(self.fake.calls), json.dumps(job), unit, "\n".join(out)]
        for d in self.fake.listdir(core.JOBS_DIR):
            everything.append(self.fake.read(core.JOBS_DIR + "/" + d) or "")
        everything.append(json.dumps(self.status()))
        for blob in everything:
            self.assertNotIn(TOKEN, blob)
            self.assertNotIn(TOKEN[20:60], blob)
        self.assertFalse([f for f in self.fake.listdir(core.JOBS_DIR) if f.endswith(".req")], "request file removed")


# ── install / service creation / uninstall ──────────────────────────────────

class InstallTests(Base):
    def test_install_package_from_signed_repo(self):
        self.fake.candidate = "2025.9.1"
        job = self.job("install-package", {})
        self.assertEqual(job["state"], "ok", job)
        self.assertEqual(self.fake.read(core.REPO_LIST), core.REPO_LINE)
        self.assertIn("signed-by=/usr/share/keyrings/cloudflare-public-v2.gpg", core.REPO_LINE)
        self.assertTrue(self.fake.isfile(core.KEYRING))
        self.assertIn(["apt-get", "install", "-y", "--no-install-recommends", "cloudflared"], self.fake.calls)
        self.assertEqual(self.status()["summary"]["state"], "not-configured")

    def test_install_refuses_unknown_key(self):
        self.fake.gpg_keys = ["0" * 40]
        job = self.job("install-package", {})
        self.assertEqual(job["state"], "failed")
        self.assertIn("instead of exactly Cloudflare's pinned key", job["error"])
        self.assertFalse(self.fake.isfile(core.REPO_LIST) or self.fake.isfile(core.KEYRING))

    def test_install_refuses_appended_key_m1(self):
        """M1 (review poc5): the real key with another key appended -> refused, nothing written."""
        self.fake.gpg_keys = [core.KEY_FPRS[0], "FC3652D6A133BB88CABFCE0BB9A28EDA3E324870"]
        job = self.job("install-package", {})
        self.assertEqual(job["state"], "failed")
        self.assertIn("holds 2 key(s)", job["error"])
        self.assertFalse(self.fake.isfile(core.REPO_LIST) or self.fake.isfile(core.KEYRING))

    def test_keyring_is_the_exported_pinned_key_only(self):
        self.fake.candidate = "2025.9.1"
        self.assertEqual(self.job("install-package", {})["state"], "ok")
        self.assertEqual(self.fake.read(core.KEYRING), "exported:" + core.KEY_FPRS[0])
        exports = [c for c in self.fake.calls if c[0] == "gpg" and "--export" in c]
        self.assertEqual(len(exports), 1)
        self.assertEqual(exports[0][-1], core.KEY_FPRS[0])

    def test_create_service_connects(self):
        self.fake.install_pkg()
        job = self.job("create-service", {"token": TOKEN})
        self.assertEqual(job["state"], "ok", job)
        unit = self.fake.read("/etc/systemd/system/cloudflared.service")
        self.assertIn(core.UNIT_MARKER, unit)
        self.assertIn("LoadCredential=token:/etc/cloudflared/token", unit)
        self.assertIn("run --token-file %d/token", unit)
        for line in ("DynamicUser=yes", "NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes",
                     "PrivateDevices=yes", "CapabilityBoundingSet=\n", "SystemCallFilter=@system-service",
                     "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK"):
            self.assertIn(line, unit, "M3 hardening: %s" % line)
        self.assertNotIn("User=root", unit)
        self.assertIn("--metrics 127.0.0.1:20241", unit)
        v = self.status()
        t = v["tunnels"][0]
        self.assertEqual((t["ownership"], t["state"], t["connections"]), ("plugin", "connected", 4))
        self.assertTrue(t["can"]["uninstall"] and t["can"]["restart"])

    def test_create_service_env_file_without_token_file_flag(self):
        self.fake.install_pkg()
        self.fake.token_file_flag = False
        job = self.job("create-service", {"token": TOKEN})
        self.assertEqual(job["state"], "ok", job)
        unit = self.fake.read("/etc/systemd/system/cloudflared.service")
        self.assertIn("ExecStart=/bin/sh -c 'TUNNEL_TOKEN=$$(cat %d/token) exec /usr/bin/cloudflared", unit)
        self.assertIn("DynamicUser=yes", unit)
        self.assertNotIn(TOKEN, unit)
        self.assertEqual(self.fake.read(core.TOKEN_FILE), TOKEN + "\n")
        t = self.status()["tunnels"][0]
        self.assertEqual((t["auth"], t["token_file"], t["ownership"]), ("token-file", core.TOKEN_FILE, "plugin"))

    def test_fake_token_fails_cleanly_with_reason(self):
        self.fake.install_pkg()
        self.fake.on_start = lambda unit: metrics_text(0)
        self.fake.journal["cloudflared.service"] = (
            '2025-01-01T00:00:00Z ERR Register tunnel error from server side error="Unauthorized: Invalid tunnel '
            'secret" connIndex=0\n')
        t0 = self.fake.t
        job = self.job("create-service", {"token": TOKEN})
        self.assertEqual(job["state"], "failed")
        self.assertIn("Cloudflare rejected the token", job["error"])
        self.assertIn('(cloudflared: "Unauthorized: Invalid tunnel secret")', job["error"])
        self.assertLess(self.fake.t - t0, 15, "a rejected token stops the wait early")
        self.assertEqual(self.fake.units["cloudflared.service"]["active"], "inactive")
        self.assertEqual(self.fake.units["cloudflared.service"]["enabled"], "disabled")
        self.assertTrue(any("Stopped and disabled" in s["msg"] for s in job["steps"]))
        self.assertNotIn(TOKEN, json.dumps(job))
        v = self.status()
        self.assertEqual(v["tunnels"][0]["state"], "stopped")
        self.assertTrue(v["setup"]["can_set_token"])

    def test_unreachable_edge_reason(self):
        self.fake.install_pkg()
        self.fake.on_start = lambda unit: None
        self.fake.journal["cloudflared.service"] = "ERR Failed to dial a quic connection error=\"timeout\"\n"
        job = self.job("create-service", {"token": TOKEN})
        self.assertIn("could not reach Cloudflare's edge", job["error"])

    def test_create_refused_next_to_existing_tunnel(self):
        self.owner_setup()
        unit_before = self.fake.read("/etc/systemd/system/cloudflared.service")
        tok_before = self.fake.read(core.TOKEN_FILE)
        r = self.helper.handle({"auth": "k", "verb": "create-service", "args": {"token": TOKEN2}}, "k")
        self.assertTrue(r["ok"])
        job = json.loads(self.fake.read("%s/%s.json" % (core.JOBS_DIR, r["job"])))
        self.assertEqual(job["state"], "failed")
        self.assertIn("managed outside the plugin", job["error"])
        self.assertEqual(self.fake.read("/etc/systemd/system/cloudflared.service"), unit_before)
        self.assertEqual(self.fake.read(core.TOKEN_FILE), tok_before)

    def test_set_token_reverts_on_failure(self):
        self.fake.install_pkg()
        self.assertEqual(self.job("create-service", {"token": TOKEN})["state"], "ok")
        self.fake.on_start = lambda unit: metrics_text(0)
        job = self.job("set-token", {"token": TOKEN2})
        self.assertEqual(job["state"], "failed")
        self.assertEqual(self.fake.read(core.TOKEN_FILE).strip(), TOKEN)
        self.assertNotIn(TOKEN2, json.dumps(job))
        self.assertNotIn(TOKEN, json.dumps(job))
        self.assertEqual(self.fake.units["cloudflared.service"]["active"], "active", "was running: restarted")
        # a tunnel that was stopped (its token failed before) stays stopped and disabled
        self.fake.units["cloudflared.service"].update(active="inactive", sub="dead", pid=0, enabled="disabled")
        job = self.job("set-token", {"token": TOKEN2})
        self.assertEqual(job["state"], "failed")
        self.assertEqual((self.fake.units["cloudflared.service"]["active"],
                          self.fake.units["cloudflared.service"]["enabled"]), ("inactive", "disabled"))

    def test_uninstall_keep_or_remove_token(self):
        self.fake.install_pkg()
        self.job("create-service", {"token": TOKEN})
        job = self.job("uninstall", {"remove_token": False})
        self.assertEqual(job["state"], "ok", job)
        self.assertFalse(self.fake.isfile("/etc/systemd/system/cloudflared.service"))
        self.assertTrue(self.fake.isfile(core.TOKEN_FILE))
        self.assertEqual(self.fake.units["cloudflared.service"]["active"], "inactive")
        self.fake.units.pop("cloudflared.service")
        self.job("create-service", {"token": TOKEN})
        job = self.job("uninstall", {"remove_token": True, "remove_package": True})
        self.assertEqual(job["state"], "ok", job)
        self.assertFalse(self.fake.isfile(core.TOKEN_FILE))
        self.assertIsNone(self.fake.pkg)

    def test_uninstall_refuses_external(self):
        self.owner_setup()
        job = self.job("uninstall", {"remove_token": True})
        self.assertEqual(job["state"], "failed")
        self.assertTrue(self.fake.isfile(core.TOKEN_FILE))
        self.assertTrue(self.fake.isfile("/etc/systemd/system/cloudflared.service"))
        self.assertFalse([c for c in self.fake.calls if c[:2] in (["systemctl", "disable"], ["systemctl", "stop"])])


# ── adopt ───────────────────────────────────────────────────────────────────

class AdoptTests(Base):
    def snapshot(self):
        out = {}
        for d in ("/etc/systemd/system", "/etc/systemd/system/cloudflared.service.d", "/etc/cloudflared"):
            for f in self.fake.listdir(d):
                if self.fake.isfile(d + "/" + f):
                    out[d + "/" + f] = self.fake.read(d + "/" + f)
        return out

    def test_adopt_without_dropin_changes_no_unit_file(self):
        self.owner_setup()
        before = self.snapshot()
        t = core.detect(self.fake)["tunnels"][0]
        plan = core.adopt_plan(t)
        self.assertTrue(plan["ok"])
        self.assertFalse(plan["needs_dropin"])
        job = self.job("adopt", {"unit": "cloudflared.service", "plan_hash": plan["plan_hash"]})
        self.assertEqual(job["state"], "ok", job)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse([c for c in self.fake.calls if c[0] == "systemctl" and c[1] in ("restart", "stop", "start")])
        v = self.status()
        self.assertEqual(v["tunnels"][0]["ownership"], "adopted")
        self.assertTrue(v["tunnels"][0]["can"]["restart"])
        backup = json.loads(self.fake.read(core.ADOPT_RECORD))["units"]["cloudflared.service"]["backup"]
        self.assertEqual(len(self.fake.listdir(backup)), 2)
        rel = self.job("release", {"unit": "cloudflared.service"})
        self.assertEqual(rel["state"], "ok")
        self.assertEqual(self.status()["tunnels"][0]["ownership"], "external")

    def test_adopt_with_dropin_and_auto_revert(self):
        self.owner_setup(restart=False)
        t = core.detect(self.fake)["tunnels"][0]
        plan = core.adopt_plan(t)
        self.assertTrue(plan["needs_dropin"])
        dropin = "/etc/systemd/system/cloudflared.service.d/" + core.DROPIN_NAME
        # the tunnel drops while adopting -> everything undone
        orig = self.fake.run

        def run(argv, **kw):
            r = orig(argv, **kw)
            if argv[:2] == ["systemctl", "daemon-reload"] and self.fake.isfile(dropin):
                self.fake.metrics[20241] = metrics_text(0)
            return r
        self.fake.run = run
        job = self.job("adopt", {"unit": "cloudflared.service", "plan_hash": plan["plan_hash"]})
        self.assertEqual(job["state"], "failed", job)
        self.assertIn("undone", job["error"])
        self.assertFalse(self.fake.isfile(dropin))
        self.assertEqual(core.load_adoptions(self.fake), {})
        # and a good run writes the drop-in, without restarting the tunnel
        self.fake.run = orig
        self.fake.metrics[20241] = metrics_text(4)
        job = self.job("adopt", {"unit": "cloudflared.service", "plan_hash": plan["plan_hash"]})
        self.assertEqual(job["state"], "ok", job)
        self.assertIn("Restart=on-failure", self.fake.read(dropin))
        self.assertFalse([c for c in self.fake.calls if c[0] == "systemctl" and c[1] in ("restart", "stop")])
        self.job("release", {"unit": "cloudflared.service"})
        self.assertFalse(self.fake.isfile(dropin))

    def test_adopt_refuses_stale_preview(self):
        self.owner_setup()
        r = self.helper.handle({"auth": "k", "verb": "adopt", "args": {"unit": "cloudflared.service",
                                                                       "plan_hash": "0" * 32}}, "k")
        self.assertFalse(r["ok"])
        self.assertIn("changed since the preview", r["error"])

    def test_restart_and_update_only_for_managed(self):
        self.owner_setup()
        self.assertEqual(self.job("restart", {"unit": "cloudflared.service"})["state"], "failed")
        self.fake.candidate = "2025.10.0"
        job = self.job("update", {})
        self.assertEqual(job["state"], "failed")
        self.assertIn("managed outside the plugin", job["error"])
        self.assertEqual(self.fake.pkg, "2025.9.1")

    def test_update_rolls_back_when_tunnel_does_not_reconnect(self):
        self.fake.install_pkg("2025.9.1")
        self.job("create-service", {"token": TOKEN})
        self.fake.candidate = "2025.10.0"
        self.fake.on_start = lambda unit: metrics_text(0) if self.fake.pkg == "2025.10.0" else metrics_text(4)
        job = self.job("update", {})
        self.assertEqual(job["state"], "failed")
        self.assertIn("Rolled back to cloudflared 2025.9.1", job["error"])
        self.assertEqual(self.fake.pkg, "2025.9.1")
        self.fake.on_start = None
        job = self.job("update", {})
        self.assertEqual((job["state"], self.fake.pkg), ("ok", "2025.10.0"))


# ── alerts ──────────────────────────────────────────────────────────────────

class AlertTests(Base):
    def managed(self, conns=4):
        self.fake.install_pkg()
        self.fake.on_start = lambda unit: metrics_text(conns)
        self.assertEqual(self.job("create-service", {"token": TOKEN})["state"], "ok" if conns else "failed")

    def incidents(self, cfg=None):
        return [i["key"] for i in main.build_incidents(cfg or {}, now=self.fake.t)["incidents"]]

    def test_down_is_debounced(self):
        self.managed()
        self.assertEqual(self.incidents(), [])
        self.fake.metrics[20241] = metrics_text(0)
        self.assertEqual(self.incidents(), [])
        self.fake.t += 60
        self.assertEqual(self.incidents(), [])
        self.fake.t += 70
        self.assertEqual(self.incidents(), ["tunnel-down:cloudflared.service"])
        self.fake.metrics[20241] = metrics_text(4)
        self.assertEqual(self.incidents(), [])

    def test_stopped_service_counts_from_systemd(self):
        self.managed()
        self.fake.units["cloudflared.service"].update(active="failed", sub="failed", pid=0,
                                                      inactive=int(self.fake.t - 300))
        self.assertEqual(self.incidents(), ["tunnel-down:cloudflared.service"])
        inc = main.build_incidents({}, now=self.fake.t)["incidents"][0]
        self.assertEqual(inc["severity"], "critical")

    def test_degraded_after_ten_minutes(self):
        self.managed()
        self.fake.metrics[20241] = metrics_text(2)
        self.assertEqual(self.incidents(), [])
        self.fake.t += 590
        self.assertEqual(self.incidents(), [])
        self.fake.t += 20
        self.assertEqual(self.incidents(), ["tunnel-degraded:cloudflared.service"])

    def test_external_tunnel_alerts_only_when_enabled(self):
        self.owner_setup()
        self.fake.metrics[20241] = metrics_text(0)
        self.incidents()
        self.fake.t += 200
        self.assertEqual(self.incidents(), [])
        self.assertEqual(self.incidents({"alert_external": True}), ["tunnel-down:cloudflared.service"])

    def test_update_reminder_at_most_weekly(self):
        self.owner_setup()
        self.fake.candidate = "2025.10.0"
        self.assertEqual(self.incidents(), ["update-available"])
        self.fake.t += 3600
        self.assertEqual(self.incidents(), ["update-available"], "stays open while the update is pending")
        self.fake.pkg = "2025.10.0"
        self.assertEqual(self.incidents(), [])
        self.fake.candidate = "2025.11.0"
        self.fake.t += 86400
        self.assertEqual(self.incidents(), [], "a new version within the week stays quiet")
        self.fake.t += 6 * 86400
        self.assertEqual(self.incidents(), ["update-available"])

    def test_declared_alert_types_cover_the_keys(self):
        with open(os.path.join(PLUGIN, "plugin.json")) as f:
            types = {t["type"]: t for t in json.load(f)["alert_types"]}
        self.assertEqual(types["tunnel-down"].get("default", "push"), "push")
        self.assertEqual(types["tunnel-degraded"]["default"], "dashboard")
        self.assertEqual(types["update-available"]["default"], "dashboard")


# ── the security review's findings (H1, M1-M3, L1-L5) ───────────────────────

class ReviewFixTests(Base):
    def test_m2_foreign_process_is_never_inspected(self):
        """review poc2: a process named cloudflared (any user) with --config / --token-file of its choosing."""
        self.owner_setup()
        self.fake.put("/root/secret.yml", "tunnel: ROOT-ONLY-VALUE\ningress:\n  - hostname: x\n    service: y\n", 0o600)
        self.fake.put("/root/.ssh/id_ed25519", "k", 0o600)
        argv = ["/tmp/cloudflared", "tunnel", "--config", "/root/secret.yml", "--metrics", "127.0.0.1:20242",
                "run", "--token-file", "/root/.ssh/id_ed25519"]
        self.fake.put("/proc/6000/cmdline", "\0".join(argv) + "\0")
        self.fake.put("/proc/6000/comm", "cloudflared\n")
        self.fake.put("/proc/6000/status", "Uid:\t1001\t1001\t1001\t1001\n")
        self.fake.metrics[20242] = metrics_text(4)
        self.fake.metric_uid[20242] = 1001
        det = core.detect(self.fake, privileged=True)
        dumped = json.dumps(det)
        self.assertNotIn("ROOT-ONLY-VALUE", dumped)
        self.assertNotIn("id_ed25519", dumped)
        self.assertNotIn("/root", dumped)
        self.assertEqual(det["foreign_processes"], [{"pid": 6000, "uid": 1001, "unit": "", "quick": False}])
        self.assertEqual([t["unit"] for t in det["tunnels"]], ["cloudflared.service"])
        # and it never blocks install/update of the plugin's own tunnel
        v = self.status()
        self.assertEqual(v["setup"]["blocked_reason"].count("pid"), 0)

    def test_n4_paths_never_from_a_process_argv(self):
        """re-review N4: a root-owned unit running a wrapper; its (non-root) MainPID execs itself with any argv."""
        self.fake.install_pkg()
        self.fake.put("/home/user/.bashrc", "tunnel: FROM-ARGV\n", 0o600)
        self.fake.add_unit("wrap.service", "[Service]\nUser=nobody\nExecStart=/usr/local/bin/start-tunnel\n", pid=7300,
                           port=None, argv=["/usr/bin/cloudflared", "tunnel", "--config",
                                            "/etc/cloudflared/../../home/user/.bashrc", "--token-file",
                                            "/home/user/.bashrc", "run"])
        det = core.detect(self.fake, privileged=True)
        t = [x for x in det["tunnels"] if x["unit"] == "wrap.service"][0]
        self.assertEqual((t["config"], t["token_file"]), ("", ""))
        self.assertNotIn("FROM-ARGV", json.dumps(det))
        self.assertNotIn("/home/user", json.dumps(det))

    def test_n4_safe_read_normalizes(self):
        self.fake.put("/home/user/.bashrc", "tunnel: x\n", 0o666)
        for bad in ("/etc/cloudflared/../../home/user/.bashrc", "/etc/cloudflared/./x.yml", "etc/cloudflared/x.yml",
                    "/etc/cloudflared//x.yml"):
            text, why = self.fake.safe_read(bad, require_root=True)
            self.assertIsNone(text, bad)
            self.assertEqual(why, "not a normalized absolute path", bad)
        # a symlinked directory below /etc/cloudflared does not count as "inside"
        os.symlink(self.fake.p("/home/user"), self.fake.p("/etc/cloudflared/sub"))
        text, why = self.fake.safe_read("/etc/cloudflared/sub/.bashrc", require_root=True)
        self.assertIsNone(text)
        self.assertIn("not a root-owned file outside", why)

    def test_n4_foreign_quick_tunnel_is_a_warning(self):
        for pid_, uid_, argv in ((6100, 1000, ["/tmp/cloudflared", "tunnel", "--url", "http://localhost:8080"]),
                                 (6101, 0, ["/usr/bin/cloudflared", "tunnel", "--url", "http://localhost:9"]),
                                 (6102, 1000, ["/usr/bin/cloudflared", "tunnel", "run"])):
            self.fake.put("/proc/%d/cmdline" % pid_, "\0".join(argv) + "\0")
            self.fake.put("/proc/%d/comm" % pid_, "cloudflared\n")
            self.fake.put("/proc/%d/status" % pid_, "Uid:\t%d\t%d\t%d\t%d\n" % (uid_, uid_, uid_, uid_))
        v = self.status()
        sev = {f["pid"]: f["severity"] for f in v["findings"] if f["id"] == "foreign-process"}
        self.assertEqual(sev, {6100: "warning", 6101: "info", 6102: "info"})
        self.assertNotIn("localhost:8080", json.dumps(v), "flag names only, never values")

    def test_m2_fifo_symlink_and_foreign_config_refused(self):
        """review poc3: a FIFO as --config never blocks; symlinks and writable files outside /etc/cloudflared are refused."""
        self.fake.install_pkg()
        os.mkfifo(self.fake.p("/etc/cloudflared/fifo.yml"))
        os.symlink("/etc/shadow", self.fake.p("/etc/cloudflared/link.yml"))
        self.fake.put("/opt/cfg.yml", "tunnel: x\n", 0o666)
        for i, cfg in enumerate(("/etc/cloudflared/fifo.yml", "/etc/cloudflared/link.yml", "/opt/cfg.yml")):
            self.fake.add_unit("cf%d.service" % i, "[Service]\nExecStart=/usr/bin/cloudflared --config %s tunnel run\n"
                               % cfg, pid=7100 + i, port=None)
        t0 = time.time()
        det = core.detect(self.fake)
        self.assertLess(time.time() - t0, 5)
        why = {t["unit"]: (t["config_info"] or {}).get("reason", "") for t in det["tunnels"]}
        self.assertEqual(why["cf0.service"], "not a regular file")
        self.assertIn("cannot open", why["cf1.service"])
        self.assertIn("not a root-owned file", why["cf2.service"])

    def test_m2_yaml_alias_bomb_and_oversize_refused(self):
        bomb = "a: &a [x,x,x,x,x,x,x,x,x]\n" + "".join(
            "%s: &%s [*%s,*%s,*%s,*%s,*%s,*%s,*%s,*%s,*%s]\n" % ((chr(98 + i), chr(98 + i)) + (chr(97 + i),) * 9)
            for i in range(8)) + "ingress:\n  - service: *i\n"
        t0 = time.time()
        got = core.parse_config_yaml(bomb)
        self.assertLess(time.time() - t0, 3)
        self.assertLess(len(json.dumps(got)), 5000)
        self.assertTrue(got.get("unreadable") or all(len(r["service"]) <= 512 for r in got["ingress"]))
        self.assertTrue(core.parse_config_yaml("x" * (core.SAFE_READ_MAX + 1)).get("unreadable"))
        self.fake.put("/etc/cloudflared/big.yml", "#" * (core.SAFE_READ_MAX + 10))
        self.assertEqual(self.fake.safe_read("/etc/cloudflared/big.yml")[0], None)
        r = core.parse_config_yaml("ingress:\n  - hostname: [1, 2]\n    service: {a: b}\n  - hostname: " + "h" * 400
                                   + "\n    service: http://localhost\n")
        self.assertEqual(r["ingress"][0]["hostname"], "")
        self.assertEqual(len(r["ingress"][1]["hostname"]), 253)

    def test_m2_untrusted_unit_ignored(self):
        self.fake.install_pkg()
        self.fake.add_unit("evil.service", "[Service]\nExecStart=/usr/bin/cloudflared --config /root/x.yml tunnel run\n",
                           pid=7200, port=None)
        os.chmod(self.fake.p("/etc/systemd/system/evil.service"), 0o666)
        det = core.detect(self.fake)
        self.assertEqual(det["tunnels"], [])
        self.assertEqual(det["untrusted_units"], ["evil.service"])

    def test_m2_metrics_only_from_the_tunnels_own_listener(self):
        self.owner_setup()
        self.fake.metric_uid[20241] = 1000          # someone else holds 20241 with fake numbers
        t = self.status()["tunnels"][0]
        self.assertEqual(t["metrics"]["address"], "")
        self.assertIsNone(t["connections"])
        self.assertEqual(t["state"], "unknown")

    def test_h1_only_root_and_the_plugin_account(self):
        req = {"auth": "k", "verb": "ping"}
        self.assertTrue(self.helper.handle(req, "k", peer_uid=0)["ok"])
        self.assertTrue(self.helper.handle(req, "k", peer_uid=4321)["ok"])
        r = self.helper.handle(req, "k", peer_uid=65534)
        self.assertFalse(r["ok"])
        self.assertIn("not the cloudflared plugin's account", r["error"])
        self.assertFalse(self.helper.handle(req, "wrong", peer_uid=4321)["ok"], "the key stays a second factor")
        self.fake.account = None
        self.assertFalse(self.helper.handle(req, "k", peer_uid=4321)["ok"], "account gone: root only")

    def test_h1_serve_refuses_a_foreign_peer_before_reading(self):
        a, b = socket.socketpair()
        try:
            t0 = time.time()
            with mock.patch.object(core.System, "plugin_account", return_value=None), \
                    mock.patch("sys.stderr"):
                core.serve(fd=a.fileno())
            self.assertLess(time.time() - t0, 2, "no 5 s wait for a request it never reads")
            ans = json.loads(b.recv(65536).decode())
            self.assertFalse(ans["ok"])
            self.assertIs(ans["auth"], False)
        finally:
            a.close()
            b.close()

    def test_l1_non_ascii_auth_does_not_crash(self):
        r = self.helper.handle({"auth": "\u00fc" * 8, "verb": "ping"}, "k", peer_uid=0)
        self.assertFalse(r["ok"])
        self.assertFalse(self.helper.handle({"auth": ["x"], "verb": "ping"}, "k", peer_uid=0)["ok"])

    def test_l2_job_limits_and_job_file_access(self):
        self.fake.install_pkg()
        self.job("create-service", {"token": TOKEN})
        run = [c for c in self.fake.calls if c[0] == "systemd-run"][0]
        self.assertIn("--property=RuntimeMaxSec=1800", run)
        self.assertIn("--property=MemoryMax=512M", run)
        self.assertEqual(run[run.index("/usr/bin/python3") + 1], "-I")
        jf = [f for f in self.fake.listdir(core.JOBS_DIR) if f.endswith(".json")][0]
        self.assertEqual(oct(os.stat(self.fake.p(core.JOBS_DIR + "/" + jf)).st_mode & 0o777), "0o640")
        self.assertIn((core.JOBS_DIR + "/" + jf, -1, 4321), self.fake.chowns)

    def test_l2_stale_request_file_removed(self):
        self.fake.makedirs(core.JOBS_DIR)
        self.fake.put(core.JOBS_DIR + "/1-deadbeef.req", json.dumps({"verb": "x", "args": {"token": TOKEN}}), 0o600)
        old = time.time() - 3600
        os.utime(self.fake.p(core.JOBS_DIR + "/1-deadbeef.req"), (old, old))
        self.fake.install_pkg()
        self.job("install-package", {})
        self.assertFalse(self.fake.lstat(core.JOBS_DIR + "/1-deadbeef.req"))

    def test_l2_rollback_failure_is_reported(self):
        self.fake.install_pkg("2025.9.1")
        self.job("create-service", {"token": TOKEN})
        self.fake.candidate = "2025.10.0"
        self.fake.downgrade_fails = True
        self.fake.on_start = lambda unit: metrics_text(0)
        job = self.job("update", {})
        self.assertEqual(job["state"], "failed")
        self.assertIn("ROLLBACK FAILED", job["error"])
        self.assertNotIn("Rolled back to", job["error"])

    def test_l2_adopt_recorded_only_after_verify(self):
        self.owner_setup()
        plan = core.adopt_plan(core.detect(self.fake)["tunnels"][0])
        seen = []
        orig = self.helper.verify

        def verify(unit, since, seconds=None):
            seen.append(dict(core.load_adoptions(self.fake)))
            return orig(unit, since, seconds)
        self.helper.verify = verify
        job = self.job("adopt", {"unit": "cloudflared.service", "plan_hash": plan["plan_hash"]})
        self.assertEqual(job["state"], "ok", job)
        self.assertEqual(seen, [{}])
        self.assertIn("cloudflared.service", core.load_adoptions(self.fake))

    def test_l5_shred_never_follows_a_symlink(self):
        self.fake.put("/victim", "keep me")
        os.symlink(self.fake.p("/victim"), self.fake.p("/etc/cloudflared/token"))
        self.assertFalse(self.fake.shred("/etc/cloudflared/token"))
        self.assertEqual(self.fake.read("/victim"), "keep me")

    def test_l5_insecure_cloudflared_dir_refused(self):
        self.fake.install_pkg()
        os.chmod(self.fake.p("/etc/cloudflared"), 0o777)
        job = self.job("create-service", {"token": TOKEN})
        self.assertEqual(job["state"], "failed")
        self.assertIn("only root can write", job["error"])
        self.assertFalse(self.fake.isfile(core.TOKEN_FILE))

    def test_l3_shebang_isolated(self):
        with open(os.path.join(PLUGIN, "helper", "tuxwall_cloudflared_helper.py")) as f:
            self.assertEqual(f.readline().strip(), "#!/usr/bin/python3 -I")
        with open(os.path.join(PLUGIN, "helper", "setup-helper.sh")) as f:
            setup = f.read()
        self.assertNotIn("NOPASSWD", setup.replace("# no NOPASSWD", ""))
        self.assertIn("--rotate", setup)


# ── the socket: worker <-> helper ───────────────────────────────────────────

class SocketTests(Base):
    def setUp(self):
        super().setUp()
        self.sock_path = os.path.join(self.tmp, "h.sock")
        self._sock = core.SOCKET_PATH
        core.SOCKET_PATH = self.sock_path
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(self.sock_path)
        self.srv.listen(4)
        self.seen = []
        self.stop = False
        self.th = threading.Thread(target=self.serve, daemon=True)
        self.th.start()

    def serve(self):
        while not self.stop:
            try:
                conn, _ = self.srv.accept()
            except OSError:
                return
            with conn:
                data = b""
                while not data.endswith(b"\n"):
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                self.seen.append(data.decode())
                req = json.loads(data.decode())
                conn.sendall(json.dumps(self.helper.handle(req, "the-key")).encode() + b"\n")

    def tearDown(self):
        self.stop = True
        self.srv.close()
        core.SOCKET_PATH = self._sock
        super().tearDown()

    def test_wrong_key_refused(self):
        r = main.handle({"action": "restart", "config": {"helper_key": "nope"}, "payload": {"unit": "x"}})
        self.assertFalse(r["ok"])
        self.assertIn("key", r["error"])

    def test_create_service_through_the_api_path(self):
        self.fake.install_pkg()
        cfg = {"helper_key": "the-key"}
        r = main.handle({"action": "create-service", "config": cfg, "payload": {"token": TOKEN}})
        self.assertTrue(r["ok"], r)
        self.assertNotIn(TOKEN, json.dumps(r))
        j = main.handle({"action": "job", "config": cfg, "payload": {"id": r["job"]}})
        if not j.get("ok"):
            j = {"ok": True, "job": json.loads(self.fake.read("%s/%s.json" % (core.JOBS_DIR, r["job"])))}
        self.assertEqual(j["job"]["state"], "ok", j)
        v = main.handle({"action": "status", "config": cfg})
        self.assertTrue(v["privileged"])
        self.assertEqual(v["helper"]["state"], "ok")
        self.assertEqual(v["tunnels"][0]["ownership"], "plugin")
        self.assertNotIn(TOKEN, json.dumps(v))
        bad = main.handle({"action": "create-service", "config": cfg, "payload": {"token": "not a token"}})
        self.assertFalse(bad["ok"])
        self.assertEqual(len([s for s in self.seen if '"create-service"' in s]), 1, "bad token never sent")

    def test_status_without_helper_key(self):
        self.owner_setup()
        v = main.handle({"action": "status", "config": {}})
        self.assertFalse(v["privileged"])
        self.assertEqual(v["helper"]["state"], "no-key")
        self.assertEqual(v["tunnels"][0]["ownership_label"], "Existing tunnel (managed outside the plugin)")

    def test_adopt_preview_needs_no_helper(self):
        self.owner_setup()
        r = main.handle({"action": "adopt-preview", "config": {}, "payload": {"unit": "cloudflared.service"}})
        self.assertTrue(r["ok"])
        self.assertFalse(r["plan"]["needs_dropin"])
        self.assertEqual(self.seen, [])


if __name__ == "__main__":
    unittest.main(verbosity=1)
