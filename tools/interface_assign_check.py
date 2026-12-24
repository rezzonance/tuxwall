#!/usr/bin/env python3
"""Interface assignments: render, validation and sandboxed apply tests.

Every test builds a private sandbox tree (etc/netplan, etc/kea, etc/ufw,
...) for a sample topology and points the plan/apply engine at it with
root=<sandbox>. Service commands go to a mock runner. Nothing touches the
live configuration or runs a real reload.

  python3 tools/interface_assign_check.py           pure tests (CI)
  sudo python3 tools/interface_assign_check.py --tools
      also validates the rendered files with netplan generate, kea-dhcp4 -t
      (temp file under /etc/kea, deleted), radvd --configtest,
      iptables-restore --test and unbound-checkconf.
"""
import copy
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "www", "includes"))
import topology as T  # noqa: E402
import assign_plan as P  # noqa: E402
import assign_apply as A  # noqa: E402

FAILS = []
COUNT = [0]


def check(cond, msg):
    COUNT[0] += 1
    if not cond:
        FAILS.append(msg)
        print("FAIL", msg)


# ---------------------------------------------------------------- samples

UFW_HEAD = {"v4": "*filter\n:ufw-user-input - [0:0]\n:ufw-user-output - [0:0]\n:ufw-user-forward - [0:0]\n"
                  ":ufw-user-limit - [0:0]\n:ufw-user-limit-accept - [0:0]\n### RULES ###\n\n",
            "v6": "*filter\n:ufw6-user-input - [0:0]\n:ufw6-user-output - [0:0]\n:ufw6-user-forward - [0:0]\n"
                  ":ufw6-user-limit - [0:0]\n:ufw6-user-limit-accept - [0:0]\n### RULES ###\n\n"}
UFW_TAIL = {"v4": "### END RULES ###\n\n### RATE LIMITING ###\n-A ufw-user-limit -j REJECT\n"
                  "-A ufw-user-limit-accept -j ACCEPT\n### END RATE LIMITING ###\nCOMMIT\n",
            "v6": "### END RULES ###\n\n### RATE LIMITING ###\n-A ufw6-user-limit -j REJECT\n"
                  "-A ufw6-user-limit-accept -j ACCEPT\n### END RATE LIMITING ###\nCOMMIT\n"}


def sample(kind):
    """(record, files) for a sample box. kind: 2nic | 3nic | vlan."""
    rec = {"version": 1, "wan": {"device": "eth0", "mode": "dhcp"},
           "lan": {"device": "eth1", "address": "10.10.1.1/24", "dhcp": True, "ra": True},
           "opt": [], "vpn": [], "policy": None, "apply_locked": False}
    eth = {"eth0": {"dhcp4": True, "dhcp6": True, "accept-ra": True},
           "eth1": {"dhcp4": False, "addresses": ["10.10.1.1/24", "fd00:10::1/64"], "optional": True}}
    kea_subs = [{"id": 1, "subnet": "10.10.1.0/24", "interface": "eth1",
                 "pools": [{"pool": "10.10.1.100-10.10.1.200"}],
                 "option-data": [{"name": "routers", "data": "10.10.1.1"},
                                 {"name": "domain-name-servers", "data": "10.10.1.1"}],
                 "reservations": [{"hw-address": "aa:bb:cc:dd:ee:01", "ip-address": "10.10.1.50"}]}]
    ifaces = ["eth1"]
    rules = [("allow", False, "eth1", "", "any", "any", "LAN to router"),
             ("allow", True, "eth1", "eth0", "any", "any", "LAN -> WAN")]
    ub_if = ["10.10.1.1"]
    ub_acl = ["10.10.1.0/24"]
    vlans = {}
    home = ["10.10.1.0/24"]
    if kind in ("3nic", "vlan"):
        dev = "eth2" if kind == "3nic" else "eth1.20"
        o = {"id": "opt1", "name": "IoT", "device": dev, "address": "10.10.20.1/24", "dhcp": True, "ra": False}
        if kind == "vlan":
            o.update(vlan=20, parent="eth1")
            vlans[dev] = {"id": 20, "link": "eth1", "addresses": ["10.10.20.1/24"]}
        else:
            eth["eth2"] = {"addresses": ["10.10.20.1/24"], "optional": True}
        rec["opt"].append(o)
        kea_subs.append({"id": 2, "subnet": "10.10.20.0/24", "interface": dev,
                         "pools": [{"pool": "10.10.20.20-10.10.20.254"}],
                         "option-data": [{"name": "routers", "data": "10.10.20.1"}]})
        ifaces.append(dev)
        rules += [("allow", True, dev, "eth0", "any", "any", ""),
                  ("allow", False, dev, "", "any", "53", ""),
                  ("allow", False, dev, "", "udp", "67", ""),
                  ("deny", True, dev, "eth1", "any", "any", "")]
        ub_if.append("10.10.20.1")
        ub_acl.append("10.10.20.0/24")
        home.append("10.10.20.0/24")
    ufw = {}
    for fam in ("v4", "v6"):
        ufw[fam] = UFW_HEAD[fam] + "".join(
            P.ufw_block(fam, route, act, iin, iout, proto=proto, dport=port, comment=c)
            for act, route, iin, iout, proto, port, c in rules) + UFW_TAIL[fam]
    netplan = {"network": {"version": 2, "renderer": "networkd", "ethernets": eth}}
    files = {
        "/etc/netplan/50-cloud-init.yaml": P._yaml_dump(netplan),
        "/etc/kea/kea-dhcp4.conf": json.dumps({"Dhcp4": {
            "interfaces-config": {"interfaces": ifaces},
            "lease-database": {"type": "memfile", "persist": False},
            "valid-lifetime": 86400, "subnet4": kea_subs}}, indent=4),
        "/etc/radvd.conf": "interface eth1 {\n    AdvSendAdvert on;\n    prefix fd00:10::/64 {\n"
                           "        AdvOnLink on;\n        AdvAutonomous on;\n    };\n};\n",
        "/etc/unbound/unbound.conf": 'server:\n    chroot: ""\n    directory: "/etc/unbound"\n    username: ""\n'
                                     '    pidfile: ""\n    use-syslog: no\n'
                                     'include-toplevel: "/etc/unbound/unbound.conf.d/*.conf"\n',
        "/etc/unbound/unbound.conf.d/router-dns.conf": "server:\n    interface: 127.0.0.1\n" +
            "".join("    interface: %s\n" % a for a in ub_if) +
            "    access-control: 127.0.0.0/8 allow\n" +
            "".join("    access-control: %s allow\n" % a for a in ub_acl) +
            "    access-control: 0.0.0.0/0 refuse\n"
            '    local-data: "router.home.arpa. IN A 10.10.1.1"\n',
        "/etc/ufw/user.rules": ufw["v4"],
        "/etc/ufw/user6.rules": ufw["v6"],
        "/etc/ufw/before.rules": "*filter\n:ufw-before-input - [0:0]\n:ufw-before-output - [0:0]\n"
                                 ":ufw-before-forward - [0:0]\n"
                                 "-A ufw-before-forward -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n"
                                 "-A ufw-before-forward -i eth0 -j DROP\nCOMMIT\n",
        "/etc/ufw/before6.rules": "*filter\n:ufw6-before-forward - [0:0]\n"
                                  "-A ufw6-before-forward -i eth0 -j DROP\nCOMMIT\n",
        "/etc/default/ufw": 'DEFAULT_INPUT_POLICY="DROP"\nDEFAULT_FORWARD_POLICY="DROP"\n',
        "/etc/avahi/avahi-daemon.conf": "[server]\nuse-ipv4=yes\ndeny-interfaces=eth0\n",
        "/etc/suricata/suricata.yaml": 'vars:\n  address-groups:\n    HOME_NET: "[%s]"\naf-packet:\n'
                                       '  - interface: eth0\n  - interface: eth1\n  - interface: default\n' % ",".join(home),
        "/etc/tuxwall/sqm.conf": "WAN=eth0\nUP_RATE=100mbit\n",
        "/etc/tuxwall/interfaces.json": json.dumps(rec, indent=2) + "\n",
    }
    if vlans:
        files["/etc/netplan/99-tuxwall-vlans.yaml"] = P._yaml_dump({"network": {"version": 2, "vlans": vlans}})
        files["/etc/tuxwall/vlans.json"] = json.dumps({"eth1.20": {"label": "IoT", "address": "10.10.20.1/24",
                                                                   "vlan_id": 20, "parent": "eth1"}}, indent=2)
    return rec, files


class Box(object):
    def __init__(self, kind, raw=None):
        self.kind = kind
        self.rec, files = sample(kind)
        self.root = tempfile.mkdtemp(prefix="tw-assign-test-")
        for p, t in files.items():
            full = self.root + p
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w") as f:
                f.write(t)
        os.makedirs(self.root + "/sys/class/net", exist_ok=True)
        for d in ("eth0", "eth1", "eth2", "eth3"):
            os.makedirs(self.root + "/sys/class/net/" + d, exist_ok=True)
        self.raw = raw or []

    def ctx(self, validate=False):
        return P.Ctx(root=self.root, raw=copy.deepcopy(self.raw), validate=validate)

    def plan(self, body, ip="", validate=False):
        T.SYS_NET = self.root + "/sys/class/net"
        return P.plan(body, session_ip=ip, ctx=self.ctx(validate))

    def read(self, p):
        with open(self.root + p) as f:
            return f.read()

    def digest(self):
        h = hashlib.sha256()
        for base, dirs, files in sorted(os.walk(self.root + "/etc")):
            dirs.sort()
            for n in sorted(files):
                fp = os.path.join(base, n)
                h.update(fp.encode())
                with open(fp, "rb") as f:
                    h.update(f.read())
        return h.hexdigest()

    def close(self):
        shutil.rmtree(self.root, ignore_errors=True)


def topo(box):
    return copy.deepcopy(box.rec)


def matrix(box):
    """The derived matrix of the sandbox's current rules (as the editor would send it)."""
    ctx = box.ctx()
    texts = {"v4": ctx.read(T.UFW_USER[0]), "v6": ctx.read(T.UFW_USER[1])}
    rec = ctx.record()
    wan_drop = [l.split()[3] for l in ctx.read("/etc/ufw/before.rules").splitlines()
                if l.startswith("-A ufw-before-forward -i ") and l.endswith("-j DROP")]
    vf = T._read_json(box.root + T.VLAN_FILE) or {}
    pol = T.current_policy(rec, rules=T._ufw_tuples(texts), raw=box.raw, wan_drop=wan_drop,
                           legacy=vf.get("__policies__") or [])
    return pol


def states(pol):
    return {s: {d: c["state"] for d, c in row.items()} for s, row in pol["cells"].items()}


class Runner(object):
    def __init__(self, fail_on=None):
        self.calls = []
        self.fail_on = fail_on

    def __call__(self, cmd):
        self.calls.append(" ".join(cmd))
        if self.fail_on and self.fail_on in " ".join(cmd):
            return 1, "mock failure"
        return 0, ""


# ---------------------------------------------------------------- tests

def t_no_changes():
    for kind in ("2nic", "3nic", "vlan"):
        b = Box(kind)
        r = b.plan({})
        check(r["ok"] and r["summary"] == "No changes" and not r["files"], "%s: empty plan has changes: %s" % (kind, r.get("summary")))
        r = b.plan({"topology": topo(b), "policy": states(matrix(b))})
        check(r["ok"] and r["summary"] == "No changes", "%s: echoed topology+matrix has changes: %s %s" % (kind, r.get("summary"), r.get("changes")))
        b.close()


def t_lan_readdress():
    b = Box("2nic")
    t = topo(b)
    t["lan"]["address"] = "10.20.0.1/16"
    r = b.plan({"topology": t}, ip="10.10.1.77")
    paths = [f["path"] for f in r["files"]]
    check(r["ok"], "readdress: plan failed %s" % r.get("error"))
    check(paths[0].startswith("/etc/netplan/"), "readdress: netplan is not first: %s" % paths)
    order = [P.STEP_INDEX[f["step"]] for f in r["files"]]
    check(order == sorted(order), "readdress: files not in apply order")
    kea = json.loads(P.build({"topology": t}, "", b.ctx()).files["/etc/kea/kea-dhcp4.conf"]["new"])
    s = kea["Dhcp4"]["subnet4"][0]
    check(s["subnet"] == "10.20.0.0/16", "readdress: kea subnet %s" % s["subnet"])
    check(s["option-data"][0]["data"] == "10.20.0.1", "readdress: kea routers %s" % s["option-data"])
    check(s["reservations"] == [], "readdress: out-of-subnet reservation kept")
    check(any("reservation" in w for w in r["warnings"]), "readdress: no reservation warning")
    check(r["lockout"] and any("10.10.1.77" in w for w in r["warnings"]), "readdress: no session warning")
    d = r["diffs"]
    check("+    interface: 10.20.0.1" in d.get("/etc/unbound/unbound.conf.d/router-dns.conf", ""), "readdress: unbound interface")
    check("+    access-control: 10.20.0.0/16 allow" in d.get("/etc/unbound/unbound.conf.d/router-dns.conf", ""), "readdress: unbound acl")
    check("IN A 10.20.0.1" in d.get("/etc/unbound/unbound.conf.d/router-dns.conf", ""), "readdress: local-data")
    check("10.20.0.1/16" in d.get("/etc/netplan/50-cloud-init.yaml", ""), "readdress: netplan address")
    check("10.20.0.0/16" in d.get("/etc/suricata/suricata.yaml", ""), "readdress: HOME_NET")
    b.close()


def t_add_opt():
    b = Box("2nic")
    t = topo(b)
    t["opt"].append({"name": "Guest", "device": "eth2", "address": "10.10.30.1/24", "dhcp": True, "ra": True,
                     "pool": "10.10.30.50-10.10.30.99"})
    r = b.plan({"topology": t, "presets": {"opt1": "guest"}})
    check(r["ok"], "add-opt: %s" % r.get("error"))
    res = P.build({"topology": t, "presets": {"opt1": "guest"}}, "", b.ctx())
    kea = json.loads(res.files["/etc/kea/kea-dhcp4.conf"]["new"])["Dhcp4"]
    check(kea["interfaces-config"]["interfaces"] == ["eth1", "eth2"], "add-opt: kea ifaces %s" % kea["interfaces-config"])
    check(kea["subnet4"][1]["id"] == 2 and kea["subnet4"][1]["pools"] == [{"pool": "10.10.30.50-10.10.30.99"}], "add-opt: kea subnet")
    check("interface eth2 {" in res.files["/etc/radvd.conf"]["new"], "add-opt: radvd block")
    ub = res.files["/etc/unbound/unbound.conf.d/router-dns.conf"]["new"]
    check("interface: 10.10.30.1" in ub and "access-control: 10.10.30.0/24 allow" in ub, "add-opt: unbound")
    m = r["matrix_after"]
    check(m["opt1"]["wan"] == "allow" and m["opt1"]["gw"] == "dns_dhcp" and m["opt1"]["lan"] == "block"
          and m["lan"]["opt1"] == "block", "add-opt: guest preset matrix %s" % m.get("opt1"))
    check("tuxwall-policy:opt1->wan".encode().hex() in res.files["/etc/ufw/user.rules"]["new"], "add-opt: tagged rule")
    np = res.files.get("/etc/netplan/90-tuxwall.yaml", {}).get("new", "") or res.files.get("/etc/netplan/50-cloud-init.yaml", {}).get("new", "")
    check("10.10.30.1/24" in np, "add-opt: netplan address")
    b.close()


def t_vlan():
    b = Box("2nic")
    t = topo(b)
    t["opt"].append({"name": "Cameras", "vlan": 30, "parent": "eth1", "address": "10.10.31.1/24", "dhcp": True, "ra": False})
    res = P.build({"topology": t}, "", b.ctx())
    check(res.validation["ok"], "vlan: invalid %s" % res.validation)
    np = res.files.get("/etc/netplan/99-tuxwall-vlans.yaml", {}).get("new", "")
    check("eth1.30:" in np and "id: 30" in np and "link: eth1" in np, "vlan: netplan vlan file %r" % np)
    vj = json.loads(res.files["/etc/tuxwall/vlans.json"]["new"])
    check(vj.get("eth1.30", {}).get("vlan_id") == 30, "vlan: vlans.json")
    t2 = topo(b)
    t2["opt"].append({"name": "Bad", "vlan": 5000, "parent": "eth1", "address": "10.10.32.1/24"})
    check(not P.build({"topology": t2}, "", b.ctx()).validation["ok"], "vlan: id 5000 accepted")
    t3 = topo(b)
    t3["opt"].append({"name": "Orphan", "vlan": 31, "parent": "eth9", "address": "10.10.33.1/24"})
    T.SYS_NET = b.root + "/sys/class/net"
    check(not P.build({"topology": t3}, "", b.ctx()).validation["ok"], "vlan: missing parent accepted")
    b.close()
    # removing a VLAN network
    b = Box("vlan")
    t = topo(b)
    t["opt"] = []
    res = P.build({"topology": t}, "", b.ctx())
    np = res.files.get("/etc/netplan/99-tuxwall-vlans.yaml", {})
    check(np.get("old") and np.get("new") is None, "vlan-remove: empty VLAN netplan file not removed")
    k = json.loads(res.files["/etc/kea/kea-dhcp4.conf"]["new"])["Dhcp4"]
    check(k["interfaces-config"]["interfaces"] == ["eth1"] and len(k["subnet4"]) == 1, "vlan-remove: kea")
    check("eth1.20" not in res.files["/etc/ufw/user.rules"]["new"], "vlan-remove: ufw rules kept")
    check("10.10.20" not in res.files["/etc/unbound/unbound.conf.d/router-dns.conf"]["new"], "vlan-remove: unbound")
    b.close()


def t_swap():
    b = Box("3nic")
    t = topo(b)
    t["wan"]["device"], t["lan"]["device"] = "eth1", "eth0"
    res = P.build({"topology": t}, "", b.ctx())
    check(res.validation["ok"] and not res.errors, "swap: %s %s" % (res.validation, res.errors))
    u = res.files["/etc/ufw/user.rules"]["new"]
    check("in_eth0!out_eth1 comment=" in u and "-A ufw-user-forward -i eth0 -o eth1 -j ACCEPT" in u, "swap: LAN->WAN rule")
    check("in_eth2!out_eth1" in u and "-i eth2 -o eth0 -j DROP" in u, "swap: opt rules follow")
    check("-i eth1 -j DROP" in res.files["/etc/ufw/before.rules"]["new"], "swap: WAN drop follows")
    check(res.files["/etc/tuxwall/sqm.conf"]["new"].startswith("WAN=eth1"), "swap: sqm")
    check("deny-interfaces=eth1" in res.files["/etc/avahi/avahi-daemon.conf"]["new"], "swap: avahi")
    acts = [" ".join(a["cmd"]) for a in P.actions(res)]
    check(not [a for a in acts if "opencanary" in a],
          "swap without OpenCanary installed: no opencanary action (a missing unit failed the apply) %r" % acts)
    os.makedirs(b.root + "/etc/systemd/system", exist_ok=True)
    open(b.root + "/etc/systemd/system/opencanary.service", "w").write("[Service]\n")
    res = P.build({"topology": t}, "", b.ctx())
    acts = [" ".join(a["cmd"]) for a in P.actions(res)]
    check([a for a in acts if "opencanary" in a] == ["systemctl try-restart opencanary"],
          "swap with OpenCanary: try-restart - restarted only if it is on, a stopped one stays off %r" % acts)
    np = T._yaml_load(res.files["/etc/netplan/50-cloud-init.yaml"]["new"])["network"]["ethernets"]
    check(np["eth1"].get("dhcp4") is True and "addresses" not in np["eth1"], "swap: netplan WAN %s" % np["eth1"])
    check("10.10.1.1/24" in np["eth0"].get("addresses", []), "swap: netplan LAN %s" % np["eth0"])
    k = json.loads(res.files["/etc/kea/kea-dhcp4.conf"]["new"])["Dhcp4"]
    check(k["subnet4"][0]["interface"] == "eth0" and k["interfaces-config"]["interfaces"][0] == "eth0", "swap: kea")
    check("interface eth0 {" in res.files["/etc/radvd.conf"]["new"], "swap: radvd")
    check(any("WireGuard" in w for w in res.warnings), "swap: no endpoint warning")
    # LAN <-> OPT swap of devices (kea must not cross the subnets)
    t = topo(b)
    t["lan"]["device"], t["opt"][0]["device"] = "eth2", "eth1"
    k = json.loads(P.build({"topology": t}, "", b.ctx()).files["/etc/kea/kea-dhcp4.conf"]["new"])["Dhcp4"]
    check([(s["subnet"], s["interface"]) for s in k["subnet4"]] == [("10.10.1.0/24", "eth2"), ("10.10.20.0/24", "eth1")],
          "swap lan/opt: kea %s" % [(s["subnet"], s["interface"]) for s in k["subnet4"]])
    b.close()


def t_validation():
    b = Box("3nic")
    cases = [
        (lambda t: t["lan"].update(pool="10.10.1.1-10.10.1.50"), "gateway"),
        (lambda t: t["lan"].update(pool="10.10.2.10-10.10.2.50"), "not inside"),
        (lambda t: t["lan"].update(pool="10.10.1.90-10.10.1.80"), "start is after"),
        (lambda t: t["opt"][0].update(address="10.10.1.129/25"), "overlap"),
        (lambda t: t["opt"][0].update(device="eth1"), "assigned twice"),
        (lambda t: t["lan"].update(device=""), "No LAN"),
        (lambda t: t["lan"].update(address="127.0.0.2/8"), "reserved"),
        (lambda t: t["wan"].update(mode="static", address="nonsense"), "static WAN"),
        # 3.7.0: PPPoE needs ppp0, a port and a usable login; a WAN VLAN is still reserved (step 2)
        (lambda t: t["wan"].update(device="ppp0", mode="pppoe", port="eth0"), "user name"),
        (lambda t: t["wan"].update(device="ppp0", mode="pppoe", user="u"), "Ethernet port"),
        (lambda t: t["wan"].update(device="ppp0", mode="pppoe", port="eth0", user="a b"), "spaces"),
        (lambda t: t["wan"].update(device="ppp0", mode="pppoe", port="eth0", user="u", mtu=9000), "MTU"),
        (lambda t: t["wan"].update(preset="satellite"), "unknown connection type"),
        (lambda t: t["wan"].update(mode="bogus"), "must be dhcp, static or pppoe"),
        (lambda t: t["wan"].update(parent="eth0", vlan=7), "VLAN-tagged WAN is not supported yet"),
    ]
    for fn, word in cases:
        t = topo(b)
        fn(t)
        r = b.plan({"topology": t})
        check(not r["ok"] and word.lower() in r.get("error", "").lower(), "validation '%s': %s" % (word, r.get("error")))
    r = b.plan({"policy": {"lan": {"opt1": "dns_dhcp"}}})
    check(not r["ok"] and "Gateway column" in r.get("error", ""), "validation: dns_dhcp in forward column")
    r = b.plan({"policy": {"wan": {"lan": "allow"}}})
    check(not r["ok"] and "Port forwarding" in r.get("error", ""), "validation: WAN allow")
    b.close()


def t_wan_schema():
    """3.7.0 step 0: wan_port() / role_of() know the PPPoE port; a port equal to the device or
    used by another role; no reserved key = exactly the old answers."""
    t = {"wan": {"device": "eth0", "mode": "dhcp"}, "lan": {"device": "eth1"}, "opt": [], "vpn": []}
    check(T.wan_port(t) == "eth0" and T.role_of("eth0", t) == "wan" and T.role_of("eth9", t) == "",
          "plain WAN: wan_port == device, role_of unchanged")
    t["wan"].update(device="ppp0", mode="pppoe", port="eth0")
    check(T.wan_port(t) == "eth0" and T.role_of("eth0", t) == "wan" and T.role_of("ppp0", t) == "wan",
          "PPPoE record: wan_port is the Ethernet port; both are the WAN")
    t["lan"]["device"] = "eth0"
    errs = T.validate(t)["errors"]
    check(any("eth0 is assigned twice (wan and lan)" in e for e in errs), "port used by the LAN: assigned twice %r" % errs)
    t = {"wan": {"device": "eth0", "mode": "dhcp", "port": "eth0"}, "lan": {"device": "eth1"}, "opt": [], "vpn": []}
    check(not any("assigned twice" in e for e in T.validate(t)["errors"]), "port == device is not 'assigned twice'")
    check(T.WAN_MODES == ("dhcp", "static", "pppoe") and T.WAN_MODES_LATER == (), "modes: dhcp/static/pppoe")
    for w, word in (({"device": "eth0", "mode": "pppoe", "port": "eth0", "user": "u"}, "is the interface ppp0"),
                    ({"device": "eth0", "mode": "dhcp", "user": "u"}, "only used with PPPoE"),
                    ({"device": "eth0", "mode": "dhcp", "port": "eth9"}, "only used with PPPoE")):
        errs = T.validate({"wan": w, "lan": {"device": "eth1"}, "opt": [], "vpn": []})["errors"]
        check(any(word in e for e in errs), "validate refuses a stored %r: %r" % (w, errs))
    t = {"wan": {"device": "ppp0", "mode": "pppoe", "port": "eth0", "user": "u@isp", "mtu": 1492, "preset": "vdsl-pppoe"},
         "lan": {"device": "eth1"}, "opt": [], "vpn": []}
    check(T.validate(t)["errors"] == [], "a complete PPPoE WAN validates (%r)" % T.validate(t)["errors"])


def _fake_ppp(b):
    """The ppp package in the sandbox: pppd + its kernel-mode PPPoE plugin."""
    for path in ("/usr/sbin/pppd", "/usr/lib/pppd/2.5.2/pppoe.so"):
        os.makedirs(os.path.dirname(b.root + path), exist_ok=True)
        open(b.root + path, "w").close()


def t_detect_pppoe():
    """3.7.0: a fresh install on a PPPoE line (tuxwall-setup / tuxwall-install.sh wrote the peer
    file, ppp0 is the default route) records the WAN as PPPoE; without the peer file, or with a
    DHCP WAN, nothing changes."""
    import pppoe as PPP
    tmp = tempfile.mkdtemp(prefix="tw-detect-ppp-")
    saved = {k: getattr(T, k) for k in ("PROFILE", "NETWORK_JSON", "VLAN_FILE", "PPP_PEER", "WG_DIR", "_ip_json", "_netplan",
                                        "_read_kea", "_radvd_ifaces", "_default_route_dev")}
    try:
        prof = {"wan": "ppp0", "wan_mode": "pppoe", "wan_port": "eth0", "wan_preset": "vdsl-pppoe", "lan": "eth1"}
        with open(tmp + "/profile.json", "w") as f:
            json.dump(prof, f)
        with open(tmp + "/peer", "w") as f:
            f.write(PPP.render_peer("eth0", "u@isp", 1480))
        T.PROFILE, T.NETWORK_JSON, T.VLAN_FILE, T.PPP_PEER = tmp + "/profile.json", tmp + "/none", tmp + "/none", tmp + "/peer"
        T.WG_DIR = tmp + "/none"
        T._ip_json = lambda *a: []
        T._netplan = lambda: ({}, {})
        T._read_kea = lambda: {}
        T._radvd_ifaces = lambda: []
        T._default_route_dev = lambda: "ppp0"
        w = T.detect()["wan"]
        check(w == {"device": "ppp0", "mode": "pppoe", "port": "eth0", "user": "u@isp", "mtu": 1480, "preset": "vdsl-pppoe"},
              "detect: PPPoE WAN from the peer file + profile (%r)" % w)
        os.unlink(tmp + "/peer")
        w = T.detect()["wan"]
        check(w.get("mode") != "pppoe", "detect without the peer file: not PPPoE (%r)" % w)
        with open(tmp + "/peer", "w") as f:
            f.write(PPP.render_peer("eth0", "u@isp", 1492))
        with open(tmp + "/profile.json", "w") as f:
            json.dump({"wan": "eth0", "wan_mode": "dhcp", "lan": "eth1"}, f)
        T._default_route_dev = lambda: "ppp0"
        w = T.detect()["wan"]
        check(w.get("mode") == "pppoe" and w.get("port") == "eth0" and "preset" not in w,
              "detect: a stale DHCP profile, default route via ppp0 + the peer file -> PPPoE (postinst before the profile) (%r)" % w)
        T._default_route_dev = lambda: "eth0"
        w = T.detect()["wan"]
        check(w == {"device": "eth0", "mode": "dhcp"}, "detect: a DHCP WAN stays DHCP even with a peer file (%r)" % w)
    finally:
        for k, v in saved.items():
            setattr(T, k, v)
        shutil.rmtree(tmp, ignore_errors=True)


def t_pppoe():
    """3.7.0 step 1: DHCP WAN -> PPPoE and back, in the sandbox. The password is write-only (never
    in the plan, the record or a diff; only in the 0600 secrets block); the port becomes link
    only, the logical WAN (ufw, NAT, SQM) ppp0; Suricata stays on the port; rollback restores
    every file and stops pppd."""
    import pppoe as PPP
    b = Box("2nic")
    os.makedirs(b.root + "/etc/systemd/system", exist_ok=True)
    open(b.root + "/etc/systemd/system/opencanary.service", "w").write("[Service]\n")
    wo = b.root + P.WAIT_ONLINE_DROPIN
    os.makedirs(os.path.dirname(wo), exist_ok=True)
    wo_dhcp = "[Service]\nExecStart=\nExecStart=/lib/systemd/systemd-networkd-wait-online --any -o routable -i eth0\n"
    open(wo, "w").write(wo_dhcp)
    pw = 'S3cr"et\\pw #x'
    other = "# Secrets for authentication using CHAP\n\"bob\" * \"bobpw\" *\n"
    os.makedirs(b.root + "/etc/ppp/peers", exist_ok=True)
    with open(b.root + PPP.CHAP, "w") as f:
        f.write(other)
    t = topo(b)
    t["wan"] = {"device": "eth0", "mode": "pppoe", "port": "eth0", "user": "u@isp.example", "password": pw,
                "preset": "vdsl-pppoe"}
    body = {"topology": t}
    r = b.plan(body)
    check(not r["ok"] and "ppp package" in r.get("error", ""), "no pppd: refused with the apt hint (%s)" % r.get("error"))
    _fake_ppp(b)
    r = b.plan(body)
    check(r["ok"], "PPPoE plan: %s" % r.get("error"))
    dump = json.dumps(r)
    check(pw not in dump and json.dumps(pw)[1:-1] not in dump and "S3cr" not in dump,
          "PPPoE plan: the password appears nowhere in the plan response")
    paths = {f["path"]: f for f in r["files"]}
    for pth in (PPP.PEER, PPP.CHAP, PPP.PAP, T.CONF):
        check(pth in paths, "PPPoE plan writes %s" % pth)
    check(paths[PPP.CHAP]["mode"] == "0o600" and paths[PPP.PAP]["mode"] == "0o600", "secrets 0600 in the plan")
    check("contents not shown" in r["diffs"][PPP.CHAP] and "contents not shown" in r["diffs"][PPP.PAP],
          "secrets: diff hidden")
    acts = [a for g in r["changes"] for a in g["actions"]]
    check([a for a in acts if "opencanary" in a] == ["systemctl try-restart --no-block opencanary"],
          "honeypot: try-restart (only if on), queued (ppp0 has no address yet; lab finding): %r" % acts)
    check("systemctl enable --now --no-block ppp@tuxwall_wan.service" in acts, "pppd enabled: %r" % acts)
    check(acts.index("netplan apply") < acts.index("systemctl enable --now --no-block ppp@tuxwall_wan.service"),
          "netplan (port link-only) before pppd starts")
    if "systemctl restart tuxwall-sqm" in acts or "systemctl restart --no-block tuxwall-sqm" in acts:
        check("systemctl restart tuxwall-sqm" not in acts, "SQM restart does not wait for ppp0")
    # apply in the sandbox, then check what was written
    h0 = b.digest()
    run = Runner()
    code, out = A.apply(dict(body, plan_hash=r["plan_hash"]), root=b.root, runner=run, schedule=lambda *a: None)
    check(code == 200, "PPPoE apply: %s %s" % (code, out.get("error")))
    chap = b.read(PPP.CHAP)
    check(chap.startswith(other) and PPP.secrets_user(chap) == "u@isp.example" and PPP.secrets_password(chap) == pw,
          "chap-secrets: other lines kept, TuxWall's block holds the login")
    for pth in PPP.SECRETS:
        check(oct(os.stat(b.root + pth).st_mode & 0o777) == "0o600", "%s written 0600" % pth)
    check(oct(os.stat(b.root + PPP.PEER).st_mode & 0o777) == "0o640", "peer file 0640")
    peer = b.read(PPP.PEER)
    check("nic-eth0" in peer and "ifname ppp0" in peer and pw not in peer, "peer: port eth0, ppp0, no password")
    rec = b.read(T.CONF)
    recj = json.loads(rec)
    check(pw not in rec and "password" not in recj["wan"], "record: no password")
    check(recj["wan"]["device"] == "ppp0" and recj["wan"]["port"] == "eth0" and recj["wan"]["user"] == "u@isp.example"
          and recj["wan"]["mtu"] == 1492 and recj["wan"]["preset"] == "vdsl-pppoe", "record: %r" % recj["wan"])
    np = T._yaml_load(b.read("/etc/netplan/50-cloud-init.yaml"))["network"]["ethernets"]
    check(np["eth0"].get("dhcp4") is False and np["eth0"].get("dhcp6") is False and np["eth0"].get("accept-ra") is False
          and np["eth0"].get("link-local") == [] and "ppp0" not in np, "netplan: eth0 link only, no ppp0 (%r)" % np)
    ufw = b.read(T.UFW_USER[0])
    check("-o ppp0" in ufw and "-o eth0" not in ufw, "ufw: LAN -> WAN now out of ppp0")
    check(b.read(P.WAIT_ONLINE_DROPIN) == wo_dhcp.replace("--any -o routable -i eth0", "--any -i eth0:carrier"),
          "wait-online: waits for the PPPoE port's carrier (ppp0 is not networkd's): %r" % b.read(P.WAIT_ONLINE_DROPIN))
    sq = b.read("/etc/tuxwall/sqm.conf").splitlines()
    check("WAN=ppp0" in sq and "LINK=pppoe-ptm" in sq and "UP_RATE=100mbit" in sq,
          "sqm.conf: shapes ppp0 with the VDSL preset's framing, rate kept (%r)" % sq)
    hist = [json.loads(l) for l in open(b.root + A.HISTORY)]
    check(pw not in json.dumps(hist), "audit log: no password")
    snaps = b.root + A.SNAP_DIR
    check(all(pw not in open(os.path.join(d, f), errors="ignore").read()
              for d, _, fs in os.walk(snaps) for f in fs), "snapshot: no new password (it holds the OLD files only)")
    # rollback: every file back, pppd stopped (its undo first)
    run2 = Runner()
    pend = A._pending[out["id"]]
    pend["runner"] = run2
    code, out2 = A.rollback(out["id"])
    check(code == 200 and b.digest() == h0, "PPPoE rollback: every file restored")
    check(run2.calls and run2.calls[0] == "systemctl disable --now ppp@tuxwall_wan.service",
          "PPPoE rollback: pppd stopped first (%r)" % run2.calls[:3])
    check("netplan apply" in run2.calls, "PPPoE rollback: netplan re-applied (DHCP back on eth0)")
    # apply + confirm, then: no new password -> the recorded one is kept; then back to DHCP
    code, out = A.apply(dict(body, plan_hash=r["plan_hash"]), root=b.root, runner=Runner(), schedule=lambda *a: None)
    A.confirm(out["id"], root=b.root)
    t2 = json.loads(b.read(T.CONF))
    t2["wan"]["mtu"] = 1480
    r2 = b.plan({"topology": {k: t2[k] for k in ("wan", "lan", "opt", "vpn")}})
    check(r2["ok"] and "pppd reconnects" in json.dumps(r2["changes"]), "MTU change without a password: %s" % r2.get("error"))
    check(not any(f["path"] in PPP.SECRETS for f in r2["files"]), "MTU change: the secrets stay as they are")
    t3 = json.loads(b.read(T.CONF))
    t3["wan"] = {"device": "eth0", "mode": "dhcp", "user": "leftover", "mtu": 1492}
    r3 = b.plan({"topology": {k: t3[k] for k in ("wan", "lan", "opt", "vpn")}})
    check(r3["ok"], "PPPoE -> DHCP: %s" % r3.get("error"))
    acts3 = [a for g in r3["changes"] for a in g["actions"]]
    check("systemctl try-restart --no-block opencanary" in acts3, "PPPoE -> DHCP: honeypot try-restart queued too")
    check("systemctl disable --now ppp@tuxwall_wan.service" in acts3, "PPPoE -> DHCP: pppd stopped")
    code, out3 = A.apply(dict({"topology": {k: t3[k] for k in ("wan", "lan", "opt", "vpn")}}, plan_hash=r3["plan_hash"]),
                         root=b.root, runner=Runner(), schedule=lambda *a: None)
    check(code == 200, "PPPoE -> DHCP apply: %s" % out3.get("error"))
    check(b.read(PPP.CHAP) == other and not os.path.exists(b.root + PPP.PEER), "PPPoE -> DHCP: block and peer file gone")
    w3 = json.loads(b.read(T.CONF))["wan"]
    check(w3 == {"device": "eth0", "mode": "dhcp", "preset": "vdsl-pppoe"} or
          {k: v for k, v in w3.items() if k != "preset"} == {"device": "eth0", "mode": "dhcp"},
          "PPPoE -> DHCP record: no login left (%r)" % w3)
    np = T._yaml_load(b.read("/etc/netplan/50-cloud-init.yaml"))["network"]["ethernets"]
    check(np["eth0"].get("dhcp4") is True and "accept-ra" not in np["eth0"] and "link-local" not in np["eth0"],
          "PPPoE -> DHCP netplan: eth0 is a DHCP client again (%r)" % np["eth0"])
    A.confirm(out3["id"], root=b.root)
    # a DHCP line: the preset alone sets CAKE's framing; Custom leaves sqm.conf as it is
    b3 = Box("2nic")
    t = topo(b3)
    t["wan"]["preset"] = "fibre-dhcp"
    r = b3.plan({"topology": t})
    sqf = (dict((f["path"], f) for f in r["files"]).get("/etc/tuxwall/sqm.conf"))
    check(r["ok"] and sqf and "+LINK=ethernet" in r["diffs"]["/etc/tuxwall/sqm.conf"], "preset fibre-dhcp -> LINK=ethernet")
    t["wan"]["preset"] = "custom"
    r = b3.plan({"topology": t})
    check(r["ok"] and "/etc/tuxwall/sqm.conf" not in r["diffs"], "preset custom: sqm.conf untouched")
    t["wan"]["preset"] = "fibre-pppoe"
    t["wan"].update(mode="pppoe", port="eth0", user="u", password="p")
    _fake_ppp(b3)
    r = b3.plan({"topology": t})
    d = r["diffs"].get("/etc/tuxwall/sqm.conf", "")
    check(r["ok"] and "+LINK=custom" in d and "+OVERHEAD=46" in d and "+MPU=84" in d and "+WAN=ppp0" in d,
          "preset fibre-pppoe: custom framing numbers + WAN=ppp0 (%r)" % d)
    b3.close()
    # no password and none recorded -> refused
    b2 = Box("2nic")
    _fake_ppp(b2)
    t = topo(b2)
    t["wan"] = {"mode": "pppoe", "port": "eth0", "user": "u"}
    r = b2.plan({"topology": t})
    check(not r["ok"] and "password" in r.get("error", ""), "PPPoE without a password: %s" % r.get("error"))
    b.close()
    b2.close()


def t_policy_edits():
    b = Box("3nic")
    before = states(matrix(b))
    check(before["opt1"]["lan"] == "block" and before["lan"]["opt1"] == "block", "policy: sample matrix %s" % before)
    body = {"policy": {"opt1": {"lan": "allow"}, "lan": {"gw": "dns_dhcp"}}}
    r = b.plan(body, ip="10.10.1.9")
    check(r["ok"] and r["matrix_after"]["opt1"]["lan"] == "allow" and r["matrix_after"]["lan"]["gw"] == "dns_dhcp",
          "policy: after %s" % r.get("matrix_after", {}).get("opt1"))
    check(r["lockout"], "policy: lan->gw restriction from the LAN is not flagged")
    u = r["diffs"]["/etc/ufw/user.rules"]
    # the tagged allow must land before the old deny (first match wins)
    nu = P.build(body, "", b.ctx()).files["/etc/ufw/user.rules"]["new"]
    i_tag = nu.find("tuxwall-policy:opt1->lan".encode().hex())
    i_old = nu.find("-A ufw-user-forward -i eth2 -o eth1 -j DROP")
    check(0 <= i_tag < i_old, "policy: tagged rule not before the old deny")
    check("+### tuple ### allow any 53 0.0.0.0/0 any 0.0.0.0/0 in_eth1" in u, "policy: dns rule text")
    check("-A ufw-user-input -i eth1 -p tcp --dport 53 -j ACCEPT" in nu and
          "-A ufw-user-input -i eth1 -p udp --dport 53 -j ACCEPT" in nu, "policy: dns tcp+udp")
    # apply in the sandbox, then the same edit is a no-op; a new edit replaces the tagged rule exactly
    code, out = A.apply(dict(body, plan_hash=r["plan_hash"], ack_lockout=True), "10.10.1.9", root=b.root,
                        runner=Runner(), schedule=lambda *a: None)
    check(code == 200, "policy: sandbox apply %s %s" % (code, out))
    A.confirm(out.get("id"))
    r2 = b.plan(body)
    check(r2["summary"] == "No changes", "policy: re-plan after apply is not empty: %s" % r2.get("changes"))
    r3 = b.plan({"policy": {"opt1": {"lan": "block"}}})
    nu3 = P.build({"policy": {"opt1": {"lan": "block"}}}, "", b.ctx()).files["/etc/ufw/user.rules"]["new"]
    check(nu3.count("tuxwall-policy:opt1->lan".encode().hex()) == 1, "policy: tagged rule not replaced exactly")
    check(r3["matrix_after"]["opt1"]["lan"] == "block", "policy: replace")
    rec = json.loads(b.read(T.CONF))
    check(rec["policy"]["cells"]["opt1"]["lan"] == "allow", "policy: record cells %s" % rec.get("policy"))
    b.close()


def _add_mdns(box, dev):
    """Append the reflector allow the way the package scripts do (ufw appends)."""
    for fam, path in (("v4", "/etc/ufw/user.rules"), ("v6", "/etc/ufw/user6.rules")):
        t = box.read(path)
        blk = P.ufw_block(fam, False, "allow", dev, proto="udp", dport="5353", comment="mDNS reflector")
        with open(box.root + path, "w") as f:
            f.write(t.replace("### END RULES ###", blk + "### END RULES ###", 1))


def _mdns_order(text, fam, dev):
    """(index of the 5353 allow, index of the tagged gateway deny-all) on dev."""
    pre = "ufw-user-input" if fam == "v4" else "ufw6-user-input"
    return (text.find("-A %s -i %s -p udp --dport 5353 -j ACCEPT" % (pre, dev)),
            text.find("-A %s -i %s -j DROP" % (pre, dev)))


def _items(r):
    return [i for c in r.get("changes") or [] for i in c.get("items") or []]


def t_policy_mdns():
    files = (("v4", "/etc/ufw/user.rules"), ("v6", "/etc/ufw/user6.rules"))
    # 1) the reflector rule is there first, then the network gets 'DNS + DHCP only'
    b = Box("3nic")
    _add_mdns(b, "eth1")
    body = {"policy": {"lan": {"gw": "dns_dhcp", "opt1": "allow"}}}
    r = b.plan(body, ip="10.10.1.9")
    check(r["ok"] and r["matrix_after"]["lan"]["gw"] == "dns_dhcp", "mdns: plan %s" % r.get("error"))
    res = P.build(body, "", b.ctx())
    for fam, path in files:
        a, d = _mdns_order(res.files[path]["new"], fam, "eth1")
        check(0 <= a < d, "mdns: %s allow 5353 not before the gateway deny (%d, %d)" % (fam, a, d))
        check(res.files[path]["new"].count("--dport 5353") == 1, "mdns: %s rule duplicated" % fam)
    check(any("mDNS" in c and "5353" in c for c in _items(r)), "mdns: change not listed: %s" % r["changes"])
    code, out = A.apply(dict(body, plan_hash=r["plan_hash"], ack_lockout=True), "10.10.1.9", root=b.root,
                        runner=Runner(), schedule=lambda *a: None)
    check(code == 200, "mdns: sandbox apply %s %s" % (code, out))
    A.confirm(out.get("id"))
    check(b.plan(body)["summary"] == "No changes", "mdns: re-plan after apply is not empty")
    b.close()
    # 2) the policy block is there first and the reflector rule is appended later (package upgrade):
    #    the next plan, with no edit at all, puts it back in front
    b = Box("3nic")
    r = b.plan(body, ip="10.10.1.9")
    code, out = A.apply(dict(body, plan_hash=r["plan_hash"], ack_lockout=True), "10.10.1.9", root=b.root,
                        runner=Runner(), schedule=lambda *a: None)
    A.confirm(out.get("id"))
    _add_mdns(b, "eth1")
    for fam, path in files:
        a, d = _mdns_order(b.read(path), fam, "eth1")
        check(0 <= d < a, "mdns: fixture should start with the allow behind the deny (%s)" % fam)
    r = b.plan({})
    check(r["ok"] and r["summary"] != "No changes" and any("5353" in c for c in _items(r)),
          "mdns: empty plan does not repair the order: %s" % r.get("changes"))
    res = P.build({}, "", b.ctx())
    for fam, path in files:
        a, d = _mdns_order(res.files[path]["new"], fam, "eth1")
        check(0 <= a < d, "mdns: %s order not repaired (%d, %d)" % (fam, a, d))
    check(r["matrix_after"]["lan"]["gw"] == "dns_dhcp", "mdns: state kept")
    b.close()
    # 3) 'block' means block: the reflector rule stays behind a plain deny
    b = Box("3nic")
    _add_mdns(b, "eth1")
    body = {"policy": {"lan": {"gw": "block"}}}
    r = b.plan(body, ip="10.10.1.9")
    res = P.build(body, "", b.ctx())
    for fam, path in files:
        a, d = _mdns_order(res.files[path]["new"], fam, "eth1")
        check(0 <= d < a, "mdns: %s 'block' must stay ahead of the reflector rule (%d, %d)" % (fam, a, d))
    check(r["matrix_after"]["lan"]["gw"] == "block", "mdns: block state %s" % r["matrix_after"]["lan"]["gw"])
    # another network's rule is never touched
    b.close()
    b = Box("3nic")
    _add_mdns(b, "eth2")
    r = b.plan({"policy": {"lan": {"gw": "dns_dhcp", "opt1": "allow"}}}, ip="10.10.1.9")
    check(not any("5353" in c for c in _items(r)), "mdns: other interface moved: %s" % r["changes"])
    b.close()
    # 4) an isolated (guest-shaped) network, with no path to or from any other network, gets no mDNS
    b = Box("3nic")
    _add_mdns(b, "eth1")
    body = {"policy": {"lan": {"gw": "dns_dhcp"}}}
    check(states(matrix(b))["lan"]["opt1"] == "block" and states(matrix(b))["opt1"]["lan"] == "block",
          "mdns: fixture LAN should be isolated from opt1")
    r = b.plan(body, ip="10.10.1.9")
    res = P.build(body, "", b.ctx())
    for fam, path in files:
        a, d = _mdns_order(res.files[path]["new"], fam, "eth1")
        check(0 <= d < a, "mdns: %s isolated network must not get the reflector rule (%d, %d)" % (fam, a, d))
    check(not any("5353" in c for c in _items(r)), "mdns: isolated network listed a move: %s" % r["changes"])
    b.close()


def t_raw_wg():
    raw = [{"family": "v4", "dir": "in", "dev": "wg0", "target": "ACCEPT", "text": "-A FORWARD -i wg0 -j ACCEPT"},
           {"family": "v4", "dir": "out", "dev": "wg0", "target": "ACCEPT", "text": "-A FORWARD -o wg0 -j ACCEPT"}]
    b = Box("3nic", raw=raw)
    rec = json.loads(b.read(T.CONF))
    rec["vpn"] = [{"id": "wg0", "name": "WireGuard", "device": "wg0", "address": "10.99.0.1/24"}]
    with open(b.root + T.CONF, "w") as f:
        json.dump(rec, f)
    b.rec = rec
    check(b.plan({})["summary"] == "No changes", "raw: empty plan")
    m = states(matrix(b))
    check(m["wg0"]["lan"] == "allow" and m["opt1"]["wg0"] == "allow", "raw: derived %s" % m["wg0"])
    t = topo(b)
    t["opt"].append({"name": "Guest", "device": "eth3", "address": "10.10.50.1/24", "dhcp": True, "ra": False})
    r = b.plan({"topology": t, "presets": {"opt2": "guest"}})
    check(r["ok"] and not r["raw_replaced"] and r["matrix_after"]["opt2"]["wg0"] == "allow",
          "raw: a preset on a new network must not replace the raw rules")
    r = b.plan({"policy": {"opt1": {"wg0": "block"}}})
    check(r["ok"] and r["raw_replaced"], "raw: not replaced %s" % r.get("error"))
    acts = [g["actions"] for g in r["changes"] if g["step"] == "ufw"][0]
    check("iptables -D FORWARD -i wg0 -j ACCEPT" in acts and "iptables -D FORWARD -o wg0 -j ACCEPT" in acts, "raw: actions %s" % acts)
    check(any("bypass ufw" in w for w in r["warnings"]), "raw: warning")
    ma = r["matrix_after"]
    check(ma["opt1"]["wg0"] == "block" and ma["wg0"]["lan"] == "allow" and ma["lan"]["wg0"] == "allow"
          and ma["wg0"]["opt1"] == "allow", "raw: preserved cells %s / %s" % (ma["wg0"], ma["lan"]))
    rec_new = json.loads(P.build({"policy": {"opt1": {"wg0": "block"}}}, "", b.ctx()).files[T.CONF]["new"])
    check(rec_new["policy"].get("wg_raw_forward") is False, "raw: record flag")
    # sandbox apply runs the raw deletion, rollback re-inserts it
    run = Runner()
    code, out = A.apply({"policy": {"opt1": {"wg0": "block"}}, "plan_hash": r["plan_hash"]}, root=b.root,
                        runner=run, schedule=lambda *a: None, raw=raw)
    check(code == 200 and "iptables -D FORWARD -i wg0 -j ACCEPT" in run.calls, "raw: apply %s %s" % (code, run.calls))
    A.rollback(out.get("id"))
    check("iptables -I FORWARD 1 -i wg0 -j ACCEPT" in run.calls, "raw: rollback re-insert %s" % run.calls[-6:])
    b.close()


def t_apply_sandbox():
    b = Box("3nic")
    t = topo(b)
    t["opt"][0]["address"] = "10.10.40.1/24"
    body = {"topology": t}
    r = b.plan(body)
    # 3.4.2: open by default; only the explicit opt-in "apply_locked": "always" locks (423, nothing written)
    rec = json.loads(b.read(T.CONF))
    rec["apply_locked"] = "always"
    with open(b.root + T.CONF, "w") as f:
        json.dump(rec, f)
    h_locked = b.digest()
    run = Runner()
    code, out = A.apply(dict(body, plan_hash=r["plan_hash"]), root=b.root, runner=run)
    check(code == 423 and out.get("locked") and '"apply_locked": "always"' in out["error"], "opt-in lock: %s %s" % (code, out))
    check(b.digest() == h_locked and not run.calls, "opt-in lock: something was touched")
    check(not os.path.exists(b.root + A.SNAP_DIR), "opt-in lock: snapshot written")
    check(A.is_locked(b.root) and b.plan(body).get("apply_locked") is True
          and b.plan(body).get("lock_message"), "opt-in lock: plan says so (apply_locked + lock_message)")
    for val, what in ((True, "true written by TuxWall <= 3.4.1"), (None, "absent"), (False, "false"),
                      ("yes", "other values")):
        rec2 = dict(rec)
        if val is None:
            rec2.pop("apply_locked")
        else:
            rec2["apply_locked"] = val
        with open(b.root + T.CONF, "w") as f:
            json.dump(rec2, f)
        check(not A.is_locked(b.root) and not T.apply_locked(T._read_json(b.root + T.CONF))
              and b.plan(body).get("apply_locked") is False and not b.plan(body).get("lock_message"),
              "apply_locked %s (%s): open" % (val, what))
    check(not T.apply_locked(None) and not T.apply_locked({}) and T.apply_locked({"apply_locked": "always"}),
          "topology.apply_locked()")
    import inspect
    check("apply_locked" not in inspect.getsource(T.detect),
          "a freshly detected record does not write the old lock default")
    rec["apply_locked"] = True          # the old default stays in the file, untouched, and does not lock
    with open(b.root + T.CONF, "w") as f:
        f.write(json.dumps(rec, indent=2) + "\n")
    r = b.plan(body)
    h0 = b.digest()
    # stale hash
    code, out = A.apply(dict(body, plan_hash="0000"), root=b.root, runner=run)
    check(code == 409 and b.digest() == h0, "hash: %s" % code)
    # apply -> rollback (manual)
    run = Runner()
    code, out = A.apply(dict(body, plan_hash=r["plan_hash"]), root=b.root, runner=run, schedule=lambda *a: None)
    check(code == 200 and b.digest() != h0, "apply: %s %s" % (code, out.get("error")))
    want = ["ufw status numbered", "iptables-save", "ip6tables-save", "netplan apply",
            "systemctl restart kea-dhcp4-server", "systemctl restart unbound", "ufw reload"]
    seq = [c for c in run.calls if c in want]
    check(seq == want, "apply: action order %s" % run.calls)
    check("10.10.40.0/24" in b.read("/etc/kea/kea-dhcp4.conf"), "apply: kea written")
    check(oct(os.stat(b.root + "/etc/netplan/50-cloud-init.yaml").st_mode & 0o777) == "0o600", "apply: netplan mode")
    check(A.apply(dict(body, plan_hash=r["plan_hash"]), root=b.root, runner=run)[0] == 409, "apply: second pending apply allowed")
    code, out2 = A.rollback(out["id"])
    check(code == 200 and b.digest() == h0, "rollback: files differ after manual rollback")
    hist = [json.loads(l)["event"] for l in open(b.root + A.HISTORY)]
    check(hist[-3:] == ["apply-start", "apply-done", "rolled-back"], "audit: %s" % hist)
    # timeout rollback
    code, out = A.apply(dict(body, plan_hash=r["plan_hash"]), root=b.root, runner=Runner(), ttl=0.3)
    time.sleep(0.8)
    check(code == 200 and b.digest() == h0 and not A.pending(), "timeout: not rolled back")
    # confirm keeps it
    code, out = A.apply(dict(body, plan_hash=r["plan_hash"]), root=b.root, runner=Runner(), ttl=0.3)
    check(code == 200, "confirm: apply %s %s" % (code, out))
    A.confirm(out.get("id"))
    time.sleep(0.6)
    check(b.digest() != h0 and "10.10.40.1/24" in b.read(T.CONF), "confirm: change not kept")
    b.close()
    # a failing service reload rolls back at once
    b = Box("3nic")
    r = b.plan(body)
    h0 = b.digest()
    run = Runner(fail_on="kea-dhcp4-server")
    code, out = A.apply(dict(body, plan_hash=r["plan_hash"]), root=b.root, runner=run)
    check(code == 500 and b.digest() == h0 and not A.pending(), "fail: not rolled back (%s)" % code)
    check(run.calls.count("netplan apply") == 2, "fail: services not reloaded after restore %s" % run.calls)
    # apply after reboot: files only
    run = Runner()
    code, out = A.apply(dict(body, plan_hash=r["plan_hash"], after_reboot=True), root=b.root, runner=run)
    check(code == 200 and out["after_reboot"] and not [c for c in run.calls if "restart" in c or "apply" in c],
          "after-reboot: services touched %s" % run.calls)
    A.rollback(out["id"])
    check(b.digest() == h0, "after-reboot: rollback")
    # lockout needs an explicit ack
    t2 = topo(b)
    t2["lan"]["address"] = "10.10.5.1/24"
    r = b.plan({"topology": t2}, ip="10.10.1.20")
    code, out = A.apply({"topology": t2, "plan_hash": r["plan_hash"]}, "10.10.1.20", root=b.root, runner=Runner())
    check(code == 409 and out.get("lockout") and b.digest() == h0, "lockout: no ack needed")
    b.close()


# ---------------------------------------------------------------- VLAN tab

APS = {"status": "ok", "vlans": [], "vaps": [
    {"ap": "AP1", "ssid": "Home IoT", "network": "IoT", "clients": 4, "up": True},
    {"ap": "AP2", "ssid": "Home IoT", "network": "IoT", "clients": 2, "up": True},
    {"ap": "AP1", "ssid": "Home", "network": "lan", "clients": 3, "up": True}]}


def _write(box, path, text):
    os.makedirs(os.path.dirname(box.root + path), exist_ok=True)
    with open(box.root + path, "w") as f:
        f.write(text)


def _leases(box, n_active, subnet_id=2, net="10.10.20"):
    now = int(time.time())
    lines = ["address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context"]
    for k in range(n_active):
        lines.append("%s.%d,aa:bb:cc:00:00:%02x,,3600,%d,%d,0,0,h%d,0," % (net, 30 + k, k, now + 3000, subnet_id, k))
    lines.append("%s.99,aa:bb:cc:00:00:99,,3600,%d,%d,0,0,old,0," % (net, now - 10, subnet_id))  # expired
    _write(box, P.KEA_LEASES, "\n".join(lines) + "\n")


def _vplan(box, body, aps=None):
    T.SYS_NET = box.root + "/sys/class/net"
    return P.plan(body, ctx=P.Ctx(root=box.root, raw=copy.deepcopy(box.raw), validate=False, aps=aps))


def t_vlan_tab():
    # no edits: vlans.json is compared semantically (key order, indent, newline)
    b = Box("vlan")
    _write(b, T.VLAN_FILE, json.dumps({"eth1.20": {"parent": "eth1", "vlan_id": 20, "address": "10.10.20.1/24",
                                                   "label": "IoT"}}, separators=(",", ":")))
    r = _vplan(b, {}, APS)
    check(r["ok"] and r["summary"] == "No changes", "vlan-tab: no-edit plan has changes: %s" % r.get("changes"))
    r = _vplan(b, {"topology": topo(b)}, APS)
    check(r["ok"] and r["summary"] == "No changes", "vlan-tab: echoed topology has changes: %s" % r.get("changes"))
    b.close()

    # add a VLAN (as the VLANs tab's Add VLAN routes it into the editor)
    b = Box("vlan")
    t = topo(b)
    t["opt"].append({"name": "Guest", "vlan": 30, "parent": "eth1", "address": "10.10.30.1/24", "dhcp": True,
                     "ra": False, "pool": "10.10.30.100-10.10.30.200"})
    r = _vplan(b, {"topology": t, "presets": {"opt2": "guest"}}, APS)
    check(r["ok"], "vlan-add: %s" % r.get("error"))
    paths = [f["path"] for f in r["files"]]
    np = r["diffs"].get("/etc/netplan/99-tuxwall-vlans.yaml", "")
    check("+    eth1.30:" in np and "+      id: 30" in np, "vlan-add: netplan diff %r" % np)
    check("/etc/tuxwall/vlans.json" in paths, "vlan-add: vlans.json mirror not rendered %s" % paths)
    vj = r["diffs"]["/etc/tuxwall/vlans.json"]
    check('+  "eth1.30": {' in vj and '"label": "Guest"' in vj and '"vlan_id": 30' in vj, "vlan-add: vlans.json diff %r" % vj)
    check("10.10.30.100-10.10.30.200" in r["diffs"].get("/etc/kea/kea-dhcp4.conf", ""), "vlan-add: kea pool")
    check(r["matrix_after"]["opt2"]["lan"] == "block" and r["matrix_after"]["lan"]["opt2"] == "block"
          and r["matrix_after"]["opt2"]["wan"] == "allow", "vlan-add: guest preset %s" % r["matrix_after"].get("opt2"))
    check(not any("SSID" in w for w in r["warnings"]), "vlan-add: unexpected SSID warning %s" % r["warnings"])
    b.close()

    # edit the pool of an existing VLAN: Kea only (+ the record), no netplan / mirror change
    b = Box("vlan")
    t = topo(b)
    t["opt"][0]["pool"] = "10.10.20.100-10.10.20.150"
    r = _vplan(b, {"topology": t}, APS)
    paths = [f["path"] for f in r["files"]]
    check(r["ok"] and "/etc/kea/kea-dhcp4.conf" in paths, "vlan-pool: %s %s" % (r.get("error"), paths))
    check(not [p for p in paths if p.startswith("/etc/netplan/") or p == T.VLAN_FILE], "vlan-pool: extra files %s" % paths)
    k = json.loads(P.build({"topology": t}, "", b.ctx()).files["/etc/kea/kea-dhcp4.conf"]["new"])["Dhcp4"]
    check(k["subnet4"][1]["pools"] == [{"pool": "10.10.20.100-10.10.20.150"}], "vlan-pool: kea %s" % k["subnet4"][1])
    check(any("DHCP pool for IoT" in x for g in r["changes"] for x in g["items"]), "vlan-pool: change text")
    r = _vplan(b, {"topology": dict(t, opt=[dict(t["opt"][0], pool="10.10.21.1-10.10.21.9")])}, APS)
    check(not r["ok"] and "pool" in r.get("error", "").lower(), "vlan-pool: pool outside subnet accepted: %s" % r.get("error"))
    b.close()

    # remove a VLAN that has leases, an SSID, a legacy policy and an unmanaged sibling
    b = Box("vlan")
    _leases(b, 3)
    _write(b, T.VLAN_FILE, json.dumps({
        "eth1.20": {"label": "IoT", "address": "10.10.20.1/24", "vlan_id": 20, "parent": "eth1"},
        "eth1.99": {"label": "Lab", "address": "10.10.99.1/24", "vlan_id": 99, "parent": "eth1"},
        "__policies__": [{"id": "ab12cd34", "src": "eth1.20", "dst": "eth1", "policy": "deny", "proto": "any",
                          "port": "", "rule": "route deny in on eth1.20 out on eth1"},
                         {"id": "ef56ab78", "src": "eth1", "dst": "eth1.99", "policy": "allow", "proto": "any",
                          "port": "", "rule": "route allow in on eth1 out on eth1.99"}]}, indent=2))
    t = topo(b)
    t["opt"] = []
    r = _vplan(b, {"topology": t}, APS)
    check(r["ok"], "vlan-remove: %s" % r.get("error"))
    w = " | ".join(r["warnings"])
    check("3 active DHCP lease(s)" in w, "vlan-remove: lease warning missing: %s" % w)
    check("SSID 'Home IoT' on AP1, AP2" in w and "VLAN 20" in w, "vlan-remove: SSID warning missing: %s" % w)
    check("'Home'" not in w, "vlan-remove: LAN SSID flagged: %s" % w)
    items = [x for g in r["changes"] for x in g["items"]]
    check(any("row and column are removed" in x for x in items), "vlan-remove: policy cells note missing %s" % items)
    check(any("ab12cd34" in x for x in items), "vlan-remove: legacy policy drop not listed %s" % items)
    check(any("DHCP for IoT stops" in x for x in items), "vlan-remove: kea change missing")
    res = P.build({"topology": t}, "", P.Ctx(root=b.root, raw=[], validate=False, aps=APS))
    vj = json.loads(res.files[T.VLAN_FILE]["new"])
    check("eth1.20" not in vj and vj.get("eth1.99", {}).get("label") == "Lab", "vlan-remove: mirror %s" % vj)
    check([p["id"] for p in vj["__policies__"]] == ["ef56ab78"], "vlan-remove: mirror policies %s" % vj["__policies__"])
    check(res.files["/etc/netplan/99-tuxwall-vlans.yaml"]["new"] is None, "vlan-remove: netplan file kept")
    # without AP data (plugin absent): no SSID warning, no failure
    r2 = _vplan(b, {"topology": t}, {"status": "absent"})
    check(r2["ok"] and not any("SSID" in x or "access points" in x for x in r2["warnings"]), "vlan-remove: plugin absent %s" % r2["warnings"])
    r3 = _vplan(b, {"topology": t}, {"status": "error", "error": "ssh timeout"})
    check(any("Could not check the access points" in x for x in r3["warnings"]), "vlan-remove: AP error not reported")
    b.close()

    # re-tag a VLAN (id 20 -> 21): device follows, mirror follows, SSID warned
    b = Box("vlan")
    t = topo(b)
    t["opt"][0].update(vlan=21, device="eth1.21")
    r = _vplan(b, {"topology": t}, APS)
    check(r["ok"] and any("re-tag" in x for x in r["warnings"]), "vlan-retag: %s %s" % (r.get("error"), r["warnings"]))
    res = P.build({"topology": t}, "", b.ctx())
    vj = json.loads(res.files[T.VLAN_FILE]["new"])
    check(list(k for k in vj if not k.startswith("__")) == ["eth1.21"] and vj["eth1.21"]["vlan_id"] == 21, "vlan-retag: mirror %s" % vj)
    check("eth1.21:" in res.files["/etc/netplan/99-tuxwall-vlans.yaml"]["new"], "vlan-retag: netplan")
    b.close()

    # the VLANs tab rows: leases, pool, SSIDs, preset guess, legacy policy cells
    b = Box("vlan")
    _leases(b, 2)
    _write(b, T.VLAN_FILE, json.dumps({
        "eth1.20": {"label": "IoT", "address": "10.10.20.1/24", "vlan_id": 20, "parent": "eth1"},
        "__policies__": [{"id": "ab12cd34", "src": "eth1.20", "dst": "eth1", "policy": "deny", "proto": "any",
                          "port": "", "rule": "route deny in on eth1.20 out on eth1"}]}, indent=2))
    pol = matrix(b)
    check(pol["cells"]["opt1"]["lan"].get("legacy", [{}])[0].get("id") == "ab12cd34", "vlan-view: legacy policy not on its cell")
    check(len(pol["legacy_policies"]) == 1 and pol["legacy_policies"][0]["cell"] == ["opt1", "lan"], "vlan-view: legacy list")
    view = {"topology": b.rec, "bindings": {"opt1": {"kea": {"listening": True, "subnets": [
        {"id": 2, "subnet": "10.10.20.0/24", "pools": ["10.10.20.20-10.10.20.254"], "reservations": 0}]},
        "radvd": {"enabled": False, "prefixes": []}}},
        "inventory": [{"device": "eth1", "kind": "ethernet", "operstate": "up", "carrier": True, "addresses": []},
                      {"device": "eth1.20", "kind": "vlan", "vlan": 20, "parent": "eth1", "operstate": "up",
                       "carrier": True, "addresses": [{"family": "inet", "cidr": "10.10.20.1/24"}]},
                      {"device": "eth1.50", "kind": "vlan", "vlan": 50, "parent": "eth1", "operstate": "up",
                       "carrier": True, "addresses": [{"family": "inet", "cidr": "10.10.50.1/24"}]}]}
    v = P.vlans(P.Ctx(root=b.root, validate=False), view=view, policy=pol, aps=APS)
    rows = {r["device"]: r for r in v["vlans"]}
    iot = rows.get("eth1.20") or {}
    check(iot.get("vlan") == 20 and iot.get("gateway") == "10.10.20.1" and iot.get("subnet") == "10.10.20.0/24", "vlan-view: row %s" % iot)
    check(iot.get("leases") == 2 and iot.get("pools") == ["10.10.20.20-10.10.20.254"] and iot.get("dhcp"), "vlan-view: dhcp %s" % iot)
    check([c["ssid"] for c in iot.get("aps", [])] == ["Home IoT"] and iot["aps"][0]["clients"] == 6, "vlan-view: ssids %s" % iot.get("aps"))
    check(iot["policy"]["preset"]["preset"] == "guest" and iot["policy"]["preset"]["exact"], "vlan-view: preset %s" % iot["policy"]["preset"])
    check([x["id"] for x in iot["policy"]["legacy"]] == ["ab12cd34"], "vlan-view: legacy on row")
    check(rows.get("eth1.50", {}).get("managed") is False, "vlan-view: unmanaged live VLAN not listed")
    check([c["ssid"] for c in v["lan_ssids"]] == ["Home"], "vlan-view: lan ssids %s" % v["lan_ssids"])
    v2 = P.vlans(P.Ctx(root=b.root, validate=False), view=view, policy=pol, aps={"status": "absent"})
    check(v2["ok"] and v2["aps"]["status"] == "absent" and not v2["vlans"][0]["aps"], "vlan-view: plugin absent")
    b.close()


def t_pool_sync():
    """3.6.4: a range saved on the DHCP page is the one Interfaces records. Before, a range
    recorded for a network stayed in interfaces.json, and the next Interfaces apply (of
    anything) put the old range back into Kea."""
    b = Box("3nic")
    conf = b.root + T.CONF
    rec = json.loads(b.read(T.CONF))
    lan_dev = rec["lan"]["device"]
    rec["lan"]["pool"] = "10.10.1.100-10.10.1.200"
    rec["opt"][0].pop("pool", None)
    with open(conf, "w") as f:
        json.dump(rec, f)
    check(not b.plan({"topology": json.loads(b.read(T.CONF))})["files"], "pool sync: the starting point is a no-op")
    # the DHCP page writes a new range into Kea ...
    kp = b.root + "/etc/kea/kea-dhcp4.conf"
    txt = open(kp).read()
    check("10.10.1.100-10.10.1.200" in txt, "pool sync: fixture range")
    with open(kp, "w") as f:
        f.write(txt.replace("10.10.1.100-10.10.1.200", "10.10.1.50-10.10.1.99"))
    r = b.plan({"topology": json.loads(b.read(T.CONF))})
    check("10.10.1.100-10.10.1.200" in r["diffs"].get("/etc/kea/kea-dhcp4.conf", ""),
          "pool sync: without the sync the record's old range would be put back (the bug)")
    # ... and tells the record
    check(T.sync_pool(lan_dev, "10.10.1.50-10.10.1.99", conf) is True
          and json.loads(b.read(T.CONF))["lan"]["pool"] == "10.10.1.50-10.10.1.99", "pool sync: the record follows")
    r = b.plan({"topology": json.loads(b.read(T.CONF))})
    check(not r["files"] and not r.get("errors"), "pool sync: the next plan is a no-op (%r)" % r["files"])
    before = b.read(T.CONF)
    check(T.sync_pool(lan_dev, "10.10.1.50-10.10.1.99", conf) is False and b.read(T.CONF) == before, "pool sync: the same range = no write")
    check(T.sync_pool(rec["opt"][0]["device"], "10.10.20.30-10.10.20.40", conf) is False and b.read(T.CONF) == before,
          "pool sync: a network without a recorded range is left alone (it follows Kea)")
    check(T.sync_pool("eth9", "10.10.9.2-10.10.9.9", conf) is False and T.sync_pool("", "x", conf) is False
          and T.sync_pool(lan_dev, "", conf) is False and T.sync_pool(lan_dev, "1-2", b.root + "/nope.json") is False,
          "pool sync: unknown port, empty values, no record: nothing")
    api = open(os.path.join(os.path.dirname(HERE), "www", "includes", "api_server.py")).read()
    for fn in ("save_dhcp_form", "save_dhcp_subnet"):
        body = api[api.index("def %s(" % fn):]
        body = body[:body.index("\ndef ", 10)]
        check("_dhcp_sync_record(" in body and body.index("_reload_kea()") < body.index("_dhcp_sync_record("),
              "pool sync: %s tells the record after Kea accepted the change" % fn)
    b.close()


def t_tools():
    """Real validators on rendered sandbox configs (root, tools installed)."""
    for kind, edit in (("2nic", lambda t: t["lan"].update(address="10.30.0.1/24")),
                       ("3nic", lambda t: t.update(wan=dict(t["wan"], device="eth1"), lan=dict(t["lan"], device="eth0"))),
                       ("vlan", lambda t: t["opt"].append({"name": "Cam", "vlan": 40, "parent": "eth1",
                                                            "address": "10.10.41.1/24", "dhcp": True, "ra": True}))):
        b = Box(kind)
        t = topo(b)
        edit(t)
        r = b.plan({"topology": t, "policy": {"lan": {"wan": "allow"}}}, validate=True)
        check(r["ok"], "tools %s: %s" % (kind, r.get("error")))
        for v in r.get("validators", []):
            if v["skipped"]:
                print("  skip %-34s %s" % (v["tool"], v["output"][:60]))
                continue
            check(v["ok"], "tools %s: %s failed: %s" % (kind, v["tool"], v["output"][:300]))
            print("  %-4s %-40s %s" % ("ok" if v["ok"] else "FAIL", v["tool"], kind))
        b.close()
    check(not [n for n in os.listdir("/etc/kea") if n.startswith(".tuxwall-plan-")], "tools: kea temp file left")


def t_radvd_path():
    """radvd reads /etc/tuxwall/radvd.conf once its TuxWall drop-in exists
    (the API's sandbox cannot replace /etc/radvd.conf); legacy boxes keep
    the stock path with a warning; the new file falls back to the old one."""
    import backups as B
    legacy_text = sample("2nic")[1]["/etc/radvd.conf"]

    def unlock(b):
        rec = json.loads(b.read(T.CONF))
        rec["apply_locked"] = False
        _write(b, T.CONF, json.dumps(rec, indent=2) + "\n")

    def add_ra(b):
        unlock(b)
        t = topo(b)
        t["opt"].append({"name": "Guest", "device": "eth2", "address": "10.10.30.1/24", "dhcp": True, "ra": True,
                         "pool": "10.10.30.50-10.10.30.99"})
        return {"topology": t, "presets": {"opt1": "guest"}}

    # not migrated: stock path, apply would hit the read-only /etc -> warning
    b = Box("2nic")
    check(T.radvd_conf_path(b.root) == T.RADVD_CONF_LEGACY, "radvd: no drop-in -> stock path")
    res = P.build(add_ra(b), "", b.ctx())
    check(T.RADVD_CONF_LEGACY in res.files and T.RADVD_CONF not in res.files, "radvd legacy: plan writes /etc/radvd.conf")
    check(any("radvd still reads /etc/radvd.conf" in w for w in res.warnings), "radvd legacy: warning")
    b.close()
    # migrated: drop-in + /etc/tuxwall/radvd.conf; the stock file is left alone
    b = Box("2nic")
    _write(b, T.RADVD_DROPIN, "[Service]\n")
    _write(b, T.RADVD_CONF, legacy_text)
    _write(b, T.RADVD_CONF_LEGACY, "# stale, unused\n")
    check(T.radvd_conf_path(b.root) == T.RADVD_CONF and T.radvd_conf_text(b.root) == (T.RADVD_CONF, legacy_text),
          "radvd: drop-in -> /etc/tuxwall/radvd.conf")
    body = add_ra(b)
    res = P.build(body, "", b.ctx())
    f = res.files.get(T.RADVD_CONF) or {}
    check(T.RADVD_CONF_LEGACY not in res.files and f.get("old") == legacy_text and "interface eth2 {" in f.get("new", ""),
          "radvd migrated: plan edits /etc/tuxwall/radvd.conf only")
    check(not any("radvd still reads" in w for w in res.warnings), "radvd migrated: no legacy warning")
    r = b.plan(body)
    h0 = b.digest()
    run = Runner()
    code, out = A.apply(dict(body, plan_hash=r["plan_hash"]), root=b.root, runner=run, schedule=lambda *a: None)
    check(code == 200 and "interface eth2 {" in b.read(T.RADVD_CONF) and b.read(T.RADVD_CONF_LEGACY) == "# stale, unused\n",
          "radvd migrated: apply writes the new file, never /etc/radvd.conf (%s %s)" % (code, out.get("error")))
    check("systemctl restart radvd" in run.calls, "radvd migrated: radvd restarted")
    A.rollback(out.get("id"))
    check(b.digest() == h0, "radvd migrated: rollback restores the new file")
    b.close()
    # drop-in present, new file missing: read the stock file, create the new one
    b = Box("2nic")
    _write(b, T.RADVD_DROPIN, "[Service]\n")
    check(T.radvd_conf_text(b.root) == (T.RADVD_CONF, legacy_text), "radvd: fallback read of /etc/radvd.conf")
    body = add_ra(b)
    res = P.build(body, "", b.ctx())
    f = res.files.get(T.RADVD_CONF) or {}
    check(f.get("old") is None and "interface eth1 {" in f.get("new", "") and "interface eth2 {" in f.get("new", ""),
          "radvd fallback: new file created from the stock config")
    r = b.plan(body)
    h0 = b.digest()
    code, out = A.apply(dict(body, plan_hash=r["plan_hash"]), root=b.root, runner=Runner(), schedule=lambda *a: None)
    check(code == 200 and os.path.exists(b.root + T.RADVD_CONF), "radvd fallback: apply creates the new file")
    A.rollback(out.get("id"))
    check(b.digest() == h0 and not os.path.exists(b.root + T.RADVD_CONF), "radvd fallback: rollback removes it again")
    b.close()
    # backups: the new file restarts radvd on restore, the rest of etc/tuxwall tuxwall
    check(B.service_for("etc/tuxwall/radvd.conf") == "radvd" and B.service_for("etc/radvd.conf") == "radvd"
          and B.service_for("etc/tuxwall/interfaces.json") == "tuxwall", "radvd: backup restore service hints")


def t_dhcp_opts():
    """3.6.4: DNS servers and lease time of a network are set in Interfaces > Networks."""
    b = Box("3nic")
    conf = b.root + T.CONF
    rec = json.loads(b.read(T.CONF))
    lan_dev = rec["lan"]["device"]
    kp = "/etc/kea/kea-dhcp4.conf"

    def built(t):
        """(planned Kea document or None, planned record or None)"""
        f = P.build({"topology": t}, "", b.ctx()).files
        return (json.loads(f[kp]["new"]) if kp in f else None,
                json.loads(f[T.CONF]["new"]) if T.CONF in f else None)

    def paths(r):
        return [f["path"] for f in r["files"]]

    def items(r):
        return [x for g in r["changes"] for x in g["items"]]

    def put(path, text):
        with open(b.root + path, "w") as f:
            f.write(text)

    check(json.loads(b.read(kp))["Dhcp4"].get("valid-lifetime") == 86400, "dhcp opts: fixture has a global lease time of 1 day")
    r = b.plan({"topology": rec})
    check(not r["files"], "dhcp opts: a record without dns/lease changes nothing (%r)" % paths(r))
    # other DNS servers + a lease time on the LAN
    t = copy.deepcopy(rec)
    t["lan"].update(dns="9.9.9.9, 149.112.112.112", lease="14400")
    r = b.plan({"topology": t})
    k, nr = built(t)
    check(r["ok"] and k is not None and nr is not None, "dhcp opts: plan %s" % r.get("error"))
    s0 = k["Dhcp4"]["subnet4"][0]
    check({"name": "domain-name-servers", "data": "9.9.9.9, 149.112.112.112"} in s0["option-data"]
          and s0["valid-lifetime"] == 14400 and k["Dhcp4"]["valid-lifetime"] == 86400, "dhcp opts: kea %s" % s0)
    check(k["Dhcp4"]["subnet4"][1] == json.loads(b.read(kp))["Dhcp4"]["subnet4"][1], "dhcp opts: the other network is untouched")
    check(nr["lan"]["dns"] == ["9.9.9.9", "149.112.112.112"] and nr["lan"]["lease"] == 14400, "dhcp opts: record normalised %s" % nr["lan"])
    check(any("DNS servers handed out on LAN: 9.9.9.9, 149.112.112.112" in x for x in items(r))
          and any("lease time on LAN: 4 hours" in x for x in items(r)), "dhcp opts: change text %s" % items(r))
    check(any("DNS filter" in w for w in r["warnings"]), "dhcp opts: bypassing the router is warned about")
    check(set(paths(r)) == {kp, T.CONF}, "dhcp opts: only Kea and the record change %s" % paths(r))
    # the lease time Kea already uses (the global one) is not written again
    t1 = copy.deepcopy(rec); t1["lan"]["lease"] = 86400
    check(kp not in paths(b.plan({"topology": t1})), "dhcp opts: the lease time already in force = Kea untouched")
    # the router plus another server: no bypass warning
    t2 = copy.deepcopy(rec); t2["lan"]["dns"] = ["10.10.1.1", "9.9.9.9"]
    r2 = b.plan({"topology": t2})
    check(r2["ok"] and kp in paths(r2) and not any("DNS filter" in w for w in r2["warnings"]), "dhcp opts: router first = no warning")
    # [] and the router's own address alone both mean "this router"; Kea has that already
    for v in ([], ["10.10.1.1"], "10.10.1.1", ""):
        t3 = copy.deepcopy(rec); t3["lan"]["dns"] = v
        r3 = b.plan({"topology": t3})
        check(r3["ok"] and kp not in paths(r3) and built(t3)[1]["lan"]["dns"] == [],
              "dhcp opts: %r = this router, Kea untouched (%s)" % (v, paths(r3)))
    # applied, the next plan is a no-op
    put(kp, json.dumps(k, indent=4))
    put(T.CONF, json.dumps(nr))
    r = b.plan({"topology": json.loads(b.read(T.CONF))})
    check(r["ok"] and kp not in paths(r), "dhcp opts: applied = Kea is not touched again (%s)" % paths(r))
    # back to the router
    t4 = json.loads(b.read(T.CONF)); t4["lan"]["dns"] = []
    r4 = b.plan({"topology": t4})
    k4 = built(t4)[0]
    check(r4["ok"] and k4 and {"name": "domain-name-servers", "data": "10.10.1.1"} in k4["Dhcp4"]["subnet4"][0]["option-data"]
          and any("this router (10.10.1.1)" in x for x in items(r4)), "dhcp opts: back to this router %s" % items(r4))
    # the DHCP page changes both: the record follows, and the next plan leaves Kea alone
    k["Dhcp4"]["subnet4"][0]["valid-lifetime"] = 3600
    for od in k["Dhcp4"]["subnet4"][0]["option-data"]:
        if od["name"] == "domain-name-servers":
            od["data"] = "1.1.1.1"
    put(kp, json.dumps(k, indent=4))
    check(kp in paths(b.plan({"topology": json.loads(b.read(T.CONF))})), "dhcp opts: without the sync the record would undo the DHCP page (the bug)")
    check(T.sync_dhcp(lan_dev, None, ["1.1.1.1"], 3600, conf) is True, "dhcp opts: sync writes")
    now = json.loads(b.read(T.CONF))["lan"]
    check(now["dns"] == ["1.1.1.1"] and now["lease"] == 3600, "dhcp opts: record follows %s" % now)
    check(kp not in paths(b.plan({"topology": json.loads(b.read(T.CONF))})), "dhcp opts: after the sync Kea is left alone")
    before = b.read(T.CONF)
    check(T.sync_dhcp(lan_dev, None, ["1.1.1.1"], 3600, conf) is False and b.read(T.CONF) == before, "dhcp opts: same values = no write")
    check(T.sync_dhcp(rec["opt"][0]["device"], None, ["8.8.8.8"], 7200, conf) is False and b.read(T.CONF) == before,
          "dhcp opts: a network without recorded values is left alone")
    check(T.sync_dhcp(lan_dev, None, ["10.10.1.1"], 3600, conf) is True and json.loads(b.read(T.CONF))["lan"]["dns"] == [],
          "dhcp opts: the router's own address is recorded as []")
    # refused values
    for mut, word in ((dict(dns=["nope"]), "IPv4"), (dict(dns=["2001:db8::1"]), "IPv4"),
                      (dict(dns=["1.1.1.%d" % i for i in range(1, 6)]), "at most"),
                      (dict(lease=30), "lease time"), (dict(lease="soon"), "lease time"), (dict(lease=True), "lease time")):
        t5 = copy.deepcopy(rec); t5["lan"].update(mut)
        r5 = b.plan({"topology": t5})
        check(not r5["ok"] and word in r5.get("error", ""), "dhcp opts: %r refused (%s)" % (mut, r5.get("error")))
    # DHCP off: the values leave the record
    t6 = copy.deepcopy(rec); t6["opt"][0].update(dhcp=False, dns=["9.9.9.9"], lease=3600)
    r6 = b.plan({"topology": t6})
    o6 = (built(t6)[1] or {"opt": [{}]})["opt"][0]
    check(r6["ok"] and "dns" not in o6 and "lease" not in o6 and o6.get("dhcp") is False, "dhcp opts: off = not recorded %s" % o6)
    # a new network with its own values
    t7 = copy.deepcopy(rec)
    t7["opt"].append({"name": "Lab", "vlan": 77, "parent": lan_dev, "address": "10.10.77.1/24", "dhcp": True,
                      "ra": False, "dns": ["9.9.9.9"], "lease": 14400})
    r7 = b.plan({"topology": t7})
    new = [x for x in (built(t7)[0] or {"Dhcp4": {"subnet4": []}})["Dhcp4"]["subnet4"] if x.get("subnet") == "10.10.77.0/24"] if r7["ok"] else []
    check(r7["ok"] and new and new[0].get("valid-lifetime") == 14400
          and {"name": "domain-name-servers", "data": "9.9.9.9"} in new[0]["option-data"], "dhcp opts: new network %s %s" % (r7.get("error"), new))
    # a lease time outside Kea's own max is refused in the plan, not by Kea at apply time
    d = json.loads(b.read(kp)); d["Dhcp4"]["max-valid-lifetime"] = 7200
    put(kp, json.dumps(d, indent=4))
    t8 = json.loads(b.read(T.CONF)); t8["lan"]["lease"] = 43200
    r8 = b.plan({"topology": t8})
    check(not r8["ok"] and "max-valid-lifetime" in r8.get("error", ""), "dhcp opts: over max-valid-lifetime refused (%s)" % r8.get("error"))
    api = open(os.path.join(os.path.dirname(HERE), "www", "includes", "api_server.py")).read()
    check("_topology.sync_dhcp(iface, pool, dns, lease, domain=domain)" in api
          and '_dhcp_sync_record(subnet.get("interface"), pools[0]["pool"], dns_list, lifetime, domain)' in api
          and '_dhcp_sync_record(iface, entry["pools"][0]["pool"], dns_list, lease, domain)' in api,
          "dhcp opts: the DHCP page passes DNS, lease and domain to the record")
    # the domain name handed to devices
    b.close()
    b = Box("3nic")
    conf = b.root + T.CONF
    dn = {"name": "domain-name", "data": "lan"}
    t9 = copy.deepcopy(rec); t9["lan"]["domain"] = " lan. "
    r9 = b.plan({"topology": t9})
    k9, n9 = built(t9)
    check(r9["ok"] and dn in k9["Dhcp4"]["subnet4"][0]["option-data"] and n9["lan"]["domain"] == "lan"
          and dn not in k9["Dhcp4"]["subnet4"][1].get("option-data", [])
          and any("Domain name handed out on LAN: lan." in x for x in items(r9)), "dhcp opts: domain set %s" % items(r9))
    put(kp, json.dumps(k9, indent=4)); put(T.CONF, json.dumps(n9))
    check(kp not in paths(b.plan({"topology": json.loads(b.read(T.CONF))})), "dhcp opts: domain applied = Kea left alone")
    t10 = json.loads(b.read(T.CONF)); t10["lan"]["domain"] = ""
    r10 = b.plan({"topology": t10})
    k10 = built(t10)[0]
    check(r10["ok"] and k10 and not [x for x in k10["Dhcp4"]["subnet4"][0]["option-data"] if x["name"] == "domain-name"]
          and any("Domain name handed out on LAN: none." in x for x in items(r10)), "dhcp opts: domain cleared %s" % items(r10))
    # a search domain equal to the domain name (what the installer writes) moves with it; another one stays
    k12 = json.loads(json.dumps(k9))
    k12["Dhcp4"]["subnet4"][0]["option-data"][2:2] = [{"name": "domain-search", "data": "lan"}]
    k12["Dhcp4"]["subnet4"][1].setdefault("option-data", []).append({"name": "domain-search", "data": "lan"})
    put(kp, json.dumps(k12, indent=4))
    t12 = json.loads(b.read(T.CONF)); t12["lan"]["domain"] = "home.example"
    o12 = built(t12)[0]["Dhcp4"]["subnet4"]
    check({"name": "domain-search", "data": "home.example"} in o12[0]["option-data"] and {"name": "domain-name", "data": "home.example"} in o12[0]["option-data"]
          and {"name": "domain-search", "data": "lan"} in o12[1]["option-data"]
          and [x["name"] for x in o12[0]["option-data"]] == [x["name"] for x in k12["Dhcp4"]["subnet4"][0]["option-data"]],
          "dhcp opts: the matching search domain follows, in place %s" % o12[0]["option-data"])
    t12["lan"]["domain"] = ""
    o12 = built(t12)[0]["Dhcp4"]["subnet4"][0]["option-data"]
    check(not [x for x in o12 if x["name"] in ("domain-name", "domain-search")], "dhcp opts: cleared domain takes its search domain along %s" % o12)
    put(kp, json.dumps(k9, indent=4))
    check(T.sync_dhcp(lan_dev, None, None, None, conf, domain="home.example") is True
          and json.loads(b.read(T.CONF))["lan"]["domain"] == "home.example", "dhcp opts: the record follows a domain saved on the DHCP page")
    for bad in ("my domain", "-lan", "a..b", "x" * 70):
        t11 = copy.deepcopy(rec); t11["lan"]["domain"] = bad
        r11 = b.plan({"topology": t11})
        check(not r11["ok"] and "domain name" in r11.get("error", ""), "dhcp opts: domain %r refused (%s)" % (bad, r11.get("error")))
    check(T.kea_domain({"option-data": [dn]}, {}) == "lan" and T.kea_domain({}, {"option-data": [dn]}) == "lan"
          and T.kea_domain({}, {}) == "", "dhcp opts: effective domain")
    check(T.kea_dns({"option-data": [{"name": "domain-name-servers", "data": "1.1.1.1, 9.9.9.9"}]}, {}) == ["1.1.1.1", "9.9.9.9"]
          and T.kea_dns({}, {"option-data": [{"name": "domain-name-servers", "data": "10.0.0.1"}]}) == ["10.0.0.1"]
          and T.kea_lease({}, {"valid-lifetime": 4000}) == 4000 and T.kea_lease({"valid-lifetime": 60}, {"valid-lifetime": 4000}) == 60
          and T.kea_lease({}, {}) is None, "dhcp opts: effective values")
    b.close()


def t_first_address():
    """3.6.4: a network saved without a router address, then given one. Before, only Kea and the
    record changed: the address never reached the port ("DHCP is not running ... the interface has
    no IPv4 address"), and the resolver and Suricata never learned the subnet."""
    b = Box("2nic")

    def step(t, presets=None):
        body = {"topology": t}
        if presets:
            body["presets"] = presets
        r = b.plan(body)
        for path, f in P.build(body, "", b.ctx()).files.items():
            full = b.root + path
            os.makedirs(os.path.dirname(full), exist_ok=True)
            if f.get("new") is None:
                if os.path.exists(full):
                    os.unlink(full)
            else:
                with open(full, "w") as fh:
                    fh.write(f["new"])
        return r

    def items(r):
        return [x for g in r["changes"] for x in g["items"]]

    def stanza():
        for n in sorted(os.listdir(b.root + "/etc/netplan")):
            e = ((T._yaml_load(b.read("/etc/netplan/" + n)) or {}).get("network") or {}).get("ethernets") or {}
            if "eth2" in e:
                return e["eth2"] or {}
        return None

    t = json.loads(b.read(T.CONF))
    t["opt"].append({"name": "Work", "device": "eth2", "address": "", "dhcp": False, "ra": False})
    r = step(t, {"opt1": "internet"})
    check(r["ok"] and any("no router address yet" in w for w in r["warnings"]), "first address: a network without one is warned about %s" % r["warnings"])
    check(stanza() == {"optional": True}, "first address: starting stanza %s" % stanza())
    tx = json.loads(b.read(T.CONF))
    tx["opt"].append({"name": "Empty", "device": "eth0", "address": "", "dhcp": True, "ra": False})
    rx = b.plan({"topology": dict(tx, opt=[dict(tx["opt"][-1], device="eth3")] + tx["opt"][:-1])})
    check(not rx["ok"] and "enter its router address" in rx.get("error", ""),
          "first address: a new network with DHCP on and no address is refused (%s)" % rx.get("error"))
    t = json.loads(b.read(T.CONF))
    t["opt"][0].update(address="10.10.40.1/24", dhcp=True)
    r = step(t)
    paths = [f["path"] for f in r["files"]]
    st = stanza() or {}
    check(r["ok"] and st.get("addresses") == ["10.10.40.1/24"] and st.get("dhcp4") is False and st.get("optional") is True,
          "first address: the port gets it %s (%s)" % (st, paths))
    check(any("Work gets its router address 10.10.40.1/24 on eth2" in x for x in items(r)), "first address: change text %s" % items(r))
    ub = "".join(b.read(T.UNBOUND_DIR + "/" + n) for n in os.listdir(b.root + T.UNBOUND_DIR) if n.endswith(".conf"))
    check("interface: 10.10.40.1" in ub and "access-control: 10.10.40.0/24 allow" in ub, "first address: the resolver answers the new subnet")
    check("10.10.40.0/24" in b.read(T.SURICATA_CONF), "first address: Suricata HOME_NET has the subnet")
    kea = json.loads(b.read("/etc/kea/kea-dhcp4.conf"))["Dhcp4"]
    check("eth2" in kea["interfaces-config"]["interfaces"] and any(x["subnet"] == "10.10.40.0/24" for x in kea["subnet4"]), "first address: Kea serves it")
    r = b.plan({"topology": json.loads(b.read(T.CONF))})
    check(r["ok"] and not r["files"], "first address: then nothing is left to do %s" % [f["path"] for f in r["files"]])
    # ... and giving the address up again takes all of it back
    t = json.loads(b.read(T.CONF))
    t["opt"][0].update(address="", dhcp=False); t["opt"][0].pop("pool", None)
    r = step(t)
    st = stanza() or {}
    check(r["ok"] and "addresses" not in st, "last address: it leaves the port %s" % st)
    ub = "".join(b.read(T.UNBOUND_DIR + "/" + n) for n in os.listdir(b.root + T.UNBOUND_DIR) if n.endswith(".conf"))
    check("10.10.40." not in ub and "10.10.40.0/24" not in b.read(T.SURICATA_CONF), "last address: resolver and Suricata forget the subnet")
    check(not any(x["subnet"] == "10.10.40.0/24" for x in json.loads(b.read("/etc/kea/kea-dhcp4.conf"))["Dhcp4"]["subnet4"]), "last address: Kea stops")
    check(any("gives up its router address 10.10.40.1/24" in x for x in items(r)), "last address: change text %s" % items(r))
    b.close()
    # a VLAN network the same way
    b2 = Box("vlan")
    t = topo(b2)
    t["opt"].append({"name": "Cams", "vlan": 55, "parent": t["opt"][0]["parent"], "address": "", "dhcp": False, "ra": False})
    body = {"topology": t}
    f1 = P.build(body, "", b2.ctx()).files
    for path, f in f1.items():
        if f.get("new") is not None:
            os.makedirs(os.path.dirname(b2.root + path), exist_ok=True)
            with open(b2.root + path, "w") as fh:
                fh.write(f["new"])
    t = json.loads(b2.read(T.CONF))
    t["opt"][-1].update(address="10.10.55.1/24", dhcp=True)
    f2 = P.build({"topology": t}, "", b2.ctx()).files
    vl = "".join(f["new"] or "" for p_, f in f2.items() if p_.startswith("/etc/netplan/"))
    check("10.10.55.1/24" in vl, "first address: a VLAN network gets it too (%s)" % sorted(f2))
    b2.close()


def main():
    tests = [t_no_changes, t_lan_readdress, t_add_opt, t_vlan, t_swap, t_validation, t_wan_schema, t_detect_pppoe, t_pppoe, t_policy_edits, t_policy_mdns, t_raw_wg,
             t_apply_sandbox, t_vlan_tab, t_radvd_path, t_pool_sync, t_dhcp_opts, t_first_address]
    if "--tools" in sys.argv:
        tests.append(t_tools)
    for fn in tests:
        n = len(FAILS)
        fn()
        print("%-18s %s" % (fn.__name__, "ok" if len(FAILS) == n else "FAILED"))
    print("%d checks, %d failed" % (COUNT[0], len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
