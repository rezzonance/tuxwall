#!/usr/bin/env python3
"""Honeypot library check + update (3.4.1), sandboxed:

  python3 tools/canary_libs_check.py

- www/includes/canary_libs.py: installed versions from a fake venv tree,
  OSV/PyPI answered in memory (no network): alias merge, severity, fixed
  versions, relevance (enabled emulator / unused component / unknown),
  update plan (newest fix >= 14 days old, younger fixes held, no-fix,
  zope.interface pinned), incident severity and text, weekly schedule.
- api_server.py wiring: scheduling from the incident monitor, canary:libs
  only while the canary runs, update refusals (confirm, stale or empty
  plan, already running), helper output parsing, systemd-run command.
- pkg/.../canary-libs-update.py with a fake host: backup -> wheels -> test
  copy (loopback, high ports, empty ignore list, file logger only, /etc
  config hidden, PrivateTmp) -> apply the same wheels (--no-deps --no-index)
  -> restart -> verify; failures before apply change nothing, failures after
  apply roll back, a failed rollback says so; spec validation, backup
  retention, --test-only.
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(ROOT, "www", "includes"))
import canary_libs as L  # noqa: E402

PASS = FAIL = 0


def check(cond, name):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", name)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


NOW = 1_800_000_000
DAY = 86400


def iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime(ts))


def rel(ts, yanked=False):
    return [{"packagetype": "bdist_wheel", "upload_time_iso_8601": iso(ts), "yanked": yanked}]


def fake_venv(tmp, pkgs):
    sp = os.path.join(tmp, "venv", "lib", "python3.14", "site-packages")
    os.makedirs(os.path.join(tmp, "venv", "bin"))
    open(os.path.join(tmp, "venv", "bin", "python"), "w").close()
    for name, ver in pkgs:
        d = os.path.join(sp, "%s-%s.dist-info" % (name.replace("-", "_"), ver))
        os.makedirs(d)
        with open(os.path.join(d, "METADATA"), "w") as f:
            f.write("Metadata-Version: 2.1\nName: %s\nVersion: %s\n\nName: not-this\n" % (name, ver))
    os.makedirs(os.path.join(sp, "broken.dist-info"))
    return os.path.join(tmp, "venv")


VULNS = {
    "GHSA-conch-0001": {"id": "GHSA-conch-0001", "aliases": ["CVE-2099-0001", "PYSEC-2099-1"],
                        "summary": "Twisted: DoS in twisted.conch SSH transport",
                        "database_specific": {"severity": "HIGH"},
                        "affected": [{"package": {"name": "twisted", "ecosystem": "PyPI"},
                                      "ranges": [{"events": [{"introduced": "0"}, {"fixed": "26.10.0rc1"}]}]}]},
    "PYSEC-2099-1": {"id": "PYSEC-2099-1", "aliases": ["CVE-2099-0001", "GHSA-conch-0001"],
                     "details": "same issue", "affected": [{"package": {"name": "Twisted", "ecosystem": "PyPI"},
                                                            "ranges": [{"events": [{"fixed": "26.10.0"}]}]}]},
    "GHSA-imap-0002": {"id": "GHSA-imap-0002", "summary": "Twisted: DoS in the IMAP4 server",
                       "database_specific": {"severity": "CRITICAL"},
                       "affected": [{"package": {"name": "twisted", "ecosystem": "PyPI"},
                                     "ranges": [{"events": [{"introduced": "0"}, {"fixed": "26.10.0rc1"}]}]}]},
    "GHSA-asn1-0003": {"id": "GHSA-asn1-0003", "summary": "pyasn1 quadratic decoding",
                       "database_specific": {"severity": "HIGH"},
                       "affected": [{"package": {"name": "pyasn1", "ecosystem": "PyPI"},
                                     "ranges": [{"events": [{"fixed": "0.6.5"}]}]}]},
    "GHSA-zope-0004": {"id": "GHSA-zope-0004", "summary": "zope.interface thing",
                       "database_specific": {"severity": "LOW"},
                       "affected": [{"package": {"name": "zope.interface", "ecosystem": "PyPI"},
                                     "ranges": [{"events": [{"fixed": "9.0"}]}]}]},
    "GHSA-pip-0005": {"id": "GHSA-pip-0005", "summary": "pip tar extraction",
                      "database_specific": {"severity": "MODERATE"},
                      "affected": [{"package": {"name": "pip", "ecosystem": "PyPI"},
                                    "ranges": [{"events": [{"fixed": "26.1"}]}]}]},
    "GHSA-cert-0006": {"id": "GHSA-cert-0006", "summary": "certifi compromised CA",
                       "database_specific": {"severity": "CRITICAL"},
                       "affected": [{"package": {"name": "certifi", "ecosystem": "PyPI"},
                                     "ranges": [{"events": [{"fixed": "2026.10.18"}]}]}]},
    "GHSA-nofix-0007": {"id": "GHSA-nofix-0007", "summary": "scapy parser bug",
                        "database_specific": {"severity": "MODERATE"},
                        "affected": [{"package": {"name": "scapy", "ecosystem": "PyPI"},
                                      "ranges": [{"events": [{"introduced": "0"}]}]}]},
}
BATCH = {"twisted": ["GHSA-conch-0001", "PYSEC-2099-1", "GHSA-imap-0002"], "pyasn1": ["GHSA-asn1-0003"],
         "zope-interface": ["GHSA-zope-0004"], "pip": ["GHSA-pip-0005"], "certifi": ["GHSA-cert-0006"],
         "scapy": ["GHSA-nofix-0007"]}
PYPI = {
    "twisted": {"releases": {"26.4.0": rel(NOW - 200 * DAY), "26.10.0rc1": rel(NOW - 60 * DAY),
                             "26.10.0": rel(NOW - 30 * DAY), "26.11.0": rel(NOW - 3 * DAY),
                             "26.9.0": rel(NOW - 90 * DAY), "27.0.0": rel(NOW - 40 * DAY, yanked=True)}},
    "pyasn1": {"releases": {"0.6.4": rel(NOW - 100 * DAY), "0.6.5": rel(NOW - 5 * DAY)}},
    "pip": {"releases": {"26.3": rel(NOW - 20 * DAY), "26.4.dev1": rel(NOW - 20 * DAY)}},
    "certifi": {"releases": {"2026.11.20": rel(NOW - 15 * DAY)}},
}
PKGS = [("Twisted", "26.4.0"), ("pyasn1", "0.6.4"), ("zope.interface", "7.2"), ("pip", "25.1"),
        ("certifi", "2026.7.22"), ("scapy", "2.8.0"), ("idna", "3.20")]
CONF = {"ssh.enabled": True, "ssh.port": 22, "redis.enabled": True, "redis.port": 6379,
        "snmp.enabled": False, "logger": {"class": "PyLogger", "kwargs": {"handlers": {
            "slack": {"webhook_url": "http://127.0.0.1:8008/api/canary/hit?token=x"}}}}}


class Fetch:
    def __init__(self, fail_batch=False):
        self.urls = []
        self.fail_batch = fail_batch

    def __call__(self, url, data=None):
        self.urls.append(url)
        if url == L.OSV_BATCH_URL:
            if self.fail_batch:
                raise OSError("network unreachable")
            return {"results": [{"vulns": [{"id": i, "modified": "m"} for i in
                                           BATCH.get(L.norm(q["package"]["name"]), [])]} for q in data["queries"]]}
        if url.startswith("https://api.osv.dev/v1/vulns/"):
            return VULNS[url.rsplit("/", 1)[1]]
        if url.startswith("https://pypi.org/pypi/"):
            return PYPI[url.split("/")[4]]
        raise AssertionError("unexpected URL " + url)


def t_versions():
    order = ["1.0.dev1", "1.0a1", "1.0rc1", "1.0", "1.0.post1", "1.1", "26.4.0", "26.10.0rc1", "26.10.0"]
    check(sorted(reversed(order), key=L.vkey) == order, "PEP 440 ordering (dev < a < rc < final < post)")
    check(L.vkey("1.0") == L.vkey("1.0.0"), "trailing zeros equal")
    check(L.is_stable("26.10.0") and not L.is_stable("26.10.0rc1") and not L.is_stable("1.0.dev3"),
          "pre/dev releases are not stable")
    check(L.vkey("not a version") is None and not L.vlt("x", "1.0"), "garbage versions never compare")


def t_check():
    tmp = tempfile.mkdtemp(prefix="canary-libs-")
    try:
        venv = fake_venv(tmp, PKGS)
        inst = L.installed(venv)
        check(inst.get("twisted") == ("Twisted", "26.4.0") and inst.get("zope-interface") == ("zope.interface", "7.2")
              and len(inst) == len(PKGS), "installed versions from METADATA headers only (%r)" % (inst,))
        f = Fetch()
        cache = {}
        r = L.check(venv=venv, conf=CONF, fetch=f, now=NOW, cache=cache)
        check(r["ok"] and r["packages"] == len(PKGS), "check ok")
        check(all(u.startswith(("https://api.osv.dev/", "https://pypi.org/pypi/")) for u in f.urls),
              "outbound only to OSV and PyPI")
        by = {p["name"]: p for p in r["vulnerable"]}
        tw = by["Twisted"]
        check(len(tw["advisories"]) == 2, "GHSA + PYSEC aliases merged into one advisory (%r)" % tw["advisories"])
        conch = next(a for a in tw["advisories"] if a["id"] == "GHSA-conch-0001")
        check(conch["severity"] == "HIGH" and conch["fixed"] == "26.10.0rc1" and "CVE-2099-0001" in conch["aliases"],
              "severity, first fixed version and aliases kept (%r)" % conch)
        check(conch["relevance"] == "enabled" and conch["touches"] == ["ssh"], "conch advisory affects the enabled ssh")
        imap = next(a for a in tw["advisories"] if a["id"] == "GHSA-imap-0002")
        check(imap["relevance"] == "unused", "IMAP advisory: component not used by the emulators")
        check(tw["status"] == "update" and tw["target"] == "26.10.0",
              "plan: newest fix >= 14 days old (26.11.0 is 3 days old, 27.0.0 yanked) (%r)" % tw["target"])
        check(by["pyasn1"]["status"] == "held" and "held until" in by["pyasn1"]["note"]
              and by["pyasn1"]["target"] is None, "fix only in a young release: held (%r)" % by["pyasn1"]["note"])
        check(by["zope.interface"]["status"] == "pinned", "zope.interface is pinned, never planned")
        check(by["pip"]["status"] == "update" and by["pip"]["target"] == "26.3"
              and by["pip"]["advisories"][0]["relevance"] == "unused", "pip: install-time only, update planned")
        check(by["certifi"]["advisories"][0]["relevance"] == "unused",
              "certifi unused while the only webhook is plain HTTP on loopback")
        check(by["scapy"]["status"] == "no-fix", "no fixed version: no-fix")
        check("idna" not in by, "clean packages not listed")
        check(sorted(r["updatable"]) == ["Twisted==26.10.0", "certifi==2026.11.20", "pip==26.3"],
              "updatable specs (%r)" % r["updatable"])
        check(r["severity"] == "warning", "incident severity: HIGH relevant -> warning; CRITICAL unused ignored (%r)"
              % r["severity"])
        sev, title, detail = L.incident(r)
        check(title == "Honeypot libraries have known vulnerabilities" and "Twisted 26.4.0 -> 26.10.0" in detail
              and "affects ssh" in detail and "Security > Deception" in detail, "incident text (%r)" % detail)
        n = len(f.urls)
        L.check(venv=venv, conf=CONF, fetch=f, now=NOW, cache=cache)
        check(sum(1 for u in f.urls[n:] if "/v1/vulns/" in u) == 0, "advisory details cached by id+modified")

        conf2 = dict(CONF, logger={"kwargs": {"handlers": {"x": {"webhook_url": "https://hooks.example/1"}}}})
        r2 = L.check(venv=venv, conf=conf2, fetch=Fetch(), now=NOW)
        cert = next(p for p in r2["vulnerable"] if p["name"] == "certifi")
        check(cert["advisories"][0]["relevance"] == "unknown" and r2["severity"] == "critical",
              "certifi with an HTTPS webhook: CRITICAL counts -> critical")
        bad = L.check(venv=venv, conf=CONF, fetch=Fetch(fail_batch=True), now=NOW)
        check(not bad["ok"] and "OSV query failed" in bad["error"] and L.incident(bad) is None,
              "OSV down: error result, no incident")
        empty = L.check(venv=os.path.join(tmp, "missing"), fetch=Fetch(), now=NOW)
        check(empty["ok"] and not empty["installed"], "no venv: nothing to check")
        only_unused = {"ok": True, "vulnerable": [{"name": "pip", "version": "1", "advisories": [
            {"severity": "CRITICAL", "relevance": "unused", "touches": []}]}]}
        check(L.incident_severity(only_unused["vulnerable"]) == "info", "only unused components -> info")
        check(L.incident({"ok": True, "vulnerable": []}) is None, "clean -> no incident")
        # schedule
        check(L.due(None, NOW) and L.due({}, NOW), "never checked -> due")
        ok_state = {"result": {"ok": True, "checked_at": NOW - DAY}, "attempted_at": NOW - DAY}
        check(not L.due(ok_state, NOW), "checked yesterday -> not due")
        check(L.due(ok_state, NOW + 7 * DAY), "a week later -> due")
        check(not L.due({"result": {}, "attempted_at": NOW - 3600}, NOW), "failed an hour ago -> retry later")
        check(L.due({"result": {}, "attempted_at": NOW - 7 * 3600}, NOW), "failed 7 h ago -> retry")
    finally:
        shutil.rmtree(tmp)


def t_api():
    mod = load("api_server_canary_libs", os.path.join(ROOT, "www", "includes", "api_server.py"))
    tmp = tempfile.mkdtemp(prefix="canary-libs-api-")
    try:
        mod._dec.CANARY_LIBS_FILE = os.path.join(tmp, "canary-libs.json")
        mod._dec._CANARY_LIBS_STATE["data"] = None
        mod._dec._canary_libs_installed = lambda: True
        started = []
        mod._dec._canary_libs_start = lambda kind, target, args=(), extra=None: started.append(kind) or True
        mod._dec._canary_service_active = lambda: True
        check(mod._dec._canary_libs_conditions() == {} and started == ["check"], "never checked: weekly check started")
        r = L.check(venv=fake_venv(tmp, PKGS), conf=CONF, fetch=Fetch(), now=NOW)
        r["checked_at"] = int(time.time())
        mod._dec._canary_libs_save(result=r, attempted_at=int(time.time()))
        started.clear()
        inc = mod._dec._canary_libs_conditions()
        check(started == [] and inc.get("canary:libs", ("",))[0] == "warning", "fresh result: incident, no new check")
        mod._dec._canary_service_active = lambda: False
        check(mod._dec._canary_libs_conditions() == {}, "canary not running: no incident")
        mod._dec._CANARY_LIBS_STATE["data"] = None
        check(mod._dec._canary_libs_load().get("result", {}).get("updatable") == r["updatable"], "state persisted")
        st = mod._dec.canary_libs_status()
        check(st["installed"] and st["updatable"] == r["updatable"] and "/opt" not in json.dumps(st),
              "status for the card (no paths)")
        mod._dec.CANARY_LIBS_HELPER = __file__
        code, res = mod._dec.canary_libs_update_post({}, "admin1")
        check(code == 400, "update without confirm refused")
        code, res = mod._dec.canary_libs_update_post({"confirm": True}, "admin1")
        check(code == 202 and res["specs"] == r["updatable"] and started == ["update"],
              "update started with the plan (%r %r %r)" % (code, res, started))
        mod._dec._canary_libs_save(result=dict(r, checked_at=int(time.time()) - 2 * DAY))
        code, res = mod._dec.canary_libs_update_post({"confirm": True}, "admin1")
        check(code == 409 and "Check now" in res["error"], "stale plan refused")
        mod._dec._canary_libs_save(result=dict(r, updatable=[]))
        code, res = mod._dec.canary_libs_update_post({"confirm": True}, "admin1")
        check(code == 409, "nothing updatable refused")
        mod._dec._canary_libs_start = lambda *a, **k: False
        mod._dec._canary_libs_save(result=r)
        check(mod._dec.canary_libs_update_post({"confirm": True}, "admin1")[0] == 409, "second job refused")
        ok, msg, _ = mod._dec._canary_libs_parse(0, 'canary-libs: done\nRESULT {"ok": true, "specs": ["a==1"]}')
        check(ok and "a==1" in msg, "parse: updated")
        ok, msg, _ = mod._dec._canary_libs_parse(1, 'RESULT {"ok": false, "error": "test copy: no ssh event"}')
        check(not ok and "nothing changed" in msg, "parse: failed before apply")
        ok, msg, res = mod._dec._canary_libs_parse(2, 'RESULT {"ok": false, "error": "x", "rolled_back": true}')
        check(not ok and "rolled back" in msg and res["rolled_back"], "parse: rolled back")
        ok, msg, _ = mod._dec._canary_libs_parse(3, 'RESULT {"ok": false, "error": "x", "backup": "/opt/b"}')
        check(not ok and "ROLLBACK FAILED" in msg, "parse: rollback failed")
        check(not mod._dec._canary_libs_parse(None, "")[0], "parse: timeout")
        mod._dec.CANARY_LIBS_SYSTEMD_RUN = "/bin/sh"
        cmd = mod._dec._canary_libs_cmd(["a==1"])
        if os.path.isdir("/run/systemd/system"):
            check(cmd[:4] == ["/bin/sh", "--wait", "--pipe", "--collect"] and "--unit=tuxwall-canary-libs" in cmd
                  and cmd[-2:] == [mod._dec.CANARY_LIBS_HELPER, "a==1"], "helper runs via systemd-run (outside the sandbox)")
        import inspect
        src = inspect.getsource(mod._alg._incident_conditions)
        check("_canary_libs_conditions()" in src, "incident monitor schedules the check")
    finally:
        shutil.rmtree(tmp)


# --- the root helper ----------------------------------------------------------
H = load("canary_libs_update", os.path.join(ROOT, "pkg", "usr", "local", "share", "tuxwall", "scripts",
                                            "canary-libs-update.py"))
LIVE_CONF = {"device.node_id": "n", "device.listen_addr": "198.51.100.7", "ip.ignorelist": ["127.0.0.1", "::1"],
             "ssh.enabled": True, "ssh.port": 22, "redis.enabled": True, "redis.port": 6379,
             "vnc.enabled": True, "vnc.port": 5900, "portscan.enabled": True, "snmp.enabled": False,
             "snmp.port": 161, "logger": {"class": "PyLogger", "kwargs": {
                 "formatters": {"plain": {"format": "%(message)s"}},
                 "handlers": {"file": {"class": "logging.FileHandler", "filename": "/var/log/x"},
                              "slack": {"class": "opencanary.logger.SlackHandler",
                                        "webhook_url": "http://127.0.0.1:8008/api/canary/hit?token=s"}}}}}


class FakeHost:
    def __init__(self, fail=None):
        self.fail = fail or set()
        self.log = []
        self.files = {}
        self.dirs = {H.VENV, H.VENV + "/bin/python", H.BACKUP_PREFIX + "20200101000000",
                     H.BACKUP_PREFIX + "20200102000000", H.BACKUP_PREFIX + "20200103000000",
                     "/opt/opencanary.bak-20261202"}
        self.port = 40000
        self.test_conf = None
        self.applied = False

    def run(self, cmd, timeout=300, env=None):
        self.log.append(("run", list(cmd)))
        c = " ".join(cmd)
        if "pip download" in c:
            return (1, "no matching distribution") if "download" in self.fail else (0, "")
        if "pip install" in c:
            if H.TEST_COPY in c:
                return (1, "broken wheel") if "test-install" in self.fail else (0, "")
            self.applied = True
            return (1, "disk full") if "apply" in self.fail else (0, "")
        if cmd[:1] == ["systemd-run"]:
            return (1, "unit exists") if "start-test" in self.fail else (0, "")
        if cmd[:2] == ["systemctl", "restart"]:
            rolled = any(e[0] == "copy" and e[2] == H.VENV for e in self.log)
            return (1, "failed") if "restart" in self.fail and not rolled else (0, "")
        if cmd[:2] == ["systemctl", "is-active"]:
            return 0, "active"
        return 0, ""

    def copytree(self, src, dst):
        self.log.append(("copy", src, dst))
        if "copy-back" in self.fail and dst == H.VENV:
            raise H.Fail("cp failed")
        self.dirs.add(dst)

    def rmtree(self, path):
        self.log.append(("rm", path))
        self.dirs.discard(path)

    def exists(self, path):
        return path in self.dirs

    def glob(self, pattern):
        return sorted(d for d in self.dirs if d.startswith(pattern.rstrip("*")))

    def read_json(self, path):
        return json.loads(json.dumps(LIVE_CONF))

    def mkdtemp(self, prefix):
        self.log.append(("mkdtemp", prefix))
        return "/run/" + prefix + "x"

    def chown_user(self, path):
        pass

    def write(self, path, text, mode=0o600):
        self.files[path] = text
        if path.endswith(".opencanary.conf"):
            self.test_conf = json.loads(text)

    def read(self, path):
        if path.endswith("opencanary.log"):
            ev = [] if "no-ssh-event" in self.fail else [{"logtype": 4002, "src_host": "127.0.0.1"}]
            return "\n".join(json.dumps(e) for e in ev + [{"logtype": 17001, "src_host": "127.0.0.1"}]) + "\n"
        if path.endswith("twistd.log"):
            return "Traceback (most recent call last)\n" if "traceback" in self.fail else "started\n"
        return ""

    def free_port(self):
        self.port += 1
        return self.port

    def tcp_open(self, host, port):
        self.log.append(("probe", host, port))
        return "no-listener" not in self.fail

    def banner(self, host, port):
        return "" if "no-banner" in self.fail and self.applied and not any(
            e[0] == "copy" and e[2] == H.VENV for e in self.log) else "SSH-2.0-OpenSSH_5.1p1 Debian-4"

    def redis_command(self, host, port):
        self.log.append(("redis", port))
        return b"-ERR"

    def ssh_login(self, port, tmp):
        self.log.append(("ssh", port))
        return 255, "Permission denied"

    def sleep(self, s):
        pass

    def listeners(self):
        if "no-wan" in self.fail and not any(e[0] == "copy" and e[2] == H.VENV for e in self.log):
            return ""
        return "\n".join("LISTEN 0 50 198.51.100.7:%d 0.0.0.0:* users:((\"twistd\",pid=9,fd=%d))" % (p, p)
                         for p in (22, 5900, 6379))


def run_helper(fail=None, test_only=False, specs=("Twisted==26.10.0", "pip==26.3")):
    h = FakeHost(fail)
    up = H.Updater(h, list(specs), stamp="20991231235959")
    code = up.run_test_only() if test_only else up.run()
    return code, up.result, h


def idx(h, pred):
    return next((i for i, e in enumerate(h.log) if pred(e)), None)


def t_helper():
    import io
    import contextlib
    with contextlib.redirect_stdout(io.StringIO()):
        code, res, h = run_helper()
    check(code == 0 and res["ok"] and res["stage"] == "done", "update succeeds (%r)" % res)
    i_backup = idx(h, lambda e: e[0] == "copy" and e[2].startswith(H.BACKUP_PREFIX))
    i_dl = idx(h, lambda e: e[0] == "run" and "download" in e[1])
    i_test = idx(h, lambda e: e[0] == "run" and e[1][:1] == ["systemd-run"])
    i_apply = idx(h, lambda e: e[0] == "run" and "install" in e[1] and H.TEST_COPY not in " ".join(e[1]))
    i_restart = idx(h, lambda e: e[0] == "run" and e[1][:2] == ["systemctl", "restart"])
    check(None not in (i_backup, i_dl, i_test, i_apply, i_restart) and i_backup < i_dl < i_test < i_apply < i_restart,
          "order: backup -> download -> test copy -> apply -> restart")
    dl = h.log[i_dl][1]
    check("--no-deps" in dl and "--only-binary=:all:" in dl, "download: wheels only, no deps")
    ap = h.log[i_apply][1]
    check(ap[0] == H.VENV + "/bin/python" and "--no-deps" in ap and "--no-index" in ap and "--find-links" in ap,
          "apply: the downloaded wheels only (--no-deps --no-index)")
    tst = h.log[i_test][1]
    check("TemporaryFileSystem=/etc/opencanaryd" in tst and "User=opencanary" in tst and "PrivateTmp=yes" in tst
          and any(a.startswith("RuntimeMaxSec=") for a in tst) and H.TEST_COPY + "/bin/python" in tst,
          "test copy: own unit, /etc config hidden, unprivileged, private /tmp, time-limited")
    c = h.test_conf
    check(c["device.listen_addr"] == "127.0.0.1" and c["ip.ignorelist"] == [], "test config: loopback, empty ignore list")
    check(list(c["logger"]["kwargs"]["handlers"]) == ["file"] and "webhook" not in json.dumps(c)
          and "token" not in json.dumps(c), "test config: file logger only (no webhook, no token)")
    check(all(c[m + ".port"] > 1024 for m in ("ssh", "redis", "vnc")) and c["portscan.enabled"] is False
          and c["snmp.enabled"] is False, "test config: high ports, portscan off")
    check(idx(h, lambda e: e[0] == "ssh") is not None and idx(h, lambda e: e[0] == "redis") is not None,
          "test copy: SSH login + Redis command sent")
    check(idx(h, lambda e: e[0] == "rm" and e[1] == H.TEST_COPY) is not None
          and idx(h, lambda e: e[0] == "run" and e[1][:2] == ["systemctl", "stop"] and H.TEST_UNIT in e[1]) is not None,
          "test copy stopped and removed")
    check(res["verified"].get("banner", "").startswith("SSH-") and res["verified"]["listening"] == [22, 5900, 6379],
          "verified: WAN listeners + banner")
    removed = [e[1] for e in h.log if e[0] == "rm" and e[1].startswith(H.BACKUP_PREFIX)]
    check(removed == [H.BACKUP_PREFIX + "20200101000000", H.BACKUP_PREFIX + "20200102000000"]
          and "/opt/opencanary.bak-20261202" in h.dirs, "keeps the 2 newest own backups, never others")

    for fail, what in (("download", "download"), ("test-install", "test install"), ("no-ssh-event", "no ssh"),
                       ("no-listener", "no listener"), ("traceback", "traceback"), ("start-test", "start")):
        with contextlib.redirect_stdout(io.StringIO()):
            code, res, h = run_helper({fail})
        check(code == 1 and not h.applied and idx(h, lambda e: e[0] == "run" and e[1][:2] == ["systemctl", "restart"])
              is None, "%s fails: nothing applied, canary not restarted (%r)" % (what, res["error"]))
    with contextlib.redirect_stdout(io.StringIO()):
        check("no ssh (4002) event" in run_helper({"no-ssh-event"})[1]["error"], "missing 4002 named")

    for fail in ("apply", "restart", "no-wan", "no-banner"):
        with contextlib.redirect_stdout(io.StringIO()):
            code, res, h = run_helper({fail})
        restored = idx(h, lambda e: e[0] == "copy" and e[1].startswith(H.BACKUP_PREFIX) and e[2] == H.VENV)
        check(code == 2 and res["rolled_back"] and restored is not None, "%s after apply: rolled back" % fail)
    with contextlib.redirect_stdout(io.StringIO()):
        code, res, h = run_helper({"apply", "copy-back"})
    check(code == 3 and not res["rolled_back"] and res.get("rollback_error"), "rollback failure reported (exit 3)")

    with contextlib.redirect_stdout(io.StringIO()):
        code, res, h = run_helper(test_only=True)
    check(code == 0 and not h.applied and not [e for e in h.log if e[0] == "copy" and e[1] == H.VENV
                                                and e[2].startswith(H.BACKUP_PREFIX)]
          and idx(h, lambda e: e[0] == "run" and e[1][:2] == ["systemctl", "restart"]) is None,
          "--test-only: no backup, no apply, no restart")

    for bad in (["zope.interface==9.0"], ["x"], ["a==1", "A==2"], ["a==1; rm -rf /"], ["--index-url=http://x"], []):
        try:
            H.parse_specs(bad)
            check(False, "spec refused: %r" % bad)
        except H.Fail:
            check(True, "spec refused: %r" % bad)
    check(H.parse_specs(["Twisted==26.10.0", "zope-event==1.0"]) == ["Twisted==26.10.0", "zope-event==1.0"],
          "valid specs accepted")
    check(H.parse_specs([], allow_empty=True) == [], "--test-only without specs")


t_versions()
t_check()
t_api()
t_helper()
print("canary libs: %d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
