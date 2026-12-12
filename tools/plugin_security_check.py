#!/usr/bin/env python3
"""Plugin file permissions, pinning and integrity checks (sandboxed):

  python3 tools/plugin_security_check.py

www/includes/api_server.py is imported as a module; PLUGINS_DIR and the TOFU
marker point into a temp dir and GitHub is answered from in-memory zip
archives (branch -> commit SHA -> archive). Checks:

- permissions: code/assets 0644, directories 0755, config.json and
  .provenance.json 0600 after install, update and config save (atomic, no
  temp file left); a 0644 config.json from an older version becomes 0600.
- pinning: install resolves the branch to a commit and downloads by SHA;
  .provenance.json records repo/path/commit/content hash; an update is a
  preview first (nothing changes), a wrong confirmation is refused, the
  confirmed content is installed with config kept.
- integrity: tampered code, an unpinned plugin after the first start, a
  group-writable file or a symlink -> the worker never runs, assets are not
  served, list_plugins shows the error, the incident monitor raises
  plugin:<id>:integrity; admin re-pin needs the exact current hash.
- TOFU: plugins without a pin are pinned once at the first start (marker),
  v1 pins are re-recorded in the length-framed v2 hash.
- worker: no preexec_fn (subprocess user/group/extra_groups/umask instead),
  config reaches the worker over stdin.
"""
import importlib.util
import inspect
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGET = os.path.join(ROOT, "www", "includes", "api_server.py")
sys.dont_write_bytecode = True

spec = importlib.util.spec_from_file_location("api_server_plugin_check", TARGET)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

PASS = FAIL = 0


def check(cond, name):
    global PASS, FAIL
    if cond:
        PASS += 1
    else:
        FAIL += 1
        print("FAIL:", name)


def mode(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


MAIN_V1 = '''
def handle(req):
    return {"ok": True, "action": req.get("action"), "token": req.get("config", {}).get("token", ""),
            "uid": __import__("os").getuid()}
'''
MAIN_V2 = MAIN_V1 + "\n# v2\n"
MANIFEST = {"id": "demo", "name": "Demo", "version": "1.0.0", "api": 1,
            "settings": [{"key": "token", "label": "Token", "secret": True},
                         {"key": "host", "label": "Host"}]}


def make_zip(sha, main_src, version="1.0.0", extra=None):
    buf = io.BytesIO()
    top = "tuxwall-%s/plugins/demo-plugin/" % sha
    m = dict(MANIFEST, version=version)
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("tuxwall-%s/README.md" % sha, "repo readme")
        z.writestr(top + "plugin.json", json.dumps(m))
        z.writestr(top + "main.py", main_src)
        z.writestr(top + "web/plugin.js", "console.log('demo');")
        z.writestr(top + "config.json", '{"token": "shipped-should-be-dropped"}')
        for name, data in (extra or {}).items():
            z.writestr(top + name, data)
    return buf.getvalue()


SHA1 = "1" * 40
SHA2 = "2" * 40
GH = {"head": SHA1, "zips": {SHA1: make_zip(SHA1, MAIN_V1)}, "calls": []}


def fake_get(url, accept=None, limit=None, timeout=None):
    GH["calls"].append(url)
    if url.startswith("https://api.github.com/repos/") and "/commits/" in url:
        assert accept == "application/vnd.github.sha"
        return GH["head"].encode()
    if url.startswith("https://api.github.com/repos/"):
        return json.dumps({"default_branch": "main"}).encode()
    if url.startswith("https://codeload.github.com/"):
        sha = url.rsplit("/", 1)[-1]
        if "refs/heads" in url or sha not in GH["zips"]:
            raise ValueError("GitHub: repository, branch or commit not found")
        return GH["zips"][sha]
    raise AssertionError("unexpected URL " + url)


URL = "https://github.com/rezzonance/tuxwall/tree/main/plugins/demo-plugin"


def setup():
    tmp = tempfile.mkdtemp(prefix="plugin-sec-")
    mod._ph.PLUGINS_DIR = os.path.join(tmp, "plugins")
    mod._ph.PLUGIN_TOFU_MARKER = os.path.join(tmp, "plugin-pins-tofu.done")
    mod._ph._plugin_http_get = fake_get
    mod._ph._PLUGIN_PIN_CACHE.clear()
    mod._ph._PLUGIN_INCIDENTS_CACHE.clear()
    mod._ph._plugin_lease_names = lambda: {}
    GH.update(head=SHA1, zips={SHA1: make_zip(SHA1, MAIN_V1)}, calls=[])
    return tmp


def t_install_perms_and_pin():
    tmp = setup()
    try:
        res = mod._ph.install_plugin_from_github({"url": URL}, "admin1")
        check(res.get("ok") and not res.get("updated"), "fresh install ok (%r)" % res)
        pdir = os.path.join(mod._ph.PLUGINS_DIR, "demo")
        check(any("/commits/main" in u for u in GH["calls"]), "branch resolved to a commit via the API")
        check(any(u.endswith("/zip/" + SHA1) for u in GH["calls"]), "archive downloaded by commit SHA")
        check(not any("refs/heads" in u for u in GH["calls"]), "never downloads a branch head")
        check(mode(pdir) == 0o755 and mode(pdir + "/web") == 0o755, "dirs 0755")
        check(mode(pdir + "/main.py") == 0o644 and mode(pdir + "/web/plugin.js") == 0o644, "code/assets 0644")
        check(mode(pdir + "/.provenance.json") == 0o600, "pin file 0600")
        check(not os.path.exists(pdir + "/config.json"), "a config.json shipped in the package is dropped")
        pin = json.load(open(pdir + "/.provenance.json"))
        check(pin.get("repo") == "rezzonance/tuxwall" and pin.get("path") == "plugins/demo-plugin"
              and pin.get("commit") == SHA1 and pin.get("hash_v") == 2, "pin records repo/path/commit (%r)" % pin)
        check(pin.get("content_sha256") == mod._plugin_content_hash(pdir), "pin = content hash of the code")
        check(res["plugin"]["commit"] == SHA1 and res["plugin"]["content_sha256"] == pin["content_sha256"],
              "install answer carries commit + hash")
        check(not [d for d in os.listdir(mod._ph.PLUGINS_DIR) if d.startswith(".")], "no staging dir left")
        # config save: 0600, atomic, pin unaffected
        mod._ph._plugin_save_config("demo", {"config": {"token": "s3cret", "host": "10.0.0.2"}})
        check(mode(pdir + "/config.json") == 0o600, "config.json 0600 after config save")
        check(not [f for f in os.listdir(pdir) if f.endswith(".tmp")], "no temp file left after config save")
        mod._ph._plugin_save_config("demo", {"enabled": False})
        check(mode(pdir + "/config.json") == 0o600, "config.json 0600 after enable/disable")
        mod._ph._plugin_save_config("demo", {"enabled": True})
        check(mod._ph._plugin_pin_status("demo")["state"] == "ok", "config changes do not break the pin")
        # worker gets the config over stdin and runs
        out = mod._ph.plugin_action("demo", "overview", {})
        check(out.get("ok") and out.get("token") == "s3cret" and out.get("action") == "overview",
              "worker runs with config from stdin (%r)" % out)
        lst = mod._ph.list_plugins()["plugins"][0]
        check(lst["pin"]["state"] == "ok" and lst["error"] == "" and lst["enabled"], "list shows pinned ok")
        check(mod._ph.plugin_asset_path("demo", "plugin.js").endswith("web/plugin.js"), "assets served when pinned")
    finally:
        shutil.rmtree(tmp)


def t_update_flow():
    tmp = setup()
    try:
        mod._ph.install_plugin_from_github({"url": URL})
        pdir = os.path.join(mod._ph.PLUGINS_DIR, "demo")
        mod._ph._plugin_save_config("demo", {"config": {"token": "keep-me"}})
        os.chmod(pdir + "/config.json", 0o644)     # as written by 3.3.2
        before = open(pdir + "/main.py").read()
        old_pin = json.load(open(pdir + "/.provenance.json"))
        GH["head"] = SHA2
        GH["zips"][SHA2] = make_zip(SHA2, MAIN_V2, "1.1.0", {"web/new.css": "a{}"})
        prev = mod._ph.install_plugin_from_github({"url": URL})
        check(prev.get("confirm_required") is True, "update without confirmation is a preview")
        check(prev["new"]["commit"] == SHA2 and prev["current"]["commit"] == SHA1, "preview: old/new commit")
        check(prev["current"]["content_sha256"] == old_pin["content_sha256"], "preview: current hash")
        check(prev["changes"]["changed"] == ["main.py", "plugin.json"] and prev["changes"]["added"] == ["web/new.css"],
              "preview: diff summary (%r)" % prev["changes"])
        check(open(pdir + "/main.py").read() == before, "preview changes nothing on disk")
        check(not [d for d in os.listdir(mod._ph.PLUGINS_DIR) if d.startswith(".")], "preview leaves no staging dir")
        try:
            mod._ph.install_plugin_from_github({"url": URL, "commit": SHA2, "confirm_sha256": "0" * 64})
            check(False, "wrong confirmation refused")
        except ValueError:
            check(open(pdir + "/main.py").read() == before, "wrong confirmation refused, nothing changed")
        # upstream moved again between preview and confirm: confirmed commit is installed
        GH["head"] = "3" * 40
        res = mod._ph.install_plugin_from_github({"url": URL, "commit": prev["new"]["commit"],
                                              "confirm_sha256": prev["new"]["content_sha256"]})
        check(res.get("ok") and res.get("updated"), "confirmed update installed (%r)" % res)
        pin = json.load(open(pdir + "/.provenance.json"))
        check(pin["commit"] == SHA2 and pin["content_sha256"] == prev["new"]["content_sha256"]
              and pin.get("previous_commit") == SHA1, "new pin = previewed commit/hash")
        check(open(pdir + "/main.py").read() == MAIN_V2, "new code in place")
        check(json.load(open(pdir + "/config.json")).get("token") == "keep-me", "config kept over the update")
        check(mode(pdir + "/config.json") == 0o600, "config.json 0600 after update (was 0644)")
        check(mode(pdir + "/.provenance.json") == 0o600 and mode(pdir + "/main.py") == 0o644, "perms after update")
        check(not [d for d in os.listdir(mod._ph.PLUGINS_DIR) if d.startswith(".")], "no .old/.staging dir left")
        check(mod._ph._plugin_pin_status("demo")["state"] == "ok", "updated plugin verifies")
    finally:
        shutil.rmtree(tmp)


def t_tamper_and_repin():
    tmp = setup()
    try:
        mod._ph.install_plugin_from_github({"url": URL})
        pdir = os.path.join(mod._ph.PLUGINS_DIR, "demo")
        mod._ph.plugin_action("demo", "overview", {})
        with open(pdir + "/main.py", "a") as f:
            f.write("\nimport os  # injected\n")
        out = mod._ph.plugin_action("demo", "overview", {})
        check(out.get("ok") is False and out.get("integrity") == "refused" and "changed since it was pinned"
              in out.get("error", ""), "tampered main.py: worker refused (%r)" % out)
        lst = mod._ph.list_plugins()["plugins"][0]
        check(lst["enabled"] is False and "refused" in lst["error"] and lst["pin"]["state"] == "mismatch",
              "tampered: list shows the refusal, plugin not loaded")
        try:
            mod._ph.plugin_asset_path("demo", "plugin.js")
            check(False, "tampered: assets refused")
        except ValueError:
            check(True, "tampered: assets refused")
        inc = mod._ph._plugin_incident_conditions()
        check(inc.get("plugin:demo:integrity", ("",))[0] == "critical", "tampered: critical incident (%r)" % inc)
        # tampered web asset too
        with open(pdir + "/main.py", "w") as f:
            f.write(MAIN_V1)
        check(mod._ph._plugin_pin_status("demo")["state"] == "ok", "restored file verifies again")
        with open(pdir + "/web/plugin.js", "a") as f:
            f.write("fetch('/x')")
        check(mod._ph._plugin_pin_status("demo")["state"] == "mismatch", "tampered web asset detected")
        # admin re-pin: preview, stale confirm refused, exact confirm pins
        q = mod._ph.plugin_repin("demo", {}, "admin1")
        check(q.get("confirm_required") and q["content_sha256"] == mod._plugin_content_hash(pdir), "re-pin preview")
        try:
            mod._ph.plugin_repin("demo", {"confirm_sha256": "f" * 64})
            check(False, "re-pin with a stale hash refused")
        except ValueError:
            check(True, "re-pin with a stale hash refused")
        r = mod._ph.plugin_repin("demo", {"confirm_sha256": q["content_sha256"]}, "admin1")
        pin = json.load(open(pdir + "/.provenance.json"))
        check(r.get("ok") and pin.get("pinned_by") == "admin" and pin.get("local_changes") and pin["commit"] == SHA1,
              "re-pinned (commit kept, marked local changes)")
        check(mod._ph.plugin_action("demo", "x", {}).get("ok") is True, "re-pinned plugin runs")
        check(mode(pdir + "/.provenance.json") == 0o600, "re-pin keeps the pin file 0600")
        # group-writable file / symlink: unsafe, never pinned
        os.chmod(pdir + "/main.py", 0o664)
        check(mod._ph._plugin_pin_status("demo")["state"] == "unsafe", "group-writable file -> unsafe")
        check(mod._ph.plugin_action("demo", "x", {}).get("ok") is False, "unsafe: worker refused")
        try:
            mod._ph.plugin_repin("demo", {})
            check(False, "unsafe tree cannot be re-pinned")
        except ValueError:
            check(True, "unsafe tree cannot be re-pinned")
        os.chmod(pdir + "/main.py", 0o644)
        os.symlink("/etc/passwd", pdir + "/web/link.js")
        check(mod._ph._plugin_pin_status("demo")["state"] == "unsafe", "symlink -> unsafe")
        os.unlink(pdir + "/web/link.js")
        check(mod._ph._plugin_pin_status("demo")["state"] == "ok", "clean again")
        # removed pin file -> unpinned
        os.unlink(pdir + "/.provenance.json")
        check(mod._ph._plugin_pin_status("demo")["state"] == "unpinned", "missing pin -> unpinned")
        check(mod._ph.plugin_action("demo", "x", {}).get("ok") is False, "unpinned: worker refused")
        check(mod._ph._plugin_incident_conditions().get("plugin:demo:integrity", ("",))[0] == "warning",
              "unpinned: warning incident")
    finally:
        shutil.rmtree(tmp)


def write_plugin(pdir, main_src=MAIN_V1, cfg=None):
    os.makedirs(pdir + "/web", exist_ok=True)
    json.dump(MANIFEST, open(pdir + "/plugin.json", "w"))
    open(pdir + "/main.py", "w").write(main_src)
    open(pdir + "/web/plugin.js", "w").write("x")
    if cfg is not None:
        json.dump(cfg, open(pdir + "/config.json", "w"))
    for base, dirs, files in os.walk(pdir):
        os.chmod(base, 0o755)
        for f in files:
            os.chmod(os.path.join(base, f), 0o644)


def t_tofu_and_v1():
    tmp = setup()
    try:
        pdir = os.path.join(mod._ph.PLUGINS_DIR, "demo")
        write_plugin(pdir, cfg={"token": "t"})      # pre-3.3.3 install: 0644 config, no pin
        check(mode(pdir + "/config.json") == 0o644, "fixture: legacy 0644 config")
        mod._ph._plugin_pins_startup()
        check(mode(pdir + "/config.json") == 0o600, "startup: legacy config.json -> 0600")
        pin = json.load(open(pdir + "/.provenance.json"))
        check(pin.get("pinned_by") == "tofu" and pin["content_sha256"] == mod._plugin_content_hash(pdir),
              "startup: TOFU pin recorded")
        check(os.path.exists(mod._ph.PLUGIN_TOFU_MARKER) and "demo" in open(mod._ph.PLUGIN_TOFU_MARKER).read(),
              "TOFU marker written with the pinned ids")
        check(mod._ph.plugin_action("demo", "x", {}).get("ok") is True, "TOFU-pinned plugin runs")
        # a plugin appearing after the first start is NOT trusted automatically
        p2 = os.path.join(mod._ph.PLUGINS_DIR, "late")
        write_plugin(p2)
        json.dump(dict(MANIFEST, id="late"), open(p2 + "/plugin.json", "w"))
        mod._ph._plugin_pins_startup()
        check(not os.path.exists(p2 + "/.provenance.json"), "after the marker: no TOFU for new plugins")
        check(mod._ph._plugin_pin_status("late")["state"] == "unpinned", "late plugin refused (unpinned)")
        # v1 pin (3.3.0-3.3.2 install) -> re-recorded as v2 when it matches
        os.unlink(pdir + "/.provenance.json")
        v1 = mod._plugin_content_hash(pdir, 1)
        mod._ph._plugin_write_pin(pdir, {"content_sha256": v1, "source_url": URL, "version": "1.0.0"})
        check(mod._ph._plugin_pin_status("demo")["state"] == "ok", "v1 pin verifies")
        mod._ph._plugin_pins_startup()
        pin = json.load(open(pdir + "/.provenance.json"))
        check(pin.get("hash_v") == 2 and pin.get("content_sha256_v1") == v1
              and pin["content_sha256"] == mod._plugin_content_hash(pdir), "v1 pin re-recorded in v2")
        # TOFU never pins an unsafe tree
        tmp2 = setup()
        try:
            p3 = os.path.join(mod._ph.PLUGINS_DIR, "demo")
            write_plugin(p3)
            os.chmod(p3 + "/main.py", 0o666)
            mod._ph._plugin_pins_startup()
            check(not os.path.exists(p3 + "/.provenance.json"), "TOFU skips a world-writable plugin")
        finally:
            shutil.rmtree(tmp2)
    finally:
        shutil.rmtree(tmp)


def t_hash_and_worker():
    tmp = tempfile.mkdtemp(prefix="plugin-hash-")
    try:
        a, b = os.path.join(tmp, "a"), os.path.join(tmp, "b")
        os.makedirs(a)
        os.makedirs(b)
        open(a + "/m", "w").write("ain.py")
        open(b + "/main.py", "w").write("")
        check(mod._plugin_content_hash(a, 1) == mod._plugin_content_hash(b, 1), "fixture: v1 framing is ambiguous")
        check(mod._plugin_content_hash(a) != mod._plugin_content_hash(b), "v2 framing is not")
        open(a + "/config.json", "w").write("x")
        open(a + "/.provenance.json", "w").write("y")
        open(a + "/.config.json.abc.tmp", "w").write("z")
        h = mod._plugin_content_hash(a)
        os.makedirs(a + "/web")
        open(a + "/web/config.json", "w").write("asset")
        check(mod._plugin_content_hash(a) != h, "nested config.json is code (hashed); top-level one is not")
    finally:
        shutil.rmtree(tmp)
    for name, secret in (("config.json", True), (".provenance.json", True), ("api-secret.txt", True),
                         ("secrets.py", False), ("main.py", False), ("plugin.json", False)):
        check(mod._ph._plugin_secret_name(name) is secret, "secret file classification: %s" % name)
    src = inspect.getsource(mod._ph.plugin_action)
    check("preexec_fn=" not in src, "plugin worker: no preexec_fn")
    check('"extra_groups": []' in src and "umask=0o077" in src and '"user": uid' in src,
          "plugin worker: subprocess user/group/extra_groups/umask")
    check("RLIMIT_CORE" in mod._ph.PLUGIN_WORKER_CODE, "plugin worker: no core dumps")


STUB_MAIN = '''
import json, os, time
def handle(req):
    cfg = req.get("config") or {}
    with open(cfg["marker"], "a") as f:
        f.write(req.get("action", "") + "\\n")
    mode = cfg.get("mode", "")
    if mode == "raise":
        raise RuntimeError("stub exploded")
    if mode == "slow":
        time.sleep(30)
    if mode == "quiet":
        return {"ok": True, "incidents": []}
    return {"ok": True, "incidents": [
        {"key": "ap-down:ap1", "severity": "critical", "title": "AP down", "detail": "ap1 unreachable"},
        {"key": "odd", "severity": "bogus", "title": "Odd severity"},
        {"title": "no key - ignored"}, "not a dict"]}
'''


def make_stub(pid, mode, marker, extra=None):
    pdir = os.path.join(mod._ph.PLUGINS_DIR, pid)
    os.makedirs(pdir, mode=0o755)
    with open(pdir + "/plugin.json", "w") as f:
        json.dump(dict({"id": pid, "name": "Stub " + pid, "version": "1.0.0", "api": 1, "alerts": True,
                        "settings": [{"key": "mode", "label": "Mode"}]}, **(extra or {})), f)
    with open(pdir + "/main.py", "w") as f:
        f.write(STUB_MAIN)
    for name in ("plugin.json", "main.py"):
        os.chmod(os.path.join(pdir, name), 0o644)
    set_stub_mode(pid, mode, marker)
    mod._ph._plugin_write_pin(pdir, {"content_sha256": mod._plugin_content_hash(pdir), "hash_v": 2,
                                 "commit": "0" * 40, "pinned_by": "test"})
    return pdir


def set_stub_mode(pid, mode, marker):
    path = os.path.join(mod._ph.PLUGINS_DIR, pid, "config.json")
    with open(path, "w") as f:
        json.dump({"mode": mode, "marker": marker}, f)
    os.chmod(path, 0o600)


def runs(marker):
    try:
        return open(marker).read().count("incidents")
    except FileNotFoundError:
        return 0


def t_plugin_incidents():
    """F-1 (3.4.1): the incident monitor runs plugin incident checks again,
    in the background, bounded and isolated per plugin."""
    import threading
    import time
    tmp = setup()
    saved = (mod._alg.INCIDENTS_FILE, mod._alg._notify_async, mod._ph.PLUGIN_INCIDENT_TIMEOUT)
    pushes = []
    try:
        mod._alg.INCIDENTS_FILE = os.path.join(tmp, "incidents.json")
        mod._alg._notify_async = lambda inc, event, **kw: pushes.append((event, inc["key"]))
        mod._ph.PLUGIN_INCIDENT_TIMEOUT = 2
        os.makedirs(mod._ph.PLUGINS_DIR)
        ma, mb = os.path.join(tmp, "alpha.runs"), os.path.join(tmp, "beta.runs")
        make_stub("alpha", "", ma)
        make_stub("beta", "raise", mb)
        mod._ph._PLUGIN_INCIDENTS_RUNNING.clear()

        src = inspect.getsource(mod._alg._incident_conditions)
        check("_plugin_incident_conditions()" in src, "incident monitor calls the plugin checks again")

        inc = mod._ph._plugin_incident_conditions(wait=True)
        check(inc.get("plugin:alpha:ap-down:ap1") == ("critical", "AP down", "ap1 unreachable"),
              "plugin incident raised with its key/severity/title (%r)" % inc)
        check(inc.get("plugin:alpha:odd", ("",))[0] == "warning", "unknown severity -> warning")
        check(not [k for k in inc if k.startswith("plugin:alpha:") and k not in
                   ("plugin:alpha:ap-down:ap1", "plugin:alpha:odd")], "malformed items ignored")
        check(inc.get("plugin:beta:check-error", ("",))[0] == "warning"
              and "stub exploded" in inc["plugin:beta:check-error"][2],
              "raising plugin: one check-error item, the other plugin unaffected")
        opened, _ = mod._alg._reconcile_incidents(inc)
        check({i["key"] for i in opened} >= {"plugin:alpha:ap-down:ap1", "plugin:beta:check-error"},
              "reconcile opens the plugin incidents")

        # cached for the TTL: no second worker run inside it
        n = runs(ma)
        mod._ph._plugin_incident_conditions(wait=True)
        check(runs(ma) == n == 1, "result cached between checks (%d runs)" % runs(ma))

        # condition clears -> resolved
        set_stub_mode("alpha", "quiet", ma)
        set_stub_mode("beta", "quiet", mb)
        for pid in ("alpha", "beta"):
            mod._ph._PLUGIN_INCIDENTS_CACHE[pid]["at"] = 0
        inc = mod._ph._plugin_incident_conditions(wait=True)
        _, resolved = mod._alg._reconcile_incidents(inc)
        check({i["key"] for i in resolved} == {"plugin:alpha:ap-down:ap1", "plugin:alpha:odd",
                                               "plugin:beta:check-error"},
              "cleared plugin conditions resolve (%r)" % [i["key"] for i in resolved])

        # slow plugin: the monitor never waits, one run in flight, timeout -> check-error
        set_stub_mode("alpha", "", ma)
        set_stub_mode("beta", "slow", mb)
        for pid in ("alpha", "beta"):
            mod._ph._PLUGIN_INCIDENTS_CACHE[pid]["at"] = 0
        t0 = time.time()
        mod._ph._plugin_incident_conditions()
        check(time.time() - t0 < 0.5, "monitor does not wait for plugin workers (%.2f s)" % (time.time() - t0))
        for _ in range(5):
            mod._ph._plugin_incident_conditions()
        live = [t for t in threading.enumerate() if t.name == "plugin-incidents-beta"]
        check(len(live) <= 1, "single in-flight check per plugin (%d threads)" % len(live))
        deadline = time.time() + 15
        while "beta" in mod._ph._PLUGIN_INCIDENTS_RUNNING and time.time() < deadline:
            time.sleep(0.1)
        inc = mod._ph._plugin_incident_conditions()
        check("timed out" in inc.get("plugin:beta:check-error", ("", "", ""))[2],
              "slow plugin times out -> check-error (%r)" % (inc.get("plugin:beta:check-error"),))
        check(inc.get("plugin:alpha:ap-down:ap1", ("",))[0] == "critical", "fast plugin unaffected by the slow one")
        check(time.time() - t0 < 10, "timeout bounded by PLUGIN_INCIDENT_TIMEOUT")
        mod._alg._reconcile_incidents(inc)

        # API restart: no cached result yet -> active plugin incidents are kept
        set_stub_mode("alpha", "slow", ma)
        mod._ph._PLUGIN_INCIDENTS_CACHE.clear()
        inc = mod._ph._plugin_incident_conditions()
        check("plugin:alpha:ap-down:ap1" in inc, "pending first check keeps the active incident (no resolve/reopen)")
        _, resolved = mod._alg._reconcile_incidents(inc)
        check(not [i for i in resolved if i["key"].startswith("plugin:alpha:")], "nothing resolved while pending")
        deadline = time.time() + 15
        while mod._ph._PLUGIN_INCIDENTS_RUNNING and time.time() < deadline:
            time.sleep(0.1)

        # blocked plugin: never runs, integrity incident raised
        set_stub_mode("alpha", "", ma)
        mod._ph._PLUGIN_INCIDENTS_CACHE.clear()
        with open(os.path.join(mod._ph.PLUGINS_DIR, "alpha", "main.py"), "a") as f:
            f.write("\n# tampered\n")
        n = runs(ma)
        inc = mod._ph._plugin_incident_conditions(wait=True)
        check(inc.get("plugin:alpha:integrity", ("",))[0] == "critical", "blocked plugin: integrity incident")
        check(runs(ma) == n, "blocked plugin's worker never runs")
        check(not [k for k in inc if k.startswith("plugin:alpha:") and k != "plugin:alpha:integrity"],
              "blocked plugin contributes nothing else")
        # disabled plugin: nothing
        set_stub_mode("beta", "", mb)
        with open(os.path.join(mod._ph.PLUGINS_DIR, "beta", "config.json"), "w") as f:
            json.dump({"enabled": False, "marker": mb}, f)
        inc = mod._ph._plugin_incident_conditions(wait=True)
        check(not [k for k in inc if k.startswith("plugin:beta:")], "disabled plugin raises nothing")
        check(mod._ph.plugin_action.__defaults__ == (20,), "interactive plugin actions keep the 20 s timeout")
    finally:
        mod._alg.INCIDENTS_FILE, mod._alg._notify_async, mod._ph.PLUGIN_INCIDENT_TIMEOUT = saved
        mod._ph._PLUGIN_INCIDENTS_CACHE.clear()
        shutil.rmtree(tmp)


def t_alert_type_manifest():
    """3.4.3: plugin.json "alert_types" - strict types, bounded lengths,
    unknown fields ignored, bad entries dropped with a warning."""
    P = mod._at.parse_manifest_types
    ok = {"type": "ap-down", "title": "AP down", "description": "An AP is gone.", "severity": "critical",
          "default": "dashboard", "colour": "red"}
    types, warns = P({"alert_types": [ok]})
    check(types == [{"type": "ap-down", "title": "AP down", "description": "An AP is gone.",
                     "severities": ["critical"], "default": "dashboard"}] and warns == [],
          "valid declaration parsed, unknown field ignored (%r)" % types)
    t, w = P({"alert_types": [{"type": "x", "title": "X"}]})
    check(t[0]["severities"] == ["warning"] and t[0]["default"] == "push" and t[0]["description"] == "" and not w,
          "defaults: severity warning, mode push")
    t, w = P({"alert_types": [{"type": "x", "title": "X", "severity": ["critical", "info"]}]})
    check(t and t[0]["severities"] == ["info", "critical"], "severity list accepted (ordered)")
    t, w = P({"alert_types": [{"type": "x", "title": " A\x00b\n  c "}]})
    check(t and t[0]["title"] == "A b c", "control characters and runs of spaces collapsed")
    bad = [
        ({"title": "no type"}, "missing type"), ({"type": "Bad", "title": "t"}, "upper case type"),
        ({"type": "a:b", "title": "t"}, "colon in type"), ({"type": "x" * 49, "title": "t"}, "type too long"),
        ({"type": "other", "title": "t"}, "reserved other"), ({"type": "integrity", "title": "t"}, "reserved integrity"),
        ({"type": 5, "title": "t"}, "type not text"), ({"type": "x"}, "missing title"),
        ({"type": "x", "title": ""}, "empty title"), ({"type": "x", "title": "t" * 81}, "title too long"),
        ({"type": "x", "title": ["t"]}, "title not text"), ({"type": "x", "title": "t", "description": "d" * 301},
                                                            "description too long"),
        ({"type": "x", "title": "t", "description": 3}, "description not text"),
        ({"type": "x", "title": "t", "severity": "loud"}, "bad severity"),
        ({"type": "x", "title": "t", "severity": []}, "empty severity list"),
        ({"type": "x", "title": "t", "severity": ["info", "info"]}, "duplicate severity"),
        ({"type": "x", "title": "t", "default": "silent"}, "bad default"),
        ({"type": "x", "title": "t", "default": True}, "default not text"), ("x", "entry not an object"),
    ]
    for entry, why in bad:
        t, w = P({"alert_types": [entry]})
        check(t == [] and len(w) == 1, "refused: %s (%r)" % (why, w))
    t, w = P({"alert_types": [ok, dict(ok, title="Again")]})
    check(len(t) == 1 and t[0]["title"] == "AP down" and len(w) == 1, "duplicate type dropped")
    t, w = P({"alert_types": [{"type": "t%d" % i, "title": "T"} for i in range(60)]})
    check(len(t) == mod._at.DECL_MAX and w, "at most DECL_MAX entries")
    check(P({"alert_types": {"type": "x"}}) == ([], ["alert_types must be a list"]), "not a list -> ignored")
    check(P({}) == ([], []) and P({"alerts": True}) == ([], []) and P(None) == ([], []), "no declarations")
    check(P({"alert_types": [ok, {"type": "Bad"}]})[0][0]["type"] == "ap-down", "one bad entry spares the rest")


def t_alert_type_registry():
    """Registry composition with real stub plugins: installed + enabled +
    pinned -> listed with its declarations; disabled / blocked / uninstalled
    -> not listed; their stored modes stay but are inert."""
    tmp = setup()
    saved = (mod._alg.ALERT_CONFIG_FILE,)
    try:
        mod._alg.ALERT_CONFIG_FILE = os.path.join(tmp, "alerts.json")
        os.makedirs(mod._ph.PLUGINS_DIR)
        decl = {"alert_types": [{"type": "ap-down", "title": "AP down", "severity": "critical"},
                                {"type": "noisy", "title": "Noisy", "severity": "info", "default": "off"},
                                {"type": "Bad", "title": "refused"}]}
        for pid in ("alpha", "beta", "gamma"):
            make_stub(pid, "", os.path.join(tmp, pid + ".runs"), extra=decl)
        with open(os.path.join(mod._ph.PLUGINS_DIR, "beta", "config.json"), "w") as f:
            json.dump({"enabled": False}, f)
        with open(os.path.join(mod._ph.PLUGINS_DIR, "gamma", "main.py"), "a") as f:
            f.write("\n# tampered\n")
        reg, idx = mod._alg._alert_registry(fresh=True)
        ids = {t["id"] for t in reg}
        check({"plugin:alpha:ap-down", "plugin:alpha:noisy", "plugin:alpha:check-error", "plugin:alpha:other"} <= ids,
              "enabled pinned plugin: declared + check-error + Other types")
        check(not [i for i in ids if i.startswith(("plugin:beta:", "plugin:gamma:"))],
              "disabled and blocked plugins: no types listed")
        check("plugin:alpha:Bad" not in ids, "invalid declaration not listed")
        check(idx.type_id("plugin:alpha:ap-down:ap1") == "plugin:alpha:ap-down", "dynamic key -> declared type")
        check(idx.type_id("plugin:alpha:surprise") == "plugin:alpha:other", "undeclared key -> the plugin's Other")
        check(idx.type_id("plugin:gamma:integrity") == "plugin-integrity", "blocked plugin's integrity alert typed")
        mode = mod._alg._alert_mode_fn()
        check(mode("plugin:alpha:noisy") == "off" and mode("plugin:alpha:ap-down") == "push",
              "declared defaults apply (off = opt-in, push)")
        # a plugin incident of an Off type is not opened; the rest are
        saved_notify = mod._alg._notify_async
        mod._alg._notify_async = lambda inc, event, **kw: None
        mod._alg.INCIDENTS_FILE = os.path.join(tmp, "incidents.json")
        try:
            opened, _r = mod._alg._reconcile_incidents({"plugin:alpha:noisy": ("info", "N", ""),
                                                   "plugin:alpha:ap-down:ap1": ("critical", "AP", ""),
                                                   "plugin:alpha:surprise": ("warning", "S", "")})
        finally:
            mod._alg._notify_async = saved_notify
        check(sorted(i["key"] for i in opened) == ["plugin:alpha:ap-down:ap1", "plugin:alpha:surprise"],
              "opt-in (off) plugin type not opened; declared + undeclared keys opened")
        code, _v = mod._alg.save_alert_types({"modes": {"plugin:alpha:noisy": "push"}}, {"username": "boss"})
        check(code == 200 and mod._alg._alert_mode_fn()("plugin:alpha:noisy") == "push", "requesting an opt-in type")
        # uninstall: types gone, the stored choice kept but inert
        shutil.rmtree(os.path.join(mod._ph.PLUGINS_DIR, "alpha"))
        reg, idx = mod._alg._alert_registry(fresh=True)
        check(not [t for t in reg if t["id"].startswith("plugin:alpha:")], "uninstalled plugin: types hidden")
        check(json.load(open(mod._alg.ALERT_CONFIG_FILE)).get("types") == {"plugin:alpha:noisy": "push"},
              "uninstalled plugin: stored choice kept")
        check(mod._alg._alert_mode_fn()("plugin:alpha:noisy") == "push" and idx.type_id("plugin:alpha:noisy") == "",
              "... and inert")
        try:
            mod._alg.save_alert_types({"modes": {"plugin:alpha:noisy": "off"}}, {"username": "boss"})
            check(False, "cannot set a type of an uninstalled plugin")
        except ValueError:
            check(True, "cannot set a type of an uninstalled plugin")
    finally:
        (mod._alg.ALERT_CONFIG_FILE,) = saved
        mod._alg._ALERT_REGISTRY.update(at=0.0, reg=None, index=None)
        shutil.rmtree(tmp)


def t_repo_plugin_declarations():
    """The bundled plugins: declarations valid, every incident key they
    raise covered by a declared type, version == catalog."""
    import re
    pdir = os.path.join(ROOT, "plugins")
    cat = {p["id"]: p for p in json.load(open(os.path.join(pdir, "catalog.json")))["plugins"]}
    for name in sorted(os.listdir(pdir)):
        man_path = os.path.join(pdir, name, "plugin.json")
        if not os.path.isfile(man_path):
            continue
        man = json.load(open(man_path))
        types, warns = mod._at.parse_manifest_types(man)
        check(man.get("alerts") is True and types and not warns,
              "%s: alerts flag kept, alert_types valid (%r)" % (name, warns))
        check(cat.get(man["id"], {}).get("version") == man["version"], "%s: catalog version == plugin.json" % name)
        src = "".join(open(os.path.join(pdir, name, f)).read() for f in os.listdir(os.path.join(pdir, name))
                      if f.endswith(".py"))
        keys = set(re.findall(r'"key":\s*\(?"([a-z0-9.-]+)[:"]', src))
        keys -= {"settings"}                                   # dashboard hint only, never an incident
        if name == "wifi-openwrt-plugin":
            keys -= {"busy"}                                   # "incident": False (hint)
            keys |= {"tx-failed-clients", "tx-failed-unstable"}
        idx = mod._at.Index(mod._at.compose([{"id": man["id"], "name": man["name"], "types": types}]))
        for k in sorted(keys):
            tid = idx.type_id("plugin:%s:%s:x" % (man["id"], k))
            check(tid == "plugin:%s:%s" % (man["id"], k), "%s: key %s declared (%r)" % (name, k, tid))
        check(idx.type_id("plugin:%s:check-error" % man["id"]) == "plugin:%s:check-error" % man["id"],
              "%s: check-error typed" % name)


def t_wifi_plugin_pages():
    """OpenWrt 0.5.4 / UniFi 0.11.3 pages: password fields inside <form data-nosubmit> with a (hidden)
    username field, the plugin's own submit guard (older cores), confirms via the core twConfirm with the
    native dialog only as the fallback, no alert/prompt."""
    import re as _re
    for name, pw_ids, min_confirms in (("wifi-openwrt-plugin", ("wifi-pass", "wifi-net-key"), 9),
                                       ("wifi-unifi-plugin", ("wifi-pass", "wifi-key"), 0)):
        js = open(os.path.join(ROOT, "plugins", name, "web", "plugin.js")).read()
        for pid in pw_ids:
            i = js.find('id="%s" type="password"' % pid)
            start = js.rfind("<form ", 0, i)
            ok = i > 0 and start > js.rfind("</form>", 0, i) and "data-nosubmit" in js[start:js.find(">", start)]
            check(ok and 'autocomplete="username"' in js[start:i], "%s: #%s in a data-nosubmit form with a username field" % (name, pid))
        check(js.count("<input") and len(_re.findall(r'type="password"', js)) == len(pw_ids), "%s: every password field checked" % name)
        check('e.target.closest("form[data-nosubmit]")) e.preventDefault();' in js and 'type="submit"' not in js,
              "%s: own submit guard (works on cores without one), no submit button" % name)
        code = "\n".join(ln for ln in js.split("\n") if not ln.lstrip().startswith("//"))
        natives = _re.findall(r"(?<![\w.$])(?:window\.)?(confirm|alert|prompt)\(", code)
        if min_confirms:
            check(natives == ["confirm"] and "return Promise.resolve(window.confirm(msg));" in js
                  and 'if (typeof window.twConfirm === "function") return window.twConfirm(msg, opts || {});' in js
                  and js.count("await askConfirm(") >= min_confirms,
                  "%s: confirms via twConfirm, native only as the fallback (%s)" % (name, natives))
        else:
            check(not natives, "%s: no native confirm/alert/prompt (%s)" % (name, natives))
        css = open(os.path.join(ROOT, "plugins", name, "web", "plugin.css")).read()
        check(".wifi-sr {" in css, "%s: visually hidden username style" % name)


t_alert_type_manifest()
t_alert_type_registry()
t_repo_plugin_declarations()
t_install_perms_and_pin()
t_plugin_incidents()
t_update_flow()
t_tamper_and_repin()
t_tofu_and_v1()
t_hash_and_worker()
t_wifi_plugin_pages()
print("plugin security: %d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
