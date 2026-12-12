"""Isolated plugin host (System > Plugins): install from GitHub or the
catalog, integrity pins, per-plugin config, the demoted worker that runs a
plugin's main.py (one system account per plugin, plugin_accounts.py), web
assets and plugin incidents. Moved out of api_server.py unchanged (3.6.0
split); api_server.py serves the /api/plugins routes, runs
_plugin_pins_startup() from main() and polls _plugin_incident_conditions().
"""
import hashlib
import hmac
import io
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile

# Still in api_server.py, handed in by bind() when it imports this module (it
# runs as __main__: importing it from here would load a second copy of the
# API). PLUGIN_CONFIG_FILE, PLUGIN_PIN_FILE, PLUGIN_HASH_V, _plugin_hash_skip
# and _plugin_content_hash must stay defined in api_server.py: the cloudflared
# plugin's setup-helper.sh execs them out of that file's AST.
PLUGIN_CONFIG_FILE = None
PLUGIN_PIN_FILE = None
PLUGIN_HASH_V = None
_plugin_hash_skip = None
_plugin_content_hash = None
_pa = None                       # plugin_accounts (None when it failed to import: no plugin runs)
kea_command = None
INCIDENT_SEVERITY_RANK = None
_load_incidents = None


def bind(config_file, pin_file, hash_v, hash_skip, content_hash, plugin_accounts, kea_cmd, severity_rank,
         load_incidents):
    global PLUGIN_CONFIG_FILE, PLUGIN_PIN_FILE, PLUGIN_HASH_V, _plugin_hash_skip, _plugin_content_hash
    global _pa, kea_command, INCIDENT_SEVERITY_RANK, _load_incidents
    PLUGIN_CONFIG_FILE, PLUGIN_PIN_FILE, PLUGIN_HASH_V = config_file, pin_file, hash_v
    _plugin_hash_skip, _plugin_content_hash = hash_skip, content_hash
    _pa, kea_command, INCIDENT_SEVERITY_RANK, _load_incidents = plugin_accounts, kea_cmd, severity_rank, load_incidents


PLUGINS_DIR = "/etc/tuxwall/plugins"
PLUGIN_API = 1
PLUGIN_WORKER_CODE = r"""
import sys, json, os, importlib.util
pdir = sys.argv[1]
sys.path.insert(0, pdir)
try:
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))   # no core dumps of config/credentials
    resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))   # a runaway plugin cannot take the router's memory
except Exception:
    pass
try:
    spec = importlib.util.spec_from_file_location("tuxwall_plugin_main", os.path.join(pdir, "main.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    req = json.load(sys.stdin)
    fn = getattr(mod, "handle", None)
    if not callable(fn):
        raise RuntimeError("plugin main.py does not define handle(request)")
    out = fn(req)
    if not isinstance(out, dict):
        out = {"ok": True, "data": out}
    json.dump(out, sys.stdout)
except Exception as exc:
    json.dump({"ok": False, "error": str(exc)}, sys.stdout)
"""


PLUGIN_MAX_BYTES = 50 * 1024 * 1024
_PLUGIN_INSTALL_LOCK = threading.Lock()


def _plugin_github_parts(url):
    from urllib.parse import urlsplit, unquote
    parsed = urlsplit((url or "").strip())
    if parsed.scheme not in ("http", "https") or parsed.netloc.lower() not in ("github.com", "www.github.com"):
        raise ValueError("Use a public https://github.com/... folder URL")
    parts = [unquote(p) for p in parsed.path.split("/") if p]
    if len(parts) < 2:
        raise ValueError("GitHub URL must include owner and repository")
    owner, repo = parts[0], parts[1]
    branch = ""
    subpath = ""
    if len(parts) > 2:
        if parts[2] != "tree" or len(parts) < 4:
            raise ValueError("Use the folder URL (github.com/owner/repo/tree/branch/folder)")
        branch = parts[3]
        subpath = "/".join(parts[4:])
    return owner, repo, branch, subpath


def _plugin_safe_extract(zip_file, dest):
    root = os.path.realpath(dest)
    total = 0
    for info in zip_file.infolist():
        total += int(info.file_size or 0)
        if total > 100 * 1024 * 1024:
            raise ValueError("Plugin archive expands to more than 100 MB")
        name = info.filename.replace("\\", "/")
        if not name or name.startswith("/") or ".." in name.split("/"):
            continue
        target = os.path.realpath(os.path.join(root, name))
        if target != root and not target.startswith(root + os.sep):
            continue
        if info.is_dir():
            os.makedirs(target, exist_ok=True)
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with zip_file.open(info) as src, open(target, "wb") as out:
            shutil.copyfileobj(src, out)


# Plugin files: settings/credentials (config.json) and the pin
# (.provenance.json) are 0600 root - the demoted worker never reads them, it
# gets its config from the root parent over stdin (plugin_action). Code and
# web assets are 0644, directories 0755 (3.3.3: every file used to be 0644,
# so plugin secrets such as the OpenWrt SSH key were world-readable).
# Written once the first API start with pinning has pinned the plugins that
# were installed before pins existed (trust on first use). After that, an
# unpinned plugin is refused until it is reinstalled or re-pinned by an admin.
PLUGIN_TOFU_MARKER = "/etc/tuxwall/plugin-pins-tofu.done"
_PLUGIN_CODE_EXTS = (".py", ".js", ".mjs", ".css", ".html", ".htm", ".md", ".svg")
_PLUGIN_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_PLUGIN_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_PLUGIN_PIN_CACHE = {}
_PLUGIN_PIN_LOCK = threading.Lock()
_PLUGIN_PIN_LOGGED = set()


def _plugin_secret_name(name):
    """Files kept 0600 root: settings/credentials, the pin, *secret* data."""
    low = name.lower()
    if low in (PLUGIN_CONFIG_FILE, PLUGIN_PIN_FILE):
        return True
    if low.startswith(("." + PLUGIN_CONFIG_FILE + ".", "." + PLUGIN_PIN_FILE + ".")):
        return True     # atomic-write temp files
    return "secret" in low and not low.endswith(_PLUGIN_CODE_EXTS)


def _plugin_tree_files(root):
    """rel path -> sha256 of every hashed file (update previews)."""
    out = {}
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d != "__pycache__")
        for fn in files:
            fp = os.path.join(dirpath, fn)
            rel = os.path.relpath(fp, root).replace(os.sep, "/")
            if _plugin_hash_skip(rel, PLUGIN_HASH_V):
                continue
            try:
                with open(fp, "rb") as f:
                    out[rel] = hashlib.sha256(f.read()).hexdigest()
            except OSError:
                out[rel] = ""
    return out


def _plugin_write_perms(root):
    """Directories 0755, code/assets 0644, secret files 0600. Symlinks are
    left alone (installs never create them; the pin check refuses them)."""
    for base, dirs, files in os.walk(root):
        try:
            os.chmod(base, 0o755)
        except OSError:
            pass
        for name in files:
            fp = os.path.join(base, name)
            if os.path.islink(fp):
                continue
            try:
                os.chmod(fp, 0o600 if _plugin_secret_name(name) else 0o644)
            except OSError:
                pass


def _plugin_write_private(path, data):
    """Atomic 0600 write (temp file in the same directory + rename)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    d, base = os.path.split(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix="." + base + ".", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _plugin_read_pin(pdir):
    try:
        with open(os.path.join(pdir, PLUGIN_PIN_FILE), "r") as f:
            pin = json.load(f)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return {"_invalid": True}
    return pin if isinstance(pin, dict) else {"_invalid": True}


def _plugin_write_pin(pdir, pin):
    _plugin_write_private(os.path.join(pdir, PLUGIN_PIN_FILE),
                          json.dumps({k: v for k, v in pin.items() if not k.startswith("_")}, indent=2) + "\n")


def _plugin_tree_problems(pdir):
    """(problem, signature): every entry must be owned by the API's uid
    (root), not group/world-writable and not a symlink - otherwise a pin
    next to the code proves nothing. The signature (lstat of every entry)
    keys the verification cache."""
    import stat as _stat
    me = os.geteuid()
    sig = []
    problem = ""

    def look(path):
        st = os.lstat(path)
        rel = os.path.relpath(path, pdir).replace(os.sep, "/")
        sig.append((rel, st.st_mode, st.st_uid, st.st_size, st.st_mtime_ns, st.st_ino))
        if _stat.S_ISLNK(st.st_mode):
            return "%s is a symlink" % rel
        if st.st_uid != me:
            return "%s is not owned by %s" % (rel, "root" if me == 0 else "uid %d" % me)
        if st.st_mode & 0o022:
            return "%s is writable by group/others" % rel
        return ""

    for base, dirs, files in os.walk(pdir):
        dirs.sort()
        problem = problem or look(base)
        for name in sorted(files):
            problem = problem or look(os.path.join(base, name))
        for name in dirs:
            if os.path.islink(os.path.join(base, name)):
                problem = problem or look(os.path.join(base, name))
    if not sig:
        raise FileNotFoundError(pdir)
    return problem, tuple(sig)


def _plugin_pin_status(pid):
    """Integrity of an installed plugin against its pin. state: ok |
    unpinned | mismatch | unsafe | invalid. Cached per file signature."""
    pdir = os.path.join(PLUGINS_DIR, pid)
    problem, sig = _plugin_tree_problems(pdir)
    with _PLUGIN_PIN_LOCK:
        cached = _PLUGIN_PIN_CACHE.get(pid)
        if cached and cached[0] == sig:
            return dict(cached[1])
    pin = _plugin_read_pin(pdir)
    info = {"commit": "", "pinned_sha256": "", "pinned_by": "", "actual_sha256": ""}
    if isinstance(pin, dict) and not pin.get("_invalid"):
        info.update(commit=str(pin.get("commit") or ""), pinned_sha256=str(pin.get("content_sha256") or ""),
                    pinned_by=str(pin.get("pinned_by") or ("install" if pin.get("content_sha256") else "")))
    fix = "chown -R root:root %s && chmod -R go-w %s" % (pdir, pdir)
    if problem:
        res = dict(info, state="unsafe", error="Plugin %s refused: %s. Fix it (%s), review the files, then "
                   "pin them again on System > Plugins." % (pid, problem, fix))
    elif pin is None or (not pin.get("_invalid") and not pin.get("content_sha256")):
        res = dict(info, state="unpinned", error="Plugin %s refused: it has no integrity pin. Reinstall it, "
                   "or review its files and pin them on System > Plugins." % pid)
    elif pin.get("_invalid"):
        res = dict(info, state="invalid", error="Plugin %s refused: its pin file %s is unreadable. Reinstall it, "
                   "or review its files and pin them again on System > Plugins." % (pid, PLUGIN_PIN_FILE))
    else:
        try:
            version = int(pin.get("hash_v") or 1)
        except (TypeError, ValueError):
            version = 0
        actual = _plugin_content_hash(pdir, version) if version in (1, 2) else ""
        res = dict(info, actual_sha256=actual)
        if actual and hmac.compare_digest(actual, str(pin.get("content_sha256"))):
            res.update(state="ok", error="")
        else:
            res.update(state="mismatch", error="Plugin %s refused: its code changed since it was pinned "
                       "(pinned %s, now %s). Update or reinstall it, or review the change and pin it again on "
                       "System > Plugins." % (pid, str(pin.get("content_sha256"))[:12], (actual or "?")[:12]))
    with _PLUGIN_PIN_LOCK:
        _PLUGIN_PIN_CACHE[pid] = (sig, dict(res))
    return res


def _plugin_pin_forget(pid):
    with _PLUGIN_PIN_LOCK:
        _PLUGIN_PIN_CACHE.pop(pid, None)
    # the lock is only held for dict updates (checks run in their own thread)
    with _PLUGIN_INCIDENTS_LOCK:
        _PLUGIN_INCIDENTS_CACHE.pop(pid, None)


def _plugin_pin_log(pid, status):
    """Journal line, once per plugin/state/content (the incident monitor
    raises plugin:<id>:integrity from the same status)."""
    key = (pid, status.get("state"), status.get("actual_sha256"))
    with _PLUGIN_PIN_LOCK:
        if key in _PLUGIN_PIN_LOGGED:
            return
        _PLUGIN_PIN_LOGGED.add(key)
    print("[plugins] INTEGRITY %s: %s" % (pid, status.get("error") or status.get("state")), flush=True)


def _plugin_integrity_error(pid):
    """"" when the plugin may run, else the refusal message (logged)."""
    try:
        status = _plugin_pin_status(pid)
    except FileNotFoundError:
        return "plugin %s is not installed" % pid
    except OSError as exc:
        status = {"state": "unsafe", "error": "Plugin %s refused: cannot check its files (%s)" % (pid, exc)}
    if status.get("state") == "ok":
        return ""
    _plugin_pin_log(pid, status)
    return status.get("error") or "Plugin %s refused: integrity check failed" % pid


def _plugin_http_get(url, accept=None, limit=PLUGIN_MAX_BYTES, timeout=30):
    headers = {"User-Agent": "tuxwall-plugin-installer/1.1"}
    if accept:
        headers["Accept"] = accept
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read(limit + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            raise ValueError("GitHub: repository, branch or commit not found")
        if exc.code in (403, 429):
            raise ValueError("GitHub refused the request (HTTP %s, rate limit?) - try again later" % exc.code)
        raise
    if len(data) > limit:
        raise ValueError("GitHub response is larger than %d MB" % (limit // (1024 * 1024)))
    return data


def _plugin_resolve_commit(owner, repo, branch):
    """Branch (default branch when empty) -> (branch, 40-hex commit SHA):
    installs download that exact commit, never a moving branch head."""
    base = "https://api.github.com/repos/%s/%s" % (urllib.parse.quote(owner, safe=""),
                                                   urllib.parse.quote(repo, safe=""))
    if not branch:
        info = json.loads(_plugin_http_get(base, "application/vnd.github+json", 1 << 20, 15)
                          .decode("utf-8", "replace"))
        branch = info.get("default_branch") or "main"
    sha = _plugin_http_get(base + "/commits/" + urllib.parse.quote(branch, safe="/"),
                           "application/vnd.github.sha", 4096, 15).decode("ascii", "replace").strip().lower()
    if not _PLUGIN_SHA_RE.match(sha):
        raise ValueError("GitHub did not resolve %r to a commit" % branch)
    return branch, sha


def _plugin_fetch_stage(url, commit=None):
    """Download the plugin at one exact commit and stage it (perms set,
    content hash computed) in a hidden directory under PLUGINS_DIR - same
    filesystem, so going live is a rename. The caller removes info["stage"]
    unless it renamed it into place."""
    owner, repo, branch, subpath = _plugin_github_parts(url)
    if commit:
        commit = str(commit).strip().lower()
        if not _PLUGIN_SHA_RE.match(commit):
            raise ValueError("commit must be a 40-character commit SHA")
    else:
        branch, commit = _plugin_resolve_commit(owner, repo, branch)
    archive_url = "https://codeload.github.com/%s/%s/zip/%s" % (
        urllib.parse.quote(owner, safe=""), urllib.parse.quote(repo, safe=""), commit)
    data = _plugin_http_get(archive_url, None, PLUGIN_MAX_BYTES, 30)
    with tempfile.TemporaryDirectory(prefix="tuxwall-plugin-") as tmp:
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                _plugin_safe_extract(z, tmp)
        except zipfile.BadZipFile:
            raise ValueError("GitHub returned an invalid archive")
        candidates = []
        wanted = subpath.strip("/")
        for base, dirs, files in os.walk(tmp):
            if "plugin.json" not in files:
                continue
            rel = os.path.relpath(base, tmp).replace("\\", "/")
            if wanted:
                if rel == wanted or rel.endswith("/" + wanted):
                    candidates.append(base)
            else:
                candidates.append(base)
        if not candidates:
            raise ValueError("No plugin.json found at that GitHub folder")
        if len(candidates) > 1:
            raise ValueError("Multiple plugin.json files found; use a more specific folder URL")
        src = candidates[0]
        with open(os.path.join(src, "plugin.json"), "r") as f:
            manifest = json.load(f)
        if not isinstance(manifest, dict):
            raise ValueError("plugin.json must be an object")
        pid = str(manifest.get("id") or "").strip()
        if not re.fullmatch(r"[a-z][a-z0-9-]{1,31}", pid):
            raise ValueError("plugin.json has an invalid id")
        if manifest.get("api") != PLUGIN_API:
            raise ValueError("Plugin API %r is not supported" % manifest.get("api"))
        if not os.path.isfile(os.path.join(src, "main.py")):
            raise ValueError("Plugin package is missing main.py")
        rel_path = os.path.relpath(src, tmp).replace("\\", "/").split("/", 1)
        os.makedirs(PLUGINS_DIR, exist_ok=True)
        stage = tempfile.mkdtemp(prefix=".staging-", dir=PLUGINS_DIR)
        try:
            shutil.copytree(src, stage, dirs_exist_ok=True, ignore=shutil.ignore_patterns(
                ".git", "__pycache__", "*.pyc", PLUGIN_CONFIG_FILE, PLUGIN_PIN_FILE))
            _plugin_write_perms(stage)
            return {
                "stage": stage, "pid": pid, "manifest": manifest,
                "repo": "%s/%s" % (owner, repo), "branch": branch, "commit": commit,
                "path": wanted or (rel_path[1] if len(rel_path) > 1 else ""),
                "content_sha256": _plugin_content_hash(stage),
                "files": _plugin_tree_files(stage),
            }
        except BaseException:
            shutil.rmtree(stage, ignore_errors=True)
            raise


def install_plugin_from_github(body, who=""):
    """Install or update a plugin from a GitHub folder URL, pinned.

    The branch is resolved to a commit SHA and that commit is downloaded;
    .provenance.json records repo, path, commit and the content hash, and
    every run of the plugin is checked against it (_plugin_integrity_error).
    Updating an installed plugin is two calls: without confirm_sha256 the
    answer is a preview (current vs new commit/hash, changed files) and
    nothing changes; repeating the call with the previewed "commit" and
    "confirm_sha256" installs exactly that content (refused if it differs)."""
    url = (body.get("url") or "").strip()
    _plugin_github_parts(url)
    with _PLUGIN_INSTALL_LOCK:
        info = _plugin_fetch_stage(url, body.get("commit") or None)
        stage = info["stage"]
        try:
            pid = info["pid"]
            manifest = info["manifest"]
            dest = os.path.join(PLUGINS_DIR, pid)
            updating = os.path.exists(dest)
            old_pin = (_plugin_read_pin(dest) or {}) if updating else {}
            if updating:
                confirm = str(body.get("confirm_sha256") or "").strip().lower()
                if not confirm:
                    try:
                        old_version = _plugin_load_manifest(pid).get("version") or ""
                    except Exception:
                        old_version = ""
                    old_files = _plugin_tree_files(dest)
                    new_files = info["files"]
                    added = sorted(set(new_files) - set(old_files))
                    removed = sorted(set(old_files) - set(new_files))
                    changed = sorted(f for f in set(new_files) & set(old_files) if new_files[f] != old_files[f])
                    return {
                        "ok": True, "confirm_required": True,
                        "plugin": {"id": pid, "name": manifest.get("name") or pid},
                        "current": {"version": old_version, "commit": str(old_pin.get("commit") or ""),
                                    "content_sha256": str(old_pin.get("content_sha256") or ""),
                                    "pinned_by": str(old_pin.get("pinned_by") or "")},
                        "new": {"version": manifest.get("version") or "", "commit": info["commit"],
                                "branch": info["branch"], "content_sha256": info["content_sha256"]},
                        "changes": {"added": added[:50], "removed": removed[:50], "changed": changed[:50],
                                    "counts": {"added": len(added), "removed": len(removed),
                                               "changed": len(changed)}},
                    }
                if not _PLUGIN_HEX64_RE.match(confirm) or not hmac.compare_digest(confirm, info["content_sha256"]):
                    raise ValueError("The downloaded update (content %s) is not the one you confirmed (%s); "
                                     "nothing was changed - review the update again"
                                     % (info["content_sha256"][:12], confirm[:12]))
                try:
                    with open(os.path.join(dest, PLUGIN_CONFIG_FILE), "rb") as f:
                        saved = f.read()
                except FileNotFoundError:
                    saved = None
                if saved is not None:
                    _plugin_write_private(os.path.join(stage, PLUGIN_CONFIG_FILE), saved)
            pin = {
                "installed_at": time.time(),
                "source_url": url,
                "repo": info["repo"],
                "path": info["path"],
                "source_branch": info["branch"],
                "commit": info["commit"],
                "version": manifest.get("version") or "",
                # THE PIN: checked before every run of the plugin and before
                # its web assets are served (2026-11-09 audit #5 / 3.3.3).
                "content_sha256": info["content_sha256"],
                "hash_v": PLUGIN_HASH_V,
                "pinned_by": "update" if updating else "install",
                "pinned_at": time.time(),
                "by": who or "",
            }
            if updating and old_pin.get("content_sha256"):
                pin["previous_content_sha256"] = str(old_pin.get("content_sha256"))
                pin["previous_commit"] = str(old_pin.get("commit") or "")
            _plugin_write_pin(stage, pin)
            os.chmod(stage, 0o755)
            if updating:
                old = tempfile.mkdtemp(prefix=".old-", dir=PLUGINS_DIR)
                os.rmdir(old)
                os.rename(dest, old)
                try:
                    os.rename(stage, dest)
                except BaseException:
                    os.rename(old, dest)
                    raise
                stage = None
                shutil.rmtree(old, ignore_errors=True)
            else:
                os.rename(stage, dest)
                stage = None
            _plugin_pin_forget(pid)
            print("[plugins] %s %s: %s@%s path=%s content_sha256=%s%s" % (
                "updated" if updating else "installed", pid, info["repo"], info["commit"], info["path"] or "/",
                info["content_sha256"], (" by " + who) if who else ""), flush=True)
            out = {"ok": True, "plugin": {
                "id": pid,
                "name": manifest.get("name") or pid,
                "version": manifest.get("version") or "",
                "commit": info["commit"],
                "content_sha256": info["content_sha256"],
                "pinned_sha": info["content_sha256"][:16],
            }}
            if updating:
                out["updated"] = True
            if os.geteuid() == 0:
                try:
                    _plugin_account(pid)
                except ValueError as exc:
                    out["warning"] = str(exc)
            return out
        finally:
            if stage:
                shutil.rmtree(stage, ignore_errors=True)


def plugin_repin(pid, body, who=""):
    """Admin re-pin of the files on disk (local edits, or a plugin that
    predates pinning after the first-start TOFU). Without confirm_sha256 it
    only reports the current content hash; with it, the files must still
    hash to exactly that value. Never pins files owned by another user."""
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,31}", pid or ""):
        raise ValueError("invalid plugin id")
    pdir = os.path.join(PLUGINS_DIR, pid)
    if not os.path.isdir(pdir):
        raise ValueError("plugin %s is not installed" % pid)
    with _PLUGIN_INSTALL_LOCK:
        problem, _sig = _plugin_tree_problems(pdir)
        if problem:
            raise ValueError("Cannot pin %s: %s (fix: chown -R root:root %s && chmod -R go-w %s)"
                             % (pid, problem, pdir, pdir))
        current = _plugin_content_hash(pdir)
        old = _plugin_read_pin(pdir) or {}
        if old.get("_invalid"):
            old = {}
        confirm = str(body.get("confirm_sha256") or "").strip().lower()
        if not confirm:
            return {"ok": True, "confirm_required": True, "plugin": pid, "content_sha256": current,
                    "pinned_sha256": str(old.get("content_sha256") or ""),
                    "commit": str(old.get("commit") or "")}
        if not hmac.compare_digest(confirm, current):
            raise ValueError("The files of %s changed while you were reviewing them (now %s); nothing was "
                             "pinned - review again" % (pid, current[:12]))
        pin = dict(old)
        if old.get("content_sha256") and old.get("content_sha256") != current:
            pin["previous_content_sha256"] = str(old.get("content_sha256"))
            pin["local_changes"] = True
        try:
            pin.setdefault("version", _plugin_load_manifest(pid).get("version") or "")
        except Exception:
            pass
        pin.update(content_sha256=current, hash_v=PLUGIN_HASH_V, pinned_by="admin", pinned_at=time.time(),
                   by=who or "")
        _plugin_write_pin(pdir, pin)
        _plugin_pin_forget(pid)
    print("[plugins] re-pinned %s: content_sha256=%s%s" % (pid, current, (" by " + who) if who else ""), flush=True)
    return {"ok": True, "plugin": pid, "content_sha256": current}


def _plugin_pins_startup():
    """At API start: secret files back to 0600 (3.3.2 and older wrote them
    0644), v1 pins re-recorded in the v2 framing when they still match, and
    - on the first start with pinning only - trust-on-first-use pins for
    plugins installed before pins existed (logged with their hash)."""
    tofu = not os.path.exists(PLUGIN_TOFU_MARKER)
    pinned = []
    for pid in _plugin_ids():
        pdir = os.path.join(PLUGINS_DIR, pid)
        try:
            for name in os.listdir(pdir):
                fp = os.path.join(pdir, name)
                if _plugin_secret_name(name) and os.path.isfile(fp) and not os.path.islink(fp):
                    if os.stat(fp).st_mode & 0o077:
                        os.chmod(fp, 0o600)
                        print("[plugins] %s: %s was readable by others - now 0600" % (pid, name), flush=True)
            problem, _sig = _plugin_tree_problems(pdir)
            if problem:
                print("[plugins] %s: not pinned/verified at start: %s" % (pid, problem), flush=True)
                continue
            pin = _plugin_read_pin(pdir)
            if pin is None and tofu:
                digest = _plugin_content_hash(pdir)
                try:
                    version = _plugin_load_manifest(pid).get("version") or ""
                except Exception:
                    version = ""
                _plugin_write_pin(pdir, {"content_sha256": digest, "hash_v": PLUGIN_HASH_V, "version": version,
                                         "pinned_by": "tofu", "pinned_at": time.time(), "commit": ""})
                pinned.append(pid)
                print("[plugins] %s: no pin found - trusted the files on disk at first start (TOFU), "
                      "content_sha256=%s" % (pid, digest), flush=True)
            elif (isinstance(pin, dict) and not pin.get("_invalid") and pin.get("content_sha256")
                  and str(pin.get("hash_v") or "1") == "1"):
                if hmac.compare_digest(_plugin_content_hash(pdir, 1), str(pin["content_sha256"])):
                    pin["content_sha256_v1"] = pin["content_sha256"]
                    pin["content_sha256"] = _plugin_content_hash(pdir)
                    pin["hash_v"] = PLUGIN_HASH_V
                    _plugin_write_pin(pdir, pin)
                    print("[plugins] %s: pin re-recorded in hash v2, content_sha256=%s"
                          % (pid, pin["content_sha256"]), flush=True)
            _plugin_pin_forget(pid)
            status = _plugin_pin_status(pid)
            if status.get("state") != "ok":
                _plugin_pin_log(pid, status)
        except Exception as exc:
            print("[plugins] %s: pin check at start failed: %r" % (pid, exc), flush=True)
    if tofu:
        try:
            os.makedirs(os.path.dirname(PLUGIN_TOFU_MARKER), exist_ok=True)
            with open(PLUGIN_TOFU_MARKER, "w") as f:
                f.write("%s TOFU pins: %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), " ".join(pinned) or "(none)"))
        except OSError as exc:
            print("[plugins] cannot write %s: %r" % (PLUGIN_TOFU_MARKER, exc), flush=True)


def _plugin_ids():
    try:
        return sorted(d for d in os.listdir(PLUGINS_DIR)
                      if not d.startswith(".") and os.path.isdir(os.path.join(PLUGINS_DIR, d)))
    except OSError:
        return []


def _plugin_load_manifest(pid):
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,31}", pid or ""):
        raise ValueError("invalid plugin id")
    path = os.path.join(PLUGINS_DIR, pid, "plugin.json")
    with open(path, "r") as f:
        m = json.load(f)
    if not isinstance(m, dict):
        raise ValueError("plugin.json must be an object")
    if m.get("api") != PLUGIN_API:
        raise ValueError("plugin API %r is not supported (need %s)" % (m.get("api"), PLUGIN_API))
    if not m.get("name"):
        raise ValueError("plugin.json is missing name")
    if not os.path.isfile(os.path.join(PLUGINS_DIR, pid, "main.py")):
        raise ValueError("plugin has no main.py")
    return m


def _plugin_config_path(pid):
    return os.path.join(PLUGINS_DIR, pid, "config.json")


def _plugin_load_config(pid, manifest=None):
    cfg = {}
    try:
        with open(_plugin_config_path(pid), "r") as f:
            raw = json.load(f)
            if isinstance(raw, dict):
                cfg.update(raw)
    except Exception:
        pass
    manifest = manifest or _plugin_load_manifest(pid)
    settings = manifest.get("settings") or []
    for fld in settings:
        key = fld.get("key")
        if key and key not in cfg and "default" in fld:
            cfg[key] = fld["default"]
    if "enabled" not in cfg:
        cfg["enabled"] = bool(manifest.get("enabled", True))
    return cfg


def _plugin_config_public(pid, manifest=None):
    cfg = _plugin_load_config(pid, manifest)
    manifest = manifest or _plugin_load_manifest(pid)
    out = dict(cfg)
    configured = {}
    for fld in manifest.get("settings") or []:
        key = fld.get("key")
        if not key:
            continue
        if fld.get("secret"):
            configured[key] = bool(cfg.get(key))
            out[key] = ""
    return {"ok": True, "config": out, "secret_configured": configured}


def _plugin_save_config(pid, body):
    manifest = _plugin_load_manifest(pid)
    cfg = _plugin_load_config(pid, manifest)
    incoming = body.get("config") if isinstance(body.get("config"), dict) else body
    allowed = {f.get("key"): f for f in (manifest.get("settings") or []) if f.get("key")}
    for key, fld in allowed.items():
        if key not in incoming:
            continue
        value = incoming.get(key)
        if fld.get("secret"):
            if value in (None, ""):
                continue
            cfg[key] = str(value)
        elif fld.get("type") == "bool":
            cfg[key] = bool(value)
        else:
            cfg[key] = value
    if "enabled" in incoming:
        cfg["enabled"] = bool(incoming.get("enabled"))
    os.makedirs(os.path.dirname(_plugin_config_path(pid)), exist_ok=True)
    # 0600 root, atomically: credentials never sit world-readable, not even
    # for the instant between write and chmod
    _plugin_write_private(_plugin_config_path(pid), json.dumps(cfg, indent=2))
    _plugin_pin_forget(pid)
    return {"ok": True, "config": _plugin_config_public(pid, manifest)["config"]}


# --- Plugin catalog (browsable "available plugins") -----------------------
# Served from the gh-pages site, regenerated by CI whenever plugins/ on
# main changes. Dashboards browse this list; install-from-GitHub fetches
# the actual plugin source straight from github.com using the URLs in it
# (no plugin code is hosted on tuxwall.org or the gh-pages site).
PLUGIN_CATALOG_URL = "https://rezzonance.github.io/tuxwall/plugins/catalog.json"
PLUGIN_CATALOG_TTL = 600
PLUGIN_CATALOG_CACHE = {"ts": 0.0, "data": None}
PLUGIN_CATALOG_LOCK = threading.Lock()


def build_plugin_catalog():
    """Available plugins from the published catalog, cached 10 minutes.

    Entries are tagged with their local install state so the dashboard can
    show "install" vs "installed" without a second round-trip."""
    now = time.time()
    with PLUGIN_CATALOG_LOCK:
        cached = PLUGIN_CATALOG_CACHE["data"]
        if cached is not None and now - PLUGIN_CATALOG_CACHE["ts"] < PLUGIN_CATALOG_TTL:
            out = dict(cached)
            out["cached"] = True
            return out
    try:
        req = urllib.request.Request(PLUGIN_CATALOG_URL, headers={
            "User-Agent": "tuxwall-plugin-catalog/1.0",
        })
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read(4 * 1024 * 1024 + 1)
        if len(body) > 4 * 1024 * 1024:
            raise RuntimeError("plugin catalog too large")
        data = json.loads(body.decode("utf-8", errors="replace"))
        if not isinstance(data, dict) or not isinstance(data.get("plugins"), list):
            raise RuntimeError("bad catalog payload")
    except Exception as exc:
        with PLUGIN_CATALOG_LOCK:
            stale = PLUGIN_CATALOG_CACHE["data"]
        if stale is not None:
            out = dict(stale)
            out["cached"] = True
            out["stale"] = True
            return out
        return {"ok": False, "error": "plugin catalog unreachable: %s" % exc,
                "plugins": []}
    with PLUGIN_CATALOG_LOCK:
        PLUGIN_CATALOG_CACHE["ts"] = now
        PLUGIN_CATALOG_CACHE["data"] = data
    out = dict(data)
    out["cached"] = False
    return out


def _plugin_help(manifest):
    """plugin.json "help" (3.5.3): the help note shown in the plugin's settings dialog - plain strings only."""
    h = manifest.get("help")
    if not isinstance(h, dict) or not isinstance(h.get("summary"), str) or not h["summary"].strip():
        return None
    pts = [p[:400] for p in (h.get("points") or []) if isinstance(p, str) and p.strip()][:6]
    ask = h.get("ask") if isinstance(h.get("ask"), str) else ""
    return {"summary": h["summary"][:300], "points": pts, "ask": ask[:300]}


def list_plugins(include_config=False):
    out = []
    for pid in _plugin_ids():
        try:
            manifest = _plugin_load_manifest(pid)
            cfg = _plugin_load_config(pid, manifest)
            try:
                pin = _plugin_pin_status(pid)
            except OSError as exc:
                pin = {"state": "unsafe", "error": "Plugin %s refused: cannot check its files (%s)" % (pid, exc)}
            entry = {
                "id": pid,
                "name": manifest.get("name") or pid,
                "version": manifest.get("version") or "",
                "description": manifest.get("description") or "",
                "api": manifest.get("api"),
                "nav": manifest.get("nav") or {},
                "settings": manifest.get("settings") or [],
                "help": _plugin_help(manifest),
                "enabled": bool(cfg.get("enabled", True)),
                "web": os.path.isdir(os.path.join(PLUGINS_DIR, pid, "web")),
                "error": "",
                "pin": {"state": pin.get("state"), "commit": pin.get("commit") or "",
                        "content_sha256": pin.get("pinned_sha256") or "",
                        "pinned_by": pin.get("pinned_by") or ""},
            }
            if _pa is not None:
                entry["account"] = _pa.account_name(pid)
            acc_err = _PLUGIN_ACCOUNT_ERRORS.get(pid) or ("" if _pa is not None else "plugin_accounts module "
                                                                                       "unavailable")
            if pin.get("state") != "ok":
                # refused to run: no nav entry, no assets, toggle disabled
                _plugin_pin_log(pid, pin)
                entry["error"] = pin.get("error") or "integrity check failed"
                entry["enabled"] = False
            elif acc_err:
                entry["error"] = "Plugin %s refused: couldn't create its isolated account (%s)" % (pid, acc_err)
                entry["enabled"] = False
            if include_config:
                entry["config"] = _plugin_config_public(pid, manifest)
            out.append(entry)
        except Exception as exc:
            out.append({"id": pid, "name": pid, "enabled": False, "error": str(exc)})
    return {"ok": True, "plugins": out}


def _plugin_lease_names():
    """MAC -> {ip, hostname} for plugins whose manifest declares
    "uses-leases": true. The plugin worker runs demoted (nobody) and
    cannot reach Kea's control socket - the root parent performs the
    read and hands the result over with the request, so no privilege
    is extended to plugin code (the worker only gets hostnames, never
    lease commands)."""
    try:
        response = kea_command("lease4-get-all")
        entry = response[0] if isinstance(response, list) and response else response
        leases = ((entry.get("arguments") or {}).get("leases")) or []
        out = {}
        for l in leases:
            mac = (l.get("hw-address") or "").strip().upper()
            hostname = (l.get("hostname") or "").strip()
            if mac and hostname:
                out[mac] = {"ip": l.get("ip-address") or "", "hostname": hostname}
        return out
    except Exception:
        return {}


# One system account per plugin (3.5.3, plugin_accounts.py): twp-<id>, home
# /var/lib/tuxwall/plugin-home/<id> (0700). Workers of different plugins no
# longer share a uid, so one plugin cannot read another's state, config on
# stdin (/proc/<pid>/fd/0) or plant code in a shared HOME. No fallback: a
# plugin whose account cannot be created does not run.
_PLUGIN_ACCOUNTS = {}           # pid -> (uid, gid, home) once ensured this run
_PLUGIN_ACCOUNT_ERRORS = {}     # pid -> why its account could not be created
_PLUGIN_ACCOUNT_LOCK = threading.Lock()


def _plugin_account_run(argv, timeout=60):
    """useradd/userdel outside tuxwall.service's sandbox (ProtectSystem=full
    keeps /etc read-only here): a transient unit, like _apt_exec."""
    if shutil.which("systemd-run"):
        argv = ["systemd-run", "--pipe", "--wait", "--collect", "--quiet", "-p", "TimeoutStopSec=20"] + argv
    return _pa.default_run(argv, timeout=timeout)


def _plugin_account(pid):
    """-> (uid, gid, home) of the plugin's own account; raises ValueError."""
    if _pa is None:
        raise ValueError("Plugin %s refused: couldn't create its isolated account (plugin_accounts module "
                         "unavailable)" % pid)
    with _PLUGIN_ACCOUNT_LOCK:
        cached = _PLUGIN_ACCOUNTS.get(pid)
        if cached:
            try:
                st = os.lstat(cached[2])
                if st.st_uid == cached[0] and stat_is_dir(st.st_mode):
                    return cached
            except OSError:
                pass
        try:
            acc = _pa.ensure(pid, run=_plugin_account_run,
                             kill=lambda uid: _pa.kill_uid(uid, keep_sessions=_plugin_running_sessions(pid)))
        except (_pa.AccountError, OSError) as exc:
            _PLUGIN_ACCOUNT_ERRORS[pid] = str(exc)
            _PLUGIN_ACCOUNTS.pop(pid, None)
            print("[plugins] %s: couldn't create isolated account: %s" % (pid, exc), flush=True)
            raise ValueError("Plugin %s refused: couldn't create its isolated account (%s)" % (pid, exc))
        _PLUGIN_ACCOUNT_ERRORS.pop(pid, None)
        _PLUGIN_ACCOUNTS[pid] = acc
        return acc


_PLUGIN_WORKERS = {}            # pid -> set of running worker PIDs (= their session ids)
_PLUGIN_WORKERS_LOCK = threading.Lock()     # never held while calling out (no nesting with the account lock)


def _plugin_worker_started(pid, wpid):
    with _PLUGIN_WORKERS_LOCK:
        _PLUGIN_WORKERS.setdefault(pid, set()).add(wpid)


def _plugin_running_sessions(pid):
    with _PLUGIN_WORKERS_LOCK:
        return set(_PLUGIN_WORKERS.get(pid) or ())


def _plugin_killpg(wpid):
    try:
        os.killpg(wpid, signal.SIGKILL)
    except OSError:
        pass


def _plugin_kill_leftovers(pid, uid, exclude=None):
    """Kill the plugin uid's processes outside its running workers' sessions
    (exclude: a worker being torn down - its session goes too)."""
    if uid is None or _pa is None:
        return 0
    keep = _plugin_running_sessions(pid)
    keep.discard(exclude)
    try:
        return _pa.kill_uid(uid, keep_sessions=keep)
    except Exception as exc:
        print("[plugins] %s: cleanup of its processes failed: %r" % (pid, exc), flush=True)
        return 0


def _plugin_worker_done(pid, wpid, uid):
    """After a worker run: kill what it left behind (its process group, and
    any process of the plugin's uid outside its other running workers)."""
    with _PLUGIN_WORKERS_LOCK:
        _PLUGIN_WORKERS.get(pid, set()).discard(wpid)
    _plugin_killpg(wpid)
    if uid is not None and _pa is not None:
        try:
            left = _pa.kill_uid(uid, keep_sessions=_plugin_running_sessions(pid))
            if left:
                print("[plugins] %s: %d process(es) of its account survived SIGKILL" % (pid, left), flush=True)
        except Exception as exc:
            print("[plugins] %s: cleanup of its processes failed: %r" % (pid, exc), flush=True)


def stat_is_dir(mode):
    import stat as _stat
    return _stat.S_ISDIR(mode)


def _plugin_account_forget(pid):
    """Uninstall: delete the plugin's account and home (best effort, logged)."""
    with _PLUGIN_ACCOUNT_LOCK:
        _PLUGIN_ACCOUNTS.pop(pid, None)
        _PLUGIN_ACCOUNT_ERRORS.pop(pid, None)
    if _pa is None or os.geteuid() != 0:
        return ""
    try:
        msg = _pa.remove(pid, run=_plugin_account_run)
    except Exception as exc:
        msg = "account removal failed: %r" % exc
    print("[plugins] %s: %s" % (pid, msg), flush=True)
    return msg


def plugin_action(pid, action, payload, timeout=20):
    manifest = _plugin_load_manifest(pid)
    cfg = _plugin_load_config(pid, manifest)
    if not cfg.get("enabled", True):
        raise ValueError("plugin is disabled")
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,31}", pid or ""):
        raise ValueError("invalid plugin id")
    pdir = os.path.join(PLUGINS_DIR, pid)
    refused = _plugin_integrity_error(pid)
    if refused:
        return {"ok": False, "error": refused, "integrity": "refused"}
    # its own account (never shared, never nobody); a non-root parent
    # (tests) cannot drop privileges and runs the worker as itself
    drop = {}
    home = tempfile.gettempdir()
    if os.geteuid() == 0:
        try:
            uid, gid, home = _plugin_account(pid)
        except ValueError as exc:
            return {"ok": False, "error": str(exc), "isolation": "failed"}
        drop = {"user": uid, "group": gid, "extra_groups": []}
    req = {
        "action": action or "",
        "payload": payload if isinstance(payload, dict) else {},
        "config": cfg,
        "manifest": manifest,
        # lease names for plugins that declare "uses-leases" (the demoted
        # worker cannot query Kea itself; see _plugin_lease_names)
        "leases": _plugin_lease_names() if manifest.get("uses-leases") else None,
    }
    # Demotion by subprocess itself (no preexec_fn: Python code between
    # fork and exec is unsafe in this threaded server). -I: no user site, no
    # PYTHON* variables, no script dir on sys.path (system site-packages
    # stay); -B: no __pycache__. HOME, TMPDIR and cwd are the plugin's own.
    # Each worker is its own session; when it ends (or times out) every
    # process of the plugin's uid outside the sessions of its other running
    # workers is killed: a plugin cannot leave a daemon behind (long-running
    # plugin processes are not supported).
    proc = None
    try:
        proc = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", PLUGIN_WORKER_CODE, pdir],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            cwd=home, umask=0o077, start_new_session=True,
            env={"PATH": "/usr/bin:/bin", "HOME": home, "TMPDIR": os.path.join(home, "tmp")
                 if os.geteuid() == 0 else home, "LANG": "C.UTF-8"},
            **drop,
        )
        _plugin_worker_started(pid, proc.pid)
        deadline = time.monotonic() + timeout
        data = json.dumps(req)
        while True:
            try:
                stdout, stderr = proc.communicate(data, timeout=0.5)
                break
            except subprocess.TimeoutExpired:
                data = None
                if proc.poll() is not None:
                    # the worker is done; something it left behind still holds its
                    # stdout/stderr: kill the leftovers so the pipes close
                    _plugin_killpg(proc.pid)
                    _plugin_kill_leftovers(pid, drop.get("user"), exclude=proc.pid)
                if time.monotonic() >= deadline:
                    _plugin_killpg(proc.pid)
                    proc.kill()
                    _plugin_kill_leftovers(pid, drop.get("user"), exclude=proc.pid)
                    try:
                        proc.communicate(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
                    return {"ok": False, "error": "plugin action timed out"}
    except Exception as exc:
        if proc is not None and proc.poll() is None:
            _plugin_killpg(proc.pid)
            proc.kill()
        return {"ok": False, "error": "plugin worker failed: %s" % exc}
    finally:
        if proc is not None:
            _plugin_worker_done(pid, proc.pid, drop.get("user"))
    if proc.returncode != 0:
        return {"ok": False, "error": (stderr or "plugin worker exited %s" % proc.returncode).strip()[:2000]}
    try:
        out = json.loads(stdout or "{}")
    except ValueError:
        return {"ok": False, "error": "plugin returned invalid JSON", "detail": stdout[:2000]}
    if not isinstance(out, dict):
        out = {"ok": True, "data": out}
    return out


def uninstall_plugin(pid):
    """Remove an installed plugin entirely.

    Deletes the plugin's directory - code, web assets, and its config.json
    (including any credentials the plugin stored). Plugin workers are
    spawned per request (long-running plugin processes are not supported:
    anything a worker leaves behind is killed), so removal is
    immediate; the install lock prevents racing a concurrent install."""
    if not re.fullmatch(r"[a-z][a-z0-9-]{1,31}", pid or ""):
        raise ValueError("invalid plugin id")
    pdir = os.path.join(PLUGINS_DIR, pid)
    if not os.path.isdir(pdir):
        raise ValueError("plugin %s is not installed" % pid)
    with _PLUGIN_INSTALL_LOCK:
        shutil.rmtree(pdir)
    _plugin_pin_forget(pid)
    out = {"ok": True, "removed": pid}
    msg = _plugin_account_forget(pid)
    if msg:
        out["account"] = msg
        if "KEPT" in msg or "failed" in msg or "exit" in msg:
            out["warning"] = msg
    return out


def plugin_asset_path(pid, rel):
    manifest = _plugin_load_manifest(pid)
    refused = _plugin_integrity_error(pid)
    if refused:
        # plugin web code runs with the admin's session: same pin as main.py
        raise ValueError(refused)
    web = os.path.realpath(os.path.join(PLUGINS_DIR, pid, "web"))
    target = os.path.realpath(os.path.join(web, rel))
    if target != web and not target.startswith(web + os.sep):
        raise ValueError("invalid asset path")
    if not os.path.isfile(target):
        raise FileNotFoundError(target)
    return target


_PLUGIN_INCIDENTS_CACHE = {}
_PLUGIN_INCIDENTS_LOCK = threading.Lock()
_PLUGIN_INCIDENTS_TTL = 300
# One worker run per plugin and check, in its own thread: a slow or broken
# plugin never delays the monitor or another plugin. The OpenWrt plugin's
# 24 h history is sampled by these runs (every ~5 min without the page open).
PLUGIN_INCIDENT_TIMEOUT = 40
_PLUGIN_INCIDENTS_RUNNING = {}       # pid -> start time of the in-flight check


def _plugin_incident_items(pid, manifest):
    """Run the plugin's "incidents" action once -> normalised items (a
    failed, timed-out or raising check is one check-error item)."""
    try:
        result = plugin_action(pid, "incidents", {}, timeout=PLUGIN_INCIDENT_TIMEOUT)
    except Exception as exc:
        result = {"ok": False, "error": "plugin check failed: %s" % exc}
    if not isinstance(result, dict):
        result = {"ok": False, "error": "plugin returned no result"}
    items = []
    if result.get("ok"):
        for inc in result.get("incidents") or []:
            if not isinstance(inc, dict) or not inc.get("key"):
                continue
            sev = str(inc.get("severity") or "warning").lower()
            if sev not in INCIDENT_SEVERITY_RANK:
                sev = "warning"
            items.append({
                "key": str(inc["key"])[:80],
                "severity": sev,
                "title": str(inc.get("title") or "Plugin incident")[:160],
                "detail": str(inc.get("detail") or "")[:600],
            })
            if len(items) >= 50:
                break
    else:
        items.append({
            "key": "check-error",
            "severity": "warning",
            "title": "%s check failed" % (manifest.get("name") or pid),
            "detail": str(result.get("error") or "Plugin check failed")[:600],
        })
    return items


def _plugin_incident_refresh(pid, manifest):
    try:
        items = _plugin_incident_items(pid, manifest)
    except Exception as exc:
        items = [{"key": "check-error", "severity": "warning",
                  "title": "%s check failed" % (manifest.get("name") or pid),
                  "detail": str(exc)[:600]}]
    with _PLUGIN_INCIDENTS_LOCK:
        _PLUGIN_INCIDENTS_CACHE[pid] = {"at": time.time(), "items": items}
        _PLUGIN_INCIDENTS_RUNNING.pop(pid, None)


def _plugin_active_incidents(pid):
    """Active plugin:<pid>:* incidents, kept while the plugin's first check
    after a restart is still running (no resolve + reopen pair)."""
    prefix = "plugin:%s:" % pid
    out = {}
    for inc in _load_incidents():
        key = str(inc.get("key") or "")
        if inc.get("status") == "active" and key.startswith(prefix) and key != prefix + "integrity":
            out[key] = (inc.get("severity") or "warning", inc.get("title") or "", inc.get("detail") or "")
    return out


def _plugin_incident_conditions(wait=False):
    """Collect optional incident checks contributed by enabled plugins.
    Blocked plugins never run and raise plugin:<id>:integrity. Checks run
    in the background (one in flight per plugin, PLUGIN_INCIDENT_TIMEOUT
    each, every _PLUGIN_INCIDENTS_TTL); the last result is used until the
    next one arrives. wait=True (tests) waits for the checks it started."""
    now = time.time()
    out = {}
    eligible, started = [], []
    for pid in _plugin_ids():
        try:
            pin = _plugin_pin_status(pid)
            if pin.get("state") != "ok":
                _plugin_pin_log(pid, pin)
                out["plugin:%s:integrity" % pid] = (
                    "warning" if pin.get("state") == "unpinned" else "critical",
                    "Plugin %s blocked: integrity check failed" % pid,
                    str(pin.get("error") or "")[:600])
                continue
        except Exception:
            continue          # cannot verify it: never run it
        try:
            manifest = _plugin_load_manifest(pid)
            if not manifest.get("alerts"):
                continue
            if not _plugin_load_config(pid, manifest).get("enabled", True):
                continue
        except Exception:
            continue
        eligible.append(pid)
        with _PLUGIN_INCIDENTS_LOCK:
            cached = _PLUGIN_INCIDENTS_CACHE.get(pid)
            due = not cached or now - cached.get("at", 0) >= _PLUGIN_INCIDENTS_TTL
            if not due or pid in _PLUGIN_INCIDENTS_RUNNING:
                continue
            _PLUGIN_INCIDENTS_RUNNING[pid] = now
        t = threading.Thread(target=_plugin_incident_refresh, args=(pid, manifest),
                             name="plugin-incidents-%s" % pid, daemon=True)
        try:
            t.start()
            started.append(t)
        except Exception:
            with _PLUGIN_INCIDENTS_LOCK:
                _PLUGIN_INCIDENTS_RUNNING.pop(pid, None)
    if wait:
        for t in started:
            t.join(PLUGIN_INCIDENT_TIMEOUT + 10)
    for pid in eligible:
        with _PLUGIN_INCIDENTS_LOCK:
            cached = _PLUGIN_INCIDENTS_CACHE.get(pid)
        if cached is None:
            try:
                out.update(_plugin_active_incidents(pid))
            except Exception:
                pass
            continue
        for inc in cached.get("items") or []:
            out["plugin:%s:%s" % (pid, inc["key"])] = (inc["severity"], inc["title"], inc["detail"])
    return out
