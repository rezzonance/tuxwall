"""The dashboard's opencode agent: AI providers, API keys and models
(opencode.json / opencode.local.json, the key files), the URL / model checks
for custom servers, and AgentProxy - the Handler methods that proxy the
/api/agent routes to the opencode server (v1 and v2 APIs, permissions, events
stream) and start tripwire recovery sessions. Moved out of api_server.py
unchanged (3.6.0 split): Handler inherits AgentProxy.

Names that still live in api_server.py are read as _host.<name>: api_server's
globals, looked up at call time like before the move (bind() hands them in;
importing api_server from here would load a second copy of the API, it runs
as __main__). AGENT_KEYS_DIR (built from AGENT_API_TOKEN_DIR at import time)
stays there.
"""
import ipaddress
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

_host = None


def bind(host):
    global _host
    _host = host


# AI assistant phase E (2026-11-14): AI providers, API keys and models are
# managed from the dashboard (admin only, like every /api/agent route).
# - Catalog keys/OAuth go to opencode's own credential store via its API;
#   the browser only ever sees a masked tail ("••••abcd").
# - Custom OpenAI-compatible servers and the default model are written to
#   /etc/tuxwall/opencode.local.json (3.3.5; world-readable) in the V2
#   "providers" shape; their keys live in /etc/tuxwall/agent/keys/<id>.key
#   (0640 root:tuxwall-agent) referenced as "{file:...}" so no config file
#   holds a secret. /etc/tuxwall/opencode.json is the package's defaults
#   (dpkg conffile) and is no longer edited here, so package updates never
#   stop at a conffile prompt. opencode merges the two itself: the package
#   drop-in tuxwall-agent.service.d/20-local-config.conf passes the local
#   file as OPENCODE_CONFIG_CONTENT (a layer above OPENCODE_CONFIG; objects
#   merge, local values win), read at start - so a change restarts the
#   agent. Without that drop-in (API newer than the unit files) the agent
#   would never read the local file: opencode.json is edited as before.
# - Key material is never logged: credential calls use log_body=False and
#   upstream error text is scrubbed of the submitted key.
OPENCODE_CONF = "/etc/tuxwall/opencode.json"
OPENCODE_LOCAL_CONF = "/etc/tuxwall/opencode.local.json"
AGENT_LOCAL_CONF_DROPIN = "/usr/lib/systemd/system/tuxwall-agent.service.d/20-local-config.conf"
_OC_CONF_LOCK = threading.Lock()
AGENT_PROVIDER_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
AGENT_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$")
AGENT_KEY_RE = re.compile(r"^[\x21-\x7e]{8,512}$")
AGENT_OBJ_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,100}$")
AGENT_INTEG_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
AGENT_OPENAI_COMPAT_PKG = "@opencode/ai/providers/openai-compatible"
AGENT_POPULAR_INTEGRATIONS = (
    "anthropic", "openai", "openrouter", "google", "opencode", "opencode-go",
    "deepseek", "mistral", "groq", "xai", "togetherai", "fireworks-ai",
    "github-copilot",
)
# Catalog IDs a custom server may reuse: local runtimes whose built-in entry
# is only an endpoint (overriding it with a custom baseURL is the documented
# V2 pattern). Every other catalog ID is reserved.
AGENT_LOCAL_RUNTIME_IDS = ("lmstudio", "vllm", "unsloth")


def _agent_mask_secret(value):
    v = str(value or "")
    return "••••" + v[-4:] if len(v) >= 12 else "••••"


def _agent_scrub(text, secrets_list):
    out = str(text or "")
    for s in secrets_list or ():
        if s and len(s) >= 4:
            out = out.replace(s, "••••")
    return out


def _agent_redact(obj):
    """Copy of a config/provider structure with secret-looking values masked
    (opencode resolves {file:} references, so /api/config holds real keys)."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if (isinstance(v, str) and v
                    and re.search(r"(?i)api.?key|token|secret|password|authorization", str(k))):
                out[k] = v if v.startswith(("{file:", "{env:")) else _agent_mask_secret(v)
            elif str(k).lower() == "headers" and isinstance(v, dict):
                out[k] = {hk: "••••" for hk in v}
            else:
                out[k] = _agent_redact(v)
        return out
    if isinstance(obj, list):
        return [_agent_redact(x) for x in obj]
    return obj


def _oc_local_mode():
    return os.path.isfile(AGENT_LOCAL_CONF_DROPIN)


def _oc_conf_path():
    """The file dashboard changes go to (see OPENCODE_CONF above)."""
    return OPENCODE_LOCAL_CONF if _oc_local_mode() else OPENCODE_CONF


def _oc_load(path, missing_ok=False):
    try:
        with open(path) as f:
            conf = json.load(f)
    except FileNotFoundError:
        if missing_ok:
            return {}
        raise
    if not isinstance(conf, dict):
        raise ValueError("{} is not a JSON object".format(os.path.basename(path)))
    return conf


def _oc_deep_merge(base, over):
    """opencode's rule for these layers: objects merge, other values replace."""
    if isinstance(base, dict) and isinstance(over, dict):
        out = dict(base)
        for k, v in over.items():
            out[k] = _oc_deep_merge(base[k], v) if k in base else v
        return out
    return over


def _oc_conf_read():
    """The document the dashboard edits (opencode.local.json; {} if absent)."""
    return _oc_load(_oc_conf_path(), missing_ok=_oc_local_mode())


def _oc_conf_base():
    """The package defaults under the local file ({} outside local mode)."""
    if not _oc_local_mode():
        return {}
    try:
        return _oc_load(OPENCODE_CONF)
    except (OSError, ValueError):
        return {}


def _oc_conf_view():
    """What the agent runs with: the defaults with the local file merged over."""
    if not _oc_local_mode():
        return _oc_load(OPENCODE_CONF)
    return _oc_deep_merge(_oc_conf_base(), _oc_load(OPENCODE_LOCAL_CONF, missing_ok=True))


def _oc_conf_write(conf):
    """Atomic rewrite of the edited file (see _oc_conf_path) keeping
    owner/mode (a new local file takes opencode.json's); the previous
    version is kept as <file>.bak (0600). Caller holds _OC_CONF_LOCK."""
    path = _oc_conf_path()
    data = json.dumps(conf, indent=2, ensure_ascii=False) + "\n"
    json.loads(data)
    d = os.path.dirname(path)
    try:
        st = os.stat(path)
        with open(path, "rb") as f:
            prev = f.read()
    except FileNotFoundError:
        prev = None
        try:
            st = os.stat(OPENCODE_CONF)
        except OSError:
            st = None
    mode, uid, gid = (st.st_mode & 0o7777, st.st_uid, st.st_gid) if st else (0o644, 0, 0)
    targets = [(path + ".bak", prev, 0o600, 0, 0)] if prev is not None else []
    targets.append((path, data.encode("utf-8"), mode, uid, gid))
    for target, payload, tmode, tuid, tgid in targets:
        fd, tmp = tempfile.mkstemp(prefix="." + os.path.basename(path) + ".", dir=d)
        try:
            os.fchmod(fd, tmode)
            os.fchown(fd, tuid, tgid)
            with os.fdopen(fd, "wb") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, target)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


def _oc_conf_apply():
    """opencode reads opencode.local.json only at start: restart the agent
    (try-restart: a stopped agent stays stopped). Returns True when it was
    restarted; False outside local mode (opencode hot-reloads opencode.json)."""
    if not _oc_local_mode():
        return False
    try:
        r = subprocess.run(["systemctl", "try-restart", "tuxwall-agent.service"],
                           capture_output=True, text=True, timeout=60)
        return r.returncode == 0
    except Exception:
        return False


def _agent_key_path(pid):
    return os.path.join(_host.AGENT_KEYS_DIR, pid + ".key")


def _agent_key_write(pid, key):
    import grp
    gid = grp.getgrnam(_host.AGENT_API_GROUP).gr_gid
    os.makedirs(_host.AGENT_KEYS_DIR, mode=0o750, exist_ok=True)
    os.chown(_host.AGENT_KEYS_DIR, 0, gid)
    os.chmod(_host.AGENT_KEYS_DIR, 0o750)
    fd, tmp = tempfile.mkstemp(prefix=".key.", dir=_host.AGENT_KEYS_DIR)
    try:
        os.fchmod(fd, 0o640)
        os.fchown(fd, 0, gid)
        with os.fdopen(fd, "w") as f:
            f.write(key)
        os.replace(tmp, _agent_key_path(pid))
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    return _agent_key_path(pid)


def _agent_key_read(pid):
    try:
        with open(_agent_key_path(pid)) as f:
            return f.read().strip()
    except OSError:
        return ""


def _agent_key_remove(pid):
    try:
        os.unlink(_agent_key_path(pid))
    except FileNotFoundError:
        pass


def _agent_ip_blocked(ip):
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return False
    return (ip.is_link_local or ip.is_multicast or ip.is_unspecified
            or ip.is_reserved
            or ip in ipaddress.ip_network("169.254.0.0/16")
            or ip == ipaddress.ip_address("fd00:ec2::254"))


def _agent_check_url(url, resolve=False):
    """Validate a custom server base URL (http/https; no link-local or
    metadata addresses). Returns the normalized URL. resolve=True also
    rejects hostnames that resolve to blocked or no addresses."""
    url = str(url or "").strip().rstrip("/")
    if not url or len(url) > 300 or any(c.isspace() for c in url):
        raise ValueError("Enter the server URL, e.g. http://192.168.1.20:11434/v1")
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        raise ValueError("Invalid URL")
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("URL must start with http:// or https:// and include a host")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("URL must not contain credentials, a query or a fragment")
    host = parts.hostname
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None and _agent_ip_blocked(literal):
        raise ValueError("Link-local / metadata addresses are not allowed")
    if host.lower() in ("metadata", "metadata.google.internal"):
        raise ValueError("Metadata endpoints are not allowed")
    if literal is None:
        try:
            infos = socket.getaddrinfo(host, port or (443 if parts.scheme == "https" else 80),
                                       proto=socket.IPPROTO_TCP)
        except socket.gaierror:
            infos = []
            if resolve:
                raise ValueError("Cannot resolve host '{}'".format(host))
        for info in infos:
            try:
                ip = ipaddress.ip_address(info[4][0].split("%")[0])
            except ValueError:
                continue
            if _agent_ip_blocked(ip):
                raise ValueError("Host resolves to a link-local / metadata address")
    return url


class _AgentNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _agent_detect_models(base_url, key=""):
    """GET {baseURL}/models on an OpenAI-compatible server (5 s, no
    redirects, no proxy). Returns a list of model IDs."""
    base_url = _agent_check_url(base_url, resolve=True)
    headers = {"Accept": "application/json", "User-Agent": "TuxWall"}
    if key:
        headers["Authorization"] = "Bearer " + key
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _AgentNoRedirect)
    req = urllib.request.Request(base_url + "/models", headers=headers, method="GET")
    try:
        with opener.open(req, timeout=5) as resp:
            body = resp.read(2000001)
    except urllib.error.HTTPError as exc:
        if exc.code in (301, 302, 303, 307, 308):
            raise ValueError("The server redirected (HTTP {}); enter the final URL".format(exc.code))
        if exc.code in (401, 403):
            raise ValueError("The server refused the request (HTTP {}): check the API key".format(exc.code))
        raise ValueError("The server answered HTTP {} for /models: is the URL right "
                         "(most servers need /v1 at the end)?".format(exc.code))
    except (urllib.error.URLError, socket.timeout, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise ValueError("Could not reach the server: {}".format(_agent_scrub(reason, [key])))
    if len(body) > 2000000:
        raise ValueError("Model list too large")
    try:
        data = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        raise ValueError("The server did not return JSON for /models")
    items = data
    if isinstance(data, dict):
        items = data.get("data") or data.get("models") or []
    ids = []
    for it in items if isinstance(items, list) else []:
        mid = it if isinstance(it, str) else (
            (it.get("id") or it.get("name") or it.get("model")) if isinstance(it, dict) else None)
        mid = str(mid or "").strip()
        if AGENT_MODEL_ID_RE.match(mid) and mid not in ids:
            ids.append(mid)
    return ids[:200]


class AgentError(RuntimeError):
    """Error talking to the opencode agent server, with upstream detail."""

    def __init__(self, message, status=0, body=""):
        super().__init__(message)
        self.status = status
        self.body = body


class AgentProxy:
    """The opencode agent proxy (and the tripwire recovery helpers that need
    the agent): Handler methods, kept in a class of their own (3.6.0 split);
    Handler inherits them."""

    # ── opencode agent proxy ────────────────────────────────────────────
    AGENT_BASE = "http://127.0.0.1:4096"
    AGENT_PASSWORD = os.environ.get("TUXWALL_AGENT_PASSWORD", "")
    # 3.3.4: without the opencode binary the agent is "not installed" (the
    # unit is skipped) - errors say so and carry the install command.
    AGENT_BIN = "/home/tuxwall-agent/.opencode/bin/opencode"
    AGENT_SETUP_CMD = "sudo bash /usr/local/share/tuxwall/scripts/setup-opencode-agent.sh"

    def _agent_ok(self):
        return True

    def _agent_installed(self):
        return os.access(self.AGENT_BIN, os.X_OK)

    def _agent_log(self, msg):
        """Log an agent-proxy event to stderr -> journald (journalctl -u tuxwall.service)."""
        import sys as _sys
        print("[agent] {} {}".format(time.strftime("%Y-%m-%d %H:%M:%S"), msg), file=_sys.stderr, flush=True)

    # --- opencode dual-protocol (V1 + V2) ------------------------------
    # The bundled opencode agent is 1.18.x (V1 server API: /session,
    # /event, ...) today and 2.x (V2 server API: /api/session, /api/event,
    # ...) after an agent upgrade. The dashboard speaks V1 exclusively;
    # this layer detects the agent generation once per service lifetime
    # and translates requests/responses/events so both work unchanged.
    _AGENT_V2 = None
    _AGENT_V2_LOCK = threading.Lock()
    _AGENT_V2_TOOL_META = {}   # tool id -> {name, input} (lifecycle row stability)

    def _agent_is_v2(self):
        """True when the agent speaks the V2 API. Probed once, cached;
        re-probed after connection-level failures so an agent upgrade
        mid-service-life is picked up."""
        with self._AGENT_V2_LOCK:
            if self._AGENT_V2 is not None:
                return self._AGENT_V2
            try:
                self._agent_call_raw("GET", "/api/info", timeout=5)
                self._AGENT_V2 = True
            except AgentError as exc:
                if exc.status == 404:
                    self._AGENT_V2 = False   # V1: no /api/* namespace
                elif exc.status in (401, 403):
                    self._AGENT_V2 = True    # auth differs, routing proves V2
                elif exc.status == 0:
                    raise                    # agent down: callers handle this
                else:
                    self._AGENT_V2 = False
            return self._AGENT_V2

    def _agent_call_raw(self, method, path, payload=None, timeout=30,
                        sse=False, log_body=True):
        """HTTP call to the agent, verbatim (no translation). Raises
        AgentError with upstream status/body on failure. log_body=False
        keeps upstream bodies out of the journal (credential calls)."""
        url = self.AGENT_BASE + path
        data = json.dumps(payload).encode() if payload is not None else None
        headers = {"Content-Type": "application/json"}
        if not sse:
            headers["Accept"] = "application/json"
        else:
            headers = {"Accept": "text/event-stream"}
        if self.AGENT_PASSWORD:
            import base64
            tok = base64.b64encode(
                ("opencode:" + self.AGENT_PASSWORD).encode()).decode()
            headers["Authorization"] = "Basic " + tok
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read().decode("utf-8", "replace")
                status = resp.status
        except urllib.error.HTTPError as exc:
            status = exc.code
            try:
                body = exc.read().decode("utf-8", "replace")
            except Exception:
                body = ""
            self._agent_log("HTTP {} {} {} -> {} body={}".format(
                method, path, status, exc.reason,
                body[:2000] if log_body else "<{} bytes, not logged>".format(len(body))))
            detail = body.strip()
            if not detail:
                detail = str(exc.reason or "no response body")
            raise AgentError("opencode returned HTTP {}: {}".format(status, detail[:2000]),
                             status=status, body=detail[:2000])
        except urllib.error.URLError as exc:
            self._agent_log("HTTP {} {} -> unreachable: {}".format(method, path, exc.reason))
            raise AgentError(
                "opencode server unreachable at {} ({}). Is tuxwall-agent.service running?".format(
                    url, exc.reason),
                status=0, body=str(exc.reason))
        except socket.timeout:
            self._agent_log("HTTP {} {} -> timeout after {}s".format(method, path, timeout))
            raise AgentError(
                "opencode timed out after {}s on {} {}".format(timeout, method, path),
                status=0, body="timeout")
        self._agent_log("HTTP {} {} -> {} len={}".format(
            method, path, status, len(body or "")))
        if sse:
            return body
        try:
            return json.loads(body or "{}")
        except ValueError as exc:
            self._agent_log("HTTP {} {} -> non-JSON response: {}".format(
                method, path, body[:500] if log_body else "<not logged>"))
            raise AgentError("opencode returned invalid JSON ({}): {}".format(
                exc, body[:500]), status=status, body=body[:2000])

    def _agent_v2_pending_permissions(self):
        """All pending permission requests across sessions.

        V2 keeps permission requests SESSION-scoped: the global
        /api/permission/request returns an empty list even while requests
        are pending (verified against a live 2.1.4 - the shell permission
        flow died on this). Returns [(sessionID, request), ...].

        Sessions are collected from BOTH the active list and the full
        session list: a session mid-turn can be absent from /api/session/
        active (observed live - its pending ask then became permanently
        unanswerable), so the union is required for correctness."""
        sids = []
        seen = set()
        try:
            active = self._agent_call_raw("GET", "/api/session/active", timeout=10)
            data = active.get("data") if isinstance(active, dict) else None
            if isinstance(data, dict):
                sids = [k for k in data.keys() if k.startswith("ses")]
            elif isinstance(data, list):
                sids = [s.get("id") for s in data
                        if isinstance(s, dict) and s.get("id")]
        except AgentError:
            pass
        for s in sids:
            seen.add(s)
        try:
            data = self._agent_call_raw("GET", "/api/session", timeout=10)
            for s in (data.get("data") or []):
                sid = s.get("id") if isinstance(s, dict) else None
                if sid and sid not in seen:
                    sids.append(sid)
                    seen.add(sid)
        except AgentError:
            pass
        out = []
        for sid in sids[:20]:
            try:
                data = self._agent_call_raw(
                    "GET",
                    "/api/session/" + urllib.parse.quote(sid) + "/permission",
                    timeout=10)
                for r in (data.get("data") or []):
                    out.append((sid, r))
            except AgentError:
                continue
        return out

    def _agent_v2_find_session_id(self, request_id):
        """Locate the session a pending permission request belongs to
        (V2 replies are session-scoped)."""
        for sid, r in self._agent_v2_pending_permissions():
            if r.get("id") == request_id:
                return sid
        return None

    def _agent_v2_last_message_id(self, session_id):
        """Latest message id in a session (V2 revert staging requires an
        explicit messageID; the V1 'revert last' semantics pick the most
        recent message)."""
        try:
            data = self._agent_call_raw(
                "GET", "/api/session/" + urllib.parse.quote(session_id) + "/message",
                timeout=15)
            items = data.get("data") or []
            if items:
                return items[-1].get("id")
        except AgentError:
            pass
        return None

    @staticmethod
    def _agent_v2_perm_to_v1(r):
        """V2 Permission.Request -> the V1 request shape the dashboard's
        permission cards read (id / permission / tool / patterns /
        metadata)."""
        if not isinstance(r, dict):
            return r
        meta = r.get("metadata") or {}
        out = dict(r)
        action = r.get("action") or "tool"
        out.setdefault("permission", action)
        out.setdefault("tool", action)
        out.setdefault("patterns", r.get("resources") or [])
        if r.get("message") and not meta.get("description"):
            meta = dict(meta)
            meta.setdefault("description", r.get("message"))
            out["metadata"] = meta
        return out

    @staticmethod
    def _agent_v2_form_questions(form):
        """V2 form fields -> V1 'questions' objects for the dashboard's
        question cards."""
        questions = []
        for f in (form.get("fields") or []):
            if not isinstance(f, dict):
                continue
            ftype = f.get("type") or ""
            opts = []
            for o in (f.get("options") or []):
                if isinstance(o, dict):
                    opts.append({"label": str(o.get("label") or o.get("value") or ""),
                                 "description": str(o.get("description") or "")})
                else:
                    opts.append({"label": str(o), "description": ""})
            questions.append({
                "header": f.get("header") or f.get("label") or "",
                "question": f.get("question") or f.get("label") or f.get("title")
                            or (form.get("title") if len(form.get("fields") or []) == 1 else ""),
                "options": opts,
                "multi": ftype == "multiselect" or bool(f.get("multi")),
            })
        return questions

    def _agent_v2_translate(self, method, path, payload):
        """Map a V1-style agent call onto the V2 API.

        Returns (method, v2_path, v2_payload, needs_post_processing).
        Post-processing (multi-step flows) is handled in _agent_v2_finish.
        """
        p = path
        q = ""
        if "?" in p:
            p, q = p.split("?", 1)
        sid = lambda s: urllib.parse.quote(s or "")
        if p == "/global/health":
            return ("GET", "/api/info", None)
        if p == "/config":
            return ("GET", "/api/config", None)
        if p == "/config/providers":
            # Merged in _agent_v2_finish (needs /api/provider + /api/model)
            return ("GET", "/api/provider", None)
        if p == "/session":
            if method == "POST":
                return ("POST", "/api/session", payload or {})
            return ("GET", "/api/session", None)
        if p == "/permission":
            return ("GET", "/api/permission/request", None)
        if p == "/question":
            return ("GET", "/api/form", None)
        if p == "/path":
            return ("GET", "/api/location", None)
        if p == "/vcs":
            return ("GET", "/api/vcs", None)
        if p == "/find/file":
            params = urllib.parse.parse_qs(q)
            v2q = (params.get("query") or [""])[0]
            return ("GET", "/api/fs/find?" + urllib.parse.urlencode(
                {"query": v2q}), None)
        if p.startswith("/session/"):
            rest = p[len("/session/"):]
            parts = rest.split("/")
            if len(parts) == 1:
                s = parts[0]
                if method == "DELETE":
                    return ("DELETE", "/api/session/" + sid(s), None)
                if method == "PATCH":
                    return ("PATCH", "/api/session/" + sid(s), payload or {})
                return ("GET", "/api/session/" + sid(s), None)
            s, action = parts[0], parts[1]
            base = "/api/session/" + sid(s)
            if action == "message":
                return ("GET", base + "/message", None)
            if action == "prompt_async":
                # V1 payload: {parts: [{type:"text", text}], model?}
                text = "\n".join((pp.get("text") or "") for pp in
                                 ((payload or {}).get("parts") or [])
                                 if isinstance(pp, dict) and pp.get("type") == "text")
                # V2 prompts carry no model: the session model is switched
                # beforehand (_agent_v2_apply_model).
                return ("POST", base + "/prompt", {"text": text})
            if action == "shell":
                v2p = {"command": (payload or {}).get("command") or ""}
                return ("POST", base + "/shell", v2p)
            if action == "command":
                pl = payload or {}
                v2p = {"name": pl.get("command") or ""}
                v2p["text"] = " ".join(str(a) for a in (pl.get("arguments") or []))
                return ("POST", base + "/command", v2p)
            if action == "abort":
                return ("POST", base + "/interrupt", None)
            if action == "summarize":
                return ("POST", base + "/compact", None)
            if action == "revert":
                return ("POST", base + "/revert/stage", None)  # messageID added in finish
            if action == "unrevert":
                raise AgentError(
                    "redo (unrevert) is not supported by the opencode v2 agent API",
                    status=501, body="unrevert has no V2 equivalent")
            if action in ("share",):
                raise AgentError(
                    "session sharing is not supported by the opencode v2 agent API",
                    status=501, body="share has no V2 equivalent")
            if action == "init":
                return ("POST", "/api/vcs/init", None)
        if p.startswith("/permission/") and p.endswith("/reply"):
            request_id = p[len("/permission/"):-len("/reply")]
            # session-scoped in V2; resolved in _agent_v2_finish
            return ("POST", "/api/permission/" + sid(request_id) + "/reply",
                    payload or {})
        if p.startswith("/question/"):
            request_id = parts_id = p[len("/question/"):].split("/")[0]
            tail = p[len("/question/"):][len(request_id):]
            if tail == "/reply":
                return ("POST", "/api/form/" + sid(request_id) + "/reply",
                        payload or {})
            if tail == "/reject":
                return ("DELETE", "/api/form/" + sid(request_id), None)
        # Unmapped path: surface clearly rather than silently 404ing.
        raise AgentError("opencode v2 mapping missing for {} {}".format(method, path),
                         status=501, body="dual-protocol translator gap")

    def _agent_v2_finish(self, v1_method, v1_path, v2_path, v2_payload, result):
        """Post-process a V2 response into the V1 shape the dashboard
        expects (unwrap {data}, merge multi-call flows, normalize)."""
        p = v1_path.split("?")[0]
        def d(x):
            return x.get("data") if isinstance(x, dict) and "data" in x else x

        if p == "/config/providers":
            # Build the V1 providers view from /api/model (models exist even
            # when /api/provider lists nothing - providers only appear
            # there once activated/credentialed). Provider names are
            # enriched from /api/provider when available.
            raw = d(result)
            prov_list = (raw.get("data") if isinstance(raw, dict) and "data" in raw else raw) or []
            names = {}
            for prov in (prov_list or []):
                if isinstance(prov, dict) and prov.get("id"):
                    names[prov["id"]] = prov.get("name") or prov["id"]
            providers = []
            seen = {}
            try:
                models = self._agent_call_raw("GET", "/api/model", timeout=10)
                mlist = (models.get("data") or []) if isinstance(models, dict) else []
            except AgentError:
                mlist = []
            for m in mlist:
                if not isinstance(m, dict):
                    continue
                pid = m.get("providerID") or "model"
                mid = m.get("modelID") or m.get("id") or "?"
                seen.setdefault(pid, {})[mid] = {"name": m.get("name") or mid}
            for pid in sorted(seen):
                providers.append({
                    "id": pid,
                    "name": names.get(pid, pid),
                    "models": seen[pid],
                })
            default = {}
            try:
                default = self._agent_call_raw("GET", "/api/model/default", timeout=5)
                default = d(default) or {}
                if isinstance(default, dict) and default.get("providerID"):
                    default = dict(default)
                    default.setdefault("model",
                                       default.get("modelID") or default.get("id") or "")
            except AgentError:
                pass
            return {"ok": True, "providers": providers, "default": default}
        if p == "/config":
            # V2 /api/config returns a list of layered entries; merge the
            # document entries' info into one object (V1 callers expect a
            # single config dict) and normalize the V2 model ref into the
            # V1 "provider/model" string.
            raw = d(result)
            merged = {}
            entries = raw if isinstance(raw, list) else [raw]
            for e in entries:
                if isinstance(e, dict) and isinstance(e.get("info"), dict):
                    merged.update(e["info"])
                elif isinstance(e, dict) and e.get("type") != "directory":
                    merged.update({k: v for k, v in e.items()
                                   if k not in ("type", "path")})
            model = merged.get("model")
            if isinstance(model, dict) and model.get("providerID"):
                merged["model"] = "{}/{}".format(
                    model.get("providerID"),
                    model.get("model") or model.get("modelID") or "")
            return merged
        if p == "/session" and v1_method == "POST":
            return d(result)
        if p == "/session":
            return d(result)
        if p.startswith("/session/") and p.endswith("/message"):
            return d(result)
        if p == "/permission":
            # V2: aggregate across active sessions (the global endpoint
            # lists nothing) and normalize each into the V1 card shape.
            requests = self._agent_v2_pending_permissions()
            return [self._agent_v2_perm_to_v1(r) for _sid, r in requests]
        if p == "/question":
            raw = d(result)
            forms = (raw.get("data") if isinstance(raw, dict) else raw) or []
            # The dashboard's question poll reads `d.requests` and renders
            # each entry as a question card: {requestID, sessionID,
            # questions}. Map V2 forms into that shape.
            requests = []
            for form in forms:
                if not isinstance(form, dict):
                    continue
                requests.append({
                    "requestID": form.get("id") or "",
                    "sessionID": form.get("sessionID") or "",
                    "questions": self._agent_v2_form_questions(form),
                })
            return {"ok": True, "requests": requests}
        if p == "/path":
            raw = d(result)
            return {"directory": (raw or {}).get("directory") or ""}
        if p == "/vcs":
            return d(result)
        if p == "/find/file":
            raw = d(result)
            return raw.get("data") if isinstance(raw, dict) else raw
        # Permission reply: resolve the session, then send the real reply.
        if p.startswith("/permission/") and p.endswith("/reply"):
            request_id = p[len("/permission/"):-len("/reply")]
            session_id = self._agent_v2_find_session_id(request_id)
            if not session_id:
                raise AgentError("pending permission {} not found".format(request_id),
                                 status=404, body="permission request missing")
            reply = (v2_payload or {}).get("reply") or "once"
            real = self._agent_call_raw(
                "POST",
                "/api/session/" + urllib.parse.quote(session_id) +
                "/permission/" + urllib.parse.quote(request_id) + "/reply",
                {"decision": reply}, timeout=15)
            return real
        # Question reply/reject: resolve the form's session, act on the form.
        if p.startswith("/question/"):
            request_id = p[len("/question/"):].split("/")[0]
            form = None
            try:
                data = self._agent_call_raw("GET", "/api/form", timeout=10)
                for f in (data.get("data") or []):
                    if f.get("id") == request_id:
                        form = f
                        break
            except AgentError:
                pass
            if not form or not form.get("sessionID"):
                raise AgentError("pending question {} not found".format(request_id),
                                 status=404, body="form missing")
            fbase = ("/api/session/" + urllib.parse.quote(form["sessionID"]) +
                     "/form/" + urllib.parse.quote(request_id))
            if p.endswith("/reply"):
                answers = (v2_payload or {}).get("answers") or []
                answer = answers[0] if len(answers) == 1 else answers
                return self._agent_call_raw("POST", fbase + "/reply",
                                            {"answer": answer}, timeout=15)
            return self._agent_call_raw("DELETE", fbase, timeout=15)
        # Revert: V2 is staged (messageID) then committed.
        if p.startswith("/session/") and p.endswith("/revert"):
            session_id = p[len("/session/"):].split("/")[0]
            message_id = self._agent_v2_last_message_id(session_id)
            if not message_id:
                raise AgentError("no messages to revert", status=400, body="empty session")
            base = "/api/session/" + urllib.parse.quote(session_id)
            self._agent_call_raw("POST", base + "/revert/stage",
                                 {"messageID": message_id}, timeout=30)
            return self._agent_call_raw("POST", base + "/revert/commit",
                                       None, timeout=60)
        # Shell: V2 runs the command through the session asynchronously.
        # Poll the message list until the shell message completes, then
        # build the V1 {parts:[...]} shape the dashboard's !-command flow
        # parses (tool part with state.output / state.error).
        if p.startswith("/session/") and p.endswith("/shell"):
            session_id = p[len("/session/"):].split("/")[0]
            command = (v2_payload or {}).get("command") or ""
            deadline = time.time() + 280
            base = "/api/session/" + urllib.parse.quote(session_id)
            while time.time() < deadline:
                time.sleep(0.6)
                try:
                    data = self._agent_call_raw("GET", base + "/message", timeout=15)
                except AgentError:
                    break
                shell_msgs = [m for m in (data.get("data") or [])
                              if isinstance(m, dict) and m.get("type") == "shell"]
                if not shell_msgs:
                    continue
                last = shell_msgs[-1]
                if last.get("command") != command:
                    continue
                status = last.get("status") or "running"
                if status == "running":
                    continue
                out = (last.get("output") or {}).get("output") or ""
                exit_code = last.get("exit")
                state = {"status": "completed" if status == "exited" else "error",
                         "output": out}
                if status != "exited" or (exit_code not in (None, 0)):
                    state["error"] = "exit {}".format(exit_code if exit_code is not None else status)
                return {"parts": [{"type": "tool", "name": "shell", "state": state}]}
            raise AgentError("shell command did not finish in time",
                             status=504, body="shell poll timeout")
        # Default: unwrap {data} envelopes so V1 callers see plain payloads.
        return d(result)

    def _agent_call(self, method, path, payload=None, timeout=30):
        """Forward a request to the local opencode server (HTTP basic auth).

        Speaks the V1 wire protocol to callers and translates to/from the
        V2 API automatically when the agent is opencode 2.x.

        Returns parsed JSON in the V1 shape. On failure raises AgentError
        carrying the upstream status code and response body so callers can
        log and display the real cause.
        """
        if self._agent_is_v2():
            m2, p2, payload2 = self._agent_v2_translate(method, path, payload)
            p1 = path.split("?")[0]
            # Multi-step flows (session-scoped replies, staged reverts,
            # cross-session permission aggregation) are fully orchestrated
            # inside _agent_v2_finish; the stub paths returned by the
            # translator must not be called directly.
            deferred = (
                p1 == "/permission"
                or (p1.startswith("/permission/") and p1.endswith("/reply"))
                or p1.startswith("/question/")
                or (p1.startswith("/session/") and p1.endswith("/revert"))
            )
            if deferred:
                result = self._agent_v2_finish(method, path, p2, payload2, None)
            else:
                result = self._agent_call_raw(m2, p2, payload2, timeout=timeout)
                result = self._agent_v2_finish(method, path, p2, payload2, result)
            # V2 success responses are frequently bare ({} on 200, or a
            # {data:...} envelope with no verdict field). The V1 routes the
            # dashboard posts to REQUIRE ok:true - a {} passthrough renders
            # as "HTTP 200" on the client. Errors raise AgentError before
            # this point, so a dict result here is always a success.
            if isinstance(result, dict) and "ok" not in result:
                result = dict(result)
                result["ok"] = True
            return result
        return self._agent_call_raw(method, path, payload, timeout=timeout)

    def _agent_error(self, exc):
        """Build a structured error payload from an AgentError (or any exception)."""
        if not self._agent_installed():
            return {
                "ok": False,
                "installed": False,
                "error": "AI assistant not installed",
                "hint": "Install it on the router: " + self.AGENT_SETUP_CMD,
                "fix": self.AGENT_SETUP_CMD,
            }
        if isinstance(exc, AgentError):
            return {
                "ok": False,
                "error": str(exc),
                "status": exc.status,
                "detail": exc.body[:2000],
                "hint": "see: journalctl -u tuxwall.service -t -n 50 | grep agent",
            }
        return {
            "ok": False,
            "error": str(exc),
            "hint": "see: journalctl -u tuxwall.service -t -n 50 | grep agent",
        }

    # ── tripwire recovery mode (needs the agent for providers + session) ─
    def _tripwire_agent_providers(self):
        """Catalog providers with a stored credential: their endpoints join
        the recovery allowlist (ids only - never key material)."""
        try:
            if not self._agent_is_v2():
                return []
            return sorted({c["integrationID"] for c in self._agent_credentials()
                           if c.get("integrationID")})[:40]
        except Exception:
            return []

    def _tripwire_incident_session(self, title):
        """Create the incident's assistant session (titled, empty: the brief
        is pre-filled in the browser, never auto-sent). Returns (id, error)."""
        try:
            data = self._agent_call("POST", "/session",
                                    {"title": str(title or "Tripwire incident")[:120]})
        except Exception as exc:
            return "", str(exc)[:200]
        if isinstance(data, dict) and isinstance(data.get("data"), dict):
            data = data["data"]
        sid = str((data or {}).get("id") or "") if isinstance(data, dict) else ""
        if not AGENT_OBJ_ID_RE.match(sid):
            return "", "the assistant did not return a session id"
        try:
            _host._tw._tripwire_json_cli(["recovery-session", sid])
        except Exception:
            pass
        return sid, ""

    def _tripwire_recovery_preview(self, identity):
        providers = self._tripwire_agent_providers() if _host._is_admin(identity) else []
        return _host._tw._tripwire_json_cli(["recovery-status", "--preview"], {"providers": providers},
                                  timeout=45)

    def _tripwire_recovery_start(self, body, identity, client_ip):
        _host._tw._tripwire_check_password(identity, body.get("password"))
        minutes = body.get("minutes", 60)
        if isinstance(minutes, bool) or not isinstance(minutes, (int, str)):
            raise ValueError("minutes must be a whole number")
        res = _host._tw._tripwire_json_cli(["recovery-start", "--minutes", str(minutes)]
                                 + _host._tw._tripwire_who(identity, client_ip),
                                 {"providers": self._tripwire_agent_providers(),
                                  "local_only": body.get("local_only") is True}, timeout=120)
        out = dict(res)
        out.update(self._tripwire_brief(identity))
        return out

    def _tripwire_brief(self, identity):
        """Incident brief + the incident session (created once per recovery)."""
        b = _host._tw._tripwire_json_cli(["recovery-brief"])
        sid, err = b.get("session_id") or "", ""
        if not sid and b.get("recovery_active") and _host._is_admin(identity):
            sid, err = self._tripwire_incident_session(b.get("title"))
        return {"brief": {"title": b.get("title") or "", "text": b.get("text") or ""},
                "session_id": sid, "session_error": err}

    # ── providers / API keys / models (phase E, see OPENCODE_CONF) ─────
    _AGENT_INTEG_CACHE = {"t": 0.0, "data": None}

    @staticmethod
    def _agent_d(x):
        return x.get("data") if isinstance(x, dict) and "data" in x else x

    def _agent_secret_call(self, method, path, payload=None, secrets_list=(), timeout=30):
        """Agent call whose request may carry a secret: bodies are not
        logged and upstream error text is scrubbed of the secret."""
        try:
            return self._agent_call_raw(method, path, payload, timeout=timeout, log_body=False)
        except AgentError as exc:
            raise AgentError(_agent_scrub(str(exc), secrets_list), status=exc.status,
                             body=_agent_scrub(exc.body, secrets_list))

    @staticmethod
    def _agent_err_text(exc):
        """Readable message from an opencode V2 error body."""
        body = getattr(exc, "body", "") or ""
        msg = ""
        try:
            data = json.loads(body)
            if isinstance(data, dict):
                inner = data.get("data") if isinstance(data.get("data"), dict) else {}
                msg = (data.get("message") or inner.get("message") or data.get("error")
                       or data.get("name") or "")
                if isinstance(msg, dict):
                    msg = msg.get("message") or json.dumps(msg)[:300]
        except ValueError:
            msg = body
        msg = str(msg or exc).strip()
        return msg[:400] or "opencode request failed"

    @staticmethod
    def _agent_clean_text(value, limit=60):
        v = re.sub(r"[\x00-\x1f\x7f]", "", str(value or "")).strip()
        return v[:limit]

    @staticmethod
    def _agent_trim_form(form):
        out = []
        for f in form or []:
            if not isinstance(f, dict) or not f.get("key"):
                continue
            g = {k: f[k] for k in ("key", "title", "description", "required", "type",
                                   "placeholder", "default", "hidden", "pattern") if k in f}
            if isinstance(f.get("options"), list):
                g["options"] = [{"value": str(o.get("value", "")),
                                 "label": str(o.get("label") or o.get("value") or ""),
                                 "description": str(o.get("description") or "")}
                                for o in f["options"] if isinstance(o, dict)]
            if isinstance(f.get("when"), list):
                g["when"] = [w for w in f["when"] if isinstance(w, dict)]
            out.append(g)
        return out

    @staticmethod
    def _agent_form_answer(form, answer):
        """Keep only answers for the method's declared form fields."""
        if not form or not isinstance(answer, dict):
            return None
        keys = {f.get("key") for f in form}
        out = {}
        for k, v in answer.items():
            if k in keys and isinstance(v, (str, int, float, bool)) and v != "":
                out[k] = re.sub(r"[\x00-\x1f\x7f]", "", v)[:300] if isinstance(v, str) else v
        return out or None

    def _agent_integrations(self, force=False):
        c = self._AGENT_INTEG_CACHE
        if not force and c["data"] is not None and time.time() - c["t"] < 600:
            return c["data"]
        raw = self._agent_d(self._agent_call_raw("GET", "/api/integration", timeout=20,
                                                 log_body=False)) or []
        out = []
        for i in raw if isinstance(raw, list) else []:
            if not isinstance(i, dict) or not i.get("id"):
                continue
            methods = []
            for m in i.get("methods") or []:
                if not isinstance(m, dict):
                    continue
                t = m.get("type")
                if t == "key":
                    methods.append({"type": "key", "label": m.get("label") or "API key",
                                    "form": self._agent_trim_form(m.get("form"))})
                elif t == "oauth":
                    mid = str(m.get("id") or "")
                    methods.append({"type": "oauth", "id": mid,
                                    "label": m.get("label") or "Sign in",
                                    "form": self._agent_trim_form(m.get("form")),
                                    # device-code flows work from any device;
                                    # browser flows redirect to the router's
                                    # own localhost and cannot finish remotely
                                    "usable": "device" in mid or "headless" in mid})
                elif t == "env":
                    methods.append({"type": "env",
                                    "names": [str(n) for n in (m.get("names") or [])][:5]})
            conns = []
            for cn in i.get("connections") or []:
                if isinstance(cn, dict):
                    st = cn.get("status")
                    conns.append({"type": cn.get("type") or "", "id": cn.get("id") or "",
                                  "label": cn.get("label") or cn.get("name") or "",
                                  "method": cn.get("method") or "",
                                  "status": st.get("status") if isinstance(st, dict) else "",
                                  "message": (st.get("message") or "")[:200] if isinstance(st, dict) else ""})
            out.append({"id": i["id"], "name": i.get("name") or i["id"],
                        "methods": methods, "connections": conns})
        c["data"] = out
        c["t"] = time.time()
        return out

    def _agent_find_integration(self, iid):
        if not AGENT_INTEG_ID_RE.match(iid or ""):
            raise ValueError("Unknown provider")
        for i in self._agent_integrations():
            if i["id"] == iid:
                return i
        raise ValueError("Unknown provider '{}'".format(iid))

    @staticmethod
    def _agent_is_local(pid, base):
        if pid in ("ollama", "lmstudio", "vllm", "llamacpp", "llama.cpp"):
            return True
        host = ""
        try:
            host = urllib.parse.urlsplit(base or "").hostname or ""
        except ValueError:
            pass
        if not host:
            return False
        try:
            ip = ipaddress.ip_address(host)
            return ip.is_private or ip.is_loopback
        except ValueError:
            return host == "localhost" or host.endswith((".local", ".lan", ".home", ".internal")) or "." not in host

    def _agent_provider_list(self):
        raw = self._agent_d(self._agent_call_raw("GET", "/api/provider", timeout=10,
                                                 log_body=False)) or []
        out = []
        for p in raw if isinstance(raw, list) else []:
            if not isinstance(p, dict) or not p.get("id"):
                continue
            base = str((p.get("settings") or {}).get("baseURL") or "")
            local = self._agent_is_local(p["id"], base)
            out.append({"id": p["id"], "name": p.get("name") or p["id"],
                        "integrationID": p.get("integrationID") or "",
                        "activation": p.get("activation") or "",
                        "local": local, "baseURL": base if local else ""})
        return out

    def _agent_credentials(self):
        raw = self._agent_d(self._agent_call_raw("GET", "/api/credential", timeout=10,
                                                 log_body=False)) or []
        out = []
        for c in raw if isinstance(raw, list) else []:
            if not isinstance(c, dict) or not c.get("id"):
                continue
            v = c.get("value") if isinstance(c.get("value"), dict) else {}
            t = v.get("type") or ""
            out.append({"id": c["id"], "integrationID": c.get("integrationID") or "",
                        "label": c.get("label") or "", "active": bool(c.get("active")),
                        "type": t,
                        "masked": (_agent_mask_secret(v.get("key")) if t == "key"
                                   else "signed in" if t == "oauth" else t)})
        return out

    @staticmethod
    def _agent_custom_list():
        try:
            conf = _oc_conf_view()
            base = _oc_conf_base()
        except Exception:
            return []
        out = []
        for block, legacy in (("providers", False), ("provider", True)):
            provs = conf.get(block)
            if not isinstance(provs, dict):
                continue
            in_base = base.get(block) if isinstance(base.get(block), dict) else {}
            for pid, p in provs.items():
                if not isinstance(p, dict):
                    continue
                st = p.get("settings") if not legacy else p.get("options")
                st = st if isinstance(st, dict) else {}
                key = st.get("apiKey")
                out.append({"id": pid, "name": p.get("name") or pid,
                            "baseURL": st.get("baseURL") or "",
                            "hasKey": bool(key),
                            "keyInFile": isinstance(key, str) and key.startswith("{file:"),
                            "models": list((p.get("models") or {}).keys())[:200],
                            "legacy": legacy,
                            # defined by the package defaults (opencode.json):
                            # the dashboard can override it, not remove it
                            "source": "opencode.json" if pid in in_base else "local"})
        return out

    def _agent_default_info(self, model_ids=None):
        configured = ""
        try:
            m = _oc_conf_view().get("model")
            if isinstance(m, str):
                configured = m
            elif isinstance(m, dict) and m.get("providerID"):
                configured = "{}/{}".format(m.get("providerID"), m.get("model") or "")
        except Exception:
            pass
        effective, effective_name = "", ""
        try:
            dd = self._agent_d(self._agent_call_raw("GET", "/api/model/default", timeout=5,
                                                    log_body=False)) or {}
            if isinstance(dd, dict) and dd.get("providerID"):
                effective = dd["providerID"] + "/" + (dd.get("id") or dd.get("modelID") or "")
                effective_name = dd.get("name") or ""
        except AgentError:
            pass
        out = {"configured": configured, "effective": effective, "effective_name": effective_name}
        if model_ids is not None:
            out["configured_ok"] = (not configured) or configured in model_ids
        return out

    def _agent_models_view(self):
        raw = self._agent_d(self._agent_call_raw("GET", "/api/model", timeout=10,
                                                 log_body=False)) or []
        try:
            provs = {p["id"]: p for p in self._agent_provider_list()}
        except AgentError:
            provs = {}
        models, groups, seen = [], [], set()
        for m in raw if isinstance(raw, list) else []:
            if not isinstance(m, dict) or m.get("enabled") is False:
                continue
            pid = m.get("providerID") or ""
            mid = m.get("id") or m.get("modelID") or ""
            if not pid or not mid:
                continue
            pinfo = provs.get(pid) or {}
            local = bool(pinfo.get("local"))
            costs = m.get("cost") or []
            c0 = costs[0] if costs and isinstance(costs[0], dict) else None
            cin = c0.get("input") if c0 else None
            cout = c0.get("output") if c0 else None
            if pid not in seen:
                seen.add(pid)
                groups.append({"id": pid, "name": pinfo.get("name") or pid, "local": local})
            models.append({
                "id": pid + "/" + mid, "provider": pid, "model": mid,
                "name": m.get("name") or mid,
                "provider_name": pinfo.get("name") or pid,
                "free": bool(c0) and not local and not cin and not cout,
                "local": local,
                "cost": {"input": cin, "output": cout} if c0 else None,
                "context": (m.get("limit") or {}).get("context"),
                "tools": bool((m.get("capabilities") or {}).get("tools")),
                "status": m.get("status") or "",
            })
        info = self._agent_default_info({x["id"] for x in models})
        return {"ok": True, "models": models, "groups": groups,
                "default": info["effective"], "effective_name": info["effective_name"],
                "configured": info["configured"], "configured_ok": info["configured_ok"]}

    def _agent_wait_provider(self, pid, present=True, expect_models=None, timeout=15.0):
        """opencode hot-reloads its config a few seconds after a write; wait
        until the provider shows up with the expected models (or
        disappears). Returns (state_reached, model_count)."""
        deadline = time.time() + timeout
        count = 0
        while True:
            try:
                ids = {p["id"] for p in self._agent_provider_list()}
                ok = (pid in ids) == present
                if ok and present:
                    raw = self._agent_d(self._agent_call_raw("GET", "/api/model", timeout=10,
                                                             log_body=False)) or []
                    have = {m.get("id") for m in raw
                            if isinstance(m, dict) and m.get("providerID") == pid}
                    count = len(have)
                    if expect_models is not None and have != set(expect_models):
                        ok = False
                if ok:
                    return True, count
            except AgentError:
                pass
            if time.time() >= deadline:
                return False, count
            time.sleep(0.5)

    def _agent_v2_apply_model(self, session_id, model):
        """V2 prompts carry no model: switch the session's model first when
        the requested one differs from the session's current model.
        Returns True when switched."""
        model = (model or "").strip()
        if not session_id or "/" not in model:
            return False
        pid, mid = model.split("/", 1)
        cur = None
        try:
            s = self._agent_d(self._agent_call_raw(
                "GET", "/api/session/" + urllib.parse.quote(session_id), timeout=10)) or {}
            sm = s.get("model") if isinstance(s, dict) else None
            if isinstance(sm, dict) and sm.get("providerID"):
                cur = (sm.get("providerID"), sm.get("id") or "")
        except AgentError:
            pass
        if cur is None:
            # no explicit model yet: the session runs on the default
            eff = self._agent_default_info().get("effective") or ""
            if eff and eff == model:
                return False
        elif cur == (pid, mid):
            return False
        self._agent_call_raw("POST", "/api/session/" + urllib.parse.quote(session_id) + "/model",
                             {"model": {"id": mid, "providerID": pid}}, timeout=15)
        self._agent_log("session {} model -> {}".format(session_id, model))
        return True

    def _agent_providers_get(self, path):
        """GET /api/agent/providers[/oauth/status]. Returns (code, payload)."""
        if path == "/api/agent/providers":
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            integ = self._agent_integrations(force=bool(qs.get("refresh")))
            by_id = {i["id"]: i for i in integ}
            popular = [p for p in AGENT_POPULAR_INTEGRATIONS if p in by_id]
            rank = {p: n for n, p in enumerate(popular)}
            ordered = sorted(integ, key=lambda i: (rank.get(i["id"], 999), i["name"].lower()))
            listed = []
            for i in ordered:
                methods = [m for m in i["methods"] if m["type"] in ("key", "oauth", "env")]
                if not any(m["type"] == "key" or (m["type"] == "oauth" and m["usable"]) for m in methods):
                    continue
                listed.append({"id": i["id"], "name": i["name"], "popular": i["id"] in rank,
                               "methods": methods})
            creds = self._agent_credentials()
            for c in creds:
                c["integrationName"] = (by_id.get(c["integrationID"]) or {}).get("name") or c["integrationID"]
            env_conns = []
            for i in integ:
                for cn in i["connections"]:
                    if cn["type"] == "env":
                        env_conns.append({"integrationID": i["id"], "integrationName": i["name"],
                                          "name": cn["label"]})
            try:
                providers = self._agent_provider_list()
            except AgentError:
                providers = []
            return 200, {"ok": True, "integrations": listed, "popular": popular,
                         "credentials": creds, "env": env_conns,
                         "providers": providers, "custom": self._agent_custom_list(),
                         "default": self._agent_default_info(),
                         "keysDir": _host.AGENT_KEYS_DIR}
        if path == "/api/agent/providers/oauth/status":
            qs = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            iid = (qs.get("integrationID") or [""])[0]
            aid = (qs.get("attemptID") or [""])[0]
            if not AGENT_INTEG_ID_RE.match(iid) or not AGENT_OBJ_ID_RE.match(aid):
                return 400, {"ok": False, "error": "integrationID and attemptID required"}
            try:
                res = self._agent_d(self._agent_secret_call(
                    "GET", "/api/integration/{}/connect/oauth/{}".format(
                        urllib.parse.quote(iid), urllib.parse.quote(aid)), timeout=15)) or {}
            except AgentError as exc:
                if exc.status != 404:
                    raise
                res = {"status": "expired", "message": "The sign-in attempt is no longer active"}
            st = res.get("status") or "pending"
            if st == "complete":
                self._AGENT_INTEG_CACHE["data"] = None
            return 200, {"ok": True, "status": st, "message": (res.get("message") or "")[:300],
                         "expires": (res.get("time") or {}).get("expires")}
        return 404, {"ok": False, "error": "Not found"}

    def _agent_providers_post(self, path, body):
        """POST /api/agent/providers/* and /api/agent/models/default.
        Returns (code, payload). Never echoes submitted keys."""
        q = urllib.parse.quote
        if path == "/api/agent/providers/connect":
            iid = str(body.get("integrationID") or "").strip()
            key = body.get("key")
            key = key.strip() if isinstance(key, str) else ""
            label = self._agent_clean_text(body.get("label"))
            integ = self._agent_find_integration(iid)
            km = next((m for m in integ["methods"] if m["type"] == "key"), None)
            if not km:
                raise ValueError("{} does not accept an API key".format(integ["name"]))
            if not AGENT_KEY_RE.match(key):
                raise ValueError("That does not look like an API key (8-512 printable characters, no spaces)")
            replace = str(body.get("replaceCredentialID") or "")
            before = self._agent_credentials()
            if replace and not any(c["id"] == replace and c["integrationID"] == iid for c in before):
                raise ValueError("The key to replace was not found")
            payload = {"key": key}
            if label:
                payload["label"] = label
            answer = self._agent_form_answer(km.get("form"), body.get("answer"))
            if answer:
                payload["answer"] = answer
            try:
                self._agent_secret_call("POST", "/api/integration/{}/connect/key".format(q(iid)),
                                        payload, [key], timeout=60)
            except AgentError as exc:
                return 400 if 400 <= exc.status < 500 else 502, {
                    "ok": False, "error": "{} rejected the key: {}".format(
                        integ["name"], _agent_scrub(self._agent_err_text(exc), [key]))}
            finally:
                key = payload["key"] = ""
            self._AGENT_INTEG_CACHE["data"] = None
            after = self._agent_credentials()
            old_ids = {c["id"] for c in before}
            new = [c for c in after if c["id"] not in old_ids]
            replaced = False
            if replace:
                try:
                    self._agent_secret_call("DELETE", "/api/credential/" + q(replace), timeout=15)
                    replaced = True
                except AgentError as exc:
                    self._agent_log("credential replace: removing old {} failed: {}".format(
                        replace, exc.status))
            self._agent_log("credential added for {} ({})".format(iid, "replace" if replace else "new"))
            return 200, {"ok": True, "credential": new[0] if new else None, "replaced": replaced,
                         "message": "{} connected".format(integ["name"])}
        if path in ("/api/agent/providers/remove", "/api/agent/providers/rename",
                    "/api/agent/providers/activate"):
            cid = str(body.get("credentialID") or "")
            if not AGENT_OBJ_ID_RE.match(cid):
                raise ValueError("credentialID required")
            cred = next((c for c in self._agent_credentials() if c["id"] == cid), None)
            if not cred:
                return 404, {"ok": False, "error": "Credential not found"}
            if path.endswith("/remove"):
                self._agent_secret_call("DELETE", "/api/credential/" + q(cid), timeout=15)
                self._agent_log("credential removed for {}".format(cred["integrationID"]))
            elif path.endswith("/rename"):
                label = self._agent_clean_text(body.get("label"))
                if not label:
                    raise ValueError("Label required")
                self._agent_secret_call("PATCH", "/api/credential/" + q(cid), {"label": label}, timeout=15)
            else:
                self._agent_secret_call("POST", "/api/credential/{}/activate".format(q(cid)), None, timeout=15)
            self._AGENT_INTEG_CACHE["data"] = None
            return 200, {"ok": True}
        if path == "/api/agent/providers/oauth/start":
            iid = str(body.get("integrationID") or "").strip()
            mid = str(body.get("methodID") or "").strip()
            integ = self._agent_find_integration(iid)
            m = next((x for x in integ["methods"] if x["type"] == "oauth" and x["id"] == mid), None)
            if not m:
                raise ValueError("Unknown sign-in method")
            if not m["usable"]:
                raise ValueError("This sign-in method needs a browser on the router itself; "
                                 "use an API key or a device-code sign-in instead")
            payload = {"methodID": mid}
            label = self._agent_clean_text(body.get("label"))
            if label:
                payload["label"] = label
            answer = self._agent_form_answer(m.get("form"), body.get("answer"))
            if answer:
                payload["answer"] = answer
            try:
                res = self._agent_d(self._agent_secret_call(
                    "POST", "/api/integration/{}/connect/oauth".format(q(iid)), payload, timeout=30)) or {}
            except AgentError as exc:
                return 502, {"ok": False, "error": self._agent_err_text(exc)}
            url = str(res.get("url") or "")
            aid = str(res.get("attemptID") or "")
            redir = (urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).get("redirect_uri") or [""])[0]
            if re.match(r"^https?://(localhost|127\.0\.0\.1|\[::1\])[:/]", redir):
                try:
                    self._agent_secret_call("DELETE", "/api/integration/{}/connect/oauth/{}".format(
                        q(iid), q(aid)), timeout=10)
                except AgentError:
                    pass
                raise ValueError("This sign-in redirects to the router's own browser and cannot be "
                                 "finished from here; use an API key instead")
            instr = str(res.get("instructions") or "")[:300]
            code = re.search(r"code:\s*([A-Za-z0-9-]{4,})", instr)
            return 200, {"ok": True, "attemptID": aid, "url": url, "instructions": instr,
                         "code": code.group(1) if code else "", "mode": res.get("mode") or "",
                         "expires": (res.get("time") or {}).get("expires")}
        if path in ("/api/agent/providers/oauth/complete", "/api/agent/providers/oauth/cancel"):
            iid = str(body.get("integrationID") or "").strip()
            aid = str(body.get("attemptID") or "").strip()
            if not AGENT_INTEG_ID_RE.match(iid) or not AGENT_OBJ_ID_RE.match(aid):
                raise ValueError("integrationID and attemptID required")
            base = "/api/integration/{}/connect/oauth/{}".format(q(iid), q(aid))
            if path.endswith("/cancel"):
                try:
                    self._agent_secret_call("DELETE", base, timeout=15)
                except AgentError as exc:
                    if exc.status != 404:
                        raise
                return 200, {"ok": True}
            code = self._agent_clean_text(body.get("code"), 500)
            try:
                self._agent_secret_call("POST", base + "/complete", {"code": code or None},
                                        [code], timeout=60)
            except AgentError as exc:
                return 400, {"ok": False, "error": _agent_scrub(self._agent_err_text(exc), [code])}
            self._AGENT_INTEG_CACHE["data"] = None
            return 200, {"ok": True}
        if path == "/api/agent/providers/custom/detect":
            key = body.get("apiKey")
            key = key.strip() if isinstance(key, str) else ""
            pid = str(body.get("id") or "").strip().lower()
            if not key and AGENT_PROVIDER_ID_RE.match(pid):
                key = _agent_key_read(pid)
            try:
                ids = _agent_detect_models(body.get("baseURL"), key)
            except ValueError as exc:
                return 400, {"ok": False, "error": _agent_scrub(str(exc), [key])}
            return 200, {"ok": True, "models": ids}
        if path == "/api/agent/providers/test":
            return self._agent_provider_test(body)
        if path == "/api/agent/providers/custom":
            return self._agent_custom_save(body)
        if path == "/api/agent/providers/custom/remove":
            pid = str(body.get("id") or "").strip()
            if not AGENT_PROVIDER_ID_RE.match(pid):
                raise ValueError("Provider id required")
            def defines(doc):
                return any(isinstance(doc.get(b), dict) and pid in doc[b] for b in ("providers", "provider"))
            with _OC_CONF_LOCK:
                conf = _oc_conf_read()
                view = _oc_conf_view()
                if not defines(view):
                    return 404, {"ok": False, "error": "Custom provider not found"}
                if defines(_oc_conf_base()) or not defines(conf):
                    return 409, {"ok": False, "error": "'{}' is part of the package defaults in {}; it cannot "
                                                       "be removed here".format(pid, OPENCODE_CONF)}
                m = view.get("model")
                cur = m if isinstance(m, str) else (m.get("providerID", "") + "/" if isinstance(m, dict) else "")
                if cur.startswith(pid + "/"):
                    return 409, {"ok": False, "error": "A model of this provider is the default; "
                                                       "choose another default model first"}
                for block in ("providers", "provider"):
                    provs = conf.get(block)
                    if isinstance(provs, dict) and pid in provs:
                        del provs[pid]
                        if not provs:
                            conf.pop(block)
                _oc_conf_write(conf)
                _agent_key_remove(pid)
                restarted = _oc_conf_apply()
            self._agent_log("custom provider {} removed{}".format(pid, " (agent restarted)" if restarted else ""))
            gone, _n = self._agent_wait_provider(pid, present=False, timeout=45.0 if restarted else 15.0)
            return 200, {"ok": True, "unloaded": gone, "restarted": restarted}
        if path == "/api/agent/models/default":
            model = str(body.get("model") or "").strip()
            if model:
                ids = {m["id"] for m in self._agent_models_view()["models"]}
                if model not in ids:
                    raise ValueError("Model '{}' is not available".format(model[:120]))
            with _OC_CONF_LOCK:
                conf = _oc_conf_read()
                if model:
                    conf["model"] = model
                else:
                    conf.pop("model", None)   # local mode: back to the package default
                _oc_conf_write(conf)
                restarted = _oc_conf_apply()
            self._agent_log("default model -> {}{}".format(model or "(automatic)",
                                                           " (agent restarted)" if restarted else ""))
            eff = ""
            deadline = time.time() + (45 if restarted else 15)
            while True:
                eff = self._agent_default_info().get("effective") or ""
                if not model or eff == model or time.time() >= deadline:
                    break
                time.sleep(0.5)
            return 200, {"ok": True, "configured": model, "effective": eff,
                         "applied": (not model) or eff == model}
        return 404, {"ok": False, "error": "Not found"}

    def _agent_provider_test(self, body):
        """Send one tiny prompt ("Reply with OK") through a provider in a
        throwaway session and report the outcome; opencode stores keys
        without checking them, so this is how a bad key shows up."""
        pid = str(body.get("provider") or "").strip()
        model = str(body.get("model") or "").strip()
        if not AGENT_PROVIDER_ID_RE.match(pid) and not AGENT_INTEG_ID_RE.match(pid):
            raise ValueError("provider required")
        cands = [m for m in self._agent_models_view()["models"] if m["provider"] == pid]
        if model:
            cands = [m for m in cands if m["id"] == model]
        if not cands:
            return 404, {"ok": False, "error": "No models available for '{}'".format(pid)}
        def price(m):
            c = m.get("cost") or {}
            return (c.get("input") or 0) + (c.get("output") or 0)
        pick = sorted(cands, key=price)[0]
        sess = self._agent_d(self._agent_call_raw("POST", "/api/session", {}, timeout=15)) or {}
        sid = sess.get("id") if isinstance(sess, dict) else None
        if not sid:
            return 502, {"ok": False, "error": "Could not create a test session"}
        base = "/api/session/" + urllib.parse.quote(sid)
        result = {"ok": True, "model": pick["id"], "passed": False, "message": ""}
        try:
            mp, mm = pick["id"].split("/", 1)
            self._agent_call_raw("POST", base + "/model", {"model": {"id": mm, "providerID": mp}}, timeout=15)
            self._agent_call_raw("POST", base + "/prompt",
                                 {"text": "Connection test. Reply with just: OK"}, timeout=30)
            deadline = time.time() + 60
            while time.time() < deadline:
                time.sleep(1.0)
                msgs = self._agent_d(self._agent_call_raw("GET", base + "/message", timeout=15,
                                                          log_body=False)) or []
                idle = [m for m in msgs if isinstance(m, dict) and m.get("type") == "idle"]
                if not idle:
                    continue
                err = idle[0].get("error") if isinstance(idle[0].get("error"), dict) else None
                if idle[0].get("outcome") == "succeeded" or (not err and idle[0].get("outcome") != "failed"):
                    result.update(passed=True, message="{} answered".format(pick["name"]))
                else:
                    msg = (err or {}).get("message") or idle[0].get("outcome") or "failed"
                    st = (err or {}).get("status")
                    result["message"] = "{}{}".format(str(msg)[:300], " (HTTP {})".format(st) if st else "")
                break
            else:
                result["message"] = "No answer within 60 s"
        finally:
            try:
                self._agent_call_raw("POST", base + "/interrupt", None, timeout=10)
            except AgentError:
                pass
            try:
                self._agent_call_raw("DELETE", base, timeout=15)
            except AgentError:
                pass
        return 200, result

    def _agent_custom_save(self, body):
        pid = str(body.get("id") or "").strip().lower()
        if not AGENT_PROVIDER_ID_RE.match(pid):
            raise ValueError("ID: 1-40 lowercase letters, digits, - or _ (e.g. lmstudio-pc)")
        name = self._agent_clean_text(body.get("name")) or pid
        base = _agent_check_url(body.get("baseURL"))
        key = body.get("apiKey")
        key = key.strip() if isinstance(key, str) else ""
        clear = bool(body.get("clearKey"))
        if key and not re.match(r"^[\x21-\x7e]{1,512}$", key):
            raise ValueError("API key: printable characters only, no spaces")
        raw_models = body.get("models")
        if isinstance(raw_models, str):
            raw_models = re.split(r"[\s,]+", raw_models)
        models = []
        for mid in raw_models if isinstance(raw_models, list) else []:
            mid = str(mid or "").strip()
            if not mid:
                continue
            if not AGENT_MODEL_ID_RE.match(mid):
                raise ValueError("Invalid model ID '{}'".format(mid[:80]))
            if mid not in models:
                models.append(mid)
        if not models:
            raise ValueError("Add at least one model ID (or use Detect models)")
        if len(models) > 200:
            raise ValueError("Too many models (max 200)")
        with _OC_CONF_LOCK:
            conf = _oc_conf_read()
            view = _oc_conf_view()
            provs = conf.get("providers") if isinstance(conf.get("providers"), dict) else {}
            legacy = conf.get("provider") if isinstance(conf.get("provider"), dict) else {}
            vprovs = view.get("providers") if isinstance(view.get("providers"), dict) else {}
            vlegacy = view.get("provider") if isinstance(view.get("provider"), dict) else {}
            existing = pid in vprovs or pid in vlegacy
            if not existing:
                try:
                    integ_ids = {i["id"] for i in self._agent_integrations()}
                    prov_ids = {p["id"] for p in self._agent_provider_list()}
                except AgentError:
                    integ_ids, prov_ids = set(), set()
                if pid in prov_ids or (pid in integ_ids and pid not in AGENT_LOCAL_RUNTIME_IDS):
                    raise ValueError("'{}' is already used by a built-in provider; choose another ID".format(pid))
            # the merged entry: in local mode a provider of the package
            # defaults is overridden in the local file (objects merge)
            prev = vprovs.get(pid) or vlegacy.get(pid) or {}
            prev_settings = prev.get("settings") if pid in vprovs else prev.get("options")
            prev_settings = prev_settings if isinstance(prev_settings, dict) else {}
            prev_models = prev.get("models") if isinstance(prev.get("models"), dict) else {}
            entry = {"name": name, "package": AGENT_OPENAI_COMPAT_PKG,
                     "settings": {"baseURL": base}, "models": {}}
            for mid in models:
                pm = prev_models.get(mid)
                entry["models"][mid] = pm if isinstance(pm, dict) and pm else {"name": mid}
            keyref = ""
            if key:
                keyref = "{file:" + _agent_key_write(pid, key) + "}"
            elif not clear:
                old = prev_settings.get("apiKey")
                if isinstance(old, str) and old.startswith("{file:"):
                    keyref = old
                elif isinstance(old, str) and old and not old.startswith("{env:"):
                    keyref = "{file:" + _agent_key_write(pid, old) + "}"   # migrate plaintext
                elif isinstance(old, str) and old:
                    keyref = old
            if keyref:
                entry["settings"]["apiKey"] = keyref
            key = ""
            provs[pid] = entry
            conf["providers"] = provs
            if pid in legacy:
                del legacy[pid]
                if not legacy:
                    conf.pop("provider", None)
            _oc_conf_write(conf)
            if clear:
                _agent_key_remove(pid)
            restarted = _oc_conf_apply()
        self._agent_log("custom provider {} saved ({} models){}".format(
            pid, len(models), " (agent restarted)" if restarted else ""))
        loaded, count = self._agent_wait_provider(pid, present=True, expect_models=models,
                                                  timeout=45.0 if restarted else 15.0)
        return 200, {"ok": True, "id": pid, "loaded": loaded, "models": count, "restarted": restarted,
                     "message": ("Saved; {} model(s) available".format(count) if loaded
                                 else "Saved, but opencode has not loaded it yet")}

    def _agent_v2_event_to_v1(self, frame):
        """Translate one V2 /api/event frame into the V1 event objects the
        dashboard's SSE handler consumes (type + properties). Returns a
        list of V1 events (usually 0-2); unknown events are dropped.

        V2 wire format (verified against a live 2.1.4 server):
            data: {"id", "created"?, "type": <name>, "location"?,
                  "data": {...}, "durable"?}
        - the event name is the frame-level "type"
        - "data" is a plain JSON object (the spec's V2EventEncoded
          string form is also tolerated)
        - ": heartbeat" comment frames are skipped by the reader."""
        if not isinstance(frame, dict):
            return []
        ev_type = frame.get("type") or frame.get("event") or ""
        data = frame.get("data")
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except ValueError:
                data = {}
        if not isinstance(data, dict):
            data = {}
        sid = data.get("sessionID") or ""

        def emit(type_name, properties):
            return {"type": type_name, "properties": properties}

        def tool_output(data):
            content = data.get("content")
            if isinstance(content, list):
                chunks = []
                for c in content:
                    if isinstance(c, dict) and c.get("type") == "text":
                        chunks.append(c.get("text") or "")
                    elif isinstance(c, str):
                        chunks.append(c)
                if chunks:
                    return "".join(chunks)
            if isinstance(data.get("output"), str):
                return data["output"]
            return ""

        def tool_part(data, state):
            # Stable identity across the V2 tool lifecycle
            # (input.started -> called -> success/failed): every phase must
            # resolve to the SAME dashboard row key (part.id, else
            # type+name), or each phase renders as a new stacked row - the
            # "30 tool calls" pileup. Remember names and inputs seen in
            # earlier phases because success/failed only carry metadata.
            tid = data.get("callID") or data.get("id") or ""
            name = data.get("tool") or data.get("name") or ""
            meta = self._AGENT_V2_TOOL_META
            entry = meta.get(tid) or {}
            if tid and name:
                entry["name"] = name
            elif tid and entry.get("name"):
                name = entry["name"]
            incoming = data.get("input")
            if tid and incoming not in (None, ""):
                entry["input"] = incoming
            if tid:
                meta[tid] = entry
            cached_input = entry.get("input")
            part = {"messageID": data.get("assistantMessageID") or "",
                    "type": "tool", "id": tid, "name": name,
                    "tool": name}
            # V1 consumers read state.input for the command/path detail.
            if state.get("input") in (None, "") and cached_input not in (None, ""):
                state["input"] = cached_input
            md = data.get("metadata")
            if md:
                state["meta"] = md
                state["metadata"] = md
            part["state"] = state
            return emit("message.part.updated", {"sessionID": sid, "part": part})

        if ev_type == "permission.asked":
            req = self._agent_v2_perm_to_v1(data)
            return [emit("permission.asked", req)]
        if ev_type == "form.created":
            form = data.get("form") or data
            props = {
                "requestID": form.get("id") or "",
                "sessionID": form.get("sessionID") or "",
                "questions": self._agent_v2_form_questions(form),
            }
            return [emit("question.v2.asked", props)]
        if ev_type == "form.replied":
            return [emit("question.replied",
                         {"requestID": (data.get("form") or data).get("id") or ""})]
        if ev_type == "form.cancelled":
            return [emit("question.rejected",
                         {"requestID": (data.get("form") or data).get("id") or ""})]
        if ev_type == "session.text.delta":
            return [emit("message.part.delta", {
                "sessionID": sid,
                "messageID": data.get("assistantMessageID") or "",
                "field": "text", "delta": data.get("delta") or ""})]
        if ev_type == "session.text.ended":
            return [emit("message.part.updated", {
                "sessionID": sid,
                "part": {"messageID": data.get("assistantMessageID") or "",
                         "type": "text", "text": data.get("text") or ""}})]
        if ev_type in ("session.reasoning.delta", "session.reasoning.ended",
                       "session.text.started", "session.reasoning.started"):
            return [emit("message.part.updated", {
                "sessionID": sid,
                "part": {"messageID": data.get("assistantMessageID") or "",
                         "type": "reasoning", "text": data.get("text") or ""}})]
        if ev_type == "session.tool.input.started":
            return [tool_part(data, {"status": "streaming", "input": ""})]
        if ev_type == "session.tool.called":
            return [tool_part(data, {"status": "running",
                                     "input": data.get("input") or ""})]
        if ev_type == "session.tool.progress":
            state = {"status": "running", "output": tool_output(data)}
            return [tool_part(data, state)]
        if ev_type == "session.tool.success":
            state = {"status": "completed"}
            out = tool_output(data)
            if out:
                state["output"] = out
            md = data.get("metadata") or frame.get("metadata")
            if md:
                state["meta"] = md
            return [tool_part(data, state)]
        if ev_type == "session.tool.failed":
            err = data.get("error") or "tool failed"
            if isinstance(err, dict):
                err = err.get("message") or json.dumps(err)
            return [tool_part(data, {"status": "error", "error": str(err)})]
        if ev_type == "session.usage.updated":
            # info.id MUST be the assistant message id when present, else
            # omitted entirely: the dashboard stores it as assistantMsgID
            # and drops every part/delta whose messageID differs. A
            # fabricated id (e.g. the session id) suppresses the whole
            # response text - that exact bug shipped in the first pass.
            info = {"role": "assistant", "tokens": data.get("tokens") or {},
                    "cost": data.get("cost") or 0}
            if data.get("assistantMessageID"):
                info["id"] = data["assistantMessageID"]
            return [emit("message.updated", {"sessionID": sid, "info": info})]
        if ev_type == "session.execution.failed":
            err = data.get("error") or {}
            return [
                emit("message.updated", {
                    "sessionID": sid,
                    "info": {"role": "assistant",
                             "error": {"message": (err.get("message") if isinstance(err, dict)
                                                   else str(err)) or "execution failed"}}}),
                emit("session.idle", {"sessionID": sid}),
            ]
        if ev_type in ("session.execution.succeeded", "session.execution.interrupted"):
            return [emit("session.idle", {"sessionID": sid})]
        return []

    def _agent_events_sse(self):
        """Proxy opencode's SSE event stream to the browser, live.

        V1 agent: verbatim passthrough (the browser already speaks V1).
        V2 agent: frames are translated into the V1 event shapes the
        dashboard consumes, one SSE data line per emitted event."""
        import base64
        v2 = False
        try:
            v2 = self._agent_is_v2()
        except AgentError:
            pass
        url = self.AGENT_BASE + ("/api/event" if v2 else "/event")
        headers = {"Accept": "text/event-stream"}
        if self.AGENT_PASSWORD:
            tok = base64.b64encode(
                ("opencode:" + self.AGENT_PASSWORD).encode()).decode()
            headers["Authorization"] = "Basic " + tok
        req = urllib.request.Request(url, headers=headers)
        try:
            upstream = urllib.request.urlopen(req, timeout=None)
        except Exception as exc:
            self._send(502, {"ok": False, "error": "agent event stream unavailable: %s" % exc})
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()

        def emit_v1(obj):
            body = json.dumps(obj).encode()
            self.wfile.write(b"data: " + body + b"\n\n")
            self.wfile.flush()

        try:
            if not v2:
                for raw in upstream:
                    self.wfile.write(raw if isinstance(raw, bytes) else raw.encode())
                    self.wfile.flush()
            else:
                # Parse V2 SSE frames: "data: {json}" lines; each frame is
                # {"id"?, "event", "data"(<json string>)}.
                buf = b""
                while True:
                    chunk = upstream.readline()
                    if not chunk:
                        break
                    line = chunk.decode("utf-8", "replace").strip()
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    try:
                        frame = json.loads(data_str)
                    except ValueError:
                        continue
                    if not isinstance(frame, dict):
                        continue
                    for ev in self._agent_v2_event_to_v1(frame):
                        emit_v1(ev)
        except (BrokenPipeError, ConnectionResetError):
            pass  # browser closed the stream
        finally:
            try:
                upstream.close()
            except Exception:
                pass
            self.close_connection = True
