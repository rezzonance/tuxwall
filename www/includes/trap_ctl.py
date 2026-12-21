"""Dashboard side of the honeypot trap service (tuxwall-trap, 3.6.3).

The dashboard API runs as root. Since 3.6.3 it no longer accepts or reads a
single trap connection: it binds the trap ports on the WAN address, hands the
listening sockets to /usr/local/sbin/tuxwall-trap (unprivileged, sandboxed)
over /run/tuxwall-trap/control.sock and closes its own copies. The daemon
reports what happens on the traps as newline-delimited JSON; deception.py
keeps every decision (hit counting, ban, report, firewall).

The daemon faces the internet, so this module treats every byte from it as
hostile: a line is at most MAX_LINE bytes, must be strict JSON (no NaN, no
duplicate keys, no huge numbers) with exactly the keys of its event type,
addresses must be canonical ipaddress strings, ports and listener ids must be
ones this connection handed over, connection ids must be new and increasing,
open connections can never exceed the limits this side sent, durations and
byte counts must be plausible, and the line rate is capped. Anything else
raises ProtocolError: the caller disconnects the daemon (which then closes
every trap) and removes the firewall rules - a misbehaving daemon is dropped,
never obeyed. No value from the daemon reaches a shell or a format string
here; deception.py only logs values that passed these checks.

tools/trap_service_check.py feeds hostile input to Channel.parse.
"""
import ipaddress
import json
import math
import pwd
import re
import socket
import struct
import threading
import time

TRAP_SOCK = "/run/tuxwall-trap/control.sock"
TRAP_USER = "tuxwall-trap"
TRAP_UID = None                 # tests: the uid the daemon runs as (None: TRAP_USER's uid)
PROTO = 1
MAX_LINE = 512                  # bytes in one event line (the longest legal one is ~120)
MAX_EVENTS_PER_S = 2000         # the daemon accepts at most `rate` (200) connections a second
MAX_PENDING = 64 * 1024         # bytes buffered from the daemon (complete lines included)
CONNECT_TIMEOUT = 3.0
REPLY_TIMEOUT = 5.0
MAX_ID = 2 ** 53
TIME_SLACK = 300.0              # an "open" time must be this close to our clock

EVENT_KEYS = {
    "hello": {"v"},
    "ready": {"lids"},
    "error": {"msg"},
    "open": {"id", "src", "port", "t"},
    "close": {"id", "dur", "sent"},
    "drop": {"src", "port"},
    "lan": {"port"},
    "aerr": {"port", "err"},
    "lclosed": {"lid"},
    "pong": {"n"},
    "stopped": set(),
}
_ERR_RE = re.compile(r"^(E[A-Z0-9]{1,15}|unknown)$")
_MSG_RE = re.compile(r"^[A-Za-z0-9 _.,:/()-]{1,120}$")
_LID_RE = re.compile(r"^v[46]:[0-9]{1,5}$")


class TrapError(Exception):
    """The trap service is unavailable or refused the listeners."""


class ProtocolError(TrapError):
    """The trap service sent something it must not: disconnect it."""


def _reject_constant(name):
    raise ValueError("non-finite number")


def _parse_float(text):
    if len(text) > 32:
        raise ValueError("number too long")
    v = float(text)
    if not math.isfinite(v):
        raise ValueError("non-finite number")
    return v


def _parse_int(text):
    if len(text) > 17:
        raise ValueError("number too long")
    return int(text)


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def strict_json(line):
    """bytes -> dict, or ProtocolError."""
    if len(line) > MAX_LINE:
        raise ProtocolError("line too long")
    try:
        text = line.decode("utf-8")
        obj = json.loads(text, parse_constant=_reject_constant, parse_float=_parse_float,
                         parse_int=_parse_int, object_pairs_hook=_no_dupes)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ProtocolError("not strict JSON") from None
    if not isinstance(obj, dict):
        raise ProtocolError("not a JSON object")
    return obj


def _is_int(v, lo, hi):
    return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi


def _is_num(v, lo, hi):
    return (isinstance(v, (int, float)) and not isinstance(v, bool)
            and math.isfinite(v) and lo <= v <= hi)


def canonical_ip(v):
    """A canonical address string -> itself, else None (scope ids, v4-mapped,
    leading zeros, spaces, anything ipaddress would rewrite)."""
    if not isinstance(v, str) or not 2 <= len(v) <= 45 or "%" in v:
        return None
    try:
        a = ipaddress.ip_address(v)
    except ValueError:
        return None
    if a.version == 6 and a.ipv4_mapped is not None:
        return None
    return v if str(a) == v else None


def expected_uid():
    if TRAP_UID is not None:
        return TRAP_UID
    try:
        return pwd.getpwnam(TRAP_USER).pw_uid
    except KeyError:
        raise TrapError("the %s account does not exist (reinstall the package)" % TRAP_USER) from None


class Channel:
    """One control connection to tuxwall-trap = one generation of traps."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = bytearray()
        self.lines = []
        self.send_lock = threading.Lock()
        self.ports = set()
        self.lids = []
        self.open_lids = set()
        self.limits = {}
        self.active = {}            # daemon connection id -> source
        self.per_ip = {}
        self.last_id = 0
        self.ready = False
        self.stopping = False
        self.ping_n = 0
        self.ping_out = None
        self.rate_win = 0
        self.rate_n = 0
        self.slots = {}             # daemon connection id -> deception slot id (deception.py)
        self.dead = False
        self.reader = None
        self.cfg_sent = None
        self.cfg_at = 0.0

    # -- connect --------------------------------------------------------------
    @classmethod
    def open(cls, path=None, timeout=CONNECT_TIMEOUT):
        uid = expected_uid()
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect(path or TRAP_SOCK)
        except (FileNotFoundError, ConnectionRefusedError):
            s.close()
            raise TrapError("tuxwall-trap is not running (no control socket)") from None
        except OSError as exc:
            s.close()
            raise TrapError("cannot reach tuxwall-trap (%s)" % (exc.strerror or type(exc).__name__)) from None
        try:
            _pid, peer_uid, _gid = struct.unpack("3i", s.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
        except OSError:
            peer_uid = -1
        if peer_uid != uid:
            s.close()
            raise TrapError("the control socket is served by uid %d, not %s" % (peer_uid, TRAP_USER))
        ch = cls(s)
        try:
            ch.send({"op": "hello", "v": PROTO})
            ev = ch.parse(ch.readline(REPLY_TIMEOUT, need=True))
            if ev["ev"] != "hello":
                raise ProtocolError("no hello")
        except TrapError:
            ch.close()
            raise
        except (EOFError, ConnectionResetError, BrokenPipeError):
            ch.close()
            raise TrapError("tuxwall-trap closed the control connection") from None
        except OSError as exc:
            ch.close()
            raise TrapError("tuxwall-trap did not answer (%s)" % (exc.strerror or type(exc).__name__)) from None
        return ch

    def send(self, obj, fds=None):
        data = json.dumps(obj, separators=(",", ":")).encode() + b"\n"
        with self.send_lock:
            if fds:
                n = socket.send_fds(self.sock, [data], list(fds))
                if n < len(data):
                    self.sock.sendall(data[n:])
            else:
                self.sock.sendall(data)

    def listen(self, listeners, lan, own, limits):
        """listeners: [(lid, port, listening socket)] -> the daemon serves them.
        The sockets stay open here; the caller closes them afterwards."""
        self.lids = [lid for lid, _p, _s in listeners]
        self.open_lids = set(self.lids)
        self.ports = {int(p) for _l, p, _s in listeners}
        self.limits = dict(limits)
        try:
            self.send({"op": "listen", "listeners": [{"lid": lid, "port": int(p)} for lid, p, _s in listeners],
                       "lan": list(lan), "self": list(own), "limits": self.limits},
                      fds=[s.fileno() for _l, _p, s in listeners])
            ev = self.parse(self.readline(REPLY_TIMEOUT, need=True))
        except (EOFError, ConnectionResetError, BrokenPipeError):
            raise TrapError("tuxwall-trap closed the control connection during the handover") from None
        except OSError as exc:
            raise TrapError("handover to tuxwall-trap failed (%s)" % (exc.strerror or type(exc).__name__)) from None
        if ev["ev"] == "error":
            raise TrapError("tuxwall-trap refused the listeners (%s)" % ev["msg"])
        if ev["ev"] != "ready":
            raise ProtocolError("no ready after listen")
        self.cfg_sent = (list(lan), list(own))
        self.cfg_at = time.time()

    def refresh(self, lan, own, now=None):
        """Send the LAN networks / own addresses again when they changed."""
        cfg = (list(lan), list(own))
        if cfg != self.cfg_sent:
            self.send({"op": "config", "lan": cfg[0], "self": cfg[1]})
            self.cfg_sent = cfg
        self.cfg_at = time.time() if now is None else now

    def ping(self):
        if self.ping_out is not None:
            raise ProtocolError("no answer to a ping")
        self.ping_n += 1
        self.ping_out = self.ping_n
        self.send({"op": "ping", "n": self.ping_n})

    def stop(self):
        self.stopping = True
        try:
            self.send({"op": "stop"})
        except OSError:
            pass

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass

    # -- read -----------------------------------------------------------------
    def readline(self, timeout, need=False):
        """The next complete line (bytes, no newline); None on timeout (need=True:
        TrapError); EOFError when the daemon closed the connection."""
        deadline = time.monotonic() + timeout
        while not self.lines:
            left = deadline - time.monotonic()
            if left <= 0:
                if need:
                    raise TrapError("tuxwall-trap did not answer in time")
                return None
            self.sock.settimeout(left)
            try:
                data = self.sock.recv(4096)
            except socket.timeout:
                continue
            if not data:
                raise EOFError("closed")
            self.buf += data
            *done, rest = bytes(self.buf).split(b"\n")
            self.buf = bytearray(rest)
            for ln in done:
                if len(ln) > MAX_LINE:
                    raise ProtocolError("line too long")
                self.lines.append(ln)
            if len(self.buf) > MAX_LINE:
                raise ProtocolError("line too long")
            if len(self.lines) > MAX_PENDING // 8:
                raise ProtocolError("flood of lines")
        return self.lines.pop(0)

    def _rate(self, now):
        win = int(now)
        if win != self.rate_win:
            self.rate_win, self.rate_n = win, 0
        self.rate_n += 1
        if self.rate_n > MAX_EVENTS_PER_S:
            raise ProtocolError("more than %d events a second" % MAX_EVENTS_PER_S)

    def parse(self, line, now=None):
        """One line from the daemon -> a validated event dict, or ProtocolError.
        Also keeps this connection's own count of open trap connections."""
        now = time.time() if now is None else now
        self._rate(now)
        ev = strict_json(line)
        kind = ev.get("ev")
        if not isinstance(kind, str) or kind not in EVENT_KEYS:
            raise ProtocolError("unknown event")
        if set(ev) != EVENT_KEYS[kind] | {"ev"}:
            raise ProtocolError("wrong keys for %s" % kind)
        check = getattr(self, "_ev_" + kind)
        check(ev, now)
        return ev

    def _port(self, v):
        if not _is_int(v, 1, 65535) or v not in self.ports:
            raise ProtocolError("port not handed over")
        return v

    def _ev_hello(self, ev, now):
        if self.ready or self.lids or ev["v"] != PROTO or isinstance(ev["v"], bool):
            raise ProtocolError("unexpected hello")

    def _ev_ready(self, ev, now):
        if self.ready or not self.lids or ev["lids"] != self.lids:
            raise ProtocolError("ready does not match the listeners handed over")
        self.ready = True

    def _ev_error(self, ev, now):
        if self.ready or not self.lids or not isinstance(ev["msg"], str) or not _MSG_RE.match(ev["msg"]):
            raise ProtocolError("unexpected error event")

    def _need_ready(self):
        if not self.ready:
            raise ProtocolError("event before ready")

    def _ev_open(self, ev, now):
        self._need_ready()
        cid, src = ev["id"], canonical_ip(ev["src"])
        self._port(ev["port"])
        if not _is_int(cid, 1, MAX_ID) or cid <= self.last_id:
            raise ProtocolError("connection id not new")
        if src is None:
            raise ProtocolError("source is not a canonical address")
        if not _is_num(ev["t"], now - TIME_SLACK, now + TIME_SLACK):
            raise ProtocolError("implausible time")
        if (len(self.active) >= int(self.limits.get("total", 0))
                or self.per_ip.get(src, 0) >= int(self.limits.get("per_ip", 0))):
            raise ProtocolError("more open connections than the limits allow")
        self.last_id = cid
        self.active[cid] = src
        self.per_ip[src] = self.per_ip.get(src, 0) + 1

    def _ev_close(self, ev, now):
        self._need_ready()
        cid = ev["id"]
        if not _is_int(cid, 1, MAX_ID) or cid not in self.active:
            raise ProtocolError("close for an unknown connection")
        hold = float(self.limits.get("hold", 0))
        tick = float(self.limits.get("tick", 1)) or 1.0
        if not _is_num(ev["dur"], 0, hold + 60):
            raise ProtocolError("implausible duration")
        if not _is_int(ev["sent"], 0, int(hold / tick) + 2):
            raise ProtocolError("implausible byte count")
        src = self.active.pop(cid)
        n = self.per_ip.get(src, 0) - 1
        if n > 0:
            self.per_ip[src] = n
        else:
            self.per_ip.pop(src, None)

    def _ev_drop(self, ev, now):
        self._need_ready()
        self._port(ev["port"])
        if canonical_ip(ev["src"]) is None:
            raise ProtocolError("source is not a canonical address")

    def _ev_lan(self, ev, now):
        self._need_ready()
        self._port(ev["port"])

    def _ev_aerr(self, ev, now):
        self._need_ready()
        self._port(ev["port"])
        if not isinstance(ev["err"], str) or not _ERR_RE.match(ev["err"]):
            raise ProtocolError("bad error name")

    def _ev_lclosed(self, ev, now):
        self._need_ready()
        lid = ev["lid"]
        if not isinstance(lid, str) or not _LID_RE.match(lid) or lid not in self.open_lids:
            raise ProtocolError("unknown listener")
        self.open_lids.discard(lid)

    def _ev_pong(self, ev, now):
        if self.ping_out is None or not _is_int(ev["n"], 1, MAX_ID) or ev["n"] != self.ping_out:
            raise ProtocolError("unexpected pong")
        self.ping_out = None

    def _ev_stopped(self, ev, now):
        if not self.stopping:
            raise ProtocolError("stopped without a stop")
