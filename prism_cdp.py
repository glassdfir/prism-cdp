#!/usr/bin/env python3
"""Prism CDP: put Prism highlighting on every page you visit in Microsoft Edge or Google Chrome, over the Chrome
DevTools Protocol.

On macOS and Linux it launches the browser with its own profile and talks to it over a pipe (--remote-debugging-pipe),
so no debugging port is left listening for other programs. --port opens one on 127.0.0.1 when you want other tools in
too. On Windows, Python can't hand the browser a pipe, so it always uses a port: 61455 unless you pick another.
The engine is injected into an isolated world in every tab and frame: page scripts can't see it, and it changes
nothing in the page's DOM text (CSS Custom Highlight API).

  python3 prism_cdp.py                         # launch Edge (or Chrome if there's no Edge), rules from ./rules.csv
  python3 prism_cdp.py --chrome                # launch Chrome instead
  python3 prism_cdp.py --rules sigs.csv        # rules from a CSV (or .tsv, .prism.json, a Prism rule link);
                                               # reloaded whenever the file changes
  python3 prism_cdp.py --rules ~/Downloads/case01*.prism.json   # rules saved from the Prism web app: the newest
                                               # match wins, so saving again in Prism updates every page
  python3 prism_cdp.py --rules "https://jon.glass/prism/#rules=z..."   # or a Prism rule link
  python3 prism_cdp.py --starter               # starter.csv, next to this script
  python3 prism_cdp.py --port                  # launch with a debugging port on 127.0.0.1:61455 instead of a pipe
  python3 prism_cdp.py --attach                # attach to a browser already debugging on 61455 (or --attach PORT)

Type `help` at the prompt for commands. Python 3.9+, standard library only. macOS, Windows and Linux. MIT (c) 2026 Jon Glass, https://jon.glass/
"""
import argparse
import asyncio
import base64
import csv
import glob
import io
import json
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time
import urllib.request
import zlib
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

IS_WIN = os.name == "nt"
if not IS_WIN:
    import fcntl  # pipe mode only

from lookup import LookupEngine, make_pin_rule, read_text

HERE = Path(__file__).resolve().parent
ENGINE = HERE / "engine.js"
STARTER = HERE / "starter.csv"
WORLD = "prism"
SAVE_BINDING = "__prismSave"      # exposed only in Prism's isolated world: page scripts can't call it
LOOKUP_BINDING = "__prismLookup"  # hover card asks Python to enrich a hit from local lookup tables
PIN_BINDING = "__prismPin"        # hover card asks Python to pin a lookup match as a session rule
def vscode_paths():
    """Where VS Code's own executable lives (stable, then Insiders). Not the `code` command: on every OS that's a
    launcher that hands off to the editor and exits, so the debugging port would never be ours."""
    if IS_WIN:
        roots = [os.environ.get(k) for k in ("LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)")]
        names = [("Microsoft VS Code", "Code.exe"), ("Microsoft VS Code Insiders", "Code - Insiders.exe")]
        return [str(Path(r, *(["Programs"] if r == os.environ.get("LOCALAPPDATA") else []), d, exe))
                for d, exe in names for r in roots if r]
    if sys.platform == "darwin":
        out = []
        for base in ("/Applications", str(Path.home() / "Applications")):
            for app in ("Visual Studio Code", "Visual Studio Code - Insiders"):
                contents = Path(base, app + ".app", "Contents")
                try:  # the executable was renamed from Electron in VS Code 1.110: ask the app what it's called now
                    import plistlib
                    with open(contents / "Info.plist", "rb") as f:
                        out.append(str(contents / "MacOS" / plistlib.load(f)["CFBundleExecutable"]))
                except (OSError, KeyError, ValueError):
                    pass
                out += [str(contents / "MacOS" / n) for n in ("Code", "Electron")]
        return out
    return ["/usr/share/code/code", "/usr/share/code-insiders/code-insiders", "/snap/code/current/usr/share/code/code",
            "/opt/visual-studio-code/code"]


def browser_paths(kind):
    """Where Edge or Chrome usually lives on this OS: stable first, then the preview channels."""
    if kind == "vscode":
        return vscode_paths()
    if IS_WIN:
        roots = [os.environ.get(k) for k in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA")]
        if kind == "edge":
            dirs, exe = [Path("Microsoft", "Edge" + ch) for ch in ("", " Beta", " Dev", " SxS")], "msedge.exe"
        else:
            dirs, exe = [Path("Google", "Chrome" + ch) for ch in ("", " Beta", " Dev", " SxS")], "chrome.exe"
        return [str(Path(r, d, "Application", exe)) for d in dirs for r in roots if r] + [exe[:-4]]
    if sys.platform == "darwin":
        if kind == "edge":
            return [f"/Applications/Microsoft Edge{ch}.app/Contents/MacOS/Microsoft Edge{ch}"
                    for ch in ("", " Beta", " Dev", " Canary")]
        return [f"/Applications/Google Chrome{ch}.app/Contents/MacOS/Google Chrome{ch}"
                for ch in ("", " Beta", " Dev", " Canary")]
    if kind == "edge":
        return ["microsoft-edge", "microsoft-edge-stable", "microsoft-edge-beta", "microsoft-edge-dev"]
    return ["google-chrome", "google-chrome-stable", "google-chrome-beta", "google-chrome-unstable",
            "chromium", "chromium-browser"]
# Is Prism running here? Missing: no engine, nobody removed it with its x, none starting in the last 6 seconds, and a
# page Prism covers. If one is started while another is still starting, whichever finishes last stops the other.
HEALTH_CHECK = ("globalThis.prismHL || globalThis.__PRISM_REMOVED__ || Date.now() - (globalThis.__PRISM_STARTING__ || 0) < 6000 "
                "? 'ok' : /^(https?|file|vscode-file|vscode-webview):$/.test(location.protocol) ? 'missing' : 'skip'")
DEFAULT_PORT = 61455  # used by a bare --port or --attach, and on Windows
PROFILES = Path.home() / ".prism-cdp"  # one profile folder per browser: edge-profile, chrome-profile
# Start the browser in its own process group, so Ctrl+C in this terminal reaches only the controller
# (which then shuts down cleanly) and a --keep-open browser survives it
LAUNCHED = []  # browsers this run started, closed if the controller crashes (so the next run's port is free)
DETACHED = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP} if IS_WIN else {"start_new_session": True}


# ---------------------------------------------------------------- rule files
# CSV header names (any case) -> Prism rule fields. Columns not listed here are shown on the hover card.
COLUMNS = {"name": "name", "title": "name", "rule": "name", "signature": "name",
           "pattern": "pattern", "regex": "pattern", "regexp": "pattern",
           "flags": "flags", "color": "color", "colour": "color", "style": "style",
           "desc": "desc", "description": "desc", "on": "on", "enabled": "on", "active": "on"}
OFF = {"0", "n", "no", "false", "off", "disabled"}


def csv_rules(path, warn=None):
    """Rules from a CSV (or .tsv) file: a header row with at least a pattern column, then one rule per row.
    Patterns are written exactly as in a regex tester: no JSON escaping, quote the cell if it contains a comma."""
    p = Path(path)
    with io.StringIO(read_text(p, warn), newline="") as f:  # UTF-8, UTF-16 or Excel's Windows-1252
        reader = csv.reader(f, delimiter="\t" if p.suffix.lower() == ".tsv" else ",")
        header, rules = None, []
        for row in reader:
            if not any(c.strip() for c in row) or row[0].lstrip().startswith("#"):
                continue  # blank and # comment lines
            if header is None:
                header = [h.strip() for h in row]
                if "pattern" not in [COLUMNS.get(h.lower()) for h in header]:
                    raise ValueError(f"line {reader.line_num}: the first row must be a header with a pattern column "
                                     f"(name,pattern,flags,color,style,on,desc). Found: {', '.join(header)}")
                pi = [COLUMNS.get(h.lower()) for h in header].index("pattern")
                continue
            if len(row) > len(header):
                # Almost always an unquoted comma in the pattern, like {1,3}: put the pieces back together
                n = len(row) - len(header)
                row = row[:pi] + [",".join(row[pi:pi + n + 1])] + row[pi + n + 1:]
                if warn:
                    warn(f"{p.name} line {reader.line_num}: more cells than the header, so the extra commas were "
                         f"kept in the pattern. Put patterns with commas in double quotes to be sure.")
            r, extra = {}, {}
            for h, v in zip(header, row):
                key = COLUMNS.get(h.lower())
                if key and key not in r:
                    r[key] = v if key == "pattern" else v.strip()
                elif h and h not in extra:
                    extra[h] = v.strip()
            if not r.get("pattern", "").strip():
                continue
            rule = {"name": r.get("name") or r["pattern"][:40], "pattern": r["pattern"], "flags": r.get("flags", ""),
                    "on": r.get("on", "").lower() not in OFF}
            for k in ("color", "style"):
                if r.get(k):
                    rule[k] = r[k]
            if r.get("desc"):
                rule["desc"] = r["desc"]
            if any(extra.values()):
                rule["extra"] = extra
            rules.append(rule)
    if not rules:
        raise ValueError("no rules found")
    return json.dumps({"name": p.stem, "rules": rules})


STYLES = ("fill", "underline", "box", "text")
RULE_FILES = ("*.prism.json", "*.csv", "*.tsv", "*.json")  # what a folder given to --rules is searched for


def normalize(data, fallback_name=""):
    """Rules in the shape Prism's web app exports ({app, version, name, saved, rules: [...]}, or a bare list),
    checked and cleaned the way its importer does it. Returns .prism.json text for the engine."""
    rules = data if isinstance(data, list) else data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, list) or not rules:
        raise ValueError("no rules found (expected a Prism export: {\"rules\": [...]})")
    out = []
    for i, r in enumerate(rules, 1):
        if not isinstance(r, dict) or not isinstance(r.get("pattern"), str):
            raise ValueError(f"rule {i} has no pattern")
        flags = "".join(dict.fromkeys(c for c in str(r.get("flags") or "") if c in "imsu"))
        rule = {"name": str(r.get("name") or "Rule")[:120], "pattern": r["pattern"], "flags": flags,
                "style": r.get("style") if r.get("style") in STYLES else "fill",
                "desc": str(r.get("desc") or r.get("description") or ""), "on": r.get("on") is not False}
        if re.fullmatch(r"#[0-9a-fA-F]{6}", str(r.get("color") or "")):
            rule["color"] = r["color"].lower()
        if isinstance(r.get("extra"), dict):  # CSV columns Prism has no field for (severity, ticket, ...)
            extra = {str(k)[:60]: str(v)[:500] for k, v in list(r["extra"].items())[:20] if str(k).strip()}
            if any(extra.values()):
                rule["extra"] = extra
        if isinstance(r.get("ioc"), bool):  # Prism's "send to Tessera" flag: kept so saving doesn't drop it
            rule["ioc"] = r["ioc"]
        out.append(rule)
    name = (data.get("name") if isinstance(data, dict) else None) or fallback_name
    return json.dumps({"name": str(name), "rules": out})


def is_link(spec):
    return bool(re.search(r"[#&]rules=[zj][A-Za-z0-9_-]+", spec or ""))


def rules_from_link(text):
    """A Prism rule link (Sets > Copy a link to these rules): #rules=z<deflate-raw, base64url> or j<base64url JSON>."""
    m = re.search(r"[#&]rules=([zj])([A-Za-z0-9_-]+)", text)
    raw = base64.urlsafe_b64decode(m.group(2) + "=" * (-len(m.group(2)) % 4))
    if m.group(1) == "z":
        try:
            raw = zlib.decompress(raw, -15)  # raw deflate, like the browser's CompressionStream('deflate-raw')
        except zlib.error as e:
            raise ValueError(f"that Prism link is damaged or cut short ({e})") from None
    return normalize(json.loads(raw.decode("utf-8")), "Prism link")


def read_rules(path, warn=None):
    """.prism.json text from a CSV/TSV file, a .prism.json export from Prism, or a file holding a Prism rule link."""
    p = Path(path)
    if p.suffix.lower() in (".csv", ".tsv"):
        return normalize(json.loads(csv_rules(p, warn)), p.stem)  # one cleanup path for every format
    text = read_text(p, warn).strip()
    if is_link(text) and not text.startswith(("{", "[")):
        return rules_from_link(text)
    stem = re.sub(r"(\.prism)?\.json$", "", p.name, flags=re.I)
    return normalize(json.loads(text), stem)


def write_atomic(path, text):
    """Write the whole file or nothing: a half-written rules file would break every tab on the next reload."""
    path = Path(path)
    tmp = path.with_name(f".{path.name}.prism-tmp")
    with open(tmp, "w", encoding="utf-8", newline="") as f:
        f.write(text)
    os.replace(tmp, path)


def rules_to_prism_json(data):
    """Rules as Prism's web app saves them, so the file still opens there."""
    rules = []
    for r in data["rules"]:
        out = {"name": r["name"], "pattern": r["pattern"], "flags": r["flags"], "color": r.get("color", ""),
               "style": r["style"], "desc": r.get("desc", ""), "on": r["on"], "ioc": r.get("ioc", True)}
        if r.get("extra"):
            out["extra"] = r["extra"]
        rules.append(out)
    saved = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return json.dumps({"app": "prism", "version": 1, "name": data.get("name") or "Prism rules", "saved": saved,
                       "rules": rules}, indent=2, ensure_ascii=False) + "\n"


def rules_to_csv(data, original):
    """Rules as CSV, keeping the original file's comment lines, column names and column order. Columns are added
    only when a rule needs one (a color, a style, a rule switched off ...)."""
    delim = "\t" if Path(original).suffix.lower() == ".tsv" else ","
    comments, header = [], None
    try:
        with io.StringIO(read_text(original), newline="") as f:
            for line in f:
                if line.lstrip().startswith("#") and header is None:
                    comments.append(line.rstrip("\r\n"))
                elif line.strip():
                    header = next(csv.reader([line], delimiter=delim))
                    break
    except OSError:
        pass
    header = [h.strip() for h in (header or ["name", "pattern"])]
    field_of = {h: COLUMNS.get(h.lower()) for h in header}
    have = set(v for v in field_of.values() if v)
    rules = data["rules"]
    need = {"name", "pattern", "color"}
    need |= {"flags"} if any(r["flags"] for r in rules) else set()
    need |= {"style"} if any(r["style"] != "fill" for r in rules) else set()
    need |= {"on"} if any(not r["on"] for r in rules) else set()
    need |= {"desc"} if any(r.get("desc") for r in rules) else set()
    for f in ("name", "pattern", "flags", "color", "style", "on", "desc"):
        if f in need and f not in have:
            header.append(f)
            field_of[f] = f
    for r in rules:
        for k in (r.get("extra") or {}):
            if k not in header:
                header.append(k)
                field_of[k] = None
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=delim, lineterminator="\n")
    for c in comments:
        buf.write(c + "\n")
    w.writerow(header)
    for r in rules:
        row = []
        for h in header:
            f = field_of.get(h)
            if f == "on":
                row.append("yes" if r["on"] else "no")
            elif f:
                row.append(r.get(f, "") or "")
            else:
                row.append((r.get("extra") or {}).get(h, ""))
        w.writerow(row)
    return buf.getvalue()


def resolve_rules(spec):
    """The file a --rules value points at now: the file itself, or the newest rules file in a folder or matching
    a pattern (browsers save repeat exports as "name (1).prism.json", "name (2).prism.json", ...)."""
    p = Path(os.path.expanduser(spec))
    if p.is_dir():
        found = [f for pat in RULE_FILES for f in p.glob(pat)]
    elif glob.has_magic(str(p)):
        found = [Path(f) for f in glob.glob(str(p))]
    else:
        return p
    found = [f for f in found if f.is_file()]
    return max(found, key=lambda f: f.stat().st_mtime) if found else None


def log(*a):
    print("[prism]", *a, flush=True)


class CDPError(Exception):
    pass


# ---------------------------------------------------------------- transports
class PipeTransport:
    """CDP over --remote-debugging-pipe: the browser reads JSON on fd 3 and writes on fd 4, each message ending in NUL."""

    def __init__(self):
        self.proc = None
        self._w = None
        self.on_message = None
        self.on_close = None

    async def launch(self, cmd):
        loop = asyncio.get_running_loop()
        a, b = os.pipe()  # us -> browser
        c, d = os.pipe()  # browser -> us
        # Move the child's ends above 10 so the dup2 to 3 and 4 below can never clobber each other
        # Close-on-exec, so these copies don't leak into the browser: it gets only fds 3 and 4 (dup2 clears the flag)
        dupfd = getattr(fcntl, "F_DUPFD_CLOEXEC", None)
        to_child = fcntl.fcntl(a, dupfd or fcntl.F_DUPFD, 10)
        from_child = fcntl.fcntl(d, dupfd or fcntl.F_DUPFD, 10)
        if not dupfd:
            for fd in (to_child, from_child):
                fcntl.fcntl(fd, fcntl.F_SETFD, fcntl.fcntl(fd, fcntl.F_GETFD) | fcntl.FD_CLOEXEC)
        os.close(a)
        os.close(d)

        def child():
            os.dup2(to_child, 3)
            os.dup2(from_child, 4)

        # Every other fd Python opens is non-inheritable, so only 0-4 reach the browser
        self.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, preexec_fn=child, close_fds=False, **DETACHED)
        LAUNCHED.append(self.proc)
        os.close(to_child)
        os.close(from_child)
        rd = os.fdopen(c, "rb", buffering=0)
        wr = os.fdopen(b, "wb", buffering=0)
        transport = self

        class Reader(asyncio.Protocol):
            buf = b""

            def data_received(self, data):
                self.buf += data
                *msgs, self.buf = self.buf.split(b"\0")
                for m in msgs:
                    transport.on_message(m)

            def connection_lost(self, exc):
                if transport.on_close:
                    transport.on_close()

        await loop.connect_read_pipe(Reader, rd)
        self._w, _ = await loop.connect_write_pipe(asyncio.Protocol, wr)

    def send(self, text):
        self._w.write(text.encode() + b"\0")

    async def close(self):
        if self.proc and self.proc.poll() is None:
            try:
                await asyncio.wait_for(asyncio.get_running_loop().run_in_executor(None, self.proc.wait), 5)
            except asyncio.TimeoutError:
                self.proc.terminate()


class WebSocketTransport:
    """Minimal RFC 6455 client, enough for CDP on a local --remote-debugging-port."""

    def __init__(self):
        self.on_message = None
        self.on_close = None
        self._r = self._w = None

    async def connect(self, ws_url):
        u = urlparse(ws_url)
        self._r, self._w = await asyncio.open_connection(u.hostname, u.port or 80)
        key = base64.b64encode(os.urandom(16)).decode()
        # No Origin header: Chromium only checks --remote-allow-origins when one is sent
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")  # a bare ws://host:port has no path
        self._w.write((f"GET {path} HTTP/1.1\r\nHost: {u.hostname}:{u.port or 80}\r\nUpgrade: websocket\r\n"
                       f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        head = await self._r.readuntil(b"\r\n\r\n")
        if b" 101 " not in head.split(b"\r\n", 1)[0]:
            raise CDPError("WebSocket handshake failed: " + head.split(b"\r\n", 1)[0].decode(errors="replace"))
        asyncio.ensure_future(self._read_loop())

    def _frame(self, opcode, payload):
        n = len(payload)
        hdr = bytes([0x80 | opcode])
        if n < 126:
            hdr += bytes([0x80 | n])
        elif n < 65536:
            hdr += bytes([0x80 | 126]) + struct.pack("!H", n)
        else:
            hdr += bytes([0x80 | 127]) + struct.pack("!Q", n)
        mask = os.urandom(4)
        body = bytes(x ^ mask[i % 4] for i, x in enumerate(payload)) if n < 4096 else _xor(payload, mask)
        self._w.write(hdr + mask + body)

    def send(self, text):
        self._frame(1, text.encode())

    async def _read_loop(self):
        parts = []
        try:
            while True:
                b0, b1 = await self._r.readexactly(2)
                op, n = b0 & 0x0F, b1 & 0x7F
                if n == 126:
                    n = struct.unpack("!H", await self._r.readexactly(2))[0]
                elif n == 127:
                    n = struct.unpack("!Q", await self._r.readexactly(8))[0]
                data = await self._r.readexactly(n)
                if op == 8:
                    break
                if op == 9:
                    self._frame(10, data)
                    continue
                if op in (0, 1, 2):
                    parts.append(data)
                    if b0 & 0x80:
                        self.on_message(b"".join(parts))
                        parts = []
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        if self.on_close:
            self.on_close()

    async def close(self):
        try:
            self._frame(8, b"")
            self._w.close()
        except Exception:
            pass


def _xor(payload, mask):
    m = int.from_bytes((mask * (len(payload) // 4 + 1))[:len(payload)], "big")
    return (int.from_bytes(payload, "big") ^ m).to_bytes(len(payload), "big")


# ---------------------------------------------------------------- CDP session multiplexer
class CDP:
    def __init__(self, transport):
        self.t = transport
        self.t.on_message = self._dispatch
        self._id = 0
        self._pending = {}
        self._handlers = defaultdict(list)
        self.closed = asyncio.get_running_loop().create_future()
        self.t.on_close = lambda: self.closed.done() or self.closed.set_result(True)

    def on(self, method, fn):
        self._handlers[method].append(fn)

    async def send(self, method, params=None, session=None, timeout=20):
        self._id += 1
        msg = {"id": self._id, "method": method, "params": params or {}}
        if session:
            msg["sessionId"] = session
        fut = asyncio.get_running_loop().create_future()
        self._pending[self._id] = fut
        self.t.send(json.dumps(msg))
        try:
            return await asyncio.wait_for(fut, timeout)
        finally:
            self._pending.pop(msg["id"], None)

    def _dispatch(self, raw):
        if not raw:
            return  # a keepalive or the stray empty frame between NUL-delimited pipe messages
        msg = json.loads(raw)
        if "id" in msg:
            fut = self._pending.get(msg["id"])
            if fut and not fut.done():
                if "error" in msg:
                    fut.set_exception(CDPError(msg["error"].get("message", str(msg["error"]))))
                else:
                    fut.set_result(msg.get("result", {}))
            return
        for fn in self._handlers.get(msg.get("method"), ()):
            try:
                fn(msg.get("params", {}), msg.get("sessionId"))
            except Exception as e:  # a bad handler must not kill the reader
                log("handler error:", msg.get("method"), e)


# ---------------------------------------------------------------- the controller
class Prism:
    def __init__(self, cdp, args):
        self.cdp = cdp
        self.args = args
        self.engine = ENGINE.read_text(encoding="utf-8")  # explicit: Windows' default is the legacy code page
        self.sessions = {}  # sessionId -> {"target": targetInfo, "script": identifier}
        self.targets = set()
        self.contexts = {}  # (sessionId, contextId) -> frameId
        self.enabled = not args.off
        self.rules = None
        self.rules_mtime = None
        self.rules_src = None  # the file the rules came from (a folder or pattern resolves to its newest match)
        self.added = []  # rules pinned from lookups this session: on top of the file's rules, until saved
        self.lookups = LookupEngine(args.lookup)
        self.verbose = args.verbose

    # rules ----------------------------------------------------------------
    def load_rules_file(self):
        """Load what --rules points at. Returns the file it used (None for a link), or False if there's nothing."""
        spec = self.args.rules
        if not spec:
            return False
        if is_link(spec):
            self.rules_src, self.rules_mtime = None, None
            self.rules = rules_from_link(spec)
            return None
        p = resolve_rules(spec)
        if p is None:
            self.rules_src = None
            raise FileNotFoundError(f"no rules file there yet ({', '.join(RULE_FILES)}); waiting for one")
        self.rules_src, self.rules_mtime = p, p.stat().st_mtime  # set first, so a broken file isn't retried every second
        self.rules = read_rules(p, warn=log)
        return p

    def starter_rules(self):
        """starter.csv for the editor's "Starter" button, read again only when the file changes."""
        try:
            mtime = STARTER.stat().st_mtime
        except OSError:
            return None
        if getattr(self, "_starter", (None, None))[0] != mtime:
            try:
                self._starter = (mtime, read_rules(STARTER))
            except (ValueError, OSError):
                self._starter = (mtime, None)
        return self._starter[1]

    def payload(self, notice=None):
        starter = self.starter_rules()
        boot = {"rules": self.merged_rules(), "autoRules": self.auto_rules(), "starter": starter, "lookup": bool(self.lookups), "enabled": self.enabled, "ui": not self.args.no_ui,
                "contextChars": self.args.context, "copy": not self.args.no_copy, "match": not self.args.no_match, "saveTo": self.save_target().name, "notice": notice}
        # The engine is wrapped in a function it can call again when a page rewrites its document (document.open)
        return (f"globalThis.__PRISM_BOOT__ = {json.dumps(boot)};\n"
                f"globalThis.__PRISM_START__ = () => {{\n{self.engine}\n}};\nglobalThis.__PRISM_START__();")

    def merged_rules(self):
        """The rules every tab gets: what lookups pinned this session, first (so it wins where it overlaps), then the
        rules file's."""
        if not self.added:
            return self.rules
        data = json.loads(self.rules) if self.rules else {"name": "", "rules": []}
        data["rules"] = self.added + data["rules"]
        return json.dumps(data)

    def auto_rules(self):
        """Rules generated by lookup tables with `# highlight:`. They run after the file's rules, aren't shown in the
        editor and are never saved: the lookup table is where they're kept."""
        return self.lookups.highlight_rules() if self.lookups else []

    # Lookups: enrich hovered hits and pin results as rules --------------------
    def load_lookups(self, quiet=False):
        if not self.lookups.specs:
            self.lookups.tables = []
            return
        tables = self.lookups.load(warn=log)
        if not quiet:
            total = self.lookups.total_entries()
            names = ", ".join(t.name for t in tables)
            log(f"lookup: {len(tables)} table{'s' if len(tables) != 1 else ''} ({total} entries)"
                + (f": {names}" if names else "")
                + (f"; {len(self.lookups.errors)} with problems, see above" if self.lookups.errors else ""))

    async def tell(self, sid, cid, text, bad=False):
        try:
            await self.cdp.send("Runtime.evaluate", {"expression": f"globalThis.prismHL && prismHL.notice("
                                f"{json.dumps(text)}, {'true' if bad else 'false'})", "contextId": cid}, sid)
        except (CDPError, asyncio.TimeoutError):
            pass

    async def lookup_from_page(self, sid, cid, payload):
        try:
            req = json.loads(payload) if len(payload) < 50_000 else {}
            req_id = int(req.get("reqId", 0))
            text = str(req.get("match", ""))[:500]
            rule_name = str(req.get("rule", ""))[:120]
            groups = req.get("groups")
        except (ValueError, TypeError):
            return
        results = self.lookups.lookup(text, rule_name=rule_name, groups=groups)
        try:
            await self.cdp.send("Runtime.evaluate", {
                "expression": f"globalThis.prismHL && prismHL._lookupResult({req_id}, {json.dumps(results)})",
                "contextId": cid,
            }, sid)
        except (CDPError, asyncio.TimeoutError):
            pass

    async def _reply_pin(self, sid, cid, req_id, ok, msg):
        try:
            await self.cdp.send("Runtime.evaluate", {
                "expression": f"globalThis.prismHL && prismHL._pinResult({req_id}, {'true' if ok else 'false'}, {json.dumps(msg)})",
                "contextId": cid,
            }, sid)
        except (CDPError, asyncio.TimeoutError):
            pass

    async def pin_from_page(self, sid, cid, payload):
        try:
            req = json.loads(payload) if len(payload) < 50_000 else {}
            req_id = int(req.get("reqId", 0))
            text = str(req.get("match", ""))[:500]
            rule_name = str(req.get("rule", ""))[:120]
            groups = req.get("groups")
            wanted = req.get("result") or {}
        except (ValueError, TypeError):
            return
        # Re-run the lookup locally rather than trusting rule fields sent from the page
        results = self.lookups.lookup(text, rule_name=rule_name, groups=groups)
        chosen = next((r for r in results if r["source"] == wanted.get("source")
                       and r["matchedKey"] == wanted.get("matchedKey") and r["name"] == wanted.get("name")), None)
        if not chosen and wanted and results:
            # The entry that was clicked isn't there any more (a lookup file changed): don't pin something else
            await self._reply_pin(sid, cid, req_id, False, "Lookup changed; hover again")
            return
        if not chosen:
            chosen = results[0] if results else None
        if not chosen:
            await self._reply_pin(sid, cid, req_id, False, "Not in lookup")
            await self.tell(sid, cid, "Not in the lookup", bad=True)
            return
        rule = make_pin_rule(text, chosen)
        existing = self.added + (json.loads(self.rules)["rules"] if self.rules else [])
        # A switched-off rule with the same pattern highlights nothing, so it doesn't count as pinned
        if any(r.get("pattern") == rule["pattern"] and r.get("on", True) is not False for r in existing):
            await self._reply_pin(sid, cid, req_id, False, "Already pinned")
            await self.tell(sid, cid, "Already has a rule")
            return
        self.added.insert(0, json.loads(normalize([rule]))["rules"][0])
        log(f"pinned: {chosen.get('matchedValue', text)} -> {rule['name']} ({chosen['source']}); "
            f"{len(self.added)} added this session, Save in the editor keeps them")
        await self._reply_pin(sid, cid, req_id, True, "Pinned")
        await self.push_rules(notice=f"Pinned: {rule['name']}")

    # saving edits from the page -------------------------------------------
    def save_target(self):
        """Where edits made in a tab are saved: back into the rules file, unless the rules didn't come from a file
        of the user's (the bundled starter.csv, a link, or nothing), in which case ./rules.prism.json, the file
        Prism CDP loads by default next time. An existing file there that isn't the current source isn't touched."""
        src = self.rules_src
        if src and src.suffix.lower() in (".json", ".csv", ".tsv") and src.resolve() != STARTER.resolve():
            return src
        cwd = Path.cwd()
        for n in range(1, 100):
            p = cwd / ("rules.prism.json" if n == 1 else f"rules ({n}).prism.json")
            if not p.exists() or (src and p.resolve() == src.resolve()):
                return p
        return cwd / "rules.prism.json"

    def on_binding(self, p, sid):
        if (sid, p.get("executionContextId")) not in self.contexts:  # only Prism's own world, never the page
            return
        handler = {
            SAVE_BINDING: self.save_from_page,
            LOOKUP_BINDING: self.lookup_from_page,
            PIN_BINDING: self.pin_from_page,
        }.get(p.get("name"))
        if handler:
            asyncio.ensure_future(handler(sid, p["executionContextId"], p.get("payload") or ""))

    async def save_from_page(self, sid, cid, payload):
        target = self.save_target()
        try:
            if len(payload) > 2_000_000:
                raise ValueError("too large")
            data = json.loads(normalize(json.loads(payload), (json.loads(self.rules or "{}") or {}).get("name", "")))
            if len(data["rules"]) > 1000:
                raise ValueError("too many rules")
            text = rules_to_csv(data, target) if target.suffix.lower() in (".csv", ".tsv") else rules_to_prism_json(data)
            write_atomic(target, text)
        except (ValueError, OSError, KeyError, TypeError) as e:
            log(f"couldn't save edited rules to {target}: {e}")
            try:
                await self.cdp.send("Runtime.evaluate", {"expression": f"globalThis.prismHL && prismHL.notice("
                                    f"{json.dumps('Not saved: ' + str(e))}, true)", "contextId": cid}, sid)
            except (CDPError, asyncio.TimeoutError):
                pass
            return
        moved = target != self.rules_src
        self.added = []  # the editor showed them, so whatever was kept is in the file now
        if moved:  # a new file (from starter, a link or nothing); a folder or pattern spec keeps following exports
            self.args.rules = str(target)
        self.load_rules_file()  # read back what was written, so every tab gets exactly what's on disk
        log(f"saved {len(data['rules'])} rules to {target}" + (" (now the rules file)" if moved else ""))
        await self.push_rules(notice=f"Saved to {target.name}")

    # targets --------------------------------------------------------------
    def on_attached(self, p, _parent):
        sid, ti, waiting = p["sessionId"], p["targetInfo"], p.get("waitingForDebugger")
        if ti["type"] not in ("page", "iframe") or ti["targetId"] in self.targets:
            # Not ours to highlight (workers etc.), or a second session for a target we already have
            asyncio.ensure_future(self._release(sid, waiting, detach=True))
            return
        self.targets.add(ti["targetId"])
        self.sessions[sid] = {"target": ti, "script": None, "since": time.time() * 1000}
        asyncio.ensure_future(self.setup(sid, ti, waiting))

    async def _release(self, sid, waiting, detach):
        try:
            if waiting:
                await self.cdp.send("Runtime.runIfWaitingForDebugger", session=sid)
            if detach:
                await self.cdp.send("Target.detachFromTarget", {"sessionId": sid})
        except CDPError:
            pass

    async def setup(self, sid, ti, waiting):
        try:
            await self.cdp.send("Runtime.enable", session=sid)
            for name in (SAVE_BINDING, LOOKUP_BINDING, PIN_BINDING):
                await self.cdp.send("Runtime.addBinding", {"name": name, "executionContextName": WORLD}, sid)
            await self.cdp.send("Page.enable", session=sid)
            # Cross-origin iframes run in their own process: attach to those too, as they appear. Workers are
            # attached only so they can be released at once (waitForDebuggerOnStart would otherwise hold them)
            await self.cdp.send("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True,
                                                         "flatten": True, "filter": [{"type": "iframe"}, {"type": "worker"}]}, sid)
            r = await self.cdp.send("Page.addScriptToEvaluateOnNewDocument",
                                    {"source": self.payload(), "worldName": WORLD, "runImmediately": True}, sid)
            if sid in self.sessions:  # the tab may have closed while we were setting it up
                self.sessions[sid]["script"] = r["identifier"]
            if self.verbose:
                log("attached", ti["type"], ti.get("url", "")[:90])
        except (CDPError, asyncio.TimeoutError) as e:
            if self.verbose:
                log("could not set up", ti.get("url", "")[:60], "-", e)
        finally:
            if waiting:
                try:
                    await self.cdp.send("Runtime.runIfWaitingForDebugger", session=sid)
                except CDPError:
                    pass

    def on_detached(self, p, _parent):
        s = self.sessions.pop(p["sessionId"], None)
        if s:
            self.targets.discard(s["target"]["targetId"])
        for k in [k for k in self.contexts if k[0] == p["sessionId"]]:
            del self.contexts[k]

    def on_ctx_created(self, p, sid):
        c = p["context"]
        if c.get("name") == WORLD:
            self.contexts[(sid, c["id"])] = c.get("auxData", {}).get("frameId")
            asyncio.ensure_future(self.ensure_engine(sid, c["id"]))

    def on_document_opened(self, p, sid):
        """A frame's document was rewritten in place (document.open). The engine restarts itself there; check it did."""
        frame = (p.get("frame") or {}).get("id")
        for (s, cid), f in list(self.contexts.items()):
            if s == sid and f == frame:
                asyncio.ensure_future(self.ensure_engine(sid, cid, delay=2.5))

    async def ensure_engine(self, sid, cid, delay=1.5):
        """Start Prism in a context of its world that came up without it. The script added for new documents covers
        nearly every case, but a document rewritten in place (document.open, as VS Code does for every webview) can
        get a fresh, empty context in older Chromium builds such as VS Code's, and nothing would run there."""
        await asyncio.sleep(delay)
        if (sid, cid) not in self.contexts:
            return
        # Missing: no engine here and nobody removed it with its x. A frame still starting up gets a second engine,
        # and whichever finishes last stops the other, so there's never more than one
        try:
            r = await self.cdp.send("Runtime.evaluate", {"expression": HEALTH_CHECK, "contextId": cid, "returnByValue": True}, sid)
            if r.get("result", {}).get("value") == "missing":
                await self.restart_engine(sid, cid)
        except (CDPError, asyncio.TimeoutError):
            pass

    async def restart_engine(self, sid, cid):
        await self.cdp.send("Runtime.evaluate", {"expression": self.payload(), "contextId": cid}, sid)
        if self.verbose:
            log("started Prism again in a frame that had lost it")

    async def watchdog(self):
        """Every few seconds, put Prism back in any frame that should have it and doesn't. In VS Code a webview's
        frame loses its engine when VS Code rewrites the frame, sometimes long after the frame first appeared."""
        for sid, cid, value in await self.each_context(HEALTH_CHECK, timeout=3):
            if value == "missing":
                try:
                    await self.restart_engine(sid, cid)
                except (CDPError, asyncio.TimeoutError):
                    pass

    def on_ctx_destroyed(self, p, sid):
        self.contexts.pop((sid, p["executionContextId"]), None)

    def on_ctx_cleared(self, _p, sid):
        for k in [k for k in self.contexts if k[0] == sid]:
            del self.contexts[k]

    def on_console(self, p, sid):
        key = (sid, p.get("executionContextId"))
        s = self.sessions.get(sid)
        # Runtime.enable replays a page's earlier console messages: skip anything older than this session
        if key not in self.contexts or not s or p.get("timestamp", 1e18) < s["since"] - 50:
            return
        # Only top-level documents speak, unless --verbose: otherwise every ad iframe repeats itself
        is_top = s["target"]["type"] == "page" and self.contexts[key] == s["target"]["targetId"]
        if not (is_top or self.verbose):
            return
        text = " ".join(str(a.get("value", a.get("description", ""))) for a in p.get("args", []))
        host = urlparse(s["target"].get("url", "")).hostname or s["target"].get("url", "")
        print(f"  {host}: {text}", flush=True)

    def on_target_info(self, p, _parent):
        for s in self.sessions.values():
            if s["target"]["targetId"] == p["targetInfo"]["targetId"]:
                s["target"] = p["targetInfo"]

    async def start(self):
        c = self.cdp
        c.on("Target.attachedToTarget", self.on_attached)
        c.on("Target.detachedFromTarget", self.on_detached)
        c.on("Target.targetInfoChanged", self.on_target_info)
        c.on("Runtime.executionContextCreated", self.on_ctx_created)
        c.on("Runtime.executionContextDestroyed", self.on_ctx_destroyed)
        c.on("Runtime.executionContextsCleared", self.on_ctx_cleared)
        c.on("Runtime.consoleAPICalled", self.on_console)
        c.on("Runtime.bindingCalled", self.on_binding)
        c.on("Page.documentOpened", self.on_document_opened)
        await c.send("Target.setDiscoverTargets", {"discover": True})
        await c.send("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": True, "flatten": True,
                                              "filter": [{"type": "page"}]})
        # Tabs that were already open (when attaching): pick up any the auto-attach didn't
        await asyncio.sleep(0.3)
        for t in (await c.send("Target.getTargets"))["targetInfos"]:
            if t["type"] == "page" and t["targetId"] not in self.targets:
                try:
                    await c.send("Target.attachToTarget", {"targetId": t["targetId"], "flatten": True})
                except CDPError:
                    pass

    # live changes ---------------------------------------------------------
    async def each_context(self, expr, timeout=10):
        async def run_one(sid, cid):
            try:
                r = await self.cdp.send("Runtime.evaluate", {"expression": expr, "contextId": cid, "awaitPromise": True,
                                                             "returnByValue": True}, sid, timeout=timeout)
                return (sid, cid, r.get("result", {}).get("value"))
            except (CDPError, asyncio.TimeoutError):
                return None

        results = await asyncio.gather(*(run_one(sid, cid) for (sid, cid) in list(self.contexts)))
        return [r for r in results if r is not None]

    async def reregister(self):
        """New documents get the current rules, lookup state and on/off state."""
        src = self.payload()

        async def update_one(sid, s):
            try:
                if s["script"]:
                    await self.cdp.send("Page.removeScriptToEvaluateOnNewDocument", {"identifier": s["script"]}, sid)
                r = await self.cdp.send("Page.addScriptToEvaluateOnNewDocument",
                                        {"source": src, "worldName": WORLD}, sid)
                if sid in self.sessions:
                    s["script"] = r["identifier"]
            except (CDPError, asyncio.TimeoutError):
                pass

        await asyncio.gather(*(update_one(sid, s) for sid, s in list(self.sessions.items())))

    async def push_rules(self, notice=None):
        await self.reregister()
        # Re-run the engine with the new rules wherever Prism is running (it replaces its previous run), and wait
        # for the run to finish, so "reloaded" means the rules are checked and running. Each pattern's stall test
        # can take up to 1.5 s, hence the longer timeout. Frames where someone pressed ✕ stay clear until they reload.
        expr = (f"(async () => {{ if (!globalThis.prismHL) return false; {self.payload(notice)}; "
                f"await globalThis.__PRISM_READY__; return true; }})()")
        n = sum(1 for *_, v in await self.each_context(expr, timeout=60) if v)
        log(f"rules reloaded in {n} frame{'s' if n != 1 else ''}")

    async def lookups_changed(self, had, auto_before):
        """After lookup tables load, change or go away: re-run every tab when a table's generated rule changed,
        otherwise just clear the tabs' hover cache."""
        if json.dumps(self.auto_rules()) != json.dumps(auto_before):
            n = len(self.auto_rules())
            log(f"lookup: {n} highlight rule{'s' if n != 1 else ''} from lookup tables")
            await self.push_rules()
        else:
            await self.sync_lookups(reregister=(had != bool(self.lookups)))

    async def sync_lookups(self, reregister=False):
        """Tell every live frame whether lookups are active and clear their hover lookup cache."""
        if reregister:
            await self.reregister()
        flag = "true" if self.lookups else "false"
        await self.each_context(f"globalThis.prismHL && prismHL._setLookup({flag})")

    async def set_enabled(self, on):
        self.enabled = on
        await self.reregister()
        n = sum(1 for *_, v in await self.each_context(
            f"globalThis.prismHL ? (prismHL.{'on' if on else 'off'}(), true) : false") if v)
        log(("on" if on else "off") + f" in {n} frame{'s' if n != 1 else ''}")

    async def status(self, all_frames=False):
        rows = await self.each_context("globalThis.prismHL ? prismHL.status() : "
                                       "({ none: true, url: location.href, top: window === window.top, "
                                       "ran: !!globalThis.__PRISM_RAN__, error: globalThis.__PRISM_ERROR__ || '' })")
        missing = [v for *_, v in rows if v and v.get("none")
                   and re.match(r"(https?|file|vscode-file|vscode-webview):", v.get("url", ""))]
        rows = [r for r in rows if r[-1] and not r[-1].get("none")]
        tops = [v for *_, v in rows if v and v.get("top")]
        frames = [v for *_, v in rows if v and not v.get("top")]
        log(f"{len(self.sessions)} targets, {len(tops)} tabs, {len(frames)} frames with Prism, rules: "
            f"{('Prism link' if is_link(self.args.rules) else self.rules_src or self.args.rules) or 'none'}, "
            f"{'on' if self.enabled else 'off'}"
            + (f", {len(self.lookups.tables)} lookup table{'s' if len(self.lookups.tables) != 1 else ''}" if self.lookups else "")
            + (f", {len(self.added)} pinned (not saved)" if self.added else "")
            + (f", {len(self.auto_rules())} from lookup tables" if self.auto_rules() else ""))
        for v in tops:
            print(f"  {v['hits']:>6} hits  {v['rules']} rules  {'on ' if v['on'] else 'off'}  {v['url'][:100]}")
            for p in v.get("paused") or []:
                print(f"          not running: {p}")
        if frames and not (all_frames or self.verbose) and len(frames) > 8:
            print(f"  {sum(f['hits'] for f in frames):>6} hits in {len(frames)} embedded frames (status -v lists them)")
        elif frames:
            for v in frames:
                shadow = (f", plus {v['shadowText']:,} inside {v['shadows']} shadow root{'s' if v['shadows'] != 1 else ''}"
                          if v.get("shadows") else "")
                print(f"  {v['hits']:>6} hits  frame  {v.get('text', 0):,} characters of text{shadow}  {v['url'][:90]}")
        for v in missing:
            why = (f" (it stopped: {v['error']})" if v.get("error") else
                   " (it started there and was removed, or stopped)" if v.get("ran") else " (it never started there)")
            print(f"  Prism isn't running in {'tab' if v.get('top') else 'frame'}{why} {v['url'][:100]}")

    async def watch_lookup(self):
        if not self.lookups.specs or not self.lookups.needs_reload():
            return
        had, auto_before = bool(self.lookups), self.auto_rules()
        try:
            self.load_lookups()
        except (ValueError, OSError) as e:
            log(f"lookup: not reloaded, {e}")
            self.lookups.snapshot_mtimes()
            return
        await self.lookups_changed(had, auto_before)

    async def watch_rules(self):
        """Reload when the rules file changes, or when a newer one lands in the folder or pattern --rules names."""
        tick = 0
        while True:
            await asyncio.sleep(1)
            await self.watch_lookup()
            tick += 1
            if tick % 3 == 0:
                await self.watchdog()
            spec = self.args.rules
            if not spec or is_link(spec):
                continue
            try:
                p = resolve_rules(spec)
                if p is None or (p == self.rules_src and p.stat().st_mtime == self.rules_mtime):
                    continue
            except OSError:
                continue
            try:
                switched = p != self.rules_src
                self.load_rules_file()
                if switched and str(p) != os.path.expanduser(spec):
                    log("rules now from", p)
                await self.push_rules()
            except (ValueError, OSError) as e:
                log(f"{p}: not reloaded, {e}")

    async def detach(self):
        """Leave the browser as it was: remove Prism from every frame, stop injecting, let go of every target."""
        await self.each_context("globalThis.prismHL && prismHL.stop()")
        try:
            await self.cdp.send("Target.setAutoAttach", {"autoAttach": False, "waitForDebuggerOnStart": False})
        except CDPError:
            pass
        for sid, s in list(self.sessions.items()):
            try:
                if s["script"]:
                    await self.cdp.send("Page.removeScriptToEvaluateOnNewDocument", {"identifier": s["script"]}, sid)
                await self.cdp.send("Target.detachFromTarget", {"sessionId": sid})
            except (CDPError, asyncio.TimeoutError):
                pass


HELP = """commands:
  status         tabs, hit counts, rules that aren't running (status -v: every embedded frame)
  on | off       turn highlighting on or off everywhere
  reload         re-read the rules and lookup files now (they also reload when changed)
  rules <path>   switch to another rules file (CSV, TSV, .prism.json or a Prism rule link)
  starter        switch to starter.csv
  lookups        list loaded lookup tables, their key types, and which highlight their own keys
  lookup <path>  add another lookup CSV/TSV file or folder (use `lookup clear` to unload all)
  added          rules pinned from lookups this session (Save in a tab's rules editor keeps them)
  added clear    remove them from every tab
  open <url>     open a new tab
  quit           remove Prism from every page and exit (closes the browser if Prism launched it)"""


async def ws_url(target):
    """Browser WebSocket URL for a port, an http://host:port, or a ws:// URL. None if nothing answers."""
    if target.startswith("ws"):
        u = urlparse(target)
        if u.path not in ("", "/"):
            return target
        target = f"http://{u.hostname}:{u.port or 80}"  # a bare ws://host:port: ask that port for the browser's URL
    info = await cdp_version(target)
    return info.get("webSocketDebuggerUrl") if info else None


async def cdp_version(target):
    """What a debugging port says about itself (/json/version: Browser, User-Agent, webSocketDebuggerUrl), or None."""
    base = target if "://" in target else f"http://127.0.0.1:{target}"

    def get():
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # CDP is local: never proxy it
            with opener.open(base.rstrip("/") + "/json/version", timeout=2) as r:
                return json.load(r)
        except Exception:
            return None
    return await asyncio.get_running_loop().run_in_executor(None, get)


def is_vscode(info):
    """True if a /json/version answer comes from VS Code (its user agent names Code/1.x, or Code - Insiders)."""
    return bool(info) and bool(re.search(r"\bCode(?: - Insiders)?/\d", info.get("User-Agent", "")))


def find_browser(choice):
    """choice: "edge", "chrome", "vscode", a path or command name, or None (Edge, then Chrome).
    Returns (executable, kind), kind being "edge", "chrome" or "vscode" (it names the profile folder), or (None, kind)."""
    choice = choice or os.environ.get("PRISM_BROWSER") or ""
    key = choice.strip().lower()
    if key in ("edge", "msedge", "microsoft-edge"):
        order = ["edge"]
    elif key in ("chrome", "google-chrome", "chromium"):
        order = ["chrome"]
    elif key in ("vscode", "vs code", "code", "visual studio code"):
        order = ["vscode"]
    elif key:
        exe = shutil.which(choice) or (choice if os.path.exists(choice) else None)
        name = Path(key).name
        kind = "edge" if "edge" in name else "vscode" if re.search(r"(^|[^a-z])code([^a-z]|$)|electron", name) else "chrome"
        return exe, kind
    else:
        order = ["edge", "chrome"]
    for kind in order:
        for b in browser_paths(kind):
            if os.path.exists(b) or shutil.which(b):
                return shutil.which(b) or b, kind
    return None, order[0]


async def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # a cp1252 console or log file shouldn't crash on “ ” or ✕
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(description="Prism highlighting on every page in Edge or Chrome, over CDP.")
    ap.add_argument("urls", nargs="*", help="pages to open at start")
    ap.add_argument("--rules", metavar="FILE|FOLDER|PATTERN|LINK",
                    help="rules: a CSV/TSV, a .prism.json export from Prism, or a Prism rule link (in quotes). A folder "
                         "or a pattern like '~/Downloads/case01*.prism.json' uses the newest match and follows new "
                         "exports. Reloaded whenever it changes (default: ./rules.csv or ./rules.prism.json)")
    ap.add_argument("--starter", action="store_true", help="use starter.csv next to this script")
    ap.add_argument("--attach", metavar="PORT|URL", nargs="?", const=str(DEFAULT_PORT),
                    help=f"attach to a browser started with --remote-debugging-port (bare --attach: {DEFAULT_PORT})")
    ap.add_argument("--port", type=int, metavar="PORT", nargs="?", const=DEFAULT_PORT,
                    help=f"launch with a debugging port on 127.0.0.1 instead of a pipe, so other tools can attach too "
                         f"(bare --port: {DEFAULT_PORT}; 0: any free port). Always on in Windows, where pipes aren't available")
    ap.add_argument("--keep-open", action="store_true",
                    help="on quit, remove Prism but leave the launched browser running (useful with --port)")
    ap.add_argument("--browser", help="edge, chrome, or a path to any Chromium browser (default: Edge, or Chrome if "
                                      "Edge isn't installed; or set PRISM_BROWSER)")
    ap.add_argument("--chrome", dest="browser", action="store_const", const="chrome", help="same as --browser chrome")
    ap.add_argument("--vscode", dest="browser", action="store_const", const="vscode",
                    help="highlight in Visual Studio Code instead: opens a separate VS Code window (its own profile, your "
                         "extensions) with a debugging port, and leaves it open when Prism quits. Files and folders "
                         "named on the command line open in it")
    ap.add_argument("--profile", help=f"profile folder for the launched browser (default: {PROFILES}/edge-profile "
                                      f"or chrome-profile)")
    ap.add_argument("--browser-arg", action="append", default=[], metavar="ARG",
                    help="extra browser command-line switch, e.g. --browser-arg=--start-maximized (repeatable)")
    ap.add_argument("--headless", action="store_true", help="run the launched browser headless (testing)")
    ap.add_argument("--no-ui", action="store_true", help="no floating Prism control in pages")
    ap.add_argument("--lookup", action="append", default=[], metavar="FILE|FOLDER",
                    help="local CSV/TSV lookup table(s) or folder for live hover enrichment and pinning "
                         "(subnets, IPs, domains, hosts, users, hashes, paths, globs, regexes, keys). "
                         "Repeatable; reloaded when files change")
    ap.add_argument("--no-copy", action="store_true", help="no Copy match / Copy context buttons on the hover card")
    ap.add_argument("--no-match", action="store_true", help="don't repeat the matched text on the hover card "
                                                           "(capture groups still show)")
    ap.add_argument("--off", action="store_true", help="start with highlighting off")
    ap.add_argument("--context", type=int, nargs="?", const=100, default=0, metavar="N",
                    help="show the text around each hit on the hover card: N characters each side (bare --context: 100). "
                         "Off by default, since on a live page that text is already on screen")
    ap.add_argument("--verbose", "-v", action="store_true")
    args = ap.parse_args()
    if args.starter:
        args.rules = str(STARTER)
    if not args.rules:
        args.rules = next((f for f in ("rules.csv", "rules.prism.json") if Path(f).exists()), None)

    proc = None  # a browser launched with --port
    if args.attach and args.port is not None:
        sys.exit("Use --attach or --port, not both.")
    if args.keep_open and args.port is None and not args.attach and not IS_WIN:
        sys.exit("--keep-open needs --port: a browser on a private pipe closes when Prism does, and nothing could "
                 "attach to it later. Try --port --keep-open.")
    # Check the rules and the lookup before starting a browser, so a typo doesn't open (and orphan) a window
    try:
        if args.rules and is_link(args.rules):
            rules_from_link(args.rules)
        elif args.rules:
            first = resolve_rules(args.rules)
            if first is not None:
                read_rules(first)
            elif not (Path(os.path.expanduser(args.rules)).is_dir() or glob.has_magic(os.path.expanduser(args.rules))):
                raise FileNotFoundError("no such file")
    except (ValueError, OSError) as e:
        sys.exit(f"{args.rules}: {e}")
    try:
        if args.lookup:
            LookupEngine(args.lookup).load()
    except (ValueError, OSError) as e:
        sys.exit(f"lookup: {e}")
    if not args.attach and find_browser(args.browser)[1] == "vscode":
        # The VS Code window from an earlier run stays open, port and all: pick it up again instead of failing
        port = args.port or DEFAULT_PORT
        if is_vscode(await cdp_version(str(port))):
            log(f"VS Code from an earlier run is still open on port {port}: attaching to it"
                + (". Open the files from its window; files named on the command line only open in a new one"
                   if args.urls else ""))
            args.attach, args.kind, args.urls, args.port = str(port), "vscode", [], port
    if args.attach:
        ws = await ws_url(args.attach)
        if not ws:
            sys.exit(f"Nothing is serving CDP at {args.attach}. Start the browser with --remote-debugging-port, or use --port.")
        transport = WebSocketTransport()
        try:
            await transport.connect(ws)
        except (OSError, CDPError, asyncio.IncompleteReadError) as e:
            sys.exit(f"Couldn't attach to {ws}: {e}")
        log("attached to", ws)
    else:
        exe, kind = find_browser(args.browser)
        args.kind = kind
        if not exe:
            asked = args.browser or os.environ.get("PRISM_BROWSER")
            what = {"edge": "Microsoft Edge", "chrome": "Google Chrome"}.get((asked or "").lower(), asked) \
                if asked else "Neither Microsoft Edge nor Google Chrome"
            sys.exit(f"{what}: not found. Pass --browser with the path to the browser, or set PRISM_BROWSER.")
        args.profile = args.profile or str(PROFILES / f"{kind}-profile")
        Path(args.profile).mkdir(parents=True, exist_ok=True)
        if kind == "vscode":
            # VS Code: its own window and profile (so it runs beside your usual one, sharing your extensions), files
            # and folders from the command line, and a port: Electron apps don't take a debugging pipe. It's left
            # open on quit, since it's an editor holding your work, not a window Prism opened for browsing.
            cmd = [exe, f"--user-data-dir={args.profile}"] + args.browser_arg + [os.path.abspath(u) for u in args.urls]
            args.urls = []
            args.port = DEFAULT_PORT if args.port is None else args.port
            args.keep_open = True
        else:
            cmd = [exe, f"--user-data-dir={args.profile}", "--no-first-run",
                   "--no-default-browser-check"] + (["--headless=new"] if args.headless else []) + args.browser_arg
        if args.port is None and IS_WIN:
            args.port = DEFAULT_PORT  # Python can't hand the browser a pipe on Windows, so it always uses a port
        if args.port is not None:
            if args.port and await ws_url(str(args.port)):
                sys.exit(f"Port {args.port} already has a browser debugging on it. Use --attach {args.port} instead"
                         f"{'' if args.port != DEFAULT_PORT else ' (or just --attach)'}, or --port 0 for any free port.")
            # Chromium binds the port to 127.0.0.1 only. With port 0 it picks a free port and writes it to
            # DevToolsActivePort in the profile folder (line 1: port, line 2: the browser's WebSocket path).
            # With a fixed port that file may never appear, so ask the port itself as well.
            active = Path(args.profile, "DevToolsActivePort")
            try:
                active.unlink()
            except OSError:
                pass
            proc = subprocess.Popen(cmd + [f"--remote-debugging-port={args.port}"], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **DETACHED)
            if not args.keep_open:
                LAUNCHED.append(proc)
            ws, port = None, args.port
            for _ in range(80):
                await asyncio.sleep(0.25)
                if proc.poll() is not None:
                    break
                try:
                    lines = active.read_text(encoding="utf-8").split()
                    if len(lines) >= 2:
                        port, ws = int(lines[0]), f"ws://127.0.0.1:{lines[0]}{lines[1]}"
                        break
                except (OSError, ValueError):
                    pass
                if args.port:
                    ws = await ws_url(str(args.port))
                    if ws:
                        break
            if not ws and kind == "vscode":
                if proc.poll() is None:
                    proc.terminate()
                sys.exit(f"VS Code didn't open a debugging port. If a VS Code window using {args.profile} is already "
                         f"open, it took the request instead: close that window, or start it yourself with "
                         f"--remote-debugging-port={args.port or DEFAULT_PORT} and use --attach. Port {args.port} may "
                         f"also be taken by another program (--port 0 picks any free port).")
            if not ws:
                if proc.poll() is None:
                    proc.terminate()
                sys.exit(f"The browser didn't open a debugging port. Is another copy using the profile {args.profile}, "
                         f"or is port {args.port} taken by another program? (--port 0 picks any free port)")
            args.port = port
            transport = WebSocketTransport()
            await transport.connect(ws)
            log(f"launched {Path(exe).name} with debugging port 127.0.0.1:{port} (profile {args.profile})")
            if kind == "vscode":
                log("VS Code stays open when Prism quits, and so does its port until you close that window. "
                    "Highlighting covers the editor, panels and previews; the terminal draws its text as an image, "
                    "so it can't be highlighted.")
        else:
            transport = PipeTransport()
            await transport.launch(cmd + ["--remote-debugging-pipe"])
            log(f"launched {Path(exe).name} over a pipe, no port open (profile {args.profile})")

    cdp = CDP(transport)
    prism = Prism(cdp, args)
    try:
        used = prism.load_rules_file()
        if used is False:
            log("no rules yet: use the Prism control in a page, `rules <path>`, or `starter`")
        else:
            log("rules:", "Prism link" if used is None else used if str(used) == os.path.expanduser(args.rules)
                else f"{args.rules} (now {used.name})")
    except FileNotFoundError as e:
        spec = os.path.expanduser(args.rules)
        if Path(spec).is_dir() or glob.has_magic(spec):
            log(f"{args.rules}: {e}")  # a folder or pattern with nothing in it yet: the watcher picks up the first one
        else:
            sys.exit(f"{args.rules}: {e}")
    except (ValueError, OSError) as e:
        sys.exit(f"{args.rules}: {e}")
    try:
        prism.load_lookups()
    except (ValueError, OSError) as e:
        sys.exit(f"lookup: {e}")
    await prism.start()
    for u in args.urls:
        await cdp.send("Target.createTarget", {"url": u})
    log(f"ready. {len(prism.sessions)} tab(s). Type `help` for commands.")

    loop = asyncio.get_running_loop()
    lines = asyncio.Queue()

    def stdin_reader():
        for line in sys.stdin:
            loop.call_soon_threadsafe(lines.put_nowait, line)
        loop.call_soon_threadsafe(lines.put_nowait, None)

    if sys.stdin and not sys.stdin.closed:
        threading.Thread(target=stdin_reader, daemon=True).start()
    stop = loop.create_future()
    def on_signal(*_):
        loop.call_soon_threadsafe(lambda: stop.done() or stop.set_result(True))

    if IS_WIN:  # no add_signal_handler on Windows: a plain handler that wakes the loop (Ctrl+C, Ctrl+Break)
        signal.signal(signal.SIGINT, on_signal)
        signal.signal(signal.SIGBREAK, on_signal)
    else:
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, on_signal)
    watcher = asyncio.ensure_future(prism.watch_rules())

    async def repl():
        while True:
            line = await lines.get()
            if line is None:
                if sys.stdin.isatty():
                    break
                await asyncio.Event().wait()  # stdin closed (running in the background): keep going until a signal
            cmd, _, rest = line.strip().partition(" ")
            try:
                if cmd in ("quit", "exit", "q"):
                    break
                elif cmd == "help":
                    print(HELP)
                elif cmd == "status":
                    await prism.status(all_frames=rest.strip() == "-v")
                elif cmd in ("on", "off"):
                    await prism.set_enabled(cmd == "on")
                elif cmd == "reload":
                    loaded = prism.load_rules_file()
                    if prism.lookups.specs:
                        had, auto_before = bool(prism.lookups), prism.auto_rules()
                        prism.load_lookups()
                        if loaded is False:  # no --rules: only the lookups can have changed
                            await prism.lookups_changed(had, auto_before)
                        else:
                            await prism.sync_lookups()
                    if loaded is not False:  # no --rules: nothing new to send the tabs
                        await prism.push_rules()
                elif cmd in ("rules", "starter") and (rest or cmd == "starter"):
                    before = (args.rules, prism.rules_src, prism.rules_mtime)
                    args.rules = str(STARTER) if cmd == "starter" else rest.strip().strip('"\'')
                    try:
                        used = prism.load_rules_file()
                    except Exception:
                        args.rules, prism.rules_src, prism.rules_mtime = before  # keep the working rules, and their file
                        raise
                    log("rules:", "Prism link" if used is None else used)
                    await prism.push_rules()
                elif cmd in ("lookups", "lookup"):
                    arg = rest.strip().strip('"\'')
                    if not arg:
                        if not prism.lookups.tables:
                            log("no lookup tables loaded (use `lookup <file|folder>` or `--lookup`)")
                        else:
                            for t in prism.lookups.tables:
                                print(f"  {t.summary()}  [{t.path}]")
                    elif arg == "clear":
                        had, auto_before = bool(prism.lookups), prism.auto_rules()
                        prism.lookups.specs.clear()
                        prism.lookups.tables.clear()
                        prism.lookups._mtimes.clear()
                        await prism.lookups_changed(had, auto_before)
                        log("cleared lookup tables")
                    else:
                        had, auto_before = bool(prism.lookups), prism.auto_rules()
                        before_specs = list(prism.lookups.specs)
                        prism.lookups.specs.append(arg)
                        try:
                            prism.load_lookups()
                        except Exception:
                            prism.lookups.specs = before_specs
                            raise
                        await prism.lookups_changed(had, auto_before)
                elif cmd == "added":
                    if rest.strip() == "clear":
                        n = len(prism.added); prism.added = []
                        await prism.push_rules()
                        log(f"removed {n} pinned rule{'s' if n != 1 else ''}")
                    elif not prism.added:
                        log("nothing pinned this session" + ("" if prism.lookups else " (no --lookup tables loaded)"))
                    else:
                        for r in prism.added:
                            print(f"  {r['name']:24} {r['pattern']}   {r.get('desc', '')}")
                elif cmd == "open" and rest:
                    await cdp.send("Target.createTarget", {"url": rest.strip()})
                elif cmd:
                    print("unknown command. Type `help`.")
            except (ValueError, OSError, CDPError) as e:
                log("error:", e)
        stop.done() or stop.set_result(True)

    r = asyncio.ensure_future(repl())
    await asyncio.wait([stop, cdp.closed], return_when=asyncio.FIRST_COMPLETED)
    watcher.cancel()
    r.cancel()
    if cdp.closed.done():
        log("browser closed.")
        return
    if args.attach or (args.keep_open and proc):
        await prism.detach()
        log("Prism removed from every page; " + ("VS Code" if getattr(args, "kind", None) == "vscode" else "browser") + " left running" +
            (f" with port {args.port} open until you close it." if args.port else "."))
        await transport.close()
    elif proc:
        try:
            await cdp.send("Browser.close", timeout=5)
        except (CDPError, asyncio.TimeoutError):
            pass
        await transport.close()
        try:
            await asyncio.wait_for(loop.run_in_executor(None, proc.wait), 5)
        except asyncio.TimeoutError:
            proc.terminate()
        log("browser closed.")
    else:
        try:
            await cdp.send("Browser.close", timeout=5)
        except (CDPError, asyncio.TimeoutError):
            pass
        await transport.close()
        log("browser closed.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
    except BaseException:
        # A crash must not leave the browser we started running (on Windows it would keep port 61455 busy)
        for p in LAUNCHED:
            if p.poll() is None:
                p.terminate()
        raise
