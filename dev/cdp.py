"""Minimal headless Chromium driver over the DevTools protocol (CDP).

Used by dev/uishot.py (screenshots) and dev/uitest.py (scenarios).
Stdlib only: a small WebSocket client, enough for one page.
"""
import base64, json, os, socket, struct, subprocess, tempfile, time, urllib.request

# Keys for Browser.key: name -> (code, Windows virtual key code, text typed).
KEYS = {
    "Enter": ("Enter", 13, "\r"), "Escape": ("Escape", 27, ""), "Tab": ("Tab", 9, ""),
    "Delete": ("Delete", 46, ""), "Backspace": ("Backspace", 8, ""), "F2": ("F2", 113, ""),
    " ": ("Space", 32, " "), "ArrowLeft": ("ArrowLeft", 37, ""), "ArrowRight": ("ArrowRight", 39, ""),
    "ArrowUp": ("ArrowUp", 38, ""), "ArrowDown": ("ArrowDown", 40, ""),
    "Home": ("Home", 36, ""), "End": ("End", 35, ""),
}
MODS = {"alt": 1, "ctrl": 2, "meta": 4, "shift": 8}

# JS: the first visible element matching a selector, or null.
FIND = """(sel) => [...document.querySelectorAll(sel)]
  .find((e) => e.getClientRects().length && getComputedStyle(e).visibility !== 'hidden') || null"""


class Browser:
    """One headless Chromium page. Collects JS errors (uncaught exceptions,
    console.error, failed loads) in .errors while it waits for replies."""

    def __init__(self, width=1280, height=900, dark=False, port=9333):
        self.width = width
        self.port = port
        self.prof = tempfile.mkdtemp(prefix="cdp-", dir=os.path.dirname(os.path.abspath(__file__)))
        self.proc = subprocess.Popen(
            ["chromium-browser", "--headless", "--disable-gpu", "--no-sandbox",
             f"--remote-debugging-port={port}", f"--user-data-dir={self.prof}", "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.msg_id = 0
        self.errors = []
        self.buf = b""
        try:
            self._connect()
            self.cdp("Emulation.setDeviceMetricsOverride", width=width, height=height,
                     deviceScaleFactor=1, mobile=width < 600)
            self.cdp("Emulation.setEmulatedMedia",
                     features=[{"name": "prefers-color-scheme", "value": "dark" if dark else "light"}])
            for domain in ("Page", "Runtime", "Log"):
                self.cdp(domain + ".enable")
        except BaseException:
            self.close()
            raise

    def _connect(self):
        for _ in range(100):
            try:
                tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{self.port}/json"))
                ws_url = next(t["webSocketDebuggerUrl"] for t in tabs if t["type"] == "page")
                break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("chromium did not start")
        path = ws_url.split(str(self.port), 1)[1]
        self.sock = socket.create_connection(("127.0.0.1", self.port))
        key = base64.b64encode(os.urandom(16)).decode()
        self.sock.sendall((f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nUpgrade: websocket\r\n"
                           f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        while b"\r\n\r\n" not in self.buf:
            self.buf += self.sock.recv(4096)
        self.buf = self.buf.split(b"\r\n\r\n", 1)[1]

    def close(self):
        self.proc.terminate()
        self.proc.wait()
        subprocess.run(["rm", "-rf", self.prof])

    def _recv_exact(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(1 << 20)
            if not chunk:
                raise EOFError
            self.buf += chunk
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _recv_msg(self):
        data = b""
        while True:
            b0, b1 = self._recv_exact(2)
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._recv_exact(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._recv_exact(8))[0]
            data += self._recv_exact(n)
            if b0 & 0x80:
                return data

    def _event(self, m):
        p = m.get("params", {})
        if m["method"] == "Runtime.exceptionThrown":
            d = p["exceptionDetails"]
            text = d.get("exception", {}).get("description") or d.get("text", "")
            self.errors.append(f"exception: {text.splitlines()[0] if text else '?'} ({d.get('url', '')}:{d.get('lineNumber', 0) + 1})")
        elif m["method"] == "Runtime.consoleAPICalled" and p.get("type") in ("error", "assert"):
            args = " ".join(str(a.get("value", a.get("description", ""))) for a in p.get("args", []))
            self.errors.append(f"console.{p['type']}: {args}")
        elif m["method"] == "Log.entryAdded" and p["entry"].get("level") == "error":
            e = p["entry"]
            self.errors.append(f"{e.get('source', 'log')}: {e.get('text', '')} {e.get('url', '')}".rstrip())

    def cdp(self, method, **params):
        """Send a CDP command and return its result."""
        self.msg_id += 1
        payload = json.dumps({"id": self.msg_id, "method": method, "params": params}).encode()
        mask = os.urandom(4)
        n = len(payload)
        hdr = bytes([0x81]) + (bytes([0x80 | n]) if n < 126 else
                               bytes([0x80 | 126]) + struct.pack(">H", n) if n < 65536 else
                               bytes([0x80 | 127]) + struct.pack(">Q", n))
        self.sock.sendall(hdr + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(payload)))
        while True:
            m = json.loads(self._recv_msg())
            if "method" in m:
                self._event(m)
            elif m.get("id") == self.msg_id:
                if "error" in m:
                    raise RuntimeError(f"{method}: {m['error']}")
                return m.get("result", {})

    def js(self, expr):
        """Evaluate a JS expression (promises awaited) and return its value."""
        r = self.cdp("Runtime.evaluate", expression=expr, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in r:
            d = r["exceptionDetails"]
            raise RuntimeError(d.get("exception", {}).get("description") or d.get("text", "JS error"))
        return r.get("result", {}).get("value")

    def open(self, url):
        """Load url and wait until it is complete."""
        self.cdp("Page.navigate", url=url)
        for _ in range(100):
            if self.js("document.readyState") == "complete":
                return
            time.sleep(0.1)

    def center(self, sel):
        """Scroll the first visible match of sel into view; its centre, or None."""
        return self.js(f"""(() => {{ const e = ({FIND})({json.dumps(sel)}); if (!e) return null;
            e.scrollIntoView({{block: 'center', inline: 'center'}});
            const r = e.getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; }})()""")

    def click(self, sel, count=1):
        """Click (count=2: double-click) the first visible match of sel with the mouse."""
        xy = self.center(sel)
        if xy is None:
            raise AssertionError(f"no visible element {sel}")
        x, y = xy
        self.cdp("Input.dispatchMouseEvent", type="mouseMoved", x=x, y=y)
        for c in range(1, count + 1):
            for t in ("mousePressed", "mouseReleased"):
                self.cdp("Input.dispatchMouseEvent", type=t, x=x, y=y, button="left", clickCount=c)

    def focus(self, sel):
        if not self.js(f"(() => {{ const e = ({FIND})({json.dumps(sel)}); if (e) e.focus(); return !!e; }})()"):
            raise AssertionError(f"no visible element {sel}")

    def upload(self, sel, paths):
        """Pick files (one path or a list) in the file input matching sel (it
        may be hidden), as the file dialog would: the page gets its change
        event."""
        r = self.cdp("Runtime.evaluate", expression=f"document.querySelector({json.dumps(sel)})")
        obj = r.get("result", {}).get("objectId")
        if not obj:
            raise AssertionError(f"no element {sel}")
        paths = paths if isinstance(paths, list) else [paths]
        self.cdp("DOM.setFileInputFiles", files=[os.path.abspath(p) for p in paths], objectId=obj)

    def type(self, text):
        """Type text into the focused element, as one paste."""
        self.cdp("Input.insertText", text=text)

    def key(self, name, mods=()):
        """Press a key (a name from KEYS) with modifiers (alt, ctrl, meta, shift)."""
        if name not in KEYS:
            raise ValueError(f"unknown key {name!r}; known: {', '.join(KEYS)}")
        code, vk, text = KEYS[name]
        m = sum(MODS[x] for x in mods)
        if m & (MODS["ctrl"] | MODS["meta"] | MODS["alt"]):
            text = ""
        ev = dict(key=name, code=code, windowsVirtualKeyCode=vk, modifiers=m)
        self.cdp("Input.dispatchKeyEvent", type="keyDown" if text else "rawKeyDown", text=text, **ev)
        self.cdp("Input.dispatchKeyEvent", type="keyUp", **ev)

    def screenshot(self, path, full=False, height=None):
        """PNG of the viewport; full: the whole page; height: a viewport H
        pixels tall for this shot (the sticky sidebar fills it too)."""
        params = {"format": "png"}
        if height:
            self.cdp("Emulation.setDeviceMetricsOverride", width=self.width, height=height,
                     deviceScaleFactor=1, mobile=self.width < 600)
            time.sleep(0.3)  # let the page lay out at the new size
        elif full:
            m = self.cdp("Page.getLayoutMetrics")["cssContentSize"]
            params.update(captureBeyondViewport=True,
                          clip={"x": 0, "y": 0, "width": self.width, "height": m["height"], "scale": 1})
        open(path, "wb").write(base64.b64decode(self.cdp("Page.captureScreenshot", **params)["data"]))

    def page_width(self):
        """[scrollWidth, innerWidth]: the first is larger when the page scrolls sideways."""
        return self.js("[document.documentElement.scrollWidth, window.innerWidth]")

    def flush(self):
        """Read the events sent so far, so .errors is up to date."""
        self.cdp("Runtime.evaluate", expression="0")


def file_text(path):
    """A file's text, or base64 for a binary file (as a user could paste it)."""
    data = open(path, "rb").read()
    try:
        return data.decode()
    except UnicodeDecodeError:
        return base64.b64encode(data).decode()
