#!/usr/bin/env python3
"""Screenshot the cerxplorer UI with given input, via headless Chromium (CDP).

usage: dev/uishot.py OUT.png [--input FILE] [--password PW] [--width W]
                     [--height H] [--dark] [--full] [--url URL]

Needs `chromium-browser` and a running dvool (default: `dvool -addr
127.0.0.1:8099`). Pastes FILE into the input (binary files as base64),
clicks Decode, types PW + Enter, then saves a PNG and reports whether the
page scrolls sideways and any JavaScript errors (uncaught exceptions,
console.error, failed loads). Exit status 1 when there were errors.
Widths under 600 emulate a phone.
Stdlib only: a minimal WebSocket client for the DevTools protocol.
"""
import argparse, base64, json, os, socket, struct, subprocess, sys, tempfile, time, urllib.request

ap = argparse.ArgumentParser()
ap.add_argument("out")
ap.add_argument("--input")
ap.add_argument("--password", default="")
ap.add_argument("--width", type=int, default=1280)
ap.add_argument("--height", type=int, default=900)
ap.add_argument("--dark", action="store_true")
ap.add_argument("--full", action="store_true", help="whole page, not just the viewport")
ap.add_argument("--url", default="http://127.0.0.1:8099/cerxplorer/")
a = ap.parse_args()

port = 9333
prof = tempfile.mkdtemp(prefix="cdp-", dir=os.path.dirname(os.path.abspath(__file__)))
chrome = subprocess.Popen(["chromium-browser", "--headless", "--disable-gpu", "--no-sandbox",
                           f"--remote-debugging-port={port}", f"--user-data-dir={prof}", "about:blank"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
status = 2  # stays 2 if the run itself fails
try:
    for _ in range(100):
        try:
            tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{port}/json"))
            ws_url = next(t["webSocketDebuggerUrl"] for t in tabs if t["type"] == "page")
            break
        except Exception:
            time.sleep(0.1)
    else:
        sys.exit("chromium did not start")

    path = ws_url.split(str(port), 1)[1]
    s = socket.create_connection(("127.0.0.1", port))
    key = base64.b64encode(os.urandom(16)).decode()
    s.sendall((f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n"
               f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        buf += s.recv(4096)
    buf = buf.split(b"\r\n\r\n", 1)[1]

    def recv_exact(n):
        global buf
        while len(buf) < n:
            chunk = s.recv(1 << 20)
            if not chunk:
                raise EOFError
            buf += chunk
        out, buf = buf[:n], buf[n:]
        return out

    def recv_msg():
        data = b""
        while True:
            b0, b1 = recv_exact(2)
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", recv_exact(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", recv_exact(8))[0]
            data += recv_exact(n)
            if b0 & 0x80:
                return data

    msg_id = 0
    errors = []  # from events that arrive while waiting for replies

    def event(m):
        p = m.get("params", {})
        if m["method"] == "Runtime.exceptionThrown":
            d = p["exceptionDetails"]
            text = d.get("exception", {}).get("description") or d.get("text", "")
            errors.append(f"exception: {text.splitlines()[0] if text else '?'} ({d.get('url', '')}:{d.get('lineNumber', 0) + 1})")
        elif m["method"] == "Runtime.consoleAPICalled" and p.get("type") in ("error", "assert"):
            args = " ".join(str(a.get("value", a.get("description", ""))) for a in p.get("args", []))
            errors.append(f"console.{p['type']}: {args}")
        elif m["method"] == "Log.entryAdded" and p["entry"].get("level") == "error":
            e = p["entry"]
            errors.append(f"{e.get('source', 'log')}: {e.get('text', '')} {e.get('url', '')}".rstrip())

    def cdp(method, **params):
        global msg_id
        msg_id += 1
        payload = json.dumps({"id": msg_id, "method": method, "params": params}).encode()
        mask = os.urandom(4)
        hdr = bytes([0x81])
        n = len(payload)
        hdr += bytes([0x80 | n]) if n < 126 else (bytes([0x80 | 126]) + struct.pack(">H", n) if n < 65536
                                                  else bytes([0x80 | 127]) + struct.pack(">Q", n))
        s.sendall(hdr + mask + bytes(c ^ mask[i % 4] for i, c in enumerate(payload)))
        while True:
            m = json.loads(recv_msg())
            if "method" in m:
                event(m)
            elif m.get("id") == msg_id:
                if "error" in m:
                    raise RuntimeError(f"{method}: {m['error']}")
                return m.get("result", {})

    def js(expr):
        r = cdp("Runtime.evaluate", expression=expr, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in r:
            raise RuntimeError(r["exceptionDetails"])
        return r.get("result", {}).get("value")

    mobile = a.width < 600
    cdp("Emulation.setDeviceMetricsOverride", width=a.width, height=a.height, deviceScaleFactor=1, mobile=mobile)
    cdp("Emulation.setEmulatedMedia", features=[{"name": "prefers-color-scheme", "value": "dark" if a.dark else "light"}])
    cdp("Page.enable")
    cdp("Runtime.enable")
    cdp("Log.enable")
    cdp("Page.navigate", url=a.url)
    for _ in range(100):
        if js("document.readyState") == "complete":
            break
        time.sleep(0.1)

    if a.input:
        text = open(a.input, "rb").read()
        try:
            text = text.decode()
        except UnicodeDecodeError:
            text = base64.b64encode(text).decode()  # binary: paste as base64, as a user could
        # a field by id, or by class in the visible tab panel (cerxplorer tabs)
        find = "const q = (c) => document.getElementById(c) || document.querySelector('.panel:not([hidden]) .' + c);"
        js(f"(() => {{ {find} q('chain').value = {json.dumps(text)}; q('decode').click(); }})()")
        time.sleep(0.8)
        if a.password:
            js(f"""(() => {{ {find} const p = q('password'); p.value = {json.dumps(a.password)};
                p.dispatchEvent(new KeyboardEvent('keydown', {{key: 'Enter', bubbles: true}})); }})()""")
            time.sleep(0.8)

    params = {"format": "png"}
    if a.full:
        m = cdp("Page.getLayoutMetrics")["cssContentSize"]
        params.update(captureBeyondViewport=True,
                      clip={"x": 0, "y": 0, "width": a.width, "height": m["height"], "scale": 1})
    shot = cdp("Page.captureScreenshot", **params)
    open(a.out, "wb").write(base64.b64decode(shot["data"]))
    width = js("[document.documentElement.scrollWidth, window.innerWidth]")
    print(f"wrote {a.out}; page width {width[0]} / viewport {width[1]}"
          + (" (HORIZONTAL SCROLL)" if width[0] > width[1] else ""))
    cdp("Runtime.evaluate", expression="0")  # events sent before this reply are read by now
    for e in errors:
        print("JS ERROR " + e)
    status = 1 if errors else 0
finally:
    chrome.terminate()
    chrome.wait()
    subprocess.run(["rm", "-rf", prof])
sys.exit(status)
