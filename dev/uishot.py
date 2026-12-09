#!/usr/bin/env python3
"""Screenshot the cerxplorer UI with given input, via headless Chromium (CDP).

usage: dev/uishot.py OUT.png [--input FILE] [--password PW] [--width W]
                     [--height H] [--dark] [--full] [--url URL]

Needs `chromium-browser` and a running dvool (default: `dvool -addr
127.0.0.1:8099`). Pastes FILE into the input (binary files as base64),
clicks Decode, types PW + Enter, then saves a PNG and reports whether the
page scrolls sideways and any JavaScript errors (uncaught exceptions,
console.error, failed loads). Exit status 1 when there were errors.
Widths under 600 emulate a phone. Browser driver: dev/cdp.py.
"""
import argparse, json, sys, time

from cdp import Browser, file_text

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

status = 2  # stays 2 if the run itself fails
b = Browser(a.width, a.height, a.dark)
try:
    b.open(a.url)
    if a.input:
        text = file_text(a.input)
        # a field by id, or by class in the visible tab panel (cerxplorer tabs)
        find = "const q = (c) => document.getElementById(c) || document.querySelector('.panel:not([hidden]) .' + c);"
        b.js(f"(() => {{ {find} q('chain').value = {json.dumps(text)}; q('decode').click(); }})()")
        time.sleep(0.8)
        if a.password:
            b.js(f"""(() => {{ {find} const p = q('password'); p.value = {json.dumps(a.password)};
                p.dispatchEvent(new KeyboardEvent('keydown', {{key: 'Enter', bubbles: true}})); }})()""")
            time.sleep(0.8)

    b.screenshot(a.out, a.full)
    width = b.page_width()
    print(f"wrote {a.out}; page width {width[0]} / viewport {width[1]}"
          + (" (HORIZONTAL SCROLL)" if width[0] > width[1] else ""))
    b.flush()
    for e in b.errors:
        print("JS ERROR " + e)
    status = 1 if b.errors else 0
finally:
    b.close()
sys.exit(status)
