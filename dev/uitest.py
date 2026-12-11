#!/usr/bin/env python3
"""Run UI scenarios against a running dvool, via headless Chromium (CDP).

usage: dev/uitest.py [--base URL] [--width W] [--height H] [--dark]
                     [--shots DIR] SCENARIO.json...

Needs `chromium-browser` and a running dvool (default base
http://127.0.0.1:8099; dev/uicheck.sh starts one and runs the tool's
scenarios). Each scenario opens its page fresh, runs its steps with real
mouse and keyboard input, and stops at the first failing step. After the
steps it fails on sideways page scroll and on JavaScript errors. Prints one
PASS / FAIL line per scenario; exit status 1 when any failed.

A scenario file (tools/<name>/uitest/*.json):

  {"page": "/cerxplorer/", "steps": [STEP, ...]}

Steps (one action each; "note" is printed on failure; paths are relative
to the repository root):

  {"click": SEL}                 mouse click on the first visible match
  {"dblclick": SEL}              double-click
  {"focus": SEL}                 focus without clicking
  {"type": TEXT}                 type into the focused element
  {"type": TEXT, "into": SEL}    click SEL, empty it, type
  {"file": PATH, "into": SEL}    the same with a file's text (binary: base64)
  {"upload": PATH, "into": SEL}  pick PATH (or a list of paths, for a
                                 multiple input) in the file input SEL (may be
                                 hidden), as the file dialog would
  {"key": NAME, "mods": [...]}   key press on the focused element; NAME
                                 from dev/cdp.py KEYS, mods ctrl/shift/alt/meta
  {"expect": SEL, ...}           retried for up to 3 s until all hold:
      "count": N                 N visible matches
      "text": T                  first visible match's text is T (trimmed)
      "contains": T              ... contains T
      "texts": [T, ...]          texts of all visible matches, in order
      "value": T                 first visible match's value (inputs)
      "focused": true            first visible match has the focus
      "inview": true             ... is wholly inside its scrolling parents
                                 and the window (not scrolled out of view)
  {"screenshot": NAME}           DIR/<scenario>-NAME-<width>.png
  {"screenshot": NAME, "height": H}  with the window H pixels tall from then on (README images)
  {"follow": SEL}                load the link SEL's href in this page (a link
                                 that opens a new tab is followed here)
  {"sleep": MS}                  pause (prefer expect, which waits)
"""
import argparse, json, os, sys, time

from cdp import FIND, Browser, file_text

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# JS: what an expect step looks at, for the first visible match of a selector.
STATE = """(sel) => { const all = [...document.querySelectorAll(sel)]
  .filter((e) => e.getClientRects().length && getComputedStyle(e).visibility !== 'hidden');
  const t = (e) => e.textContent.replace(/\\s+/g, ' ').trim();
  const inview = (e) => { const r = e.getBoundingClientRect();
    const inside = (b) => r.left >= b.left - 1 && r.right <= b.right + 1 && r.top >= b.top - 1 && r.bottom <= b.bottom + 1;
    for (let p = e.parentElement; p; p = p.parentElement) {
      const o = getComputedStyle(p); if (/(auto|scroll|hidden)/.test(o.overflowX + o.overflowY) && !inside(p.getBoundingClientRect())) return false; }
    return inside({left: 0, top: 0, right: innerWidth, bottom: innerHeight}); };
  return {count: all.length, texts: all.map(t), value: all.length ? all[0].value ?? null : null,
          focused: all.length > 0 && all[0] === document.activeElement,
          inview: all.length > 0 && inview(all[0])}; }"""


def check(want, got):
    """Differences between an expect step and the page state, as text."""
    bad = []
    first = got["texts"][0] if got["texts"] else None
    if "count" in want and got["count"] != want["count"]:
        bad.append(f"count {got['count']}, want {want['count']}")
    if "text" in want and first != want["text"]:
        bad.append(f"text {first!r}, want {want['text']!r}")
    if "contains" in want and (first is None or want["contains"] not in first):
        bad.append(f"text {first!r} lacks {want['contains']!r}")
    if "texts" in want and got["texts"] != want["texts"]:
        bad.append(f"texts {got['texts']}, want {want['texts']}")
    if "value" in want and got["value"] != want["value"]:
        bad.append(f"value {got['value']!r}, want {want['value']!r}")
    if "focused" in want and got["focused"] != want["focused"]:
        bad.append(f"focused {got['focused']}, want {want['focused']}")
    if "inview" in want and got["inview"] != want["inview"]:
        bad.append(f"inview {got['inview']}, want {want['inview']}")
    return "; ".join(bad)


def step(b, s, name, shots):
    """Run one step; raise AssertionError when it fails."""
    if "click" in s:
        b.click(s["click"])
    elif "dblclick" in s:
        b.click(s["dblclick"], count=2)
    elif "focus" in s:
        b.focus(s["focus"])
    elif "type" in s or "file" in s:
        if "into" in s:
            b.click(s["into"])
            b.js(f"(() => {{ const e = ({FIND})({json.dumps(s['into'])}); e.value = ''; }})()")
        b.type(s["type"] if "type" in s else file_text(os.path.join(ROOT, s["file"])))
    elif "upload" in s:
        up = s["upload"] if isinstance(s["upload"], list) else [s["upload"]]
        b.upload(s["into"], [os.path.join(ROOT, p) for p in up])
    elif "key" in s:
        b.key(s["key"], s.get("mods", []))
    elif "expect" in s:
        deadline = time.time() + 3
        while True:
            bad = check(s, b.js(f"({STATE})({json.dumps(s['expect'])})"))
            if not bad:
                return
            if time.time() > deadline:
                raise AssertionError(f"{s['expect']}: {bad}")
            time.sleep(0.1)
    elif "screenshot" in s:
        os.makedirs(shots, exist_ok=True)
        b.screenshot(os.path.join(shots, f"{name}-{s['screenshot']}-{b.width}.png"), height=s.get("height"))
    elif "follow" in s:
        href = b.js(f"(() => {{ const e = ({FIND})({json.dumps(s['follow'])}); return e ? e.href : null; }})()")
        if not href:
            raise AssertionError(f"{s['follow']}: no visible link")
        b.open(href)
    elif "sleep" in s:
        time.sleep(s["sleep"] / 1000)
    else:
        raise ValueError(f"unknown step {s}")


def run(b, path, base, shots):
    """Run one scenario file; return None when it passed, else the reason."""
    name = os.path.splitext(os.path.basename(path))[0]
    sc = json.load(open(path))
    b.errors.clear()
    b.open(base.rstrip("/") + sc["page"])
    for i, s in enumerate(sc["steps"], 1):
        try:
            step(b, s, name, shots)
        except (AssertionError, RuntimeError, ValueError, OSError) as e:
            note = f" ({s['note']})" if "note" in s else ""
            return f"step {i}{note} {json.dumps(s, ensure_ascii=False)[:120]}: {e}"
    width, view = b.page_width()
    if width > view:
        return f"page scrolls sideways: width {width} / viewport {view}"
    b.flush()
    if b.errors:
        return "JS errors: " + " | ".join(b.errors)
    return None


def main():
    ap = argparse.ArgumentParser(description="Run UI scenarios (see the module doc).")
    ap.add_argument("scenarios", nargs="+")
    ap.add_argument("--base", default="http://127.0.0.1:8099")
    ap.add_argument("--width", type=int, default=1280)
    ap.add_argument("--height", type=int, default=900)
    ap.add_argument("--dark", action="store_true")
    ap.add_argument("--shots", default=os.path.join(ROOT, "screenshot"))
    a = ap.parse_args()

    b = Browser(a.width, a.height, a.dark)
    failed = 0
    try:
        for path in a.scenarios:
            reason = run(b, path, a.base, a.shots)
            name = os.path.relpath(path, ROOT)
            print(f"PASS {name}" if reason is None else f"FAIL {name}: {reason}")
            failed += reason is not None
    finally:
        b.close()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
