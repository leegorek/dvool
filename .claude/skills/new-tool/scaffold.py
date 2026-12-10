#!/usr/bin/env python3
"""Scaffold a new dvool tool from templates/ (see SKILL.md).

    python3 -I .claude/skills/new-tool/scaffold.py NAME "TITLE" "DESCRIPTION" [ICON]

NAME         slug: lowercase letters and digits, e.g. "jwtxplorer"
TITLE        short title for README and AGENTS.md, e.g. "JWT decoder"
DESCRIPTION  one sentence for the home page card, the page and the README intro
ICON         name in web/icons.js (default: the generic "tool" icon)

Creates tools/NAME/, web/NAME/ and demo/NAME/ from the templates, adds the
tool to main.go (import + registry entry) and to the Tools list in AGENTS.md,
then runs gofmt on main.go. Refuses to overwrite anything. Run it from the
repository root.
"""

import html
import json
import os
import re
import subprocess
import sys

ROOT = os.getcwd()
TEMPLATES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")
TARGETS = {"tool": "tools/{name}", "web": "web/{name}", "demo": "demo/{name}"}


def fail(msg):
    sys.exit("scaffold: " + msg)


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


def write(path, text):
    with open(os.path.join(ROOT, path), "w", encoding="utf-8") as f:
        f.write(text)


def check_args(argv):
    if len(argv) not in (4, 5):
        fail('usage: scaffold.py NAME "TITLE" "DESCRIPTION" [ICON]')
    name, title, desc = argv[1], argv[2].strip(), argv[3].strip()
    icon = argv[4].strip() if len(argv) == 5 else ""
    if not re.fullmatch(r"[a-z][a-z0-9]{1,30}", name):
        fail(f"name {name!r}: lowercase letters and digits, starting with a letter")
    for label, v in (("title", title), ("description", desc), ("icon", icon)):
        if "\n" in v or "\r" in v:
            fail(f"{label} must be one line")
    if not title or not desc:
        fail("title and description must not be empty")
    if not os.path.isfile(os.path.join(ROOT, "main.go")):
        fail("run from the repository root (no main.go here)")
    if re.search(rf'Slug:\s*"{name}"', read("main.go")):
        fail(f"{name} is already in the registry in main.go")
    for t in TARGETS.values():
        if os.path.exists(os.path.join(ROOT, t.format(name=name))):
            fail(f"{t.format(name=name)} exists already")
    return name, title, desc, icon


def copy_templates(name, title, desc):
    subs = {
        "__DESC_HTML__": html.escape(desc, quote=False),
        "__NAME__": name,
        "__TITLE__": title,
        "__DESC__": desc,
    }

    def fill(s):
        for k, v in subs.items():
            s = s.replace(k, v)
        return s

    made = []
    for src, dst in TARGETS.items():
        base = os.path.join(TEMPLATES, src)
        for dirpath, _, files in os.walk(base):
            for f in sorted(files):
                if not f.endswith(".tmpl"):
                    continue
                rel = os.path.relpath(os.path.join(dirpath, f), base)
                out = os.path.join(dst.format(name=name), fill(rel[: -len(".tmpl")]))
                os.makedirs(os.path.join(ROOT, os.path.dirname(out)), exist_ok=True)
                write(out, fill(read(os.path.join(dirpath, f))))
                if out.endswith(".sh"):
                    os.chmod(os.path.join(ROOT, out), 0o755)
                made.append(out)
    return made


def register(name, desc, icon):
    src = read("main.go").splitlines(keepends=True)
    imp = f'\t"github.com/leegorek/dvool/tools/{name}"\n'
    tool_imports = [i for i, l in enumerate(src) if l.startswith('\t"github.com/leegorek/dvool/tools/')]
    if not tool_imports:
        fail("main.go: no tool imports found")
    at = next((i for i in tool_imports if src[i] > imp), tool_imports[-1] + 1)
    src.insert(at, imp)

    start = next((i for i, l in enumerate(src) if l.startswith("var tools = []Tool{")), None)
    if start is None:
        fail("main.go: no `var tools = []Tool{`")
    end = next(i for i in range(start, len(src)) if src[i] == "}\n")
    entry = [
        "\t{\n",
        f'\t\tName: "{name}",\n',
        f'\t\tSlug: "{name}",\n',
        f"\t\tDescription: {json.dumps(desc, ensure_ascii=False)},\n",
    ]
    if icon:
        entry.append(f'\t\tIcon: "{icon}",\n')
    entry += [
        f"\t\tRegister: {name}.Register,\n",
        f"\t\tReadme: {name}.Readme,\n",
        f"\t\tRun: {name}.Run,\n",
        "\t},\n",
    ]
    src[end:end] = entry
    write("main.go", "".join(src))
    subprocess.run(["gofmt", "-w", "main.go"], cwd=ROOT, check=True)


def list_in_agents(name, title):
    lines = read("AGENTS.md").splitlines(keepends=True)
    start = next((i for i, l in enumerate(lines) if l.strip() == "## Tools"), None)
    if start is None:
        print("scaffold: AGENTS.md has no '## Tools' section; add the tool there by hand")
        return
    i = start + 1
    last = None
    while i < len(lines) and not lines[i].startswith("## "):
        if lines[i].startswith("- "):
            last = i
        i += 1
    at = (last if last is not None else start) + 1
    lines.insert(at, f"- {name} - {title}; state and rules in `tools/{name}/AGENTS.md`\n")
    write("AGENTS.md", "".join(lines))


def main(argv):
    name, title, desc, icon = check_args(argv)
    made = copy_templates(name, title, desc)
    register(name, desc, icon)
    list_in_agents(name, title)
    print("created:")
    for m in made:
        print("  " + m)
    print("changed:\n  main.go (import + registry)\n  AGENTS.md (Tools)")
    if icon and not re.search(rf'^\s*"?{re.escape(icon)}"?\s*:', read("web/icons.js"), re.M):
        print(f'note: icon "{icon}" is not in web/icons.js yet; add it there')
    print("next: make check && dev/uicheck.sh " + name + "  (as two commands), then replace every SCAFFOLD note")


if __name__ == "__main__":
    main(sys.argv)
