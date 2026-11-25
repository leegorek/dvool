"use strict";

// Adds a "Help" button next to the page title of a tool page, and a panel
// under the title that shows the tool's brief help. The text comes from the
// tool's README (GET /api/<slug>/help, Markdown), so it is written in one
// place. A tool page only has to include this script after /icons.js.
(() => {
  const slug = location.pathname.split("/")[1];
  const title = document.querySelector("main h1");
  if (!slug || !title) return;

  const stateKey = "dvool.help." + slug;

  const button = document.createElement("button");
  button.className = "ghost small";
  button.append(icon("help", 14), document.createTextNode("Help"));
  button.setAttribute("aria-expanded", "false");
  button.setAttribute("aria-controls", "help-panel");

  // Title and button share one row.
  const head = document.createElement("div");
  head.className = "page-head";
  title.replaceWith(head);
  head.append(title, button);

  const panel = document.createElement("section");
  panel.id = "help-panel";
  panel.className = "help-panel";
  panel.hidden = true;
  // Under the page description if there is one, else under the title.
  const sub = head.nextElementSibling;
  (sub && sub.classList.contains("sub") ? sub : head).after(panel);

  let loaded = false;

  async function setOpen(open) {
    panel.hidden = !open;
    button.setAttribute("aria-expanded", String(open));
    remember(open);
    if (!open || loaded) return;
    loaded = true;
    try {
      const res = await fetch(`/api/${slug}/help`);
      if (!res.ok) throw new Error(res.statusText);
      panel.replaceChildren(...renderMarkdown(await res.text()));
    } catch (err) {
      loaded = false;
      panel.textContent = "Could not load the help: " + err.message;
    }
  }

  button.addEventListener("click", () => setOpen(panel.hidden));
  if (remembered()) setOpen(true);

  // The open/closed state is a per-browser convenience; the page works
  // without storage.
  function remember(open) {
    try {
      localStorage.setItem(stateKey, open ? "1" : "");
    } catch {}
  }
  function remembered() {
    try {
      return localStorage.getItem(stateKey) === "1";
    } catch {
      return false;
    }
  }
})();

// renderMarkdown turns the simple Markdown used in the brief README sections
// into DOM nodes: "## " / "### " headings, paragraphs, "- " lists (with
// indented continuation lines) and ``` code blocks; inline `code` and
// **bold**. All text is set as text nodes, never as HTML.
function renderMarkdown(md) {
  const out = [];
  let para = null; // lines of the paragraph being collected
  let list = null; // <ul> being filled
  let item = null; // lines of the list item being collected
  let code = null; // lines of the code block being collected

  const el = (tag, text) => {
    const e = document.createElement(tag);
    if (text !== undefined) e.append(...inline(text));
    return e;
  };
  const flushItem = () => {
    if (item) list.append(el("li", item.join(" ")));
    item = null;
  };
  const flush = () => {
    if (para) out.push(el("p", para.join(" ")));
    flushItem();
    if (list) out.push(list);
    para = list = null;
  };

  for (const line of md.split("\n")) {
    if (line.startsWith("```")) {
      if (code) {
        const pre = document.createElement("pre");
        pre.textContent = code.join("\n");
        out.push(pre);
        code = null;
      } else {
        flush();
        code = [];
      }
    } else if (code) {
      code.push(line);
    } else if (line.trim() === "") {
      flush();
    } else if (line.startsWith("### ")) {
      flush();
      out.push(el("h3", line.slice(4)));
    } else if (line.startsWith("## ")) {
      flush();
      out.push(el("h2", line.slice(3)));
    } else if (line.startsWith("- ")) {
      if (para) flush();
      flushItem();
      list ??= document.createElement("ul");
      item = [line.slice(2)];
    } else if (item) {
      item.push(line.trim());
    } else {
      (para ??= []).push(line.trim());
    }
  }
  flush();
  return out;
}

// inline splits text into text nodes, <code> and <strong> elements.
function inline(text) {
  return text.split(/(`[^`]+`|\*\*[^*]+\*\*)/).filter(Boolean).map((part) => {
    if (part.length > 2 && part.startsWith("`") && part.endsWith("`")) {
      const c = document.createElement("code");
      c.textContent = part.slice(1, -1);
      return c;
    }
    if (part.length > 4 && part.startsWith("**") && part.endsWith("**")) {
      const b = document.createElement("strong");
      b.textContent = part.slice(2, -2);
      return b;
    }
    return document.createTextNode(part);
  });
}
