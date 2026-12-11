"use strict";

// Shared tab bar (cerxplorer, sslxplorer, secreator). Each tab is a clone of the page's
// <template> with its own fields and results. A tab starts as tabN (N counts
// up, never reused); the page may name it after what it shows (autoName),
// with " (2)", " (3)" … when another tab already has that name. A name set by
// double-click or F2 stays (manual). Delete or × closes a tab, not the last.
// Tabs live in memory only. Needs /icons.js and el() from /certview.js.

// makeTabs runs the tab bar: bar holds the tab buttons and the + button,
// panels gets one clone of template per tab, and setup(tab, q) wires a new
// tab's panel (q("cls") finds an element of the panel by class).
function makeTabs({ bar, addButton, panels, template, setup }) {
  const tabs = [];
  let active = null;
  let count = 0;

  // newTab builds a tab and its panel and returns it.
  function newTab() {
    const n = ++count;
    const panel = template.content.firstElementChild.cloneNode(true);
    const q = (cls) => panel.querySelector("." + cls);
    // Labels point at their own tab's fields.
    panel.querySelectorAll("label[data-for]").forEach((l) => {
      const field = q(l.dataset.for);
      field.id = `${l.dataset.for}-${n}`;
      l.htmlFor = field.id;
    });

    // A div, not a <button>: the rename field cannot sit inside a button.
    const button = el("div", { class: "tab", role: "tab", tabindex: "0", id: `tab-${n}` });
    const label = el("span", { class: "tab-name" });
    const close = el("span", { class: "tab-close", role: "button", title: "Close tab", "aria-label": "Close tab" });
    close.append(icon("clear", 12));
    button.append(label, close);
    panel.id = `panel-${n}`;
    button.setAttribute("aria-controls", panel.id);
    panel.setAttribute("aria-labelledby", button.id);

    // seq numbers the tab's requests: only the reply to the latest is shown.
    const tab = { defaultName: "tab" + n, name: "", manual: false, button, label, panel, seq: 0 };
    setName(tab, tab.defaultName);

    button.addEventListener("click", (e) => {
      if (e.target.closest(".tab-close")) closeTab(tab);
      else select(tab);
    });
    button.addEventListener("keydown", (e) => {
      if (e.target !== button) return;
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        select(tab);
      }
      if (e.key === "F2") rename(tab);
      if (e.key === "Delete") closeTab(tab);
    });
    button.addEventListener("dblclick", (e) => {
      if (!e.target.closest(".tab-close")) rename(tab);
    });
    setup(tab, q);

    tabs.push(tab);
    bar.insertBefore(button, addButton);
    panels.append(panel);
    updateClose();
    return tab;
  }

  // select shows a tab and hides the others.
  function select(tab) {
    active = tab;
    tabs.forEach((t) => {
      const on = t === tab;
      t.button.classList.toggle("active", on);
      t.button.setAttribute("aria-selected", on);
      t.panel.hidden = !on;
    });
    tab.button.scrollIntoView({ block: "nearest", inline: "nearest" });
  }

  // closeTab drops a tab and its input; the neighbour becomes active.
  function closeTab(tab) {
    if (tabs.length < 2) return;
    const i = tabs.indexOf(tab);
    tabs.splice(i, 1);
    tab.seq++; // a reply still on its way is no longer wanted
    tab.button.remove();
    tab.panel.remove();
    if (active === tab) select(tabs[Math.min(i, tabs.length - 1)]);
    updateClose();
  }

  // The last tab cannot be closed: its close button hides.
  function updateClose() {
    tabs.forEach((t) => (t.button.querySelector(".tab-close").hidden = tabs.length < 2));
  }

  // setName names a tab; the active one is kept fully in view, as a longer
  // name can push it past the edge of the tab bar.
  function setName(tab, name) {
    tab.name = name;
    tab.label.textContent = name;
    tab.button.title = name + " (double-click or F2 to rename)";
    if (tab === active) tab.button.scrollIntoView({ block: "nearest", inline: "nearest" });
  }

  // autoName names a tab after what it shows (base), made unique with
  // " (2)", " (3)" … A manual name or an empty base keeps the name.
  function autoName(tab, base) {
    if (tab.manual || !base) return;
    const taken = new Set(tabs.filter((t) => t !== tab).map((t) => t.name));
    let name = base;
    for (let i = 2; taken.has(name); i++) name = `${base} (${i})`;
    setName(tab, name);
  }

  // resetName gives an automatic name back (Clear); a manual one stays.
  function resetName(tab) {
    if (!tab.manual) setName(tab, tab.defaultName);
  }

  // rename edits the name in place: Enter or leaving the field keeps it,
  // Escape cancels. An empty name goes back to tabN, and the page may name
  // the tab automatically again.
  function rename(tab) {
    const input = el("input", { class: "tab-edit", type: "text", spellcheck: "false", "aria-label": "Tab name" });
    input.value = tab.name;
    tab.label.replaceWith(input);
    input.focus();
    input.select();
    let done = false;
    const finish = (keep) => {
      if (done) return;
      done = true;
      input.replaceWith(tab.label);
      tab.button.focus();
      const name = input.value.trim();
      if (!keep || name === tab.name) return;
      if (name) {
        tab.manual = true;
        setName(tab, name);
      } else {
        tab.manual = false;
        setName(tab, tab.defaultName);
      }
    };
    input.addEventListener("keydown", (e) => {
      e.stopPropagation();
      if (e.key === "Enter") finish(true);
      if (e.key === "Escape") finish(false);
    });
    input.addEventListener("blur", () => finish(true));
    // Keys and clicks in the field do not reach the tab button.
    input.addEventListener("click", (e) => e.stopPropagation());
    input.addEventListener("dblclick", (e) => e.stopPropagation());
  }

  addButton.addEventListener("click", () => select(newTab()));

  return {
    tabs,
    newTab,
    select,
    setName,
    autoName,
    resetName,
    get active() {
      return active;
    },
  };
}
