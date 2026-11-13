"use strict";

// Builds the sidebar (logo, tool links, local status) from the tool registry
// (/api/tools). Every page includes this script and an <aside id="sidebar">.
// Fires a "tools" event on document with the list, so a page (the home page)
// can reuse it.
(async () => {
  let tools = [];
  try {
    tools = await (await fetch("/api/tools")).json();
  } catch (err) {
    console.error("dvool: could not load tools", err);
  }

  const side = document.getElementById("sidebar");
  if (side) side.append(...sidebar(tools));
  document.dispatchEvent(new CustomEvent("tools", { detail: tools }));
})();

// Icons come from /icons.js, which every page loads before this script.
function sidebar(tools) {
  const here = location.pathname.split("/")[1] || "";

  const logo = document.createElement("a");
  logo.href = "/";
  logo.className = "logo";
  const mark = document.createElement("span");
  mark.className = "mark";
  mark.append(icon("logo", 20));
  const name = document.createElement("span");
  name.textContent = "dvool";
  logo.append(mark, name);

  const nav = document.createElement("nav");
  nav.setAttribute("aria-label", "Tools");
  const heading = document.createElement("span");
  heading.className = "nav-heading";
  heading.textContent = "Tools";
  nav.append(heading, link("/", "Home", "home", here === ""));
  for (const t of tools) {
    nav.append(link(`/${t.slug}/`, t.name, t.icon, t.slug === here));
  }

  const status = document.createElement("div");
  status.className = "local-status";
  const host = document.createElement("span");
  host.className = "mono";
  host.textContent = location.host;
  status.innerHTML = '<span><span class="dot" aria-hidden="true"></span>Running locally</span>';
  status.append(host);

  return [logo, nav, status];
}

// link builds one nav entry. Labels come from the registry and are set as
// text nodes; the icon name is only a lookup key into ICONS.
function link(href, label, iconName, active) {
  const a = document.createElement("a");
  a.href = href;
  if (active) a.className = "active";
  a.append(icon(iconName), document.createTextNode(label));
  return a;
}
