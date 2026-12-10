"use strict";

// Certificate rendering shared by the tools that show certificates
// (cerxplorer, sslxplorer): the chain table, one card per certificate, badges
// and the DOM helper el. Classic script: its functions are globals for the
// page's app.js, which loads after it (and after /icons.js).
//
// Certificate contents are untrusted input: everything is set with
// textContent (el), never innerHTML.

// STATUS_ICON maps a status class to its icon. Icons sit next to the text,
// never instead of it.
const STATUS_ICON = { ok: "ok", warn: "warn", error: "error" };

// badge builds a coloured status pill with an icon.
function badge(status, text, iconName = STATUS_ICON[status]) {
  const b = el("span", { class: "badge " + status });
  if (iconName) b.append(icon(iconName, 13));
  b.append(document.createTextNode(text));
  return b;
}

// heading builds an <h2> with an icon in front.
function heading(iconName, text) {
  const h = el("h2");
  h.append(icon(iconName, 17), document.createTextNode(text));
  return h;
}

// LINK_CLASS colours a chain link by its status: ok green, warn (the chain
// stops before its root, issuer not in the input) yellow, error red — the
// same as the command line.
const LINK_CLASS = { ok: "link-ok", warn: "link-warn", error: "link-bad" };
const linkClass = (c) => LINK_CLASS[c.linkStatus] || "link-bad";

// linkContent builds the chain-link text with a link / broken-link icon.
function linkContent(c) {
  const s = el("span", { class: "line with-icon" });
  s.append(icon(c.linkOk ? "link" : "link-off", 14), document.createTextNode(c.link));
  return s;
}

// summarySection is the chain table, one row per certificate; order says
// whose order the rows are in.
function summarySection(certs, order = "in input order") {
  const section = el("section");
  section.append(el("h2", {}, `Chain (${certs.length} certificate${certs.length === 1 ? "" : "s"}, ${order})`));

  const table = el("table", { class: "summary" });
  const thead = el("thead");
  const hrow = el("tr");
  const fromSecret = certs.some((c) => c.source);
  const cols = ["#", "Type", "Common name", "Public key", "Not after", "Status", "Chain"];
  if (fromSecret) cols.splice(1, 0, "Source");
  cols.forEach((h) => hrow.append(el("th", {}, h)));
  thead.append(hrow);
  table.append(thead);

  const tbody = el("tbody");
  certs.forEach((c) => {
    const tr = el("tr");
    tr.append(el("td", { class: "nowrap" }, String(c.index)));
    if (fromSecret) tr.append(el("td", { class: "mono nowrap" }, c.source || ""));
    tr.append(el("td", {}, c.position));
    tr.append(el("td", {}, c.commonName));
    tr.append(el("td", {}, c.keyInfo));
    // The date is enough here (the card has the time); hover shows it all.
    tr.append(el("td", { class: "nowrap", title: c.notAfter }, c.notAfter.slice(0, 10)));

    const status = el("td", { class: "nowrap" });
    status.append(certBadge(c));
    tr.append(status);

    const link = el("td", { class: linkClass(c) });
    link.append(linkContent(c));
    tr.append(link);
    tbody.append(tr);
  });
  table.append(tbody);

  const wrap = el("div", { class: "table-wrap" });
  wrap.append(table);
  section.append(wrap);
  return section;
}

// secretSection shows which Kubernetes Secret the input was and what was

function statusLabel(c) {
  if (c.status === "error") return c.validity.startsWith("EXPIRED") ? "Expired" : "Not yet valid";
  if (c.status === "warn") return "Expiring soon";
  return "Valid";
}

// certBadge is the validity pill; "expiring soon" gets a clock.
function certBadge(c) {
  return badge(c.status, statusLabel(c), c.status === "warn" ? "clock" : undefined);
}

function certCard(c) {
  const card = el("article", { class: "cert" });

  const head = el("header");
  head.append(el("span", { class: "num" }, "#" + c.index));
  head.append(el("span", { class: "cn" }, c.commonName));
  head.append(el("span", { class: "badge plain" }, c.position));
  if (c.source) head.append(el("span", { class: "badge plain mono" }, c.source));
  head.append(certBadge(c));
  card.append(head);

  const table = el("table", { class: "detail" });
  const tbody = el("tbody");
  c.fields.forEach((f) => {
    const tr = el("tr");
    tr.append(el("th", {}, f.label));

    const td = el("td", { class: [f.mono ? "mono" : "", f.status || ""].filter(Boolean).join(" ") });
    f.values.forEach((v) => td.append(el("span", { class: "line" }, v)));
    tr.append(td);
    tbody.append(tr);
  });

  // The chain relationship is a property of the input, not of the
  // certificate, so it is shown last rather than mixed in with the fields.
  const linkRow = el("tr");
  linkRow.append(el("th", {}, "Position in this chain"));
  const linkTd = el("td", { class: linkClass(c) });
  linkTd.append(linkContent(c));
  linkRow.append(linkTd);
  tbody.append(linkRow);

  table.append(tbody);
  card.append(table);

  const details = el("details", { class: "pem" });
  const summary = el("summary");
  summary.append(icon("chevron", 14), document.createTextNode("PEM"));
  const pre = el("pre", {}, c.pem);
  details.append(summary, copyButton(pre), pre);
  card.append(details);

  return card;
}

// copyButton copies the text of a <pre> to the clipboard. If the browser
// refuses, it selects the text so Ctrl+C works.
function copyButton(pre) {
  const btn = el("button", { class: "ghost small", type: "button" });
  const label = document.createTextNode("Copy");
  btn.append(icon("copy", 13), label);
  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(pre.textContent);
      label.textContent = "Copied";
    } catch {
      getSelection().selectAllChildren(pre);
      label.textContent = "Press Ctrl+C";
    }
    setTimeout(() => (label.textContent = "Copy"), 1500);
  });
  return btn;
}

// visibleText (a JSON.parse reviver) replaces invisible format characters in
// every string of the reply with "?", as the CLI's clean does: a bidi
// override (U+202E) in a certificate name would otherwise reorder the text
// around it ("evil\u202Eexe.doc" shows as "evilcod.exe"), and zero-width
// characters would hide.
function visibleText(key, value) {
  return typeof value === "string" ? value.replace(/\p{Cf}/gu, "?") : value;
}

// el builds nodes with textContent only — certificate contents are untrusted
// input and must never be parsed as HTML.
function el(tag, attrs = {}, text) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v) node.setAttribute(k, v);
  }
  if (text !== undefined) node.textContent = text;
  return node;
}
