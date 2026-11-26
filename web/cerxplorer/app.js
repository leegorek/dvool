"use strict";

const $ = (id) => document.getElementById(id);
const results = $("results");
const errorBox = $("error");
const chain = $("chain");
const detected = $("detected");
const password = $("password");
const passwordRow = $("password-row");

// Button and drop-hint icons (from /icons.js).
$("decode").prepend(icon("run", 15));
$("clear").prepend(icon("clear", 15));
$("open").prepend(icon("folder", 15));
$("drop-hint").prepend(icon("drop", 22));

$("decode").addEventListener("click", () => parse(chain.value));

$("clear").addEventListener("click", () => {
  seq++; // a reply still on its way is no longer wanted
  busy(false);
  chain.value = "";
  password.value = "";
  passwordRow.hidden = true;
  render([]);
  showError("");
  showDetected("");
});

// Files: "Open file…" or drop onto the box. Text files (PEM, base64)
// go in as they are; binary ones (DER, .p7b) are base64-encoded first, so
// the same autodetection handles them.
const fileInput = $("file");
$("open").addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", () => {
  if (fileInput.files[0]) loadFile(fileInput.files[0]);
  fileInput.value = "";
});
// While a file is dragged over the box, a "Drop file to decode" hint shows.
const dropWrap = $("drop-wrap");
const dragging = (on) => dropWrap.classList.toggle("dragging", on);
chain.addEventListener("dragover", (e) => {
  e.preventDefault();
  dragging(e.dataTransfer.types.includes("Files"));
});
chain.addEventListener("dragleave", () => dragging(false));
chain.addEventListener("drop", (e) => {
  e.preventDefault();
  dragging(false);
  if (e.dataTransfer.files[0]) loadFile(e.dataTransfer.files[0]);
});

const MAX_FILE = 4 << 20; // same as the server's input limit (maxInput)

// binaryText is the base64 text of the last binary file loaded, so the
// backend can label it "binary file" as long as the box still holds it.
let binaryText = null;

async function loadFile(file) {
  if (file.size > MAX_FILE) {
    // The old results would look like this file's: drop them (and any reply
    // still on its way). The box keeps its text, so Decode brings them back.
    seq++;
    busy(false);
    showError(`${file.name} is too large (${file.size} bytes) — a certificate chain is a few KB.`);
    showDetected("");
    passwordRow.hidden = true;
    password.value = "";
    render([]);
    return;
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  const text = decodeText(bytes);
  const binary = text === null;
  chain.value = binary ? toBase64(bytes) : text;
  binaryText = binary ? chain.value : null;
  parse(chain.value);
}

// decodeText returns the file as text, or null for a binary file: text is
// valid UTF-8 (any language, a leading byte order mark dropped) without
// control characters other than tab and line breaks — like isText in Go.
function decodeText(bytes) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
  return /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(text) ? null : text;
}
function toBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

// Enter in the password box decodes again with the password.
password.addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    parse(chain.value);
  }
});

// Ctrl/Cmd+Enter decodes.
chain.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
    e.preventDefault();
    parse(chain.value);
  }
});

// seq numbers the requests: only the reply to the latest one is shown, so
// a slow keystore decode cannot overwrite a newer result.
let seq = 0;

// busy marks a decode in progress: "Decoding…" in the Detected pill and the
// old results dimmed. It shows only after a short delay, so quick decodes
// do not flicker.
function busy(on) {
  if (on) showDetected("Decoding…");
  results.classList.toggle("stale", on);
}

// parse sends the input without a format, so the backend autodetects it.
async function parse(input) {
  const mine = ++seq;
  busy(false);
  if (!input.trim()) {
    showError("Nothing to decode — paste a certificate chain first.");
    showDetected("");
    render([]);
    return;
  }
  const slow = setTimeout(() => mine === seq && busy(true), 300);
  try {
    const res = await fetch("/api/cerxplorer/parse", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ input, binary: input === binaryText, password: password.value || undefined }),
    });
    const isJSON = (res.headers.get("Content-Type") || "").startsWith("application/json");
    const body = isJSON ? JSON.parse(await res.text(), visibleText) : (await res.text()).trim();
    if (mine !== seq) return;
    busy(false);
    // The API always answers JSON; anything else is the server refusing the
    // request (e.g. guard.go's plain-text 403), so show its own words.
    if (!isJSON) {
      showError(`Server answered HTTP ${res.status}` + (body ? ": " + body : ""));
      showDetected("");
      render([]);
      return;
    }
    const data = body;
    showDetected(data.format ? "Detected: " + data.format : "");
    // The password box shows only while the input has keystores (.p12, .pfx,
    // .jks); when it hides, the password is cleared so it is not sent along
    // with later input.
    passwordRow.hidden = !data.stores?.length;
    if (passwordRow.hidden) password.value = "";
    if (data.error) {
      showError(data.error);
      render([]);
      return;
    }
    showError("");
    render(data.certs || [], data.keys || [], data.secret, data.stores || []);
    if (data.stores?.some((s) => s.status === "warn") && !password.value) password.focus();
  } catch (err) {
    if (mine !== seq) return;
    busy(false);
    showError("Could not reach the local dvool process: " + err.message);
    render([]);
  } finally {
    clearTimeout(slow);
  }
}

function showError(msg) {
  errorBox.textContent = msg;
  errorBox.hidden = !msg;
}

function showDetected(text) {
  detected.replaceChildren(icon("detect", 13), document.createTextNode(text));
  detected.hidden = !text;
}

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

function render(certs, keys = [], secret = null, stores = []) {
  results.replaceChildren();
  // Stores that need a password have no certificates yet, but the Secret
  // and the stores still show what they hold.
  if (secret) results.append(secretSection(secret));
  if (stores.length) results.append(storeSection(stores));
  if (!certs.length) return;

  if (keys.length) results.append(keySection(keys));
  results.append(summarySection(certs));
  certs.forEach((c) => results.append(certCard(c)));
}

function summarySection(certs) {
  const section = el("section");
  section.append(el("h2", {}, `Chain (${certs.length} certificate${certs.length === 1 ? "" : "s"}, in input order)`));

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
// decoded from it.
function secretSection(s) {
  const section = el("section", { class: "secret" });
  const title = [s.namespace, s.name].filter(Boolean).join("/") || "(name not in input)";
  section.append(heading("lock", "Kubernetes Secret: " + title));

  const table = el("table", { class: "detail" });
  const tbody = el("tbody");
  const row = (label, value) => {
    if (!value) return;
    const tr = el("tr");
    tr.append(el("th", {}, label));
    tr.append(el("td", { class: "mono" }, value));
    tbody.append(tr);
  };
  row("Name", s.name);
  row("Namespace", s.namespace);
  row("Type", s.type);
  row("Decoded", (s.entries || []).join(", "));
  row("Ignored", (s.ignored || []).join(", "));
  // Keystores compared with tls.crt / tls.key / ca.crt.
  (s.checks || []).forEach((ch) => {
    const tr = el("tr");
    tr.append(el("th", { class: "mono" }, ch.name));
    const td = el("td");
    td.append(badge(ch.status, ch.result));
    tr.append(td);
    tbody.append(tr);
  });
  table.append(tbody);

  const wrap = el("div", { class: "table-wrap" });
  wrap.append(table);
  section.append(wrap);
  return section;
}

// storeSection lists each PKCS#12 file (.p12 / .pfx) and whether it opened.
function storeSection(stores) {
  const section = el("section", { class: "stores" });
  section.append(heading("lock", `Keystores (${stores.length})`));

  const table = el("table", { class: "detail" });
  const tbody = el("tbody");
  stores.forEach((st) => {
    const tr = el("tr");
    tr.append(el("th", { class: "mono" }, st.name));
    const td = el("td");
    td.append(badge(st.status, st.result));
    tr.append(td);
    tbody.append(tr);
  });
  table.append(tbody);

  const wrap = el("div", { class: "table-wrap" });
  wrap.append(table);
  section.append(wrap);
  return section;
}

// keySection lists each private key found in the input and whether it
// matches one of the certificates.
function keySection(keys) {
  const section = el("section", { class: "keys" });
  section.append(heading("key", `Private key check (${keys.length} key${keys.length === 1 ? "" : "s"} in input)`));

  const table = el("table", { class: "summary" });
  const hrow = el("tr");
  const fromSecret = keys.some((k) => k.source);
  const cols = ["#", "Key", "Result"];
  if (fromSecret) cols.splice(1, 0, "Source");
  cols.forEach((h) => hrow.append(el("th", {}, h)));
  const thead = el("thead");
  thead.append(hrow);
  table.append(thead);

  const tbody = el("tbody");
  keys.forEach((k) => {
    const tr = el("tr");
    tr.append(el("td", {}, String(k.index)));
    if (fromSecret) tr.append(el("td", { class: "mono" }, k.source || ""));
    tr.append(el("td", {}, k.key));
    const td = el("td");
    td.append(badge(k.status, k.result));
    tr.append(td);
    tbody.append(tr);
  });
  table.append(tbody);

  const wrap = el("div", { class: "table-wrap" });
  wrap.append(table);
  section.append(wrap);
  return section;
}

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
