"use strict";

// Tabs: each tab is a clone of #tab-template with its own input, password,
// results and request counter, so a reply always lands in the tab that
// asked for it. A tab starts as tabN (N counts up, never reused) and takes
// the CN of its first certificate on decode, with " (2)", " (3)" … when
// another tab already has that name. A name set by double-click stays.
// Tabs live in memory only: inputs may hold private keys and passwords.

const tabBar = document.getElementById("tabs");
const addButton = document.getElementById("tab-add");
const panels = document.getElementById("panels");
const template = document.getElementById("tab-template");

const tabs = [];
let active = null;
let tabCount = 0;

addButton.addEventListener("click", () => select(newTab()));

// newTab builds a tab and its panel and returns it.
function newTab() {
  const n = ++tabCount;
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

  const tab = {
    defaultName: "tab" + n,
    name: "",
    manual: false,
    button,
    label,
    panel,
    seq: 0, // numbers the requests: only the reply to the latest is shown
    binaryText: null, // base64 of the last binary file loaded, see loadFile
    chain: q("chain"),
    password: q("password"),
    passwordRow: q("password-row"),
    detected: q("detected"),
    errorBox: q("error-box"),
    results: q("results"),
    dropWrap: q("drop-wrap"),
    fileInput: q("file"),
  };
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
  wire(tab, q);

  tabs.push(tab);
  tabBar.insertBefore(button, addButton);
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

// autoName sets the name from a decode: the first certificate's CN, made
// unique with " (2)", " (3)" … Without certificates the name stays.
function autoName(tab, certs) {
  if (tab.manual || !certs.length) return;
  const cn = certs[0].commonName || "";
  if (!cn) return;
  const taken = new Set(tabs.filter((t) => t !== tab).map((t) => t.name));
  let name = cn;
  for (let i = 2; taken.has(name); i++) name = `${cn} (${i})`;
  setName(tab, name);
}

// rename edits the name in place: Enter or leaving the field keeps it,
// Escape cancels. An empty name goes back to tabN, and the next decode
// names the tab after its CN again.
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

// wire connects one tab's controls.
function wire(tab, q) {
  const { chain, password, fileInput, dropWrap } = tab;

  // Button and drop-hint icons (from /icons.js).
  q("decode").prepend(icon("run", 15));
  q("clear").prepend(icon("clear", 15));
  q("open").prepend(icon("folder", 15));
  q("drop-hint").prepend(icon("drop", 22));

  q("decode").addEventListener("click", () => parse(tab, chain.value));

  q("clear").addEventListener("click", () => {
    tab.seq++; // a reply still on its way is no longer wanted
    busy(tab, false);
    chain.value = "";
    password.value = "";
    tab.passwordRow.hidden = true;
    render(tab, []);
    showError(tab, "");
    showDetected(tab, "");
    if (!tab.manual) setName(tab, tab.defaultName);
  });

  // Files: "Open file…" or drop onto the box. Text files (PEM, base64)
  // go in as they are; binary ones (DER, .p7b) are base64-encoded first, so
  // the same autodetection handles them.
  q("open").addEventListener("click", () => fileInput.click());
  fileInput.addEventListener("change", () => {
    if (fileInput.files[0]) loadFile(tab, fileInput.files[0]);
    fileInput.value = "";
  });
  // While a file is dragged over the box, a "Drop file to decode" hint shows.
  const dragging = (on) => dropWrap.classList.toggle("dragging", on);
  chain.addEventListener("dragover", (e) => {
    e.preventDefault();
    dragging(e.dataTransfer.types.includes("Files"));
  });
  chain.addEventListener("dragleave", () => dragging(false));
  chain.addEventListener("drop", (e) => {
    e.preventDefault();
    dragging(false);
    if (e.dataTransfer.files[0]) loadFile(tab, e.dataTransfer.files[0]);
  });

  // Enter in the password box decodes again with the password.
  password.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      parse(tab, chain.value);
    }
  });

  // Ctrl/Cmd+Enter decodes.
  chain.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
      e.preventDefault();
      parse(tab, chain.value);
    }
  });
}

const MAX_FILE = 4 << 20; // same as the server's input limit (maxInput)

async function loadFile(tab, file) {
  if (file.size > MAX_FILE) {
    // The old results would look like this file's: drop them (and any reply
    // still on its way). The box keeps its text, so Decode brings them back.
    tab.seq++;
    busy(tab, false);
    showError(tab, `${file.name} is too large (${file.size} bytes) — a certificate chain is a few KB.`);
    showDetected(tab, "");
    tab.passwordRow.hidden = true;
    tab.password.value = "";
    render(tab, []);
    return;
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  const text = decodeText(bytes);
  const binary = text === null;
  tab.chain.value = binary ? toBase64(bytes) : text;
  // The backend labels it "binary file" as long as the box still holds it.
  tab.binaryText = binary ? tab.chain.value : null;
  parse(tab, tab.chain.value);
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

// busy marks a decode in progress: "Decoding…" in the Detected pill and the
// old results dimmed. It shows only after a short delay, so quick decodes
// do not flicker.
function busy(tab, on) {
  if (on) showDetected(tab, "Decoding…");
  tab.results.classList.toggle("stale", on);
}

// parse sends the input without a format, so the backend autodetects it.
async function parse(tab, input) {
  const mine = ++tab.seq;
  busy(tab, false);
  if (!input.trim()) {
    showError(tab, "Nothing to decode — paste a certificate chain first.");
    showDetected(tab, "");
    render(tab, []);
    return;
  }
  const slow = setTimeout(() => mine === tab.seq && busy(tab, true), 300);
  try {
    const req = { input, binary: input === tab.binaryText, password: tab.password.value || undefined };
    const res = await fetch("/api/cerxplorer/parse", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(req),
    });
    const isJSON = (res.headers.get("Content-Type") || "").startsWith("application/json");
    const body = isJSON ? JSON.parse(await res.text(), visibleText) : (await res.text()).trim();
    if (mine !== tab.seq) return;
    busy(tab, false);
    // The API always answers JSON; anything else is the server refusing the
    // request (e.g. guard.go's plain-text 403), so show its own words.
    if (!isJSON) {
      showError(tab, `Server answered HTTP ${res.status}` + (body ? ": " + body : ""));
      showDetected(tab, "");
      render(tab, []);
      return;
    }
    const data = body;
    showDetected(tab, data.format ? "Detected: " + data.format : "");
    // The password box shows only while the input has keystores (.p12, .pfx,
    // .jks); when it hides, the password is cleared so it is not sent along
    // with later input.
    tab.passwordRow.hidden = !data.stores?.length;
    if (tab.passwordRow.hidden) tab.password.value = "";
    if (data.error) {
      showError(tab, data.error);
      render(tab, []);
      return;
    }
    showError(tab, "");
    const certs = data.certs || [];
    tab.lastRequest = req; // "Save as PEM" sends it again, see download
    render(tab, certs, data.keys || [], data.secret, data.stores || [], data.save);
    autoName(tab, certs);
    if (data.stores?.some((s) => s.status === "warn") && !tab.password.value && tab === active) tab.password.focus();
  } catch (err) {
    if (mine !== tab.seq) return;
    busy(tab, false);
    showError(tab, "Could not reach the local dvool process: " + err.message);
    render(tab, []);
  } finally {
    clearTimeout(slow);
  }
}

function showError(tab, msg) {
  tab.errorBox.textContent = msg;
  tab.errorBox.hidden = !msg;
}

function showDetected(tab, text) {
  tab.detected.replaceChildren(icon("detect", 13), document.createTextNode(text));
  tab.detected.hidden = !text;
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

function render(tab, certs, keys = [], secret = null, stores = [], save = null) {
  const results = tab.results;
  results.replaceChildren();
  // Stores that need a password have no certificates yet, but the Secret
  // and the stores still show what they hold.
  if (secret) results.append(secretSection(secret));
  if (stores.length) results.append(storeSection(stores));
  if (!certs.length) {
    // Nothing to save: drop the copy of the input (and password) that
    // "Save as PEM" would send again (Clear, an error, a refused file).
    tab.lastRequest = null;
    return;
  }

  if (keys.length) results.append(keySection(keys));
  if (save) results.append(saveSection(tab, save));
  results.append(summarySection(certs));
  certs.forEach((c) => results.append(certCard(c)));
}

// saveSection offers the input as PEM files named as in a Kubernetes TLS
// Secret: tls.crt (leaf + intermediates), ca.crt (roots), and tls.key (the
// leaf's private key) only after a warning is confirmed. Single files are
// browser downloads; "Save all" has the local dvool write them into one
// folder (~/.secrets unless changed).
function saveSection(tab, save) {
  const section = el("section", { class: "save" });
  section.append(heading("download", "Save as PEM"));
  const row = el("div", { class: "actions" });
  const status = el("span", { class: "note save-status" });
  const confirm = el("div", { class: "save-confirm" });
  const all = el("div", { class: "save-confirm save-all-box" });
  confirm.hidden = all.hidden = true;

  const button = (cls, iconName, text, onClick, primary = true) => {
    const b = el("button", { class: (primary ? "primary" : "ghost") + " small " + cls, type: "button" });
    b.append(icon(iconName, 13), document.createTextNode(text));
    b.addEventListener("click", onClick);
    return b;
  };
  const open = (box) => {
    confirm.hidden = box !== confirm;
    all.hidden = box !== all;
    if (box === all) dir.focus();
  };
  const count = (n) => ` (${n} certificate${n === 1 ? "" : "s"})`;
  if (save.tlsCrt) row.append(button("save-tls-crt", "download", "tls.crt" + count(save.tlsCrt), () => download(tab, "tls.crt", status)));
  if (save.caCrt) row.append(button("save-ca-crt", "download", "ca.crt" + count(save.caCrt), () => download(tab, "ca.crt", status)));
  if (save.key) row.append(button("save-tls-key", "key", "tls.key", () => open(confirm)));
  row.append(button("save-all", "folder", "Save all…", () => open(all)));
  row.append(status);

  confirm.append(el("p", {}, "tls.key holds the private key, unencrypted: anyone who gets the file can use the certificate. Save it?"));
  confirm.append(button("save-key-yes", "key", "Save key", () => {
    confirm.hidden = true;
    download(tab, "tls.key", status);
  }));
  confirm.append(button("save-key-no", "clear", "Cancel", () => (confirm.hidden = true), false));

  const names = ["tls.crt", "ca.crt", "tls.key"].filter((n, k) => [save.tlsCrt, save.caCrt, save.key][k]);
  const dir = el("input", { class: "save-dir", type: "text", spellcheck: "false", "aria-label": "Folder" });
  dir.value = "~/.secrets";
  all.append(el("p", {}, `Save ${names.join(", ")} into the folder` +
    (save.key ? " — tls.key holds the private key, unencrypted (readable by you only):" : ":")));
  all.append(dir);
  const saveAll = () => {
    all.hidden = true;
    saveToFolder(tab, dir.value, save.key, status);
  };
  dir.addEventListener("keydown", (e) => e.key === "Enter" && saveAll());
  all.append(button("save-all-yes", "folder", "Save", saveAll));
  all.append(button("save-all-no", "clear", "Cancel", () => (all.hidden = true), false));
  section.append(row, confirm, all);
  return section;
}

// saveToFolder has the local dvool write the files of the last decoded
// input into dir; nothing is overwritten.
async function saveToFolder(tab, dir, withKey, status) {
  status.textContent = "";
  try {
    const res = await fetch("/api/cerxplorer/save", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...tab.lastRequest, key: withKey || undefined, dir }),
    });
    const r = await res.json();
    const done = r.files?.length ? `Saved ${r.files.join(", ")} in ${r.dir}` : "";
    status.textContent = r.error ? [done, "Not saved: " + r.error].filter(Boolean).join("; ") : done;
  } catch (err) {
    status.textContent = "Not saved: " + err.message;
  }
}

// download asks the backend for the files of the last decoded input (the
// key only for tls.key) and saves one as a browser download.
async function download(tab, name, status) {
  status.textContent = "";
  try {
    const res = await fetch("/api/cerxplorer/export", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...tab.lastRequest, key: name === "tls.key" || undefined }),
    });
    const files = await res.json();
    const text = files[name];
    if (!text) {
      status.textContent = "Not saved: " + (files.error || name + " is empty");
      return;
    }
    const url = URL.createObjectURL(new Blob([text], { type: "application/x-pem-file" }));
    const a = el("a", { href: url, download: name });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    status.textContent = "Downloaded " + name;
  } catch (err) {
    status.textContent = "Not saved: " + err.message;
  }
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

select(newTab());
