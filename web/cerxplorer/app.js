"use strict";

// Tabs (/tabs.js): each tab has its own input, password, results and
// request counter, so a reply always lands in the tab that asked for it. A
// decode names the tab after the CN of its first certificate. Tabs live in
// memory only: inputs may hold private keys and passwords.

const T = makeTabs({
  bar: document.getElementById("tabs"),
  addButton: document.getElementById("tab-add"),
  panels: document.getElementById("panels"),
  template: document.getElementById("tab-template"),
  setup(tab, q) {
    Object.assign(tab, {
      binaryText: null, // base64 of the last binary file loaded, see loadFile
      chain: q("chain"),
      password: q("password"),
      passwordRow: q("password-row"),
      detected: q("detected"),
      errorBox: q("error-box"),
      results: q("results"),
      dropWrap: q("drop-wrap"),
      fileInput: q("file"),
    });
    wire(tab, q);
  },
});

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
    T.resetName(tab);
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
    T.autoName(tab, certs[0]?.commonName);
    if (data.stores?.some((s) => s.status === "warn") && !tab.password.value && tab === T.active) tab.password.focus();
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

T.select(T.newTab());
takeHandoff(T.active);

// takeHandoff decodes a chain another tool handed over in the URL fragment
// (sslxplorer's "Open in cerxplorer": #name=…&pem=…) in the first tab,
// named after its source, then clears the fragment so a reload starts empty.
function takeHandoff(tab) {
  if (!location.hash.includes("pem=")) return;
  const h = new URLSearchParams(location.hash.slice(1));
  history.replaceState(null, "", location.pathname);
  const pem = h.get("pem") || "";
  if (!pem) return;
  tab.chain.value = pem;
  const name = (h.get("name") || "").slice(0, 100);
  if (name) {
    T.setName(tab, name);
    tab.manual = true; // the decode keeps this name
  }
  parse(tab, pem);
}
